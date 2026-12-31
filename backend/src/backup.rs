//! Consistent online backup (`VACUUM INTO`) and verified offline restore CLI.
//!
//! Produces a single private (`0600`) checksummed `.lpbackup` bundle containing
//! a WAL-free consistent SQLite database snapshot, optional configuration copy,
//! and a SHA-256 verified JSON manifest. Restoring verifies all digests, blocks
//! schema downgrades, refuses to run while the API holds its data-dir lock, and
//! revokes all restored sessions (`DELETE FROM sessions`) automatically.
use crate::{
    config::Config,
    database::{self, AuditVerification, now},
};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use sqlx::{
    Row,
    sqlite::{SqliteConnectOptions, SqliteJournalMode, SqlitePoolOptions},
};
use std::{
    fs::{File, OpenOptions},
    io::{Read, Write},
    os::{
        fd::AsRawFd,
        unix::fs::{OpenOptionsExt, PermissionsExt},
    },
    path::{Path, PathBuf},
};

const MAGIC: &[u8; 8] = b"LPBK0001";
const FORMAT_VERSION: u32 = 1;
const MAX_MANIFEST_BYTES: usize = 256 * 1024;
const MAX_CONFIG_BYTES: usize = 1024 * 1024;
const MAX_DB_BYTES: u64 = 2 * 1024 * 1024 * 1024; // 2 GiB safety bound

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BackupManifest {
    pub format_version: u32,
    pub created_at: i64,
    pub linuxpilot_version: String,
    pub schema_version: i64,
    pub db_size: u64,
    pub db_sha256: String,
    pub config_size: u64,
    pub config_sha256: Option<String>,
    pub audit_chain_valid: bool,
    pub audit_head_hash: Option<String>,
}

#[derive(Debug, Clone)]
pub struct BackupReport {
    pub output: PathBuf,
    pub manifest: BackupManifest,
}

#[derive(Debug, Clone)]
pub struct RestoreReport {
    pub manifest: BackupManifest,
    pub audit: AuditVerification,
    pub applied: bool,
    pub sessions_revoked: u64,
}

/// Exclusive non-blocking advisory lock held on `<data_dir>/.linuxpilot.lock`
/// while the API daemon is running so `linuxpilot restore --apply` refuses to
/// swap SQLite files out from under a live process.
pub struct DataDirLock {
    _file: File,
}

impl DataDirLock {
    pub fn try_acquire(data_dir: &Path) -> anyhow::Result<Self> {
        std::fs::create_dir_all(data_dir)?;
        let lock_path = data_dir.join(".linuxpilot.lock");
        let file = OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(false)
            .mode(0o600)
            .custom_flags(libc::O_NOFOLLOW)
            .open(&lock_path)?;
        // SAFETY: `file` holds a valid open file descriptor.
        let rc = unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) };
        if rc != 0 {
            anyhow::bail!(
                "Cannot acquire exclusive lock on {} (another linuxpilot process is using this data directory; stop linuxpilot.service first)",
                lock_path.display()
            );
        }
        Ok(Self { _file: file })
    }
}

fn sha256_file(path: &Path) -> anyhow::Result<(u64, String)> {
    let mut file = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW)
        .open(path)?;
    let mut hasher = Sha256::new();
    let mut buf = [0u8; 64 * 1024];
    let mut total = 0u64;
    loop {
        let n = file.read(&mut buf)?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
        total += n as u64;
    }
    Ok((total, hex::encode(hasher.finalize())))
}

fn sha256_bytes(bytes: &[u8]) -> String {
    hex::encode(Sha256::digest(bytes))
}

fn temp_suffix() -> String {
    format!(
        "{}-{}",
        std::process::id(),
        &crate::auth::random_token()[..12]
    )
}

async fn inspect_sqlite_snapshot(path: &Path) -> anyhow::Result<(i64, AuditVerification)> {
    let opts = SqliteConnectOptions::new()
        .filename(path)
        .read_only(true)
        .busy_timeout(std::time::Duration::from_secs(5));
    let pool = SqlitePoolOptions::new()
        .max_connections(1)
        .connect_with(opts)
        .await?;
    let integrity: String = sqlx::query_scalar("PRAGMA integrity_check")
        .fetch_one(&pool)
        .await?;
    anyhow::ensure!(
        integrity == "ok",
        "SQLite integrity check failed: {integrity}"
    );
    let schema_version: i64 = sqlx::query_scalar(
        "SELECT COALESCE(MAX(version), 0) FROM _sqlx_migrations WHERE success = 1",
    )
    .fetch_one(&pool)
    .await?;
    let audit = database::verify_audit_chain(&pool).await?;
    pool.close().await;
    Ok((schema_version, audit))
}

/// Create a consistent online `.lpbackup` bundle from `<data_dir>/linuxpilot.db`.
pub async fn create_backup(
    config: &Config,
    config_file: Option<&Path>,
    output: &Path,
) -> anyhow::Result<BackupReport> {
    let db_path = config.data_dir.join("linuxpilot.db");
    anyhow::ensure!(
        db_path.is_file(),
        "Database file not found at {}",
        db_path.display()
    );
    if let Ok(meta) = std::fs::symlink_metadata(output) {
        anyhow::ensure!(
            meta.is_file() && !meta.file_type().is_symlink(),
            "Refusing to overwrite symlink or directory at {}",
            output.display()
        );
    }
    let out_parent = output
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    std::fs::create_dir_all(out_parent)?;

    let suffix = temp_suffix();
    let stage_dir = out_parent.join(format!(".linuxpilot-stage-{suffix}"));
    {
        use std::os::unix::fs::DirBuilderExt;
        std::fs::DirBuilder::new().mode(0o700).create(&stage_dir)?;
    }
    std::fs::set_permissions(&stage_dir, std::fs::Permissions::from_mode(0o700))?;
    let snap_path = stage_dir.join("snapshot.db");
    let bundle_tmp = stage_dir.join("bundle.tmp");

    let result = async {
        // `stage_dir` is mode 0700, so even when the CLI runs under a shell
        // `umask 0022`, no other local account can traverse into `stage_dir`
        // while SQLite writes `snapshot.db` via `VACUUM INTO`.
        let _ = std::fs::remove_file(&snap_path);

        let src_opts = SqliteConnectOptions::new()
            .filename(&db_path)
            .read_only(true)
            .busy_timeout(std::time::Duration::from_secs(10));
        let src_pool = SqlitePoolOptions::new()
            .max_connections(1)
            .connect_with(src_opts)
            .await?;
        let snap_str = snap_path
            .to_str()
            .ok_or_else(|| anyhow::anyhow!("Backup path must be valid UTF-8"))?;
        sqlx::query("VACUUM INTO ?")
            .bind(snap_str)
            .execute(&src_pool)
            .await?;
        src_pool.close().await;

        std::fs::set_permissions(&snap_path, std::fs::Permissions::from_mode(0o600))?;
        let (schema_version, audit) = inspect_sqlite_snapshot(&snap_path).await?;
        let (db_size, db_sha256) = sha256_file(&snap_path)?;
        anyhow::ensure!(db_size <= MAX_DB_BYTES, "Database snapshot exceeds 2 GiB");

        let config_bytes = match config_file {
            Some(path) => {
                let f = OpenOptions::new()
                    .read(true)
                    .custom_flags(libc::O_NOFOLLOW)
                    .open(path)?;
                let mut raw = Vec::new();
                f.take(MAX_CONFIG_BYTES as u64 + 1).read_to_end(&mut raw)?;
                anyhow::ensure!(
                    raw.len() <= MAX_CONFIG_BYTES,
                    "Configuration file exceeds 1 MiB"
                );
                Some(raw)
            }
            None => None,
        };
        let config_size = config_bytes.as_ref().map_or(0, |b| b.len() as u64);
        let config_sha256 = config_bytes.as_deref().map(sha256_bytes);

        let manifest = BackupManifest {
            format_version: FORMAT_VERSION,
            created_at: now(),
            linuxpilot_version: env!("CARGO_PKG_VERSION").into(),
            schema_version,
            db_size,
            db_sha256,
            config_size,
            config_sha256,
            audit_chain_valid: audit.valid,
            audit_head_hash: audit.head_hash,
        };
        let manifest_bytes = serde_json::to_vec(&manifest)?;
        anyhow::ensure!(
            manifest_bytes.len() <= MAX_MANIFEST_BYTES,
            "Manifest exceeds 256 KiB"
        );

        let mut out_file = OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .custom_flags(libc::O_NOFOLLOW)
            .open(&bundle_tmp)?;
        out_file.write_all(MAGIC)?;
        out_file.write_all(&(manifest_bytes.len() as u32).to_be_bytes())?;
        out_file.write_all(&manifest_bytes)?;
        let mut snap_reader = OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_NOFOLLOW)
            .open(&snap_path)?;
        std::io::copy(&mut snap_reader, &mut out_file)?;
        if let Some(cfg_raw) = &config_bytes {
            out_file.write_all(cfg_raw)?;
        }
        out_file.set_permissions(std::fs::Permissions::from_mode(0o600))?;
        out_file.sync_all()?;
        drop(out_file);

        std::fs::rename(&bundle_tmp, output)?;
        if let Ok(dir) = File::open(out_parent) {
            let _ = dir.sync_all();
        }
        Ok(BackupReport {
            output: output.to_path_buf(),
            manifest,
        })
    }
    .await;

    let _ = std::fs::remove_dir_all(&stage_dir);
    result
}

/// Verify and optionally apply a `.lpbackup` bundle to `<data_dir>/linuxpilot.db`.
pub async fn restore_backup(
    config: &Config,
    input: &Path,
    apply: bool,
) -> anyhow::Result<RestoreReport> {
    let mut file = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(input)?;
    let meta = file.metadata()?;
    anyhow::ensure!(meta.is_file(), "Backup input must be a regular file");
    let total_len = meta.len();

    let mut header = [0u8; 12];
    file.read_exact(&mut header)
        .map_err(|_| anyhow::anyhow!("Backup bundle is truncated or invalid"))?;
    anyhow::ensure!(
        &header[..8] == MAGIC,
        "Not a valid LinuxPilot backup bundle"
    );
    let manifest_len = u32::from_be_bytes([header[8], header[9], header[10], header[11]]) as usize;
    anyhow::ensure!(
        manifest_len > 0 && manifest_len <= MAX_MANIFEST_BYTES,
        "Invalid backup manifest length"
    );

    let mut manifest_raw = vec![0u8; manifest_len];
    file.read_exact(&mut manifest_raw)?;
    let manifest: BackupManifest = serde_json::from_slice(&manifest_raw)?;
    anyhow::ensure!(
        manifest.format_version == FORMAT_VERSION,
        "Unsupported backup format version {}",
        manifest.format_version
    );
    anyhow::ensure!(
        manifest.db_size > 0 && manifest.db_size <= MAX_DB_BYTES,
        "Invalid database payload size in manifest"
    );
    anyhow::ensure!(
        manifest.config_size <= MAX_CONFIG_BYTES as u64,
        "Invalid configuration payload size in manifest"
    );

    let expected_len = 12u64
        .checked_add(manifest_len as u64)
        .and_then(|v| v.checked_add(manifest.db_size))
        .and_then(|v| v.checked_add(manifest.config_size))
        .ok_or_else(|| anyhow::anyhow!("Backup length overflow"))?;
    anyhow::ensure!(
        total_len == expected_len,
        "Backup file size mismatch (expected {expected_len} bytes, found {total_len})"
    );

    let max_supported = database::max_migration_version();
    anyhow::ensure!(
        manifest.schema_version <= max_supported,
        "Backup schema version {} is newer than this binary supports ({}); schema downgrades are not supported",
        manifest.schema_version,
        max_supported
    );

    let suffix = temp_suffix();
    let stage_dir = {
        use std::os::unix::fs::DirBuilderExt;
        let create_private = |parent: &Path| -> std::io::Result<std::path::PathBuf> {
            let candidate = parent.join(format!(".linuxpilot-restore-{suffix}"));
            std::fs::DirBuilder::new().mode(0o700).create(&candidate)?;
            std::fs::set_permissions(&candidate, std::fs::Permissions::from_mode(0o700))?;
            Ok(candidate)
        };
        if apply {
            std::fs::create_dir_all(&config.data_dir)?;
            create_private(&config.data_dir)?
        } else {
            // Prefer staging `--verify-only` on disk under `data_dir` or alongside
            // the backup file rather than filling a RAM-backed `/tmp` tmpfs.
            let input_parent = input
                .parent()
                .filter(|p| !p.as_os_str().is_empty())
                .unwrap_or_else(|| Path::new("."));
            create_private(&config.data_dir)
                .or_else(|_| create_private(input_parent))
                .or_else(|_| create_private(&std::env::temp_dir()))?
        }
    };
    let staged_db = stage_dir.join("restored.db");

    let outcome = async {
        // Stream DB bytes to staged 0600 file while verifying SHA-256.
        let mut staged = OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .custom_flags(libc::O_NOFOLLOW)
            .open(&staged_db)?;
        let mut db_hasher = Sha256::new();
        let mut remaining = manifest.db_size;
        let mut buf = [0u8; 64 * 1024];
        while remaining > 0 {
            let to_read = remaining.min(buf.len() as u64) as usize;
            let n = file.read(&mut buf[..to_read])?;
            anyhow::ensure!(n > 0, "Unexpected EOF reading database payload");
            db_hasher.update(&buf[..n]);
            staged.write_all(&buf[..n])?;
            remaining -= n as u64;
        }
        staged.set_permissions(std::fs::Permissions::from_mode(0o600))?;
        staged.sync_all()?;
        drop(staged);

        let actual_db_sha = hex::encode(db_hasher.finalize());
        anyhow::ensure!(
            actual_db_sha == manifest.db_sha256,
            "Database checksum mismatch: backup file is corrupted or tampered"
        );

        // Verify optional config payload checksum as well.
        if manifest.config_size > 0 {
            let mut cfg_raw = vec![0u8; manifest.config_size as usize];
            file.read_exact(&mut cfg_raw)?;
            let actual_cfg_sha = sha256_bytes(&cfg_raw);
            anyhow::ensure!(
                manifest.config_sha256.as_deref() == Some(actual_cfg_sha.as_str()),
                "Configuration checksum mismatch: backup file is corrupted or tampered"
            );
        }

        let (actual_schema, audit) = inspect_sqlite_snapshot(&staged_db).await?;
        anyhow::ensure!(
            actual_schema == manifest.schema_version,
            "Database schema version ({actual_schema}) does not match manifest ({})",
            manifest.schema_version
        );
        anyhow::ensure!(
            actual_schema <= max_supported,
            "Database schema version {actual_schema} exceeds supported version {max_supported}"
        );
        anyhow::ensure!(
            audit.valid,
            "Refusing backup with broken audit hash chain: {}",
            audit.reason.as_deref().unwrap_or("integrity check failed")
        );

        if !apply {
            return Ok(RestoreReport {
                manifest,
                audit,
                applied: false,
                sessions_revoked: 0,
            });
        }

        // Acquire exclusive lock so restore never collides with a running API service.
        let _lock = DataDirLock::try_acquire(&config.data_dir)?;

        // Revoke every restored session before putting the database into service.
        // Use DELETE journal mode offline so all changes commit directly into the
        // single database file with no residual -wal/-shm sidecars.
        let rw_opts = SqliteConnectOptions::new()
            .filename(&staged_db)
            .foreign_keys(true)
            .journal_mode(SqliteJournalMode::Delete)
            .busy_timeout(std::time::Duration::from_secs(5));
        let rw_pool = SqlitePoolOptions::new()
            .max_connections(1)
            .connect_with(rw_opts)
            .await?;
        let deleted = sqlx::query("DELETE FROM sessions")
            .execute(&rw_pool)
            .await?
            .rows_affected();
        // Verify schema has expected tables before putting the restored DB into service.
        let _: i64 = sqlx::query("SELECT COUNT(*) FROM audit")
            .fetch_one(&rw_pool)
            .await?
            .get(0);
        rw_pool.close().await;

        let _ = std::fs::remove_file(format!("{}-wal", staged_db.display()));
        let _ = std::fs::remove_file(format!("{}-shm", staged_db.display()));
        std::fs::set_permissions(&staged_db, std::fs::Permissions::from_mode(0o600))?;

        let live_db = config.data_dir.join("linuxpilot.db");
        // Atomically replace `live_db` BEFORE removing old `-wal`/`-shm`
        // sidecars so a failed rename never strips WAL frames from the old DB.
        std::fs::rename(&staged_db, &live_db)?;
        let _ = std::fs::remove_file(format!("{}-wal", live_db.display()));
        let _ = std::fs::remove_file(format!("{}-shm", live_db.display()));
        if let Ok(dir) = File::open(&config.data_dir) {
            let _ = dir.sync_all();
        }

        Ok(RestoreReport {
            manifest,
            audit,
            applied: true,
            sessions_revoked: deleted,
        })
    }
    .await;

    let _ = std::fs::remove_dir_all(&stage_dir);
    outcome
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::app::AppState;

    #[tokio::test]
    async fn backup_verify_tamper_lock_and_restore_revoke_sessions() {
        let dir = tempfile::tempdir().unwrap();
        let cfg_file = dir.path().join("linuxpilot.toml");
        std::fs::write(&cfg_file, "sample_seconds = 5\nretention_days = 10\n").unwrap();
        let cfg = Config {
            data_dir: dir.path().join("data"),
            file_root: dir.path().join("files"),
            helper_socket: dir.path().join("missing-helper.sock"),
            ..Config::default()
        };

        let state = AppState::initialize(cfg.clone()).await.unwrap();
        // Insert an active session and an audit event into the live WAL database.
        sqlx::query("INSERT INTO sessions(token_hash,username,uid,can_administer,csrf,created_at,expires_at) VALUES(?,?,?,?,?,?,?)")
            .bind("deadbeef")
            .bind("alice")
            .bind(1000)
            .bind(true)
            .bind("csrf123")
            .bind(now())
            .bind(now() + 3600)
            .execute(&state.db)
            .await
            .unwrap();
        state
            .audit(Some("alice"), "backup.test", "item", "success")
            .await
            .unwrap();

        let bundle = dir.path().join("state.lpbackup");
        let report = create_backup(&cfg, Some(&cfg_file), &bundle).await.unwrap();
        assert_eq!(report.manifest.format_version, FORMAT_VERSION);
        assert_eq!(
            report.manifest.schema_version,
            database::max_migration_version()
        );
        assert!(report.manifest.audit_chain_valid);
        assert!(report.manifest.config_size > 0);
        assert_eq!(
            std::fs::metadata(&bundle).unwrap().permissions().mode() & 0o777,
            0o600
        );

        // Verify-only succeeds while database is still open.
        let verified = restore_backup(&cfg, &bundle, false).await.unwrap();
        assert!(!verified.applied);
        assert!(verified.audit.valid);
        assert_eq!(verified.audit.chained_entries, 1);

        // Tampering with a single byte fails SHA-256 verification.
        let tampered = dir.path().join("tampered.lpbackup");
        let mut bytes = std::fs::read(&bundle).unwrap();
        let last = bytes.len() - 1;
        bytes[last] ^= 0xff;
        std::fs::write(&tampered, &bytes).unwrap();
        assert!(restore_backup(&cfg, &tampered, false).await.is_err());

        // Holding DataDirLock (simulating a running daemon) refuses --apply.
        let lock = DataDirLock::try_acquire(&cfg.data_dir).unwrap();
        assert!(restore_backup(&cfg, &bundle, true).await.is_err());
        drop(lock);
        state.db.close().await;

        // Apply restore into a clean data directory; verify sessions are revoked and audit survives.
        let restore_cfg = Config {
            data_dir: dir.path().join("restored-data"),
            ..cfg.clone()
        };
        let applied = restore_backup(&restore_cfg, &bundle, true).await.unwrap();
        assert!(applied.applied);
        assert_eq!(applied.sessions_revoked, 1);
        assert!(applied.audit.valid);

        let reopened = database::open(&restore_cfg.data_dir.join("linuxpilot.db"))
            .await
            .unwrap();
        let remaining_sessions: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM sessions")
            .fetch_one(&reopened)
            .await
            .unwrap();
        assert_eq!(remaining_sessions, 0);
        let audit_check = database::verify_audit_chain(&reopened).await.unwrap();
        assert!(audit_check.valid);
        assert_eq!(audit_check.chained_entries, 1);
        reopened.close().await;
    }
}
