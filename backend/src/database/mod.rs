use linuxpilot_shared::sync::LockExt;
use serde::Serialize;
use serde_json::json;
use sha2::{Digest, Sha256};
use sqlx::{
    Row, SqlitePool,
    sqlite::{SqliteConnectOptions, SqliteJournalMode, SqlitePoolOptions},
};
use std::{
    io::Write,
    os::unix::{fs::OpenOptionsExt, net::UnixDatagram},
    path::{Path, PathBuf},
    sync::atomic::{AtomicU64, Ordering},
    time::{SystemTime, UNIX_EPOCH},
};

pub const AUDIT_GENESIS_HASH: &str =
    "0000000000000000000000000000000000000000000000000000000000000000";
const PRUNED_ANCHOR_KEY: &str = "audit_pruned_head_hash";

static AUDIT_LOCK: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

pub fn now() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs() as i64
}

pub async fn open(path: &Path) -> anyhow::Result<SqlitePool> {
    let options = SqliteConnectOptions::new()
        .filename(path)
        .create_if_missing(true)
        .foreign_keys(true)
        .journal_mode(SqliteJournalMode::Wal)
        .pragma("cache_size", "-2000")
        .pragma("journal_size_limit", "4194304")
        .busy_timeout(std::time::Duration::from_secs(5));
    let pool = SqlitePoolOptions::new()
        .max_connections(5)
        .connect_with(options)
        .await?;
    sqlx::migrate::Migrator::new(EmbeddedMigrations)
        .await?
        .run(&pool)
        .await?;
    compact_and_configure_vacuum(&pool).await?;
    Ok(pool)
}

async fn compact_and_configure_vacuum(pool: &SqlitePool) -> anyhow::Result<()> {
    use crate::modules::monitoring::{MAX_STORED_METRICS, Metrics};

    let deleted = sqlx::query(
        "DELETE FROM metrics WHERE timestamp NOT IN (SELECT timestamp FROM metrics ORDER BY timestamp DESC LIMIT ?)",
    )
    .bind(MAX_STORED_METRICS as i64)
    .execute(pool)
    .await?
    .rows_affected();

    // Compact any verbose pre-0.17.1 metrics snapshots still in the retained window.
    let verbose_rows =
        sqlx::query("SELECT timestamp, payload FROM metrics WHERE LENGTH(payload) > 512")
            .fetch_all(pool)
            .await?;
    let mut compacted = 0u64;
    if !verbose_rows.is_empty() {
        let mut tx = pool.begin_with("BEGIN IMMEDIATE").await?;
        for row in verbose_rows {
            let ts: i64 = row.get("timestamp");
            let payload: String = row.get("payload");
            if let Ok(full) = serde_json::from_str::<Metrics>(&payload)
                && let Ok(small) = serde_json::to_string(&full.compact_for_history())
                && small.len() < payload.len()
            {
                sqlx::query("UPDATE metrics SET payload=? WHERE timestamp=?")
                    .bind(small)
                    .bind(ts)
                    .execute(&mut *tx)
                    .await?;
                compacted += 1;
            }
        }
        tx.commit().await?;
    }

    let mut conn = pool.acquire().await?;
    let auto_vacuum: i64 = sqlx::query_scalar("PRAGMA auto_vacuum")
        .fetch_one(&mut *conn)
        .await?;
    let freelist: i64 = sqlx::query_scalar("PRAGMA freelist_count")
        .fetch_one(&mut *conn)
        .await?;
    if auto_vacuum != 2 || freelist > 256 || deleted > 0 || compacted > 0 {
        if auto_vacuum != 2 {
            sqlx::query("PRAGMA auto_vacuum = INCREMENTAL")
                .execute(&mut *conn)
                .await?;
        }
        sqlx::query("VACUUM").execute(&mut *conn).await?;
        sqlx::query("PRAGMA wal_checkpoint(TRUNCATE)")
            .execute(&mut *conn)
            .await?;
        if deleted > 0 || compacted > 0 || freelist > 256 {
            tracing::info!(
                deleted_metrics = deleted,
                compacted_metrics = compacted,
                reclaimed_pages = freelist,
                "compacted SQLite database and enabled incremental auto_vacuum"
            );
        }
    }
    Ok(())
}

/// Canonical SHA-256 chain hash over an audit event's fields and predecessor hash.
pub fn compute_audit_hash(
    prev_hash: &str,
    timestamp: i64,
    actor: Option<&str>,
    action: &str,
    target: Option<&str>,
    outcome: &str,
) -> String {
    let canonical = json!([
        "v1",
        prev_hash,
        timestamp,
        actor.unwrap_or(""),
        action,
        target.unwrap_or(""),
        outcome,
    ])
    .to_string();
    hex::encode(Sha256::digest(canonical.as_bytes()))
}

#[derive(Debug, Clone, Serialize)]
pub struct AuditEvent {
    pub id: i64,
    pub timestamp: i64,
    pub actor: Option<String>,
    pub action: String,
    pub target: Option<String>,
    pub outcome: String,
    pub prev_hash: String,
    pub entry_hash: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct AuditVerification {
    pub valid: bool,
    pub total_entries: usize,
    pub chained_entries: usize,
    pub legacy_entries: usize,
    pub head_hash: Option<String>,
    pub pruned_anchor: Option<String>,
    pub broken_at_id: Option<i64>,
    pub reason: Option<String>,
}

/// Optional append-only external audit sink (JSONL file and/or `/dev/log` syslog).
pub struct AuditSink {
    file_path: Option<PathBuf>,
    syslog_enabled: bool,
    hostname: String,
    write_lock: std::sync::Mutex<()>,
    errors: AtomicU64,
    last_error: std::sync::Mutex<Option<String>>,
}

impl AuditSink {
    pub fn new(file_path: Option<PathBuf>, syslog_enabled: bool) -> Self {
        let hostname = std::fs::read_to_string("/etc/hostname")
            .ok()
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| "localhost".into());
        Self {
            file_path,
            syslog_enabled,
            hostname,
            write_lock: std::sync::Mutex::new(()),
            errors: AtomicU64::new(0),
            last_error: std::sync::Mutex::new(None),
        }
    }

    pub fn status(&self) -> serde_json::Value {
        json!({
            "file_configured": self.file_path.is_some(),
            "file_path": self.file_path.as_ref().map(|p| p.display().to_string()),
            "syslog_enabled": self.syslog_enabled,
            "errors": self.errors.load(Ordering::Relaxed),
            "last_error": self.last_error.lock_unpoisoned().clone(),
        })
    }

    fn record_error(&self, msg: String) {
        self.errors.fetch_add(1, Ordering::Relaxed);
        *self.last_error.lock_unpoisoned() = Some(msg);
    }

    pub fn emit(&self, event: &AuditEvent) {
        if let Some(path) = &self.file_path
            && let Err(err) = self.append_jsonl(path, event)
        {
            tracing::warn!(error = %err, path = %path.display(), "external JSONL audit sink write failed");
            self.record_error(format!("JSONL sink: {err}"));
        }
        if self.syslog_enabled {
            let line = format_syslog_message(&self.hostname, event);
            if let Err(err) = send_dev_log(&line) {
                tracing::warn!(error = %err, "syslog audit sink write failed");
                self.record_error(format!("syslog sink: {err}"));
            }
        }
    }

    fn append_jsonl(&self, path: &Path, event: &AuditEvent) -> std::io::Result<()> {
        let _guard = self.write_lock.lock_unpoisoned();
        let mut file = std::fs::OpenOptions::new()
            .create(true)
            .append(true)
            .custom_flags(libc::O_NOFOLLOW)
            .mode(0o640)
            .open(path)?;
        if !file.metadata()?.is_file() {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                "audit sink target is not a regular file",
            ));
        }
        let mut line = serde_json::to_string(&json!({
            "id": event.id,
            "timestamp": event.timestamp,
            "host": self.hostname,
            "actor": event.actor,
            "action": event.action,
            "target": event.target,
            "outcome": event.outcome,
            "prev_hash": event.prev_hash,
            "entry_hash": event.entry_hash,
        }))
        .map_err(std::io::Error::other)?;
        line.push('\n');
        file.write_all(line.as_bytes())?;
        Ok(())
    }
}

fn sanitize_syslog_field(value: &str) -> String {
    value
        .chars()
        .map(|c| match c {
            '\r' | '\n' | '\0' | '\t' => ' ',
            c if c.is_control() => '?',
            c => c,
        })
        .collect()
}

/// Format an AUTHPRIV|INFO (`<86>`) structured syslog line for `/dev/log`.
pub fn format_syslog_message(hostname: &str, event: &AuditEvent) -> String {
    let host = sanitize_syslog_field(hostname);
    let actor = sanitize_syslog_field(event.actor.as_deref().unwrap_or("-"));
    let action = sanitize_syslog_field(&event.action);
    let target = sanitize_syslog_field(event.target.as_deref().unwrap_or("-"));
    let outcome = sanitize_syslog_field(&event.outcome);
    format!(
        "<86>linuxpilot-audit: host={host} id={} ts={} actor={actor} action={action} target={target} outcome={outcome} hash={}",
        event.id, event.timestamp, event.entry_hash
    )
}

fn send_dev_log(message: &str) -> std::io::Result<()> {
    let sock = UnixDatagram::unbound()?;
    sock.set_nonblocking(true)?;
    sock.send_to(message.as_bytes(), "/dev/log")?;
    Ok(())
}

pub async fn audit(
    pool: &SqlitePool,
    actor: Option<&str>,
    action: &str,
    target: &str,
    outcome: &str,
) -> Result<(), sqlx::Error> {
    audit_with_sink(pool, None, actor, action, target, outcome)
        .await
        .map(|_| ())
}

pub async fn audit_with_sink(
    pool: &SqlitePool,
    sink: Option<&AuditSink>,
    actor: Option<&str>,
    action: &str,
    target: &str,
    outcome: &str,
) -> Result<AuditEvent, sqlx::Error> {
    let _guard = AUDIT_LOCK.lock().await;
    // Acquire the SQLite writer lock up front so concurrent WAL writes (such as
    // background metrics persistence) wait on busy_timeout instead of triggering
    // SQLITE_BUSY_SNAPSHOT when upgrading a deferred read snapshot.
    let mut tx = pool.begin_with("BEGIN IMMEDIATE").await?;
    let latest: Option<String> = sqlx::query_scalar(
        "SELECT entry_hash FROM audit WHERE entry_hash IS NOT NULL ORDER BY id DESC LIMIT 1",
    )
    .fetch_optional(&mut *tx)
    .await?;
    let prev_hash = match latest {
        Some(h) => h,
        None => sqlx::query_scalar::<_, String>("SELECT value FROM settings WHERE key=?")
            .bind(PRUNED_ANCHOR_KEY)
            .fetch_optional(&mut *tx)
            .await?
            .unwrap_or_else(|| AUDIT_GENESIS_HASH.to_string()),
    };
    let ts = now();
    let entry_hash = compute_audit_hash(&prev_hash, ts, actor, action, Some(target), outcome);
    let result = sqlx::query(
        "INSERT INTO audit(timestamp,actor,action,target,outcome,prev_hash,entry_hash) VALUES(?,?,?,?,?,?,?)",
    )
    .bind(ts)
    .bind(actor)
    .bind(action)
    .bind(target)
    .bind(outcome)
    .bind(&prev_hash)
    .bind(&entry_hash)
    .execute(&mut *tx)
    .await?;
    let id = result.last_insert_rowid();
    tx.commit().await?;

    let event = AuditEvent {
        id,
        timestamp: ts,
        actor: actor.map(str::to_string),
        action: action.to_string(),
        target: Some(target.to_string()),
        outcome: outcome.to_string(),
        prev_hash,
        entry_hash,
    };
    if let Some(s) = sink {
        s.emit(&event);
    }
    drop(_guard);
    Ok(event)
}

/// Prune only the oldest contiguous prefix of audit rows older than `cutoff`,
/// preserving the hash anchor of the last pruned chained entry in `settings` so
/// retained audit entries remain continuously verifiable.
pub async fn prune_audit(pool: &SqlitePool, cutoff: i64) -> Result<usize, sqlx::Error> {
    let _guard = AUDIT_LOCK.lock().await;
    let mut tx = pool.begin_with("BEGIN IMMEDIATE").await?;
    let rows = sqlx::query("SELECT id, timestamp, entry_hash FROM audit ORDER BY id ASC")
        .fetch_all(&mut *tx)
        .await?;
    let mut max_prune_id: Option<i64> = None;
    let mut last_pruned_hash: Option<String> = None;
    let mut count = 0usize;
    for row in rows {
        let ts: i64 = row.get("timestamp");
        if ts >= cutoff {
            break;
        }
        max_prune_id = Some(row.get("id"));
        if let Some(h) = row.get::<Option<String>, _>("entry_hash") {
            last_pruned_hash = Some(h);
        }
        count += 1;
    }
    if let Some(max_id) = max_prune_id {
        sqlx::query("DELETE FROM audit WHERE id <= ?")
            .bind(max_id)
            .execute(&mut *tx)
            .await?;
        if let Some(anchor) = last_pruned_hash {
            sqlx::query("INSERT INTO settings(key,value) VALUES(?,?) ON CONFLICT(key) DO UPDATE SET value=excluded.value")
                .bind(PRUNED_ANCHOR_KEY)
                .bind(&anchor)
                .execute(&mut *tx)
                .await?;
        }
    }
    tx.commit().await?;
    Ok(count)
}

/// Walk the entire retained audit table in insertion order (`id ASC`), verifying
/// every chained row's `prev_hash` link and recomputed SHA-256 `entry_hash`.
pub async fn verify_audit_chain(pool: &SqlitePool) -> Result<AuditVerification, sqlx::Error> {
    let mut tx = pool.begin().await?;
    let pruned_anchor: Option<String> =
        sqlx::query_scalar("SELECT value FROM settings WHERE key=?")
            .bind(PRUNED_ANCHOR_KEY)
            .fetch_optional(&mut *tx)
            .await?;
    let rows = sqlx::query(
        "SELECT id,timestamp,actor,action,target,outcome,prev_hash,entry_hash FROM audit ORDER BY id ASC",
    )
    .fetch_all(&mut *tx)
    .await?;
    tx.commit().await?;

    let total_entries = rows.len();
    let mut chained_entries = 0usize;
    let mut legacy_entries = 0usize;
    let mut started_chain = pruned_anchor.is_some();
    let mut expected_prev = pruned_anchor
        .clone()
        .unwrap_or_else(|| AUDIT_GENESIS_HASH.to_string());
    let mut head_hash: Option<String> = None;

    for row in rows {
        let id: i64 = row.get("id");
        let ts: i64 = row.get("timestamp");
        let actor: Option<String> = row.get("actor");
        let action: String = row.get("action");
        let target: Option<String> = row.get("target");
        let outcome: String = row.get("outcome");
        let prev_hash: Option<String> = row.get("prev_hash");
        let entry_hash: Option<String> = row.get("entry_hash");

        match (prev_hash, entry_hash) {
            (None, None) => {
                if started_chain {
                    return Ok(AuditVerification {
                        valid: false,
                        total_entries,
                        chained_entries,
                        legacy_entries,
                        head_hash,
                        pruned_anchor,
                        broken_at_id: Some(id),
                        reason: Some("Unchained audit row appears after hash chain began".into()),
                    });
                }
                legacy_entries += 1;
            }
            (Some(prev), Some(hash)) => {
                started_chain = true;
                if prev != expected_prev {
                    return Ok(AuditVerification {
                        valid: false,
                        total_entries,
                        chained_entries,
                        legacy_entries,
                        head_hash,
                        pruned_anchor,
                        broken_at_id: Some(id),
                        reason: Some(
                            "Hash chain discontinuity: an earlier entry was deleted, reordered, or altered"
                                .into(),
                        ),
                    });
                }
                let recomputed = compute_audit_hash(
                    &prev,
                    ts,
                    actor.as_deref(),
                    &action,
                    target.as_deref(),
                    &outcome,
                );
                if hash != recomputed {
                    return Ok(AuditVerification {
                        valid: false,
                        total_entries,
                        chained_entries,
                        legacy_entries,
                        head_hash,
                        pruned_anchor,
                        broken_at_id: Some(id),
                        reason: Some(
                            "Entry digest mismatch: audit record contents were modified".into(),
                        ),
                    });
                }
                expected_prev = hash.clone();
                head_hash = Some(hash);
                chained_entries += 1;
            }
            _ => {
                return Ok(AuditVerification {
                    valid: false,
                    total_entries,
                    chained_entries,
                    legacy_entries,
                    head_hash,
                    pruned_anchor,
                    broken_at_id: Some(id),
                    reason: Some("Audit row has partial or corrupted hash metadata".into()),
                });
            }
        }
    }

    Ok(AuditVerification {
        valid: true,
        total_entries,
        chained_entries,
        legacy_entries,
        head_hash,
        pruned_anchor,
        broken_at_id: None,
        reason: None,
    })
}

// Embedded through a tiny build script so SQLite-only builds do not need SQLx's
// procedural macro dependency tree (including unused database drivers).
include!(concat!(env!("OUT_DIR"), "/migrations.rs"));
#[derive(Debug)]
struct EmbeddedMigrations;

/// Highest embedded SQLx migration version supported by this binary.
pub fn max_migration_version() -> i64 {
    embedded_migrations()
        .iter()
        .map(|m| m.version)
        .max()
        .unwrap_or(0)
}
type MigrationFuture<'s> = std::pin::Pin<
    Box<
        dyn std::future::Future<
                Output = Result<Vec<sqlx::migrate::Migration>, sqlx::error::BoxDynError>,
            > + Send
            + 's,
    >,
>;
impl<'s> sqlx::migrate::MigrationSource<'s> for EmbeddedMigrations {
    fn resolve(self) -> MigrationFuture<'s> {
        Box::pin(async { Ok(embedded_migrations()) })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn audit_chain_verifies_detects_tampering_and_survives_prefix_pruning() {
        let dir = tempfile::tempdir().unwrap();
        let pool = open(&dir.path().join("test.db")).await.unwrap();
        let sink_path = dir.path().join("audit.jsonl");
        let sink = AuditSink::new(Some(sink_path.clone()), false);

        // Simulate one pre-0.11 legacy unchained row before chained entries begin.
        sqlx::query("INSERT INTO audit(timestamp,actor,action,target,outcome) VALUES(100,'old','auth.login','','success')")
            .execute(&pool)
            .await
            .unwrap();

        let e1 = audit_with_sink(
            &pool,
            Some(&sink),
            Some("alice"),
            "auth.login",
            "",
            "success",
        )
        .await
        .unwrap();
        let e2 = audit_with_sink(
            &pool,
            Some(&sink),
            Some("alice"),
            "settings.update",
            "monitoring",
            "success",
        )
        .await
        .unwrap();
        let e3 = audit_with_sink(
            &pool,
            Some(&sink),
            Some("bob"),
            "auth.logout",
            "",
            "success",
        )
        .await
        .unwrap();

        assert_eq!(e1.prev_hash, AUDIT_GENESIS_HASH);
        assert_eq!(e2.prev_hash, e1.entry_hash);
        assert_eq!(e3.prev_hash, e2.entry_hash);

        let v = verify_audit_chain(&pool).await.unwrap();
        assert!(v.valid);
        assert_eq!(v.legacy_entries, 1);
        assert_eq!(v.chained_entries, 3);
        assert_eq!(v.head_hash.as_deref(), Some(e3.entry_hash.as_str()));

        // External JSONL file received all 3 chained entries.
        let jsonl = std::fs::read_to_string(&sink_path).unwrap();
        let lines: Vec<&str> = jsonl.lines().collect();
        assert_eq!(lines.len(), 3);
        assert!(lines[2].contains(&e3.entry_hash));

        // Prefix pruning removes old rows and preserves anchor so remaining rows stay valid.
        sqlx::query("UPDATE audit SET timestamp = 200 WHERE id = ?")
            .bind(e1.id)
            .execute(&pool)
            .await
            .unwrap();
        let pruned = prune_audit(&pool, 500).await.unwrap();
        assert_eq!(pruned, 2); // legacy row + e1
        let after_prune = verify_audit_chain(&pool).await.unwrap();
        assert!(after_prune.valid);
        assert_eq!(after_prune.chained_entries, 2);
        assert_eq!(
            after_prune.pruned_anchor.as_deref(),
            Some(e1.entry_hash.as_str())
        );

        // Tampering with e2's outcome is immediately detected.
        sqlx::query("UPDATE audit SET outcome = 'tampered' WHERE id = ?")
            .bind(e2.id)
            .execute(&pool)
            .await
            .unwrap();
        let tampered = verify_audit_chain(&pool).await.unwrap();
        assert!(!tampered.valid);
        assert_eq!(tampered.broken_at_id, Some(e2.id));
    }

    #[tokio::test]
    async fn audit_chain_detects_deleted_middle_row() {
        let dir = tempfile::tempdir().unwrap();
        let pool = open(&dir.path().join("test.db")).await.unwrap();
        audit(&pool, Some("alice"), "a1", "t1", "success")
            .await
            .unwrap();
        let mid = audit_with_sink(&pool, None, Some("alice"), "a2", "t2", "success")
            .await
            .unwrap();
        let last = audit_with_sink(&pool, None, Some("alice"), "a3", "t3", "success")
            .await
            .unwrap();

        sqlx::query("DELETE FROM audit WHERE id = ?")
            .bind(mid.id)
            .execute(&pool)
            .await
            .unwrap();
        let res = verify_audit_chain(&pool).await.unwrap();
        assert!(!res.valid);
        assert_eq!(res.broken_at_id, Some(last.id));
    }

    #[test]
    fn syslog_formatter_sanitizes_control_characters() {
        let ev = AuditEvent {
            id: 7,
            timestamp: 1700000000,
            actor: Some("alice\nfake".into()),
            action: "auth.login".into(),
            target: Some("t\r1".into()),
            outcome: "success".into(),
            prev_hash: AUDIT_GENESIS_HASH.into(),
            entry_hash: "abcd".into(),
        };
        let msg = format_syslog_message("srv01", &ev);
        assert!(msg.starts_with("<86>linuxpilot-audit: host=srv01 id=7 "));
        assert!(!msg.contains('\n') && !msg.contains('\r'));
    }

    #[tokio::test]
    async fn concurrent_metrics_and_audit_writes_never_hit_busy_snapshot() {
        let dir = tempfile::tempdir().unwrap();
        let pool = open(&dir.path().join("concurrent.db")).await.unwrap();

        let p_metrics = pool.clone();
        let metrics_writer = tokio::spawn(async move {
            for i in 0..40i64 {
                sqlx::query("INSERT OR REPLACE INTO metrics(timestamp,payload) VALUES(?,?)")
                    .bind(1_700_000_000 + i)
                    .bind(r#"{"cpu":1.0}"#)
                    .execute(&p_metrics)
                    .await
                    .unwrap();
                tokio::task::yield_now().await;
            }
        });

        let p_audit = pool.clone();
        let audit_writer = tokio::spawn(async move {
            for i in 0..40usize {
                audit(
                    &p_audit,
                    Some("alice"),
                    "files.delete",
                    &format!("f{i}"),
                    "success",
                )
                .await
                .unwrap();
                tokio::task::yield_now().await;
            }
        });

        metrics_writer.await.unwrap();
        audit_writer.await.unwrap();

        let v = verify_audit_chain(&pool).await.unwrap();
        assert!(v.valid, "chain must stay intact: {v:?}");
        assert_eq!(v.chained_entries, 40);
    }

    #[tokio::test]
    async fn startup_compacts_verbose_metrics_and_enables_incremental_vacuum() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("compact.db");
        let pool = open(&path).await.unwrap();

        let verbose = serde_json::to_string(&crate::modules::monitoring::Metrics {
            timestamp: 1,
            hostname: "host-a".repeat(20),
            os: "Ubuntu 24.04 LTS".repeat(10),
            cpu_model: "CPU Model".repeat(20),
            cpu_percent: 25.0,
            memory_used: 1024,
            memory_total: 4096,
            cores: vec![12.0; 16],
            ..Default::default()
        })
        .unwrap();
        assert!(verbose.len() > 512);

        let mut tx = pool.begin_with("BEGIN IMMEDIATE").await.unwrap();
        for ts in 1..=2100i64 {
            sqlx::query("INSERT INTO metrics(timestamp,payload) VALUES(?,?)")
                .bind(ts)
                .bind(&verbose)
                .execute(&mut *tx)
                .await
                .unwrap();
        }
        tx.commit().await.unwrap();
        pool.close().await;

        let reopened = open(&path).await.unwrap();
        let count: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM metrics")
            .fetch_one(&reopened)
            .await
            .unwrap();
        assert_eq!(count, crate::modules::monitoring::MAX_STORED_METRICS as i64);

        let max_len: i64 = sqlx::query_scalar("SELECT MAX(LENGTH(payload)) FROM metrics")
            .fetch_one(&reopened)
            .await
            .unwrap();
        assert!(max_len < 400, "expected compacted payload, got {max_len}");

        let auto_vacuum: i64 = sqlx::query_scalar("PRAGMA auto_vacuum")
            .fetch_one(&reopened)
            .await
            .unwrap();
        assert_eq!(auto_vacuum, 2, "auto_vacuum should be INCREMENTAL (2)");
    }
}
