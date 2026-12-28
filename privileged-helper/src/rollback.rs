//! Timed dead-man's-switch rollback for connectivity-sensitive changes
//! (firewall rules and OpenSSH server configuration).
//!
//! Before applying a change, the helper snapshots the previous configuration
//! to `/run/linuxpilot-rollback/<domain>.json` (root-only, mode 0600) and
//! schedules a transient systemd timer (`linuxpilot-rollback-<domain>.timer`)
//! via `systemd-run`. If the administrator confirms the change before the
//! deadline, the snapshot is deleted and the timer is stopped. If the
//! administrator loses connectivity or lets the timer expire, systemd invokes
//! `linuxpilot-helper --rollback <domain> <id>` in a fresh root unit outside
//! the helper sandbox to restore the exact pre-change state.
use linuxpilot_shared::{
    DEFAULT_ROLLBACK_SECONDS, MAX_ROLLBACK_SECONDS, MIN_ROLLBACK_SECONDS, PendingRollback,
    PersistentNetworkBackend, RollbackDomain, valid_rollback_id,
};
use serde::{Deserialize, Serialize};
use std::{
    io::Write,
    os::{
        fd::AsRawFd,
        unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt},
    },
    path::{Path, PathBuf},
    process::Stdio,
    time::{Duration, SystemTime, UNIX_EPOCH},
};
use tokio::process::Command;

pub const ROLLBACK_DIR: &str = "/run/linuxpilot-rollback";
const SYSTEMD_RUN: &str = "/usr/bin/systemd-run";
const SYSTEMCTL: &str = "/usr/bin/systemctl";

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct SavedFile {
    pub path: String,
    pub content: Option<String>,
    pub mode: u32,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum RollbackPayload {
    Firewall {
        was_active: bool,
        files: Vec<SavedFile>,
    },
    Ssh {
        previous_dropin: Option<String>,
        service_unit: Option<String>,
        service_active: bool,
    },
    Network {
        interface: String,
        was_up: bool,
        mtu: u32,
        addresses: Vec<String>,
        routes: Vec<crate::network::SavedRoute>,
    },
    NetworkProfile {
        backend: PersistentNetworkBackend,
        interface: String,
        path: String,
        previous_content: Option<String>,
        mode: u32,
    },
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct RollbackSnapshot {
    pub pending: PendingRollback,
    pub payload: RollbackPayload,
}

pub fn now_unix() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}

pub fn new_id() -> anyhow::Result<String> {
    let token = crate::sessions::random_token()?;
    Ok(token[..16].to_string())
}

pub fn clamp_timeout(seconds: Option<u32>) -> anyhow::Result<u32> {
    let value = seconds.unwrap_or(DEFAULT_ROLLBACK_SECONDS);
    anyhow::ensure!(
        (MIN_ROLLBACK_SECONDS..=MAX_ROLLBACK_SECONDS).contains(&value),
        "Rollback timeout must be between {MIN_ROLLBACK_SECONDS} and {MAX_ROLLBACK_SECONDS} seconds"
    );
    Ok(value)
}

fn snapshot_path(dir: &Path, domain: RollbackDomain) -> PathBuf {
    dir.join(format!("{}.json", domain.as_str()))
}

fn ensure_dir(dir: &Path) -> anyhow::Result<()> {
    if std::fs::symlink_metadata(dir).is_err() {
        std::fs::create_dir_all(dir)?;
        std::fs::set_permissions(dir, std::fs::Permissions::from_mode(0o700))?;
    }
    let meta = std::fs::symlink_metadata(dir)?;
    anyhow::ensure!(meta.is_dir(), "Rollback state path must be a directory");
    if unsafe { libc::geteuid() } == 0 {
        anyhow::ensure!(
            meta.uid() == 0 && meta.permissions().mode() & 0o077 == 0,
            "Rollback state directory must be root-owned mode 0700"
        );
    }
    Ok(())
}

/// Atomically write `content` to `path` with `mode`, never following a symlink
/// at the destination.
pub fn write_atomic(path: &Path, content: &str, mode: u32) -> anyhow::Result<()> {
    let parent = path
        .parent()
        .ok_or_else(|| anyhow::anyhow!("Target path has no parent directory"))?;
    let name = path
        .file_name()
        .and_then(|n| n.to_str())
        .ok_or_else(|| anyhow::anyhow!("Invalid target file name"))?;
    let suffix = new_id().unwrap_or_else(|_| format!("{:016x}", std::process::id()));
    let tmp = parent.join(format!(".{name}.linuxpilot.{suffix}.tmp"));
    let mut file = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .custom_flags(libc::O_NOFOLLOW)
        .mode(mode)
        .open(&tmp)?;
    if let Err(err) = (|| -> anyhow::Result<()> {
        file.write_all(content.as_bytes())?;
        if unsafe { libc::geteuid() } == 0 && unsafe { libc::fchown(file.as_raw_fd(), 0, 0) } != 0 {
            return Err(std::io::Error::last_os_error().into());
        }
        file.set_permissions(std::fs::Permissions::from_mode(mode))?;
        file.sync_all()?;
        std::fs::rename(&tmp, path)?;
        if let Ok(dir) = std::fs::File::open(parent) {
            let _ = dir.sync_all();
        }
        Ok(())
    })() {
        let _ = std::fs::remove_file(&tmp);
        return Err(err);
    }
    Ok(())
}

/// Restore a saved file snapshot (atomic write when `content` is `Some`,
/// remove when `None`).
pub fn restore_saved_file(file: &SavedFile) -> anyhow::Result<()> {
    let path = Path::new(&file.path);
    match &file.content {
        Some(text) => write_atomic(path, text, file.mode & 0o777),
        None => match std::fs::remove_file(path) {
            Ok(()) => Ok(()),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
            Err(e) => Err(e.into()),
        },
    }
}

pub fn save_snapshot(dir: &Path, snapshot: &RollbackSnapshot) -> anyhow::Result<()> {
    ensure_dir(dir)?;
    let path = snapshot_path(dir, snapshot.pending.domain);
    let json = serde_json::to_string_pretty(snapshot)?;
    write_atomic(&path, &json, 0o600)
}

pub fn load_snapshot(
    dir: &Path,
    domain: RollbackDomain,
) -> anyhow::Result<Option<RollbackSnapshot>> {
    let path = snapshot_path(dir, domain);
    let text = match std::fs::read_to_string(&path) {
        Ok(v) => v,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(e.into()),
    };
    let snap: RollbackSnapshot = serde_json::from_str(&text)?;
    Ok(Some(snap))
}

pub fn remove_snapshot(dir: &Path, domain: RollbackDomain) -> anyhow::Result<()> {
    let path = snapshot_path(dir, domain);
    match std::fs::remove_file(path) {
        Ok(()) => Ok(()),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(e) => Err(e.into()),
    }
}

/// Return any pending rollback for `domain`.
pub fn pending(domain: RollbackDomain) -> Option<PendingRollback> {
    load_snapshot(Path::new(ROLLBACK_DIR), domain)
        .ok()
        .flatten()
        .map(|s| s.pending)
}

/// Build the `systemd-run` argument list for scheduling the dead-man's-switch.
pub fn timer_args(
    domain: RollbackDomain,
    id: &str,
    timeout_seconds: u32,
    exe: &Path,
) -> Vec<String> {
    vec![
        format!("--unit={}", domain.unit_base()),
        format!("--on-active={timeout_seconds}s"),
        "--timer-property=AccuracySec=1s".into(),
        format!(
            "--description=LinuxPilot automatic rollback ({})",
            domain.as_str()
        ),
        "--property=StandardInput=null".into(),
        "--property=StandardOutput=journal".into(),
        "--property=StandardError=journal".into(),
        "--quiet".into(),
        "--".into(),
        exe.to_string_lossy().into_owned(),
        "--rollback".into(),
        domain.as_str().into(),
        id.into(),
    ]
}

async fn run_systemctl(args: &[&str]) {
    let _ = tokio::time::timeout(
        Duration::from_secs(10),
        Command::new(SYSTEMCTL)
            .args(args)
            .env_clear()
            .env("PATH", "/usr/sbin:/usr/bin:/sbin:/bin")
            .env("LC_ALL", "C")
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .kill_on_drop(true)
            .status(),
    )
    .await;
}

struct DomainLock(#[allow(dead_code)] std::fs::File);

fn acquire_domain_lock(dir: &Path, domain: RollbackDomain) -> anyhow::Result<DomainLock> {
    ensure_dir(dir)?;
    let lock_path = dir.join(format!("{}.lock", domain.as_str()));
    let file = std::fs::OpenOptions::new()
        .create(true)
        .read(true)
        .write(true)
        .custom_flags(libc::O_NOFOLLOW)
        .mode(0o600)
        .open(&lock_path)?;
    // SAFETY: `file` holds an open valid file descriptor owned by `DomainLock`.
    if unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_EX) } != 0 {
        return Err(std::io::Error::last_os_error().into());
    }
    Ok(DomainLock(file))
}

pub async fn cancel_timer(domain: RollbackDomain) {
    run_systemctl(&["stop", domain.timer_unit(), domain.service_unit()]).await;
    run_systemctl(&["reset-failed", domain.timer_unit(), domain.service_unit()]).await;
}

pub async fn schedule_timer(
    domain: RollbackDomain,
    id: &str,
    timeout_seconds: u32,
) -> anyhow::Result<()> {
    cancel_timer(domain).await;
    let exe = std::env::current_exe()?;
    let args = timer_args(domain, id, timeout_seconds, &exe);
    let output = tokio::time::timeout(
        Duration::from_secs(15),
        Command::new(SYSTEMD_RUN)
            .args(&args)
            .env_clear()
            .env("PATH", "/usr/sbin:/usr/bin:/sbin:/bin")
            .env("LC_ALL", "C")
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .kill_on_drop(true)
            .output(),
    )
    .await??;
    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr);
        anyhow::bail!(
            "Could not schedule automatic rollback timer: {}",
            stderr.trim()
        );
    }
    Ok(())
}

/// Begin a rollback-guarded window after a change has already been applied.
/// Saves the snapshot and schedules the transient systemd timer.
pub async fn arm(
    domain: RollbackDomain,
    summary: String,
    timeout_seconds: u32,
    payload: RollbackPayload,
) -> anyhow::Result<PendingRollback> {
    let id = new_id()?;
    let created_at = now_unix();
    let pending = PendingRollback {
        id: id.clone(),
        domain,
        summary,
        created_at,
        deadline: created_at + i64::from(timeout_seconds),
        timeout_seconds,
    };
    let snapshot = RollbackSnapshot {
        pending: pending.clone(),
        payload,
    };
    let dir = Path::new(ROLLBACK_DIR);
    save_snapshot(dir, &snapshot)?;
    if let Err(err) = schedule_timer(domain, &id, timeout_seconds).await {
        let _ = remove_snapshot(dir, domain);
        return Err(err);
    }
    Ok(pending)
}

/// Confirm a pending rollback: remove snapshot first (race-free) and cancel timer.
pub async fn confirm(domain: RollbackDomain, id: &str) -> anyhow::Result<()> {
    anyhow::ensure!(valid_rollback_id(id), "Invalid rollback identifier");
    let dir = Path::new(ROLLBACK_DIR);
    let _lock =
        tokio::task::spawn_blocking(move || acquire_domain_lock(Path::new(ROLLBACK_DIR), domain))
            .await??;
    let snap = load_snapshot(dir, domain)?
        .ok_or_else(|| anyhow::anyhow!("No pending {} rollback to confirm", domain.as_str()))?;
    anyhow::ensure!(
        snap.pending.id == id,
        "Pending rollback identifier does not match"
    );
    remove_snapshot(dir, domain)?;
    drop(_lock);
    cancel_timer(domain).await;
    Ok(())
}

/// Immediately revert a pending rollback before its timer expires.
pub async fn revert(domain: RollbackDomain, id: &str) -> anyhow::Result<()> {
    anyhow::ensure!(valid_rollback_id(id), "Invalid rollback identifier");
    let dir = Path::new(ROLLBACK_DIR);
    let _lock =
        tokio::task::spawn_blocking(move || acquire_domain_lock(Path::new(ROLLBACK_DIR), domain))
            .await??;
    let snap = load_snapshot(dir, domain)?
        .ok_or_else(|| anyhow::anyhow!("No pending {} rollback to revert", domain.as_str()))?;
    anyhow::ensure!(
        snap.pending.id == id,
        "Pending rollback identifier does not match"
    );
    cancel_timer(domain).await;
    execute_restore(&snap.payload).await?;
    remove_snapshot(dir, domain)?;
    Ok(())
}

pub async fn execute_restore(payload: &RollbackPayload) -> anyhow::Result<()> {
    match payload {
        RollbackPayload::Firewall { was_active, files } => {
            crate::firewall::restore(*was_active, files).await
        }
        RollbackPayload::Ssh {
            previous_dropin,
            service_unit,
            service_active,
        } => {
            crate::ssh::restore(
                previous_dropin.as_deref(),
                service_unit.as_deref(),
                *service_active,
            )
            .await
        }
        RollbackPayload::Network {
            interface,
            was_up,
            mtu,
            addresses,
            routes,
        } => crate::network::restore(interface, *was_up, *mtu, addresses, routes).await,
        RollbackPayload::NetworkProfile {
            backend,
            interface,
            path,
            previous_content,
            mode,
        } => {
            crate::network_profiles::restore(
                *backend,
                interface,
                path,
                previous_content.as_deref(),
                *mode,
            )
            .await
        }
    }
}

/// Entrypoint for `linuxpilot-helper --rollback <domain> <id>`, invoked by
/// systemd when the dead-man's-switch timer fires without confirmation.
pub async fn worker(args: &[String]) -> Option<anyhow::Result<()>> {
    if args.get(1).map(String::as_str) != Some("--rollback") {
        return None;
    }
    Some(run_worker(args).await)
}

async fn run_worker(args: &[String]) -> anyhow::Result<()> {
    anyhow::ensure!(
        unsafe { libc::geteuid() } == 0,
        "Rollback worker requires root"
    );
    let domain_str = args
        .get(2)
        .ok_or_else(|| anyhow::anyhow!("Missing rollback domain"))?;
    let id = args
        .get(3)
        .ok_or_else(|| anyhow::anyhow!("Missing rollback id"))?;
    let domain = RollbackDomain::from_str_name(domain_str)
        .ok_or_else(|| anyhow::anyhow!("Unknown rollback domain"))?;
    anyhow::ensure!(valid_rollback_id(id), "Invalid rollback id");
    let dir = Path::new(ROLLBACK_DIR);
    let _lock =
        tokio::task::spawn_blocking(move || acquire_domain_lock(Path::new(ROLLBACK_DIR), domain))
            .await??;
    let Some(snap) = load_snapshot(dir, domain)? else {
        // Already confirmed or reverted before the timer fired.
        return Ok(());
    };
    if snap.pending.id != *id {
        // Superseded by a newer change; do not touch it.
        return Ok(());
    }
    tracing_subscriber::fmt()
        .with_env_filter("linuxpilot_helper=info")
        .init();
    tracing::warn!(
        domain = domain.as_str(),
        rollback_id = id,
        summary = %snap.pending.summary,
        "Unconfirmed change timed out; executing automatic rollback"
    );
    let restore_res = execute_restore(&snap.payload).await;
    // Always remove the expired snapshot after the one-shot dead-man's-switch
    // runs so a failed restore does not leave the domain permanently wedged.
    if let Err(rm_err) = remove_snapshot(dir, domain) {
        tracing::error!(
            domain = domain.as_str(),
            rollback_id = id,
            error = %rm_err,
            "Failed removing rollback snapshot after automatic rollback attempt"
        );
    }
    if let Err(err) = restore_res {
        tracing::error!(
            domain = domain.as_str(),
            rollback_id = id,
            error = %err,
            "Automatic rollback failed; cleared expired rollback snapshot"
        );
        return Err(err);
    }
    tracing::info!(
        domain = domain.as_str(),
        rollback_id = id,
        "Automatic rollback completed"
    );
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn snapshot_lifecycle_and_atomic_restore_work_in_tempdir() {
        let dir = tempfile::tempdir().unwrap();
        let state_dir = dir.path().join("rollback");
        let target = dir.path().join("00-linuxpilot.conf");
        std::fs::write(&target, "PermitRootLogin no\n").unwrap();

        let snap = RollbackSnapshot {
            pending: PendingRollback {
                id: "0123456789abcdef".into(),
                domain: RollbackDomain::Ssh,
                summary: "Update SSH settings".into(),
                created_at: 1000,
                deadline: 1060,
                timeout_seconds: 60,
            },
            payload: RollbackPayload::Ssh {
                previous_dropin: Some("PermitRootLogin prohibit-password\n".into()),
                service_unit: Some("ssh.service".into()),
                service_active: true,
            },
        };
        save_snapshot(&state_dir, &snap).unwrap();
        let loaded = load_snapshot(&state_dir, RollbackDomain::Ssh)
            .unwrap()
            .unwrap();
        assert_eq!(loaded, snap);

        restore_saved_file(&SavedFile {
            path: target.to_string_lossy().into_owned(),
            content: Some("PermitRootLogin prohibit-password\n".into()),
            mode: 0o644,
        })
        .unwrap();
        assert_eq!(
            std::fs::read_to_string(&target).unwrap(),
            "PermitRootLogin prohibit-password\n"
        );

        restore_saved_file(&SavedFile {
            path: target.to_string_lossy().into_owned(),
            content: None,
            mode: 0o644,
        })
        .unwrap();
        assert!(!target.exists());

        remove_snapshot(&state_dir, RollbackDomain::Ssh).unwrap();
        assert!(
            load_snapshot(&state_dir, RollbackDomain::Ssh)
                .unwrap()
                .is_none()
        );
    }

    #[test]
    fn timer_args_are_strict_and_fixed() {
        let args = timer_args(
            RollbackDomain::Firewall,
            "0123456789abcdef",
            90,
            Path::new("/usr/libexec/linuxpilot/linuxpilot-helper"),
        );
        assert!(args.contains(&"--unit=linuxpilot-rollback-firewall".to_string()));
        assert!(args.contains(&"--on-active=90s".to_string()));
        assert_eq!(
            &args[args.len() - 4..],
            &[
                "/usr/libexec/linuxpilot/linuxpilot-helper",
                "--rollback",
                "firewall",
                "0123456789abcdef"
            ]
        );

        let profile_args = timer_args(
            RollbackDomain::NetworkProfile,
            "fedcba9876543210",
            120,
            Path::new("/usr/libexec/linuxpilot/linuxpilot-helper"),
        );
        assert!(profile_args.contains(&"--unit=linuxpilot-rollback-network-profile".to_string()));
        assert!(profile_args.contains(&"--on-active=120s".to_string()));
        assert_eq!(
            &profile_args[profile_args.len() - 4..],
            &[
                "/usr/libexec/linuxpilot/linuxpilot-helper",
                "--rollback",
                "network_profile",
                "fedcba9876543210"
            ]
        );
    }

    #[test]
    fn network_profile_snapshot_roundtrips_with_previous_and_none() {
        let dir = tempfile::tempdir().unwrap();
        let state_dir = dir.path().join("rollback");

        let snap_some = RollbackSnapshot {
            pending: PendingRollback {
                id: "0123456789abcdef".into(),
                domain: RollbackDomain::NetworkProfile,
                summary: "Update persistent netplan profile for eth0".into(),
                created_at: 2000,
                deadline: 2060,
                timeout_seconds: 60,
            },
            payload: RollbackPayload::NetworkProfile {
                backend: PersistentNetworkBackend::Netplan,
                interface: "eth0".into(),
                path: "/etc/netplan/99-linuxpilot-eth0.yaml".into(),
                previous_content: Some("network:\n  version: 2\n".into()),
                mode: 0o600,
            },
        };
        save_snapshot(&state_dir, &snap_some).unwrap();
        let loaded = load_snapshot(&state_dir, RollbackDomain::NetworkProfile)
            .unwrap()
            .unwrap();
        assert_eq!(loaded, snap_some);

        let snap_none = RollbackSnapshot {
            pending: PendingRollback {
                id: "abcdef0123456789".into(),
                domain: RollbackDomain::NetworkProfile,
                summary: "Create persistent systemd_networkd profile for ens3".into(),
                created_at: 3000,
                deadline: 3090,
                timeout_seconds: 90,
            },
            payload: RollbackPayload::NetworkProfile {
                backend: PersistentNetworkBackend::SystemdNetworkd,
                interface: "ens3".into(),
                path: "/etc/systemd/network/00-linuxpilot-ens3.network".into(),
                previous_content: None,
                mode: 0o644,
            },
        };
        save_snapshot(&state_dir, &snap_none).unwrap();
        let loaded_none = load_snapshot(&state_dir, RollbackDomain::NetworkProfile)
            .unwrap()
            .unwrap();
        assert_eq!(loaded_none, snap_none);

        remove_snapshot(&state_dir, RollbackDomain::NetworkProfile).unwrap();
        assert!(
            load_snapshot(&state_dir, RollbackDomain::NetworkProfile)
                .unwrap()
                .is_none()
        );
    }
}
