//! Persistent network profile authoring (`netplan`, `systemd-networkd`, `ifupdown`, `NetworkManager`).
//!
//! Manages only LinuxPilot-owned drop-in files (`99-linuxpilot-<iface>.*`)
//! using `O_NOFOLLOW` atomic writes, validates/applies live changes through
//! transient `systemd-run --wait --pipe --quiet` units, and arms a timed
//! dead-man's-switch rollback (`RollbackDomain::NetworkProfile`).
use crate::{
    authorization::Policy,
    network,
    rollback::{self, RollbackPayload},
};
use cap_std::fs::{Dir, OpenOptions, OpenOptionsExt, Permissions, PermissionsExt};
use linuxpilot_shared::{
    ManagedNetworkProfile, NetworkProfileSpec, PendingRollback, PersistentNetworkBackend,
    RollbackDomain, expected_dropin_path, network_profile_path, nm_connection_uuid,
    parse_managed_network_profile, render_network_profile, valid_network_interface,
};
use serde_json::{Value, json};
use std::{
    io::{Read, Write},
    os::{fd::AsRawFd, unix::fs::PermissionsExt as _},
    path::{Path, PathBuf},
    process::Stdio,
    time::Duration,
};
use tokio::{io::AsyncReadExt, process::Command};

const SYSTEMD_RUN: &str = "/usr/bin/systemd-run";
const MAX_PROFILE_BYTES: usize = 64 * 1024;
const MAX_COMMAND_OUTPUT: usize = 1024 * 1024;
const DROPIN_PREFIX: &str = "99-linuxpilot-";
const NETWORKD_DROPIN_PREFIX: &str = "00-linuxpilot-";

#[derive(Debug, Clone)]
pub struct BackendRoots {
    pub netplan_dir: PathBuf,
    pub networkd_dir: PathBuf,
    pub ifupdown_dir: PathBuf,
    pub ifupdown_interfaces_file: PathBuf,
    pub nm_dir: PathBuf,
}

impl BackendRoots {
    pub fn system() -> Self {
        Self {
            netplan_dir: PathBuf::from("/etc/netplan"),
            networkd_dir: PathBuf::from("/etc/systemd/network"),
            ifupdown_dir: PathBuf::from("/etc/network/interfaces.d"),
            ifupdown_interfaces_file: PathBuf::from("/etc/network/interfaces"),
            nm_dir: PathBuf::from("/etc/NetworkManager/system-connections"),
        }
    }

    pub fn dir_for(&self, backend: PersistentNetworkBackend) -> Option<&Path> {
        match backend {
            PersistentNetworkBackend::Netplan => Some(&self.netplan_dir),
            PersistentNetworkBackend::SystemdNetworkd => Some(&self.networkd_dir),
            PersistentNetworkBackend::Ifupdown => Some(&self.ifupdown_dir),
            PersistentNetworkBackend::NetworkManager => Some(&self.nm_dir),
            PersistentNetworkBackend::Unknown => None,
        }
    }
}

pub fn default_mode_for_backend(backend: PersistentNetworkBackend) -> u32 {
    match backend {
        PersistentNetworkBackend::Netplan | PersistentNetworkBackend::NetworkManager => 0o600,
        PersistentNetworkBackend::SystemdNetworkd | PersistentNetworkBackend::Ifupdown => 0o644,
        PersistentNetworkBackend::Unknown => 0o600,
    }
}

fn unsupported_reason_for(backend: PersistentNetworkBackend) -> Option<&'static str> {
    match backend {
        PersistentNetworkBackend::Netplan
        | PersistentNetworkBackend::SystemdNetworkd
        | PersistentNetworkBackend::Ifupdown
        | PersistentNetworkBackend::NetworkManager => None,
        PersistentNetworkBackend::Unknown => Some(
            "No supported persistent network backend (netplan, systemd-networkd, ifupdown, or NetworkManager) was detected on this host.",
        ),
    }
}

fn match_managed_filename(backend: PersistentNetworkBackend, name: &str) -> Option<String> {
    let prefix = if backend == PersistentNetworkBackend::SystemdNetworkd {
        NETWORKD_DROPIN_PREFIX
    } else {
        DROPIN_PREFIX
    };
    let rest = name.strip_prefix(prefix)?;
    let iface = match backend {
        PersistentNetworkBackend::Netplan => rest.strip_suffix(".yaml")?,
        PersistentNetworkBackend::SystemdNetworkd => rest.strip_suffix(".network")?,
        PersistentNetworkBackend::Ifupdown => {
            if rest.contains('.') {
                return None;
            }
            rest
        }
        PersistentNetworkBackend::NetworkManager => rest.strip_suffix(".nmconnection")?,
        PersistentNetworkBackend::Unknown => return None,
    };
    if !valid_network_interface(iface) {
        return None;
    }
    Some(iface.to_string())
}

pub fn nm_file_targets_iface(content: &str, interface: &str) -> bool {
    let mut in_connection = false;
    for raw in content.lines() {
        let line = raw.split('#').next().unwrap_or("").trim();
        if line.is_empty() {
            continue;
        }
        if line.starts_with('[') && line.ends_with(']') {
            in_connection = line[1..line.len() - 1].trim() == "connection";
            continue;
        }
        if in_connection
            && let Some((k, v)) = line.split_once('=')
            && k.trim() == "interface-name"
            && v.trim() == interface
        {
            return true;
        }
    }
    false
}

pub fn interfaces_file_defines_iface(content: &str, interface: &str) -> bool {
    content.lines().any(|raw| {
        let line = raw.split('#').next().unwrap_or("").trim();
        let mut parts = line.split_whitespace();
        matches!((parts.next(), parts.next()), (Some("iface"), Some(name)) if name == interface)
    })
}

fn ensure_target_dir(dir_path: &Path) -> anyhow::Result<Dir> {
    match std::fs::symlink_metadata(dir_path) {
        Ok(meta) => {
            anyhow::ensure!(
                meta.is_dir() && !meta.is_symlink(),
                "Target network directory {} must be a real directory, not a symlink",
                dir_path.display()
            );
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            std::fs::create_dir_all(dir_path)?;
            std::fs::set_permissions(dir_path, std::fs::Permissions::from_mode(0o755))?;
        }
        Err(e) => return Err(e.into()),
    }
    Ok(Dir::open_ambient_dir(
        dir_path,
        cap_std::ambient_authority(),
    )?)
}

fn read_dropin_in_dir(dir_path: &Path, filename: &str) -> anyhow::Result<Option<(String, u32)>> {
    let dir = match Dir::open_ambient_dir(dir_path, cap_std::ambient_authority()) {
        Ok(d) => d,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(e.into()),
    };
    let meta = match dir.symlink_metadata(filename) {
        Ok(m) => m,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(e.into()),
    };
    anyhow::ensure!(
        meta.is_file() && !meta.is_symlink(),
        "Managed network profile {filename} must be a regular non-symlink file"
    );
    let f = dir.open_with(
        filename,
        OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK),
    )?;
    let mode = f.metadata()?.permissions().mode() & 0o777;
    let mut raw = Vec::new();
    f.take(MAX_PROFILE_BYTES as u64 + 1).read_to_end(&mut raw)?;
    anyhow::ensure!(
        raw.len() <= MAX_PROFILE_BYTES,
        "Managed network profile {filename} exceeds 64 KiB"
    );
    let content = String::from_utf8(raw)
        .map_err(|_| anyhow::anyhow!("Managed network profile {filename} is not valid UTF-8"))?;
    Ok(Some((content, mode)))
}

fn write_dropin_in_dir(
    dir_path: &Path,
    filename: &str,
    content: &str,
    mode: u32,
) -> anyhow::Result<()> {
    anyhow::ensure!(
        mode <= 0o777 && (mode & 0o002) == 0,
        "Refusing unsafe drop-in file permissions"
    );
    let dir = ensure_target_dir(dir_path)?;
    if let Ok(meta) = dir.symlink_metadata(filename) {
        anyhow::ensure!(
            meta.is_file() && !meta.is_symlink(),
            "Refusing to overwrite symlink or non-regular file {filename}"
        );
    }

    let suffix = crate::sessions::random_token()
        .map(|t| t[..16].to_string())
        .unwrap_or_else(|_| format!("{:016x}", std::process::id()));
    let temp = format!(".{filename}.linuxpilot.{suffix}.tmp");
    let mut tmp = dir.open_with(
        &temp,
        OpenOptions::new()
            .write(true)
            .create_new(true)
            .custom_flags(libc::O_NOFOLLOW)
            .mode(mode),
    )?;
    let res = (|| -> anyhow::Result<()> {
        tmp.write_all(content.as_bytes())?;
        tmp.set_permissions(Permissions::from_mode(mode))?;
        unsafe {
            if libc::geteuid() == 0 && libc::fchown(tmp.as_raw_fd(), 0, 0) != 0 {
                return Err(std::io::Error::last_os_error().into());
            }
        }
        tmp.sync_all()?;
        dir.rename(&temp, &dir, filename)?;
        dir.open_with(
            ".",
            OpenOptions::new()
                .read(true)
                .custom_flags(libc::O_DIRECTORY),
        )?
        .sync_all()?;
        Ok(())
    })();
    if let Err(err) = res {
        let _ = dir.remove_file(&temp);
        return Err(err);
    }
    Ok(())
}

fn remove_dropin_in_dir(dir_path: &Path, filename: &str) -> anyhow::Result<()> {
    let dir = match Dir::open_ambient_dir(dir_path, cap_std::ambient_authority()) {
        Ok(d) => d,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(()),
        Err(e) => return Err(e.into()),
    };
    match dir.symlink_metadata(filename) {
        Ok(meta) => {
            anyhow::ensure!(
                meta.is_file() && !meta.is_symlink(),
                "Refusing to remove symlink or non-regular file {filename}"
            );
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(()),
        Err(e) => return Err(e.into()),
    }
    match dir.remove_file(filename) {
        Ok(()) => Ok(()),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(e) => Err(e.into()),
    }
}

pub(crate) fn restore_file_in_dir(
    dir_path: &Path,
    filename: &str,
    previous_content: Option<&str>,
    mode: u32,
) -> anyhow::Result<()> {
    match previous_content {
        Some(text) => write_dropin_in_dir(dir_path, filename, text, mode),
        None => remove_dropin_in_dir(dir_path, filename),
    }
}

pub fn list_profiles_in_roots_with_pending(
    backend: PersistentNetworkBackend,
    roots: &BackendRoots,
    policy: &Policy,
    pending_rollback: Option<PendingRollback>,
) -> anyhow::Result<Value> {
    let unsupported_reason = unsupported_reason_for(backend);
    let writable_persistence = unsupported_reason.is_none();
    let managed_dir = roots
        .dir_for(backend)
        .map(|p| p.to_string_lossy().into_owned());
    let mut profiles: Vec<ManagedNetworkProfile> = Vec::new();

    if let Some(dir_path) = roots.dir_for(backend)
        && let Ok(entries) = std::fs::read_dir(dir_path)
    {
        for entry in entries.flatten() {
            let name = entry.file_name().to_string_lossy().into_owned();
            let Some(iface) = match_managed_filename(backend, &name) else {
                continue;
            };
            let Ok(Some((content, _mode))) = read_dropin_in_dir(dir_path, &name) else {
                continue;
            };
            let file_path = expected_dropin_path(backend, &iface)
                .unwrap_or_else(|| dir_path.join(&name).to_string_lossy().into_owned());
            let spec = parse_managed_network_profile(backend, &iface, &content);
            profiles.push(ManagedNetworkProfile {
                interface: iface,
                backend,
                file_path,
                content,
                spec,
            });
        }
        profiles.sort_by(|a, b| a.interface.cmp(&b.interface));
    }

    Ok(json!({
        "backend": backend,
        "writable_persistence": writable_persistence,
        "unsupported_reason": unsupported_reason,
        "managed_dir": managed_dir,
        "profiles": profiles,
        "management": policy.network_management,
        "helper_available": true,
        "pending_rollback": pending_rollback,
    }))
}

pub fn list_profiles_in_roots(
    backend: PersistentNetworkBackend,
    roots: &BackendRoots,
    policy: &Policy,
) -> anyhow::Result<Value> {
    list_profiles_in_roots_with_pending(
        backend,
        roots,
        policy,
        rollback::pending(RollbackDomain::NetworkProfile),
    )
}

pub async fn status(policy: &Policy) -> anyhow::Result<Value> {
    list_profiles_in_roots(
        network::detect_persistent_backend(),
        &BackendRoots::system(),
        policy,
    )
}

pub fn preview_profile(
    profile: &NetworkProfileSpec,
    delete: bool,
    backend: PersistentNetworkBackend,
    roots: &BackendRoots,
) -> anyhow::Result<Value> {
    profile.validate(delete).map_err(|e| anyhow::anyhow!(e))?;
    if let Some(reason) = unsupported_reason_for(backend) {
        anyhow::bail!("{reason}");
    }
    if backend == PersistentNetworkBackend::Ifupdown && profile.interface.contains('.') {
        anyhow::bail!(
            "ifupdown drop-ins under /etc/network/interfaces.d do not support '.' in interface names"
        );
    }

    let (_, filename) = network_profile_path(backend, &profile.interface)
        .ok_or_else(|| anyhow::anyhow!("Invalid network backend or interface name"))?;
    let file_path = expected_dropin_path(backend, &profile.interface)
        .ok_or_else(|| anyhow::anyhow!("Invalid network backend or interface name"))?;
    let dir_path = roots
        .dir_for(backend)
        .ok_or_else(|| anyhow::anyhow!("Unsupported persistent network backend"))?;

    let mut warnings = Vec::new();
    if backend == PersistentNetworkBackend::Ifupdown
        && let Ok(main_ifaces) = std::fs::read_to_string(&roots.ifupdown_interfaces_file)
        && interfaces_file_defines_iface(&main_ifaces, &profile.interface)
    {
        if delete {
            warnings.push(format!(
                "Interface '{}' is defined in /etc/network/interfaces; deleting the LinuxPilot drop-in will leave that definition intact.",
                profile.interface
            ));
        } else {
            warnings.push(format!(
                "Interface '{}' is already defined in /etc/network/interfaces; applying a LinuxPilot drop-in will be refused to avoid duplicate ifupdown stanzas.",
                profile.interface
            ));
        }
    }

    if backend == PersistentNetworkBackend::NetworkManager
        && let Ok(entries) = std::fs::read_dir(&roots.nm_dir)
    {
        let mut conflicts = Vec::new();
        for entry in entries.flatten() {
            let name = entry.file_name().to_string_lossy().into_owned();
            if name == filename || !name.ends_with(".nmconnection") {
                continue;
            }
            if let Ok(Some((text, _))) = read_dropin_in_dir(&roots.nm_dir, &name)
                && nm_file_targets_iface(&text, &profile.interface)
            {
                conflicts.push(name);
            }
        }
        conflicts.sort();
        if !conflicts.is_empty() {
            warnings.push(format!(
                "Other NetworkManager profile(s) also bind interface '{}': {}. LinuxPilot uses autoconnect-priority=99 so this drop-in takes precedence unless another profile has a higher priority.",
                profile.interface,
                conflicts.join(", ")
            ));
        }
    }

    let previous = read_dropin_in_dir(dir_path, &filename)?.map(|(content, _)| content);
    let rendered = if delete {
        None
    } else {
        Some(render_network_profile(backend, profile).map_err(|e| anyhow::anyhow!(e))?)
    };
    let changed = rendered != previous;

    Ok(json!({
        "backend": backend,
        "file_path": file_path,
        "rendered": rendered,
        "previous": previous,
        "changed": changed,
        "warnings": warnings,
        "helper_available": true,
    }))
}

pub async fn preview(
    profile: &NetworkProfileSpec,
    delete: bool,
    backend_override: Option<PersistentNetworkBackend>,
) -> anyhow::Result<Value> {
    let backend = backend_override.unwrap_or_else(network::detect_persistent_backend);
    preview_profile(profile, delete, backend, &BackendRoots::system())
}

pub fn systemd_run_args(program: &str, args: &[&str]) -> Vec<String> {
    let mut full = vec![
        "--wait".to_string(),
        "--pipe".into(),
        "--quiet".into(),
        "--collect".into(),
        "--property=StandardInput=null".into(),
        "--setenv=LC_ALL=C".into(),
        "--setenv=LANG=C".into(),
        "--setenv=PATH=/usr/sbin:/usr/bin:/sbin:/bin".into(),
        "--".into(),
        program.into(),
    ];
    full.extend(args.iter().map(|s| (*s).to_string()));
    full
}

async fn run_transient(
    program: &str,
    args: &[&str],
    timeout: Duration,
) -> anyhow::Result<(i32, String)> {
    anyhow::ensure!(
        Path::new(SYSTEMD_RUN).is_file(),
        "{SYSTEMD_RUN} is not installed"
    );
    let full = systemd_run_args(program, args);
    let mut child = Command::new(SYSTEMD_RUN)
        .args(&full)
        .env_clear()
        .env("PATH", "/usr/sbin:/usr/bin:/sbin:/bin")
        .env("LC_ALL", "C")
        .env("LANG", "C")
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .kill_on_drop(true)
        .spawn()?;
    async fn read_bounded<R: tokio::io::AsyncRead + Unpin>(
        mut reader: R,
        limit: usize,
    ) -> std::io::Result<Vec<u8>> {
        let mut out = Vec::new();
        let mut chunk = [0u8; 8192];
        loop {
            let n = reader.read(&mut chunk).await?;
            if n == 0 {
                break;
            }
            if out.len() < limit {
                let take = n.min(limit - out.len());
                out.extend_from_slice(&chunk[..take]);
            }
        }
        Ok(out)
    }
    let out = child.stdout.take().expect("piped stdout");
    let err = child.stderr.take().expect("piped stderr");
    let res = tokio::time::timeout(timeout, async {
        let (r1, r2) = tokio::join!(
            read_bounded(out, MAX_COMMAND_OUTPUT),
            read_bounded(err, 64 * 1024),
        );
        let stdout = r1?;
        let stderr = r2?;
        let status = child.wait().await?;
        let code = status.code().unwrap_or(-1);
        let combined = if stderr.is_empty() { stdout } else { stderr };
        Ok::<_, anyhow::Error>((code, String::from_utf8_lossy(&combined).to_string()))
    })
    .await;
    res.map_err(|_| anyhow::anyhow!("Network profile command timed out"))?
}

async fn run_transient_checked(
    program: &str,
    args: &[&str],
    timeout: Duration,
    label: &str,
) -> anyhow::Result<()> {
    let (code, output) = run_transient(program, args, timeout).await?;
    if code != 0 {
        let detail = output
            .lines()
            .find(|l| !l.trim().is_empty())
            .map(str::trim)
            .unwrap_or("unknown error");
        anyhow::bail!("{label} failed: {detail}");
    }
    Ok(())
}

fn netplan_bin() -> Option<&'static str> {
    network::find_bin(&["/usr/sbin/netplan", "/sbin/netplan", "/usr/bin/netplan"])
}

fn networkctl_bin() -> Option<&'static str> {
    network::find_bin(&[
        "/usr/bin/networkctl",
        "/bin/networkctl",
        "/usr/sbin/networkctl",
    ])
}

fn ifreload_bin() -> Option<&'static str> {
    network::find_bin(&["/usr/sbin/ifreload", "/sbin/ifreload", "/usr/bin/ifreload"])
}

fn ifdown_bin() -> Option<&'static str> {
    network::find_bin(&["/usr/sbin/ifdown", "/sbin/ifdown", "/usr/bin/ifdown"])
}

fn ifup_bin() -> Option<&'static str> {
    network::find_bin(&["/usr/sbin/ifup", "/sbin/ifup", "/usr/bin/ifup"])
}

fn nmcli_bin() -> Option<&'static str> {
    network::find_bin(&["/usr/bin/nmcli", "/bin/nmcli"])
}

async fn validate_backend_live(backend: PersistentNetworkBackend) -> anyhow::Result<()> {
    match backend {
        PersistentNetworkBackend::Netplan => {
            let bin =
                netplan_bin().ok_or_else(|| anyhow::anyhow!("netplan CLI is not installed"))?;
            run_transient_checked(
                bin,
                &["generate"],
                Duration::from_secs(15),
                "netplan generate",
            )
            .await
        }
        PersistentNetworkBackend::SystemdNetworkd
        | PersistentNetworkBackend::Ifupdown
        | PersistentNetworkBackend::NetworkManager
        | PersistentNetworkBackend::Unknown => Ok(()),
    }
}

async fn apply_backend_live(
    backend: PersistentNetworkBackend,
    interface: &str,
    removing: bool,
) -> anyhow::Result<()> {
    match backend {
        PersistentNetworkBackend::Netplan => {
            let bin =
                netplan_bin().ok_or_else(|| anyhow::anyhow!("netplan CLI is not installed"))?;
            run_transient_checked(bin, &["apply"], Duration::from_secs(20), "netplan apply").await
        }
        PersistentNetworkBackend::SystemdNetworkd => {
            let bin = networkctl_bin()
                .ok_or_else(|| anyhow::anyhow!("networkctl CLI is not installed"))?;
            run_transient_checked(
                bin,
                &["reload"],
                Duration::from_secs(15),
                "networkctl reload",
            )
            .await?;
            run_transient_checked(
                bin,
                &["reconfigure", "--", interface],
                Duration::from_secs(15),
                "networkctl reconfigure",
            )
            .await
        }
        PersistentNetworkBackend::Ifupdown => {
            if let Some(ifreload) = ifreload_bin() {
                run_transient_checked(ifreload, &["-a"], Duration::from_secs(20), "ifreload -a")
                    .await
            } else if let Some(ifup) = ifup_bin() {
                // Note: `ifdown --force` is executed BEFORE modifying/removing the drop-in
                // file in `apply()` / `restore()` so ifdown reads the old stanza.
                if !removing {
                    run_transient_checked(
                        ifup,
                        &["--", interface],
                        Duration::from_secs(20),
                        "ifup",
                    )
                    .await?;
                }
                Ok(())
            } else {
                anyhow::bail!("Neither ifreload nor ifup/ifdown is installed on this server");
            }
        }
        PersistentNetworkBackend::NetworkManager => {
            let bin = nmcli_bin().ok_or_else(|| {
                anyhow::anyhow!("nmcli CLI is not installed on this NetworkManager host")
            })?;
            let uuid = nm_connection_uuid(interface);
            if removing {
                let _ = run_transient(
                    bin,
                    &["connection", "down", "uuid", &uuid],
                    Duration::from_secs(15),
                )
                .await;
                run_transient_checked(
                    bin,
                    &["connection", "reload"],
                    Duration::from_secs(15),
                    "nmcli connection reload",
                )
                .await?;
                // Best-effort reconnect to reactivate any remaining lower-priority profile
                // on this interface so rollback/delete does not strand the host offline.
                let _ = run_transient(
                    bin,
                    &["device", "connect", interface],
                    Duration::from_secs(15),
                )
                .await;
                Ok(())
            } else {
                let file_path = expected_dropin_path(backend, interface)
                    .ok_or_else(|| anyhow::anyhow!("Invalid NetworkManager drop-in path"))?;
                run_transient_checked(
                    bin,
                    &["connection", "load", &file_path],
                    Duration::from_secs(15),
                    "nmcli connection load",
                )
                .await?;
                run_transient_checked(
                    bin,
                    &["connection", "up", "uuid", &uuid],
                    Duration::from_secs(20),
                    "nmcli connection up",
                )
                .await
            }
        }
        PersistentNetworkBackend::Unknown => {
            anyhow::bail!("Persistent network profile authoring is not supported for this backend");
        }
    }
}

pub async fn apply(
    profile: &NetworkProfileSpec,
    delete: bool,
    rollback_seconds: Option<u32>,
    policy: &Policy,
) -> anyhow::Result<Value> {
    anyhow::ensure!(
        policy.network_management,
        "Network management is turned off in the helper policy"
    );
    profile.validate(delete).map_err(|e| anyhow::anyhow!(e))?;
    let timeout_seconds = rollback::clamp_timeout(rollback_seconds)?;
    anyhow::ensure!(
        rollback::pending(RollbackDomain::NetworkProfile).is_none(),
        "Confirm or revert the pending persistent network profile change before making another change"
    );

    let backend = network::detect_persistent_backend();
    if let Some(reason) = unsupported_reason_for(backend) {
        anyhow::bail!("{reason}");
    }
    if backend == PersistentNetworkBackend::Ifupdown && profile.interface.contains('.') {
        anyhow::bail!(
            "ifupdown drop-ins under /etc/network/interfaces.d do not support '.' in interface names"
        );
    }

    let roots = BackendRoots::system();
    if backend == PersistentNetworkBackend::Ifupdown
        && !delete
        && let Ok(main_ifaces) = std::fs::read_to_string(&roots.ifupdown_interfaces_file)
    {
        anyhow::ensure!(
            !interfaces_file_defines_iface(&main_ifaces, &profile.interface),
            "Interface '{}' is already defined in /etc/network/interfaces; LinuxPilot refuses to create a duplicate ifupdown stanza",
            profile.interface
        );
    }

    let (dir_str, filename) = network_profile_path(backend, &profile.interface)
        .ok_or_else(|| anyhow::anyhow!("Invalid network backend or interface name"))?;
    let file_path = expected_dropin_path(backend, &profile.interface)
        .ok_or_else(|| anyhow::anyhow!("Invalid network backend or interface name"))?;
    let dir_path = Path::new(dir_str);

    let next_content = if delete {
        None
    } else {
        Some(render_network_profile(backend, profile).map_err(|e| anyhow::anyhow!(e))?)
    };

    let existing = read_dropin_in_dir(dir_path, &filename)?;
    if delete && existing.is_none() {
        anyhow::bail!(
            "No LinuxPilot-managed persistent profile exists for interface '{}'",
            profile.interface
        );
    }

    let write_mode = default_mode_for_backend(backend);
    let (previous_content, restore_mode) = match existing {
        Some((content, existing_mode)) => {
            let safe_mode = if matches!(
                backend,
                PersistentNetworkBackend::Netplan | PersistentNetworkBackend::NetworkManager
            ) {
                0o600
            } else {
                (existing_mode & 0o644) | 0o600
            };
            (Some(content), safe_mode)
        }
        None => (None, write_mode),
    };

    // On classic Debian ifupdown (without ifreload), bring the interface down
    // BEFORE overwriting or deleting the drop-in so ifdown reads the old stanza.
    if backend == PersistentNetworkBackend::Ifupdown
        && ifreload_bin().is_none()
        && let Some(ifdown) = ifdown_bin()
    {
        let _ = run_transient(
            ifdown,
            &["--force", "--", &profile.interface],
            Duration::from_secs(15),
        )
        .await;
    }

    restore_file_in_dir(dir_path, &filename, next_content.as_deref(), write_mode)?;

    if let Err(err) = validate_backend_live(backend).await {
        let _ = restore_file_in_dir(
            dir_path,
            &filename,
            previous_content.as_deref(),
            restore_mode,
        );
        return Err(err);
    }

    if let Err(err) = apply_backend_live(backend, &profile.interface, delete).await {
        let _ = restore_file_in_dir(
            dir_path,
            &filename,
            previous_content.as_deref(),
            restore_mode,
        );
        let _ = apply_backend_live(backend, &profile.interface, previous_content.is_none()).await;
        return Err(err);
    }

    let summary = if delete {
        format!(
            "Delete persistent {} profile for {}",
            backend.as_str(),
            profile.interface
        )
    } else {
        format!(
            "Update persistent {} profile for {}",
            backend.as_str(),
            profile.interface
        )
    };
    let payload = RollbackPayload::NetworkProfile {
        backend,
        interface: profile.interface.clone(),
        path: file_path.clone(),
        previous_content: previous_content.clone(),
        mode: restore_mode,
    };
    let pending = match rollback::arm(
        RollbackDomain::NetworkProfile,
        summary,
        timeout_seconds,
        payload,
    )
    .await
    {
        Ok(p) => p,
        Err(err) => {
            let _ = restore(
                backend,
                &profile.interface,
                &file_path,
                previous_content.as_deref(),
                restore_mode,
            )
            .await;
            return Err(err);
        }
    };

    Ok(json!({
        "pending_rollback": pending,
        "file_path": file_path,
        "backend": backend,
    }))
}

pub(crate) fn validate_restore_target(
    backend: PersistentNetworkBackend,
    interface: &str,
    path: &str,
) -> anyhow::Result<(&'static str, String)> {
    anyhow::ensure!(
        valid_network_interface(interface),
        "Invalid interface name in persistent network profile rollback snapshot"
    );
    let expected = expected_dropin_path(backend, interface).ok_or_else(|| {
        anyhow::anyhow!("Unsupported backend or interface in persistent network profile rollback")
    })?;
    anyhow::ensure!(
        path == expected,
        "Refusing persistent network profile rollback for unexpected path"
    );
    let (dir, filename) = network_profile_path(backend, interface).ok_or_else(|| {
        anyhow::anyhow!("Unsupported backend or interface in persistent network profile rollback")
    })?;
    Ok((dir, filename))
}

pub async fn restore(
    backend: PersistentNetworkBackend,
    interface: &str,
    path: &str,
    previous_content: Option<&str>,
    mode: u32,
) -> anyhow::Result<()> {
    let (dir, filename) = validate_restore_target(backend, interface, path)?;
    if backend == PersistentNetworkBackend::Ifupdown
        && ifreload_bin().is_none()
        && let Some(ifdown) = ifdown_bin()
    {
        let _ = run_transient(
            ifdown,
            &["--force", "--", interface],
            Duration::from_secs(15),
        )
        .await;
    }
    restore_file_in_dir(Path::new(dir), &filename, previous_content, mode)?;
    apply_backend_live(backend, interface, previous_content.is_none()).await
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_spec(iface: &str) -> NetworkProfileSpec {
        NetworkProfileSpec {
            interface: iface.into(),
            dhcp4: false,
            dhcp6: false,
            addresses: vec!["192.168.10.20/24".into()],
            gateway4: Some("192.168.10.1".into()),
            gateway6: None,
            nameservers: vec!["1.1.1.1".into()],
            search_domains: vec!["example.internal".into()],
            mtu: Some(1500),
        }
    }

    fn temp_roots(base: &Path) -> BackendRoots {
        let netplan_dir = base.join("netplan");
        let networkd_dir = base.join("networkd");
        let ifupdown_dir = base.join("interfaces.d");
        let nm_dir = base.join("nm-connections");
        std::fs::create_dir_all(&netplan_dir).unwrap();
        std::fs::create_dir_all(&networkd_dir).unwrap();
        std::fs::create_dir_all(&ifupdown_dir).unwrap();
        std::fs::create_dir_all(&nm_dir).unwrap();
        BackendRoots {
            netplan_dir,
            networkd_dir,
            ifupdown_dir,
            ifupdown_interfaces_file: base.join("interfaces"),
            nm_dir,
        }
    }

    #[test]
    fn lists_only_linuxpilot_managed_dropins_and_reports_unsupported_backends() {
        let dir = tempfile::tempdir().unwrap();
        let roots = temp_roots(dir.path());
        let policy = crate::authorization::test_policy(991, dir.path().to_path_buf());

        // Netplan: should include 99-linuxpilot-eth0.yaml, ignore cloud-init, invalid iface, and symlinks.
        let spec = sample_spec("eth0");
        let rendered = render_network_profile(PersistentNetworkBackend::Netplan, &spec).unwrap();
        std::fs::write(roots.netplan_dir.join("99-linuxpilot-eth0.yaml"), &rendered).unwrap();
        std::fs::write(
            roots.netplan_dir.join("50-cloud-init.yaml"),
            "network:\n  version: 2\n",
        )
        .unwrap();
        std::fs::write(
            roots.netplan_dir.join("99-linuxpilot-lo.yaml"),
            "network:\n  version: 2\n",
        )
        .unwrap();
        std::os::unix::fs::symlink(
            roots.netplan_dir.join("50-cloud-init.yaml"),
            roots.netplan_dir.join("99-linuxpilot-ens3.yaml"),
        )
        .unwrap();

        let listed = list_profiles_in_roots_with_pending(
            PersistentNetworkBackend::Netplan,
            &roots,
            &policy,
            None,
        )
        .unwrap();
        assert_eq!(listed["backend"], "netplan");
        assert_eq!(listed["writable_persistence"], true);
        assert!(listed["unsupported_reason"].is_null());
        assert_eq!(listed["management"], true);
        assert_eq!(listed["helper_available"], true);
        let profiles = listed["profiles"].as_array().unwrap();
        assert_eq!(profiles.len(), 1);
        assert_eq!(profiles[0]["interface"], "eth0");
        assert_eq!(
            profiles[0]["file_path"],
            "/etc/netplan/99-linuxpilot-eth0.yaml"
        );
        assert_eq!(profiles[0]["spec"]["gateway4"], "192.168.10.1");

        // systemd-networkd: ignores files without .network extension
        let nd_rendered = render_network_profile(
            PersistentNetworkBackend::SystemdNetworkd,
            &sample_spec("ens3"),
        )
        .unwrap();
        std::fs::write(
            roots.networkd_dir.join("00-linuxpilot-ens3.network"),
            &nd_rendered,
        )
        .unwrap();
        std::fs::write(roots.networkd_dir.join("99-linuxpilot-ens3.bak"), "ignored").unwrap();
        let nd_listed = list_profiles_in_roots_with_pending(
            PersistentNetworkBackend::SystemdNetworkd,
            &roots,
            &policy,
            None,
        )
        .unwrap();
        assert_eq!(nd_listed["writable_persistence"], true);
        assert_eq!(nd_listed["profiles"].as_array().unwrap().len(), 1);
        assert_eq!(nd_listed["profiles"][0]["interface"], "ens3");

        // ifupdown: ignores dotted filenames (run-parts ignores them)
        let if_rendered =
            render_network_profile(PersistentNetworkBackend::Ifupdown, &sample_spec("eth1"))
                .unwrap();
        std::fs::write(roots.ifupdown_dir.join("99-linuxpilot-eth1"), &if_rendered).unwrap();
        std::fs::write(
            roots.ifupdown_dir.join("99-linuxpilot-eth1.100"),
            "ignored-vlan",
        )
        .unwrap();
        let if_listed = list_profiles_in_roots_with_pending(
            PersistentNetworkBackend::Ifupdown,
            &roots,
            &policy,
            None,
        )
        .unwrap();
        assert_eq!(if_listed["writable_persistence"], true);
        assert_eq!(if_listed["profiles"].as_array().unwrap().len(), 1);
        assert_eq!(if_listed["profiles"][0]["interface"], "eth1");

        // NetworkManager: includes 99-linuxpilot-<iface>.nmconnection, ignores unmanaged profiles
        let nm_rendered = render_network_profile(
            PersistentNetworkBackend::NetworkManager,
            &sample_spec("eth0"),
        )
        .unwrap();
        std::fs::write(
            roots.nm_dir.join("99-linuxpilot-eth0.nmconnection"),
            &nm_rendered,
        )
        .unwrap();
        std::fs::write(
            roots.nm_dir.join("Wired connection 1.nmconnection"),
            "[connection]\nid=Wired connection 1\ninterface-name=eth0\n",
        )
        .unwrap();
        let nm_listed = list_profiles_in_roots_with_pending(
            PersistentNetworkBackend::NetworkManager,
            &roots,
            &policy,
            None,
        )
        .unwrap();
        assert_eq!(nm_listed["backend"], "network_manager");
        assert_eq!(nm_listed["writable_persistence"], true);
        assert!(nm_listed["unsupported_reason"].is_null());
        assert_eq!(nm_listed["profiles"].as_array().unwrap().len(), 1);
        assert_eq!(nm_listed["profiles"][0]["interface"], "eth0");
        assert_eq!(
            nm_listed["profiles"][0]["file_path"],
            "/etc/NetworkManager/system-connections/99-linuxpilot-eth0.nmconnection"
        );

        // Preview on NetworkManager warns when sibling unmanaged profile targets the same interface
        let nm_preview = preview_profile(
            &sample_spec("eth0"),
            false,
            PersistentNetworkBackend::NetworkManager,
            &roots,
        )
        .unwrap();
        assert_eq!(nm_preview["backend"], "network_manager");
        assert!(nm_preview["warnings"].as_array().unwrap().iter().any(|w| {
            w.as_str()
                .unwrap_or("")
                .contains("Wired connection 1.nmconnection")
        }));

        // Unknown backend remains read-only with clear unsupported_reason
        let unknown = list_profiles_in_roots_with_pending(
            PersistentNetworkBackend::Unknown,
            &roots,
            &policy,
            None,
        )
        .unwrap();
        assert_eq!(unknown["backend"], "unknown");
        assert_eq!(unknown["writable_persistence"], false);
        assert!(
            unknown["unsupported_reason"]
                .as_str()
                .is_some_and(|s| !s.is_empty())
        );
        assert!(unknown["managed_dir"].is_null());
        assert_eq!(unknown["profiles"].as_array().unwrap().len(), 0);
    }

    #[test]
    fn preview_computes_diffs_and_ifupdown_collision_warnings() {
        let dir = tempfile::tempdir().unwrap();
        let roots = temp_roots(dir.path());
        let spec = sample_spec("eth0");

        // Initial create preview on netplan
        let create =
            preview_profile(&spec, false, PersistentNetworkBackend::Netplan, &roots).unwrap();
        assert_eq!(create["backend"], "netplan");
        assert_eq!(create["file_path"], "/etc/netplan/99-linuxpilot-eth0.yaml");
        assert!(create["previous"].is_null());
        assert!(create["rendered"].as_str().is_some());
        assert_eq!(create["changed"], true);
        assert_eq!(create["warnings"].as_array().unwrap().len(), 0);

        // Write existing drop-in and verify no-op preview reports changed = false
        std::fs::write(
            roots.netplan_dir.join("99-linuxpilot-eth0.yaml"),
            create["rendered"].as_str().unwrap(),
        )
        .unwrap();
        let noop =
            preview_profile(&spec, false, PersistentNetworkBackend::Netplan, &roots).unwrap();
        assert_eq!(noop["changed"], false);
        assert_eq!(noop["previous"], noop["rendered"]);

        // Delete preview
        let del = preview_profile(&spec, true, PersistentNetworkBackend::Netplan, &roots).unwrap();
        assert!(del["rendered"].is_null());
        assert!(del["previous"].as_str().is_some());
        assert_eq!(del["changed"], true);

        // Ifupdown refuses dotted interface names and warns on /etc/network/interfaces collision
        let vlan_spec = sample_spec("eth0.100");
        assert!(
            preview_profile(
                &vlan_spec,
                false,
                PersistentNetworkBackend::Ifupdown,
                &roots
            )
            .is_err()
        );

        std::fs::write(
            &roots.ifupdown_interfaces_file,
            "# main config\nauto eth0\niface eth0 inet dhcp\n",
        )
        .unwrap();
        let warn_preview =
            preview_profile(&spec, false, PersistentNetworkBackend::Ifupdown, &roots).unwrap();
        let warnings = warn_preview["warnings"].as_array().unwrap();
        assert_eq!(warnings.len(), 1);
        assert!(warnings[0].as_str().unwrap().contains("eth0"));

        // Commented-out iface in /etc/network/interfaces does not trigger collision
        std::fs::write(
            &roots.ifupdown_interfaces_file,
            "# iface eth0 inet dhcp\niface eth1 inet dhcp\n",
        )
        .unwrap();
        assert!(!interfaces_file_defines_iface(
            &std::fs::read_to_string(&roots.ifupdown_interfaces_file).unwrap(),
            "eth0"
        ));
        assert!(interfaces_file_defines_iface(
            &std::fs::read_to_string(&roots.ifupdown_interfaces_file).unwrap(),
            "eth1"
        ));
    }

    #[test]
    fn atomic_write_restore_and_symlink_refusal_in_tempdir() {
        let dir = tempfile::tempdir().unwrap();
        let dropin_dir = dir.path().join("netplan");
        std::fs::create_dir_all(&dropin_dir).unwrap();

        let filename = "99-linuxpilot-eth0.yaml";
        let path = dropin_dir.join(filename);
        let content_v1 = "network:\n  version: 2\n";
        let content_v2 = "network:\n  version: 2\n  ethernets: {}\n";

        restore_file_in_dir(&dropin_dir, filename, Some(content_v1), 0o600).unwrap();
        assert_eq!(std::fs::read_to_string(&path).unwrap(), content_v1);
        assert_eq!(
            std::fs::metadata(&path).unwrap().permissions().mode() & 0o777,
            0o600
        );

        restore_file_in_dir(&dropin_dir, filename, Some(content_v2), 0o644).unwrap();
        assert_eq!(std::fs::read_to_string(&path).unwrap(), content_v2);
        assert_eq!(
            std::fs::metadata(&path).unwrap().permissions().mode() & 0o777,
            0o644
        );

        // World-writable mode is refused
        assert!(restore_file_in_dir(&dropin_dir, filename, Some(content_v1), 0o666).is_err());

        // Remove when None
        restore_file_in_dir(&dropin_dir, filename, None, 0o600).unwrap();
        assert!(!path.exists());
        // Removing again is idempotent
        restore_file_in_dir(&dropin_dir, filename, None, 0o600).unwrap();

        // Symlink at target is refused for read, write, and remove
        let outside = dir.path().join("outside");
        std::fs::write(&outside, "secret").unwrap();
        std::os::unix::fs::symlink(&outside, &path).unwrap();
        assert!(read_dropin_in_dir(&dropin_dir, filename).is_err());
        assert!(restore_file_in_dir(&dropin_dir, filename, Some("x"), 0o600).is_err());
        assert!(restore_file_in_dir(&dropin_dir, filename, None, 0o600).is_err());
        assert_eq!(std::fs::read_to_string(&outside).unwrap(), "secret");
    }

    #[tokio::test]
    async fn restore_refuses_path_mismatch_and_invalid_interface() {
        assert!(
            restore(
                PersistentNetworkBackend::Netplan,
                "lo",
                "/etc/netplan/99-linuxpilot-lo.yaml",
                None,
                0o600,
            )
            .await
            .is_err()
        );
        assert!(
            restore(
                PersistentNetworkBackend::Netplan,
                "eth0",
                "/etc/netplan/50-cloud-init.yaml",
                None,
                0o600,
            )
            .await
            .is_err()
        );
        assert!(
            restore(
                PersistentNetworkBackend::Netplan,
                "eth0",
                "/etc/systemd/network/00-linuxpilot-eth0.network",
                None,
                0o600,
            )
            .await
            .is_err()
        );
        assert!(
            restore(
                PersistentNetworkBackend::Ifupdown,
                "eth0.10",
                "/etc/network/interfaces.d/99-linuxpilot-eth0.10",
                None,
                0o644,
            )
            .await
            .is_err()
        );
        assert!(
            restore(
                PersistentNetworkBackend::NetworkManager,
                "eth0",
                "/etc/NetworkManager/system-connections/eth0.nmconnection",
                None,
                0o600,
            )
            .await
            .is_err()
        );

        let (nm_dir, nm_file) = validate_restore_target(
            PersistentNetworkBackend::NetworkManager,
            "eth0",
            "/etc/NetworkManager/system-connections/99-linuxpilot-eth0.nmconnection",
        )
        .unwrap();
        assert_eq!(nm_dir, "/etc/NetworkManager/system-connections");
        assert_eq!(nm_file, "99-linuxpilot-eth0.nmconnection");

        let (dir, file) = validate_restore_target(
            PersistentNetworkBackend::Netplan,
            "eth0",
            "/etc/netplan/99-linuxpilot-eth0.yaml",
        )
        .unwrap();
        assert_eq!(dir, "/etc/netplan");
        assert_eq!(file, "99-linuxpilot-eth0.yaml");
    }

    #[test]
    fn systemd_run_args_omit_private_network_and_use_fixed_separator() {
        let args = systemd_run_args("/usr/sbin/netplan", &["apply"]);
        assert!(args.contains(&"--wait".to_string()));
        assert!(args.contains(&"--pipe".to_string()));
        assert!(args.contains(&"--quiet".to_string()));
        assert!(!args.iter().any(|a| a.contains("PrivateNetwork")));
        assert_eq!(
            &args[args.len() - 3..],
            &["--", "/usr/sbin/netplan", "apply"]
        );
    }
}
