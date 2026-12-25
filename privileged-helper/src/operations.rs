use crate::authorization::Policy;
use linuxpilot_shared::{
    AclSubjectType, Operation, ProcessSignal, ServiceAction, normalize_ssh_key, valid_acl_entries,
    valid_confined_path, valid_gecos, valid_iso_date, valid_name, valid_service, valid_shell_path,
};
use std::{
    io::{Read, Write},
    os::fd::{AsRawFd, FromRawFd},
    path::{Path, PathBuf},
    process::Stdio,
};
use tokio::{io::AsyncWriteExt, process::Command};
/// Groups that grant root or root-equivalent access on Debian and derivatives.
/// Membership is only changed through the explicit, audited
/// `set_administrator` operation, never through generic group edits.
/// `admin` is in Ubuntu's default sudoers and polkit configuration.
const PRIVILEGED_GROUPS: [&str; 12] = [
    "root",
    "sudo",
    "admin",
    "wheel",
    "docker",
    "lxd",
    "incus-admin",
    "adm",
    "shadow",
    "disk",
    "systemd-journal",
    "linuxpilot",
];
fn check_name(n: &str) -> anyhow::Result<()> {
    anyhow::ensure!(valid_name(n), "Invalid account or group name");
    Ok(())
}
fn regular_user_uid(n: &str, policy: &Policy) -> anyhow::Result<u32> {
    check_name(n)?;
    let p = std::fs::read_to_string("/etc/passwd")?;
    let mut uid = None;
    let mut primary = None;
    for l in p.lines() {
        let f: Vec<_> = l.split(':').collect();
        if f.len() == 7 && f[0] == n {
            uid = f[2].parse::<u32>().ok();
            primary = f[3].parse::<u32>().ok();
            break;
        }
    }
    let uid = uid
        .filter(|v| (1000..65534).contains(v))
        .ok_or_else(|| anyhow::anyhow!("Only existing regular users may be changed"))?;
    anyhow::ensure!(n != "linuxpilot", "The service account is protected");
    // Resetting a sudoer password or modifying a privileged account would defeat
    // the regular-account boundary. Fail closed for known privileged memberships.
    let groups = std::fs::read_to_string("/etc/group")?;
    for line in groups.lines() {
        let f: Vec<_> = line.split(':').collect();
        if f.len() == 4 && (PRIVILEGED_GROUPS.contains(&f[0]) || policy.is_admin_group(f[0])) {
            let gid = f[2].parse::<u32>().ok();
            anyhow::ensure!(
                !(gid.is_some() && gid == primary) && !f[3].split(',').any(|u| u == n),
                "Privileged user accounts are protected"
            );
        }
    }
    Ok(uid)
}
fn regular_user_by_uid(uid: u32, policy: &Policy) -> anyhow::Result<String> {
    anyhow::ensure!(
        (1000..65534).contains(&uid),
        "Only regular user UIDs are permitted"
    );
    let p = std::fs::read_to_string("/etc/passwd")?;
    let name = p
        .lines()
        .find_map(|l| {
            let f: Vec<_> = l.split(':').collect();
            if f.len() == 7 && f[2].parse::<u32>().ok() == Some(uid) {
                Some(f[0].to_string())
            } else {
                None
            }
        })
        .ok_or_else(|| anyhow::anyhow!("Target UID does not exist"))?;
    regular_user_uid(&name, policy)?;
    Ok(name)
}
fn regular_group_gid(n: &str, policy: &Policy) -> anyhow::Result<u32> {
    check_name(n)?;
    anyhow::ensure!(
        !PRIVILEGED_GROUPS.contains(&n) && !policy.is_admin_group(n),
        "Privileged groups are protected"
    );
    let p = std::fs::read_to_string("/etc/group")?;
    let gid = p.lines().find_map(|l| {
        let f: Vec<_> = l.split(':').collect();
        if f.len() == 4 && f[0] == n {
            f[2].parse::<u32>().ok()
        } else {
            None
        }
    });
    gid.filter(|v| (1000..65534).contains(v))
        .ok_or_else(|| anyhow::anyhow!("Only regular groups may be changed"))
}
fn regular_group_by_gid(gid: u32, policy: &Policy) -> anyhow::Result<String> {
    anyhow::ensure!(
        (1000..65534).contains(&gid),
        "Only regular group GIDs are permitted"
    );
    let p = std::fs::read_to_string("/etc/group")?;
    let name = p
        .lines()
        .find_map(|l| {
            let f: Vec<_> = l.split(':').collect();
            if f.len() == 4 && f[2].parse::<u32>().ok() == Some(gid) {
                Some(f[0].to_string())
            } else {
                None
            }
        })
        .ok_or_else(|| anyhow::anyhow!("Target GID does not exist"))?;
    regular_group_gid(&name, policy)?;
    Ok(name)
}
fn api_primary_gid(api_uid: u32) -> Option<u32> {
    let p = std::fs::read_to_string("/etc/passwd").ok()?;
    p.lines().find_map(|l| {
        let f: Vec<_> = l.split(':').collect();
        if f.len() == 7 && f[2].parse::<u32>().ok() == Some(api_uid) {
            f[3].parse::<u32>().ok()
        } else {
            None
        }
    })
}
fn api_username(api_uid: u32) -> Option<String> {
    let p = std::fs::read_to_string("/etc/passwd").ok()?;
    p.lines().find_map(|l| {
        let f: Vec<_> = l.split(':').collect();
        if f.len() == 7 && f[2].parse::<u32>().ok() == Some(api_uid) {
            Some(f[0].to_string())
        } else {
            None
        }
    })
}
fn regular_user_identity(n: &str, policy: &Policy) -> anyhow::Result<(u32, u32, PathBuf)> {
    let uid = regular_user_uid(n, policy)?;
    let p = std::fs::read_to_string("/etc/passwd")?;
    let (gid, home) = p
        .lines()
        .find_map(|l| {
            let f: Vec<_> = l.split(':').collect();
            if f.len() == 7 && f[0] == n {
                Some((f[3].parse::<u32>().ok()?, PathBuf::from(f[5])))
            } else {
                None
            }
        })
        .ok_or_else(|| anyhow::anyhow!("User identity incomplete"))?;
    anyhow::ensure!(
        home.is_absolute()
            && !matches!(
                home.to_str(),
                Some("/" | "/root" | "/etc" | "/var" | "/srv" | "/usr" | "/bin" | "/sbin")
            ),
        "Refusing SSH key operations for unsafe home directory"
    );
    let m = std::fs::symlink_metadata(&home)?;
    use std::os::unix::fs::MetadataExt;
    anyhow::ensure!(
        m.is_dir() && (m.uid() == uid || unsafe { libc::geteuid() } != 0),
        "User home directory must be a non-symlink owned by the user"
    );
    Ok((uid, gid, home))
}
enum SshKeyAction<'a> {
    List,
    Add(&'a str),
    Remove(&'a str),
}
fn manage_ssh_keys_in_home(
    home: &Path,
    uid: u32,
    gid: u32,
    action: SshKeyAction<'_>,
) -> anyhow::Result<Option<serde_json::Value>> {
    use cap_std::fs::{MetadataExt, OpenOptions, OpenOptionsExt};
    let home_dir = cap_std::fs::Dir::open_ambient_dir(home, cap_std::ambient_authority())?;
    let is_root = unsafe { libc::geteuid() } == 0;
    if home_dir.symlink_metadata(".ssh").is_err() {
        match action {
            SshKeyAction::List => return Ok(Some(serde_json::json!({"keys": []}))),
            SshKeyAction::Remove(_) => {
                anyhow::bail!("No authorized_keys file exists for this user")
            }
            SshKeyAction::Add(_) => {
                home_dir.create_dir(".ssh")?;
                // A real descriptor: cap-std's open_dir uses O_PATH on Linux,
                // and fchown on an O_PATH descriptor always fails with EBADF.
                let dir = home_dir.open_with(
                    ".ssh",
                    OpenOptions::new()
                        .read(true)
                        .custom_flags(libc::O_DIRECTORY | libc::O_NOFOLLOW),
                )?;
                use cap_std::fs::PermissionsExt;
                home_dir.set_permissions(".ssh", cap_std::fs::Permissions::from_mode(0o700))?;
                if is_root {
                    anyhow::ensure!(
                        unsafe { libc::fchown(dir.as_raw_fd(), uid, gid) } == 0,
                        "Cannot assign .ssh ownership"
                    );
                }
            }
        }
    }
    let ssh_meta = home_dir.symlink_metadata(".ssh")?;
    anyhow::ensure!(
        ssh_meta.is_dir() && (!is_root || ssh_meta.uid() == uid),
        ".ssh must be a directory owned by the target user"
    );
    let ssh_dir = home_dir.open_dir(".ssh")?;
    let existing = match ssh_dir.open_with(
        "authorized_keys",
        OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_NONBLOCK | libc::O_NOFOLLOW),
    ) {
        Ok(mut f) => {
            let m = f.metadata()?;
            anyhow::ensure!(
                m.is_file() && m.nlink() == 1 && (!is_root || m.uid() == uid),
                "authorized_keys must be a single-link regular file owned by the user"
            );
            let mut bytes = Vec::new();
            std::io::Read::by_ref(&mut f)
                .take(256 * 1024 + 1)
                .read_to_end(&mut bytes)?;
            anyhow::ensure!(bytes.len() <= 256 * 1024, "authorized_keys exceeds 256 KiB");
            String::from_utf8(bytes)
                .map_err(|_| anyhow::anyhow!("authorized_keys is not valid UTF-8"))?
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => String::new(),
        Err(e) => return Err(e.into()),
    };

    match action {
        SshKeyAction::List => {
            let keys: Vec<_> = existing
                .lines()
                .filter_map(|line| {
                    let trimmed = line.trim();
                    if trimmed.is_empty() || trimmed.starts_with('#') {
                        return None;
                    }
                    if let Some((key_type, blob, comment)) = normalize_ssh_key(trimmed) {
                        let preview = if blob.len() > 20 {
                            format!("{}…{}", &blob[..10], &blob[blob.len() - 8..])
                        } else {
                            blob
                        };
                        Some(serde_json::json!({
                            "key_type": key_type,
                            "preview": preview,
                            "comment": comment,
                            "line": trimmed,
                        }))
                    } else {
                        Some(serde_json::json!({
                            "key_type": "custom",
                            "preview": "restricted-or-unparsed",
                            "comment": serde_json::Value::Null,
                            "line": trimmed,
                        }))
                    }
                })
                .collect();
            Ok(Some(serde_json::json!({ "keys": keys })))
        }
        SshKeyAction::Add(raw_key) => {
            let (kt, blob, comment) = normalize_ssh_key(raw_key)
                .ok_or_else(|| anyhow::anyhow!("Invalid OpenSSH public key"))?;
            let normalized = match &comment {
                Some(c) => format!("{kt} {blob} {c}"),
                None => format!("{kt} {blob}"),
            };
            let duplicate = existing
                .lines()
                .any(|l| normalize_ssh_key(l).is_some_and(|(et, eb, _)| et == kt && eb == blob));
            anyhow::ensure!(!duplicate, "This SSH public key is already authorized");
            let mut out = existing;
            if !out.is_empty() && !out.ends_with('\n') {
                out.push('\n');
            }
            out.push_str(&normalized);
            out.push('\n');
            write_authorized_keys(&ssh_dir, out.as_bytes(), uid, gid, is_root)?;
            Ok(None)
        }
        SshKeyAction::Remove(raw_key) => {
            let (kt, blob, _) = normalize_ssh_key(raw_key)
                .ok_or_else(|| anyhow::anyhow!("Invalid OpenSSH public key"))?;
            let mut kept = Vec::new();
            let mut removed = false;
            for line in existing.lines() {
                if !removed
                    && normalize_ssh_key(line).is_some_and(|(et, eb, _)| et == kt && eb == blob)
                {
                    removed = true;
                    continue;
                }
                kept.push(line);
            }
            anyhow::ensure!(removed, "Matching SSH public key was not found");
            let mut out = kept.join("\n");
            if !out.is_empty() {
                out.push('\n');
            }
            write_authorized_keys(&ssh_dir, out.as_bytes(), uid, gid, is_root)?;
            Ok(None)
        }
    }
}
fn write_authorized_keys(
    ssh_dir: &cap_std::fs::Dir,
    data: &[u8],
    uid: u32,
    gid: u32,
    is_root: bool,
) -> anyhow::Result<()> {
    use cap_std::fs::{OpenOptions, OpenOptionsExt};
    let temp = format!(".linuxpilot-keys-{}", std::process::id());
    let _ = ssh_dir.remove_file(&temp);
    let mut f = ssh_dir.open_with(
        &temp,
        OpenOptions::new().write(true).create_new(true).mode(0o600),
    )?;
    let res = (|| -> anyhow::Result<()> {
        f.write_all(data)?;
        f.sync_all()?;
        if is_root {
            anyhow::ensure!(
                unsafe { libc::fchown(f.as_raw_fd(), uid, gid) } == 0,
                "Cannot assign authorized_keys ownership"
            );
        }
        ssh_dir.rename(&temp, ssh_dir, "authorized_keys")?;
        ssh_dir
            .open_with(
                ".",
                OpenOptions::new()
                    .read(true)
                    .custom_flags(libc::O_DIRECTORY),
            )?
            .sync_all()?;
        Ok(())
    })();
    if res.is_err() {
        let _ = ssh_dir.remove_file(&temp);
    }
    res
}
fn validate_login_shell(shell: &str) -> anyhow::Result<()> {
    anyhow::ensure!(valid_shell_path(shell), "Invalid shell path");
    let non_login = [
        "/usr/sbin/nologin",
        "/sbin/nologin",
        "/bin/false",
        "/usr/bin/false",
    ];
    let allowed_in_etc = std::fs::read_to_string("/etc/shells")
        .unwrap_or_default()
        .lines()
        .map(str::trim)
        .any(|l| !l.is_empty() && !l.starts_with('#') && l == shell);
    anyhow::ensure!(
        allowed_in_etc || non_login.contains(&shell),
        "Shell is not listed in /etc/shells or standard nologin shells"
    );
    let meta = std::fs::metadata(shell)?;
    anyhow::ensure!(meta.is_file(), "Shell target must be an existing binary");
    Ok(())
}
/// The local account (from `/etc/passwd`, which `gpasswd` edits) that the
/// administrator switch may change: a regular, non-service account.
fn administrator_candidate(n: &str, policy: &Policy) -> anyhow::Result<(u32, u32)> {
    check_name(n)?;
    let passwd = std::fs::read_to_string("/etc/passwd")?;
    let (uid, gid) = passwd
        .lines()
        .find_map(|l| {
            let f: Vec<_> = l.split(':').collect();
            (f.len() == 7 && f[0] == n)
                .then(|| Some((f[2].parse::<u32>().ok()?, f[3].parse::<u32>().ok()?)))
                .flatten()
        })
        .ok_or_else(|| anyhow::anyhow!("Only local accounts can be made server administrators"))?;
    anyhow::ensure!(
        (1000..65534).contains(&uid) && uid != policy.api_uid && n != "linuxpilot",
        "Only regular user accounts can be server administrators"
    );
    Ok((uid, gid))
}
/// Supplementary members of a group in `/etc/group`, and its gid.
fn local_group(name: &str) -> anyhow::Result<Option<(u32, Vec<String>)>> {
    let groups = std::fs::read_to_string("/etc/group")?;
    Ok(groups.lines().find_map(|l| {
        let f: Vec<_> = l.split(':').collect();
        (f.len() == 4 && f[0] == name).then(|| {
            Some((
                f[2].parse::<u32>().ok()?,
                f[3].split(',')
                    .filter(|m| !m.is_empty())
                    .map(String::from)
                    .collect(),
            ))
        })?
    }))
}
pub fn validate(op: &Operation, policy: &Policy, actor: &str) -> anyhow::Result<()> {
    op.validate_input().map_err(|e| anyhow::anyhow!(e))?;
    match op {
        Operation::SetAdministrator { username, enabled } => {
            let (_, primary_gid) = administrator_candidate(username, policy)?;
            let group = policy
                .admin_groups
                .first()
                .ok_or_else(|| anyhow::anyhow!("No administrator group is configured"))?;
            if *enabled {
                anyhow::ensure!(
                    local_group(group)?.is_some(),
                    "The administrator group {group} does not exist"
                );
            } else {
                anyhow::ensure!(
                    username != actor,
                    "You cannot remove your own administrator rights"
                );
                for g in &policy.admin_groups {
                    if let Some((gid, _)) = local_group(g)? {
                        anyhow::ensure!(
                            gid != primary_gid,
                            "{g} is this account's primary group; change it on the console"
                        );
                    }
                }
            }
        }
        Operation::CreateUser { username } => {
            check_name(username)?;
            anyhow::ensure!(username != "linuxpilot", "Service account is protected");
        }
        Operation::LockUser { username, .. } => {
            regular_user_uid(username, policy)?;
        }
        Operation::ModifyUser {
            username,
            shell,
            comment,
        } => {
            regular_user_uid(username, policy)?;
            anyhow::ensure!(
                shell.is_some() || comment.is_some(),
                "Specify a shell or comment to update"
            );
            if let Some(s) = shell {
                validate_login_shell(s)?;
            }
            if let Some(c) = comment {
                anyhow::ensure!(valid_gecos(c), "Invalid account description");
            }
        }
        Operation::SetUserExpiry {
            username,
            expire_date,
        } => {
            regular_user_uid(username, policy)?;
            if let Some(d) = expire_date {
                anyhow::ensure!(valid_iso_date(d), "Invalid expiration date");
            }
        }
        Operation::ListSshKeys { username }
        | Operation::AddSshKey { username, .. }
        | Operation::RemoveSshKey { username, .. } => {
            regular_user_identity(username, policy)?;
        }
        Operation::DeleteUser { username, .. } => {
            let uid = regular_user_uid(username, policy)?;
            anyhow::ensure!(
                uid != policy.api_uid && uid != unsafe { libc::geteuid() },
                "Service and helper accounts cannot be deleted"
            );
        }
        Operation::SetPassword { username, password } => {
            regular_user_uid(username, policy)?;
            anyhow::ensure!(
                password.len() >= 12
                    && password.len() <= 256
                    && !password.contains(['\n', '\r', '\0']),
                "Invalid password"
            );
        }
        Operation::CreateGroup { name } => {
            check_name(name)?;
            anyhow::ensure!(
                !PRIVILEGED_GROUPS.contains(&name.as_str()) && !policy.is_admin_group(name),
                "Protected group"
            );
        }
        Operation::RenameGroup { name, new_name } => {
            regular_group_gid(name, policy)?;
            check_name(new_name)?;
            anyhow::ensure!(
                !PRIVILEGED_GROUPS.contains(&new_name.as_str()) && !policy.is_admin_group(new_name),
                "Protected target group"
            );
            let groups = std::fs::read_to_string("/etc/group")?;
            let exists = groups
                .lines()
                .any(|l| l.split(':').next() == Some(new_name.as_str()));
            anyhow::ensure!(!exists, "Target group name already exists");
        }
        Operation::DeleteGroup { name } => {
            let gid = regular_group_gid(name, policy)?;
            let passwd = std::fs::read_to_string("/etc/passwd")?;
            let in_use = passwd.lines().any(|l| {
                let f: Vec<_> = l.split(':').collect();
                f.len() == 7 && f[3].parse::<u32>().ok() == Some(gid)
            });
            anyhow::ensure!(
                !in_use,
                "Group is still the primary group of an existing user"
            );
        }
        Operation::GroupMember {
            group, username, ..
        } => {
            regular_user_uid(username, policy)?;
            regular_group_gid(group, policy)?;
        }
        Operation::Service { name, .. } => {
            anyhow::ensure!(
                valid_service(name) && policy.services.contains(name),
                "Service is not in the root-owned allowlist"
            );
            anyhow::ensure!(
                !name.starts_with("linuxpilot")
                    && !["dbus.service", "systemd-logind.service"].contains(&name.as_str()),
                "Critical service is protected"
            );
        }
        Operation::Signal { pid, .. } => {
            anyhow::ensure!(
                *pid > 1 && *pid != std::process::id(),
                "Critical process is protected"
            );
        }
        Operation::Chmod { path, mode, .. } => {
            anyhow::ensure!(
                valid_confined_path(path)
                    && Path::new(path)
                        .components()
                        .all(|c| matches!(c, std::path::Component::Normal(_))),
                "Use a relative file path without traversal"
            );
            anyhow::ensure!(
                *mode <= 0o777 && mode & 0o002 == 0,
                "setuid, setgid, special and world-writable modes are prohibited"
            );
        }
        Operation::Chown { path, uid, gid, .. } => {
            anyhow::ensure!(
                valid_confined_path(path)
                    && Path::new(path)
                        .components()
                        .all(|c| matches!(c, std::path::Component::Normal(_))),
                "Use a relative file path without traversal"
            );
            if *uid != policy.api_uid {
                regular_user_by_uid(*uid, policy)?;
            }
            if Some(*gid) != api_primary_gid(policy.api_uid) {
                regular_group_by_gid(*gid, policy)?;
            }
        }
        Operation::SetAcl { path, entries, .. } => {
            anyhow::ensure!(
                valid_confined_path(path)
                    && Path::new(path)
                        .components()
                        .all(|c| matches!(c, std::path::Component::Normal(_))),
                "Use a relative file path without traversal"
            );
            anyhow::ensure!(
                valid_acl_entries(entries),
                "Invalid or prohibited POSIX ACL specification"
            );
            let api_user = api_username(policy.api_uid);
            let api_group = api_primary_gid(policy.api_uid).and_then(|gid| {
                std::fs::read_to_string("/etc/group")
                    .ok()?
                    .lines()
                    .find_map(|l| {
                        let f: Vec<_> = l.split(':').collect();
                        if f.len() == 4 && f[2].parse::<u32>().ok() == Some(gid) {
                            Some(f[0].to_string())
                        } else {
                            None
                        }
                    })
            });
            for entry in entries {
                if let Some(subject) = &entry.subject {
                    match entry.subject_type {
                        AclSubjectType::User => {
                            if api_user.as_deref() != Some(subject.as_str()) {
                                regular_user_uid(subject, policy)?;
                            }
                        }
                        AclSubjectType::Group => {
                            if api_group.as_deref() != Some(subject.as_str()) {
                                regular_group_gid(subject, policy)?;
                            }
                        }
                        AclSubjectType::Mask | AclSubjectType::Other => {
                            anyhow::bail!("Mask and other ACL entries cannot specify a subject")
                        }
                    }
                }
            }
        }
        Operation::Packages { .. }
        | Operation::SetAptSource { .. }
        | Operation::SetPackageHold { .. }
        | Operation::ConfigureUnattendedUpgrades { .. } => {
            anyhow::ensure!(
                policy.package_management,
                "Package management is turned off in the helper policy"
            );
        }
        Operation::Firewall { .. } => {
            anyhow::ensure!(
                policy.firewall_management,
                "Firewall management is turned off in the helper policy"
            );
        }
        Operation::SshConfig { .. } => {
            anyhow::ensure!(
                policy.ssh_management,
                "SSH daemon management is turned off in the helper policy"
            );
        }
        Operation::Network { .. } | Operation::NetworkProfile { .. } => {
            anyhow::ensure!(
                policy.network_management,
                "Network management is turned off in the helper policy"
            );
        }
        Operation::ConfirmRollback { domain, .. } | Operation::RevertRollback { domain, .. } => {
            match domain {
                linuxpilot_shared::RollbackDomain::Firewall => {
                    anyhow::ensure!(
                        policy.firewall_management,
                        "Firewall management is turned off in the helper policy"
                    );
                }
                linuxpilot_shared::RollbackDomain::Ssh => {
                    anyhow::ensure!(
                        policy.ssh_management,
                        "SSH daemon management is turned off in the helper policy"
                    );
                }
                linuxpilot_shared::RollbackDomain::Network
                | linuxpilot_shared::RollbackDomain::NetworkProfile => {
                    anyhow::ensure!(
                        policy.network_management,
                        "Network management is turned off in the helper policy"
                    );
                }
            }
        }
        Operation::DockerContainer { .. } => {
            anyhow::ensure!(
                policy.docker_management,
                "Docker container control is disabled by default. Set docker_management = true in /etc/linuxpilot/helper.toml to allow it."
            );
        }
        Operation::DockerLogs { .. } => {}
        Operation::SchedulerUpsert { .. } | Operation::SchedulerAction { .. } => {
            anyhow::ensure!(
                policy.scheduler_management,
                "Scheduled job management is turned off in the helper policy"
            );
        }
        Operation::StorageMount { .. } => {
            anyhow::ensure!(
                policy.storage_management,
                "Storage management is turned off in the helper policy"
            );
        }
    }
    Ok(())
}
/// Construct a command specification separately so tests never run host mutations.
pub fn command_spec(op: &Operation) -> Option<(&'static str, Vec<String>)> {
    match op {
        Operation::CreateUser { username } => Some((
            "/usr/sbin/useradd",
            vec![
                "--create-home".into(),
                "--shell".into(),
                "/usr/sbin/nologin".into(),
                "--".into(),
                username.clone(),
            ],
        )),
        Operation::LockUser { username, locked } => Some((
            "/usr/sbin/usermod",
            vec![
                if *locked { "--lock" } else { "--unlock" }.into(),
                "--".into(),
                username.clone(),
            ],
        )),
        Operation::ModifyUser {
            username,
            shell,
            comment,
        } => {
            let mut args = Vec::new();
            if let Some(s) = shell {
                args.extend(["--shell".into(), s.clone()]);
            }
            if let Some(c) = comment {
                args.extend(["--comment".into(), c.clone()]);
            }
            args.extend(["--".into(), username.clone()]);
            Some(("/usr/sbin/usermod", args))
        }
        Operation::SetUserExpiry {
            username,
            expire_date,
        } => Some((
            "/usr/sbin/usermod",
            vec![
                "--expiredate".into(),
                expire_date.clone().unwrap_or_default(),
                "--".into(),
                username.clone(),
            ],
        )),
        Operation::DeleteUser {
            username,
            remove_home,
        } => {
            let mut args = Vec::new();
            if *remove_home {
                args.push("--remove".into());
            }
            args.extend(["--".into(), username.clone()]);
            Some(("/usr/sbin/userdel", args))
        }
        Operation::SetPassword { .. } => Some(("/usr/sbin/chpasswd", vec![])),
        Operation::CreateGroup { name } => {
            Some(("/usr/sbin/groupadd", vec!["--".into(), name.clone()]))
        }
        Operation::RenameGroup { name, new_name } => Some((
            "/usr/sbin/groupmod",
            vec![
                "--new-name".into(),
                new_name.clone(),
                "--".into(),
                name.clone(),
            ],
        )),
        Operation::DeleteGroup { name } => {
            Some(("/usr/sbin/groupdel", vec!["--".into(), name.clone()]))
        }
        Operation::GroupMember {
            group,
            username,
            add,
        } => Some((
            "/usr/bin/gpasswd",
            vec![
                if *add { "--add" } else { "--delete" }.into(),
                username.clone(),
                group.clone(),
            ],
        )),
        Operation::Service { name, action } => Some((
            "/usr/bin/systemctl",
            vec![
                "--no-ask-password".into(),
                match action {
                    ServiceAction::Start => "start",
                    ServiceAction::Stop => "stop",
                    ServiceAction::Restart => "restart",
                    ServiceAction::Reload => "reload",
                    ServiceAction::Enable => "enable",
                    ServiceAction::Disable => "disable",
                }
                .into(),
                "--".into(),
                name.clone(),
            ],
        )),
        _ => None,
    }
}
/// Run a fixed OS tool with a clean environment and no shell.
async fn run_tool(path: &str, args: &[String], stdin: Option<String>) -> anyhow::Result<()> {
    let mut child = Command::new(path)
        .args(args)
        .env_clear()
        .env("PATH", "/usr/sbin:/usr/bin:/sbin:/bin")
        .env("LC_ALL", "C")
        .stdin(if stdin.is_some() {
            Stdio::piped()
        } else {
            Stdio::null()
        })
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .kill_on_drop(true)
        .spawn()?;
    if let Some(input) = stdin {
        let mut pipe = child
            .stdin
            .take()
            .ok_or_else(|| anyhow::anyhow!("stdin unavailable"))?;
        let mut bytes = input.into_bytes();
        let written = pipe.write_all(&bytes).await;
        linuxpilot_shared::secret::zeroize_bytes(&mut bytes);
        written?;
        drop(pipe);
    }
    let status = tokio::time::timeout(std::time::Duration::from_secs(25), child.wait()).await??;
    anyhow::ensure!(
        status.success(),
        "OS command failed; consult the system journal"
    );
    Ok(())
}
/// `actor` is the Linux account whose administrator token authorized `op`.
pub async fn execute(
    op: Operation,
    policy: &Policy,
    actor: &str,
) -> anyhow::Result<Option<serde_json::Value>> {
    validate(&op, policy, actor)?;
    match &op {
        Operation::Packages {
            action,
            packages,
            allow_removals,
        } => {
            return crate::packages::start(*action, packages, allow_removals, policy)
                .await
                .map(Some);
        }
        Operation::SetAptSource { file, enabled } => {
            crate::packages::set_apt_source(file, *enabled, policy)?;
            return Ok(None);
        }
        Operation::SetPackageHold { package, hold } => {
            return crate::packages::set_package_hold(package, *hold, policy)
                .await
                .map(Some);
        }
        Operation::ConfigureUnattendedUpgrades { config } => {
            return crate::packages::configure_unattended_upgrades(config, policy)
                .await
                .map(Some);
        }
        Operation::NetworkProfile {
            profile,
            delete,
            rollback_seconds,
        } => {
            return crate::network_profiles::apply(profile, *delete, *rollback_seconds, policy)
                .await
                .map(Some);
        }
        Operation::Firewall {
            change,
            rollback_seconds,
        } => {
            return crate::firewall::apply(change, *rollback_seconds, policy)
                .await
                .map(Some);
        }
        Operation::SshConfig {
            settings,
            rollback_seconds,
        } => {
            return crate::ssh::apply(settings, *rollback_seconds, policy)
                .await
                .map(Some);
        }
        Operation::Network {
            change,
            rollback_seconds,
        } => {
            return crate::network::apply(change, *rollback_seconds, policy)
                .await
                .map(Some);
        }
        Operation::ConfirmRollback { domain, id } => {
            crate::rollback::confirm(*domain, id).await?;
            return Ok(None);
        }
        Operation::RevertRollback { domain, id } => {
            crate::rollback::revert(*domain, id).await?;
            return Ok(None);
        }
        Operation::DockerContainer { container, action } => {
            return crate::docker::container_action(container, *action, policy).await;
        }
        Operation::DockerLogs { container, tail } => {
            return crate::docker::container_logs(container, *tail)
                .await
                .map(Some);
        }
        Operation::SchedulerUpsert { job } => {
            return crate::scheduler::upsert(job, policy).await;
        }
        Operation::SchedulerAction { name, action } => {
            return crate::scheduler::action(name, *action, policy).await;
        }
        Operation::StorageMount { target, action } => {
            crate::storage::mount_action(target, *action, policy).await?;
            return Ok(None);
        }
        Operation::SetAdministrator { username, enabled } => {
            if *enabled {
                let group = &policy.admin_groups[0];
                let already = local_group(group)?.is_some_and(|(_, m)| m.contains(username));
                if !already {
                    run_tool(
                        "/usr/bin/gpasswd",
                        &["--add".into(), username.clone(), group.clone()],
                        None,
                    )
                    .await?;
                }
            } else {
                for group in &policy.admin_groups {
                    if local_group(group)?.is_some_and(|(_, m)| m.contains(username)) {
                        run_tool(
                            "/usr/bin/gpasswd",
                            &["--delete".into(), username.clone(), group.clone()],
                            None,
                        )
                        .await?;
                    }
                }
            }
            return Ok(None);
        }
        Operation::ListSshKeys { username } => {
            let (uid, gid, home) = regular_user_identity(username, policy)?;
            return manage_ssh_keys_in_home(&home, uid, gid, SshKeyAction::List);
        }
        Operation::AddSshKey {
            username,
            public_key,
        } => {
            let (uid, gid, home) = regular_user_identity(username, policy)?;
            return manage_ssh_keys_in_home(&home, uid, gid, SshKeyAction::Add(public_key));
        }
        Operation::RemoveSshKey {
            username,
            public_key,
        } => {
            let (uid, gid, home) = regular_user_identity(username, policy)?;
            return manage_ssh_keys_in_home(&home, uid, gid, SshKeyAction::Remove(public_key));
        }
        Operation::Chmod {
            path,
            mode,
            recursive,
        } => {
            return crate::recursive_perms::apply(
                &policy.file_root,
                path,
                *recursive,
                crate::recursive_perms::RecursiveAction::Chmod { mode: *mode },
            )
            .await;
        }
        Operation::Chown {
            path,
            uid,
            gid,
            recursive,
        } => {
            return crate::recursive_perms::apply(
                &policy.file_root,
                path,
                *recursive,
                crate::recursive_perms::RecursiveAction::Chown {
                    uid: *uid,
                    gid: *gid,
                },
            )
            .await;
        }
        Operation::SetAcl {
            path,
            entries,
            recursive,
        } => {
            return crate::recursive_perms::apply(
                &policy.file_root,
                path,
                *recursive,
                crate::recursive_perms::RecursiveAction::SetAcl { entries },
            )
            .await;
        }
        Operation::Signal {
            pid,
            start_time,
            signal,
        } => {
            // Pin the process identity before validating /proc to close PID reuse races.
            let fd = unsafe { libc::syscall(libc::SYS_pidfd_open, *pid, 0) } as i32;
            anyhow::ensure!(fd >= 0, "pidfd_open unavailable or process missing");
            let fd = unsafe { std::os::fd::OwnedFd::from_raw_fd(fd) };
            let status = std::fs::read_to_string(format!("/proc/{pid}/status"))?;
            let id_field = |prefix: &str| {
                status.lines().find_map(|l| {
                    l.strip_prefix(prefix)
                        .and_then(|v| v.split_whitespace().next())
                        .and_then(|v| v.parse::<u32>().ok())
                })
            };
            let uid = id_field("Uid:");
            let gid = id_field("Gid:")
                .ok_or_else(|| anyhow::anyhow!("Process group identity unavailable"))?;
            let target_uid = uid.ok_or_else(|| {
                anyhow::anyhow!("Only regular user processes (UID 1000–65533) can receive signals")
            })?;
            anyhow::ensure!(
                (1000..65534).contains(&target_uid),
                "Only regular user processes (UID 1000–65533) can receive signals"
            );
            anyhow::ensure!(
                target_uid != policy.api_uid,
                "Processes owned by the LinuxPilot API service account cannot be signaled"
            );
            let mut stat = String::new();
            std::fs::File::open(format!("/proc/{pid}/stat"))?.read_to_string(&mut stat)?;
            let fields = stat
                .rsplit_once(')')
                .ok_or_else(|| anyhow::anyhow!("Invalid process stat"))?
                .1
                .split_whitespace()
                .collect::<Vec<_>>();
            let ticks = fields
                .get(19)
                .ok_or_else(|| anyhow::anyhow!("Missing process identity"))?
                .parse::<u64>()?;
            let boot = std::fs::read_to_string("/proc/stat")?
                .lines()
                .find_map(|l| l.strip_prefix("btime ").and_then(|v| v.parse::<u64>().ok()))
                .ok_or_else(|| anyhow::anyhow!("Boot time unavailable"))?;
            let hz = unsafe { libc::sysconf(libc::_SC_CLK_TCK) };
            anyhow::ensure!(hz > 0, "Clock unavailable");
            anyhow::ensure!(
                boot + ticks / hz as u64 == *start_time,
                "Process identity changed; refresh the process list"
            );
            let sig = match signal {
                ProcessSignal::Terminate => libc::SIGTERM,
                ProcessSignal::Kill => libc::SIGKILL,
                ProcessSignal::Hangup => libc::SIGHUP,
            };
            // Sending as the target's unprivileged uid makes the kernel recheck
            // credentials at delivery time, even if it execs a setuid program.
            let raw_fd = fd.as_raw_fd();
            let mut worker = Command::new(std::env::current_exe()?);
            worker
                .args(["--signal-worker", &raw_fd.to_string(), &sig.to_string()])
                .gid(gid)
                .uid(uid.unwrap())
                .env_clear()
                .stdin(Stdio::null())
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .kill_on_drop(true);
            use std::os::unix::process::CommandExt;
            unsafe {
                worker.as_std_mut().pre_exec(move || {
                    if libc::fcntl(raw_fd, libc::F_SETFD, 0) < 0 {
                        return Err(std::io::Error::last_os_error());
                    }
                    Ok(())
                });
            }
            let status =
                tokio::time::timeout(std::time::Duration::from_secs(5), worker.status()).await??;
            anyhow::ensure!(
                status.success(),
                "The kernel rejected the signal under the target uid"
            );
            return Ok(None);
        }
        _ => {}
    }
    let (path, args) = command_spec(&op).ok_or_else(|| anyhow::anyhow!("Unsupported operation"))?;
    let stdin = match op {
        Operation::SetPassword {
            username,
            mut password,
        } => {
            let line = format!("{username}:{password}\n");
            linuxpilot_shared::secret::zeroize_string(&mut password);
            Some(line)
        }
        _ => None,
    };
    run_tool(path, &args, stdin).await?;
    Ok(None)
}
/// Used only by a child after setuid. A caller can never gain signal authority
/// through this mode: pidfd_send_signal always applies that caller's OS creds.
pub fn signal_worker(args: &[String]) -> Option<anyhow::Result<()>> {
    if args.get(1).map(String::as_str) != Some("--signal-worker") {
        return None;
    }
    Some((|| {
        anyhow::ensure!(
            args.len() == 4 && unsafe { libc::geteuid() } != 0,
            "Invalid unprivileged signal worker"
        );
        let fd = args[2].parse::<i32>()?;
        let sig = args[3].parse::<i32>()?;
        anyhow::ensure!(
            fd >= 3 && [libc::SIGTERM, libc::SIGKILL, libc::SIGHUP].contains(&sig),
            "Invalid signal worker arguments"
        );
        anyhow::ensure!(
            unsafe {
                libc::syscall(
                    libc::SYS_pidfd_send_signal,
                    fd,
                    sig,
                    std::ptr::null::<libc::siginfo_t>(),
                    0,
                )
            } == 0,
            "Signal denied"
        );
        Ok(())
    })())
}

#[cfg(test)]
mod tests {
    use super::*;
    use linuxpilot_shared::AclEntry;
    fn policy() -> Policy {
        crate::authorization::test_policy(991, "/srv/files".into())
    }
    #[test]
    fn validates_without_executing() {
        for op in [
            Operation::CreateUser {
                username: "x;id".into(),
            },
            Operation::Service {
                name: "ssh.service".into(),
                action: ServiceAction::Stop,
            },
            Operation::Chmod {
                path: "../etc/shadow".into(),
                mode: 0o644,
                recursive: false,
            },
            Operation::Chmod {
                path: "x".into(),
                mode: 0o4777,
                recursive: false,
            },
            Operation::Signal {
                pid: 1,
                start_time: 0,
                signal: ProcessSignal::Kill,
            },
        ] {
            assert!(validate(&op, &policy(), "tester").is_err());
        }
    }
    #[test]
    fn command_has_separate_arguments() {
        let op = Operation::CreateUser {
            username: "alice".into(),
        };
        assert!(validate(&op, &policy(), "tester").is_ok());
        let (path, args) = command_spec(&op).unwrap();
        assert_eq!(path, "/usr/sbin/useradd");
        assert_eq!(&args[args.len() - 2..], &["--", "alice"]);
    }
    #[test]
    fn password_never_in_argv() {
        let op = Operation::SetPassword {
            username: "alice".into(),
            password: "secret-value".into(),
        };
        assert!(command_spec(&op).unwrap().1.is_empty());
    }
    #[tokio::test]
    async fn chmod_is_confined_and_rejects_links() {
        use std::os::unix::fs::{PermissionsExt, symlink};
        let temp = tempfile::tempdir().unwrap();
        let root = temp.path().join("root");
        std::fs::create_dir(&root).unwrap();
        let target = root.join("document");
        std::fs::write(&target, "fixture").unwrap();
        let mut p = policy();
        p.file_root = root.clone();
        execute(
            Operation::Chmod {
                path: "document".into(),
                mode: 0o640,
                recursive: false,
            },
            &p,
            "tester",
        )
        .await
        .unwrap();
        assert_eq!(
            std::fs::metadata(&target).unwrap().permissions().mode() & 0o777,
            0o640
        );
        symlink("document", root.join("link")).unwrap();
        assert!(
            execute(
                Operation::Chmod {
                    path: "link".into(),
                    mode: 0o600,
                    recursive: false,
                },
                &p,
                "tester",
            )
            .await
            .is_err()
        );
        std::fs::hard_link(&target, temp.path().join("hardlink")).unwrap();
        assert!(
            execute(
                Operation::Chmod {
                    path: "document".into(),
                    mode: 0o600,
                    recursive: false,
                },
                &p,
                "tester",
            )
            .await
            .is_err()
        );
        assert_eq!(
            std::fs::metadata(&target).unwrap().permissions().mode() & 0o777,
            0o640
        );
    }
    #[test]
    fn signal_worker_only_controls_an_owned_fixture_process() {
        if unsafe { libc::geteuid() } == 0 {
            return;
        }
        let mut child = std::process::Command::new("/usr/bin/sleep")
            .arg("30")
            .spawn()
            .unwrap();
        let raw = unsafe { libc::syscall(libc::SYS_pidfd_open, child.id(), 0) } as i32;
        if raw < 0 {
            let _ = child.kill();
            let _ = child.wait();
            panic!("pidfd is required for this adapter");
        }
        let fd = unsafe { std::os::fd::OwnedFd::from_raw_fd(raw) };
        let args = vec![
            "helper".into(),
            "--signal-worker".into(),
            fd.as_raw_fd().to_string(),
            libc::SIGTERM.to_string(),
        ];
        let result = signal_worker(&args).unwrap();
        if result.is_err() {
            let _ = child.kill();
        }
        let status = child.wait().unwrap();
        result.unwrap();
        assert!(!status.success());
    }
    #[test]
    fn administrator_rights_only_change_through_the_explicit_switch() {
        let p = policy();
        for (user, enabled) in [("root", true), ("daemon", true), ("nobody", false)] {
            let op = Operation::SetAdministrator {
                username: user.into(),
                enabled,
            };
            assert!(validate(&op, &p, "tester").is_err(), "{user}");
        }
        // Generic group edits can never create or join an administrator group,
        // including Ubuntu's sudoers/polkit `admin` group.
        for op in [
            Operation::CreateGroup {
                name: "admin".into(),
            },
            Operation::RenameGroup {
                name: "staff2".into(),
                new_name: "sudo".into(),
            },
            Operation::GroupMember {
                group: "sudo".into(),
                username: "alice".into(),
                add: true,
            },
            Operation::GroupMember {
                group: "admin".into(),
                username: "alice".into(),
                add: true,
            },
        ] {
            assert!(validate(&op, &p, "tester").is_err());
        }
        // Removing your own rights is refused.
        if let Ok(name) = std::env::var("USER")
            && administrator_candidate(&name, &p).is_ok()
        {
            let op = Operation::SetAdministrator {
                username: name.clone(),
                enabled: false,
            };
            let err = validate(&op, &p, &name).unwrap_err().to_string();
            assert!(err.contains("your own"), "{err}");
        }
    }
    #[test]
    fn extended_command_specs_and_boundaries() {
        let mut p = policy();
        p.api_uid = 991;
        for op in [
            Operation::DeleteUser {
                username: "root".into(),
                remove_home: true,
            },
            Operation::DeleteUser {
                username: "linuxpilot".into(),
                remove_home: false,
            },
            Operation::DeleteGroup {
                name: "sudo".into(),
            },
            Operation::ModifyUser {
                username: "root".into(),
                shell: Some("/usr/sbin/nologin".into()),
                comment: None,
            },
            Operation::Chown {
                path: "notes.txt".into(),
                uid: 0,
                gid: 1000,
                recursive: false,
            },
            Operation::Chown {
                path: "../etc/shadow".into(),
                uid: 1000,
                gid: 1000,
                recursive: false,
            },
        ] {
            assert!(validate(&op, &p, "tester").is_err());
        }

        let (bin, args) = command_spec(&Operation::ModifyUser {
            username: "fixture".into(),
            shell: Some("/usr/sbin/nologin".into()),
            comment: Some("Service User".into()),
        })
        .unwrap();
        assert_eq!(bin, "/usr/sbin/usermod");
        assert_eq!(
            args,
            vec![
                "--shell",
                "/usr/sbin/nologin",
                "--comment",
                "Service User",
                "--",
                "fixture"
            ]
        );

        let (bin, args) = command_spec(&Operation::DeleteUser {
            username: "fixture".into(),
            remove_home: true,
        })
        .unwrap();
        assert_eq!(bin, "/usr/sbin/userdel");
        assert_eq!(args, vec!["--remove", "--", "fixture"]);

        let (bin, args) = command_spec(&Operation::DeleteGroup {
            name: "fixture".into(),
        })
        .unwrap();
        assert_eq!(bin, "/usr/sbin/groupdel");
        assert_eq!(args, vec!["--", "fixture"]);

        let (bin, args) = command_spec(&Operation::SetUserExpiry {
            username: "fixture".into(),
            expire_date: Some("2027-01-15".into()),
        })
        .unwrap();
        assert_eq!(bin, "/usr/sbin/usermod");
        assert_eq!(args, vec!["--expiredate", "2027-01-15", "--", "fixture"]);

        let (bin, args) = command_spec(&Operation::RenameGroup {
            name: "oldgrp".into(),
            new_name: "newgrp".into(),
        })
        .unwrap();
        assert_eq!(bin, "/usr/sbin/groupmod");
        assert_eq!(args, vec!["--new-name", "newgrp", "--", "oldgrp"]);
    }
    #[test]
    fn ssh_keys_lifecycle_is_confined_and_rejects_links_and_duplicates() {
        use std::os::unix::fs::symlink;
        let temp = tempfile::tempdir().unwrap();
        let home = temp.path().join("alice");
        std::fs::create_dir(&home).unwrap();
        let uid = unsafe { libc::geteuid() };
        let gid = unsafe { libc::getegid() };
        let key = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIOMqqnkVzrm0SdG6UOoqKLsabgH5C9okWi0dh2l9GKJl alice@host";

        let empty = manage_ssh_keys_in_home(&home, uid, gid, SshKeyAction::List)
            .unwrap()
            .unwrap();
        assert_eq!(empty["keys"].as_array().unwrap().len(), 0);

        manage_ssh_keys_in_home(&home, uid, gid, SshKeyAction::Add(key)).unwrap();
        assert!(manage_ssh_keys_in_home(&home, uid, gid, SshKeyAction::Add(key)).is_err());

        let listed = manage_ssh_keys_in_home(&home, uid, gid, SshKeyAction::List)
            .unwrap()
            .unwrap();
        assert_eq!(listed["keys"].as_array().unwrap().len(), 1);
        assert_eq!(listed["keys"][0]["key_type"], "ssh-ed25519");

        manage_ssh_keys_in_home(&home, uid, gid, SshKeyAction::Remove(key)).unwrap();
        let after = manage_ssh_keys_in_home(&home, uid, gid, SshKeyAction::List)
            .unwrap()
            .unwrap();
        assert_eq!(after["keys"].as_array().unwrap().len(), 0);

        let keys_path = home.join(".ssh/authorized_keys");
        std::fs::remove_file(&keys_path).unwrap();
        symlink(temp.path().join("outside"), &keys_path).unwrap();
        assert!(manage_ssh_keys_in_home(&home, uid, gid, SshKeyAction::Add(key)).is_err());
    }
    #[tokio::test]
    async fn set_acl_applies_to_confined_file_and_rejects_symlinks() {
        use std::os::unix::fs::symlink;
        if !Path::new("/usr/bin/setfacl").is_file() {
            return;
        }
        let temp = tempfile::tempdir().unwrap();
        let root = temp.path().join("root");
        std::fs::create_dir(&root).unwrap();
        let target = root.join("acl.txt");
        std::fs::write(&target, "acl").unwrap();
        symlink("acl.txt", root.join("link")).unwrap();
        let uid = unsafe { libc::geteuid() };
        let mut p = policy();
        p.api_uid = uid;
        p.file_root = root;
        let entries = vec![
            AclEntry {
                subject_type: AclSubjectType::User,
                subject: None,
                read: true,
                write: true,
                execute: false,
            },
            AclEntry {
                subject_type: AclSubjectType::Group,
                subject: None,
                read: true,
                write: false,
                execute: false,
            },
            AclEntry {
                subject_type: AclSubjectType::Other,
                subject: None,
                read: false,
                write: false,
                execute: false,
            },
        ];
        execute(
            Operation::SetAcl {
                path: "acl.txt".into(),
                entries: entries.clone(),
                recursive: false,
            },
            &p,
            "tester",
        )
        .await
        .unwrap();
        assert!(
            execute(
                Operation::SetAcl {
                    path: "link".into(),
                    entries,
                    recursive: false,
                },
                &p,
                "tester",
            )
            .await
            .is_err()
        );
    }
    #[tokio::test]
    async fn chown_rejects_links_and_allows_confined_api_owner() {
        use std::os::unix::fs::symlink;
        let uid = unsafe { libc::geteuid() };
        let gid = unsafe { libc::getegid() };
        if uid == 0 || gid == 0 || api_primary_gid(uid) != Some(gid) {
            return;
        }
        let temp = tempfile::tempdir().unwrap();
        let root = temp.path().join("root");
        std::fs::create_dir(&root).unwrap();
        let target = root.join("owned.txt");
        std::fs::write(&target, "data").unwrap();
        symlink("owned.txt", root.join("link")).unwrap();
        let p = crate::authorization::test_policy(uid, root);
        execute(
            Operation::Chown {
                path: "owned.txt".into(),
                uid,
                gid,
                recursive: false,
            },
            &p,
            "tester",
        )
        .await
        .unwrap();
        assert!(
            execute(
                Operation::Chown {
                    path: "link".into(),
                    uid,
                    gid,
                    recursive: false,
                },
                &p,
                "tester",
            )
            .await
            .is_err()
        );
    }
    #[tokio::test]
    async fn recursive_chmod_and_new_operation_policy_gates_work() {
        use std::os::unix::fs::PermissionsExt;
        let temp = tempfile::tempdir().unwrap();
        let root = temp.path().join("root");
        std::fs::create_dir_all(root.join("app/sub")).unwrap();
        std::fs::write(root.join("app/sub/cfg.conf"), "x").unwrap();
        std::fs::set_permissions(
            root.join("app/sub/cfg.conf"),
            std::fs::Permissions::from_mode(0o600),
        )
        .unwrap();

        let mut p = policy();
        p.file_root = root.clone();
        let res = execute(
            Operation::Chmod {
                path: "app".into(),
                mode: 0o640,
                recursive: true,
            },
            &p,
            "tester",
        )
        .await
        .unwrap()
        .unwrap();
        assert_eq!(res["updated_count"], 3);
        assert_eq!(
            std::fs::metadata(root.join("app/sub/cfg.conf"))
                .unwrap()
                .permissions()
                .mode()
                & 0o777,
            0o640
        );
        assert_eq!(
            std::fs::metadata(root.join("app/sub"))
                .unwrap()
                .permissions()
                .mode()
                & 0o777,
            0o750
        );

        let hold = Operation::SetPackageHold {
            package: "curl".into(),
            hold: true,
        };
        let unattended = Operation::ConfigureUnattendedUpgrades {
            config: linuxpilot_shared::UnattendedUpgradesConfig {
                enabled: true,
                origins_mode: linuxpilot_shared::UnattendedOriginsMode::SecurityOnly,
                auto_reboot: false,
                auto_reboot_time: None,
                remove_unused_dependencies: true,
                remove_unused_kernel_packages: false,
                autoclean_interval_days: 7,
            },
        };
        let net_profile = Operation::NetworkProfile {
            profile: linuxpilot_shared::NetworkProfileSpec {
                interface: "eth0".into(),
                dhcp4: true,
                dhcp6: false,
                addresses: vec![],
                gateway4: None,
                gateway6: None,
                nameservers: vec![],
                search_domains: vec![],
                mtu: None,
            },
            delete: false,
            rollback_seconds: Some(60),
        };
        assert!(validate(&hold, &p, "tester").is_ok());
        assert!(validate(&unattended, &p, "tester").is_ok());
        assert!(validate(&net_profile, &p, "tester").is_ok());

        p.package_management = false;
        p.network_management = false;
        assert!(validate(&hold, &p, "tester").is_err());
        assert!(validate(&unattended, &p, "tester").is_err());
        assert!(validate(&net_profile, &p, "tester").is_err());
    }
}
