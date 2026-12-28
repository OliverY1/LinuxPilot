pub mod notify;
pub mod secret;
pub mod sync;

use serde::{Deserialize, Serialize};
use std::collections::HashSet;

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum AclSubjectType {
    User,
    Group,
    Mask,
    Other,
}
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct AclEntry {
    pub subject_type: AclSubjectType,
    #[serde(default)]
    pub subject: Option<String>,
    pub read: bool,
    pub write: bool,
    pub execute: bool,
}

/// The only operations accepted by the privileged boundary. No shell input.
#[derive(Clone, Serialize, Deserialize)]
#[serde(tag = "operation", rename_all = "snake_case", deny_unknown_fields)]
pub enum Operation {
    CreateUser {
        username: String,
    },
    LockUser {
        username: String,
        locked: bool,
    },
    ModifyUser {
        username: String,
        #[serde(default)]
        shell: Option<String>,
        #[serde(default)]
        comment: Option<String>,
    },
    SetUserExpiry {
        username: String,
        #[serde(default)]
        expire_date: Option<String>,
    },
    DeleteUser {
        username: String,
        #[serde(default)]
        remove_home: bool,
    },
    SetPassword {
        username: String,
        password: String,
    },
    ListSshKeys {
        username: String,
    },
    AddSshKey {
        username: String,
        public_key: String,
    },
    RemoveSshKey {
        username: String,
        public_key: String,
    },
    /// Grants or removes server administrator rights: membership of the
    /// helper's configured administrator group (`sudo` on Debian).
    SetAdministrator {
        username: String,
        enabled: bool,
    },
    CreateGroup {
        name: String,
    },
    RenameGroup {
        name: String,
        new_name: String,
    },
    DeleteGroup {
        name: String,
    },
    GroupMember {
        group: String,
        username: String,
        add: bool,
    },
    Service {
        name: String,
        action: ServiceAction,
    },
    Signal {
        pid: u32,
        start_time: u64,
        signal: ProcessSignal,
    },
    Chmod {
        path: String,
        mode: u32,
        #[serde(default)]
        recursive: bool,
    },
    Chown {
        path: String,
        uid: u32,
        gid: u32,
        #[serde(default)]
        recursive: bool,
    },
    SetAcl {
        path: String,
        entries: Vec<AclEntry>,
        #[serde(default)]
        recursive: bool,
    },
    /// An APT transaction. The helper simulates it first and refuses it if it
    /// would remove a protected package or any package not in `allow_removals`
    /// (the removals the administrator saw in the preview), then runs it as a
    /// transient systemd unit and returns its transaction id.
    Packages {
        action: PackageAction,
        #[serde(default)]
        packages: Vec<String>,
        #[serde(default)]
        allow_removals: Vec<String>,
    },
    /// Place or remove an APT hold (`apt-mark hold` / `apt-mark unhold`) on a package.
    SetPackageHold {
        package: String,
        hold: bool,
    },
    /// Write and validate `/etc/apt/apt.conf.d/99linuxpilot-unattended-upgrades`.
    ConfigureUnattendedUpgrades {
        config: UnattendedUpgradesConfig,
    },
    /// Enable or disable a third-party APT repository drop-in under
    /// `/etc/apt/sources.list.d/` without bypassing GPG verification.
    SetAptSource {
        file: String,
        enabled: bool,
    },
    /// Mount, unmount, remount read-only, or discard-trim a configured or active filesystem mount.
    StorageMount {
        target: String,
        action: StorageMountAction,
    },
    /// A UFW firewall change protected by a timed dead-man's-switch rollback.
    Firewall {
        change: FirewallChange,
        #[serde(default)]
        rollback_seconds: Option<u32>,
    },
    /// Typed OpenSSH server overrides written to `/etc/ssh/sshd_config.d/00-linuxpilot.conf`,
    /// validated with `sshd -t` before reload and protected by a timed rollback.
    SshConfig {
        settings: SshConfigUpdate,
        #[serde(default)]
        rollback_seconds: Option<u32>,
    },
    /// A runtime `iproute2` network interface, address, MTU or route change
    /// protected by a timed dead-man's-switch rollback.
    Network {
        change: NetworkChange,
        #[serde(default)]
        rollback_seconds: Option<u32>,
    },
    /// Author or delete a persistent network interface drop-in (`netplan`,
    /// `systemd-networkd`, or `ifupdown`) protected by a timed rollback.
    NetworkProfile {
        profile: NetworkProfileSpec,
        #[serde(default)]
        delete: bool,
        #[serde(default)]
        rollback_seconds: Option<u32>,
    },
    /// Confirm a pending timed rollback so its changes become permanent.
    ConfirmRollback {
        domain: RollbackDomain,
        id: String,
    },
    /// Immediately revert a pending timed rollback before its deadline expires.
    RevertRollback {
        domain: RollbackDomain,
        id: String,
    },
    /// Lifecycle action on a Docker container (opt-in `docker_management` policy).
    DockerContainer {
        container: String,
        action: DockerAction,
    },
    /// Read bounded logs from a Docker container via the helper.
    DockerLogs {
        container: String,
        tail: u16,
    },
    /// Create or update a LinuxPilot-managed systemd user timer (`linuxpilot-job-<name>`).
    SchedulerUpsert {
        job: ScheduledJobSpec,
    },
    /// Enable, disable, trigger or delete a LinuxPilot-managed systemd timer.
    SchedulerAction {
        name: String,
        action: SchedulerJobAction,
    },
}
// Password-bearing and key-bearing variants must stay safe in debug tracing.
impl std::fmt::Debug for Operation {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Operation")
            .field("permission", &self.permission())
            .field("target", &self.target())
            .finish_non_exhaustive()
    }
}
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ServiceAction {
    Start,
    Stop,
    Restart,
    Reload,
    Enable,
    Disable,
}
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum PackageAction {
    /// `apt-get update`: download fresh package lists.
    Refresh,
    /// `apt-get upgrade`: upgrade installed packages; never removes or adds packages.
    Upgrade,
    /// `apt-get install`: install or upgrade the named packages.
    Install,
    /// `apt-get remove`: remove the named packages, keeping their configuration.
    Remove,
    /// `apt-get purge`: remove the named packages and their configuration.
    Purge,
    /// `dpkg --configure -a`: finish an interrupted dpkg run.
    Repair,
}
impl PackageAction {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Refresh => "refresh",
            Self::Upgrade => "upgrade",
            Self::Install => "install",
            Self::Remove => "remove",
            Self::Purge => "purge",
            Self::Repair => "repair",
        }
    }
    /// Whether the action takes package names.
    pub fn names_packages(self) -> bool {
        matches!(self, Self::Install | Self::Remove | Self::Purge)
    }
}
/// Packages no transaction may remove: they keep LinuxPilot, package
/// management, sign-in and remote access working. The helper policy can add more.
pub const PROTECTED_PACKAGES: &[&str] = &[
    "linuxpilot",
    "apt",
    "dpkg",
    "libc6",
    "base-files",
    "base-passwd",
    "bash",
    "coreutils",
    "init",
    "init-system-helpers",
    "systemd",
    "systemd-sysv",
    "libsystemd0",
    "dbus",
    "sudo",
    "login",
    "passwd",
    "libpam0g",
    "libpam-modules",
    "libpam-modules-bin",
    "libpam-runtime",
    "openssh-server",
];
/// Most packages one transaction may name.
pub const MAX_TRANSACTION_PACKAGES: usize = 20;
/// Most removals a transaction may approve.
pub const MAX_ALLOWED_REMOVALS: usize = 500;
/// Debian package names (Debian Policy 5.6.1), optionally with an
/// architecture qualifier such as `libc6:arm64`.
pub fn valid_package_name(name: &str) -> bool {
    let (base, arch) = match name.split_once(':') {
        Some((base, arch)) => (base, Some(arch)),
        None => (name, None),
    };
    let base_ok = base.len() >= 2
        && base.len() <= 128
        && base.as_bytes()[0].is_ascii_alphanumeric()
        && base
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b"+.-".contains(&b));
    let arch_ok = arch.is_none_or(|a| {
        !a.is_empty()
            && a.len() <= 32
            && a.bytes()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
    });
    base_ok && arch_ok
}
/// Transient unit names of package transactions: `linuxpilot-apt-` and 16
/// lowercase hex digits. Nothing else may be queried or released.
pub fn valid_transaction_id(id: &str) -> bool {
    id.strip_prefix("linuxpilot-apt-").is_some_and(|hex| {
        hex.len() == 16
            && hex
                .bytes()
                .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
    })
}
/// Primary OS APT repository files that LinuxPilot refuses to disable so core
/// Debian/Ubuntu security updates remain active.
pub const PROTECTED_APT_SOURCE_FILES: &[&str] = &[
    "sources.list",
    "debian.sources",
    "ubuntu.sources",
    "official-package-repositories.list",
    "official-package-repositories.sources",
];
pub fn is_protected_apt_source_file(file: &str) -> bool {
    PROTECTED_APT_SOURCE_FILES.contains(&file)
}
/// Drop-in filename under `/etc/apt/sources.list.d/` ending in `.list` or `.sources`.
pub fn valid_apt_source_file(file: &str) -> bool {
    (6..=128).contains(&file.len())
        && !file.starts_with(['.', '-'])
        && !file.contains("..")
        && (file.ends_with(".list") || file.ends_with(".sources"))
        && file
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"._-".contains(&b))
}
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum UnattendedOriginsMode {
    SecurityOnly,
    AllUpdates,
}
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct UnattendedUpgradesConfig {
    pub enabled: bool,
    pub origins_mode: UnattendedOriginsMode,
    pub auto_reboot: bool,
    #[serde(default)]
    pub auto_reboot_time: Option<String>,
    pub remove_unused_dependencies: bool,
    pub remove_unused_kernel_packages: bool,
    pub autoclean_interval_days: u16,
}
pub fn valid_reboot_time(value: &str) -> bool {
    let b = value.as_bytes();
    if b.len() != 5
        || b[2] != b':'
        || !b[0].is_ascii_digit()
        || !b[1].is_ascii_digit()
        || !b[3].is_ascii_digit()
        || !b[4].is_ascii_digit()
    {
        return false;
    }
    let Ok(hour) = value[0..2].parse::<u8>() else {
        return false;
    };
    let Ok(min) = value[3..5].parse::<u8>() else {
        return false;
    };
    hour <= 23 && min <= 59
}
impl UnattendedUpgradesConfig {
    pub fn validate(&self) -> Result<(), &'static str> {
        if self.autoclean_interval_days > 365 {
            return Err("Autoclean interval must be between 0 and 365 days");
        }
        if let Some(t) = &self.auto_reboot_time
            && !valid_reboot_time(t)
        {
            return Err("Automatic reboot time must be HH:MM in 24-hour format");
        }
        Ok(())
    }
}
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum StorageMountAction {
    Mount,
    Unmount,
    RemountRo,
    Fstrim,
}
impl StorageMountAction {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Mount => "mount",
            Self::Unmount => "unmount",
            Self::RemountRo => "remount_ro",
            Self::Fstrim => "fstrim",
        }
    }
}
/// Core OS mount points that LinuxPilot refuses to unmount or remount read-only.
pub const PROTECTED_MOUNT_TARGETS: &[&str] = &[
    "/",
    "/boot",
    "/boot/efi",
    "/bin",
    "/sbin",
    "/lib",
    "/lib64",
    "/etc",
    "/usr",
    "/var",
    "/var/log",
    "/var/lib/linuxpilot",
    "/srv/linuxpilot/files",
    "/home",
    "/root",
    "/tmp",
    "/proc",
    "/sys",
    "/dev",
    "/run",
    "/snap",
];
/// Core OS directory subtrees whose child mounts are also protected.
const PROTECTED_MOUNT_SUBTREES: &[&str] = &[
    "/boot/",
    "/etc/",
    "/usr/",
    "/proc/",
    "/sys/",
    "/dev/",
    "/run/",
    "/var/lib/linuxpilot/",
    "/srv/linuxpilot/files/",
];
pub fn is_protected_mount_target(path: &str) -> bool {
    let parts: Vec<&str> = path
        .split('/')
        .filter(|s| !s.is_empty() && *s != ".")
        .collect();
    let normalized = if parts.is_empty() {
        "/".to_string()
    } else {
        format!("/{}", parts.join("/"))
    };
    PROTECTED_MOUNT_TARGETS.contains(&normalized.as_str())
        || PROTECTED_MOUNT_SUBTREES
            .iter()
            .any(|prefix| normalized.starts_with(prefix))
}
/// Clean absolute mount path (no traversal, whitespace, control characters, or shell characters).
pub fn valid_mount_target(path: &str) -> bool {
    !path.is_empty()
        && path.len() <= 256
        && path.starts_with('/')
        && (path == "/" || !path.ends_with('/'))
        && (path == "/"
            || path
                .split('/')
                .skip(1)
                .all(|seg| !seg.is_empty() && seg != "." && seg != ".."))
        && path
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"/_.-+".contains(&b))
}
/// Decodes standard single-pass octal escapes used in `/etc/fstab` and `/proc/mounts`
/// (`\040` space, `\011` tab, `\012` newline, `\134` backslash).
pub fn unescape_fstab_field(field: &str) -> String {
    let bytes = field.as_bytes();
    let mut out = String::with_capacity(field.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'\\' && i + 3 < bytes.len() {
            match &bytes[i + 1..i + 4] {
                b"040" => {
                    out.push(' ');
                    i += 4;
                    continue;
                }
                b"011" => {
                    out.push('\t');
                    i += 4;
                    continue;
                }
                b"012" => {
                    out.push('\n');
                    i += 4;
                    continue;
                }
                b"134" => {
                    out.push('\\');
                    i += 4;
                    continue;
                }
                _ => {}
            }
        }
        let ch = field[i..].chars().next().unwrap();
        out.push(ch);
        i += ch.len_utf8();
    }
    out
}
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ProcessSignal {
    Terminate,
    Kill,
    Hangup,
}
/// Rollback-guarded configuration domains.
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum RollbackDomain {
    Firewall,
    Ssh,
    Network,
    NetworkProfile,
}
impl RollbackDomain {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Firewall => "firewall",
            Self::Ssh => "ssh",
            Self::Network => "network",
            Self::NetworkProfile => "network_profile",
        }
    }
    pub fn from_str_name(value: &str) -> Option<Self> {
        match value {
            "firewall" => Some(Self::Firewall),
            "ssh" => Some(Self::Ssh),
            "network" => Some(Self::Network),
            "network_profile" => Some(Self::NetworkProfile),
            _ => None,
        }
    }
    pub fn unit_base(self) -> &'static str {
        match self {
            Self::Firewall => "linuxpilot-rollback-firewall",
            Self::Ssh => "linuxpilot-rollback-ssh",
            Self::Network => "linuxpilot-rollback-network",
            Self::NetworkProfile => "linuxpilot-rollback-network-profile",
        }
    }
    pub fn timer_unit(self) -> &'static str {
        match self {
            Self::Firewall => "linuxpilot-rollback-firewall.timer",
            Self::Ssh => "linuxpilot-rollback-ssh.timer",
            Self::Network => "linuxpilot-rollback-network.timer",
            Self::NetworkProfile => "linuxpilot-rollback-network-profile.timer",
        }
    }
    pub fn service_unit(self) -> &'static str {
        match self {
            Self::Firewall => "linuxpilot-rollback-firewall.service",
            Self::Ssh => "linuxpilot-rollback-ssh.service",
            Self::Network => "linuxpilot-rollback-network.service",
            Self::NetworkProfile => "linuxpilot-rollback-network-profile.service",
        }
    }
}
pub const DEFAULT_ROLLBACK_SECONDS: u32 = 60;
pub const MIN_ROLLBACK_SECONDS: u32 = 30;
pub const MAX_ROLLBACK_SECONDS: u32 = 300;
/// Rollback identifiers are 16 lowercase hex digits.
pub fn valid_rollback_id(id: &str) -> bool {
    id.len() == 16
        && id
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}
pub fn valid_rollback_seconds(seconds: Option<u32>) -> bool {
    seconds.is_none_or(|s| (MIN_ROLLBACK_SECONDS..=MAX_ROLLBACK_SECONDS).contains(&s))
}
/// Metadata for a pending timed rollback awaiting administrator confirmation.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct PendingRollback {
    pub id: String,
    pub domain: RollbackDomain,
    pub summary: String,
    pub created_at: i64,
    pub deadline: i64,
    pub timeout_seconds: u32,
}
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum FirewallRuleAction {
    Allow,
    Deny,
    Reject,
    Limit,
}
impl FirewallRuleAction {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Allow => "allow",
            Self::Deny => "deny",
            Self::Reject => "reject",
            Self::Limit => "limit",
        }
    }
}
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum FirewallDirection {
    In,
    Out,
}
impl FirewallDirection {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::In => "in",
            Self::Out => "out",
        }
    }
}
fn default_direction_in() -> FirewallDirection {
    FirewallDirection::In
}
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum FirewallProtocol {
    Any,
    Tcp,
    Udp,
}
impl FirewallProtocol {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Any => "any",
            Self::Tcp => "tcp",
            Self::Udp => "udp",
        }
    }
}
fn default_protocol_any() -> FirewallProtocol {
    FirewallProtocol::Any
}
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum FirewallDefaultPolicy {
    Allow,
    Deny,
    Reject,
}
impl FirewallDefaultPolicy {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Allow => "allow",
            Self::Deny => "deny",
            Self::Reject => "reject",
        }
    }
}
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum FirewallLogging {
    Off,
    Low,
    Medium,
    High,
    Full,
}
impl FirewallLogging {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Off => "off",
            Self::Low => "low",
            Self::Medium => "medium",
            Self::High => "high",
            Self::Full => "full",
        }
    }
}
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(tag = "action", rename_all = "snake_case", deny_unknown_fields)]
pub enum FirewallChange {
    Enable,
    Disable,
    SetDefaults {
        incoming: FirewallDefaultPolicy,
        outgoing: FirewallDefaultPolicy,
    },
    SetLogging {
        level: FirewallLogging,
    },
    AddRule {
        rule_action: FirewallRuleAction,
        #[serde(default = "default_direction_in")]
        direction: FirewallDirection,
        port: String,
        #[serde(default = "default_protocol_any")]
        protocol: FirewallProtocol,
        #[serde(default)]
        from: Option<String>,
        #[serde(default)]
        comment: Option<String>,
    },
    DeleteRule {
        number: u32,
    },
}
/// Validate a single TCP/UDP port (`1..=65535`) or port range (`start:end`).
/// UFW requires an explicit `tcp` or `udp` protocol for port ranges.
pub fn valid_firewall_port(port: &str, protocol: FirewallProtocol) -> bool {
    if port.is_empty() || port.len() > 11 || !port.bytes().all(|b| b.is_ascii_digit() || b == b':')
    {
        return false;
    }
    if let Some((start, end)) = port.split_once(':') {
        if end.contains(':') || protocol == FirewallProtocol::Any {
            return false;
        }
        let (Ok(a), Ok(b)) = (start.parse::<u16>(), end.parse::<u16>()) else {
            return false;
        };
        a >= 1 && a < b
    } else {
        port.parse::<u16>().is_ok_and(|p| p >= 1)
    }
}
/// Validate an IPv4/IPv6 host address or CIDR block (`addr/prefix`).
pub fn valid_ip_or_cidr(value: &str) -> bool {
    if value.is_empty() || value.len() > 49 || value.bytes().any(|b| b.is_ascii_whitespace()) {
        return false;
    }
    if let Some((ip_str, prefix_str)) = value.split_once('/') {
        if prefix_str.is_empty() || !prefix_str.bytes().all(|b| b.is_ascii_digit()) {
            return false;
        }
        let Ok(prefix) = prefix_str.parse::<u8>() else {
            return false;
        };
        match ip_str.parse::<std::net::IpAddr>() {
            Ok(std::net::IpAddr::V4(_)) => prefix <= 32,
            Ok(std::net::IpAddr::V6(_)) => prefix <= 128,
            Err(_) => false,
        }
    } else {
        value.parse::<std::net::IpAddr>().is_ok()
    }
}
pub fn valid_firewall_comment(comment: &str) -> bool {
    !comment.is_empty()
        && comment.len() <= 64
        && !comment.starts_with('-')
        && comment
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b" ._-:/()".contains(&b))
}
/// Typed runtime network interface, address, MTU or static route change.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(tag = "action", rename_all = "snake_case", deny_unknown_fields)]
pub enum NetworkChange {
    SetLinkState {
        interface: String,
        up: bool,
    },
    SetMtu {
        interface: String,
        mtu: u32,
    },
    AddAddress {
        interface: String,
        cidr: String,
    },
    DeleteAddress {
        interface: String,
        cidr: String,
    },
    AddRoute {
        destination: String,
        #[serde(default)]
        gateway: Option<String>,
        interface: String,
        #[serde(default)]
        metric: Option<u32>,
    },
    DeleteRoute {
        destination: String,
        #[serde(default)]
        gateway: Option<String>,
        interface: String,
        #[serde(default)]
        metric: Option<u32>,
    },
}
/// Validate a modifiable Linux network interface name (1..=15 chars, never `lo`).
pub fn valid_network_interface(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 15
        && !matches!(name, "lo" | "all" | "default" | "." | "..")
        && !name.contains("..")
        && name.as_bytes()[0].is_ascii_alphanumeric()
        && name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"._-".contains(&b))
}
pub fn valid_search_domain(domain: &str) -> bool {
    (1..=253).contains(&domain.len())
        && !domain.starts_with(['.', '-'])
        && !domain.ends_with(['.', '-'])
        && !domain.contains("..")
        && domain.split('.').all(|label| {
            !label.is_empty()
                && label.len() <= 63
                && !label.starts_with('-')
                && !label.ends_with('-')
                && label
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'-')
        })
}
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum PersistentNetworkBackend {
    Netplan,
    SystemdNetworkd,
    Ifupdown,
    NetworkManager,
    Unknown,
}
impl PersistentNetworkBackend {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Netplan => "netplan",
            Self::SystemdNetworkd => "systemd_networkd",
            Self::Ifupdown => "ifupdown",
            Self::NetworkManager => "network_manager",
            Self::Unknown => "unknown",
        }
    }
    pub fn from_backend_str(value: &str) -> Self {
        match value {
            "netplan" => Self::Netplan,
            "systemd-networkd" | "systemd_networkd" => Self::SystemdNetworkd,
            "ifupdown" => Self::Ifupdown,
            "networkmanager" | "network_manager" => Self::NetworkManager,
            _ => Self::Unknown,
        }
    }
}
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct NetworkProfileSpec {
    pub interface: String,
    pub dhcp4: bool,
    pub dhcp6: bool,
    #[serde(default)]
    pub addresses: Vec<String>,
    #[serde(default)]
    pub gateway4: Option<String>,
    #[serde(default)]
    pub gateway6: Option<String>,
    #[serde(default)]
    pub nameservers: Vec<String>,
    #[serde(default)]
    pub search_domains: Vec<String>,
    #[serde(default)]
    pub mtu: Option<u32>,
}
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct ManagedNetworkProfile {
    pub interface: String,
    pub backend: PersistentNetworkBackend,
    pub file_path: String,
    pub content: String,
    pub spec: Option<NetworkProfileSpec>,
}
impl NetworkProfileSpec {
    pub fn validate(&self, delete: bool) -> Result<(), &'static str> {
        if !valid_network_interface(&self.interface) {
            return Err("Invalid or protected network interface name");
        }
        if delete {
            return Ok(());
        }
        if !self.dhcp4 && !self.dhcp6 && self.addresses.is_empty() {
            return Err("Enable DHCPv4, DHCPv6, or provide at least one static CIDR address");
        }
        if self.addresses.len() > 16 {
            return Err("Provide at most 16 static CIDR addresses");
        }
        if self.addresses.iter().any(|a| !valid_interface_cidr(a)) {
            return Err(
                "Address must be a non-loopback, non-link-local IPv4/IPv6 CIDR (e.g. 192.168.1.50/24)",
            );
        }
        let has_v4_addr = self.addresses.iter().any(|a| {
            a.split_once('/')
                .and_then(|(ip, _)| ip.parse::<std::net::IpAddr>().ok())
                .is_some_and(|ip| ip.is_ipv4())
        });
        let has_v6_addr = self.addresses.iter().any(|a| {
            a.split_once('/')
                .and_then(|(ip, _)| ip.parse::<std::net::IpAddr>().ok())
                .is_some_and(|ip| ip.is_ipv6())
        });
        if let Some(gw4) = &self.gateway4 {
            let Ok(std::net::IpAddr::V4(v4)) = gw4.parse::<std::net::IpAddr>() else {
                return Err("IPv4 gateway must be a valid IPv4 address");
            };
            if v4.is_unspecified() || v4.is_loopback() || v4.is_multicast() {
                return Err("IPv4 gateway must be a unicast non-loopback address");
            }
            if self.dhcp4 || !has_v4_addr {
                return Err(
                    "IPv4 gateway requires at least one static IPv4 address and DHCPv4 disabled",
                );
            }
        }
        if let Some(gw6) = &self.gateway6 {
            let Ok(std::net::IpAddr::V6(v6)) = gw6.parse::<std::net::IpAddr>() else {
                return Err("IPv6 gateway must be a valid IPv6 address");
            };
            if v6.is_unspecified()
                || v6.is_loopback()
                || v6.is_multicast()
                || is_ipv6_link_local(v6)
            {
                return Err("IPv6 gateway must be a unicast non-link-local address");
            }
            if self.dhcp6 || !has_v6_addr {
                return Err(
                    "IPv6 gateway requires at least one static IPv6 address and DHCPv6 disabled",
                );
            }
        }
        if self.nameservers.len() > 8 {
            return Err("Provide at most 8 DNS nameservers");
        }
        for ns in &self.nameservers {
            let Ok(ip) = ns.parse::<std::net::IpAddr>() else {
                return Err("DNS nameservers must be valid IPv4 or IPv6 addresses");
            };
            if ip.is_unspecified() || ip.is_multicast() {
                return Err("DNS nameserver cannot be unspecified or multicast");
            }
        }
        if self.search_domains.len() > 6 {
            return Err("Provide at most 6 DNS search domains");
        }
        if self.search_domains.iter().any(|d| !valid_search_domain(d)) {
            return Err("Invalid DNS search domain");
        }
        if let Some(mtu) = self.mtu
            && !(576..=9000).contains(&mtu)
        {
            return Err("MTU must be between 576 and 9000 bytes");
        }
        Ok(())
    }
}
pub fn network_profile_path(
    backend: PersistentNetworkBackend,
    interface: &str,
) -> Option<(&'static str, String)> {
    if !valid_network_interface(interface) {
        return None;
    }
    match backend {
        PersistentNetworkBackend::Netplan => {
            Some(("/etc/netplan", format!("99-linuxpilot-{interface}.yaml")))
        }
        PersistentNetworkBackend::SystemdNetworkd => Some((
            "/etc/systemd/network",
            format!("00-linuxpilot-{interface}.network"),
        )),
        PersistentNetworkBackend::Ifupdown => {
            if interface.contains('.') {
                return None;
            }
            Some((
                "/etc/network/interfaces.d",
                format!("99-linuxpilot-{interface}"),
            ))
        }
        PersistentNetworkBackend::NetworkManager => Some((
            "/etc/NetworkManager/system-connections",
            format!("99-linuxpilot-{interface}.nmconnection"),
        )),
        PersistentNetworkBackend::Unknown => None,
    }
}
/// Deterministic RFC 4122 UUIDv5 for a LinuxPilot-managed NetworkManager profile.
pub fn nm_connection_uuid(interface: &str) -> String {
    const NS: [u8; 16] = [
        0x7a, 0x4d, 0x3b, 0x2e, 0x19, 0x5c, 0x4f, 0x81, 0xa2, 0x64, 0x90, 0x11, 0x5e, 0x3a, 0x7c,
        0x01,
    ];
    let mut data = Vec::with_capacity(NS.len() + interface.len());
    data.extend_from_slice(&NS);
    data.extend_from_slice(interface.as_bytes());
    let mut h: [u32; 5] = [0x67452301, 0xEFCDAB89, 0x98BADCFE, 0x10325476, 0xC3D2E1F0];
    let bit_len = (data.len() as u64).wrapping_mul(8);
    data.push(0x80);
    while data.len() % 64 != 56 {
        data.push(0);
    }
    data.extend_from_slice(&bit_len.to_be_bytes());
    for chunk in data.as_chunks::<64>().0 {
        let mut w = [0u32; 80];
        for (i, word) in chunk.as_chunks::<4>().0.iter().enumerate() {
            w[i] = u32::from_be_bytes(*word);
        }
        for i in 16..80 {
            w[i] = (w[i - 3] ^ w[i - 8] ^ w[i - 14] ^ w[i - 16]).rotate_left(1);
        }
        let (mut a, mut b, mut c, mut d, mut e) = (h[0], h[1], h[2], h[3], h[4]);
        for (i, &wi) in w.iter().enumerate() {
            let (f, k) = match i {
                0..=19 => ((b & c) | ((!b) & d), 0x5A827999),
                20..=39 => (b ^ c ^ d, 0x6ED9EBA1),
                40..=59 => ((b & c) | (b & d) | (c & d), 0x8F1BBCDC),
                _ => (b ^ c ^ d, 0xCA62C1D6),
            };
            let t = a
                .rotate_left(5)
                .wrapping_add(f)
                .wrapping_add(e)
                .wrapping_add(k)
                .wrapping_add(wi);
            e = d;
            d = c;
            c = b.rotate_left(30);
            b = a;
            a = t;
        }
        h[0] = h[0].wrapping_add(a);
        h[1] = h[1].wrapping_add(b);
        h[2] = h[2].wrapping_add(c);
        h[3] = h[3].wrapping_add(d);
        h[4] = h[4].wrapping_add(e);
    }
    let mut b = [0u8; 16];
    for i in 0..4 {
        b[i * 4..i * 4 + 4].copy_from_slice(&h[i].to_be_bytes());
    }
    b[6] = (b[6] & 0x0f) | 0x50;
    b[8] = (b[8] & 0x3f) | 0x80;
    format!(
        "{:02x}{:02x}{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}{:02x}{:02x}{:02x}{:02x}",
        b[0],
        b[1],
        b[2],
        b[3],
        b[4],
        b[5],
        b[6],
        b[7],
        b[8],
        b[9],
        b[10],
        b[11],
        b[12],
        b[13],
        b[14],
        b[15]
    )
}
pub fn expected_dropin_path(backend: PersistentNetworkBackend, interface: &str) -> Option<String> {
    let (dir, file) = network_profile_path(backend, interface)?;
    Some(format!("{dir}/{file}"))
}
pub fn render_network_profile(
    backend: PersistentNetworkBackend,
    spec: &NetworkProfileSpec,
) -> Result<String, &'static str> {
    spec.validate(false)?;
    match backend {
        PersistentNetworkBackend::Netplan => {
            let mut out = String::from("# Managed by LinuxPilot — do not edit manually\n");
            out.push_str("network:\n  version: 2\n  ethernets:\n");
            out.push_str(&format!("    {}:\n", spec.interface));
            out.push_str(&format!("      dhcp4: {}\n", spec.dhcp4));
            out.push_str(&format!("      dhcp6: {}\n", spec.dhcp6));
            if !spec.addresses.is_empty() {
                out.push_str("      addresses:\n");
                for addr in &spec.addresses {
                    out.push_str(&format!("        - {addr}\n"));
                }
            }
            if spec.gateway4.is_some() || spec.gateway6.is_some() {
                out.push_str("      routes:\n");
                if let Some(gw4) = &spec.gateway4 {
                    out.push_str("        - to: default\n");
                    out.push_str(&format!("          via: {gw4}\n"));
                }
                if let Some(gw6) = &spec.gateway6 {
                    out.push_str("        - to: default\n");
                    out.push_str(&format!("          via: {gw6}\n"));
                }
            }
            if !spec.nameservers.is_empty() || !spec.search_domains.is_empty() {
                out.push_str("      nameservers:\n");
                if !spec.nameservers.is_empty() {
                    out.push_str("        addresses:\n");
                    for ns in &spec.nameservers {
                        out.push_str(&format!("          - {ns}\n"));
                    }
                }
                if !spec.search_domains.is_empty() {
                    out.push_str("        search:\n");
                    for d in &spec.search_domains {
                        out.push_str(&format!("          - {d}\n"));
                    }
                }
            }
            if let Some(mtu) = spec.mtu {
                out.push_str(&format!("      mtu: {mtu}\n"));
            }
            Ok(out)
        }
        PersistentNetworkBackend::SystemdNetworkd => {
            let mut out = String::from("# Managed by LinuxPilot — do not edit manually\n");
            out.push_str("[Match]\n");
            out.push_str(&format!("Name={}\n\n", spec.interface));
            out.push_str("[Network]\n");
            let dhcp = match (spec.dhcp4, spec.dhcp6) {
                (true, true) => "yes",
                (true, false) => "ipv4",
                (false, true) => "ipv6",
                (false, false) => "no",
            };
            out.push_str(&format!("DHCP={dhcp}\n"));
            for addr in &spec.addresses {
                out.push_str(&format!("Address={addr}\n"));
            }
            if let Some(gw4) = &spec.gateway4 {
                out.push_str(&format!("Gateway={gw4}\n"));
            }
            if let Some(gw6) = &spec.gateway6 {
                out.push_str(&format!("Gateway={gw6}\n"));
            }
            for ns in &spec.nameservers {
                out.push_str(&format!("DNS={ns}\n"));
            }
            if !spec.search_domains.is_empty() {
                out.push_str(&format!("Domains={}\n", spec.search_domains.join(" ")));
            }
            if let Some(mtu) = spec.mtu {
                out.push_str(&format!("\n[Link]\nMTUBytes={mtu}\n"));
            }
            Ok(out)
        }
        PersistentNetworkBackend::Ifupdown => {
            if spec.interface.contains('.') {
                return Err(
                    "ifupdown drop-ins under /etc/network/interfaces.d do not support '.' in interface names",
                );
            }
            let mut v4_addrs = Vec::new();
            let mut v6_addrs = Vec::new();
            for addr in &spec.addresses {
                if let Some((ip, _)) = parse_cidr(addr) {
                    if ip.is_ipv4() {
                        v4_addrs.push(addr.as_str());
                    } else {
                        v6_addrs.push(addr.as_str());
                    }
                }
            }
            let emit_v4 = spec.dhcp4 || !v4_addrs.is_empty();
            let emit_v6 = spec.dhcp6 || !v6_addrs.is_empty();
            let mut out = String::from("# Managed by LinuxPilot — do not edit manually\n");
            out.push_str(&format!("auto {}\n", spec.interface));
            let mut shared_opts_emitted = false;
            if emit_v4 {
                if spec.dhcp4 {
                    out.push_str(&format!("iface {} inet dhcp\n", spec.interface));
                    for addr in &v4_addrs {
                        out.push_str(&format!(
                            "    post-up /sbin/ip addr replace {addr} dev {}\n",
                            spec.interface
                        ));
                    }
                } else {
                    out.push_str(&format!("iface {} inet static\n", spec.interface));
                    for addr in &v4_addrs {
                        out.push_str(&format!("    address {addr}\n"));
                    }
                    if let Some(gw4) = &spec.gateway4 {
                        out.push_str(&format!("    gateway {gw4}\n"));
                    }
                }
                if let Some(mtu) = spec.mtu {
                    out.push_str(&format!("    mtu {mtu}\n"));
                }
                if !spec.nameservers.is_empty() {
                    out.push_str(&format!(
                        "    dns-nameservers {}\n",
                        spec.nameservers.join(" ")
                    ));
                }
                if !spec.search_domains.is_empty() {
                    out.push_str(&format!(
                        "    dns-search {}\n",
                        spec.search_domains.join(" ")
                    ));
                }
                shared_opts_emitted = true;
            }
            if emit_v6 {
                if spec.dhcp6 {
                    out.push_str(&format!("iface {} inet6 dhcp\n", spec.interface));
                    for addr in &v6_addrs {
                        out.push_str(&format!(
                            "    post-up /sbin/ip -6 addr replace {addr} dev {}\n",
                            spec.interface
                        ));
                    }
                } else {
                    out.push_str(&format!("iface {} inet6 static\n", spec.interface));
                    for addr in &v6_addrs {
                        out.push_str(&format!("    address {addr}\n"));
                    }
                    if let Some(gw6) = &spec.gateway6 {
                        out.push_str(&format!("    gateway {gw6}\n"));
                    }
                }
                if !shared_opts_emitted {
                    if let Some(mtu) = spec.mtu {
                        out.push_str(&format!("    mtu {mtu}\n"));
                    }
                    if !spec.nameservers.is_empty() {
                        out.push_str(&format!(
                            "    dns-nameservers {}\n",
                            spec.nameservers.join(" ")
                        ));
                    }
                    if !spec.search_domains.is_empty() {
                        out.push_str(&format!(
                            "    dns-search {}\n",
                            spec.search_domains.join(" ")
                        ));
                    }
                }
            }
            Ok(out)
        }
        PersistentNetworkBackend::NetworkManager => {
            let mut v4_addrs = Vec::new();
            let mut v6_addrs = Vec::new();
            for addr in &spec.addresses {
                if let Some((ip, _)) = parse_cidr(addr) {
                    if ip.is_ipv4() {
                        v4_addrs.push(addr.as_str());
                    } else {
                        v6_addrs.push(addr.as_str());
                    }
                }
            }
            let mut v4_dns = Vec::new();
            let mut v6_dns = Vec::new();
            for ns in &spec.nameservers {
                if let Ok(ip) = ns.parse::<std::net::IpAddr>() {
                    if ip.is_ipv4() {
                        v4_dns.push(ns.as_str());
                    } else {
                        v6_dns.push(ns.as_str());
                    }
                }
            }
            let v4_method = if spec.dhcp4 {
                "auto"
            } else if !v4_addrs.is_empty() {
                "manual"
            } else {
                "disabled"
            };
            let v6_method = if spec.dhcp6 {
                "auto"
            } else if !v6_addrs.is_empty() {
                "manual"
            } else {
                "disabled"
            };
            if !v4_dns.is_empty() && v4_method == "disabled" {
                return Err(
                    "IPv4 DNS nameservers cannot be set when IPv4 is disabled in NetworkManager",
                );
            }
            if !v6_dns.is_empty() && v6_method == "disabled" {
                return Err(
                    "IPv6 DNS nameservers cannot be set when IPv6 is disabled in NetworkManager",
                );
            }
            let uuid = nm_connection_uuid(&spec.interface);
            let mut out = String::from("# Managed by LinuxPilot — do not edit manually\n");
            out.push_str("[connection]\n");
            out.push_str(&format!("id=99-linuxpilot-{}\n", spec.interface));
            out.push_str(&format!("uuid={uuid}\n"));
            out.push_str("type=ethernet\n");
            out.push_str(&format!("interface-name={}\n", spec.interface));
            out.push_str("autoconnect=true\n");
            out.push_str("autoconnect-priority=99\n");
            if let Some(mtu) = spec.mtu {
                out.push_str("\n[ethernet]\n");
                out.push_str(&format!("mtu={mtu}\n"));
            }
            out.push_str("\n[ipv4]\n");
            out.push_str(&format!("method={v4_method}\n"));
            for (i, addr) in v4_addrs.iter().enumerate() {
                if i == 0
                    && let Some(gw4) = &spec.gateway4
                {
                    out.push_str(&format!("address1={addr},{gw4}\n"));
                } else {
                    out.push_str(&format!("address{}={addr}\n", i + 1));
                }
            }
            if !v4_dns.is_empty() {
                out.push_str(&format!("dns={};\n", v4_dns.join(";")));
            }
            let search_on_v4 = v4_method != "disabled";
            if search_on_v4 && !spec.search_domains.is_empty() {
                out.push_str(&format!("dns-search={};\n", spec.search_domains.join(";")));
            }
            out.push_str("\n[ipv6]\n");
            out.push_str(&format!("method={v6_method}\n"));
            for (i, addr) in v6_addrs.iter().enumerate() {
                if i == 0
                    && let Some(gw6) = &spec.gateway6
                {
                    out.push_str(&format!("address1={addr},{gw6}\n"));
                } else {
                    out.push_str(&format!("address{}={addr}\n", i + 1));
                }
            }
            if !v6_dns.is_empty() {
                out.push_str(&format!("dns={};\n", v6_dns.join(";")));
            }
            if !search_on_v4 && !spec.search_domains.is_empty() {
                out.push_str(&format!("dns-search={};\n", spec.search_domains.join(";")));
            }
            Ok(out)
        }
        PersistentNetworkBackend::Unknown => {
            Err("Persistent profile authoring is not supported for this network backend")
        }
    }
}
fn parse_yaml_bool(val: &str) -> Option<bool> {
    match val
        .trim()
        .trim_matches(['"', '\''])
        .to_ascii_lowercase()
        .as_str()
    {
        "true" | "yes" => Some(true),
        "false" | "no" => Some(false),
        _ => None,
    }
}
pub fn parse_managed_network_profile(
    backend: PersistentNetworkBackend,
    interface: &str,
    content: &str,
) -> Option<NetworkProfileSpec> {
    if !valid_network_interface(interface) {
        return None;
    }
    let mut spec = NetworkProfileSpec {
        interface: interface.to_string(),
        dhcp4: false,
        dhcp6: false,
        addresses: Vec::new(),
        gateway4: None,
        gateway6: None,
        nameservers: Vec::new(),
        search_domains: Vec::new(),
        mtu: None,
    };
    match backend {
        PersistentNetworkBackend::Netplan => {
            let mut in_ethernets = false;
            let mut in_iface = false;
            let mut section: Option<&str> = None;
            let mut ns_section: Option<&str> = None;
            let mut saw_iface = false;
            for raw_line in content.lines() {
                let no_comment = raw_line.split('#').next().unwrap_or("");
                let trimmed = no_comment.trim();
                if trimmed.is_empty() {
                    continue;
                }
                let indent = raw_line.len() - raw_line.trim_start().len();
                if indent == 0 {
                    in_ethernets = false;
                    in_iface = false;
                    section = None;
                    ns_section = None;
                    continue;
                }
                if indent == 2 {
                    in_ethernets = trimmed == "ethernets:";
                    in_iface = false;
                    section = None;
                    ns_section = None;
                    continue;
                }
                if indent == 4 && in_ethernets {
                    let key = trimmed.trim_end_matches(':').trim_matches(['"', '\'']);
                    in_iface = key == interface;
                    if in_iface {
                        saw_iface = true;
                    }
                    section = None;
                    ns_section = None;
                    continue;
                }
                if !in_iface {
                    continue;
                }
                if indent == 6 {
                    ns_section = None;
                    if let Some((k, v)) = trimmed.split_once(':') {
                        let k = k.trim();
                        let v = v.trim();
                        match k {
                            "dhcp4" => {
                                spec.dhcp4 = parse_yaml_bool(v)?;
                                section = None;
                            }
                            "dhcp6" => {
                                spec.dhcp6 = parse_yaml_bool(v)?;
                                section = None;
                            }
                            "mtu" => {
                                spec.mtu = v.parse::<u32>().ok();
                                section = None;
                            }
                            "addresses" => section = Some("addresses"),
                            "routes" => section = Some("routes"),
                            "nameservers" => section = Some("nameservers"),
                            _ => section = None,
                        }
                    }
                    continue;
                }
                match section {
                    Some("addresses") if indent >= 8 => {
                        if let Some(item) = trimmed.strip_prefix("- ") {
                            spec.addresses
                                .push(item.trim().trim_matches(['"', '\'']).to_string());
                        }
                    }
                    Some("routes") if indent >= 8 => {
                        let rest = trimmed.strip_prefix("- ").unwrap_or(trimmed).trim();
                        if let Some(via) = rest.strip_prefix("via:") {
                            let gw = via.trim().trim_matches(['"', '\'']);
                            match gw.parse::<std::net::IpAddr>().ok()? {
                                std::net::IpAddr::V4(_) => spec.gateway4 = Some(gw.to_string()),
                                std::net::IpAddr::V6(_) => spec.gateway6 = Some(gw.to_string()),
                            }
                        }
                    }
                    Some("nameservers") if indent == 8 => {
                        ns_section = match trimmed {
                            "addresses:" => Some("addresses"),
                            "search:" => Some("search"),
                            _ => None,
                        };
                    }
                    Some("nameservers") if indent >= 10 => {
                        if let Some(item) = trimmed.strip_prefix("- ") {
                            let val = item.trim().trim_matches(['"', '\'']).to_string();
                            match ns_section {
                                Some("addresses") => spec.nameservers.push(val),
                                Some("search") => spec.search_domains.push(val),
                                _ => {}
                            }
                        }
                    }
                    _ => {}
                }
            }
            if !saw_iface {
                return None;
            }
            spec.validate(false).ok().map(|()| spec)
        }
        PersistentNetworkBackend::SystemdNetworkd => {
            let mut section = String::new();
            let mut matched_iface = false;
            for raw_line in content.lines() {
                let line = raw_line.split('#').next().unwrap_or("").trim();
                if line.is_empty() {
                    continue;
                }
                if line.starts_with('[') && line.ends_with(']') {
                    section = line[1..line.len() - 1].trim().to_string();
                    continue;
                }
                let Some((k, v)) = line.split_once('=') else {
                    continue;
                };
                let k = k.trim();
                let v = v.trim();
                match (section.as_str(), k) {
                    ("Match", "Name") => {
                        if v == interface {
                            matched_iface = true;
                        }
                    }
                    ("Network", "DHCP") => match v.to_ascii_lowercase().as_str() {
                        "yes" | "true" => {
                            spec.dhcp4 = true;
                            spec.dhcp6 = true;
                        }
                        "ipv4" => {
                            spec.dhcp4 = true;
                            spec.dhcp6 = false;
                        }
                        "ipv6" => {
                            spec.dhcp4 = false;
                            spec.dhcp6 = true;
                        }
                        "no" | "false" => {
                            spec.dhcp4 = false;
                            spec.dhcp6 = false;
                        }
                        _ => {}
                    },
                    ("Network", "Address") => spec.addresses.push(v.to_string()),
                    ("Network", "Gateway") => match v.parse::<std::net::IpAddr>().ok()? {
                        std::net::IpAddr::V4(_) => spec.gateway4 = Some(v.to_string()),
                        std::net::IpAddr::V6(_) => spec.gateway6 = Some(v.to_string()),
                    },
                    ("Network", "DNS") => {
                        for ns in v.split_whitespace() {
                            spec.nameservers.push(ns.to_string());
                        }
                    }
                    ("Network", "Domains") => {
                        for d in v.split_whitespace() {
                            spec.search_domains.push(d.to_string());
                        }
                    }
                    ("Link", "MTUBytes") => {
                        spec.mtu = v.parse::<u32>().ok();
                    }
                    _ => {}
                }
            }
            if !matched_iface {
                return None;
            }
            spec.validate(false).ok().map(|()| spec)
        }
        PersistentNetworkBackend::Ifupdown => {
            let mut active_family: Option<&str> = None;
            let mut saw_iface = false;
            for raw_line in content.lines() {
                let line = raw_line.split('#').next().unwrap_or("").trim();
                if line.is_empty() {
                    continue;
                }
                let parts: Vec<&str> = line.split_whitespace().collect();
                if parts.first() == Some(&"auto") {
                    active_family = None;
                    continue;
                }
                if parts.len() >= 4 && parts[0] == "iface" {
                    if parts[1] == interface {
                        saw_iface = true;
                        match (parts[2], parts[3]) {
                            ("inet", "dhcp") => {
                                spec.dhcp4 = true;
                                active_family = Some("inet");
                            }
                            ("inet", "static") => {
                                active_family = Some("inet");
                            }
                            ("inet6", "dhcp") => {
                                spec.dhcp6 = true;
                                active_family = Some("inet6");
                            }
                            ("inet6", "static") => {
                                active_family = Some("inet6");
                            }
                            _ => active_family = None,
                        }
                    } else {
                        active_family = None;
                    }
                    continue;
                }
                if active_family.is_none() || parts.len() < 2 {
                    continue;
                }
                match parts[0] {
                    "address" => spec.addresses.push(parts[1].to_string()),
                    "gateway" => match parts[1].parse::<std::net::IpAddr>().ok()? {
                        std::net::IpAddr::V4(_) => spec.gateway4 = Some(parts[1].to_string()),
                        std::net::IpAddr::V6(_) => spec.gateway6 = Some(parts[1].to_string()),
                    },
                    "mtu" => spec.mtu = parts[1].parse::<u32>().ok(),
                    "dns-nameservers" => {
                        for ns in &parts[1..] {
                            spec.nameservers.push((*ns).to_string());
                        }
                    }
                    "dns-search" => {
                        for d in &parts[1..] {
                            spec.search_domains.push((*d).to_string());
                        }
                    }
                    "post-up" | "up" => {
                        if let Some(pos) = parts.iter().position(|p| *p == "replace" || *p == "add")
                            && let Some(cidr) = parts.get(pos + 1)
                            && valid_interface_cidr(cidr)
                        {
                            spec.addresses.push((*cidr).to_string());
                        }
                    }
                    _ => {}
                }
            }
            if !saw_iface {
                return None;
            }
            spec.validate(false).ok().map(|()| spec)
        }
        PersistentNetworkBackend::NetworkManager => {
            let mut section = String::new();
            let mut matched_iface = false;
            for raw_line in content.lines() {
                let line = raw_line.split('#').next().unwrap_or("").trim();
                if line.is_empty() {
                    continue;
                }
                if line.starts_with('[') && line.ends_with(']') {
                    section = line[1..line.len() - 1].trim().to_string();
                    continue;
                }
                let Some((k, v)) = line.split_once('=') else {
                    continue;
                };
                let k = k.trim();
                let v = v.trim();
                match (section.as_str(), k) {
                    ("connection", "interface-name") => {
                        if v == interface {
                            matched_iface = true;
                        }
                    }
                    ("ethernet", "mtu") => {
                        spec.mtu = v.parse::<u32>().ok();
                    }
                    ("ipv4", "method") => {
                        spec.dhcp4 = v.eq_ignore_ascii_case("auto");
                    }
                    ("ipv6", "method") => {
                        spec.dhcp6 = v.eq_ignore_ascii_case("auto");
                    }
                    ("ipv4", key) if key.starts_with("address") => {
                        let (addr, gw) = match v.split_once(',') {
                            Some((a, g)) => (a.trim(), Some(g.trim())),
                            None => (v, None),
                        };
                        if !addr.is_empty() {
                            spec.addresses.push(addr.to_string());
                        }
                        if let Some(g) = gw
                            && !g.is_empty()
                        {
                            spec.gateway4 = Some(g.to_string());
                        }
                    }
                    ("ipv6", key) if key.starts_with("address") => {
                        let (addr, gw) = match v.split_once(',') {
                            Some((a, g)) => (a.trim(), Some(g.trim())),
                            None => (v, None),
                        };
                        if !addr.is_empty() {
                            spec.addresses.push(addr.to_string());
                        }
                        if let Some(g) = gw
                            && !g.is_empty()
                        {
                            spec.gateway6 = Some(g.to_string());
                        }
                    }
                    ("ipv4" | "ipv6", "dns") => {
                        for item in v.split(';').map(str::trim).filter(|s| !s.is_empty()) {
                            spec.nameservers.push(item.to_string());
                        }
                    }
                    ("ipv4" | "ipv6", "dns-search") => {
                        for item in v.split(';').map(str::trim).filter(|s| !s.is_empty()) {
                            if !spec.search_domains.iter().any(|d| d == item) {
                                spec.search_domains.push(item.to_string());
                            }
                        }
                    }
                    _ => {}
                }
            }
            if !matched_iface {
                return None;
            }
            spec.validate(false).ok().map(|()| spec)
        }
        PersistentNetworkBackend::Unknown => None,
    }
}
/// Parse a strict `<ip>/<prefix>` CIDR block.
pub fn parse_cidr(value: &str) -> Option<(std::net::IpAddr, u8)> {
    if value.is_empty() || value.len() > 49 || value.bytes().any(|b| b.is_ascii_whitespace()) {
        return None;
    }
    let (ip_str, prefix_str) = value.split_once('/')?;
    if prefix_str.is_empty() || !prefix_str.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    let prefix = prefix_str.parse::<u8>().ok()?;
    let ip = ip_str.parse::<std::net::IpAddr>().ok()?;
    let max_prefix = match ip {
        std::net::IpAddr::V4(_) => 32,
        std::net::IpAddr::V6(_) => 128,
    };
    (prefix <= max_prefix).then_some((ip, prefix))
}
fn is_ipv6_link_local(addr: std::net::Ipv6Addr) -> bool {
    (addr.segments()[0] & 0xffc0) == 0xfe80
}
/// Validate an IPv4/IPv6 CIDR assignable to a non-loopback network interface.
pub fn valid_interface_cidr(value: &str) -> bool {
    let Some((ip, prefix)) = parse_cidr(value) else {
        return false;
    };
    let canonical = ip.to_canonical();
    if prefix == 0
        || canonical.is_loopback()
        || canonical.is_unspecified()
        || canonical.is_multicast()
    {
        return false;
    }
    if let std::net::IpAddr::V6(v6) = ip
        && (is_ipv6_link_local(v6) || v6.to_ipv4_mapped().is_some())
    {
        return false;
    }
    true
}
/// Validate a route destination (`default` or strict IPv4/IPv6 CIDR).
pub fn valid_route_destination(dst: &str) -> bool {
    dst == "default" || parse_cidr(dst).is_some()
}
pub fn valid_network_change(change: &NetworkChange) -> Result<(), &'static str> {
    match change {
        NetworkChange::SetLinkState { interface, .. } => {
            if !valid_network_interface(interface) {
                return Err("Invalid or protected network interface name");
            }
        }
        NetworkChange::SetMtu { interface, mtu } => {
            if !valid_network_interface(interface) {
                return Err("Invalid or protected network interface name");
            }
            if !(576..=9000).contains(mtu) {
                return Err("MTU must be between 576 and 9000 bytes");
            }
        }
        NetworkChange::AddAddress { interface, cidr }
        | NetworkChange::DeleteAddress { interface, cidr } => {
            if !valid_network_interface(interface) {
                return Err("Invalid or protected network interface name");
            }
            if !valid_interface_cidr(cidr) {
                return Err(
                    "Address must be a non-loopback, non-link-local IPv4/IPv6 CIDR (e.g. 192.168.1.50/24)",
                );
            }
        }
        NetworkChange::AddRoute {
            destination,
            gateway,
            interface,
            metric,
        }
        | NetworkChange::DeleteRoute {
            destination,
            gateway,
            interface,
            metric,
        } => {
            if !valid_network_interface(interface) {
                return Err("Invalid or protected network interface name");
            }
            if !valid_route_destination(destination) {
                return Err("Destination must be 'default' or a valid IPv4/IPv6 CIDR");
            }
            if let Some(gw) = gateway {
                let gw_ip = gw
                    .parse::<std::net::IpAddr>()
                    .map_err(|_| "Gateway must be a valid IPv4 or IPv6 address")?;
                let gw_canonical = gw_ip.to_canonical();
                if gw_canonical.is_unspecified()
                    || gw_canonical.is_multicast()
                    || gw_canonical.is_loopback()
                    || matches!(gw_ip, std::net::IpAddr::V6(v6) if v6.to_ipv4_mapped().is_some())
                {
                    return Err("Gateway must be a unicast non-loopback IP address");
                }
                if let Some((dst_ip, _)) = parse_cidr(destination)
                    && dst_ip.is_ipv4() != gw_ip.is_ipv4()
                {
                    return Err("Route destination and gateway must use the same IP family");
                }
            }
            if let Some(m) = metric
                && *m == 0
            {
                return Err("Route metric must be at least 1");
            }
        }
    }
    Ok(())
}
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum PermitRootLogin {
    Yes,
    No,
    ProhibitPassword,
    ForcedCommandsOnly,
}
impl PermitRootLogin {
    pub fn as_sshd_value(self) -> &'static str {
        match self {
            Self::Yes => "yes",
            Self::No => "no",
            Self::ProhibitPassword => "prohibit-password",
            Self::ForcedCommandsOnly => "forced-commands-only",
        }
    }
    pub fn from_sshd_value(value: &str) -> Option<Self> {
        match value.to_ascii_lowercase().as_str() {
            "yes" => Some(Self::Yes),
            "no" => Some(Self::No),
            "prohibit-password" | "without-password" => Some(Self::ProhibitPassword),
            "forced-commands-only" => Some(Self::ForcedCommandsOnly),
            _ => None,
        }
    }
}
/// Typed OpenSSH server overrides managed in `/etc/ssh/sshd_config.d/00-linuxpilot.conf`.
/// `None` leaves a directive at the server's system default.
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct SshConfigUpdate {
    #[serde(default)]
    pub port: Option<u16>,
    #[serde(default)]
    pub permit_root_login: Option<PermitRootLogin>,
    #[serde(default)]
    pub password_authentication: Option<bool>,
    #[serde(default)]
    pub pubkey_authentication: Option<bool>,
    #[serde(default)]
    pub permit_empty_passwords: Option<bool>,
    #[serde(default)]
    pub max_auth_tries: Option<u8>,
    #[serde(default)]
    pub login_grace_time: Option<u16>,
    #[serde(default)]
    pub x11_forwarding: Option<bool>,
    #[serde(default)]
    pub allow_users: Option<Vec<String>>,
    #[serde(default)]
    pub allow_groups: Option<Vec<String>>,
}
impl SshConfigUpdate {
    pub fn is_empty(&self) -> bool {
        self.port.is_none()
            && self.permit_root_login.is_none()
            && self.password_authentication.is_none()
            && self.pubkey_authentication.is_none()
            && self.permit_empty_passwords.is_none()
            && self.max_auth_tries.is_none()
            && self.login_grace_time.is_none()
            && self.x11_forwarding.is_none()
            && self.allow_users.is_none()
            && self.allow_groups.is_none()
    }
    pub fn validate(&self) -> Result<(), &'static str> {
        if let Some(port) = self.port
            && port == 0
        {
            return Err("SSH port must be between 1 and 65535");
        }
        if self.permit_empty_passwords == Some(true) {
            return Err("Empty SSH passwords cannot be enabled through LinuxPilot");
        }
        if self.password_authentication == Some(false) && self.pubkey_authentication == Some(false)
        {
            return Err(
                "Cannot disable both password and public-key authentication at the same time",
            );
        }
        if let Some(tries) = self.max_auth_tries
            && !(1..=20).contains(&tries)
        {
            return Err("MaxAuthTries must be between 1 and 20");
        }
        if let Some(grace) = self.login_grace_time
            && !(10..=600).contains(&grace)
        {
            return Err("LoginGraceTime must be between 10 and 600 seconds");
        }
        for (list, label) in [
            (&self.allow_users, "AllowUsers"),
            (&self.allow_groups, "AllowGroups"),
        ] {
            if let Some(items) = list {
                if items.is_empty() || items.len() > 32 {
                    return Err(if label == "AllowUsers" {
                        "AllowUsers must contain 1 to 32 valid account names (or be left unset)"
                    } else {
                        "AllowGroups must contain 1 to 32 valid group names (or be left unset)"
                    });
                }
                if items.iter().any(|n| !valid_name(n)) {
                    return Err("AllowUsers and AllowGroups must contain valid Linux names only");
                }
                let unique: HashSet<_> = items.iter().collect();
                if unique.len() != items.len() {
                    return Err("AllowUsers and AllowGroups must not contain duplicate names");
                }
            }
        }
        Ok(())
    }
}
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum DockerAction {
    Start,
    Stop,
    Restart,
    Pause,
    Unpause,
    Remove,
}
impl DockerAction {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Start => "start",
            Self::Stop => "stop",
            Self::Restart => "restart",
            Self::Pause => "pause",
            Self::Unpause => "unpause",
            Self::Remove => "remove",
        }
    }
}
/// Docker container IDs are 12 to 64 lowercase hexadecimal characters.
pub fn valid_docker_id(id: &str) -> bool {
    (12..=64).contains(&id.len())
        && id
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum SchedulerJobAction {
    Enable,
    Disable,
    RunNow,
    Delete,
}
impl SchedulerJobAction {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Enable => "enable",
            Self::Disable => "disable",
            Self::RunNow => "run_now",
            Self::Delete => "delete",
        }
    }
}
fn default_true() -> bool {
    true
}
/// Typed definition of a LinuxPilot-managed systemd timer (`linuxpilot-job-<name>`).
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct ScheduledJobSpec {
    pub name: String,
    #[serde(default)]
    pub description: String,
    pub user: String,
    pub on_calendar: String,
    pub command: String,
    #[serde(default)]
    pub args: Vec<String>,
    #[serde(default)]
    pub working_dir: Option<String>,
    #[serde(default)]
    pub persistent: bool,
    #[serde(default = "default_true")]
    pub enabled: bool,
}
pub fn valid_on_calendar(expr: &str) -> bool {
    let trimmed = expr.trim();
    !trimmed.is_empty()
        && trimmed.len() <= 64
        && !trimmed.starts_with('-')
        && trimmed
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"*:.,/~ -".contains(&b))
}
pub fn valid_job_command(path: &str) -> bool {
    path.len() >= 2
        && path.len() <= 256
        && path.starts_with('/')
        && !path.contains("..")
        && !path.ends_with('/')
        && path
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"/_.-".contains(&b))
}
pub fn valid_job_working_dir(path: &str) -> bool {
    !path.is_empty()
        && path.len() <= 256
        && path.starts_with('/')
        && !path.contains("..")
        && path
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"/_.-".contains(&b))
}
pub fn valid_job_arg(arg: &str) -> bool {
    arg.len() <= 256 && arg.bytes().all(|b| (0x20..=0x7e).contains(&b) && b != b'%')
}
pub fn valid_job_description(desc: &str) -> bool {
    desc.len() <= 128
        && desc
            .bytes()
            .all(|b| (0x20..=0x7e).contains(&b) && b != b'%')
}
impl ScheduledJobSpec {
    pub fn unit_base(&self) -> String {
        format!("linuxpilot-job-{}", self.name)
    }
    pub fn validate(&self) -> Result<(), &'static str> {
        if !valid_name(&self.name) {
            return Err("Job name must be 1–32 lowercase letters, digits, '_' or '-'");
        }
        if !valid_job_description(&self.description) {
            return Err("Description must be at most 128 printable ASCII characters without '%'");
        }
        if !valid_name(&self.user) || self.user == "root" || self.user == "linuxpilot" {
            return Err("Job must run as a regular non-root Linux account");
        }
        if !valid_on_calendar(&self.on_calendar) {
            return Err("Invalid systemd OnCalendar schedule expression");
        }
        if !valid_job_command(&self.command) {
            return Err("Command must be a clean absolute executable path");
        }
        if self.args.len() > 16 || self.args.iter().any(|a| !valid_job_arg(a)) {
            return Err("Provide at most 16 printable ASCII arguments without '%'");
        }
        if let Some(dir) = &self.working_dir
            && !valid_job_working_dir(dir)
        {
            return Err("Working directory must be a clean absolute path");
        }
        Ok(())
    }
}
pub fn valid_confined_path(path: &str) -> bool {
    !path.is_empty()
        && path.len() <= 4096
        && !path.contains('\0')
        && !path.starts_with('/')
        && path
            .split('/')
            .all(|p| !p.is_empty() && p != "." && p != "..")
}
pub fn valid_shell_path(shell: &str) -> bool {
    !shell.is_empty()
        && shell.len() <= 128
        && shell.starts_with('/')
        && !shell.contains("..")
        && shell
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"/_.-".contains(&b))
}
pub fn valid_gecos(comment: &str) -> bool {
    comment.len() <= 128 && !comment.bytes().any(|b| b < 0x20 || b == 0x7f || b == b':')
}
pub fn valid_iso_date(date: &str) -> bool {
    let b = date.as_bytes();
    if b.len() != 10 || b[4] != b'-' || b[7] != b'-' {
        return false;
    }
    let Ok(year) = date[0..4].parse::<u32>() else {
        return false;
    };
    let Ok(month) = date[5..7].parse::<u32>() else {
        return false;
    };
    let Ok(day) = date[8..10].parse::<u32>() else {
        return false;
    };
    if !(1970..=2099).contains(&year) || !(1..=12).contains(&month) {
        return false;
    }
    let leap = (year.is_multiple_of(4) && !year.is_multiple_of(100)) || year.is_multiple_of(400);
    let max_day = match month {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        4 | 6 | 9 | 11 => 30,
        2 if leap => 29,
        2 => 28,
        _ => return false,
    };
    (1..=max_day).contains(&day)
}
pub fn normalize_ssh_key(key: &str) -> Option<(String, String, Option<String>)> {
    let trimmed = key.trim();
    if trimmed.is_empty() || trimmed.len() > 8192 || trimmed.bytes().any(|b| b < 0x20 || b == 0x7f)
    {
        return None;
    }
    let mut parts = trimmed.split_whitespace();
    let key_type = parts.next()?;
    if ![
        "ssh-ed25519",
        "sk-ssh-ed25519@openssh.com",
        "ecdsa-sha2-nistp256",
        "ecdsa-sha2-nistp384",
        "ecdsa-sha2-nistp521",
        "sk-ecdsa-sha2-nistp256@openssh.com",
        "ssh-rsa",
    ]
    .contains(&key_type)
    {
        return None;
    }
    let blob = parts.next()?;
    if blob.len() < 16 || blob.len() > 4096 || !blob.len().is_multiple_of(4) {
        return None;
    }
    let trimmed_pad = blob.trim_end_matches('=');
    let pad = blob.len() - trimmed_pad.len();
    if pad > 2
        || !trimmed_pad
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'+' || b == b'/')
    {
        return None;
    }
    let comment_parts: Vec<&str> = parts.collect();
    let comment = if comment_parts.is_empty() {
        None
    } else {
        let joined = comment_parts.join(" ");
        if joined.len() > 256 || !joined.bytes().all(|b| (0x20..=0x7e).contains(&b)) {
            return None;
        }
        Some(joined)
    };
    Some((key_type.to_string(), blob.to_string(), comment))
}
pub fn valid_ssh_public_key(key: &str) -> bool {
    normalize_ssh_key(key).is_some()
}
pub fn valid_acl_entries(entries: &[AclEntry]) -> bool {
    if entries.is_empty() || entries.len() > 32 {
        return false;
    }
    let mut seen = HashSet::new();
    let mut has_base_user = false;
    let mut has_base_group = false;
    let mut has_other = false;
    let mut has_mask = false;
    let mut has_named = false;
    for entry in entries {
        match entry.subject_type {
            AclSubjectType::User => match &entry.subject {
                None => has_base_user = true,
                Some(s) if valid_name(s) => has_named = true,
                Some(_) => return false,
            },
            AclSubjectType::Group => match &entry.subject {
                None => has_base_group = true,
                Some(s) if valid_name(s) => has_named = true,
                Some(_) => return false,
            },
            AclSubjectType::Mask => {
                if entry.subject.is_some() {
                    return false;
                }
                has_mask = true;
            }
            AclSubjectType::Other => {
                if entry.subject.is_some() || entry.write {
                    return false;
                }
                has_other = true;
            }
        }
        let key = (
            match entry.subject_type {
                AclSubjectType::User => 0u8,
                AclSubjectType::Group => 1,
                AclSubjectType::Mask => 2,
                AclSubjectType::Other => 3,
            },
            entry.subject.as_deref().unwrap_or(""),
        );
        if !seen.insert(key) {
            return false;
        }
    }
    has_base_user && has_base_group && has_other && (!has_named || has_mask)
}
impl Operation {
    pub fn validate_input(&self) -> Result<(), &'static str> {
        match self {
            Self::CreateUser { username }
            | Self::LockUser { username, .. }
            | Self::DeleteUser { username, .. }
            | Self::SetPassword { username, .. }
            | Self::ListSshKeys { username }
            | Self::SetAdministrator { username, .. }
                if !valid_name(username) =>
            {
                return Err("Invalid account name");
            }
            Self::SetUserExpiry {
                username,
                expire_date,
            } => {
                if !valid_name(username) {
                    return Err("Invalid account name");
                }
                if let Some(d) = expire_date
                    && !valid_iso_date(d)
                {
                    return Err("Expiration date must be YYYY-MM-DD (1970–2099)");
                }
            }
            Self::AddSshKey {
                username,
                public_key,
            }
            | Self::RemoveSshKey {
                username,
                public_key,
            } => {
                if !valid_name(username) {
                    return Err("Invalid account name");
                }
                if !valid_ssh_public_key(public_key) {
                    return Err("Invalid OpenSSH public key (options are prohibited)");
                }
            }
            Self::ModifyUser {
                username,
                shell,
                comment,
            } => {
                if !valid_name(username) {
                    return Err("Invalid account name");
                }
                if shell.is_none() && comment.is_none() {
                    return Err("Specify a shell or comment to update");
                }
                if let Some(s) = shell
                    && !valid_shell_path(s)
                {
                    return Err("Invalid shell path");
                }
                if let Some(c) = comment
                    && !valid_gecos(c)
                {
                    return Err("Invalid account description");
                }
            }
            Self::CreateGroup { name } | Self::DeleteGroup { name } if !valid_name(name) => {
                return Err("Invalid group name");
            }
            Self::RenameGroup { name, new_name }
                if !valid_name(name) || !valid_name(new_name) || name == new_name =>
            {
                return Err("Provide distinct valid group names");
            }
            Self::GroupMember {
                group, username, ..
            } if !valid_name(group) || !valid_name(username) => {
                return Err("Invalid group or account name");
            }
            Self::Service { name, .. } if !valid_service(name) => {
                return Err("Invalid service name");
            }
            Self::Signal {
                pid, start_time, ..
            } if *pid <= 1 || *pid > i32::MAX as u32 || *start_time == 0 => {
                return Err("Invalid process identity");
            }
            Self::Chmod { path, mode, .. }
                if !valid_confined_path(path) || *mode > 0o777 || mode & 0o002 != 0 =>
            {
                return Err("Invalid confined path or prohibited file mode");
            }
            Self::Chown { path, uid, gid, .. }
                if !valid_confined_path(path)
                    || *uid == 0
                    || *gid == 0
                    || *uid >= 65534
                    || *gid >= 65534 =>
            {
                return Err("Invalid confined path or prohibited owner identity");
            }
            Self::SetAcl { path, entries, .. }
                if !valid_confined_path(path) || !valid_acl_entries(entries) =>
            {
                return Err("Invalid confined path or prohibited POSIX ACL specification");
            }
            Self::Packages {
                action,
                packages,
                allow_removals,
            } => {
                if action.names_packages() {
                    if packages.is_empty() || packages.len() > MAX_TRANSACTION_PACKAGES {
                        return Err("Name 1 to 20 packages");
                    }
                } else if !packages.is_empty() {
                    return Err("This package action does not take package names");
                }
                if packages.iter().any(|p| !valid_package_name(p)) {
                    return Err("Invalid Debian package name");
                }
                let unique: HashSet<_> = packages.iter().collect();
                if unique.len() != packages.len() {
                    return Err("Each package may be named once");
                }
                if allow_removals.len() > MAX_ALLOWED_REMOVALS
                    || allow_removals.iter().any(|p| !valid_package_name(p))
                {
                    return Err("Invalid list of approved removals");
                }
            }
            Self::SetPackageHold { package, .. } => {
                if !valid_package_name(package) {
                    return Err("Invalid Debian package name");
                }
            }
            Self::ConfigureUnattendedUpgrades { config } => {
                config.validate()?;
            }
            Self::SetAptSource { file, .. } => {
                if !valid_apt_source_file(file) {
                    return Err("Invalid APT source drop-in filename");
                }
                if is_protected_apt_source_file(file) {
                    return Err("Primary OS package repositories cannot be disabled");
                }
            }
            Self::StorageMount { target, action } => {
                if !valid_mount_target(target) {
                    return Err("Mount target must be a clean absolute path");
                }
                if matches!(
                    action,
                    StorageMountAction::Unmount | StorageMountAction::RemountRo
                ) && is_protected_mount_target(target)
                {
                    return Err(
                        "Core operating system mounts cannot be unmounted or remounted read-only",
                    );
                }
            }
            Self::Firewall {
                change,
                rollback_seconds,
            } => {
                if !valid_rollback_seconds(*rollback_seconds) {
                    return Err("Rollback timeout must be between 30 and 300 seconds");
                }
                match change {
                    FirewallChange::AddRule {
                        port,
                        protocol,
                        from,
                        comment,
                        ..
                    } => {
                        if !valid_firewall_port(port, *protocol) {
                            return Err(
                                "Port must be 1–65535 or start:end (ranges require tcp or udp)",
                            );
                        }
                        if let Some(src) = from
                            && !valid_ip_or_cidr(src)
                        {
                            return Err("Source must be a valid IPv4/IPv6 address or CIDR");
                        }
                        if let Some(text) = comment
                            && !valid_firewall_comment(text)
                        {
                            return Err(
                                "Comment must be 1–64 safe ASCII characters without leading '-'",
                            );
                        }
                    }
                    FirewallChange::DeleteRule { number } => {
                        if *number == 0 || *number > 1000 {
                            return Err("Rule number must be between 1 and 1000");
                        }
                    }
                    FirewallChange::Enable
                    | FirewallChange::Disable
                    | FirewallChange::SetDefaults { .. }
                    | FirewallChange::SetLogging { .. } => {}
                }
            }
            Self::SshConfig {
                settings,
                rollback_seconds,
            } => {
                if !valid_rollback_seconds(*rollback_seconds) {
                    return Err("Rollback timeout must be between 30 and 300 seconds");
                }
                settings.validate()?;
            }
            Self::Network {
                change,
                rollback_seconds,
            } => {
                if !valid_rollback_seconds(*rollback_seconds) {
                    return Err("Rollback timeout must be between 30 and 300 seconds");
                }
                valid_network_change(change)?;
            }
            Self::NetworkProfile {
                profile,
                delete,
                rollback_seconds,
            } => {
                if !valid_rollback_seconds(*rollback_seconds) {
                    return Err("Rollback timeout must be between 30 and 300 seconds");
                }
                profile.validate(*delete)?;
            }
            Self::ConfirmRollback { id, .. } | Self::RevertRollback { id, .. }
                if !valid_rollback_id(id) =>
            {
                return Err("Invalid rollback identifier");
            }
            Self::DockerContainer { container, .. } if !valid_docker_id(container) => {
                return Err("Invalid Docker container identifier");
            }
            Self::DockerLogs { container, tail }
                if !valid_docker_id(container) || !(1..=500).contains(tail) =>
            {
                return Err("Provide a valid container ID and tail between 1 and 500 lines");
            }
            Self::SchedulerUpsert { job } => {
                job.validate()?;
            }
            Self::SchedulerAction { name, .. } if !valid_name(name) => {
                return Err("Invalid scheduled job name");
            }
            _ => {}
        }
        if let Self::SetPassword { password, .. } = self
            && (password.len() < 12
                || password.len() > 256
                || password.contains(['\n', '\r', '\0']))
        {
            return Err("Password must be 12–256 bytes without control separators");
        }
        Ok(())
    }
    pub fn permission(&self) -> &'static str {
        match self {
            Self::CreateUser { .. } => "users.create",
            Self::LockUser { .. }
            | Self::ModifyUser { .. }
            | Self::SetUserExpiry { .. }
            | Self::SetPassword { .. }
            | Self::ListSshKeys { .. }
            | Self::AddSshKey { .. }
            | Self::RemoveSshKey { .. }
            | Self::SetAdministrator { .. } => "users.modify",
            Self::DeleteUser { .. } => "users.delete",
            Self::CreateGroup { .. }
            | Self::RenameGroup { .. }
            | Self::DeleteGroup { .. }
            | Self::GroupMember { .. } => "groups.manage",
            Self::Service { .. } => "services.manage",
            Self::Signal { .. } => "processes.manage",
            Self::Chmod { .. } | Self::Chown { .. } | Self::SetAcl { .. } => "permissions.manage",
            Self::Packages { .. }
            | Self::SetAptSource { .. }
            | Self::SetPackageHold { .. }
            | Self::ConfigureUnattendedUpgrades { .. } => "packages.manage",
            Self::StorageMount { .. } => "storage.manage",
            Self::Firewall { .. } => "firewall.manage",
            Self::SshConfig { .. } => "ssh.manage",
            Self::Network { .. } | Self::NetworkProfile { .. } => "network.manage",
            Self::ConfirmRollback { domain, .. } | Self::RevertRollback { domain, .. } => {
                match domain {
                    RollbackDomain::Firewall => "firewall.manage",
                    RollbackDomain::Ssh => "ssh.manage",
                    RollbackDomain::Network | RollbackDomain::NetworkProfile => "network.manage",
                }
            }
            Self::DockerContainer { .. } => "docker.manage",
            Self::DockerLogs { .. } => "docker.read",
            Self::SchedulerUpsert { .. } | Self::SchedulerAction { .. } => "scheduler.manage",
        }
    }
    pub fn kind(&self) -> &'static str {
        match self {
            Self::CreateUser { .. } => "create_user",
            Self::LockUser { .. } => "lock_user",
            Self::ModifyUser { .. } => "modify_user",
            Self::SetUserExpiry { .. } => "set_user_expiry",
            Self::DeleteUser { .. } => "delete_user",
            Self::SetPassword { .. } => "set_password",
            Self::ListSshKeys { .. } => "list_ssh_keys",
            Self::AddSshKey { .. } => "add_ssh_key",
            Self::RemoveSshKey { .. } => "remove_ssh_key",
            Self::SetAdministrator { .. } => "set_administrator",
            Self::CreateGroup { .. } => "create_group",
            Self::RenameGroup { .. } => "rename_group",
            Self::DeleteGroup { .. } => "delete_group",
            Self::GroupMember { .. } => "group_member",
            Self::Service { .. } => "service",
            Self::Signal { .. } => "signal",
            Self::Chmod { .. } => "chmod",
            Self::Chown { .. } => "chown",
            Self::SetAcl { .. } => "set_acl",
            Self::Packages { action, .. } => match action {
                PackageAction::Refresh => "package_refresh",
                PackageAction::Upgrade => "package_upgrade",
                PackageAction::Install => "package_install",
                PackageAction::Remove => "package_remove",
                PackageAction::Purge => "package_purge",
                PackageAction::Repair => "package_repair",
            },
            Self::SetAptSource { .. } => "set_apt_source",
            Self::SetPackageHold { .. } => "set_package_hold",
            Self::ConfigureUnattendedUpgrades { .. } => "configure_unattended_upgrades",
            Self::StorageMount { .. } => "storage_mount",
            Self::Firewall { change, .. } => match change {
                FirewallChange::Enable => "firewall_enable",
                FirewallChange::Disable => "firewall_disable",
                FirewallChange::SetDefaults { .. } => "firewall_defaults",
                FirewallChange::SetLogging { .. } => "firewall_logging",
                FirewallChange::AddRule { .. } => "firewall_add_rule",
                FirewallChange::DeleteRule { .. } => "firewall_delete_rule",
            },
            Self::SshConfig { .. } => "ssh_config",
            Self::Network { change, .. } => match change {
                NetworkChange::SetLinkState { .. } => "network_link_state",
                NetworkChange::SetMtu { .. } => "network_mtu",
                NetworkChange::AddAddress { .. } => "network_add_address",
                NetworkChange::DeleteAddress { .. } => "network_delete_address",
                NetworkChange::AddRoute { .. } => "network_add_route",
                NetworkChange::DeleteRoute { .. } => "network_delete_route",
            },
            Self::NetworkProfile { .. } => "network_profile",
            Self::ConfirmRollback { .. } => "rollback_confirm",
            Self::RevertRollback { .. } => "rollback_revert",
            Self::DockerContainer { action, .. } => match action {
                DockerAction::Start => "docker_start",
                DockerAction::Stop => "docker_stop",
                DockerAction::Restart => "docker_restart",
                DockerAction::Pause => "docker_pause",
                DockerAction::Unpause => "docker_unpause",
                DockerAction::Remove => "docker_remove",
            },
            Self::DockerLogs { .. } => "docker_logs",
            Self::SchedulerUpsert { .. } => "scheduler_upsert",
            Self::SchedulerAction { action, .. } => match action {
                SchedulerJobAction::Enable => "scheduler_enable",
                SchedulerJobAction::Disable => "scheduler_disable",
                SchedulerJobAction::RunNow => "scheduler_run",
                SchedulerJobAction::Delete => "scheduler_delete",
            },
        }
    }
    /// Safe audit summary: never include passwords, file contents, or tokens.
    pub fn target(&self) -> String {
        match self {
            Self::CreateUser { username }
            | Self::LockUser { username, .. }
            | Self::ModifyUser { username, .. }
            | Self::SetUserExpiry { username, .. }
            | Self::DeleteUser { username, .. }
            | Self::SetPassword { username, .. }
            | Self::ListSshKeys { username }
            | Self::AddSshKey { username, .. }
            | Self::RemoveSshKey { username, .. }
            | Self::SetAdministrator { username, .. } => username.clone(),
            Self::CreateGroup { name }
            | Self::DeleteGroup { name }
            | Self::Service { name, .. } => name.clone(),
            Self::RenameGroup { name, new_name } => format!("{name}->{new_name}"),
            Self::GroupMember {
                group, username, ..
            } => format!("{group}:{username}"),
            Self::Signal { pid, .. } => pid.to_string(),
            Self::Chmod {
                path, recursive, ..
            }
            | Self::Chown {
                path, recursive, ..
            }
            | Self::SetAcl {
                path, recursive, ..
            } => {
                if *recursive {
                    format!("{path} (recursive)")
                } else {
                    path.clone()
                }
            }
            Self::Packages {
                action, packages, ..
            } => {
                if packages.is_empty() {
                    action.as_str().to_string()
                } else {
                    packages.join(" ")
                }
            }
            Self::SetAptSource { file, enabled } => {
                format!("{file}:{}", if *enabled { "enabled" } else { "disabled" })
            }
            Self::SetPackageHold { package, hold } => {
                format!("{}:{package}", if *hold { "hold" } else { "unhold" })
            }
            Self::ConfigureUnattendedUpgrades { .. } => {
                "99linuxpilot-unattended-upgrades".to_string()
            }
            Self::StorageMount { target, action } => {
                format!("{}:{target}", action.as_str())
            }
            Self::Firewall { change, .. } => match change {
                FirewallChange::Enable => "enable".into(),
                FirewallChange::Disable => "disable".into(),
                FirewallChange::SetDefaults { incoming, outgoing } => {
                    format!("defaults:{}/{}", incoming.as_str(), outgoing.as_str())
                }
                FirewallChange::SetLogging { level } => format!("logging:{}", level.as_str()),
                FirewallChange::AddRule {
                    rule_action,
                    direction,
                    port,
                    protocol,
                    from,
                    ..
                } => {
                    let proto = if *protocol == FirewallProtocol::Any {
                        String::new()
                    } else {
                        format!("/{}", protocol.as_str())
                    };
                    match from {
                        Some(src) => format!(
                            "{} {} {port}{proto} from {src}",
                            rule_action.as_str(),
                            direction.as_str()
                        ),
                        None => {
                            format!(
                                "{} {} {port}{proto}",
                                rule_action.as_str(),
                                direction.as_str()
                            )
                        }
                    }
                }
                FirewallChange::DeleteRule { number } => format!("delete:#{number}"),
            },
            Self::SshConfig { .. } => "sshd_config.d/00-linuxpilot.conf".into(),
            Self::Network { change, .. } => match change {
                NetworkChange::SetLinkState { interface, up } => {
                    format!("{interface}:{}", if *up { "up" } else { "down" })
                }
                NetworkChange::SetMtu { interface, mtu } => format!("{interface}:mtu={mtu}"),
                NetworkChange::AddAddress { interface, cidr } => format!("{interface}:+{cidr}"),
                NetworkChange::DeleteAddress { interface, cidr } => format!("{interface}:-{cidr}"),
                NetworkChange::AddRoute {
                    destination,
                    interface,
                    ..
                } => format!("route:+{destination}@{interface}"),
                NetworkChange::DeleteRoute {
                    destination,
                    interface,
                    ..
                } => format!("route:-{destination}@{interface}"),
            },
            Self::NetworkProfile {
                profile, delete, ..
            } => format!(
                "{}:{}",
                if *delete { "delete" } else { "upsert" },
                profile.interface
            ),
            Self::ConfirmRollback { domain, id } | Self::RevertRollback { domain, id } => {
                format!("{}:{id}", domain.as_str())
            }
            Self::DockerContainer { container, .. } | Self::DockerLogs { container, .. } => {
                container.chars().take(12).collect()
            }
            Self::SchedulerUpsert { job } => format!("linuxpilot-job-{}.timer", job.name),
            Self::SchedulerAction { name, .. } => format!("linuxpilot-job-{name}.timer"),
        }
    }
}
/// Requests accepted on the helper socket. The helper verifies the socket
/// peer's uid before it parses any request.
///
/// Root operations are only reachable with an administrator token that the
/// helper itself issued after PAM authentication of a member of an
/// administrator group. The API cannot mint such tokens.
#[derive(Clone, Serialize, Deserialize)]
#[serde(tag = "request", rename_all = "snake_case", deny_unknown_fields)]
pub enum HelperRequest {
    /// Authenticate a Linux account through PAM. With `elevate`, also issue an
    /// administrator token when the account belongs to an administrator group.
    Authenticate {
        username: String,
        password: String,
        #[serde(default)]
        elevate: bool,
    },
    /// Re-authenticate a signed-in Linux account and issue an administrator token.
    Elevate { username: String, password: String },
    /// Succeeds while an administrator token is live and its account is still
    /// an administrator. The API uses it to end administrative access promptly.
    Validate { token: String },
    /// Invalidate an administrator token. Unknown tokens are ignored.
    Revoke { token: String },
    /// Non-secret configuration the API presents: the administrator groups.
    Status,
    /// Perform one typed root operation with a live administrator token.
    Operate { token: String, operation: Operation },
    /// State and output of a package transaction that `Operate` started. It
    /// needs no token: it changes nothing, and a transaction must stay
    /// observable after administrative access ends. With `release`, a finished
    /// transaction's unit is unloaded once its result has been recorded.
    PackageTransaction {
        id: String,
        #[serde(default)]
        release: bool,
    },
    /// Read-only UFW firewall status, rules and pending rollback state.
    FirewallStatus,
    /// Read-only effective OpenSSH daemon configuration (`sshd -T`), managed
    /// overrides and pending rollback state.
    SshStatus,
    /// Read-only Docker engine inventory (containers, images, volumes, networks).
    DockerStatus,
    /// Read-only systemd timer inventory and LinuxPilot-managed job metadata.
    SchedulerStatus,
    /// Read-only block devices, SMART disk health, fstab, mounts, swaps, and RAID state.
    StorageStatus,
    /// Read-only live network interfaces, routes, DNS, listeners, persistent backend, and rollback state.
    NetworkStatus,
    /// Read-only list of LinuxPilot-managed persistent network profile drop-ins.
    NetworkProfiles,
    /// Read-only preview/diff of a persistent network profile drop-in.
    NetworkProfilePreview {
        profile: NetworkProfileSpec,
        #[serde(default)]
        delete: bool,
        #[serde(default)]
        backend: Option<PersistentNetworkBackend>,
    },
    /// User-scoped home-directory filesystem action executed by a privilege-dropped
    /// worker running as the signed-in user identified by `token`.
    UserFs { token: String, action: UserFsAction },
    /// System-root (`/`) filesystem action strictly restricted to an
    /// authenticated `root` (UID 0) session identified by `token`.
    RootFs { token: String, action: UserFsAction },
    /// Open an interactive PTY session running strictly as the signed-in Linux
    /// user identified by `token` (never root). Upgrades the Unix socket stream
    /// into a framed JSON-line PTY bridge until exit or idle timeout.
    TerminalOpen { token: String, cols: u16, rows: u16 },
}
// Passwords and tokens must never reach logs through Debug formatting.
impl std::fmt::Debug for HelperRequest {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Authenticate {
                username, elevate, ..
            } => f
                .debug_struct("Authenticate")
                .field("username", username)
                .field("elevate", elevate)
                .finish_non_exhaustive(),
            Self::Elevate { username, .. } => f
                .debug_struct("Elevate")
                .field("username", username)
                .finish_non_exhaustive(),
            Self::Validate { .. } => f.debug_struct("Validate").finish_non_exhaustive(),
            Self::Revoke { .. } => f.debug_struct("Revoke").finish_non_exhaustive(),
            Self::Status => f.write_str("Status"),
            Self::Operate { operation, .. } => f
                .debug_struct("Operate")
                .field("operation", operation)
                .finish_non_exhaustive(),
            Self::PackageTransaction { id, release } => f
                .debug_struct("PackageTransaction")
                .field("id", id)
                .field("release", release)
                .finish(),
            Self::FirewallStatus => f.write_str("FirewallStatus"),
            Self::SshStatus => f.write_str("SshStatus"),
            Self::DockerStatus => f.write_str("DockerStatus"),
            Self::SchedulerStatus => f.write_str("SchedulerStatus"),
            Self::StorageStatus => f.write_str("StorageStatus"),
            Self::NetworkStatus => f.write_str("NetworkStatus"),
            Self::NetworkProfiles => f.write_str("NetworkProfiles"),
            Self::NetworkProfilePreview {
                profile,
                delete,
                backend,
            } => f
                .debug_struct("NetworkProfilePreview")
                .field("interface", &profile.interface)
                .field("delete", delete)
                .field("backend", backend)
                .finish(),
            Self::UserFs { action, .. } => f
                .debug_struct("UserFs")
                .field("action", &action.kind())
                .finish_non_exhaustive(),
            Self::RootFs { action, .. } => f
                .debug_struct("RootFs")
                .field("action", &action.kind())
                .finish_non_exhaustive(),
            Self::TerminalOpen { cols, rows, .. } => f
                .debug_struct("TerminalOpen")
                .field("cols", cols)
                .field("rows", rows)
                .finish_non_exhaustive(),
        }
    }
}
/// A Linux account as resolved by the helper through NSS after authentication.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct Identity {
    pub username: String,
    pub uid: u32,
    pub gid: u32,
    pub groups: Vec<String>,
    /// Member of an administrator group, so it may turn on administrative access.
    pub can_administer: bool,
}
/// `data` of a successful `Authenticate` or `Elevate` response.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AuthenticationResult {
    pub identity: Identity,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub admin_token: Option<String>,
}
/// Helper error codes that the API maps to specific HTTP responses.
pub mod codes {
    pub const AUTHENTICATION_FAILED: &str = "authentication_failed";
    pub const TOO_MANY_ATTEMPTS: &str = "too_many_attempts";
    pub const PASSWORD_EXPIRED: &str = "password_expired";
    pub const NOT_ADMINISTRATOR: &str = "not_administrator";
    pub const ADMIN_SESSION_INVALID: &str = "admin_session_invalid";
    pub const OPERATION_REJECTED: &str = "operation_rejected";
    pub const FILE_EXISTS: &str = "file_exists";
    pub const DIRECTORY_NOT_EMPTY: &str = "directory_not_empty";
    pub const EDIT_CONFLICT: &str = "edit_conflict";
    pub const NOT_FOUND: &str = "not_found";
    pub const PERMISSION_DENIED: &str = "permission_denied";
    pub const BAD_REQUEST: &str = "bad_request";
}
#[derive(Debug, Clone, Copy, Default, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum FileScope {
    #[default]
    Managed,
    Home,
    Root,
}
impl FileScope {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Managed => "managed",
            Self::Home => "home",
            Self::Root => "root",
        }
    }
}
/// Filesystem operations performed inside the signed-in Linux user's home
/// directory under their real UID, GID and supplementary groups.
#[derive(Clone, Serialize, Deserialize)]
#[serde(tag = "action", rename_all = "snake_case", deny_unknown_fields)]
pub enum UserFsAction {
    List {
        path: String,
    },
    Read {
        path: String,
    },
    Write {
        path: String,
        content: String,
        #[serde(default)]
        expected_sha256: Option<String>,
        #[serde(default)]
        create_only: bool,
    },
    Mkdir {
        path: String,
    },
    Rename {
        from: String,
        to: String,
    },
    Copy {
        from: String,
        to: String,
    },
    Delete {
        path: String,
    },
    Download {
        path: String,
    },
    Upload {
        path: String,
        data_b64: String,
        #[serde(default)]
        overwrite: bool,
    },
}
impl UserFsAction {
    pub fn kind(&self) -> &'static str {
        match self {
            Self::List { .. } => "list",
            Self::Read { .. } => "read",
            Self::Write { .. } => "write",
            Self::Mkdir { .. } => "mkdir",
            Self::Rename { .. } => "rename",
            Self::Copy { .. } => "copy",
            Self::Delete { .. } => "delete",
            Self::Download { .. } => "download",
            Self::Upload { .. } => "upload",
        }
    }
}
/// Standard RFC 4648 base64 encoder (no external dependency).
pub fn base64_encode(input: &[u8]) -> String {
    const TABLE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::with_capacity(input.len().div_ceil(3) * 4);
    for chunk in input.chunks(3) {
        let b0 = chunk[0] as u32;
        let b1 = chunk.get(1).copied().unwrap_or(0) as u32;
        let b2 = chunk.get(2).copied().unwrap_or(0) as u32;
        let n = (b0 << 16) | (b1 << 8) | b2;
        out.push(TABLE[((n >> 18) & 63) as usize] as char);
        out.push(TABLE[((n >> 12) & 63) as usize] as char);
        out.push(if chunk.len() > 1 {
            TABLE[((n >> 6) & 63) as usize] as char
        } else {
            '='
        });
        out.push(if chunk.len() > 2 {
            TABLE[(n & 63) as usize] as char
        } else {
            '='
        });
    }
    out
}
/// Standard RFC 4648 base64 decoder (strict, rejects non-base64 input).
pub fn base64_decode(input: &str) -> Option<Vec<u8>> {
    let bytes = input.as_bytes();
    if !bytes.len().is_multiple_of(4) {
        return None;
    }
    fn val(b: u8) -> Option<u32> {
        match b {
            b'A'..=b'Z' => Some((b - b'A') as u32),
            b'a'..=b'z' => Some((b - b'a' + 26) as u32),
            b'0'..=b'9' => Some((b - b'0' + 52) as u32),
            b'+' => Some(62),
            b'/' => Some(63),
            _ => None,
        }
    }
    let (chunks, _) = bytes.as_chunks::<4>();
    let mut out = Vec::with_capacity(chunks.len() * 3);
    for (idx, chunk) in chunks.iter().enumerate() {
        let is_last = idx + 1 == chunks.len();
        let a = val(chunk[0])?;
        let b = val(chunk[1])?;
        let pad1 = chunk[2] == b'=';
        let pad2 = chunk[3] == b'=';
        if (pad1 || pad2) && !is_last {
            return None;
        }
        if pad1 && !pad2 {
            return None;
        }
        let c = if pad1 { 0 } else { val(chunk[2])? };
        let d = if pad2 { 0 } else { val(chunk[3])? };
        let n = (a << 18) | (b << 12) | (c << 6) | d;
        out.push(((n >> 16) & 0xff) as u8);
        if !pad1 {
            out.push(((n >> 8) & 0xff) as u8);
        }
        if !pad2 {
            out.push((n & 0xff) as u8);
        }
    }
    Some(out)
}
/// Administrator tokens are 256-bit random values in lowercase hex.
pub fn valid_admin_token(token: &str) -> bool {
    token.len() == 64
        && token
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}
/// Passwords cross the helper protocol unchanged. PAM receives them as C strings,
/// so NUL is impossible; newlines are refused to keep the PAM worker framing exact.
pub fn valid_login_password(password: &str) -> bool {
    !password.is_empty() && password.len() <= 256 && !password.contains(['\0', '\n', '\r'])
}
#[derive(Debug, Serialize, Deserialize)]
pub struct HelperResponse {
    pub ok: bool,
    pub code: String,
    pub message: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub data: Option<serde_json::Value>,
}

pub fn valid_name(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 32
        && name.as_bytes()[0].is_ascii_lowercase()
        && name
            .bytes()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == b'_' || c == b'-')
}
fn valid_unit_stem(stem: &str) -> bool {
    !stem.is_empty()
        && !stem.starts_with(['-', '.'])
        && !stem.contains("..")
        && stem
            .bytes()
            .all(|c| c.is_ascii_alphanumeric() || b"_@.-".contains(&c))
}
pub fn valid_service(name: &str) -> bool {
    name.len() <= 128 && name.strip_suffix(".service").is_some_and(valid_unit_stem)
}
pub fn valid_unit(name: &str) -> bool {
    name.len() <= 128
        && name
            .strip_suffix(".service")
            .or_else(|| name.strip_suffix(".timer"))
            .is_some_and(valid_unit_stem)
}
/// The state of a package transaction, as the helper reports it.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct TransactionStatus {
    /// `running`, `succeeded`, `failed` or `unknown` (no longer known to systemd,
    /// for example after a reboot).
    pub state: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub exit_code: Option<i32>,
    /// The end of the transaction's output, at most 16 KiB.
    pub output: String,
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn protocol_never_debug_prints_secrets() {
        let request = HelperRequest::Authenticate {
            username: "alice".into(),
            password: "correct horse battery".into(),
            elevate: true,
        };
        let text = format!("{request:?}");
        assert!(text.contains("alice") && !text.contains("horse"));
        let token = "a".repeat(64);
        let operate = HelperRequest::Operate {
            token: token.clone(),
            operation: Operation::SetPassword {
                username: "bob".into(),
                password: "another-secret-value".into(),
            },
        };
        let text = format!("{operate:?}");
        assert!(!text.contains(&token) && !text.contains("another-secret"));
        assert!(valid_admin_token(&token));
        assert!(!valid_admin_token(&"A".repeat(64)));
        assert!(!valid_admin_token("abc"));
        assert!(valid_login_password("x"));
        assert!(!valid_login_password(""));
        assert!(!valid_login_password("a\nb"));
    }
    #[test]
    fn protocol_round_trips_and_rejects_unknown_fields() {
        let json = serde_json::to_string(&HelperRequest::Revoke {
            token: "b".repeat(64),
        })
        .unwrap();
        assert!(json.contains(r#""request":"revoke""#));
        assert!(serde_json::from_str::<HelperRequest>(&json).is_ok());
        assert!(
            serde_json::from_str::<HelperRequest>(
                r#"{"request":"revoke","token":"x","actor":"admin"}"#
            )
            .is_err()
        );
        let set_admin = Operation::SetAdministrator {
            username: "alice".into(),
            enabled: true,
        };
        assert!(set_admin.validate_input().is_ok());
        assert_eq!(set_admin.permission(), "users.modify");
        assert_eq!(set_admin.kind(), "set_administrator");
    }
    #[test]
    fn names_reject_injection() {
        for n in ["", "-root", "root;id", "a/b", "a\n", "Root"] {
            assert!(!valid_name(n));
        }
        assert!(valid_name("alice-2"));
        assert!(!valid_service("--help.service"));
        assert!(!valid_service("../../ssh.service"));
        assert!(valid_service("ssh.service"));
    }
    #[test]
    fn extended_operations_validate_strictly() {
        assert!(
            Operation::ModifyUser {
                username: "alice".into(),
                shell: None,
                comment: None
            }
            .validate_input()
            .is_err()
        );
        assert!(
            Operation::ModifyUser {
                username: "alice".into(),
                shell: Some("/bin/sh;id".into()),
                comment: None
            }
            .validate_input()
            .is_err()
        );
        assert!(
            Operation::ModifyUser {
                username: "alice".into(),
                shell: Some("/usr/sbin/nologin".into()),
                comment: Some("bad:colon".into())
            }
            .validate_input()
            .is_err()
        );
        assert!(
            Operation::ModifyUser {
                username: "alice".into(),
                shell: Some("/usr/sbin/nologin".into()),
                comment: Some("Operator account".into())
            }
            .validate_input()
            .is_ok()
        );
        assert!(
            Operation::Chown {
                path: "notes.txt".into(),
                uid: 0,
                gid: 1000,
                recursive: false,
            }
            .validate_input()
            .is_err()
        );
        assert!(
            Operation::Chown {
                path: "../secret".into(),
                uid: 1000,
                gid: 1000,
                recursive: false,
            }
            .validate_input()
            .is_err()
        );
        assert_eq!(
            Operation::DeleteUser {
                username: "alice".into(),
                remove_home: false
            }
            .permission(),
            "users.delete"
        );
    }
    #[test]
    fn package_operations_validate_strictly() {
        let op = |action, packages: &[&str], removals: &[&str]| Operation::Packages {
            action,
            packages: packages.iter().map(|p| p.to_string()).collect(),
            allow_removals: removals.iter().map(|p| p.to_string()).collect(),
        };
        assert!(
            op(PackageAction::Install, &["hello"], &[])
                .validate_input()
                .is_ok()
        );
        assert!(
            op(PackageAction::Install, &["libc6:arm64"], &[])
                .validate_input()
                .is_ok()
        );
        assert!(
            op(PackageAction::Install, &[], &[])
                .validate_input()
                .is_err()
        );
        assert!(
            op(PackageAction::Install, &["-oDebug=1"], &[])
                .validate_input()
                .is_err()
        );
        assert!(
            op(PackageAction::Install, &["./local.deb"], &[])
                .validate_input()
                .is_err()
        );
        assert!(
            op(PackageAction::Install, &["Hello"], &[])
                .validate_input()
                .is_err()
        );
        assert!(
            op(PackageAction::Install, &["a b"], &[])
                .validate_input()
                .is_err()
        );
        assert!(
            op(PackageAction::Remove, &["hello", "hello"], &[])
                .validate_input()
                .is_err()
        );
        assert!(
            op(PackageAction::Upgrade, &[], &[])
                .validate_input()
                .is_ok()
        );
        assert!(
            op(PackageAction::Upgrade, &["hello"], &[])
                .validate_input()
                .is_err()
        );
        assert!(
            op(PackageAction::Refresh, &[], &["bad name"])
                .validate_input()
                .is_err()
        );
        let many: Vec<String> = (0..21).map(|i| format!("pkg{i}")).collect();
        let refs: Vec<&str> = many.iter().map(String::as_str).collect();
        assert!(
            op(PackageAction::Install, &refs, &[])
                .validate_input()
                .is_err()
        );
        let install = op(PackageAction::Purge, &["hello", "sl"], &["hello"]);
        assert_eq!(install.permission(), "packages.manage");
        assert_eq!(install.kind(), "package_purge");
        assert_eq!(install.target(), "hello sl");
        assert_eq!(op(PackageAction::Refresh, &[], &[]).target(), "refresh");

        assert!(valid_transaction_id("linuxpilot-apt-0123456789abcdef"));
        for bad in [
            "linuxpilot-apt-0123456789ABCDEF",
            "linuxpilot-apt-0123",
            "ssh",
            "linuxpilot-apt-0123456789abcdef.service",
            "linuxpilot-apt-../../../../etc",
        ] {
            assert!(!valid_transaction_id(bad), "{bad}");
        }
        let request: HelperRequest = serde_json::from_str(
            r#"{"request":"package_transaction","id":"linuxpilot-apt-0123456789abcdef"}"#,
        )
        .unwrap();
        assert!(matches!(
            request,
            HelperRequest::PackageTransaction { release: false, .. }
        ));
    }
    #[test]
    fn expiry_ssh_keys_and_acl_validate_strictly() {
        assert!(valid_iso_date("2026-12-31"));
        assert!(valid_iso_date("2024-02-29"));
        assert!(!valid_iso_date("2025-02-29"));
        assert!(!valid_iso_date("2026-13-01"));
        assert!(!valid_iso_date("-flag"));

        let ed_key = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIOMqqnkVzrm0SdG6UOoqKLsabgH5C9okWi0dh2l9GKJl alice@host";
        assert!(valid_ssh_public_key(ed_key));
        assert!(!valid_ssh_public_key(&format!(
            "command=\"/bin/sh\" {ed_key}"
        )));
        assert!(!valid_ssh_public_key(
            "ssh-ed25519 not-valid\nssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIOMqqnkVzrm0SdG6UOoqKLsabgH5C9okWi0dh2l9GKJl"
        ));

        let valid_acl = vec![
            AclEntry {
                subject_type: AclSubjectType::User,
                subject: None,
                read: true,
                write: true,
                execute: false,
            },
            AclEntry {
                subject_type: AclSubjectType::User,
                subject: Some("alice".into()),
                read: true,
                write: false,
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
                subject_type: AclSubjectType::Mask,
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
        assert!(valid_acl_entries(&valid_acl));
        let mut world_write = valid_acl.clone();
        world_write[4].write = true;
        assert!(!valid_acl_entries(&world_write));
    }
    #[test]
    fn firewall_ssh_and_rollback_validate_strictly() {
        assert!(valid_firewall_port("22", FirewallProtocol::Tcp));
        assert!(valid_firewall_port("443", FirewallProtocol::Any));
        assert!(valid_firewall_port("8000:8100", FirewallProtocol::Tcp));
        assert!(!valid_firewall_port("8000:8100", FirewallProtocol::Any));
        assert!(!valid_firewall_port("8100:8000", FirewallProtocol::Tcp));
        assert!(!valid_firewall_port("0", FirewallProtocol::Tcp));
        assert!(!valid_firewall_port("22;id", FirewallProtocol::Tcp));

        assert!(valid_ip_or_cidr("192.168.1.10"));
        assert!(valid_ip_or_cidr("10.0.0.0/8"));
        assert!(valid_ip_or_cidr("2001:db8::/32"));
        assert!(!valid_ip_or_cidr("10.0.0.0/33"));
        assert!(!valid_ip_or_cidr("2001:db8::/129"));
        assert!(!valid_ip_or_cidr("any;id"));
        assert!(!valid_ip_or_cidr("10.0.0.1 /24"));

        assert!(valid_firewall_comment("Allow SSH from VPN (office)"));
        assert!(!valid_firewall_comment("-bad"));
        assert!(!valid_firewall_comment("bad\"quote"));
        assert!(!valid_firewall_comment("bad\nline"));

        let add_ok = Operation::Firewall {
            change: FirewallChange::AddRule {
                rule_action: FirewallRuleAction::Allow,
                direction: FirewallDirection::In,
                port: "22".into(),
                protocol: FirewallProtocol::Tcp,
                from: Some("10.0.0.0/8".into()),
                comment: Some("SSH".into()),
            },
            rollback_seconds: Some(60),
        };
        assert!(add_ok.validate_input().is_ok());
        assert_eq!(add_ok.permission(), "firewall.manage");
        assert_eq!(add_ok.kind(), "firewall_add_rule");
        assert_eq!(add_ok.target(), "allow in 22/tcp from 10.0.0.0/8");

        let bad_timeout = Operation::Firewall {
            change: FirewallChange::Enable,
            rollback_seconds: Some(10),
        };
        assert!(bad_timeout.validate_input().is_err());

        let bad_del = Operation::Firewall {
            change: FirewallChange::DeleteRule { number: 0 },
            rollback_seconds: None,
        };
        assert!(bad_del.validate_input().is_err());

        let ssh_ok = Operation::SshConfig {
            settings: SshConfigUpdate {
                port: Some(2222),
                permit_root_login: Some(PermitRootLogin::No),
                password_authentication: Some(false),
                pubkey_authentication: Some(true),
                permit_empty_passwords: Some(false),
                max_auth_tries: Some(4),
                login_grace_time: Some(30),
                x11_forwarding: Some(false),
                allow_users: Some(vec!["alice".into()]),
                allow_groups: Some(vec!["sudo".into()]),
            },
            rollback_seconds: Some(90),
        };
        assert!(ssh_ok.validate_input().is_ok());
        assert_eq!(ssh_ok.permission(), "ssh.manage");

        let ssh_lockout = Operation::SshConfig {
            settings: SshConfigUpdate {
                password_authentication: Some(false),
                pubkey_authentication: Some(false),
                ..Default::default()
            },
            rollback_seconds: None,
        };
        assert!(ssh_lockout.validate_input().is_err());

        let ssh_empty_pw = Operation::SshConfig {
            settings: SshConfigUpdate {
                permit_empty_passwords: Some(true),
                ..Default::default()
            },
            rollback_seconds: None,
        };
        assert!(ssh_empty_pw.validate_input().is_err());

        let ssh_bad_user = Operation::SshConfig {
            settings: SshConfigUpdate {
                allow_users: Some(vec!["alice bob".into()]),
                ..Default::default()
            },
            rollback_seconds: None,
        };
        assert!(ssh_bad_user.validate_input().is_err());

        let confirm_fw = Operation::ConfirmRollback {
            domain: RollbackDomain::Firewall,
            id: "0123456789abcdef".into(),
        };
        assert!(confirm_fw.validate_input().is_ok());
        assert_eq!(confirm_fw.permission(), "firewall.manage");
        assert_eq!(confirm_fw.target(), "firewall:0123456789abcdef");

        let revert_ssh = Operation::RevertRollback {
            domain: RollbackDomain::Ssh,
            id: "0123456789abcdef".into(),
        };
        assert!(revert_ssh.validate_input().is_ok());
        assert_eq!(revert_ssh.permission(), "ssh.manage");
        assert!(
            Operation::ConfirmRollback {
                domain: RollbackDomain::Ssh,
                id: "NOTHEX".into(),
            }
            .validate_input()
            .is_err()
        );
    }
    #[test]
    fn docker_and_scheduler_operations_validate_strictly() {
        assert!(valid_docker_id("0123456789ab"));
        assert!(valid_docker_id(&"a".repeat(64)));
        assert!(!valid_docker_id("short"));
        assert!(!valid_docker_id("0123456789AB"));
        assert!(!valid_docker_id("--privileged"));

        let start = Operation::DockerContainer {
            container: "0123456789abcdef".into(),
            action: DockerAction::Restart,
        };
        assert!(start.validate_input().is_ok());
        assert_eq!(start.permission(), "docker.manage");
        assert_eq!(start.kind(), "docker_restart");
        assert_eq!(start.target(), "0123456789ab");

        let logs_ok = Operation::DockerLogs {
            container: "0123456789abcdef".into(),
            tail: 200,
        };
        assert!(logs_ok.validate_input().is_ok());
        assert_eq!(logs_ok.permission(), "docker.read");
        assert!(
            Operation::DockerLogs {
                container: "0123456789abcdef".into(),
                tail: 501,
            }
            .validate_input()
            .is_err()
        );

        let job_ok = Operation::SchedulerUpsert {
            job: ScheduledJobSpec {
                name: "nightly-backup".into(),
                description: "Sync project files".into(),
                user: "alice".into(),
                on_calendar: "daily".into(),
                command: "/usr/bin/rsync".into(),
                args: vec!["-a".into(), "/srv/data".into(), "/srv/backup".into()],
                working_dir: Some("/srv/data".into()),
                persistent: true,
                enabled: true,
            },
        };
        assert!(job_ok.validate_input().is_ok());
        assert_eq!(job_ok.permission(), "scheduler.manage");
        assert_eq!(job_ok.target(), "linuxpilot-job-nightly-backup.timer");

        // Root, shell metacharacters, traversal, and systemd specifiers (%) are refused.
        for bad in [
            ScheduledJobSpec {
                name: "bad".into(),
                description: "".into(),
                user: "root".into(),
                on_calendar: "daily".into(),
                command: "/usr/bin/true".into(),
                args: vec![],
                working_dir: None,
                persistent: false,
                enabled: true,
            },
            ScheduledJobSpec {
                name: "bad".into(),
                description: "".into(),
                user: "alice".into(),
                on_calendar: "daily".into(),
                command: "/bin/sh -c id".into(),
                args: vec![],
                working_dir: None,
                persistent: false,
                enabled: true,
            },
            ScheduledJobSpec {
                name: "bad".into(),
                description: "".into(),
                user: "alice".into(),
                on_calendar: "daily".into(),
                command: "/usr/bin/echo".into(),
                args: vec!["%u".into()],
                working_dir: None,
                persistent: false,
                enabled: true,
            },
            ScheduledJobSpec {
                name: "bad".into(),
                description: "".into(),
                user: "alice".into(),
                on_calendar: "--help".into(),
                command: "/usr/bin/true".into(),
                args: vec![],
                working_dir: None,
                persistent: false,
                enabled: true,
            },
        ] {
            assert!(
                Operation::SchedulerUpsert { job: bad }
                    .validate_input()
                    .is_err()
            );
        }

        let run_now = Operation::SchedulerAction {
            name: "nightly-backup".into(),
            action: SchedulerJobAction::RunNow,
        };
        assert!(run_now.validate_input().is_ok());
        assert_eq!(run_now.kind(), "scheduler_run");
    }
    #[test]
    fn base64_round_trips_and_rejects_invalid_input() {
        for sample in [b"".as_slice(), b"a", b"ab", b"abc", b"LinuxPilot\x00\xff!"] {
            let encoded = base64_encode(sample);
            assert_eq!(base64_decode(&encoded).as_deref(), Some(sample));
        }
        assert!(base64_decode("abc").is_none());
        assert!(base64_decode("@@@@").is_none());
        assert!(base64_decode("ab=c").is_none());
    }
    #[test]
    fn apt_source_operation_validates_filenames_and_protects_os_repos() {
        for ok in ["cursor.list", "vscode.sources", "docker_ce-stable.list"] {
            let op = Operation::SetAptSource {
                file: ok.into(),
                enabled: false,
            };
            assert!(op.validate_input().is_ok(), "{ok}");
            assert_eq!(op.permission(), "packages.manage");
            assert_eq!(op.kind(), "set_apt_source");
        }
        for bad in [
            "",
            ".list",
            "-bad.list",
            "../cursor.list",
            "sub/cursor.list",
            "cursor.conf",
            "sources.list",
            "ubuntu.sources",
            "debian.sources",
            "official-package-repositories.list",
        ] {
            assert!(
                Operation::SetAptSource {
                    file: bad.into(),
                    enabled: false,
                }
                .validate_input()
                .is_err(),
                "{bad}"
            );
        }
    }
    #[test]
    fn storage_mount_validates_targets_and_protects_os_mounts() {
        let mnt = Operation::StorageMount {
            target: "/mnt/data-1".into(),
            action: StorageMountAction::Unmount,
        };
        assert!(mnt.validate_input().is_ok());
        assert_eq!(mnt.permission(), "storage.manage");
        assert_eq!(mnt.kind(), "storage_mount");
        assert_eq!(mnt.target(), "unmount:/mnt/data-1");

        // Fstrim is permitted on mounted system filesystems such as /,
        // while unmount and remount_ro are blocked.
        assert!(
            Operation::StorageMount {
                target: "/".into(),
                action: StorageMountAction::Fstrim,
            }
            .validate_input()
            .is_ok()
        );
        for protected in ["/", "/boot", "/boot/efi", "/etc", "/usr", "/var", "/home"] {
            for blocked in [StorageMountAction::Unmount, StorageMountAction::RemountRo] {
                assert!(
                    Operation::StorageMount {
                        target: protected.into(),
                        action: blocked,
                    }
                    .validate_input()
                    .is_err(),
                    "{protected}"
                );
            }
        }
        for bad in [
            "",
            "mnt/data",
            "/mnt/../etc",
            "/mnt/data/",
            "/mnt/a b",
            "/mnt/a;id",
        ] {
            assert!(
                Operation::StorageMount {
                    target: bad.into(),
                    action: StorageMountAction::Mount,
                }
                .validate_input()
                .is_err(),
                "{bad}"
            );
        }
    }
    #[test]
    fn network_operations_validate_strictly_and_protect_loopback() {
        let up = Operation::Network {
            change: NetworkChange::SetLinkState {
                interface: "eth0".into(),
                up: true,
            },
            rollback_seconds: Some(60),
        };
        assert!(up.validate_input().is_ok());
        assert_eq!(up.permission(), "network.manage");
        assert_eq!(up.kind(), "network_link_state");
        assert_eq!(up.target(), "eth0:up");

        let confirm = Operation::ConfirmRollback {
            domain: RollbackDomain::Network,
            id: "0123456789abcdef".into(),
        };
        assert_eq!(confirm.permission(), "network.manage");
        assert_eq!(RollbackDomain::Network.as_str(), "network");
        assert_eq!(
            RollbackDomain::from_str_name("network"),
            Some(RollbackDomain::Network)
        );
        assert_eq!(
            RollbackDomain::Network.timer_unit(),
            "linuxpilot-rollback-network.timer"
        );

        let add_ip = Operation::Network {
            change: NetworkChange::AddAddress {
                interface: "enp0s3".into(),
                cidr: "192.168.10.25/24".into(),
            },
            rollback_seconds: None,
        };
        assert!(add_ip.validate_input().is_ok());
        assert_eq!(add_ip.target(), "enp0s3:+192.168.10.25/24");

        let add_v6 = Operation::Network {
            change: NetworkChange::AddAddress {
                interface: "enp0s3".into(),
                cidr: "2001:db8::10/64".into(),
            },
            rollback_seconds: Some(90),
        };
        assert!(add_v6.validate_input().is_ok());

        let route = Operation::Network {
            change: NetworkChange::AddRoute {
                destination: "10.20.0.0/16".into(),
                gateway: Some("192.168.10.1".into()),
                interface: "enp0s3".into(),
                metric: Some(100),
            },
            rollback_seconds: Some(45),
        };
        assert!(route.validate_input().is_ok());
        assert_eq!(route.target(), "route:+10.20.0.0/16@enp0s3");

        let default_route = Operation::Network {
            change: NetworkChange::AddRoute {
                destination: "default".into(),
                gateway: Some("192.168.10.1".into()),
                interface: "enp0s3".into(),
                metric: None,
            },
            rollback_seconds: Some(60),
        };
        assert!(default_route.validate_input().is_ok());

        // Loopback, invalid names, bad MTU, bad CIDRs, family mismatches, bad timeout
        for bad in [
            Operation::Network {
                change: NetworkChange::SetLinkState {
                    interface: "lo".into(),
                    up: false,
                },
                rollback_seconds: Some(60),
            },
            Operation::Network {
                change: NetworkChange::SetLinkState {
                    interface: "eth0;id".into(),
                    up: true,
                },
                rollback_seconds: Some(60),
            },
            Operation::Network {
                change: NetworkChange::SetLinkState {
                    interface: "toolonginterfacename".into(),
                    up: true,
                },
                rollback_seconds: Some(60),
            },
            Operation::Network {
                change: NetworkChange::SetMtu {
                    interface: "eth0".into(),
                    mtu: 100,
                },
                rollback_seconds: Some(60),
            },
            Operation::Network {
                change: NetworkChange::SetMtu {
                    interface: "eth0".into(),
                    mtu: 9001,
                },
                rollback_seconds: Some(60),
            },
            Operation::Network {
                change: NetworkChange::AddAddress {
                    interface: "eth0".into(),
                    cidr: "127.0.0.1/8".into(),
                },
                rollback_seconds: Some(60),
            },
            Operation::Network {
                change: NetworkChange::AddAddress {
                    interface: "eth0".into(),
                    cidr: "fe80::1/64".into(),
                },
                rollback_seconds: Some(60),
            },
            Operation::Network {
                change: NetworkChange::AddAddress {
                    interface: "eth0".into(),
                    cidr: "192.168.1.5".into(),
                },
                rollback_seconds: Some(60),
            },
            Operation::Network {
                change: NetworkChange::AddAddress {
                    interface: "eth0".into(),
                    cidr: "192.168.1.5/33".into(),
                },
                rollback_seconds: Some(60),
            },
            Operation::Network {
                change: NetworkChange::AddRoute {
                    destination: "10.0.0.0/8".into(),
                    gateway: Some("2001:db8::1".into()),
                    interface: "eth0".into(),
                    metric: None,
                },
                rollback_seconds: Some(60),
            },
            Operation::Network {
                change: NetworkChange::AddRoute {
                    destination: "10.0.0.0/8".into(),
                    gateway: Some("127.0.0.1".into()),
                    interface: "eth0".into(),
                    metric: None,
                },
                rollback_seconds: Some(60),
            },
            Operation::Network {
                change: NetworkChange::AddRoute {
                    destination: "10.0.0.0/8".into(),
                    gateway: None,
                    interface: "eth0".into(),
                    metric: Some(0),
                },
                rollback_seconds: Some(60),
            },
            Operation::Network {
                change: NetworkChange::SetMtu {
                    interface: "eth0".into(),
                    mtu: 1500,
                },
                rollback_seconds: Some(10),
            },
        ] {
            assert!(bad.validate_input().is_err(), "expected error for {bad:?}");
        }
    }

    #[test]
    fn package_hold_and_unattended_upgrades_validate_strictly() {
        assert!(valid_reboot_time("00:00"));
        assert!(valid_reboot_time("23:59"));
        assert!(!valid_reboot_time("24:00"));
        assert!(!valid_reboot_time("12:60"));
        assert!(!valid_reboot_time("2:30"));
        assert!(!valid_reboot_time("12:3"));
        assert!(!valid_reboot_time("ab:cd"));

        let hold = Operation::SetPackageHold {
            package: "nginx".into(),
            hold: true,
        };
        assert!(hold.validate_input().is_ok());
        assert_eq!(hold.permission(), "packages.manage");
        assert_eq!(hold.kind(), "set_package_hold");
        assert_eq!(hold.target(), "hold:nginx");

        let unhold = Operation::SetPackageHold {
            package: "libc6:arm64".into(),
            hold: false,
        };
        assert!(unhold.validate_input().is_ok());
        assert_eq!(unhold.target(), "unhold:libc6:arm64");

        assert!(
            Operation::SetPackageHold {
                package: "-bad".into(),
                hold: true,
            }
            .validate_input()
            .is_err()
        );

        let ua_ok = Operation::ConfigureUnattendedUpgrades {
            config: UnattendedUpgradesConfig {
                enabled: true,
                origins_mode: UnattendedOriginsMode::SecurityOnly,
                auto_reboot: true,
                auto_reboot_time: Some("03:30".into()),
                remove_unused_dependencies: true,
                remove_unused_kernel_packages: true,
                autoclean_interval_days: 7,
            },
        };
        assert!(ua_ok.validate_input().is_ok());
        assert_eq!(ua_ok.permission(), "packages.manage");
        assert_eq!(ua_ok.kind(), "configure_unattended_upgrades");
        assert_eq!(ua_ok.target(), "99linuxpilot-unattended-upgrades");

        let ua_bad_time = Operation::ConfigureUnattendedUpgrades {
            config: UnattendedUpgradesConfig {
                enabled: true,
                origins_mode: UnattendedOriginsMode::AllUpdates,
                auto_reboot: true,
                auto_reboot_time: Some("25:00".into()),
                remove_unused_dependencies: false,
                remove_unused_kernel_packages: false,
                autoclean_interval_days: 7,
            },
        };
        assert!(ua_bad_time.validate_input().is_err());

        let ua_bad_days = Operation::ConfigureUnattendedUpgrades {
            config: UnattendedUpgradesConfig {
                enabled: true,
                origins_mode: UnattendedOriginsMode::AllUpdates,
                auto_reboot: false,
                auto_reboot_time: None,
                remove_unused_dependencies: false,
                remove_unused_kernel_packages: false,
                autoclean_interval_days: 366,
            },
        };
        assert!(ua_bad_days.validate_input().is_err());
    }

    #[test]
    fn network_profiles_validate_render_and_round_trip() {
        assert!(!valid_network_interface("eth0..1"));
        assert!(!valid_network_interface(".."));
        assert!(!valid_network_interface("lo"));
        assert!(valid_network_interface("eth0.100"));

        assert!(valid_search_domain("corp.example.com"));
        assert!(valid_search_domain("local"));
        assert!(!valid_search_domain(""));
        assert!(!valid_search_domain("-bad.example"));
        assert!(!valid_search_domain("bad-.example"));
        assert!(!valid_search_domain("bad..example"));
        assert!(!valid_search_domain("bad domain"));

        assert_eq!(RollbackDomain::NetworkProfile.as_str(), "network_profile");
        assert_eq!(
            RollbackDomain::from_str_name("network_profile"),
            Some(RollbackDomain::NetworkProfile)
        );
        assert_eq!(
            RollbackDomain::NetworkProfile.timer_unit(),
            "linuxpilot-rollback-network-profile.timer"
        );
        assert_eq!(
            RollbackDomain::NetworkProfile.service_unit(),
            "linuxpilot-rollback-network-profile.service"
        );
        assert_eq!(
            Operation::ConfirmRollback {
                domain: RollbackDomain::NetworkProfile,
                id: "0123456789abcdef".into(),
            }
            .permission(),
            "network.manage"
        );

        assert_eq!(
            expected_dropin_path(PersistentNetworkBackend::Netplan, "eth0").as_deref(),
            Some("/etc/netplan/99-linuxpilot-eth0.yaml")
        );
        assert_eq!(
            expected_dropin_path(PersistentNetworkBackend::SystemdNetworkd, "eth0").as_deref(),
            Some("/etc/systemd/network/00-linuxpilot-eth0.network")
        );
        assert_eq!(
            expected_dropin_path(PersistentNetworkBackend::Ifupdown, "eth0").as_deref(),
            Some("/etc/network/interfaces.d/99-linuxpilot-eth0")
        );
        assert!(expected_dropin_path(PersistentNetworkBackend::Ifupdown, "eth0.10").is_none());
        assert_eq!(
            expected_dropin_path(PersistentNetworkBackend::NetworkManager, "eth0").as_deref(),
            Some("/etc/NetworkManager/system-connections/99-linuxpilot-eth0.nmconnection")
        );
        assert!(expected_dropin_path(PersistentNetworkBackend::Unknown, "eth0").is_none());
        assert_eq!(nm_connection_uuid("eth0").len(), 36);
        assert_eq!(nm_connection_uuid("eth0"), nm_connection_uuid("eth0"));
        assert_ne!(nm_connection_uuid("eth0"), nm_connection_uuid("eth1"));

        let dual_stack = NetworkProfileSpec {
            interface: "eth0".into(),
            dhcp4: false,
            dhcp6: false,
            addresses: vec!["192.168.10.20/24".into(), "2001:db8::20/64".into()],
            gateway4: Some("192.168.10.1".into()),
            gateway6: Some("2001:db8::1".into()),
            nameservers: vec!["1.1.1.1".into(), "2001:4860:4860::8888".into()],
            search_domains: vec!["lab.internal".into(), "example.com".into()],
            mtu: Some(1500),
        };
        for backend in [
            PersistentNetworkBackend::Netplan,
            PersistentNetworkBackend::SystemdNetworkd,
            PersistentNetworkBackend::Ifupdown,
            PersistentNetworkBackend::NetworkManager,
        ] {
            let rendered = render_network_profile(backend, &dual_stack).unwrap();
            let parsed = parse_managed_network_profile(backend, "eth0", &rendered).unwrap();
            assert_eq!(parsed, dual_stack, "round-trip failed for {backend:?}");
        }

        // IPv6-only ifupdown profile must not emit an empty `inet` stanza.
        let v6_only = NetworkProfileSpec {
            interface: "enp1s0".into(),
            dhcp4: false,
            dhcp6: false,
            addresses: vec!["2001:db8::50/64".into()],
            gateway4: None,
            gateway6: Some("2001:db8::1".into()),
            nameservers: vec!["2001:4860:4860::8888".into()],
            search_domains: vec![],
            mtu: Some(1480),
        };
        let ifup_v6 = render_network_profile(PersistentNetworkBackend::Ifupdown, &v6_only).unwrap();
        assert!(!ifup_v6.contains("inet static") && !ifup_v6.contains("inet dhcp"));
        assert!(ifup_v6.contains("iface enp1s0 inet6 static"));
        assert_eq!(
            parse_managed_network_profile(PersistentNetworkBackend::Ifupdown, "enp1s0", &ifup_v6),
            Some(v6_only)
        );

        let op = Operation::NetworkProfile {
            profile: dual_stack.clone(),
            delete: false,
            rollback_seconds: Some(60),
        };
        assert!(op.validate_input().is_ok());
        assert_eq!(op.permission(), "network.manage");
        assert_eq!(op.kind(), "network_profile");
        assert_eq!(op.target(), "upsert:eth0");

        let del_op = Operation::NetworkProfile {
            profile: NetworkProfileSpec {
                interface: "eth0".into(),
                dhcp4: false,
                dhcp6: false,
                addresses: vec![],
                gateway4: None,
                gateway6: None,
                nameservers: vec![],
                search_domains: vec![],
                mtu: None,
            },
            delete: true,
            rollback_seconds: None,
        };
        assert!(del_op.validate_input().is_ok());
        assert_eq!(del_op.target(), "delete:eth0");

        // Invalid specs: neither DHCP nor static address, link-local gateway6, bad MTU
        let empty_non_delete = NetworkProfileSpec {
            interface: "eth0".into(),
            dhcp4: false,
            dhcp6: false,
            addresses: vec![],
            gateway4: None,
            gateway6: None,
            nameservers: vec![],
            search_domains: vec![],
            mtu: None,
        };
        assert!(empty_non_delete.validate(false).is_err());

        let link_local_gw6 = NetworkProfileSpec {
            gateway6: Some("fe80::1".into()),
            ..dual_stack.clone()
        };
        assert!(link_local_gw6.validate(false).is_err());

        let preview_req: HelperRequest = serde_json::from_str(
            r#"{"request":"network_profile_preview","profile":{"interface":"eth0","dhcp4":true,"dhcp6":false}}"#,
        )
        .unwrap();
        assert!(matches!(
            preview_req,
            HelperRequest::NetworkProfilePreview {
                delete: false,
                backend: None,
                ..
            }
        ));
    }

    #[test]
    fn recursive_permission_operations_default_false_and_annotate_target() {
        let legacy: Operation =
            serde_json::from_str(r#"{"operation":"chmod","path":"dir","mode":420}"#).unwrap();
        assert_eq!(legacy.target(), "dir");
        assert!(legacy.validate_input().is_ok());

        let rec_chmod = Operation::Chmod {
            path: "site/assets".into(),
            mode: 0o640,
            recursive: true,
        };
        assert!(rec_chmod.validate_input().is_ok());
        assert_eq!(rec_chmod.target(), "site/assets (recursive)");

        let rec_chown = Operation::Chown {
            path: "site/assets".into(),
            uid: 1000,
            gid: 1000,
            recursive: true,
        };
        assert!(rec_chown.validate_input().is_ok());
        assert_eq!(rec_chown.target(), "site/assets (recursive)");

        let rec_acl = Operation::SetAcl {
            path: "site".into(),
            entries: vec![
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
            ],
            recursive: true,
        };
        assert!(rec_acl.validate_input().is_ok());
        assert_eq!(rec_acl.target(), "site (recursive)");
    }

    #[test]
    fn unit_mount_and_network_profile_edge_cases_are_validated() {
        assert!(valid_service("nginx.service"));
        assert!(!valid_service(".service"));
        assert!(!valid_service("..service"));
        assert!(!valid_service("a..b.service"));
        assert!(!valid_service("backup.timer"));
        assert!(valid_unit("nginx.service"));
        assert!(valid_unit("backup.timer"));
        assert!(!valid_unit(".timer"));
        assert!(!valid_unit("..timer"));

        assert!(!valid_mount_target("/."));
        assert!(!valid_mount_target("/etc/."));
        assert!(!valid_mount_target("/./boot"));
        assert!(is_protected_mount_target("//"));
        assert!(is_protected_mount_target("/."));
        assert!(is_protected_mount_target("/etc/."));
        assert!(is_protected_mount_target("/./boot"));
        assert!(is_protected_mount_target("/tmp"));
        assert!(is_protected_mount_target("/root"));
        assert!(is_protected_mount_target("/var/log"));
        assert!(is_protected_mount_target("/var/lib/linuxpilot"));
        assert!(is_protected_mount_target("/srv/linuxpilot/files"));
        assert!(is_protected_mount_target("/etc/systemd"));
        assert!(!is_protected_mount_target("/mnt/data"));
        assert!(!is_protected_mount_target("/srv/backups"));

        assert!(!valid_interface_cidr("::ffff:127.0.0.1/120"));
        assert!(!valid_interface_cidr("::ffff:0.0.0.0/120"));
        assert!(!valid_interface_cidr("::ffff:192.168.1.10/120"));
        assert!(
            valid_network_change(&NetworkChange::AddRoute {
                destination: "default".into(),
                gateway: Some("::ffff:127.0.0.1".into()),
                interface: "eth0".into(),
                metric: None,
            })
            .is_err()
        );

        let dhcp_with_gw = NetworkProfileSpec {
            interface: "eth0".into(),
            dhcp4: true,
            dhcp6: false,
            addresses: vec![],
            gateway4: Some("192.168.1.1".into()),
            gateway6: None,
            nameservers: vec![],
            search_domains: vec![],
            mtu: None,
        };
        assert!(dhcp_with_gw.validate(false).is_err());

        let v6_only_with_v4_dns = NetworkProfileSpec {
            interface: "eth0".into(),
            dhcp4: false,
            dhcp6: true,
            addresses: vec![],
            gateway4: None,
            gateway6: None,
            nameservers: vec!["1.1.1.1".into()],
            search_domains: vec![],
            mtu: None,
        };
        assert!(
            render_network_profile(
                PersistentNetworkBackend::NetworkManager,
                &v6_only_with_v4_dns
            )
            .is_err()
        );
    }
}
