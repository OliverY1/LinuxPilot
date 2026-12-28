//! APT package transactions.
//!
//! The helper's own service is sandboxed: it has a reduced capability set and
//! no new privileges. That is right for account and file operations, but
//! package maintainer scripts need an ordinary root environment. The helper
//! therefore never runs `apt-get` itself. It simulates the transaction, checks
//! the plan, and asks systemd to run one fixed command line as a transient
//! unit, `linuxpilot-apt-<16 hex digits>.service`. The unit does not depend on
//! the helper or the API. A transaction that upgrades LinuxPilot itself, and so
//! restarts both, still runs to the end; the API picks up its result again.
use crate::authorization::Policy;
use linuxpilot_shared::{
    PackageAction, TransactionStatus, UnattendedOriginsMode, UnattendedUpgradesConfig,
    is_protected_apt_source_file, valid_apt_source_file, valid_package_name, valid_transaction_id,
};
use std::{
    collections::{HashMap, HashSet},
    io::{Read, Write},
    path::Path,
    process::Stdio,
    time::Duration,
};
use tokio::{io::AsyncReadExt, process::Command};

const APT_GET: &str = "/usr/bin/apt-get";
const APT_MARK: &str = "/usr/bin/apt-mark";
const APT_CONFIG: &str = "/usr/bin/apt-config";
const UNATTENDED_UPGRADE: &str = "/usr/bin/unattended-upgrade";
const DPKG: &str = "/usr/bin/dpkg";
const SYSTEMD_RUN: &str = "/usr/bin/systemd-run";
const SYSTEMCTL: &str = "/usr/bin/systemctl";
const JOURNALCTL: &str = "/usr/bin/journalctl";
const APT_CONF_D: &str = "/etc/apt/apt.conf.d";
pub const UNATTENDED_DROPIN_NAME: &str = "99linuxpilot-unattended-upgrades";
pub const UNATTENDED_DROPIN_PATH: &str = "/etc/apt/apt.conf.d/99linuxpilot-unattended-upgrades";
/// The part of a transaction's output the helper returns.
pub const MAX_OUTPUT: usize = 16 * 1024;

/// Packages no transaction may remove, in addition to the policy's list.
pub use linuxpilot_shared::PROTECTED_PACKAGES as PROTECTED;

/// What a simulation says the transaction will do.
#[derive(Debug, Default, PartialEq, Eq)]
pub struct Plan {
    /// Packages removed or purged, as APT names them.
    pub removals: Vec<String>,
    /// Packages installed, upgraded, removed or purged.
    pub changes: usize,
}

/// Reads `apt-get -s` output: `Inst`, `Remv` and `Purg` lines.
pub fn parse_simulation(output: &str) -> Plan {
    let mut plan = Plan::default();
    for line in output.lines() {
        let mut words = line.split_whitespace();
        match (words.next(), words.next()) {
            (Some("Inst"), Some(_)) => plan.changes += 1,
            (Some("Remv" | "Purg"), Some(name)) => {
                plan.changes += 1;
                if !plan.removals.iter().any(|r| r == name) {
                    plan.removals.push(name.to_string());
                }
            }
            _ => {}
        }
    }
    plan
}

/// A package name without its architecture qualifier.
fn base(name: &str) -> &str {
    name.split(':').next().unwrap_or(name)
}

pub fn is_protected(name: &str, policy: &Policy) -> bool {
    let name = base(name);
    PROTECTED.contains(&name) || policy.protected_packages.iter().any(|p| base(p) == name)
}

/// Refuses a plan that removes a protected package, or any package the
/// administrator did not approve. For `remove` and `purge` the named packages
/// count as approved; every other removal must have been in the preview.
pub fn check_plan(
    plan: &Plan,
    action: PackageAction,
    packages: &[String],
    allow_removals: &[String],
    policy: &Policy,
) -> anyhow::Result<()> {
    let named = matches!(action, PackageAction::Remove | PackageAction::Purge);
    for name in packages.iter().filter(|_| named) {
        anyhow::ensure!(
            !is_protected(name, policy),
            "{} is protected and cannot be removed through LinuxPilot",
            base(name)
        );
    }
    let mut approved: HashSet<&str> = allow_removals.iter().map(|p| base(p)).collect();
    if named {
        approved.extend(packages.iter().map(|p| base(p)));
    }
    for removal in &plan.removals {
        let name = base(removal);
        anyhow::ensure!(
            !is_protected(name, policy),
            "The transaction would remove {name}, which is protected. Nothing was changed."
        );
        anyhow::ensure!(
            approved.contains(name),
            "The transaction would also remove {name}, which was not in the preview you \
             confirmed. Nothing was changed; preview it again."
        );
    }
    Ok(())
}

fn apt_verb(action: PackageAction) -> &'static str {
    match action {
        PackageAction::Refresh => "update",
        PackageAction::Upgrade => "upgrade",
        PackageAction::Install => "install",
        PackageAction::Remove => "remove",
        PackageAction::Purge => "purge",
        PackageAction::Repair => "configure",
    }
}

/// The `apt-get -s` command line that plans a transaction, or `None` when
/// the action changes no packages that could be checked in advance.
pub fn simulation_args(action: PackageAction, packages: &[String]) -> Option<Vec<String>> {
    if matches!(action, PackageAction::Refresh | PackageAction::Repair) {
        return None;
    }
    let mut args: Vec<String> = ["-s", "-q", "-o", "Debug::NoLocking=true", apt_verb(action)]
        .map(String::from)
        .into();
    if action.names_packages() {
        args.push("--".into());
        args.extend(packages.iter().cloned());
    }
    Some(args)
}

/// The fixed command that carries out a transaction. Never options from the
/// request: only the action chooses the verb, and package names follow `--`.
/// `no_remove` makes APT abort instead of removing anything, for transactions
/// whose plan removed nothing, so a plan that changes before the run cannot
/// remove packages that nobody saw.
pub fn transaction_command(
    action: PackageAction,
    packages: &[String],
    no_remove: bool,
) -> (&'static str, Vec<String>) {
    if action == PackageAction::Repair {
        return (
            DPKG,
            ["--force-confdef", "--force-confold", "--configure", "-a"]
                .map(String::from)
                .into(),
        );
    }
    if action == PackageAction::Refresh {
        return (APT_GET, ["-q", "update"].map(String::from).into());
    }
    let mut args: Vec<String> = [
        "-y",
        "-q",
        "-o",
        "DPkg::Lock::Timeout=300",
        // Plain output: no progress bars written for a terminal.
        "-o",
        "Dpkg::Use-Pty=0",
        // Keep locally changed configuration files; never ask.
        "-o",
        "Dpkg::Options::=--force-confdef",
        "-o",
        "Dpkg::Options::=--force-confold",
    ]
    .map(String::from)
    .into();
    if no_remove {
        args.push("--no-remove".into());
    }
    args.push(apt_verb(action).into());
    if action.names_packages() {
        args.push("--".into());
        args.extend(packages.iter().cloned());
    }
    (APT_GET, args)
}

/// `systemd-run` arguments that start `program args` as the transient unit `id`.
pub fn transient_unit_args(
    id: &str,
    action: PackageAction,
    program: &str,
    args: &[String],
) -> Vec<String> {
    let mut run: Vec<String> = vec![
        format!("--unit={id}"),
        format!(
            "--description=LinuxPilot package transaction ({})",
            action.as_str()
        ),
        // Keep the result until the API has recorded it.
        "--property=RemainAfterExit=yes".into(),
        "--property=StandardInput=null".into(),
        "--property=StandardOutput=journal".into(),
        "--property=StandardError=journal".into(),
        "--setenv=DEBIAN_FRONTEND=noninteractive".into(),
        "--setenv=APT_LISTCHANGES_FRONTEND=none".into(),
        "--setenv=NEEDRESTART_MODE=l".into(),
        "--setenv=LC_ALL=C".into(),
        "--setenv=PATH=/usr/sbin:/usr/bin:/sbin:/bin".into(),
        "--no-block".into(),
        "--quiet".into(),
        "--".into(),
        program.into(),
    ];
    run.extend(args.iter().cloned());
    run
}

/// Whether `systemctl list-units` output shows a package transaction that is
/// still running.
pub fn any_running(list_units: &str) -> bool {
    list_units.lines().any(|line| {
        let fields: Vec<_> = line.split_whitespace().collect();
        match fields.as_slice() {
            [unit, _load, active, sub, ..] if unit.starts_with("linuxpilot-apt-") => {
                matches!(*active, "activating" | "deactivating" | "reloading")
                    || (*active == "active" && *sub != "exited")
            }
            _ => false,
        }
    })
}

/// Maps `systemctl show` properties to a transaction state and exit code.
pub fn classify(show: &str) -> (&'static str, Option<i32>) {
    let props: HashMap<_, _> = show.lines().filter_map(|l| l.split_once('=')).collect();
    let get = |k: &str| props.get(k).copied().unwrap_or("");
    let code = get("ExecMainStatus").parse::<i32>().ok();
    if get("LoadState") != "loaded" {
        return ("unknown", None);
    }
    match (get("ActiveState"), get("SubState")) {
        ("activating" | "deactivating" | "reloading", _) => ("running", None),
        ("active", "exited") if get("Result") == "success" && code == Some(0) => {
            ("succeeded", code)
        }
        ("active", "exited") | ("failed", _) => ("failed", code),
        ("active", _) => ("running", None),
        _ => ("unknown", code),
    }
}

/// The end of `text`, at most `max` bytes, cut at a character boundary.
pub fn tail(text: &str, max: usize) -> &str {
    if text.len() <= max {
        return text;
    }
    let mut start = text.len() - max;
    while !text.is_char_boundary(start) {
        start += 1;
    }
    &text[start..]
}

struct Captured {
    success: bool,
    stdout: String,
    stderr: String,
}

/// Runs a fixed tool with a clean environment and no shell, and returns its
/// bounded output.
async fn capture(program: &str, args: &[String], limit: Duration) -> anyhow::Result<Captured> {
    let mut child = Command::new(program)
        .args(args)
        .env_clear()
        .env("PATH", "/usr/sbin:/usr/bin:/sbin:/bin")
        .env("LC_ALL", "C")
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .kill_on_drop(true)
        .spawn()?;
    let stdout = child.stdout.take().expect("piped stdout");
    let stderr = child.stderr.take().expect("piped stderr");
    async fn read_bounded<R: tokio::io::AsyncRead + Unpin>(
        mut reader: R,
        limit: usize,
    ) -> std::io::Result<Vec<u8>> {
        let mut buf_out = Vec::new();
        let mut chunk = [0u8; 8192];
        loop {
            let n = reader.read(&mut chunk).await?;
            if n == 0 {
                break;
            }
            if buf_out.len() < limit {
                let take = n.min(limit - buf_out.len());
                buf_out.extend_from_slice(&chunk[..take]);
            }
        }
        Ok(buf_out)
    }
    let run = async {
        let (read_out, read_err) = tokio::join!(
            read_bounded(stdout, 4 * 1024 * 1024),
            read_bounded(stderr, 64 * 1024),
        );
        let out = read_out?;
        let err = read_err?;
        let status = child.wait().await?;
        anyhow::Ok(Captured {
            success: status.success(),
            stdout: String::from_utf8_lossy(&out).into_owned(),
            stderr: String::from_utf8_lossy(&err).into_owned(),
        })
    };
    tokio::time::timeout(limit, run)
        .await
        .map_err(|_| anyhow::anyhow!("{program} did not finish in time"))?
}

/// The first APT error line, for messages shown to the administrator.
fn apt_error(stderr: &str) -> String {
    stderr
        .lines()
        .find_map(|l| l.strip_prefix("E: "))
        .map(|l| tail(l.trim(), 300).to_string())
        .unwrap_or_else(|| "APT reported an error; see the system journal".into())
}

fn ensure_tool(path: &str) -> anyhow::Result<()> {
    anyhow::ensure!(
        Path::new(path).is_file(),
        "{path} is not installed; package management needs APT and systemd"
    );
    Ok(())
}

async fn running_transaction() -> anyhow::Result<bool> {
    let list = capture(
        SYSTEMCTL,
        &[
            "list-units".into(),
            "--all".into(),
            "--plain".into(),
            "--no-legend".into(),
            "--no-pager".into(),
            "linuxpilot-apt-*.service".into(),
        ],
        Duration::from_secs(5),
    )
    .await?;
    Ok(any_running(&list.stdout))
}

/// Plans, checks and starts a transaction. Returns its id and plan.
pub async fn start(
    action: PackageAction,
    packages: &[String],
    allow_removals: &[String],
    policy: &Policy,
) -> anyhow::Result<serde_json::Value> {
    anyhow::ensure!(
        policy.package_management,
        "Package management is turned off in the helper policy"
    );
    for tool in [APT_GET, DPKG, SYSTEMD_RUN, SYSTEMCTL] {
        ensure_tool(tool)?;
    }
    anyhow::ensure!(
        !running_transaction().await?,
        "Another package transaction is still running; wait for it to finish"
    );
    let plan = match simulation_args(action, packages) {
        Some(args) => {
            // The API waits 35 seconds for the helper; planning must fit in that.
            let simulated = capture(APT_GET, &args, Duration::from_secs(20)).await?;
            anyhow::ensure!(
                simulated.success,
                "APT cannot plan this transaction: {}",
                apt_error(&simulated.stderr)
            );
            let plan = parse_simulation(&simulated.stdout);
            check_plan(&plan, action, packages, allow_removals, policy)?;
            plan
        }
        None => Plan::default(),
    };
    let no_remove = plan.removals.is_empty();
    let (program, args) = transaction_command(action, packages, no_remove);
    let id = format!("linuxpilot-apt-{}", &crate::sessions::random_token()?[..16]);
    let started = capture(
        SYSTEMD_RUN,
        &transient_unit_args(&id, action, program, &args),
        Duration::from_secs(5),
    )
    .await?;
    anyhow::ensure!(
        started.success,
        "systemd could not start the package transaction: {}",
        tail(started.stderr.trim(), 300)
    );
    tracing::info!(transaction = %id, action = action.as_str(), "package transaction started");
    Ok(serde_json::json!({
        "transaction": id,
        "removals": plan.removals,
        "changes": plan.changes,
    }))
}

/// The state and recent output of a transaction. With `release`, a finished
/// transaction's unit is stopped and unloaded; its journal output remains.
pub async fn status(id: &str, release: bool) -> anyhow::Result<TransactionStatus> {
    anyhow::ensure!(valid_transaction_id(id), "Invalid package transaction id");
    let unit = format!("{id}.service");
    let show = capture(
        SYSTEMCTL,
        &[
            "show".into(),
            "--property=LoadState,ActiveState,SubState,Result,ExecMainStatus".into(),
            "--".into(),
            unit.clone(),
        ],
        Duration::from_secs(10),
    )
    .await?;
    let (state, exit_code) = classify(&show.stdout);
    let journal = capture(
        JOURNALCTL,
        &[
            format!("--unit={unit}"),
            "--output=cat".into(),
            "--no-pager".into(),
            "--quiet".into(),
            "--lines=2000".into(),
        ],
        Duration::from_secs(10),
    )
    .await
    .map(|j| j.stdout)
    .unwrap_or_default();
    if release && matches!(state, "succeeded" | "failed") {
        for verb in ["stop", "reset-failed"] {
            let _ = capture(
                SYSTEMCTL,
                &[verb.into(), "--".into(), unit.clone()],
                Duration::from_secs(10),
            )
            .await;
        }
    }
    Ok(TransactionStatus {
        state: state.into(),
        exit_code,
        output: tail(&journal, MAX_OUTPUT).to_string(),
    })
}

const APT_SOURCES_D: &str = "/etc/apt/sources.list.d";
const MAX_SOURCE_BYTES: usize = 64 * 1024;

fn has_apt_uri_scheme(token: &str) -> bool {
    [
        "http://",
        "https://",
        "ftp://",
        "file:",
        "copy:",
        "cdrom:",
        "mirror://",
        "mirror+http://",
        "mirror+https://",
        "tor+http://",
        "tor+https://",
    ]
    .iter()
    .any(|prefix| token.starts_with(prefix))
}

fn is_apt_one_line_entry(trimmed: &str) -> bool {
    let rest = if let Some(r) = trimmed.strip_prefix("deb-src") {
        r
    } else if let Some(r) = trimmed.strip_prefix("deb") {
        r
    } else {
        return false;
    };
    if !rest.starts_with([' ', '\t']) {
        return false;
    }
    let mut after = rest.trim_start();
    if after.starts_with('[') {
        let Some(end) = after.find(']') else {
            return false;
        };
        after = after[end + 1..].trim_start();
    }
    let first_token = after.split_whitespace().next().unwrap_or("");
    has_apt_uri_scheme(first_token)
}

fn strip_comment_prefix(line: &str) -> Option<&str> {
    let trimmed = line.trim_start();
    if !trimmed.starts_with('#') {
        return None;
    }
    Some(trimmed.trim_start_matches('#').trim_start())
}

const DISABLED_APT_MARKER: &str = "# linuxpilot-disabled: ";

pub fn rewrite_apt_list(content: &str, enabled: bool) -> anyhow::Result<String> {
    let has_marked = content.lines().any(|line| {
        line.trim_start()
            .strip_prefix(DISABLED_APT_MARKER)
            .is_some_and(|rest| is_apt_one_line_entry(rest.trim_start()))
    });
    let mut out = Vec::new();
    let mut found = false;
    for line in content.lines() {
        let trimmed = line.trim_start();
        if is_apt_one_line_entry(trimmed) {
            found = true;
            if enabled {
                out.push(line.to_string());
            } else {
                out.push(format!("{DISABLED_APT_MARKER}{trimmed}"));
            }
        } else if let Some(marked) = trimmed.strip_prefix(DISABLED_APT_MARKER)
            && is_apt_one_line_entry(marked.trim_start())
        {
            found = true;
            if enabled {
                out.push(marked.trim_start().to_string());
            } else {
                out.push(line.to_string());
            }
        } else if let Some(uncommented) = strip_comment_prefix(line)
            && is_apt_one_line_entry(uncommented)
        {
            found = true;
            // When enabling a file that wasn't disabled with LinuxPilot's marker,
            // only uncomment `deb` entries (never intentionally commented `# deb-src`).
            if enabled
                && !has_marked
                && uncommented
                    .strip_prefix("deb")
                    .is_some_and(|rest| rest.starts_with([' ', '\t']))
            {
                out.push(uncommented.to_string());
            } else {
                out.push(line.to_string());
            }
        } else {
            out.push(line.to_string());
        }
    }
    anyhow::ensure!(found, "No valid APT repository entry found in file");
    let mut rendered = out.join("\n");
    rendered.push('\n');
    Ok(rendered)
}

pub fn rewrite_apt_deb822(content: &str, enabled: bool) -> anyhow::Result<String> {
    let desired = if enabled {
        "Enabled: yes"
    } else {
        "Enabled: no"
    };
    let mut stanzas: Vec<Vec<String>> = Vec::new();
    let mut current: Vec<String> = Vec::new();
    let mut in_pgp = false;
    for line in content.lines() {
        let trimmed = line.trim();
        if trimmed.contains("-----BEGIN PGP PUBLIC KEY BLOCK-----") {
            in_pgp = true;
        }
        if trimmed.contains("-----END PGP PUBLIC KEY BLOCK-----") {
            in_pgp = false;
        }
        if trimmed.is_empty() && !in_pgp {
            if !current.is_empty() {
                stanzas.push(std::mem::take(&mut current));
            }
        } else {
            current.push(line.to_string());
        }
    }
    if !current.is_empty() {
        stanzas.push(current);
    }

    let mut found = false;
    let mut rendered_stanzas = Vec::new();
    for stanza in stanzas {
        let has_repo_fields = stanza.iter().any(|l| {
            !l.starts_with([' ', '\t', '#'])
                && l.split_once(':').is_some_and(|(k, _)| {
                    matches!(k.trim().to_ascii_lowercase().as_str(), "types" | "uris")
                })
        });
        if !has_repo_fields {
            rendered_stanzas.push(stanza.join("\n"));
            continue;
        }
        found = true;
        let mut updated = Vec::with_capacity(stanza.len() + 1);
        let mut saw_enabled = false;
        let mut inserted = false;
        for line in &stanza {
            let is_top_field = !line.starts_with([' ', '\t', '#']) && line.contains(':');
            if is_top_field {
                let key = line.split_once(':').map(|(k, _)| k.trim()).unwrap_or("");
                if key.eq_ignore_ascii_case("Enabled") {
                    if !saw_enabled {
                        updated.push(desired.to_string());
                        saw_enabled = true;
                        inserted = true;
                    }
                    continue;
                }
            }
            updated.push(line.clone());
        }
        if !inserted {
            let pos = updated
                .iter()
                .position(|l| !l.starts_with([' ', '\t', '#']) && l.contains(':'))
                .unwrap_or(0);
            updated.insert(pos, desired.to_string());
        }
        rendered_stanzas.push(updated.join("\n"));
    }
    anyhow::ensure!(
        found,
        "No valid DEB822 APT repository stanza found in source file"
    );
    let mut rendered = rendered_stanzas.join("\n\n");
    rendered.push('\n');
    Ok(rendered)
}

pub fn set_apt_source_in_dir(dir_path: &Path, file: &str, enabled: bool) -> anyhow::Result<()> {
    use cap_std::fs::{OpenOptions, OpenOptionsExt, Permissions, PermissionsExt};
    use std::os::fd::AsRawFd;

    anyhow::ensure!(
        valid_apt_source_file(file),
        "Invalid APT source drop-in filename"
    );
    anyhow::ensure!(
        !is_protected_apt_source_file(file),
        "Primary OS package repositories cannot be disabled"
    );
    let dir = cap_std::fs::Dir::open_ambient_dir(dir_path, cap_std::ambient_authority())?;
    let meta = dir
        .symlink_metadata(file)
        .map_err(|_| anyhow::anyhow!("APT source file {file} was not found"))?;
    anyhow::ensure!(
        meta.is_file() && !meta.is_symlink(),
        "APT source must be a regular non-symlink file"
    );
    let f = dir.open_with(
        file,
        OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK),
    )?;
    let mut raw = Vec::new();
    f.take(MAX_SOURCE_BYTES as u64 + 1).read_to_end(&mut raw)?;
    anyhow::ensure!(
        raw.len() <= MAX_SOURCE_BYTES,
        "APT source file exceeds 64 KiB"
    );
    let content =
        String::from_utf8(raw).map_err(|_| anyhow::anyhow!("APT source file is not UTF-8"))?;
    let updated = if file.ends_with(".sources") {
        rewrite_apt_deb822(&content, enabled)?
    } else {
        rewrite_apt_list(&content, enabled)?
    };

    let suffix = crate::sessions::random_token()
        .map(|t| t[..16].to_string())
        .unwrap_or_else(|_| format!("{:016x}", std::process::id()));
    let temp = format!(".linuxpilot-{suffix}.tmp");
    let mut tmp = dir.open_with(
        &temp,
        OpenOptions::new().write(true).create_new(true).mode(0o644),
    )?;
    let res = (|| -> anyhow::Result<()> {
        tmp.write_all(updated.as_bytes())?;
        // Ensure 0644 root:root despite helper UMask=0077 and Group=linuxpilot so `_apt` can read it.
        tmp.set_permissions(Permissions::from_mode(0o644))?;
        unsafe {
            if libc::geteuid() == 0 && libc::fchown(tmp.as_raw_fd(), 0, 0) != 0 {
                return Err(std::io::Error::last_os_error().into());
            }
        }
        tmp.sync_all()?;
        dir.rename(&temp, &dir, file)?;
        if let Ok(parent_dir) = std::fs::File::open(dir_path) {
            let _ = parent_dir.sync_all();
        }
        Ok(())
    })();
    if let Err(err) = res {
        let _ = dir.remove_file(&temp);
        return Err(err);
    }
    Ok(())
}

pub fn set_apt_source(file: &str, enabled: bool, policy: &Policy) -> anyhow::Result<()> {
    anyhow::ensure!(
        policy.package_management,
        "Package management is turned off in the helper policy"
    );
    set_apt_source_in_dir(Path::new(APT_SOURCES_D), file, enabled)
}

/// Builds the fixed `apt-mark` command vector for holding or unholding a package.
pub fn hold_command(package: &str, hold: bool) -> (&'static str, Vec<String>) {
    (
        APT_MARK,
        vec![
            if hold { "hold" } else { "unhold" }.into(),
            "--".into(),
            package.into(),
        ],
    )
}

/// Marks a Debian package as held or unheld via `/usr/bin/apt-mark`.
pub async fn set_package_hold(
    package: &str,
    hold: bool,
    policy: &Policy,
) -> anyhow::Result<serde_json::Value> {
    anyhow::ensure!(
        policy.package_management,
        "Package management is turned off in the helper policy"
    );
    anyhow::ensure!(valid_package_name(package), "Invalid Debian package name");
    ensure_tool(APT_MARK)?;
    let (program, args) = hold_command(package, hold);
    let captured = capture(program, &args, Duration::from_secs(15)).await?;
    if !captured.success {
        let detail = captured
            .stderr
            .lines()
            .find_map(|l| l.strip_prefix("E: "))
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| captured.stderr.trim());
        let detail = tail(detail, 300);
        anyhow::bail!(
            "apt-mark could not {} {package}: {}",
            if hold { "hold" } else { "unhold" },
            if detail.is_empty() {
                "command failed"
            } else {
                detail
            }
        );
    }
    tracing::info!(package = %package, held = hold, "package hold state updated");
    Ok(serde_json::json!({
        "package": package,
        "held": hold,
    }))
}

/// Renders `/etc/apt/apt.conf.d/99linuxpilot-unattended-upgrades` in `apt.conf(5)` syntax.
pub fn render_unattended_upgrades_conf(config: &UnattendedUpgradesConfig) -> String {
    let periodic_flag = if config.enabled { "1" } else { "0" };
    let mut lines = vec![
        "// Managed by LinuxPilot. Do not edit by hand.".to_string(),
        format!(r#"APT::Periodic::Update-Package-Lists "{periodic_flag}";"#),
        format!(r#"APT::Periodic::Unattended-Upgrade "{periodic_flag}";"#),
        format!(
            r#"APT::Periodic::AutocleanInterval "{}";"#,
            config.autoclean_interval_days
        ),
        format!(
            r#"Unattended-Upgrade::Automatic-Reboot "{}";"#,
            config.auto_reboot
        ),
    ];
    if let Some(reboot_time) = &config.auto_reboot_time {
        lines.push(format!(
            r#"Unattended-Upgrade::Automatic-Reboot-Time "{reboot_time}";"#
        ));
    }
    lines.push(format!(
        r#"Unattended-Upgrade::Remove-Unused-Dependencies "{}";"#,
        config.remove_unused_dependencies
    ));
    lines.push(format!(
        r#"Unattended-Upgrade::Remove-Unused-Kernel-Packages "{}";"#,
        config.remove_unused_kernel_packages
    ));
    lines.push("#clear Unattended-Upgrade::Allowed-Origins;".to_string());
    lines.push("#clear Unattended-Upgrade::Origins-Pattern;".to_string());

    lines.push("Unattended-Upgrade::Allowed-Origins {".to_string());
    lines.push(r#"    "${distro_id}:${distro_codename}-security";"#.to_string());
    lines.push(r#"    "${distro_id}ESMApps:${distro_codename}-apps-security";"#.to_string());
    lines.push(r#"    "${distro_id}ESM:${distro_codename}-infra-security";"#.to_string());
    if config.origins_mode == UnattendedOriginsMode::AllUpdates {
        lines.push(r#"    "${distro_id}:${distro_codename}-updates";"#.to_string());
    }
    lines.push("};".to_string());

    lines.push("Unattended-Upgrade::Origins-Pattern {".to_string());
    lines.push(r#"    "origin=Debian,codename=${distro_codename}-security";"#.to_string());
    lines.push(r#"    "origin=Ubuntu,archive=${distro_codename}-security";"#.to_string());
    if config.origins_mode == UnattendedOriginsMode::AllUpdates {
        lines.push(r#"    "origin=Debian,codename=${distro_codename}-updates";"#.to_string());
        lines.push(r#"    "origin=Ubuntu,archive=${distro_codename}-updates";"#.to_string());
    }
    lines.push("};".to_string());
    lines.push(String::new());
    lines.join("\n")
}

fn write_dropin_bytes_in_dir(dir_path: &Path, filename: &str, bytes: &[u8]) -> anyhow::Result<()> {
    use cap_std::fs::{OpenOptions, OpenOptionsExt, Permissions, PermissionsExt};
    use std::os::fd::AsRawFd;

    let dir = cap_std::fs::Dir::open_ambient_dir(dir_path, cap_std::ambient_authority())?;
    if let Ok(meta) = dir.symlink_metadata(filename) {
        anyhow::ensure!(
            meta.is_file() && !meta.is_symlink(),
            "Managed APT config drop-in {filename} must be a regular non-symlink file"
        );
    }

    let suffix = crate::sessions::random_token()
        .map(|t| t[..16].to_string())
        .unwrap_or_else(|_| format!("{:016x}", std::process::id()));
    let temp = format!(".linuxpilot-{suffix}.tmp");
    let mut tmp = dir.open_with(
        &temp,
        OpenOptions::new()
            .write(true)
            .create_new(true)
            .custom_flags(libc::O_NOFOLLOW)
            .mode(0o644),
    )?;
    let res = (|| -> anyhow::Result<()> {
        tmp.write_all(bytes)?;
        tmp.set_permissions(Permissions::from_mode(0o644))?;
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

fn snapshot_dropin_in_dir(dir_path: &Path, filename: &str) -> anyhow::Result<Option<Vec<u8>>> {
    use cap_std::fs::{OpenOptions, OpenOptionsExt};

    let dir = cap_std::fs::Dir::open_ambient_dir(dir_path, cap_std::ambient_authority())?;
    match dir.symlink_metadata(filename) {
        Ok(meta) => {
            anyhow::ensure!(
                meta.is_file() && !meta.is_symlink(),
                "Managed APT config drop-in {filename} must be a regular non-symlink file"
            );
            let f = dir.open_with(
                filename,
                OpenOptions::new()
                    .read(true)
                    .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK),
            )?;
            let mut raw = Vec::new();
            f.take(MAX_SOURCE_BYTES as u64 + 1).read_to_end(&mut raw)?;
            anyhow::ensure!(
                raw.len() <= MAX_SOURCE_BYTES,
                "Existing APT config drop-in exceeds 64 KiB"
            );
            Ok(Some(raw))
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(e) => Err(e.into()),
    }
}

fn restore_dropin_in_dir(
    dir_path: &Path,
    filename: &str,
    previous: Option<&[u8]>,
) -> anyhow::Result<()> {
    match previous {
        Some(bytes) => write_dropin_bytes_in_dir(dir_path, filename, bytes),
        None => {
            let dir = cap_std::fs::Dir::open_ambient_dir(dir_path, cap_std::ambient_authority())?;
            match dir.remove_file(filename) {
                Ok(()) => Ok(()),
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
                Err(e) => Err(e.into()),
            }
        }
    }
}

/// Atomically writes `99linuxpilot-unattended-upgrades` inside `dir`.
pub fn write_unattended_upgrades_in_dir(
    dir: &Path,
    config: &UnattendedUpgradesConfig,
) -> anyhow::Result<()> {
    config.validate().map_err(|e| anyhow::anyhow!(e))?;
    let rendered = render_unattended_upgrades_conf(config);
    write_dropin_bytes_in_dir(dir, UNATTENDED_DROPIN_NAME, rendered.as_bytes())
}

/// Validates and writes `/etc/apt/apt.conf.d/99linuxpilot-unattended-upgrades`,
/// verifying the full APT config tree via `/usr/bin/apt-config dump --no-empty`.
pub async fn configure_unattended_upgrades(
    config: &UnattendedUpgradesConfig,
    policy: &Policy,
) -> anyhow::Result<serde_json::Value> {
    anyhow::ensure!(
        policy.package_management,
        "Package management is turned off in the helper policy"
    );
    config.validate().map_err(|e| anyhow::anyhow!(e))?;
    anyhow::ensure!(
        Path::new(UNATTENDED_UPGRADE).is_file(),
        "unattended-upgrades is not installed on this host ({UNATTENDED_UPGRADE} missing)"
    );
    ensure_tool(APT_CONFIG)?;

    let conf_dir = Path::new(APT_CONF_D);
    let previous = snapshot_dropin_in_dir(conf_dir, UNATTENDED_DROPIN_NAME)?;
    write_unattended_upgrades_in_dir(conf_dir, config)?;

    let validation = capture(
        APT_CONFIG,
        &["dump".into(), "--no-empty".into()],
        Duration::from_secs(15),
    )
    .await;
    let valid = match &validation {
        Ok(c) if c.success => Ok(()),
        Ok(c) => Err(anyhow::anyhow!(
            "APT rejected the unattended-upgrades configuration: {}",
            tail(
                if c.stderr.trim().is_empty() {
                    "apt-config exited with an error"
                } else {
                    c.stderr.trim()
                },
                300
            )
        )),
        Err(e) => Err(anyhow::anyhow!("APT configuration validation failed: {e}")),
    };
    if let Err(err) = valid {
        let _ = restore_dropin_in_dir(conf_dir, UNATTENDED_DROPIN_NAME, previous.as_deref());
        return Err(err);
    }

    tracing::info!(
        enabled = config.enabled,
        origins = ?config.origins_mode,
        "unattended-upgrades drop-in updated"
    );
    Ok(serde_json::json!({
        "managed_file": UNATTENDED_DROPIN_PATH,
        "config": config,
    }))
}

#[cfg(test)]
mod tests {
    use super::*;
    fn names(v: &[&str]) -> Vec<String> {
        v.iter().map(|s| s.to_string()).collect()
    }
    fn policy() -> Policy {
        crate::authorization::test_policy(991, "/srv/linuxpilot/files".into())
    }
    const SIMULATION: &str = "\
NOTE: This is only a simulation!
Reading package lists...
Remv hello [2.10-3]
Purg cowsay [3.03+dfsg2-8]
Inst sl (5.02-1 Debian:12.5/stable [arm64])
Conf sl (5.02-1 Debian:12.5/stable [arm64])
";

    #[test]
    fn simulation_lists_removals_and_changes() {
        let plan = parse_simulation(SIMULATION);
        assert_eq!(plan.removals, ["hello", "cowsay"]);
        assert_eq!(plan.changes, 3);
        assert_eq!(
            parse_simulation("0 upgraded, 0 newly installed"),
            Plan::default()
        );
    }

    #[test]
    fn plans_with_unapproved_or_protected_removals_are_refused() {
        let p = policy();
        let plan = parse_simulation(SIMULATION);
        // Removing hello removes cowsay too: approved only if it was previewed.
        assert!(check_plan(&plan, PackageAction::Remove, &names(&["hello"]), &[], &p).is_err());
        assert!(
            check_plan(
                &plan,
                PackageAction::Remove,
                &names(&["hello"]),
                &names(&["cowsay"]),
                &p
            )
            .is_ok()
        );
        // An install may not remove anything that was not shown.
        assert!(check_plan(&plan, PackageAction::Install, &names(&["sl"]), &[], &p).is_err());
        // Protected packages: built in, from the policy, and with an architecture.
        let sudo = Plan {
            removals: names(&["sudo"]),
            changes: 1,
        };
        assert!(
            check_plan(
                &sudo,
                PackageAction::Remove,
                &names(&["sudo"]),
                &names(&["sudo"]),
                &p
            )
            .is_err()
        );
        assert!(is_protected("libc6:arm64", &p));
        assert!(is_protected("nginx", &p), "policy protected_packages");
        assert!(!is_protected("hello", &p));
        assert!(
            check_plan(
                &Plan::default(),
                PackageAction::Purge,
                &names(&["openssh-server"]),
                &[],
                &p
            )
            .is_err()
        );
    }

    #[test]
    fn commands_are_fixed_and_names_follow_a_separator() {
        let (program, args) = transaction_command(PackageAction::Install, &names(&["hello"]), true);
        assert_eq!(program, APT_GET);
        assert!(args.contains(&"--no-remove".to_string()));
        let dashdash = args.iter().position(|a| a == "--").unwrap();
        assert_eq!(args[dashdash - 1], "install");
        assert_eq!(&args[dashdash + 1..], ["hello"]);
        assert!(!args.iter().any(|a| a.contains("allow-remove-essential")));

        let (_, args) = transaction_command(PackageAction::Remove, &names(&["hello"]), false);
        assert!(!args.contains(&"--no-remove".to_string()));
        assert_eq!(
            transaction_command(PackageAction::Repair, &[], true),
            (
                DPKG,
                names(&["--force-confdef", "--force-confold", "--configure", "-a"])
            )
        );
        assert_eq!(
            transaction_command(PackageAction::Refresh, &[], true).1,
            ["-q", "update"]
        );
        assert_eq!(
            simulation_args(PackageAction::Purge, &names(&["hello"])).unwrap(),
            names(&[
                "-s",
                "-q",
                "-o",
                "Debug::NoLocking=true",
                "purge",
                "--",
                "hello"
            ])
        );
        assert!(simulation_args(PackageAction::Refresh, &[]).is_none());

        let run = transient_unit_args(
            "linuxpilot-apt-0123456789abcdef",
            PackageAction::Install,
            APT_GET,
            &names(&["install", "--", "hello"]),
        );
        assert_eq!(run[0], "--unit=linuxpilot-apt-0123456789abcdef");
        let program_at = run.iter().position(|a| a == APT_GET).unwrap();
        assert_eq!(run[program_at - 1], "--");
        assert!(run.contains(&"--setenv=DEBIAN_FRONTEND=noninteractive".to_string()));
    }

    #[test]
    fn unit_states_map_to_transaction_states() {
        let show = |active: &str, sub: &str, result: &str, code: &str| {
            format!(
                "LoadState=loaded\nActiveState={active}\nSubState={sub}\nResult={result}\nExecMainStatus={code}\n"
            )
        };
        assert_eq!(
            classify(&show("active", "running", "success", "0")).0,
            "running"
        );
        assert_eq!(
            classify(&show("activating", "start", "success", "0")).0,
            "running"
        );
        assert_eq!(
            classify(&show("active", "exited", "success", "0")),
            ("succeeded", Some(0))
        );
        assert_eq!(
            classify(&show("failed", "failed", "exit-code", "100")),
            ("failed", Some(100))
        );
        assert_eq!(
            classify("LoadState=not-found\nActiveState=inactive\n").0,
            "unknown"
        );

        let list = "\
linuxpilot-apt-0123456789abcdef.service loaded active exited LinuxPilot package transaction (install)
linuxpilot-apt-fedcba9876543210.service loaded failed failed LinuxPilot package transaction (remove)
";
        assert!(!any_running(list));
        assert!(any_running(
            "linuxpilot-apt-0123456789abcdef.service loaded active running LinuxPilot\n"
        ));
        assert!(!any_running("ssh.service loaded active running OpenSSH\n"));
    }

    #[test]
    fn output_is_cut_at_a_character_boundary() {
        let text = format!("{}ö-end", "a".repeat(10));
        assert_eq!(tail(&text, 5), "-end");
        assert_eq!(tail("short", 100), "short");
        assert_eq!(
            apt_error("W: warning\nE: Unable to locate package nope\n"),
            "Unable to locate package nope"
        );
    }

    #[test]
    fn rewrites_apt_list_and_deb822_sources_cleanly_in_tempdir() {
        let tmp = tempfile::tempdir().unwrap();
        let list_path = tmp.path().join("cursor.list");
        std::fs::write(
            &list_path,
            "### THIS FILE IS AUTOMATICALLY CONFIGURED ###\n\
             # You may comment out this entry, but any other modifications may be lost.\n\
             deb [arch=amd64,arm64] https://downloads.cursor.com/aptrepo stable main\n",
        )
        .unwrap();

        set_apt_source_in_dir(tmp.path(), "cursor.list", false).unwrap();
        let disabled = std::fs::read_to_string(&list_path).unwrap();
        assert!(disabled.contains("# You may comment out this entry"));
        assert!(disabled.contains(
            "\n# linuxpilot-disabled: deb [arch=amd64,arm64] https://downloads.cursor.com/aptrepo stable main\n"
        ));

        set_apt_source_in_dir(tmp.path(), "cursor.list", true).unwrap();
        let reenabled = std::fs::read_to_string(&list_path).unwrap();
        assert!(reenabled.contains("# You may comment out this entry"));
        assert!(reenabled.contains(
            "\ndeb [arch=amd64,arm64] https://downloads.cursor.com/aptrepo stable main\n"
        ));

        let deb822_path = tmp.path().join("vscode.sources");
        std::fs::write(
            &deb822_path,
            "### THIS FILE IS AUTOMATICALLY CONFIGURED ###\n\
             Types: deb\n\
             URIs: https://packages.microsoft.com/repos/code\n\
             Suites: stable\n\
             Components: main\n\
             Signed-By: /usr/share/keyrings/microsoft.gpg\n",
        )
        .unwrap();

        set_apt_source_in_dir(tmp.path(), "vscode.sources", false).unwrap();
        let deb_disabled = std::fs::read_to_string(&deb822_path).unwrap();
        assert!(deb_disabled.contains("Enabled: no\nTypes: deb\n"));

        set_apt_source_in_dir(tmp.path(), "vscode.sources", true).unwrap();
        let deb_enabled = std::fs::read_to_string(&deb822_path).unwrap();
        assert!(deb_enabled.contains("Enabled: yes\nTypes: deb\n"));
        assert!(!deb_enabled.contains("Enabled: no"));

        // Protected OS repos and symlinks are strictly refused.
        std::fs::write(
            tmp.path().join("ubuntu.sources"),
            "Types: deb\nURIs: http://archive.ubuntu.com/ubuntu\nSuites: noble\n",
        )
        .unwrap();
        assert!(set_apt_source_in_dir(tmp.path(), "ubuntu.sources", false).is_err());

        std::os::unix::fs::symlink(&list_path, tmp.path().join("link.list")).unwrap();
        assert!(set_apt_source_in_dir(tmp.path(), "link.list", false).is_err());
    }

    #[test]
    fn hold_command_is_fixed_and_uses_separator() {
        let (bin, args) = hold_command("nginx", true);
        assert_eq!(bin, APT_MARK);
        assert_eq!(args, vec!["hold", "--", "nginx"]);

        let (bin, args) = hold_command("libc6:amd64", false);
        assert_eq!(bin, APT_MARK);
        assert_eq!(args, vec!["unhold", "--", "libc6:amd64"]);
    }

    #[tokio::test]
    async fn set_package_hold_enforces_policy_and_package_name() {
        let mut p = policy();
        p.package_management = false;
        let err = set_package_hold("nginx", true, &p)
            .await
            .unwrap_err()
            .to_string();
        assert!(err.contains("turned off"), "{err}");

        p.package_management = true;
        assert!(set_package_hold("-oAPT::Bad", true, &p).await.is_err());
        assert!(set_package_hold("nginx;id", false, &p).await.is_err());
    }

    #[test]
    fn renders_unattended_upgrades_conf_for_both_modes() {
        let security_cfg = UnattendedUpgradesConfig {
            enabled: true,
            origins_mode: UnattendedOriginsMode::SecurityOnly,
            auto_reboot: true,
            auto_reboot_time: Some("03:30".into()),
            remove_unused_dependencies: true,
            remove_unused_kernel_packages: true,
            autoclean_interval_days: 7,
        };
        let security_rendered = render_unattended_upgrades_conf(&security_cfg);
        assert!(security_rendered.contains(r#"APT::Periodic::Update-Package-Lists "1";"#));
        assert!(security_rendered.contains(r#"APT::Periodic::Unattended-Upgrade "1";"#));
        assert!(security_rendered.contains(r#"APT::Periodic::AutocleanInterval "7";"#));
        assert!(security_rendered.contains(r#"Unattended-Upgrade::Automatic-Reboot "true";"#));
        assert!(
            security_rendered.contains(r#"Unattended-Upgrade::Automatic-Reboot-Time "03:30";"#)
        );
        assert!(
            security_rendered.contains(r#"Unattended-Upgrade::Remove-Unused-Dependencies "true";"#)
        );
        assert!(
            security_rendered
                .contains(r#"Unattended-Upgrade::Remove-Unused-Kernel-Packages "true";"#)
        );
        assert!(security_rendered.contains("#clear Unattended-Upgrade::Allowed-Origins;"));
        assert!(security_rendered.contains("#clear Unattended-Upgrade::Origins-Pattern;"));
        assert!(security_rendered.contains("${distro_codename}-security"));
        assert!(!security_rendered.contains("${distro_codename}-updates"));

        let all_cfg = UnattendedUpgradesConfig {
            enabled: false,
            origins_mode: UnattendedOriginsMode::AllUpdates,
            auto_reboot: false,
            auto_reboot_time: None,
            remove_unused_dependencies: false,
            remove_unused_kernel_packages: false,
            autoclean_interval_days: 0,
        };
        let all_rendered = render_unattended_upgrades_conf(&all_cfg);
        assert!(all_rendered.contains(r#"APT::Periodic::Update-Package-Lists "0";"#));
        assert!(all_rendered.contains(r#"APT::Periodic::Unattended-Upgrade "0";"#));
        assert!(!all_rendered.contains("Automatic-Reboot-Time"));
        assert!(all_rendered.contains("${distro_codename}-updates"));
        assert!(all_rendered.contains("origin=Ubuntu,archive=${distro_codename}-updates"));
    }

    #[tokio::test]
    async fn writes_unattended_upgrades_dropin_atomically_and_parses_with_apt_config() {
        use std::os::unix::fs::PermissionsExt;

        let tmp = tempfile::tempdir().unwrap();
        let cfg = UnattendedUpgradesConfig {
            enabled: true,
            origins_mode: UnattendedOriginsMode::SecurityOnly,
            auto_reboot: true,
            auto_reboot_time: Some("04:15".into()),
            remove_unused_dependencies: true,
            remove_unused_kernel_packages: false,
            autoclean_interval_days: 14,
        };
        write_unattended_upgrades_in_dir(tmp.path(), &cfg).unwrap();

        let dropin = tmp.path().join(UNATTENDED_DROPIN_NAME);
        let meta = std::fs::symlink_metadata(&dropin).unwrap();
        assert!(meta.is_file());
        assert_eq!(meta.permissions().mode() & 0o777, 0o644);
        assert_eq!(
            std::fs::read_to_string(&dropin).unwrap(),
            render_unattended_upgrades_conf(&cfg)
        );

        // Snapshot + restore helper test.
        let prev = snapshot_dropin_in_dir(tmp.path(), UNATTENDED_DROPIN_NAME)
            .unwrap()
            .unwrap();
        let updated = UnattendedUpgradesConfig {
            enabled: false,
            origins_mode: UnattendedOriginsMode::AllUpdates,
            ..cfg.clone()
        };
        write_unattended_upgrades_in_dir(tmp.path(), &updated).unwrap();
        assert_ne!(std::fs::read(&dropin).unwrap(), prev);
        restore_dropin_in_dir(tmp.path(), UNATTENDED_DROPIN_NAME, Some(&prev)).unwrap();
        assert_eq!(std::fs::read(&dropin).unwrap(), prev);

        // Symlink at target path must be refused.
        let link_dir = tempfile::tempdir().unwrap();
        std::os::unix::fs::symlink(&dropin, link_dir.path().join(UNATTENDED_DROPIN_NAME)).unwrap();
        assert!(write_unattended_upgrades_in_dir(link_dir.path(), &cfg).is_err());

        // Policy / validation refusal in configure_unattended_upgrades.
        let mut disabled_policy = policy();
        disabled_policy.package_management = false;
        assert!(
            configure_unattended_upgrades(&cfg, &disabled_policy)
                .await
                .is_err()
        );
        let mut invalid_cfg = cfg.clone();
        invalid_cfg.autoclean_interval_days = 400;
        assert!(
            configure_unattended_upgrades(&invalid_cfg, &policy())
                .await
                .is_err()
        );

        // Verify real apt-config parses the generated drop-in and clears earlier origins.
        if Path::new(APT_CONFIG).is_file() {
            let parts_dir = tmp.path().join("parts");
            std::fs::create_dir(&parts_dir).unwrap();
            std::fs::write(
                parts_dir.join("50unattended-upgrades"),
                "Unattended-Upgrade::Allowed-Origins {\n    \"${distro_id}:${distro_codename}-updates\";\n};\n",
            )
            .unwrap();
            write_unattended_upgrades_in_dir(&parts_dir, &cfg).unwrap();
            let apt_main = tmp.path().join("apt.conf");
            std::fs::write(
                &apt_main,
                format!("Dir::Etc::parts \"{}\";\n", parts_dir.display()),
            )
            .unwrap();

            let out = Command::new(APT_CONFIG)
                .args(["dump", "--no-empty"])
                .env_clear()
                .env("PATH", "/usr/sbin:/usr/bin:/sbin:/bin")
                .env("LC_ALL", "C")
                .env("APT_CONFIG", &apt_main)
                .output()
                .await
                .unwrap();
            assert!(
                out.status.success(),
                "apt-config failed: {}",
                String::from_utf8_lossy(&out.stderr)
            );
            let stdout = String::from_utf8_lossy(&out.stdout);
            assert!(stdout.contains(r#"APT::Periodic::Update-Package-Lists "1";"#));
            assert!(stdout.contains(r#"APT::Periodic::Unattended-Upgrade "1";"#));
            assert!(stdout.contains(r#"APT::Periodic::AutocleanInterval "14";"#));
            assert!(stdout.contains(r#"Unattended-Upgrade::Automatic-Reboot-Time "04:15";"#));
            assert!(stdout.contains("${distro_codename}-security"));
            assert!(!stdout.contains("${distro_codename}-updates"));
        }
    }

    #[test]
    fn rewrite_apt_list_preserves_commented_deb_src_on_roundtrip() {
        let initial = "\
deb https://example.com/apt bookworm main
# deb-src https://example.com/apt bookworm main
";
        let disabled = rewrite_apt_list(initial, false).unwrap();
        assert!(
            disabled.contains("# linuxpilot-disabled: deb https://example.com/apt bookworm main")
        );
        assert!(disabled.contains("# deb-src https://example.com/apt bookworm main"));
        let reenabled = rewrite_apt_list(&disabled, true).unwrap();
        assert!(reenabled.contains("deb https://example.com/apt bookworm main\n"));
        assert!(reenabled.contains("# deb-src https://example.com/apt bookworm main\n"));
        assert!(!reenabled.contains("\ndeb-src "));

        let tab_commented = "# deb\thttps://example.com/apt bookworm main\n";
        let enabled_tab = rewrite_apt_list(tab_commented, true).unwrap();
        assert_eq!(enabled_tab, "deb\thttps://example.com/apt bookworm main\n");
    }
}
