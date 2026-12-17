//! UFW firewall inspection and rollback-guarded configuration for Debian and
//! Ubuntu servers.
use crate::{
    authorization::Policy,
    rollback::{self, RollbackPayload, SavedFile},
};
use linuxpilot_shared::{FirewallChange, FirewallProtocol, PendingRollback, RollbackDomain};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::{os::unix::fs::PermissionsExt, path::Path, process::Stdio, time::Duration};
use tokio::process::Command;

const UFW: &str = "/usr/sbin/ufw";
const UFW_CONF: &str = "/etc/ufw/ufw.conf";
const DEFAULT_UFW: &str = "/etc/default/ufw";
const USER_RULES: &str = "/etc/ufw/user.rules";
const USER6_RULES: &str = "/etc/ufw/user6.rules";

const SNAPSHOT_FILES: &[&str] = &[UFW_CONF, DEFAULT_UFW, USER_RULES, USER6_RULES];

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct FirewallDefaults {
    pub incoming: String,
    pub outgoing: String,
    pub routed: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct FirewallRule {
    pub number: u32,
    pub to: String,
    pub action: String,
    pub direction: String,
    pub from: String,
    pub v6: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub comment: Option<String>,
}

const SYSTEMD_RUN: &str = "/usr/bin/systemd-run";

async fn run_ufw(args: &[String]) -> anyhow::Result<String> {
    // Run ufw via a transient systemd unit when systemd-run is available so
    // linuxpilot-helper.service's RestrictAddressFamilies and
    // ProtectKernelTunables do not block iptables-legacy sockets or sysctl.conf.
    let mut cmd = if Path::new(SYSTEMD_RUN).is_file() && Path::new("/run/systemd/system").is_dir() {
        let mut c = Command::new(SYSTEMD_RUN);
        c.args([
            "--wait",
            "--pipe",
            "--quiet",
            "--collect",
            "--property=StandardInput=null",
            "--setenv=PATH=/usr/sbin:/usr/bin:/sbin:/bin",
            "--setenv=LC_ALL=C",
            "--setenv=LANG=C",
            "--",
            UFW,
        ])
        .args(args);
        c
    } else {
        let mut c = Command::new(UFW);
        c.args(args);
        c
    };
    let output = tokio::time::timeout(
        Duration::from_secs(20),
        cmd.env_clear()
            .env("PATH", "/usr/sbin:/usr/bin:/sbin:/bin")
            .env("LC_ALL", "C")
            .env("LANG", "C")
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .kill_on_drop(true)
            .output(),
    )
    .await??;
    let stdout = String::from_utf8_lossy(&output.stdout).to_string();
    let stderr = String::from_utf8_lossy(&output.stderr).to_string();
    if !output.status.success() {
        let detail = if !stderr.trim().is_empty() {
            stderr.trim()
        } else if !stdout.trim().is_empty() {
            stdout.trim()
        } else {
            "ufw exited with an error"
        };
        anyhow::bail!("UFW failed: {detail}");
    }
    Ok(stdout)
}

fn map_default_policy_file_value(val: &str) -> &'static str {
    match val.trim().trim_matches('"').to_ascii_uppercase().as_str() {
        "ACCEPT" => "allow",
        "REJECT" => "reject",
        "DROP" => "deny",
        _ => "disabled",
    }
}

/// Parse `/etc/default/ufw` and `/etc/ufw/ufw.conf` for defaults, logging and IPv6
/// (used when UFW is inactive and `ufw status verbose` prints only `Status: inactive`).
pub fn parse_config_files(ufw_conf: &str, default_ufw: &str) -> (FirewallDefaults, String, bool) {
    let mut incoming = "deny".to_string();
    let mut outgoing = "allow".to_string();
    let mut routed = "disabled".to_string();
    let mut ipv6 = true;
    for line in default_ufw.lines() {
        let line = line.trim();
        if line.starts_with('#') || line.is_empty() {
            continue;
        }
        if let Some((k, v)) = line.split_once('=') {
            match k.trim() {
                "DEFAULT_INPUT_POLICY" => incoming = map_default_policy_file_value(v).into(),
                "DEFAULT_OUTPUT_POLICY" => outgoing = map_default_policy_file_value(v).into(),
                "DEFAULT_FORWARD_POLICY" => routed = map_default_policy_file_value(v).into(),
                "IPV6" => ipv6 = v.trim().trim_matches('"').eq_ignore_ascii_case("yes"),
                _ => {}
            }
        }
    }
    let mut logging = "low".to_string();
    for line in ufw_conf.lines() {
        let line = line.trim();
        if line.starts_with('#') || line.is_empty() {
            continue;
        }
        if let Some((k, v)) = line.split_once('=')
            && k.trim() == "LOGLEVEL"
        {
            logging = v.trim().trim_matches('"').to_ascii_lowercase();
        }
    }
    (
        FirewallDefaults {
            incoming,
            outgoing,
            routed,
        },
        logging,
        ipv6,
    )
}

/// Parse `ufw status verbose` header lines (under `LC_ALL=C`).
pub fn parse_verbose_header(
    output: &str,
    fallback_defaults: FirewallDefaults,
    fallback_logging: String,
) -> (bool, FirewallDefaults, String) {
    let mut active = false;
    let mut defaults = fallback_defaults;
    let mut logging = fallback_logging;
    for line in output.lines() {
        let trimmed = line.trim();
        if let Some(rest) = trimmed.strip_prefix("Status:") {
            active = rest.trim().eq_ignore_ascii_case("active");
        } else if let Some(rest) = trimmed.strip_prefix("Logging:") {
            let val = rest.trim().to_ascii_lowercase();
            if val.starts_with("off") {
                logging = "off".into();
            } else if let Some(inner) = val.split('(').nth(1).and_then(|s| s.split(')').next()) {
                logging = inner.trim().into();
            }
        } else if let Some(rest) = trimmed.strip_prefix("Default:") {
            for part in rest.split(',') {
                let p = part.trim().to_ascii_lowercase();
                if let Some(val) = p.strip_suffix("(incoming)") {
                    defaults.incoming = val.trim().into();
                } else if let Some(val) = p.strip_suffix("(outgoing)") {
                    defaults.outgoing = val.trim().into();
                } else if let Some(val) = p.strip_suffix("(routed)") {
                    defaults.routed = val.trim().into();
                }
            }
        }
    }
    (active, defaults, logging)
}

const ACTION_MARKERS: &[(&str, &str, &str)] = &[
    (" ALLOW IN ", "allow", "in"),
    (" DENY IN ", "deny", "in"),
    (" REJECT IN ", "reject", "in"),
    (" LIMIT IN ", "limit", "in"),
    (" ALLOW OUT ", "allow", "out"),
    (" DENY OUT ", "deny", "out"),
    (" REJECT OUT ", "reject", "out"),
    (" LIMIT OUT ", "limit", "out"),
    (" ALLOW FWD ", "allow", "fwd"),
    (" DENY FWD ", "deny", "fwd"),
    (" REJECT FWD ", "reject", "fwd"),
    (" ALLOW ", "allow", "in"),
    (" DENY ", "deny", "in"),
    (" REJECT ", "reject", "in"),
    (" LIMIT ", "limit", "in"),
];

/// Parse `ufw status numbered` into structured rule rows (under `LC_ALL=C`).
pub fn parse_numbered_rules(output: &str) -> Vec<FirewallRule> {
    let mut rules = Vec::new();
    for line in output.lines() {
        let trimmed = line.trim_start();
        let Some(after_open) = trimmed.strip_prefix('[') else {
            continue;
        };
        let Some((num_part, body)) = after_open.split_once(']') else {
            continue;
        };
        let Ok(number) = num_part.trim().parse::<u32>() else {
            continue;
        };
        let (main, comment) = match body.split_once(" # ") {
            Some((left, right)) => (
                left,
                Some(right.trim().to_string()).filter(|c| !c.is_empty()),
            ),
            None => (body, None),
        };
        let Some((idx, marker_len, action, direction)) =
            ACTION_MARKERS.iter().find_map(|(marker, act, dir)| {
                main.find(marker).map(|i| (i, marker.len(), *act, *dir))
            })
        else {
            continue;
        };
        let to = main[..idx].trim().to_string();
        let from = main[idx + marker_len..].trim().to_string();
        let v6 = to.contains("(v6)") || from.contains("(v6)");
        rules.push(FirewallRule {
            number,
            to,
            action: action.into(),
            direction: direction.into(),
            from,
            v6,
            comment,
        });
    }
    rules
}

/// Parse `ufw show added` rules when UFW is inactive.
pub fn parse_added_rules(output: &str) -> Vec<String> {
    output
        .lines()
        .map(str::trim)
        .filter(|line| line.starts_with("ufw "))
        .map(String::from)
        .collect()
}

/// Build the exact UFW argument list(s) for a validated `FirewallChange`.
pub fn change_commands(change: &FirewallChange) -> Vec<Vec<String>> {
    match change {
        FirewallChange::Enable => vec![vec!["--force".into(), "enable".into()]],
        FirewallChange::Disable => vec![vec!["--force".into(), "disable".into()]],
        FirewallChange::SetDefaults { incoming, outgoing } => vec![
            vec![
                "default".into(),
                incoming.as_str().into(),
                "incoming".into(),
            ],
            vec![
                "default".into(),
                outgoing.as_str().into(),
                "outgoing".into(),
            ],
        ],
        FirewallChange::SetLogging { level } => {
            vec![vec!["logging".into(), level.as_str().into()]]
        }
        FirewallChange::AddRule {
            rule_action,
            direction,
            port,
            protocol,
            from,
            comment,
        } => {
            let mut args = vec![rule_action.as_str().into(), direction.as_str().into()];
            if let Some(src) = from {
                args.extend([
                    "from".into(),
                    src.clone(),
                    "to".into(),
                    "any".into(),
                    "port".into(),
                    port.clone(),
                ]);
                if *protocol != FirewallProtocol::Any {
                    args.extend(["proto".into(), protocol.as_str().into()]);
                }
            } else if *protocol == FirewallProtocol::Any {
                args.push(port.clone());
            } else {
                args.push(format!("{port}/{}", protocol.as_str()));
            }
            if let Some(text) = comment {
                args.extend(["comment".into(), text.clone()]);
            }
            vec![args]
        }
        FirewallChange::DeleteRule { number } => {
            vec![vec!["--force".into(), "delete".into(), number.to_string()]]
        }
    }
}

pub fn summarize_change(change: &FirewallChange) -> String {
    match change {
        FirewallChange::Enable => "Enable UFW firewall".into(),
        FirewallChange::Disable => "Disable UFW firewall".into(),
        FirewallChange::SetDefaults { incoming, outgoing } => format!(
            "Set default policies: {} incoming, {} outgoing",
            incoming.as_str(),
            outgoing.as_str()
        ),
        FirewallChange::SetLogging { level } => format!("Set UFW logging to {}", level.as_str()),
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
                    "Add rule: {} {} {port}{proto} from {src}",
                    rule_action.as_str(),
                    direction.as_str()
                ),
                None => format!(
                    "Add rule: {} {} {port}{proto}",
                    rule_action.as_str(),
                    direction.as_str()
                ),
            }
        }
        FirewallChange::DeleteRule { number } => format!("Delete firewall rule #{number}"),
    }
}

fn snapshot_ufw_files() -> anyhow::Result<Vec<SavedFile>> {
    let mut saved = Vec::with_capacity(SNAPSHOT_FILES.len());
    for path in SNAPSHOT_FILES {
        let p = Path::new(path);
        match std::fs::metadata(p) {
            Ok(meta) => {
                let content = std::fs::read_to_string(p)?;
                saved.push(SavedFile {
                    path: (*path).to_string(),
                    content: Some(content),
                    mode: meta.permissions().mode() & 0o777,
                });
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                saved.push(SavedFile {
                    path: (*path).to_string(),
                    content: None,
                    mode: 0o640,
                });
            }
            Err(e) => return Err(e.into()),
        }
    }
    Ok(saved)
}

/// Read-only UFW firewall status returned by `HelperRequest::FirewallStatus`.
pub async fn status(policy: &Policy) -> anyhow::Result<Value> {
    if !Path::new(UFW).is_file() {
        return Ok(json!({
            "installed": false,
            "backend": "ufw",
            "active": false,
            "management": policy.firewall_management,
            "reason": "UFW is not installed on this server. Install the ufw package to inspect and manage firewall rules.",
            "pending_rollback": rollback::pending(RollbackDomain::Firewall),
        }));
    }
    let ufw_conf = std::fs::read_to_string(UFW_CONF).unwrap_or_default();
    let default_ufw = std::fs::read_to_string(DEFAULT_UFW).unwrap_or_default();
    let (fallback_defaults, fallback_logging, ipv6) = parse_config_files(&ufw_conf, &default_ufw);
    let verbose = run_ufw(&["status".into(), "verbose".into()]).await?;
    let (active, defaults, logging) =
        parse_verbose_header(&verbose, fallback_defaults, fallback_logging);
    let (rules, added_rules, raw_status) = if active {
        let numbered = run_ufw(&["status".into(), "numbered".into()]).await?;
        let parsed = parse_numbered_rules(&numbered);
        (parsed, Vec::new(), verbose)
    } else {
        let added = run_ufw(&["show".into(), "added".into()])
            .await
            .map(|out| parse_added_rules(&out))
            .unwrap_or_default();
        (Vec::new(), added, verbose)
    };
    let pending: Option<PendingRollback> = rollback::pending(RollbackDomain::Firewall);
    Ok(json!({
        "installed": true,
        "backend": "ufw",
        "active": active,
        "ipv6": ipv6,
        "defaults": defaults,
        "logging": logging,
        "rules": rules,
        "added_rules": added_rules,
        "raw_status": raw_status,
        "management": policy.firewall_management,
        "pending_rollback": pending,
    }))
}

/// Apply one typed UFW change and arm the timed dead-man's-switch rollback.
pub async fn apply(
    change: &FirewallChange,
    rollback_seconds: Option<u32>,
    policy: &Policy,
) -> anyhow::Result<Value> {
    anyhow::ensure!(
        policy.firewall_management,
        "Firewall management is turned off in the helper policy"
    );
    anyhow::ensure!(
        Path::new(UFW).is_file(),
        "UFW is not installed on this server"
    );
    anyhow::ensure!(
        rollback::pending(RollbackDomain::Firewall).is_none(),
        "A firewall change is awaiting confirmation. Confirm or revert it before making another change."
    );
    let timeout_seconds = rollback::clamp_timeout(rollback_seconds)?;
    let pre_verbose = run_ufw(&["status".into(), "verbose".into()]).await?;
    let was_active = pre_verbose
        .lines()
        .find_map(|l| l.trim().strip_prefix("Status:"))
        .is_some_and(|v| v.trim().eq_ignore_ascii_case("active"));
    let files = snapshot_ufw_files()?;

    for args in change_commands(change) {
        if let Err(err) = run_ufw(&args).await {
            let _ = restore(was_active, &files).await;
            return Err(err);
        }
    }

    let summary = summarize_change(change);
    let payload = RollbackPayload::Firewall {
        was_active,
        files: files.clone(),
    };
    let pending =
        match rollback::arm(RollbackDomain::Firewall, summary, timeout_seconds, payload).await {
            Ok(p) => p,
            Err(err) => {
                let _ = restore(was_active, &files).await;
                return Err(err);
            }
        };
    let current = status(policy).await.ok();
    Ok(json!({
        "pending_rollback": pending,
        "status": current,
    }))
}

/// Restore UFW configuration files and active/inactive state from a snapshot.
pub async fn restore(was_active: bool, files: &[SavedFile]) -> anyhow::Result<()> {
    for file in files {
        rollback::restore_saved_file(file)?;
    }
    if was_active {
        run_ufw(&["--force".into(), "enable".into()]).await?;
        run_ufw(&["--force".into(), "reload".into()]).await?;
    } else {
        run_ufw(&["--force".into(), "disable".into()]).await?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use linuxpilot_shared::{
        FirewallDefaultPolicy, FirewallDirection, FirewallLogging, FirewallRuleAction,
    };

    #[test]
    fn parses_active_ufw_verbose_and_numbered_output() {
        let verbose = "\
Status: active
Logging: on (medium)
Default: deny (incoming), allow (outgoing), disabled (routed)
New profiles: skip
";
        let (active, defaults, logging) = parse_verbose_header(
            verbose,
            FirewallDefaults {
                incoming: "deny".into(),
                outgoing: "allow".into(),
                routed: "disabled".into(),
            },
            "low".into(),
        );
        assert!(active);
        assert_eq!(defaults.incoming, "deny");
        assert_eq!(defaults.outgoing, "allow");
        assert_eq!(defaults.routed, "disabled");
        assert_eq!(logging, "medium");

        let numbered = "\
Status: active

     To                         Action      From
     --                         ------      ----
[ 1] 22/tcp                     LIMIT IN    Anywhere                   # SSH rate limit
[ 2] 443/tcp                    ALLOW IN    10.0.0.0/8                 # HTTPS
[ 3] 53/udp                     REJECT OUT  Anywhere
[ 4] 22/tcp (v6)                LIMIT IN    Anywhere (v6)              # SSH rate limit
";
        let rules = parse_numbered_rules(numbered);
        assert_eq!(rules.len(), 4);
        assert_eq!(rules[0].number, 1);
        assert_eq!(rules[0].to, "22/tcp");
        assert_eq!(rules[0].action, "limit");
        assert_eq!(rules[0].direction, "in");
        assert_eq!(rules[0].from, "Anywhere");
        assert!(!rules[0].v6);
        assert_eq!(rules[0].comment.as_deref(), Some("SSH rate limit"));
        assert_eq!(rules[1].from, "10.0.0.0/8");
        assert_eq!(rules[2].action, "reject");
        assert_eq!(rules[2].direction, "out");
        assert!(rules[3].v6);
    }

    #[test]
    fn parses_inactive_config_files_and_added_rules() {
        let (defaults, logging, ipv6) = parse_config_files(
            "ENABLED=no\nLOGLEVEL=high\n",
            "IPV6=no\nDEFAULT_INPUT_POLICY=\"REJECT\"\nDEFAULT_OUTPUT_POLICY=\"ACCEPT\"\nDEFAULT_FORWARD_POLICY=\"DROP\"\n",
        );
        assert_eq!(defaults.incoming, "reject");
        assert_eq!(defaults.outgoing, "allow");
        assert_eq!(defaults.routed, "deny");
        assert_eq!(logging, "high");
        assert!(!ipv6);

        let added = parse_added_rules(
            "Added user rules (see 'ufw status' for running firewall):\nufw allow 22/tcp\nufw allow 443/tcp\n",
        );
        assert_eq!(added, vec!["ufw allow 22/tcp", "ufw allow 443/tcp"]);
    }

    #[test]
    fn builds_exact_ufw_command_arguments() {
        assert_eq!(
            change_commands(&FirewallChange::Enable),
            vec![vec!["--force", "enable"]]
        );
        assert_eq!(
            change_commands(&FirewallChange::SetDefaults {
                incoming: FirewallDefaultPolicy::Deny,
                outgoing: FirewallDefaultPolicy::Allow,
            }),
            vec![
                vec!["default", "deny", "incoming"],
                vec!["default", "allow", "outgoing"],
            ]
        );
        assert_eq!(
            change_commands(&FirewallChange::SetLogging {
                level: FirewallLogging::Low,
            }),
            vec![vec!["logging", "low"]]
        );
        assert_eq!(
            change_commands(&FirewallChange::AddRule {
                rule_action: FirewallRuleAction::Allow,
                direction: FirewallDirection::In,
                port: "22".into(),
                protocol: FirewallProtocol::Tcp,
                from: None,
                comment: Some("SSH".into()),
            }),
            vec![vec!["allow", "in", "22/tcp", "comment", "SSH"]]
        );
        assert_eq!(
            change_commands(&FirewallChange::AddRule {
                rule_action: FirewallRuleAction::Limit,
                direction: FirewallDirection::In,
                port: "8000:8100".into(),
                protocol: FirewallProtocol::Tcp,
                from: Some("10.0.0.0/8".into()),
                comment: None,
            }),
            vec![vec![
                "limit",
                "in",
                "from",
                "10.0.0.0/8",
                "to",
                "any",
                "port",
                "8000:8100",
                "proto",
                "tcp"
            ]]
        );
        assert_eq!(
            change_commands(&FirewallChange::DeleteRule { number: 3 }),
            vec![vec!["--force", "delete", "3"]]
        );
    }
}
