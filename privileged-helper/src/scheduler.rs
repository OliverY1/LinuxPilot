//! Rich systemd timer inspection and typed LinuxPilot-managed scheduled user
//! jobs (`linuxpilot-job-<name>.{timer,service}`) for Debian and Ubuntu servers.
//!
//! Security properties:
//! - Only units prefixed with `linuxpilot-job-` can be created, edited,
//!   enabled, disabled, triggered or deleted. System timers are read-only.
//! - Jobs always run as an existing non-root regular Linux account
//!   (UID 1000..65533, never `root` or `linuxpilot`) with kernel-enforced
//!   `NoNewPrivileges=yes`, empty `CapabilityBoundingSet=`, `PrivateTmp=yes`
//!   and `UMask=0077`, preventing privilege escalation even for `sudo` users.
//! - `ExecStart` takes a validated absolute executable path plus separately
//!   quoted arguments (no shell invocation, no `%` systemd specifiers).
//! - `OnCalendar` expressions are validated by `systemd-analyze calendar`
//!   before writing any unit files.
use crate::{authorization::Policy, rollback};
use linuxpilot_shared::{
    ScheduledJobSpec, SchedulerJobAction, valid_job_arg, valid_job_command, valid_job_working_dir,
    valid_name,
};
use serde_json::{Value, json};
use std::{collections::HashMap, path::Path, process::Stdio, time::Duration};
use tokio::process::Command;

const SYSTEMCTL: &str = "/usr/bin/systemctl";
const SYSTEMD_ANALYZE: &str = "/usr/bin/systemd-analyze";
const UNIT_DIR: &str = "/etc/systemd/system";
pub const JOB_PREFIX: &str = "linuxpilot-job-";

async fn run_cmd(path: &str, args: &[&str]) -> anyhow::Result<(bool, String, String)> {
    let output = tokio::time::timeout(
        Duration::from_secs(15),
        Command::new(path)
            .args(args)
            .env_clear()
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
    Ok((
        output.status.success(),
        String::from_utf8_lossy(&output.stdout).to_string(),
        String::from_utf8_lossy(&output.stderr).to_string(),
    ))
}

fn quote_systemd_arg(arg: &str) -> String {
    let escaped = arg
        .replace('\\', "\\\\")
        .replace('"', "\\\"")
        .replace('$', "$$");
    format!("\"{escaped}\"")
}

/// Parse systemd `ExecStart=` back into `(command, args)` for managed service files.
pub fn parse_exec_start(raw: &str) -> Option<(String, Vec<String>)> {
    let mut tokens = Vec::new();
    let mut current = String::new();
    let mut saw_token = false;
    let mut in_quotes = false;
    let mut escaped = false;
    let mut chars = raw.trim().chars().peekable();
    while let Some(ch) = chars.next() {
        if escaped {
            current.push(ch);
            escaped = false;
            continue;
        }
        if ch == '\\' && in_quotes {
            escaped = true;
            continue;
        }
        if ch == '"' {
            in_quotes = !in_quotes;
            saw_token = true;
            continue;
        }
        if ch == '$' && chars.peek() == Some(&'$') {
            chars.next();
            current.push('$');
            saw_token = true;
            continue;
        }
        if ch.is_whitespace() && !in_quotes {
            if saw_token {
                tokens.push(std::mem::take(&mut current));
                saw_token = false;
            }
            continue;
        }
        current.push(ch);
        saw_token = true;
    }
    if saw_token {
        tokens.push(current);
    }
    let mut iter = tokens.into_iter();
    let command = iter.next()?;
    let args: Vec<String> = iter.collect();
    Some((command, args))
}

/// Render hardened `.service` and `.timer` unit files for a validated job spec.
pub fn render_units(job: &ScheduledJobSpec) -> (String, String) {
    let desc = if job.description.trim().is_empty() {
        format!("LinuxPilot scheduled job {}", job.name)
    } else {
        job.description.trim().to_string()
    };
    let mut exec_parts = vec![quote_systemd_arg(&job.command)];
    exec_parts.extend(job.args.iter().map(|a| quote_systemd_arg(a)));
    let exec_start = exec_parts.join(" ");

    let mut service_lines = vec![
        "# Managed by LinuxPilot. Do not edit by hand.".to_string(),
        "[Unit]".to_string(),
        format!("Description={desc}"),
        String::new(),
        "[Service]".to_string(),
        "Type=oneshot".to_string(),
        format!("User={}", job.user),
    ];
    if let Some(dir) = &job.working_dir {
        service_lines.push(format!("WorkingDirectory={dir}"));
    }
    service_lines.extend([
        format!("ExecStart={exec_start}"),
        "NoNewPrivileges=yes".to_string(),
        "CapabilityBoundingSet=".to_string(),
        "PrivateTmp=yes".to_string(),
        "UMask=0077".to_string(),
        "StandardOutput=journal".to_string(),
        "StandardError=journal".to_string(),
        String::new(),
    ]);

    let timer_lines = vec![
        "# Managed by LinuxPilot. Do not edit by hand.".to_string(),
        "[Unit]".to_string(),
        format!("Description={desc}"),
        String::new(),
        "[Timer]".to_string(),
        format!("OnCalendar={}", job.on_calendar.trim()),
        format!(
            "Persistent={}",
            if job.persistent { "true" } else { "false" }
        ),
        format!("Unit={}.service", job.unit_base()),
        String::new(),
        "[Install]".to_string(),
        "WantedBy=timers.target".to_string(),
        String::new(),
    ];

    (service_lines.join("\n"), timer_lines.join("\n"))
}

/// Parse a managed `linuxpilot-job-<name>.{service,timer}` pair back into `ScheduledJobSpec`.
pub fn parse_managed_units(
    name: &str,
    service_text: &str,
    timer_text: &str,
    enabled: bool,
) -> Option<ScheduledJobSpec> {
    if !valid_name(name) {
        return None;
    }
    let mut description = String::new();
    let mut user = String::new();
    let mut command = String::new();
    let mut args = Vec::new();
    let mut working_dir = None;
    for line in service_text.lines() {
        let trimmed = line.trim();
        if let Some(v) = trimmed.strip_prefix("Description=") {
            description = v.to_string();
        } else if let Some(v) = trimmed.strip_prefix("User=") {
            user = v.to_string();
        } else if let Some(v) = trimmed.strip_prefix("WorkingDirectory=") {
            if valid_job_working_dir(v) {
                working_dir = Some(v.to_string());
            }
        } else if let Some(v) = trimmed.strip_prefix("ExecStart=")
            && let Some((cmd, parsed_args)) = parse_exec_start(v)
        {
            command = cmd;
            args = parsed_args;
        }
    }
    let mut on_calendar = String::new();
    let mut persistent = false;
    for line in timer_text.lines() {
        let trimmed = line.trim();
        if let Some(v) = trimmed.strip_prefix("OnCalendar=") {
            on_calendar = v.to_string();
        } else if let Some(v) = trimmed.strip_prefix("Persistent=") {
            persistent = v.eq_ignore_ascii_case("true") || v.eq_ignore_ascii_case("yes");
        }
    }
    if user.is_empty() || !valid_job_command(&command) || on_calendar.is_empty() {
        return None;
    }
    if args.iter().any(|a| !valid_job_arg(a)) {
        return None;
    }
    Some(ScheduledJobSpec {
        name: name.to_string(),
        description,
        user,
        on_calendar,
        command,
        args,
        working_dir,
        persistent,
        enabled,
    })
}

fn extract_schedule(props: &HashMap<&str, &str>) -> String {
    if let Some(cal) = props.get("TimersCalendar")
        && let Some(start) = cal.find("OnCalendar=")
    {
        let rest = &cal[start + "OnCalendar=".len()..];
        let expr = rest.split(';').next().unwrap_or(rest).trim();
        if !expr.is_empty() {
            return expr.to_string();
        }
    }
    if let Some(mono) = props.get("TimersMonotonic")
        && let Some(inner) = mono
            .trim()
            .strip_prefix('{')
            .and_then(|s| s.strip_suffix('}'))
    {
        let expr = inner.split(';').next().unwrap_or(inner).trim();
        if !expr.is_empty() {
            return expr.to_string();
        }
    }
    String::new()
}

/// Parse blank-line-separated `systemctl show '*.timer'` blocks into JSON entries.
pub fn parse_systemctl_timers(output: &str) -> Vec<Value> {
    let mut timers = Vec::new();
    for block in output.split("\n\n") {
        let props: HashMap<&str, &str> = block
            .lines()
            .filter_map(|line| line.split_once('='))
            .collect();
        let Some(&id) = props.get("Id") else {
            continue;
        };
        if !id.ends_with(".timer") {
            continue;
        }
        let job_name = id
            .strip_prefix(JOB_PREFIX)
            .and_then(|s| s.strip_suffix(".timer"))
            .filter(|n| valid_name(n))
            .map(String::from);
        let managed = job_name.is_some();
        let next_run = props
            .get("NextElapseUSecRealtime")
            .copied()
            .filter(|v| !v.is_empty() && *v != "n/a");
        let last_run = props
            .get("LastTriggerUSec")
            .copied()
            .filter(|v| !v.is_empty() && *v != "n/a");
        timers.push(json!({
            "name": id,
            "description": props.get("Description").copied().unwrap_or(""),
            "active": props.get("ActiveState").copied().unwrap_or("unknown"),
            "sub": props.get("SubState").copied().unwrap_or(""),
            "enabled": props.get("UnitFileState").copied().unwrap_or("unknown"),
            "unit": props.get("Triggers").copied().unwrap_or(""),
            "next_run": next_run,
            "last_run": last_run,
            "persistent": props.get("Persistent").is_some_and(|v| *v == "yes"),
            "schedule": extract_schedule(&props),
            "managed": managed,
            "job_name": job_name,
        }));
    }
    timers.sort_by(|a, b| {
        let ma = a["managed"].as_bool().unwrap_or(false);
        let mb = b["managed"].as_bool().unwrap_or(false);
        mb.cmp(&ma).then_with(|| {
            a["name"]
                .as_str()
                .unwrap_or("")
                .cmp(b["name"].as_str().unwrap_or(""))
        })
    });
    timers
}

fn load_managed_spec(job_name: &str, enabled: bool) -> Option<ScheduledJobSpec> {
    let base = format!("{JOB_PREFIX}{job_name}");
    let svc_path = Path::new(UNIT_DIR).join(format!("{base}.service"));
    let tmr_path = Path::new(UNIT_DIR).join(format!("{base}.timer"));
    let svc = std::fs::read_to_string(svc_path).ok()?;
    let tmr = std::fs::read_to_string(tmr_path).ok()?;
    parse_managed_units(job_name, &svc, &tmr, enabled)
}

fn verify_job_user(username: &str) -> anyhow::Result<()> {
    anyhow::ensure!(
        valid_name(username) && username != "root" && username != "linuxpilot",
        "Job must run as a regular non-root Linux account"
    );
    let passwd = std::fs::read_to_string("/etc/passwd")?;
    let uid = passwd.lines().find_map(|line| {
        let fields: Vec<_> = line.split(':').collect();
        if fields.len() == 7 && fields[0] == username {
            fields[2].parse::<u32>().ok()
        } else {
            None
        }
    });
    anyhow::ensure!(
        uid.is_some_and(|u| (1000..65534).contains(&u)),
        "User {username} must be an existing regular Linux account (UID 1000–65533)"
    );
    Ok(())
}

/// Read-only timer inventory returned by `HelperRequest::SchedulerStatus`.
pub async fn status(policy: &Policy) -> anyhow::Result<Value> {
    let (ok, stdout, stderr) = run_cmd(
        SYSTEMCTL,
        &[
            "show",
            "*.timer",
            "--all",
            "--no-pager",
            "--property=Id,Description,ActiveState,SubState,UnitFileState,NextElapseUSecRealtime,LastTriggerUSec,Triggers,Persistent,TimersCalendar,TimersMonotonic",
        ],
    )
    .await?;
    if !ok && stdout.trim().is_empty() {
        anyhow::bail!("Could not query systemd timers: {}", stderr.trim());
    }
    let mut timers = parse_systemctl_timers(&stdout);
    let mut seen: std::collections::HashSet<String> = timers
        .iter()
        .filter_map(|t| t["name"].as_str().map(String::from))
        .collect();

    // Attach parsed job specs for managed timers already loaded by systemd.
    for entry in &mut timers {
        if let Some(job_name) = entry["job_name"].as_str().map(String::from) {
            let is_enabled = entry["enabled"].as_str() == Some("enabled");
            if let Some(spec) = load_managed_spec(&job_name, is_enabled) {
                entry["spec"] = serde_json::to_value(spec)?;
            }
        }
    }

    // Also surface disabled managed timer files that systemd hasn't loaded yet.
    if let Ok(entries) = std::fs::read_dir(UNIT_DIR) {
        for entry in entries.flatten() {
            let fname = entry.file_name().to_string_lossy().into_owned();
            if seen.contains(&fname) {
                continue;
            }
            let Some(job_name) = fname
                .strip_prefix(JOB_PREFIX)
                .and_then(|s| s.strip_suffix(".timer"))
                .filter(|n| valid_name(n))
            else {
                continue;
            };
            if let Some(spec) = load_managed_spec(job_name, false) {
                seen.insert(fname.clone());
                timers.insert(
                    0,
                    json!({
                        "name": fname,
                        "description": spec.description,
                        "active": "inactive",
                        "sub": "dead",
                        "enabled": "disabled",
                        "unit": format!("{JOB_PREFIX}{job_name}.service"),
                        "next_run": null,
                        "last_run": null,
                        "persistent": spec.persistent,
                        "schedule": spec.on_calendar,
                        "managed": true,
                        "job_name": job_name,
                        "spec": spec,
                    }),
                );
            }
        }
    }

    Ok(json!({
        "timers": timers,
        "management": policy.scheduler_management,
    }))
}

/// Create or update a LinuxPilot-managed systemd timer (`linuxpilot-job-<name>`).
pub async fn upsert(job: &ScheduledJobSpec, policy: &Policy) -> anyhow::Result<Option<Value>> {
    anyhow::ensure!(
        policy.scheduler_management,
        "Scheduled job management is turned off in the helper policy"
    );
    job.validate().map_err(anyhow::Error::msg)?;
    verify_job_user(&job.user)?;
    anyhow::ensure!(
        Path::new(&job.command).is_file(),
        "Command executable {} does not exist on this server",
        job.command
    );
    if let Some(dir) = &job.working_dir {
        anyhow::ensure!(
            Path::new(dir).is_dir(),
            "Working directory {dir} does not exist on this server"
        );
    }
    if Path::new(SYSTEMD_ANALYZE).is_file() {
        let (ok, _out, err) =
            run_cmd(SYSTEMD_ANALYZE, &["calendar", "--", job.on_calendar.trim()]).await?;
        anyhow::ensure!(
            ok,
            "Invalid OnCalendar expression '{}': {}",
            job.on_calendar,
            err.trim()
        );
    }

    let (service_content, timer_content) = render_units(job);
    let base = job.unit_base();
    let svc_path = Path::new(UNIT_DIR).join(format!("{base}.service"));
    let tmr_path = Path::new(UNIT_DIR).join(format!("{base}.timer"));
    let prev_svc = std::fs::read_to_string(&svc_path).ok();
    let prev_tmr = std::fs::read_to_string(&tmr_path).ok();

    let restore_units = || {
        match &prev_svc {
            Some(old) => {
                let _ = rollback::write_atomic(&svc_path, old, 0o644);
            }
            None => {
                let _ = std::fs::remove_file(&svc_path);
            }
        }
        match &prev_tmr {
            Some(old) => {
                let _ = rollback::write_atomic(&tmr_path, old, 0o644);
            }
            None => {
                let _ = std::fs::remove_file(&tmr_path);
            }
        }
    };

    rollback::write_atomic(&svc_path, &service_content, 0o644)?;
    if let Err(e) = rollback::write_atomic(&tmr_path, &timer_content, 0o644) {
        restore_units();
        return Err(e);
    }

    let (ok, _out, err) = run_cmd(SYSTEMCTL, &["daemon-reload"]).await?;
    if !ok {
        restore_units();
        let _ = run_cmd(SYSTEMCTL, &["daemon-reload"]).await;
        anyhow::bail!("systemctl daemon-reload failed: {}", err.trim());
    }

    let timer_unit = format!("{base}.timer");
    if job.enabled {
        let (ok, _out, err) = run_cmd(SYSTEMCTL, &["enable", "--now", "--", &timer_unit]).await?;
        if !ok {
            restore_units();
            let _ = run_cmd(SYSTEMCTL, &["daemon-reload"]).await;
            anyhow::bail!("Failed to enable {timer_unit}: {}", err.trim());
        }
    } else {
        let _ = run_cmd(SYSTEMCTL, &["disable", "--now", "--", &timer_unit]).await;
    }
    Ok(Some(json!({ "unit": timer_unit })))
}

/// Enable, disable, trigger, or delete a LinuxPilot-managed systemd timer.
pub async fn action(
    name: &str,
    action: SchedulerJobAction,
    policy: &Policy,
) -> anyhow::Result<Option<Value>> {
    anyhow::ensure!(
        policy.scheduler_management,
        "Scheduled job management is turned off in the helper policy"
    );
    anyhow::ensure!(valid_name(name), "Invalid scheduled job name");
    let base = format!("{JOB_PREFIX}{name}");
    let timer_unit = format!("{base}.timer");
    let service_unit = format!("{base}.service");
    let tmr_path = Path::new(UNIT_DIR).join(&timer_unit);
    let svc_path = Path::new(UNIT_DIR).join(&service_unit);
    anyhow::ensure!(
        tmr_path.is_file() && svc_path.is_file(),
        "Managed scheduled job '{name}' does not exist"
    );

    match action {
        SchedulerJobAction::Enable => {
            let (ok, _out, err) =
                run_cmd(SYSTEMCTL, &["enable", "--now", "--", &timer_unit]).await?;
            anyhow::ensure!(ok, "Failed to enable {timer_unit}: {}", err.trim());
        }
        SchedulerJobAction::Disable => {
            let (ok, _out, err) =
                run_cmd(SYSTEMCTL, &["disable", "--now", "--", &timer_unit]).await?;
            anyhow::ensure!(ok, "Failed to disable {timer_unit}: {}", err.trim());
        }
        SchedulerJobAction::RunNow => {
            let (ok, _out, err) =
                run_cmd(SYSTEMCTL, &["start", "--no-block", "--", &service_unit]).await?;
            anyhow::ensure!(ok, "Failed to trigger {service_unit}: {}", err.trim());
        }
        SchedulerJobAction::Delete => {
            let _ = run_cmd(SYSTEMCTL, &["disable", "--now", "--", &timer_unit]).await;
            let _ = std::fs::remove_file(&tmr_path);
            let _ = std::fs::remove_file(&svc_path);
            let (ok, _out, err) = run_cmd(SYSTEMCTL, &["daemon-reload"]).await?;
            anyhow::ensure!(ok, "systemctl daemon-reload failed: {}", err.trim());
            let _ = run_cmd(SYSTEMCTL, &["reset-failed", &timer_unit, &service_unit]).await;
        }
    }
    Ok(None)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn renders_and_parses_hardened_managed_units_roundtrip() {
        let spec = ScheduledJobSpec {
            name: "nightly-sync".into(),
            description: "Sync backup directory".into(),
            user: "alice".into(),
            on_calendar: "*-*-* 03:30:00".into(),
            command: "/usr/bin/rsync".into(),
            args: vec![
                "-a".into(),
                "--delete".into(),
                "/srv/a b".into(),
                "/srv/dst".into(),
            ],
            working_dir: Some("/srv".into()),
            persistent: true,
            enabled: true,
        };
        let (service, timer) = render_units(&spec);
        assert!(service.contains("User=alice\n"));
        assert!(service.contains("NoNewPrivileges=yes\n"));
        assert!(service.contains("CapabilityBoundingSet=\n"));
        assert!(service.contains("WorkingDirectory=/srv\n"));
        assert!(timer.contains("OnCalendar=*-*-* 03:30:00\n"));
        assert!(timer.contains("Persistent=true\n"));
        assert!(timer.contains("Unit=linuxpilot-job-nightly-sync.service\n"));

        let parsed = parse_managed_units("nightly-sync", &service, &timer, true).unwrap();
        assert_eq!(parsed, spec);
    }

    #[test]
    fn parses_systemctl_show_timer_blocks() {
        let sample = "\
TimersCalendar={ OnCalendar=*-*-* 06,18:00:00 ; next_elapse=Fri 2026-12-11 06:00:00 CET }
NextElapseUSecRealtime=Fri 2026-12-11 15:08:53 CET
LastTriggerUSec=Thu 2026-12-10 18:56:05 CET
Persistent=yes
Id=apt-daily.timer
Triggers=apt-daily.service
Description=Daily apt download activities
ActiveState=active
SubState=waiting
UnitFileState=enabled

TimersCalendar={ OnCalendar=daily ; next_elapse=Fri 2026-12-11 00:00:00 CET }
NextElapseUSecRealtime=Fri 2026-12-11 00:00:00 CET
LastTriggerUSec=n/a
Persistent=no
Id=linuxpilot-job-backup.timer
Triggers=linuxpilot-job-backup.service
Description=Nightly backup
ActiveState=active
SubState=waiting
UnitFileState=enabled
";
        let timers = parse_systemctl_timers(sample);
        assert_eq!(timers.len(), 2);
        // Managed timers sort first.
        assert_eq!(timers[0]["name"], "linuxpilot-job-backup.timer");
        assert_eq!(timers[0]["managed"], true);
        assert_eq!(timers[0]["job_name"], "backup");
        assert_eq!(timers[0]["schedule"], "daily");
        assert!(timers[0]["last_run"].is_null());
        assert_eq!(timers[1]["name"], "apt-daily.timer");
        assert_eq!(timers[1]["managed"], false);
        assert_eq!(timers[1]["persistent"], true);
        assert_eq!(timers[1]["schedule"], "*-*-* 06,18:00:00");
    }

    #[test]
    fn exec_start_escapes_dollar_and_preserves_empty_arguments() {
        let spec = ScheduledJobSpec {
            name: "test-esc".into(),
            description: "Escaping test".into(),
            command: "/usr/bin/printf".into(),
            args: vec!["$HOME".into(), "".into(), "a \"quoted\" $1".into()],
            user: "alice".into(),
            working_dir: None,
            on_calendar: "daily".into(),
            persistent: false,
            enabled: true,
        };
        let (service, _timer) = render_units(&spec);
        let exec_line = service
            .lines()
            .find_map(|l| l.strip_prefix("ExecStart="))
            .expect("ExecStart line");
        assert!(exec_line.contains("$$HOME"));
        assert!(exec_line.contains("\"\""));
        let (cmd, args) = parse_exec_start(exec_line).expect("parse ExecStart");
        assert_eq!(cmd, "/usr/bin/printf");
        assert_eq!(args, spec.args);
    }
}
