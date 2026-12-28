//! Opt-in Docker engine inspection and container lifecycle control for Debian
//! and Ubuntu servers.
//!
//! Because access to `/var/run/docker.sock` is root-equivalent, the unprivileged
//! API account is never placed in the `docker` group. Instead, the privileged
//! helper talks to `unix:///var/run/docker.sock` with fixed CLI commands:
//! - Read-only inventory (`DockerStatus`) and bounded logs (`DockerLogs`) are
//!   available to administrators (`docker.read`).
//! - Container mutations (`start`, `stop`, `restart`, `pause`, `unpause`,
//!   non-forced `rm`) require `docker_management = true` in
//!   `/etc/linuxpilot/helper.toml` (false by default).
use crate::authorization::Policy;
use linuxpilot_shared::{DockerAction, valid_docker_id};
use serde_json::{Value, json};
use std::{path::Path, process::Stdio, time::Duration};
use tokio::{io::AsyncReadExt, process::Command};

const DOCKER: &str = "/usr/bin/docker";
const DOCKER_SOCK: &str = "/var/run/docker.sock";
const DOCKER_HOST: &str = "unix:///var/run/docker.sock";
const MAX_ITEMS: usize = 200;
const MAX_LOG_BYTES: usize = 32 * 1024;

async fn run_docker(args: &[&str], timeout_secs: u64) -> anyhow::Result<(bool, String, String)> {
    let mut full = Vec::with_capacity(args.len() + 2);
    full.push("--host");
    full.push(DOCKER_HOST);
    full.extend_from_slice(args);
    let output = tokio::time::timeout(
        Duration::from_secs(timeout_secs),
        Command::new(DOCKER)
            .args(&full)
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

fn parse_ndjson(raw: &str) -> Vec<Value> {
    raw.lines()
        .filter_map(|line| serde_json::from_str::<Value>(line).ok())
        .take(MAX_ITEMS)
        .collect()
}

pub fn parse_containers(raw: &str) -> Vec<Value> {
    parse_ndjson(raw)
        .into_iter()
        .map(|row| {
            let id = row["ID"].as_str().unwrap_or("").to_string();
            let short_id: String = id.chars().take(12).collect();
            json!({
                "id": id,
                "short_id": short_id,
                "name": row["Names"].as_str().unwrap_or(""),
                "image": row["Image"].as_str().unwrap_or(""),
                "state": row["State"].as_str().unwrap_or(""),
                "status": row["Status"].as_str().unwrap_or(""),
                "ports": row["Ports"].as_str().unwrap_or(""),
                "created_at": row["CreatedAt"].as_str().unwrap_or(""),
                "running_for": row["RunningFor"].as_str().unwrap_or(""),
            })
        })
        .collect()
}

pub fn parse_images(raw: &str) -> Vec<Value> {
    parse_ndjson(raw)
        .into_iter()
        .map(|row| {
            let id = row["ID"]
                .as_str()
                .unwrap_or("")
                .trim_start_matches("sha256:")
                .chars()
                .take(12)
                .collect::<String>();
            json!({
                "id": id,
                "repository": row["Repository"].as_str().unwrap_or(""),
                "tag": row["Tag"].as_str().unwrap_or(""),
                "size": row["Size"].as_str().unwrap_or(""),
                "created_since": row["CreatedSince"].as_str().unwrap_or(""),
            })
        })
        .collect()
}

pub fn parse_volumes(raw: &str) -> Vec<Value> {
    parse_ndjson(raw)
        .into_iter()
        .map(|row| {
            json!({
                "name": row["Name"].as_str().unwrap_or(""),
                "driver": row["Driver"].as_str().unwrap_or(""),
                "mountpoint": row["Mountpoint"].as_str().unwrap_or(""),
            })
        })
        .collect()
}

pub fn parse_networks(raw: &str) -> Vec<Value> {
    parse_ndjson(raw)
        .into_iter()
        .map(|row| {
            let id: String = row["ID"].as_str().unwrap_or("").chars().take(12).collect();
            json!({
                "id": id,
                "name": row["Name"].as_str().unwrap_or(""),
                "driver": row["Driver"].as_str().unwrap_or(""),
                "scope": row["Scope"].as_str().unwrap_or(""),
            })
        })
        .collect()
}

/// Fixed Docker CLI arguments for a validated container action.
/// `Remove` intentionally omits `-f` so running containers must be stopped first.
pub fn action_args(container: &str, action: DockerAction) -> Vec<String> {
    match action {
        DockerAction::Start => vec!["start".into(), container.into()],
        DockerAction::Stop => vec![
            "stop".into(),
            "--time".into(),
            "15".into(),
            container.into(),
        ],
        DockerAction::Restart => vec![
            "restart".into(),
            "--time".into(),
            "15".into(),
            container.into(),
        ],
        DockerAction::Pause => vec!["pause".into(), container.into()],
        DockerAction::Unpause => vec!["unpause".into(), container.into()],
        DockerAction::Remove => vec!["rm".into(), container.into()],
    }
}

/// Read-only Docker inventory returned by `HelperRequest::DockerStatus`.
pub async fn status(policy: &Policy) -> anyhow::Result<Value> {
    if !Path::new(DOCKER).is_file() {
        return Ok(json!({
            "installed": false,
            "running": false,
            "containers": [],
            "images": [],
            "volumes": [],
            "networks": [],
            "management": policy.docker_management,
            "reason": "Docker is not installed on this server.",
        }));
    }
    if !Path::new(DOCKER_SOCK).exists() {
        return Ok(json!({
            "installed": true,
            "running": false,
            "containers": [],
            "images": [],
            "volumes": [],
            "networks": [],
            "management": policy.docker_management,
            "reason": "The Docker daemon is not running (/var/run/docker.sock is not present).",
        }));
    }
    let (ok, ver_out, ver_err) =
        run_docker(&["version", "--format", "{{.Server.Version}}"], 10).await?;
    if !ok {
        return Ok(json!({
            "installed": true,
            "running": false,
            "containers": [],
            "images": [],
            "volumes": [],
            "networks": [],
            "management": policy.docker_management,
            "reason": format!(
                "Could not reach the Docker daemon: {}",
                ver_err.trim()
            ),
        }));
    }
    let version = ver_out.trim().to_string();
    let (ps_ok, ps_out, ps_err) =
        run_docker(&["ps", "--all", "--no-trunc", "--format", "{{json .}}"], 15).await?;
    anyhow::ensure!(ps_ok, "Docker ps failed: {}", ps_err.trim());
    let (img_ok, img_out, img_err) =
        run_docker(&["images", "--no-trunc", "--format", "{{json .}}"], 15).await?;
    anyhow::ensure!(img_ok, "Docker images failed: {}", img_err.trim());
    let (vol_ok, vol_out, vol_err) =
        run_docker(&["volume", "ls", "--format", "{{json .}}"], 15).await?;
    anyhow::ensure!(vol_ok, "Docker volume ls failed: {}", vol_err.trim());
    let (net_ok, net_out, net_err) = run_docker(
        &["network", "ls", "--no-trunc", "--format", "{{json .}}"],
        15,
    )
    .await?;
    anyhow::ensure!(net_ok, "Docker network ls failed: {}", net_err.trim());

    Ok(json!({
        "installed": true,
        "running": true,
        "version": version,
        "containers": parse_containers(&ps_out),
        "images": parse_images(&img_out),
        "volumes": parse_volumes(&vol_out),
        "networks": parse_networks(&net_out),
        "management": policy.docker_management,
    }))
}

/// Execute one validated container lifecycle action (requires `docker_management = true`).
pub async fn container_action(
    container: &str,
    action: DockerAction,
    policy: &Policy,
) -> anyhow::Result<Option<Value>> {
    anyhow::ensure!(
        policy.docker_management,
        "Docker container control is disabled by default. Set docker_management = true in /etc/linuxpilot/helper.toml to allow it."
    );
    anyhow::ensure!(valid_docker_id(container), "Invalid Docker container ID");
    anyhow::ensure!(Path::new(DOCKER).is_file(), "Docker is not installed");
    let args = action_args(container, action);
    let refs: Vec<&str> = args.iter().map(String::as_str).collect();
    let (ok, _out, err) = run_docker(&refs, 25).await?;
    if !ok {
        anyhow::bail!("Docker {} failed: {}", action.as_str(), err.trim());
    }
    Ok(None)
}

/// Extract an RFC3339 timestamp prefix emitted by `docker logs --timestamps`.
fn line_timestamp_prefix(line: &str) -> Option<&str> {
    let token = line.split_whitespace().next()?;
    let b = token.as_bytes();
    if b.len() >= 20
        && b[4] == b'-'
        && b[7] == b'-'
        && b[10] == b'T'
        && b[13] == b':'
        && b[16] == b':'
        && b[..4].iter().all(u8::is_ascii_digit)
    {
        Some(token)
    } else {
        None
    }
}

/// Merge stdout and stderr lines chronologically by `--timestamps` prefix
/// before capping to the trailing `limit` bytes so newer stdout lines are
/// never dropped in favor of older stderr lines.
fn merge_timestamped_logs(stdout: &str, stderr: &str, limit: usize) -> (String, bool) {
    let mut entries: Vec<(Option<&str>, u8, usize, &str)> = Vec::new();
    let mut last_ts: Option<&str> = None;
    for (idx, line) in stdout.lines().enumerate() {
        let ts = line_timestamp_prefix(line).or(last_ts);
        if ts.is_some() {
            last_ts = ts;
        }
        entries.push((ts, 0, idx, line));
    }
    let mut last_err_ts: Option<&str> = None;
    for (idx, line) in stderr.lines().enumerate() {
        let ts = line_timestamp_prefix(line).or(last_err_ts);
        if ts.is_some() {
            last_err_ts = ts;
        }
        entries.push((ts, 1, idx, line));
    }
    entries.sort_by(|a, b| match (a.0, b.0) {
        (Some(ta), Some(tb)) => ta.cmp(tb).then(a.1.cmp(&b.1)).then(a.2.cmp(&b.2)),
        (Some(_), None) => std::cmp::Ordering::Less,
        (None, Some(_)) => std::cmp::Ordering::Greater,
        (None, None) => a.1.cmp(&b.1).then(a.2.cmp(&b.2)),
    });
    let mut combined = String::new();
    for (i, (_, _, _, line)) in entries.into_iter().enumerate() {
        if i > 0 {
            combined.push('\n');
        }
        combined.push_str(line);
    }
    if !combined.is_empty() && (stdout.ends_with('\n') || stderr.ends_with('\n')) {
        combined.push('\n');
    }
    let truncated = combined.len() > limit;
    let output = crate::packages::tail(&combined, limit).to_string();
    (output, truncated)
}

/// Read bounded container logs (stdout + stderr, capped at 32 KiB).
pub async fn container_logs(container: &str, tail: u16) -> anyhow::Result<Value> {
    anyhow::ensure!(valid_docker_id(container), "Invalid Docker container ID");
    anyhow::ensure!(
        (1..=500).contains(&tail),
        "Log tail must be between 1 and 500 lines"
    );
    anyhow::ensure!(Path::new(DOCKER).is_file(), "Docker is not installed");
    let tail_str = tail.to_string();
    let mut child = Command::new(DOCKER)
        .args([
            "--host",
            DOCKER_HOST,
            "logs",
            "--tail",
            &tail_str,
            "--timestamps",
            container,
        ])
        .env_clear()
        .env("PATH", "/usr/sbin:/usr/bin:/sbin:/bin")
        .env("LC_ALL", "C")
        .env("LANG", "C")
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .kill_on_drop(true)
        .spawn()?;
    async fn read_tail_to_eof<R: tokio::io::AsyncRead + Unpin>(
        mut reader: R,
        limit: usize,
    ) -> std::io::Result<(Vec<u8>, bool)> {
        let mut ring = std::collections::VecDeque::new();
        let mut truncated = false;
        let mut chunk = [0u8; 8192];
        loop {
            let n = reader.read(&mut chunk).await?;
            if n == 0 {
                break;
            }
            if n >= limit {
                ring.clear();
                ring.extend(&chunk[n - limit..n]);
                truncated = true;
            } else {
                let overflow = ring.len().saturating_add(n).saturating_sub(limit);
                if overflow > 0 {
                    ring.drain(..overflow);
                    truncated = true;
                }
                ring.extend(&chunk[..n]);
            }
        }
        Ok((ring.into_iter().collect(), truncated))
    }
    let stdout = child.stdout.take().unwrap();
    let stderr = child.stderr.take().unwrap();
    let ((out_bytes, out_trunc), (err_bytes, err_trunc), status) =
        tokio::time::timeout(Duration::from_secs(15), async {
            let (o, e) = tokio::join!(
                read_tail_to_eof(stdout, MAX_LOG_BYTES),
                read_tail_to_eof(stderr, MAX_LOG_BYTES)
            );
            let out = o?;
            let err = e?;
            let st = child.wait().await?;
            Ok::<_, anyhow::Error>((out, err, st))
        })
        .await??;
    if !status.success() {
        let detail = String::from_utf8_lossy(&err_bytes);
        anyhow::bail!("Could not read container logs: {}", detail.trim());
    }
    let out_str = String::from_utf8_lossy(&out_bytes);
    let err_str = String::from_utf8_lossy(&err_bytes);
    let (output, merge_trunc) = merge_timestamped_logs(&out_str, &err_str, MAX_LOG_BYTES);
    let truncated = out_trunc || err_trunc || merge_trunc;
    Ok(json!({
        "container": container,
        "tail": tail,
        "output": output,
        "truncated": truncated,
    }))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_docker_ndjson_inventory_cleanly() {
        let ps = r#"{"ID":"0123456789abcdef0123456789abcdef","Names":"web","Image":"nginx:stable","State":"running","Status":"Up 2 hours","Ports":"0.0.0.0:80->80/tcp","CreatedAt":"2026-12-10","RunningFor":"2 hours"}"#;
        let containers = parse_containers(ps);
        assert_eq!(containers.len(), 1);
        assert_eq!(containers[0]["short_id"], "0123456789ab");
        assert_eq!(containers[0]["name"], "web");
        assert_eq!(containers[0]["state"], "running");

        let img = r#"{"ID":"sha256:abcdef0123456789","Repository":"nginx","Tag":"stable","Size":"187MB","CreatedSince":"2 weeks ago"}"#;
        let images = parse_images(img);
        assert_eq!(images[0]["id"], "abcdef012345");
        assert_eq!(images[0]["repository"], "nginx");

        let vol = r#"{"Name":"pgdata","Driver":"local","Mountpoint":"/var/lib/docker/volumes/pgdata/_data"}"#;
        assert_eq!(parse_volumes(vol)[0]["name"], "pgdata");

        let net = r#"{"ID":"1122334455667788","Name":"bridge","Driver":"bridge","Scope":"local"}"#;
        assert_eq!(parse_networks(net)[0]["id"], "112233445566");
    }

    #[test]
    fn builds_fixed_non_forced_container_commands() {
        let id = "0123456789abcdef";
        assert_eq!(action_args(id, DockerAction::Start), vec!["start", id]);
        assert_eq!(
            action_args(id, DockerAction::Stop),
            vec!["stop", "--time", "15", id]
        );
        assert_eq!(
            action_args(id, DockerAction::Restart),
            vec!["restart", "--time", "15", id]
        );
        assert_eq!(action_args(id, DockerAction::Remove), vec!["rm", id]);
    }

    #[test]
    fn merges_stdout_and_stderr_chronologically_and_keeps_newest_tail() {
        let old_err = format!(
            "2026-12-28T10:00:00.000000000Z err-old {}\n",
            "e".repeat(200)
        );
        let new_out = format!(
            "2026-12-28T10:00:05.000000000Z out-new {}\n",
            "o".repeat(200)
        );
        let (merged, truncated) = merge_timestamped_logs(&new_out, &old_err, 260);
        assert!(truncated);
        assert!(
            merged.contains("out-new"),
            "newer stdout was dropped: {merged}"
        );
        assert!(
            !merged.contains("err-old"),
            "older stderr should be trimmed first"
        );

        let s_out = "2026-12-28T10:00:01Z first\n2026-12-28T10:00:03Z third\n";
        let s_err = "2026-12-28T10:00:02Z second\n";
        let (ordered, trunc2) = merge_timestamped_logs(s_out, s_err, 1024);
        assert!(!trunc2);
        let lines: Vec<&str> = ordered.lines().collect();
        assert_eq!(
            lines,
            vec![
                "2026-12-28T10:00:01Z first",
                "2026-12-28T10:00:02Z second",
                "2026-12-28T10:00:03Z third",
            ]
        );
    }
}
