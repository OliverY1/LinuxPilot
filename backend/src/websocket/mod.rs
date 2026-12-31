use crate::{
    api,
    app::AppState,
    auth::{self, Auth},
    error::{ApiError, ApiQuery, ApiResult},
    modules::inventory,
};
use axum::{
    extract::{State, WebSocketUpgrade, ws::Message},
    http::HeaderMap,
    response::Response,
};
use linuxpilot_shared::{HelperRequest, HelperResponse};
use serde::Deserialize;
use serde_json::json;
use std::process::Stdio;
use tokio::{
    io::{AsyncBufRead, AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader},
    process::Command,
};
const MAX_WS_LINE_BYTES: usize = 128 * 1024;
fn revalidation_interval() -> tokio::time::Interval {
    let period = std::time::Duration::from_secs(5);
    let mut iv = tokio::time::interval_at(tokio::time::Instant::now() + period, period);
    iv.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    iv
}
async fn read_line_bounded<R: AsyncBufRead + Unpin>(
    reader: &mut R,
    max_bytes: usize,
) -> std::io::Result<Option<String>> {
    let mut buf = Vec::new();
    let n = reader
        .take((max_bytes + 1) as u64)
        .read_until(b'\n', &mut buf)
        .await?;
    if n == 0 {
        return Ok(None);
    }
    if buf.len() > max_bytes {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            "line exceeded maximum allowed size",
        ));
    }
    while matches!(buf.last(), Some(b'\n' | b'\r')) {
        buf.pop();
    }
    String::from_utf8(buf)
        .map(Some)
        .map_err(|_| std::io::Error::new(std::io::ErrorKind::InvalidData, "invalid UTF-8 in line"))
}
fn check_origin(s: &AppState, headers: &HeaderMap) -> ApiResult<()> {
    if headers.get("origin").and_then(|v| v.to_str().ok()) != Some(&s.config.public_origin) {
        return Err(ApiError::forbidden());
    }
    Ok(())
}
pub async fn metrics(
    State(s): State<AppState>,
    headers: HeaderMap,
    auth: Auth,
    ws: WebSocketUpgrade,
) -> ApiResult<Response> {
    auth.require("system.read")?;
    check_origin(&s, &headers)?;
    let permit = s.websocket_slots.clone().try_acquire_owned().map_err(|_| {
        ApiError(
            axum::http::StatusCode::TOO_MANY_REQUESTS,
            "websocket_limit",
            "Live connection limit reached; use polling".into(),
        )
    })?;
    Ok(ws.max_message_size(4096).max_frame_size(4096).on_upgrade(move |mut socket|async move {
        let _permit=permit;
        let mut rx=s.metrics_tx.subscribe();
        let mut validation=revalidation_interval();
        loop {tokio::select! {
            _=validation.tick()=>{if auth::from_hash(&s,&auth.session_hash).await.and_then(|a|a.require("system.read")).is_err() {let _=socket.send(Message::Close(None)).await;break;}},
            message=rx.recv()=>match message {
                Ok(m)=>if let Ok(text)=serde_json::to_string(&m)&& tokio::time::timeout(std::time::Duration::from_secs(5),socket.send(Message::Text(text.into()))).await.map_or(true,|r|r.is_err()){break;},
                Err(tokio::sync::broadcast::error::RecvError::Lagged(_))=>continue,Err(_)=>break,
            },
            incoming=socket.recv()=>{match incoming {Some(Ok(Message::Ping(data)))=>{if tokio::time::timeout(std::time::Duration::from_secs(5),socket.send(Message::Pong(data))).await.map_or(true,|r|r.is_err()){break;}},Some(Ok(Message::Pong(_)))=>{},_=>break}}
        }}
    }))
}
#[derive(Deserialize)]
pub struct LogStreamQuery {
    pub unit: Option<String>,
    pub priority: Option<u8>,
    #[serde(default)]
    pub boot: bool,
}
pub async fn logs(
    State(s): State<AppState>,
    headers: HeaderMap,
    auth: Auth,
    ApiQuery(q): ApiQuery<LogStreamQuery>,
    ws: WebSocketUpgrade,
) -> ApiResult<Response> {
    auth.require("logs.read")?;
    check_origin(&s, &headers)?;
    inventory::validate_log_filters(q.unit.as_deref(), q.priority, None, None)?;
    if !std::path::Path::new("/usr/bin/journalctl").is_file() {
        return Err(ApiError::unsupported(
            "Required OS tool /usr/bin/journalctl is not installed",
        ));
    }
    let permit = s
        .log_websocket_slots
        .clone()
        .try_acquire_owned()
        .map_err(|_| {
            ApiError(
                axum::http::StatusCode::TOO_MANY_REQUESTS,
                "websocket_limit",
                "Live log stream limit reached; use polling".into(),
            )
        })?;
    let mut args = vec![
        "--no-pager".into(),
        "-o".into(),
        "json".into(),
        "-f".into(),
        "-n".into(),
        "0".into(),
    ];
    args.extend(inventory::journalctl_filter_args(
        q.unit.as_deref(),
        q.priority,
        None,
        q.boot,
    ));
    Ok(ws
        .max_message_size(4096)
        .max_frame_size(4096)
        .on_upgrade(move |mut socket| async move {
            let _permit = permit;
            let mut child = match Command::new("/usr/bin/journalctl")
                .args(&args)
                .env_clear()
                .env("PATH", "/usr/sbin:/usr/bin:/sbin:/bin")
                .env("LC_ALL", "C")
                .stdin(Stdio::null())
                .stdout(Stdio::piped())
                .stderr(Stdio::null())
                .kill_on_drop(true)
                .spawn()
            {
                Ok(c) => c,
                Err(_) => {
                    let _ = socket.send(Message::Close(None)).await;
                    return;
                }
            };
            let Some(stdout) = child.stdout.take() else {
                return;
            };
            let mut reader = BufReader::new(stdout);
            let mut validation = revalidation_interval();
            loop {
                tokio::select! {
                    _ = validation.tick() => {
                        if auth::from_hash(&s, &auth.session_hash)
                            .await
                            .and_then(|a| a.require("logs.read"))
                            .is_err()
                        {
                            let _ = socket.send(Message::Close(None)).await;
                            break;
                        }
                    }
                    line = read_line_bounded(&mut reader, MAX_WS_LINE_BYTES) => match line {
                        Ok(Some(raw)) => {
                            if let Ok(v) = serde_json::from_str::<serde_json::Value>(&raw)
                                && let Ok(text) = serde_json::to_string(&inventory::parse_journal_entry(&v))
                                && tokio::time::timeout(
                                    std::time::Duration::from_secs(5),
                                    socket.send(Message::Text(text.into())),
                                )
                                .await
                                .map_or(true, |r| r.is_err())
                            {
                                break;
                            }
                        }
                        _ => break,
                    },
                    incoming = socket.recv() => match incoming {
                        Some(Ok(Message::Ping(data))) => {
                            if tokio::time::timeout(
                                std::time::Duration::from_secs(5),
                                socket.send(Message::Pong(data)),
                            )
                            .await
                            .map_or(true, |r| r.is_err())
                            {
                                break;
                            }
                        }
                        Some(Ok(Message::Pong(_))) => {}
                        _ => break,
                    }
                }
            }
            let _ = child.kill().await;
        }))
}
#[derive(Deserialize)]
pub struct JobStreamQuery {
    pub job_id: Option<String>,
}
pub async fn jobs(
    State(s): State<AppState>,
    headers: HeaderMap,
    auth: Auth,
    ApiQuery(q): ApiQuery<JobStreamQuery>,
    ws: WebSocketUpgrade,
) -> ApiResult<Response> {
    check_origin(&s, &headers)?;
    // Subscribe BEFORE loading initial snapshot(s) from SQLite so transitions
    // published concurrently are never lost between the DB read and upgrade.
    let mut rx = s.jobs_tx.subscribe();
    let filter_job_id = match q.job_id {
        Some(ref id) => {
            if id.is_empty()
                || id.len() > 64
                || !id.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
            {
                return Err(ApiError::bad("Invalid job identifier"));
            }
            let job = api::load_job_snapshot(&s.db, id).await?.ok_or_else(|| {
                ApiError(
                    axum::http::StatusCode::NOT_FOUND,
                    "not_found",
                    "Operation job not found".into(),
                )
            })?;
            if job.actor != auth.username {
                auth.require("audit.read")?;
            }
            Some((id.clone(), job))
        }
        None => {
            auth.require("audit.read")?;
            None
        }
    };
    let permit = s
        .job_websocket_slots
        .clone()
        .try_acquire_owned()
        .map_err(|_| {
            ApiError(
                axum::http::StatusCode::TOO_MANY_REQUESTS,
                "websocket_limit",
                "Live job stream limit reached; use polling".into(),
            )
        })?;
    let initial_jobs = if filter_job_id.is_none() {
        api::load_recent_jobs(&s.db).await.unwrap_or_default()
    } else {
        Vec::new()
    };
    Ok(ws
        .max_message_size(4096)
        .max_frame_size(4096)
        .on_upgrade(move |mut socket| async move {
            let _permit = permit;
            let initial_frame = match &filter_job_id {
                Some((_, job)) => json!({ "type": "job", "job": job }),
                None => json!({ "type": "snapshot", "jobs": initial_jobs }),
            };
            if tokio::time::timeout(
                std::time::Duration::from_secs(5),
                socket.send(Message::Text(initial_frame.to_string().into())),
            )
            .await
            .map_or(true, |r| r.is_err())
            {
                return;
            }
            let require_audit = filter_job_id
                .as_ref()
                .is_none_or(|(_, job)| job.actor != auth.username);
            let target_id = filter_job_id.map(|(id, _)| id);
            let mut validation = revalidation_interval();
            loop {
                tokio::select! {
                    _ = validation.tick() => {
                        let valid = auth::from_hash(&s, &auth.session_hash).await.and_then(|a| {
                            if require_audit {
                                a.require("audit.read")
                            } else {
                                Ok(())
                            }
                        });
                        if valid.is_err() {
                            let _ = socket.send(Message::Close(None)).await;
                            break;
                        }
                    }
                    msg = rx.recv() => match msg {
                        Ok(job) => {
                            if let Some(ref want) = target_id
                                && job.id != *want
                            {
                                continue;
                            }
                            let frame = json!({ "type": "job", "job": job }).to_string();
                            if tokio::time::timeout(
                                std::time::Duration::from_secs(5),
                                socket.send(Message::Text(frame.into())),
                            )
                            .await
                            .map_or(true, |r| r.is_err())
                            {
                                break;
                            }
                        }
                        Err(tokio::sync::broadcast::error::RecvError::Lagged(_)) => continue,
                        Err(_) => break,
                    },
                    incoming = socket.recv() => match incoming {
                        Some(Ok(Message::Ping(data))) => {
                            if tokio::time::timeout(
                                std::time::Duration::from_secs(5),
                                socket.send(Message::Pong(data)),
                            )
                            .await
                            .map_or(true, |r| r.is_err())
                            {
                                break;
                            }
                        }
                        Some(Ok(Message::Pong(_))) => {}
                        _ => break,
                    }
                }
            }
        }))
}
#[derive(Deserialize)]
pub struct TerminalQuery {
    #[serde(default = "default_cols")]
    pub cols: u16,
    #[serde(default = "default_rows")]
    pub rows: u16,
}
fn default_cols() -> u16 {
    80
}
fn default_rows() -> u16 {
    24
}
pub async fn terminal(
    State(s): State<AppState>,
    headers: HeaderMap,
    auth: Auth,
    ApiQuery(q): ApiQuery<TerminalQuery>,
    ws: WebSocketUpgrade,
) -> ApiResult<Response> {
    auth.require("terminal.access")?;
    check_origin(&s, &headers)?;
    let token = auth.admin_token()?;
    let cols = q.cols.clamp(20, 300);
    let rows = q.rows.clamp(5, 120);
    Ok(ws
        .max_message_size(32 * 1024)
        .max_frame_size(32 * 1024)
        .on_upgrade(move |mut socket| async move {
            let helper_stream = match tokio::net::UnixStream::connect(&s.config.helper_socket).await
            {
                Ok(stream) => stream,
                Err(_) => {
                    let msg = json!({
                        "type": "error",
                        "code": "helper_unavailable",
                        "message": "The LinuxPilot helper service is not running."
                    });
                    let _ = socket.send(Message::Text(msg.to_string().into())).await;
                    let _ = socket.send(Message::Close(None)).await;
                    return;
                }
            };
            if helper_stream.peer_cred().map(|c| c.uid()).unwrap_or(u32::MAX) != 0 {
                let _ = socket.send(Message::Close(None)).await;
                return;
            }
            let (read_half, mut write_half) = helper_stream.into_split();
            let req = HelperRequest::TerminalOpen { token, cols, rows };
            let Ok(mut payload) = serde_json::to_vec(&req) else {
                let _ = socket.send(Message::Close(None)).await;
                return;
            };
            payload.push(b'\n');
            let wrote = write_half.write_all(&payload).await;
            linuxpilot_shared::secret::zeroize_bytes(&mut payload);
            if wrote.is_err() {
                let _ = socket.send(Message::Close(None)).await;
                return;
            }
            let mut helper_reader = BufReader::new(read_half);
            let first = match tokio::time::timeout(
                std::time::Duration::from_secs(10),
                read_line_bounded(&mut helper_reader, MAX_WS_LINE_BYTES),
            )
            .await
            {
                Ok(Ok(Some(line))) => line,
                _ => {
                    let msg = json!({
                        "type": "error",
                        "code": "helper_closed",
                        "message": "The helper did not open a terminal session."
                    });
                    let _ = socket.send(Message::Text(msg.to_string().into())).await;
                    let _ = socket.send(Message::Close(None)).await;
                    return;
                }
            };
            let Ok(resp) = serde_json::from_str::<HelperResponse>(&first) else {
                let _ = socket.send(Message::Close(None)).await;
                return;
            };
            if !resp.ok {
                if resp.code == "admin_session_invalid" {
                    auth::forget_admin(&s, &auth.session_hash);
                }
                let msg = json!({
                    "type": "error",
                    "code": resp.code,
                    "message": resp.message,
                });
                let _ = socket.send(Message::Text(msg.to_string().into())).await;
                let _ = socket.send(Message::Close(None)).await;
                return;
            }

            let ready = json!({
                "type": "ready",
                "username": resp.data.as_ref().and_then(|d| d["username"].as_str()).unwrap_or(&auth.username),
                "shell": resp.data.as_ref().and_then(|d| d["shell"].as_str()).unwrap_or("/bin/sh"),
                "idle_seconds": resp.data.as_ref().and_then(|d| d["idle_seconds"].as_u64()).unwrap_or(900),
            });
            if socket
                .send(Message::Text(ready.to_string().into()))
                .await
                .is_err()
            {
                return;
            }

            let _ = s
                .audit(Some(&auth.username), "terminal.open", &auth.username, "ok")
                .await;

            let mut validation = revalidation_interval();
            loop {
                tokio::select! {
                    _ = validation.tick() => {
                        if auth::from_hash(&s, &auth.session_hash)
                            .await
                            .and_then(|a| a.require("terminal.access"))
                            .is_err()
                        {
                            let _ = socket.send(Message::Close(None)).await;
                            break;
                        }
                    }
                    line = read_line_bounded(&mut helper_reader, MAX_WS_LINE_BYTES) => match line {
                        Ok(Some(raw)) => {
                            if tokio::time::timeout(
                                std::time::Duration::from_secs(5),
                                socket.send(Message::Text(raw.into())),
                            )
                            .await
                            .map_or(true, |r| r.is_err())
                            {
                                break;
                            }
                        }
                        _ => break,
                    },
                    incoming = socket.recv() => match incoming {
                        Some(Ok(Message::Text(text))) => {
                            let clean = text.trim();
                            if clean.is_empty()
                                || clean.len() > 30 * 1024
                                || clean.contains(['\n', '\r'])
                            {
                                continue;
                            }
                            let mut bytes = clean.as_bytes().to_vec();
                            bytes.push(b'\n');
                            if tokio::time::timeout(
                                std::time::Duration::from_secs(5),
                                write_half.write_all(&bytes),
                            )
                            .await
                            .map_or(true, |r| r.is_err())
                            {
                                break;
                            }
                        }
                        Some(Ok(Message::Ping(data))) => {
                            if tokio::time::timeout(
                                std::time::Duration::from_secs(5),
                                socket.send(Message::Pong(data)),
                            )
                            .await
                            .map_or(true, |r| r.is_err())
                            {
                                break;
                            }
                        }
                        Some(Ok(Message::Pong(_))) => {}
                        _ => break,
                    }
                }
            }

            let _ = socket.send(Message::Close(None)).await;
            let _ = s
                .audit(Some(&auth.username), "terminal.close", &auth.username, "ok")
                .await;
        }))
}
