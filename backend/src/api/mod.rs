use crate::error::{ApiJson, ApiQuery};
use crate::{
    app::AppState,
    auth::{self, Auth},
    database::{self, now},
    error::{ApiError, ApiResult},
    helper,
    modules::{inventory, systemd},
    transactions,
};
use axum::{
    Json,
    extract::{Path, State},
    http::StatusCode,
};
use linuxpilot_shared::sync::LockExt;
use linuxpilot_shared::{HelperRequest, HelperResponse, Operation};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sqlx::{Row, SqlitePool};
use std::sync::atomic::Ordering;

#[derive(Debug, Clone, Serialize)]
pub struct JobSnapshot {
    pub id: String,
    pub actor: String,
    pub permission: String,
    pub operation: String,
    pub target: String,
    pub status: String,
    pub code: Option<String>,
    pub message: Option<String>,
    pub created_at: i64,
    pub finished_at: Option<i64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub transaction: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub output: Option<String>,
}

pub async fn load_job_snapshot(
    pool: &SqlitePool,
    id: &str,
) -> Result<Option<JobSnapshot>, sqlx::Error> {
    let row = sqlx::query(
        "SELECT id,actor,permission,operation,target,status,code,message,created_at,finished_at,transaction_id,output FROM operation_jobs WHERE id=?",
    )
    .bind(id)
    .fetch_optional(pool)
    .await?;
    Ok(row.map(|r| JobSnapshot {
        id: r.get("id"),
        actor: r.get("actor"),
        permission: r.get("permission"),
        operation: r.get("operation"),
        target: r.get("target"),
        status: r.get("status"),
        code: r.get("code"),
        message: r.get("message"),
        created_at: r.get("created_at"),
        finished_at: r.get("finished_at"),
        transaction: r.get("transaction_id"),
        output: r.get("output"),
    }))
}

pub async fn load_recent_jobs(pool: &SqlitePool) -> Result<Vec<JobSnapshot>, sqlx::Error> {
    let rows = sqlx::query(
        "SELECT id,actor,permission,operation,target,status,code,message,created_at,finished_at,transaction_id FROM operation_jobs ORDER BY created_at DESC, rowid DESC LIMIT 100",
    )
    .fetch_all(pool)
    .await?;
    Ok(rows
        .into_iter()
        .map(|r| JobSnapshot {
            id: r.get("id"),
            actor: r.get("actor"),
            permission: r.get("permission"),
            operation: r.get("operation"),
            target: r.get("target"),
            status: r.get("status"),
            code: r.get("code"),
            message: r.get("message"),
            created_at: r.get("created_at"),
            finished_at: r.get("finished_at"),
            transaction: r.get("transaction_id"),
            output: None,
        })
        .collect())
}

pub async fn system(State(s): State<AppState>, a: Auth) -> ApiResult<Json<Value>> {
    a.require("system.read")?;
    Ok(Json(
        json!({"metrics":*s.metrics.read().await,"version":env!("CARGO_PKG_VERSION")}),
    ))
}
pub async fn metrics(State(s): State<AppState>, a: Auth) -> ApiResult<Json<Value>> {
    a.require("system.read")?;
    Ok(Json(json!(*s.metrics.read().await)))
}
pub async fn history(State(s): State<AppState>, a: Auth) -> ApiResult<Json<Value>> {
    a.require("system.read")?;
    let payloads:Vec<String>=sqlx::query_scalar("SELECT payload FROM (SELECT timestamp,payload FROM metrics ORDER BY timestamp DESC LIMIT 360) ORDER BY timestamp").fetch_all(&s.db).await?;
    Ok(Json(json!(
        payloads
            .iter()
            .filter_map(|p| serde_json::from_str::<Value>(p).ok())
            .collect::<Vec<_>>()
    )))
}
pub async fn processes(State(s): State<AppState>, a: Auth) -> ApiResult<Json<Value>> {
    a.require("processes.read")?;
    Ok(Json(json!(*s.processes.read().await)))
}
pub async fn users(State(s): State<AppState>, a: Auth) -> ApiResult<Json<Value>> {
    a.require("users.read")?;
    // Mark server administrators: members of an administrator group, directly
    // or through their primary group, as the helper decides it.
    let admin_groups = helper::admin_groups(&s).await;
    let groups = inventory::groups().await?;
    let admins: Vec<&Value> = groups
        .as_array()
        .into_iter()
        .flatten()
        .filter(|g| admin_groups.iter().any(|a| g["name"] == a.as_str()))
        .collect();
    let mut users = inventory::users().await?;
    for user in users.as_array_mut().into_iter().flatten() {
        let administrator = admins.iter().any(|g| {
            g["gid"] == user["gid"]
                || g["members"]
                    .as_array()
                    .is_some_and(|m| m.iter().any(|n| *n == user["name"]))
        });
        user["administrator"] = json!(administrator);
    }
    Ok(Json(users))
}
pub async fn groups(a: Auth) -> ApiResult<Json<Value>> {
    a.require("groups.read")?;
    Ok(Json(inventory::groups().await?))
}
pub async fn services(a: Auth) -> ApiResult<Json<Value>> {
    a.require("services.read")?;
    Ok(Json(systemd::services().await?))
}
pub async fn service_detail(a: Auth, Path(name): Path<String>) -> ApiResult<Json<Value>> {
    a.require("services.read")?;
    Ok(Json(systemd::details(&name).await?))
}
#[derive(Default, Deserialize)]
pub struct Search {
    #[serde(default, alias = "search")]
    pub q: String,
}
pub async fn packages(a: Auth, ApiQuery(q): ApiQuery<Search>) -> ApiResult<Json<Value>> {
    a.require("packages.read")?;
    if q.q.len() > 128 {
        return Err(ApiError::bad("Search is too long"));
    }
    Ok(Json(inventory::packages(&q.q).await?))
}
pub async fn package_updates(State(s): State<AppState>, a: Auth) -> ApiResult<Json<Value>> {
    a.require("packages.read")?;
    let mut status = inventory::package_updates().await?;
    let available = status["available"].as_bool().unwrap_or(true);
    status["management"] = json!(available && helper::package_management(&s).await);
    Ok(Json(status))
}
pub async fn package_holds(State(s): State<AppState>, a: Auth) -> ApiResult<Json<Value>> {
    a.require("packages.read")?;
    let mut data = inventory::package_holds().await?;
    let installed = data["installed"].as_bool().unwrap_or(false);
    data["management"] = json!(installed && helper::package_management(&s).await);
    Ok(Json(data))
}
pub async fn unattended_upgrades(State(s): State<AppState>, a: Auth) -> ApiResult<Json<Value>> {
    a.require("packages.read")?;
    let mut data = inventory::unattended_upgrades().await?;
    let installed = data["installed"].as_bool().unwrap_or(false);
    data["management"] = json!(installed && helper::package_management(&s).await);
    Ok(Json(data))
}
pub async fn package_sources(State(s): State<AppState>, a: Auth) -> ApiResult<Json<Value>> {
    a.require("packages.read")?;
    let mut data = inventory::package_sources().await?;
    let available = std::path::Path::new("/usr/bin/apt-get").is_file();
    data["management"] = json!(available && helper::package_management(&s).await);
    Ok(Json(data))
}
pub async fn package_detail(a: Auth, Path(name): Path<String>) -> ApiResult<Json<Value>> {
    a.require("packages.read")?;
    Ok(Json(inventory::package_detail(&name).await?))
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PackagePreviewRequest {
    pub action: String,
    #[serde(default)]
    pub packages: Vec<String>,
}
pub async fn package_preview(
    State(s): State<AppState>,
    a: Auth,
    ApiJson(body): ApiJson<PackagePreviewRequest>,
) -> ApiResult<Json<Value>> {
    a.require("packages.read")?;
    let extra_protected: Vec<String> = match helper::call(&s, HelperRequest::Status).await {
        Ok(resp) => resp
            .data
            .and_then(|d| d["protected_packages"].as_array().cloned())
            .unwrap_or_default()
            .into_iter()
            .filter_map(|v| v.as_str().map(String::from))
            .collect(),
        Err(_) => Vec::new(),
    };
    Ok(Json(
        inventory::package_preview(&body.action, &body.packages, &extra_protected).await?,
    ))
}
pub async fn user_ssh_keys(
    State(s): State<AppState>,
    a: Auth,
    Path(username): Path<String>,
) -> ApiResult<Json<Value>> {
    a.require("users.modify")?;
    if !linuxpilot_shared::valid_name(&username) {
        return Err(ApiError::bad("Invalid account name"));
    }
    let result = privileged(&s, &a, Operation::ListSshKeys { username }).await?;
    Ok(Json(result.data.unwrap_or_else(|| json!({"keys": []}))))
}
pub async fn network(State(s): State<AppState>, a: Auth) -> ApiResult<Json<Value>> {
    a.require("network.read")?;
    match helper::call(&s, HelperRequest::NetworkStatus).await {
        Ok(resp) => Ok(Json(resp.data.unwrap_or_else(|| json!({})))),
        Err(e) if e.1 == "helper_unavailable" => Ok(Json(inventory::network().await?)),
        Err(e) => Err(e),
    }
}
fn detect_persistent_backend() -> linuxpilot_shared::PersistentNetworkBackend {
    use linuxpilot_shared::PersistentNetworkBackend;
    let has_netplan = std::fs::read_dir("/etc/netplan")
        .ok()
        .into_iter()
        .flatten()
        .flatten()
        .any(|entry| {
            let name = entry.file_name();
            let s = name.to_string_lossy();
            s.ends_with(".yaml") || s.ends_with(".yml")
        });
    if has_netplan {
        return PersistentNetworkBackend::Netplan;
    }
    if std::path::Path::new("/run/NetworkManager/NetworkManager.pid").exists()
        || std::path::Path::new("/run/NetworkManager/system-connections").exists()
    {
        return PersistentNetworkBackend::NetworkManager;
    }
    if std::path::Path::new("/run/systemd/netif/state").exists() {
        return PersistentNetworkBackend::SystemdNetworkd;
    }
    if std::path::Path::new("/etc/network/interfaces").is_file() {
        return PersistentNetworkBackend::Ifupdown;
    }
    PersistentNetworkBackend::Unknown
}
fn offline_network_profiles() -> Value {
    use linuxpilot_shared::{
        ManagedNetworkProfile, PersistentNetworkBackend, expected_dropin_path,
        parse_managed_network_profile, valid_network_interface,
    };
    use std::io::Read;
    use std::os::unix::fs::OpenOptionsExt;

    let backend = detect_persistent_backend();
    let (managed_dir, unsupported_reason) = match backend {
        PersistentNetworkBackend::Netplan => (Some("/etc/netplan"), None),
        PersistentNetworkBackend::SystemdNetworkd => (Some("/etc/systemd/network"), None),
        PersistentNetworkBackend::Ifupdown => (Some("/etc/network/interfaces.d"), None),
        PersistentNetworkBackend::NetworkManager => {
            (Some("/etc/NetworkManager/system-connections"), None)
        }
        PersistentNetworkBackend::Unknown => (
            None,
            Some(
                "No supported persistent network backend (netplan, systemd-networkd, ifupdown, or NetworkManager) was detected on this host.",
            ),
        ),
    };
    let mut profiles: Vec<ManagedNetworkProfile> = Vec::new();
    if let Some(dir_path) = managed_dir
        && let Ok(entries) = std::fs::read_dir(dir_path)
    {
        let expected_prefix = if backend == PersistentNetworkBackend::SystemdNetworkd {
            "00-linuxpilot-"
        } else {
            "99-linuxpilot-"
        };
        for entry in entries.flatten() {
            let name = entry.file_name().to_string_lossy().into_owned();
            let Some(rest) = name.strip_prefix(expected_prefix) else {
                continue;
            };
            let iface = match backend {
                PersistentNetworkBackend::Netplan => rest.strip_suffix(".yaml"),
                PersistentNetworkBackend::SystemdNetworkd => rest.strip_suffix(".network"),
                PersistentNetworkBackend::Ifupdown if !rest.contains('.') => Some(rest),
                PersistentNetworkBackend::NetworkManager => rest.strip_suffix(".nmconnection"),
                _ => None,
            };
            let Some(iface) = iface.filter(|i| valid_network_interface(i)) else {
                continue;
            };
            let full_path = entry.path();
            let Ok(meta) = std::fs::symlink_metadata(&full_path) else {
                continue;
            };
            if !meta.is_file() || meta.is_symlink() {
                continue;
            }
            let Ok(file) = std::fs::OpenOptions::new()
                .read(true)
                .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
                .open(&full_path)
            else {
                continue;
            };
            let mut raw = Vec::new();
            if file.take(64 * 1024 + 1).read_to_end(&mut raw).is_err() || raw.len() > 64 * 1024 {
                continue;
            }
            let Ok(content) = String::from_utf8(raw) else {
                continue;
            };
            let file_path = expected_dropin_path(backend, iface)
                .unwrap_or_else(|| full_path.to_string_lossy().into_owned());
            let spec = parse_managed_network_profile(backend, iface, &content);
            profiles.push(ManagedNetworkProfile {
                interface: iface.to_string(),
                backend,
                file_path,
                content,
                spec,
            });
        }
        profiles.sort_by(|a, b| a.interface.cmp(&b.interface));
    }
    json!({
        "backend": backend,
        "writable_persistence": false,
        "unsupported_reason": unsupported_reason,
        "managed_dir": managed_dir,
        "profiles": profiles,
        "management": false,
        "helper_available": false,
        "pending_rollback": Value::Null,
        "reason": "The LinuxPilot helper service is not running. Start linuxpilot-helper.service to inspect 0600 drop-ins and apply persistent network profiles.",
    })
}
pub async fn network_profiles(State(s): State<AppState>, a: Auth) -> ApiResult<Json<Value>> {
    a.require("network.read")?;
    match helper::call(&s, HelperRequest::NetworkProfiles).await {
        Ok(resp) => Ok(Json(resp.data.unwrap_or_else(|| json!({})))),
        Err(e) if e.1 == "helper_unavailable" => Ok(Json(offline_network_profiles())),
        Err(e) => Err(e),
    }
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NetworkProfilePreviewRequest {
    pub profile: linuxpilot_shared::NetworkProfileSpec,
    #[serde(default)]
    pub delete: bool,
    #[serde(default)]
    pub backend: Option<linuxpilot_shared::PersistentNetworkBackend>,
}
pub async fn network_profile_preview(
    State(s): State<AppState>,
    a: Auth,
    ApiJson(body): ApiJson<NetworkProfilePreviewRequest>,
) -> ApiResult<Json<Value>> {
    a.require("network.read")?;
    body.profile.validate(body.delete).map_err(ApiError::bad)?;
    if body.backend == Some(linuxpilot_shared::PersistentNetworkBackend::Ifupdown)
        && body.profile.interface.contains('.')
    {
        return Err(ApiError::bad(
            "ifupdown drop-ins under /etc/network/interfaces.d do not support '.' in interface names",
        ));
    }
    match helper::call(
        &s,
        HelperRequest::NetworkProfilePreview {
            profile: body.profile.clone(),
            delete: body.delete,
            backend: body.backend,
        },
    )
    .await
    {
        Ok(resp) => Ok(Json(resp.data.unwrap_or_else(|| json!({})))),
        Err(e) if e.1 == "helper_unavailable" => {
            let backend = body.backend.unwrap_or_else(detect_persistent_backend);
            if backend == linuxpilot_shared::PersistentNetworkBackend::Ifupdown
                && body.profile.interface.contains('.')
            {
                return Err(ApiError::bad(
                    "ifupdown drop-ins under /etc/network/interfaces.d do not support '.' in interface names",
                ));
            }
            let file_path =
                linuxpilot_shared::expected_dropin_path(backend, &body.profile.interface)
                    .ok_or_else(|| {
                        ApiError::bad(
                            "Persistent profile authoring is not supported for this network backend or interface",
                        )
                    })?;
            let rendered = if body.delete {
                None
            } else {
                Some(
                    linuxpilot_shared::render_network_profile(backend, &body.profile)
                        .map_err(ApiError::bad)?,
                )
            };
            let mut warnings = vec![
                "The LinuxPilot helper service is offline; existing 0600 drop-ins were not inspected offline.".to_string(),
            ];
            if backend == linuxpilot_shared::PersistentNetworkBackend::Ifupdown
                && let Ok(main_ifaces) = std::fs::read_to_string("/etc/network/interfaces")
            {
                let defines = main_ifaces.lines().any(|raw| {
                    let line = raw.split('#').next().unwrap_or("").trim();
                    let mut parts = line.split_whitespace();
                    matches!((parts.next(), parts.next()), (Some("iface"), Some(name)) if name == body.profile.interface)
                });
                if defines {
                    if body.delete {
                        warnings.push(format!(
                            "Interface '{}' is defined in /etc/network/interfaces; deleting the LinuxPilot drop-in will leave that definition intact.",
                            body.profile.interface
                        ));
                    } else {
                        warnings.push(format!(
                            "Interface '{}' is already defined in /etc/network/interfaces; applying a LinuxPilot drop-in will be refused to avoid duplicate ifupdown stanzas.",
                            body.profile.interface
                        ));
                    }
                }
            }
            Ok(Json(json!({
                "backend": backend,
                "file_path": file_path,
                "rendered": rendered,
                "previous": Value::Null,
                "changed": true,
                "warnings": warnings,
                "helper_available": false,
            })))
        }
        Err(e) => Err(e),
    }
}
pub async fn storage(State(s): State<AppState>, a: Auth) -> ApiResult<Json<Value>> {
    a.require("storage.read")?;
    match helper::call(&s, HelperRequest::StorageStatus).await {
        Ok(resp) => Ok(Json(resp.data.unwrap_or_else(|| json!({})))),
        Err(e) if e.1 == "helper_unavailable" => Ok(Json(inventory::storage().await?)),
        Err(e) => Err(e),
    }
}
pub async fn terminal_status(State(s): State<AppState>, a: Auth) -> ApiResult<Json<Value>> {
    a.require("system.read")?;
    match helper::call(&s, HelperRequest::Status).await {
        Ok(resp) => {
            let d = resp.data.unwrap_or_else(|| json!({}));
            let terminal_enabled = d["terminal_enabled"].as_bool().unwrap_or(false);
            let allow_root_terminal = d["allow_root_login"].as_bool().unwrap_or(false)
                && d["allow_root_terminal"].as_bool().unwrap_or(false);
            let (enabled, reason) = if !terminal_enabled {
                (
                    false,
                    Some(
                        "Browser terminal access is disabled on this server (terminal_enabled = false in /etc/linuxpilot/helper.toml).",
                    ),
                )
            } else if a.uid == 0 && !allow_root_terminal {
                (
                    false,
                    Some(
                        "Root browser terminal is disabled by default. Set allow_root_terminal = true in /etc/linuxpilot/helper.toml to opt in, or sign in as a regular sudo user.",
                    ),
                )
            } else {
                (true, None)
            };
            Ok(Json(json!({
                "enabled": enabled,
                "idle_seconds": d["terminal_idle_seconds"].as_u64().unwrap_or(900),
                "helper_available": true,
                "allow_root_terminal": allow_root_terminal,
                "reason": reason,
            })))
        }
        Err(e) if e.1 == "helper_unavailable" => Ok(Json(json!({
            "enabled": false,
            "idle_seconds": 900,
            "helper_available": false,
            "allow_root_terminal": false,
            "reason": Value::Null,
        }))),
        Err(e) => Err(e),
    }
}
pub async fn firewall(State(s): State<AppState>, a: Auth) -> ApiResult<Json<Value>> {
    a.require("security.read")?;
    match helper::call(&s, HelperRequest::FirewallStatus).await {
        Ok(resp) => Ok(Json(resp.data.unwrap_or_else(|| json!({})))),
        Err(e) if e.1 == "helper_unavailable" => Ok(Json(json!({
            "installed": null,
            "backend": "ufw",
            "active": false,
            "management": false,
            "helper_available": false,
            "reason": "The LinuxPilot helper service is not running. Start linuxpilot-helper.service to inspect and manage UFW.",
            "pending_rollback": null,
        }))),
        Err(e) => Err(e),
    }
}
pub async fn ssh(State(s): State<AppState>, a: Auth) -> ApiResult<Json<Value>> {
    a.require("ssh.read")?;
    match helper::call(&s, HelperRequest::SshStatus).await {
        Ok(resp) => Ok(Json(resp.data.unwrap_or_else(|| json!({})))),
        Err(e) if e.1 == "helper_unavailable" => match inventory::ssh().await {
            Ok(mut fallback) => {
                fallback["installed"] = json!(true);
                fallback["management"] = json!(false);
                fallback["helper_available"] = json!(false);
                Ok(Json(fallback))
            }
            Err(_) => Ok(Json(json!({
                "installed": false,
                "management": false,
                "helper_available": false,
                "reason": "OpenSSH server is not installed or the LinuxPilot helper service is not running.",
                "pending_rollback": null,
            }))),
        },
        Err(e) => Err(e),
    }
}
pub async fn docker(State(s): State<AppState>, a: Auth) -> ApiResult<Json<Value>> {
    a.require("docker.read")?;
    match helper::call(&s, HelperRequest::DockerStatus).await {
        Ok(resp) => Ok(Json(resp.data.unwrap_or_else(|| json!({})))),
        Err(e) if e.1 == "helper_unavailable" => Ok(Json(json!({
            "installed": null,
            "running": false,
            "containers": [],
            "images": [],
            "volumes": [],
            "networks": [],
            "management": false,
            "helper_available": false,
            "reason": "The LinuxPilot helper service is not running. Start linuxpilot-helper.service to inspect Docker.",
        }))),
        Err(e) => Err(e),
    }
}
#[derive(Default, Deserialize)]
pub struct DockerLogsQuery {
    pub tail: Option<u16>,
}
pub async fn docker_logs(
    State(s): State<AppState>,
    a: Auth,
    Path(id): Path<String>,
    ApiQuery(q): ApiQuery<DockerLogsQuery>,
) -> ApiResult<Json<Value>> {
    a.require("docker.read")?;
    let tail = q.tail.unwrap_or(200);
    if !linuxpilot_shared::valid_docker_id(&id) || !(1..=500).contains(&tail) {
        return Err(ApiError::bad(
            "Provide a valid container ID and tail between 1 and 500 lines",
        ));
    }
    let result = privileged(
        &s,
        &a,
        Operation::DockerLogs {
            container: id,
            tail,
        },
    )
    .await?;
    Ok(Json(result.data.unwrap_or_else(|| json!({"output": ""}))))
}
pub async fn scheduler(State(s): State<AppState>, a: Auth) -> ApiResult<Json<Value>> {
    a.require("scheduler.read")?;
    match helper::call(&s, HelperRequest::SchedulerStatus).await {
        Ok(resp) => Ok(Json(resp.data.unwrap_or_else(|| json!({})))),
        Err(e) if e.1 == "helper_unavailable" => {
            let mut fallback = inventory::scheduler()
                .await
                .unwrap_or_else(|_| json!({"timers": []}));
            fallback["management"] = json!(false);
            fallback["helper_available"] = json!(false);
            Ok(Json(fallback))
        }
        Err(e) => Err(e),
    }
}
#[derive(Deserialize)]
pub struct LogQuery {
    pub unit: Option<String>,
    pub priority: Option<u8>,
    pub since: Option<String>,
    #[serde(default)]
    pub boot: bool,
    pub cursor: Option<String>,
}
pub async fn logs(a: Auth, ApiQuery(q): ApiQuery<LogQuery>) -> ApiResult<Json<Value>> {
    a.require("logs.read")?;
    Ok(Json(
        inventory::logs(
            q.unit.as_deref(),
            q.priority,
            q.since.as_deref(),
            q.boot,
            q.cursor.as_deref(),
        )
        .await?,
    ))
}
pub async fn security(State(s): State<AppState>, a: Auth) -> ApiResult<Json<Value>> {
    a.require("security.read")?;
    let users = inventory::users().await?;
    let accounts = users
        .as_array()
        .into_iter()
        .flatten()
        .filter(|u| u["uid"] == 0)
        .collect::<Vec<_>>();
    let helper_status = helper::call(&s, HelperRequest::Status)
        .await
        .ok()
        .and_then(|r| r.data);
    let allow_root_login = helper_status
        .as_ref()
        .and_then(|d| d["allow_root_login"].as_bool())
        .unwrap_or(false);
    let allow_root_terminal = allow_root_login
        && helper_status
            .as_ref()
            .and_then(|d| d["allow_root_terminal"].as_bool())
            .unwrap_or(false);
    let mut findings = vec![
        json!({"title":"Keep access private","reason":"LinuxPilot manages host resources. Use loopback binding with a TLS reverse proxy or VPN.","level":"guidance"}),
        json!({"title":"Administrators are sudo members","reason":"Members of the administrator group (sudo on Debian) can turn on administrative access with their password. Review who belongs to it; LinuxPilot administrators are root-equivalent.","level":"guidance"}),
        json!({"title":"Journal scope is limited","reason":"Failed login counts are not reported when the OS identity cannot read the authentication journal.","level":"information"}),
    ];
    if allow_root_login {
        findings.insert(
            0,
            json!({
                "title": "Direct root sign-in is enabled",
                "reason": "Direct root sign-in is enabled by default (allow_root_login = true in /etc/linuxpilot/helper.toml). Protect root with TOTP two-factor authentication, keep LinuxPilot on a private tunnel or TLS reverse proxy, or set allow_root_login = false to require a regular sudo account.",
                "level": "guidance"
            }),
        );
    }
    if allow_root_terminal {
        findings.insert(
            1,
            json!({
                "title": "Root browser terminal is enabled",
                "reason": "allow_root_terminal = true allows UID 0 interactive shell sessions over /ws/terminal. Disable it in /etc/linuxpilot/helper.toml if only typed web administration is needed.",
                "level": "warning"
            }),
        );
    }
    let audit_visible = a.permissions.iter().any(|p| p == "audit.read");
    let audit_integrity = if audit_visible {
        database::verify_audit_chain(&s.db).await.ok()
    } else {
        None
    };
    let audit_sink = if audit_visible {
        Some(s.audit_sink.status())
    } else {
        None
    };
    Ok(Json(json!({
        "findings": findings,
        "uid_zero_accounts": accounts,
        "secure_cookies": s.config.secure_cookies,
        "public_origin": s.config.public_origin,
        "allow_root_login": allow_root_login,
        "allow_root_terminal": allow_root_terminal,
        "audit_visible": audit_visible,
        "audit_integrity": audit_integrity,
        "audit_sink": audit_sink,
        "vulnerability_scan": false
    })))
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct OperationRequest {
    pub operation: linuxpilot_shared::Operation,
    pub confirmed: bool,
}
pub struct QueuedJob {
    pub job_id: String,
    pub actor: String,
    pub session_hash: String,
    pub token: String,
    pub permission: &'static str,
    pub target: String,
    pub operation: Operation,
}
/// Send one root operation with the session's administrator token. If the
/// helper reports that administrative access has ended, forget it here too.
async fn privileged(s: &AppState, a: &Auth, operation: Operation) -> ApiResult<HelperResponse> {
    let token = a.admin_token()?;
    run_privileged(s, &a.session_hash, token, operation).await
}
async fn run_privileged(
    s: &AppState,
    session_hash: &str,
    token: String,
    operation: Operation,
) -> ApiResult<HelperResponse> {
    let result = helper::call(s, HelperRequest::Operate { token, operation }).await;
    if matches!(&result, Err(e) if e.1 == "admin_session_invalid") {
        auth::forget_admin(s, session_hash);
    }
    result
}
pub async fn run_job_worker(s: AppState, mut rx: tokio::sync::mpsc::Receiver<QueuedJob>) {
    while let Some(job) = rx.recv().await {
        let _ = sqlx::query("UPDATE operation_jobs SET status='running' WHERE id=?")
            .bind(&job.job_id)
            .execute(&s.db)
            .await;
        s.publish_job(&job.job_id).await;
        let _lock = s.privileged_lock.lock().await;
        // The helper checks the token when the job runs, not when it was queued:
        // signing out or losing administrator rights cancels queued work.
        let deleted_user = match &job.operation {
            Operation::DeleteUser { username, .. } => Some(username.clone()),
            _ => None,
        };
        let locked_user = match &job.operation {
            Operation::LockUser {
                username,
                locked: true,
            } => Some(username.clone()),
            _ => None,
        };
        let result = run_privileged(&s, &job.session_hash, job.token, job.operation).await;
        if result.is_ok() {
            if let Some(ref user) = deleted_user {
                auth::purge_deleted_user(&s, user).await;
            } else if let Some(ref user) = locked_user {
                auth::revoke_user_sessions(&s, user).await;
            }
        }
        if let Some(transaction) = result.as_ref().ok().and_then(transactions::started) {
            let _ = s
                .audit(Some(&job.actor), job.permission, &job.target, "started")
                .await;
            transactions::track(
                &s,
                transactions::Tracked {
                    job_id: job.job_id,
                    transaction,
                    actor: job.actor,
                    permission: job.permission.into(),
                    target: job.target,
                },
            )
            .await;
            continue;
        }
        let (status, code, msg) = match &result {
            Ok(r) => ("succeeded", r.code.as_str(), r.message.as_str()),
            Err(e) => ("failed", e.1, e.2.as_str()),
        };
        let _ = sqlx::query(
            "UPDATE operation_jobs SET status=?,code=?,message=?,finished_at=? WHERE id=?",
        )
        .bind(status)
        .bind(code)
        .bind(msg)
        .bind(now())
        .bind(&job.job_id)
        .execute(&s.db)
        .await;
        let _ = s
            .audit(
                Some(&job.actor),
                job.permission,
                &job.target,
                if result.is_ok() {
                    "success"
                } else {
                    "denied_or_failed"
                },
            )
            .await;
        s.publish_job(&job.job_id).await;
    }
}
async fn validate_operation_preflight(operation: &Operation) -> ApiResult<()> {
    operation.validate_input().map_err(ApiError::bad)?;
    if let Operation::SchedulerUpsert { job } = operation
        && std::path::Path::new("/usr/bin/systemd-analyze").is_file()
    {
        let out = tokio::time::timeout(
            std::time::Duration::from_secs(5),
            tokio::process::Command::new("/usr/bin/systemd-analyze")
                .args(["calendar", "--", job.on_calendar.trim()])
                .env_clear()
                .env("PATH", "/usr/sbin:/usr/bin:/sbin:/bin")
                .env("LC_ALL", "C")
                .env("LANG", "C")
                .stdin(std::process::Stdio::null())
                .stdout(std::process::Stdio::piped())
                .stderr(std::process::Stdio::piped())
                .kill_on_drop(true)
                .output(),
        )
        .await;
        if let Ok(Ok(output)) = out
            && !output.status.success()
        {
            let detail = String::from_utf8_lossy(&output.stderr).trim().to_string();
            return Err(ApiError::bad(if detail.is_empty() {
                format!("Invalid systemd OnCalendar schedule '{}'", job.on_calendar)
            } else {
                format!(
                    "Invalid systemd OnCalendar schedule '{}': {}",
                    job.on_calendar, detail
                )
            }));
        }
    }
    Ok(())
}
pub async fn operate(
    State(s): State<AppState>,
    a: Auth,
    ApiJson(body): ApiJson<OperationRequest>,
) -> ApiResult<Json<Value>> {
    a.require(body.operation.permission())?;
    let token = a.admin_token()?;
    validate_operation_preflight(&body.operation).await?;
    if !body.confirmed {
        return Err(ApiError::bad("Explicit confirmation is required"));
    }
    // Audit intent before inserting the job row and crossing the privilege boundary.
    let target = body.operation.target();
    let permission = body.operation.permission();
    let kind = body.operation.kind();
    let job_id = uuid::Uuid::new_v4().to_string();
    let started = now();
    let s_bg = s.clone();
    let actor = a.username.clone();
    let session_hash = a.session_hash.clone();
    let operation = body.operation;
    // Execute inside a spawned task so a client disconnect cannot cancel
    // post-execution bookkeeping (job finalization, audit, transaction tracking,
    // or session/user cleanup) after the helper has already mutated the host.
    tokio::spawn(async move {
        let _lock = s_bg.privileged_lock.lock().await;
        s_bg.audit(Some(&actor), permission, &target, "requested")
            .await?;
        sqlx::query(
            "INSERT INTO operation_jobs(id,actor,permission,operation,target,status,created_at) VALUES(?,?,?,?,?,?,?)",
        )
        .bind(&job_id)
        .bind(&actor)
        .bind(permission)
        .bind(kind)
        .bind(&target)
        .bind("running")
        .bind(started)
        .execute(&s_bg.db)
        .await?;
        s_bg.publish_job(&job_id).await;
        let deleted_user = match &operation {
            Operation::DeleteUser { username, .. } => Some(username.clone()),
            _ => None,
        };
        let locked_user = match &operation {
            Operation::LockUser {
                username,
                locked: true,
            } => Some(username.clone()),
            _ => None,
        };
        let result = run_privileged(&s_bg, &session_hash, token, operation).await;
        if result.is_ok() {
            if let Some(ref user) = deleted_user {
                auth::purge_deleted_user(&s_bg, user).await;
            } else if let Some(ref user) = locked_user {
                auth::revoke_user_sessions(&s_bg, user).await;
            }
        }
        if let Some(transaction) = result.as_ref().ok().and_then(transactions::started) {
            if let Err(err) = s_bg.audit(Some(&actor), permission, &target, "started").await {
                tracing::warn!(error = %err, job_id = %job_id, "failed to audit started transaction");
            }
            transactions::track(
                &s_bg,
                transactions::Tracked {
                    job_id: job_id.clone(),
                    transaction,
                    actor,
                    permission: permission.into(),
                    target,
                },
            )
            .await;
            return Ok(Json(json!({"job_id":job_id,"result":result?})));
        }
        let (status, code, msg) = match &result {
            Ok(r) => ("succeeded", r.code.as_str(), r.message.as_str()),
            Err(e) => ("failed", e.1, e.2.as_str()),
        };
        sqlx::query("UPDATE operation_jobs SET status=?,code=?,message=?,finished_at=? WHERE id=?")
            .bind(status)
            .bind(code)
            .bind(msg)
            .bind(now())
            .bind(&job_id)
            .execute(&s_bg.db)
            .await?;
        s_bg.audit(
            Some(&actor),
            permission,
            &target,
            if result.is_ok() {
                "success"
            } else {
                "denied_or_failed"
            },
        )
        .await?;
        s_bg.publish_job(&job_id).await;
        Ok(Json(json!({"job_id":job_id,"result":result?})))
    })
    .await
    .map_err(|_| ApiError(StatusCode::INTERNAL_SERVER_ERROR, "internal_error", "Operation task failed".into()))?
}
pub async fn operate_async(
    State(s): State<AppState>,
    a: Auth,
    ApiJson(body): ApiJson<OperationRequest>,
) -> ApiResult<(StatusCode, Json<Value>)> {
    a.require(body.operation.permission())?;
    let token = a.admin_token()?;
    validate_operation_preflight(&body.operation).await?;
    if !body.confirmed {
        return Err(ApiError::bad("Explicit confirmation is required"));
    }
    let target = body.operation.target();
    let permission = body.operation.permission();
    let kind = body.operation.kind();
    let job_id = uuid::Uuid::new_v4().to_string();
    s.audit(Some(&a.username), permission, &target, "requested")
        .await?;
    sqlx::query(
        "INSERT INTO operation_jobs(id,actor,permission,operation,target,status,created_at) VALUES(?,?,?,?,?,?,?)",
    )
    .bind(&job_id)
    .bind(&a.username)
    .bind(permission)
    .bind(kind)
    .bind(&target)
    .bind("queued")
    .bind(now())
    .execute(&s.db)
    .await?;
    s.publish_job(&job_id).await;
    if s.job_tx
        .try_send(QueuedJob {
            job_id: job_id.clone(),
            actor: a.username.clone(),
            session_hash: a.session_hash.clone(),
            token,
            permission,
            target,
            operation: body.operation,
        })
        .is_err()
    {
        let _ = sqlx::query(
            "UPDATE operation_jobs SET status='failed',code='queue_full',message=?,finished_at=? WHERE id=?",
        )
        .bind("Background job queue is full")
        .bind(now())
        .bind(&job_id)
        .execute(&s.db)
        .await;
        s.publish_job(&job_id).await;
        return Err(ApiError(
            StatusCode::TOO_MANY_REQUESTS,
            "queue_full",
            "Operation queue is full; try again shortly".into(),
        ));
    }
    Ok((
        StatusCode::ACCEPTED,
        Json(json!({"job_id": job_id, "status": "queued"})),
    ))
}
pub async fn capabilities(a: Auth) -> Json<Value> {
    Json(
        json!({"permissions":a.permissions,"username":a.username,"administrator":a.administrator,"can_administer":a.can_administer,"privileged_operations":"Require administrative access: a helper-issued token for a member of the administrator group","disabled":{"disk_changes":"Device identity and recovery guards pending","sudo_policies":"Restricted policy validation pending"}}),
    )
}
pub async fn healthz() -> Json<Value> {
    Json(json!({
        "status": "ok",
        "version": env!("CARGO_PKG_VERSION"),
    }))
}
pub async fn settings(State(s): State<AppState>, a: Auth) -> ApiResult<Json<Value>> {
    a.require("system.read")?;
    let audit_sink = if a.permissions.iter().any(|p| p == "audit.read") {
        s.audit_sink.status()
    } else {
        Value::Null
    };
    Ok(Json(json!({
        "sample_seconds": s.sample_seconds.load(Ordering::Relaxed),
        "retention_days": s.retention_days.load(Ordering::Relaxed),
        "version": env!("CARGO_PKG_VERSION"),
        "bind": s.config.bind.to_string(),
        "public_origin": s.config.public_origin,
        "file_root": s.config.file_root,
        "secure_cookies": s.config.secure_cookies,
        "trusted_proxies": s.config.trusted_proxies,
        "log_format": s.config.log_format.as_str(),
        "audit_sink": audit_sink,
    })))
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Settings {
    pub sample_seconds: u64,
    pub retention_days: u64,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BackupBundle {
    #[serde(default)]
    schema_version: Option<u32>,
    #[serde(default)]
    version: Option<String>,
    #[serde(default)]
    exported_at: Option<i64>,
    #[serde(default)]
    authentication: Option<String>,
    #[serde(default)]
    note: Option<String>,
    #[serde(default)]
    preferences: Option<Settings>,
    #[serde(default)]
    configuration: Option<Value>,
    #[serde(default)]
    helper_policy: Option<Value>,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RestoreRequest {
    backup: BackupBundle,
    confirmed: bool,
}
const FORBIDDEN_BACKUP_KEYS: &[&str] = &[
    "password",
    "token",
    "session",
    "admin_token",
    "secret",
    "secret_b32",
    "private_key",
];
fn value_contains_forbidden_key(value: &Value) -> bool {
    match value {
        Value::Object(map) => map.iter().any(|(k, v)| {
            let lower = k.to_ascii_lowercase();
            FORBIDDEN_BACKUP_KEYS.contains(&lower.as_str()) || value_contains_forbidden_key(v)
        }),
        Value::Array(items) => items.iter().any(value_contains_forbidden_key),
        _ => false,
    }
}
struct ValidatedBackup {
    preferences: Settings,
    changes: Vec<Value>,
    warnings: Vec<String>,
}
fn validate_backup_bundle(s: &AppState, bundle: &BackupBundle) -> ApiResult<ValidatedBackup> {
    if let Some(sv) = bundle.schema_version
        && !matches!(sv, 1 | 2)
    {
        return Err(ApiError::bad("Unsupported backup schema_version"));
    }
    if let Some(auth_mode) = bundle.authentication.as_deref()
        && auth_mode != "linux"
    {
        return Err(ApiError::bad(
            "Backup authentication mode is incompatible with Linux accounts",
        ));
    }
    if let Some(cfg) = &bundle.configuration
        && value_contains_forbidden_key(cfg)
    {
        return Err(ApiError::bad(
            "Backup must not contain credentials or session secrets",
        ));
    }
    if let Some(policy) = &bundle.helper_policy
        && value_contains_forbidden_key(policy)
    {
        return Err(ApiError::bad(
            "Backup must not contain credentials or session secrets",
        ));
    }
    let _ = (&bundle.version, bundle.exported_at, &bundle.note);

    let prefs = if let Some(p) = &bundle.preferences {
        Settings {
            sample_seconds: p.sample_seconds,
            retention_days: p.retention_days,
        }
    } else if let Some(cfg) = &bundle.configuration {
        let sample_seconds = cfg["sample_seconds"]
            .as_u64()
            .ok_or_else(|| ApiError::bad("Backup is missing preferences.sample_seconds"))?;
        let retention_days = cfg["retention_days"]
            .as_u64()
            .ok_or_else(|| ApiError::bad("Backup is missing preferences.retention_days"))?;
        Settings {
            sample_seconds,
            retention_days,
        }
    } else {
        return Err(ApiError::bad(
            "Backup must contain preferences or configuration settings",
        ));
    };

    if !(2..=60).contains(&prefs.sample_seconds) || !(1..=30).contains(&prefs.retention_days) {
        return Err(ApiError::bad(
            "Sampling must be 2–60 seconds and retention 1–30 days",
        ));
    }

    let cur_sample = s.sample_seconds.load(Ordering::Relaxed);
    let cur_retention = s.retention_days.load(Ordering::Relaxed);
    let changes = vec![
        json!({
            "key": "sample_seconds",
            "current": cur_sample,
            "incoming": prefs.sample_seconds,
            "changed": cur_sample != prefs.sample_seconds,
        }),
        json!({
            "key": "retention_days",
            "current": cur_retention,
            "incoming": prefs.retention_days,
            "changed": cur_retention != prefs.retention_days,
        }),
    ];

    let mut warnings = Vec::new();
    if let Some(cfg) = &bundle.configuration {
        let host_diffs = [
            cfg.get("bind")
                .and_then(Value::as_str)
                .is_some_and(|v| v != s.config.bind.to_string()),
            cfg.get("public_origin")
                .and_then(Value::as_str)
                .is_some_and(|v| v != s.config.public_origin),
            cfg.get("file_root")
                .and_then(Value::as_str)
                .is_some_and(|v| v != s.config.file_root.to_string_lossy()),
            cfg.get("secure_cookies")
                .and_then(Value::as_bool)
                .is_some_and(|v| v != s.config.secure_cookies),
        ];
        if host_diffs.into_iter().any(|d| d) {
            warnings.push(
                "Host-level settings (bind, public_origin, file_root, secure_cookies) differ from this server and are read-only; edit /etc/linuxpilot/linuxpilot.toml on disk to change them.".into(),
            );
        }
    }
    if bundle.helper_policy.as_ref().is_some_and(|v| !v.is_null()) {
        warnings.push(
            "Privileged helper policy in /etc/linuxpilot/helper.toml is not modified by browser restores."
                .into(),
        );
    }

    Ok(ValidatedBackup {
        preferences: prefs,
        changes,
        warnings,
    })
}
async fn apply_preferences(s: &AppState, b: &Settings) -> ApiResult<()> {
    let mut tx = s.db.begin_with("BEGIN IMMEDIATE").await?;
    for (k, v) in [
        ("sample_seconds", b.sample_seconds),
        ("retention_days", b.retention_days),
    ] {
        sqlx::query(
            "INSERT INTO settings VALUES(?,?) ON CONFLICT(key) DO UPDATE SET value=excluded.value",
        )
        .bind(k)
        .bind(v.to_string())
        .execute(&mut *tx)
        .await?;
    }
    tx.commit().await?;
    s.sample_seconds.store(b.sample_seconds, Ordering::Relaxed);
    s.retention_days.store(b.retention_days, Ordering::Relaxed);
    Ok(())
}
pub async fn openapi_spec(a: Auth) -> ApiResult<Json<Value>> {
    a.require("system.read")?;
    Ok(Json(crate::modules::openapi::document()))
}
pub async fn update_settings(
    State(s): State<AppState>,
    a: Auth,
    ApiJson(b): ApiJson<Settings>,
) -> ApiResult<Json<Value>> {
    a.require("settings.manage")?;
    if !(2..=60).contains(&b.sample_seconds) || !(1..=30).contains(&b.retention_days) {
        return Err(ApiError::bad(
            "Sampling must be 2–60 seconds and retention 1–30 days",
        ));
    }
    apply_preferences(&s, &b).await?;
    s.audit(
        Some(&a.username),
        "settings.update",
        "monitoring",
        "success",
    )
    .await?;
    Ok(Json(json!({"ok":true})))
}
pub async fn validate_settings_backup(
    State(s): State<AppState>,
    a: Auth,
    ApiJson(bundle): ApiJson<BackupBundle>,
) -> ApiResult<Json<Value>> {
    a.require("settings.manage")?;
    let validated = validate_backup_bundle(&s, &bundle)?;
    Ok(Json(json!({
        "valid": true,
        "changes": validated.changes,
        "warnings": validated.warnings,
        "restorable_keys": ["sample_seconds", "retention_days"],
    })))
}
pub async fn restore_settings_backup(
    State(s): State<AppState>,
    a: Auth,
    ApiJson(req): ApiJson<RestoreRequest>,
) -> ApiResult<Json<Value>> {
    a.require("settings.manage")?;
    if !req.confirmed {
        return Err(ApiError::bad(
            "Restoring configuration preferences requires explicit confirmation",
        ));
    }
    let validated = validate_backup_bundle(&s, &req.backup)?;
    apply_preferences(&s, &validated.preferences).await?;
    s.audit(
        Some(&a.username),
        "settings.restore",
        "preferences",
        "success",
    )
    .await?;
    Ok(Json(json!({
        "ok": true,
        "applied": {
            "sample_seconds": validated.preferences.sample_seconds,
            "retention_days": validated.preferences.retention_days,
        },
    })))
}
pub async fn sessions(State(s): State<AppState>, a: Auth) -> ApiResult<Json<Value>> {
    let rows = sqlx::query(
        "SELECT token_hash,created_at,expires_at FROM sessions WHERE username=? AND expires_at>? ORDER BY created_at DESC",
    )
    .bind(&a.username)
    .bind(now())
    .fetch_all(&s.db)
    .await?;
    Ok(Json(json!(
        rows.iter()
            .map(|r| json!({
                "created_at": r.get::<i64, _>(1),
                "expires_at": r.get::<i64, _>(2),
                "current": auth::constant_eq(r.get::<String, _>(0).as_str(), &a.session_hash),
                "administrative": s.admin_sessions.lock_unpoisoned().contains_key(r.get::<String, _>(0).as_str())
            }))
            .collect::<Vec<_>>()
    )))
}
/// Sign this Linux account out everywhere, including this browser.
pub async fn revoke_sessions(State(s): State<AppState>, a: Auth) -> ApiResult<Json<Value>> {
    let hashes: Vec<String> =
        sqlx::query_scalar("SELECT token_hash FROM sessions WHERE username=?")
            .bind(&a.username)
            .fetch_all(&s.db)
            .await?;
    for hash in &hashes {
        auth::revoke_admin(&s, hash).await;
    }
    sqlx::query("DELETE FROM sessions WHERE username=?")
        .bind(&a.username)
        .execute(&s.db)
        .await?;
    s.audit(Some(&a.username), "sessions.revoke", "all", "success")
        .await?;
    Ok(Json(json!({"ok":true})))
}
pub async fn audit_log(State(s): State<AppState>, a: Auth) -> ApiResult<Json<Value>> {
    a.require("audit.read")?;
    let rows = sqlx::query(
        "SELECT id,timestamp,actor,action,target,outcome,prev_hash,entry_hash FROM audit ORDER BY id DESC LIMIT 200",
    )
    .fetch_all(&s.db)
    .await?;
    Ok(Json(json!(
        rows.iter()
            .map(|r| json!({
                "id": r.get::<i64, _>("id"),
                "timestamp": r.get::<i64, _>("timestamp"),
                "actor": r.get::<Option<String>, _>("actor"),
                "action": r.get::<String, _>("action"),
                "target": r.get::<Option<String>, _>("target"),
                "outcome": r.get::<String, _>("outcome"),
                "prev_hash": r.get::<Option<String>, _>("prev_hash"),
                "entry_hash": r.get::<Option<String>, _>("entry_hash"),
            }))
            .collect::<Vec<_>>()
    )))
}
pub async fn audit_verify(State(s): State<AppState>, a: Auth) -> ApiResult<Json<Value>> {
    a.require("audit.read")?;
    let verification = database::verify_audit_chain(&s.db).await?;
    Ok(Json(json!({
        "valid": verification.valid,
        "total_entries": verification.total_entries,
        "chained_entries": verification.chained_entries,
        "legacy_entries": verification.legacy_entries,
        "head_hash": verification.head_hash,
        "pruned_anchor": verification.pruned_anchor,
        "broken_at_id": verification.broken_at_id,
        "reason": verification.reason,
        "sink": s.audit_sink.status(),
    })))
}
pub async fn audit_export(
    State(s): State<AppState>,
    a: Auth,
) -> ApiResult<axum::response::Response> {
    use axum::{http::header, response::IntoResponse};
    a.require("audit.read")?;
    s.audit(Some(&a.username), "audit.export", "jsonl", "success")
        .await?;
    let rows = sqlx::query(
        "SELECT id,timestamp,actor,action,target,outcome,prev_hash,entry_hash FROM (SELECT id,timestamp,actor,action,target,outcome,prev_hash,entry_hash FROM audit ORDER BY id DESC LIMIT 10000) ORDER BY id ASC",
    )
    .fetch_all(&s.db)
    .await?;
    let mut body = String::new();
    for r in rows {
        let line = serde_json::to_string(&json!({
            "id": r.get::<i64, _>("id"),
            "timestamp": r.get::<i64, _>("timestamp"),
            "actor": r.get::<Option<String>, _>("actor"),
            "action": r.get::<String, _>("action"),
            "target": r.get::<Option<String>, _>("target"),
            "outcome": r.get::<String, _>("outcome"),
            "prev_hash": r.get::<Option<String>, _>("prev_hash"),
            "entry_hash": r.get::<Option<String>, _>("entry_hash"),
        }))
        .map_err(|_| ApiError::bad("Audit export serialization failed"))?;
        body.push_str(&line);
        body.push('\n');
    }
    let mut response = body.into_response();
    let headers = response.headers_mut();
    headers.insert(
        header::CONTENT_TYPE,
        "application/x-ndjson; charset=utf-8".parse().unwrap(),
    );
    headers.insert(
        header::CONTENT_DISPOSITION,
        "attachment; filename=\"linuxpilot-audit-export.jsonl\""
            .parse()
            .unwrap(),
    );
    Ok(response)
}
pub async fn jobs(State(s): State<AppState>, a: Auth) -> ApiResult<Json<Value>> {
    a.require("audit.read")?;
    let list = load_recent_jobs(&s.db).await?;
    Ok(Json(json!(list)))
}
pub async fn job_detail(
    State(s): State<AppState>,
    a: Auth,
    Path(id): Path<String>,
) -> ApiResult<Json<Value>> {
    let job = load_job_snapshot(&s.db, &id).await?.ok_or_else(|| {
        ApiError(
            StatusCode::NOT_FOUND,
            "not_found",
            "Operation job not found".into(),
        )
    })?;
    if job.actor != a.username {
        a.require("audit.read")?;
    }
    Ok(Json(json!(job)))
}
pub async fn export_settings(
    State(s): State<AppState>,
    a: Auth,
) -> ApiResult<axum::response::Response> {
    use axum::{http::header, response::IntoResponse};
    a.require("settings.manage")?;
    a.require("audit.read")?;
    let helper_policy = helper::call(&s, HelperRequest::Status)
        .await
        .ok()
        .and_then(|r| r.data);
    let sample_seconds = s.sample_seconds.load(Ordering::Relaxed);
    let retention_days = s.retention_days.load(Ordering::Relaxed);
    let payload = json!({
        "schema_version": 2,
        "exported_at": now(),
        "version": env!("CARGO_PKG_VERSION"),
        "authentication": "linux",
        "preferences": {
            "sample_seconds": sample_seconds,
            "retention_days": retention_days,
        },
        "configuration": {
            "bind": s.config.bind.to_string(),
            "public_origin": s.config.public_origin,
            "secure_cookies": s.config.secure_cookies,
            "file_root": s.config.file_root,
            "sample_seconds": sample_seconds,
            "retention_days": retention_days,
            "trusted_proxies": s.config.trusted_proxies,
            "log_format": s.config.log_format.as_str(),
            "audit_sink": s.audit_sink.status(),
        },
        "helper_policy": helper_policy,
        "note": "Sanitized export: sessions and administrator tokens are excluded. Accounts and administrator rights come from the operating system.",
    });
    s.audit(
        Some(&a.username),
        "settings.export",
        "sanitized_config",
        "success",
    )
    .await?;
    let bytes = serde_json::to_vec_pretty(&payload)
        .map_err(|_| ApiError::bad("Configuration export serialization failed"))?;
    let mut response = bytes.into_response();
    let headers = response.headers_mut();
    headers.insert(header::CONTENT_TYPE, "application/json".parse().unwrap());
    headers.insert(
        header::CONTENT_DISPOSITION,
        "attachment; filename=\"linuxpilot-config-export.json\""
            .parse()
            .unwrap(),
    );
    Ok(response)
}
