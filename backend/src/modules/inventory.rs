use crate::error::{ApiError, ApiResult};
pub use linuxpilot_shared::valid_package_name;
use linuxpilot_shared::{
    MAX_TRANSACTION_PACKAGES, PROTECTED_PACKAGES, UnattendedOriginsMode, UnattendedUpgradesConfig,
    valid_reboot_time,
};
use serde_json::{Value, json};
use std::{path::Path, process::Stdio};
use tokio::{io::AsyncReadExt, process::Command};
/// Fixed executable/argument invocations only. Output, time and stderr are bounded.
pub async fn command(path: &str, args: &[&str]) -> ApiResult<String> {
    static SLOTS: tokio::sync::Semaphore = tokio::sync::Semaphore::const_new(8);
    let _slot = tokio::time::timeout(std::time::Duration::from_secs(2), SLOTS.acquire())
        .await
        .map_err(|_| {
            ApiError(
                axum::http::StatusCode::SERVICE_UNAVAILABLE,
                "busy",
                "OS query capacity is busy; try again".into(),
            )
        })?
        .map_err(|_| {
            ApiError(
                axum::http::StatusCode::SERVICE_UNAVAILABLE,
                "busy",
                "OS query capacity unavailable".into(),
            )
        })?;
    if !std::path::Path::new(path).is_file() {
        return Err(ApiError::unsupported(format!(
            "Required OS tool {path} is not installed"
        )));
    }
    let mut child = Command::new(path)
        .args(args)
        .env_clear()
        .env("PATH", "/usr/sbin:/usr/bin:/sbin:/bin")
        .env("LC_ALL", "C")
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .kill_on_drop(true)
        .spawn()?;
    let out = child.stdout.take().unwrap();
    let result=tokio::time::timeout(std::time::Duration::from_secs(15),async {
        let mut bytes=Vec::new();out.take(4*1024*1024+1).read_to_end(&mut bytes).await?;
        if bytes.len()>4*1024*1024 {let _=child.kill().await;return Err(ApiError::bad("OS output exceeds the 4 MiB limit"));}
        let status=child.wait().await?;
        if !status.success() {return Err(ApiError::unsupported("OS tool could not complete the query. It may require an installed service or additional read permissions."));}
        Ok(String::from_utf8_lossy(&bytes).to_string())
    }).await;
    result.unwrap_or_else(|_| {
        Err(ApiError(
            axum::http::StatusCode::GATEWAY_TIMEOUT,
            "timeout",
            "OS query timed out".into(),
        ))
    })
}
pub async fn users() -> ApiResult<Value> {
    let data = tokio::fs::read_to_string("/etc/passwd").await?;
    Ok(json!(data.lines().filter_map(|l|{let p:Vec<_>=l.split(':').collect();if p.len()!=7{return None;}let uid=p[2].parse::<u32>().ok()?;Some(json!({"name":p[0],"uid":uid,"gid":p[3].parse::<u32>().ok(),"description":p[4],"home":p[5],"shell":p[6],"system":uid<1000||uid==65534,"password_status":"requires privileged inspection"}))}).collect::<Vec<_>>()))
}
pub async fn groups() -> ApiResult<Value> {
    let data = tokio::fs::read_to_string("/etc/group").await?;
    Ok(json!(data.lines().filter_map(|l|{let p:Vec<_>=l.split(':').collect();if p.len()!=4{return None;}Some(json!({"name":p[0],"gid":p[2].parse::<u32>().ok(),"members":p[3].split(',').filter(|v|!v.is_empty()).collect::<Vec<_>>()}))}).collect::<Vec<_>>()))
}
fn parse_dns_fallback(raw: &str) -> Value {
    let mut nameservers = Vec::new();
    let mut search = Vec::new();
    for line in raw.lines() {
        let trimmed = line.split('#').next().unwrap_or("").trim();
        if trimmed.is_empty() {
            continue;
        }
        let mut parts = trimmed.split_whitespace();
        match parts.next() {
            Some("nameserver") => {
                if let Some(ns) = parts.next() {
                    nameservers.push(ns.to_string());
                }
            }
            Some("search" | "domain") => {
                for domain in parts {
                    search.push(domain.to_string());
                }
            }
            _ => {}
        }
    }
    json!({
        "nameservers": nameservers,
        "search": search,
        "raw": raw,
    })
}
pub async fn network() -> ApiResult<Value> {
    let address = command("/usr/sbin/ip", &["-j", "address", "show"])
        .await
        .map_err(|_| ApiError::unsupported("iproute2 is required for network inspection"))?;
    let raw_v4 = command("/usr/sbin/ip", &["-j", "route", "show"]).await?;
    let raw_v6 = command("/usr/sbin/ip", &["-j", "-6", "route", "show"])
        .await
        .ok();
    let listeners = command("/usr/bin/ss", &["-H", "-lntu"]).await;
    let dns_raw = tokio::fs::read_to_string("/etc/resolv.conf")
        .await
        .unwrap_or_default();
    let interfaces: Vec<Value> = serde_json::from_str::<Vec<Value>>(&address)
        .unwrap_or_default()
        .into_iter()
        .map(|mut iface| {
            let ifname = iface["ifname"].as_str().unwrap_or("").to_string();
            let protected = !linuxpilot_shared::valid_network_interface(&ifname);
            let admin_up = iface["flags"]
                .as_array()
                .is_some_and(|f| f.iter().any(|v| v == "UP"));
            if let Some(obj) = iface.as_object_mut() {
                obj.insert("protected".into(), json!(protected));
                obj.insert("admin_up".into(), json!(admin_up));
                if let Some(addrs) = obj.get_mut("addr_info").and_then(Value::as_array_mut) {
                    for a in addrs {
                        if let Some(ao) = a.as_object_mut() {
                            let local = ao.get("local").and_then(Value::as_str).unwrap_or("");
                            let prefix = ao.get("prefixlen").and_then(Value::as_u64).unwrap_or(0);
                            ao.insert("cidr".into(), json!(format!("{local}/{prefix}")));
                            ao.insert("removable".into(), json!(false));
                        }
                    }
                }
            }
            iface
        })
        .collect();
    let mut routes: Vec<Value> = Vec::new();
    for (raw, family) in [
        (Some(raw_v4.as_str()), "inet"),
        (raw_v6.as_deref(), "inet6"),
    ] {
        let Some(text) = raw else {
            continue;
        };
        for mut r in serde_json::from_str::<Vec<Value>>(text).unwrap_or_default() {
            if let Some(obj) = r.as_object_mut() {
                obj.insert("family".into(), json!(family));
                obj.insert("removable".into(), json!(false));
            }
            routes.push(r);
        }
    }
    Ok(json!({
        "installed": true,
        "management": false,
        "helper_available": false,
        "persistence_backend": "unknown",
        "reason": "The LinuxPilot helper service is not running. Start linuxpilot-helper.service to apply rollback-guarded network changes.",
        "default_rollback_seconds": linuxpilot_shared::DEFAULT_ROLLBACK_SECONDS,
        "min_rollback_seconds": linuxpilot_shared::MIN_ROLLBACK_SECONDS,
        "max_rollback_seconds": linuxpilot_shared::MAX_ROLLBACK_SECONDS,
        "pending_rollback": null,
        "interfaces": interfaces,
        "routes": routes,
        "dns": parse_dns_fallback(&dns_raw),
        "listeners": listeners.unwrap_or_else(|_| "Socket inventory unavailable".into()),
    }))
}
fn parse_fstab_fallback(content: &str) -> Vec<Value> {
    content
        .lines()
        .filter_map(|line| {
            let trimmed = line.trim();
            if trimmed.is_empty() || trimmed.starts_with('#') {
                return None;
            }
            let p: Vec<&str> = trimmed.split_whitespace().collect();
            if p.len() < 4 {
                return None;
            }
            let source = linuxpilot_shared::unescape_fstab_field(p[0]);
            let target = linuxpilot_shared::unescape_fstab_field(p[1]);
            let fstype = p[2];
            let protected =
                fstype == "swap" || linuxpilot_shared::is_protected_mount_target(&target);
            Some(json!({
                "source": source,
                "target": target,
                "fstype": fstype,
                "options": p[3],
                "dump": p.get(4).and_then(|v| v.parse::<u32>().ok()).unwrap_or(0),
                "pass": p.get(5).and_then(|v| v.parse::<u32>().ok()).unwrap_or(0),
                "protected": protected,
            }))
        })
        .collect()
}
fn parse_mounts_fallback(content: &str) -> Vec<Value> {
    const VIRTUAL_FS: &[&str] = &[
        "proc",
        "sysfs",
        "devtmpfs",
        "devpts",
        "tmpfs",
        "cgroup",
        "cgroup2",
        "pstore",
        "securityfs",
        "debugfs",
        "tracefs",
        "configfs",
        "fusectl",
        "hugetlbfs",
        "mqueue",
        "autofs",
        "efivarfs",
        "bpf",
        "overlay",
        "nsfs",
        "ramfs",
        "rpc_pipefs",
        "binfmt_misc",
        "fuse.portal",
        "fuse.gvfsd-fuse",
        "squashfs",
    ];
    let mut rows = Vec::new();
    let mut seen: std::collections::HashMap<String, usize> = std::collections::HashMap::new();
    for line in content.lines() {
        let p: Vec<&str> = line.split_whitespace().collect();
        if p.len() < 4 || VIRTUAL_FS.contains(&p[2]) {
            continue;
        }
        let source = linuxpilot_shared::unescape_fstab_field(p[0]);
        let target = linuxpilot_shared::unescape_fstab_field(p[1]);
        if target.starts_with("/snap/") {
            continue;
        }
        let read_only = p[3].split(',').any(|o| o == "ro");
        let row = json!({
            "source": source,
            "target": target,
            "fstype": p[2],
            "options": p[3],
            "read_only": read_only,
            "protected": linuxpilot_shared::is_protected_mount_target(&target),
        });
        // Linux appends newer stacked mounts at the end of `/proc/mounts`,
        // so keep the topmost active mount for a given mountpoint.
        if let Some(&idx) = seen.get(&target) {
            rows[idx] = row;
        } else {
            seen.insert(target, rows.len());
            rows.push(row);
        }
    }
    rows
}
fn parse_swaps_fallback(content: &str) -> Vec<Value> {
    content
        .lines()
        .skip(1)
        .filter_map(|line| {
            let p: Vec<&str> = line.split_whitespace().collect();
            if p.len() < 5 {
                return None;
            }
            let size_kib = p[2].parse::<u64>().unwrap_or(0);
            let used_kib = p[3].parse::<u64>().unwrap_or(0);
            Some(json!({
                "filename": p[0],
                "kind": p[1],
                "size_bytes": size_kib.saturating_mul(1024),
                "used_bytes": used_kib.saturating_mul(1024),
                "priority": p[4].parse::<i32>().unwrap_or(0),
            }))
        })
        .collect()
}
pub async fn storage() -> ApiResult<Value> {
    let data = command(
        "/usr/bin/lsblk",
        &[
            "--json",
            "--bytes",
            "--output",
            "NAME,KNAME,TYPE,SIZE,FSTYPE,UUID,LABEL,MOUNTPOINTS,MODEL,SERIAL,RO,RM,TRAN,DISC-GRAN",
        ],
    )
    .await?;
    let fstab_raw = tokio::fs::read_to_string("/etc/fstab")
        .await
        .unwrap_or_default();
    let mounts_raw = tokio::fs::read_to_string("/proc/mounts")
        .await
        .unwrap_or_default();
    let swap_raw = tokio::fs::read_to_string("/proc/swaps")
        .await
        .unwrap_or_default();
    let raid_raw = tokio::fs::read_to_string("/proc/mdstat")
        .await
        .unwrap_or_default();
    Ok(json!({
        "devices": serde_json::from_str::<Value>(&data).unwrap_or(json!({})),
        "fstab": parse_fstab_fallback(&fstab_raw),
        "mounts": parse_mounts_fallback(&mounts_raw),
        "swaps": parse_swaps_fallback(&swap_raw),
        "swap": swap_raw,
        "raid": raid_raw,
        "smart_available": false,
        "smart": [],
        "management": false,
        "helper_available": false,
    }))
}
pub async fn packages(search: &str) -> ApiResult<Value> {
    if !Path::new("/usr/bin/dpkg-query").is_file() {
        return Ok(json!({
            "available": false,
            "packages": [],
            "total": 0,
            "limit": 500,
        }));
    }
    let data = command(
        "/usr/bin/dpkg-query",
        &[
            "-W",
            "-f=${binary:Package}\t${Version}\t${db:Status-Status}\n",
        ],
    )
    .await?;
    let needle = search.to_lowercase();
    let all: Vec<_> = data
        .lines()
        .filter_map(|line| {
            let p: Vec<_> = line.split('\t').collect();
            if p.len() != 3 || p[2] != "installed" || !p[0].to_lowercase().contains(&needle) {
                return None;
            }
            Some(json!({"name":p[0],"version":p[1],"status":p[2]}))
        })
        .collect();
    let count = all.len();
    Ok(json!({
        "available": true,
        "packages": all.into_iter().take(500).collect::<Vec<_>>(),
        "total": count,
        "limit": 500,
    }))
}
pub fn parse_apt_sim_updates(data: &str) -> Vec<Value> {
    data.lines()
        .filter_map(|line| {
            let rest = line.strip_prefix("Inst ")?;
            let mut parts = rest.splitn(2, ' ');
            let name = parts.next()?.trim();
            let tail = parts.next().unwrap_or("");
            let before_paren = tail.split('(').next().unwrap_or("");
            let current = before_paren
                .split('[')
                .nth(1)
                .and_then(|s| s.split(']').next())
                .unwrap_or("")
                .trim();
            let paren = tail
                .split('(')
                .nth(1)
                .and_then(|s| s.rsplit_once(')').map(|(inner, _)| inner))
                .unwrap_or("");
            let mut paren_parts = paren.splitn(2, ' ');
            let candidate = paren_parts.next().unwrap_or("").trim();
            let origin = paren_parts.next().unwrap_or("").trim();
            let security = origin.to_lowercase().contains("-security");
            Some(json!({
                "name": name,
                "current": current,
                "candidate": candidate,
                "origin": origin,
                "security": security,
            }))
        })
        .collect()
}
pub fn parse_dpkg_status(raw: &str) -> Value {
    let mut map = serde_json::Map::new();
    let mut description = Vec::new();
    let mut in_desc = false;
    for line in raw.lines() {
        if in_desc {
            if line.starts_with(' ') {
                description.push(line.trim());
                continue;
            }
            in_desc = false;
        }
        if let Some((k, v)) = line.split_once(':') {
            let key = k.trim().to_lowercase().replace('-', "_");
            let val = v.trim();
            if key == "description" {
                description.push(val);
                in_desc = true;
            } else if matches!(
                key.as_str(),
                "package"
                    | "version"
                    | "status"
                    | "architecture"
                    | "section"
                    | "installed_size"
                    | "maintainer"
                    | "depends"
                    | "homepage"
            ) {
                map.insert(key, Value::String(val.to_string()));
            }
        }
    }
    if !description.is_empty() {
        map.insert("description".into(), Value::String(description.join("\n")));
    }
    Value::Object(map)
}
pub async fn package_detail(name: &str) -> ApiResult<Value> {
    if !valid_package_name(name) {
        return Err(ApiError::bad("Invalid Debian package name"));
    }
    let data = command("/usr/bin/dpkg-query", &["-s", "--", name])
        .await
        .map_err(|e| {
            if e.0 == axum::http::StatusCode::NOT_IMPLEMENTED
                && Path::new("/usr/bin/dpkg-query").is_file()
            {
                ApiError(
                    axum::http::StatusCode::NOT_FOUND,
                    "not_found",
                    format!("Package '{name}' is not installed"),
                )
            } else {
                e
            }
        })?;
    Ok(parse_dpkg_status(&data))
}
pub fn parse_apt_sim_removals(data: &str) -> Vec<Value> {
    data.lines()
        .filter_map(|line| {
            let rest = line
                .strip_prefix("Remv ")
                .or_else(|| line.strip_prefix("Purg "))?;
            let mut parts = rest.splitn(2, ' ');
            let name = parts.next()?.trim();
            let tail = parts.next().unwrap_or("");
            let before_paren = tail.split('(').next().unwrap_or("");
            let current = before_paren
                .split('[')
                .nth(1)
                .and_then(|s| s.split(']').next())
                .unwrap_or("")
                .trim();
            Some(json!({
                "name": name,
                "current": current,
            }))
        })
        .collect()
}
pub async fn package_preview(
    action: &str,
    packages: &[String],
    extra_protected: &[String],
) -> ApiResult<Value> {
    let mut args = vec![
        "-s".to_string(),
        "-q".to_string(),
        "-o".to_string(),
        "Debug::NoLocking=true".to_string(),
    ];
    match action {
        "upgrade" => {
            if !packages.is_empty() {
                return Err(ApiError::bad(
                    "System upgrade preview does not take individual package names",
                ));
            }
            args.push("upgrade".into());
        }
        "install" | "remove" | "purge" => {
            if packages.is_empty() || packages.len() > MAX_TRANSACTION_PACKAGES {
                return Err(ApiError::bad("Name 1 to 20 packages to preview"));
            }
            for pkg in packages {
                if !valid_package_name(pkg) {
                    return Err(ApiError::bad("Invalid package name in preview request"));
                }
            }
            args.push(action.into());
            args.push("--".into());
            args.extend(packages.iter().cloned());
        }
        _ => {
            return Err(ApiError::bad(
                "Preview action must be upgrade, install, remove or purge",
            ));
        }
    }
    let refs: Vec<_> = args.iter().map(String::as_str).collect();
    let data = command("/usr/bin/apt-get", &refs).await.map_err(|e| {
        if e.0 == axum::http::StatusCode::NOT_IMPLEMENTED
            && Path::new("/usr/bin/apt-get").is_file()
        {
            ApiError::bad(
                "APT could not simulate this package action; verify the package names and APT cache",
            )
        } else {
            e
        }
    })?;
    let install_or_upgrade = parse_apt_sim_updates(&data);
    let remove = parse_apt_sim_removals(&data);
    let protected: Vec<_> = remove
        .iter()
        .filter_map(|r| r["name"].as_str())
        .filter(|name| {
            let base = name.split(':').next().unwrap_or(name);
            PROTECTED_PACKAGES.contains(&base) || extra_protected.iter().any(|p| p == base)
        })
        .collect();
    let security_count = install_or_upgrade
        .iter()
        .filter(|u| u["security"] == true)
        .count();
    let summary = data
        .lines()
        .rev()
        .find(|l| l.contains("upgraded,"))
        .unwrap_or("")
        .trim()
        .to_string();
    Ok(json!({
        "action": action,
        "packages": packages,
        "install_or_upgrade": install_or_upgrade,
        "remove": remove,
        "security_count": security_count,
        "summary": summary,
        "protected": protected,
        "output": data,
    }))
}
pub async fn package_updates() -> ApiResult<Value> {
    let (reboot_required, reboot_packages) = reboot_state(Path::new("/run"));
    if !Path::new("/usr/bin/apt-get").is_file() {
        return Ok(json!({
            "available": false,
            "updates": [],
            "total": 0,
            "security_count": 0,
            "source": "unavailable (APT is not installed on this distribution)",
            "lists_updated": null,
            "reboot_required": reboot_required,
            "reboot_packages": reboot_packages,
            "interrupted": false,
            "error": null,
        }));
    }
    // The state below is reported even when APT cannot simulate, because
    // that is when an interrupted dpkg run needs to be seen.
    let simulated = command(
        "/usr/bin/apt-get",
        &["-s", "-q", "-o", "Debug::NoLocking=true", "upgrade"],
    )
    .await;
    let (updates, error) = match simulated {
        Ok(data) => (parse_apt_sim_updates(&data), None),
        Err(e) => (Vec::new(), Some(e.2)),
    };
    let security_count = updates.iter().filter(|u| u["security"] == true).count();
    let total = updates.len();
    Ok(json!({
        "available": true,
        "updates": updates,
        "total": total,
        "security_count": security_count,
        "source": "apt-get simulation (cached local APT lists)",
        "lists_updated": lists_updated(Path::new("/var/lib/apt/lists")),
        "reboot_required": reboot_required,
        "reboot_packages": reboot_packages,
        "interrupted": dpkg_interrupted(Path::new("/var/lib/dpkg/updates")),
        "error": error,
    }))
}
fn is_apt_uri(token: &str) -> bool {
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
    .any(|p| token.starts_with(p))
}
fn parse_one_line_entry(trimmed: &str) -> Option<(String, String, Vec<String>, Option<String>)> {
    let rest = trimmed
        .strip_prefix("deb-src")
        .or_else(|| trimmed.strip_prefix("deb"))?;
    if !rest.starts_with([' ', '\t']) {
        return None;
    }
    let mut after = rest.trim_start();
    let mut signed_by = None;
    if after.starts_with('[') {
        let end = after.find(']')?;
        let opts = &after[1..end];
        for opt in opts.split_whitespace() {
            if let Some(val) = opt.strip_prefix("signed-by=") {
                signed_by = Some(val.trim_matches('"').to_string());
            }
        }
        after = after[end + 1..].trim_start();
    }
    let (uri, remainder) = if let Some(after_cdrom) = after.strip_prefix("cdrom:[") {
        let close = after_cdrom.find(']')?;
        let after_bracket = &after_cdrom[close + 1..];
        let trailing_len = after_bracket
            .find(char::is_whitespace)
            .unwrap_or(after_bracket.len());
        let uri_len = "cdrom:[".len() + close + 1 + trailing_len;
        (&after[..uri_len], after[uri_len..].trim_start())
    } else {
        let mut parts = after.splitn(2, char::is_whitespace);
        let u = parts.next()?;
        (u, parts.next().unwrap_or("").trim_start())
    };
    let uri = uri.to_string();
    if !is_apt_uri(&uri) {
        return None;
    }
    let mut parts = remainder.split_whitespace();
    let suite = parts.next().unwrap_or("").to_string();
    let components: Vec<String> = parts.map(String::from).collect();
    Some((uri, suite, components, signed_by))
}
fn parse_apt_list_file(file: &str, path: &Path, content: &str, protected: bool) -> Option<Value> {
    let mut uris = Vec::new();
    let mut suites = Vec::new();
    let mut components = Vec::new();
    let mut signed_by: Option<String> = None;
    let mut active_count = 0usize;
    let mut commented_count = 0usize;

    for line in content.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        let (is_commented, candidate) = if trimmed.starts_with('#') {
            (true, trimmed.trim_start_matches('#').trim_start())
        } else {
            (false, trimmed)
        };
        let clean = candidate.split('#').next().unwrap_or("").trim();
        if let Some((uri, suite, comps, sb)) = parse_one_line_entry(clean) {
            if is_commented {
                commented_count += 1;
            } else {
                active_count += 1;
            }
            if !uris.contains(&uri) {
                uris.push(uri);
            }
            if !suite.is_empty() && !suites.contains(&suite) {
                suites.push(suite);
            }
            for c in comps {
                if !components.contains(&c) {
                    components.push(c);
                }
            }
            if signed_by.is_none() {
                signed_by = sb;
            }
        }
    }
    if active_count == 0 && commented_count == 0 {
        return None;
    }
    let keyring_exists = signed_by.as_deref().map(|s| Path::new(s).exists());
    Some(json!({
        "file": file,
        "path": path.to_string_lossy(),
        "format": "list",
        "enabled": active_count > 0,
        "protected": protected,
        "uris": uris,
        "suites": suites,
        "components": components,
        "signed_by": signed_by,
        "keyring_exists": keyring_exists,
    }))
}
fn parse_apt_deb822_file(file: &str, path: &Path, content: &str, protected: bool) -> Option<Value> {
    let mut uris = Vec::new();
    let mut suites = Vec::new();
    let mut components = Vec::new();
    let mut signed_by: Option<String> = None;
    let mut inline_key = false;
    let mut stanzas = Vec::new();
    let mut cur = Vec::new();
    let mut in_pgp = false;
    for line in content.lines() {
        let t = line.trim();
        let is_comment = t.starts_with('#');
        if !is_comment && t.contains("-----BEGIN PGP PUBLIC KEY BLOCK-----") {
            in_pgp = true;
            inline_key = true;
        }
        if !is_comment && t.contains("-----END PGP PUBLIC KEY BLOCK-----") {
            in_pgp = false;
        }
        if t.is_empty() && !in_pgp {
            if !cur.is_empty() {
                stanzas.push(std::mem::take(&mut cur));
            }
        } else {
            cur.push(line);
        }
    }
    if !cur.is_empty() {
        stanzas.push(cur);
    }

    let mut active_stanzas = 0usize;
    let mut total_stanzas = 0usize;
    for stanza in stanzas {
        let mut has_uris = false;
        let mut stanza_enabled = true;
        let mut current_field: Option<String> = None;
        let mut stanza_in_pgp = false;
        for line in stanza {
            let trimmed = line.trim();
            if trimmed.starts_with('#') {
                continue;
            }
            if trimmed.contains("-----BEGIN PGP PUBLIC KEY BLOCK-----") {
                stanza_in_pgp = true;
                continue;
            }
            if trimmed.contains("-----END PGP PUBLIC KEY BLOCK-----") {
                stanza_in_pgp = false;
                continue;
            }
            if stanza_in_pgp {
                continue;
            }
            let (k, v) = if line.starts_with([' ', '\t']) {
                let Some(ref field) = current_field else {
                    continue;
                };
                if trimmed == "." {
                    continue;
                }
                (field.clone(), trimmed)
            } else {
                let Some((raw_k, raw_v)) = line.split_once(':') else {
                    current_field = None;
                    continue;
                };
                let key = raw_k.trim().to_ascii_lowercase();
                current_field = Some(key.clone());
                (key, raw_v.trim())
            };
            match k.as_str() {
                "enabled" => {
                    stanza_enabled = !matches!(
                        v.to_ascii_lowercase().as_str(),
                        "no" | "false" | "0" | "off"
                    );
                }
                "uris" => {
                    for u in v.split_whitespace() {
                        has_uris = true;
                        let s = u.to_string();
                        if !uris.contains(&s) {
                            uris.push(s);
                        }
                    }
                }
                "suites" => {
                    for s in v.split_whitespace() {
                        let st = s.to_string();
                        if !suites.contains(&st) {
                            suites.push(st);
                        }
                    }
                }
                "components" => {
                    for c in v.split_whitespace() {
                        let cm = c.to_string();
                        if !components.contains(&cm) {
                            components.push(cm);
                        }
                    }
                }
                "signed-by" if signed_by.is_none() && !v.is_empty() => {
                    signed_by = Some(v.to_string());
                }
                _ => {}
            }
        }
        if has_uris {
            total_stanzas += 1;
            if stanza_enabled {
                active_stanzas += 1;
            }
        }
    }
    if total_stanzas == 0 {
        return None;
    }
    let (sb_display, keyring_exists) = if inline_key {
        (Some("inline PGP key".to_string()), Some(true))
    } else {
        let exists = signed_by
            .as_deref()
            .map(|s| s.split_whitespace().all(|p| Path::new(p).exists()));
        (signed_by, exists)
    };
    Some(json!({
        "file": file,
        "path": path.to_string_lossy(),
        "format": "deb822",
        "enabled": active_stanzas > 0,
        "protected": protected,
        "uris": uris,
        "suites": suites,
        "components": components,
        "signed_by": sb_display,
        "keyring_exists": keyring_exists,
    }))
}
pub fn read_apt_sources(sources_list: &Path, sources_d: &Path) -> Vec<Value> {
    let mut rows = Vec::new();
    if let Ok(content) = std::fs::read_to_string(sources_list)
        && let Some(parsed) = parse_apt_list_file("sources.list", sources_list, &content, true)
    {
        rows.push(parsed);
    }
    if let Ok(entries) = std::fs::read_dir(sources_d) {
        let mut files: Vec<_> = entries
            .flatten()
            .filter_map(|e| {
                let name = e.file_name().into_string().ok()?;
                if linuxpilot_shared::valid_apt_source_file(&name) {
                    Some((name, e.path()))
                } else {
                    None
                }
            })
            .collect();
        files.sort_by(|a, b| a.0.cmp(&b.0));
        for (name, path) in files {
            let Ok(content) = std::fs::read_to_string(&path) else {
                continue;
            };
            let protected = linuxpilot_shared::is_protected_apt_source_file(&name);
            let parsed = if name.ends_with(".sources") {
                parse_apt_deb822_file(&name, &path, &content, protected)
            } else {
                parse_apt_list_file(&name, &path, &content, protected)
            };
            if let Some(row) = parsed {
                rows.push(row);
            }
        }
    }
    rows
}
pub async fn package_sources() -> ApiResult<Value> {
    let sources = read_apt_sources(
        Path::new("/etc/apt/sources.list"),
        Path::new("/etc/apt/sources.list.d"),
    );
    Ok(json!({ "sources": sources }))
}
pub fn parse_apt_mark_showhold(raw: &str) -> Vec<String> {
    let mut holds: Vec<String> = raw
        .lines()
        .map(str::trim)
        .filter(|l| !l.is_empty())
        .map(String::from)
        .collect();
    holds.sort();
    holds.dedup();
    holds
}
pub async fn package_holds() -> ApiResult<Value> {
    if !Path::new("/usr/bin/apt-mark").is_file() {
        return Ok(json!({
            "holds": [],
            "installed": false,
            "management": false,
        }));
    }
    let raw = command("/usr/bin/apt-mark", &["showhold"]).await?;
    Ok(json!({
        "holds": parse_apt_mark_showhold(&raw),
        "installed": true,
        "management": false,
    }))
}

fn strip_apt_comments(raw: &str) -> String {
    let bytes = raw.as_bytes();
    let mut out = String::with_capacity(raw.len());
    let mut i = 0;
    let mut in_string = false;
    let mut escaped = false;
    let mut in_block_comment = false;
    let mut line_start = true;

    while i < bytes.len() {
        let b = bytes[i];
        if in_block_comment {
            if b == b'*' && bytes.get(i + 1) == Some(&b'/') {
                in_block_comment = false;
                i += 2;
                continue;
            }
            if b == b'\n' {
                out.push('\n');
                line_start = true;
            }
            i += 1;
            continue;
        }
        if in_string {
            let ch = raw[i..].chars().next().unwrap();
            out.push(ch);
            if escaped {
                escaped = false;
            } else if ch == '\\' {
                escaped = true;
            } else if ch == '"' {
                in_string = false;
            }
            i += ch.len_utf8();
            line_start = false;
            continue;
        }
        if b == b'"' {
            in_string = true;
            out.push('"');
            i += 1;
            line_start = false;
            continue;
        }
        if b == b'/' && bytes.get(i + 1) == Some(&b'*') {
            in_block_comment = true;
            i += 2;
            continue;
        }
        if b == b'/' && bytes.get(i + 1) == Some(&b'/') {
            while i < bytes.len() && bytes[i] != b'\n' {
                i += 1;
            }
            continue;
        }
        if b == b'#' {
            let is_clear = line_start
                && raw[i..].starts_with("#clear")
                && raw
                    .as_bytes()
                    .get(i + 6)
                    .is_some_and(|c| c.is_ascii_whitespace());
            if !is_clear {
                while i < bytes.len() && bytes[i] != b'\n' {
                    i += 1;
                }
                continue;
            }
        }
        let ch = raw[i..].chars().next().unwrap();
        out.push(ch);
        line_start = ch == '\n' || (line_start && ch.is_ascii_whitespace());
        i += ch.len_utf8();
    }
    out
}

fn unquote_apt_value(raw: &str) -> String {
    let trimmed = raw.trim();
    if trimmed.len() >= 2 && trimmed.starts_with('"') && trimmed.ends_with('"') {
        trimmed[1..trimmed.len() - 1].replace("\\\"", "\"")
    } else {
        trimmed.to_string()
    }
}

fn parse_apt_bool(raw: &str) -> Option<bool> {
    let v = raw.trim().to_ascii_lowercase();
    match v.as_str() {
        "true" | "yes" | "on" => Some(true),
        "false" | "no" | "off" => Some(false),
        _ => v.parse::<u32>().ok().map(|n| n > 0),
    }
}

fn parse_apt_list_items(body: &str) -> Vec<String> {
    let mut items = Vec::new();
    let mut cur = String::new();
    let mut in_string = false;
    let mut escaped = false;
    for ch in body.chars() {
        if in_string {
            cur.push(ch);
            if escaped {
                escaped = false;
            } else if ch == '\\' {
                escaped = true;
            } else if ch == '"' {
                in_string = false;
            }
            continue;
        }
        match ch {
            '"' => {
                in_string = true;
                cur.push(ch);
            }
            ';' => {
                let item = unquote_apt_value(&cur);
                if !item.is_empty() {
                    items.push(item);
                }
                cur.clear();
            }
            _ => cur.push(ch),
        }
    }
    let item = unquote_apt_value(&cur);
    if !item.is_empty() {
        items.push(item);
    }
    items
}

#[derive(Default)]
struct ParsedAptUnattended {
    update_lists: Option<bool>,
    unattended_upgrade: Option<bool>,
    autoclean_interval_days: u16,
    auto_reboot: bool,
    auto_reboot_time: Option<String>,
    remove_unused_dependencies: bool,
    remove_unused_kernel_packages: bool,
    allowed_origins: Vec<String>,
    origins_patterns: Vec<String>,
}

impl ParsedAptUnattended {
    fn apply_scalar(&mut self, key: &str, raw_val: &str) {
        let val = unquote_apt_value(raw_val);
        let lower_key = key.trim().to_ascii_lowercase();
        if let Some(list_key) = lower_key.strip_suffix("::") {
            match list_key {
                "unattended-upgrade::allowed-origins" if !val.is_empty() => {
                    self.allowed_origins.push(val);
                }
                "unattended-upgrade::origins-pattern" if !val.is_empty() => {
                    self.origins_patterns.push(val);
                }
                _ => {}
            }
            return;
        }
        match lower_key.as_str() {
            "apt::periodic::update-package-lists" => {
                if let Some(b) = parse_apt_bool(&val) {
                    self.update_lists = Some(b);
                }
            }
            "apt::periodic::unattended-upgrade" => {
                if let Some(b) = parse_apt_bool(&val) {
                    self.unattended_upgrade = Some(b);
                }
            }
            "apt::periodic::autocleaninterval" => {
                if let Ok(days) = val.trim().parse::<u16>() {
                    self.autoclean_interval_days = days.min(365);
                }
            }
            "unattended-upgrade::automatic-reboot" => {
                if let Some(b) = parse_apt_bool(&val) {
                    self.auto_reboot = b;
                }
            }
            "unattended-upgrade::automatic-reboot-time" => {
                let trimmed = val.trim();
                if valid_reboot_time(trimmed) {
                    self.auto_reboot_time = Some(trimmed.to_string());
                } else {
                    self.auto_reboot_time = None;
                }
            }
            "unattended-upgrade::remove-unused-dependencies" => {
                if let Some(b) = parse_apt_bool(&val) {
                    self.remove_unused_dependencies = b;
                }
            }
            "unattended-upgrade::remove-unused-kernel-packages" => {
                if let Some(b) = parse_apt_bool(&val) {
                    self.remove_unused_kernel_packages = b;
                }
            }
            _ => {}
        }
    }

    fn apply_list(&mut self, key: &str, body: &str) {
        let lower_key = key.trim().trim_end_matches("::").to_ascii_lowercase();
        let items = parse_apt_list_items(body);
        match lower_key.as_str() {
            "unattended-upgrade::allowed-origins" => self.allowed_origins.extend(items),
            "unattended-upgrade::origins-pattern" => self.origins_patterns.extend(items),
            _ => {}
        }
    }

    fn apply_clear(&mut self, key: &str) {
        match key
            .trim()
            .trim_end_matches(';')
            .to_ascii_lowercase()
            .as_str()
        {
            "unattended-upgrade::allowed-origins" => self.allowed_origins.clear(),
            "unattended-upgrade::origins-pattern" => self.origins_patterns.clear(),
            _ => {}
        }
    }

    fn feed(&mut self, raw: &str) {
        let cleaned = strip_apt_comments(raw);
        let mut chars = cleaned.char_indices().peekable();
        let mut head = String::new();
        let mut in_string = false;
        let mut escaped = false;

        while let Some((_, ch)) = chars.next() {
            if in_string {
                head.push(ch);
                if escaped {
                    escaped = false;
                } else if ch == '\\' {
                    escaped = true;
                } else if ch == '"' {
                    in_string = false;
                }
                continue;
            }
            match ch {
                '"' => {
                    in_string = true;
                    head.push(ch);
                }
                '{' => {
                    let key = std::mem::take(&mut head);
                    let mut body = String::new();
                    let mut depth = 1usize;
                    let mut body_str = false;
                    let mut body_esc = false;
                    for (_, bch) in chars.by_ref() {
                        if body_str {
                            body.push(bch);
                            if body_esc {
                                body_esc = false;
                            } else if bch == '\\' {
                                body_esc = true;
                            } else if bch == '"' {
                                body_str = false;
                            }
                            continue;
                        }
                        match bch {
                            '"' => {
                                body_str = true;
                                body.push(bch);
                            }
                            '{' => {
                                depth += 1;
                                body.push(bch);
                            }
                            '}' => {
                                depth -= 1;
                                if depth == 0 {
                                    break;
                                }
                                body.push(bch);
                            }
                            _ => body.push(bch),
                        }
                    }
                    while let Some(&(_, next_ch)) = chars.peek() {
                        if next_ch.is_ascii_whitespace() || next_ch == ';' {
                            chars.next();
                            if next_ch == ';' {
                                break;
                            }
                        } else {
                            break;
                        }
                    }
                    self.apply_list(&key, &body);
                }
                ';' => {
                    let stmt = std::mem::take(&mut head);
                    let trimmed = stmt.trim();
                    if let Some(rest) = trimmed.strip_prefix("#clear")
                        && rest.starts_with(char::is_whitespace)
                    {
                        self.apply_clear(rest);
                    } else if let Some((key, val)) = trimmed.split_once(char::is_whitespace) {
                        self.apply_scalar(key, val);
                    }
                }
                '\n' if head.trim_start().starts_with("#clear") => {
                    let stmt = std::mem::take(&mut head);
                    if let Some(rest) = stmt.trim().strip_prefix("#clear") {
                        self.apply_clear(rest);
                    }
                }
                _ => head.push(ch),
            }
        }
    }
}

pub fn parse_unattended_upgrades_files(
    auto_20: Option<&str>,
    conf_50: Option<&str>,
    managed_99: Option<&str>,
) -> Value {
    let mut state = ParsedAptUnattended::default();
    if let Some(text) = auto_20 {
        state.feed(text);
    }
    if let Some(text) = conf_50 {
        state.feed(text);
    }
    let managed_exists = managed_99.is_some();
    if let Some(text) = managed_99 {
        state.auto_reboot_time = None;
        state.feed(text);
    }

    let enabled = state.update_lists.unwrap_or(false) && state.unattended_upgrade.unwrap_or(false);
    let includes_updates = state
        .allowed_origins
        .iter()
        .chain(state.origins_patterns.iter())
        .any(|entry| {
            let lower = entry.to_ascii_lowercase();
            lower.contains("-updates")
                || lower.contains("archive=updates")
                || lower.contains("codename=updates")
                || lower.contains("a=updates")
        });
    let origins_mode = if includes_updates {
        UnattendedOriginsMode::AllUpdates
    } else {
        UnattendedOriginsMode::SecurityOnly
    };
    let config = UnattendedUpgradesConfig {
        enabled,
        origins_mode,
        auto_reboot: state.auto_reboot,
        auto_reboot_time: state.auto_reboot_time,
        remove_unused_dependencies: state.remove_unused_dependencies,
        remove_unused_kernel_packages: state.remove_unused_kernel_packages,
        autoclean_interval_days: state.autoclean_interval_days,
    };

    let effective_summary = vec![
        if config.enabled {
            "Automatic upgrades enabled".to_string()
        } else {
            "Automatic upgrades disabled".to_string()
        },
        match config.origins_mode {
            UnattendedOriginsMode::SecurityOnly => "Origins: security updates only".to_string(),
            UnattendedOriginsMode::AllUpdates => {
                "Origins: security and regular updates".to_string()
            }
        },
        if config.auto_reboot {
            format!(
                "Automatic reboot: enabled ({})",
                config.auto_reboot_time.as_deref().unwrap_or("immediate")
            )
        } else {
            "Automatic reboot: disabled".to_string()
        },
        format!(
            "Autoclean interval: {} days; remove unused dependencies: {}, kernels: {}",
            config.autoclean_interval_days,
            if config.remove_unused_dependencies {
                "yes"
            } else {
                "no"
            },
            if config.remove_unused_kernel_packages {
                "yes"
            } else {
                "no"
            }
        ),
    ];

    json!({
        "enabled": config.enabled,
        "managed_exists": managed_exists,
        "config": config,
        "effective_summary": effective_summary,
    })
}

pub async fn unattended_upgrades() -> ApiResult<Value> {
    const MANAGED_FILE: &str = "/etc/apt/apt.conf.d/99linuxpilot-unattended-upgrades";
    let installed = Path::new("/usr/bin/unattended-upgrade").is_file();
    let auto_20 = tokio::fs::read_to_string("/etc/apt/apt.conf.d/20auto-upgrades")
        .await
        .ok();
    let conf_50 = tokio::fs::read_to_string("/etc/apt/apt.conf.d/50unattended-upgrades")
        .await
        .ok();
    let managed_99 = tokio::fs::read_to_string(MANAGED_FILE).await.ok();

    let parsed = parse_unattended_upgrades_files(
        auto_20.as_deref(),
        conf_50.as_deref(),
        managed_99.as_deref(),
    );
    let timer_active = command(
        "/usr/bin/systemctl",
        &["is-active", "--quiet", "apt-daily-upgrade.timer"],
    )
    .await
    .is_ok();
    let reason = if installed {
        None
    } else {
        Some(
            "unattended-upgrades is not installed on this host (/usr/bin/unattended-upgrade missing).",
        )
    };

    Ok(json!({
        "installed": installed,
        "enabled": parsed["enabled"],
        "managed_file": MANAGED_FILE,
        "managed_exists": parsed["managed_exists"],
        "config": parsed["config"],
        "effective_summary": parsed["effective_summary"],
        "timer_active": timer_active,
        "management": false,
        "reason": reason,
    }))
}
/// `reboot-required` and the packages that asked for it, as written by
/// Debian's and Ubuntu's package hooks into `run_dir`.
pub fn reboot_state(run_dir: &Path) -> (bool, Vec<String>) {
    let required = run_dir.join("reboot-required").exists();
    let packages = std::fs::read_to_string(run_dir.join("reboot-required.pkgs"))
        .unwrap_or_default()
        .lines()
        .map(str::trim)
        .filter(|p| valid_package_name(p))
        .take(100)
        .map(String::from)
        .collect();
    (required, packages)
}
/// A dpkg run that stopped before it finished leaves journal files in
/// `/var/lib/dpkg/updates`; dpkg then refuses to work until
/// `dpkg --configure -a` has run.
pub fn dpkg_interrupted(updates_dir: &Path) -> bool {
    std::fs::read_dir(updates_dir)
        .map(|entries| {
            entries.flatten().any(|e| {
                e.file_name()
                    .to_str()
                    .is_some_and(|n| !n.is_empty() && n.bytes().all(|b| b.is_ascii_digit()))
            })
        })
        .unwrap_or(false)
}
/// When the package lists were last refreshed (Unix time), if known.
pub fn lists_updated(lists_dir: &Path) -> Option<i64> {
    use std::os::unix::fs::MetadataExt;
    std::fs::read_dir(lists_dir)
        .ok()?
        .flatten()
        .filter(|e| {
            e.file_name().to_str().is_some_and(|n| {
                n.ends_with("_Packages") || n.ends_with("_InRelease") || n.ends_with("_Release")
            })
        })
        .filter_map(|e| e.metadata().ok().map(|m| m.mtime()))
        .max()
}
pub fn validate_log_filters(
    unit: Option<&str>,
    priority: Option<u8>,
    since: Option<&str>,
    cursor: Option<&str>,
) -> ApiResult<()> {
    if let Some(u) = unit
        && !linuxpilot_shared::valid_unit(u)
    {
        return Err(ApiError::bad("Invalid systemd unit name"));
    }
    if priority.is_some_and(|p| p > 7) {
        return Err(ApiError::bad("Priority must be 0–7"));
    }
    if since.is_some_and(|v| {
        v.len() > 40
            || !v
                .bytes()
                .all(|b| b.is_ascii_digit() || b"-: T".contains(&b))
    }) {
        return Err(ApiError::bad("Use a numeric date for since"));
    }
    if cursor.is_some_and(|c| {
        c.is_empty()
            || c.len() > 256
            || c.starts_with('-')
            || !c
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b"=;:-_,".contains(&b))
    }) {
        return Err(ApiError::bad("Invalid journal cursor"));
    }
    Ok(())
}
pub fn journalctl_filter_args(
    unit: Option<&str>,
    priority: Option<u8>,
    since: Option<&str>,
    boot: bool,
) -> Vec<String> {
    let mut args = Vec::new();
    if let Some(u) = unit {
        args.extend(["--unit".into(), u.into()]);
    }
    if let Some(p) = priority {
        args.extend(["--priority".into(), p.to_string()]);
    }
    if let Some(t) = since {
        args.extend(["--since".into(), t.into()]);
    }
    if boot {
        args.push("--boot".into());
    }
    args
}
pub fn parse_journal_entry(r: &Value) -> Value {
    json!({
        "timestamp": r["__REALTIME_TIMESTAMP"],
        "unit": r["_SYSTEMD_UNIT"],
        "priority": r["PRIORITY"],
        "message": r["MESSAGE"],
        "cursor": r["__CURSOR"],
    })
}
pub async fn logs(
    unit: Option<&str>,
    priority: Option<u8>,
    since: Option<&str>,
    boot: bool,
    cursor: Option<&str>,
) -> ApiResult<Value> {
    validate_log_filters(unit, priority, since, cursor)?;
    let mut args = vec![
        "--no-pager".into(),
        "-o".into(),
        "json".into(),
        "--reverse".into(),
        "-n".into(),
        if cursor.is_some() { "202" } else { "201" }.into(),
    ];
    if let Some(c) = cursor {
        args.extend(["--cursor".into(), c.into()]);
    }
    args.extend(journalctl_filter_args(unit, priority, since, boot));
    let refs: Vec<_> = args.iter().map(String::as_str).collect();
    let data = command("/usr/bin/journalctl", &refs).await?;
    let mut rows: Vec<Value> = data
        .lines()
        .filter_map(|l| serde_json::from_str::<Value>(l).ok())
        .filter(|r| cursor.is_none_or(|c| r["__CURSOR"].as_str() != Some(c)))
        .map(|r| parse_journal_entry(&r))
        .collect();
    let has_more = rows.len() > 200;
    rows.truncate(200);
    let newest_cursor = rows
        .first()
        .and_then(|r| r["cursor"].as_str())
        .map(str::to_string);
    let next_cursor = rows
        .last()
        .and_then(|r| r["cursor"].as_str())
        .map(str::to_string);
    Ok(json!({
        "entries": rows,
        "limit": 200,
        "has_more": has_more,
        "next_cursor": next_cursor,
        "newest_cursor": newest_cursor,
        "scope": "Only journal entries visible to the API's OS identity"
    }))
}
pub async fn firewall() -> ApiResult<Value> {
    let status = command("/usr/sbin/ufw", &["status", "numbered"]).await?;
    Ok(
        json!({"backend":"ufw","status":status,"mutation":{"supported":false,"reason":"Timed connectivity rollback is not implemented"}}),
    )
}
pub async fn ssh() -> ApiResult<Value> {
    let config = tokio::fs::read_to_string("/etc/ssh/sshd_config")
        .await
        .map_err(|_| ApiError::unsupported("OpenSSH server configuration is unavailable"))?;
    let allowed = [
        "port",
        "permitrootlogin",
        "passwordauthentication",
        "pubkeyauthentication",
        "permitemptypasswords",
        "maxauthtries",
        "allowusers",
        "allowgroups",
        "include",
        "match",
    ];
    let directives: Vec<_> = config
        .lines()
        .map(str::trim)
        .filter(|l| !l.starts_with('#') && !l.is_empty())
        .filter(|l| {
            l.split_whitespace()
                .next()
                .is_some_and(|k| allowed.contains(&k.to_lowercase().as_str()))
        })
        .map(str::to_string)
        .collect();
    Ok(
        json!({"source":"/etc/ssh/sshd_config","directives":directives,"warning":"These are main-file directives, not effective settings; includes and Match blocks require sshd validation.","mutation":{"supported":false,"reason":"SSH daemon configuration validation and rollback adapters are pending (per-user authorized keys are managed under Users)"}}),
    )
}
pub async fn docker() -> ApiResult<Value> {
    // The API service is deliberately not a member of the docker group.
    let data = command(
        "/usr/bin/docker",
        &[
            "--host",
            "unix:///var/run/docker.sock",
            "ps",
            "--all",
            "--format",
            "{{json .}}",
        ],
    )
    .await?;
    Ok(
        json!({"containers":data.lines().filter_map(|l|serde_json::from_str::<Value>(l).ok()).collect::<Vec<_>>(),"mutation":{"supported":false,"reason":"Container control requires a separate root-equivalent capability policy"}}),
    )
}
pub async fn scheduler() -> ApiResult<Value> {
    let units = super::systemd::services().await?;
    Ok(
        json!({"timers":units.as_array().into_iter().flatten().filter(|v|v["name"].as_str().unwrap_or("").ends_with(".timer")).collect::<Vec<_>>(),"mutation":{"supported":false,"reason":"A typed user-job adapter is not implemented"}}),
    )
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn parses_apt_simulation_updates_and_security_classification() {
        let sample = "\
Reading package lists...
Inst openssl [3.0.13-0ubuntu3.4] (3.0.13-0ubuntu3.5 Ubuntu:24.04/noble-security [amd64])
Inst curl [8.5.0-2ubuntu10.4] (8.5.0-2ubuntu10.5 Ubuntu:24.04/noble-updates [amd64])
Conf openssl (3.0.13-0ubuntu3.5 Ubuntu:24.04/noble-security [amd64])
";
        let rows = parse_apt_sim_updates(sample);
        assert_eq!(rows.len(), 2);
        assert_eq!(rows[0]["name"], "openssl");
        assert_eq!(rows[0]["current"], "3.0.13-0ubuntu3.4");
        assert_eq!(rows[0]["candidate"], "3.0.13-0ubuntu3.5");
        assert_eq!(rows[0]["security"], true);
        assert_eq!(rows[1]["name"], "curl");
        assert_eq!(rows[1]["security"], false);
    }
    #[test]
    fn parses_dpkg_status_and_apt_removals() {
        assert!(valid_package_name("libssl3t64"));
        assert!(!valid_package_name("-bad"));
        assert!(!valid_package_name("pkg;id"));
        let status = "Package: curl\nStatus: install ok installed\nArchitecture: amd64\nVersion: 8.5.0\nDescription: transfer data\n more details\n";
        let parsed = parse_dpkg_status(status);
        assert_eq!(parsed["package"], "curl");
        assert_eq!(parsed["architecture"], "amd64");
        assert_eq!(parsed["description"], "transfer data\nmore details");
        let remv = parse_apt_sim_removals("Remv oldpkg [1.0]\nInst newpkg [1.0] (2.0 repo)\n");
        assert_eq!(remv.len(), 1);
        assert_eq!(remv[0]["name"], "oldpkg");
        assert_eq!(remv[0]["current"], "1.0");
        let purged = parse_apt_sim_removals("Purg cowsay [3.03]\n");
        assert_eq!(purged[0]["name"], "cowsay");
    }
    #[test]
    fn reads_reboot_and_interrupted_dpkg_state() {
        let run = tempfile::tempdir().unwrap();
        assert_eq!(reboot_state(run.path()), (false, vec![]));
        std::fs::write(
            run.path().join("reboot-required"),
            "*** System restart required ***\n",
        )
        .unwrap();
        std::fs::write(
            run.path().join("reboot-required.pkgs"),
            "linux-image-6.1.0-28-arm64\nnot a package!\n",
        )
        .unwrap();
        assert_eq!(
            reboot_state(run.path()),
            (true, vec!["linux-image-6.1.0-28-arm64".to_string()])
        );

        let updates = tempfile::tempdir().unwrap();
        assert!(!dpkg_interrupted(updates.path()));
        std::fs::write(updates.path().join("tmp.i"), "").unwrap();
        assert!(
            !dpkg_interrupted(updates.path()),
            "dpkg's temporary file is not a journal"
        );
        std::fs::write(updates.path().join("0001"), "").unwrap();
        assert!(dpkg_interrupted(updates.path()));
        assert!(!dpkg_interrupted(&updates.path().join("missing")));
    }
    #[test]
    fn parses_apt_list_and_deb822_sources() {
        let tmp = tempfile::tempdir().unwrap();
        let main_list = tmp.path().join("sources.list");
        let dir = tmp.path().join("sources.list.d");
        std::fs::create_dir(&dir).unwrap();
        std::fs::write(
            &main_list,
            "# Commented default\n\
             deb http://deb.debian.org/debian bookworm main contrib\n",
        )
        .unwrap();
        std::fs::write(
            dir.join("cursor.list"),
            "# Vendor repo\n\
             # deb [arch=amd64] https://downloads.cursor.com/aptrepo stable main\n",
        )
        .unwrap();
        std::fs::write(
            dir.join("vscode.sources"),
            "Types: deb\n\
             URIs: https://packages.microsoft.com/repos/code\n\
             Suites: stable\n\
             Components: main\n\
             Signed-By: /nonexistent/microsoft.gpg\n",
        )
        .unwrap();
        std::fs::write(
            dir.join("ubuntu.sources"),
            "Types: deb\nURIs: http://archive.ubuntu.com/ubuntu\nSuites: noble\n",
        )
        .unwrap();

        let rows = read_apt_sources(&main_list, &dir);
        assert_eq!(rows.len(), 4);
        assert_eq!(rows[0]["file"], "sources.list");
        assert_eq!(rows[0]["protected"], true);
        assert_eq!(rows[0]["enabled"], true);

        assert_eq!(rows[1]["file"], "cursor.list");
        assert_eq!(rows[1]["protected"], false);
        assert_eq!(rows[1]["enabled"], false);
        assert_eq!(rows[1]["uris"][0], "https://downloads.cursor.com/aptrepo");

        assert_eq!(rows[2]["file"], "ubuntu.sources");
        assert_eq!(rows[2]["protected"], true);

        assert_eq!(rows[3]["file"], "vscode.sources");
        assert_eq!(rows[3]["format"], "deb822");
        assert_eq!(rows[3]["enabled"], true);
        assert_eq!(rows[3]["keyring_exists"], false);
    }

    #[test]
    fn parses_cdrom_uri_with_spaces_as_single_token() {
        let parsed = parse_one_line_entry(
            "deb cdrom:[Linux Mint 22.2 _Zara_ - Release amd64 20250828]/ noble contrib main",
        )
        .expect("cdrom source entry");
        assert_eq!(
            parsed.0,
            "cdrom:[Linux Mint 22.2 _Zara_ - Release amd64 20250828]/"
        );
        assert_eq!(parsed.1, "noble");
        assert_eq!(parsed.2, vec!["contrib".to_string(), "main".to_string()]);
        assert_eq!(parsed.3, None);
    }

    #[test]
    fn parses_apt_mark_showhold_sorted_and_deduplicated() {
        let raw = "  nginx  \n\ncurl\nnginx\nlibc6:amd64\n   \n";
        assert_eq!(
            parse_apt_mark_showhold(raw),
            vec!["curl", "libc6:amd64", "nginx"]
        );
        assert!(parse_apt_mark_showhold("  \n\n").is_empty());
    }

    #[test]
    fn parses_unattended_upgrades_files_with_defaults_comments_and_clear() {
        let empty = parse_unattended_upgrades_files(None, None, None);
        assert_eq!(empty["enabled"], false);
        assert_eq!(empty["managed_exists"], false);
        assert_eq!(empty["config"]["origins_mode"], "security_only");
        assert_eq!(empty["config"]["auto_reboot"], false);
        assert_eq!(empty["config"]["auto_reboot_time"], Value::Null);
        assert_eq!(empty["config"]["autoclean_interval_days"], 0);

        let auto_20 = r#"
APT::Periodic::Update-Package-Lists "1";
APT::Periodic::Unattended-Upgrade "1";
"#;
        let conf_50 = r#"
Unattended-Upgrade::Allowed-Origins {
    "${distro_id}:${distro_codename}";
    "${distro_id}:${distro_codename}-security";
    // "${distro_id}:${distro_codename}-updates";
};
// Unattended-Upgrade::Automatic-Reboot "true";
Unattended-Upgrade::Remove-Unused-Kernel-Packages "true";
"#;
        let defaults_only = parse_unattended_upgrades_files(Some(auto_20), Some(conf_50), None);
        assert_eq!(defaults_only["enabled"], true);
        assert_eq!(defaults_only["managed_exists"], false);
        assert_eq!(defaults_only["config"]["origins_mode"], "security_only");
        assert_eq!(defaults_only["config"]["auto_reboot"], false);
        assert_eq!(
            defaults_only["config"]["remove_unused_kernel_packages"],
            true
        );

        // When 50unattended-upgrades enables -updates, a managed drop-in with #clear overrides it.
        let conf_50_updates = r#"
Unattended-Upgrade::Allowed-Origins {
    "${distro_id}:${distro_codename}-updates";
};
Unattended-Upgrade::Automatic-Reboot-Time "02:00";
"#;
        let managed_99 = r#"
// Managed by LinuxPilot. Do not edit by hand.
APT::Periodic::Update-Package-Lists "1";
APT::Periodic::Unattended-Upgrade "1";
APT::Periodic::AutocleanInterval "7";
Unattended-Upgrade::Automatic-Reboot "true";
Unattended-Upgrade::Automatic-Reboot-Time "04:30";
Unattended-Upgrade::Remove-Unused-Dependencies "true";
Unattended-Upgrade::Remove-Unused-Kernel-Packages "false";
#clear Unattended-Upgrade::Allowed-Origins;
#clear Unattended-Upgrade::Origins-Pattern;
Unattended-Upgrade::Allowed-Origins {
    "${distro_id}:${distro_codename}-security";
};
Unattended-Upgrade::Origins-Pattern {
    "origin=Debian,codename=${distro_codename}-security";
};
"#;
        let overridden =
            parse_unattended_upgrades_files(Some(auto_20), Some(conf_50_updates), Some(managed_99));
        assert_eq!(overridden["enabled"], true);
        assert_eq!(overridden["managed_exists"], true);
        assert_eq!(overridden["config"]["origins_mode"], "security_only");
        assert_eq!(overridden["config"]["auto_reboot"], true);
        assert_eq!(overridden["config"]["auto_reboot_time"], "04:30");
        assert_eq!(overridden["config"]["remove_unused_dependencies"], true);
        assert_eq!(overridden["config"]["remove_unused_kernel_packages"], false);
        assert_eq!(overridden["config"]["autoclean_interval_days"], 7);
        assert!(
            overridden["effective_summary"]
                .as_array()
                .is_some_and(|arr| !arr.is_empty())
        );

        // Managed drop-in enabling AllUpdates and disabling periodic execution.
        let managed_all = r#"
APT::Periodic::Update-Package-Lists "0";
APT::Periodic::Unattended-Upgrade "0";
APT::Periodic::AutocleanInterval "14";
Unattended-Upgrade::Automatic-Reboot "false";
#clear Unattended-Upgrade::Allowed-Origins;
#clear Unattended-Upgrade::Origins-Pattern;
Unattended-Upgrade::Allowed-Origins {
    "${distro_id}:${distro_codename}-security";
    "${distro_id}:${distro_codename}-updates";
};
"#;
        let all = parse_unattended_upgrades_files(
            Some(auto_20),
            Some(conf_50_updates),
            Some(managed_all),
        );
        assert_eq!(all["enabled"], false);
        assert_eq!(all["config"]["origins_mode"], "all_updates");
        assert_eq!(all["config"]["auto_reboot"], false);
        assert_eq!(all["config"]["auto_reboot_time"], Value::Null);
        assert_eq!(all["config"]["autoclean_interval_days"], 14);
    }

    #[test]
    fn apt_sim_new_install_leaves_current_empty_and_deb822_handles_continuations() {
        let sim = "Inst curl (8.5.0-2 Ubuntu:24.04/noble-updates [amd64])\nInst bash [5.2-1] (5.2-2 Ubuntu:24.04/noble-security [amd64])\n";
        let parsed = parse_apt_sim_updates(sim);
        assert_eq!(parsed.len(), 2);
        assert_eq!(parsed[0]["name"], "curl");
        assert_eq!(parsed[0]["current"], "");
        assert_eq!(parsed[0]["candidate"], "8.5.0-2");
        assert_eq!(parsed[1]["current"], "5.2-1");
        assert_eq!(parsed[1]["security"], true);

        let folded = "\
# -----BEGIN PGP PUBLIC KEY BLOCK-----
Types: deb
URIs:
 https://deb.debian.org/debian
 https://security.debian.org/debian-security
Suites:
 bookworm
 bookworm-updates
Components:
 main
 contrib
Signed-By:
 /usr/share/keyrings/debian-archive-keyring.gpg
";
        let src = parse_apt_deb822_file(
            "debian.sources",
            Path::new("/etc/apt/sources.list.d/debian.sources"),
            folded,
            false,
        )
        .expect("folded deb822 stanza should parse");
        assert_eq!(src["uris"].as_array().unwrap().len(), 2);
        assert_eq!(src["suites"].as_array().unwrap().len(), 2);
        assert_eq!(src["components"].as_array().unwrap().len(), 2);
        assert_eq!(
            src["signed_by"],
            "/usr/share/keyrings/debian-archive-keyring.gpg"
        );
    }

    #[test]
    fn fallback_fstab_and_mounts_unescape_and_keep_top_stacked_mount() {
        let fstab = "UUID=abc /mnt/a\\040b\\011c\\134d ext4 defaults 0 2\n";
        let fstab_rows = parse_fstab_fallback(fstab);
        assert_eq!(fstab_rows.len(), 1);
        assert_eq!(fstab_rows[0]["target"], "/mnt/a b\tc\\d");

        let mounts = "\
/dev/sdb1 /mnt/a\\040b\\134c ext4 rw 0 0
/dev/sdc1 /mnt/a\\040b\\134c xfs ro 0 0
";
        let mount_rows = parse_mounts_fallback(mounts);
        assert_eq!(mount_rows.len(), 1);
        assert_eq!(mount_rows[0]["target"], "/mnt/a b\\c");
        assert_eq!(mount_rows[0]["source"], "/dev/sdc1");
        assert_eq!(mount_rows[0]["read_only"], true);
    }
}
