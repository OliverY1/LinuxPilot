//! Runtime `iproute2` network inspection and rollback-guarded configuration.
//!
//! All network mutations are guarded by the dead-man's-switch rollback engine
//! (`rollback.rs`, domain `network`) so an accidental interface down, wrong IP
//! address, or bad route automatically reverts after the configured timeout if
//! connectivity is lost.
use crate::{
    authorization::Policy,
    rollback::{self, RollbackPayload},
};
use linuxpilot_shared::{
    DEFAULT_ROLLBACK_SECONDS, MAX_ROLLBACK_SECONDS, MIN_ROLLBACK_SECONDS, NetworkChange,
    RollbackDomain, parse_cidr, valid_interface_cidr, valid_network_change,
    valid_network_interface, valid_route_destination,
};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::{collections::HashSet, net::IpAddr, path::Path, process::Stdio, time::Duration};
use tokio::process::Command;

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq, Hash)]
pub struct SavedRoute {
    pub family: String,
    pub dst: String,
    #[serde(default)]
    pub gateway: Option<String>,
    pub dev: String,
    #[serde(default)]
    pub metric: Option<u32>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InterfaceSnapshot {
    pub ifname: String,
    pub was_up: bool,
    pub mtu: u32,
    pub addresses: Vec<String>,
}

pub(crate) fn find_bin(candidates: &[&'static str]) -> Option<&'static str> {
    candidates.iter().copied().find(|p| Path::new(p).is_file())
}

fn ip_bin() -> Option<&'static str> {
    find_bin(&["/usr/sbin/ip", "/sbin/ip", "/usr/bin/ip"])
}

fn ss_bin() -> Option<&'static str> {
    find_bin(&["/usr/bin/ss", "/bin/ss", "/usr/sbin/ss"])
}

async fn run_command(program: &str, args: &[&str]) -> anyhow::Result<std::process::Output> {
    let output = tokio::time::timeout(
        Duration::from_secs(15),
        Command::new(program)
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
    Ok(output)
}

async fn run_ip_text(args: &[&str]) -> anyhow::Result<String> {
    let bin = ip_bin().ok_or_else(|| anyhow::anyhow!("iproute2 (ip) is not installed"))?;
    let out = run_command(bin, args).await?;
    if !out.status.success() {
        let stderr = String::from_utf8_lossy(&out.stderr);
        anyhow::bail!("ip {} failed: {}", args.join(" "), stderr.trim());
    }
    Ok(String::from_utf8_lossy(&out.stdout).into_owned())
}

async fn run_ip_checked(args: &[String]) -> anyhow::Result<()> {
    let bin = ip_bin().ok_or_else(|| anyhow::anyhow!("iproute2 (ip) is not installed"))?;
    let refs: Vec<&str> = args.iter().map(String::as_str).collect();
    let out = run_command(bin, &refs).await?;
    if !out.status.success() {
        let stderr = String::from_utf8_lossy(&out.stderr);
        anyhow::bail!(
            "Network command failed: {}",
            stderr.trim().lines().next().unwrap_or("unknown error")
        );
    }
    Ok(())
}

pub fn parse_dns(raw: &str) -> Value {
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

pub fn detect_persistence_backend() -> &'static str {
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
        return "netplan";
    }
    if Path::new("/run/NetworkManager/NetworkManager.pid").exists()
        || Path::new("/run/NetworkManager/system-connections").exists()
    {
        return "networkmanager";
    }
    if Path::new("/run/systemd/netif/state").exists() {
        return "systemd-networkd";
    }
    if Path::new("/etc/network/interfaces").is_file() {
        return "ifupdown";
    }
    "unknown"
}

pub fn detect_persistent_backend() -> linuxpilot_shared::PersistentNetworkBackend {
    linuxpilot_shared::PersistentNetworkBackend::from_backend_str(detect_persistence_backend())
}

fn is_link_local_v6(ip: IpAddr) -> bool {
    matches!(ip, IpAddr::V6(v6) if (v6.segments()[0] & 0xffc0) == 0xfe80)
}

/// Normalize `ip -j address show` JSON into structured interface records.
pub fn parse_interfaces(raw: &str) -> anyhow::Result<Vec<Value>> {
    let parsed: Vec<Value> = serde_json::from_str(raw)?;
    let mut out = Vec::with_capacity(parsed.len());
    for iface in parsed {
        let ifname = iface["ifname"].as_str().unwrap_or("").to_string();
        if ifname.is_empty() {
            continue;
        }
        let protected = !valid_network_interface(&ifname);
        let flags: Vec<String> = iface["flags"]
            .as_array()
            .into_iter()
            .flatten()
            .filter_map(|v| v.as_str().map(str::to_string))
            .collect();
        let admin_up = flags.iter().any(|f| f == "UP");
        let operstate = iface["operstate"].as_str().unwrap_or("UNKNOWN").to_string();
        let mtu = iface["mtu"].as_u64().unwrap_or(1500) as u32;
        let address = iface["address"].as_str().unwrap_or("").to_string();
        let link_type = iface["link_type"].as_str().unwrap_or("").to_string();
        let mut addrs = Vec::new();
        for addr in iface["addr_info"].as_array().into_iter().flatten() {
            let family = addr["family"].as_str().unwrap_or("");
            if !matches!(family, "inet" | "inet6") {
                continue;
            }
            let Some(local) = addr["local"].as_str() else {
                continue;
            };
            let Some(prefixlen) = addr["prefixlen"].as_u64() else {
                continue;
            };
            let scope = addr["scope"].as_str().unwrap_or("");
            let dynamic = addr["dynamic"].as_bool().unwrap_or(false);
            let cidr = format!("{local}/{prefixlen}");
            let removable = !protected
                && scope != "link"
                && valid_interface_cidr(&cidr)
                && local
                    .parse::<IpAddr>()
                    .is_ok_and(|ip| !is_link_local_v6(ip));
            addrs.push(json!({
                "family": family,
                "local": local,
                "prefixlen": prefixlen,
                "scope": scope,
                "dynamic": dynamic,
                "cidr": cidr,
                "removable": removable,
            }));
        }
        out.push(json!({
            "ifname": ifname,
            "operstate": operstate,
            "admin_up": admin_up,
            "mtu": mtu,
            "address": address,
            "link_type": link_type,
            "flags": flags,
            "protected": protected,
            "addr_info": addrs,
        }));
    }
    Ok(out)
}

/// Extract a restorable snapshot for one specific interface from `ip -j address show`.
pub fn snapshot_interface(raw: &str, interface: &str) -> anyhow::Result<Option<InterfaceSnapshot>> {
    let items = parse_interfaces(raw)?;
    for iface in items {
        if iface["ifname"].as_str() != Some(interface) {
            continue;
        }
        let was_up = iface["admin_up"].as_bool().unwrap_or(false);
        let mtu = iface["mtu"].as_u64().unwrap_or(1500) as u32;
        let addresses: Vec<String> = iface["addr_info"]
            .as_array()
            .into_iter()
            .flatten()
            .filter(|a| a["removable"].as_bool().unwrap_or(false))
            .filter_map(|a| a["cidr"].as_str().map(str::to_string))
            .collect();
        return Ok(Some(InterfaceSnapshot {
            ifname: interface.to_string(),
            was_up,
            mtu,
            addresses,
        }));
    }
    Ok(None)
}

/// Normalize `ip -j route show` or `ip -j -6 route show` into structured route rows.
pub fn parse_routes(raw: &str, family: &str) -> anyhow::Result<Vec<Value>> {
    let parsed: Vec<Value> = serde_json::from_str(raw)?;
    let mut out = Vec::new();
    for r in parsed {
        let Some(dst_raw) = r["dst"].as_str() else {
            continue;
        };
        let dst = normalize_route_dst(dst_raw, family);
        let dev = r["dev"].as_str().unwrap_or("").to_string();
        if dev.is_empty() {
            continue;
        }
        let gateway = r["gateway"].as_str().map(str::to_string);
        let protocol = r["protocol"].as_str().unwrap_or("boot").to_string();
        let scope = r["scope"].as_str().unwrap_or("global").to_string();
        let metric = r["metric"].as_u64().and_then(|v| u32::try_from(v).ok());
        let prefsrc = r["prefsrc"].as_str().map(str::to_string);
        let removable = valid_network_interface(&dev)
            && protocol != "kernel"
            && valid_route_destination(&dst)
            && !dst.starts_with("fe80:")
            && !dst.starts_with("ff00:");
        out.push(json!({
            "family": family,
            "dst": dst,
            "gateway": gateway,
            "dev": dev,
            "protocol": protocol,
            "scope": scope,
            "metric": metric,
            "prefsrc": prefsrc,
            "removable": removable,
        }));
    }
    Ok(out)
}

fn normalize_route_dst(raw: &str, family: &str) -> String {
    if raw == "default"
        || (family == "inet6" && raw == "::")
        || (family == "inet" && raw == "0.0.0.0")
    {
        return "default".into();
    }
    if raw.contains('/') {
        return raw.to_string();
    }
    if let Ok(ip) = raw.parse::<IpAddr>() {
        return match ip {
            IpAddr::V4(_) => format!("{raw}/32"),
            IpAddr::V6(_) => format!("{raw}/128"),
        };
    }
    raw.to_string()
}

pub fn snapshot_routes(raw_v4: &str, raw_v6: Option<&str>, interface: &str) -> Vec<SavedRoute> {
    let mut routes = Vec::new();
    for (raw, family) in [(Some(raw_v4), "inet"), (raw_v6, "inet6")] {
        let Some(text) = raw else {
            continue;
        };
        let Ok(parsed) = parse_routes(text, family) else {
            continue;
        };
        for r in parsed {
            if r["dev"].as_str() != Some(interface) || !r["removable"].as_bool().unwrap_or(false) {
                continue;
            }
            routes.push(SavedRoute {
                family: family.to_string(),
                dst: r["dst"].as_str().unwrap_or("").to_string(),
                gateway: r["gateway"].as_str().map(str::to_string),
                dev: interface.to_string(),
                metric: r["metric"].as_u64().and_then(|v| u32::try_from(v).ok()),
            });
        }
    }
    routes
}

pub fn change_interface(change: &NetworkChange) -> &str {
    match change {
        NetworkChange::SetLinkState { interface, .. }
        | NetworkChange::SetMtu { interface, .. }
        | NetworkChange::AddAddress { interface, .. }
        | NetworkChange::DeleteAddress { interface, .. }
        | NetworkChange::AddRoute { interface, .. }
        | NetworkChange::DeleteRoute { interface, .. } => interface,
    }
}

pub fn change_summary(change: &NetworkChange) -> String {
    match change {
        NetworkChange::SetLinkState { interface, up } => {
            format!(
                "Set interface {interface} {}",
                if *up { "UP" } else { "DOWN" }
            )
        }
        NetworkChange::SetMtu { interface, mtu } => {
            format!("Set MTU of {interface} to {mtu}")
        }
        NetworkChange::AddAddress { interface, cidr } => {
            format!("Add address {cidr} to {interface}")
        }
        NetworkChange::DeleteAddress { interface, cidr } => {
            format!("Remove address {cidr} from {interface}")
        }
        NetworkChange::AddRoute {
            destination,
            gateway,
            interface,
            ..
        } => match gateway {
            Some(gw) => format!("Add route {destination} via {gw} dev {interface}"),
            None => format!("Add route {destination} dev {interface}"),
        },
        NetworkChange::DeleteRoute {
            destination,
            gateway,
            interface,
            ..
        } => match gateway {
            Some(gw) => format!("Delete route {destination} via {gw} dev {interface}"),
            None => format!("Delete route {destination} dev {interface}"),
        },
    }
}

fn route_is_ipv6(destination: &str, gateway: Option<&str>) -> bool {
    if let Some((ip, _)) = parse_cidr(destination) {
        return ip.is_ipv6();
    }
    if let Some(gw) = gateway
        && let Ok(ip) = gw.parse::<IpAddr>()
    {
        return ip.is_ipv6();
    }
    false
}

pub fn change_args(change: &NetworkChange) -> Vec<String> {
    match change {
        NetworkChange::SetLinkState { interface, up } => vec![
            "link".into(),
            "set".into(),
            "dev".into(),
            interface.clone(),
            if *up { "up" } else { "down" }.into(),
        ],
        NetworkChange::SetMtu { interface, mtu } => vec![
            "link".into(),
            "set".into(),
            "dev".into(),
            interface.clone(),
            "mtu".into(),
            mtu.to_string(),
        ],
        NetworkChange::AddAddress { interface, cidr } => vec![
            "addr".into(),
            "add".into(),
            cidr.clone(),
            "dev".into(),
            interface.clone(),
        ],
        NetworkChange::DeleteAddress { interface, cidr } => vec![
            "addr".into(),
            "del".into(),
            cidr.clone(),
            "dev".into(),
            interface.clone(),
        ],
        NetworkChange::AddRoute {
            destination,
            gateway,
            interface,
            metric,
        } => {
            let mut args = Vec::new();
            if route_is_ipv6(destination, gateway.as_deref()) {
                args.push("-6".into());
            }
            args.extend(["route".into(), "replace".into(), destination.clone()]);
            if let Some(gw) = gateway {
                args.extend(["via".into(), gw.clone()]);
            }
            args.extend(["dev".into(), interface.clone()]);
            if let Some(m) = metric {
                args.extend(["metric".into(), m.to_string()]);
            }
            args
        }
        NetworkChange::DeleteRoute {
            destination,
            gateway,
            interface,
            metric,
        } => {
            let mut args = Vec::new();
            if route_is_ipv6(destination, gateway.as_deref()) {
                args.push("-6".into());
            }
            args.extend(["route".into(), "del".into(), destination.clone()]);
            if let Some(gw) = gateway {
                args.extend(["via".into(), gw.clone()]);
            }
            args.extend(["dev".into(), interface.clone()]);
            if let Some(m) = metric {
                args.extend(["metric".into(), m.to_string()]);
            }
            args
        }
    }
}

fn saved_route_args(verb: &str, route: &SavedRoute) -> Vec<String> {
    let mut args = Vec::new();
    if route.family == "inet6" {
        args.push("-6".into());
    }
    args.extend(["route".into(), verb.into(), route.dst.clone()]);
    if let Some(gw) = &route.gateway {
        args.extend(["via".into(), gw.clone()]);
    }
    args.extend(["dev".into(), route.dev.clone()]);
    if let Some(m) = route.metric {
        args.extend(["metric".into(), m.to_string()]);
    }
    args
}

/// Pure reconciliation planner: given desired pre-change state and current live
/// state for `interface`, emit the ordered `ip` commands to restore the snapshot.
pub fn plan_restore_commands(
    interface: &str,
    was_up: bool,
    mtu: u32,
    saved_addresses: &[String],
    saved_routes: &[SavedRoute],
    current_addresses: &[String],
    current_routes: &[SavedRoute],
) -> Vec<Vec<String>> {
    let mut cmds = Vec::new();
    cmds.push(vec![
        "link".into(),
        "set".into(),
        "dev".into(),
        interface.into(),
        "mtu".into(),
        mtu.to_string(),
    ]);

    let saved_addr_set: HashSet<&str> = saved_addresses.iter().map(String::as_str).collect();
    let current_addr_set: HashSet<&str> = current_addresses.iter().map(String::as_str).collect();

    for addr in saved_addresses {
        if !current_addr_set.contains(addr.as_str()) {
            cmds.push(vec![
                "addr".into(),
                "replace".into(),
                addr.clone(),
                "dev".into(),
                interface.into(),
            ]);
        }
    }
    for addr in current_addresses {
        if !saved_addr_set.contains(addr.as_str()) {
            cmds.push(vec![
                "addr".into(),
                "del".into(),
                addr.clone(),
                "dev".into(),
                interface.into(),
            ]);
        }
    }

    let saved_route_set: HashSet<&SavedRoute> = saved_routes.iter().collect();
    let current_route_set: HashSet<&SavedRoute> = current_routes.iter().collect();

    if was_up {
        cmds.push(vec![
            "link".into(),
            "set".into(),
            "dev".into(),
            interface.into(),
            "up".into(),
        ]);
        for r in current_routes {
            if !saved_route_set.contains(r) {
                cmds.push(saved_route_args("del", r));
            }
        }
        for r in saved_routes {
            if !current_route_set.contains(r) {
                cmds.push(saved_route_args("replace", r));
            }
        }
    } else {
        for r in current_routes {
            if !saved_route_set.contains(r) {
                cmds.push(saved_route_args("del", r));
            }
        }
        cmds.push(vec![
            "link".into(),
            "set".into(),
            "dev".into(),
            interface.into(),
            "down".into(),
        ]);
    }
    cmds
}

pub async fn status(policy: &Policy) -> anyhow::Result<Value> {
    let Some(_) = ip_bin() else {
        return Ok(json!({
            "installed": false,
            "management": false,
            "helper_available": true,
            "persistence_backend": detect_persistence_backend(),
            "reason": "iproute2 (ip) is not installed on this server.",
            "default_rollback_seconds": DEFAULT_ROLLBACK_SECONDS,
            "min_rollback_seconds": MIN_ROLLBACK_SECONDS,
            "max_rollback_seconds": MAX_ROLLBACK_SECONDS,
            "pending_rollback": rollback::pending(RollbackDomain::Network),
            "interfaces": [],
            "routes": [],
            "dns": { "nameservers": [], "search": [], "raw": "" },
            "listeners": "",
        }));
    };

    let raw_addrs = run_ip_text(&["-j", "address", "show"]).await?;
    let interfaces = parse_interfaces(&raw_addrs)?;
    let raw_v4 = run_ip_text(&["-j", "route", "show"]).await?;
    let mut routes = parse_routes(&raw_v4, "inet")?;
    if let Ok(raw_v6) = run_ip_text(&["-j", "-6", "route", "show"]).await
        && let Ok(v6_routes) = parse_routes(&raw_v6, "inet6")
    {
        routes.extend(v6_routes);
    }

    let dns_raw = tokio::fs::read_to_string("/etc/resolv.conf")
        .await
        .unwrap_or_default();
    let listeners = if let Some(ss) = ss_bin() {
        match run_command(ss, &["-H", "-lntu"]).await {
            Ok(out) if out.status.success() => String::from_utf8_lossy(&out.stdout).into_owned(),
            _ => "Socket inventory unavailable".into(),
        }
    } else {
        "Socket inventory unavailable".into()
    };

    Ok(json!({
        "installed": true,
        "management": policy.network_management,
        "helper_available": true,
        "persistence_backend": detect_persistence_backend(),
        "runtime_only_note": "Changes apply immediately to the live kernel network stack via iproute2 with automatic dead-man's-switch rollback. They do not overwrite persistent netplan, NetworkManager, systemd-networkd, or ifupdown profiles across reboots.",
        "default_rollback_seconds": DEFAULT_ROLLBACK_SECONDS,
        "min_rollback_seconds": MIN_ROLLBACK_SECONDS,
        "max_rollback_seconds": MAX_ROLLBACK_SECONDS,
        "pending_rollback": rollback::pending(RollbackDomain::Network),
        "interfaces": interfaces,
        "routes": routes,
        "dns": parse_dns(&dns_raw),
        "listeners": listeners,
    }))
}

pub async fn apply(
    change: &NetworkChange,
    rollback_seconds: Option<u32>,
    policy: &Policy,
) -> anyhow::Result<Value> {
    anyhow::ensure!(
        policy.network_management,
        "Network management is turned off in the helper policy"
    );
    valid_network_change(change).map_err(|e| anyhow::anyhow!(e))?;
    let timeout = rollback::clamp_timeout(rollback_seconds)?;
    anyhow::ensure!(
        rollback::pending(RollbackDomain::Network).is_none(),
        "Confirm or revert the pending network change before making another change"
    );
    anyhow::ensure!(ip_bin().is_some(), "iproute2 (ip) is not installed");

    let iface_name = change_interface(change);
    let raw_addrs = run_ip_text(&["-j", "address", "show"]).await?;
    let snap = snapshot_interface(&raw_addrs, iface_name)?
        .ok_or_else(|| anyhow::anyhow!("Network interface '{iface_name}' was not found"))?;
    let raw_v4 = run_ip_text(&["-j", "route", "show"]).await?;
    let raw_v6 = run_ip_text(&["-j", "-6", "route", "show"]).await.ok();
    let saved_routes = snapshot_routes(&raw_v4, raw_v6.as_deref(), iface_name);

    let args = change_args(change);
    run_ip_checked(&args).await?;

    let payload = RollbackPayload::Network {
        interface: snap.ifname.clone(),
        was_up: snap.was_up,
        mtu: snap.mtu,
        addresses: snap.addresses.clone(),
        routes: saved_routes.clone(),
    };
    let summary = change_summary(change);
    match rollback::arm(RollbackDomain::Network, summary, timeout, payload).await {
        Ok(pending) => Ok(json!({ "pending_rollback": pending })),
        Err(err) => {
            let _ = restore(
                &snap.ifname,
                snap.was_up,
                snap.mtu,
                &snap.addresses,
                &saved_routes,
            )
            .await;
            Err(err)
        }
    }
}

pub async fn restore(
    interface: &str,
    was_up: bool,
    mtu: u32,
    saved_addresses: &[String],
    saved_routes: &[SavedRoute],
) -> anyhow::Result<()> {
    anyhow::ensure!(
        valid_network_interface(interface),
        "Invalid interface name in rollback snapshot"
    );
    let raw_addrs = run_ip_text(&["-j", "address", "show"]).await?;
    let current_addrs = snapshot_interface(&raw_addrs, interface)?
        .map(|s| s.addresses)
        .unwrap_or_default();
    let raw_v4 = run_ip_text(&["-j", "route", "show"])
        .await
        .unwrap_or_else(|_| "[]".into());
    let raw_v6 = run_ip_text(&["-j", "-6", "route", "show"]).await.ok();
    let current_routes = snapshot_routes(&raw_v4, raw_v6.as_deref(), interface);

    let commands = plan_restore_commands(
        interface,
        was_up,
        mtu,
        saved_addresses,
        saved_routes,
        &current_addrs,
        &current_routes,
    );
    let mut last_error: Option<anyhow::Error> = None;
    for cmd in commands {
        let is_route_replace =
            cmd.iter().any(|a| a == "route") && cmd.iter().any(|a| a == "replace");
        let mut attempt_err = None;
        let max_attempts = if is_route_replace && was_up { 4 } else { 1 };
        for attempt in 0..max_attempts {
            match run_ip_checked(&cmd).await {
                Ok(()) => {
                    attempt_err = None;
                    break;
                }
                Err(err) => {
                    attempt_err = Some(err);
                    if attempt + 1 < max_attempts {
                        tokio::time::sleep(Duration::from_millis(400)).await;
                    }
                }
            }
        }
        if let Some(err) = attempt_err {
            tracing::warn!(error = %err, args = ?cmd, "network rollback step warning");
            last_error = Some(err);
        }
    }
    if let Some(err) = last_error {
        // Re-check whether target interface state AND routes match after best-effort restore.
        let verify_raw = run_ip_text(&["-j", "address", "show"]).await?;
        let verify_r4 = run_ip_text(&["-j", "route", "show"])
            .await
            .unwrap_or_default();
        let verify_r6 = run_ip_text(&["-j", "-6", "route", "show"]).await.ok();
        let after = snapshot_interface(&verify_raw, interface)?;
        let after_routes = snapshot_routes(&verify_r4, verify_r6.as_deref(), interface);
        if let Some(snap) = after {
            let saved_set: HashSet<&str> = saved_addresses.iter().map(String::as_str).collect();
            let after_set: HashSet<&str> = snap.addresses.iter().map(String::as_str).collect();
            let routes_match = saved_routes.len() == after_routes.len()
                && saved_routes.iter().all(|sr| after_routes.contains(sr));
            if snap.was_up == was_up && snap.mtu == mtu && saved_set == after_set && routes_match {
                return Ok(());
            }
        }
        return Err(err);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    const SAMPLE_ADDRS: &str = r#"[
      {
        "ifname": "lo",
        "flags": ["LOOPBACK", "UP", "LOWER_UP"],
        "mtu": 65536,
        "operstate": "UNKNOWN",
        "link_type": "loopback",
        "address": "00:00:00:00:00:00",
        "addr_info": [
          {"family": "inet", "local": "127.0.0.1", "prefixlen": 8, "scope": "host"},
          {"family": "inet6", "local": "::1", "prefixlen": 128, "scope": "host"}
        ]
      },
      {
        "ifname": "eth0",
        "flags": ["BROADCAST", "MULTICAST", "UP", "LOWER_UP"],
        "mtu": 1500,
        "operstate": "UP",
        "link_type": "ether",
        "address": "52:54:00:12:34:56",
        "addr_info": [
          {"family": "inet", "local": "192.168.1.50", "prefixlen": 24, "scope": "global", "dynamic": false},
          {"family": "inet6", "local": "fe80::5054:ff:fe12:3456", "prefixlen": 64, "scope": "link"},
          {"family": "inet6", "local": "2001:db8::50", "prefixlen": 64, "scope": "global"}
        ]
      }
    ]"#;

    const SAMPLE_ROUTES_V4: &str = r#"[
      {"dst": "default", "gateway": "192.168.1.1", "dev": "eth0", "protocol": "static", "metric": 100},
      {"dst": "192.168.1.0/24", "dev": "eth0", "protocol": "kernel", "scope": "link", "prefsrc": "192.168.1.50"},
      {"dst": "10.50.0.0/16", "gateway": "192.168.1.254", "dev": "eth0", "protocol": "boot"}
    ]"#;

    const SAMPLE_ROUTES_V6: &str = r#"[
      {"dst": "2001:db8::/64", "dev": "eth0", "protocol": "kernel", "metric": 256},
      {"dst": "default", "gateway": "2001:db8::1", "dev": "eth0", "protocol": "ra", "metric": 1024},
      {"dst": "fe80::/64", "dev": "eth0", "protocol": "kernel", "metric": 256}
    ]"#;

    #[test]
    fn parses_interfaces_and_protects_loopback_and_link_local() {
        let items = parse_interfaces(SAMPLE_ADDRS).unwrap();
        assert_eq!(items.len(), 2);
        assert_eq!(items[0]["ifname"], "lo");
        assert_eq!(items[0]["protected"], true);
        assert_eq!(items[0]["addr_info"][0]["removable"], false);

        assert_eq!(items[1]["ifname"], "eth0");
        assert_eq!(items[1]["protected"], false);
        assert_eq!(items[1]["admin_up"], true);
        assert_eq!(items[1]["addr_info"][0]["removable"], true);
        assert_eq!(items[1]["addr_info"][1]["removable"], false); // fe80:: link-local
        assert_eq!(items[1]["addr_info"][2]["removable"], true);

        let snap = snapshot_interface(SAMPLE_ADDRS, "eth0").unwrap().unwrap();
        assert!(snap.was_up);
        assert_eq!(snap.mtu, 1500);
        assert_eq!(snap.addresses, vec!["192.168.1.50/24", "2001:db8::50/64"]);
    }

    #[test]
    fn parses_routes_and_skips_kernel_routes_in_snapshot() {
        let v4 = parse_routes(SAMPLE_ROUTES_V4, "inet").unwrap();
        assert_eq!(v4.len(), 3);
        assert_eq!(v4[0]["removable"], true);
        assert_eq!(v4[1]["removable"], false); // kernel route
        assert_eq!(v4[2]["removable"], true);

        let snap = snapshot_routes(SAMPLE_ROUTES_V4, Some(SAMPLE_ROUTES_V6), "eth0");
        assert_eq!(snap.len(), 3);
        assert_eq!(snap[0].dst, "default");
        assert_eq!(snap[0].family, "inet");
        assert_eq!(snap[1].dst, "10.50.0.0/16");
        assert_eq!(snap[2].family, "inet6");
        assert_eq!(snap[2].dst, "default");
    }

    #[test]
    fn builds_strict_iproute2_command_args() {
        assert_eq!(
            change_args(&NetworkChange::SetLinkState {
                interface: "eth0".into(),
                up: false,
            }),
            vec!["link", "set", "dev", "eth0", "down"]
        );
        assert_eq!(
            change_args(&NetworkChange::SetMtu {
                interface: "eth0".into(),
                mtu: 1420,
            }),
            vec!["link", "set", "dev", "eth0", "mtu", "1420"]
        );
        assert_eq!(
            change_args(&NetworkChange::AddAddress {
                interface: "eth0".into(),
                cidr: "10.0.0.5/24".into(),
            }),
            vec!["addr", "add", "10.0.0.5/24", "dev", "eth0"]
        );
        assert_eq!(
            change_args(&NetworkChange::AddRoute {
                destination: "2001:db8:2::/64".into(),
                gateway: Some("2001:db8::1".into()),
                interface: "eth0".into(),
                metric: Some(200),
            }),
            vec![
                "-6",
                "route",
                "replace",
                "2001:db8:2::/64",
                "via",
                "2001:db8::1",
                "dev",
                "eth0",
                "metric",
                "200"
            ]
        );
    }

    #[test]
    fn restore_planner_reconciles_state_addresses_and_routes() {
        let saved_route = SavedRoute {
            family: "inet".into(),
            dst: "default".into(),
            gateway: Some("192.168.1.1".into()),
            dev: "eth0".into(),
            metric: Some(100),
        };
        let rogue_route = SavedRoute {
            family: "inet".into(),
            dst: "10.99.0.0/16".into(),
            gateway: Some("192.168.1.2".into()),
            dev: "eth0".into(),
            metric: None,
        };
        let cmds = plan_restore_commands(
            "eth0",
            true,
            1500,
            &["192.168.1.50/24".into()],
            std::slice::from_ref(&saved_route),
            &["192.168.1.99/24".into()],
            std::slice::from_ref(&rogue_route),
        );
        assert_eq!(
            cmds,
            vec![
                vec!["link", "set", "dev", "eth0", "mtu", "1500"],
                vec!["addr", "replace", "192.168.1.50/24", "dev", "eth0"],
                vec!["addr", "del", "192.168.1.99/24", "dev", "eth0"],
                vec!["link", "set", "dev", "eth0", "up"],
                vec![
                    "route",
                    "del",
                    "10.99.0.0/16",
                    "via",
                    "192.168.1.2",
                    "dev",
                    "eth0"
                ],
                vec![
                    "route",
                    "replace",
                    "default",
                    "via",
                    "192.168.1.1",
                    "dev",
                    "eth0",
                    "metric",
                    "100"
                ],
            ]
        );
    }

    #[test]
    fn parses_resolv_conf_cleanly() {
        let parsed = parse_dns(
            "# Generated\nsearch lan.local example.com\nnameserver 1.1.1.1\nnameserver 9.9.9.9 # quad9\n",
        );
        assert_eq!(parsed["nameservers"], json!(["1.1.1.1", "9.9.9.9"]));
        assert_eq!(parsed["search"], json!(["lan.local", "example.com"]));
    }
}
