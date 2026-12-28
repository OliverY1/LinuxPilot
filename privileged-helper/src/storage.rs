//! Storage inspection, SMART disk health, and safe mount/unmount/TRIM actions.
//!
//! SMART queries and mount/umount/fstrim operations require kernel capabilities
//! (`CAP_SYS_RAWIO` / `CAP_SYS_ADMIN`) that the persistent helper daemon does
//! not hold in its capability bounding set. Instead of widening the helper's
//! sandbox, we run each fixed OS binary as a short-lived transient unit via
//! `systemd-run --wait --pipe --quiet --property=PrivateNetwork=yes`.
use crate::authorization::Policy;
use linuxpilot_shared::{
    StorageMountAction, is_protected_mount_target, unescape_fstab_field, valid_mount_target,
};
use serde_json::{Value, json};
use std::{
    collections::{HashMap, HashSet},
    path::Path,
    process::Stdio,
    time::Duration,
};
use tokio::{io::AsyncReadExt, process::Command};

const SYSTEMD_RUN: &str = "/usr/bin/systemd-run";
const LSBLK: &str = "/usr/bin/lsblk";
const SMARTCTL: &str = "/usr/sbin/smartctl";
const MOUNT: &str = "/usr/bin/mount";
const UMOUNT: &str = "/usr/bin/umount";
const FSTRIM: &str = "/usr/sbin/fstrim";
const MAX_OUTPUT: usize = 2 * 1024 * 1024;
const MAX_SMART_DISKS: usize = 16;
const SMART_TOTAL_BUDGET: Duration = Duration::from_secs(15);

/// Parse `/etc/fstab` into structured entries (skipping comments and blank lines).
pub fn parse_fstab(content: &str) -> Vec<Value> {
    let mut rows = Vec::new();
    for line in content.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        let parts: Vec<&str> = trimmed.split_whitespace().collect();
        if parts.len() < 4 {
            continue;
        }
        let source = unescape_fstab_field(parts[0]);
        let target = unescape_fstab_field(parts[1]);
        let fstype = parts[2];
        let options = parts[3];
        let dump = parts
            .get(4)
            .and_then(|v| v.parse::<u32>().ok())
            .unwrap_or(0);
        let pass = parts
            .get(5)
            .and_then(|v| v.parse::<u32>().ok())
            .unwrap_or(0);
        let protected = fstype == "swap" || is_protected_mount_target(&target);
        rows.push(json!({
            "source": source,
            "target": target,
            "fstype": fstype,
            "options": options,
            "dump": dump,
            "pass": pass,
            "protected": protected,
        }));
    }
    rows
}

/// Parse `/proc/mounts` into structured entries, excluding synthetic kernel filesystems.
pub fn parse_proc_mounts(content: &str) -> Vec<Value> {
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
    let mut seen: HashMap<String, usize> = HashMap::new();
    for line in content.lines() {
        let parts: Vec<&str> = line.split_whitespace().collect();
        if parts.len() < 4 {
            continue;
        }
        let source = unescape_fstab_field(parts[0]);
        let target = unescape_fstab_field(parts[1]);
        let fstype = parts[2];
        let options = parts[3];
        if VIRTUAL_FS.contains(&fstype) || target.starts_with("/snap/") {
            continue;
        }
        let read_only = options.split(',').any(|opt| opt == "ro");
        let row = json!({
            "source": source,
            "target": target,
            "fstype": fstype,
            "options": options,
            "read_only": read_only,
            "protected": is_protected_mount_target(&target),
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

/// Parse `/proc/swaps` into structured rows.
pub fn parse_proc_swaps(content: &str) -> Vec<Value> {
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
            let priority = p[4].parse::<i32>().unwrap_or(0);
            Some(json!({
                "filename": p[0],
                "kind": p[1],
                "size_bytes": size_kib.saturating_mul(1024),
                "used_bytes": used_kib.saturating_mul(1024),
                "priority": priority,
            }))
        })
        .collect()
}

/// Parse `smartctl -H -A -i -j /dev/<disk>` output for both ATA/SATA and NVMe drives.
pub fn parse_smartctl_json(device: &str, raw: &str) -> Option<Value> {
    let parsed: Value = serde_json::from_str(raw).ok()?;
    let model = parsed
        .get("model_name")
        .or_else(|| parsed.get("scsi_model_name"))
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(String::from);
    let serial = parsed
        .get("serial_number")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(String::from);
    let passed = parsed
        .get("smart_status")
        .and_then(|s| s.get("passed"))
        .and_then(Value::as_bool);
    let mut temperature_c = parsed
        .get("temperature")
        .and_then(|t| t.get("current"))
        .and_then(Value::as_i64);
    let mut power_on_hours = parsed
        .get("power_on_time")
        .and_then(|p| p.get("hours"))
        .and_then(Value::as_u64);
    let mut wear_percent: Option<u64> = None;
    let mut reallocated_sectors: Option<u64> = None;

    if let Some(nvme) = parsed.get("nvme_smart_health_information_log") {
        if temperature_c.is_none() {
            temperature_c = nvme.get("temperature").and_then(Value::as_i64);
        }
        if power_on_hours.is_none() {
            power_on_hours = nvme.get("power_on_hours").and_then(Value::as_u64);
        }
        wear_percent = nvme.get("percentage_used").and_then(Value::as_u64);
    }

    if let Some(table) = parsed
        .get("ata_smart_attributes")
        .and_then(|a| a.get("table"))
        .and_then(Value::as_array)
    {
        for attr in table {
            let id = attr.get("id").and_then(Value::as_u64).unwrap_or(0);
            let raw_val = attr
                .get("raw")
                .and_then(|r| r.get("value"))
                .and_then(Value::as_u64);
            match id {
                5 => reallocated_sectors = raw_val,
                9 if power_on_hours.is_none() => power_on_hours = raw_val,
                194 if temperature_c.is_none() => {
                    temperature_c = raw_val.map(|v| (v & 0xff) as i64);
                }
                177 | 231 | 233 if wear_percent.is_none() => {
                    // SSD wear leveling / media wearout indicator normalized value.
                    if let Some(val) = attr.get("value").and_then(Value::as_u64)
                        && val <= 100
                    {
                        wear_percent = Some(100u64.saturating_sub(val));
                    }
                }
                _ => {}
            }
        }
    }

    // Require at least one meaningful SMART/device field so non-SMART virtual disks are skipped cleanly.
    if passed.is_none() && model.is_none() && temperature_c.is_none() && power_on_hours.is_none() {
        return None;
    }

    Some(json!({
        "device": device,
        "model": model,
        "serial": serial,
        "passed": passed,
        "temperature_c": temperature_c,
        "power_on_hours": power_on_hours,
        "wear_percent": wear_percent,
        "reallocated_sectors": reallocated_sectors,
    }))
}

/// Extract clean `/dev/<kname>` physical disk paths from `lsblk --json` output.
pub fn physical_disk_paths(lsblk: &Value) -> Vec<String> {
    let mut out = Vec::new();
    let Some(devs) = lsblk.get("blockdevices").and_then(Value::as_array) else {
        return out;
    };
    for dev in devs {
        if dev.get("type").and_then(Value::as_str) != Some("disk") {
            continue;
        }
        let name = dev
            .get("kname")
            .or_else(|| dev.get("name"))
            .and_then(Value::as_str)
            .unwrap_or("");
        if name.is_empty()
            || name.len() > 32
            || name.starts_with("loop")
            || name.starts_with("ram")
            || name.starts_with("zram")
            || !name
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b"_-".contains(&b))
        {
            continue;
        }
        out.push(format!("/dev/{name}"));
        if out.len() >= MAX_SMART_DISKS {
            break;
        }
    }
    out
}

async fn read_bounded_and_drain<R: tokio::io::AsyncRead + Unpin>(
    mut reader: R,
    limit: usize,
) -> std::io::Result<Vec<u8>> {
    let mut out = Vec::new();
    let mut buf = [0u8; 8192];
    loop {
        let n = reader.read(&mut buf).await?;
        if n == 0 {
            break;
        }
        if out.len() < limit {
            let take = n.min(limit - out.len());
            out.extend_from_slice(&buf[..take]);
        }
    }
    Ok(out)
}

async fn run_direct(
    program: &str,
    args: &[&str],
    timeout: Duration,
) -> anyhow::Result<(i32, String)> {
    let mut child = Command::new(program)
        .args(args)
        .env_clear()
        .env("PATH", "/usr/sbin:/usr/bin:/sbin:/bin")
        .env("LC_ALL", "C")
        .env("LANG", "C")
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .kill_on_drop(true)
        .spawn()?;
    let out = child.stdout.take().unwrap();
    let err = child.stderr.take().unwrap();
    let res = tokio::time::timeout(timeout, async {
        let (r1, r2) = tokio::join!(
            read_bounded_and_drain(out, MAX_OUTPUT),
            read_bounded_and_drain(err, 64 * 1024),
        );
        let stdout = r1?;
        let stderr = r2?;
        let status = child.wait().await?;
        let code = status.code().unwrap_or(-1);
        let combined = if code == 0 {
            if stdout.is_empty() { stderr } else { stdout }
        } else if stderr.is_empty() {
            stdout
        } else {
            stderr
        };
        Ok::<_, anyhow::Error>((code, String::from_utf8_lossy(&combined).to_string()))
    })
    .await;
    res.map_err(|_| anyhow::anyhow!("Command timed out"))?
}

async fn run_transient(
    program: &str,
    args: &[&str],
    timeout: Duration,
    private_network: bool,
) -> anyhow::Result<(i32, String)> {
    if !Path::new(SYSTEMD_RUN).is_file() {
        return run_direct(program, args, timeout).await;
    }
    let mut full: Vec<&str> = vec![
        "--wait",
        "--pipe",
        "--quiet",
        "--collect",
        "--setenv=LC_ALL=C",
        "--setenv=LANG=C",
        "--setenv=PATH=/usr/sbin:/usr/bin:/sbin:/bin",
    ];
    if private_network {
        full.push("--property=PrivateNetwork=yes");
    }
    full.push("--");
    full.push(program);
    full.extend_from_slice(args);
    run_direct(SYSTEMD_RUN, &full, timeout).await
}

pub async fn status(policy: &Policy) -> anyhow::Result<Value> {
    let lsblk_json = if Path::new(LSBLK).is_file() {
        match run_direct(
            LSBLK,
            &[
                "--json",
                "--bytes",
                "--output",
                "NAME,KNAME,TYPE,SIZE,FSTYPE,UUID,LABEL,MOUNTPOINTS,MODEL,SERIAL,RO,RM,TRAN,DISC-GRAN",
            ],
            Duration::from_secs(10),
        )
        .await
        {
            Ok((0, raw)) => serde_json::from_str::<Value>(&raw).unwrap_or_else(|_| json!({})),
            _ => json!({}),
        }
    } else {
        json!({})
    };

    let fstab_raw = tokio::fs::read_to_string("/etc/fstab")
        .await
        .unwrap_or_default();
    let mounts_raw = tokio::fs::read_to_string("/proc/mounts")
        .await
        .unwrap_or_default();
    let swaps_raw = tokio::fs::read_to_string("/proc/swaps")
        .await
        .unwrap_or_default();
    let raid_raw = tokio::fs::read_to_string("/proc/mdstat")
        .await
        .unwrap_or_default();

    let smart_available = Path::new(SMARTCTL).is_file();
    let mut smart = Vec::new();
    if smart_available {
        let disks = physical_disk_paths(&lsblk_json);
        let sem = std::sync::Arc::new(tokio::sync::Semaphore::new(4));
        let mut set = tokio::task::JoinSet::new();
        for (idx, dev) in disks.into_iter().enumerate() {
            let sem = sem.clone();
            set.spawn(async move {
                let Ok(_permit) = sem.acquire_owned().await else {
                    return (idx, None);
                };
                let entry = run_transient(
                    SMARTCTL,
                    &["-H", "-A", "-i", "-j", "--", &dev],
                    Duration::from_secs(8),
                    true,
                )
                .await
                .ok()
                .and_then(|(_code, raw)| parse_smartctl_json(&dev, &raw));
                (idx, entry)
            });
        }
        let deadline = tokio::time::Instant::now() + SMART_TOTAL_BUDGET;
        let mut indexed: Vec<(usize, Value)> = Vec::new();
        while let Ok(Some(res)) = tokio::time::timeout_at(deadline, set.join_next()).await {
            if let Ok((idx, Some(entry))) = res {
                indexed.push((idx, entry));
            }
        }
        set.abort_all();
        indexed.sort_by_key(|(idx, _)| *idx);
        smart = indexed.into_iter().map(|(_, entry)| entry).collect();
    }

    Ok(json!({
        "devices": lsblk_json,
        "fstab": parse_fstab(&fstab_raw),
        "mounts": parse_proc_mounts(&mounts_raw),
        "swaps": parse_proc_swaps(&swaps_raw),
        "swap": swaps_raw,
        "raid": raid_raw,
        "smart_available": smart_available,
        "smart": smart,
        "management": policy.storage_management,
        "helper_available": true,
    }))
}

pub async fn mount_action(
    target: &str,
    action: StorageMountAction,
    policy: &Policy,
) -> anyhow::Result<()> {
    anyhow::ensure!(
        policy.storage_management,
        "Storage management is turned off in the helper policy"
    );
    anyhow::ensure!(
        valid_mount_target(target),
        "Mount target must be a clean absolute path"
    );

    let fstab_raw = tokio::fs::read_to_string("/etc/fstab")
        .await
        .unwrap_or_default();
    let mounts_raw = tokio::fs::read_to_string("/proc/mounts")
        .await
        .unwrap_or_default();
    let fstab_targets: HashSet<String> = parse_fstab(&fstab_raw)
        .into_iter()
        .filter_map(|v| v["target"].as_str().map(String::from))
        .collect();
    let active_mounts: HashSet<String> = parse_proc_mounts(&mounts_raw)
        .into_iter()
        .filter_map(|v| v["target"].as_str().map(String::from))
        .collect();

    let (program, args): (&str, Vec<&str>) = match action {
        StorageMountAction::Mount => {
            anyhow::ensure!(
                fstab_targets.contains(target),
                "Mount target {target} is not configured in /etc/fstab"
            );
            anyhow::ensure!(
                !active_mounts.contains(target),
                "{target} is already mounted"
            );
            (MOUNT, vec!["--", target])
        }
        StorageMountAction::Unmount => {
            anyhow::ensure!(
                !is_protected_mount_target(target),
                "Core operating system mounts cannot be unmounted"
            );
            anyhow::ensure!(
                active_mounts.contains(target),
                "{target} is not currently mounted"
            );
            (UMOUNT, vec!["--", target])
        }
        StorageMountAction::RemountRo => {
            anyhow::ensure!(
                !is_protected_mount_target(target),
                "Core operating system mounts cannot be remounted read-only"
            );
            anyhow::ensure!(
                active_mounts.contains(target),
                "{target} is not currently mounted"
            );
            (MOUNT, vec!["-o", "remount,ro", "--", target])
        }
        StorageMountAction::Fstrim => {
            anyhow::ensure!(
                active_mounts.contains(target),
                "{target} is not currently mounted"
            );
            anyhow::ensure!(
                Path::new(FSTRIM).is_file(),
                "fstrim (util-linux) is not installed on this server"
            );
            (FSTRIM, vec!["--", target])
        }
    };

    let private_network = matches!(action, StorageMountAction::Fstrim);
    let (code, output) =
        run_transient(program, &args, Duration::from_secs(30), private_network).await?;
    if code != 0 {
        let first_err = output
            .lines()
            .find(|l| !l.trim().is_empty())
            .unwrap_or("Storage command failed");
        anyhow::bail!("{}", first_err.trim());
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_fstab_proc_mounts_and_swaps() {
        let fstab = "\
# /etc/fstab
UUID=1111-2222 / ext4 errors=remount-ro 0 1
UUID=3333-4444 /mnt/data\\040vol ext4 defaults,noatime 0 2
/swapfile none swap sw 0 0
";
        let rows = parse_fstab(fstab);
        assert_eq!(rows.len(), 3);
        assert_eq!(rows[0]["target"], "/");
        assert_eq!(rows[0]["protected"], true);
        assert_eq!(rows[1]["target"], "/mnt/data vol");
        assert_eq!(rows[1]["protected"], false);
        assert_eq!(rows[2]["fstype"], "swap");
        assert_eq!(rows[2]["protected"], true);

        let mounts = "\
proc /proc proc rw,nosuid 0 0
/dev/nvme0n1p2 / ext4 rw,relatime 0 0
/dev/sda1 /mnt/backup ext4 ro,noatime 0 0
";
        let m = parse_proc_mounts(mounts);
        assert_eq!(m.len(), 2);
        assert_eq!(m[0]["target"], "/");
        assert_eq!(m[0]["read_only"], false);
        assert_eq!(m[0]["protected"], true);
        assert_eq!(m[1]["target"], "/mnt/backup");
        assert_eq!(m[1]["read_only"], true);
        assert_eq!(m[1]["protected"], false);

        let swaps = "Filename\tType\tSize\tUsed\tPriority\n/swapfile file 2097148 1024 -2\n";
        let s = parse_proc_swaps(swaps);
        assert_eq!(s.len(), 1);
        assert_eq!(s[0]["size_bytes"], 2097148u64 * 1024);
        assert_eq!(s[0]["priority"], -2);
    }

    #[test]
    fn parses_nvme_and_sata_smartctl_json() {
        let nvme = r#"{
            "model_name": "Samsung SSD 980 PRO 1TB",
            "serial_number": "S5GX12345",
            "smart_status": { "passed": true },
            "temperature": { "current": 38 },
            "power_on_time": { "hours": 1420 },
            "nvme_smart_health_information_log": { "percentage_used": 4 }
        }"#;
        let parsed_nvme = parse_smartctl_json("/dev/nvme0n1", nvme).unwrap();
        assert_eq!(parsed_nvme["passed"], true);
        assert_eq!(parsed_nvme["temperature_c"], 38);
        assert_eq!(parsed_nvme["power_on_hours"], 1420);
        assert_eq!(parsed_nvme["wear_percent"], 4);

        let sata = r#"{
            "model_name": "WDC WD40EFAX",
            "serial_number": "WD-1234",
            "smart_status": { "passed": false },
            "ata_smart_attributes": {
                "table": [
                    { "id": 5, "raw": { "value": 12 } },
                    { "id": 9, "raw": { "value": 9876 } },
                    { "id": 194, "raw": { "value": 34 } }
                ]
            }
        }"#;
        let parsed_sata = parse_smartctl_json("/dev/sda", sata).unwrap();
        assert_eq!(parsed_sata["passed"], false);
        assert_eq!(parsed_sata["reallocated_sectors"], 12);
        assert_eq!(parsed_sata["power_on_hours"], 9876);
        assert_eq!(parsed_sata["temperature_c"], 34);

        assert!(parse_smartctl_json("/dev/vda", "{}").is_none());
    }

    #[test]
    fn filters_physical_disks_only() {
        let lsblk = json!({
            "blockdevices": [
                { "name": "loop0", "kname": "loop0", "type": "loop" },
                { "name": "nvme0n1", "kname": "nvme0n1", "type": "disk" },
                { "name": "sda", "kname": "sda", "type": "disk" },
                { "name": "zram0", "kname": "zram0", "type": "disk" }
            ]
        });
        assert_eq!(physical_disk_paths(&lsblk), ["/dev/nvme0n1", "/dev/sda"]);
    }

    #[test]
    fn unescapes_fstab_octal_sequences_in_single_pass() {
        assert_eq!(unescape_fstab_field("/mnt/data\\040vol"), "/mnt/data vol");
        assert_eq!(unescape_fstab_field("/mnt/a\\134040b"), "/mnt/a\\040b");
        assert_eq!(unescape_fstab_field("/mnt/tab\\011sep"), "/mnt/tab\tsep");
        assert_eq!(
            unescape_fstab_field("/mnt/bs\\134\\134end"),
            "/mnt/bs\\\\end"
        );
    }

    #[test]
    fn parse_proc_mounts_keeps_topmost_stacked_mount() {
        let mounts = "\
/dev/sdb1 /mnt/data ext4 rw,relatime 0 0
/dev/sdc1 /mnt/data xfs ro,noatime 0 0
";
        let rows = parse_proc_mounts(mounts);
        assert_eq!(rows.len(), 1);
        assert_eq!(rows[0]["source"], "/dev/sdc1");
        assert_eq!(rows[0]["fstype"], "xfs");
        assert_eq!(rows[0]["read_only"], true);
    }
}
