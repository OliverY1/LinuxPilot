use crate::{app::AppState, database::now};
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use sysinfo::{Components, Disks, Networks, System};
pub const MAX_STORED_METRICS: usize = 2000;

#[derive(Clone, Default, Serialize, Deserialize)]
pub struct Metrics {
    pub timestamp: i64,
    pub hostname: String,
    pub os: String,
    pub kernel: String,
    pub architecture: String,
    pub cpu_model: String,
    pub cpu_percent: f32,
    pub cores: Vec<f32>,
    pub memory_used: u64,
    pub memory_total: u64,
    pub swap_used: u64,
    pub swap_total: u64,
    pub uptime: u64,
    pub load: [f64; 3],
    pub process_count: usize,
    pub disks: Vec<Disk>,
    pub networks: Vec<Network>,
    pub temperatures: Vec<Temperature>,
}
impl Metrics {
    /// Compact snapshot for SQLite `metrics` history storage.
    ///
    /// Drops static host metadata and uncharted per-device arrays, and sums
    /// network throughput into a single `"total"` entry so `/metrics/history`
    /// keeps full schema compatibility at ~10x smaller storage per row.
    pub fn compact_for_history(&self) -> Self {
        let non_loopback: Vec<&Network> = self.networks.iter().filter(|n| n.name != "lo").collect();
        let rx: f64 = non_loopback.iter().map(|n| n.received_per_second).sum();
        let tx: f64 = non_loopback.iter().map(|n| n.transmitted_per_second).sum();
        let rx_total: u64 = non_loopback.iter().map(|n| n.received_total).sum();
        let tx_total: u64 = non_loopback.iter().map(|n| n.transmitted_total).sum();
        let networks = if non_loopback.is_empty() {
            Vec::new()
        } else {
            vec![Network {
                name: "total".into(),
                received_per_second: rx,
                transmitted_per_second: tx,
                mac: String::new(),
                received_total: rx_total,
                transmitted_total: tx_total,
            }]
        };
        Self {
            timestamp: self.timestamp,
            hostname: String::new(),
            os: String::new(),
            kernel: String::new(),
            architecture: String::new(),
            cpu_model: String::new(),
            cpu_percent: self.cpu_percent,
            cores: Vec::new(),
            memory_used: self.memory_used,
            memory_total: self.memory_total,
            swap_used: self.swap_used,
            swap_total: self.swap_total,
            uptime: self.uptime,
            load: self.load,
            process_count: self.process_count,
            disks: Vec::new(),
            networks,
            temperatures: Vec::new(),
        }
    }
}
#[derive(Clone, Serialize, Deserialize)]
pub struct Disk {
    pub name: String,
    pub mount: String,
    pub filesystem: String,
    pub total: u64,
    pub available: u64,
}
#[derive(Clone, Serialize, Deserialize)]
pub struct Network {
    pub name: String,
    pub received_per_second: f64,
    pub transmitted_per_second: f64,
    pub mac: String,
    pub received_total: u64,
    pub transmitted_total: u64,
}
#[derive(Clone, Serialize, Deserialize)]
pub struct Temperature {
    pub label: String,
    pub celsius: Option<f32>,
}
#[derive(Clone, Serialize)]
pub struct Process {
    pub pid: u32,
    pub parent: Option<u32>,
    pub name: String,
    pub user: Option<String>,
    pub uid: Option<u32>,
    pub username: Option<String>,
    pub cpu: f32,
    pub memory: u64,
    pub executable: Option<String>,
    pub start_time: u64,
    pub status: String,
}
fn passwd_uid_map() -> HashMap<u32, String> {
    let mut map = HashMap::new();
    if let Ok(text) = std::fs::read_to_string("/etc/passwd") {
        for line in text.lines() {
            let f: Vec<_> = line.split(':').collect();
            if f.len() == 7
                && let Ok(uid) = f[2].parse::<u32>()
            {
                map.entry(uid).or_insert_with(|| f[0].to_string());
            }
        }
    }
    map
}
fn filter_disks(mut disks: Vec<Disk>) -> Vec<Disk> {
    disks.retain(|d| {
        d.total > 0
            && !matches!(
                d.filesystem.as_str(),
                "overlay" | "tmpfs" | "devtmpfs" | "squashfs"
            )
            && !d.mount.starts_with("/var/lib/docker/")
            && !d.mount.starts_with("/snap/")
            && !matches!(
                d.mount.as_str(),
                "/var/lib/linuxpilot" | "/srv/linuxpilot/files"
            )
    });
    // Sort shorter mount paths first so `/` wins over bind mounts of the same block device.
    disks.sort_by(|a, b| {
        a.mount
            .len()
            .cmp(&b.mount.len())
            .then(a.mount.cmp(&b.mount))
    });
    let mut seen_devices = std::collections::HashSet::new();
    disks.retain(|d| {
        if d.name.is_empty() || matches!(d.filesystem.as_str(), "btrfs" | "zfs") {
            true
        } else {
            seen_devices.insert(d.name.clone())
        }
    });
    disks
}
struct Collector {
    system: System,
    networks: Networks,
    disks: Disks,
    components: Components,
    last: std::time::Instant,
}
impl Collector {
    fn new() -> Self {
        Self {
            system: System::new_all(),
            networks: Networks::new_with_refreshed_list(),
            disks: Disks::new_with_refreshed_list(),
            components: Components::new_with_refreshed_list(),
            last: std::time::Instant::now(),
        }
    }
    fn sample(&mut self) -> (Metrics, Vec<Process>) {
        self.system.refresh_all();
        self.networks.refresh(true);
        self.disks.refresh(true);
        self.components.refresh(true);
        let seconds = self.last.elapsed().as_secs_f64().max(0.001);
        self.last = std::time::Instant::now();
        let load = System::load_average();
        let m = Metrics {
            timestamp: now(),
            hostname: System::host_name().unwrap_or_default(),
            os: System::long_os_version().unwrap_or_default(),
            kernel: System::kernel_version().unwrap_or_default(),
            architecture: std::env::consts::ARCH.into(),
            cpu_model: self
                .system
                .cpus()
                .first()
                .map(|c| c.brand().to_owned())
                .unwrap_or_default(),
            cpu_percent: self.system.global_cpu_usage(),
            cores: self.system.cpus().iter().map(|c| c.cpu_usage()).collect(),
            memory_used: self.system.used_memory(),
            memory_total: self.system.total_memory(),
            swap_used: self.system.used_swap(),
            swap_total: self.system.total_swap(),
            uptime: System::uptime(),
            load: [load.one, load.five, load.fifteen],
            process_count: self.system.processes().len(),
            disks: filter_disks(
                self.disks
                    .iter()
                    .map(|d| Disk {
                        name: d.name().to_string_lossy().into(),
                        mount: d.mount_point().display().to_string(),
                        filesystem: d.file_system().to_string_lossy().into(),
                        total: d.total_space(),
                        available: d.available_space(),
                    })
                    .collect(),
            ),
            networks: self
                .networks
                .iter()
                .map(|(name, n)| Network {
                    name: name.clone(),
                    received_per_second: n.received() as f64 / seconds,
                    transmitted_per_second: n.transmitted() as f64 / seconds,
                    mac: n.mac_address().to_string(),
                    received_total: n.total_received(),
                    transmitted_total: n.total_transmitted(),
                })
                .collect(),
            temperatures: self
                .components
                .iter()
                .map(|c| Temperature {
                    label: c.label().into(),
                    celsius: c.temperature(),
                })
                .collect(),
        };
        let uid_names = passwd_uid_map();
        let p = self
            .system
            .processes()
            .iter()
            .map(|(pid, p)| {
                let uid = p.user_id().map(|v| **v);
                Process {
                    pid: pid.as_u32(),
                    parent: p.parent().map(|v| v.as_u32()),
                    name: p.name().to_string_lossy().into(),
                    user: p.user_id().map(|v| v.to_string()),
                    uid,
                    username: uid.and_then(|u| uid_names.get(&u).cloned()),
                    cpu: p.cpu_usage(),
                    memory: p.memory(),
                    executable: p.exe().map(|p| p.display().to_string()),
                    start_time: p.start_time(),
                    status: format!("{:?}", p.status()),
                }
            })
            .collect();
        (m, p)
    }
}
pub fn start(s: AppState) {
    tokio::spawn(async move {
        let mut collector = Collector::new();
        // CPU and network deltas need an initial sampling interval.
        tokio::time::sleep(std::time::Duration::from_secs(
            s.sample_seconds.load(std::sync::atomic::Ordering::Relaxed),
        ))
        .await;
        let mut cleanup = 0;
        loop {
            let result = tokio::task::spawn_blocking(move || {
                let result = collector.sample();
                (collector, result)
            })
            .await;
            let (next, (m, p)) = match result {
                Ok(v) => v,
                Err(e) => {
                    tracing::error!(%e,"collector stopped");
                    break;
                }
            };
            collector = next;
            *s.metrics.write().await = Some(m.clone());
            *s.processes.write().await = p;
            let _ = s.metrics_tx.send(m.clone());
            if let Ok(payload) = serde_json::to_string(&m.compact_for_history())
                && let Err(e) = sqlx::query("INSERT OR REPLACE INTO metrics VALUES(?,?)")
                    .bind(m.timestamp)
                    .bind(payload)
                    .execute(&s.db)
                    .await
            {
                tracing::error!(%e,"metrics persistence failed");
            }
            cleanup += 1;
            if cleanup >= 20 {
                cleanup = 0;
                let cutoff = now()
                    - s.retention_days.load(std::sync::atomic::Ordering::Relaxed) as i64 * 86400;
                let _ = sqlx::query("DELETE FROM metrics WHERE timestamp<?")
                    .bind(cutoff)
                    .execute(&s.db)
                    .await;
                let _ = sqlx::query(
                    "DELETE FROM metrics WHERE timestamp NOT IN (SELECT timestamp FROM metrics ORDER BY timestamp DESC LIMIT ?)",
                )
                .bind(MAX_STORED_METRICS as i64)
                .execute(&s.db)
                .await;
                let expired: Vec<String> = sqlx::query_scalar(
                    "DELETE FROM sessions WHERE expires_at<? RETURNING token_hash",
                )
                .bind(now())
                .fetch_all(&s.db)
                .await
                .unwrap_or_default();
                for hash in expired {
                    crate::auth::revoke_admin(&s, &hash).await;
                }
                let _ = crate::database::prune_audit(&s.db, now() - 90 * 86400).await;
                let _ = sqlx::query("DELETE FROM operation_jobs WHERE created_at<?")
                    .bind(now() - 90 * 86400)
                    .execute(&s.db)
                    .await;
                let _ = sqlx::query("PRAGMA incremental_vacuum(64)")
                    .execute(&s.db)
                    .await;
            }
            tokio::time::sleep(std::time::Duration::from_secs(
                s.sample_seconds.load(std::sync::atomic::Ordering::Relaxed),
            ))
            .await;
        }
    });
}
#[cfg(test)]
mod tests {
    use super::{Disk, filter_disks};

    fn disk(name: &str, mount: &str, filesystem: &str, total: u64) -> Disk {
        Disk {
            name: name.into(),
            mount: mount.into(),
            filesystem: filesystem.into(),
            total,
            available: total / 2,
        }
    }

    #[test]
    fn filters_zero_byte_overlay_snap_and_bind_mounts() {
        let kept = filter_disks(vec![
            disk("/dev/sda2", "/srv/linuxpilot/files", "ext4", 100_000),
            disk("/dev/sda2", "/tmp", "ext4", 100_000),
            disk("tmpfs", "/var/tmp", "tmpfs", 100_000),
            disk("/dev/sdc1", "/tmp/dedicated", "ext4", 200_000),
            disk("/dev/sda2", "/var/lib/linuxpilot", "ext4", 100_000),
            disk("/dev/sda2", "/custom/bind", "ext4", 100_000),
            disk("/dev/sda2", "/", "ext4", 100_000),
            disk("/dev/sda1", "/boot/efi", "vfat", 50_000),
            disk("/dev/sda3", "/empty", "ext4", 0),
            disk(
                "overlay",
                "/var/lib/docker/rootfs/overlayfs/abc",
                "overlay",
                100_000,
            ),
            disk("/dev/loop0", "/snap/core22/123", "squashfs", 100_000),
            disk("/dev/sdb1", "/data", "btrfs", 200_000),
            disk("/dev/sdb1", "/home", "btrfs", 200_000),
        ]);
        let mounts: Vec<&str> = kept.iter().map(|d| d.mount.as_str()).collect();
        assert_eq!(
            mounts,
            vec!["/", "/data", "/home", "/boot/efi", "/tmp/dedicated"]
        );
    }

    #[test]
    fn compact_history_preserves_charted_fields_and_shrinks_payload() {
        let full = super::Metrics {
            timestamp: 1_765_000_000,
            hostname: "prod-server-01".into(),
            os: "Ubuntu 24.04.2 LTS".into(),
            kernel: "6.8.0-49-generic".into(),
            architecture: "x86_64".into(),
            cpu_model: "AMD EPYC 7543P 32-Core Processor".into(),
            cpu_percent: 42.5,
            cores: vec![10.0; 16],
            memory_used: 4_000_000_000,
            memory_total: 16_000_000_000,
            swap_used: 0,
            swap_total: 2_000_000_000,
            uptime: 123_456,
            load: [1.25, 0.95, 0.7],
            process_count: 210,
            disks: vec![disk("/dev/sda2", "/", "ext4", 500_000_000_000)],
            networks: vec![
                super::Network {
                    name: "eth0".into(),
                    received_per_second: 1200.5,
                    transmitted_per_second: 300.25,
                    mac: "aa:bb:cc:dd:ee:ff".into(),
                    received_total: 1000,
                    transmitted_total: 2000,
                },
                super::Network {
                    name: "docker0".into(),
                    received_per_second: 50.0,
                    transmitted_per_second: 25.0,
                    mac: "02:42:ac:11:00:01".into(),
                    received_total: 500,
                    transmitted_total: 600,
                },
                super::Network {
                    name: "lo".into(),
                    received_per_second: 9999.0,
                    transmitted_per_second: 9999.0,
                    mac: "00:00:00:00:00:00".into(),
                    received_total: 999_999,
                    transmitted_total: 999_999,
                },
            ],
            temperatures: vec![super::Temperature {
                label: "k10temp Tctl".into(),
                celsius: Some(48.5),
            }],
        };
        let compact = full.compact_for_history();
        assert_eq!(compact.timestamp, full.timestamp);
        assert_eq!(compact.cpu_percent, 42.5);
        assert_eq!(compact.memory_used, full.memory_used);
        assert_eq!(compact.memory_total, full.memory_total);
        assert_eq!(compact.load, full.load);
        assert_eq!(compact.networks.len(), 1);
        assert_eq!(compact.networks[0].received_per_second, 1250.5);
        assert_eq!(compact.networks[0].transmitted_per_second, 325.25);
        assert!(compact.disks.is_empty());
        assert!(compact.temperatures.is_empty());
        assert!(compact.cores.is_empty());
        let json = serde_json::to_string(&compact).unwrap();
        assert!(
            json.len() < 512,
            "compact payload too large: {} bytes",
            json.len()
        );
    }
}
