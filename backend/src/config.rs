use serde::{Deserialize, Serialize};
use std::{
    collections::HashSet,
    net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr},
    path::PathBuf,
};

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum LogFormat {
    #[default]
    Text,
    Json,
}

impl LogFormat {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Text => "text",
            Self::Json => "json",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum IpNet {
    V4(Ipv4Addr, u8),
    V6(Ipv6Addr, u8),
}

impl IpNet {
    pub fn parse(raw: &str) -> anyhow::Result<Self> {
        let trimmed = raw.trim();
        anyhow::ensure!(
            !trimmed.is_empty(),
            "trusted_proxies entry must not be empty"
        );
        if let Some((ip_part, prefix_part)) = trimmed.split_once('/') {
            let ip: IpAddr = ip_part
                .parse()
                .map_err(|_| anyhow::anyhow!("Invalid IP in trusted_proxies: {trimmed}"))?;
            let prefix: u8 = prefix_part.parse().map_err(|_| {
                anyhow::anyhow!("Invalid CIDR prefix in trusted_proxies: {trimmed}")
            })?;
            match ip {
                IpAddr::V4(addr) => {
                    anyhow::ensure!(
                        (1..=32).contains(&prefix),
                        "IPv4 trusted_proxies prefix must be 1..=32 (wildcards forbidden): {trimmed}"
                    );
                    let mask = u32::MAX.checked_shl(32 - u32::from(prefix)).unwrap_or(0);
                    Ok(Self::V4(Ipv4Addr::from(u32::from(addr) & mask), prefix))
                }
                IpAddr::V6(addr) => {
                    if let Some(v4) = addr.to_ipv4_mapped() {
                        anyhow::ensure!(
                            (97..=128).contains(&prefix),
                            "IPv4-mapped IPv6 trusted_proxies prefix must be 97..=128 (wildcards forbidden): {trimmed}"
                        );
                        let v4_prefix = prefix - 96;
                        let mask = u32::MAX.checked_shl(32 - u32::from(v4_prefix)).unwrap_or(0);
                        return Ok(Self::V4(Ipv4Addr::from(u32::from(v4) & mask), v4_prefix));
                    }
                    anyhow::ensure!(
                        (1..=128).contains(&prefix),
                        "IPv6 trusted_proxies prefix must be 1..=128 (wildcards forbidden): {trimmed}"
                    );
                    let mask = u128::MAX.checked_shl(128 - u32::from(prefix)).unwrap_or(0);
                    Ok(Self::V6(Ipv6Addr::from(u128::from(addr) & mask), prefix))
                }
            }
        } else {
            let ip: IpAddr = trimmed
                .parse()
                .map_err(|_| anyhow::anyhow!("Invalid IP in trusted_proxies: {trimmed}"))?;
            Ok(match ip.to_canonical() {
                IpAddr::V4(addr) => Self::V4(addr, 32),
                IpAddr::V6(addr) => Self::V6(addr, 128),
            })
        }
    }

    pub fn contains(&self, ip: IpAddr) -> bool {
        match (*self, ip.to_canonical()) {
            (Self::V4(net, prefix), IpAddr::V4(addr)) => {
                let mask = u32::MAX.checked_shl(32 - u32::from(prefix)).unwrap_or(0);
                (u32::from(addr) & mask) == u32::from(net)
            }
            (Self::V6(net, prefix), IpAddr::V6(addr)) => {
                let mask = u128::MAX.checked_shl(128 - u32::from(prefix)).unwrap_or(0);
                (u128::from(addr) & mask) == u128::from(net)
            }
            _ => false,
        }
    }
}

#[derive(Clone, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct Config {
    pub bind: SocketAddr,
    pub public_origin: String,
    pub secure_cookies: bool,
    pub data_dir: PathBuf,
    pub web_dir: PathBuf,
    pub file_root: PathBuf,
    pub helper_socket: PathBuf,
    pub sample_seconds: u64,
    pub retention_days: u64,
    pub audit_sink_path: Option<PathBuf>,
    pub audit_syslog: bool,
    pub trusted_proxies: Vec<String>,
    pub log_format: LogFormat,
}

impl Default for Config {
    fn default() -> Self {
        Self {
            bind: "127.0.0.1:8080".parse().unwrap(),
            public_origin: "http://127.0.0.1:8080".into(),
            secure_cookies: false,
            data_dir: "var".into(),
            web_dir: "frontend/dist".into(),
            file_root: "var/files".into(),
            helper_socket: "/run/linuxpilot/helper.sock".into(),
            sample_seconds: 3,
            retention_days: 7,
            audit_sink_path: None,
            audit_syslog: false,
            trusted_proxies: Vec::new(),
            log_format: LogFormat::Text,
        }
    }
}

impl Config {
    pub fn load_file(path: &std::path::Path) -> anyhow::Result<Self> {
        let cfg: Self = toml::from_str(&std::fs::read_to_string(path)?)?;
        cfg.validate()?;
        Ok(cfg)
    }

    pub fn load() -> anyhow::Result<Self> {
        let mut args = std::env::args().skip(1);
        let cfg: Self = match args.next().as_deref() {
            None => Self::default(),
            Some("--config") => {
                let path = args
                    .next()
                    .ok_or_else(|| anyhow::anyhow!("--config needs a file"))?;
                anyhow::ensure!(
                    !path.starts_with("--"),
                    "--config needs a file, got flag '{path}'"
                );
                anyhow::ensure!(args.next().is_none(), "Unexpected extra arguments");
                return Self::load_file(std::path::Path::new(&path));
            }
            _ => anyhow::bail!(
                "Usage: linuxpilot [--config FILE] | --version | --help | --check-config [--config FILE] | --print-openapi | backup [--config FILE] --output PATH | restore [--config FILE] --input PATH (--verify-only | --apply)"
            ),
        };
        cfg.validate()?;
        Ok(cfg)
    }

    pub fn parsed_trusted_proxies(&self) -> Vec<IpNet> {
        self.trusted_proxies
            .iter()
            .filter_map(|raw| IpNet::parse(raw).ok())
            .collect()
    }

    /// Resolve the client IP used for rate-limit buckets.
    ///
    /// Proxy forwarding headers (`X-Forwarded-For`) are completely ignored
    /// unless `trusted_proxies` is explicitly configured and the direct TCP
    /// peer belongs to one of those trusted proxy addresses/CIDRs. When
    /// trusted, walks `X-Forwarded-For` from right to left and returns the
    /// rightmost untrusted valid IP address so spoofed left-side entries
    /// cannot bypass rate limits.
    pub fn resolve_client_ip(&self, peer: Option<IpAddr>, x_forwarded_for: Option<&str>) -> String {
        let Some(peer_ip) = peer.map(|ip| ip.to_canonical()) else {
            return "local".into();
        };
        if self.trusted_proxies.is_empty() {
            return peer_ip.to_string();
        }
        let trusted = self.parsed_trusted_proxies();
        let is_trusted = |ip: IpAddr| trusted.iter().any(|net| net.contains(ip));
        if !is_trusted(peer_ip) {
            return peer_ip.to_string();
        }
        let Some(xff) = x_forwarded_for else {
            return peer_ip.to_string();
        };
        let mut last_valid = peer_ip;
        for part in xff.rsplit(',') {
            let trimmed = part.trim();
            if trimmed.is_empty() {
                continue;
            }
            let Ok(raw_ip) = trimmed.parse::<IpAddr>() else {
                // Malformed X-Forwarded-For chain: refuse to trust earlier hops.
                return peer_ip.to_string();
            };
            let ip = raw_ip.to_canonical();
            last_valid = ip;
            if !is_trusted(ip) {
                return ip.to_string();
            }
        }
        last_valid.to_string()
    }

    pub fn validate(&self) -> anyhow::Result<()> {
        anyhow::ensure!(
            (2..=60).contains(&self.sample_seconds),
            "sample_seconds must be 2..60"
        );
        anyhow::ensure!(
            (1..=30).contains(&self.retention_days),
            "retention_days must be 1..30"
        );
        anyhow::ensure!(
            !self.public_origin.ends_with('/'),
            "public_origin must not have a trailing slash"
        );
        let uri: axum::http::Uri = self.public_origin.parse()?;
        anyhow::ensure!(
            uri.authority().is_some()
                && matches!(uri.scheme_str(), Some("http" | "https"))
                && uri.path() == "/"
                && uri.query().is_none(),
            "public_origin must be an HTTP(S) origin"
        );
        anyhow::ensure!(
            self.bind.ip().is_loopback() || self.secure_cookies,
            "non-loopback binding requires secure_cookies and HTTPS"
        );
        anyhow::ensure!(
            !self.secure_cookies || uri.scheme_str() == Some("https"),
            "secure cookies require HTTPS public_origin"
        );
        anyhow::ensure!(
            self.trusted_proxies.len() <= 32,
            "trusted_proxies may hold at most 32 entries"
        );
        let mut seen_proxies = HashSet::new();
        for entry in &self.trusted_proxies {
            let parsed = IpNet::parse(entry)?;
            anyhow::ensure!(
                seen_proxies.insert(parsed),
                "Duplicate entry in trusted_proxies: {entry}"
            );
        }
        if let Some(sink) = &self.audit_sink_path {
            anyhow::ensure!(
                sink.is_absolute()
                    && sink.file_name().is_some()
                    && !sink
                        .components()
                        .any(|c| matches!(c, std::path::Component::ParentDir)),
                "audit_sink_path must be a clean absolute file path"
            );
            if let Ok(meta) = std::fs::symlink_metadata(sink) {
                anyhow::ensure!(
                    !meta.file_type().is_symlink() && meta.is_file(),
                    "audit_sink_path must be a regular file, not a symlink or directory"
                );
            }
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn validates_trusted_proxies_and_rejects_wildcards() {
        let mut cfg = Config {
            trusted_proxies: vec!["127.0.0.1".into(), "::1".into(), "10.0.0.0/24".into()],
            ..Config::default()
        };
        cfg.validate().unwrap();

        for bad in ["0.0.0.0/0", "::/0", "not-an-ip", "10.0.0.1/33", ""] {
            cfg.trusted_proxies = vec![bad.into()];
            assert!(cfg.validate().is_err(), "expected failure for {bad}");
        }

        cfg.trusted_proxies = vec!["10.0.0.1/24".into(), "10.0.0.2/24".into()];
        assert!(cfg.validate().is_err(), "duplicate subnet must fail");
    }

    #[test]
    fn resolves_client_ip_only_from_trusted_proxies_right_to_left() {
        let mut cfg = Config::default();
        let loopback: IpAddr = "127.0.0.1".parse().unwrap();

        // Empty trusted_proxies strictly ignores X-Forwarded-For.
        assert_eq!(
            cfg.resolve_client_ip(Some(loopback), Some("203.0.113.5")),
            "127.0.0.1"
        );

        // Configure trusted loopback and reverse-proxy LAN CIDR.
        cfg.trusted_proxies = vec!["127.0.0.1".into(), "10.10.0.0/16".into()];

        // Untrusted peer cannot spoof X-Forwarded-For.
        let untrusted: IpAddr = "198.51.100.7".parse().unwrap();
        assert_eq!(
            cfg.resolve_client_ip(Some(untrusted), Some("203.0.113.9")),
            "198.51.100.7"
        );

        // Trusted peer walks right-to-left, picking the rightmost untrusted hop
        // so an attacker-spoofed left entry cannot rotate rate-limit buckets.
        assert_eq!(
            cfg.resolve_client_ip(Some(loopback), Some("192.0.2.99, 203.0.113.42, 10.10.1.5")),
            "203.0.113.42"
        );

        // Malformed XFF falls back safely to the direct peer IP.
        assert_eq!(
            cfg.resolve_client_ip(Some(loopback), Some("203.0.113.42, garbage")),
            "127.0.0.1"
        );

        // IPv4-mapped IPv6 peer matches IPv4 trusted_proxies on dual-stack sockets.
        let mapped_loopback: IpAddr = "::ffff:127.0.0.1".parse().unwrap();
        assert_eq!(
            cfg.resolve_client_ip(
                Some(mapped_loopback),
                Some("203.0.113.55, ::ffff:10.10.0.9")
            ),
            "203.0.113.55"
        );

        // IPv4-mapped IPv6 CIDRs canonicalize to IPv4 so contains() matches dual-stack peers,
        // while /96 wildcards (::ffff:0.0.0.0/96) are rejected.
        assert!(IpNet::parse("::ffff:0.0.0.0/96").is_err());
        let mapped_cidr = IpNet::parse("::ffff:10.20.0.0/112").unwrap();
        assert_eq!(mapped_cidr, IpNet::V4(Ipv4Addr::new(10, 20, 0, 0), 16));
        assert!(mapped_cidr.contains("::ffff:10.20.5.4".parse().unwrap()));
        assert!(mapped_cidr.contains("10.20.5.4".parse().unwrap()));
    }
}
