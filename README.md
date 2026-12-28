<div align="center">

# LinuxPilot

**Native, self-hosted Linux server administration built with Rust and React.**

Manage Debian, Ubuntu, and Raspberry Pi OS servers from your browser—without cloud dependencies, agents, containers, or a Node.js runtime.

[![CI](https://github.com/OliverY1/LinuxPilot/actions/workflows/ci.yml/badge.svg)](https://github.com/OliverY1/LinuxPilot/actions/workflows/ci.yml)
[![Latest Release](https://img.shields.io/github/v/release/OliverY1/LinuxPilot?color=3cbfa6)](https://github.com/OliverY1/LinuxPilot/releases)
[![License: MIT](https://img.shields.io/badge/license-MIT-blue.svg)](LICENSE)
![Platforms](https://img.shields.io/badge/platforms-Debian%20%7C%20Ubuntu%20%7C%20Raspberry%20Pi%20OS-informational)
![Architectures](https://img.shields.io/badge/arch-amd64%20%7C%20arm64-informational)

**[Website](https://oliveryouness.se/linuxpilot/)** · **[Releases](https://github.com/OliverY1/LinuxPilot/releases)** · **[Installation](docs/installation.md)** · **[Security Model](docs/security-model.md)** · **[API & OpenAPI](docs/api.md)**

</div>

---

![LinuxPilot Overview with administrative access, live WebSocket telemetry, and server health summary](docs/screenshots/overview.png)

> [!NOTE]
> **LinuxPilot `1.0.1`:** LinuxPilot is a self-hosted, privilege-separated server administration suite built with Rust and React. Keep access private over an SSH tunnel, VPN, or TLS reverse proxy, and review [IMPLEMENTATION_STATUS.md](IMPLEMENTATION_STATUS.md) and [docs/security-model.md](docs/security-model.md) before installing (an independent third-party security audit has not yet been performed).

---

## Why LinuxPilot

- **Privilege-separated by design** — The web and WebSocket server (`linuxpilot`) runs as an unprivileged system user with an empty Linux capability set. Only the separate root helper (`linuxpilot-helper`) validates live administrative tokens over a `SO_PEERCRED`-checked Unix socket and executes fixed, typed allowlisted operations—never arbitrary shell strings.
- **Real Linux identity + 2FA** — Sign in with existing Linux accounts via PAM (`root` sign-in works out of the box when a root password is set, configurable via `allow_root_login`, alongside regular users), optionally protected by RFC 6238 TOTP authenticator codes and single-use recovery codes. Regular accounts start with limited read-only access; `root` and members of `sudo` elevate explicitly with a password prompt.
- **Dead-man's-switch rollback** — Connectivity-sensitive mutations (UFW firewall, OpenSSH overrides, runtime `iproute2` network changes, and persistent `netplan`/`systemd-networkd`/`ifupdown`/`NetworkManager` drop-ins) snapshot pre-change state and arm a transient systemd rollback timer (30–300 s) that restores the previous state automatically if you lose access before confirming.
- **Single-host, ultra-lightweight footprint** — Compiled Rust binaries (`opt-level = "z"`, fat LTO) serve the static React bundle directly from disk under `Type=notify` systemd units with graceful `SIGTERM` draining, bounded compact SQLite metrics history (`~1.2 MB` live DB, `~2.7 MB` `.deb`, `~17–25 MB` RAM), and WAL checkpointing. No cloud service, Docker daemon, Python runtime, or Node.js process is required in production.

---

## Capabilities

| Domain | Included Features |
| :--- | :--- |
| **Access & Security** | PAM Linux sign-in (including default `allow_root_login = true` with optional `allow_root_terminal = false` guard and explicit `sudo` elevation), RFC 6238 TOTP 2FA with SVG QR provisioning & 8 single-use recovery codes, volatile secret memory scrubbing, HttpOnly `SameSite=Strict` sessions, CSRF/Origin enforcement, opt-in `trusted_proxies` rate limiting, SHA-256 hash-chained audit verification (`/audit/verify`), chronological NDJSON export (`/audit/export`), optional append-only JSONL & `/dev/log` syslog external audit sinks. |
| **Monitoring & Logs** | Unified `sysinfo` collector over authenticated WebSockets (`/ws/metrics`), historical SQLite charts (CPU, per-core usage, RAM, swap, disk, network throughput, load, hardware sensors), process table & `pidfd`-pinned signaling, cursor-paginated `journalctl` viewer with live WebSocket streaming (`/ws/logs`), real-time job progress streaming (`/ws/jobs`), unauthenticated `/healthz` readiness probe, and optional structured JSON logging (`log_format = "json"`). |
| **Network, Firewall & SSH** | Rollback-guarded runtime `iproute2` interface state, MTU, IPv4/IPv6 CIDR addresses, and static routes (loopback/link-local/kernel-route protected, persistence backend detection); rollback-guarded persistent `netplan`, `systemd-networkd` (`00-linuxpilot-*`), `ifupdown`, and `NetworkManager` (`99-linuxpilot-*`) drop-in authoring with config/diff preview; rollback-guarded UFW rules, defaults & logging; rollback-guarded OpenSSH drop-in overrides (`/etc/ssh/sshd_config.d/00-linuxpilot.conf`) validated with `sshd -t` and Ubuntu 24.04+ `ssh.socket` detection. |
| **Packages, Storage & Docker** | APT refresh, upgrade, install, remove, purge, and `dpkg --configure -a` executed in restart-surviving transient systemd units with mandatory `apt-get -s` preview & protected-package guards; `apt-mark` package holds (`hold`/`unhold`) & validated `99linuxpilot-unattended-upgrades` configuration; third-party APT `.list`/`.sources` toggling & GPG diagnostics; hierarchical `lsblk` tree, SMART disk health (`smartctl`), `/etc/fstab` & mount/unmount/TRIM actions; helper-backed Docker inventory, bounded logs, and opt-in container control (`docker_management = false` by default). |
| **Files, Terminal, Backup & Contracts** | Keyboard-first [File Manager](docs/file-manager.md) (Columns/Icons/List views, fuzzy filter, preview pane, drag-and-drop, SHA-256 conflict-checked editor) supporting your Linux home directory (privilege-dropped worker), system root `/` for `root` sessions (with `/proc`/`/sys`/`/dev` and top-level FHS safety guards), and the confined managed root, with automatic `managed`-scope file revision history (`<= 1 MiB`, 10/path, 64 MiB cap) and single-file/bounded recursive mode, owner & POSIX ACL editors; restricted browser PTY terminal (`@xterm/xterm`, native Rust POSIX PTY, idle timeouts, zero keystroke logging); hardened non-root `linuxpilot-job-*` systemd timers; online `linuxpilot backup` (`VACUUM INTO`) & verified `linuxpilot restore` CLI; generated OpenAPI 3.1.0 (`docs/openapi.json`) & TypeScript contracts (`scripts/generate-contracts.py`). |

> **Current limits:** LVM/RAID creation, Docker Compose/exec, OS home-directory moves, and validated `sudoers` policy authoring are intentionally deferred to post-`1.0`. See [IMPLEMENTATION_STATUS.md](IMPLEMENTATION_STATUS.md) for the exact scope and verification matrix.

---

## Architecture

```mermaid
flowchart LR
  Browser["React SPA (TypeScript + Vite)"] -->|"HTTP + WebSockets (Metrics / Logs / Jobs / Terminal)"| API["linuxpilot (unprivileged Axum service)"]
  API --> DB[("SQLite + SHA-256 Audit Chain")]
  API -.->|"Optional"| Sink["External Audit Sink (JSONL / syslog)"]
  API --> Read["sysinfo · D-Bus · journalctl · iproute2"]
  API -->|"SO_PEERCRED Unix Socket"| Helper["linuxpilot-helper (root)"]
  Policy["/etc/linuxpilot/helper.toml (0600 root)"] --> Helper
  Helper --> PAM["PAM Sign-in & sudo Check"]
  Helper --> Rollback["Transient systemd Rollback Timers"]
  Helper --> OS["Typed OS Adapters & Privilege-Dropped Workers"]
```

- **Backend:** Rust (edition 2024), Axum, Tokio, SQLx/SQLite, `sysinfo`, `zbus`, `cap-std`, `sha2`, `tracing`.
- **Frontend:** React, strict TypeScript, Vite, Tailwind CSS, Radix dialogs, TanStack Query, React Router, Recharts, `@xterm/xterm`, Lucide icons.

For deeper design details, see [docs/architecture.md](docs/architecture.md) and [docs/security-model.md](docs/security-model.md).

---

## Quick Start

### Install from a release package

Prebuilt packages with `SHA256SUMS`, CycloneDX SBOM, and Sigstore attestations are published on [GitHub Releases](https://github.com/OliverY1/LinuxPilot/releases) for all major systemd Linux server distributions:

| Distribution Family | Package Format | Architectures | Install Command |
| :--- | :--- | :--- | :--- |
| **Debian 12/13, Ubuntu 22.04/24.04 LTS, Raspberry Pi OS** | `.deb` (`glibc >= 2.35`) | `amd64`, `arm64` | `sudo apt-get install ./linuxpilot_*.deb` |
| **RHEL 9, Rocky 9, AlmaLinux 9, Oracle Linux 9, CentOS Stream 9, Fedora Server** | `.rpm` (`el9`, `glibc >= 2.34`) | `x86_64`, `aarch64` | `sudo dnf install ./linuxpilot-*.el9.*.rpm` |
| **openSUSE Leap 15.6+ / Tumbleweed, SLES 15+** | `.rpm` (`suse`, `glibc >= 2.38`) | `x86_64`, `aarch64` | `sudo zypper install --allow-unsigned-rpm ./linuxpilot-*.suse.*.rpm` |
| **Arch Linux** | `.pkg.tar.zst` (+ `packaging/arch/PKGBUILD`) | `x86_64` | `sudo pacman -U ./linuxpilot-*.pkg.tar.zst` |
| **Other systemd Linux distros** | `.tar.gz` (`glibc >= 2.34`) | `x86_64`, `aarch64` | `tar -xzf linuxpilot_*_linux_*.tar.gz && sudo ./linuxpilot-*/install.sh` |

Verify downloaded artifacts before installing:

```sh
curl -fsSLO https://github.com/OliverY1/LinuxPilot/releases/latest/download/SHA256SUMS
sha256sum -c SHA256SUMS --ignore-missing
```

*(Note: APT package management and UFW firewall pages are active on hosts where `apt`/`ufw` are installed and degrade cleanly on DNF/Zypper/Pacman servers; on RPM/Arch systems administrative access defaults to the `wheel` group in `/etc/linuxpilot/helper.toml`.)*

### Build from source

Requires a systemd Linux distribution, a current stable Rust toolchain, Node.js 24, PAM development headers (`libpam0g-dev` on Debian/Ubuntu, `pam-devel` on RHEL/Fedora/openSUSE, `pam` on Arch), and your distro's packaging tool (`dpkg-dev`, `rpm-build`, or `base-devel`):

```sh
git clone https://github.com/OliverY1/LinuxPilot.git
cd LinuxPilot

npm ci --prefix frontend
npm run build --prefix frontend
cargo build --release --workspace --locked

# Build the package for your distro:
scripts/build-deb.sh                 # Debian / Ubuntu / Raspberry Pi OS
scripts/build-rpm.sh --distro el9    # RHEL / Rocky / Alma / Fedora
scripts/build-rpm.sh --distro suse   # openSUSE / SLES
scripts/build-arch.sh                # Arch Linux
scripts/build-tarball.sh             # Universal systemd Linux tarball

# Install the generated package from target/packages/
sudo scripts/install.sh target/packages/linuxpilot_*
```

### Access securely

`linuxpilot` binds to `127.0.0.1:8080` by default. Forward the port over SSH (or place it behind a VPN / TLS reverse proxy—never expose plain HTTP on an untrusted network):

```sh
ssh -L 8080:127.0.0.1:8080 your-server
```

Open `http://127.0.0.1:8080`, sign in with `root` or your Linux account, click **Limited access** in the top bar to unlock administrative actions (requires `root` or membership in `sudo`), and optionally enroll TOTP 2FA under **Settings**. Service control allowlists and feature toggles live in `/etc/linuxpilot/helper.toml` (see [docs/configuration.md](docs/configuration.md)).

---

## Release History

| Version | Highlights |
| :--- | :--- |
| **1.0.1** | Maintenance & security hardening release: password-gated `/auth/2fa/setup`, `Origin`/CSRF ordering ahead of auth rate limits with bounded `totp_challenge` refunds, cookie-shadowing fix, dual-stack IPv4-mapped IPv6 `trusted_proxies` CIDR canonicalization, bounded 128 KiB WS reads, atomic `renameat2(RENAME_NOREPLACE)` & `nofollow` hardening across managed/home/root scopes, non-recursive single-directory `chmod`/`chown`/`set_acl`, concurrent SMART polling, shared single-pass octal fstab unescaping & topmost stacked mounts, chronological Docker log merging, PTY idle/frame bounds, `Recommends: acl`, and Firewall/Packages/SSH/Files/Overview/Admin UI validation & state fixes. |
| **1.0.0** | First stable `1.0.0` release: resolves all 13 verified issues and key UX findings from live exploratory QA (`docs/exploratory-qa-0.17.3.md`) — 200 OK SPA sub-route serving with 404 for unknown paths, bundled SVG/ICO favicons, BrokenPipe-safe `--print-openapi` & clean `--help` across both binaries, security headers on all early middleware errors + `Retry-After` on `429` + 2FA challenge rate-limit fairness, strict client-side Network/Firewall IP/CIDR/port validation, unified server-backed Package & Log search, File Manager non-`sudo`/Limited-access default scope, `Ctrl+V` focus + toolbar Paste, `1440×900` List/Columns & wide-table layout fixes, `cdrom:[...]` APT parsing, `409 directory_not_empty`, and `400 invalid_input` scheduler calendar validation. |
| **0.17.3** | Pre-RC release hardening: expanded Playwright E2E coverage (full TOTP 2FA setup/recovery/disable, file revisions & recursive permission dialogs, binary editor overwrite protection, package holds/unattended-upgrades, persistent network profile previews, `/ws/jobs` realtime frames, Terminal reconnect), CI Node 24 actions + strict `scripts/verify-deb.sh` gate (lintian error gate, `<= 4 MiB` `.deb` & `<= 16 MiB` installed budgets, `THIRD-PARTY-NOTICES` + `linuxpilot(8)` verification), expanded `scripts/disposable-privileged-test.sh`, and new `scripts/test-deb-lifecycle.sh`. |
| **0.17.2** | Full-codebase security & stability audit (56 fixes across backend, privileged helper, packaging & frontend): multi-header `X-Forwarded-For` and IPv4-mapped IPv6 proxy matching, user-lock session revocation, TOTP/WS/audit-chain race fixes, masked POSIX ACL & journal cursor pagination fixes, transient `systemd-run` PTY shells & `ufw`, bidirectional PTY & docker pipe deadlock fixes, `00-linuxpilot-*.network` for `systemd-networkd`, `flock`-serialized rollbacks, `RootFs` symlink/virtual-FS guards, and binary-file overwrite protection in the editor. |
| **0.17.1** | Ultra-lightweight storage & RAM optimization: compact SQLite metrics snapshots capped at 2,000 rows with `INCREMENTAL` auto-vacuum & startup compaction (shrinking 7-day DB size by >99%), Rust `opt-level = "z"` + fat LTO + narrowed `tokio` features, and `-Zxz` `.deb` packaging (`~2.7 MB` `.deb`, `~9 MB` installed, `~17–25 MB` RAM). |
| **0.17.0** | Consistent online `linuxpilot backup` (`VACUUM INTO`, mode-`0600` SHA-256 bundle) & verified `linuxpilot restore` CLI (`.linuxpilot.lock`, schema-downgrade refusal, automatic session revocation); direct `root` filesystem `/` browsing; deterministic `ubuntu:22.04` (`glibc 2.35`) `amd64`/`arm64` `.deb` builds, CycloneDX 1.5 SBOM, static APT repo builder, and signed release workflow (Sigstore + optional GPG). |
| **0.16.0** | Persistent NetworkManager `.nmconnection` drop-in authoring (`0600`, deterministic UUIDv5, `nmcli` via `systemd-run`), automated OpenAPI 3.1.0 (`docs/openapi.json`) -> TypeScript contract generation (`scripts/generate-contracts.py --check`), and configurable `root` sign-in (`allow_root_login` enabled by default, separate `allow_root_terminal` opt-in). |
| **0.15.0** | Production daemon hardening: graceful `SIGTERM`/`SIGINT` draining & SQLite WAL checkpoint, `sd_notify` `Type=notify` units, volatile secret memory scrubbing, opt-in `trusted_proxies` rate limiting, `/healthz` readiness probe, structured JSON logging, and `--version`/`--check-config`/`--check-policy`/`--print-openapi` CLI flags. |
| **0.14.0** | Confined `managed`-scope file revision history & restore (`0007_file_revisions.sql`, `<= 1 MiB`, 10/path, 64 MiB cap), directory POSIX ACL inspection, and step-by-step `O_NOFOLLOW` bounded recursive `chmod`, `chown`, and batched `set_acl`. |
| **0.13.0** | Rollback-guarded persistent network profile authoring (`netplan`, `systemd-networkd`, `ifupdown`) via `99-linuxpilot-*` drop-ins, live config/diff preview (`/network/profiles/preview`), and transient `systemd-run` apply/restore. |
| **0.12.0** | Held Debian package management (`apt-mark hold`/`unhold`, `/packages/holds`) and `unattended-upgrades` drop-in configuration (`/etc/apt/apt.conf.d/99linuxpilot-unattended-upgrades`) verified via `apt-config dump`. |
| **0.11.1** | Maintenance & security hardening: SQLite `BEGIN IMMEDIATE` audit write fix, ISO/IEC 18004 QR format-bit fix, strict TOTP rate limit & deleted-user 2FA/session purge, `/ws/jobs` revalidation fix, and NIC carrier rollback retries. |
| **0.11.0** | Real-time job progress WebSocket streaming (`/ws/jobs`), SHA-256 hash-chained audit verification (`/audit/verify`), chronological NDJSON audit export (`/audit/export`), and optional append-only JSONL / `/dev/log` syslog sinks. |
| **0.10.0** | Rollback-guarded runtime `iproute2` network configuration (interfaces, MTU, IPv4/IPv6 CIDR addresses, static routes) with loopback/link-local protection and persistence backend detection. |
| **0.9.0** | RFC 6238 TOTP two-factor authentication, zero-dependency SVG QR provisioning, replay protection, and 8 single-use recovery codes. |
| **0.8.0** | OpenAPI 3.1.0 schema endpoint (`/api/v1/openapi.json`), `schema_version: 2` sanitized exports, and validated configuration backup/restore UI. |
| **0.7.x** | Restricted non-root browser PTY terminal (native Rust POSIX PTY + `@xterm/xterm`, idle timeouts, zero keystroke logging), Overview disk deduplication, and expanded E2E coverage. |
| **0.6.0** | SMART disk health telemetry, `/etc/fstab` & guarded mount/unmount/TRIM administration, and third-party APT repository toggling with GPG diagnostics. |
| **0.5.0** | Helper-backed Docker inspection & opt-in container lifecycle control, plus hardened non-root `linuxpilot-job-*` systemd scheduled tasks. |
| **0.4.0** | Rollback-guarded UFW firewall and OpenSSH drop-in management, plus dedicated Overview and Monitoring views. |
| **0.3.0** | APT package transactions in restart-surviving transient systemd units with simulation previews and metadata/ACL preservation on file save. |
| **0.2.0** | Linux PAM account sign-in, explicit `sudo` elevation, and keyboard-first File Manager. |
| **0.1.0** | Initial live telemetry collector, OS inventory, confined managed files, and root privileged helper. |

---

## Development & Verification

```sh
cargo fmt --all --check
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace --locked
python3 -m unittest discover -s tests -p "test_*.py"
python3 scripts/generate-contracts.py --check

npm run lint --prefix frontend
npm run test --prefix frontend
npm run format:check --prefix frontend
npm run build --prefix frontend

# Full browser E2E suite (disposable VM or CI — creates temporary accounts & runs root helper)
LINUXPILOT_E2E_SYSTEM=1 npm run test:e2e --prefix frontend
```

`npm run lint` runs the strict TypeScript check and ESLint (including the React Hooks rules) with zero warnings allowed; `scripts/check-dependencies.sh` runs `cargo audit --deny yanked`.

Unit, API, contract parity, and Vitest suites run against isolated temporary SQLite databases and file roots without modifying the host. See [docs/development.md](docs/development.md) and [docs/testing.md](docs/testing.md).

---

## Documentation

| Document | Description |
| :--- | :--- |
| [Website](https://oliveryouness.se/linuxpilot/) | Product overview, architecture walkthrough, and installation guide |
| [Installation](docs/installation.md) | Package installation, remote SSH/VPN/TLS setup, and systemd units |
| [Configuration](docs/configuration.md) | `/etc/linuxpilot/linuxpilot.toml` and `/etc/linuxpilot/helper.toml` reference |
| [Architecture](docs/architecture.md) | Process split, IPC framing, collectors, and data flows |
| [Security Model](docs/security-model.md) | Threat model, privilege boundaries, rollback timers, and audit chain guarantees |
| [API & OpenAPI](docs/api.md) | Complete `/api/v1` REST, operation, and WebSocket reference |
| [File Manager](docs/file-manager.md) | Home & managed scopes, keyboard shortcuts, conflict checks, and ACL editing |
| [Upgrades & Backups](docs/releasing.md) | Version-by-version upgrade notes and offline backup/restore procedures |
| [Testing](docs/testing.md) & [Troubleshooting](docs/troubleshooting.md) | Verification suites, VM test harness, and diagnostics |
| [Implementation Status](IMPLEMENTATION_STATUS.md) | Verified scope, known limitations, and next milestones |
| [Security Policy](SECURITY.md) & [Contributing](CONTRIBUTING.md) | Vulnerability reporting and contribution standards |

---

## Acknowledgements & License

The file manager's interaction design (Miller columns, keyboard navigation, fuzzy filtering, and preview pane) is inspired by [Strata](https://github.com/lgse/strata) by LGSE Ltd. (MIT). LinuxPilot shares no code with it.

Licensed under the [MIT License](LICENSE). Built and maintained by [Oliver Youness](https://oliveryouness.se/linuxpilot/).
