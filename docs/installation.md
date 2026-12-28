# Installation and remote access

LinuxPilot publishes native packages for major systemd Linux server distributions:

- **Debian 12/13, Ubuntu 22.04/24.04 LTS, Raspberry Pi OS:** `.deb` (`amd64`, `arm64`, built in `ubuntu:22.04` with a `glibc 2.35` floor)
- **RHEL 9, Rocky Linux 9, AlmaLinux 9, Oracle Linux 9, CentOS Stream 9, Fedora Server:** `.rpm` (`el9`, `x86_64`, `aarch64`, built in `rockylinux:9` with a `glibc 2.34` floor)
- **openSUSE Leap 15.6+ / Tumbleweed, SLES 15+:** `.rpm` (`suse`, `x86_64`, `aarch64`, built in `opensuse/leap:15.6` with a `glibc 2.38` floor)
- **Arch Linux:** `.pkg.tar.zst` (`x86_64`, plus `packaging/arch/PKGBUILD` for `x86_64`/`aarch64`)
- **Other systemd Linux distributions:** universal `.tar.gz` (`x86_64`, `aarch64`, `glibc 2.34` floor) with bundled `install.sh` and `uninstall.sh`

Installation requires an OS administrator; running the web application as root is rejected.

```sh
# Debian / Ubuntu / Raspberry Pi OS
sudo apt-get install ./linuxpilot_*_amd64.deb

# RHEL / Rocky / AlmaLinux / Fedora
sudo dnf install ./linuxpilot-*-1.el9.x86_64.rpm

# openSUSE / SLES
sudo zypper install --allow-unsigned-rpm ./linuxpilot-*-1.suse.x86_64.rpm

# Arch Linux
sudo pacman -U ./linuxpilot-*-1-x86_64.pkg.tar.zst

# Universal systemd tarball
tar -xzf linuxpilot_*_linux_x86_64.tar.gz && sudo ./linuxpilot-*/install.sh
```

Or use `sudo scripts/install.sh /absolute/path/to/package` from a repository checkout (auto-detects `.deb`, `.rpm`, `.pkg.tar.zst`, and `.tar.gz`).

**Distro notes:**
- **Admin group:** Debian/Ubuntu packages default `admin_groups` to `["sudo"]`; RPM (`el9`/`suse`) and Arch packages configure `admin_groups = ["wheel"]` on first install in `/etc/linuxpilot/helper.toml`.
- **PAM service:** Debian/Ubuntu packages install `@include common-auth`, SUSE installs `include common-auth`, and RHEL/Fedora/Arch packages install `include system-auth` in `/etc/pam.d/linuxpilot`.
- **Optional distro tools:** APT package management and UFW firewall features automatically activate on hosts with `apt`/`ufw` installed and degrade cleanly to unavailable notices on DNF/Zypper/Pacman or non-UFW servers. On SELinux-enforcing RPM servers, inspect audit denials (`ausearch -m avc`) if enabling custom service or file roots outside `/srv/linuxpilot/files`.

Open http://127.0.0.1:8080 and sign in with `root` or a regular Linux account on
the server, as with cockpit. Any regular account (UID 1000 or higher with a login
shell) can sign in and gets **limited access**: read-only views of the system.
Non-root system accounts (UID 1–999) can never sign in. `root` sign-in is enabled
by default (`allow_root_login = true` in `/etc/linuxpilot/helper.toml`; set
`allow_root_login = false` to require a regular `sudo` account). `root` and
members of the `sudo` group can click **Limited access** in the top bar, enter
their password again and get **administrative access**. Tick *Use administrative
access* on the sign-in page to do that at once; the browser remembers the choice.

If no account is in `sudo` yet (a Debian installation where a root password was
set leaves the first user out of it), add one at the console or over SSH:

```sh
sudo adduser alice sudo        # or, as root: adduser alice sudo
```

Group changes are read live, so alice can turn on administrative access in her
next attempt without signing out. Removing her from `sudo` ends her administrative
access within 30 seconds.

Installed layout:

| Path | Purpose |
| --- | --- |
| `/usr/bin/linuxpilot` | Unprivileged API |
| `/usr/libexec/linuxpilot/linuxpilot-helper` | Privileged helper: sign-in and root operations |
| `/usr/share/linuxpilot/web` | Static frontend |
| `/etc/linuxpilot/linuxpilot.toml` | Server configuration |
| `/etc/linuxpilot/helper.toml` | Root-owned helper policy (0600) |
| `/etc/pam.d/linuxpilot` | PAM service for sign-in (follows `common-auth`) |
| `/var/lib/linuxpilot` | Private state (0700) |
| `/srv/linuxpilot/files` | Managed file root |
| `/run/linuxpilot/helper.sock` | Helper socket, reachable only by the API account |

Logs go to journald (`journalctl -u linuxpilot -u linuxpilot-helper`), rather than
a separate log file.
The `linuxpilot` identity has no login shell and is not added to sudo, docker,
adm or systemd-journal. Read visibility follows those OS restrictions.

## Remote access

For private temporary access:

```sh
ssh -L 8080:127.0.0.1:8080 your-server
```

Then browse to http://127.0.0.1:8080 locally. For a TLS reverse proxy, set
`public_origin = "https://admin.example.net"` and `secure_cookies = true`; keep the
backend on loopback. Terminate TLS with a certificate you control, restrict access
by VPN/firewall and forward WebSocket upgrades. Example nginx location inside
your existing TLS server:

```nginx
location / {
    proxy_pass http://127.0.0.1:8080;
    proxy_http_version 1.1;
    proxy_set_header Host $host;
    proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;
    proxy_set_header Upgrade $http_upgrade;
    proxy_set_header Connection "upgrade";
}
```

By default, LinuxPilot ignores `X-Forwarded-For` headers so direct callers cannot
spoof rate-limit buckets. Behind a reverse proxy on loopback, add
`trusted_proxies = ["127.0.0.1", "::1"]` to `/etc/linuxpilot/linuxpilot.toml` so
per-client rate limiting uses the rightmost untrusted IP in `X-Forwarded-For`.
Use `GET /healthz` for lightweight unauthenticated upstream readiness checks.

## Administrative access

Administrative access in LinuxPilot gives what `sudo` already gives the same
account, through typed allowlisted operations (users/groups, managed files and
permissions/ACLs, APT packages/holds/unattended-upgrades, UFW firewall, OpenSSH
drop-ins, runtime & persistent network profiles, storage/SMART, scheduled tasks,
opt-in Docker control, and an optional restricted browser PTY terminal). Read the
[security model](security-model.md) before relying on it.

The helper policy at `/etc/linuxpilot/helper.toml` is root-owned and read on every
request, so changes need no restart:

```toml
api_uid = 999                      # written by the package
file_root = "/srv/linuxpilot/files"
services = ["nginx.service"]       # units administrators may control; none by default
# admin_groups = ["sudo"]          # groups that may turn on administrative access
# allow_root_login = true          # set to false to require regular sudo users
# allow_root_terminal = false      # set to true to permit root browser PTY sessions
# disallowed_users = []            # extra accounts that may never sign in
# package_management = true        # set to false to keep package changes off this server
# protected_packages = ["nginx"]   # extra packages that may never be removed
```

The **Packages** page lets administrators refresh the package lists, upgrade,
install, remove and purge packages, and finish an interrupted dpkg run. Every
transaction is previewed first; the helper refuses it if it would remove a
protected package or anything that was not in the preview. Transactions run as
transient systemd units (`linuxpilot-apt-*.service`), so they keep running when
LinuxPilot itself is upgraded and restarted. See the
[security model](security-model.md#package-transactions).

The **Users** page shows who is a server administrator. An administrator can
make another regular account one, or remove the rights again; this adds or removes
the account from the first group in `admin_groups` with `gpasswd`. Nobody can
remove their own rights from the browser, so an administrator cannot lock everyone
out by mistake. Never list `linuxpilot.service` or `linuxpilot-helper.service` in
`services`, and never point `file_root` at `/`, `/etc`, executable paths or the
database directory. Keep a separate recovery connection.

If your accounts come from LDAP or another directory through `sssd`, sign-in works
as for SSH. PAM or NSS modules that contact the network directly (without sssd)
need `AF_INET AF_INET6` added to the helper's `RestrictAddressFamilies` through a
systemd drop-in. Sign-ins that ask for a second factor are refused with
`authentication_unsupported`; one-time codes are not supported yet.

## Manual page and licences

`man linuxpilot` documents the command-line options, the `backup` and `restore`
commands and the installed files. `/usr/share/doc/linuxpilot/copyright` holds
LinuxPilot's own licence, and `/usr/share/doc/linuxpilot/THIRD-PARTY-NOTICES`
lists every third-party Rust crate and npm package shipped in the package with
its licence text.

## Uninstall

Package removal stops/disables both services. State, managed files, the generated
helper policy and dedicated service identity are retained, including on purge.
Purge removes the package's configuration files, including `/etc/pam.d/linuxpilot`.
They are administrator data. Inspect and back them up before manually removing
`/srv/linuxpilot/files`, `/var/lib/linuxpilot`, `/etc/linuxpilot/helper.toml`, or the service account.
No uninstall hook deletes OS users, groups or files created through the helper.
