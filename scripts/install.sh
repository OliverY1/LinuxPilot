#!/usr/bin/env bash
set -euo pipefail

[[ $# == 1 && -f "$1" ]] || {
    echo 'Usage: sudo scripts/install.sh /path/to/linuxpilot.(deb|rpm|pkg.tar.zst|tar.gz)' >&2
    exit 1
}
[[ $(id -u) == 0 ]] || { echo 'Package installation requires an OS administrator.' >&2; exit 1; }

pkg=$(realpath "$1")
case "$pkg" in
    *.deb)
        apt-get install -- "$pkg"
        ;;
    *.rpm)
        if command -v dnf >/dev/null 2>&1; then
            dnf install -y "$pkg"
        elif command -v zypper >/dev/null 2>&1; then
            zypper --non-interactive install --allow-unsigned-rpm "$pkg"
        elif command -v yum >/dev/null 2>&1; then
            yum install -y "$pkg"
        else
            rpm -Uvh "$pkg"
        fi
        ;;
    *.pkg.tar.zst)
        pacman -U --noconfirm "$pkg"
        ;;
    *.tar.gz)
        tmp=$(mktemp -d)
        trap 'rm -rf "$tmp"' EXIT
        tar -xzf "$pkg" -C "$tmp"
        installer=$(find "$tmp" -maxdepth 2 -name install.sh | head -1)
        [[ -n "$installer" && -x "$installer" ]] || { echo 'Tarball is missing executable install.sh' >&2; exit 1; }
        "$installer"
        exit 0
        ;;
    *)
        echo "Unsupported package format: $pkg (expected .deb, .rpm, .pkg.tar.zst, or .tar.gz)" >&2
        exit 1
        ;;
esac

if [[ -d /run/systemd/system ]]; then
    systemctl start linuxpilot-helper.service linuxpilot.service
fi
cat <<'MSG'
Open http://127.0.0.1:8080 through a local connection or SSH tunnel and sign in
with root or a local Linux account. Members of the configured admin group
(sudo on Debian/Ubuntu, wheel on RHEL/Rocky/Alma/Fedora/openSUSE/Arch) can turn
on administrative access. Controllable services are listed in
/etc/linuxpilot/helper.toml.
MSG
