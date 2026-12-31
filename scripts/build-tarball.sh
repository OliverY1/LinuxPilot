#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/.."

[[ -f target/release/linuxpilot && -f target/release/linuxpilot-helper && -f frontend/dist/index.html ]] || {
    echo 'Run cargo build --release --workspace and npm run build --prefix frontend first.' >&2
    exit 1
}

case "$(uname -m)" in
    x86_64) arch=x86_64 ;;
    aarch64) arch=aarch64 ;;
    *) echo "Unsupported package architecture: $(uname -m)" >&2; exit 1 ;;
esac

pilot_version=$(sed -n 's/^version = "\([^"]*\)"/\1/p' Cargo.toml | head -1)
pilot_changelog_version=$(sed -n '1s/^linuxpilot (\([^)]*\)).*/\1/p' packaging/debian/changelog)
[[ "$pilot_changelog_version" == "$pilot_version" ]] || {
    echo "packaging/debian/changelog starts at $pilot_changelog_version; add an entry for $pilot_version" >&2
    exit 1
}

work_dir=$(mktemp -d)
trap 'rm -rf "$work_dir"' EXIT
root_name="linuxpilot-${pilot_version}-linux-${arch}"
stage="$work_dir/$root_name"

install -d \
    "$stage/bin" \
    "$stage/libexec" \
    "$stage/share/linuxpilot/web" \
    "$stage/share/doc/linuxpilot" \
    "$stage/share/man/man8" \
    "$stage/etc/linuxpilot" \
    "$stage/pam" \
    "$stage/systemd"

install -m 0755 target/release/linuxpilot "$stage/bin/linuxpilot"
install -m 0755 target/release/linuxpilot-helper "$stage/libexec/linuxpilot-helper"
cp -r frontend/dist/. "$stage/share/linuxpilot/web/"
find "$stage/share/linuxpilot/web" -type d -exec chmod 0755 {} +
find "$stage/share/linuxpilot/web" -type f -exec chmod 0644 {} +
install -m 0644 packaging/linuxpilot.toml "$stage/etc/linuxpilot/linuxpilot.toml"
install -m 0644 packaging/helper.toml.example "$stage/share/linuxpilot/helper.toml.example"
install -m 0644 packaging/pam/linuxpilot "$stage/pam/linuxpilot.debian"
install -m 0644 packaging/pam/linuxpilot.redhat "$stage/pam/linuxpilot.redhat"
install -m 0644 packaging/pam/linuxpilot.suse "$stage/pam/linuxpilot.suse"
install -m 0644 packaging/linuxpilot.service "$stage/systemd/linuxpilot.service"
install -m 0644 packaging/linuxpilot-helper.service "$stage/systemd/linuxpilot-helper.service"
cp -r docs "$stage/share/doc/linuxpilot/"
rm -rf "$stage/share/doc/linuxpilot/docs/screenshots"
find "$stage/share/doc/linuxpilot/docs" -type d -exec chmod 0755 {} +
find "$stage/share/doc/linuxpilot/docs" -type f -exec chmod 0644 {} +
install -m 0644 README.md LICENSE SECURITY.md CONTRIBUTING.md IMPLEMENTATION_STATUS.md IMPLEMENTATION_PLAN.md "$stage/share/doc/linuxpilot/"
install -m 0644 packaging/debian/copyright "$stage/share/doc/linuxpilot/copyright"
gzip -9n < packaging/debian/changelog > "$stage/share/doc/linuxpilot/changelog.gz"
gzip -9n < packaging/man/linuxpilot.8 > "$stage/share/man/man8/linuxpilot.8.gz"
chmod 0644 "$stage/share/doc/linuxpilot/changelog.gz" "$stage/share/man/man8/linuxpilot.8.gz"
python3 scripts/generate-third-party-notices.py --output "$stage/share/doc/linuxpilot/THIRD-PARTY-NOTICES"
chmod 0644 "$stage/share/doc/linuxpilot/THIRD-PARTY-NOTICES"

cat > "$stage/install.sh" <<'INSTALL_EOF'
#!/usr/bin/env bash
set -euo pipefail

[[ $(id -u) == 0 ]] || { echo "Run as root (e.g. sudo ./install.sh)." >&2; exit 1; }
src_dir=$(cd "$(dirname "$0")" && pwd)

if ! getent group linuxpilot >/dev/null; then
    if command -v groupadd >/dev/null 2>&1; then
        groupadd -r linuxpilot
    else
        addgroup --system linuxpilot
    fi
fi
if ! getent passwd linuxpilot >/dev/null; then
    nologin=/usr/sbin/nologin
    [[ -x "$nologin" ]] || nologin=/sbin/nologin
    [[ -x "$nologin" ]] || nologin=/usr/bin/nologin
    if command -v useradd >/dev/null 2>&1; then
        useradd -r -g linuxpilot -d /var/lib/linuxpilot -M -s "$nologin" -c "LinuxPilot service" linuxpilot
    else
        adduser --system --ingroup linuxpilot --home /var/lib/linuxpilot --no-create-home linuxpilot
    fi
fi

install -d /usr/bin /usr/libexec/linuxpilot /usr/share/linuxpilot/web /usr/share/doc/linuxpilot /usr/share/man/man8 /etc/linuxpilot /etc/pam.d /usr/lib/systemd/system
install -m 0755 "$src_dir/bin/linuxpilot" /usr/bin/linuxpilot
install -m 0755 "$src_dir/libexec/linuxpilot-helper" /usr/libexec/linuxpilot/linuxpilot-helper
rm -rf /usr/share/linuxpilot/web /usr/share/doc/linuxpilot
install -d -o root -g root -m 0755 /usr/share/linuxpilot/web /usr/share/doc/linuxpilot
cp -r "$src_dir/share/linuxpilot/web/." /usr/share/linuxpilot/web/
install -o root -g root -m 0644 "$src_dir/share/linuxpilot/helper.toml.example" /usr/share/linuxpilot/helper.toml.example
cp -r "$src_dir/share/doc/linuxpilot/." /usr/share/doc/linuxpilot/
chown -R root:root /usr/share/linuxpilot /usr/share/doc/linuxpilot
find /usr/share/linuxpilot /usr/share/doc/linuxpilot -type d -exec chmod 0755 {} +
find /usr/share/linuxpilot /usr/share/doc/linuxpilot -type f -exec chmod 0644 {} +
install -o root -g root -m 0644 "$src_dir/share/man/man8/linuxpilot.8.gz" /usr/share/man/man8/linuxpilot.8.gz
install -o root -g root -m 0644 "$src_dir/systemd/linuxpilot.service" /usr/lib/systemd/system/linuxpilot.service
install -o root -g root -m 0644 "$src_dir/systemd/linuxpilot-helper.service" /usr/lib/systemd/system/linuxpilot-helper.service

if [[ ! -e /etc/linuxpilot/linuxpilot.toml ]]; then
    install -m 0644 "$src_dir/etc/linuxpilot/linuxpilot.toml" /etc/linuxpilot/linuxpilot.toml
fi

if [[ ! -e /etc/pam.d/linuxpilot ]]; then
    if [[ -e /etc/pam.d/common-auth ]]; then
        if [[ -r /etc/os-release ]] && grep -qiE '^ID=.*(suse|sles)' /etc/os-release; then
            install -m 0644 "$src_dir/pam/linuxpilot.suse" /etc/pam.d/linuxpilot
        else
            install -m 0644 "$src_dir/pam/linuxpilot.debian" /etc/pam.d/linuxpilot
        fi
    else
        install -m 0644 "$src_dir/pam/linuxpilot.redhat" /etc/pam.d/linuxpilot
    fi
fi

install -d -o linuxpilot -g linuxpilot -m 0700 /var/lib/linuxpilot
install -d -o root -g root -m 0755 /srv/linuxpilot
install -d -o linuxpilot -g linuxpilot -m 0700 /srv/linuxpilot/files

if [[ ! -e /etc/linuxpilot/helper.toml ]]; then
    pilot_uid=$(id -u linuxpilot)
    is_debian_family=0
    if [[ -r /etc/os-release ]] && grep -qiE '^(ID|ID_LIKE)=.*(debian|ubuntu|raspbian)' /etc/os-release; then
        is_debian_family=1
    fi
    if [[ "$is_debian_family" -eq 1 ]] && getent group sudo >/dev/null; then
        admin_group=sudo
    elif getent group wheel >/dev/null; then
        admin_group=wheel
    elif getent group sudo >/dev/null; then
        admin_group=sudo
    else
        admin_group=wheel
    fi
    umask 077
    sed -e "s/^api_uid = .*/api_uid = $pilot_uid/" \
        -e "s/^# admin_groups = .*/admin_groups = [\"$admin_group\"]/" \
        /usr/share/linuxpilot/helper.toml.example > /etc/linuxpilot/helper.toml
    chown root:root /etc/linuxpilot/helper.toml
    chmod 0600 /etc/linuxpilot/helper.toml
fi

if [[ -d /run/systemd/system ]]; then
    systemctl daemon-reload
    systemctl enable linuxpilot-helper.service linuxpilot.service >/dev/null
    systemctl restart linuxpilot-helper.service linuxpilot.service
fi

cat <<'MSG'
LinuxPilot installed.
Open http://127.0.0.1:8080 through a local connection or SSH tunnel and sign in
with root or a local Linux account. Administrative access follows admin_groups
in /etc/linuxpilot/helper.toml (sudo on Debian/Ubuntu, wheel on RHEL/Fedora/SUSE/Arch).
MSG
INSTALL_EOF

cat > "$stage/uninstall.sh" <<'UNINSTALL_EOF'
#!/usr/bin/env bash
set -euo pipefail

[[ $(id -u) == 0 ]] || { echo "Run as root (e.g. sudo ./uninstall.sh)." >&2; exit 1; }

if [[ -d /run/systemd/system ]]; then
    systemctl stop linuxpilot.service linuxpilot-helper.service || true
    systemctl disable linuxpilot.service linuxpilot-helper.service >/dev/null 2>&1 || true
fi

rm -f \
    /usr/bin/linuxpilot \
    /usr/libexec/linuxpilot/linuxpilot-helper \
    /usr/lib/systemd/system/linuxpilot.service \
    /usr/lib/systemd/system/linuxpilot-helper.service \
    /usr/share/man/man8/linuxpilot.8.gz
rm -rf /usr/libexec/linuxpilot /usr/share/linuxpilot /usr/share/doc/linuxpilot

if [[ -d /run/systemd/system ]]; then
    systemctl daemon-reload
fi

echo "LinuxPilot binaries and units removed. Administrator data in /var/lib/linuxpilot, /srv/linuxpilot/files, and /etc/linuxpilot was preserved."
UNINSTALL_EOF

chmod 0755 "$stage/install.sh" "$stage/uninstall.sh"

if [[ -z "${SOURCE_DATE_EPOCH:-}" ]] && command -v git >/dev/null && git rev-parse --is-inside-work-tree >/dev/null 2>&1; then
    SOURCE_DATE_EPOCH=$(git log -1 --format=%ct 2>/dev/null || date +%s)
fi
if [[ -n "${SOURCE_DATE_EPOCH:-}" ]]; then
    export SOURCE_DATE_EPOCH
    find "$stage" -exec touch -h -d "@$SOURCE_DATE_EPOCH" {} +
fi

mkdir -p target/packages
pilot_out="target/packages/linuxpilot_${pilot_version}_linux_${arch}.tar.gz"
tar --sort=name --owner=0 --group=0 --numeric-owner -C "$work_dir" -cf - "$root_name" | gzip -9n > "$pilot_out"
sha256sum "$pilot_out"
