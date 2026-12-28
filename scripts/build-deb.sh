#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/.."
[[ -f target/release/linuxpilot && -f target/release/linuxpilot-helper && -f frontend/dist/index.html ]] || { echo 'Run cargo build --release --workspace and npm run build --prefix frontend first.' >&2; exit 1; }
case "$(uname -m)" in x86_64) pilot_arch=amd64;; aarch64) pilot_arch=arm64;; *) echo 'Unsupported package architecture' >&2; exit 1;; esac
pilot_version=$(sed -n 's/^version = "\([^"]*\)"/\1/p' Cargo.toml | head -1)
pilot_maintainer='Oliver Youness <OliverY1@users.noreply.github.com>'
# The Debian changelog ships in the package, so its newest entry must match.
pilot_changelog_version=$(sed -n '1s/^linuxpilot (\([^)]*\)).*/\1/p' packaging/debian/changelog)
[[ "$pilot_changelog_version" == "$pilot_version" ]] || { echo "packaging/debian/changelog starts at $pilot_changelog_version; add an entry for $pilot_version" >&2; exit 1; }
pilot_stage=$(mktemp -d)
trap 'rm -rf "$pilot_stage"' EXIT
chmod 0755 "$pilot_stage"
install -d "$pilot_stage/DEBIAN" "$pilot_stage/usr/bin" "$pilot_stage/usr/libexec/linuxpilot" "$pilot_stage/usr/share/linuxpilot/web" "$pilot_stage/usr/share/doc/linuxpilot" "$pilot_stage/usr/share/man/man8" "$pilot_stage/etc/linuxpilot" "$pilot_stage/etc/pam.d" "$pilot_stage/lib/systemd/system"
install -m 0755 target/release/linuxpilot "$pilot_stage/usr/bin/"
install -m 0755 target/release/linuxpilot-helper "$pilot_stage/usr/libexec/linuxpilot/"
cp -r frontend/dist/. "$pilot_stage/usr/share/linuxpilot/web/"
find "$pilot_stage/usr/share/linuxpilot/web" -type d -exec chmod 0755 {} +
find "$pilot_stage/usr/share/linuxpilot/web" -type f -exec chmod 0644 {} +
install -m 0644 packaging/linuxpilot.toml "$pilot_stage/etc/linuxpilot/"
install -m 0644 packaging/pam/linuxpilot "$pilot_stage/etc/pam.d/linuxpilot"
install -m 0644 packaging/helper.toml.example "$pilot_stage/usr/share/linuxpilot/"
install -m 0644 packaging/*.service "$pilot_stage/lib/systemd/system/"
cp -r docs "$pilot_stage/usr/share/doc/linuxpilot/"
rm -rf "$pilot_stage/usr/share/doc/linuxpilot/docs/screenshots"
find "$pilot_stage/usr/share/doc/linuxpilot/docs" -type d -exec chmod 0755 {} +
find "$pilot_stage/usr/share/doc/linuxpilot/docs" -type f -exec chmod 0644 {} +
install -m 0644 README.md LICENSE SECURITY.md CONTRIBUTING.md IMPLEMENTATION_STATUS.md IMPLEMENTATION_PLAN.md "$pilot_stage/usr/share/doc/linuxpilot/"
install -m 0644 packaging/debian/copyright "$pilot_stage/usr/share/doc/linuxpilot/copyright"
gzip -9n < packaging/debian/changelog > "$pilot_stage/usr/share/doc/linuxpilot/changelog.gz"
gzip -9n < packaging/man/linuxpilot.8 > "$pilot_stage/usr/share/man/man8/linuxpilot.8.gz"
chmod 0644 "$pilot_stage/usr/share/doc/linuxpilot/changelog.gz" "$pilot_stage/usr/share/man/man8/linuxpilot.8.gz"
# Licence texts of the third-party code compiled into the binaries and the
# web interface; MIT, Apache-2.0 and BSD require them alongside binaries.
python3 scripts/generate-third-party-notices.py --output "$pilot_stage/usr/share/doc/linuxpilot/THIRD-PARTY-NOTICES"
chmod 0644 "$pilot_stage/usr/share/doc/linuxpilot/THIRD-PARTY-NOTICES"
for pilot_script in postinst prerm postrm; do install -m 0755 "packaging/debian/$pilot_script" "$pilot_stage/DEBIAN/$pilot_script"; done
printf '/etc/linuxpilot/linuxpilot.toml\n/etc/pam.d/linuxpilot\n' > "$pilot_stage/DEBIAN/conffiles"
# Derive libc requirements from actual binaries instead of claiming compatibility
# with an older glibc than the native build uses.
command -v dpkg-shlibdeps >/dev/null || { echo 'Install dpkg-dev for dependency analysis' >&2; exit 1; }
mkdir -p "$pilot_stage/debian"
printf 'Source: linuxpilot\nSection: admin\nPriority: optional\nMaintainer: %s\n\nPackage: linuxpilot\nArchitecture: any\nDescription: Local Linux administration\n' "$pilot_maintainer" > "$pilot_stage/debian/control"
pilot_libs=$(cd "$pilot_stage" && dpkg-shlibdeps --ignore-missing-info -O -eusr/bin/linuxpilot -eusr/libexec/linuxpilot/linuxpilot-helper | sed -n 's/^shlibs:Depends=//p')
rm -r "$pilot_stage/debian"
pilot_installed_kb=$(du -sk --exclude="$pilot_stage/DEBIAN" "$pilot_stage" | awk '{print $1}')
cat > "$pilot_stage/DEBIAN/control" <<CONTROL
Package: linuxpilot
Version: $pilot_version
Section: admin
Priority: optional
Architecture: $pilot_arch
Installed-Size: $pilot_installed_kb
Maintainer: $pilot_maintainer
Homepage: https://github.com/OliverY1/LinuxPilot
Depends: $pilot_libs, adduser, passwd, libpam-runtime, libpam-modules, systemd (>= 249), iproute2
Recommends: acl
Description: Native single-host Linux server administration
 Sign in with Linux accounts through PAM, turn on administrative access as a
 member of the sudo group, and manage users, files, services and logs.
 See /usr/share/doc/linuxpilot/IMPLEMENTATION_STATUS.md for feature limits.
CONTROL
mkdir -p target/packages
if [[ -z "${SOURCE_DATE_EPOCH:-}" ]] && command -v git >/dev/null && git rev-parse --is-inside-work-tree >/dev/null 2>&1; then
    SOURCE_DATE_EPOCH=$(git log -1 --format=%ct 2>/dev/null || date +%s)
fi
if [[ -n "${SOURCE_DATE_EPOCH:-}" ]]; then
    export SOURCE_DATE_EPOCH
    find "$pilot_stage" -exec touch -h -d "@$SOURCE_DATE_EPOCH" {} +
fi
pilot_out="target/packages/linuxpilot_${pilot_version}_${pilot_arch}.deb"
dpkg-deb -Zxz --root-owner-group --build "$pilot_stage" "$pilot_out"
sha256sum "$pilot_out"
