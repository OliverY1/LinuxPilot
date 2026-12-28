#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/.."

[[ -f target/release/linuxpilot && -f target/release/linuxpilot-helper && -f frontend/dist/index.html ]] || {
    echo 'Run cargo build --release --workspace and npm run build --prefix frontend first.' >&2
    exit 1
}
command -v makepkg >/dev/null || { echo 'Install base-devel (makepkg) to build Arch Linux packages.' >&2; exit 1; }

case "$(uname -m)" in
    x86_64) arch_arch=x86_64 ;;
    aarch64) arch_arch=aarch64 ;;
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
chmod 0755 "$work_dir"

pilot_stage="$work_dir/stage"
build_dir="$work_dir/pkgbuild"
mkdir -p "$pilot_stage" "$build_dir"

install -d \
    "$pilot_stage/usr/bin" \
    "$pilot_stage/usr/libexec/linuxpilot" \
    "$pilot_stage/usr/share/linuxpilot/web" \
    "$pilot_stage/usr/share/doc/linuxpilot" \
    "$pilot_stage/usr/share/licenses/linuxpilot" \
    "$pilot_stage/usr/share/man/man8" \
    "$pilot_stage/etc/linuxpilot" \
    "$pilot_stage/etc/pam.d" \
    "$pilot_stage/usr/lib/systemd/system"

install -m 0755 target/release/linuxpilot "$pilot_stage/usr/bin/"
install -m 0755 target/release/linuxpilot-helper "$pilot_stage/usr/libexec/linuxpilot/"
cp -r frontend/dist/. "$pilot_stage/usr/share/linuxpilot/web/"
find "$pilot_stage/usr/share/linuxpilot/web" -type d -exec chmod 0755 {} +
find "$pilot_stage/usr/share/linuxpilot/web" -type f -exec chmod 0644 {} +
install -m 0644 packaging/linuxpilot.toml "$pilot_stage/etc/linuxpilot/"
install -m 0644 packaging/pam/linuxpilot.redhat "$pilot_stage/etc/pam.d/linuxpilot"
install -m 0644 packaging/helper.toml.example "$pilot_stage/usr/share/linuxpilot/"
install -m 0644 packaging/*.service "$pilot_stage/usr/lib/systemd/system/"
cp -r docs "$pilot_stage/usr/share/doc/linuxpilot/"
rm -rf "$pilot_stage/usr/share/doc/linuxpilot/docs/screenshots"
find "$pilot_stage/usr/share/doc/linuxpilot/docs" -type d -exec chmod 0755 {} +
find "$pilot_stage/usr/share/doc/linuxpilot/docs" -type f -exec chmod 0644 {} +
install -m 0644 README.md LICENSE SECURITY.md CONTRIBUTING.md IMPLEMENTATION_STATUS.md IMPLEMENTATION_PLAN.md "$pilot_stage/usr/share/doc/linuxpilot/"
install -m 0644 packaging/debian/copyright "$pilot_stage/usr/share/doc/linuxpilot/copyright"
install -m 0644 LICENSE "$pilot_stage/usr/share/licenses/linuxpilot/LICENSE"
gzip -9n < packaging/debian/changelog > "$pilot_stage/usr/share/doc/linuxpilot/changelog.gz"
gzip -9n < packaging/man/linuxpilot.8 > "$pilot_stage/usr/share/man/man8/linuxpilot.8.gz"
chmod 0644 "$pilot_stage/usr/share/doc/linuxpilot/changelog.gz" "$pilot_stage/usr/share/man/man8/linuxpilot.8.gz"
python3 scripts/generate-third-party-notices.py --output "$pilot_stage/usr/share/doc/linuxpilot/THIRD-PARTY-NOTICES"
chmod 0644 "$pilot_stage/usr/share/doc/linuxpilot/THIRD-PARTY-NOTICES"

sed "s/^pkgver=.*/pkgver=${pilot_version}/" packaging/arch/PKGBUILD > "$build_dir/PKGBUILD"
cp packaging/arch/linuxpilot.install "$build_dir/linuxpilot.install"

if [[ -z "${SOURCE_DATE_EPOCH:-}" ]] && command -v git >/dev/null && git rev-parse --is-inside-work-tree >/dev/null 2>&1; then
    SOURCE_DATE_EPOCH=$(git log -1 --format=%ct 2>/dev/null || date +%s)
fi
if [[ -n "${SOURCE_DATE_EPOCH:-}" ]]; then
    export SOURCE_DATE_EPOCH
    find "$pilot_stage" -exec touch -h -d "@$SOURCE_DATE_EPOCH" {} +
fi

# makepkg refuses to run as root (e.g. inside CI containers), so drop to a
# temporary unprivileged user when invoked as UID 0.
if [[ "$(id -u)" -eq 0 ]]; then
    if ! id -u lpbuilder >/dev/null 2>&1; then
        useradd -m -s /usr/bin/bash lpbuilder
    fi
    chown -R lpbuilder:lpbuilder "$work_dir"
    su -s /usr/bin/bash lpbuilder -c "cd '$build_dir' && LINUXPILOT_STAGE='$pilot_stage' PKGEXT='.pkg.tar.zst' SOURCE_DATE_EPOCH='${SOURCE_DATE_EPOCH:-}' makepkg -f --nodeps --noconfirm"
else
    (cd "$build_dir" && LINUXPILOT_STAGE="$pilot_stage" PKGEXT='.pkg.tar.zst' makepkg -f --nodeps --noconfirm)
fi

built_pkg=$(find "$build_dir" -maxdepth 1 -name "linuxpilot-${pilot_version}-1-${arch_arch}.pkg.tar.zst" | head -1)
[[ -n "$built_pkg" && -f "$built_pkg" ]] || { echo "Expected Arch package not found in $build_dir" >&2; exit 1; }

mkdir -p target/packages
pilot_out="target/packages/linuxpilot-${pilot_version}-1-${arch_arch}.pkg.tar.zst"
cp -f "$built_pkg" "$pilot_out"
sha256sum "$pilot_out"
