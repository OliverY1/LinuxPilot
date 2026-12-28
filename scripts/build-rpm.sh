#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/.."

DISTRO=""
while [[ $# -gt 0 ]]; do
    case "$1" in
        --distro) DISTRO="$2"; shift 2 ;;
        -h|--help)
            echo "Usage: $0 [--distro el9|suse]"
            exit 0
            ;;
        *) echo "Unknown argument: $1" >&2; exit 2 ;;
    esac
done

if [[ -z "$DISTRO" ]]; then
    if [[ -r /etc/os-release ]] && grep -qiE '^ID=.*(suse|sles)' /etc/os-release; then
        DISTRO="suse"
    else
        DISTRO="el9"
    fi
fi

case "$DISTRO" in
    el9) PAM_SOURCE="packaging/pam/linuxpilot.redhat" ;;
    suse) PAM_SOURCE="packaging/pam/linuxpilot.suse" ;;
    *) echo "Unsupported --distro value: $DISTRO (expected el9 or suse)" >&2; exit 2 ;;
esac

[[ -f target/release/linuxpilot && -f target/release/linuxpilot-helper && -f frontend/dist/index.html ]] || {
    echo 'Run cargo build --release --workspace and npm run build --prefix frontend first.' >&2
    exit 1
}
command -v rpmbuild >/dev/null || { echo 'Install rpm-build to build RPM packages.' >&2; exit 1; }

case "$(uname -m)" in
    x86_64) rpm_arch=x86_64 ;;
    aarch64) rpm_arch=aarch64 ;;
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
pilot_stage="$work_dir/stage"
rpm_top="$work_dir/rpmbuild"
mkdir -p "$pilot_stage" "$rpm_top"/{BUILD,BUILDROOT,RPMS,SOURCES,SPECS,SRPMS}

install -d \
    "$pilot_stage/usr/bin" \
    "$pilot_stage/usr/libexec/linuxpilot" \
    "$pilot_stage/usr/share/linuxpilot/web" \
    "$pilot_stage/usr/share/doc/linuxpilot" \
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
install -m 0644 "$PAM_SOURCE" "$pilot_stage/etc/pam.d/linuxpilot"
install -m 0644 packaging/helper.toml.example "$pilot_stage/usr/share/linuxpilot/"
install -m 0644 packaging/*.service "$pilot_stage/usr/lib/systemd/system/"
cp -r docs "$pilot_stage/usr/share/doc/linuxpilot/"
rm -rf "$pilot_stage/usr/share/doc/linuxpilot/docs/screenshots"
find "$pilot_stage/usr/share/doc/linuxpilot/docs" -type d -exec chmod 0755 {} +
find "$pilot_stage/usr/share/doc/linuxpilot/docs" -type f -exec chmod 0644 {} +
install -m 0644 README.md LICENSE SECURITY.md CONTRIBUTING.md IMPLEMENTATION_STATUS.md IMPLEMENTATION_PLAN.md "$pilot_stage/usr/share/doc/linuxpilot/"
install -m 0644 packaging/debian/copyright "$pilot_stage/usr/share/doc/linuxpilot/copyright"
gzip -9n < packaging/debian/changelog > "$pilot_stage/usr/share/doc/linuxpilot/changelog.gz"
gzip -9n < packaging/man/linuxpilot.8 > "$pilot_stage/usr/share/man/man8/linuxpilot.8.gz"
chmod 0644 "$pilot_stage/usr/share/doc/linuxpilot/changelog.gz" "$pilot_stage/usr/share/man/man8/linuxpilot.8.gz"
python3 scripts/generate-third-party-notices.py --output "$pilot_stage/usr/share/doc/linuxpilot/THIRD-PARTY-NOTICES"
chmod 0644 "$pilot_stage/usr/share/doc/linuxpilot/THIRD-PARTY-NOTICES"

if [[ -z "${SOURCE_DATE_EPOCH:-}" ]] && command -v git >/dev/null && git rev-parse --is-inside-work-tree >/dev/null 2>&1; then
    SOURCE_DATE_EPOCH=$(git log -1 --format=%ct 2>/dev/null || date +%s)
fi
if [[ -n "${SOURCE_DATE_EPOCH:-}" ]]; then
    export SOURCE_DATE_EPOCH
    find "$pilot_stage" -exec touch -h -d "@$SOURCE_DATE_EPOCH" {} +
fi

rpmbuild -bb \
    --target "$rpm_arch" \
    --define "_topdir $rpm_top" \
    --define "pilot_version $pilot_version" \
    --define "pilot_stage $pilot_stage" \
    --define "distro $DISTRO" \
    --define "clamp_mtime_to_source_date_epoch 1" \
    --define "use_source_date_epoch_as_buildtime 1" \
    packaging/rpm/linuxpilot.spec

built_rpm=$(find "$rpm_top/RPMS" -name "linuxpilot-${pilot_version}-1.${DISTRO}.${rpm_arch}.rpm" | head -1)
[[ -n "$built_rpm" && -f "$built_rpm" ]] || { echo "Expected RPM not found in $rpm_top/RPMS" >&2; exit 1; }

mkdir -p target/packages
pilot_out="target/packages/linuxpilot-${pilot_version}-1.${DISTRO}.${rpm_arch}.rpm"
cp -f "$built_rpm" "$pilot_out"
sha256sum "$pilot_out"
