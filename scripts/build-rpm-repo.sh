#!/usr/bin/env bash
set -euo pipefail

# Build a static YUM/DNF/Zypper RPM repository from one or more .rpm packages.
# Usage:
#   scripts/build-rpm-repo.sh --out DIR [--gpg-key KEY_ID] pkg1.rpm [pkg2.rpm ...]

OUT_DIR=""
GPG_KEY="${GPG_KEY_ID:-}"
RPMS=()

while [[ $# -gt 0 ]]; do
    case "$1" in
        --out) OUT_DIR="$2"; shift 2 ;;
        --gpg-key) GPG_KEY="$2"; shift 2 ;;
        -h|--help)
            echo "Usage: $0 --out DIR [--gpg-key KEY_ID] pkg1.rpm [pkg2.rpm ...]"
            exit 0
            ;;
        *.rpm) RPMS+=("$1"); shift ;;
        *) echo "Unknown argument: $1" >&2; exit 2 ;;
    esac
done

[[ -n "$OUT_DIR" && ${#RPMS[@]} -gt 0 ]] || {
    echo "Usage: $0 --out DIR [--gpg-key KEY_ID] pkg1.rpm [pkg2.rpm ...]" >&2
    exit 2
}
command -v createrepo_c >/dev/null || { echo "Install createrepo_c to build RPM repository metadata." >&2; exit 1; }

mkdir -p "$OUT_DIR/packages"
for rpm_file in "${RPMS[@]}"; do
    [[ -f "$rpm_file" ]] || { echo "Missing package: $rpm_file" >&2; exit 1; }
    cp -f "$rpm_file" "$OUT_DIR/packages/"
done

createrepo_c --quiet "$OUT_DIR"

if [[ -n "$GPG_KEY" ]]; then
    command -v gpg >/dev/null || { echo "gpg is required when --gpg-key is set" >&2; exit 1; }
    gpg --batch --yes --pinentry-mode loopback --local-user "$GPG_KEY" \
        --armor --detach-sign --output "$OUT_DIR/repodata/repomd.xml.asc" \
        "$OUT_DIR/repodata/repomd.xml"
    gpg --batch --yes --armor --export "$GPG_KEY" > "$OUT_DIR/linuxpilot-rpm-key.asc"
    echo "Signed RPM repomd.xml with GPG key $GPG_KEY."
fi
echo "Generated RPM repository metadata in $OUT_DIR."
