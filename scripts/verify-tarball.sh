#!/usr/bin/env bash
# Verifies universal Linux tarball size budget, required files, and installer script syntax.
set -euo pipefail

TARBALL="${1:-}"
if [[ -z "$TARBALL" ]]; then
  TARBALL=$(ls target/packages/linuxpilot_*_linux_*.tar.gz 2>/dev/null | head -1 || true)
fi
if [[ -z "$TARBALL" || ! -f "$TARBALL" ]]; then
  echo "Usage: $0 <path-to-linuxpilot-tarball.tar.gz>" >&2
  exit 1
fi

MAX_BYTES="${LINUXPILOT_MAX_TARBALL_BYTES:-5767168}" # 5.5 MiB gzipped tarball budget
size_bytes=$(stat -c %s "$TARBALL")
echo "Verifying $TARBALL (size=${size_bytes} bytes)"

if (( size_bytes > MAX_BYTES )); then
  echo "ERROR: Tarball size ${size_bytes} bytes exceeds budget of ${MAX_BYTES} bytes." >&2
  exit 1
fi

contents=$(tar -tzf "$TARBALL")
prefix=$(head -1 <<< "$contents" | cut -d/ -f1)
for required in \
  "bin/linuxpilot" \
  "libexec/linuxpilot-helper" \
  "share/linuxpilot/web/index.html" \
  "share/linuxpilot/helper.toml.example" \
  "share/doc/linuxpilot/copyright" \
  "share/doc/linuxpilot/changelog.gz" \
  "share/doc/linuxpilot/THIRD-PARTY-NOTICES" \
  "share/man/man8/linuxpilot.8.gz" \
  "etc/linuxpilot/linuxpilot.toml" \
  "pam/linuxpilot.debian" \
  "pam/linuxpilot.redhat" \
  "pam/linuxpilot.suse" \
  "systemd/linuxpilot.service" \
  "systemd/linuxpilot-helper.service" \
  "install.sh" \
  "uninstall.sh"; do
  if ! grep -Fxq "${prefix}/${required}" <<< "$contents"; then
    echo "ERROR: Required file missing from tarball: ${prefix}/${required}" >&2
    exit 1
  fi
done

tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
tar -xzf "$TARBALL" -C "$tmp" "${prefix}/install.sh" "${prefix}/uninstall.sh"
bash -n "$tmp/${prefix}/install.sh"
bash -n "$tmp/${prefix}/uninstall.sh"
if grep -Fq "cp -a" "$tmp/${prefix}/install.sh"; then
  echo "ERROR: install.sh must not use 'cp -a' (preserves unprivileged extractor UID/GID)." >&2
  exit 1
fi
grep -Fq "chown -R root:root /usr/share/linuxpilot" "$tmp/${prefix}/install.sh"
echo "Verified tarball layout, root ownership enforcement, PAM templates, units, notices, and installer syntax."
