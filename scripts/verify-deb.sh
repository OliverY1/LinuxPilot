#!/usr/bin/env bash
# Verifies Debian package quality, glibc compatibility floor, lightweight size
# budget, required documentation/licensing files, and lintian error cleanliness.
set -euo pipefail

DEB="${1:-}"
if [[ -z "$DEB" ]]; then
  DEB=$(ls target/packages/linuxpilot_*_*.deb 2>/dev/null | head -1 || true)
fi
if [[ -z "$DEB" || ! -f "$DEB" ]]; then
  echo "Usage: $0 <path-to-linuxpilot.deb>" >&2
  exit 1
fi

MAX_DEB_BYTES="${LINUXPILOT_MAX_DEB_BYTES:-4194304}"      # 4 MiB compressed .deb budget
MAX_INSTALLED_KIB="${LINUXPILOT_MAX_INSTALLED_KIB:-16384}" # 16 MiB unpacked budget
SKIP_GLIBC_CHECK="${LINUXPILOT_SKIP_GLIBC_CHECK:-0}"

size_bytes=$(stat -c %s "$DEB")
installed_kib=$(dpkg-deb -f "$DEB" Installed-Size || true)
deps=$(dpkg-deb -f "$DEB" Depends || true)
version=$(dpkg-deb -f "$DEB" Version || true)
arch=$(dpkg-deb -f "$DEB" Architecture || true)

echo "Verifying $DEB (version=$version, arch=$arch, size=${size_bytes} bytes, installed=${installed_kib} KiB)"
echo "Depends: $deps"

if (( size_bytes > MAX_DEB_BYTES )); then
  echo "ERROR: .deb size ${size_bytes} bytes exceeds lightweight budget of ${MAX_DEB_BYTES} bytes." >&2
  exit 1
fi

if [[ ! "$installed_kib" =~ ^[0-9]+$ ]] || (( installed_kib == 0 )); then
  echo "ERROR: Missing or invalid Installed-Size field: '$installed_kib'" >&2
  exit 1
fi
if (( installed_kib > MAX_INSTALLED_KIB )); then
  echo "ERROR: Installed-Size ${installed_kib} KiB exceeds lightweight budget of ${MAX_INSTALLED_KIB} KiB." >&2
  exit 1
fi

if [[ "$SKIP_GLIBC_CHECK" != "1" ]]; then
  python3 - "$deps" <<'PY'
import re, sys
deps = sys.argv[1]
m = re.search(r"libc6 \(>= ([0-9]+)\.([0-9]+)\)", deps)
assert m, f"Missing libc6 dependency in: {deps}"
ver = (int(m.group(1)), int(m.group(2)))
assert ver <= (2, 35), f"glibc floor too new for Debian 12 / Ubuntu 22.04: {ver}"
print(f"Verified glibc floor: {ver[0]}.{ver[1]} <= 2.35")
PY
fi

contents=$(dpkg-deb -c "$DEB")
for required in \
  "./usr/bin/linuxpilot" \
  "./usr/libexec/linuxpilot/linuxpilot-helper" \
  "./usr/share/doc/linuxpilot/copyright" \
  "./usr/share/doc/linuxpilot/changelog.gz" \
  "./usr/share/doc/linuxpilot/THIRD-PARTY-NOTICES" \
  "./usr/share/man/man8/linuxpilot.8.gz" \
  "./lib/systemd/system/linuxpilot.service" \
  "./lib/systemd/system/linuxpilot-helper.service"; do
  if ! grep -Fq " $required" <<< "$contents"; then
    echo "ERROR: Required file missing from .deb: $required" >&2
    exit 1
  fi
done
echo "Verified required binaries, systemd units, manpage, and licensing notices."

if command -v lintian >/dev/null 2>&1; then
  echo "Running lintian error gate..."
  lintian --no-tag-display-limit --fail-on error "$DEB"
else
  echo "WARNING: lintian not installed locally; skipping lintian check."
fi
