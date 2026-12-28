#!/usr/bin/env bash
# Verifies RPM package quality, glibc compatibility floor, lightweight size
# budget, and required binaries, systemd units, manpage, and licensing notices.
set -euo pipefail

RPM="${1:-}"
if [[ -z "$RPM" ]]; then
  RPM=$(ls target/packages/linuxpilot-*.rpm 2>/dev/null | head -1 || true)
fi
if [[ -z "$RPM" || ! -f "$RPM" ]]; then
  echo "Usage: $0 <path-to-linuxpilot.rpm>" >&2
  exit 1
fi

MAX_RPM_BYTES="${LINUXPILOT_MAX_RPM_BYTES:-4718592}"           # 4.5 MiB compressed RPM budget
MAX_INSTALLED_BYTES="${LINUXPILOT_MAX_INSTALLED_BYTES:-16777216}" # 16 MiB unpacked budget
SKIP_GLIBC_CHECK="${LINUXPILOT_SKIP_GLIBC_CHECK:-0}"

size_bytes=$(stat -c %s "$RPM")
installed_bytes=$(rpm -qp --qf '%{SIZE}' "$RPM")
version=$(rpm -qp --qf '%{VERSION}' "$RPM")
release=$(rpm -qp --qf '%{RELEASE}' "$RPM")
arch=$(rpm -qp --qf '%{ARCH}' "$RPM")
requires=$(rpm -qp --requires "$RPM")

echo "Verifying $RPM (version=$version-$release, arch=$arch, size=${size_bytes} bytes, installed=${installed_bytes} bytes)"

if (( size_bytes > MAX_RPM_BYTES )); then
  echo "ERROR: .rpm size ${size_bytes} bytes exceeds budget of ${MAX_RPM_BYTES} bytes." >&2
  exit 1
fi
if [[ ! "$installed_bytes" =~ ^[0-9]+$ ]] || (( installed_bytes == 0 )); then
  echo "ERROR: Missing or invalid RPM SIZE: '$installed_bytes'" >&2
  exit 1
fi
if (( installed_bytes > MAX_INSTALLED_BYTES )); then
  echo "ERROR: Installed size ${installed_bytes} bytes exceeds budget of ${MAX_INSTALLED_BYTES} bytes." >&2
  exit 1
fi

if [[ "$SKIP_GLIBC_CHECK" != "1" ]]; then
  default_max_glibc="2.34"
  if [[ "$release" == *suse* ]]; then
    default_max_glibc="2.38"
  fi
  max_glibc="${LINUXPILOT_MAX_GLIBC:-$default_max_glibc}"
  python3 - "$requires" "$max_glibc" <<'PY'
import re, sys
requires = sys.argv[1]
max_parts = tuple(int(p) for p in sys.argv[2].split("."))
versions = [
    (int(m.group(1)), int(m.group(2)))
    for m in re.finditer(r"GLIBC_([0-9]+)\.([0-9]+)", requires)
]
assert versions, f"Missing GLIBC symbol requirements in RPM:\n{requires}"
highest = max(versions)
assert highest <= max_parts, f"GLIBC floor {highest[0]}.{highest[1]} exceeds max {max_parts[0]}.{max_parts[1]}"
print(f"Verified RPM GLIBC floor: {highest[0]}.{highest[1]} <= {max_parts[0]}.{max_parts[1]}")
PY
fi

contents=$(rpm -qpl "$RPM")
for required in \
  "/usr/bin/linuxpilot" \
  "/usr/libexec/linuxpilot/linuxpilot-helper" \
  "/usr/share/doc/linuxpilot/copyright" \
  "/usr/share/doc/linuxpilot/changelog.gz" \
  "/usr/share/doc/linuxpilot/THIRD-PARTY-NOTICES" \
  "/usr/lib/systemd/system/linuxpilot.service" \
  "/usr/lib/systemd/system/linuxpilot-helper.service" \
  "/etc/pam.d/linuxpilot" \
  "/etc/linuxpilot/linuxpilot.toml"; do
  if ! grep -Fxq "$required" <<< "$contents"; then
    echo "ERROR: Required file missing from .rpm: $required" >&2
    exit 1
  fi
done
if ! grep -Eq '^/usr/share/man/man8/linuxpilot\.8(\.(gz|xz|zst))?$' <<< "$contents"; then
  echo "ERROR: Manpage missing from .rpm" >&2
  exit 1
fi
echo "Verified required binaries, systemd units, PAM config, manpage, and licensing notices."
