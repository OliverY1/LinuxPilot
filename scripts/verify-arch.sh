#!/usr/bin/env bash
# Verifies Arch Linux .pkg.tar.zst package size budget, metadata, and required files.
set -euo pipefail

PKG="${1:-}"
if [[ -z "$PKG" ]]; then
  PKG=$(ls target/packages/linuxpilot-*.pkg.tar.zst 2>/dev/null | head -1 || true)
fi
if [[ -z "$PKG" || ! -f "$PKG" ]]; then
  echo "Usage: $0 <path-to-linuxpilot.pkg.tar.zst>" >&2
  exit 1
fi

MAX_PKG_BYTES="${LINUXPILOT_MAX_ARCH_BYTES:-5242880}" # 5 MiB compressed zst budget
size_bytes=$(stat -c %s "$PKG")
echo "Verifying $PKG (size=${size_bytes} bytes)"

if (( size_bytes > MAX_PKG_BYTES )); then
  echo "ERROR: Arch package size ${size_bytes} bytes exceeds budget of ${MAX_PKG_BYTES} bytes." >&2
  exit 1
fi

contents=$(tar --zstd -tf "$PKG")
for required in \
  ".PKGINFO" \
  ".INSTALL" \
  "usr/bin/linuxpilot" \
  "usr/libexec/linuxpilot/linuxpilot-helper" \
  "usr/share/doc/linuxpilot/copyright" \
  "usr/share/doc/linuxpilot/changelog.gz" \
  "usr/share/doc/linuxpilot/THIRD-PARTY-NOTICES" \
  "usr/share/licenses/linuxpilot/LICENSE" \
  "usr/share/man/man8/linuxpilot.8.gz" \
  "usr/lib/systemd/system/linuxpilot.service" \
  "usr/lib/systemd/system/linuxpilot-helper.service" \
  "etc/pam.d/linuxpilot" \
  "etc/linuxpilot/linuxpilot.toml"; do
  if ! grep -Fxq "$required" <<< "$contents"; then
    echo "ERROR: Required file missing from Arch package: $required" >&2
    exit 1
  fi
done
echo "Verified Arch package metadata, binaries, systemd units, PAM config, manpage, and notices."
