#!/usr/bin/env bash
# Explicit opt-in disposable Debian/Ubuntu VM lifecycle verification for a
# built LinuxPilot .deb package:
#   1. Fresh install (`apt-get install -y ./linuxpilot_*.deb`)
#   2. Systemd service health (`Type=notify`, socket mode/owner, `/healthz`)
#   3. Offline SQLite backup & restore (`linuxpilot backup` / `restore --verify-only` & `--apply`)
#   4. Package upgrade / reinstall idempotency
#   5. `apt-get remove` + `apt-get purge` data-preservation contract
#
# NEVER run this script against a production or developer workstation host.
set -euo pipefail

if [[ "${LINUXPILOT_DISPOSABLE_VM_TEST:-}" != "YES_DISPOSABLE" || "${1:-}" != "--confirm-disposable-host" ]]; then
  cat >&2 <<'EOF'
Refusing to execute .deb package lifecycle tests.
This harness installs, restarts, backs up, restores, removes, and purges the
`linuxpilot` Debian package on this host.
Run ONLY inside a disposable Debian/Ubuntu VM snapshot with:
  sudo LINUXPILOT_DISPOSABLE_VM_TEST=YES_DISPOSABLE scripts/test-deb-lifecycle.sh --confirm-disposable-host <path/to/linuxpilot.deb>
EOF
  exit 2
fi

if [[ "$(id -u)" -ne 0 ]]; then
  echo "Lifecycle harness must run as root inside a disposable VM." >&2
  exit 1
fi

DEB="${2:-}"
if [[ -z "$DEB" || ! -f "$DEB" ]]; then
  echo "Usage: sudo LINUXPILOT_DISPOSABLE_VM_TEST=YES_DISPOSABLE $0 --confirm-disposable-host <linuxpilot.deb>" >&2
  exit 1
fi
DEB_ABS="$(readlink -f "$DEB")"
EXPECTED_VER="$(dpkg-deb -f "$DEB_ABS" Version)"

TMP_DIR="$(mktemp -d /tmp/linuxpilot-lifecycle-XXXX)"
chmod 0750 "$TMP_DIR"
chown root:linuxpilot "$TMP_DIR"
chmod g+ws "$TMP_DIR"
cleanup() {
  rm -rf "$TMP_DIR"
}
trap cleanup EXIT

wait_healthz() {
  local ok=0
  for _ in $(seq 40); do
    if out=$(curl -fsS http://127.0.0.1:8080/healthz 2>/dev/null); then
      if grep -Fq "\"version\":\"${EXPECTED_VER}\"" <<< "$out"; then
        ok=1
        echo "  /healthz OK: $out"
        break
      fi
    fi
    sleep 0.5
  done
  if [[ "$ok" -ne 1 ]]; then
    systemctl status linuxpilot-helper.service linuxpilot.service --no-pager || true
    echo "ERROR: /healthz did not report version ${EXPECTED_VER}." >&2
    exit 1
  fi
}

echo "[1/5] Fresh install of $DEB_ABS (version $EXPECTED_VER)..."
export DEBIAN_FRONTEND=noninteractive
apt-get install -y --allow-downgrades "$DEB_ABS"

echo "[2/5] Verify systemd services, socket permissions, manpage, notices, and /healthz..."
systemctl is-active --quiet linuxpilot-helper.service
systemctl is-active --quiet linuxpilot.service
[[ -S /run/linuxpilot/helper.sock ]]
SOCK_PERM="$(stat -c '%a %U:%G' /run/linuxpilot/helper.sock)"
echo "  helper.sock: $SOCK_PERM"
[[ "$SOCK_PERM" == "660 root:linuxpilot" ]]
[[ -f /usr/share/doc/linuxpilot/THIRD-PARTY-NOTICES ]]
[[ -f /usr/share/man/man8/linuxpilot.8.gz ]]
wait_healthz

echo "[3/5] Verify offline CLI backup and restore (--verify-only and --apply)..."
BACKUP_PATH="$TMP_DIR/state-backup.lpbackup"
sudo -u linuxpilot /usr/bin/linuxpilot backup \
  --config /etc/linuxpilot/linuxpilot.toml \
  --output "$BACKUP_PATH"
[[ -s "$BACKUP_PATH" ]]
sudo -u linuxpilot /usr/bin/linuxpilot restore \
  --config /etc/linuxpilot/linuxpilot.toml \
  --input "$BACKUP_PATH" \
  --verify-only

systemctl stop linuxpilot.service
sudo -u linuxpilot /usr/bin/linuxpilot restore \
  --config /etc/linuxpilot/linuxpilot.toml \
  --input "$BACKUP_PATH" \
  --apply
systemctl start linuxpilot.service
wait_healthz

echo "[4/5] Verify idempotent reinstall / upgrade and DB compactness..."
apt-get install -y --reinstall "$DEB_ABS"
systemctl is-active --quiet linuxpilot-helper.service
systemctl is-active --quiet linuxpilot.service
wait_healthz
DB_SIZE="$(stat -c %s /var/lib/linuxpilot/linuxpilot.db)"
echo "  Live DB size: ${DB_SIZE} bytes"
if (( DB_SIZE > 5242880 )); then
  echo "ERROR: Unexpectedly large SQLite DB on fresh install (${DB_SIZE} bytes)." >&2
  exit 1
fi

echo "[5/5] Verify apt-get remove preserves data and apt-get purge cleans config/units..."
apt-get remove -y linuxpilot
[[ -f /var/lib/linuxpilot/linuxpilot.db ]]
[[ -f /etc/linuxpilot/linuxpilot.toml ]]
apt-get purge -y linuxpilot
[[ ! -f /etc/linuxpilot/linuxpilot.toml ]]
# Debian policy / LinuxPilot postrm intentionally preserves operator data under /var/lib/linuxpilot.
[[ -d /var/lib/linuxpilot ]]

echo "Debian package lifecycle verification PASSED for LinuxPilot ${EXPECTED_VER}."
