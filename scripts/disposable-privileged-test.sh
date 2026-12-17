#!/usr/bin/env bash
set -euo pipefail

# Explicit opt-in disposable VM integration harness for LinuxPilot's helper.
# It signs in through real PAM, then exercises root operations end to end.
# NEVER run this script against a production or developer workstation host.
if [[ "${LINUXPILOT_DISPOSABLE_VM_TEST:-}" != "YES_DISPOSABLE" || "${1:-}" != "--confirm-disposable-host" ]]; then
    cat >&2 <<'EOF'
Refusing to execute privileged OS mutation tests.
This harness creates/modifies/deletes OS fixture accounts, groups, and processes,
changes membership of the sudo group and may install /etc/pam.d/linuxpilot.
Run ONLY inside a disposable Debian VM snapshot with:
  sudo LINUXPILOT_DISPOSABLE_VM_TEST=YES_DISPOSABLE scripts/disposable-privileged-test.sh --confirm-disposable-host
EOF
    exit 2
fi

if [[ "$(id -u)" -ne 0 ]]; then
    echo "Privileged integration harness must run as root inside a disposable VM." >&2
    exit 1
fi

cd "$(dirname "$0")/.."
HELPER_BIN="${HELPER_BIN:-target/debug/linuxpilot-helper}"
if [[ ! -x "$HELPER_BIN" ]]; then
    echo "Build the helper binary first: cargo build -p linuxpilot-helper" >&2
    exit 1
fi
getent group sudo >/dev/null || { echo "The sudo group does not exist on this system." >&2; exit 1; }

STAGE=$(mktemp -d /run/linuxpilot-disposable-XXXX)
chmod 0755 "$STAGE"
chown root:root "$STAGE"
API_UID=$(id -u nobody)
API_GID=$(id -g nobody)
install -d -o "$API_UID" -g "$API_GID" -m 0700 "$STAGE/files"

SUFFIX="$(tr -dc 'a-z0-9' </dev/urandom | head -c 6)"
FIX_ADMIN="lpadm_${SUFFIX}"
FIX_PLAIN="lpusr_${SUFFIX}"
FIX_USER="lpfix_${SUFFIX}"
FIX_GROUP="lpgrp_${SUFFIX}"
ADMIN_PASSWORD="$(tr -dc 'A-Za-z0-9' </dev/urandom | head -c 24)"
PLAIN_PASSWORD="$(tr -dc 'A-Za-z0-9' </dev/urandom | head -c 24)"
POLICY="$STAGE/helper.toml"
SOCKET="$STAGE/helper.sock"
PAM_SERVICE=/etc/pam.d/linuxpilot
INSTALLED_PAM=""
HELPER_PID=""

cleanup() {
    set +e
    [[ -n "$HELPER_PID" ]] && kill "$HELPER_PID" 2>/dev/null
    for account in "$FIX_USER" "$FIX_PLAIN" "$FIX_ADMIN"; do
        userdel --remove "$account" 2>/dev/null
    done
    groupdel "$FIX_GROUP" 2>/dev/null
    [[ -n "$INSTALLED_PAM" ]] && rm -f "$PAM_SERVICE"
    rm -rf "$STAGE"
}
trap cleanup EXIT

if [[ ! -e "$PAM_SERVICE" ]]; then
    install -m 0644 packaging/pam/linuxpilot "$PAM_SERVICE"
    INSTALLED_PAM=1
fi

# Two sign-in fixtures: one server administrator and one regular account.
useradd --create-home --shell /bin/bash --groups sudo "$FIX_ADMIN"
useradd --create-home --shell /bin/bash "$FIX_PLAIN"
printf '%s:%s\n%s:%s\n' "$FIX_ADMIN" "$ADMIN_PASSWORD" "$FIX_PLAIN" "$PLAIN_PASSWORD" | chpasswd

cat >"$POLICY" <<EOF
api_uid = $API_UID
file_root = "$STAGE/files"
services = []
socket = "$SOCKET"
EOF
chmod 0600 "$POLICY"
chown root:root "$POLICY"

"$HELPER_BIN" "$POLICY" &
HELPER_PID=$!
for _ in $(seq 50); do [[ -S "$SOCKET" ]] && break; sleep 0.1; done
if ! kill -0 "$HELPER_PID" 2>/dev/null || [[ ! -S "$SOCKET" ]]; then
    echo "Helper failed to start for the disposable integration run." >&2
    exit 1
fi

# Passwords travel through the environment of this root-only process, never argv.
FIX_ADMIN_PASSWORD="$ADMIN_PASSWORD" FIX_PLAIN_PASSWORD="$PLAIN_PASSWORD" \
python3 -I - "$FIX_ADMIN" "$FIX_PLAIN" "$FIX_USER" "$FIX_GROUP" "$STAGE/files" "$API_UID" "$SOCKET" <<'PY'
import grp, json, os, pwd, subprocess, sys

admin, plain, fix_user, fix_group, files_dir, api_uid, sock_path = sys.argv[1:8]
api_uid = int(api_uid)
api_gid = pwd.getpwuid(api_uid).pw_gid
admin_password = os.environ.pop("FIX_ADMIN_PASSWORD")
plain_password = os.environ.pop("FIX_PLAIN_PASSWORD")

CLIENT = (
    "import os, socket, sys\n"
    "os.setgroups([]); os.setgid(%d); os.setuid(%d)\n"
    "s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)\n"
    "s.connect(%r)\n"
    "s.sendall(sys.stdin.buffer.read())\n"
    "data = b''\n"
    "while not data.endswith(b'\\n'):\n"
    "    chunk = s.recv(65536)\n"
    "    if not chunk: break\n"
    "    data += chunk\n"
    "print(data.decode().strip())\n"
) % (api_gid, api_uid, sock_path)

def send(request):
    """Talk to the helper as the API account would."""
    payload = json.dumps(request) + "\n"
    out = subprocess.check_output(["python3", "-I", "-c", CLIENT], input=payload, text=True, timeout=60)
    return json.loads(out)

def sign_in(username, password, elevate=True):
    return send({"request": "authenticate", "username": username, "password": password, "elevate": elevate})

def operate(token, operation):
    return send({"request": "operate", "token": token, "operation": operation})

def members(group):
    return grp.getgrnam(group).gr_mem

# Sign-in through PAM.
assert sign_in(admin, "wrong-password")["code"] == "authentication_failed"
assert sign_in("root", "irrelevant")["code"] == "authentication_failed"
assert sign_in("nobody", "irrelevant")["code"] == "authentication_failed"
limited = sign_in(plain, plain_password)
assert limited["ok"] and limited["data"].get("admin_token") is None, limited
assert not limited["data"]["identity"]["can_administer"]
assert send({"request": "elevate", "username": plain, "password": plain_password})["code"] == "not_administrator"

signed_in = sign_in(admin, admin_password)
assert signed_in["ok"], signed_in
token = signed_in["data"]["admin_token"]
assert token and len(token) == 64
assert send({"request": "validate", "token": token})["ok"]

# Forged tokens never reach an operation.
forged = operate("0" * 64, {"operation": "create_user", "username": fix_user})
assert forged["code"] == "admin_session_invalid", forged

# Account, group and file operations with a live administrative session.
assert operate(token, {"operation": "create_user", "username": fix_user})["ok"]
assert operate(token, {"operation": "create_group", "name": fix_group})["ok"]
assert operate(token, {"operation": "group_member", "group": fix_group, "username": fix_user, "add": True})["ok"]
assert operate(token, {"operation": "modify_user", "username": fix_user, "shell": "/bin/false", "comment": "Disposable fixture"})["ok"]
assert operate(token, {"operation": "lock_user", "username": fix_user, "locked": True})["ok"]
assert operate(token, {"operation": "lock_user", "username": fix_user, "locked": False})["ok"]
assert operate(token, {"operation": "set_password", "username": fix_user, "password": "disposable-fixture-password"})["ok"]

target_file = os.path.join(files_dir, "sample.txt")
with open(target_file, "w", encoding="utf-8") as fh:
    fh.write("disposable")
os.chown(target_file, api_uid, api_gid)
assert operate(token, {"operation": "chmod", "path": "sample.txt", "mode": 0o640})["ok"]
fix_pw = pwd.getpwnam(fix_user)
assert operate(token, {"operation": "chown", "path": "sample.txt", "uid": fix_pw.pw_uid, "gid": grp.getgrnam(fix_group).gr_gid})["ok"]

# Recursive chmod/chown (0.14.0+) with symlink refusal.
rec_dir = os.path.join(files_dir, "rec_tree")
rec_sub = os.path.join(rec_dir, "sub")
os.makedirs(rec_sub, exist_ok=True)
rec_file = os.path.join(rec_sub, "leaf.txt")
with open(rec_file, "w", encoding="utf-8") as fh:
    fh.write("recursive")
for p in (rec_dir, rec_sub, rec_file):
    os.chown(p, api_uid, api_gid)
assert operate(token, {"operation": "chmod", "path": "rec_tree", "mode": 0o640, "recursive": True})["ok"]
assert (os.stat(rec_file).st_mode & 0o777) == 0o640
assert (os.stat(rec_sub).st_mode & 0o777) == 0o750  # directories derive +x where read is set
assert operate(token, {"operation": "chown", "path": "rec_tree", "uid": fix_pw.pw_uid, "gid": grp.getgrnam(fix_group).gr_gid, "recursive": True})["ok"]
assert os.stat(rec_file).st_uid == fix_pw.pw_uid
sym_path = os.path.join(rec_sub, "escape.link")
os.symlink("/etc/passwd", sym_path)
assert not operate(token, {"operation": "chmod", "path": "rec_tree", "mode": 0o600, "recursive": True})["ok"]
os.unlink(sym_path)

# User-scoped home-directory filesystem (0.15.0+) and RootFs non-root guard (0.17.0+).
assert send({"request": "user_fs", "token": token, "action": {"action": "list", "path": "."}})["ok"]
write_res = send({"request": "user_fs", "token": token, "action": {"action": "write", "path": "lp-disposable.txt", "content": "home-ok", "create_only": True}})
assert write_res["ok"], write_res
read_res = send({"request": "user_fs", "token": token, "action": {"action": "read", "path": "lp-disposable.txt"}})
assert read_res["ok"] and read_res["data"]["content"] == "home-ok", read_res
assert not send({"request": "user_fs", "token": token, "action": {"action": "read", "path": "../etc/passwd"}})["ok"]
assert send({"request": "user_fs", "token": token, "action": {"action": "delete", "path": "lp-disposable.txt"}})["ok"]
# Non-root administrators must never access RootFs (UID 0 only).
assert not send({"request": "root_fs", "token": token, "action": {"action": "list", "path": "."}})["ok"]

# Read-only status & persistent network profile preview endpoints (0.12.0-0.17.2).
for req in ("status", "network_status", "network_profiles", "firewall_status", "ssh_status", "storage_status", "scheduler_status"):
    res = send({"request": req})
    assert res["ok"], (req, res)
preview = send({
    "request": "network_profile_preview",
    "backend": "systemd_networkd",
    "profile": {
        "interface": "eth0",
        "dhcp4": False,
        "dhcp6": False,
        "addresses": ["192.0.2.10/24"],
        "gateway4": "192.0.2.1",
        "nameservers": ["1.1.1.1"],
        "search_domains": [],
    },
})
assert preview["ok"] and preview["data"]["file_path"] == "/etc/systemd/network/00-linuxpilot-eth0.network", preview

# Boundaries that hold even for administrators.
assert not operate(token, {"operation": "service", "name": "ssh.service", "action": "restart"})["ok"]
assert not operate(token, {"operation": "lock_user", "username": "root", "locked": True})["ok"]
assert not operate(token, {"operation": "group_member", "group": "sudo", "username": fix_user, "add": True})["ok"]
assert fix_user not in members("sudo")

# The server administrator switch, and no self-removal.
assert operate(token, {"operation": "set_administrator", "username": plain, "enabled": True})["ok"]
assert plain in members("sudo")
assert sign_in(plain, plain_password)["data"]["admin_token"]
assert operate(token, {"operation": "set_administrator", "username": plain, "enabled": False})["ok"]
assert plain not in members("sudo")
assert not operate(token, {"operation": "set_administrator", "username": admin, "enabled": False})["ok"]
assert admin in members("sudo")

# Signals reach only the fixture's own processes.
proc = subprocess.Popen(["/bin/sleep", "30"], user=fix_pw.pw_uid, group=fix_pw.pw_gid)
try:
    stat_txt = open(f"/proc/{proc.pid}/stat", encoding="utf-8").read().rsplit(")", 1)[1].split()
    ticks = int(stat_txt[19])
    btime = int([l.split()[1] for l in open("/proc/stat") if l.startswith("btime ")][0])
    start_time = btime + ticks // os.sysconf("SC_CLK_TCK")
    assert operate(token, {"operation": "signal", "pid": proc.pid, "start_time": start_time, "signal": "terminate"})["ok"]
    proc.wait(timeout=5)
finally:
    if proc.poll() is None:
        proc.kill()

assert operate(token, {"operation": "group_member", "group": fix_group, "username": fix_user, "add": False})["ok"]
assert operate(token, {"operation": "delete_user", "username": fix_user, "remove_home": True})["ok"]
assert operate(token, {"operation": "delete_group", "name": fix_group})["ok"]

# Leaving sudo ends administrative access at once, without a new sign-in.
subprocess.run(["/usr/bin/gpasswd", "--delete", admin, "sudo"], check=True, capture_output=True)
assert send({"request": "validate", "token": token})["code"] == "admin_session_invalid"
assert operate(token, {"operation": "create_group", "name": fix_group})["code"] == "admin_session_invalid"
subprocess.run(["/usr/bin/gpasswd", "--add", admin, "sudo"], check=True, capture_output=True)

# Revoked tokens stay revoked.
again = sign_in(admin, admin_password)["data"]["admin_token"]
assert send({"request": "revoke", "token": again})["ok"]
assert send({"request": "validate", "token": again})["code"] == "admin_session_invalid"
print("Disposable privileged integration suite PASSED.")
PY
