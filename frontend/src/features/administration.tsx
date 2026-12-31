import { useState, type FormEvent } from "react";
import { useQuery } from "@tanstack/react-query";
import { Link } from "react-router-dom";
import {
  Plus,
  LockKeyhole,
  Unlock,
  RotateCw,
  Play,
  Square,
  KeyRound,
  Pencil,
  Trash2,
  CalendarClock,
  KeySquare,
  ShieldCheck,
  ShieldOff,
} from "lucide-react";
import { api } from "../services/api";
import type {
  Process,
  LinuxUser,
  Group,
  Service,
  SshKeyEntry,
} from "../types/api";
import { useAllowed, Allowed, useSession } from "../app/context";
import { useActions, Modal } from "../components/dialog";
import { Button } from "../components/ui/button";
import {
  DataTable,
  Loading,
  Failure,
  bytes,
  Badge,
  Notice,
} from "../components/common";
export function Processes() {
  const query = useQuery({
    queryKey: ["processes"],
    queryFn: () => api<Process[]>("/processes"),
    refetchInterval: 5000,
  });
  const { confirm } = useActions();
  const allowed = useAllowed("processes.manage");
  const [detail, setDetail] = useState<Process | null>(null);
  if (query.isPending) return <Loading />;
  if (query.error) return <Failure error={query.error} />;
  return (
    <>
      <Notice>
        CPU is measured per logical core. Signals require an OS grant and a
        matching process start time; PID 1, root, system, and LinuxPilot
        processes are protected.
      </Notice>
      <DataTable
        rows={query.data}
        label="processes"
        columns={[
          { key: "pid", label: "PID", value: (p) => p.pid },
          {
            key: "name",
            label: "Name",
            render: (p) => (
              <button className="text-button" onClick={() => setDetail(p)}>
                {p.name}
              </button>
            ),
          },
          {
            key: "user",
            label: "User",
            value: (p) => p.uid ?? p.user ?? "",
            render: (p) =>
              p.username && p.uid !== null && p.uid !== undefined
                ? `${p.username} (${p.uid})`
                : (p.user ?? "—"),
          },
          {
            key: "cpu",
            label: "CPU",
            value: (p) => p.cpu,
            render: (p) => `${p.cpu.toFixed(1)}%`,
          },
          {
            key: "memory",
            label: "Memory",
            value: (p) => p.memory,
            render: (p) => bytes(p.memory),
          },
          {
            key: "status",
            label: "State",
            render: (p) => <Badge>{p.status}</Badge>,
          },
          {
            key: "actions",
            label: "Actions",
            render: (p) => {
              const uid = p.uid ?? Number(p.user);
              const protectedProc =
                p.pid <= 1 ||
                !Number.isFinite(uid) ||
                uid < 1000 ||
                uid >= 65534 ||
                p.username === "linuxpilot";
              return (
                <div className="row-actions">
                  <Button
                    size="sm"
                    variant="outline"
                    disabled={!allowed || protectedProc}
                    onClick={() =>
                      confirm({
                        operation: {
                          operation: "signal",
                          pid: p.pid,
                          start_time: p.start_time,
                          signal: "terminate",
                        },
                        title: "Terminate process",
                        target: String(p.pid),
                        consequences: `Send SIGTERM to ${p.name}. Unsaved work or active requests may be lost.`,
                      })
                    }
                  >
                    Terminate
                  </Button>
                  <Button
                    size="sm"
                    variant="ghost"
                    disabled={!allowed || protectedProc}
                    onClick={() =>
                      confirm({
                        operation: {
                          operation: "signal",
                          pid: p.pid,
                          start_time: p.start_time,
                          signal: "kill",
                        },
                        title: "Force terminate process",
                        target: String(p.pid),
                        consequences: `Send SIGKILL to ${p.name}. The process cannot clean up; data may be lost.`,
                      })
                    }
                  >
                    Kill
                  </Button>
                </div>
              );
            },
          },
        ]}
      />
      <Modal
        open={!!detail}
        onOpenChange={(o) => {
          if (!o) setDetail(null);
        }}
        title={detail?.name ?? "Process"}
        description="Process details from the shared collector."
      >
        {detail && (
          <dl className="details-list">
            <div>
              <dt>PID</dt>
              <dd>{detail.pid}</dd>
            </div>
            <div>
              <dt>Name</dt>
              <dd>{detail.name}</dd>
            </div>
            <div>
              <dt>User</dt>
              <dd>
                {detail.username &&
                detail.uid !== null &&
                detail.uid !== undefined
                  ? `${detail.username} (UID ${detail.uid})`
                  : (detail.user ?? "Unavailable")}
              </dd>
            </div>
            <div>
              <dt>CPU</dt>
              <dd>{detail.cpu.toFixed(1)}%</dd>
            </div>
            <div>
              <dt>Memory</dt>
              <dd>{bytes(detail.memory)}</dd>
            </div>
            <div>
              <dt>State</dt>
              <dd>{detail.status}</dd>
            </div>
            <div>
              <dt>Started</dt>
              <dd>
                {detail.start_time > 0
                  ? new Date(detail.start_time * 1000).toLocaleString()
                  : "Unavailable"}
              </dd>
            </div>
          </dl>
        )}
      </Modal>
    </>
  );
}
export function Users() {
  const q = useQuery({
    queryKey: ["users"],
    queryFn: () => api<LinuxUser[]>("/users"),
  });
  const { confirm } = useActions();
  const [create, setCreate] = useState(false),
    [password, setPassword] = useState<string | null>(null),
    [editUser, setEditUser] = useState<LinuxUser | null>(null),
    [expiryUser, setExpiryUser] = useState<string | null>(null),
    [expiryDate, setExpiryDate] = useState(""),
    [sshUser, setSshUser] = useState<string | null>(null),
    [newSshKey, setNewSshKey] = useState(""),
    [sshKeyError, setSshKeyError] = useState(""),
    [deleteUser, setDeleteUser] = useState<string | null>(null),
    [removeHome, setRemoveHome] = useState(false);
  const canModify = useAllowed("users.modify"),
    canDelete = useAllowed("users.delete"),
    { auth } = useSession();
  const sshKeys = useQuery({
    queryKey: ["ssh-keys", sshUser],
    queryFn: () =>
      api<{ keys: SshKeyEntry[] }>(
        `/users/${encodeURIComponent(sshUser!)}/ssh-keys`,
      ),
    enabled: !!sshUser,
    retry: false,
  });
  if (q.isPending) return <Loading />;
  if (q.error) return <Failure error={q.error} />;
  function createUser(e: FormEvent<HTMLFormElement>) {
    e.preventDefault();
    const username = String(new FormData(e.currentTarget).get("name"));
    setCreate(false);
    confirm({
      operation: { operation: "create_user", username },
      title: "Create Linux user",
      target: username,
      consequences:
        "Create a regular account and home directory with the nologin shell. Give it a login shell and a password before it can sign in to LinuxPilot.",
    });
  }
  function modifyUser(e: FormEvent<HTMLFormElement>) {
    e.preventDefault();
    if (!editUser) return;
    const f = new FormData(e.currentTarget);
    const shell = String(f.get("shell") ?? "").trim();
    const comment = String(f.get("comment") ?? "").trim();
    const target = editUser.name;
    setEditUser(null);
    confirm({
      operation: {
        operation: "modify_user",
        username: target,
        ...(shell ? { shell } : {}),
        ...(comment !== editUser.description ? { comment } : {}),
      },
      title: "Modify Linux account",
      target,
      consequences:
        "Update the account shell and/or description in /etc/passwd via usermod.",
    });
  }
  function reset(e: FormEvent<HTMLFormElement>) {
    e.preventDefault();
    const value = String(new FormData(e.currentTarget).get("password"));
    const username = password!;
    setPassword(null);
    confirm({
      operation: { operation: "set_password", username, password: value },
      title: "Reset Linux password",
      target: username,
      consequences:
        "Replace the OS account password. Existing authenticated sessions are not terminated.",
    });
  }
  return (
    <>
      <div className="section-toolbar">
        <Notice>
          These Linux accounts sign in to LinuxPilot. Server administrators
          (members of the <code>{auth.admin_group ?? "sudo"}</code> group) can
          turn on administrative access. Password hashes are never read or
          returned.
        </Notice>
        <Allowed permission="users.create">
          <Button onClick={() => setCreate(true)}>
            <Plus size={16} />
            Create user
          </Button>
        </Allowed>
      </div>
      <DataTable
        rows={q.data}
        label="users"
        columns={[
          {
            key: "name",
            label: "Account",
            render: (u) => (
              <div className="name-cell">
                <div>
                  <strong>{u.name}</strong>
                  <small>{u.description || "—"}</small>
                </div>
              </div>
            ),
          },
          { key: "uid", label: "UID", value: (u) => u.uid },
          { key: "gid", label: "GID", value: (u) => u.gid },
          {
            key: "system",
            label: "Type",
            render: (u) => (
              <Badge tone={u.system ? "neutral" : "good"}>
                {u.system ? "System" : "Regular"}
              </Badge>
            ),
          },
          {
            key: "administrator",
            label: "Server administrator",
            value: (u) => (u.administrator ? 1 : 0),
            render: (u) =>
              u.administrator ? <Badge tone="good">Administrator</Badge> : "—",
          },
          { key: "shell", label: "Shell" },
          { key: "home", label: "Home directory" },
          {
            key: "actions",
            label: "Actions",
            render: (u) => (
              <div className="row-actions">
                <Button
                  aria-label={
                    u.administrator
                      ? `Remove administrator rights from ${u.name}`
                      : `Make ${u.name} a server administrator`
                  }
                  title={
                    u.name === auth.username && u.administrator
                      ? "You cannot remove your own administrator rights"
                      : u.administrator
                        ? "Remove server administrator rights"
                        : "Make server administrator"
                  }
                  variant="ghost"
                  size="sm"
                  disabled={
                    !canModify ||
                    u.system ||
                    (u.administrator && u.name === auth.username)
                  }
                  onClick={() =>
                    confirm({
                      operation: {
                        operation: "set_administrator",
                        username: u.name,
                        enabled: !u.administrator,
                      },
                      title: u.administrator
                        ? "Remove server administrator"
                        : "Make server administrator",
                      target: u.name,
                      consequences: u.administrator
                        ? `Remove ${u.name} from the ${auth.admin_group ?? "sudo"} group. Their administrative access in LinuxPilot ends at once; sudo sessions already open on the server are not ended.`
                        : `Add ${u.name} to the ${auth.admin_group ?? "sudo"} group. They can then use sudo and turn on administrative access in LinuxPilot: full control of this server.`,
                    })
                  }
                >
                  {u.administrator ? (
                    <ShieldOff size={15} />
                  ) : (
                    <ShieldCheck size={15} />
                  )}
                </Button>
                <Button
                  title="Lock password login; keys and existing sessions remain active"
                  aria-label={`Lock ${u.name}`}
                  variant="ghost"
                  size="sm"
                  disabled={!canModify || u.system}
                  onClick={() =>
                    confirm({
                      operation: {
                        operation: "lock_user",
                        username: u.name,
                        locked: true,
                      },
                      title: "Lock password login",
                      target: u.name,
                      consequences:
                        "Lock the account password. SSH keys and existing sessions remain usable; this is not a full account suspension.",
                    })
                  }
                >
                  <LockKeyhole size={15} />
                </Button>
                <Button
                  aria-label={`Unlock ${u.name}`}
                  title="Unlock account password"
                  variant="ghost"
                  size="sm"
                  disabled={!canModify || u.system}
                  onClick={() =>
                    confirm({
                      operation: {
                        operation: "lock_user",
                        username: u.name,
                        locked: false,
                      },
                      title: "Unlock password login",
                      target: u.name,
                      consequences:
                        "Unlock the existing password hash when supported by usermod. The OS may reject an account without a password.",
                    })
                  }
                >
                  <Unlock size={15} />
                </Button>
                <Button
                  aria-label={`Reset password for ${u.name}`}
                  title="Reset password"
                  variant="ghost"
                  size="sm"
                  disabled={!canModify || u.system}
                  onClick={() => setPassword(u.name)}
                >
                  <KeyRound size={15} />
                </Button>
                <Button
                  aria-label={`Edit profile for ${u.name}`}
                  title="Edit shell or description"
                  variant="ghost"
                  size="sm"
                  disabled={!canModify || u.system}
                  onClick={() => setEditUser(u)}
                >
                  <Pencil size={15} />
                </Button>
                <Button
                  aria-label={`Set expiration for ${u.name}`}
                  title="Set or clear account expiration"
                  variant="ghost"
                  size="sm"
                  disabled={!canModify || u.system}
                  onClick={() => {
                    setExpiryDate("");
                    setExpiryUser(u.name);
                  }}
                >
                  <CalendarClock size={15} />
                </Button>
                <Button
                  aria-label={`SSH keys for ${u.name}`}
                  title="Manage SSH authorized keys"
                  variant="ghost"
                  size="sm"
                  disabled={!canModify || u.system}
                  onClick={() => {
                    setNewSshKey("");
                    setSshUser(u.name);
                  }}
                >
                  <KeySquare size={15} />
                </Button>
                <Button
                  aria-label={`Delete user ${u.name}`}
                  title="Delete regular Linux user"
                  variant="ghost"
                  size="sm"
                  disabled={!canDelete || u.system || u.name === "linuxpilot"}
                  onClick={() => {
                    setRemoveHome(false);
                    setDeleteUser(u.name);
                  }}
                >
                  <Trash2 size={15} />
                </Button>
              </div>
            ),
          },
        ]}
      />
      <Modal
        open={create}
        onOpenChange={setCreate}
        title="Create Linux user"
        description="The helper creates a regular account with a home directory and no interactive login shell."
      >
        <form onSubmit={createUser}>
          <label>
            Username
            <input
              name="name"
              required
              pattern="[a-z][a-z0-9_\-]{0,31}"
              maxLength={32}
            />
          </label>
          <Button>Review change</Button>
        </form>
      </Modal>
      <Modal
        open={expiryUser !== null}
        onOpenChange={(v) => {
          if (!v) setExpiryUser(null);
        }}
        title={
          expiryUser
            ? `Account expiration: ${expiryUser}`
            : "Account expiration"
        }
        description="Set a YYYY-MM-DD account expiration date or leave blank to clear expiration."
      >
        {expiryUser && (
          <form
            onSubmit={(e) => {
              e.preventDefault();
              const username = expiryUser;
              const date = expiryDate.trim();
              setExpiryUser(null);
              confirm({
                operation: {
                  operation: "set_user_expiry",
                  username,
                  ...(date ? { expire_date: date } : {}),
                },
                title: date
                  ? "Set account expiration"
                  : "Clear account expiration",
                target: username,
                consequences: date
                  ? `Expire ${username} on ${date} via usermod --expiredate.`
                  : `Remove any account expiration date for ${username}.`,
              });
            }}
          >
            <label>
              Expiration date (YYYY-MM-DD)
              <input
                type="date"
                value={expiryDate}
                onChange={(e) => setExpiryDate(e.target.value)}
              />
              <small>Leave empty to clear account expiration.</small>
            </label>
            <div className="form-actions">
              <Button
                type="button"
                variant="outline"
                onClick={() => setExpiryDate("")}
              >
                Clear date
              </Button>
              <Button type="submit">Review change</Button>
            </div>
          </form>
        )}
      </Modal>
      <Modal
        open={sshUser !== null}
        onOpenChange={(v) => {
          if (!v) {
            setSshUser(null);
            setSshKeyError("");
          }
        }}
        title={
          sshUser ? `SSH authorized keys: ${sshUser}` : "SSH authorized keys"
        }
        description="Managed directly through the privileged helper for regular, non-privileged users. Options like command= are rejected."
      >
        {sshUser && (
          <>
            {sshKeys.isPending ? (
              <Loading />
            ) : sshKeys.error ? (
              <Failure
                error={sshKeys.error}
                retry={() => void sshKeys.refetch()}
              />
            ) : sshKeys.data.keys.length === 0 ? (
              <Notice>
                No SSH keys found in {sshUser}&apos;s authorized_keys.
              </Notice>
            ) : (
              <DataTable
                rows={sshKeys.data.keys}
                label="SSH keys"
                columns={[
                  { key: "key_type", label: "Type" },
                  {
                    key: "preview",
                    label: "Key",
                    render: (k) => <code>{k.preview}</code>,
                  },
                  {
                    key: "comment",
                    label: "Comment",
                    render: (k) => k.comment ?? "—",
                  },
                  {
                    key: "actions",
                    label: "Actions",
                    render: (k) => (
                      <Button
                        type="button"
                        variant="ghost"
                        size="sm"
                        aria-label={`Remove SSH key ${k.preview}`}
                        onClick={() => {
                          const targetUser = sshUser;
                          setSshUser(null);
                          confirm({
                            operation: {
                              operation: "remove_ssh_key",
                              username: targetUser,
                              public_key: k.line,
                            },
                            title: "Remove SSH public key",
                            target: targetUser,
                            consequences: `Remove ${k.key_type} (${k.comment ?? k.preview}) from ${targetUser}'s authorized_keys.`,
                          });
                        }}
                      >
                        <Trash2 size={15} />
                      </Button>
                    ),
                  },
                ]}
              />
            )}
            <form
              onSubmit={(e) => {
                e.preventDefault();
                const targetUser = sshUser;
                const key = newSshKey.trim();
                if (!key) return;
                if (
                  key.length > 8192 ||
                  Array.from(key).some((ch) => {
                    const code = ch.charCodeAt(0);
                    return code < 0x20 || code === 0x7f;
                  })
                ) {
                  setSshKeyError(
                    "Enter a single-line OpenSSH public key without control characters.",
                  );
                  return;
                }
                const parts = key.split(/\s+/);
                const allowedTypes = new Set([
                  "ssh-ed25519",
                  "sk-ssh-ed25519@openssh.com",
                  "ecdsa-sha2-nistp256",
                  "ecdsa-sha2-nistp384",
                  "ecdsa-sha2-nistp521",
                  "sk-ecdsa-sha2-nistp256@openssh.com",
                  "ssh-rsa",
                ]);
                if (
                  parts.length < 2 ||
                  !allowedTypes.has(parts[0]) ||
                  parts[1].length < 16 ||
                  !/^[A-Za-z0-9+/]+=*$/.test(parts[1])
                ) {
                  setSshKeyError(
                    "Enter a valid OpenSSH public key (for example ssh-ed25519 AAAA... comment).",
                  );
                  return;
                }
                setSshKeyError("");
                setSshUser(null);
                confirm({
                  operation: {
                    operation: "add_ssh_key",
                    username: targetUser,
                    public_key: key,
                  },
                  title: "Add SSH public key",
                  target: targetUser,
                  consequences: `Authorize this OpenSSH public key in ${targetUser}'s ~/.ssh/authorized_keys.`,
                });
              }}
            >
              {sshKeyError && <Notice kind="error">{sshKeyError}</Notice>}
              <label>
                New OpenSSH public key
                <textarea
                  rows={3}
                  required
                  spellCheck={false}
                  placeholder="ssh-ed25519 AAAA... comment"
                  value={newSshKey}
                  onChange={(e) => {
                    setNewSshKey(e.target.value);
                    if (sshKeyError) setSshKeyError("");
                  }}
                />
              </label>
              <Button type="submit">Review key addition</Button>
            </form>
          </>
        )}
      </Modal>
      <Modal
        open={editUser !== null}
        onOpenChange={(v) => {
          if (!v) setEditUser(null);
        }}
        title={editUser ? `Edit ${editUser.name}` : "Edit Linux account"}
        description="Update login shell or GECOS description for a regular, non-privileged Linux account."
      >
        {editUser && (
          <form onSubmit={modifyUser}>
            <label>
              Login shell
              <input
                name="shell"
                defaultValue={editUser.shell}
                required
                maxLength={128}
                pattern="/[A-Za-z0-9/_.\-]+"
              />
              <small>
                Must be listed in /etc/shells or be /usr/sbin/nologin or
                /bin/false.
              </small>
            </label>
            <label>
              Description (GECOS)
              <input
                name="comment"
                defaultValue={editUser.description}
                maxLength={128}
              />
            </label>
            <Button>Review change</Button>
          </form>
        )}
      </Modal>
      <Modal
        open={deleteUser !== null}
        onOpenChange={(v) => {
          if (!v) setDeleteUser(null);
        }}
        title={deleteUser ? `Delete ${deleteUser}` : "Delete Linux user"}
        description="Removes a regular non-privileged OS account using userdel."
      >
        {deleteUser && (
          <form
            onSubmit={(e) => {
              e.preventDefault();
              const username = deleteUser;
              setDeleteUser(null);
              confirm({
                operation: {
                  operation: "delete_user",
                  username,
                  remove_home: removeHome,
                },
                title: "Delete Linux user",
                target: username,
                consequences: removeHome
                  ? "Delete this Linux user and remove their home directory permanently."
                  : "Delete this Linux user while leaving files in their home directory.",
              });
            }}
          >
            <label className="checkbox">
              <input
                type="checkbox"
                checked={removeHome}
                onChange={(e) => setRemoveHome(e.target.checked)}
              />
              Also remove home directory and mail spool (--remove)
            </label>
            <Button variant="destructive">Review change</Button>
          </form>
        )}
      </Modal>
      <Modal
        open={password !== null}
        onOpenChange={(v) => {
          if (!v) setPassword(null);
        }}
        title="Reset account password"
        description={`Set a new OS password for ${password ?? ""}. It is sent only to the helper and never stored in SQLite.`}
      >
        <form onSubmit={reset}>
          <label>
            New password
            <input
              name="password"
              type="password"
              minLength={12}
              maxLength={256}
              required
              autoComplete="new-password"
            />
          </label>
          <Button>Review change</Button>
        </form>
      </Modal>
    </>
  );
}
export function Groups() {
  const q = useQuery({
    queryKey: ["groups"],
    queryFn: () => api<Group[]>("/groups"),
  });
  const { confirm } = useActions();
  const [create, setCreate] = useState(false),
    [group, setGroup] = useState<Group | null>(null),
    [renameTarget, setRenameTarget] = useState<Group | null>(null),
    [newGroupName, setNewGroupName] = useState(""),
    [renameError, setRenameError] = useState("");
  if (q.isPending) return <Loading />;
  if (q.error) return <Failure error={q.error} />;
  function submit(e: FormEvent<HTMLFormElement>) {
    e.preventDefault();
    const f = new FormData(e.currentTarget);
    if (group) {
      const target = group.name;
      const username = String(f.get("username"));
      setGroup(null);
      confirm({
        operation: {
          operation: "group_member",
          group: target,
          username,
          add: f.get("action") === "add",
        },
        title: "Change group membership",
        target,
        consequences: `Change supplementary membership for ${username}. Access may change after the user signs in again. Privileged groups are protected.`,
      });
    } else {
      const name = String(f.get("name"));
      setCreate(false);
      confirm({
        operation: { operation: "create_group", name },
        title: "Create Linux group",
        target: name,
        consequences: "Create a regular Linux group using groupadd.",
      });
    }
  }
  return (
    <>
      <div className="section-toolbar">
        <Notice>
          Members shown here are supplementary memberships from /etc/group.
          Primary groups are shown on the Users page.
        </Notice>
        <Allowed permission="groups.manage">
          <Button onClick={() => setCreate(true)}>
            <Plus size={16} />
            Create group
          </Button>
        </Allowed>
      </div>
      <DataTable
        rows={q.data}
        label="groups"
        columns={[
          {
            key: "name",
            label: "Group",
            render: (g) => <strong>{g.name}</strong>,
          },
          { key: "gid", label: "GID", value: (g) => g.gid },
          {
            key: "members",
            label: "Supplementary members",
            render: (g) => g.members.join(", ") || "No supplementary members",
          },
          {
            key: "actions",
            label: "Actions",
            render: (g) => (
              <Allowed permission="groups.manage">
                <div className="row-actions">
                  <Button
                    size="sm"
                    variant="outline"
                    disabled={g.gid < 1000 || g.gid >= 65534}
                    onClick={() => setGroup(g)}
                  >
                    Membership
                  </Button>
                  <Button
                    aria-label={`Rename group ${g.name}`}
                    title="Rename regular Linux group"
                    size="sm"
                    variant="ghost"
                    disabled={g.gid < 1000 || g.gid >= 65534}
                    onClick={() => {
                      setNewGroupName(g.name);
                      setRenameError("");
                      setRenameTarget(g);
                    }}
                  >
                    <Pencil size={15} />
                  </Button>
                  <Button
                    aria-label={`Delete group ${g.name}`}
                    title="Delete regular Linux group"
                    size="sm"
                    variant="ghost"
                    disabled={g.gid < 1000 || g.gid >= 65534}
                    onClick={() =>
                      confirm({
                        operation: { operation: "delete_group", name: g.name },
                        title: "Delete Linux group",
                        target: g.name,
                        consequences:
                          "Remove this Linux group via groupdel. Groups used as a user's primary group are rejected.",
                      })
                    }
                  >
                    <Trash2 size={15} />
                  </Button>
                </div>
              </Allowed>
            ),
          },
        ]}
      />
      <Modal
        open={renameTarget !== null}
        onOpenChange={(v) => {
          if (!v) {
            setRenameTarget(null);
            setRenameError("");
          }
        }}
        title={
          renameTarget ? `Rename group: ${renameTarget.name}` : "Rename group"
        }
        description="Renames a regular non-privileged Linux group via groupmod."
      >
        {renameTarget && (
          <form
            onSubmit={(e) => {
              e.preventDefault();
              const oldName = renameTarget.name;
              const nextName = newGroupName.trim();
              if (nextName === oldName) {
                setRenameError("Enter a different name to rename this group.");
                return;
              }
              setRenameError("");
              setRenameTarget(null);
              confirm({
                operation: {
                  operation: "rename_group",
                  name: oldName,
                  new_name: nextName,
                },
                title: "Rename Linux group",
                target: `${oldName}->${nextName}`,
                consequences: `Rename group ${oldName} to ${nextName}. Existing group GID ${renameTarget.gid} stays unchanged.`,
              });
            }}
          >
            {renameError && <Notice kind="error">{renameError}</Notice>}
            <label>
              New group name
              <input
                value={newGroupName}
                onChange={(e) => {
                  setNewGroupName(e.target.value);
                  if (renameError) setRenameError("");
                }}
                required
                pattern="[a-z][a-z0-9_\-]{0,31}"
              />
            </label>
            <Button type="submit">Review change</Button>
          </form>
        )}
      </Modal>
      <Modal
        open={create || group !== null}
        onOpenChange={(v) => {
          if (!v) {
            setCreate(false);
            setGroup(null);
          }
        }}
        title={group ? "Group membership" : "Create group"}
        description="A root-owned helper policy must authorize this operation."
      >
        <form onSubmit={submit}>
          {group ? (
            <>
              <label>
                Username
                <input
                  name="username"
                  required
                  pattern="[a-z][a-z0-9_\-]{0,31}"
                />
              </label>
              <label>
                Change
                <select name="action">
                  <option value="add">Add supplementary member</option>
                  <option value="remove">Remove supplementary member</option>
                </select>
              </label>
            </>
          ) : (
            <label>
              Group name
              <input name="name" required pattern="[a-z][a-z0-9_\-]{0,31}" />
            </label>
          )}
          <Button>Review change</Button>
        </form>
      </Modal>
    </>
  );
}
export function Services() {
  const q = useQuery({
    queryKey: ["services"],
    queryFn: () => api<Service[]>("/services"),
    refetchInterval: 15000,
  });
  const { confirm } = useActions();
  const canManage = useAllowed("services.manage");
  const [unit, setUnit] = useState("");
  const details = useQuery({
    queryKey: ["service", unit],
    queryFn: () =>
      api<{
        name: string;
        requires: string[];
        after: string[];
        unit_file_state: string;
      }>(`/services/${encodeURIComponent(unit)}`),
    enabled: !!unit,
  });
  if (q.isPending) return <Loading />;
  if (q.error)
    return <Failure error={q.error} retry={() => void q.refetch()} />;
  return (
    <>
      <Notice>
        Only services explicitly allowed in the root-owned helper policy can be
        changed. Stopping SSH or networking can disconnect remote access.
      </Notice>
      <DataTable
        rows={q.data.filter((u) => u.name.endsWith(".service"))}
        label="services"
        columns={[
          {
            key: "name",
            label: "Service",
            render: (s) => (
              <button className="text-button" onClick={() => setUnit(s.name)}>
                {s.name}
              </button>
            ),
          },
          { key: "description", label: "Description" },
          {
            key: "active",
            label: "State",
            render: (s) => (
              <Badge
                tone={
                  s.active === "active"
                    ? "good"
                    : s.active === "failed"
                      ? "warn"
                      : "neutral"
                }
              >
                {s.active}
              </Badge>
            ),
          },
          { key: "sub", label: "Substate" },
          {
            key: "actions",
            label: "Actions",
            render: (s) => (
              <div className="row-actions">
                {(["start", "stop", "restart"] as const).map((action, i) => (
                  <Button
                    key={action}
                    title={action}
                    aria-label={`${action} ${s.name}`}
                    size="sm"
                    variant="ghost"
                    disabled={!canManage}
                    onClick={() =>
                      confirm({
                        operation: {
                          operation: "service",
                          name: s.name,
                          action,
                        },
                        title: `${action[0].toUpperCase() + action.slice(1)} service`,
                        target: s.name,
                        consequences: `${action} ${s.name}. This may interrupt active requests and remote access. The root policy must allow this unit.`,
                      })
                    }
                  >
                    {i === 0 ? (
                      <Play size={15} />
                    ) : i === 1 ? (
                      <Square size={15} />
                    ) : (
                      <RotateCw size={15} />
                    )}
                  </Button>
                ))}
              </div>
            ),
          },
        ]}
      />
      <Modal
        open={!!unit}
        onOpenChange={(v) => {
          if (!v) setUnit("");
        }}
        title={unit}
        description="Dependencies and unit file properties via system D-Bus."
      >
        {details.isPending ? (
          <Loading />
        ) : details.error ? (
          <Failure error={details.error} />
        ) : (
          <dl className="details-list">
            <dt>Unit file state</dt>
            <dd>{details.data.unit_file_state || "Unknown"}</dd>
            <dt>Requires</dt>
            <dd>{details.data.requires.join(", ") || "None"}</dd>
            <dt>After</dt>
            <dd>{details.data.after.join(", ") || "None"}</dd>
          </dl>
        )}
        {unit && (
          <div className="row-actions">
            <Link
              className="btn btn-outline btn-sm"
              to={`/logs?unit=${encodeURIComponent(unit)}`}
              onClick={() => setUnit("")}
            >
              View unit logs
            </Link>
            {canManage &&
              (["reload", "enable", "disable"] as const).map((action) => (
                <Button
                  key={action}
                  variant="outline"
                  size="sm"
                  onClick={() => {
                    setUnit("");
                    confirm({
                      operation: { operation: "service", name: unit, action },
                      title: `${action} service`,
                      target: unit,
                      consequences: `${action} this service. Boot behavior or service configuration may change.`,
                    });
                  }}
                >
                  {action}
                </Button>
              ))}
          </div>
        )}
      </Modal>
    </>
  );
}
export function Unsupported({ reason }: { reason: string }) {
  return (
    <div className="panel unsupported">
      <h2>Not available yet</h2>
      <p>{reason}</p>
      <p className="muted">
        It stays disabled until its authorization and recovery safeguards are
        implemented.
      </p>
    </div>
  );
}
