import {
  useCallback,
  useEffect,
  useRef,
  useState,
  type FormEvent,
} from "react";
import { useQuery, useQueryClient } from "@tanstack/react-query";
import { KeySquare, RefreshCw, RotateCcw, Save } from "lucide-react";
import { api, mutate } from "../services/api";
import type { PermitRootLogin, SshConfigUpdate, SshStatus } from "../types/api";
import { useAllowed } from "../app/context";
import { Badge, Failure, Loading, Notice } from "../components/common";
import { Modal, useActions } from "../components/dialog";
import { RollbackBanner } from "../components/rollback";
import { Button } from "../components/ui/button";

const ROLLBACK_OPTIONS = [30, 60, 120, 180, 300] as const;

type TriBool = "" | "yes" | "no";

function toTri(v: boolean | null | undefined): TriBool {
  return v === true ? "yes" : v === false ? "no" : "";
}
function fromTri(v: TriBool): boolean | undefined {
  return v === "yes" ? true : v === "no" ? false : undefined;
}
function parseNameList(raw: string): string[] | undefined {
  const items = [
    ...new Set(
      raw
        .split(/[\s,]+/)
        .map((s) => s.trim())
        .filter(Boolean),
    ),
  ];
  return items.length > 0 ? items : undefined;
}

export function previewDirectives(settings: SshConfigUpdate): string[] {
  const lines: string[] = [];
  if (settings.port) lines.push(`Port ${settings.port}`);
  if (settings.permit_root_login) {
    const val = {
      yes: "yes",
      no: "no",
      prohibit_password: "prohibit-password",
      forced_commands_only: "forced-commands-only",
    }[settings.permit_root_login];
    lines.push(`PermitRootLogin ${val}`);
  }
  if (
    settings.password_authentication !== undefined &&
    settings.password_authentication !== null
  ) {
    lines.push(
      `PasswordAuthentication ${settings.password_authentication ? "yes" : "no"}`,
    );
  }
  if (
    settings.pubkey_authentication !== undefined &&
    settings.pubkey_authentication !== null
  ) {
    lines.push(
      `PubkeyAuthentication ${settings.pubkey_authentication ? "yes" : "no"}`,
    );
  }
  if (settings.permit_empty_passwords === false) {
    lines.push("PermitEmptyPasswords no");
  }
  if (settings.max_auth_tries) {
    lines.push(`MaxAuthTries ${settings.max_auth_tries}`);
  }
  if (settings.login_grace_time) {
    lines.push(`LoginGraceTime ${settings.login_grace_time}`);
  }
  if (
    settings.x11_forwarding !== undefined &&
    settings.x11_forwarding !== null
  ) {
    lines.push(`X11Forwarding ${settings.x11_forwarding ? "yes" : "no"}`);
  }
  if (settings.allow_users?.length) {
    lines.push(`AllowUsers ${settings.allow_users.join(" ")}`);
  }
  if (settings.allow_groups?.length) {
    lines.push(`AllowGroups ${settings.allow_groups.join(" ")}`);
  }
  return lines;
}

export function Ssh() {
  const canManage = useAllowed("ssh.manage");
  const { notify } = useActions();
  const client = useQueryClient();

  const q = useQuery({
    queryKey: ["ssh"],
    queryFn: () => api<SshStatus>("/ssh"),
    retry: false,
  });

  const [rollbackSeconds, setRollbackSeconds] = useState(60);
  const [port, setPort] = useState("");
  const [permitRoot, setPermitRoot] = useState<"" | PermitRootLogin>("");
  const [passwordAuth, setPasswordAuth] = useState<TriBool>("");
  const [pubkeyAuth, setPubkeyAuth] = useState<TriBool>("");
  const [denyEmptyPw, setDenyEmptyPw] = useState(false);
  const [maxAuthTries, setMaxAuthTries] = useState("");
  const [loginGraceTime, setLoginGraceTime] = useState("");
  const [x11Forwarding, setX11Forwarding] = useState<TriBool>("");
  const [allowUsers, setAllowUsers] = useState("");
  const [allowGroups, setAllowGroups] = useState("");
  const [formError, setFormError] = useState("");

  const [confirming, setConfirming] = useState<SshConfigUpdate | null>(null);
  const [busy, setBusy] = useState(false);
  const [modalError, setModalError] = useState("");
  const lastManagedSig = useRef<string | null>(null);

  const managedSig =
    q.data === undefined ? null : JSON.stringify(q.data.managed ?? null);
  useEffect(() => {
    if (managedSig === null || lastManagedSig.current === managedSig) return;
    lastManagedSig.current = managedSig;
    const m = q.data?.managed;
    setPort(m?.port ? String(m.port) : "");
    setPermitRoot(m?.permit_root_login ?? "");
    setPasswordAuth(toTri(m?.password_authentication));
    setPubkeyAuth(toTri(m?.pubkey_authentication));
    setDenyEmptyPw(m?.permit_empty_passwords === false);
    setMaxAuthTries(m?.max_auth_tries ? String(m.max_auth_tries) : "");
    setLoginGraceTime(m?.login_grace_time ? String(m.login_grace_time) : "");
    setX11Forwarding(toTri(m?.x11_forwarding));
    setAllowUsers(m?.allow_users?.join(" ") ?? "");
    setAllowGroups(m?.allow_groups?.join(" ") ?? "");
  }, [q.data, managedSig]);

  const handleSettled = useCallback(
    (message: string) => {
      notify(message);
      void client.invalidateQueries({ queryKey: ["ssh"] });
    },
    [client, notify],
  );

  if (q.isPending) return <Loading />;
  if (q.error)
    return <Failure error={q.error} retry={() => void q.refetch()} />;

  const status = q.data;
  const pending = status.pending_rollback;
  const writable =
    canManage &&
    status.installed &&
    status.management &&
    status.dropin_supported === true &&
    !pending;

  function buildPayload(): SshConfigUpdate | null {
    setFormError("");
    const settings: SshConfigUpdate = {};
    if (!status.socket_activated && port.trim()) {
      const n = Number(port.trim());
      if (!Number.isInteger(n) || n < 1 || n > 65535) {
        setFormError("Port must be an integer between 1 and 65535.");
        return null;
      }
      settings.port = n;
    }
    if (permitRoot) settings.permit_root_login = permitRoot;
    const pw = fromTri(passwordAuth);
    const pk = fromTri(pubkeyAuth);
    if (pw === false && pk === false) {
      setFormError(
        "Cannot disable both password and public-key authentication at the same time.",
      );
      return null;
    }
    if (pw !== undefined) settings.password_authentication = pw;
    if (pk !== undefined) settings.pubkey_authentication = pk;
    if (denyEmptyPw) settings.permit_empty_passwords = false;
    if (maxAuthTries.trim()) {
      const n = Number(maxAuthTries.trim());
      if (!Number.isInteger(n) || n < 1 || n > 20) {
        setFormError("MaxAuthTries must be between 1 and 20.");
        return null;
      }
      settings.max_auth_tries = n;
    }
    if (loginGraceTime.trim()) {
      const n = Number(loginGraceTime.trim());
      if (!Number.isInteger(n) || n < 10 || n > 600) {
        setFormError("LoginGraceTime must be between 10 and 600 seconds.");
        return null;
      }
      settings.login_grace_time = n;
    }
    const x11 = fromTri(x11Forwarding);
    if (x11 !== undefined) settings.x11_forwarding = x11;
    const users = parseNameList(allowUsers);
    if (users) settings.allow_users = users;
    const groups = parseNameList(allowGroups);
    if (groups) settings.allow_groups = groups;
    return settings;
  }

  function submit(e: FormEvent) {
    e.preventDefault();
    const payload = buildPayload();
    if (!payload) return;
    if (!status.managed_exists && Object.keys(payload).length === 0) {
      setFormError(
        "Set at least one SSH override before applying (no LinuxPilot drop-in exists yet).",
      );
      return;
    }
    setModalError("");
    setConfirming(payload);
  }

  async function applyConfig() {
    if (!confirming) return;
    setBusy(true);
    setModalError("");
    try {
      await mutate("/operations", {
        operation: {
          operation: "ssh_config",
          settings: confirming,
          rollback_seconds: rollbackSeconds,
        },
        confirmed: true,
      });
      setConfirming(null);
      notify(
        `SSH configuration validated and applied. Confirm within ${rollbackSeconds}s to keep it.`,
      );
      await client.invalidateQueries({ queryKey: ["ssh"] });
    } catch (e) {
      setModalError((e as Error).message);
    } finally {
      setBusy(false);
    }
  }

  const eff = status.effective;
  const previewLines = confirming ? previewDirectives(confirming) : [];

  return (
    <>
      <div className="section-toolbar">
        <div className="row-actions">
          <Badge
            tone={
              status.installed &&
              status.helper_available !== false &&
              (status.service_active || status.socket_activated)
                ? "good"
                : "neutral"
            }
          >
            {!status.installed
              ? "Not installed"
              : status.helper_available === false
                ? "Status unavailable"
                : status.service_active
                  ? `${status.service_unit ?? "ssh.service"} active`
                  : status.socket_activated
                    ? "ssh.socket active"
                    : "Service inactive"}
          </Badge>
          {status.installed && status.managed_file && (
            <span className="muted">
              Managed drop-in: <code>{status.managed_file}</code>
            </span>
          )}
        </div>
        <Button
          variant="outline"
          size="sm"
          onClick={() => void q.refetch()}
          disabled={q.isFetching}
        >
          <RefreshCw size={15} />
          Refresh
        </Button>
      </div>

      {pending && (
        <RollbackBanner
          pending={pending}
          canManage={canManage && status.management}
          onSettled={handleSettled}
        />
      )}

      {!status.installed && (
        <Notice>
          {status.reason ??
            "OpenSSH server (openssh-server) is not installed on this server."}
        </Notice>
      )}

      {status.installed && status.helper_available === false && (
        <Notice kind="warning">
          The LinuxPilot helper service is not running. Showing read-only main
          config directives only.
        </Notice>
      )}

      {status.installed && status.dropin_supported === false && (
        <Notice kind="warning">
          <code>/etc/ssh/sshd_config</code> does not include{" "}
          <code>/etc/ssh/sshd_config.d/*.conf</code>. Editing is disabled so
          LinuxPilot never modifies your main sshd_config file directly.
        </Notice>
      )}

      {status.installed && status.socket_activated && (
        <Notice>
          This server uses systemd socket activation (<code>ssh.socket</code>,
          standard on Ubuntu 24.04+). Authentication and access directives take
          effect immediately for new connections, while listening ports remain
          controlled by <code>ssh.socket</code>.
        </Notice>
      )}

      {status.installed && status.match_blocks && (
        <Notice>
          <code>Match</code> blocks were detected in the OpenSSH configuration.
          Per-user or per-address rules inside <code>Match</code> blocks may
          override global settings.
        </Notice>
      )}

      {status.installed && !canManage && (
        <p className="muted">
          Turn on administrative access to change OpenSSH server settings.
          Per-user authorized keys are managed under Users.
        </p>
      )}

      {status.installed && canManage && !status.management && (
        <Notice>
          SSH configuration changes are turned off on this server (
          <code>ssh_management = false</code> in the helper policy).
        </Notice>
      )}

      {status.installed && (
        <div className="settings-grid">
          <section className="panel settings-panel">
            <h3>
              <KeySquare size={16} />
              Effective configuration (sshd -T)
            </h3>
            {status.effective_error && (
              <Notice kind="error">{status.effective_error}</Notice>
            )}
            {eff ? (
              <dl className="details-list">
                <dt>Listening ports</dt>
                <dd>{eff.ports.join(", ")}</dd>
                <dt>PermitRootLogin</dt>
                <dd>{eff.permit_root_login}</dd>
                <dt>PasswordAuthentication</dt>
                <dd>{eff.password_authentication ? "yes" : "no"}</dd>
                <dt>PubkeyAuthentication</dt>
                <dd>{eff.pubkey_authentication ? "yes" : "no"}</dd>
                <dt>PermitEmptyPasswords</dt>
                <dd>{eff.permit_empty_passwords ? "yes" : "no"}</dd>
                <dt>MaxAuthTries</dt>
                <dd>{eff.max_auth_tries}</dd>
                <dt>LoginGraceTime</dt>
                <dd>{eff.login_grace_time}s</dd>
                <dt>X11Forwarding</dt>
                <dd>{eff.x11_forwarding ? "yes" : "no"}</dd>
                <dt>AllowUsers</dt>
                <dd>
                  {eff.allow_users.length > 0
                    ? eff.allow_users.join(", ")
                    : "All eligible users"}
                </dd>
                <dt>AllowGroups</dt>
                <dd>
                  {eff.allow_groups.length > 0
                    ? eff.allow_groups.join(", ")
                    : "All groups"}
                </dd>
              </dl>
            ) : status.directives ? (
              <pre>{status.directives.join("\n")}</pre>
            ) : (
              <p className="muted">Effective settings could not be read.</p>
            )}
            {(status.dropin_files?.length ?? 0) > 0 && (
              <details className="raw-details">
                <summary>Drop-in files ({status.dropin_files!.length})</summary>
                <pre>{status.dropin_files!.join("\n")}</pre>
              </details>
            )}
          </section>

          <section className="panel settings-panel">
            <h3>Managed overrides (00-linuxpilot.conf)</h3>
            <p className="muted">
              Leave any option on &ldquo;System default&rdquo; to let Debian or
              Ubuntu&rsquo;s existing configuration decide. Every save is
              validated with <code>sshd -t</code> before reload.
            </p>
            <form className="wide-form" onSubmit={submit}>
              <div className="field-row">
                <label>
                  Port
                  <input
                    aria-label="SSH port"
                    type="number"
                    min={1}
                    max={65535}
                    placeholder={
                      status.socket_activated
                        ? "Managed by ssh.socket"
                        : "System default (22)"
                    }
                    value={port}
                    disabled={!writable || status.socket_activated}
                    onChange={(e) => setPort(e.target.value)}
                  />
                </label>
                <label>
                  PermitRootLogin
                  <select
                    aria-label="PermitRootLogin"
                    value={permitRoot}
                    disabled={!writable}
                    onChange={(e) =>
                      setPermitRoot(e.target.value as "" | PermitRootLogin)
                    }
                  >
                    <option value="">System default</option>
                    <option value="no">no</option>
                    <option value="prohibit_password">
                      prohibit-password (keys only)
                    </option>
                    <option value="forced_commands_only">
                      forced-commands-only
                    </option>
                    <option value="yes">yes</option>
                  </select>
                </label>
              </div>
              <div className="field-row">
                <label>
                  PasswordAuthentication
                  <select
                    aria-label="PasswordAuthentication"
                    value={passwordAuth}
                    disabled={!writable}
                    onChange={(e) => setPasswordAuth(e.target.value as TriBool)}
                  >
                    <option value="">System default</option>
                    <option value="yes">yes</option>
                    <option value="no">no</option>
                  </select>
                </label>
                <label>
                  PubkeyAuthentication
                  <select
                    aria-label="PubkeyAuthentication"
                    value={pubkeyAuth}
                    disabled={!writable}
                    onChange={(e) => setPubkeyAuth(e.target.value as TriBool)}
                  >
                    <option value="">System default</option>
                    <option value="yes">yes</option>
                    <option value="no">no</option>
                  </select>
                </label>
              </div>
              <div className="field-row">
                <label>
                  MaxAuthTries
                  <input
                    aria-label="MaxAuthTries"
                    type="number"
                    min={1}
                    max={20}
                    placeholder="System default"
                    value={maxAuthTries}
                    disabled={!writable}
                    onChange={(e) => setMaxAuthTries(e.target.value)}
                  />
                </label>
                <label>
                  LoginGraceTime (seconds)
                  <input
                    aria-label="LoginGraceTime"
                    type="number"
                    min={10}
                    max={600}
                    placeholder="System default"
                    value={loginGraceTime}
                    disabled={!writable}
                    onChange={(e) => setLoginGraceTime(e.target.value)}
                  />
                </label>
              </div>
              <div className="field-row">
                <label>
                  X11Forwarding
                  <select
                    aria-label="X11Forwarding"
                    value={x11Forwarding}
                    disabled={!writable}
                    onChange={(e) =>
                      setX11Forwarding(e.target.value as TriBool)
                    }
                  >
                    <option value="">System default</option>
                    <option value="no">no</option>
                    <option value="yes">yes</option>
                  </select>
                </label>
                <label>
                  Rollback window
                  <select
                    aria-label="SSH rollback timeout"
                    value={rollbackSeconds}
                    disabled={!writable}
                    onChange={(e) => setRollbackSeconds(Number(e.target.value))}
                  >
                    {ROLLBACK_OPTIONS.map((s) => (
                      <option key={s} value={s}>
                        {s} seconds
                      </option>
                    ))}
                  </select>
                </label>
              </div>
              <label>
                AllowUsers (optional, space-separated)
                <input
                  aria-label="AllowUsers"
                  placeholder="Leave blank for system default"
                  value={allowUsers}
                  disabled={!writable}
                  onChange={(e) => setAllowUsers(e.target.value)}
                />
              </label>
              <label>
                AllowGroups (optional, space-separated)
                <input
                  aria-label="AllowGroups"
                  placeholder="Leave blank for system default"
                  value={allowGroups}
                  disabled={!writable}
                  onChange={(e) => setAllowGroups(e.target.value)}
                />
              </label>
              <label className="checkbox">
                <input
                  type="checkbox"
                  checked={denyEmptyPw}
                  disabled={!writable}
                  onChange={(e) => setDenyEmptyPw(e.target.checked)}
                />
                Enforce <code>PermitEmptyPasswords no</code>
              </label>
              {formError && <Notice kind="error">{formError}</Notice>}
              <div className="row-actions">
                <Button type="submit" size="sm" disabled={!writable}>
                  <Save size={15} />
                  Validate & apply…
                </Button>
                {status.managed_exists && (
                  <Button
                    type="button"
                    size="sm"
                    variant="outline"
                    disabled={!writable}
                    onClick={() => {
                      setModalError("");
                      setConfirming({});
                    }}
                  >
                    <RotateCcw size={15} />
                    Clear overrides…
                  </Button>
                )}
              </div>
            </form>
          </section>
        </div>
      )}

      <Modal
        open={!!confirming}
        onOpenChange={(open) => {
          if (!open && !busy) setConfirming(null);
        }}
        title="Validate and apply SSH configuration"
        description="LinuxPilot runs sshd -t before reloading and starts an automatic rollback timer."
      >
        {confirming && (
          <>
            {confirming.password_authentication === false && (
              <Notice kind="warning">
                Disabling password authentication requires working SSH keys for
                remote login. Verify a new SSH session in another terminal
                before clicking Confirm.
              </Notice>
            )}
            <p>
              {previewLines.length > 0
                ? "Directives to write to /etc/ssh/sshd_config.d/00-linuxpilot.conf:"
                : "All LinuxPilot overrides will be cleared (/etc/ssh/sshd_config.d/00-linuxpilot.conf removed)."}
            </p>
            {previewLines.length > 0 && <pre>{previewLines.join("\n")}</pre>}
            <dl className="details-list">
              <dt>Automatic rollback</dt>
              <dd>
                Reverts automatically after <strong>{rollbackSeconds}s</strong>{" "}
                unless you confirm the change.
              </dd>
            </dl>
            {modalError && <Notice kind="error">{modalError}</Notice>}
            <div className="form-actions">
              <Button
                variant="outline"
                disabled={busy}
                onClick={() => setConfirming(null)}
              >
                Cancel
              </Button>
              <Button disabled={busy} onClick={() => void applyConfig()}>
                {busy ? "Validating & applying…" : "Apply with rollback"}
              </Button>
            </div>
          </>
        )}
      </Modal>
    </>
  );
}
