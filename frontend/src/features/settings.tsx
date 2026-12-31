import {
  useEffect,
  useId,
  useMemo,
  useState,
  type ChangeEvent,
  type FormEvent,
} from "react";
import { useQuery, useQueryClient } from "@tanstack/react-query";
import {
  CheckCircle2,
  Copy,
  Download,
  FileCode2,
  KeyRound,
  RefreshCw,
  RotateCcw,
  Save,
  ShieldAlert,
  ShieldCheck,
  ShieldOff,
} from "lucide-react";
import { api, mutate } from "../services/api";
import { encodeQr, qrSvgPath } from "../lib/qr";
import type {
  Settings as AppSettings,
  Audit,
  AuditSinkStatus,
  AuditVerification,
  BackupRestoreResult,
  BackupValidation,
  OperationJob,
  JsonValue,
  Capabilities,
  TotpConfirmResult,
  TotpRecoveryResult,
  TotpSetup,
  TotpStatus,
} from "../types/api";
import { useAllowed, useSession } from "../app/context";
import { useActions, Modal } from "../components/dialog";
import { Button } from "../components/ui/button";
import {
  Notice,
  DataTable,
  Loading,
  Failure,
  Badge,
} from "../components/common";
export function Settings() {
  const q = useQuery({
    queryKey: ["settings"],
    queryFn: () => api<AppSettings>("/settings"),
  });
  const caps = useQuery({
    queryKey: ["capabilities"],
    queryFn: () => api<Capabilities>("/capabilities"),
  });
  const { auth, refresh } = useSession(),
    { notify } = useActions();
  const [error, setError] = useState(""),
    [busy, setBusy] = useState(false),
    [revoke, setRevoke] = useState(false),
    [backupText, setBackupText] = useState(""),
    [backupValidation, setBackupValidation] = useState<BackupValidation | null>(
      null,
    ),
    [backupError, setBackupError] = useState(""),
    [confirmRestore, setConfirmRestore] = useState(false),
    [totpSetupOpen, setTotpSetupOpen] = useState(false),
    [totpSetupPassword, setTotpSetupPassword] = useState(""),
    [totpSetup, setTotpSetup] = useState<TotpSetup | null>(null),
    [totpCode, setTotpCode] = useState(""),
    [totpError, setTotpError] = useState(""),
    [recoveryCodes, setRecoveryCodes] = useState<string[] | null>(null),
    [regenOpen, setRegenOpen] = useState(false),
    [regenCode, setRegenCode] = useState(""),
    [disableOpen, setDisableOpen] = useState(false),
    [disablePassword, setDisablePassword] = useState(""),
    [disableCode, setDisableCode] = useState("");
  const backupHelpId = useId();
  const canManage = useAllowed("settings.manage"),
    canReadAudit = useAllowed("audit.read"),
    canExport = canManage && canReadAudit;
  const totp = useQuery({
    queryKey: ["auth-2fa"],
    queryFn: () => api<TotpStatus>("/auth/2fa"),
    retry: false,
  });
  const qrMatrix = useMemo(
    () => (totpSetup ? encodeQr(totpSetup.otpauth_uri) : null),
    [totpSetup],
  );
  const sessions = useQuery({
    queryKey: ["sessions"],
    queryFn: () =>
      api<
        {
          created_at: number;
          expires_at: number;
          current: boolean;
          administrative: boolean;
        }[]
      >("/sessions"),
  });
  if (q.isPending) return <Loading />;
  if (q.error) return <Failure error={q.error} />;
  async function save(e: FormEvent<HTMLFormElement>) {
    e.preventDefault();
    setBusy(true);
    setError("");
    const f = new FormData(e.currentTarget);
    try {
      await mutate(
        "/settings",
        {
          sample_seconds: Number(f.get("sample")),
          retention_days: Number(f.get("retention")),
        },
        "PUT",
      );
      notify("Monitoring preferences saved.");
      await q.refetch();
    } catch (e) {
      setError((e as Error).message);
    } finally {
      setBusy(false);
    }
  }
  async function revokeAll() {
    setBusy(true);
    try {
      await api("/sessions", { method: "DELETE" });
      refresh();
    } catch (e) {
      setError((e as Error).message);
    } finally {
      setBusy(false);
    }
  }
  async function handleBackupFile(e: ChangeEvent<HTMLInputElement>) {
    const file = e.target.files?.[0];
    if (!file) return;
    setBackupError("");
    setBackupValidation(null);
    setBackupText(await file.text());
  }
  function parseBackupPayload(): unknown {
    try {
      return JSON.parse(backupText);
    } catch {
      throw new Error("Backup input must be valid JSON.");
    }
  }
  async function validateBackup() {
    setBusy(true);
    setBackupError("");
    setBackupValidation(null);
    try {
      const payload = parseBackupPayload();
      const res = await mutate<BackupValidation>("/settings/validate", payload);
      setBackupValidation(res);
    } catch (e) {
      setBackupError((e as Error).message);
    } finally {
      setBusy(false);
    }
  }
  async function restoreBackup() {
    setBusy(true);
    setBackupError("");
    try {
      const payload = parseBackupPayload();
      await mutate<BackupRestoreResult>("/settings/restore", {
        backup: payload,
        confirmed: true,
      });
      setConfirmRestore(false);
      setBackupValidation(null);
      notify("Configuration preferences restored.");
      await q.refetch();
    } catch (e) {
      setBackupError((e as Error).message);
      setConfirmRestore(false);
    } finally {
      setBusy(false);
    }
  }
  async function startTotpSetup(e: FormEvent) {
    e.preventDefault();
    setBusy(true);
    setTotpError("");
    setTotpCode("");
    try {
      const res = await mutate<TotpSetup>("/auth/2fa/setup", {
        password: totpSetupPassword,
      });
      setTotpSetupPassword("");
      setTotpSetup(res);
    } catch (err) {
      setTotpError((err as Error).message);
    } finally {
      setBusy(false);
    }
  }
  async function confirmTotpSetup(e: FormEvent) {
    e.preventDefault();
    setBusy(true);
    setTotpError("");
    try {
      const res = await mutate<TotpConfirmResult>("/auth/2fa/confirm", {
        code: totpCode.trim(),
      });
      setTotpSetupOpen(false);
      setTotpSetup(null);
      setTotpCode("");
      setRecoveryCodes(res.recovery_codes);
      notify("Two-factor authentication enabled.");
      await totp.refetch();
    } catch (e) {
      setTotpError((e as Error).message);
    } finally {
      setBusy(false);
    }
  }
  async function regenerateRecovery(e: FormEvent) {
    e.preventDefault();
    setBusy(true);
    setTotpError("");
    try {
      const res = await mutate<TotpRecoveryResult>("/auth/2fa/recovery-codes", {
        code: regenCode.trim(),
      });
      setRegenOpen(false);
      setRegenCode("");
      setRecoveryCodes(res.recovery_codes);
      notify("Recovery codes regenerated.");
      await totp.refetch();
    } catch (e) {
      setTotpError((e as Error).message);
    } finally {
      setBusy(false);
    }
  }
  async function disableTotp(e: FormEvent) {
    e.preventDefault();
    setBusy(true);
    setTotpError("");
    try {
      await mutate("/auth/2fa/disable", {
        password: disablePassword,
        code: disableCode.trim(),
      });
      setDisableOpen(false);
      setDisablePassword("");
      setDisableCode("");
      notify("Two-factor authentication disabled.");
      await totp.refetch();
    } catch (e) {
      setTotpError((e as Error).message);
    } finally {
      setBusy(false);
    }
  }
  async function copyText(text: string, message: string) {
    try {
      await navigator.clipboard.writeText(text);
      notify(message);
    } catch {
      setTotpError("Clipboard copy failed; select and copy the text manually.");
    }
  }
  return (
    <>
      {error && <Notice kind="error">{error}</Notice>}
      <div className="settings-grid">
        <section className="panel settings-panel">
          <h3>Monitoring preferences</h3>
          <p className="muted">
            One shared collector serves every connected browser.
          </p>
          <form onSubmit={save}>
            <label>
              Sampling interval (seconds)
              <input
                key={q.data.sample_seconds}
                type="number"
                name="sample"
                min={2}
                max={60}
                required
                defaultValue={q.data.sample_seconds}
                disabled={!canManage}
              />
            </label>
            <label>
              History retention (days)
              <input
                key={q.data.retention_days}
                type="number"
                name="retention"
                min={1}
                max={30}
                required
                defaultValue={q.data.retention_days}
                disabled={!canManage}
              />
            </label>
            <Button disabled={!canManage || busy}>
              <Save size={16} />
              Save preferences
            </Button>
          </form>
        </section>
        <section className="panel settings-panel">
          <h3>Application configuration</h3>
          <dl className="details-list">
            {Object.entries(q.data)
              .filter(
                ([k]) =>
                  !["sample_seconds", "retention_days", "audit_sink"].includes(
                    k,
                  ),
              )
              .map(([k, v]) => (
                <div key={k}>
                  <dt>{k.replaceAll("_", " ")}</dt>
                  <dd>
                    {Array.isArray(v)
                      ? v.length > 0
                        ? v.join(", ")
                        : "None (direct peer IP)"
                      : String(v)}
                  </dd>
                </div>
              ))}
            {q.data.audit_sink && (
              <div>
                <dt>audit sink</dt>
                <dd>
                  {[
                    q.data.audit_sink.file_configured
                      ? `JSONL (${q.data.audit_sink.file_path ?? "enabled"})`
                      : null,
                    q.data.audit_sink.syslog_enabled
                      ? "Syslog (/dev/log)"
                      : null,
                  ]
                    .filter(Boolean)
                    .join(", ") || "SQLite hash chain only"}
                </dd>
              </div>
            )}
          </dl>
          <p className="muted">
            Binding and file roots are changed in the server's TOML
            configuration and require a restart.
          </p>
          <div className="row-actions">
            {canExport && (
              <a
                className="btn btn-outline btn-sm"
                href="/api/v1/settings/export"
                download="linuxpilot-config-export.json"
              >
                <Download size={15} />
                Export sanitized configuration
              </a>
            )}
            <a
              className="btn btn-outline btn-sm"
              href="/api/v1/openapi.json"
              download="linuxpilot-openapi.json"
            >
              <FileCode2 size={15} />
              Download OpenAPI 3.1 schema
            </a>
          </div>
        </section>
      </div>
      <section className="panel settings-panel">
        <h3>Configuration backup &amp; restore</h3>
        <p className="muted">
          Validate an exported JSON configuration bundle and restore monitoring
          preferences safely. Host-level TOML settings remain read-only.
        </p>
        {!canManage ? (
          <Notice>
            Turn on administrative access to validate or restore configuration
            backups.
          </Notice>
        ) : (
          <>
            {backupError && <Notice kind="error">{backupError}</Notice>}
            <label>
              Load backup JSON file
              <input
                type="file"
                accept="application/json,.json"
                onChange={(e) => void handleBackupFile(e)}
                disabled={busy}
              />
            </label>
            <label>
              Backup JSON payload
              <textarea
                rows={5}
                value={backupText}
                aria-describedby={backupHelpId}
                placeholder='{"schema_version":2,"preferences":{"sample_seconds":3,"retention_days":7}}'
                onChange={(e) => {
                  setBackupText(e.target.value);
                  setBackupValidation(null);
                  setBackupError("");
                }}
                disabled={busy}
              />
            </label>
            <p id={backupHelpId} className="muted">
              Only monitoring preferences (sampling interval and retention days)
              are modified; secrets and session tokens are rejected.
            </p>
            <div className="row-actions">
              <Button
                type="button"
                variant="outline"
                disabled={busy || !backupText.trim()}
                onClick={() => void validateBackup()}
              >
                <CheckCircle2 size={15} />
                Validate backup
              </Button>
              {backupValidation?.valid && (
                <Button
                  type="button"
                  disabled={busy}
                  onClick={() => setConfirmRestore(true)}
                >
                  <RotateCcw size={15} />
                  Restore preferences…
                </Button>
              )}
            </div>
            {backupValidation && (
              <div className="stack">
                {backupValidation.warnings.map((w) => (
                  <Notice key={w} kind="warning">
                    {w}
                  </Notice>
                ))}
                <DataTable
                  rows={backupValidation.changes}
                  label="backup changes"
                  columns={[
                    { key: "key", label: "Setting" },
                    {
                      key: "current",
                      label: "Current",
                      render: (c) => String(c.current),
                    },
                    {
                      key: "incoming",
                      label: "Incoming",
                      render: (c) => String(c.incoming),
                    },
                    {
                      key: "changed",
                      label: "Status",
                      render: (c) => (
                        <Badge tone={c.changed ? "warn" : "neutral"}>
                          {c.changed ? "Will update" : "Unchanged"}
                        </Badge>
                      ),
                    },
                  ]}
                />
              </div>
            )}
          </>
        )}
      </section>
      <section className="panel settings-panel">
        <h3>Your Linux account</h3>
        <p>
          {auth.username}{" "}
          <Badge tone={auth.administrator ? "good" : "neutral"}>
            {auth.administrator ? "Administrative access" : "Limited access"}
          </Badge>
        </p>
        <p className="muted">
          UID {auth.uid}.{" "}
          {auth.can_administer
            ? `This account is a server administrator (a member of the ${auth.admin_group ?? "sudo"} group). Turn administrative access on or off from the top bar.`
            : "This account is not a server administrator. An administrator can grant that on the Users page."}{" "}
          Change your password with <code>passwd</code> over SSH or on the
          console; LinuxPilot uses the operating system&apos;s accounts.
        </p>
        <p>
          {sessions.data
            ? `${sessions.data.length} active session${sessions.data.length === 1 ? "" : "s"} for ${auth.username}${sessions.data.some((s) => s.current) ? " (including this browser)" : ""}`
            : "Session inventory unavailable"}
          . Sessions expire after 12 hours.
        </p>
        <div className="row-actions">
          <Button
            type="button"
            variant="outline"
            onClick={() => setRevoke(true)}
          >
            Sign out everywhere
          </Button>
        </div>
      </section>
      <section className="panel settings-panel">
        <h3>Two-factor authentication (TOTP)</h3>
        {totp.isPending ? (
          <Loading />
        ) : totp.error ? (
          <Failure error={totp.error} retry={() => void totp.refetch()} />
        ) : (
          <>
            <p>
              Status:{" "}
              <Badge tone={totp.data.enabled ? "good" : "neutral"}>
                {totp.data.enabled ? "Enabled" : "Not enabled"}
              </Badge>{" "}
              {totp.data.enabled && (
                <span className="muted">
                  ({totp.data.recovery_codes_remaining} unused recovery codes)
                </span>
              )}
            </p>
            <p className="muted">
              Protect sign-ins for <strong>{auth.username}</strong> with a
              6-digit RFC 6238 authenticator app code and single-use recovery
              codes.
            </p>
            <div className="row-actions">
              {!totp.data.enabled ? (
                <Button
                  type="button"
                  disabled={busy}
                  onClick={() => {
                    setTotpError("");
                    setTotpSetupPassword("");
                    setTotpCode("");
                    setTotpSetup(null);
                    setTotpSetupOpen(true);
                  }}
                >
                  <KeyRound size={15} />
                  Set up two-factor authentication
                </Button>
              ) : (
                <>
                  <Button
                    type="button"
                    variant="outline"
                    disabled={busy}
                    onClick={() => {
                      setTotpError("");
                      setRegenCode("");
                      setRegenOpen(true);
                    }}
                  >
                    <RotateCcw size={15} />
                    Regenerate recovery codes
                  </Button>
                  <Button
                    type="button"
                    variant="destructive"
                    disabled={busy}
                    onClick={() => {
                      setTotpError("");
                      setDisablePassword("");
                      setDisableCode("");
                      setDisableOpen(true);
                    }}
                  >
                    <ShieldOff size={15} />
                    Disable 2FA
                  </Button>
                </>
              )}
            </div>
          </>
        )}
      </section>
      <section className="panel settings-panel">
        <h3>Capability status</h3>
        <p className="muted">{caps.data?.privileged_operations}</p>
        {caps.error ? (
          <Failure error={caps.error} />
        ) : (
          <dl className="details-list">
            {Object.entries(caps.data?.disabled ?? {}).map(([k, v]) => (
              <div key={k}>
                <dt>{k.replaceAll("_", " ")}</dt>
                <dd>{v}</dd>
              </div>
            ))}
          </dl>
        )}
      </section>
      <Modal
        open={confirmRestore}
        onOpenChange={setConfirmRestore}
        title="Restore configuration preferences"
        description="Apply the validated monitoring preferences from this backup bundle to the running server."
      >
        {backupValidation && (
          <ul className="findings">
            {backupValidation.changes.map((c) => (
              <li key={c.key}>
                <strong>{c.key}</strong>: {String(c.current)} →{" "}
                {String(c.incoming)}
              </li>
            ))}
          </ul>
        )}
        <Button disabled={busy} onClick={() => void restoreBackup()}>
          Confirm restore
        </Button>
      </Modal>
      <Modal
        open={totpSetupOpen}
        onOpenChange={(v) => {
          setTotpSetupOpen(v);
          if (!v) {
            setTotpSetup(null);
            setTotpSetupPassword("");
            setTotpError("");
          }
        }}
        title="Set up two-factor authentication"
        description={
          totpSetup
            ? "Scan the QR code in your authenticator app or enter the Base32 secret manually, then enter a 6-digit code to activate."
            : "Verify your current Linux password before generating a two-factor secret."
        }
      >
        {!totpSetup ? (
          <form className="stack" onSubmit={(e) => void startTotpSetup(e)}>
            {totpError && <Notice kind="error">{totpError}</Notice>}
            <label>
              Linux password for {auth.username}
              <input
                type="password"
                required
                maxLength={256}
                autoComplete="current-password"
                value={totpSetupPassword}
                onChange={(e) => setTotpSetupPassword(e.target.value)}
              />
            </label>
            <Button type="submit" disabled={busy}>
              Continue to authenticator setup
            </Button>
          </form>
        ) : (
          qrMatrix && (
            <form className="stack" onSubmit={(e) => void confirmTotpSetup(e)}>
              {totpError && <Notice kind="error">{totpError}</Notice>}
              <div className="qr-box">
                <svg
                  viewBox={`-4 -4 ${qrMatrix.length + 8} ${qrMatrix.length + 8}`}
                  role="img"
                  aria-label="Authenticator QR code"
                >
                  <rect
                    x={-4}
                    y={-4}
                    width={qrMatrix.length + 8}
                    height={qrMatrix.length + 8}
                    fill="#ffffff"
                  />
                  <path d={qrSvgPath(qrMatrix)} fill="#111111" />
                </svg>
              </div>
              <div className="row-actions">
                <code>{totpSetup.secret}</code>
                <Button
                  type="button"
                  size="sm"
                  variant="outline"
                  onClick={() =>
                    void copyText(totpSetup.secret, "Secret key copied.")
                  }
                >
                  <Copy size={14} />
                  Copy secret
                </Button>
              </div>
              <label>
                6-digit verification code
                <input
                  type="text"
                  required
                  maxLength={10}
                  autoComplete="one-time-code"
                  inputMode="numeric"
                  pattern="\s*[0-9]{3}[\s\-]?[0-9]{3}\s*"
                  value={totpCode}
                  onChange={(e) => setTotpCode(e.target.value)}
                  placeholder="123456"
                />
              </label>
              <Button type="submit" disabled={busy}>
                Verify and enable 2FA
              </Button>
            </form>
          )
        )}
      </Modal>
      <Modal
        open={recoveryCodes !== null}
        onOpenChange={(v) => {
          if (!v) setRecoveryCodes(null);
        }}
        title="Save your recovery codes"
        description="Each code works once if you lose access to your authenticator app. Store them in a safe place; they are not shown again."
      >
        {recoveryCodes && (
          <div className="stack">
            <ul className="recovery-grid">
              {recoveryCodes.map((c) => (
                <li key={c}>{c}</li>
              ))}
            </ul>
            <div className="row-actions">
              <Button
                type="button"
                variant="outline"
                onClick={() =>
                  void copyText(
                    recoveryCodes.join("\n"),
                    "Recovery codes copied.",
                  )
                }
              >
                <Copy size={14} />
                Copy all codes
              </Button>
              <Button type="button" onClick={() => setRecoveryCodes(null)}>
                Done
              </Button>
            </div>
          </div>
        )}
      </Modal>
      <Modal
        open={regenOpen}
        onOpenChange={setRegenOpen}
        title="Regenerate recovery codes"
        description="Existing unused recovery codes will be invalidated immediately."
      >
        <form className="stack" onSubmit={(e) => void regenerateRecovery(e)}>
          {totpError && <Notice kind="error">{totpError}</Notice>}
          <label>
            Current 6-digit authenticator code
            <input
              type="text"
              required
              maxLength={10}
              autoComplete="one-time-code"
              inputMode="numeric"
              pattern="\s*[0-9]{3}[\s\-]?[0-9]{3}\s*"
              value={regenCode}
              onChange={(e) => setRegenCode(e.target.value)}
            />
          </label>
          <Button type="submit" disabled={busy}>
            Generate new recovery codes
          </Button>
        </form>
      </Modal>
      <Modal
        open={disableOpen}
        onOpenChange={setDisableOpen}
        title="Disable two-factor authentication"
        description="Confirm with your Linux password and a current authenticator or recovery code."
      >
        <form className="stack" onSubmit={(e) => void disableTotp(e)}>
          {totpError && <Notice kind="error">{totpError}</Notice>}
          <label>
            Linux password for {auth.username}
            <input
              type="password"
              required
              maxLength={256}
              autoComplete="current-password"
              value={disablePassword}
              onChange={(e) => setDisablePassword(e.target.value)}
            />
          </label>
          <label>
            Authenticator or recovery code
            <input
              type="text"
              required
              maxLength={16}
              autoComplete="one-time-code"
              autoCapitalize="none"
              autoCorrect="off"
              spellCheck={false}
              value={disableCode}
              onChange={(e) => setDisableCode(e.target.value)}
            />
          </label>
          <Button type="submit" variant="destructive" disabled={busy}>
            Confirm disable 2FA
          </Button>
        </form>
      </Modal>
      <Modal
        open={revoke}
        onOpenChange={setRevoke}
        title="Sign out everywhere"
        description="This ends every LinuxPilot session of your Linux account, including administrative access, on every browser."
      >
        <Button
          variant="destructive"
          disabled={busy}
          onClick={() => void revokeAll()}
        >
          Sign out everywhere
        </Button>
      </Modal>
    </>
  );
}
export function Security() {
  const client = useQueryClient();
  const q = useQuery({
    queryKey: ["security"],
    queryFn: () =>
      api<{
        findings: { title: string; reason: string; level: string }[];
        uid_zero_accounts: JsonValue[];
        secure_cookies: boolean;
        public_origin: string;
        audit_integrity?: AuditVerification | null;
        audit_sink?: AuditSinkStatus | null;
      }>("/security/overview"),
  });
  const showAudit = useAllowed("audit.read");
  const [selectedJobId, setSelectedJobId] = useState<string | null>(null);
  const [jobsWsLive, setJobsWsLive] = useState(false);
  const audit = useQuery({
    queryKey: ["audit"],
    queryFn: () => api<Audit[]>("/audit"),
    enabled: showAudit,
  });
  const auditVerify = useQuery({
    queryKey: ["audit-verify"],
    queryFn: () => api<AuditVerification>("/audit/verify"),
    enabled: showAudit,
  });
  const jobs = useQuery({
    queryKey: ["jobs"],
    queryFn: () => api<OperationJob[]>("/jobs"),
    enabled: showAudit,
    refetchInterval: (query) =>
      !jobsWsLive &&
      query.state.data?.some(
        (j) => j.status === "queued" || j.status === "running",
      )
        ? 2000
        : false,
  });
  const jobDetail = useQuery({
    queryKey: ["job-detail", selectedJobId],
    queryFn: () =>
      api<OperationJob>(`/jobs/${encodeURIComponent(selectedJobId!)}`),
    enabled: !!selectedJobId,
  });
  useEffect(() => {
    if (!showAudit || typeof WebSocket === "undefined") {
      setJobsWsLive(false);
      return;
    }
    let stopped = false;
    let socket: WebSocket | undefined;
    let timer: ReturnType<typeof setTimeout>;
    function connect() {
      if (stopped) return;
      socket = new WebSocket(
        `${location.protocol === "https:" ? "wss:" : "ws:"}//${location.host}/api/v1/ws/jobs`,
      );
      socket.onopen = () => setJobsWsLive(true);
      socket.onmessage = (event) => {
        try {
          const msg = JSON.parse(String(event.data)) as
            | { type: "snapshot"; jobs: OperationJob[] }
            | { type: "job"; job: OperationJob };
          if (msg.type === "snapshot" && Array.isArray(msg.jobs)) {
            client.setQueryData<OperationJob[]>(["jobs"], msg.jobs);
          } else if (msg.type === "job" && msg.job) {
            client.setQueryData<OperationJob[]>(["jobs"], (prev = []) => {
              const filtered = prev.filter((item) => item.id !== msg.job.id);
              return [msg.job, ...filtered].slice(0, 100);
            });
            client.setQueryData<OperationJob>(
              ["job-detail", msg.job.id],
              (prev) => (prev ? { ...prev, ...msg.job } : msg.job),
            );
          }
        } catch {
          /* Ignore malformed job stream frames. */
        }
      };
      socket.onclose = () => {
        setJobsWsLive(false);
        if (!stopped) timer = setTimeout(connect, 5000);
      };
      socket.onerror = () => socket?.close();
    }
    connect();
    return () => {
      stopped = true;
      clearTimeout(timer);
      socket?.close();
      setJobsWsLive(false);
    };
  }, [showAudit, client]);
  if (q.isPending) return <Loading />;
  if (q.error) return <Failure error={q.error} />;
  const verify = auditVerify.data ?? q.data.audit_integrity ?? null;
  const sink = verify?.sink ?? q.data.audit_sink ?? null;
  return (
    <>
      <Notice>
        These findings explain deterministic configuration checks and capability
        limits. They are not confirmed vulnerabilities.
      </Notice>
      <section className="panel">
        <div className="panel-heading">
          <h3>Checks</h3>
        </div>
        <ul className="findings">
          {q.data.findings.map((f) => (
            <li key={f.title}>
              <Badge>{f.level}</Badge>
              <strong>{f.title}</strong>
              <p className="muted">{f.reason}</p>
            </li>
          ))}
        </ul>
      </section>
      <section className="panel settings-panel">
        <h3>Access configuration</h3>
        <p>
          Public origin: <code>{q.data.public_origin}</code>
        </p>
        <p>
          Secure session cookies:{" "}
          <Badge tone={q.data.secure_cookies ? "good" : "warn"}>
            {q.data.secure_cookies ? "Required" : "Loopback HTTP mode"}
          </Badge>
        </p>
        <p>
          UID 0 accounts:{" "}
          {q.data.uid_zero_accounts
            .map((u) => (u as { name: string }).name)
            .join(", ")}
        </p>
      </section>
      {showAudit && (
        <>
          <section className="panel settings-panel">
            <div className="section-toolbar">
              <h3>
                {verify?.valid === false ? (
                  <ShieldAlert size={16} aria-hidden="true" />
                ) : (
                  <ShieldCheck size={16} aria-hidden="true" />
                )}{" "}
                Audit chain integrity &amp; external sink
              </h3>
              <div className="row-actions">
                <Button
                  type="button"
                  size="sm"
                  variant="outline"
                  disabled={auditVerify.isFetching}
                  onClick={() => void auditVerify.refetch()}
                >
                  <RefreshCw size={14} aria-hidden="true" />
                  Verify chain
                </Button>
                <a
                  className="btn btn-outline btn-sm"
                  href="/api/v1/audit/export"
                  download="linuxpilot-audit-export.jsonl"
                >
                  <Download size={14} aria-hidden="true" />
                  Export JSONL
                </a>
              </div>
            </div>
            {auditVerify.isPending && !verify ? (
              <Loading />
            ) : auditVerify.error ? (
              <Failure error={auditVerify.error} />
            ) : (
              verify && (
                <div className="stack">
                  <div
                    className="row-actions"
                    role={verify.valid ? "status" : "alert"}
                  >
                    <Badge tone={verify.valid ? "good" : "warn"}>
                      {verify.valid ? "Chain verified" : "Integrity broken"}
                    </Badge>
                    <span className="muted">
                      {verify.chained_entries} chained · {verify.legacy_entries}{" "}
                      legacy entries
                    </span>
                    {verify.head_hash && (
                      <span className="muted">
                        Head: <code>{verify.head_hash.slice(0, 16)}…</code>
                      </span>
                    )}
                  </div>
                  {!verify.valid && (
                    <Notice kind="error">
                      Audit chain mismatch at entry #{verify.broken_at_id}:{" "}
                      {verify.reason ?? "unexpected digest"}.
                    </Notice>
                  )}
                  {sink && (
                    <div className="row-actions">
                      <Badge tone={sink.file_configured ? "good" : "neutral"}>
                        JSONL sink:{" "}
                        {sink.file_configured
                          ? (sink.file_path ?? "enabled")
                          : "not configured"}
                      </Badge>
                      <Badge tone={sink.syslog_enabled ? "good" : "neutral"}>
                        Syslog (/dev/log):{" "}
                        {sink.syslog_enabled ? "enabled" : "off"}
                      </Badge>
                      {sink.errors > 0 && (
                        <Badge tone="warn">
                          {sink.errors} sink{" "}
                          {sink.errors === 1 ? "error" : "errors"}
                        </Badge>
                      )}
                    </div>
                  )}
                </div>
              )
            )}
          </section>
          <div className="section-toolbar">
            <h3>Privileged operation jobs</h3>
            <Badge tone={jobsWsLive ? "good" : "neutral"}>
              {jobsWsLive ? "Live (WebSocket)" : "Polling"}
            </Badge>
          </div>
          {jobs.isPending ? (
            <Loading />
          ) : jobs.error ? (
            <Failure error={jobs.error} />
          ) : (
            <DataTable
              rows={jobs.data ?? []}
              label="operation jobs"
              columns={[
                {
                  key: "created_at",
                  label: "Created",
                  value: (j) => j.created_at,
                  render: (j) => new Date(j.created_at * 1000).toLocaleString(),
                },
                { key: "operation", label: "Operation" },
                {
                  key: "target",
                  label: "Target",
                  render: (j) => (
                    <button
                      type="button"
                      className="text-button"
                      onClick={() => setSelectedJobId(j.id)}
                    >
                      {j.target}
                    </button>
                  ),
                },
                {
                  key: "status",
                  label: "Status",
                  render: (j) => (
                    <Badge
                      tone={
                        j.status === "succeeded"
                          ? "good"
                          : j.status === "failed"
                            ? "warn"
                            : "neutral"
                      }
                    >
                      {j.status}
                    </Badge>
                  ),
                },
                {
                  key: "message",
                  label: "Details",
                  render: (j) => j.message ?? j.code ?? "—",
                },
              ]}
            />
          )}
          <h3>Audit events</h3>
          {audit.isPending ? (
            <Loading />
          ) : audit.error ? (
            <Failure error={audit.error} />
          ) : (
            <DataTable
              rows={audit.data ?? []}
              label="audit events"
              columns={[
                {
                  key: "timestamp",
                  label: "Time",
                  value: (a) => a.timestamp,
                  render: (a) => new Date(a.timestamp * 1000).toLocaleString(),
                },
                { key: "action", label: "Action" },
                { key: "target", label: "Target" },
                { key: "actor", label: "Application actor" },
                {
                  key: "outcome",
                  label: "Outcome",
                  render: (a) => (
                    <Badge
                      tone={
                        a.outcome === "success"
                          ? "good"
                          : a.outcome.includes("denied")
                            ? "warn"
                            : "neutral"
                      }
                    >
                      {a.outcome}
                    </Badge>
                  ),
                },
                {
                  key: "entry_hash",
                  label: "Integrity",
                  render: (a) =>
                    a.entry_hash ? (
                      <code>{a.entry_hash.slice(0, 10)}</code>
                    ) : (
                      <Badge tone="neutral">Legacy</Badge>
                    ),
                },
              ]}
            />
          )}
          <Modal
            open={selectedJobId !== null}
            onOpenChange={(v) => {
              if (!v) setSelectedJobId(null);
            }}
            title="Operation job details"
            description="Durable status tracked in SQLite without passwords or secrets."
          >
            {jobDetail.isPending ? (
              <Loading />
            ) : jobDetail.error ? (
              <Failure error={jobDetail.error} />
            ) : (
              <dl className="details-list">
                {Object.entries(jobDetail.data).map(([k, v]) => (
                  <div key={k}>
                    <dt>{k.replaceAll("_", " ")}</dt>
                    <dd>{v === null ? "—" : String(v)}</dd>
                  </div>
                ))}
              </dl>
            )}
          </Modal>
        </>
      )}
    </>
  );
}
