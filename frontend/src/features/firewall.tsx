import { useCallback, useEffect, useState, type FormEvent } from "react";
import { useQuery, useQueryClient } from "@tanstack/react-query";
import {
  Plus,
  Power,
  RefreshCw,
  Shield,
  ShieldOff,
  Trash2,
} from "lucide-react";
import { api, mutate } from "../services/api";
import type {
  FirewallChange,
  FirewallDefaultPolicy,
  FirewallDirection,
  FirewallLogging,
  FirewallProtocol,
  FirewallRule,
  FirewallRuleAction,
  FirewallStatus,
} from "../types/api";
import { useAllowed } from "../app/context";
import {
  Badge,
  DataTable,
  Failure,
  Loading,
  Notice,
} from "../components/common";
import { Modal, useActions } from "../components/dialog";
import { RollbackBanner } from "../components/rollback";
import { Button } from "../components/ui/button";
import {
  validateFirewallComment,
  validateFirewallPort,
  validateIpOrCidr,
} from "../lib/net";

const ROLLBACK_OPTIONS = [30, 60, 120, 180, 300] as const;

function isStagedSshInboundAllow(line: string): boolean {
  // Strip any trailing UFW comment clause before inspecting tokens.
  const withoutComment = line.replace(/\bcomment\b.*$/i, "").trim();
  const tokens = withoutComment.toLowerCase().split(/\s+/).filter(Boolean);
  if (tokens.length < 2) return false;
  let idx = tokens[0] === "ufw" ? 1 : 0;
  const action = tokens[idx];
  if (action !== "allow" && action !== "limit") return false;
  idx += 1;
  // Reject explicit outgoing rules, interface-scoped rules, or restricted sources.
  if (tokens[idx] === "out") return false;
  if (tokens[idx] === "in") idx += 1;
  if (tokens.includes("on") || tokens.includes("out")) return false;
  const fromIdx = tokens.indexOf("from", idx);
  if (fromIdx !== -1) {
    const src = tokens[fromIdx + 1] ?? "";
    if (src !== "any" && src !== "0.0.0.0/0") return false;
  }
  // Check remaining tokens for SSH port 22, 22/tcp, ssh, or OpenSSH profile (never UDP-only).
  const rest = tokens.slice(idx);
  for (let i = 0; i < rest.length; i += 1) {
    if (rest[i] === "proto") {
      const proto = rest[i + 1] ?? "";
      if (proto !== "tcp" && proto !== "any") {
        return false;
      }
    }
  }
  for (let i = 0; i < rest.length; i += 1) {
    const t = rest[i];
    if (t === "22" || t === "22/tcp" || t === "ssh" || t === "openssh") {
      return true;
    }
    if (t === "port" && (rest[i + 1] === "22" || rest[i + 1] === "ssh")) {
      return true;
    }
  }
  return false;
}

export function hasSshRule(status: FirewallStatus): boolean {
  const activeMatch = (status.rules ?? []).some((r) => {
    if ((r.action !== "allow" && r.action !== "limit") || r.direction !== "in")
      return false;
    if (r.v6 || /\(v6\)/i.test(r.to)) return false;
    const to = r.to.trim();
    if (/\bon\s+\S+/i.test(to)) return false;
    const portOk = /^22(\/tcp)?(\s|$)|^ssh(\s|$)|^openssh(\s|$)/i.test(to);
    const from = (r.from ?? "").trim();
    const fromOk = !from || /^(anywhere|0\.0\.0\.0\/0)(\s|$)/i.test(from);
    return portOk && fromOk;
  });
  const stagedMatch = (status.added_rules ?? []).some(isStagedSshInboundAllow);
  return activeMatch || stagedMatch;
}

function actionTone(action: string): "good" | "warn" | "neutral" {
  if (action === "allow") return "good";
  if (action === "limit") return "warn";
  return "neutral";
}

export function Firewall() {
  const canManage = useAllowed("firewall.manage");
  const { notify } = useActions();
  const client = useQueryClient();

  const q = useQuery({
    queryKey: ["firewall"],
    queryFn: () => api<FirewallStatus>("/firewall"),
    retry: false,
  });

  const [rollbackSeconds, setRollbackSeconds] = useState(60);
  const [incoming, setIncoming] = useState<FirewallDefaultPolicy>("deny");
  const [outgoing, setOutgoing] = useState<FirewallDefaultPolicy>("allow");
  const [logging, setLogging] = useState<FirewallLogging>("low");

  const [ruleAction, setRuleAction] = useState<FirewallRuleAction>("allow");
  const [direction, setDirection] = useState<FirewallDirection>("in");
  const [port, setPort] = useState("");
  const [protocol, setProtocol] = useState<FirewallProtocol>("tcp");
  const [from, setFrom] = useState("");
  const [comment, setComment] = useState("");
  const [formError, setFormError] = useState("");

  const [confirming, setConfirming] = useState<{
    change: FirewallChange;
    title: string;
    description: string;
    warning?: string;
  } | null>(null);
  const [busy, setBusy] = useState(false);
  const [modalError, setModalError] = useState("");

  useEffect(() => {
    if (!q.data?.installed) return;
    const inc = q.data.defaults?.incoming;
    if (inc === "allow" || inc === "deny" || inc === "reject") setIncoming(inc);
    const out = q.data.defaults?.outgoing;
    if (out === "allow" || out === "deny" || out === "reject") setOutgoing(out);
    const log = q.data.logging;
    if (
      log === "off" ||
      log === "low" ||
      log === "medium" ||
      log === "high" ||
      log === "full"
    ) {
      setLogging(log);
    }
  }, [q.data]);

  const handleSettled = useCallback(
    (message: string) => {
      notify(message);
      void client.invalidateQueries({ queryKey: ["firewall"] });
    },
    [client, notify],
  );

  if (q.isPending) return <Loading />;
  if (q.error)
    return <Failure error={q.error} retry={() => void q.refetch()} />;

  const status = q.data;
  const pending = status.pending_rollback;
  const writable =
    canManage && status.installed === true && status.management && !pending;

  async function applyChange() {
    if (!confirming) return;
    setBusy(true);
    setModalError("");
    try {
      await mutate("/operations", {
        operation: {
          operation: "firewall",
          change: confirming.change,
          rollback_seconds: rollbackSeconds,
        },
        confirmed: true,
      });
      const appliedAction = confirming.change.action;
      setConfirming(null);
      if (appliedAction === "add_rule") {
        setPort("");
        setFrom("");
        setComment("");
      }
      notify(
        `Firewall change applied. Confirm within ${rollbackSeconds}s to keep it.`,
      );
      await client.invalidateQueries({ queryKey: ["firewall"] });
    } catch (e) {
      setModalError((e as Error).message);
    } finally {
      setBusy(false);
    }
  }

  function submitAddRule(e: FormEvent) {
    e.preventDefault();
    setFormError("");
    const trimmedPort = port.trim();
    const portErr = validateFirewallPort(trimmedPort, protocol);
    if (portErr) {
      setFormError(portErr);
      return;
    }
    const trimmedFrom = from.trim();
    if (trimmedFrom) {
      const fromErr = validateIpOrCidr(trimmedFrom);
      if (fromErr) {
        setFormError(fromErr);
        return;
      }
    }
    const trimmedComment = comment.trim();
    if (trimmedComment) {
      const commentErr = validateFirewallComment(trimmedComment);
      if (commentErr) {
        setFormError(commentErr);
        return;
      }
    }
    const change: FirewallChange = {
      action: "add_rule",
      rule_action: ruleAction,
      direction,
      port: trimmedPort,
      protocol,
      ...(trimmedFrom ? { from: trimmedFrom } : {}),
      ...(trimmedComment ? { comment: trimmedComment } : {}),
    };
    setModalError("");
    setConfirming({
      change,
      title: "Add firewall rule",
      description: `Apply UFW rule: ${ruleAction} ${direction} ${trimmedPort}${protocol === "any" ? "" : `/${protocol}`}${trimmedFrom ? ` from ${trimmedFrom}` : ""}.`,
    });
  }

  function requestToggle() {
    setModalError("");
    if (status.active) {
      setConfirming({
        change: { action: "disable" },
        title: "Disable UFW firewall",
        description:
          "Stops UFW packet filtering until re-enabled. Existing rules remain stored on disk.",
      });
    } else {
      const sshPresent = hasSshRule(status);
      setConfirming({
        change: { action: "enable" },
        title: "Enable UFW firewall",
        description:
          "Starts UFW packet filtering using the configured default policies and rules.",
        warning: sshPresent
          ? undefined
          : "No incoming allow/limit rule for SSH (port 22) was detected. If you are connected over SSH, add an SSH rule first or rely on the automatic rollback timer.",
      });
    }
  }

  return (
    <>
      <div className="section-toolbar">
        <div className="row-actions">
          <Badge
            tone={
              status.installed &&
              status.helper_available !== false &&
              status.active
                ? "good"
                : "neutral"
            }
          >
            {status.installed === false
              ? "Not installed"
              : status.installed === null || status.helper_available === false
                ? "Status unavailable"
                : status.active
                  ? "Active"
                  : "Inactive"}
          </Badge>
          {status.installed && (
            <span className="muted">
              UFW · IPv6 {status.ipv6 ? "enabled" : "disabled"} · Logging{" "}
              {status.logging ?? "unknown"}
            </span>
          )}
        </div>
        <div className="row-actions">
          <Button
            variant="outline"
            size="sm"
            onClick={() => void q.refetch()}
            disabled={q.isFetching}
          >
            <RefreshCw size={15} />
            Refresh
          </Button>
          {status.installed && (
            <Button
              size="sm"
              variant={status.active ? "outline" : "default"}
              disabled={!writable}
              onClick={requestToggle}
            >
              {status.active ? <ShieldOff size={15} /> : <Power size={15} />}
              {status.active ? "Disable firewall" : "Enable firewall"}
            </Button>
          )}
        </div>
      </div>

      {pending && (
        <RollbackBanner
          pending={pending}
          canManage={canManage && status.management}
          onSettled={handleSettled}
        />
      )}

      {status.installed !== true && (
        <Notice>
          {status.reason ??
            "UFW is unavailable on this server. Install the ufw package to inspect and manage firewall rules."}
        </Notice>
      )}

      {status.installed === true && !canManage && (
        <p className="muted">
          Turn on administrative access to change firewall rules, default
          policies, or UFW state.
        </p>
      )}

      {status.installed === true && canManage && !status.management && (
        <Notice>
          Firewall changes are turned off on this server (
          <code>firewall_management = false</code> in the helper policy).
        </Notice>
      )}

      {status.installed === true && (
        <>
          <div className="settings-grid">
            <section className="panel settings-panel">
              <h3>
                <Shield size={16} />
                Default policies & logging
              </h3>
              <dl className="details-list">
                <dt>Incoming</dt>
                <dd>{status.defaults?.incoming ?? "—"}</dd>
                <dt>Outgoing</dt>
                <dd>{status.defaults?.outgoing ?? "—"}</dd>
                <dt>Routed</dt>
                <dd>{status.defaults?.routed ?? "—"}</dd>
                <dt>Logging</dt>
                <dd>{status.logging ?? "—"}</dd>
              </dl>
              {canManage && status.management && (
                <div className="config-inline-form">
                  <div className="field-row">
                    <label>
                      Incoming default
                      <select
                        aria-label="Incoming default policy"
                        value={incoming}
                        disabled={!writable}
                        onChange={(e) =>
                          setIncoming(e.target.value as FirewallDefaultPolicy)
                        }
                      >
                        <option value="deny">deny</option>
                        <option value="reject">reject</option>
                        <option value="allow">allow</option>
                      </select>
                    </label>
                    <label>
                      Outgoing default
                      <select
                        aria-label="Outgoing default policy"
                        value={outgoing}
                        disabled={!writable}
                        onChange={(e) =>
                          setOutgoing(e.target.value as FirewallDefaultPolicy)
                        }
                      >
                        <option value="allow">allow</option>
                        <option value="deny">deny</option>
                        <option value="reject">reject</option>
                      </select>
                    </label>
                  </div>
                  <div className="row-actions">
                    <Button
                      size="sm"
                      variant="outline"
                      disabled={!writable}
                      onClick={() => {
                        setModalError("");
                        setConfirming({
                          change: {
                            action: "set_defaults",
                            incoming,
                            outgoing,
                          },
                          title: "Update default policies",
                          description: `Set default incoming policy to "${incoming}" and outgoing policy to "${outgoing}".`,
                        });
                      }}
                    >
                      Apply defaults
                    </Button>
                  </div>

                  <div className="field-row">
                    <label>
                      Logging level
                      <select
                        aria-label="UFW logging level"
                        value={logging}
                        disabled={!writable}
                        onChange={(e) =>
                          setLogging(e.target.value as FirewallLogging)
                        }
                      >
                        <option value="off">off</option>
                        <option value="low">low</option>
                        <option value="medium">medium</option>
                        <option value="high">high</option>
                        <option value="full">full</option>
                      </select>
                    </label>
                    <label>
                      Rollback window
                      <select
                        aria-label="Rollback timeout"
                        value={rollbackSeconds}
                        disabled={!writable}
                        onChange={(e) =>
                          setRollbackSeconds(Number(e.target.value))
                        }
                      >
                        {ROLLBACK_OPTIONS.map((s) => (
                          <option key={s} value={s}>
                            {s} seconds
                          </option>
                        ))}
                      </select>
                    </label>
                  </div>
                  <div className="row-actions">
                    <Button
                      size="sm"
                      variant="outline"
                      disabled={!writable}
                      onClick={() => {
                        setModalError("");
                        setConfirming({
                          change: { action: "set_logging", level: logging },
                          title: "Update UFW logging",
                          description: `Set UFW logging level to "${logging}".`,
                        });
                      }}
                    >
                      Apply logging
                    </Button>
                  </div>
                </div>
              )}
            </section>

            <section className="panel settings-panel">
              <h3>
                <Plus size={16} />
                Add rule
              </h3>
              <form className="wide-form" onSubmit={submitAddRule}>
                <div className="field-row">
                  <label>
                    Action
                    <select
                      aria-label="Rule action"
                      value={ruleAction}
                      disabled={!writable}
                      onChange={(e) =>
                        setRuleAction(e.target.value as FirewallRuleAction)
                      }
                    >
                      <option value="allow">allow</option>
                      <option value="limit">limit (rate-limit)</option>
                      <option value="deny">deny</option>
                      <option value="reject">reject</option>
                    </select>
                  </label>
                  <label>
                    Direction
                    <select
                      aria-label="Rule direction"
                      value={direction}
                      disabled={!writable}
                      onChange={(e) =>
                        setDirection(e.target.value as FirewallDirection)
                      }
                    >
                      <option value="in">incoming</option>
                      <option value="out">outgoing</option>
                    </select>
                  </label>
                </div>
                <div className="field-row">
                  <label>
                    Port or range
                    <input
                      aria-label="Port or range"
                      placeholder="22 or 8000:8100"
                      value={port}
                      disabled={!writable}
                      onChange={(e) => setPort(e.target.value)}
                    />
                  </label>
                  <label>
                    Protocol
                    <select
                      aria-label="Protocol"
                      value={protocol}
                      disabled={!writable}
                      onChange={(e) =>
                        setProtocol(e.target.value as FirewallProtocol)
                      }
                    >
                      <option value="tcp">tcp</option>
                      <option value="udp">udp</option>
                      <option value="any">any</option>
                    </select>
                  </label>
                </div>
                <div className="field-row">
                  <label>
                    Source IP or CIDR (optional)
                    <input
                      aria-label="Source IP or CIDR"
                      placeholder="Anywhere (or e.g. 10.0.0.0/8)"
                      value={from}
                      disabled={!writable}
                      onChange={(e) => setFrom(e.target.value)}
                    />
                  </label>
                  <label>
                    Comment (optional)
                    <input
                      aria-label="Rule comment"
                      placeholder="e.g. SSH from office"
                      maxLength={64}
                      value={comment}
                      disabled={!writable}
                      onChange={(e) => setComment(e.target.value)}
                    />
                  </label>
                </div>
                {formError && <Notice kind="error">{formError}</Notice>}
                <div className="row-actions">
                  <Button type="submit" size="sm" disabled={!writable}>
                    <Plus size={15} />
                    Add rule…
                  </Button>
                </div>
              </form>
            </section>
          </div>

          {status.active ? (
            <DataTable<FirewallRule>
              rows={status.rules ?? []}
              label="firewall rules"
              columns={[
                { key: "number", label: "#", value: (r) => r.number },
                {
                  key: "to",
                  label: "To",
                  render: (r) => <code>{r.to}</code>,
                },
                {
                  key: "action",
                  label: "Action",
                  render: (r) => (
                    <Badge tone={actionTone(r.action)}>
                      {r.action.toUpperCase()} {r.direction.toUpperCase()}
                    </Badge>
                  ),
                },
                { key: "from", label: "From" },
                {
                  key: "comment",
                  label: "Comment",
                  render: (r) => r.comment ?? "—",
                },
                ...(canManage && status.management
                  ? [
                      {
                        key: "actions",
                        label: "Manage",
                        render: (r: FirewallRule) => (
                          <Button
                            variant="ghost"
                            size="sm"
                            disabled={!writable}
                            aria-label={`Delete rule ${r.number}`}
                            onClick={() => {
                              setModalError("");
                              setConfirming({
                                change: {
                                  action: "delete_rule",
                                  number: r.number,
                                },
                                title: `Delete rule #${r.number}`,
                                description: `Remove UFW rule #${r.number} (${r.action.toUpperCase()} ${r.direction.toUpperCase()} ${r.to} from ${r.from}).`,
                              });
                            }}
                          >
                            <Trash2 size={14} />
                            Delete
                          </Button>
                        ),
                      },
                    ]
                  : []),
              ]}
            />
          ) : (
            <section className="panel settings-panel">
              <h3>Configured rules (firewall inactive)</h3>
              {(status.added_rules?.length ?? 0) > 0 ? (
                <pre>{status.added_rules!.join("\n")}</pre>
              ) : (
                <p className="muted">
                  No rules have been added yet. Add an SSH rule (for example
                  port 22/tcp) before enabling UFW on a remote server.
                </p>
              )}
            </section>
          )}

          {status.raw_status && (
            <details className="panel raw-details">
              <summary>Raw UFW status output</summary>
              <pre>{status.raw_status}</pre>
            </details>
          )}
        </>
      )}

      <Modal
        open={!!confirming}
        onOpenChange={(open) => {
          if (!open && !busy) setConfirming(null);
        }}
        title={confirming?.title ?? "Confirm firewall change"}
        description="Applied immediately with an automatic timed rollback."
      >
        {confirming && (
          <>
            <p>{confirming.description}</p>
            {confirming.warning && (
              <Notice kind="warning">{confirming.warning}</Notice>
            )}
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
              <Button disabled={busy} onClick={() => void applyChange()}>
                {busy ? "Applying…" : "Apply with rollback"}
              </Button>
            </div>
          </>
        )}
      </Modal>
    </>
  );
}
