import { useState, type FormEvent } from "react";
import { useQuery, useQueryClient } from "@tanstack/react-query";
import { Link } from "react-router-dom";
import {
  Pencil,
  Play,
  Plus,
  Power,
  RefreshCw,
  ScrollText,
  Trash2,
} from "lucide-react";
import { api, mutate } from "../services/api";
import type {
  LinuxUser,
  ScheduledJobSpec,
  SchedulerJobAction,
  SchedulerStatus,
  TimerEntry,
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
import { Button } from "../components/ui/button";

const SCHEDULE_PRESETS = [
  { label: "Hourly", value: "hourly" },
  { label: "Daily", value: "daily" },
  { label: "Weekly", value: "weekly" },
  { label: "03:00 daily", value: "*-*-* 03:00:00" },
  { label: "Every 15m", value: "*:0/15" },
] as const;

type Filter = "all" | "managed" | "system";

function emptySpec(defaultUser: string): ScheduledJobSpec {
  return {
    name: "",
    description: "",
    user: defaultUser,
    on_calendar: "daily",
    command: "",
    args: [],
    working_dir: "",
    persistent: true,
    enabled: true,
  };
}

export function Scheduler() {
  const canManage = useAllowed("scheduler.manage");
  const { notify } = useActions();
  const client = useQueryClient();

  const [filter, setFilter] = useState<Filter>("all");
  const [editing, setEditing] = useState<{
    isNew: boolean;
    spec: ScheduledJobSpec;
    argsText: string;
  } | null>(null);
  const [formError, setFormError] = useState("");
  const [saving, setSaving] = useState(false);
  const [confirmAction, setConfirmAction] = useState<{
    name: string;
    action: SchedulerJobAction;
  } | null>(null);
  const [actionError, setActionError] = useState("");

  const q = useQuery({
    queryKey: ["scheduler"],
    queryFn: () => api<SchedulerStatus>("/scheduler"),
    retry: false,
  });

  const users = useQuery({
    queryKey: ["users"],
    queryFn: () => api<LinuxUser[]>("/users"),
    enabled: canManage,
    retry: false,
  });

  if (q.isPending) return <Loading />;
  if (q.error)
    return <Failure error={q.error} retry={() => void q.refetch()} />;

  const status = q.data;
  const writable = canManage && status.management;
  const regularUsers = (users.data ?? []).filter(
    (u) => !u.system && u.name !== "root" && u.name !== "linuxpilot",
  );
  const managedCount = status.timers.filter((t) => t.managed).length;
  const rows = status.timers.filter((t) =>
    filter === "managed" ? t.managed : filter === "system" ? !t.managed : true,
  );

  function openNew() {
    setFormError("");
    setEditing({
      isNew: true,
      spec: emptySpec(regularUsers[0]?.name ?? ""),
      argsText: "",
    });
  }

  function openEdit(timer: TimerEntry) {
    if (!timer.spec) return;
    setFormError("");
    setEditing({
      isNew: false,
      spec: {
        ...timer.spec,
        working_dir: timer.spec.working_dir ?? "",
      },
      argsText: timer.spec.args.join("\n"),
    });
  }

  async function saveJob(e: FormEvent) {
    e.preventDefault();
    if (!editing) return;
    setFormError("");
    const spec = editing.spec;
    const name = spec.name.trim();
    const command = spec.command.trim();
    const on_calendar = spec.on_calendar.trim();
    if (!name || !spec.user || !command || !on_calendar) {
      setFormError(
        "Fill in job name, Linux account, schedule, and executable path.",
      );
      return;
    }
    const trimmedArgs = editing.argsText.replace(/[\r\n]+$/, "");
    const args = trimmedArgs.length === 0 ? [] : trimmedArgs.split(/\r?\n/);
    const working_dir = spec.working_dir?.trim() || null;

    setSaving(true);
    try {
      await mutate("/operations", {
        operation: {
          operation: "scheduler_upsert",
          job: {
            name,
            description: spec.description.trim(),
            user: spec.user,
            on_calendar,
            command,
            args,
            working_dir,
            persistent: spec.persistent,
            enabled: spec.enabled,
          },
        },
        confirmed: true,
      });
      notify(
        `Scheduled job linuxpilot-job-${name}.timer ${editing.isNew ? "created" : "updated"}.`,
      );
      setEditing(null);
      await client.invalidateQueries({ queryKey: ["scheduler"] });
    } catch (err) {
      setFormError((err as Error).message);
    } finally {
      setSaving(false);
    }
  }

  async function executeAction() {
    if (!confirmAction) return;
    setSaving(true);
    setActionError("");
    try {
      await mutate("/operations", {
        operation: {
          operation: "scheduler_action",
          name: confirmAction.name,
          action: confirmAction.action,
        },
        confirmed: true,
      });
      const verb = {
        enable: "enabled",
        disable: "disabled",
        run_now: "triggered",
        delete: "deleted",
      }[confirmAction.action];
      notify(`Scheduled job "${confirmAction.name}" ${verb}.`);
      setConfirmAction(null);
      await client.invalidateQueries({ queryKey: ["scheduler"] });
    } catch (err) {
      setActionError((err as Error).message);
    } finally {
      setSaving(false);
    }
  }

  return (
    <>
      <div className="section-toolbar">
        <div className="row-actions" role="group" aria-label="Timer filter">
          {(
            [
              ["all", `All timers (${status.timers.length})`],
              ["managed", `LinuxPilot jobs (${managedCount})`],
              [
                "system",
                `System timers (${status.timers.length - managedCount})`,
              ],
            ] as const
          ).map(([key, label]) => (
            <Button
              key={key}
              size="sm"
              variant={filter === key ? "default" : "outline"}
              onClick={() => setFilter(key)}
            >
              {label}
            </Button>
          ))}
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
          {canManage && (
            <Button size="sm" disabled={!writable} onClick={openNew}>
              <Plus size={15} />
              New scheduled job…
            </Button>
          )}
        </div>
      </div>

      {!canManage && (
        <p className="muted">
          Turn on administrative access to create, run or manage scheduled user
          jobs.
        </p>
      )}

      {canManage && !status.management && (
        <Notice>
          Scheduled job management is turned off on this server (
          <code>scheduler_management = false</code> in the helper policy), or
          the helper is not running.
        </Notice>
      )}

      <DataTable<TimerEntry>
        rows={rows}
        label="timers"
        columns={[
          {
            key: "name",
            label: "Timer",
            render: (r) => (
              <div className="name-cell">
                <div>
                  <strong>{r.name}</strong>
                  <small>{r.description || r.unit}</small>
                </div>
                {r.managed && <Badge tone="good">Managed</Badge>}
              </div>
            ),
          },
          {
            key: "schedule",
            label: "Schedule",
            render: (r) => (
              <code className="wrap-cell">{r.schedule || "—"}</code>
            ),
          },
          {
            key: "active",
            label: "State",
            render: (r) => (
              <Badge
                tone={
                  r.active === "active"
                    ? "good"
                    : r.active === "failed"
                      ? "warn"
                      : "neutral"
                }
              >
                {r.active}
                {r.enabled ? ` · ${r.enabled}` : ""}
              </Badge>
            ),
          },
          {
            key: "next_run",
            label: "Next run",
            render: (r) => (
              <span className="wrap-cell">{r.next_run ?? "—"}</span>
            ),
          },
          {
            key: "last_run",
            label: "Last trigger",
            render: (r) => (
              <span className="wrap-cell">{r.last_run ?? "—"}</span>
            ),
          },
          {
            key: "actions",
            label: "Actions",
            render: (r) => (
              <div className="row-actions">
                {r.unit && (
                  <Link
                    className="btn btn-ghost btn-sm"
                    to={`/logs?unit=${encodeURIComponent(r.unit)}`}
                    title="Inspect unit logs"
                  >
                    <ScrollText size={14} />
                    Logs
                  </Link>
                )}
                {writable && r.managed && r.job_name && (
                  <>
                    <Button
                      size="sm"
                      variant="outline"
                      aria-label={`Run ${r.job_name} now`}
                      onClick={() => {
                        setActionError("");
                        setConfirmAction({
                          name: r.job_name!,
                          action: "run_now",
                        });
                      }}
                    >
                      <Play size={14} />
                      Run
                    </Button>
                    {r.spec && (
                      <Button
                        size="sm"
                        variant="ghost"
                        aria-label={`Edit ${r.job_name}`}
                        onClick={() => openEdit(r)}
                      >
                        <Pencil size={14} />
                      </Button>
                    )}
                    <Button
                      size="sm"
                      variant="ghost"
                      aria-label={
                        r.enabled === "enabled"
                          ? `Disable ${r.job_name}`
                          : `Enable ${r.job_name}`
                      }
                      onClick={() => {
                        setActionError("");
                        setConfirmAction({
                          name: r.job_name!,
                          action:
                            r.enabled === "enabled" ? "disable" : "enable",
                        });
                      }}
                    >
                      <Power size={14} />
                    </Button>
                    <Button
                      size="sm"
                      variant="ghost"
                      aria-label={`Delete ${r.job_name}`}
                      onClick={() => {
                        setActionError("");
                        setConfirmAction({
                          name: r.job_name!,
                          action: "delete",
                        });
                      }}
                    >
                      <Trash2 size={14} />
                    </Button>
                  </>
                )}
              </div>
            ),
          },
        ]}
      />

      <Modal
        open={!!editing}
        onOpenChange={(open) => {
          if (!open && !saving) setEditing(null);
        }}
        title={
          editing?.isNew
            ? "New scheduled user job"
            : `Edit linuxpilot-job-${editing?.spec.name ?? ""}`
        }
        description="Creates a hardened systemd timer and oneshot service running as a non-root user."
        wide
      >
        {editing && (
          <form onSubmit={saveJob}>
            <Notice>
              Jobs run as the chosen regular Linux account with{" "}
              <code>NoNewPrivileges=yes</code>, an empty capability set, and{" "}
              <code>PrivateTmp=yes</code>. No shell is invoked.
            </Notice>
            <div className="field-row">
              <label>
                Job name
                <input
                  aria-label="Job name"
                  placeholder="nightly-backup"
                  value={editing.spec.name}
                  disabled={!editing.isNew || saving}
                  onChange={(e) =>
                    setEditing({
                      ...editing,
                      spec: { ...editing.spec, name: e.target.value },
                    })
                  }
                />
                <small>
                  Creates{" "}
                  <code>
                    linuxpilot-job-{editing.spec.name || "name"}.timer
                  </code>
                </small>
              </label>
              <label>
                Run as Linux account
                <select
                  aria-label="Run as Linux account"
                  value={editing.spec.user}
                  disabled={saving}
                  onChange={(e) =>
                    setEditing({
                      ...editing,
                      spec: { ...editing.spec, user: e.target.value },
                    })
                  }
                >
                  <option value="">Select a regular account…</option>
                  {regularUsers.map((u) => (
                    <option key={u.name} value={u.name}>
                      {u.name} (UID {u.uid})
                    </option>
                  ))}
                </select>
                {!users.isPending && regularUsers.length === 0 && (
                  <small>
                    No regular non-root Linux accounts exist yet. Create one on
                    the <Link to="/users">Users</Link> page first.
                  </small>
                )}
              </label>
            </div>

            <label>
              Description (optional)
              <input
                aria-label="Job description"
                placeholder="Sync application data"
                maxLength={128}
                value={editing.spec.description}
                disabled={saving}
                onChange={(e) =>
                  setEditing({
                    ...editing,
                    spec: { ...editing.spec, description: e.target.value },
                  })
                }
              />
            </label>

            <label>
              Schedule (systemd OnCalendar)
              <input
                aria-label="OnCalendar schedule"
                placeholder="daily or *-*-* 03:00:00"
                value={editing.spec.on_calendar}
                disabled={saving}
                onChange={(e) =>
                  setEditing({
                    ...editing,
                    spec: { ...editing.spec, on_calendar: e.target.value },
                  })
                }
              />
              <div className="row-actions">
                {SCHEDULE_PRESETS.map((preset) => (
                  <Button
                    key={preset.value}
                    type="button"
                    size="sm"
                    variant="outline"
                    disabled={saving}
                    onClick={() =>
                      setEditing({
                        ...editing,
                        spec: {
                          ...editing.spec,
                          on_calendar: preset.value,
                        },
                      })
                    }
                  >
                    {preset.label}
                  </Button>
                ))}
              </div>
            </label>

            <div className="field-row">
              <label>
                Executable path
                <input
                  aria-label="Executable path"
                  placeholder="/usr/bin/rsync"
                  value={editing.spec.command}
                  disabled={saving}
                  onChange={(e) =>
                    setEditing({
                      ...editing,
                      spec: { ...editing.spec, command: e.target.value },
                    })
                  }
                />
              </label>
              <label>
                Working directory (optional)
                <input
                  aria-label="Working directory"
                  placeholder="/srv/linuxpilot/files"
                  value={editing.spec.working_dir ?? ""}
                  disabled={saving}
                  onChange={(e) =>
                    setEditing({
                      ...editing,
                      spec: { ...editing.spec, working_dir: e.target.value },
                    })
                  }
                />
              </label>
            </div>

            <label>
              Arguments (optional, one per line)
              <textarea
                aria-label="Command arguments"
                rows={3}
                placeholder={"-a\n/srv/source\n/srv/destination"}
                value={editing.argsText}
                disabled={saving}
                onChange={(e) =>
                  setEditing({ ...editing, argsText: e.target.value })
                }
              />
            </label>

            <div className="field-row">
              <label className="checkbox">
                <input
                  type="checkbox"
                  checked={editing.spec.persistent}
                  disabled={saving}
                  onChange={(e) =>
                    setEditing({
                      ...editing,
                      spec: { ...editing.spec, persistent: e.target.checked },
                    })
                  }
                />
                Persistent (run missed execution after boot)
              </label>
              <label className="checkbox">
                <input
                  type="checkbox"
                  checked={editing.spec.enabled}
                  disabled={saving}
                  onChange={(e) =>
                    setEditing({
                      ...editing,
                      spec: { ...editing.spec, enabled: e.target.checked },
                    })
                  }
                />
                Enable and start timer now
              </label>
            </div>

            {formError && <Notice kind="error">{formError}</Notice>}
            <div className="form-actions">
              <Button
                type="button"
                variant="outline"
                disabled={saving}
                onClick={() => setEditing(null)}
              >
                Cancel
              </Button>
              <Button type="submit" disabled={saving}>
                {saving ? "Validating & saving…" : "Save scheduled job"}
              </Button>
            </div>
          </form>
        )}
      </Modal>

      <Modal
        open={!!confirmAction}
        onOpenChange={(open) => {
          if (!open && !saving) setConfirmAction(null);
        }}
        title={
          confirmAction
            ? {
                enable: `Enable ${confirmAction.name}`,
                disable: `Disable ${confirmAction.name}`,
                run_now: `Run ${confirmAction.name} now`,
                delete: `Delete ${confirmAction.name}`,
              }[confirmAction.action]
            : "Scheduled job action"
        }
        description="Applies only to LinuxPilot-managed timer units."
      >
        {confirmAction && (
          <>
            <p>
              {
                {
                  enable: `Enable and start linuxpilot-job-${confirmAction.name}.timer?`,
                  disable: `Disable and stop linuxpilot-job-${confirmAction.name}.timer?`,
                  run_now: `Start linuxpilot-job-${confirmAction.name}.service immediately in the background? Output is written to the systemd journal.`,
                  delete: `Stop, disable and permanently delete linuxpilot-job-${confirmAction.name}.timer and its service unit?`,
                }[confirmAction.action]
              }
            </p>
            {actionError && <Notice kind="error">{actionError}</Notice>}
            <div className="form-actions">
              <Button
                variant="outline"
                disabled={saving}
                onClick={() => setConfirmAction(null)}
              >
                Cancel
              </Button>
              <Button
                variant={
                  confirmAction.action === "delete" ? "destructive" : "default"
                }
                disabled={saving}
                onClick={() => void executeAction()}
              >
                {saving ? "Running…" : "Confirm"}
              </Button>
            </div>
          </>
        )}
      </Modal>
    </>
  );
}
