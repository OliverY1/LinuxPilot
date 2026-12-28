import { useState } from "react";
import { useQuery, useQueryClient } from "@tanstack/react-query";
import { HardDrive, RefreshCw, ShieldAlert, Sparkles } from "lucide-react";
import { api, mutate } from "../services/api";
import type {
  BlockDevice,
  MountEntry,
  SmartHealth,
  StorageMountAction,
  StorageStatus,
} from "../types/api";
import { useAllowed } from "../app/context";
import {
  Badge,
  DataTable,
  Failure,
  Loading,
  Notice,
  bytes,
} from "../components/common";
import { Modal } from "../components/dialog";
import { Button } from "../components/ui/button";

type Tab = "disks" | "mounts" | "swap";

interface FlatDevice {
  name: string;
  depth: number;
  type: string;
  size: number;
  model: string;
  tran: string;
  fstype: string;
  mounts: string;
  ro: boolean;
}

function flattenDevices(
  devices: BlockDevice[] | undefined,
  depth = 0,
): FlatDevice[] {
  if (!devices) return [];
  const rows: FlatDevice[] = [];
  for (const d of devices) {
    const mountList = (d.mountpoints ?? [])
      .filter((m): m is string => Boolean(m))
      .join(", ");
    rows.push({
      name: d.name,
      depth,
      type: d.type ?? "—",
      size: Number(d.size ?? 0),
      model: d.model?.trim() || "—",
      tran: d.tran?.trim() || "—",
      fstype: d.fstype?.trim() || "—",
      mounts: mountList || "—",
      ro: Boolean(d.ro),
    });
    if (d.children?.length) {
      rows.push(...flattenDevices(d.children, depth + 1));
    }
  }
  return rows;
}

function describeAction(action: StorageMountAction, target: string) {
  switch (action) {
    case "mount":
      return {
        title: `Mount ${target}`,
        description: `Mounts ${target} using its configured entry in /etc/fstab (mount -- ${target}).`,
        verb: "Mount",
        destructive: false,
      };
    case "unmount":
      return {
        title: `Unmount ${target}`,
        description: `Unmounts ${target} (umount -- ${target}). Open files or active services using this mount may cause unmount to be refused.`,
        verb: "Unmount",
        destructive: true,
      };
    case "remount_ro":
      return {
        title: `Remount ${target} read-only`,
        description: `Remounts ${target} read-only (mount -o remount,ro -- ${target}) without changing /etc/fstab.`,
        verb: "Remount read-only",
        destructive: true,
      };
    case "fstrim":
      return {
        title: `Discard unused blocks (TRIM) on ${target}`,
        description: `Runs fstrim -- ${target} to discard unused blocks on SSD/NVMe or thin-provisioned storage.`,
        verb: "Run TRIM",
        destructive: false,
      };
  }
}

export function Storage() {
  const canManage = useAllowed("storage.manage");
  const client = useQueryClient();
  const [tab, setTab] = useState<Tab>("disks");
  const [pending, setPending] = useState<{
    target: string;
    action: StorageMountAction;
  } | null>(null);
  const [busy, setBusy] = useState(false);
  const [actionError, setActionError] = useState("");
  const [feedback, setFeedback] = useState("");

  const q = useQuery({
    queryKey: ["storage"],
    queryFn: () => api<StorageStatus>("/storage"),
    retry: false,
  });

  if (q.isPending) return <Loading />;
  if (q.error)
    return <Failure error={q.error} retry={() => void q.refetch()} />;

  const data = q.data;
  const writable = canManage && data.management === true;
  const flatDevices = flattenDevices(data.devices?.blockdevices);
  const mountedSet = new Set((data.mounts ?? []).map((m) => m.target));
  const smartAlerts = (data.smart ?? []).filter((s) => s.passed === false);

  async function applyMountAction() {
    if (!pending) return;
    setBusy(true);
    setActionError("");
    setFeedback("");
    try {
      await mutate("/operations", {
        operation: {
          operation: "storage_mount",
          target: pending.target,
          action: pending.action,
        },
        confirmed: true,
      });
      setFeedback(
        `${describeAction(pending.action, pending.target).verb} completed for ${pending.target}.`,
      );
      setPending(null);
      await client.invalidateQueries({ queryKey: ["storage"] });
    } catch (e) {
      setActionError((e as Error).message);
    } finally {
      setBusy(false);
    }
  }

  return (
    <>
      <div className="section-toolbar">
        <div className="row-actions">
          <Badge tone={smartAlerts.length > 0 ? "warn" : "good"}>
            {smartAlerts.length > 0
              ? `${smartAlerts.length} SMART warning${smartAlerts.length === 1 ? "" : "s"}`
              : `${flatDevices.filter((d) => d.type === "disk").length} disks`}
          </Badge>
          <span className="muted">
            {(data.mounts ?? []).length} active mounts ·{" "}
            {(data.fstab ?? []).length} fstab entries ·{" "}
            {(data.swaps ?? []).length} swap targets
          </span>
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

      {feedback && <Notice>{feedback}</Notice>}

      {smartAlerts.length > 0 && (
        <Notice kind="error">
          <ShieldAlert size={16} /> <strong>Disk health alert:</strong> SMART
          reported a failing status on{" "}
          {smartAlerts.map((s) => s.device).join(", ")}. Back up data from
          affected drives promptly.
        </Notice>
      )}

      {!canManage && (
        <p className="muted">
          Turn on administrative access to mount, unmount, remount read-only, or
          run TRIM on filesystems.
        </p>
      )}
      {canManage && !data.management && (
        <Notice>
          Storage mount actions are turned off in{" "}
          <code>/etc/linuxpilot/helper.toml</code> (
          <code>storage_management</code>) or the privileged helper is not
          running.
        </Notice>
      )}

      <div className="row-actions" role="tablist" aria-label="Storage views">
        <Button
          size="sm"
          role="tab"
          aria-selected={tab === "disks"}
          variant={tab === "disks" ? "default" : "outline"}
          onClick={() => setTab("disks")}
        >
          <HardDrive size={14} />
          Disks &amp; SMART
        </Button>
        <Button
          size="sm"
          role="tab"
          aria-selected={tab === "mounts"}
          variant={tab === "mounts" ? "default" : "outline"}
          onClick={() => setTab("mounts")}
        >
          Mounts &amp; fstab
        </Button>
        <Button
          size="sm"
          role="tab"
          aria-selected={tab === "swap"}
          variant={tab === "swap" ? "default" : "outline"}
          onClick={() => setTab("swap")}
        >
          Swap &amp; RAID
        </Button>
      </div>

      {tab === "disks" && (
        <>
          <section className="panel settings-panel">
            <div className="panel-heading">
              <h3>SMART disk health</h3>
            </div>
            {!data.smart_available ? (
              <Notice>
                SMART health telemetry requires <code>smartmontools</code> (
                <code>/usr/sbin/smartctl</code>) and the privileged helper.
                Install <code>smartmontools</code> on Debian/Ubuntu servers to
                monitor physical drive health.
              </Notice>
            ) : data.smart.length === 0 ? (
              <p className="muted">
                No SMART-capable physical disks reported (virtual or passthrough
                disks often do not expose SMART attributes).
              </p>
            ) : (
              <DataTable
                rows={data.smart}
                label="SMART disk health"
                columns={[
                  {
                    key: "device",
                    label: "Device",
                    render: (s: SmartHealth) => <strong>{s.device}</strong>,
                  },
                  {
                    key: "model",
                    label: "Model",
                    render: (s: SmartHealth) => s.model ?? "—",
                  },
                  {
                    key: "passed",
                    label: "Health",
                    render: (s: SmartHealth) =>
                      s.passed === true ? (
                        <Badge tone="good">PASSED</Badge>
                      ) : s.passed === false ? (
                        <Badge tone="warn">FAILED</Badge>
                      ) : (
                        <Badge tone="neutral">Unknown</Badge>
                      ),
                  },
                  {
                    key: "temperature_c",
                    label: "Temp",
                    render: (s: SmartHealth) =>
                      s.temperature_c != null ? `${s.temperature_c} °C` : "—",
                  },
                  {
                    key: "power_on_hours",
                    label: "Power-on",
                    render: (s: SmartHealth) =>
                      s.power_on_hours != null
                        ? `${s.power_on_hours.toLocaleString()} h`
                        : "—",
                  },
                  {
                    key: "wear_percent",
                    label: "Wear / Realloc",
                    render: (s: SmartHealth) => {
                      const parts: string[] = [];
                      if (s.wear_percent != null)
                        parts.push(`${s.wear_percent}% used`);
                      if (s.reallocated_sectors != null)
                        parts.push(`${s.reallocated_sectors} realloc`);
                      return parts.length ? parts.join(" · ") : "—";
                    },
                  },
                ]}
              />
            )}
          </section>

          <DataTable
            rows={flatDevices}
            label="block devices"
            columns={[
              {
                key: "name",
                label: "Device",
                render: (r) => (
                  <span style={{ paddingLeft: `${r.depth * 16}px` }}>
                    <strong>{r.name}</strong>
                  </span>
                ),
              },
              { key: "type", label: "Type" },
              { key: "model", label: "Model" },
              { key: "tran", label: "Bus" },
              {
                key: "size",
                label: "Capacity",
                value: (r) => r.size,
                render: (r) => bytes(r.size),
              },
              { key: "fstype", label: "Filesystem" },
              { key: "mounts", label: "Mount points" },
              {
                key: "ro",
                label: "Mode",
                render: (r) => (
                  <Badge tone={r.ro ? "warn" : "neutral"}>
                    {r.ro ? "Read-only" : "RW"}
                  </Badge>
                ),
              },
            ]}
          />
        </>
      )}

      {tab === "mounts" && (
        <>
          <section className="panel settings-panel">
            <div className="panel-heading">
              <h3>Active mounts</h3>
            </div>
            <DataTable
              rows={data.mounts ?? []}
              label="active mounts"
              columns={[
                {
                  key: "target",
                  label: "Mount point",
                  render: (m: MountEntry) => (
                    <>
                      <strong>{m.target}</strong>{" "}
                      {m.protected && <Badge tone="neutral">Protected</Badge>}
                    </>
                  ),
                },
                { key: "source", label: "Source" },
                { key: "fstype", label: "Type" },
                {
                  key: "read_only",
                  label: "Mode",
                  render: (m: MountEntry) => (
                    <Badge tone={m.read_only ? "warn" : "good"}>
                      {m.read_only ? "Read-only" : "Read-write"}
                    </Badge>
                  ),
                },
                ...(writable
                  ? [
                      {
                        key: "actions",
                        label: "Actions",
                        render: (m: MountEntry) => (
                          <div className="row-actions">
                            {!m.read_only && (
                              <Button
                                size="sm"
                                variant="outline"
                                onClick={() => {
                                  setActionError("");
                                  setPending({
                                    target: m.target,
                                    action: "fstrim",
                                  });
                                }}
                              >
                                <Sparkles size={13} />
                                TRIM
                              </Button>
                            )}
                            {!m.protected && !m.read_only && (
                              <Button
                                size="sm"
                                variant="outline"
                                onClick={() => {
                                  setActionError("");
                                  setPending({
                                    target: m.target,
                                    action: "remount_ro",
                                  });
                                }}
                              >
                                Remount RO
                              </Button>
                            )}
                            {!m.protected && (
                              <Button
                                size="sm"
                                variant="destructive"
                                onClick={() => {
                                  setActionError("");
                                  setPending({
                                    target: m.target,
                                    action: "unmount",
                                  });
                                }}
                              >
                                Unmount
                              </Button>
                            )}
                          </div>
                        ),
                      },
                    ]
                  : []),
              ]}
            />
          </section>

          <section className="panel settings-panel">
            <div className="panel-heading">
              <h3>Configured mounts (/etc/fstab)</h3>
            </div>
            <DataTable
              rows={data.fstab ?? []}
              label="fstab entries"
              columns={[
                {
                  key: "target",
                  label: "Target",
                  render: (f) => (
                    <>
                      <strong>{f.target}</strong>{" "}
                      {f.protected && <Badge tone="neutral">System</Badge>}
                    </>
                  ),
                },
                { key: "source", label: "Source" },
                { key: "fstype", label: "Filesystem" },
                { key: "options", label: "Options" },
                {
                  key: "state",
                  label: "Status",
                  render: (f) => {
                    if (f.fstype === "swap")
                      return <Badge tone="neutral">Swap</Badge>;
                    const isMounted = mountedSet.has(f.target);
                    return (
                      <Badge tone={isMounted ? "good" : "neutral"}>
                        {isMounted ? "Mounted" : "Unmounted"}
                      </Badge>
                    );
                  },
                },
                ...(writable
                  ? [
                      {
                        key: "actions",
                        label: "",
                        render: (f: {
                          target: string;
                          fstype: string;
                          protected: boolean;
                        }) =>
                          f.fstype !== "swap" && !mountedSet.has(f.target) ? (
                            <Button
                              size="sm"
                              variant="outline"
                              onClick={() => {
                                setActionError("");
                                setPending({
                                  target: f.target,
                                  action: "mount",
                                });
                              }}
                            >
                              Mount
                            </Button>
                          ) : null,
                      },
                    ]
                  : []),
              ]}
            />
          </section>
        </>
      )}

      {tab === "swap" && (
        <>
          <section className="panel settings-panel">
            <div className="panel-heading">
              <h3>Swap devices</h3>
            </div>
            {data.swaps && data.swaps.length > 0 ? (
              <DataTable
                rows={data.swaps}
                label="swap devices"
                columns={[
                  {
                    key: "filename",
                    label: "Device / File",
                    render: (s) => <strong>{s.filename}</strong>,
                  },
                  { key: "kind", label: "Type" },
                  {
                    key: "size_bytes",
                    label: "Size",
                    value: (s) => s.size_bytes,
                    render: (s) => bytes(s.size_bytes),
                  },
                  {
                    key: "used_bytes",
                    label: "Used",
                    value: (s) => s.used_bytes,
                    render: (s) => bytes(s.used_bytes),
                  },
                  { key: "priority", label: "Priority" },
                ]}
              />
            ) : (
              <p className="muted">No active swap devices configured.</p>
            )}
          </section>

          <section className="panel">
            <div className="panel-heading">
              <h3>Software RAID (/proc/mdstat)</h3>
            </div>
            <pre>{data.raid?.trim() || "No mdadm software RAID arrays"}</pre>
          </section>
        </>
      )}

      <Modal
        open={pending !== null}
        onOpenChange={(open) => !open && !busy && setPending(null)}
        title={
          pending
            ? describeAction(pending.action, pending.target).title
            : "Storage action"
        }
        description={
          pending
            ? describeAction(pending.action, pending.target).description
            : ""
        }
      >
        {actionError && <Notice kind="error">{actionError}</Notice>}
        <div className="form-actions">
          <Button
            variant="outline"
            disabled={busy}
            onClick={() => setPending(null)}
          >
            Cancel
          </Button>
          <Button
            variant={
              pending &&
              describeAction(pending.action, pending.target).destructive
                ? "destructive"
                : "default"
            }
            disabled={busy}
            onClick={() => void applyMountAction()}
          >
            {busy
              ? "Applying…"
              : pending
                ? describeAction(pending.action, pending.target).verb
                : "Confirm"}
          </Button>
        </div>
      </Modal>
    </>
  );
}
