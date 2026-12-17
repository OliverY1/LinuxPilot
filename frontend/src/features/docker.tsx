import { useState } from "react";
import { useQuery, useQueryClient } from "@tanstack/react-query";
import {
  Pause,
  Play,
  RefreshCw,
  RotateCw,
  ScrollText,
  Square,
  Trash2,
} from "lucide-react";
import { api, mutate } from "../services/api";
import type {
  DockerAction,
  DockerContainer,
  DockerImage,
  DockerLogsResponse,
  DockerNetwork,
  DockerStatus,
  DockerVolume,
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

type Tab = "containers" | "images" | "volumes" | "networks";

function stateTone(state: string): "good" | "warn" | "neutral" {
  const s = state.toLowerCase();
  if (s === "running") return "good";
  if (s === "paused" || s === "restarting") return "warn";
  return "neutral";
}

export function Docker() {
  const canManage = useAllowed("docker.manage");
  const { notify } = useActions();
  const client = useQueryClient();

  const [tab, setTab] = useState<Tab>("containers");
  const [logContainer, setLogContainer] = useState<DockerContainer | null>(
    null,
  );
  const [tail, setTail] = useState(200);
  const [pendingAction, setPendingAction] = useState<{
    container: DockerContainer;
    action: DockerAction;
  } | null>(null);
  const [busy, setBusy] = useState(false);
  const [actionError, setActionError] = useState("");

  const q = useQuery({
    queryKey: ["docker"],
    queryFn: () => api<DockerStatus>("/docker"),
    retry: false,
  });

  const logs = useQuery({
    queryKey: ["docker-logs", logContainer?.id, tail],
    queryFn: () =>
      api<DockerLogsResponse>(
        `/docker/containers/${encodeURIComponent(logContainer!.id)}/logs?tail=${tail}`,
      ),
    enabled: !!logContainer,
    retry: false,
  });

  if (q.isPending) return <Loading />;
  if (q.error)
    return <Failure error={q.error} retry={() => void q.refetch()} />;

  const status = q.data;
  const writable = canManage && status.running && status.management;
  const runningCount = status.containers.filter(
    (c) => c.state.toLowerCase() === "running",
  ).length;

  async function runAction() {
    if (!pendingAction) return;
    setBusy(true);
    setActionError("");
    try {
      await mutate("/operations", {
        operation: {
          operation: "docker_container",
          container: pendingAction.container.id,
          action: pendingAction.action,
        },
        confirmed: true,
      });
      notify(
        `Container "${pendingAction.container.name}" ${pendingAction.action} completed.`,
      );
      setPendingAction(null);
      await client.invalidateQueries({ queryKey: ["docker"] });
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
          <Badge tone={status.running ? "good" : "neutral"}>
            {status.installed === false
              ? "Not installed"
              : status.running
                ? `Engine ${status.version ?? "running"}`
                : "Daemon unavailable"}
          </Badge>
          {status.running && (
            <span className="muted">
              {runningCount} running / {status.containers.length} containers ·{" "}
              {status.images.length} images · {status.volumes.length} volumes ·{" "}
              {status.networks.length} networks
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

      {!status.running && (
        <Notice>
          {status.reason ??
            "Docker is unavailable on this server. Install docker.io and start docker.service to inspect containers."}
        </Notice>
      )}

      {status.running && !status.management && (
        <Notice>
          Container controls are read-only by default because Docker access is
          root-equivalent. Set <code>docker_management = true</code> in{" "}
          <code>/etc/linuxpilot/helper.toml</code> to enable start, stop,
          restart, pause and removal controls.
        </Notice>
      )}

      {status.running && (
        <>
          <div className="row-actions" role="tablist" aria-label="Docker views">
            {(
              [
                ["containers", `Containers (${status.containers.length})`],
                ["images", `Images (${status.images.length})`],
                ["volumes", `Volumes (${status.volumes.length})`],
                ["networks", `Networks (${status.networks.length})`],
              ] as const
            ).map(([key, label]) => (
              <Button
                key={key}
                role="tab"
                aria-selected={tab === key}
                size="sm"
                variant={tab === key ? "default" : "outline"}
                onClick={() => setTab(key)}
              >
                {label}
              </Button>
            ))}
          </div>

          {tab === "containers" && (
            <DataTable<DockerContainer>
              rows={status.containers}
              label="containers"
              columns={[
                {
                  key: "name",
                  label: "Name",
                  render: (r) => (
                    <div className="name-cell">
                      <div>
                        <strong>{r.name || r.short_id}</strong>
                        <small>{r.short_id}</small>
                      </div>
                    </div>
                  ),
                },
                { key: "image", label: "Image" },
                {
                  key: "state",
                  label: "State",
                  render: (r) => (
                    <Badge tone={stateTone(r.state)}>{r.state}</Badge>
                  ),
                },
                { key: "status", label: "Status" },
                {
                  key: "ports",
                  label: "Ports",
                  render: (r) => r.ports || "—",
                },
                {
                  key: "actions",
                  label: "Actions",
                  render: (r) => {
                    const st = r.state.toLowerCase();
                    const isRunning = st === "running";
                    const isPaused = st === "paused";
                    return (
                      <div className="row-actions">
                        <Button
                          size="sm"
                          variant="ghost"
                          aria-label={`Logs for ${r.name || r.short_id}`}
                          onClick={() => setLogContainer(r)}
                        >
                          <ScrollText size={14} />
                          Logs
                        </Button>
                        {writable && !isRunning && !isPaused && (
                          <Button
                            size="sm"
                            variant="outline"
                            aria-label={`Start ${r.name}`}
                            onClick={() => {
                              setActionError("");
                              setPendingAction({
                                container: r,
                                action: "start",
                              });
                            }}
                          >
                            <Play size={14} />
                            Start
                          </Button>
                        )}
                        {writable && isRunning && (
                          <>
                            <Button
                              size="sm"
                              variant="outline"
                              aria-label={`Stop ${r.name}`}
                              onClick={() => {
                                setActionError("");
                                setPendingAction({
                                  container: r,
                                  action: "stop",
                                });
                              }}
                            >
                              <Square size={14} />
                              Stop
                            </Button>
                            <Button
                              size="sm"
                              variant="ghost"
                              aria-label={`Restart ${r.name}`}
                              onClick={() => {
                                setActionError("");
                                setPendingAction({
                                  container: r,
                                  action: "restart",
                                });
                              }}
                            >
                              <RotateCw size={14} />
                            </Button>
                            <Button
                              size="sm"
                              variant="ghost"
                              aria-label={`Pause ${r.name}`}
                              onClick={() => {
                                setActionError("");
                                setPendingAction({
                                  container: r,
                                  action: "pause",
                                });
                              }}
                            >
                              <Pause size={14} />
                            </Button>
                          </>
                        )}
                        {writable && isPaused && (
                          <Button
                            size="sm"
                            variant="outline"
                            aria-label={`Unpause ${r.name}`}
                            onClick={() => {
                              setActionError("");
                              setPendingAction({
                                container: r,
                                action: "unpause",
                              });
                            }}
                          >
                            <Play size={14} />
                            Unpause
                          </Button>
                        )}
                        {writable && !isRunning && !isPaused && (
                          <Button
                            size="sm"
                            variant="ghost"
                            aria-label={`Remove ${r.name}`}
                            onClick={() => {
                              setActionError("");
                              setPendingAction({
                                container: r,
                                action: "remove",
                              });
                            }}
                          >
                            <Trash2 size={14} />
                          </Button>
                        )}
                      </div>
                    );
                  },
                },
              ]}
            />
          )}

          {tab === "images" && (
            <DataTable<DockerImage>
              rows={status.images}
              label="images"
              columns={[
                { key: "repository", label: "Repository" },
                { key: "tag", label: "Tag" },
                {
                  key: "id",
                  label: "Image ID",
                  render: (r) => <code>{r.id}</code>,
                },
                { key: "size", label: "Size" },
                { key: "created_since", label: "Created" },
              ]}
            />
          )}

          {tab === "volumes" && (
            <DataTable<DockerVolume>
              rows={status.volumes}
              label="volumes"
              columns={[
                { key: "name", label: "Volume" },
                { key: "driver", label: "Driver" },
                {
                  key: "mountpoint",
                  label: "Mount point",
                  render: (r) => <code>{r.mountpoint}</code>,
                },
              ]}
            />
          )}

          {tab === "networks" && (
            <DataTable<DockerNetwork>
              rows={status.networks}
              label="networks"
              columns={[
                { key: "name", label: "Network" },
                {
                  key: "id",
                  label: "Network ID",
                  render: (r) => <code>{r.id}</code>,
                },
                { key: "driver", label: "Driver" },
                { key: "scope", label: "Scope" },
              ]}
            />
          )}
        </>
      )}

      <Modal
        open={!!logContainer}
        onOpenChange={(open) => {
          if (!open) setLogContainer(null);
        }}
        title={`Logs · ${logContainer?.name || logContainer?.short_id || ""}`}
        description="Bounded container stdout and stderr (up to 32 KiB)."
        wide
      >
        {logContainer && (
          <>
            <div className="section-toolbar">
              <label className="inline-select">
                Lines
                <select
                  aria-label="Log tail lines"
                  value={tail}
                  onChange={(e) => setTail(Number(e.target.value))}
                >
                  <option value={100}>100</option>
                  <option value={200}>200</option>
                  <option value={500}>500</option>
                </select>
              </label>
              <Button
                size="sm"
                variant="outline"
                disabled={logs.isFetching}
                onClick={() => void logs.refetch()}
              >
                <RefreshCw size={14} />
                Refresh
              </Button>
            </div>
            {logs.isPending ? (
              <Loading />
            ) : logs.error ? (
              <Failure error={logs.error} retry={() => void logs.refetch()} />
            ) : (
              <>
                {logs.data.truncated && (
                  <Notice>Showing the last 32 KiB of container output.</Notice>
                )}
                <pre className="package-output">
                  {logs.data.output || "(No log output)"}
                </pre>
              </>
            )}
          </>
        )}
      </Modal>

      <Modal
        open={!!pendingAction}
        onOpenChange={(open) => {
          if (!open && !busy) setPendingAction(null);
        }}
        title={
          pendingAction
            ? `${pendingAction.action.charAt(0).toUpperCase()}${pendingAction.action.slice(1)} container`
            : "Container action"
        }
        description="Executed through the privileged helper against the local Docker daemon."
      >
        {pendingAction && (
          <>
            <p>
              Run <code>docker {pendingAction.action}</code> on container{" "}
              <strong>{pendingAction.container.name}</strong> (
              <code>{pendingAction.container.short_id}</code>)?
            </p>
            {pendingAction.action === "remove" && (
              <Notice kind="warning">
                Removing a stopped container deletes its writable layer
                permanently. Named volumes are kept.
              </Notice>
            )}
            {actionError && <Notice kind="error">{actionError}</Notice>}
            <div className="form-actions">
              <Button
                variant="outline"
                disabled={busy}
                onClick={() => setPendingAction(null)}
              >
                Cancel
              </Button>
              <Button
                variant={
                  pendingAction.action === "remove" ? "destructive" : "default"
                }
                disabled={busy}
                onClick={() => void runAction()}
              >
                {busy ? "Running…" : `Confirm ${pendingAction.action}`}
              </Button>
            </div>
          </>
        )}
      </Modal>
    </>
  );
}
