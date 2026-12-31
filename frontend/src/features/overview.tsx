import { useQuery } from "@tanstack/react-query";
import { Link } from "react-router-dom";
import type {
  FirewallStatus,
  Metrics,
  NetworkProfilesResponse,
  NetworkStatus,
  PackageUpdates,
  Service,
  SshStatus,
} from "../types/api";
import { api } from "../services/api";
import { Badge, Loading, Notice, bytes, duration } from "../components/common";

/** CPU or memory use above this share is shown as a warning. */
const HIGH = 90;

function Meter({ percent }: { percent: number }) {
  return (
    <div className={`meter ${percent > HIGH ? "high" : ""}`}>
      <span style={{ width: `${Math.min(100, percent)}%` }} />
    </div>
  );
}

export function Overview({ metrics }: { metrics: Metrics | null | undefined }) {
  const services = useQuery({
    queryKey: ["services"],
    queryFn: () => api<Service[]>("/services"),
    refetchInterval: 30000,
    retry: false,
  });
  const updates = useQuery({
    queryKey: ["package-updates"],
    queryFn: () => api<PackageUpdates>("/packages/updates"),
    staleTime: 60000,
    retry: false,
  });
  const firewall = useQuery({
    queryKey: ["firewall"],
    queryFn: () => api<FirewallStatus>("/firewall"),
    staleTime: 30000,
    retry: false,
  });
  const ssh = useQuery({
    queryKey: ["ssh"],
    queryFn: () => api<SshStatus>("/ssh"),
    staleTime: 30000,
    retry: false,
  });
  const network = useQuery({
    queryKey: ["network"],
    queryFn: () => api<NetworkStatus>("/network"),
    staleTime: 30000,
    retry: false,
  });
  const networkProfiles = useQuery({
    queryKey: ["network-profiles"],
    queryFn: () => api<NetworkProfilesResponse>("/network/profiles"),
    staleTime: 30000,
    retry: false,
  });

  if (!metrics) return <Loading />;

  const m = metrics;
  const memUsedPct = m.memory_total
    ? (m.memory_used / m.memory_total) * 100
    : 0;
  const primaryDisk =
    m.disks.find((d) => d.mount === "/") ?? m.disks[0] ?? null;
  const primaryDiskPct =
    primaryDisk && primaryDisk.total
      ? ((primaryDisk.total - primaryDisk.available) / primaryDisk.total) * 100
      : 0;

  const serviceUnits = (services.data ?? []).filter((u) =>
    u.name.endsWith(".service"),
  );
  const activeServices = serviceUnits.filter((u) => u.active === "active");
  const failedServices = serviceUnits.filter((u) => u.active === "failed");

  const high = [
    m.cpu_percent > HIGH && `CPU use is ${m.cpu_percent.toFixed(0)}%`,
    memUsedPct > HIGH && `memory use is ${memUsedPct.toFixed(0)}%`,
  ].filter(Boolean);

  return (
    <>
      {high.length > 0 && (
        <Notice kind="warning">
          {high.join(" and ").replace(/^./, (c) => c.toUpperCase())}.{" "}
          <Link className="inline-link" to="/monitoring">
            Open Monitoring
          </Link>
        </Notice>
      )}
      {updates.data?.interrupted && (
        <Notice kind="error">
          An earlier package installation stopped before finishing.{" "}
          <Link className="inline-link" to="/packages">
            Repair on Packages
          </Link>
        </Notice>
      )}
      {updates.data?.reboot_required && (
        <Notice kind="warning">
          <strong>Restart required.</strong> Updated packages are waiting for a
          reboot.{" "}
          <Link className="inline-link" to="/packages">
            View Packages
          </Link>
        </Notice>
      )}
      {firewall.data?.pending_rollback && (
        <Notice kind="warning">
          A firewall change is awaiting confirmation before automatic rollback.{" "}
          <Link className="inline-link" to="/firewall">
            Open Firewall
          </Link>
        </Notice>
      )}
      {ssh.data?.pending_rollback && (
        <Notice kind="warning">
          An OpenSSH configuration change is awaiting confirmation before
          automatic rollback.{" "}
          <Link className="inline-link" to="/ssh">
            Open SSH
          </Link>
        </Notice>
      )}
      {network.data?.pending_rollback && (
        <Notice kind="warning">
          A runtime network change is awaiting confirmation before automatic
          rollback.{" "}
          <Link className="inline-link" to="/network">
            Open Network
          </Link>
        </Notice>
      )}
      {networkProfiles.data?.pending_rollback && (
        <Notice kind="warning">
          A persistent network profile change is awaiting confirmation before
          automatic rollback.{" "}
          <Link className="inline-link" to="/network">
            Open Network
          </Link>
        </Notice>
      )}
      {failedServices.length > 0 && (
        <Notice kind="warning">
          <strong>
            {failedServices.length}{" "}
            {failedServices.length === 1
              ? "systemd service has"
              : "systemd services have"}{" "}
            failed:
          </strong>{" "}
          {failedServices
            .slice(0, 4)
            .map((s) => s.name)
            .join(", ")}
          {failedServices.length > 4 ? "…" : ""}.{" "}
          <Link className="inline-link" to="/services">
            Inspect Services
          </Link>
        </Notice>
      )}

      <dl className="panel summary" aria-label="Current usage">
        <div>
          <dt>CPU</dt>
          <dd>
            <strong>{m.cpu_percent.toFixed(1)}%</strong>
            <small>{m.cores.length} cores</small>
            <Meter percent={m.cpu_percent} />
          </dd>
        </div>
        <div>
          <dt>Memory</dt>
          <dd>
            <strong>{bytes(m.memory_used)}</strong>
            <small>
              of {bytes(m.memory_total)}, {memUsedPct.toFixed(0)}%
            </small>
            <Meter percent={memUsedPct} />
          </dd>
        </div>
        <div>
          <dt>{primaryDisk ? `Storage (${primaryDisk.mount})` : "Swap"}</dt>
          <dd>
            {primaryDisk ? (
              <>
                <strong>{primaryDiskPct.toFixed(0)}%</strong>
                <small>{bytes(primaryDisk.available)} free</small>
                <Meter percent={primaryDiskPct} />
              </>
            ) : (
              <>
                <strong>{bytes(m.swap_used)}</strong>
                <small>of {bytes(m.swap_total)}</small>
              </>
            )}
          </dd>
        </div>
        <div>
          <dt>Uptime</dt>
          <dd>
            <strong>{duration(m.uptime)}</strong>
            <small>{m.process_count.toLocaleString()} processes</small>
          </dd>
        </div>
      </dl>

      <div className="overview-grid">
        <section className="panel">
          <div className="panel-heading">
            <h3>System</h3>
            <Link className="inline-link" to="/monitoring">
              Live telemetry →
            </Link>
          </div>
          <dl className="facts">
            <dt>Host name</dt>
            <dd>{m.hostname}</dd>
            <dt>Operating system</dt>
            <dd>{m.os}</dd>
            <dt>Kernel</dt>
            <dd>
              {m.kernel} ({m.architecture})
            </dd>
            <dt>Processor</dt>
            <dd>{m.cpu_model}</dd>
            <dt>Load, 1/5/15 min</dt>
            <dd>{m.load.map((v) => v.toFixed(2)).join(", ")}</dd>
            <dt>Swap</dt>
            <dd>
              {bytes(m.swap_used)} of {bytes(m.swap_total)}
            </dd>
          </dl>
        </section>

        <section className="panel">
          <div className="panel-heading">
            <h3>Server health</h3>
          </div>
          <div className="health-list">
            <div className="health-row">
              <div>
                <strong>Systemd services</strong>
                <span className="muted">
                  {services.data
                    ? `${activeServices.length} active${failedServices.length ? `, ${failedServices.length} failed` : ""}`
                    : "Unavailable"}
                </span>
              </div>
              <div className="row-actions">
                <Badge
                  tone={
                    !services.data
                      ? "neutral"
                      : failedServices.length > 0
                        ? "warn"
                        : "good"
                  }
                >
                  {!services.data
                    ? "Unknown"
                    : failedServices.length > 0
                      ? `${failedServices.length} failed`
                      : "Healthy"}
                </Badge>
                <Link className="inline-link" to="/services">
                  View
                </Link>
              </div>
            </div>

            <div className="health-row">
              <div>
                <strong>Software updates</strong>
                <span className="muted">
                  {updates.data
                    ? updates.data.available === false
                      ? "APT is not installed on this distribution"
                      : updates.data.interrupted
                        ? "Interrupted dpkg/APT state needs recovery"
                        : updates.data.error
                          ? updates.data.error
                          : updates.data.total === 0
                            ? "All installed packages are up to date"
                            : `${updates.data.total} upgradable (${updates.data.security_count} security)`
                    : "Checking APT lists…"}
                </span>
              </div>
              <div className="row-actions">
                {updates.data && (
                  <Badge
                    tone={
                      updates.data.available === false
                        ? "neutral"
                        : updates.data.security_count > 0 ||
                            updates.data.interrupted ||
                            Boolean(updates.data.error)
                          ? "warn"
                          : updates.data.total === 0
                            ? "good"
                            : "neutral"
                    }
                  >
                    {updates.data.available === false
                      ? "Not applicable"
                      : updates.data.interrupted
                        ? "Interrupted"
                        : updates.data.error
                          ? "Unavailable"
                          : updates.data.total === 0
                            ? "Up to date"
                            : `${updates.data.total} pending`}
                  </Badge>
                )}
                <Link className="inline-link" to="/packages">
                  View
                </Link>
              </div>
            </div>

            <div className="health-row">
              <div>
                <strong>Firewall (UFW)</strong>
                <span className="muted">
                  {firewall.data
                    ? firewall.data.installed === false
                      ? "Not installed"
                      : firewall.data.installed === null ||
                          firewall.data.helper_available === false
                        ? "Helper unavailable; status unknown"
                        : firewall.data.active
                          ? `${firewall.data.rules?.length ?? 0} active rules · default ${firewall.data.defaults?.incoming ?? "deny"} in`
                          : "Installed, currently inactive"
                    : "Checking UFW…"}
                </span>
              </div>
              <div className="row-actions">
                {firewall.data && (
                  <Badge
                    tone={
                      firewall.data.installed === false ||
                      firewall.data.installed === null ||
                      firewall.data.helper_available === false
                        ? "neutral"
                        : firewall.data.active
                          ? "good"
                          : "warn"
                    }
                  >
                    {firewall.data.installed === false
                      ? "Not installed"
                      : firewall.data.installed === null ||
                          firewall.data.helper_available === false
                        ? "Unavailable"
                        : firewall.data.active
                          ? "Active"
                          : "Inactive"}
                  </Badge>
                )}
                <Link className="inline-link" to="/firewall">
                  View
                </Link>
              </div>
            </div>

            <div className="health-row">
              <div>
                <strong>OpenSSH server</strong>
                <span className="muted">
                  {ssh.data
                    ? !ssh.data.installed
                      ? "Not installed"
                      : ssh.data.effective
                        ? `Ports ${ssh.data.effective.ports.join(", ")} · root ${ssh.data.effective.permit_root_login}`
                        : ssh.data.helper_available === false
                          ? "Helper unavailable; service state unknown"
                          : "Installed"
                    : "Checking OpenSSH…"}
                </span>
              </div>
              <div className="row-actions">
                {ssh.data && (
                  <Badge
                    tone={
                      !ssh.data.installed || ssh.data.helper_available === false
                        ? "neutral"
                        : ssh.data.service_active || ssh.data.socket_activated
                          ? "good"
                          : "warn"
                    }
                  >
                    {!ssh.data.installed
                      ? "Not installed"
                      : ssh.data.helper_available === false
                        ? "Unavailable"
                        : ssh.data.socket_activated && !ssh.data.service_active
                          ? "Socket active"
                          : ssh.data.service_active
                            ? "Active"
                            : "Inactive"}
                  </Badge>
                )}
                <Link className="inline-link" to="/ssh">
                  View
                </Link>
              </div>
            </div>
          </div>
        </section>
      </div>

      <section className="panel">
        <div className="panel-heading">
          <h3>Filesystems</h3>
          <div className="row-actions">
            <span className="muted">{m.disks.length} mounted</span>
            <Link className="inline-link" to="/storage">
              Storage →
            </Link>
          </div>
        </div>
        <div className="disk-list">
          {m.disks.map((d, i) => {
            const p = d.total ? ((d.total - d.available) / d.total) * 100 : 0;
            return (
              <div key={i} className="disk-row">
                <div>
                  <strong>{d.mount}</strong>
                  <span className="muted">
                    {d.filesystem} · {bytes(d.total)} total
                  </span>
                </div>
                <div>
                  <div className="disk-percent">
                    {p.toFixed(1)}%<small>{bytes(d.available)} free</small>
                  </div>
                  <Meter percent={p} />
                </div>
              </div>
            );
          })}
          {!m.disks.length && <p className="muted">No visible filesystems.</p>}
        </div>
      </section>

      <p className="footnote">
        Updated {new Date(m.timestamp * 1000).toLocaleTimeString()}. For live
        historical charts, per-core CPU load and hardware temperatures, open{" "}
        <Link className="inline-link" to="/monitoring">
          Monitoring
        </Link>
        .
      </p>
    </>
  );
}
