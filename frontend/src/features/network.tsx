import { useCallback, useId, useState, type FormEvent } from "react";
import { useQuery, useQueryClient } from "@tanstack/react-query";
import {
  Eye,
  FileCode2,
  Network as NetworkIcon,
  Pencil,
  Plus,
  Power,
  RefreshCw,
  Route,
  SlidersHorizontal,
  Trash2,
  X,
} from "lucide-react";
import { api, mutate } from "../services/api";
import type {
  ManagedNetworkProfile,
  NetworkChange,
  NetworkInterface,
  NetworkProfilePreview,
  NetworkProfilesResponse,
  NetworkProfileSpec,
  NetworkRoute,
  NetworkStatus,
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
import { ipFamily, validateCidr, validateUnicastIp } from "../lib/net";

const ROLLBACK_OPTIONS = [30, 60, 120, 180, 300] as const;

const VIRTUAL_IFACE_PREFIXES = [
  "veth",
  "docker",
  "br-",
  "virbr",
  "tailscale",
  "wg",
  "tun",
  "tap",
  "cni",
  "flannel",
  "podman",
  "kube-",
];

function isVirtualInterface(name: string): boolean {
  return VIRTUAL_IFACE_PREFIXES.some((prefix) => name.startsWith(prefix));
}

function isValidSearchDomain(domain: string): boolean {
  if (!domain || domain.length > 253 || domain.startsWith("-")) return false;
  return domain
    .split(".")
    .every(
      (label) =>
        label.length >= 1 &&
        label.length <= 63 &&
        /^[a-zA-Z0-9](?:[a-zA-Z0-9-]*[a-zA-Z0-9])?$/.test(label),
    );
}

function backendLabel(backend?: string): string {
  switch (backend) {
    case "netplan":
      return "netplan";
    case "networkmanager":
    case "network_manager":
      return "NetworkManager";
    case "systemd-networkd":
    case "systemd_networkd":
      return "systemd-networkd";
    case "ifupdown":
      return "ifupdown";
    default:
      return "Unidentified";
  }
}

function splitTokens(raw: string): string[] {
  return raw
    .split(/[\s,]+/)
    .map((s) => s.trim())
    .filter(Boolean);
}

function summarizeProfile(profile: ManagedNetworkProfile): string {
  const spec = profile.spec;
  if (!spec) return "Custom LinuxPilot drop-in";
  const parts: string[] = [];
  if (spec.dhcp4) parts.push("DHCPv4");
  if (spec.dhcp6) parts.push("DHCPv6");
  const addresses = spec.addresses ?? [];
  if (addresses.length > 0) {
    parts.push(addresses.join(", "));
  }
  if (spec.gateway4) parts.push(`gw4 ${spec.gateway4}`);
  if (spec.gateway6) parts.push(`gw6 ${spec.gateway6}`);
  const nameservers = spec.nameservers ?? [];
  if (nameservers.length > 0) {
    parts.push(`DNS ${nameservers.join(", ")}`);
  }
  if (spec.mtu) parts.push(`MTU ${spec.mtu}`);
  return parts.length > 0 ? parts.join(" · ") : "Configured";
}

export function Network() {
  const canManage = useAllowed("network.manage");
  const { notify } = useActions();
  const client = useQueryClient();

  const q = useQuery({
    queryKey: ["network"],
    queryFn: () => api<NetworkStatus>("/network"),
    retry: false,
  });

  const profilesQuery = useQuery({
    queryKey: ["network-profiles"],
    queryFn: () => api<NetworkProfilesResponse>("/network/profiles"),
    retry: false,
  });

  const [rollbackSeconds, setRollbackSeconds] = useState(60);
  const [addIpTarget, setAddIpTarget] = useState<string | null>(null);
  const [cidrInput, setCidrInput] = useState("");
  const [cidrError, setCidrError] = useState("");

  const [mtuTarget, setMtuTarget] = useState<NetworkInterface | null>(null);
  const [mtuInput, setMtuInput] = useState("1500");
  const [mtuError, setMtuError] = useState("");

  const [routeModalOpen, setRouteModalOpen] = useState(false);
  const [routeDst, setRouteDst] = useState("");
  const [routeGateway, setRouteGateway] = useState("");
  const [routeDev, setRouteDev] = useState("");
  const [routeMetric, setRouteMetric] = useState("");
  const [routeError, setRouteError] = useState("");

  const [profileModalOpen, setProfileModalOpen] = useState(false);
  const [profileIface, setProfileIface] = useState("");
  const [profileDhcp4, setProfileDhcp4] = useState(false);
  const [profileDhcp6, setProfileDhcp6] = useState(false);
  const [profileAddresses, setProfileAddresses] = useState("");
  const [profileGateway4, setProfileGateway4] = useState("");
  const [profileGateway6, setProfileGateway6] = useState("");
  const [profileNameservers, setProfileNameservers] = useState("");
  const [profileSearchDomains, setProfileSearchDomains] = useState("");
  const [profileMtu, setProfileMtu] = useState("");
  const [profileRollbackSeconds, setProfileRollbackSeconds] = useState(60);
  const [profileError, setProfileError] = useState("");
  const [profilePreview, setProfilePreview] =
    useState<NetworkProfilePreview | null>(null);
  const [previewBusy, setPreviewBusy] = useState(false);
  const [profileBusy, setProfileBusy] = useState(false);

  const [deleteTarget, setDeleteTarget] =
    useState<ManagedNetworkProfile | null>(null);
  const [deleteRollbackSeconds, setDeleteRollbackSeconds] = useState(60);
  const [deleteError, setDeleteError] = useState("");
  const [deleteBusy, setDeleteBusy] = useState(false);

  const [confirming, setConfirming] = useState<{
    change: NetworkChange;
    title: string;
    description: string;
    warning?: string;
  } | null>(null);
  const [busy, setBusy] = useState(false);
  const [modalError, setModalError] = useState("");

  const timeoutId = useId();
  const cidrId = useId();
  const cidrHelpId = useId();
  const mtuId = useId();
  const mtuHelpId = useId();
  const routeDstId = useId();
  const routeDstHelpId = useId();
  const routeGwId = useId();
  const routeDevId = useId();
  const routeMetricId = useId();
  const profIfaceId = useId();
  const profDhcp4Id = useId();
  const profDhcp6Id = useId();
  const profAddrsId = useId();
  const profGw4Id = useId();
  const profGw6Id = useId();
  const profDnsId = useId();
  const profSearchId = useId();
  const profMtuId = useId();
  const profRollbackId = useId();
  const deleteRollbackId = useId();

  const handleSettled = useCallback(
    (message: string) => {
      notify(message);
      void client.invalidateQueries({ queryKey: ["network"] });
      void client.invalidateQueries({ queryKey: ["network-profiles"] });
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
  const editableIfaces = status.interfaces.filter((i) => !i.protected);

  const profileData = profilesQuery.data;
  const managedProfiles = profileData?.profiles ?? [];
  const profileBackend = profileData?.backend;
  const writablePersistence = profileData?.writable_persistence === true;
  const profileManagement = profileData?.management === true;
  const profilePending = profileData?.pending_rollback ?? null;
  const canEditProfiles = canManage && writablePersistence && profileManagement;
  const profileWritable = canEditProfiles && !profilePending;

  const selectableProfileIfaces = Array.from(
    new Set([
      ...editableIfaces
        .map((i) => i.ifname)
        .filter((name) => !isVirtualInterface(name)),
      ...managedProfiles.map((p) => p.interface),
      ...(profileIface ? [profileIface] : []),
    ]),
  ).filter((name) => name && name !== "lo");

  function openAuthorProfile(existing?: ManagedNetworkProfile) {
    const defaultIface =
      existing?.interface ??
      editableIfaces.find((i) => !isVirtualInterface(i.ifname))?.ifname ??
      editableIfaces[0]?.ifname ??
      "eth0";
    const spec = existing?.spec;
    setProfileIface(defaultIface);
    setProfileDhcp4(spec?.dhcp4 ?? false);
    setProfileDhcp6(spec?.dhcp6 ?? false);
    setProfileAddresses(spec?.addresses?.join("\n") ?? "");
    setProfileGateway4(spec?.gateway4 ?? "");
    setProfileGateway6(spec?.gateway6 ?? "");
    setProfileNameservers(spec?.nameservers?.join(", ") ?? "");
    setProfileSearchDomains(spec?.search_domains?.join(", ") ?? "");
    setProfileMtu(spec?.mtu != null ? String(spec.mtu) : "");
    setProfileRollbackSeconds(rollbackSeconds);
    setProfileError("");
    setProfilePreview(null);
    setProfileModalOpen(true);
  }

  function buildProfileSpec(): NetworkProfileSpec | null {
    const iface = profileIface.trim();
    if (!iface || iface === "lo") {
      setProfileError("Select a non-loopback network interface.");
      return null;
    }
    const addresses = splitTokens(profileAddresses);
    if (!profileDhcp4 && !profileDhcp6 && addresses.length === 0) {
      setProfileError(
        "Enable DHCPv4, DHCPv6, or provide at least one static CIDR address.",
      );
      return null;
    }
    for (const addr of addresses) {
      const addrErr = validateCidr(addr, {
        forbidLoopbackAndLinkLocal: true,
        forbidUnspecified: true,
        forbidZeroPrefix: true,
        forbidMulticast: true,
      });
      if (addrErr) {
        setProfileError(`Invalid static address '${addr}': ${addrErr}`);
        return null;
      }
    }
    let mtu: number | null = null;
    const rawMtu = profileMtu.trim();
    if (rawMtu) {
      const parsed = Number(rawMtu);
      if (!Number.isInteger(parsed) || parsed < 576 || parsed > 9000) {
        setProfileError("MTU must be a whole number between 576 and 9000.");
        return null;
      }
      mtu = parsed;
    }
    const gw4 = profileGateway4.trim();
    if (gw4) {
      if (profileDhcp4) {
        setProfileError(
          "Do not set a static IPv4 gateway when DHCPv4 is enabled.",
        );
        return null;
      }
      const err = validateUnicastIp(gw4, { family: 4, label: "IPv4 gateway" });
      if (err) {
        setProfileError(err);
        return null;
      }
    }
    const gw6 = profileGateway6.trim();
    if (gw6) {
      if (profileDhcp6) {
        setProfileError(
          "Do not set a static IPv6 gateway when DHCPv6 is enabled.",
        );
        return null;
      }
      const err = validateUnicastIp(gw6, { family: 6, label: "IPv6 gateway" });
      if (err) {
        setProfileError(err);
        return null;
      }
    }
    const nameservers = splitTokens(profileNameservers);
    for (const ns of nameservers) {
      const err = validateUnicastIp(ns, { label: "Nameserver" });
      if (err) {
        setProfileError(`Invalid nameserver '${ns}': ${err}`);
        return null;
      }
    }
    const searchDomains = splitTokens(profileSearchDomains);
    for (const domain of searchDomains) {
      if (!isValidSearchDomain(domain)) {
        setProfileError(`Invalid search domain '${domain}'.`);
        return null;
      }
    }
    return {
      interface: iface,
      dhcp4: profileDhcp4,
      dhcp6: profileDhcp6,
      addresses,
      gateway4: gw4 || null,
      gateway6: gw6 || null,
      nameservers,
      search_domains: searchDomains,
      mtu,
    };
  }

  async function handlePreviewProfile() {
    const spec = buildProfileSpec();
    if (!spec) return;
    setPreviewBusy(true);
    setProfileError("");
    try {
      const preview = await mutate<NetworkProfilePreview>(
        "/network/profiles/preview",
        {
          profile: spec,
          delete: false,
        },
      );
      setProfilePreview(preview);
    } catch (e) {
      setProfileError((e as Error).message);
    } finally {
      setPreviewBusy(false);
    }
  }

  async function handleApplyProfile(e: FormEvent) {
    e.preventDefault();
    const spec = buildProfileSpec();
    if (!spec) return;
    setProfileBusy(true);
    setProfileError("");
    try {
      await mutate("/operations", {
        operation: {
          operation: "network_profile",
          profile: spec,
          delete: false,
          rollback_seconds: profileRollbackSeconds,
        },
        confirmed: true,
      });
      setProfileModalOpen(false);
      setProfilePreview(null);
      notify(
        `Persistent profile applied for ${spec.interface}. Confirm within ${profileRollbackSeconds}s to keep it.`,
      );
      await client.invalidateQueries({ queryKey: ["network"] });
      await client.invalidateQueries({ queryKey: ["network-profiles"] });
    } catch (e) {
      setProfileError((e as Error).message);
    } finally {
      setProfileBusy(false);
    }
  }

  async function handleDeleteProfile() {
    if (!deleteTarget) return;
    setDeleteBusy(true);
    setDeleteError("");
    try {
      await mutate("/operations", {
        operation: {
          operation: "network_profile",
          profile: {
            interface: deleteTarget.interface,
            dhcp4: false,
            dhcp6: false,
            addresses: [],
            gateway4: null,
            gateway6: null,
            nameservers: [],
            search_domains: [],
            mtu: null,
          },
          delete: true,
          rollback_seconds: deleteRollbackSeconds,
        },
        confirmed: true,
      });
      const iface = deleteTarget.interface;
      setDeleteTarget(null);
      notify(
        `Persistent profile deleted for ${iface}. Confirm within ${deleteRollbackSeconds}s to keep it.`,
      );
      await client.invalidateQueries({ queryKey: ["network"] });
      await client.invalidateQueries({ queryKey: ["network-profiles"] });
    } catch (e) {
      setDeleteError((e as Error).message);
    } finally {
      setDeleteBusy(false);
    }
  }

  async function applyChange() {
    if (!confirming) return;
    setBusy(true);
    setModalError("");
    try {
      await mutate("/operations", {
        operation: {
          operation: "network",
          change: confirming.change,
          rollback_seconds: rollbackSeconds,
        },
        confirmed: true,
      });
      setConfirming(null);
      notify(
        `Network change applied. Confirm within ${rollbackSeconds}s to keep it.`,
      );
      await client.invalidateQueries({ queryKey: ["network"] });
    } catch (e) {
      setModalError((e as Error).message);
    } finally {
      setBusy(false);
    }
  }

  function submitAddIp(e: FormEvent) {
    e.preventDefault();
    if (!addIpTarget) return;
    const cidr = cidrInput.trim();
    const cidrErr = validateCidr(cidr, {
      forbidLoopbackAndLinkLocal: true,
      forbidUnspecified: true,
      forbidZeroPrefix: true,
      forbidMulticast: true,
    });
    if (cidrErr) {
      setCidrError(cidrErr);
      return;
    }
    const iface = addIpTarget;
    setAddIpTarget(null);
    setCidrInput("");
    setCidrError("");
    setModalError("");
    setConfirming({
      change: { action: "add_address", interface: iface, cidr },
      title: `Add IP address to ${iface}`,
      description: `Assign ${cidr} to interface ${iface} via iproute2.`,
    });
  }

  function submitMtu(e: FormEvent) {
    e.preventDefault();
    if (!mtuTarget) return;
    const parsed = Number(mtuInput.trim());
    if (!Number.isInteger(parsed) || parsed < 576 || parsed > 9000) {
      setMtuError("MTU must be a whole number between 576 and 9000 bytes.");
      return;
    }
    const iface = mtuTarget.ifname;
    setMtuTarget(null);
    setMtuError("");
    setModalError("");
    setConfirming({
      change: { action: "set_mtu", interface: iface, mtu: parsed },
      title: `Change MTU on ${iface}`,
      description: `Set MTU on ${iface} to ${parsed} bytes.`,
      warning:
        parsed > 1500
          ? "Jumbo frames (>1500 bytes) can break connections if your switch or router does not support them."
          : undefined,
    });
  }

  function submitAddRoute(e: FormEvent) {
    e.preventDefault();
    const destination = routeDst.trim();
    const gateway = routeGateway.trim();
    const iface = routeDev || editableIfaces[0]?.ifname || "";
    const metricRaw = routeMetric.trim();
    if (!destination) {
      setRouteError(
        "Enter 'default' or a CIDR destination (e.g. 10.20.0.0/16).",
      );
      return;
    }
    if (destination !== "default") {
      const dstErr = validateCidr(destination, {
        forbidLoopbackAndLinkLocal: true,
        forbidUnspecified: true,
        forbidMulticast: true,
      });
      if (dstErr) {
        setRouteError(dstErr);
        return;
      }
    }
    if (gateway) {
      const gwErr = validateUnicastIp(gateway, { label: "Gateway" });
      if (gwErr) {
        setRouteError(gwErr);
        return;
      }
      if (destination !== "default") {
        const dstIp = destination.slice(0, destination.indexOf("/"));
        const dstFam = ipFamily(dstIp);
        const gwFam = ipFamily(gateway);
        if (dstFam && gwFam && dstFam !== gwFam) {
          setRouteError(
            "Route destination and gateway must use the same IP family (IPv4 or IPv6).",
          );
          return;
        }
      }
    }
    if (!iface) {
      setRouteError("Select a non-loopback network interface.");
      return;
    }
    let metric: number | undefined;
    if (metricRaw) {
      const m = Number(metricRaw);
      if (!Number.isInteger(m) || m < 1) {
        setRouteError("Metric must be a positive integer.");
        return;
      }
      metric = m;
    }
    setRouteModalOpen(false);
    setRouteDst("");
    setRouteGateway("");
    setRouteMetric("");
    setRouteError("");
    setModalError("");
    setConfirming({
      change: {
        action: "add_route",
        destination,
        interface: iface,
        ...(gateway ? { gateway } : {}),
        ...(metric !== undefined ? { metric } : {}),
      },
      title: "Add static route",
      description: `Install route ${destination}${gateway ? ` via ${gateway}` : ""} on ${iface}${metric ? ` (metric ${metric})` : ""}.`,
      warning:
        destination === "default"
          ? "Replacing the default route can immediately redirect or drop your management session if the gateway is unreachable."
          : undefined,
    });
  }

  function requestLinkToggle(iface: NetworkInterface) {
    const bringUp = !(iface.admin_up ?? iface.operstate === "UP");
    setModalError("");
    setConfirming({
      change: {
        action: "set_link_state",
        interface: iface.ifname,
        up: bringUp,
      },
      title: bringUp
        ? `Bring ${iface.ifname} up`
        : `Bring ${iface.ifname} down`,
      description: bringUp
        ? `Administratively enable interface ${iface.ifname}.`
        : `Administratively disable interface ${iface.ifname}.`,
      warning: !bringUp
        ? `Taking ${iface.ifname} down will drop all active SSH and HTTP connections using this interface until confirmed or automatically rolled back.`
        : undefined,
    });
  }

  function requestDeleteRoute(route: NetworkRoute) {
    setModalError("");
    setConfirming({
      change: {
        action: "delete_route",
        destination: route.dst,
        interface: route.dev,
        ...(route.gateway ? { gateway: route.gateway } : {}),
        ...(route.metric ? { metric: route.metric } : {}),
      },
      title: "Delete route",
      description: `Remove route ${route.dst}${route.gateway ? ` via ${route.gateway}` : ""} on ${route.dev}.`,
      warning:
        route.dst === "default"
          ? "Deleting the default route may sever remote access until the rollback timer restores it."
          : undefined,
    });
  }

  return (
    <>
      {pending && (
        <RollbackBanner
          pending={pending}
          canManage={canManage && status.management}
          onSettled={handleSettled}
        />
      )}
      {profilePending && profilePending.id !== pending?.id && (
        <RollbackBanner
          pending={profilePending}
          canManage={canManage && (profileManagement || status.management)}
          onSettled={handleSettled}
        />
      )}

      <div className="section-toolbar">
        <div className="row-actions">
          <Badge tone={status.installed ? "good" : "warn"}>
            {status.installed ? "iproute2 available" : "iproute2 missing"}
          </Badge>
          {status.persistence_backend && (
            <Badge tone="neutral">
              Persistence: {backendLabel(status.persistence_backend)}
            </Badge>
          )}
          <label htmlFor={timeoutId} className="inline-label">
            Rollback timer
            <select
              id={timeoutId}
              value={rollbackSeconds}
              onChange={(e) => setRollbackSeconds(Number(e.target.value))}
              disabled={!writable}
            >
              {ROLLBACK_OPTIONS.map((sec) => (
                <option key={sec} value={sec}>
                  {sec}s
                </option>
              ))}
            </select>
          </label>
        </div>
        <div className="row-actions">
          <Button
            type="button"
            variant="outline"
            onClick={() => {
              setRouteDev(editableIfaces[0]?.ifname ?? "");
              setRouteError("");
              setRouteModalOpen(true);
            }}
            disabled={!writable || editableIfaces.length === 0}
          >
            <Plus size={15} />
            Add route
          </Button>
          <Button
            type="button"
            variant="outline"
            onClick={() => {
              void q.refetch();
              void profilesQuery.refetch();
            }}
            disabled={q.isFetching || profilesQuery.isFetching}
          >
            <RefreshCw size={15} />
            Refresh
          </Button>
        </div>
      </div>

      {status.reason && <Notice kind="warning">{status.reason}</Notice>}
      {status.installed && status.runtime_only_note && (
        <Notice>{status.runtime_only_note}</Notice>
      )}
      {status.installed && !canManage && (
        <Notice>
          Turn on administrative access in the top bar to modify interfaces,
          addresses, or routes.
        </Notice>
      )}
      {status.installed &&
        canManage &&
        !status.management &&
        status.helper_available !== false && (
          <Notice kind="warning">
            Network changes are disabled in /etc/linuxpilot/helper.toml
            (network_management = false).
          </Notice>
        )}

      <section className="panel">
        <div className="panel-heading">
          <h3>
            <FileCode2 size={16} aria-hidden="true" /> Persistent profiles
          </h3>
          <div className="row-actions">
            {profileBackend && (
              <Badge tone="neutral">
                Backend: {backendLabel(profileBackend)}
              </Badge>
            )}
            {profileData && (
              <Badge tone={writablePersistence ? "good" : "warn"}>
                {writablePersistence ? "Writable" : "Read-only"}
              </Badge>
            )}
            <Button
              type="button"
              size="sm"
              variant="outline"
              disabled={!profileWritable || editableIfaces.length === 0}
              onClick={() => openAuthorProfile()}
            >
              <Plus size={14} aria-hidden="true" />
              Author persistent profile
            </Button>
          </div>
        </div>
        {profilesQuery.isPending ? (
          <p className="muted" style={{ padding: "14px 16px" }}>
            Inspecting persistent network profiles…
          </p>
        ) : profilesQuery.error ? (
          <div style={{ padding: "12px 16px" }}>
            <Notice kind="error">
              {(profilesQuery.error as Error).message}
            </Notice>
          </div>
        ) : (
          <div className="stack" style={{ padding: "12px 16px" }}>
            {profileData?.managed_dir && (
              <p className="muted">
                Managed drop-in directory:{" "}
                <code>{profileData.managed_dir}</code>
              </p>
            )}
            {profileData?.unsupported_reason && (
              <Notice kind="warning">{profileData.unsupported_reason}</Notice>
            )}
            {profileData?.reason && (
              <Notice kind="warning">{profileData.reason}</Notice>
            )}
            {managedProfiles.length === 0 ? (
              <p className="muted">
                No LinuxPilot-managed persistent profiles (
                <code>99-linuxpilot-*</code>) configured.
              </p>
            ) : (
              <div className="health-list" style={{ padding: 0 }}>
                {managedProfiles.map((prof) => (
                  <div key={prof.file_path} className="health-row">
                    <div>
                      <div className="row-actions">
                        <strong>{prof.interface}</strong>
                        <code>{prof.file_path}</code>
                      </div>
                      <span className="muted">{summarizeProfile(prof)}</span>
                      <details className="raw-details">
                        <summary>View drop-in config</summary>
                        <pre>{prof.content}</pre>
                      </details>
                    </div>
                    {canEditProfiles && (
                      <div className="row-actions">
                        <Button
                          type="button"
                          size="sm"
                          variant="outline"
                          disabled={!!profilePending}
                          aria-label={`Edit persistent profile for ${prof.interface}`}
                          onClick={() => openAuthorProfile(prof)}
                        >
                          <Pencil size={14} aria-hidden="true" />
                          Edit
                        </Button>
                        <Button
                          type="button"
                          size="sm"
                          variant="ghost"
                          disabled={!!profilePending}
                          aria-label={`Delete persistent profile for ${prof.interface}`}
                          onClick={() => {
                            setDeleteError("");
                            setDeleteRollbackSeconds(rollbackSeconds);
                            setDeleteTarget(prof);
                          }}
                        >
                          <Trash2 size={14} aria-hidden="true" />
                          Delete
                        </Button>
                      </div>
                    )}
                  </div>
                ))}
              </div>
            )}
          </div>
        )}
      </section>

      <section className="panel">
        <div className="panel-heading">
          <h3>
            <NetworkIcon size={16} aria-hidden="true" /> Interfaces
          </h3>
        </div>
        <DataTable
          rows={status.interfaces}
          label="network interfaces"
          columns={[
            {
              key: "ifname",
              label: "Interface",
              render: (iface) => (
                <div className="row-actions">
                  <strong>{iface.ifname}</strong>
                  {iface.protected && <Badge tone="neutral">Protected</Badge>}
                </div>
              ),
            },
            {
              key: "operstate",
              label: "State",
              render: (iface) => (
                <Badge
                  tone={
                    iface.operstate === "UP"
                      ? "good"
                      : iface.operstate === "DOWN"
                        ? "warn"
                        : "neutral"
                  }
                >
                  {iface.operstate}
                </Badge>
              ),
            },
            {
              key: "mtu",
              label: "MTU",
              value: (iface) => iface.mtu ?? 0,
              render: (iface) => (iface.mtu ? String(iface.mtu) : "—"),
            },
            {
              key: "address",
              label: "MAC address",
              render: (iface) => <code>{iface.address || "—"}</code>,
            },
            {
              key: "addr_info",
              label: "Addresses",
              render: (iface) =>
                iface.addr_info.length === 0 ? (
                  <span className="muted">None</span>
                ) : (
                  <div className="row-actions">
                    {iface.addr_info.map((addr) => (
                      <span key={addr.cidr} className="row-actions">
                        <code>{addr.cidr}</code>
                        {addr.removable && writable && (
                          <Button
                            type="button"
                            size="sm"
                            variant="ghost"
                            aria-label={`Remove ${addr.cidr} from ${iface.ifname}`}
                            onClick={() => {
                              setModalError("");
                              setConfirming({
                                change: {
                                  action: "delete_address",
                                  interface: iface.ifname,
                                  cidr: addr.cidr,
                                },
                                title: `Remove ${addr.cidr}`,
                                description: `Delete IP address ${addr.cidr} from ${iface.ifname}.`,
                                warning:
                                  "Removing the address you are currently connected to will interrupt access until confirmed or rolled back.",
                              });
                            }}
                          >
                            <X size={13} aria-hidden="true" />
                          </Button>
                        )}
                      </span>
                    ))}
                  </div>
                ),
            },
            {
              key: "actions",
              label: "Actions",
              render: (iface) => {
                if (iface.protected) {
                  return <span className="muted">Loopback protected</span>;
                }
                const isUp = iface.admin_up ?? iface.operstate === "UP";
                return (
                  <div className="row-actions">
                    <Button
                      type="button"
                      size="sm"
                      variant="outline"
                      disabled={!writable}
                      aria-label={
                        isUp
                          ? `Bring ${iface.ifname} down`
                          : `Bring ${iface.ifname} up`
                      }
                      onClick={() => requestLinkToggle(iface)}
                    >
                      <Power size={14} aria-hidden="true" />
                      {isUp ? "Down" : "Up"}
                    </Button>
                    <Button
                      type="button"
                      size="sm"
                      variant="outline"
                      disabled={!writable}
                      aria-label={`Add IP address to ${iface.ifname}`}
                      onClick={() => {
                        setCidrInput("");
                        setCidrError("");
                        setAddIpTarget(iface.ifname);
                      }}
                    >
                      <Plus size={14} aria-hidden="true" />
                      Add IP
                    </Button>
                    <Button
                      type="button"
                      size="sm"
                      variant="ghost"
                      disabled={!writable}
                      aria-label={`Set MTU for ${iface.ifname}`}
                      onClick={() => {
                        setMtuInput(String(iface.mtu ?? 1500));
                        setMtuError("");
                        setMtuTarget(iface);
                      }}
                    >
                      <SlidersHorizontal size={14} aria-hidden="true" />
                      MTU
                    </Button>
                  </div>
                );
              },
            },
          ]}
        />
      </section>

      <section className="panel">
        <div className="panel-heading">
          <h3>
            <Route size={16} aria-hidden="true" /> Routing table
          </h3>
        </div>
        <DataTable
          rows={status.routes}
          label="network routes"
          columns={[
            {
              key: "family",
              label: "Family",
              render: (r) => (
                <Badge tone="neutral">
                  {r.family === "inet6" ? "IPv6" : "IPv4"}
                </Badge>
              ),
            },
            {
              key: "dst",
              label: "Destination",
              render: (r) => <code>{r.dst}</code>,
            },
            {
              key: "gateway",
              label: "Gateway",
              render: (r) => <code>{r.gateway || "Direct"}</code>,
            },
            { key: "dev", label: "Interface" },
            {
              key: "protocol",
              label: "Protocol",
              render: (r) => <Badge tone="neutral">{r.protocol || "—"}</Badge>,
            },
            {
              key: "metric",
              label: "Metric",
              value: (r) => r.metric ?? 0,
              render: (r) => (r.metric != null ? String(r.metric) : "—"),
            },
            {
              key: "actions",
              label: "Actions",
              render: (r) =>
                r.removable ? (
                  <Button
                    type="button"
                    size="sm"
                    variant="ghost"
                    disabled={!writable}
                    aria-label={`Delete route ${r.dst} on ${r.dev}`}
                    onClick={() => requestDeleteRoute(r)}
                  >
                    <Trash2 size={14} aria-hidden="true" />
                    Delete
                  </Button>
                ) : (
                  <span className="muted">Kernel</span>
                ),
            },
          ]}
        />
      </section>

      <section className="panel">
        <div className="panel-heading">
          <h3>DNS configuration</h3>
        </div>
        <div className="row-actions">
          <span className="muted">Nameservers:</span>
          {status.dns.nameservers.length > 0 ? (
            status.dns.nameservers.map((ns) => <code key={ns}>{ns}</code>)
          ) : (
            <span className="muted">None listed in /etc/resolv.conf</span>
          )}
        </div>
        {status.dns.search.length > 0 && (
          <p className="muted">
            Search domains: <code>{status.dns.search.join(", ")}</code>
          </p>
        )}
        <details className="raw-details">
          <summary>Raw /etc/resolv.conf</summary>
          <pre>{status.dns.raw || "Empty"}</pre>
        </details>
      </section>

      <section className="panel">
        <div className="panel-heading">
          <h3>Listening sockets</h3>
        </div>
        <pre>
          {status.listeners || "No listening TCP/UDP sockets reported."}
        </pre>
      </section>

      <Modal
        open={addIpTarget !== null}
        onOpenChange={(o) => {
          if (!o) setAddIpTarget(null);
        }}
        title={
          addIpTarget ? `Add IP address to ${addIpTarget}` : "Add IP address"
        }
        description="Assign an IPv4 or IPv6 CIDR address. Loopback and fe80:: link-local ranges are refused."
      >
        <form className="stack" onSubmit={submitAddIp} noValidate>
          {cidrError && (
            <Notice kind="error">
              <span role="alert">{cidrError}</span>
            </Notice>
          )}
          <div>
            <label htmlFor={cidrId}>IP address / prefix (CIDR)</label>
            <p id={cidrHelpId} className="muted">
              Example: 192.168.1.50/24 or 2001:db8::50/64.
            </p>
            <input
              id={cidrId}
              name="cidr"
              type="text"
              required
              autoCorrect="off"
              autoCapitalize="none"
              spellCheck={false}
              aria-describedby={cidrHelpId}
              aria-invalid={cidrError ? "true" : undefined}
              value={cidrInput}
              onChange={(e) => {
                setCidrInput(e.target.value);
                if (cidrError) setCidrError("");
              }}
            />
          </div>
          <Button type="submit">Review change</Button>
        </form>
      </Modal>

      <Modal
        open={mtuTarget !== null}
        onOpenChange={(o) => {
          if (!o) setMtuTarget(null);
        }}
        title={mtuTarget ? `Set MTU for ${mtuTarget.ifname}` : "Set MTU"}
        description="Adjust maximum transmission unit (576 to 9000 bytes) with automatic rollback."
      >
        <form className="stack" onSubmit={submitMtu} noValidate>
          {mtuError && (
            <Notice kind="error">
              <span role="alert">{mtuError}</span>
            </Notice>
          )}
          <div>
            <label htmlFor={mtuId}>MTU (bytes)</label>
            <p id={mtuHelpId} className="muted">
              Standard Ethernet is 1500. Allowed range: 576–9000.
            </p>
            <input
              id={mtuId}
              name="mtu"
              type="text"
              inputMode="numeric"
              required
              aria-describedby={mtuHelpId}
              aria-invalid={mtuError ? "true" : undefined}
              value={mtuInput}
              onChange={(e) => {
                setMtuInput(e.target.value);
                if (mtuError) setMtuError("");
              }}
            />
          </div>
          <Button type="submit">Review change</Button>
        </form>
      </Modal>

      <Modal
        open={routeModalOpen}
        onOpenChange={setRouteModalOpen}
        title="Add static route"
        description="Install an IPv4 or IPv6 runtime route guarded by the dead-man's-switch rollback timer."
      >
        <form className="stack" onSubmit={submitAddRoute} noValidate>
          {routeError && (
            <Notice kind="error">
              <span role="alert">{routeError}</span>
            </Notice>
          )}
          <div>
            <label htmlFor={routeDstId}>Destination</label>
            <p id={routeDstHelpId} className="muted">
              Use default or a CIDR subnet such as 10.20.0.0/16.
            </p>
            <input
              id={routeDstId}
              name="destination"
              type="text"
              required
              autoCorrect="off"
              autoCapitalize="none"
              spellCheck={false}
              aria-describedby={routeDstHelpId}
              aria-invalid={routeError ? "true" : undefined}
              value={routeDst}
              onChange={(e) => {
                setRouteDst(e.target.value);
                if (routeError) setRouteError("");
              }}
            />
          </div>
          <div>
            <label htmlFor={routeGwId}>Gateway IP (optional)</label>
            <input
              id={routeGwId}
              name="gateway"
              type="text"
              autoCorrect="off"
              autoCapitalize="none"
              spellCheck={false}
              value={routeGateway}
              onChange={(e) => setRouteGateway(e.target.value)}
            />
          </div>
          <div>
            <label htmlFor={routeDevId}>Interface</label>
            <select
              id={routeDevId}
              name="interface"
              value={routeDev}
              onChange={(e) => setRouteDev(e.target.value)}
            >
              {editableIfaces.map((i) => (
                <option key={i.ifname} value={i.ifname}>
                  {i.ifname} ({i.operstate})
                </option>
              ))}
            </select>
          </div>
          <div>
            <label htmlFor={routeMetricId}>Metric (optional)</label>
            <input
              id={routeMetricId}
              name="metric"
              type="text"
              inputMode="numeric"
              value={routeMetric}
              onChange={(e) => setRouteMetric(e.target.value)}
            />
          </div>
          <Button type="submit">Review change</Button>
        </form>
      </Modal>

      <Modal
        open={confirming !== null}
        onOpenChange={(o) => {
          if (!o && !busy) setConfirming(null);
        }}
        title={confirming?.title ?? "Confirm network change"}
        description={
          confirming
            ? `${confirming.description} Automatically reverts in ${rollbackSeconds}s if unconfirmed.`
            : ""
        }
      >
        <div className="stack">
          {confirming?.warning && (
            <Notice kind="warning">{confirming.warning}</Notice>
          )}
          {modalError && (
            <Notice kind="error">
              <span role="alert">{modalError}</span>
            </Notice>
          )}
          <div className="row-actions">
            <Button
              type="button"
              disabled={busy}
              onClick={() => void applyChange()}
            >
              {busy ? "Applying…" : "Apply with rollback"}
            </Button>
            <Button
              type="button"
              variant="outline"
              disabled={busy}
              onClick={() => setConfirming(null)}
            >
              Cancel
            </Button>
          </div>
        </div>
      </Modal>

      <Modal
        open={profileModalOpen}
        onOpenChange={(o) => {
          if (!o && !profileBusy && !previewBusy) setProfileModalOpen(false);
        }}
        title="Author persistent profile"
        description={`Write a LinuxPilot-managed drop-in (${backendLabel(profileBackend)}) with automatic rollback if unconfirmed.`}
        wide
      >
        <form
          className="stack"
          onSubmit={(e) => void handleApplyProfile(e)}
          noValidate
        >
          {profileError && (
            <Notice kind="error">
              <span role="alert">{profileError}</span>
            </Notice>
          )}
          <div className="field-row">
            <div>
              <label htmlFor={profIfaceId}>Interface</label>
              <select
                id={profIfaceId}
                name="profileInterface"
                value={profileIface}
                onChange={(e) => {
                  setProfileIface(e.target.value);
                  setProfilePreview(null);
                  if (profileError) setProfileError("");
                }}
              >
                {selectableProfileIfaces.map((name) => (
                  <option key={name} value={name}>
                    {name}
                  </option>
                ))}
              </select>
            </div>
            <div>
              <label htmlFor={profRollbackId}>Rollback timer</label>
              <select
                id={profRollbackId}
                name="profileRollback"
                value={profileRollbackSeconds}
                onChange={(e) =>
                  setProfileRollbackSeconds(Number(e.target.value))
                }
              >
                {ROLLBACK_OPTIONS.map((sec) => (
                  <option key={sec} value={sec}>
                    {sec}s
                  </option>
                ))}
              </select>
            </div>
          </div>

          <div className="row-actions">
            <label className="checkbox" htmlFor={profDhcp4Id}>
              <input
                id={profDhcp4Id}
                type="checkbox"
                checked={profileDhcp4}
                onChange={(e) => {
                  setProfileDhcp4(e.target.checked);
                  setProfilePreview(null);
                  if (profileError) setProfileError("");
                }}
              />
              DHCPv4
            </label>
            <label className="checkbox" htmlFor={profDhcp6Id}>
              <input
                id={profDhcp6Id}
                type="checkbox"
                checked={profileDhcp6}
                onChange={(e) => {
                  setProfileDhcp6(e.target.checked);
                  setProfilePreview(null);
                  if (profileError) setProfileError("");
                }}
              />
              DHCPv6
            </label>
          </div>

          <div>
            <label htmlFor={profAddrsId}>
              Static CIDR addresses (comma or newline separated)
            </label>
            <textarea
              id={profAddrsId}
              name="addresses"
              rows={2}
              placeholder="192.168.1.50/24"
              value={profileAddresses}
              onChange={(e) => {
                setProfileAddresses(e.target.value);
                setProfilePreview(null);
                if (profileError) setProfileError("");
              }}
            />
          </div>

          <div className="field-row">
            <div>
              <label htmlFor={profGw4Id}>IPv4 gateway (optional)</label>
              <input
                id={profGw4Id}
                name="gateway4"
                type="text"
                placeholder="192.168.1.1"
                value={profileGateway4}
                onChange={(e) => {
                  setProfileGateway4(e.target.value);
                  setProfilePreview(null);
                  if (profileError) setProfileError("");
                }}
              />
            </div>
            <div>
              <label htmlFor={profGw6Id}>IPv6 gateway (optional)</label>
              <input
                id={profGw6Id}
                name="gateway6"
                type="text"
                placeholder="2001:db8::1"
                value={profileGateway6}
                onChange={(e) => {
                  setProfileGateway6(e.target.value);
                  setProfilePreview(null);
                  if (profileError) setProfileError("");
                }}
              />
            </div>
          </div>

          <div className="field-row">
            <div>
              <label htmlFor={profDnsId}>
                DNS nameservers (comma or space separated)
              </label>
              <input
                id={profDnsId}
                name="nameservers"
                type="text"
                placeholder="1.1.1.1, 9.9.9.9"
                value={profileNameservers}
                onChange={(e) => {
                  setProfileNameservers(e.target.value);
                  setProfilePreview(null);
                  if (profileError) setProfileError("");
                }}
              />
            </div>
            <div>
              <label htmlFor={profSearchId}>
                Search domains (comma or space separated)
              </label>
              <input
                id={profSearchId}
                name="searchDomains"
                type="text"
                placeholder="lan.local"
                value={profileSearchDomains}
                onChange={(e) => {
                  setProfileSearchDomains(e.target.value);
                  setProfilePreview(null);
                  if (profileError) setProfileError("");
                }}
              />
            </div>
          </div>

          <div>
            <label htmlFor={profMtuId}>MTU (optional, 576–9000 bytes)</label>
            <input
              id={profMtuId}
              name="profileMtu"
              type="text"
              inputMode="numeric"
              placeholder="1500"
              value={profileMtu}
              onChange={(e) => {
                setProfileMtu(e.target.value);
                setProfilePreview(null);
                if (profileError) setProfileError("");
              }}
            />
          </div>

          {profilePreview && (
            <div className="stack">
              <div className="row-actions">
                <strong>Target file:</strong>
                <code>{profilePreview.file_path}</code>
                <Badge tone={profilePreview.changed ? "warn" : "neutral"}>
                  {profilePreview.changed ? "Changes detected" : "Unchanged"}
                </Badge>
              </div>
              {(profilePreview.warnings ?? []).map((w) => (
                <Notice key={w} kind="warning">
                  {w}
                </Notice>
              ))}
              {profilePreview.rendered != null && (
                <div>
                  <strong>Rendered config</strong>
                  <pre className="package-output">
                    {profilePreview.rendered}
                  </pre>
                </div>
              )}
              {profilePreview.previous != null && (
                <div>
                  <strong>Previous config</strong>
                  <pre className="package-output">
                    {profilePreview.previous}
                  </pre>
                </div>
              )}
            </div>
          )}

          <div className="row-actions">
            <Button
              type="button"
              variant="outline"
              disabled={previewBusy || profileBusy}
              onClick={() => void handlePreviewProfile()}
            >
              <Eye size={14} aria-hidden="true" />
              {previewBusy ? "Previewing…" : "Preview config & diff"}
            </Button>
            <Button type="submit" disabled={profileBusy || previewBusy}>
              {profileBusy ? "Applying…" : "Apply with rollback"}
            </Button>
            <Button
              type="button"
              variant="outline"
              disabled={profileBusy || previewBusy}
              onClick={() => setProfileModalOpen(false)}
            >
              Cancel
            </Button>
          </div>
        </form>
      </Modal>

      <Modal
        open={deleteTarget !== null}
        onOpenChange={(o) => {
          if (!o && !deleteBusy) setDeleteTarget(null);
        }}
        title="Delete persistent profile"
        description={
          deleteTarget
            ? `Remove ${deleteTarget.file_path} for ${deleteTarget.interface}. Automatically reverts in ${deleteRollbackSeconds}s if unconfirmed.`
            : ""
        }
      >
        <div className="stack">
          {deleteError && (
            <Notice kind="error">
              <span role="alert">{deleteError}</span>
            </Notice>
          )}
          <Notice kind="warning">
            Removing this managed drop-in will re-apply the network backend and
            may interrupt active connections until confirmed or automatically
            rolled back.
          </Notice>
          <div>
            <label htmlFor={deleteRollbackId}>Rollback timer</label>
            <select
              id={deleteRollbackId}
              value={deleteRollbackSeconds}
              onChange={(e) => setDeleteRollbackSeconds(Number(e.target.value))}
              disabled={deleteBusy}
            >
              {ROLLBACK_OPTIONS.map((sec) => (
                <option key={sec} value={sec}>
                  {sec}s
                </option>
              ))}
            </select>
          </div>
          <div className="row-actions">
            <Button
              type="button"
              variant="destructive"
              disabled={deleteBusy}
              onClick={() => void handleDeleteProfile()}
            >
              {deleteBusy ? "Deleting…" : "Delete with rollback"}
            </Button>
            <Button
              type="button"
              variant="outline"
              disabled={deleteBusy}
              onClick={() => setDeleteTarget(null)}
            >
              Cancel
            </Button>
          </div>
        </div>
      </Modal>
    </>
  );
}
