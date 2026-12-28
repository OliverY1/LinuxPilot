import { useEffect, useRef, useState } from "react";
import { useQuery } from "@tanstack/react-query";
import { useSearchParams } from "react-router-dom";
import { Download, Search } from "lucide-react";
import { api } from "../services/api";
import { useAllowed } from "../app/context";
import type { JsonValue, LogEntry, Logs, Service } from "../types/api";
import {
  DataTable,
  Notice,
  Loading,
  Failure,
  Badge,
} from "../components/common";
import { Button } from "../components/ui/button";
function display(v: JsonValue | undefined) {
  return typeof v === "object" ? JSON.stringify(v) : String(v ?? "—");
}
export function LogViewer() {
  const [searchParams] = useSearchParams();
  const canReadLogs = useAllowed("logs.read");
  const paramUnit = searchParams.get("unit") ?? "";
  const [unit, setUnit] = useState(paramUnit),
    [priority, setPriority] = useState(""),
    [since, setSince] = useState(""),
    [boot, setBoot] = useState(false),
    [search, setSearch] = useState(""),
    [follow, setFollow] = useState(false),
    [wsLive, setWsLive] = useState(false),
    [liveEntries, setLiveEntries] = useState<LogEntry[]>([]),
    [olderEntries, setOlderEntries] = useState<LogEntry[]>([]),
    [nextCursor, setNextCursor] = useState<string | null>(null),
    [hasMore, setHasMore] = useState(false),
    [loadingMore, setLoadingMore] = useState(false),
    [moreError, setMoreError] = useState("");
  const filterEpoch = useRef(0);
  useEffect(() => {
    setUnit(paramUnit);
  }, [paramUnit]);
  const params = new URLSearchParams();
  if (unit) params.set("unit", unit);
  if (priority) params.set("priority", priority);
  if (since) params.set("since", since.replace("T", " "));
  if (boot) params.set("boot", "true");
  const q = useQuery({
    queryKey: ["logs", unit, priority, since, boot],
    queryFn: () => api<Logs>(`/logs?${params}`),
    refetchInterval: canReadLogs && follow && !wsLive ? 5000 : false,
    retry: false,
  });
  useEffect(() => {
    if (!q.data) return;
    setMoreError("");
    if (olderEntries.length === 0) {
      setNextCursor(q.data.next_cursor ?? null);
      setHasMore(!!q.data.has_more);
    }
  }, [q.data, olderEntries.length]);
  useEffect(() => {
    filterEpoch.current += 1;
    setOlderEntries([]);
    setLiveEntries([]);
    setNextCursor(null);
    setHasMore(false);
    setMoreError("");
  }, [unit, priority, since, boot]);
  useEffect(() => {
    if (!follow || !canReadLogs) {
      setWsLive(false);
      return;
    }
    let stopped = false,
      socket: WebSocket | undefined,
      timer: ReturnType<typeof setTimeout>;
    const wsParams = new URLSearchParams();
    if (unit) wsParams.set("unit", unit);
    if (priority) wsParams.set("priority", priority);
    if (boot) wsParams.set("boot", "true");
    function connect() {
      if (stopped) return;
      const query = wsParams.toString();
      socket = new WebSocket(
        `${location.protocol === "https:" ? "wss:" : "ws:"}//${location.host}/api/v1/ws/logs${query ? `?${query}` : ""}`,
      );
      socket.onopen = () => setWsLive(true);
      socket.onmessage = (e) => {
        try {
          const entry = JSON.parse(e.data as string) as LogEntry;
          setLiveEntries((prev) => {
            if (
              entry.cursor &&
              prev.some((existing) => existing.cursor === entry.cursor)
            ) {
              return prev;
            }
            return [entry, ...prev].slice(0, 200);
          });
        } catch {
          /* Ignore malformed log frames. */
        }
      };
      socket.onclose = () => {
        setWsLive(false);
        if (!stopped) timer = setTimeout(connect, 5000);
      };
      socket.onerror = () => socket?.close();
    }
    connect();
    return () => {
      stopped = true;
      clearTimeout(timer);
      socket?.close();
      setWsLive(false);
    };
  }, [follow, canReadLogs, unit, priority, boot]);
  const services = useQuery({
    queryKey: ["services"],
    queryFn: () => api<Service[]>("/services"),
    retry: false,
  });
  const unitOptions =
    services.data?.filter(
      (v) => v.name.endsWith(".service") || v.name.endsWith(".timer"),
    ) ?? [];
  const hasCurrentUnit = !unit || unitOptions.some((v) => v.name === unit);
  async function loadOlder() {
    if (!nextCursor || loadingMore || !canReadLogs) return;
    const epoch = filterEpoch.current;
    setLoadingMore(true);
    setMoreError("");
    try {
      const pageParams = new URLSearchParams(params);
      pageParams.set("cursor", nextCursor);
      const page = await api<Logs>(`/logs?${pageParams}`);
      if (filterEpoch.current !== epoch) return;
      setOlderEntries((prev) => {
        const seen = new Set(prev.map((e) => e.cursor).filter(Boolean));
        const extra = page.entries.filter(
          (e) => !e.cursor || !seen.has(e.cursor),
        );
        return [...prev, ...extra];
      });
      setNextCursor(page.next_cursor ?? null);
      setHasMore(!!page.has_more);
    } catch (e) {
      if (filterEpoch.current === epoch) setMoreError((e as Error).message);
    } finally {
      if (filterEpoch.current === epoch) setLoadingMore(false);
    }
  }
  const combined = (() => {
    const seen = new Set<string>();
    const all: LogEntry[] = [];
    for (const entry of [
      ...liveEntries,
      ...(q.data?.entries ?? []),
      ...olderEntries,
    ]) {
      if (entry.cursor) {
        if (seen.has(entry.cursor)) continue;
        seen.add(entry.cursor);
      }
      all.push(entry);
    }
    return all;
  })();
  const needle = search.trim().toLowerCase();
  const rows = needle
    ? combined.filter(
        (r) =>
          display(r.message).toLowerCase().includes(needle) ||
          display(r.unit).toLowerCase().includes(needle),
      )
    : combined;
  function download() {
    const u = URL.createObjectURL(
      new Blob([JSON.stringify(rows, null, 2)], { type: "application/json" }),
    );
    const a = document.createElement("a");
    a.href = u;
    a.download = "linuxpilot-journal.json";
    a.click();
    URL.revokeObjectURL(u);
  }
  return (
    <>
      <div className="panel log-filters">
        <label>
          Unit
          <select value={unit} onChange={(e) => setUnit(e.target.value)}>
            <option value="">All visible units</option>
            {!hasCurrentUnit && <option value={unit}>{unit}</option>}
            {unitOptions.map((v) => (
              <option key={v.name} value={v.name}>
                {v.name}
              </option>
            ))}
          </select>
        </label>
        <label>
          Severity
          <select
            value={priority}
            onChange={(e) => setPriority(e.target.value)}
          >
            <option value="">All priorities</option>
            <option value="3">Errors and above</option>
            <option value="4">Warnings and above</option>
            <option value="6">Information and above</option>
          </select>
        </label>
        <label>
          Since
          <input
            type="datetime-local"
            value={since}
            onChange={(e) => setSince(e.target.value)}
          />
        </label>
        <label className="checkbox">
          <input
            type="checkbox"
            checked={boot}
            onChange={(e) => setBoot(e.target.checked)}
          />
          Current boot
        </label>
        <label className="checkbox">
          <input
            type="checkbox"
            checked={follow && canReadLogs}
            disabled={!canReadLogs}
            onChange={(e) => setFollow(e.target.checked)}
          />
          {follow && wsLive ? "Live stream (WebSocket)" : "Live stream"}
        </label>
        <Button variant="outline" disabled={!rows.length} onClick={download}>
          <Download size={15} />
          Export
        </Button>
      </div>
      <label className="search log-search">
        <Search size={16} />
        <input
          aria-label="Search log messages"
          placeholder="Search loaded logs by message or service…"
          value={search}
          onChange={(e) => setSearch(e.target.value)}
        />
      </label>
      {q.isPending ? (
        <Loading />
      ) : q.error ? (
        <Failure error={q.error} />
      ) : (
        <>
          <Notice>
            {q.data.scope}. Showing {rows.length} loaded{" "}
            {rows.length === 1 ? "entry" : "entries"} (page limit {q.data.limit}
            ); exports include only loaded, filtered entries.
          </Notice>
          {moreError && <Notice kind="error">{moreError}</Notice>}
          <DataTable
            rows={rows}
            label="log entries"
            hideSearch
            columns={[
              {
                key: "timestamp",
                label: "Time",
                render: (r) =>
                  new Date(Number(r.timestamp) / 1000).toLocaleString(),
              },
              {
                key: "priority",
                label: "Priority",
                render: (r) => (
                  <Badge tone={Number(r.priority) <= 4 ? "warn" : "neutral"}>
                    {r.priority}
                  </Badge>
                ),
              },
              { key: "unit", label: "Service" },
              {
                key: "message",
                label: "Message",
                render: (r) => (
                  <span className="log-message">{display(r.message)}</span>
                ),
              },
            ]}
          />
          {hasMore && nextCursor && (
            <div className="section-toolbar">
              <span className="muted">
                More journal entries are available before the oldest loaded
                entry.
              </span>
              <Button
                variant="outline"
                disabled={loadingMore}
                onClick={() => void loadOlder()}
              >
                {loadingMore ? "Loading older…" : "Load older entries"}
              </Button>
            </div>
          )}
        </>
      )}
    </>
  );
}
