import { useMemo, useState } from "react";
import { useQuery } from "@tanstack/react-query";
import {
  AreaChart,
  Area,
  XAxis,
  YAxis,
  CartesianGrid,
  Tooltip,
  ResponsiveContainer,
} from "recharts";
import type { Metrics } from "../types/api";
import { api } from "../services/api";
import {
  DataTable,
  Failure,
  Loading,
  bytes,
  duration,
} from "../components/common";
import { Button } from "../components/ui/button";

const HIGH = 90;
const WINDOWS = [
  { label: "Last 60 samples", count: 60 },
  { label: "Last 180 samples", count: 180 },
  { label: "All stored (360)", count: 360 },
] as const;

function Meter({ percent }: { percent: number }) {
  return (
    <div className={`meter ${percent > HIGH ? "high" : ""}`}>
      <span style={{ width: `${Math.min(100, percent)}%` }} />
    </div>
  );
}

function summarizeWindow(samples: Metrics[]) {
  if (samples.length < 2) return null;
  const span = Math.max(
    0,
    samples[samples.length - 1].timestamp - samples[0].timestamp,
  );
  return span < 60 ? `${span}s` : duration(span);
}

export function Monitoring({
  metrics,
}: {
  metrics: Metrics | null | undefined;
}) {
  const [windowSize, setWindowSize] = useState<number>(180);
  const history = useQuery({
    queryKey: ["history"],
    queryFn: () => api<Metrics[]>("/metrics/history"),
    refetchInterval: 10000,
  });

  const windowed = useMemo(() => {
    const all = history.data ?? [];
    return all.slice(-windowSize);
  }, [history.data, windowSize]);

  const series = useMemo(
    () =>
      windowed.map((h) => ({
        time: new Date(h.timestamp * 1000).toLocaleTimeString([], {
          hour: "2-digit",
          minute: "2-digit",
          second: "2-digit",
        }),
        cpu: Number(h.cpu_percent.toFixed(1)),
        memory: Number(
          (h.memory_total ? (h.memory_used / h.memory_total) * 100 : 0).toFixed(
            1,
          ),
        ),
        rx: h.networks
          .filter((i) => i.name !== "lo")
          .reduce((n, i) => n + i.received_per_second, 0),
        tx: h.networks
          .filter((i) => i.name !== "lo")
          .reduce((n, i) => n + i.transmitted_per_second, 0),
        load1: Number((h.load[0] ?? 0).toFixed(2)),
        load5: Number((h.load[1] ?? 0).toFixed(2)),
      })),
    [windowed],
  );

  if (!metrics) return <Loading />;
  const m = metrics;
  const externalNets = m.networks.filter((i) => i.name !== "lo");
  const rx = externalNets.reduce((n, i) => n + i.received_per_second, 0);
  const tx = externalNets.reduce((n, i) => n + i.transmitted_per_second, 0);
  const cpuPeak = series.length
    ? Math.max(...series.map((p) => p.cpu))
    : m.cpu_percent;
  const cpuAvg = series.length
    ? series.reduce((a, p) => a + p.cpu, 0) / series.length
    : m.cpu_percent;
  const memPeak = series.length
    ? Math.max(...series.map((p) => p.memory))
    : m.memory_total
      ? (m.memory_used / m.memory_total) * 100
      : 0;
  const spanLabel = summarizeWindow(windowed);

  return (
    <>
      <div className="section-toolbar">
        <span className="muted">
          {windowed.length} samples{spanLabel ? ` · ${spanLabel} window` : ""} ·
          Network {bytes(rx)}/s in, {bytes(tx)}/s out · Load{" "}
          {m.load.map((v) => v.toFixed(2)).join(" / ")}
        </span>
        <div className="row-actions" role="group" aria-label="History window">
          {WINDOWS.map((w) => (
            <Button
              key={w.count}
              size="sm"
              variant={windowSize === w.count ? "default" : "outline"}
              onClick={() => setWindowSize(w.count)}
            >
              {w.label}
            </Button>
          ))}
        </div>
      </div>

      <section className="panel chart-panel">
        <div className="panel-heading">
          <div>
            <h3>CPU & memory history</h3>
            <p>
              CPU avg {cpuAvg.toFixed(1)}% / peak {cpuPeak.toFixed(1)}% · Memory
              peak {memPeak.toFixed(1)}%
            </p>
          </div>
          <div className="chart-legend">
            <span>
              <i />
              CPU
            </span>
            <span>
              <i />
              Memory
            </span>
          </div>
        </div>
        {history.isError ? (
          <Failure error={history.error} />
        ) : series.length ? (
          <ResponsiveContainer width="100%" height={240}>
            <AreaChart
              data={series}
              margin={{ left: 0, right: 12, top: 14, bottom: 0 }}
            >
              <CartesianGrid
                stroke="var(--line)"
                strokeDasharray="3 5"
                vertical={false}
              />
              <XAxis
                dataKey="time"
                minTickGap={50}
                tick={{ fill: "var(--muted)", fontSize: 11 }}
                axisLine={false}
                tickLine={false}
              />
              <YAxis
                domain={[0, 100]}
                unit="%"
                width={45}
                tick={{ fill: "var(--muted)", fontSize: 11 }}
                axisLine={false}
                tickLine={false}
              />
              <Tooltip
                contentStyle={{
                  background: "var(--panel)",
                  border: "1px solid var(--line)",
                  borderRadius: 6,
                }}
                formatter={(v) => `${Number(v).toFixed(1)}%`}
              />
              <Area
                type="monotone"
                dataKey="cpu"
                name="CPU"
                stroke="var(--accent)"
                fill="transparent"
                strokeWidth={1.5}
                isAnimationActive={false}
              />
              <Area
                type="monotone"
                dataKey="memory"
                name="Memory"
                stroke="#8f9bb3"
                fill="transparent"
                strokeWidth={1.5}
                isAnimationActive={false}
              />
            </AreaChart>
          </ResponsiveContainer>
        ) : (
          <Loading />
        )}
      </section>

      <div className="settings-grid">
        <section className="panel chart-panel">
          <div className="panel-heading">
            <div>
              <h3>Network throughput history</h3>
              <p>Combined inbound and outbound across interfaces</p>
            </div>
            <div className="chart-legend">
              <span>
                <i />
                Inbound
              </span>
              <span>
                <i />
                Outbound
              </span>
            </div>
          </div>
          {series.length ? (
            <ResponsiveContainer width="100%" height={210}>
              <AreaChart
                data={series}
                margin={{ left: 4, right: 12, top: 14, bottom: 0 }}
              >
                <CartesianGrid
                  stroke="var(--line)"
                  strokeDasharray="3 5"
                  vertical={false}
                />
                <XAxis
                  dataKey="time"
                  minTickGap={60}
                  tick={{ fill: "var(--muted)", fontSize: 11 }}
                  axisLine={false}
                  tickLine={false}
                />
                <YAxis
                  width={68}
                  tickFormatter={(v) => `${bytes(Number(v))}/s`}
                  tick={{ fill: "var(--muted)", fontSize: 11 }}
                  axisLine={false}
                  tickLine={false}
                />
                <Tooltip
                  contentStyle={{
                    background: "var(--panel)",
                    border: "1px solid var(--line)",
                    borderRadius: 6,
                  }}
                  formatter={(v) => `${bytes(Number(v))}/s`}
                />
                <Area
                  type="monotone"
                  dataKey="rx"
                  name="Inbound"
                  stroke="var(--accent)"
                  fill="transparent"
                  strokeWidth={1.5}
                  isAnimationActive={false}
                />
                <Area
                  type="monotone"
                  dataKey="tx"
                  name="Outbound"
                  stroke="#8f9bb3"
                  fill="transparent"
                  strokeWidth={1.5}
                  isAnimationActive={false}
                />
              </AreaChart>
            </ResponsiveContainer>
          ) : (
            <Loading />
          )}
        </section>

        <section className="panel chart-panel">
          <div className="panel-heading">
            <div>
              <h3>Load average history</h3>
              <p>1-minute and 5-minute runnable queue averages</p>
            </div>
            <div className="chart-legend">
              <span>
                <i />1 min
              </span>
              <span>
                <i />5 min
              </span>
            </div>
          </div>
          {series.length ? (
            <ResponsiveContainer width="100%" height={210}>
              <AreaChart
                data={series}
                margin={{ left: 0, right: 12, top: 14, bottom: 0 }}
              >
                <CartesianGrid
                  stroke="var(--line)"
                  strokeDasharray="3 5"
                  vertical={false}
                />
                <XAxis
                  dataKey="time"
                  minTickGap={60}
                  tick={{ fill: "var(--muted)", fontSize: 11 }}
                  axisLine={false}
                  tickLine={false}
                />
                <YAxis
                  width={42}
                  tick={{ fill: "var(--muted)", fontSize: 11 }}
                  axisLine={false}
                  tickLine={false}
                />
                <Tooltip
                  contentStyle={{
                    background: "var(--panel)",
                    border: "1px solid var(--line)",
                    borderRadius: 6,
                  }}
                  formatter={(v) => Number(v).toFixed(2)}
                />
                <Area
                  type="monotone"
                  dataKey="load1"
                  name="1 min"
                  stroke="var(--accent)"
                  fill="transparent"
                  strokeWidth={1.5}
                  isAnimationActive={false}
                />
                <Area
                  type="monotone"
                  dataKey="load5"
                  name="5 min"
                  stroke="#8f9bb3"
                  fill="transparent"
                  strokeWidth={1.5}
                  isAnimationActive={false}
                />
              </AreaChart>
            </ResponsiveContainer>
          ) : (
            <Loading />
          )}
        </section>
      </div>

      <div className="chart-grid">
        <section className="panel">
          <div className="panel-heading">
            <h3>CPU cores</h3>
            <span className="muted">{m.cores.length} logical cores</span>
          </div>
          <div className="cores">
            {m.cores.map((v, i) => (
              <div key={i}>
                <span>
                  CPU {i}
                  <b>{v.toFixed(0)}%</b>
                </span>
                <Meter percent={v} />
              </div>
            ))}
          </div>
        </section>

        <section className="panel">
          <div className="panel-heading">
            <h3>Temperatures</h3>
          </div>
          <div className="sensor-list">
            {m.temperatures.length ? (
              m.temperatures.map((s, i) => (
                <div key={i}>
                  <span>{s.label}</span>
                  <strong>
                    {s.celsius === null
                      ? "Unavailable"
                      : `${s.celsius.toFixed(1)} °C`}
                  </strong>
                </div>
              ))
            ) : (
              <p className="muted sensor-empty">
                No temperature sensors are visible to LinuxPilot.
              </p>
            )}
          </div>
        </section>
      </div>

      <DataTable
        rows={m.networks}
        label="interfaces"
        columns={[
          { key: "name", label: "Interface" },
          { key: "mac", label: "MAC address" },
          {
            key: "received_per_second",
            label: "Inbound",
            value: (r) => r.received_per_second,
            render: (r) => `${bytes(r.received_per_second)}/s`,
          },
          {
            key: "transmitted_per_second",
            label: "Outbound",
            value: (r) => r.transmitted_per_second,
            render: (r) => `${bytes(r.transmitted_per_second)}/s`,
          },
          {
            key: "received_total",
            label: "Total received",
            value: (r) => r.received_total,
            render: (r) => bytes(r.received_total),
          },
          {
            key: "transmitted_total",
            label: "Total sent",
            value: (r) => r.transmitted_total,
            render: (r) => bytes(r.transmitted_total),
          },
        ]}
      />

      <p className="footnote">
        Updated {new Date(m.timestamp * 1000).toLocaleTimeString()}. Sample
        interval and retention are configured under Settings.
      </p>
    </>
  );
}
