import { useMemo, useState, type ReactNode } from "react";
import {
  AlertCircle,
  AlertTriangle,
  Check,
  ChevronLeft,
  ChevronRight,
  Info,
  LoaderCircle,
  Search,
  ArrowUpDown,
} from "lucide-react";
import { ApiError } from "../services/api";
import { Button } from "./ui/button";
export function Notice({
  children,
  kind = "info",
}: {
  children: ReactNode;
  kind?: "info" | "warning" | "error" | "success";
}) {
  const Icon = {
    info: Info,
    warning: AlertTriangle,
    error: AlertCircle,
    success: Check,
  }[kind];
  return (
    <div
      className={`notice ${kind}`}
      role={kind === "error" ? "alert" : "status"}
    >
      <Icon size={16} />
      <div>{children}</div>
    </div>
  );
}
export function Loading() {
  return (
    <div className="state">
      <LoaderCircle className="spin" size={20} />
      <p>Reading server data…</p>
    </div>
  );
}
export function Failure({
  error,
  retry,
}: {
  error: Error;
  retry?: () => void;
}) {
  const isAdminGate =
    error instanceof ApiError &&
    error.code === "administrative_access_required";
  return (
    <Notice kind="error">
      <strong>
        {isAdminGate
          ? "Administrative access required"
          : error instanceof ApiError && error.status === 403
            ? "Permission denied"
            : error instanceof ApiError && error.code === "unsupported"
              ? "Unavailable on this server"
              : "Could not load this view"}
      </strong>
      <p>{error.message}</p>
      {retry && !isAdminGate && (
        <Button variant="outline" size="sm" onClick={retry}>
          Try again
        </Button>
      )}
    </Notice>
  );
}
export function Empty({
  children = "No matching records.",
}: {
  children?: ReactNode;
}) {
  return (
    <div className="state">
      <p>{children}</p>
    </div>
  );
}
export function bytes(n: number) {
  if (!Number.isFinite(n)) return "—";
  const i = Math.min(Math.floor(Math.log(Math.max(n, 1)) / Math.log(1024)), 4);
  return `${(n / 1024 ** i).toFixed(i ? 1 : 0)} ${["B", "KiB", "MiB", "GiB", "TiB"][i]}`;
}
export function duration(n: number) {
  const d = Math.floor(n / 86400),
    h = Math.floor((n % 86400) / 3600),
    m = Math.floor((n % 3600) / 60);
  return d ? `${d}d ${h}h` : `${h}h ${m}m`;
}
export function Badge({
  children,
  tone = "neutral",
}: {
  children: ReactNode;
  tone?: "good" | "warn" | "neutral";
}) {
  return <span className={`badge ${tone}`}>{children}</span>;
}
export interface Column<T> {
  key: string;
  label: string;
  value?: (row: T) => string | number;
  render?: (row: T) => ReactNode;
}
function rowKey(row: object, fallback: number): string | number {
  const rec = row as Record<string, unknown>;
  for (const field of [
    "id",
    "pid",
    "name",
    "unit",
    "ifname",
    "target",
    "path",
    "number",
    "username",
  ]) {
    const val = rec[field];
    if (typeof val === "string" || typeof val === "number") {
      return `${field}:${val}`;
    }
  }
  return fallback;
}
export function DataTable<T extends object>({
  rows,
  columns,
  label = "records",
  hideSearch = false,
}: {
  rows: T[];
  columns: Column<T>[];
  label?: string;
  hideSearch?: boolean;
}) {
  const [search, setSearch] = useState(""),
    [sort, setSort] = useState(""),
    [desc, setDesc] = useState(false),
    [page, setPage] = useState(0);
  const filtered = useMemo(() => {
    const needle = search.trim().toLowerCase();
    const searchableCols = columns.filter((c) => c.key !== "actions");
    const data =
      hideSearch || !needle
        ? [...rows]
        : rows.filter((r) => {
            const rec = r as Record<string, unknown>;
            return searchableCols.some((c) => {
              const raw = c.value ? c.value(r) : rec[c.key];
              if (raw === null || raw === undefined) return false;
              const text =
                typeof raw === "object" ? JSON.stringify(raw) : String(raw);
              return text.toLowerCase().includes(needle);
            });
          });
    const col = columns.find((c) => c.key === sort);
    if (col)
      data.sort((a, b) => {
        const rawA = col.value
          ? col.value(a)
          : (a as Record<string, unknown>)[col.key];
        const rawB = col.value
          ? col.value(b)
          : (b as Record<string, unknown>)[col.key];
        const x = typeof rawA === "number" ? rawA : String(rawA ?? "");
        const y = typeof rawB === "number" ? rawB : String(rawB ?? "");
        return (
          (typeof x === "number" && typeof y === "number"
            ? x - y
            : String(x).localeCompare(String(y))) * (desc ? -1 : 1)
        );
      });
    return data;
  }, [rows, columns, search, sort, desc, hideSearch]);
  const pages = Math.max(1, Math.ceil(filtered.length / 25)),
    current = Math.min(page, pages - 1);
  return (
    <div className="panel table-panel">
      <div className="table-tools">
        {!hideSearch ? (
          <label className="search">
            <Search size={16} />
            <input
              aria-label={`Search ${label}`}
              placeholder={`Search ${label}…`}
              value={search}
              onChange={(e) => {
                setSearch(e.target.value);
                setPage(0);
              }}
            />
          </label>
        ) : (
          <span />
        )}
        <span className="muted">
          {filtered.length.toLocaleString()} {label}
        </span>
      </div>
      <div className="table-scroll">
        <table>
          <thead>
            <tr>
              {columns.map((c) => (
                <th key={c.key}>
                  {c.key === "actions" ? (
                    c.label
                  ) : (
                    <button
                      onClick={() => {
                        setDesc(sort === c.key ? !desc : false);
                        setSort(c.key);
                      }}
                    >
                      {c.label}
                      <ArrowUpDown size={12} />
                    </button>
                  )}
                </th>
              ))}
            </tr>
          </thead>
          <tbody>
            {filtered.slice(current * 25, current * 25 + 25).map((r, i) => (
              <tr key={rowKey(r, current * 25 + i)}>
                {columns.map((c) => (
                  <td key={c.key}>
                    {c.render
                      ? c.render(r)
                      : String(
                          c.value?.(r) ??
                            (r as Record<string, unknown>)[c.key] ??
                            "—",
                        )}
                  </td>
                ))}
              </tr>
            ))}
          </tbody>
        </table>
      </div>
      {!filtered.length && <Empty />}
      <div className="pagination">
        <span>
          Page {current + 1} of {pages}
        </span>
        <div>
          <Button
            aria-label="Previous page"
            size="sm"
            variant="ghost"
            disabled={current === 0}
            onClick={() => setPage(current - 1)}
          >
            <ChevronLeft size={16} />
          </Button>
          <Button
            aria-label="Next page"
            size="sm"
            variant="ghost"
            disabled={current >= pages - 1}
            onClick={() => setPage(current + 1)}
          >
            <ChevronRight size={16} />
          </Button>
        </div>
      </div>
    </div>
  );
}
