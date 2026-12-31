import { useCallback, useEffect, useRef, useState } from "react";
import { useQuery } from "@tanstack/react-query";
import { Terminal as XTerm } from "@xterm/xterm";
import { FitAddon } from "@xterm/addon-fit";
import "@xterm/xterm/css/xterm.css";
import { Power, RefreshCw, TerminalSquare } from "lucide-react";
import { api } from "../services/api";
import type { TerminalStatus } from "../types/api";
import { useAllowed, useSession } from "../app/context";
import { Badge, Failure, Loading, Notice } from "../components/common";
import { Button } from "../components/ui/button";

type ConnState = "idle" | "connecting" | "connected" | "closed" | "error";

function encodeBase64Utf8(text: string): string {
  const bytes = new TextEncoder().encode(text);
  let bin = "";
  for (let i = 0; i < bytes.length; i += 1) {
    bin += String.fromCharCode(bytes[i]);
  }
  return btoa(bin);
}

function decodeBase64Bytes(b64: string): Uint8Array {
  const bin = atob(b64);
  const bytes = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i += 1) {
    bytes[i] = bin.charCodeAt(i);
  }
  return bytes;
}

export function Terminal() {
  const canAccess = useAllowed("terminal.access");
  const { auth } = useSession();
  const hostRef = useRef<HTMLDivElement>(null);
  const wsRef = useRef<WebSocket | null>(null);
  const termRef = useRef<XTerm | null>(null);
  const fitRef = useRef<FitAddon | null>(null);

  const [conn, setConn] = useState<ConnState>("idle");
  const [sessionInfo, setSessionInfo] = useState<{
    username: string;
    shell: string;
    idleSeconds: number;
  } | null>(null);
  const [message, setMessage] = useState("");
  const [attempt, setAttempt] = useState(0);

  const status = useQuery({
    queryKey: ["terminal-status"],
    queryFn: () => api<TerminalStatus>("/terminal/status"),
    retry: false,
  });

  const disconnect = useCallback(() => {
    const ws = wsRef.current;
    wsRef.current = null;
    if (ws && ws.readyState < WebSocket.CLOSING) {
      ws.close();
    }
    setConn("closed");
    setMessage("Disconnected.");
  }, []);

  useEffect(() => {
    if (
      !canAccess ||
      !status.data?.helper_available ||
      !status.data?.enabled ||
      !hostRef.current
    )
      return;

    const term = new XTerm({
      cursorBlink: true,
      fontFamily:
        'ui-monospace, SFMono-Regular, Menlo, Monaco, Consolas, "Liberation Mono", monospace',
      fontSize: 13,
      scrollback: 2000,
      theme: {
        background: "#12151a",
        foreground: "#e5eaf0",
        cursor: "#e5eaf0",
      },
    });
    const fit = new FitAddon();
    term.loadAddon(fit);
    term.open(hostRef.current);
    try {
      fit.fit();
    } catch {
      // Non-layout test environments may not report geometry.
    }
    termRef.current = term;
    fitRef.current = fit;

    const cols = Math.max(20, Math.min(300, term.cols || 80));
    const rows = Math.max(5, Math.min(120, term.rows || 24));
    const proto = window.location.protocol === "https:" ? "wss:" : "ws:";
    const url = `${proto}//${window.location.host}/api/v1/ws/terminal?cols=${cols}&rows=${rows}`;

    setConn("connecting");
    setMessage("");
    const ws = new WebSocket(url);
    wsRef.current = ws;

    const dataSub = term.onData((data) => {
      if (ws.readyState === WebSocket.OPEN) {
        ws.send(
          JSON.stringify({ type: "input", data_b64: encodeBase64Utf8(data) }),
        );
      }
    });

    const sendResize = () => {
      try {
        fit.fit();
      } catch {
        return;
      }
      if (ws.readyState === WebSocket.OPEN) {
        ws.send(
          JSON.stringify({
            type: "resize",
            cols: Math.max(20, Math.min(300, term.cols || 80)),
            rows: Math.max(5, Math.min(120, term.rows || 24)),
          }),
        );
      }
    };

    const resizeObserver =
      typeof ResizeObserver !== "undefined"
        ? new ResizeObserver(() => sendResize())
        : null;
    resizeObserver?.observe(hostRef.current);

    let disposed = false;

    ws.onmessage = (event) => {
      if (disposed || wsRef.current !== ws) return;
      try {
        const frame = JSON.parse(String(event.data)) as {
          type?: string;
          data_b64?: string;
          username?: string;
          shell?: string;
          idle_seconds?: number;
          code?: number | string;
          reason?: string;
          message?: string;
        };
        if (frame.type === "ready") {
          setConn("connected");
          setSessionInfo({
            username: frame.username ?? auth?.username ?? "user",
            shell: frame.shell ?? "/bin/bash",
            idleSeconds: frame.idle_seconds ?? status.data.idle_seconds,
          });
          term.focus();
          sendResize();
        } else if (frame.type === "output" && frame.data_b64) {
          term.write(decodeBase64Bytes(frame.data_b64));
        } else if (frame.type === "exit") {
          setConn("closed");
          setMessage(
            frame.reason === "idle_timeout"
              ? "Session closed after reaching the idle timeout."
              : `Shell exited (status ${frame.code ?? 0}).`,
          );
        } else if (frame.type === "error") {
          setConn("error");
          setMessage(frame.message ?? "Terminal session refused.");
        }
      } catch {
        // Ignore malformed server frames.
      }
    };

    ws.onerror = () => {
      if (disposed || wsRef.current !== ws) return;
      setConn("error");
      setMessage("Terminal connection interrupted.");
    };

    ws.onclose = () => {
      if (disposed || wsRef.current !== ws) return;
      setConn((prev) => (prev === "error" ? prev : "closed"));
    };

    return () => {
      disposed = true;
      ws.onmessage = null;
      ws.onerror = null;
      ws.onclose = null;
      resizeObserver?.disconnect();
      dataSub.dispose();
      if (ws.readyState < WebSocket.CLOSING) ws.close();
      if (wsRef.current === ws) wsRef.current = null;
      term.dispose();
      termRef.current = null;
      fitRef.current = null;
    };
  }, [
    canAccess,
    status.data?.helper_available,
    status.data?.enabled,
    status.data?.idle_seconds,
    attempt,
    auth?.username,
  ]);

  if (status.isPending) return <Loading />;
  if (status.error)
    return <Failure error={status.error} retry={() => void status.refetch()} />;

  if (!canAccess) {
    return (
      <Notice>
        {auth.can_administer ? (
          <>
            Turn on administrative access in the top bar to open a terminal
            session. The terminal runs as your signed-in Linux account (root
            terminal requires <code>allow_root_terminal = true</code> in{" "}
            <code>/etc/linuxpilot/helper.toml</code>) and enforces an idle
            timeout.
          </>
        ) : (
          <>
            Browser terminal sessions require server administrator access. Your
            Linux account (<code>{auth.username}</code>) is not a member of the{" "}
            <code>{auth.admin_group ?? "sudo"}</code> group and cannot turn on
            administrative access.
          </>
        )}
      </Notice>
    );
  }

  if (!status.data.helper_available) {
    return (
      <Notice kind="error">
        The LinuxPilot privileged helper is not running. Start{" "}
        <code>linuxpilot-helper.service</code> to open interactive terminal
        sessions.
      </Notice>
    );
  }

  if (!status.data.enabled) {
    return (
      <Notice>
        {status.data.reason ?? (
          <>
            Browser terminal access is disabled on this server (
            <code>terminal_enabled = false</code> in{" "}
            <code>/etc/linuxpilot/helper.toml</code>).
          </>
        )}
      </Notice>
    );
  }

  const idleMins = Math.round(
    (sessionInfo?.idleSeconds ?? status.data.idle_seconds) / 60,
  );

  return (
    <section className="panel terminal-panel">
      <div className="section-toolbar terminal-toolbar">
        <div className="row-actions">
          <TerminalSquare size={16} />
          <strong>
            {sessionInfo?.username ?? auth?.username ?? "user"} (
            {sessionInfo?.shell ?? "login shell"})
          </strong>
          <Badge
            tone={
              conn === "connected"
                ? "good"
                : conn === "error"
                  ? "warn"
                  : "neutral"
            }
          >
            {conn === "connected"
              ? "Connected"
              : conn === "connecting"
                ? "Connecting…"
                : conn === "error"
                  ? "Error"
                  : "Disconnected"}
          </Badge>
          <span className="muted">Idle timeout: {idleMins} min</span>
        </div>
        <div className="row-actions">
          <Button
            size="sm"
            variant="outline"
            onClick={() => setAttempt((a) => a + 1)}
          >
            <RefreshCw size={14} />
            Reconnect
          </Button>
          <Button
            size="sm"
            variant="destructive"
            disabled={conn !== "connected" && conn !== "connecting"}
            onClick={disconnect}
          >
            <Power size={14} />
            Disconnect
          </Button>
        </div>
      </div>
      {message && (
        <Notice kind={conn === "error" ? "error" : "info"}>{message}</Notice>
      )}
      <div
        ref={hostRef}
        className="terminal-viewport"
        aria-label="Interactive Linux terminal"
      />
    </section>
  );
}
