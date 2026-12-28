import { useEffect, useState } from "react";
import { useQuery, useQueryClient } from "@tanstack/react-query";
import { ApiError, api } from "../services/api";
import type { Metrics } from "../types/api";
export function useLiveMetrics() {
  const client = useQueryClient(),
    [live, setLive] = useState(false);
  const current = useQuery({
    queryKey: ["metrics"],
    queryFn: () => api<Metrics | null>("/metrics"),
    refetchInterval: (query) => {
      const err = query.state.error;
      if (err instanceof ApiError && (err.status === 401 || err.status === 403))
        return false;
      return live ? false : 5000;
    },
  });
  const authStopped =
    current.error instanceof ApiError &&
    (current.error.status === 401 || current.error.status === 403);
  useEffect(() => {
    if (authStopped) {
      setLive(false);
      return;
    }
    let stopped = false,
      socket: WebSocket | undefined,
      timer: ReturnType<typeof setTimeout>;
    function connect() {
      if (stopped) return;
      socket = new WebSocket(
        `${location.protocol === "https:" ? "wss:" : "ws:"}//${location.host}/api/v1/ws/metrics`,
      );
      socket.onopen = () => setLive(true);
      socket.onmessage = (e) => {
        try {
          const m = JSON.parse(e.data as string) as Metrics;
          client.setQueryData(["metrics"], m);
          client.setQueryData<Metrics[]>(["history"], (old) =>
            [
              ...(old ?? []).filter((v) => v.timestamp !== m.timestamp),
              m,
            ].slice(-360),
          );
        } catch {
          /* Keep the last valid reading. */
        }
      };
      socket.onclose = () => {
        setLive(false);
        if (!stopped) timer = setTimeout(connect, 5000);
      };
      socket.onerror = () => socket?.close();
    }
    connect();
    return () => {
      stopped = true;
      clearTimeout(timer);
      socket?.close();
    };
  }, [client, authStopped]);
  return { ...current, live };
}
