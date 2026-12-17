import { useEffect, useState } from "react";
import { Check, RotateCcw } from "lucide-react";
import { mutate } from "../services/api";
import type { PendingRollback } from "../types/api";
import { Notice } from "./common";
import { Button } from "./ui/button";

export function RollbackBanner({
  pending,
  canManage,
  onSettled,
}: {
  pending: PendingRollback;
  canManage: boolean;
  onSettled: (message: string) => void;
}) {
  const [remaining, setRemaining] = useState(() =>
    Math.max(0, pending.deadline - Math.floor(Date.now() / 1000)),
  );
  const [busy, setBusy] = useState<"confirm" | "revert" | null>(null);
  const [error, setError] = useState("");

  useEffect(() => {
    const update = () =>
      Math.max(0, pending.deadline - Math.floor(Date.now() / 1000));
    setRemaining(update());
    let settleTimer: number | undefined;
    const timer = window.setInterval(() => {
      const next = update();
      setRemaining(next);
      if (next === 0) {
        window.clearInterval(timer);
        // Give systemd a moment to run the rollback worker, then refresh state.
        settleTimer = window.setTimeout(() => {
          onSettled(
            "Confirmation window expired. Refreshing server configuration.",
          );
        }, 1500);
      }
    }, 1000);
    return () => {
      window.clearInterval(timer);
      if (settleTimer !== undefined) window.clearTimeout(settleTimer);
    };
  }, [pending.id, pending.deadline, onSettled]);

  async function act(kind: "confirm" | "revert") {
    setBusy(kind);
    setError("");
    try {
      await mutate("/operations", {
        operation:
          kind === "confirm"
            ? {
                operation: "confirm_rollback",
                domain: pending.domain,
                id: pending.id,
              }
            : {
                operation: "revert_rollback",
                domain: pending.domain,
                id: pending.id,
              },
        confirmed: true,
      });
      onSettled(
        kind === "confirm"
          ? "Changes confirmed and automatic rollback cancelled."
          : "Changes reverted to the previous configuration.",
      );
    } catch (e) {
      setError((e as Error).message);
    } finally {
      setBusy(null);
    }
  }

  return (
    <Notice kind="warning">
      <div className="rollback-banner">
        <div>
          <strong>
            Confirm changes within {remaining}s or they will automatically
            revert
          </strong>
          <p>{pending.summary}</p>
          <p className="muted">
            If you lost connectivity, wait for the timer to expire and the
            server will restore the previous state automatically.
          </p>
          {error && <p className="rollback-error">{error}</p>}
        </div>
        {canManage && (
          <div className="row-actions">
            <Button
              size="sm"
              disabled={busy !== null}
              onClick={() => void act("confirm")}
            >
              <Check size={15} />
              {busy === "confirm" ? "Confirming…" : "Confirm changes"}
            </Button>
            <Button
              size="sm"
              variant="outline"
              disabled={busy !== null}
              onClick={() => void act("revert")}
            >
              <RotateCcw size={15} />
              {busy === "revert" ? "Reverting…" : "Revert now"}
            </Button>
          </div>
        )}
      </div>
    </Notice>
  );
}
