import * as Dialog from "@radix-ui/react-dialog";
import { X, ShieldAlert } from "lucide-react";
import {
  createContext,
  useContext,
  useState,
  type ReactNode,
  type FormEvent,
} from "react";
import { useQueryClient } from "@tanstack/react-query";
import { Button } from "./ui/button";
import { Notice } from "./common";
import { ApiError, mutate } from "../services/api";
import { useSession } from "../app/context";
import type { Operation } from "../types/api";
export function Modal({
  open,
  onOpenChange,
  title,
  description,
  children,
  wide = false,
}: {
  open: boolean;
  onOpenChange: (open: boolean) => void;
  title: string;
  description: string;
  children: ReactNode;
  /** A larger dialog, for editors. */
  wide?: boolean;
}) {
  return (
    <Dialog.Root open={open} onOpenChange={onOpenChange}>
      <Dialog.Portal>
        <Dialog.Overlay className="modal-overlay" />
        <Dialog.Content className={wide ? "modal modal-wide" : "modal"}>
          <Dialog.Title>{title}</Dialog.Title>
          <Dialog.Description>{description}</Dialog.Description>
          <Dialog.Close className="modal-close" aria-label="Close">
            <X size={18} />
          </Dialog.Close>
          {children}
        </Dialog.Content>
      </Dialog.Portal>
    </Dialog.Root>
  );
}
interface Pending {
  operation: Operation;
  title: string;
  target: string;
  consequences: string;
}
const Actions = createContext<{
  confirm: (p: Pending) => void;
  notify: (message: string) => void;
}>({ confirm: () => {}, notify: () => {} });
export function useActions() {
  return useContext(Actions);
}
export function ActionsProvider({ children }: { children: ReactNode }) {
  const [pending, setPending] = useState<Pending | null>(null),
    [text, setText] = useState(""),
    [busy, setBusy] = useState(false),
    [error, setError] = useState(""),
    [toast, setToast] = useState("");
  const client = useQueryClient(),
    { auth, refresh } = useSession();
  async function submitMode(asyncMode: boolean) {
    if (!pending || text !== pending.target) return;
    setBusy(true);
    setError("");
    try {
      const response = await mutate<{ job_id?: string }>(
        asyncMode ? "/operations/async" : "/operations",
        {
          operation: pending.operation,
          confirmed: true,
        },
      );
      setPending(null);
      setToast(
        asyncMode
          ? `Operation queued (job ${response.job_id?.slice(0, 8) ?? "started"}). Check Security for progress.`
          : "Operation completed. Refreshing server data.",
      );
      await client.invalidateQueries();
    } catch (e) {
      setError((e as Error).message);
      // Administrative access ended (expired, revoked or removed from sudo):
      // show the session as limited again.
      if (
        e instanceof ApiError &&
        ["admin_session_invalid", "administrative_access_required"].includes(
          e.code,
        )
      ) {
        setPending(null);
        refresh();
      }
    } finally {
      setBusy(false);
    }
  }
  async function submit(e: FormEvent) {
    e.preventDefault();
    await submitMode(false);
  }
  return (
    <Actions.Provider
      value={{
        confirm: (p) => {
          setPending(p);
          setText("");
          setError("");
        },
        notify: setToast,
      }}
    >
      {children}
      {toast && (
        <div className="toast" role="status">
          {toast}
          <button
            aria-label="Dismiss notification"
            onClick={() => setToast("")}
          >
            <X size={16} />
          </button>
        </div>
      )}
      <Modal
        open={!!pending}
        onOpenChange={(open) => {
          if (!open && !busy) setPending(null);
        }}
        title={pending?.title ?? "Confirm operation"}
        description="This request changes the Linux operating system."
      >
        {pending && (
          <form onSubmit={submit}>
            <Notice>
              <ShieldAlert size={18} />
              <strong>{pending.target}</strong>
              <p>{pending.consequences}</p>
            </Notice>
            <dl className="details-list">
              <dt>Rollback</dt>
              <dd>No automatic rollback. Review the target carefully.</dd>
              <dt>Authorization</dt>
              <dd>Administrative access, checked by the privileged helper</dd>
              <dt>Acting as</dt>
              <dd>
                <code>{auth.username}</code> (server administrator)
              </dd>
            </dl>
            {error && <Notice kind="error">{error}</Notice>}
            <label>
              <span>
                Type <strong>{pending.target}</strong> to confirm
              </span>
              <input
                autoComplete="off"
                value={text}
                onChange={(e) => setText(e.target.value)}
                required
              />
            </label>
            <div className="form-actions">
              <Button
                type="button"
                variant="outline"
                disabled={busy}
                onClick={() => setPending(null)}
              >
                Cancel
              </Button>
              <Button
                type="button"
                variant="outline"
                disabled={busy || text !== pending.target}
                onClick={() => void submitMode(true)}
              >
                Queue background job
              </Button>
              <Button
                type="submit"
                variant="destructive"
                disabled={busy || text !== pending.target}
              >
                {busy ? "Applying…" : "Confirm change"}
              </Button>
            </div>
          </form>
        )}
      </Modal>
    </Actions.Provider>
  );
}
