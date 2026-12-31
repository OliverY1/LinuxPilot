import { useId, useState, type FormEvent } from "react";
import { ShieldCheck, ShieldHalf } from "lucide-react";
import { api, mutate } from "../services/api";
import { Button } from "../components/ui/button";
import { Notice } from "../components/common";
import { Modal } from "../components/dialog";
import { useSession } from "./context";

const PREFERENCE = "linuxpilot-administrative";
/** Like Cockpit, remember whether to use administrative access at sign-in. */
export function prefersAdministrative() {
  return localStorage.getItem(PREFERENCE) !== "off";
}
export function rememberAdministrative(on: boolean) {
  localStorage.setItem(PREFERENCE, on ? "on" : "off");
}

/** Top-bar switch between limited and administrative access. */
export function AccessSwitch() {
  const { auth, refresh } = useSession();
  const adminGroup = auth.admin_group ?? "sudo";
  const passwordId = useId();
  const [open, setOpen] = useState(false),
    [busy, setBusy] = useState(false),
    [error, setError] = useState("");
  function close() {
    if (busy) return;
    setOpen(false);
    setError("");
  }
  async function enable(e: FormEvent<HTMLFormElement>) {
    e.preventDefault();
    const password = String(new FormData(e.currentTarget).get("password"));
    setBusy(true);
    setError("");
    try {
      await mutate("/auth/administrative", { password });
      rememberAdministrative(true);
      setOpen(false);
      refresh();
    } catch (err) {
      setError((err as Error).message);
    } finally {
      setBusy(false);
    }
  }
  async function limit() {
    setBusy(true);
    setError("");
    try {
      await api("/auth/administrative", { method: "DELETE" });
      rememberAdministrative(false);
      setOpen(false);
      refresh();
    } catch (err) {
      setError((err as Error).message);
    } finally {
      setBusy(false);
    }
  }
  return (
    <>
      <Button
        className={`access-switch ${auth.administrator ? "administrative" : ""}`}
        variant="outline"
        size="sm"
        onClick={() => setOpen(true)}
      >
        {auth.administrator ? (
          <ShieldCheck size={15} />
        ) : (
          <ShieldHalf size={15} />
        )}
        {auth.administrator ? "Administrative access" : "Limited access"}
      </Button>
      <Modal
        open={open}
        onOpenChange={(next) => (next ? setOpen(true) : close())}
        title={
          auth.administrator
            ? "Administrative access"
            : "Switch to administrative access"
        }
        description={
          auth.administrator
            ? `You can change this server as a member of the ${adminGroup} group. Return to limited access when you only need to look.`
            : "Enter your password to make changes as a server administrator. LinuxPilot remembers this choice for your next sign-in."
        }
      >
        {error && <Notice kind="error">{error}</Notice>}
        {auth.administrator ? (
          <div className="form-actions">
            <Button
              type="button"
              variant="outline"
              disabled={busy}
              onClick={close}
            >
              Cancel
            </Button>
            <Button type="button" disabled={busy} onClick={() => void limit()}>
              {busy ? "Switching…" : "Limit access"}
            </Button>
          </div>
        ) : (
          <form onSubmit={enable}>
            {!auth.can_administer && (
              <Notice>
                {auth.username} was not a server administrator when signing in.
                This works only if an administrator has added the account to the{" "}
                <code>{adminGroup}</code> group since then.
              </Notice>
            )}
            <label htmlFor={passwordId}>Password for {auth.username}</label>
            <input
              id={passwordId}
              name="password"
              type="password"
              required
              maxLength={256}
              autoComplete="current-password"
              autoFocus
            />
            <div className="form-actions">
              <Button
                type="button"
                variant="outline"
                disabled={busy}
                onClick={close}
              >
                Cancel
              </Button>
              <Button type="submit" disabled={busy}>
                <ShieldCheck size={15} />
                {busy ? "Authenticating…" : "Authenticate"}
              </Button>
            </div>
          </form>
        )}
      </Modal>
    </>
  );
}
