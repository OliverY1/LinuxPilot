import { useEffect, useRef, useState, type FormEvent } from "react";
import { Radar } from "lucide-react";
import { ApiError, mutate } from "../services/api";
import { Button } from "../components/ui/button";
import { Notice } from "../components/common";
import { prefersAdministrative, rememberAdministrative } from "../app/access";
export function AuthPage({
  helperAvailable = true,
  adminGroup = "sudo",
  onSuccess,
}: {
  helperAvailable?: boolean;
  adminGroup?: string;
  onSuccess: () => void;
}) {
  const [error, setError] = useState(""),
    [totpPrompt, setTotpPrompt] = useState(""),
    [busy, setBusy] = useState(false),
    [needsTotp, setNeedsTotp] = useState(false);
  const totpInputRef = useRef<HTMLInputElement>(null);
  useEffect(() => {
    if (needsTotp) {
      totpInputRef.current?.focus();
    }
  }, [needsTotp]);
  async function submit(e: FormEvent<HTMLFormElement>) {
    e.preventDefault();
    const form = new FormData(e.currentTarget);
    const administrative = form.get("administrative") === "on";
    const totpRaw = String(form.get("totp_code") ?? "").trim();
    setBusy(true);
    setError("");
    setTotpPrompt("");
    try {
      await mutate("/auth/login", {
        username: String(form.get("username") ?? "").trim(),
        password: form.get("password"),
        administrative,
        ...(needsTotp && totpRaw ? { totp_code: totpRaw } : {}),
      });
      rememberAdministrative(administrative);
      onSuccess();
    } catch (e) {
      if (e instanceof ApiError && e.code === "totp_required") {
        setNeedsTotp(true);
        setTotpPrompt(e.message);
      } else {
        if (e instanceof ApiError && e.code === "invalid_totp") {
          setNeedsTotp(true);
        }
        setError((e as Error).message);
      }
    } finally {
      setBusy(false);
    }
  }
  return (
    <div className="auth-layout">
      <div className="auth-card">
        <div className="brand">
          <Radar size={20} />
          LinuxPilot
        </div>
        <h1>Sign in</h1>
        <p className="muted">
          Use a Linux account on this server, as you would over SSH.
        </p>
        {!helperAvailable && (
          <Notice kind="error">
            Sign-in is unavailable: the LinuxPilot helper service is not
            running. Start it on the server with{" "}
            <code>sudo systemctl start linuxpilot-helper</code>.
          </Notice>
        )}
        {totpPrompt && <Notice kind="info">{totpPrompt}</Notice>}
        {error && <Notice kind="error">{error}</Notice>}
        <form onSubmit={submit}>
          <label>
            User name
            <input
              name="username"
              required
              maxLength={32}
              pattern="[a-z][a-z0-9_\-]{0,31}"
              autoComplete="username"
              autoCapitalize="none"
              autoCorrect="off"
              spellCheck={false}
              autoFocus={!needsTotp}
              onChange={() => {
                if (needsTotp) {
                  setNeedsTotp(false);
                  setTotpPrompt("");
                  setError("");
                }
              }}
            />
          </label>
          <label>
            Password
            <input
              aria-label="Password"
              name="password"
              type="password"
              required
              maxLength={256}
              autoComplete="current-password"
            />
          </label>
          {needsTotp && (
            <label>
              Authenticator or recovery code
              <input
                ref={totpInputRef}
                name="totp_code"
                type="text"
                required
                maxLength={16}
                autoComplete="one-time-code"
                inputMode="text"
                autoCapitalize="none"
                autoCorrect="off"
                spellCheck={false}
                placeholder="123456 or XXXX-XXXX"
              />
            </label>
          )}
          <label className="checkbox">
            <input
              type="checkbox"
              name="administrative"
              defaultChecked={prefersAdministrative()}
            />
            Use administrative access if this account is in the{" "}
            <code>{adminGroup}</code> group
          </label>
          <Button disabled={busy} type="submit">
            {busy
              ? "Signing in…"
              : needsTotp
                ? "Verify and sign in"
                : "Sign in"}
          </Button>
        </form>
        <p className="auth-foot">
          Passwords are checked by PAM on this server.
        </p>
      </div>
    </div>
  );
}
