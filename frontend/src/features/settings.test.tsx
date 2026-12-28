import { fireEvent, render, screen, waitFor } from "@testing-library/react";
import { afterEach, describe, expect, it, vi } from "vitest";
import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { SessionContext } from "../app/context";
import { ActionsProvider } from "../components/dialog";
import * as apiClient from "../services/api";
import type { Auth } from "../types/api";
import { Security, Settings } from "./settings";

function setup(
  permissions: string[] = ["system.read", "settings.manage", "audit.read"],
) {
  const auth: Auth = {
    username: "alice",
    uid: 1000,
    can_administer: true,
    administrator: permissions.includes("settings.manage"),
    permissions,
    csrf: "csrf-token",
  };
  render(
    <QueryClientProvider client={new QueryClient()}>
      <SessionContext.Provider value={{ auth, refresh: () => {} }}>
        <ActionsProvider>
          <Settings />
        </ActionsProvider>
      </SessionContext.Provider>
    </QueryClientProvider>,
  );
}

afterEach(() => {
  vi.restoreAllMocks();
});

describe("settings", () => {
  it("exposes OpenAPI 3.1 download and restricts backup restore in limited mode", async () => {
    vi.spyOn(apiClient, "api").mockImplementation(async (path) => {
      if (path === "/settings") {
        return {
          sample_seconds: 3,
          retention_days: 7,
          version: "0.8.0",
          bind: "127.0.0.1:8080",
          public_origin: "http://127.0.0.1:8080",
          file_root: "/srv/linuxpilot/files",
          secure_cookies: false,
          trusted_proxies: [],
          log_format: "text",
          audit_sink: {
            file_configured: false,
            file_path: null,
            syslog_enabled: false,
            errors: 0,
            last_error: null,
          },
        } as never;
      }
      if (path === "/capabilities") {
        return {
          permissions: ["system.read"],
          username: "alice",
          administrator: false,
          can_administer: true,
          privileged_operations: "Require administrative access",
          disabled: {},
        } as never;
      }
      if (path === "/sessions") return [] as never;
      if (path === "/auth/2fa") {
        return {
          enabled: false,
          pending: false,
          recovery_codes_remaining: 0,
          verified_at: null,
        } as never;
      }
      return {} as never;
    });

    setup(["system.read"]);

    const openapiLink = await screen.findByRole("link", {
      name: /Download OpenAPI 3.1 schema/,
    });
    expect(openapiLink).toHaveAttribute("href", "/api/v1/openapi.json");
    expect(screen.getByText("SQLite hash chain only")).toBeInTheDocument();
    expect(screen.getByText("None (direct peer IP)")).toBeInTheDocument();
    expect(screen.queryByText("[object Object]")).not.toBeInTheDocument();
    expect(
      screen.getByText(
        /Turn on administrative access to validate or restore configuration backups/,
      ),
    ).toBeInTheDocument();
  });

  it("validates a configuration backup and confirms preference restore", async () => {
    vi.spyOn(apiClient, "api").mockImplementation(async (path) => {
      if (path === "/settings") {
        return {
          sample_seconds: 3,
          retention_days: 7,
          version: "0.8.0",
          bind: "127.0.0.1:8080",
          public_origin: "http://127.0.0.1:8080",
          file_root: "/srv/linuxpilot/files",
          secure_cookies: false,
          trusted_proxies: [],
          log_format: "text",
          audit_sink: {
            file_configured: false,
            file_path: null,
            syslog_enabled: false,
            errors: 0,
            last_error: null,
          },
        } as never;
      }
      if (path === "/capabilities") {
        return {
          permissions: ["system.read", "settings.manage", "audit.read"],
          username: "alice",
          administrator: true,
          can_administer: true,
          privileged_operations: "Require administrative access",
          disabled: {},
        } as never;
      }
      if (path === "/sessions") return [] as never;
      if (path === "/auth/2fa") {
        return {
          enabled: false,
          pending: false,
          recovery_codes_remaining: 0,
          verified_at: null,
        } as never;
      }
      return {} as never;
    });

    const mutateSpy = vi
      .spyOn(apiClient, "mutate")
      .mockImplementation(async (path) => {
        if (path === "/settings/validate") {
          return {
            valid: true,
            changes: [
              {
                key: "sample_seconds",
                current: 3,
                incoming: 10,
                changed: true,
              },
              {
                key: "retention_days",
                current: 7,
                incoming: 14,
                changed: true,
              },
            ],
            warnings: ["Host-level settings remain read-only."],
            restorable_keys: ["sample_seconds", "retention_days"],
          } as never;
        }
        return {
          ok: true,
          applied: { sample_seconds: 10, retention_days: 14 },
        } as never;
      });

    setup();

    const textarea = await screen.findByLabelText(/Backup JSON payload/);
    const bundle = {
      schema_version: 2,
      preferences: { sample_seconds: 10, retention_days: 14 },
    };
    fireEvent.change(textarea, { target: { value: JSON.stringify(bundle) } });
    fireEvent.click(screen.getByRole("button", { name: /Validate backup/ }));

    expect(
      await screen.findByText(/Host-level settings remain read-only/),
    ).toBeInTheDocument();
    expect(screen.getByText("sample_seconds")).toBeInTheDocument();

    fireEvent.click(
      screen.getByRole("button", { name: /Restore preferences…/ }),
    );
    fireEvent.click(
      await screen.findByRole("button", { name: "Confirm restore" }),
    );

    await waitFor(() =>
      expect(mutateSpy).toHaveBeenCalledWith("/settings/restore", {
        backup: bundle,
        confirmed: true,
      }),
    );
    expect(
      await screen.findByText("Configuration preferences restored."),
    ).toBeInTheDocument();
  });

  it("enrolls TOTP 2FA with QR code SVG and displays single-use recovery codes", async () => {
    vi.spyOn(apiClient, "api").mockImplementation(async (path) => {
      if (path === "/settings") {
        return {
          sample_seconds: 3,
          retention_days: 7,
          version: "0.9.0",
          bind: "127.0.0.1:8080",
          public_origin: "http://127.0.0.1:8080",
          file_root: "/srv/linuxpilot/files",
          secure_cookies: false,
          trusted_proxies: [],
          log_format: "text",
          audit_sink: {
            file_configured: false,
            file_path: null,
            syslog_enabled: false,
            errors: 0,
            last_error: null,
          },
        } as never;
      }
      if (path === "/capabilities") {
        return {
          permissions: ["system.read"],
          username: "alice",
          administrator: false,
          can_administer: true,
          privileged_operations: "Require administrative access",
          disabled: {},
        } as never;
      }
      if (path === "/sessions") return [] as never;
      if (path === "/auth/2fa") {
        return {
          enabled: false,
          pending: false,
          recovery_codes_remaining: 0,
          verified_at: null,
        } as never;
      }
      return {} as never;
    });

    vi.spyOn(apiClient, "mutate").mockImplementation(async (path) => {
      if (path === "/auth/2fa/setup") {
        return {
          secret: "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ",
          otpauth_uri:
            "otpauth://totp/LinuxPilot:alice?secret=GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ&issuer=LinuxPilot&algorithm=SHA1&digits=6&period=30",
        } as never;
      }
      if (path === "/auth/2fa/confirm") {
        return {
          enabled: true,
          recovery_codes: [
            "ABCD-EFGH",
            "IJKL-MNOP",
            "QRST-UVWX",
            "2345-6789",
            "AAAA-BBBB",
            "CCCC-DDDD",
            "EEEE-FFFF",
            "GGGG-HHHH",
          ],
        } as never;
      }
      return {} as never;
    });

    setup(["system.read"]);

    fireEvent.click(
      await screen.findByRole("button", {
        name: /Set up two-factor authentication/,
      }),
    );

    fireEvent.change(await screen.findByLabelText("Linux password for alice"), {
      target: { value: "correct-horse-battery-staple" },
    });
    fireEvent.click(
      screen.getByRole("button", { name: "Continue to authenticator setup" }),
    );

    expect(
      await screen.findByRole("img", { name: "Authenticator QR code" }),
    ).toBeInTheDocument();
    expect(
      screen.getByText("GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ"),
    ).toBeInTheDocument();

    fireEvent.change(screen.getByLabelText("6-digit verification code"), {
      target: { value: "287082" },
    });
    fireEvent.click(
      screen.getByRole("button", { name: "Verify and enable 2FA" }),
    );

    expect(
      await screen.findByText("Save your recovery codes"),
    ).toBeInTheDocument();
    expect(screen.getByText("ABCD-EFGH")).toBeInTheDocument();
  });

  it("renders audit chain verification, external sink status, and export link on Security", async () => {
    vi.spyOn(apiClient, "api").mockImplementation(async (path) => {
      if (path === "/security/overview") {
        return {
          findings: [
            {
              title: "Keep access private",
              reason: "Use loopback binding.",
              level: "guidance",
            },
          ],
          uid_zero_accounts: [{ name: "root" }],
          secure_cookies: false,
          public_origin: "http://127.0.0.1:8080",
          audit_visible: true,
        } as never;
      }
      if (path === "/audit/verify") {
        return {
          valid: true,
          total_entries: 5,
          chained_entries: 4,
          legacy_entries: 1,
          head_hash:
            "abcdef0123456789abcdef0123456789abcdef0123456789abcdef0123456789",
          pruned_anchor: null,
          broken_at_id: null,
          reason: null,
          sink: {
            file_configured: true,
            file_path: "/var/lib/linuxpilot/audit.jsonl",
            syslog_enabled: true,
            errors: 0,
            last_error: null,
          },
        } as never;
      }
      if (path === "/jobs") {
        return [
          {
            id: "job-1",
            actor: "alice",
            permission: "network.manage",
            operation: "network_mtu",
            target: "eth0:mtu=1420",
            status: "succeeded",
            code: "completed",
            message: "Operation completed",
            created_at: 1700000000,
            finished_at: 1700000001,
          },
        ] as never;
      }
      if (path === "/audit") {
        return [
          {
            id: 5,
            timestamp: 1700000001,
            actor: "alice",
            action: "network.manage",
            target: "eth0:mtu=1420",
            outcome: "success",
            prev_hash: "0000",
            entry_hash: "abcdef0123456789",
          },
        ] as never;
      }
      return {} as never;
    });

    const auth: Auth = {
      username: "alice",
      uid: 1000,
      can_administer: true,
      administrator: true,
      permissions: ["security.read", "audit.read"],
      csrf: "csrf",
    };
    render(
      <QueryClientProvider client={new QueryClient()}>
        <SessionContext.Provider value={{ auth, refresh: () => {} }}>
          <ActionsProvider>
            <Security />
          </ActionsProvider>
        </SessionContext.Provider>
      </QueryClientProvider>,
    );

    expect(await screen.findByText("Chain verified")).toBeInTheDocument();
    expect(screen.getByText(/4 chained · 1 legacy/)).toBeInTheDocument();
    expect(
      screen.getByText(/\/var\/lib\/linuxpilot\/audit\.jsonl/),
    ).toBeInTheDocument();
    expect(
      screen.getByText(/Syslog \(\/dev\/log\): enabled/),
    ).toBeInTheDocument();
    const exportLink = screen.getByRole("link", { name: /Export JSONL/ });
    expect(exportLink).toHaveAttribute("href", "/api/v1/audit/export");
  });
});
