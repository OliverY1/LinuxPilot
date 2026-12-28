import { fireEvent, render, screen, waitFor } from "@testing-library/react";
import { afterEach, describe, expect, it, vi } from "vitest";
import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { SessionContext } from "../app/context";
import * as apiClient from "../services/api";
import type { Auth, SshStatus } from "../types/api";
import { Ssh, previewDirectives } from "./ssh";

const SSH_STATUS: SshStatus = {
  installed: true,
  source: "/etc/ssh/sshd_config",
  managed_file: "/etc/ssh/sshd_config.d/00-linuxpilot.conf",
  managed_exists: false,
  dropin_supported: true,
  dropin_files: ["50-cloud-init.conf"],
  match_blocks: false,
  service_unit: "ssh.service",
  service_active: true,
  socket_activated: false,
  effective: {
    ports: [22],
    permit_root_login: "prohibit-password",
    password_authentication: true,
    pubkey_authentication: true,
    permit_empty_passwords: false,
    max_auth_tries: 6,
    login_grace_time: 120,
    x11_forwarding: false,
    allow_users: [],
    allow_groups: [],
  },
  effective_error: null,
  managed: {},
  management: true,
  pending_rollback: null,
};

function setup({
  permissions = ["ssh.read", "ssh.manage"],
  status = SSH_STATUS,
}: {
  permissions?: string[];
  status?: SshStatus;
} = {}) {
  vi.spyOn(apiClient, "api").mockResolvedValue(status as never);
  const mutate = vi.spyOn(apiClient, "mutate").mockResolvedValue({} as never);
  const auth: Auth = {
    username: "alice",
    uid: 1000,
    can_administer: true,
    administrator: permissions.includes("ssh.manage"),
    permissions,
    csrf: "csrf",
  };
  render(
    <QueryClientProvider client={new QueryClient()}>
      <SessionContext.Provider value={{ auth, refresh: () => {} }}>
        <Ssh />
      </SessionContext.Provider>
    </QueryClientProvider>,
  );
  return { mutate };
}

afterEach(() => vi.restoreAllMocks());

describe("ssh", () => {
  it("formats preview directives cleanly", () => {
    expect(
      previewDirectives({
        port: 2222,
        permit_root_login: "no",
        password_authentication: false,
        allow_users: ["alice", "bob"],
      }),
    ).toEqual([
      "Port 2222",
      "PermitRootLogin no",
      "PasswordAuthentication no",
      "AllowUsers alice bob",
    ]);
  });

  it("shows a clean unavailable notice when openssh-server is not installed", async () => {
    setup({
      status: {
        installed: false,
        management: true,
        reason:
          "OpenSSH server (openssh-server) is not installed on this host.",
        pending_rollback: null,
      },
    });
    expect(
      await screen.findByText(
        /OpenSSH server \(openssh-server\) is not installed/,
      ),
    ).toBeInTheDocument();
  });

  it("disables port editing when Ubuntu ssh.socket activation is active", async () => {
    setup({
      status: {
        ...SSH_STATUS,
        service_active: false,
        socket_activated: true,
      },
    });
    expect(
      await screen.findByText(/systemd socket activation/),
    ).toBeInTheDocument();
    expect(screen.getByLabelText("SSH port")).toBeDisabled();
  });

  it("blocks disabling both password and public-key authentication", async () => {
    const { mutate } = setup();
    fireEvent.change(await screen.findByLabelText("PasswordAuthentication"), {
      target: { value: "no" },
    });
    fireEvent.change(screen.getByLabelText("PubkeyAuthentication"), {
      target: { value: "no" },
    });
    fireEvent.click(screen.getByRole("button", { name: /Validate & apply/ }));
    expect(
      await screen.findByText(/Cannot disable both password and public-key/),
    ).toBeInTheDocument();
    expect(mutate).not.toHaveBeenCalled();
  });

  it("validates and applies SSH drop-in overrides with rollback", async () => {
    const { mutate } = setup();
    fireEvent.change(await screen.findByLabelText("PermitRootLogin"), {
      target: { value: "no" },
    });
    fireEvent.change(screen.getByLabelText("MaxAuthTries"), {
      target: { value: "4" },
    });
    fireEvent.click(screen.getByRole("button", { name: /Validate & apply/ }));
    expect(await screen.findByText(/PermitRootLogin no/)).toBeInTheDocument();
    fireEvent.click(
      screen.getByRole("button", { name: "Apply with rollback" }),
    );
    await waitFor(() =>
      expect(mutate).toHaveBeenCalledWith("/operations", {
        operation: {
          operation: "ssh_config",
          settings: {
            permit_root_login: "no",
            max_auth_tries: 4,
          },
          rollback_seconds: 60,
        },
        confirmed: true,
      }),
    );
  });

  it("refuses empty apply when no managed drop-in exists yet", async () => {
    const { mutate } = setup({
      status: {
        ...SSH_STATUS,
        managed_exists: false,
        managed: {},
      },
    });
    fireEvent.click(
      await screen.findByRole("button", { name: /Validate & apply/ }),
    );
    expect(
      await screen.findByText(/Set at least one SSH override before applying/),
    ).toBeInTheDocument();
    expect(mutate).not.toHaveBeenCalled();
  });
});
