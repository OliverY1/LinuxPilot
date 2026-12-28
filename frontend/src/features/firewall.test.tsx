import { fireEvent, render, screen, waitFor } from "@testing-library/react";
import { afterEach, describe, expect, it, vi } from "vitest";
import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { SessionContext } from "../app/context";
import * as apiClient from "../services/api";
import type { Auth, FirewallStatus } from "../types/api";
import { Firewall, hasSshRule } from "./firewall";

const ACTIVE_UFW: FirewallStatus = {
  installed: true,
  backend: "ufw",
  active: true,
  ipv6: true,
  defaults: { incoming: "deny", outgoing: "allow", routed: "disabled" },
  logging: "low",
  rules: [
    {
      number: 1,
      to: "22/tcp",
      action: "limit",
      direction: "in",
      from: "Anywhere",
      v6: false,
      comment: "SSH",
    },
  ],
  added_rules: [],
  raw_status: "Status: active",
  management: true,
  pending_rollback: null,
};

function setup({
  permissions = ["security.read", "firewall.manage"],
  status = ACTIVE_UFW,
}: {
  permissions?: string[];
  status?: FirewallStatus;
} = {}) {
  vi.spyOn(apiClient, "api").mockResolvedValue(status as never);
  const mutate = vi.spyOn(apiClient, "mutate").mockResolvedValue({} as never);
  const auth: Auth = {
    username: "alice",
    uid: 1000,
    can_administer: true,
    administrator: permissions.includes("firewall.manage"),
    permissions,
    csrf: "csrf",
  };
  render(
    <QueryClientProvider client={new QueryClient()}>
      <SessionContext.Provider value={{ auth, refresh: () => {} }}>
        <Firewall />
      </SessionContext.Provider>
    </QueryClientProvider>,
  );
  return { mutate };
}

afterEach(() => vi.restoreAllMocks());

describe("firewall", () => {
  it("detects SSH allow/limit rules when active or staged", () => {
    expect(hasSshRule(ACTIVE_UFW)).toBe(true);
    expect(
      hasSshRule({
        ...ACTIVE_UFW,
        active: false,
        rules: [],
        added_rules: ["ufw allow 22/tcp"],
      }),
    ).toBe(true);
    expect(
      hasSshRule({ ...ACTIVE_UFW, active: false, rules: [], added_rules: [] }),
    ).toBe(false);
    // Outgoing rules, deny rules with "allow" in comment, and IPv6-only rules must not suppress lockout warning.
    expect(
      hasSshRule({
        ...ACTIVE_UFW,
        active: false,
        rules: [],
        added_rules: ["ufw allow out 22/tcp"],
      }),
    ).toBe(false);
    expect(
      hasSshRule({
        ...ACTIVE_UFW,
        active: false,
        rules: [],
        added_rules: ["ufw deny in 22/tcp comment allow-later"],
      }),
    ).toBe(false);
    expect(
      hasSshRule({
        ...ACTIVE_UFW,
        active: false,
        rules: [],
        added_rules: ["ufw allow proto udp to any port 22"],
      }),
    ).toBe(false);
    expect(
      hasSshRule({
        ...ACTIVE_UFW,
        active: false,
        rules: [],
        added_rules: ["ufw allow OpenSSH"],
      }),
    ).toBe(true);
    expect(
      hasSshRule({
        ...ACTIVE_UFW,
        rules: [
          {
            number: 1,
            to: "OpenSSH",
            action: "allow",
            direction: "in",
            from: "Anywhere",
            v6: false,
          },
        ],
        added_rules: [],
      }),
    ).toBe(true);
    expect(
      hasSshRule({
        ...ACTIVE_UFW,
        rules: [
          {
            number: 1,
            to: "22/tcp (v6)",
            action: "allow",
            direction: "in",
            from: "Anywhere (v6)",
            v6: true,
          },
        ],
        added_rules: [],
      }),
    ).toBe(false);
  });

  it("shows a clean notice when UFW is not installed", async () => {
    setup({
      status: {
        installed: false,
        backend: "ufw",
        active: false,
        management: true,
        reason: "UFW is not installed on this server.",
        pending_rollback: null,
      },
    });
    expect(
      await screen.findByText(/UFW is not installed on this server/),
    ).toBeInTheDocument();
  });

  it("is read-only without administrative access", async () => {
    setup({ permissions: ["security.read"] });
    expect(
      await screen.findByText(/Turn on administrative access/),
    ).toBeInTheDocument();
    expect(
      screen.getByRole("button", { name: /Disable firewall/ }),
    ).toBeDisabled();
  });

  it("adds a typed rule with rollback confirmation", async () => {
    const { mutate } = setup();
    fireEvent.change(await screen.findByLabelText("Port or range"), {
      target: { value: "443" },
    });
    fireEvent.change(screen.getByLabelText("Source IP or CIDR"), {
      target: { value: "10.0.0.0/8" },
    });
    fireEvent.click(screen.getByRole("button", { name: /Add rule/ }));
    fireEvent.click(
      await screen.findByRole("button", { name: "Apply with rollback" }),
    );
    await waitFor(() =>
      expect(mutate).toHaveBeenCalledWith("/operations", {
        operation: {
          operation: "firewall",
          change: {
            action: "add_rule",
            rule_action: "allow",
            direction: "in",
            port: "443",
            protocol: "tcp",
            from: "10.0.0.0/8",
          },
          rollback_seconds: 60,
        },
        confirmed: true,
      }),
    );
  });

  it("confirms and reverts a pending rollback from the banner", async () => {
    const now = Math.floor(Date.now() / 1000);
    const { mutate } = setup({
      status: {
        ...ACTIVE_UFW,
        pending_rollback: {
          id: "0123456789abcdef",
          domain: "firewall",
          summary: "Add rule: allow in 443/tcp",
          created_at: now,
          deadline: now + 55,
          timeout_seconds: 60,
        },
      },
    });
    expect(
      await screen.findByText(/Confirm changes within/),
    ).toBeInTheDocument();
    fireEvent.click(screen.getByRole("button", { name: "Confirm changes" }));
    await waitFor(() =>
      expect(mutate).toHaveBeenCalledWith("/operations", {
        operation: {
          operation: "confirm_rollback",
          domain: "firewall",
          id: "0123456789abcdef",
        },
        confirmed: true,
      }),
    );
  });
});
