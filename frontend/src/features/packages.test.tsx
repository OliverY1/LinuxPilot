import { fireEvent, render, screen, waitFor } from "@testing-library/react";
import { afterEach, describe, expect, it, vi } from "vitest";
import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { SessionContext } from "../app/context";
import * as apiClient from "../services/api";
import type {
  AptSource,
  Auth,
  OperationJob,
  PackageHoldsResponse,
  PackagePreview,
  PackageUpdates,
  UnattendedUpgradesStatus,
} from "../types/api";
import { Packages, diagnoseAptOutput, parseNames } from "./packages";

const UPDATES: PackageUpdates = {
  updates: [
    {
      name: "openssl",
      current: "3.0.1",
      candidate: "3.0.2",
      origin: "Debian-Security",
      security: true,
    },
  ],
  total: 1,
  security_count: 1,
  source: "apt-get simulation",
  lists_updated: 1_765_000_000,
  reboot_required: false,
  reboot_packages: [],
  interrupted: false,
  error: null,
  management: true,
};
const PREVIEW: PackagePreview = {
  action: "install",
  packages: ["cowsay"],
  install_or_upgrade: [
    {
      name: "cowsay",
      current: "",
      candidate: "3.03",
      origin: "Debian",
      security: false,
    },
  ],
  remove: [{ name: "fortune-mod", current: "1.99" }],
  security_count: 0,
  summary: "0 upgraded, 1 newly installed, 1 to remove and 0 not upgraded.",
  protected: [],
  output: "Inst cowsay (3.03 Debian)\nRemv fortune-mod [1.99]",
};

const SOURCES: AptSource[] = [
  {
    file: "ubuntu.sources",
    path: "/etc/apt/sources.list.d/ubuntu.sources",
    format: "deb822",
    enabled: true,
    protected: true,
    uris: ["http://archive.ubuntu.com/ubuntu"],
    suites: ["noble", "noble-updates"],
    components: ["main"],
    signed_by: "/usr/share/keyrings/ubuntu-archive-keyring.gpg",
    keyring_exists: true,
  },
  {
    file: "cursor.list",
    path: "/etc/apt/sources.list.d/cursor.list",
    format: "list",
    enabled: true,
    protected: false,
    uris: ["https://downloads.cursor.com/aptrepo"],
    suites: ["stable"],
    components: ["main"],
    signed_by: null,
    keyring_exists: null,
  },
];

const HOLDS: PackageHoldsResponse = {
  holds: ["linux-image-generic"],
  installed: true,
  management: true,
};

const UNATTENDED: UnattendedUpgradesStatus = {
  installed: true,
  enabled: true,
  managed_file: "/etc/apt/apt.conf.d/99linuxpilot-unattended-upgrades",
  managed_exists: true,
  config: {
    enabled: true,
    origins_mode: "security_only",
    auto_reboot: true,
    auto_reboot_time: "03:30",
    remove_unused_dependencies: true,
    remove_unused_kernel_packages: false,
    autoclean_interval_days: 7,
  },
  timer_active: true,
  management: true,
  reason: null,
  effective_summary: [
    "Automatic upgrades enabled",
    "Origins: security updates only",
  ],
};

function setup({
  permissions = ["packages.read", "packages.manage"],
  updates = UPDATES,
  preview = PREVIEW,
  sources = SOURCES,
  holds = HOLDS,
  unattended = UNATTENDED,
  installedPackages = [{ name: "bash", version: "5.2", status: "installed" }],
  failedOutput,
}: {
  permissions?: string[];
  updates?: PackageUpdates;
  preview?: PackagePreview;
  sources?: AptSource[];
  holds?: PackageHoldsResponse;
  unattended?: UnattendedUpgradesStatus;
  installedPackages?: { name: string; version: string; status: string }[];
  failedOutput?: string;
} = {}) {
  let polls = 0;
  let jobsCreated = 0;
  vi.spyOn(apiClient, "api").mockImplementation(async (path: string) => {
    if (path === "/packages/updates") return updates as never;
    if (path === "/packages/sources")
      return { sources, management: updates.management } as never;
    if (path === "/packages/holds") return holds as never;
    if (path === "/packages/unattended-upgrades") return unattended as never;
    if (path.startsWith("/packages?"))
      return {
        packages: installedPackages,
        total: installedPackages.length,
        limit: 500,
      } as never;
    if (path.startsWith("/packages/")) {
      const pkg = decodeURIComponent(path.slice("/packages/".length));
      return {
        package: pkg,
        version: "5.2",
        status: "install ok installed",
      } as never;
    }
    if (path === "/jobs/job-fail") {
      return {
        id: "job-fail",
        status: "failed",
        message:
          "The package transaction failed (exit status 100); see its output",
        output: failedOutput ?? "",
      } as Partial<OperationJob> as never;
    }
    if (path.startsWith("/jobs/")) {
      polls += 1;
      return {
        id: "job-1",
        status: polls > 1 ? "succeeded" : "running",
        message: polls > 1 ? "The package transaction completed" : "Running",
        output: "Setting up cowsay (3.03) ...",
      } as Partial<OperationJob> as never;
    }
    return {} as never;
  });
  const mutate = vi
    .spyOn(apiClient, "mutate")
    .mockImplementation(async (path: string) => {
      if (path === "/packages/preview") return preview as never;
      if (path === "/operations/async") {
        jobsCreated += 1;
        return {
          job_id: failedOutput && jobsCreated === 1 ? "job-fail" : "job-1",
        } as never;
      }
      return {} as never;
    });
  const auth: Auth = {
    username: "alice",
    uid: 1000,
    can_administer: true,
    administrator: permissions.includes("packages.manage"),
    permissions,
    csrf: "csrf",
  };
  render(
    <QueryClientProvider client={new QueryClient()}>
      <SessionContext.Provider value={{ auth, refresh: () => {} }}>
        <Packages />
      </SessionContext.Provider>
    </QueryClientProvider>,
  );
  return { mutate };
}

afterEach(() => vi.restoreAllMocks());

describe("packages", () => {
  it("splits typed package names", () => {
    expect(parseNames(" htop, curl  htop\nvim ")).toEqual([
      "htop",
      "curl",
      "vim",
    ]);
  });

  it("validates install package names before opening transaction preview", async () => {
    const { mutate } = setup();
    fireEvent.change(await screen.findByLabelText("Packages to install"), {
      target: { value: "Bad_Pkg!" },
    });
    fireEvent.click(screen.getByRole("button", { name: "Preview install" }));
    expect(
      await screen.findByText(/Invalid package name "Bad_Pkg!"/),
    ).toBeInTheDocument();
    expect(mutate).not.toHaveBeenCalled();
  });

  it("is read only without administrative access", async () => {
    setup({ permissions: ["packages.read"] });
    expect(
      await screen.findByText(/Turn on administrative access/),
    ).toBeInTheDocument();
    expect(screen.getByRole("button", { name: /Upgrade all/ })).toBeDisabled();
    expect(screen.queryByLabelText("Packages to install")).toBeNull();
  });

  it("previews, confirms only the shown removals and follows the job", async () => {
    const { mutate } = setup();
    fireEvent.change(await screen.findByLabelText("Packages to install"), {
      target: { value: "cowsay" },
    });
    fireEvent.click(screen.getByRole("button", { name: "Preview install" }));
    expect(await screen.findByText("fortune-mod")).toBeInTheDocument();
    fireEvent.click(screen.getByRole("button", { name: "Install" }));
    await waitFor(() =>
      expect(mutate).toHaveBeenCalledWith("/operations/async", {
        operation: {
          operation: "packages",
          action: "install",
          packages: ["cowsay"],
          allow_removals: ["fortune-mod"],
        },
        confirmed: true,
      }),
    );
    await waitFor(() =>
      expect(screen.getByLabelText("Output")).toHaveTextContent(
        "Setting up cowsay",
      ),
    );
    expect(
      await screen.findByText("The package transaction completed", undefined, {
        timeout: 4000,
      }),
    ).toBeInTheDocument();
  });

  it("refuses to remove protected packages", async () => {
    setup({
      preview: {
        ...PREVIEW,
        remove: [{ name: "sudo", current: "1.9" }],
        protected: ["sudo"],
      },
    });
    fireEvent.change(await screen.findByLabelText("Packages to install"), {
      target: { value: "cowsay" },
    });
    fireEvent.click(screen.getByRole("button", { name: "Preview install" }));
    expect(
      await screen.findByText(/LinuxPilot never removes/),
    ).toBeInTheDocument();
    expect(screen.getByRole("button", { name: "Install" })).toBeDisabled();
  });

  it("offers to finish an interrupted dpkg run", async () => {
    const { mutate } = setup({ updates: { ...UPDATES, interrupted: true } });
    const repairTrigger = await screen.findByRole("button", {
      name: /Finish it now/,
    });
    expect(
      screen.getAllByRole("heading", { name: /Held packages/ }),
    ).toHaveLength(1);
    expect(
      screen.getAllByRole("heading", {
        name: /Automatic updates \(unattended-upgrades\)/,
      }),
    ).toHaveLength(1);
    fireEvent.click(repairTrigger);
    fireEvent.click(screen.getByRole("button", { name: "Repair" }));
    await waitFor(() =>
      expect(mutate).toHaveBeenCalledWith(
        "/operations/async",
        expect.objectContaining({
          operation: expect.objectContaining({ action: "repair" }),
        }),
      ),
    );
    expect(mutate).not.toHaveBeenCalledWith(
      "/packages/preview",
      expect.anything(),
    );
  });

  it("diagnoses NO_PUBKEY repository errors and lets admins disable the broken third-party source and retry", async () => {
    const sampleOutput = [
      "Hit:1 http://archive.ubuntu.com/ubuntu noble InRelease",
      "Err:14 https://downloads.cursor.com/aptrepo stable InRelease",
      "  The following signatures couldn't be verified because the public key is not available: NO_PUBKEY 42A1772E62E492D6",
      "W: GPG error: https://downloads.cursor.com/aptrepo stable InRelease: The following signatures couldn't be verified because the public key is not available: NO_PUBKEY 42A1772E62E492D6",
      "E: The repository 'https://downloads.cursor.com/aptrepo stable InRelease' is not signed.",
    ].join("\n");

    const diags = diagnoseAptOutput(sampleOutput, SOURCES);
    expect(diags).toHaveLength(1);
    expect(diags[0].keyId).toBe("42A1772E62E492D6");
    expect(diags[0].source?.file).toBe("cursor.list");

    const { mutate } = setup({ failedOutput: sampleOutput });
    expect(await screen.findByText("cursor.list")).toBeInTheDocument();
    await waitFor(() =>
      expect(
        screen.getByRole("button", { name: /Refresh package lists/ }),
      ).toBeEnabled(),
    );
    fireEvent.click(
      screen.getByRole("button", { name: /Refresh package lists/ }),
    );
    fireEvent.click(screen.getByRole("button", { name: "Refresh" }));

    const fixBtn = await screen.findByRole("button", {
      name: "Disable cursor.list and retry refresh",
    });
    fireEvent.click(fixBtn);

    await waitFor(() =>
      expect(mutate).toHaveBeenCalledWith("/operations", {
        operation: {
          operation: "set_apt_source",
          file: "cursor.list",
          enabled: false,
        },
        confirmed: true,
      }),
    );
    expect(
      await screen.findByText("The package transaction completed", undefined, {
        timeout: 4000,
      }),
    ).toBeInTheDocument();
  });

  it("lists held packages, shows Held badge on installed packages, and holds/unholds via confirmation modal", async () => {
    const { mutate } = setup({
      holds: {
        holds: ["bash"],
        installed: true,
        management: true,
      },
      installedPackages: [
        { name: "bash", version: "5.2", status: "installed" },
        { name: "nginx", version: "1.24", status: "installed" },
      ],
    });

    expect(
      await screen.findByRole("list", { name: "Held packages" }),
    ).toHaveTextContent("bash");
    expect(screen.getAllByText("Held").length).toBeGreaterThanOrEqual(2);

    fireEvent.change(screen.getByLabelText("Package to hold"), {
      target: { value: "nginx" },
    });
    fireEvent.click(screen.getByRole("button", { name: "Hold package" }));
    expect(await screen.findByText("Hold nginx")).toBeInTheDocument();
    fireEvent.click(screen.getByRole("button", { name: "Confirm hold" }));

    await waitFor(() =>
      expect(mutate).toHaveBeenCalledWith("/operations", {
        operation: {
          operation: "set_package_hold",
          package: "nginx",
          hold: true,
        },
        confirmed: true,
      }),
    );

    const unholdButtons = screen.getAllByRole("button", { name: "Unhold" });
    fireEvent.click(unholdButtons[0]);
    expect(await screen.findByText("Unhold bash")).toBeInTheDocument();
    fireEvent.click(screen.getByRole("button", { name: "Confirm unhold" }));

    await waitFor(() =>
      expect(mutate).toHaveBeenCalledWith("/operations", {
        operation: {
          operation: "set_package_hold",
          package: "bash",
          hold: false,
        },
        confirmed: true,
      }),
    );
  });

  it("hides hold and unattended-upgrades mutation controls in read-only mode", async () => {
    const { mutate } = setup({
      permissions: ["packages.read"],
      holds: {
        holds: ["curl"],
        installed: true,
        management: true,
      },
    });

    expect(
      await screen.findByRole("list", { name: "Held packages" }),
    ).toHaveTextContent("curl");
    expect(screen.queryByLabelText("Package to hold")).toBeNull();
    expect(screen.queryByRole("button", { name: "Hold package" })).toBeNull();
    expect(screen.queryByRole("button", { name: "Unhold" })).toBeNull();
    expect(
      screen.queryByRole("button", { name: /Save automatic updates/ }),
    ).toBeNull();
    expect(screen.getByLabelText("Enable automatic updates")).toBeDisabled();
    expect(mutate).not.toHaveBeenCalled();
  });

  it("shows an unavailable notice when unattended-upgrades is not installed", async () => {
    setup({
      unattended: {
        ...UNATTENDED,
        installed: false,
        enabled: false,
        timer_active: false,
        reason:
          "unattended-upgrades is not installed on this host (/usr/bin/unattended-upgrade missing).",
      },
    });

    expect(
      await screen.findByText(/unattended-upgrades is not installed/),
    ).toBeInTheDocument();
    expect(screen.queryByLabelText("Enable automatic updates")).toBeNull();
  });

  it("normalizes blank auto_reboot_time to null and confirms configure_unattended_upgrades", async () => {
    const { mutate } = setup();

    expect(
      await screen.findByText("apt-daily-upgrade.timer active"),
    ).toBeInTheDocument();
    expect(
      screen.getByText("/etc/apt/apt.conf.d/99linuxpilot-unattended-upgrades"),
    ).toBeInTheDocument();

    fireEvent.change(screen.getByLabelText("Allowed origins"), {
      target: { value: "all_updates" },
    });
    fireEvent.click(screen.getByLabelText("Remove unused kernel packages"));
    fireEvent.change(screen.getByLabelText("Autoclean interval (days)"), {
      target: { value: "14" },
    });
    fireEvent.change(screen.getByLabelText("Automatic reboot time (HH:MM)"), {
      target: { value: "   " },
    });

    fireEvent.click(
      screen.getByRole("button", { name: /Save automatic updates/ }),
    );
    expect(
      await screen.findByText("Save automatic updates configuration"),
    ).toBeInTheDocument();

    fireEvent.click(
      screen.getByRole("button", { name: "Apply configuration" }),
    );

    await waitFor(() =>
      expect(mutate).toHaveBeenCalledWith("/operations", {
        operation: {
          operation: "configure_unattended_upgrades",
          config: {
            enabled: true,
            origins_mode: "all_updates",
            auto_reboot: true,
            auto_reboot_time: null,
            remove_unused_dependencies: true,
            remove_unused_kernel_packages: true,
            autoclean_interval_days: 14,
          },
        },
        confirmed: true,
      }),
    );
  });

  it("handles partial holds and unattended-upgrades mocks without throwing and supports holding from package details", async () => {
    const { mutate } = setup({
      holds: {} as PackageHoldsResponse,
      unattended: {} as UnattendedUpgradesStatus,
    });

    expect(
      await screen.findByText("No packages are currently held."),
    ).toBeInTheDocument();
    expect(
      screen.getByText("Automatic update status is unavailable."),
    ).toBeInTheDocument();

    fireEvent.click(screen.getByRole("button", { name: "bash" }));
    expect(await screen.findByText("install ok installed")).toBeInTheDocument();
    expect(screen.queryByRole("button", { name: "Hold…" })).toBeNull();
    expect(mutate).not.toHaveBeenCalled();
  });
});
