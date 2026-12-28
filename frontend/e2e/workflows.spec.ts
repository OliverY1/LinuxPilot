import { test, expect, type BrowserContext, type Page } from "@playwright/test";
import { createHmac } from "node:crypto";
import { readFile, mkdir } from "node:fs/promises";
import { resolve } from "node:path";
const runtime = resolve(import.meta.dirname, "../../var/e2e");
// Screenshots of a real server show its host name and metrics; runs against an
// installed server write them elsewhere (see playwright.remote.config.ts).
const screenshots =
  process.env.LINUXPILOT_E2E_SCREENSHOTS ??
  resolve(import.meta.dirname, "../../docs/screenshots");
type Account = { username: string; password: string };
async function accounts(): Promise<{ admin: Account; user: Account }> {
  return JSON.parse(await readFile(resolve(runtime, "accounts.json"), "utf8"));
}
/** RFC 4648 Base32 decoder + RFC 6238 SHA-1 TOTP code generator (zero deps). */
function generateTotp(base32Secret: string, nowMs = Date.now()): string {
  const alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";
  const cleaned = base32Secret.toUpperCase().replace(/[^A-Z2-7]/g, "");
  let bits = 0;
  let value = 0;
  const bytes: number[] = [];
  for (const ch of cleaned) {
    const idx = alphabet.indexOf(ch);
    if (idx < 0) continue;
    value = (value << 5) | idx;
    bits += 5;
    if (bits >= 8) {
      bits -= 8;
      bytes.push((value >>> bits) & 0xff);
    }
  }
  const counter = BigInt(Math.floor(nowMs / 1000 / 30));
  const msg = Buffer.alloc(8);
  msg.writeBigUInt64BE(counter, 0);
  const digest = createHmac("sha1", Buffer.from(bytes)).update(msg).digest();
  const offset = digest[digest.length - 1] & 0x0f;
  const binary =
    ((digest[offset] & 0x7f) << 24) |
    ((digest[offset + 1] & 0xff) << 16) |
    ((digest[offset + 2] & 0xff) << 8) |
    (digest[offset + 3] & 0xff);
  return String(binary % 1_000_000).padStart(6, "0");
}
async function signIn(page: Page, account: Account, administrative: boolean) {
  await page.getByLabel("User name", { exact: true }).fill(account.username);
  await page.getByLabel("Password", { exact: true }).fill(account.password);
  await page.getByRole("checkbox").setChecked(administrative);
  await page.getByRole("button", { name: "Sign in", exact: true }).click();
  await expect(
    page.getByRole("heading", { name: "Overview", exact: true }),
  ).toBeVisible();
}
async function signOut(page: Page) {
  await page.locator(".user-menu summary").click();
  await page.getByRole("button", { name: "Sign out", exact: true }).click();
  await expect(page.getByRole("heading", { name: "Sign in" })).toBeVisible();
  // Signing in again returns to the current page; start the next one at home.
  await page.goto("/");
}
async function confirmChange(page: Page, target: string) {
  const dialog = page.getByRole("dialog");
  await expect(dialog).toContainText(
    "Administrative access, checked by the privileged helper",
  );
  await dialog.getByRole("textbox").fill(target);
  await page.getByRole("button", { name: "Confirm change" }).click();
  await expect(
    page.getByRole("status").filter({ hasText: "Operation completed" }),
  ).toBeVisible();
}
test.describe.serial("LinuxPilot E2E workflows", () => {
  let context: BrowserContext;
  let page: Page;
  let firstAuthAt = 0;

  test.beforeAll(async ({ browser }) => {
    context = await browser.newContext({
      viewport: { width: 1280, height: 720 },
    });
    page = await context.newPage();
  });

  test.afterAll(async () => {
    await context.close();
  });

  test("Linux sign-in, limited and administrative access, and server administration", async () => {
    // A real package transaction downloads and installs; give it time.
    if (process.env.LINUXPILOT_E2E_PACKAGE) test.setTimeout(600_000);
    const { admin, user } = await accounts();
    const failures: string[] = [];
    page.on("pageerror", (e) => failures.push(e.message));
    let metricFrames = 0;
    page.on("websocket", (ws) =>
      ws.on("framereceived", (frame) => {
        try {
          if (JSON.parse(String(frame.payload)).memory_total > 0)
            metricFrames++;
        } catch {}
      }),
    );
    await page.goto("/");
    await expect(page.getByRole("heading", { name: "Sign in" })).toBeVisible();
    await expect(page.getByText("helper service is not running")).toHaveCount(
      0,
    );

    // Wrong passwords are refused with the same message for regular and root accounts.
    firstAuthAt = Date.now();
    await page.getByLabel("User name", { exact: true }).fill(user.username);
    await page.getByLabel("Password", { exact: true }).fill("not-the-password");
    await page.getByRole("button", { name: "Sign in", exact: true }).click();
    await expect(page.getByRole("alert")).toContainText(
      "Wrong user name or password",
    );
    await page.getByLabel("User name", { exact: true }).fill("root");
    await page.getByRole("button", { name: "Sign in", exact: true }).click();
    await expect(page.getByRole("alert")).toContainText(
      "Wrong user name or password",
    );

    // A regular account gets limited access, even when it asks for more.
    await signIn(page, user, true);
    await expect(
      page.getByRole("button", { name: "Limited access" }),
    ).toBeVisible();
    await page.getByRole("link", { name: "Users", exact: true }).click();
    await expect(
      page.getByRole("table").getByText("root", { exact: true }).first(),
    ).toBeVisible();
    await expect(
      page.getByRole("button", { name: "Create user", exact: true }),
    ).toHaveCount(0);
    await page.getByRole("link", { name: "File Manager" }).click();
    await expect(
      page.getByText(
        /Administrator access required for (File manager|Home folder)/,
      ),
    ).toBeVisible();
    await page
      .getByRole("navigation", { name: "Main navigation" })
      .getByRole("link", { name: "Terminal", exact: true })
      .click();
    await expect(
      page.getByText(
        /Browser terminal sessions require server administrator access|Turn on administrative access/i,
      ),
    ).toBeVisible();
    const forbidden = await page.evaluate(async () => {
      const me = await (await fetch("/api/v1/auth/me")).json();
      return (
        await fetch("/api/v1/settings", {
          method: "PUT",
          headers: {
            "Content-Type": "application/json",
            "X-CSRF-Token": me.csrf,
          },
          body: JSON.stringify({ sample_seconds: 3, retention_days: 2 }),
        })
      ).status;
    });
    expect(forbidden).toBe(403);
    await page.getByRole("button", { name: "Limited access" }).click();
    await page.getByLabel(`Password for ${user.username}`).fill(user.password);
    await page.getByRole("button", { name: "Authenticate" }).click();
    await expect(page.getByRole("dialog")).toContainText(
      "This account is not a server administrator",
    );
    await page.getByRole("button", { name: "Cancel", exact: true }).click();
    await signOut(page);

    // A sudo member signs in with administrative access.
    await signIn(page, admin, true);
    await expect(
      page.getByRole("button", { name: "Administrative access" }),
    ).toBeVisible();
    await expect(
      page.getByText("Live connection", { exact: true }),
    ).toBeVisible();
    await expect(
      page.getByRole("heading", { name: "Server health" }),
    ).toBeVisible();
    // The sampling interval is a saved setting (this test sets it to 4 seconds
    // further down), so allow a few intervals for three frames.
    await expect
      .poll(() => metricFrames, { timeout: 20_000 })
      .toBeGreaterThan(2);
    const cookie = (await context.cookies()).find(
      (c) => c.name === "linuxpilot_session",
    );
    expect(cookie?.httpOnly).toBe(true);
    expect(cookie?.sameSite).toBe("Strict");
    await mkdir(screenshots, { recursive: true });
    await page.screenshot({
      path: resolve(screenshots, "overview.png"),
      fullPage: true,
    });

    // Make the regular account a server administrator, then undo it.
    // Search first: a real server can list more accounts than one table page.
    await page.getByRole("link", { name: "Users", exact: true }).click();
    const findUser = (name: string) =>
      page.getByRole("textbox", { name: "Search users" }).fill(name);
    await findUser(admin.username);
    await expect(
      page.getByRole("button", {
        name: `Remove administrator rights from ${admin.username}`,
      }),
    ).toBeDisabled();
    await findUser(user.username);
    await page
      .getByRole("button", {
        name: `Make ${user.username} a server administrator`,
      })
      .click();
    await confirmChange(page, user.username);
    await page
      .getByRole("button", {
        name: `Remove administrator rights from ${user.username}`,
      })
      .click();
    await confirmChange(page, user.username);
    await expect(
      page.getByRole("button", {
        name: `Make ${user.username} a server administrator`,
      }),
    ).toBeVisible();

    await page.getByRole("link", { name: "File Manager" }).click();
    const files = page.getByRole("listbox", { name: /^Contents of/ });
    const item = (name: string) =>
      files.getByRole("option", { name, exact: true });
    await page.getByRole("button", { name: "New file", exact: true }).click();
    await page.getByLabel("File name").fill("check.txt");
    await page.getByRole("button", { name: "Create and open" }).click();
    await page
      .getByLabel("Contents", { exact: true })
      .fill("real content from browser test");
    await page.getByRole("button", { name: "Save", exact: true }).click();
    await expect(page.getByRole("dialog")).not.toContainText("modified");
    await page.getByRole("button", { name: "Close", exact: true }).click();
    await item("check.txt").dblclick();
    await expect(page.getByLabel("Contents", { exact: true })).toHaveValue(
      "real content from browser test",
    );
    await page.getByRole("button", { name: "Close", exact: true }).click();
    // Copy and paste with the keyboard; copies never replace the original.
    await item("check.txt").click();
    await page.keyboard.press("ControlOrMeta+c");
    await page.keyboard.press("ControlOrMeta+v");
    await expect(item("check (copy).txt")).toBeVisible();
    await item("check (copy).txt").click();
    await page.keyboard.press("Delete");
    await page
      .getByRole("dialog")
      .getByRole("button", { name: "Delete", exact: true })
      .click();
    await expect(item("check (copy).txt")).toHaveCount(0);
    // Folders, the fuzzy filter, views and the preview pane.
    await page.getByRole("button", { name: "New folder", exact: true }).click();
    await page.getByLabel("Folder name").fill("reports");
    await page.getByRole("button", { name: "Create folder" }).click();
    await expect(item("reports")).toBeVisible();
    await page.getByLabel("Filter this folder").fill("chk");
    await expect(files.getByRole("option")).toHaveCount(1);
    await page.getByLabel("Filter this folder").fill("");
    await page.getByRole("radio", { name: "Columns view" }).click();
    await item("check.txt").click();
    await expect(
      page.getByRole("complementary", { name: "Preview" }),
    ).toContainText("real content from browser test");
    await page.getByRole("radio", { name: "List view" }).click();
    await item("reports").click({ button: "right" });
    await page.getByRole("menuitem", { name: /Delete/ }).click();
    await page
      .getByRole("dialog")
      .getByRole("button", { name: "Delete", exact: true })
      .click();
    await expect(item("reports")).toHaveCount(0);
    await page.getByRole("link", { name: "Permissions", exact: true }).click();
    await page.getByRole("button", { name: "New file", exact: true }).click();
    await page.getByLabel("File name").fill("policy.txt");
    await page.getByRole("button", { name: "Create and open" }).click();
    await expect(page.getByLabel("Contents", { exact: true })).toBeVisible();
    await page.getByRole("button", { name: "Close", exact: true }).click();
    await item("policy.txt").click({ button: "right" });
    await page.getByRole("menuitem", { name: /Edit permissions/ }).click();
    await expect(page.getByRole("dialog")).toContainText("0600");
    await page.getByRole("button", { name: "Close", exact: true }).click();
    await item("policy.txt").click({ button: "right" });
    await page.getByRole("menuitem", { name: /Edit ACL/ }).click();
    await expect(page.getByRole("dialog")).toContainText("owner user");
    await page.getByRole("button", { name: "Close", exact: true }).click();
    const nav = page.getByRole("navigation", { name: "Main navigation" });
    for (const [label, title] of [
      ["Groups", "Groups"],
      ["Services", "Services"],
      ["Logs", "Logs"],
      ["Network", "Network"],
      ["Firewall", "Firewall"],
      ["Storage", "Storage"],
      ["Packages", "Packages"],
      ["SSH", "SSH"],
      ["Docker", "Docker"],
      ["Scheduled Tasks", "Scheduled Tasks"],
      ["Security", "Security"],
    ] as const) {
      await nav.getByRole("link", { name: label, exact: true }).click();
      await expect(
        page.getByRole("heading", { name: title, exact: true }),
      ).toBeVisible();
      await expect(page.locator("main .state .spin")).toHaveCount(0, {
        timeout: 20000,
      });
    }
    // Network page exposes live iproute2 interfaces, loopback protection, and routes.
    await nav.getByRole("link", { name: "Network", exact: true }).click();
    await expect(page.getByText("Loopback protected")).toBeVisible();
    await expect(
      page.getByRole("heading", { name: "Routing table" }),
    ).toBeVisible();
    await expect(page.getByRole("button", { name: /Add route/ })).toBeVisible();
    // Security page displays verified SHA-256 audit hash chain and JSONL export.
    await nav.getByRole("link", { name: "Security", exact: true }).click();
    await expect(page.getByText("Chain verified")).toBeVisible();
    await expect(
      page.getByRole("link", { name: /Export JSONL/ }),
    ).toBeVisible();
    // Restricted non-root browser PTY terminal connects, executes a command as
    // the signed-in Linux user (never root), and disconnects cleanly.
    let termOutput = "";
    const onTermWs = (ws: {
      url: () => string;
      on: (e: string, cb: (f: { payload: string | Buffer }) => void) => void;
    }) => {
      if (!ws.url().includes("/ws/terminal")) return;
      ws.on("framereceived", (frame) => {
        try {
          const msg = JSON.parse(String(frame.payload));
          if (msg.type === "output" && msg.data_b64) {
            termOutput += Buffer.from(msg.data_b64, "base64").toString("utf8");
          }
        } catch {}
      });
    };
    page.on("websocket", onTermWs);
    await nav.getByRole("link", { name: "Terminal", exact: true }).click();
    await expect(
      page.getByRole("heading", { name: "Terminal", exact: true }),
    ).toBeVisible();
    await expect(page.getByText("Connected", { exact: true })).toBeVisible({
      timeout: 15000,
    });
    await page.locator(".terminal-viewport").click();
    await page.keyboard.type(
      'printf "TERM_USER=%s UID=%s\\n" "$(id -un)" "$(id -u)"\n',
    );
    await expect
      .poll(() => termOutput, { timeout: 10000 })
      .toContain(`TERM_USER=${admin.username} UID=`);
    expect(termOutput).not.toContain(`TERM_USER=${admin.username} UID=0\r`);
    expect(termOutput).not.toContain(`TERM_USER=${admin.username} UID=0\n`);
    await page.getByRole("button", { name: /Disconnect/ }).click();
    await expect(page.getByText("Disconnected.")).toBeVisible();
    page.off("websocket", onTermWs);
    await page.getByRole("link", { name: "Packages", exact: true }).click();
    await expect(
      page.getByRole("heading", { name: "Packages", exact: true }),
    ).toBeVisible();
    await expect(
      page.getByText(/upgradable packages?, of which/),
    ).toBeVisible();
    // Only with LINUXPILOT_E2E_PACKAGE: install and remove one small package
    // that the server does not need, through the real helper and APT.
    const pkg = process.env.LINUXPILOT_E2E_PACKAGE;
    if (pkg) {
      const dialog = page.getByRole("dialog");
      await page.getByLabel("Packages to install").fill(pkg);
      await page.getByRole("button", { name: "Preview install" }).click();
      await expect(dialog).toContainText(`Install ${pkg}`);
      await dialog
        .getByRole("button", { name: "Install", exact: true })
        .click();
      await expect(dialog).toContainText("The package transaction completed", {
        timeout: 300_000,
      });
      await expect(dialog.getByLabel("Output")).toContainText(pkg);
      await dialog
        .getByRole("button", { name: "Close", exact: true })
        .last()
        .click();
      await page.getByLabel("Search the package database").fill(pkg);
      await page.getByRole("button", { name: "Search", exact: true }).click();
      await page.getByRole("button", { name: pkg, exact: true }).click();
      await dialog.getByRole("button", { name: "Remove…" }).click();
      await expect(dialog).toContainText(`Remove ${pkg}`);
      await dialog.getByRole("button", { name: "Remove", exact: true }).click();
      await expect(dialog).toContainText("The package transaction completed", {
        timeout: 300_000,
      });
      await dialog
        .getByRole("button", { name: "Close", exact: true })
        .last()
        .click();
    }
    await page.getByRole("link", { name: "Settings", exact: true }).click();
    await expect(
      page.getByRole("link", { name: "Export sanitized configuration" }),
    ).toHaveAttribute("href", "/api/v1/settings/export");
    await expect(
      page.getByRole("link", { name: "Download OpenAPI 3.1 schema" }),
    ).toHaveAttribute("href", "/api/v1/openapi.json");
    const openapi = await page.evaluate(async () =>
      (await fetch("/api/v1/openapi.json")).json(),
    );
    expect(openapi.openapi).toBe("3.1.0");
    await page.getByLabel("Backup JSON payload").fill(
      JSON.stringify({
        schema_version: 2,
        preferences: { sample_seconds: 5, retention_days: 10 },
      }),
    );
    await page.getByRole("button", { name: /Validate backup/ }).click();
    await page.getByRole("button", { name: /Restore preferences…/ }).click();
    await page.getByRole("button", { name: "Confirm restore" }).click();
    await expect(
      page
        .getByRole("status")
        .filter({ hasText: "Configuration preferences restored." }),
    ).toBeVisible();
    await expect(
      page.getByRole("button", { name: /Set up two-factor authentication/ }),
    ).toBeVisible();
    const totpStatus = await page.evaluate(async () =>
      (await fetch("/api/v1/auth/2fa")).json(),
    );
    expect(totpStatus.enabled).toBe(false);
    await page
      .getByRole("spinbutton", { name: "Sampling interval (seconds)" })
      .fill("4");
    await page.getByRole("button", { name: "Save preferences" }).click();
    await expect(
      page
        .getByRole("status")
        .filter({ hasText: "Monitoring preferences saved." }),
    ).toBeVisible();

    // Back to limited access and up again, as with Cockpit's switch.
    await page.getByRole("button", { name: "Administrative access" }).click();
    await page.getByRole("button", { name: "Limit access" }).click();
    await expect(
      page.getByRole("button", { name: "Limited access" }),
    ).toBeVisible();
    expect((await page.request.get("/api/v1/files")).status()).toBe(403);
    await page.getByRole("button", { name: "Limited access" }).click();
    await page
      .getByLabel(`Password for ${admin.username}`)
      .fill(admin.password);
    await page.getByRole("button", { name: "Authenticate" }).click();
    await expect(
      page.getByRole("button", { name: "Administrative access" }),
    ).toBeVisible();
    expect((await page.request.get("/api/v1/files")).status()).toBe(200);

    // An authenticated WebSocket refuses a forged Origin and an unauthenticated socket.
    const wsStatus = await page.request.get("/api/v1/ws/metrics", {
      headers: {
        Origin: "https://evil.example",
        Connection: "Upgrade",
        Upgrade: "websocket",
        "Sec-WebSocket-Version": "13",
        "Sec-WebSocket-Key": "dGhlIHNhbXBsZSBub25jZQ==",
      },
    });
    expect(wsStatus.status()).toBe(403);
    await page.setViewportSize({ width: 390, height: 844 });
    await page.reload();
    await page.getByRole("button", { name: "Open navigation" }).click();
    await expect(
      page.getByRole("link", { name: "Monitoring", exact: true }),
    ).toBeVisible();
    await page.getByRole("link", { name: "Monitoring", exact: true }).click();
    await expect(
      page.getByRole("heading", { name: "Monitoring", exact: true }),
    ).toBeVisible();
    await page.screenshot({
      path: resolve(screenshots, "mobile.png"),
      fullPage: true,
    });
    await signOut(page);
    expect((await page.request.get("/api/v1/users")).status()).toBe(401);
    // The administrative choice is remembered for the next sign-in.
    await page.goto("/");
    await expect(page.getByRole("checkbox")).toBeChecked();
    await signIn(page, admin, true);
    await expect(
      page.getByRole("button", { name: "Administrative access" }),
    ).toBeVisible();
    await page.setViewportSize({ width: 1280, height: 720 });
    expect(failures).toEqual([]);
  });

  test("File revisions, recursive permissions, and binary overwrite protection", async () => {
    const failures: string[] = [];
    const onPageError = (e: Error) => failures.push(e.message);
    page.on("pageerror", onPageError);
    try {
      // Permissions route opens Managed scope where revisions and recursive mode/ACL live.
      await page
        .getByRole("link", { name: "Permissions", exact: true })
        .click();
      const files = page.getByRole("listbox", { name: /^Contents of/ });
      const item = (name: string) =>
        files.getByRole("option", { name, exact: true });

      // Create a managed file, save v1, reopen and save v2, then restore v1 via Revision History.
      await page.getByRole("button", { name: "New file", exact: true }).click();
      await page.getByLabel("File name").fill("rev-e2e.txt");
      await page.getByRole("button", { name: "Create and open" }).click();
      const editorArea = page.getByLabel("Contents", { exact: true });
      await editorArea.fill("revision-v1");
      await page.getByRole("button", { name: "Save", exact: true }).click();
      await expect(page.getByRole("dialog")).not.toContainText("modified");
      await page.getByRole("button", { name: "Close", exact: true }).click();

      await item("rev-e2e.txt").dblclick();
      await expect(editorArea).toHaveValue("revision-v1");
      await editorArea.fill("revision-v2");
      await page.getByRole("button", { name: "Save", exact: true }).click();
      await expect(page.getByRole("dialog")).not.toContainText("modified");

      await page.getByRole("button", { name: "History", exact: true }).click();
      const revDialog = page.getByRole("dialog", {
        name: /Revision history: rev-e2e\.txt/,
      });
      await expect(revDialog).toBeVisible();
      await expect(revDialog.getByLabel("Revision content")).toContainText(
        "revision-v1",
      );
      await revDialog
        .getByRole("button", { name: "Restore this version" })
        .click();
      await revDialog.getByRole("button", { name: "Confirm restore" }).click();
      await expect(revDialog).toBeHidden();
      await expect(editorArea).toHaveValue("revision-v1");
      await page.getByRole("button", { name: "Close", exact: true }).click();

      // Delete rev-e2e.txt and restore it from Folder revisions.
      await item("rev-e2e.txt").click();
      await page.keyboard.press("Delete");
      await page
        .getByRole("dialog")
        .getByRole("button", { name: "Delete", exact: true })
        .click();
      await expect(item("rev-e2e.txt")).toHaveCount(0);

      await page
        .getByRole("button", { name: "Folder revisions", exact: true })
        .click();
      const folderRevDialog = page.getByRole("dialog", {
        name: /Folder revisions:/,
      });
      await expect(folderRevDialog).toBeVisible();
      await folderRevDialog
        .getByRole("button", { name: /\/rev-e2e\.txt.*delete/i })
        .first()
        .click();
      await folderRevDialog
        .getByRole("button", { name: "Restore this version" })
        .click();
      await folderRevDialog
        .getByRole("button", { name: "Confirm restore" })
        .click();
      await expect(folderRevDialog).toBeHidden();
      await expect(item("rev-e2e.txt")).toBeVisible();

      // Upload a non-UTF-8 binary file and verify the editor refuses to overwrite it.
      await page.getByLabel("Files to upload").setInputFiles({
        name: "bin-e2e.bin",
        mimeType: "application/octet-stream",
        buffer: Buffer.from([0x00, 0xff, 0xfe, 0x80]),
      });
      await expect(item("bin-e2e.bin")).toBeVisible();
      await item("bin-e2e.bin").dblclick();
      const binDialog = page.getByRole("dialog");
      await expect(binDialog.getByRole("alert")).toBeVisible();
      await expect(
        binDialog.getByLabel("Contents", { exact: true }),
      ).not.toBeEditable();
      await expect(
        binDialog.getByRole("button", { name: "Save", exact: true }),
      ).toBeDisabled();
      await binDialog
        .getByRole("button", { name: "Close", exact: true })
        .click();

      // Recursive mode checkbox appears on folders, not on regular files.
      await page
        .getByRole("button", { name: "New folder", exact: true })
        .click();
      await page.getByLabel("Folder name").fill("perm-e2e-dir");
      await page.getByRole("button", { name: "Create folder" }).click();
      await expect(item("perm-e2e-dir")).toBeVisible();
      await item("perm-e2e-dir").click({ button: "right" });
      await page.getByRole("menuitem", { name: /Edit permissions/ }).click();
      const modeDialog = page.getByRole("dialog", { name: "Edit permissions" });
      await expect(
        modeDialog.getByLabel(
          "Apply recursively to all contained files and subdirectories",
        ),
      ).toBeVisible();
      await modeDialog
        .getByRole("button", { name: "Close", exact: true })
        .click();

      await item("rev-e2e.txt").click({ button: "right" });
      await page.getByRole("menuitem", { name: /Edit permissions/ }).click();
      await expect(
        page
          .getByRole("dialog", { name: "Edit permissions" })
          .getByLabel(
            "Apply recursively to all contained files and subdirectories",
          ),
      ).toHaveCount(0);
      await page.getByRole("button", { name: "Close", exact: true }).click();

      // Clean up test fixtures.
      for (const name of ["rev-e2e.txt", "bin-e2e.bin", "perm-e2e-dir"]) {
        await item(name).click();
        await page.keyboard.press("Delete");
        await page
          .getByRole("dialog")
          .getByRole("button", { name: "Delete", exact: true })
          .click();
        await expect(item(name)).toHaveCount(0);
      }
      expect(failures).toEqual([]);
    } finally {
      page.off("pageerror", onPageError);
    }
  });

  test("Packages holds, unattended upgrades, and persistent network profile preview", async () => {
    const failures: string[] = [];
    const onPageError = (e: Error) => failures.push(e.message);
    page.on("pageerror", onPageError);
    try {
      const apiChecks = await page.evaluate(async () => {
        const me = await (await fetch("/api/v1/auth/me")).json();
        const holdsRes = await fetch("/api/v1/packages/holds");
        const unattendedRes = await fetch(
          "/api/v1/packages/unattended-upgrades",
        );
        const profilesRes = await fetch("/api/v1/network/profiles");
        const networkdPreviewRes = await fetch(
          "/api/v1/network/profiles/preview",
          {
            method: "POST",
            headers: {
              "Content-Type": "application/json",
              "X-CSRF-Token": me.csrf,
            },
            body: JSON.stringify({
              backend: "systemd_networkd",
              profile: {
                interface: "eth0",
                dhcp4: false,
                dhcp6: false,
                addresses: ["192.0.2.10/24"],
                gateway4: "192.0.2.1",
                nameservers: ["1.1.1.1"],
                search_domains: ["example.internal"],
                mtu: 1500,
              },
            }),
          },
        );
        const nmPreviewRes = await fetch("/api/v1/network/profiles/preview", {
          method: "POST",
          headers: {
            "Content-Type": "application/json",
            "X-CSRF-Token": me.csrf,
          },
          body: JSON.stringify({
            backend: "network_manager",
            profile: {
              interface: "eth0",
              dhcp4: true,
              dhcp6: false,
              addresses: [],
              nameservers: [],
              search_domains: [],
            },
          }),
        });
        return {
          holdsStatus: holdsRes.status,
          holds: await holdsRes.json(),
          unattendedStatus: unattendedRes.status,
          unattended: await unattendedRes.json(),
          profilesStatus: profilesRes.status,
          profiles: await profilesRes.json(),
          networkdStatus: networkdPreviewRes.status,
          networkd: await networkdPreviewRes.json(),
          nmStatus: nmPreviewRes.status,
          nm: await nmPreviewRes.json(),
        };
      });

      expect(apiChecks.holdsStatus).toBe(200);
      expect(Array.isArray(apiChecks.holds.holds)).toBe(true);
      expect(apiChecks.unattendedStatus).toBe(200);
      expect(typeof apiChecks.unattended.installed).toBe("boolean");
      expect(apiChecks.profilesStatus).toBe(200);
      expect(Array.isArray(apiChecks.profiles.profiles)).toBe(true);
      expect(apiChecks.networkdStatus).toBe(200);
      expect(apiChecks.networkd.file_path).toBe(
        "/etc/systemd/network/00-linuxpilot-eth0.network",
      );
      expect(apiChecks.nmStatus).toBe(200);
      expect(apiChecks.nm.file_path).toMatch(/linuxpilot-eth0\.nmconnection$/);
      expect(failures).toEqual([]);
    } finally {
      page.off("pageerror", onPageError);
    }
  });

  test("Realtime jobs WebSocket and browser terminal reconnect lifecycle", async () => {
    const failures: string[] = [];
    const onPageError = (e: Error) => failures.push(e.message);
    page.on("pageerror", onPageError);

    let jobsSnapshotSeen = false;
    const onJobsWs = (ws: {
      url: () => string;
      on: (e: string, cb: (f: { payload: string | Buffer }) => void) => void;
    }) => {
      if (!ws.url().includes("/ws/jobs")) return;
      ws.on("framereceived", (frame) => {
        try {
          const msg = JSON.parse(String(frame.payload));
          if (msg.type === "snapshot" && Array.isArray(msg.jobs)) {
            jobsSnapshotSeen = true;
          }
        } catch {}
      });
    };
    page.on("websocket", onJobsWs);
    try {
      // Security page connects to /api/v1/ws/jobs and receives the initial job snapshot.
      await page.getByRole("link", { name: "Security", exact: true }).click();
      await expect(
        page.getByRole("heading", { name: "Security", exact: true }),
      ).toBeVisible();
      await expect.poll(() => jobsSnapshotSeen, { timeout: 10_000 }).toBe(true);

      // Terminal connects, cleanly survives Reconnect without stale close races, and disconnects.
      await page
        .getByRole("navigation", { name: "Main navigation" })
        .getByRole("link", { name: "Terminal", exact: true })
        .click();
      await expect(page.getByText("Connected", { exact: true })).toBeVisible({
        timeout: 15_000,
      });
      await page.getByRole("button", { name: /Reconnect/ }).click();
      await expect(page.getByText("Connected", { exact: true })).toBeVisible({
        timeout: 15_000,
      });
      await expect(
        page.getByRole("button", { name: /Disconnect/ }),
      ).toBeEnabled();
      await page.getByRole("button", { name: /Disconnect/ }).click();
      await expect(page.getByText("Disconnected.")).toBeVisible();
      expect(failures).toEqual([]);
    } finally {
      page.off("websocket", onJobsWs);
      page.off("pageerror", onPageError);
    }
  });

  test("TOTP 2FA setup, login with recovery code, and clean disable", async () => {
    test.setTimeout(90_000);
    const { admin } = await accounts();
    const failures: string[] = [];
    const onPageError = (e: Error) => failures.push(e.message);
    page.on("pageerror", onPageError);
    try {
      // Wait for the 60s auth rate-limit window from Test 1's initial attempts to
      // roll over before running 2FA setup, sign-in, and disable (8 req/min limit).
      const remainingMs = 62_000 - (Date.now() - firstAuthAt);
      if (remainingMs > 0) {
        await page.waitForTimeout(remainingMs);
      }

      await page.getByRole("link", { name: "Settings", exact: true }).click();
      await expect(
        page.getByRole("heading", { name: "Two-factor authentication (TOTP)" }),
      ).toBeVisible();

      await page
        .getByRole("button", { name: /Set up two-factor authentication/ })
        .click();
      const setupDialog = page.getByRole("dialog", {
        name: "Set up two-factor authentication",
      });
      await expect(setupDialog).toBeVisible();
      await setupDialog
        .getByLabel(`Linux password for ${admin.username}`)
        .fill(admin.password);
      await setupDialog
        .getByRole("button", { name: "Continue to authenticator setup" })
        .click();
      await expect(setupDialog.locator("code").first()).toBeVisible();
      const secret = (
        await setupDialog.locator("code").first().innerText()
      ).trim();
      expect(secret).toMatch(/^[A-Z2-7]{16,}$/);

      await setupDialog
        .getByLabel("6-digit verification code")
        .fill(generateTotp(secret));
      await setupDialog
        .getByRole("button", { name: "Verify and enable 2FA" })
        .click();

      const recoveryDialog = page.getByRole("dialog", {
        name: "Save your recovery codes",
      });
      await expect(recoveryDialog).toBeVisible();
      const codes = (
        await recoveryDialog.locator("ul.recovery-grid li").allInnerTexts()
      )
        .map((c) => c.trim())
        .filter(Boolean);
      expect(codes.length).toBeGreaterThanOrEqual(8);
      await recoveryDialog.getByRole("button", { name: "Done" }).click();
      await expect(
        page.getByRole("button", { name: /Disable 2FA/ }),
      ).toBeVisible();

      // Sign out and verify first-step login prompts for TOTP, then sign in with a recovery code.
      await signOut(page);
      await page.getByLabel("User name", { exact: true }).fill(admin.username);
      await page.getByLabel("Password", { exact: true }).fill(admin.password);
      await page.getByRole("checkbox").setChecked(true);
      await page.getByRole("button", { name: "Sign in", exact: true }).click();
      const totpInput = page.getByLabel("Authenticator or recovery code");
      await expect(totpInput).toBeVisible();
      await totpInput.fill(codes[0]);
      await page
        .getByRole("button", { name: "Verify and sign in", exact: true })
        .click();
      await expect(
        page.getByRole("heading", { name: "Overview", exact: true }),
      ).toBeVisible();

      // Disable 2FA cleanly so the account returns to its baseline state.
      await page.getByRole("link", { name: "Settings", exact: true }).click();
      await page.getByRole("button", { name: /Disable 2FA/ }).click();
      const disableDialog = page.getByRole("dialog", {
        name: "Disable two-factor authentication",
      });
      await disableDialog
        .getByLabel(`Linux password for ${admin.username}`)
        .fill(admin.password);
      await disableDialog
        .getByLabel("Authenticator or recovery code")
        .fill(codes[1]);
      await disableDialog
        .getByRole("button", { name: "Confirm disable 2FA" })
        .click();
      await expect(
        page.getByRole("button", { name: /Set up two-factor authentication/ }),
      ).toBeVisible();
      expect(failures).toEqual([]);
    } finally {
      page.off("pageerror", onPageError);
    }
  });
});
