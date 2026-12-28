import {
  render,
  screen,
  fireEvent,
  waitFor,
  within,
} from "@testing-library/react";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { SessionContext } from "../../app/context";
import { ActionsProvider } from "../../components/dialog";
import * as apiClient from "../../services/api";
import type { Auth, FileEntry, FileList } from "../../types/api";
import { Files } from ".";

const file = (name: string, extra: Partial<FileEntry> = {}): FileEntry => ({
  name,
  directory: false,
  symlink: false,
  size: 12,
  mode: "0600",
  uid: 999,
  gid: 999,
  modified: 1_765_000_000,
  ...extra,
});
const TREE: Record<string, FileEntry[]> = {
  ".": [
    file("notes.txt"),
    file("docs", { directory: true, mode: "0700" }),
    file("README.md"),
    file(".hidden"),
  ],
  docs: [file("guide.md")],
};
const ADMIN = [
  "files.read",
  "files.write",
  "permissions.manage",
  "users.read",
  "groups.read",
];

function setup(
  permissions = ADMIN,
  props: { permissions?: boolean } = {},
  user: { username: string; uid: number } = { username: "alice", uid: 1000 },
) {
  const listed: string[] = [];
  const scopes: string[] = [];
  vi.spyOn(apiClient, "api").mockImplementation(async (path: string) => {
    const url = new URL(path, "http://test");
    if (url.pathname === "/files") {
      const dir = url.searchParams.get("path") ?? ".";
      const scope = url.searchParams.get("scope") ?? "managed";
      listed.push(dir);
      scopes.push(scope);
      return {
        path: dir,
        root:
          scope === "root"
            ? "/"
            : scope === "home"
              ? `/home/${user.username}`
              : "/srv/linuxpilot/files",
        scope: scope as "home" | "managed" | "root",
        entries: TREE[dir] ?? [],
        truncated: false,
      } satisfies FileList as never;
    }
    if (url.pathname === "/files/content")
      return { content: "hello", sha256: "x" } as never;
    if (url.pathname === "/files/acl")
      return {
        path: url.searchParams.get("path") ?? "docs",
        entries: [
          {
            subject_type: "user",
            subject: null,
            read: true,
            write: true,
            execute: true,
          },
          {
            subject_type: "group",
            subject: null,
            read: true,
            write: false,
            execute: true,
          },
          {
            subject_type: "other",
            subject: null,
            read: false,
            write: false,
            execute: false,
          },
        ],
      } as never;
    if (url.pathname === "/files/revisions") {
      const targetPath = url.searchParams.get("path");
      const targetDir = url.searchParams.get("dir");
      if (targetPath === "notes.txt")
        return {
          path: "notes.txt",
          dir: null,
          revisions: [
            {
              id: 11,
              path: "notes.txt",
              sha256: "aaaa1111bbbb2222",
              size: 12,
              actor: "alice",
              action: "edit",
              created_at: 1_765_000_100,
            },
          ],
        } as never;
      return {
        path: null,
        dir: targetDir ?? ".",
        revisions: [
          {
            id: 22,
            path: "deleted.txt",
            sha256: "cccc3333dddd4444",
            size: 9,
            actor: "alice",
            action: "delete",
            created_at: 1_765_000_200,
          },
          {
            id: 11,
            path: "notes.txt",
            sha256: "aaaa1111bbbb2222",
            size: 12,
            actor: "alice",
            action: "edit",
            created_at: 1_765_000_100,
          },
        ],
      } as never;
    }
    if (url.pathname === "/files/revisions/11")
      return {
        id: 11,
        path: "notes.txt",
        sha256: "aaaa1111bbbb2222",
        size: 12,
        actor: "alice",
        action: "edit",
        created_at: 1_765_000_100,
        is_utf8: true,
        content: "old notes v1",
      } as never;
    if (url.pathname === "/files/revisions/22")
      return {
        id: 22,
        path: "deleted.txt",
        sha256: "cccc3333dddd4444",
        size: 9,
        actor: "alice",
        action: "delete",
        created_at: 1_765_000_200,
        is_utf8: true,
        content: "gone text",
      } as never;
    return [] as never;
  });
  const mutate = vi.spyOn(apiClient, "mutate").mockResolvedValue({});
  const auth: Auth = {
    username: user.username,
    uid: user.uid,
    can_administer: true,
    administrator: true,
    permissions,
    csrf: "csrf",
  };
  render(
    <QueryClientProvider client={new QueryClient()}>
      <SessionContext.Provider value={{ auth, refresh: () => {} }}>
        <ActionsProvider>
          <Files {...props} />
        </ActionsProvider>
      </SessionContext.Provider>
    </QueryClientProvider>,
  );
  return { listed, scopes, mutate };
}
const names = () =>
  screen.getAllByRole("option").map((o) => o.getAttribute("aria-label"));

beforeEach(() => localStorage.clear());
afterEach(() => vi.restoreAllMocks());

describe("file manager", () => {
  it("lists folders first, hides dotfiles and filters fuzzily", async () => {
    setup();
    await waitFor(() =>
      expect(names()).toEqual(["docs", "notes.txt", "README.md"]),
    );
    fireEvent.change(
      screen.getByRole("textbox", { name: "Filter this folder" }),
      {
        target: { value: "rdm" },
      },
    );
    expect(names()).toEqual(["README.md"]);
    fireEvent.click(screen.getByRole("button", { name: "Show hidden files" }));
    fireEvent.change(
      screen.getByRole("textbox", { name: "Filter this folder" }),
      {
        target: { value: "" },
      },
    );
    expect(names()).toContain(".hidden");
  });

  it("moves with the keyboard and opens folders", async () => {
    const { listed } = setup();
    const list = await screen.findByRole("listbox");
    await waitFor(() => expect(names()).toHaveLength(3));
    list.focus();
    fireEvent.keyDown(list, { key: "ArrowDown" });
    expect(screen.getByRole("option", { name: "docs" })).toHaveAttribute(
      "aria-selected",
      "true",
    );
    fireEvent.keyDown(list, { key: "Enter" });
    await waitFor(() => expect(names()).toEqual(["guide.md"]));
    expect(listed).toContain("docs");
    fireEvent.keyDown(screen.getByRole("listbox"), { key: "Backspace" });
    // Back in the parent, the folder we came from is selected again.
    await waitFor(() =>
      expect(screen.getByRole("option", { name: "docs" })).toHaveAttribute(
        "aria-selected",
        "true",
      ),
    );
  });

  it("focuses the list without scrolling and opens files on double click", async () => {
    setup();
    await waitFor(() => expect(names()).toHaveLength(3));
    const focus = vi.spyOn(HTMLElement.prototype, "focus");
    const row = screen.getByRole("option", { name: "notes.txt" });
    // A page scroll between the two clicks would move the row away from the
    // pointer, so the double click would miss it.
    fireEvent.mouseDown(row, { button: 0 });
    expect(focus).toHaveBeenCalledWith({ preventScroll: true });
    expect(row).toHaveAttribute("aria-selected", "true");
    fireEvent.doubleClick(row);
    expect(
      await screen.findByRole("textbox", { name: "Contents" }),
    ).toHaveValue("hello");
  });

  it("copies and pastes without replacing existing files", async () => {
    const { mutate } = setup();
    await waitFor(() => expect(names()).toHaveLength(3));
    fireEvent.mouseDown(screen.getByRole("option", { name: "notes.txt" }), {
      button: 0,
    });
    const list = screen.getByRole("listbox");
    fireEvent.keyDown(list, { key: "c", ctrlKey: true });
    fireEvent.keyDown(list, { key: "v", ctrlKey: true });
    await waitFor(() =>
      expect(mutate).toHaveBeenCalledWith("/files/copy", {
        from: "notes.txt",
        to: "notes (copy).txt",
        confirmed: true,
        scope: "home",
      }),
    );
  });

  it("asks before deleting and deletes every selected item", async () => {
    const { mutate } = setup();
    await waitFor(() => expect(names()).toHaveLength(3));
    const list = screen.getByRole("listbox");
    fireEvent.keyDown(list, { key: "a", ctrlKey: true });
    fireEvent.keyDown(list, { key: "Delete" });
    const dialog = await screen.findByRole("dialog");
    expect(dialog).toHaveTextContent("Delete 3 items permanently?");
    expect(mutate).not.toHaveBeenCalled();
    fireEvent.click(within(dialog).getByRole("button", { name: "Delete" }));
    await waitFor(() => expect(mutate).toHaveBeenCalledTimes(3));
    expect(mutate).toHaveBeenCalledWith("/files/delete", {
      path: "README.md",
      confirmed: true,
      scope: "home",
    });
  });

  it("defaults to the signed-in user home directory and switches to Managed files", async () => {
    const { scopes } = setup();
    await waitFor(() => expect(names()).toHaveLength(3));
    expect(scopes).toContain("home");
    expect(screen.getByText("/home/alice")).toBeInTheDocument();
    fireEvent.click(screen.getByRole("button", { name: "Managed files" }));
    await waitFor(() => expect(scopes).toContain("managed"));
    expect(
      await screen.findByText("/srv/linuxpilot/files"),
    ).toBeInTheDocument();
  });

  it("offers privileged file actions in the context menu on managed files", async () => {
    setup(ADMIN, { permissions: true });
    await waitFor(() => expect(names()).toHaveLength(3));
    const focus = vi.spyOn(HTMLElement.prototype, "focus");
    fireEvent.contextMenu(screen.getByRole("option", { name: "notes.txt" }));
    const menu = screen.getByRole("menu", { name: "Actions for notes.txt" });
    // Focusing the menu must not scroll the page: a scroll closes the menu.
    expect(focus).toHaveBeenCalled();
    for (const [options] of focus.mock.calls)
      expect(options).toEqual({ preventScroll: true });
    expect(
      within(menu).getByRole("menuitem", { name: /Edit permissions/ }),
    ).toBeInTheDocument();
    fireEvent.click(within(menu).getByRole("menuitem", { name: /Rename/ }));
    expect(await screen.findByLabelText("New name")).toHaveValue("notes.txt");
  });

  it("is read only without write access", async () => {
    setup(["files.read", "users.read", "groups.read"]);
    await waitFor(() => expect(names()).toHaveLength(3));
    expect(screen.queryByRole("button", { name: "New folder" })).toBeNull();
    fireEvent.contextMenu(screen.getByRole("option", { name: "notes.txt" }));
    const menu = screen.getByRole("menu");
    expect(within(menu).queryByRole("menuitem", { name: /Delete/ })).toBeNull();
    expect(
      within(menu).queryByRole("menuitem", { name: /Edit permissions/ }),
    ).toBeNull();
  });

  it("hides revision history controls in home scope", async () => {
    setup();
    await waitFor(() => expect(names()).toHaveLength(3));
    expect(
      screen.queryByRole("button", { name: /Folder revisions/ }),
    ).toBeNull();
    fireEvent.mouseDown(screen.getByRole("option", { name: "notes.txt" }), {
      button: 0,
    });
    const preview = screen.getByRole("complementary", { name: "Preview" });
    expect(
      within(preview).queryByRole("button", { name: /History/ }),
    ).toBeNull();
    fireEvent.contextMenu(screen.getByRole("option", { name: "notes.txt" }));
    const rowMenu = screen.getByRole("menu", { name: "Actions for notes.txt" });
    expect(
      within(rowMenu).queryByRole("menuitem", { name: /History/ }),
    ).toBeNull();
    fireEvent.contextMenu(screen.getByRole("listbox"));
    const bgMenu = screen.getByRole("menu", { name: "Folder actions" });
    expect(
      within(bgMenu).queryByRole("menuitem", { name: /Folder revisions/ }),
    ).toBeNull();
    fireEvent.doubleClick(screen.getByRole("option", { name: "notes.txt" }));
    const editor = await screen.findByRole("dialog");
    expect(
      within(editor).queryByRole("button", { name: /History/ }),
    ).toBeNull();
  });

  it("discovers deleted files in folder revisions and restores revisions in managed scope", async () => {
    const { mutate } = setup(ADMIN, { permissions: true });
    await waitFor(() => expect(names()).toHaveLength(3));

    // Folder revisions discovers deleted.txt, inspects it, and restores without expected_sha256.
    fireEvent.click(screen.getByRole("button", { name: /Folder revisions/ }));
    const folderDialog = await screen.findByRole("dialog");
    expect(
      await within(folderDialog).findByText("/deleted.txt"),
    ).toBeInTheDocument();
    expect(
      await within(folderDialog).findByText("gone text"),
    ).toBeInTheDocument();
    fireEvent.click(
      within(folderDialog).getByRole("button", {
        name: /Restore this version/,
      }),
    );
    fireEvent.click(
      within(folderDialog).getByRole("button", { name: /Confirm restore/ }),
    );
    await waitFor(() =>
      expect(mutate).toHaveBeenCalledWith("/files/revisions/22/restore", {
        confirmed: true,
      }),
    );

    // EditorDialog History restores an existing file with expected_sha256.
    fireEvent.doubleClick(screen.getByRole("option", { name: "notes.txt" }));
    const editorDialog = await screen.findByRole("dialog");
    await within(editorDialog).findByRole("textbox", { name: "Contents" });
    fireEvent.click(
      within(editorDialog).getByRole("button", { name: /History/ }),
    );
    const revDialog = await screen.findByRole("dialog", {
      name: /Revision history: notes\.txt/,
    });
    expect(
      await within(revDialog).findByText("old notes v1"),
    ).toBeInTheDocument();
    fireEvent.click(
      within(revDialog).getByRole("button", { name: /Restore this version/ }),
    );
    fireEvent.click(
      within(revDialog).getByRole("button", { name: /Confirm restore/ }),
    );
    await waitFor(() =>
      expect(mutate).toHaveBeenCalledWith("/files/revisions/11/restore", {
        confirmed: true,
        expected_sha256: "x",
      }),
    );
  });

  it("supports recursive permissions, owner, and ACL operations on directories", async () => {
    const { mutate } = setup(ADMIN, { permissions: true });
    await waitFor(() => expect(names()).toHaveLength(3));

    // Recursive chmod on directory docs
    fireEvent.contextMenu(screen.getByRole("option", { name: "docs" }));
    fireEvent.click(
      within(screen.getByRole("menu", { name: "Actions for docs" })).getByRole(
        "menuitem",
        { name: /Edit permissions/ },
      ),
    );
    const modeDialog = await screen.findByRole("dialog", {
      name: "Edit permissions",
    });
    const modeRecursive = within(modeDialog).getByRole("checkbox", {
      name: /Apply recursively/,
    });
    expect(modeRecursive).not.toBeChecked();
    fireEvent.click(modeRecursive);
    expect(modeRecursive).toBeChecked();
    fireEvent.click(
      within(modeDialog).getByRole("button", { name: "Review change" }),
    );
    const confirmMode = await screen.findByRole("dialog", {
      name: "Change permissions recursively",
    });
    fireEvent.change(within(confirmMode).getByRole("textbox"), {
      target: { value: "docs" },
    });
    fireEvent.click(
      within(confirmMode).getByRole("button", { name: "Confirm change" }),
    );
    await waitFor(() =>
      expect(mutate).toHaveBeenCalledWith("/operations", {
        operation: {
          operation: "chmod",
          path: "docs",
          mode: 0o700,
          recursive: true,
        },
        confirmed: true,
      }),
    );

    // Recursive chown on directory docs
    fireEvent.contextMenu(screen.getByRole("option", { name: "docs" }));
    fireEvent.click(
      within(screen.getByRole("menu", { name: "Actions for docs" })).getByRole(
        "menuitem",
        { name: /Change owner/ },
      ),
    );
    const ownerDialog = await screen.findByRole("dialog", {
      name: "Change owner",
    });
    const ownerRecursive = within(ownerDialog).getByRole("checkbox", {
      name: /Apply recursively/,
    });
    expect(ownerRecursive).not.toBeChecked();
    fireEvent.click(ownerRecursive);
    expect(ownerRecursive).toBeChecked();
    fireEvent.click(
      within(ownerDialog).getByRole("button", { name: "Review change" }),
    );
    const confirmOwner = await screen.findByRole("dialog", {
      name: "Change ownership recursively",
    });
    fireEvent.change(within(confirmOwner).getByRole("textbox"), {
      target: { value: "docs" },
    });
    fireEvent.click(
      within(confirmOwner).getByRole("button", { name: "Confirm change" }),
    );
    await waitFor(() =>
      expect(mutate).toHaveBeenCalledWith("/operations", {
        operation: {
          operation: "chown",
          path: "docs",
          uid: 999,
          gid: 999,
          recursive: true,
        },
        confirmed: true,
      }),
    );

    // Recursive set_acl on directory docs
    fireEvent.contextMenu(screen.getByRole("option", { name: "docs" }));
    fireEvent.click(
      within(screen.getByRole("menu", { name: "Actions for docs" })).getByRole(
        "menuitem",
        { name: /Edit ACL/ },
      ),
    );
    const aclDialog = await screen.findByRole("dialog", {
      name: "Access control list",
    });
    const aclRecursive = await within(aclDialog).findByRole("checkbox", {
      name: /Apply recursively/,
    });
    expect(aclRecursive).not.toBeChecked();
    fireEvent.click(aclRecursive);
    expect(aclRecursive).toBeChecked();
    fireEvent.click(
      within(aclDialog).getByRole("button", { name: "Review ACL change" }),
    );
    const confirmAcl = await screen.findByRole("dialog", {
      name: "Update POSIX ACL recursively",
    });
    fireEvent.change(within(confirmAcl).getByRole("textbox"), {
      target: { value: "docs" },
    });
    fireEvent.click(
      within(confirmAcl).getByRole("button", { name: "Confirm change" }),
    );
    await waitFor(() =>
      expect(mutate).toHaveBeenCalledWith("/operations", {
        operation: {
          operation: "set_acl",
          path: "docs",
          entries: [
            {
              subject_type: "user",
              subject: null,
              read: true,
              write: true,
              execute: false,
            },
            {
              subject_type: "group",
              subject: null,
              read: true,
              write: false,
              execute: false,
            },
            {
              subject_type: "other",
              subject: null,
              read: false,
              write: false,
              execute: false,
            },
          ],
          recursive: true,
        },
        confirmed: true,
      }),
    );
  });

  it("defaults to system root (/) for root sessions with /root and Managed files shortcuts", async () => {
    const { listed, scopes } = setup(ADMIN, {}, { username: "root", uid: 0 });
    await waitFor(() => expect(names()).toHaveLength(3));
    expect(scopes[0]).toBe("root");
    expect(listed[0]).toBe(".");
    expect(
      screen.getByRole("button", { name: "System root (/)" }),
    ).toBeInTheDocument();
    expect(
      screen.getByRole("button", { name: "Root home (/root)" }),
    ).toBeInTheDocument();

    fireEvent.click(screen.getByRole("button", { name: "Root home (/root)" }));
    await waitFor(() => expect(listed).toContain("root"));

    fireEvent.click(screen.getByRole("button", { name: "Managed files" }));
    await waitFor(() => expect(scopes).toContain("managed"));
  });

  it("keeps sidebar and Managed files reachable when home root listing fails", async () => {
    vi.spyOn(apiClient, "api").mockImplementation(async (path: string) => {
      const url = new URL(path, "http://test");
      if (url.pathname === "/files") {
        const scope = url.searchParams.get("scope") ?? "managed";
        if (scope === "home") {
          throw new Error("Helper unavailable");
        }
        return {
          path: ".",
          root: "/srv/linuxpilot/files",
          scope: "managed",
          entries: TREE["."],
          truncated: false,
        } satisfies FileList as never;
      }
      return [] as never;
    });
    const auth: Auth = {
      username: "alice",
      uid: 1000,
      can_administer: true,
      administrator: true,
      permissions: ADMIN,
      csrf: "csrf",
    };
    render(
      <QueryClientProvider client={new QueryClient()}>
        <SessionContext.Provider value={{ auth, refresh: () => {} }}>
          <ActionsProvider>
            <Files />
          </ActionsProvider>
        </SessionContext.Provider>
      </QueryClientProvider>,
    );
    const fallbackBtn = await screen.findByRole("button", {
      name: "Open Managed files",
    });
    fireEvent.click(fallbackBtn);
    await waitFor(() => expect(names()).toHaveLength(3));
  });
});
