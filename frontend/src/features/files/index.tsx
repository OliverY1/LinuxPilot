import {
  useCallback,
  useEffect,
  useMemo,
  useRef,
  useState,
  type DragEvent,
  type KeyboardEvent,
  type MouseEvent,
} from "react";
import { useQueryClient } from "@tanstack/react-query";
import {
  ArrowLeft,
  ArrowRight,
  ArrowUp,
  ChevronRight,
  ClipboardPaste,
  Columns3,
  Copy,
  Download,
  Eye,
  EyeOff,
  FilePlus,
  FolderOpen,
  FolderPlus,
  HardDrive,
  History,
  Home,
  Keyboard,
  KeyRound,
  LayoutGrid,
  Link,
  List,
  PanelRight,
  Pencil,
  Pin,
  PinOff,
  RefreshCw,
  Scissors,
  Search,
  Shield,
  Trash2,
  Upload,
  UserCheck,
  X,
} from "lucide-react";
import type { FileEntry, FileList, FileScope } from "../../types/api";
import { ApiError, api, mutate } from "../../services/api";
import { useAllowed, useSession } from "../../app/context";
import { useActions } from "../../components/dialog";
import { Button } from "../../components/ui/button";
import { Failure, Loading, Notice, bytes } from "../../components/common";
import { fuzzyFilter } from "./fuzzy";
import {
  MAX_PREVIEW_IMAGE,
  MAX_TEXT,
  PREVIEW_IMAGE_TYPES,
  ROOT,
  ancestry,
  basename,
  copyName,
  extension,
  fileKind,
  isHidden,
  isInside,
  join,
  normalizeLocation,
  parent,
  sortEntries,
  type SortKey,
} from "./model";
import {
  directoryKey,
  useDirectory,
  useOwners,
  usePreferences,
  type ViewMode,
} from "./store";
import {
  ColumnsView,
  IconsView,
  ListView,
  optionId,
  type ListboxProps,
  type ViewProps,
} from "./views";
import { PreviewPanel, downloadUrl } from "./preview";
import { ContextMenu, type MenuEntry } from "./menu";
import {
  AclDialog,
  DeleteDialog,
  EditorDialog,
  ModeDialog,
  NameDialog,
  OwnerDialog,
  ReplaceDialog,
  RevisionDialog,
  ShortcutsDialog,
  describeFolder,
  type EditorTarget,
  type NameRequest,
  type RevisionTarget,
} from "./dialogs";

export { symbolic } from "./model";

const DRAG_TYPE = "application/x-linuxpilot-files";
const MAX_UPLOAD = 1024 * 1024;

interface Clipboard {
  mode: "copy" | "cut";
  paths: string[];
}
interface Menu {
  x: number;
  y: number;
  /** The item right-clicked, or null for the folder background. */
  name: string | null;
}
/** After navigating, which item to put the cursor on once the folder loads. */
type Focus = { name: string } | "first" | null;

const VIEWS: [ViewMode, string, typeof List][] = [
  ["columns", "Columns", Columns3],
  ["icons", "Icons", LayoutGrid],
  ["list", "List", List],
];

/**
 * LinuxPilot's file manager. Its interaction design follows Strata
 * (https://github.com/lgse/strata, MIT): Columns, Icons and List views,
 * keyboard-first movement, fuzzy filtering and a preview pane. Every path is
 * relative to the configured file root and confined by the server.
 */
export function Files({ permissions = false }: { permissions?: boolean }) {
  const { auth } = useSession();
  const isRoot = auth.uid === 0;
  const [prefs, setPrefs] = usePreferences();
  const [scope, setScope] = useState<FileScope>(
    permissions || !auth.administrator ? "managed" : isRoot ? "root" : "home",
  );
  const [dir, setDir] = useState(ROOT),
    [back, setBack] = useState<string[]>([]),
    [forward, setForward] = useState<string[]>([]),
    [selected, setSelected] = useState<Set<string>>(new Set()),
    [cursor, setCursor] = useState<string | null>(null),
    [anchor, setAnchor] = useState<string | null>(null),
    [filter, setFilter] = useState(""),
    [location, setLocation] = useState<string | null>(null),
    [clipboard, setClipboard] = useState<Clipboard | null>(null),
    [menu, setMenu] = useState<Menu | null>(null),
    [problem, setProblem] = useState(""),
    [working, setWorking] = useState(0),
    [dropTarget, setDropTarget] = useState<string | null>(null),
    [uploadHover, setUploadHover] = useState(false),
    [editor, setEditor] = useState<EditorTarget | null>(null),
    [nameRequest, setNameRequest] = useState<NameRequest | null>(null),
    [deletePaths, setDeletePaths] = useState<string[] | null>(null),
    [replace, setReplace] = useState<{
      names: string[];
      resolve: (yes: boolean) => void;
    } | null>(null),
    [modeTarget, setModeTarget] = useState<{
      path: string;
      mode: number;
      isDirectory?: boolean;
    } | null>(null),
    [ownerTarget, setOwnerTarget] = useState<{
      path: string;
      uid: number;
      gid: number;
      isDirectory?: boolean;
    } | null>(null),
    [aclTarget, setAclTarget] = useState<{
      path: string;
      isDirectory?: boolean;
    } | null>(null),
    [revisionTarget, setRevisionTarget] = useState<RevisionTarget | null>(null),
    [editorReloadKey, setEditorReloadKey] = useState(0),
    [shortcuts, setShortcuts] = useState(false);
  const pendingFocus = useRef<Focus>(null),
    listRef = useRef<HTMLDivElement>(null),
    filterRef = useRef<HTMLInputElement>(null),
    locationRef = useRef<HTMLInputElement>(null),
    uploadRef = useRef<HTMLInputElement>(null),
    typeahead = useRef({ text: "", at: 0 }),
    dragDepth = useRef(0);
  const client = useQueryClient(),
    { notify } = useActions(),
    owners = useOwners(),
    canWrite = useAllowed("files.write"),
    canManage = useAllowed("permissions.manage") && scope === "managed";
  const q = useDirectory(dir, scope);

  /* ---------- Derived state ---------- */

  const entries = useMemo(
    () =>
      (q.data?.entries ?? []).filter(
        (e) => prefs.showHidden || !isHidden(e.name),
      ),
    [q.data, prefs.showHidden],
  );
  const rows = useMemo(
    () =>
      fuzzyFilter(sortEntries(entries, prefs.sort), filter, (e) => e.name).map(
        ({ item, match }) => ({ entry: item, match }),
      ),
    [entries, prefs.sort, filter],
  );
  const names = useMemo(() => rows.map((r) => r.entry.name), [rows]);
  const byName = useMemo(
    () => new Map(entries.map((e) => [e.name, e])),
    [entries],
  );
  const taken = useMemo(
    () => new Set((q.data?.entries ?? []).map((e) => e.name)),
    [q.data],
  );
  const existingPaths = useMemo(
    () =>
      new Set(
        (q.data?.entries ?? [])
          .filter((e) => !e.directory && !e.symlink)
          .map((e) => join(dir, e.name)),
      ),
    [q.data, dir],
  );
  const selection = useMemo(
    () => names.filter((n) => selected.has(n)).map((n) => byName.get(n)!),
    [names, selected, byName],
  );
  const focusEntries = selection.length
    ? selection
    : cursor && byName.has(cursor)
      ? [byName.get(cursor)!]
      : [];

  // Put the cursor where navigation asked once the folder's entries arrive.
  useEffect(() => {
    if (!q.data || q.data.path !== dir) return;
    const focus = pendingFocus.current;
    pendingFocus.current = null;
    if (focus === "first" && names.length) {
      setCursor(names[0]);
      setAnchor(names[0]);
      setSelected(new Set([names[0]]));
    } else if (focus && focus !== "first" && names.includes(focus.name)) {
      setCursor(focus.name);
      setAnchor(focus.name);
      setSelected(new Set([focus.name]));
    }
    // Only when a folder finishes loading, not on every filter keystroke.
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [q.data, dir]);
  // Keep keyboard focus inside the file list when navigating folders so Ctrl+V
  // and navigation keys continue working right after double-clicking a folder.
  useEffect(() => {
    if (!q.data || q.data.path !== dir) return;
    const active = document.activeElement;
    if (
      !active ||
      active === document.body ||
      active.closest(".fm-view") !== null
    ) {
      listRef.current?.focus({ preventScroll: true });
    }
  }, [q.data, dir]);
  // Drop selected names that disappeared after a refresh or a filter.
  useEffect(() => {
    setSelected((current) => {
      const kept = [...current].filter((n) => names.includes(n));
      return kept.length === current.size ? current : new Set(kept);
    });
    setCursor((c) => (c && !names.includes(c) ? null : c));
  }, [names]);

  /* ---------- Navigation ---------- */

  const navigate = useCallback(
    (target: string, focus: Focus = null, record = true) => {
      setMenu(null);
      setFilter("");
      setLocation(null);
      if (target === dir) {
        if (focus && focus !== "first") {
          setCursor(focus.name);
          setAnchor(focus.name);
          setSelected(new Set([focus.name]));
        }
        return;
      }
      if (record) {
        setBack((b) => [...b.slice(-99), dir]);
        setForward([]);
      }
      pendingFocus.current = focus;
      setSelected(new Set());
      setCursor(null);
      setAnchor(null);
      setDir(target);
    },
    [dir],
  );
  const switchScope = useCallback(
    (next: FileScope, targetDir: string = ROOT) => {
      if (next === scope) {
        navigate(targetDir);
        return;
      }
      setMenu(null);
      setFilter("");
      setLocation(null);
      setProblem("");
      setClipboard(null);
      setRevisionTarget(null);
      setModeTarget(null);
      setOwnerTarget(null);
      setAclTarget(null);
      setBack([]);
      setForward([]);
      setSelected(new Set());
      setCursor(null);
      setAnchor(null);
      setDir(targetDir);
      setScope(next);
    },
    [scope, navigate],
  );
  function goBack() {
    const target = back.at(-1);
    if (target === undefined) return;
    setBack(back.slice(0, -1));
    setForward([dir, ...forward]);
    navigate(target, null, false);
  }
  function goForward() {
    const [target, ...rest] = forward;
    if (target === undefined) return;
    setForward(rest);
    setBack([...back, dir]);
    navigate(target, null, false);
  }
  function goUp() {
    if (dir !== ROOT) navigate(parent(dir), { name: basename(dir) });
  }
  const refresh = useCallback(
    () => client.invalidateQueries({ queryKey: ["files"] }),
    [client],
  );

  /* ---------- Selection ---------- */

  function selectOnly(name: string) {
    setSelected(new Set([name]));
    setCursor(name);
    setAnchor(name);
  }
  function rangeTo(name: string) {
    const from = names.indexOf(anchor ?? name),
      to = names.indexOf(name);
    const [a, b] = from < to ? [from, to] : [to, from];
    setSelected(new Set(names.slice(Math.max(a, 0), b + 1)));
    setCursor(name);
  }
  function pointerSelect(name: string, e: MouseEvent) {
    listRef.current?.focus({ preventScroll: true });
    if (e.shiftKey) rangeTo(name);
    else if (e.ctrlKey || e.metaKey) {
      const next = new Set(selected);
      if (next.has(name)) next.delete(name);
      else next.add(name);
      setSelected(next);
      setCursor(name);
      setAnchor(name);
    } else if (!(selected.has(name) && selected.size > 1)) selectOnly(name);
    else setCursor(name);
  }
  function moveCursor(step: number, extend: boolean) {
    if (!names.length) return;
    const at = cursor ? names.indexOf(cursor) : -1;
    const next =
      names[Math.max(0, Math.min(names.length - 1, at < 0 ? 0 : at + step))];
    if (extend) rangeTo(next);
    else selectOnly(next);
  }
  /** Items per row in the Icons grid, measured from the layout. */
  function gridWidth() {
    const items = listRef.current?.querySelectorAll<HTMLElement>(".fm-tile");
    if (!items?.length) return 1;
    const top = items[0].offsetTop;
    let n = 0;
    while (n < items.length && items[n].offsetTop === top) n++;
    return Math.max(n, 1);
  }

  /* ---------- Opening ---------- */

  function open(entry: FileEntry) {
    if (entry.directory && !entry.symlink) {
      navigate(join(dir, entry.name));
      return;
    }
    if (entry.symlink) {
      setProblem("Symbolic links are not followed in the file manager.");
      return;
    }
    const kind = fileKind(entry);
    if (PREVIEW_IMAGE_TYPES[extension(entry.name)]) {
      selectOnly(entry.name);
      setPrefs({ showPreview: true });
    } else if (
      ["text", "code", "file", "executable"].includes(kind) &&
      entry.size <= MAX_TEXT
    )
      setEditor({ path: join(dir, entry.name), isNew: false });
    else if (entry.size <= MAX_PREVIEW_IMAGE)
      window.location.assign(downloadUrl(join(dir, entry.name), scope));
    else
      setProblem(
        `${entry.name} is larger than 4 MiB and cannot be opened or downloaded here.`,
      );
  }

  /* ---------- File operations ---------- */

  async function listing(path: string) {
    return client.fetchQuery({
      queryKey: directoryKey(path, scope),
      queryFn: () =>
        api<FileList>(
          `/files?path=${encodeURIComponent(path)}&scope=${encodeURIComponent(scope)}`,
        ),
      staleTime: 0,
    });
  }
  async function busy<T>(work: () => Promise<T>) {
    setWorking((n) => n + 1);
    try {
      return await work();
    } finally {
      setWorking((n) => n - 1);
      await refresh();
    }
  }
  /** Copy or move paths into a folder. Copies never overwrite: they get "(copy)". */
  async function transfer(
    paths: string[],
    target: string,
    mode: Clipboard["mode"],
  ) {
    if (!canWrite) return;
    setProblem("");
    await busy(async () => {
      const existing = new Set(
        (await listing(target)).entries.map((e) => e.name),
      );
      const failures: string[] = [];
      let done = 0,
        last = "";
      for (const from of paths) {
        const name = basename(from);
        if (mode === "cut" && parent(from) === target) continue;
        if (isInside(target, from)) {
          failures.push(`${name}: a folder cannot be moved into itself`);
          continue;
        }
        let to = name;
        if (existing.has(name)) {
          if (mode === "cut") {
            failures.push(
              `${name}: already exists in ${describeFolder(target)}`,
            );
            continue;
          }
          to = copyName(name, existing);
        }
        try {
          await mutate(`/files/${mode === "cut" ? "rename" : "copy"}`, {
            from,
            to: join(target, to),
            confirmed: true,
            scope,
          });
          existing.add(to);
          done++;
          last = to;
        } catch (e) {
          failures.push(`${name}: ${(e as Error).message}`);
        }
      }
      if (done) {
        const verb = mode === "cut" ? "Moved" : "Copied";
        notify(
          `${verb} ${done === 1 ? `“${last}”` : `${done} items`} to ${describeFolder(target)}.`,
        );
        if (target === dir) pendingFocus.current = { name: last };
      }
      if (failures.length) setProblem(failures.join("\n"));
      if (mode === "cut" && done) setClipboard(null);
    });
  }
  async function upload(files: File[], target: string) {
    if (!canWrite || !files.length) return;
    setProblem("");
    const tooLarge = files.filter((f) => f.size > MAX_UPLOAD);
    const fitting = files.filter((f) => f.size <= MAX_UPLOAD);
    const failures = tooLarge.map(
      (f) => `${f.name}: larger than the 1 MiB upload limit`,
    );
    let existing: Set<string>;
    try {
      existing = new Set((await listing(target)).entries.map((e) => e.name));
    } catch (e) {
      setProblem((e as Error).message);
      return;
    }
    const clashes = fitting.filter((f) => existing.has(f.name));
    let overwrite = false;
    if (clashes.length)
      overwrite = await new Promise<boolean>((resolve) =>
        setReplace({ names: clashes.map((f) => f.name), resolve }),
      );
    let done = 0;
    await busy(async () => {
      for (const file of fitting) {
        const clash = existing.has(file.name);
        if (clash && !overwrite) continue;
        try {
          const params = new URLSearchParams({
            path: join(target, file.name),
            confirmed: "true",
            overwrite: String(clash),
            scope,
          });
          await api(`/files/upload?${params}`, {
            method: "POST",
            headers: { "Content-Type": "application/octet-stream" },
            body: file,
          });
          done++;
        } catch (e) {
          failures.push(`${file.name}: ${(e as Error).message}`);
        }
      }
    });
    if (done)
      notify(
        `Uploaded ${done === 1 ? "1 file" : `${done} files`} to ${describeFolder(target)}.`,
      );
    if (failures.length) setProblem(failures.join("\n"));
  }
  async function remove(paths: string[]) {
    const failures: string[] = [];
    await busy(async () => {
      for (const path of paths) {
        try {
          await mutate("/files/delete", { path, confirmed: true, scope });
        } catch (e) {
          failures.push(`${basename(path)}: ${(e as Error).message}`);
        }
      }
    });
    const done = paths.length - failures.length;
    if (done) notify(`Deleted ${done === 1 ? "1 item" : `${done} items`}.`);
    if (failures.length) throw new Error(failures.join("\n"));
  }
  function newFolder() {
    if (!canWrite) return;
    setNameRequest({
      title: "New folder",
      description: `Create a folder in ${describeFolder(dir)}.`,
      label: "Folder name",
      initial: "New folder",
      action: "Create folder",
      taken,
      submit: async (name) => {
        await mutate("/files/directory", { path: join(dir, name), scope });
        pendingFocus.current = { name };
        await refresh();
        notify(`Created folder “${name}”.`);
      },
    });
  }
  function newFile() {
    if (!canWrite) return;
    setNameRequest({
      title: "New text file",
      description: `Create an empty file in ${describeFolder(dir)} and open it.`,
      label: "File name",
      initial: "new-file.txt",
      action: "Create and open",
      taken,
      submit: async (name) => {
        await mutate(
          "/files/content",
          {
            path: join(dir, name),
            content: "",
            confirmed: true,
            create_only: true,
            scope,
          },
          "PUT",
        );
        pendingFocus.current = { name };
        await refresh();
        setEditor({ path: join(dir, name), isNew: false });
      },
    });
  }
  function rename(name: string) {
    if (!canWrite) return;
    setNameRequest({
      title: "Rename",
      description: `Rename “${name}” in ${describeFolder(dir)}. Existing names are never replaced.`,
      label: "New name",
      initial: name,
      action: "Rename",
      taken,
      submit: async (next) => {
        if (next === name) return;
        await mutate("/files/rename", {
          from: join(dir, name),
          to: join(dir, next),
          confirmed: true,
          scope,
        });
        pendingFocus.current = { name: next };
        await refresh();
      },
    });
  }
  function paths(list: FileEntry[]) {
    return list.map((e) => join(dir, e.name));
  }
  function copyToClipboard(mode: Clipboard["mode"], list: FileEntry[]) {
    if (!list.length || (mode === "cut" && !canWrite)) return;
    setClipboard({ mode, paths: paths(list) });
    notify(
      `${list.length === 1 ? `“${list[0].name}”` : `${list.length} items`} ${mode === "cut" ? "cut" : "copied"}. Paste with Ctrl+V.`,
    );
  }
  function paste(target = dir) {
    if (clipboard && canWrite)
      void transfer(clipboard.paths, target, clipboard.mode);
  }
  function isPinned(path: string, targetScope: FileScope = scope) {
    return prefs.pins.some((p) => p.scope === targetScope && p.path === path);
  }
  function togglePin(path: string, targetScope: FileScope = scope) {
    setPrefs({
      pins: isPinned(path, targetScope)
        ? prefs.pins.filter(
            (p) => !(p.scope === targetScope && p.path === path),
          )
        : [...prefs.pins, { scope: targetScope, path }],
    });
  }
  async function copyPath(path: string) {
    const root = q.data?.root ?? "";
    const absolute =
      path === ROOT ? root : `${root.replace(/\/$/, "")}/${path}`;
    try {
      await navigator.clipboard.writeText(absolute);
      notify("Path copied.");
    } catch {
      setProblem(`Copying is blocked by the browser. The path is ${absolute}`);
    }
  }
  function editPermissions(entry: FileEntry) {
    setModeTarget({
      path: join(dir, entry.name),
      mode: parseInt(entry.mode, 8) & 0o777,
      isDirectory: entry.directory,
    });
  }

  /* ---------- Keyboard ---------- */

  function onKeyDown(e: KeyboardEvent<HTMLDivElement>) {
    const mod = e.ctrlKey || e.metaKey;
    const key = e.key;
    const current = cursor ? byName.get(cursor) : undefined;
    /** Run a command for this key press and keep the browser from acting on it. */
    const act = (command: () => unknown) => {
      e.preventDefault();
      e.stopPropagation();
      command();
    };
    const toggleHidden = () => setPrefs({ showHidden: !prefs.showHidden });
    if (mod && !e.altKey) {
      const commands: Record<string, () => unknown> = {
        a: () => setSelected(new Set(names)),
        c: () => copyToClipboard("copy", focusEntries),
        x: () => copyToClipboard("cut", focusEntries),
        v: () => paste(),
        f: () => filterRef.current?.focus(),
        l: () => setLocation(dir === ROOT ? "/" : `/${dir}`),
        h: toggleHidden,
      };
      const command = commands[key.toLowerCase()];
      if (command) act(command);
      return;
    }
    if (e.altKey && !mod) {
      const views: Record<string, ViewMode> = {
        Digit1: "columns",
        Digit2: "icons",
        Digit3: "list",
      };
      if (key === "ArrowLeft") act(goBack);
      else if (key === "ArrowRight") act(goForward);
      else if (key === "ArrowUp") act(goUp);
      else if (views[e.code]) act(() => setPrefs({ view: views[e.code] }));
      return;
    }
    if (mod || e.altKey) return;
    const columns = prefs.view === "columns",
      grid = prefs.view === "icons";
    const toEdge = (name: string | undefined) => {
      if (name) e.shiftKey ? rangeTo(name) : selectOnly(name);
    };
    switch (key) {
      case "ArrowDown":
        return act(() => moveCursor(grid ? gridWidth() : 1, e.shiftKey));
      case "ArrowUp":
        return act(() => moveCursor(grid ? -gridWidth() : -1, e.shiftKey));
      case "ArrowRight":
        if (grid) act(() => moveCursor(1, e.shiftKey));
        else if (columns && current?.directory && !current.symlink)
          act(() => navigate(join(dir, current.name), "first"));
        return;
      case "ArrowLeft":
        if (grid) act(() => moveCursor(-1, e.shiftKey));
        else if (columns) act(goUp);
        return;
      case "Home":
        return act(() => toEdge(names[0]));
      case "End":
        return act(() => toEdge(names.at(-1)));
      case "PageDown":
        return act(() => moveCursor(10, e.shiftKey));
      case "PageUp":
        return act(() => moveCursor(-10, e.shiftKey));
      case "Enter":
        if (current) act(() => open(current));
        return;
      case "Backspace":
        return act(goUp);
      case "Escape":
        if (filter) act(() => setFilter(""));
        else if (selected.size) act(() => setSelected(new Set()));
        return;
      case "Delete":
        if (canWrite && focusEntries.length)
          act(() => setDeletePaths(paths(focusEntries)));
        return;
      case "F2":
        if (current) act(() => rename(current.name));
        return;
      case "F5":
        return act(refresh);
      case "F7":
        return act(newFolder);
      case "F4":
        if (e.shiftKey) act(newFile);
        return;
      case "F1":
      case "?":
        return act(() => setShortcuts(true));
      case "/":
        return act(() => filterRef.current?.focus());
      case " ":
        return act(() => setPrefs({ showPreview: !prefs.showPreview }));
      case "F10":
        if (e.shiftKey) act(openMenuAtCursor);
        return;
      case "ContextMenu":
        return act(openMenuAtCursor);
    }
    // Type-ahead: jump to the first name that starts with what was typed.
    if (key.length === 1) {
      act(() => {
        const now = Date.now();
        const t = typeahead.current;
        t.text = now - t.at > 800 ? key : t.text + key;
        t.at = now;
        const hit = names.find((n) =>
          n.toLowerCase().startsWith(t.text.toLowerCase()),
        );
        if (hit) selectOnly(hit);
      });
    }
  }
  function openMenuAtCursor() {
    const el = cursor ? document.getElementById(optionId(dir, cursor)) : null;
    const box = (el ?? listRef.current)?.getBoundingClientRect();
    if (box)
      setMenu({ x: box.left + 24, y: box.top + 24, name: el ? cursor : null });
  }
  const closeMenu = useCallback(() => setMenu(null), []);
  function onContextMenu(e: MouseEvent, name: string | null) {
    e.preventDefault();
    e.stopPropagation();
    if (name && !selected.has(name)) selectOnly(name);
    if (!name && !e.shiftKey) setSelected(new Set());
    setMenu({ x: e.clientX, y: e.clientY, name });
  }

  /* ---------- Drag and drop ---------- */

  function onDragStart(e: DragEvent, name: string) {
    const list = selected.has(name) ? selection.map((s) => s.name) : [name];
    if (!selected.has(name)) selectOnly(name);
    e.dataTransfer.setData(
      DRAG_TYPE,
      JSON.stringify(list.map((n) => join(dir, n))),
    );
    e.dataTransfer.setData("text/plain", list.join("\n"));
    e.dataTransfer.effectAllowed = "copyMove";
  }
  function dropKind(e: DragEvent) {
    const types = [...e.dataTransfer.types];
    if (types.includes(DRAG_TYPE)) return "internal";
    if (types.includes("Files")) return "upload";
    return null;
  }
  function onDragOverFolder(e: DragEvent, path: string) {
    const kind = dropKind(e);
    if (!kind || !canWrite) return;
    e.preventDefault();
    e.stopPropagation();
    e.dataTransfer.dropEffect =
      kind === "upload" || e.ctrlKey || e.altKey ? "copy" : "move";
    setDropTarget(path);
  }
  function onDragLeaveFolder(path: string) {
    setDropTarget((t) => (t === path ? null : t));
  }
  function onDropOnFolder(e: DragEvent, path: string) {
    const kind = dropKind(e);
    setDropTarget(null);
    setUploadHover(false);
    dragDepth.current = 0;
    if (!kind || !canWrite) return;
    e.preventDefault();
    e.stopPropagation();
    if (kind === "upload") void upload([...e.dataTransfer.files], path);
    else {
      const list = JSON.parse(
        e.dataTransfer.getData(DRAG_TYPE) || "[]",
      ) as string[];
      void transfer(list, path, e.ctrlKey || e.altKey ? "copy" : "cut");
    }
  }
  const surfaceDrag = {
    onDragEnter: (e: DragEvent) => {
      if (dropKind(e) !== "upload" || !canWrite) return;
      dragDepth.current++;
      setUploadHover(true);
    },
    onDragLeave: (e: DragEvent) => {
      if (dropKind(e) !== "upload") return;
      dragDepth.current = Math.max(0, dragDepth.current - 1);
      if (!dragDepth.current) setUploadHover(false);
    },
    onDragOver: (e: DragEvent) => {
      if (dropKind(e) === "upload" && canWrite) {
        e.preventDefault();
        e.dataTransfer.dropEffect = "copy";
      }
    },
    onDrop: (e: DragEvent) => onDropOnFolder(e, dir),
  };
  const folderDrop = (path: string) => ({
    onDragOver: (e: DragEvent) => onDragOverFolder(e, path),
    onDragLeave: () => onDragLeaveFolder(path),
    onDrop: (e: DragEvent) => onDropOnFolder(e, path),
    "data-drop": dropTarget === path || undefined,
  });

  /* ---------- Menus ---------- */

  function itemMenu(name: string): MenuEntry[] {
    const list = selected.has(name) ? selection : [byName.get(name)!];
    const single = list.length === 1 ? list[0] : null;
    const regular =
      single && !single.directory && !single.symlink ? single : null;
    const folder = single?.directory && !single.symlink ? single : null;
    const items: MenuEntry[] = [];
    if (single)
      items.push({
        label: "Open",
        icon: <FolderOpen size={15} />,
        shortcut: "Enter",
        onSelect: () => open(single),
      });
    if (regular && regular.size <= MAX_PREVIEW_IMAGE)
      items.push({
        label: "Download",
        icon: <Download size={15} />,
        onSelect: () =>
          window.location.assign(downloadUrl(join(dir, regular.name), scope)),
      });
    items.push(null);
    if (canWrite)
      items.push({
        label: "Cut",
        icon: <Scissors size={15} />,
        shortcut: "Ctrl+X",
        onSelect: () => copyToClipboard("cut", list),
      });
    items.push({
      label: "Copy",
      icon: <Copy size={15} />,
      shortcut: "Ctrl+C",
      onSelect: () => copyToClipboard("copy", list),
    });
    if (folder && canWrite && clipboard)
      items.push({
        label: "Paste into folder",
        icon: <ClipboardPaste size={15} />,
        onSelect: () => paste(join(dir, folder.name)),
      });
    if (single && canWrite)
      items.push({
        label: "Rename",
        icon: <Pencil size={15} />,
        shortcut: "F2",
        onSelect: () => rename(single.name),
      });
    if (single)
      items.push({
        label: "Copy path",
        icon: <Link size={15} />,
        onSelect: () => void copyPath(join(dir, single.name)),
      });
    if (folder) {
      const path = join(dir, folder.name);
      items.push({
        label: isPinned(path) ? "Unpin from sidebar" : "Pin to sidebar",
        icon: <Pin size={15} />,
        onSelect: () => togglePin(path),
      });
    }
    if (scope === "managed" && regular)
      items.push({
        label: "History",
        icon: <History size={15} />,
        onSelect: () => setRevisionTarget({ path: join(dir, regular.name) }),
      });
    if (scope === "managed" && folder)
      items.push({
        label: "Folder revisions",
        icon: <History size={15} />,
        onSelect: () => setRevisionTarget({ dir: join(dir, folder.name) }),
      });
    const manageable = regular ?? folder;
    if (manageable && canManage)
      items.push(
        null,
        {
          label: "Edit permissions",
          icon: <KeyRound size={15} />,
          onSelect: () => editPermissions(manageable),
        },
        {
          label: "Change owner",
          icon: <UserCheck size={15} />,
          onSelect: () =>
            setOwnerTarget({
              path: join(dir, manageable.name),
              uid: manageable.uid,
              gid: manageable.gid,
              isDirectory: manageable.directory,
            }),
        },
        {
          label: "Edit ACL",
          icon: <Shield size={15} />,
          onSelect: () =>
            setAclTarget({
              path: join(dir, manageable.name),
              isDirectory: manageable.directory,
            }),
        },
      );
    if (canWrite)
      items.push(null, {
        label: list.length > 1 ? `Delete ${list.length} items` : "Delete",
        icon: <Trash2 size={15} />,
        shortcut: "Delete",
        danger: true,
        onSelect: () => setDeletePaths(paths(list)),
      });
    return items;
  }
  function backgroundMenu(): MenuEntry[] {
    const items: MenuEntry[] = [];
    if (canWrite)
      items.push(
        {
          label: "New folder",
          icon: <FolderPlus size={15} />,
          shortcut: "F7",
          onSelect: newFolder,
        },
        {
          label: "New text file",
          icon: <FilePlus size={15} />,
          shortcut: "Shift+F4",
          onSelect: newFile,
        },
        {
          label: "Upload files",
          icon: <Upload size={15} />,
          onSelect: () => uploadRef.current?.click(),
        },
        {
          label: "Paste",
          icon: <ClipboardPaste size={15} />,
          shortcut: "Ctrl+V",
          disabled: !clipboard,
          onSelect: () => paste(),
        },
        null,
      );
    items.push(
      {
        label: "Select all",
        shortcut: "Ctrl+A",
        onSelect: () => setSelected(new Set(names)),
      },
      {
        label: prefs.showHidden ? "Hide hidden files" : "Show hidden files",
        icon: prefs.showHidden ? <EyeOff size={15} /> : <Eye size={15} />,
        shortcut: "Ctrl+H",
        onSelect: () => setPrefs({ showHidden: !prefs.showHidden }),
      },
      {
        label: "Refresh",
        icon: <RefreshCw size={15} />,
        shortcut: "F5",
        onSelect: () => void refresh(),
      },
      {
        label: "Copy path",
        icon: <Link size={15} />,
        onSelect: () => void copyPath(dir),
      },
    );
    if (dir !== ROOT)
      items.push({
        label: isPinned(dir) ? "Unpin this folder" : "Pin this folder",
        icon: <Pin size={15} />,
        onSelect: () => togglePin(dir),
      });
    if (scope === "managed")
      items.push({
        label: "Folder revisions",
        icon: <History size={15} />,
        onSelect: () => setRevisionTarget({ dir }),
      });
    return items;
  }

  /* ---------- Rendering ---------- */

  const isNonAdminFileRestriction =
    q.error instanceof ApiError &&
    q.error.code === "administrative_access_required" &&
    !auth.can_administer;
  if (
    q.error &&
    dir === ROOT &&
    !isNonAdminFileRestriction &&
    (scope === "managed" ||
      (q.error instanceof ApiError && q.error.status === 403))
  ) {
    return <Failure error={q.error} retry={() => void q.refetch()} />;
  }

  const listbox: ListboxProps = {
    ref: listRef,
    role: "listbox",
    tabIndex: 0,
    "aria-label": `Contents of ${describeFolder(dir)}`,
    "aria-multiselectable": true,
    "aria-activedescendant": cursor ? optionId(dir, cursor) : undefined,
    onKeyDown,
    onMouseDown: (e) => {
      if (e.target === e.currentTarget && e.button === 0 && !e.shiftKey) {
        setSelected(new Set());
        setCursor(null);
      }
    },
    onContextMenu: (e) => onContextMenu(e, null),
  };
  const viewProps: ViewProps = {
    listbox,
    dir,
    rows,
    selected,
    cursor,
    dropTarget,
    onPointerSelect: pointerSelect,
    onOpen: open,
    onContextMenu,
    onDragStart,
    onDragOverFolder,
    onDragLeaveFolder,
    onDropOnFolder,
    owner: owners.user,
  };
  const rootName = q.data?.root
    ? basename(q.data.root.replace(/\/$/, "")) || "/"
    : "Files";
  const folders = entries.filter((e) => e.directory).length;
  const selectedSize = selection.reduce(
    (s, e) => s + (e.directory ? 0 : e.size),
    0,
  );

  return (
    <div className="file-manager">
      {permissions && (
        <Notice>
          Mode bits, ownership and POSIX ACLs can be changed for regular
          single-link files and directories in the managed area: right-click a
          file or folder. Recursive changes apply up to 2,000 entries (depth
          32); symlinks, hardlinks, root ownership, and world-writable modes are
          refused.
        </Notice>
      )}
      <div className="fm-toolbar" role="toolbar" aria-label="File manager">
        <div className="fm-nav">
          <Button
            variant="ghost"
            size="sm"
            aria-label="Back"
            title="Back (Alt+←)"
            disabled={!back.length}
            onClick={goBack}
          >
            <ArrowLeft size={16} />
          </Button>
          <Button
            variant="ghost"
            size="sm"
            aria-label="Forward"
            title="Forward (Alt+→)"
            disabled={!forward.length}
            onClick={goForward}
          >
            <ArrowRight size={16} />
          </Button>
          <Button
            variant="ghost"
            size="sm"
            aria-label="Parent folder"
            title="Parent folder (Backspace)"
            disabled={dir === ROOT}
            onClick={goUp}
          >
            <ArrowUp size={16} />
          </Button>
        </div>
        {location !== null ? (
          <form
            className="fm-location editing"
            onSubmit={(e) => {
              e.preventDefault();
              const target = normalizeLocation(location);
              if (target === null) {
                setProblem(
                  "Locations stay inside the file root; “..” is not allowed.",
                );
                return;
              }
              navigate(target);
              listRef.current?.focus({ preventScroll: true });
            }}
          >
            <input
              ref={locationRef}
              aria-label="Location"
              autoFocus
              value={location}
              onChange={(e) => setLocation(e.target.value)}
              onBlur={() => setLocation(null)}
              onKeyDown={(e) => {
                if (e.key === "Escape") {
                  e.preventDefault();
                  setLocation(null);
                  listRef.current?.focus({ preventScroll: true });
                }
              }}
            />
          </form>
        ) : (
          <nav
            className="fm-location"
            aria-label="Location"
            onClick={(e) => {
              if (e.target === e.currentTarget)
                setLocation(dir === ROOT ? "/" : `/${dir}`);
            }}
          >
            {ancestry(dir).map((path, i, all) => (
              <span key={path} className="fm-crumb">
                {i > 0 && <ChevronRight size={13} aria-hidden="true" />}
                <button
                  type="button"
                  aria-current={i === all.length - 1 ? "location" : undefined}
                  onClick={() => navigate(path)}
                  {...folderDrop(path)}
                >
                  {i === 0 &&
                    (scope === "home" ? (
                      <Home size={14} aria-hidden="true" />
                    ) : (
                      <HardDrive size={14} aria-hidden="true" />
                    ))}
                  {i === 0
                    ? scope === "root"
                      ? "/"
                      : scope === "home"
                        ? `Home (${auth.username})`
                        : rootName
                    : basename(path)}
                </button>
              </span>
            ))}
          </nav>
        )}
        <label className="fm-filter">
          <Search size={14} aria-hidden="true" />
          <input
            ref={filterRef}
            aria-label="Filter this folder"
            placeholder="Filter"
            value={filter}
            onChange={(e) => setFilter(e.target.value)}
            onKeyDown={(e) => {
              if (e.key === "Escape") {
                e.preventDefault();
                setFilter("");
                listRef.current?.focus({ preventScroll: true });
              } else if (e.key === "Enter" || e.key === "ArrowDown") {
                e.preventDefault();
                if (names.length) selectOnly(names[0]);
                listRef.current?.focus({ preventScroll: true });
              }
            }}
          />
          {filter && (
            <button
              type="button"
              aria-label="Clear filter"
              onClick={() => setFilter("")}
            >
              <X size={13} />
            </button>
          )}
        </label>
        <div className="fm-views" role="radiogroup" aria-label="View">
          {VIEWS.map(([mode, label, Icon], i) => (
            <button
              key={mode}
              type="button"
              role="radio"
              aria-checked={prefs.view === mode}
              aria-label={`${label} view`}
              title={`${label} (Alt+${i + 1})`}
              onClick={() => setPrefs({ view: mode })}
            >
              <Icon size={15} />
            </button>
          ))}
        </div>
        <div className="fm-tools">
          <Button
            variant="ghost"
            size="sm"
            aria-label={
              prefs.showHidden ? "Hide hidden files" : "Show hidden files"
            }
            aria-pressed={prefs.showHidden}
            title="Hidden files (Ctrl+H)"
            onClick={() => setPrefs({ showHidden: !prefs.showHidden })}
          >
            {prefs.showHidden ? <Eye size={16} /> : <EyeOff size={16} />}
          </Button>
          <Button
            variant="ghost"
            size="sm"
            aria-label="Preview pane"
            aria-pressed={prefs.showPreview}
            title="Preview (Space)"
            onClick={() => setPrefs({ showPreview: !prefs.showPreview })}
          >
            <PanelRight size={16} />
          </Button>
          <Button
            variant="ghost"
            size="sm"
            aria-label="Refresh"
            title="Refresh (F5)"
            onClick={() => void refresh()}
          >
            <RefreshCw
              size={16}
              className={q.isFetching || working ? "spin" : undefined}
            />
          </Button>
          <Button
            variant="ghost"
            size="sm"
            aria-label="Keyboard shortcuts"
            title="Keyboard shortcuts (?)"
            onClick={() => setShortcuts(true)}
          >
            <Keyboard size={16} />
          </Button>
          {scope === "managed" && (
            <Button
              variant="outline"
              size="sm"
              onClick={() => setRevisionTarget({ dir })}
            >
              <History size={15} />
              Folder revisions
            </Button>
          )}
          {canWrite && (
            <>
              {clipboard && (
                <Button
                  variant="outline"
                  size="sm"
                  title="Paste copied or cut items into this folder (Ctrl+V)"
                  onClick={() => paste()}
                >
                  <ClipboardPaste size={15} />
                  Paste
                </Button>
              )}
              <Button
                variant="outline"
                size="sm"
                onClick={() => uploadRef.current?.click()}
              >
                <Upload size={15} />
                Upload
              </Button>
              <Button variant="outline" size="sm" onClick={newFolder}>
                <FolderPlus size={15} />
                New folder
              </Button>
              <Button size="sm" onClick={newFile}>
                <FilePlus size={15} />
                New file
              </Button>
            </>
          )}
          <input
            ref={uploadRef}
            type="file"
            multiple
            hidden
            aria-label="Files to upload"
            onChange={(e) => {
              const picked = [...(e.target.files ?? [])];
              e.target.value = "";
              void upload(picked, dir);
            }}
          />
        </div>
      </div>
      {problem && (
        <Notice kind="error">
          <span className="fm-problem">{problem}</span>
          <button
            type="button"
            className="text-button"
            aria-label="Dismiss"
            onClick={() => setProblem("")}
          >
            ×
          </button>
        </Notice>
      )}
      {q.data?.truncated && (
        <Notice>
          This folder has more than 2,000 entries; only the first 2,000 are
          shown.
        </Notice>
      )}
      <div className={`fm-body${prefs.showPreview ? " with-preview" : ""}`}>
        <nav className="fm-sidebar" aria-label="Places">
          <h3>Places</h3>
          {isRoot ? (
            <>
              <button
                type="button"
                aria-current={
                  scope === "root" && dir === ROOT ? "location" : undefined
                }
                onClick={() => switchScope("root", ROOT)}
                {...(scope === "root" ? folderDrop(ROOT) : {})}
              >
                <HardDrive size={15} />
                <span>System root (/)</span>
              </button>
              <button
                type="button"
                aria-current={
                  scope === "root" && dir === "root" ? "location" : undefined
                }
                onClick={() => switchScope("root", "root")}
                {...(scope === "root" ? folderDrop("root") : {})}
              >
                <Home size={15} />
                <span>Root home (/root)</span>
              </button>
            </>
          ) : (
            <button
              type="button"
              aria-current={
                scope === "home" && dir === ROOT ? "location" : undefined
              }
              onClick={() => switchScope("home")}
              {...(scope === "home" ? folderDrop(ROOT) : {})}
            >
              <Home size={15} />
              <span>Home ({auth.username})</span>
            </button>
          )}
          <button
            type="button"
            aria-current={
              scope === "managed" && dir === ROOT ? "location" : undefined
            }
            onClick={() => switchScope("managed")}
            {...(scope === "managed" ? folderDrop(ROOT) : {})}
          >
            <HardDrive size={15} />
            <span>Managed files</span>
          </button>
          {prefs.pins.filter((p) =>
            isRoot ? p.scope !== "home" : p.scope !== "root",
          ).length > 0 && <h3>Pinned</h3>}
          {prefs.pins
            .filter((p) => (isRoot ? p.scope !== "home" : p.scope !== "root"))
            .map((pin) => (
              <div key={`${pin.scope}:${pin.path}`} className="fm-pin">
                <button
                  type="button"
                  title={`${pin.scope}: /${pin.path}`}
                  aria-current={
                    scope === pin.scope && dir === pin.path
                      ? "location"
                      : undefined
                  }
                  onClick={() => switchScope(pin.scope, pin.path)}
                  {...(scope === pin.scope ? folderDrop(pin.path) : {})}
                >
                  <Pin size={15} />
                  <span>{basename(pin.path)}</span>
                </button>
                <button
                  type="button"
                  className="fm-unpin"
                  aria-label={`Unpin ${basename(pin.path)}`}
                  onClick={() => togglePin(pin.path, pin.scope)}
                >
                  <PinOff size={13} />
                </button>
              </div>
            ))}
          {clipboard && (
            <div className="fm-clipboard" role="status">
              <strong>{clipboard.mode === "cut" ? "Cut" : "Copied"}</strong>
              <span>
                {clipboard.paths.length === 1
                  ? basename(clipboard.paths[0])
                  : `${clipboard.paths.length} items`}
              </span>
              <button
                type="button"
                className="text-button"
                onClick={() => setClipboard(null)}
              >
                Clear
              </button>
            </div>
          )}
        </nav>
        <section
          className={`fm-view view-${prefs.view}${uploadHover ? " uploading" : ""}`}
          aria-label="Files"
          {...surfaceDrag}
        >
          {q.isPending ? (
            <Loading />
          ) : q.error ? (
            <div className="fm-view-error">
              {isNonAdminFileRestriction ? (
                <Notice>
                  <strong>
                    Administrator access required for{" "}
                    {scope === "home" ? "Home folder" : "File manager"}
                  </strong>
                  <p>
                    {scope === "home" ? (
                      <>
                        Browsing <code>Home ({auth.username})</code> requires
                        server administrator access, and{" "}
                        <code>{auth.username}</code> is not a member of the{" "}
                        <code>{auth.admin_group ?? "sudo"}</code> group. You can
                        still browse <strong>Managed files</strong> if
                        permitted.
                      </>
                    ) : (
                      <>
                        Browsing server files requires administrator access, and{" "}
                        <code>{auth.username}</code> is not a member of the{" "}
                        <code>{auth.admin_group ?? "sudo"}</code> group. Ask a
                        server administrator to grant access if needed.
                      </>
                    )}
                  </p>
                </Notice>
              ) : (
                <Failure error={q.error} retry={() => void q.refetch()} />
              )}
              <div className="row-actions">
                {!(
                  q.error instanceof ApiError &&
                  q.error.code === "administrative_access_required" &&
                  !auth.can_administer
                ) && (
                  <Button variant="outline" onClick={() => navigate(ROOT)}>
                    Go to{" "}
                    {scope === "root"
                      ? "/"
                      : scope === "home"
                        ? `Home (${auth.username})`
                        : rootName}
                  </Button>
                )}
                {(scope === "home" || scope === "root") && (
                  <Button
                    variant="outline"
                    onClick={() => switchScope("managed")}
                  >
                    Open Managed files
                  </Button>
                )}
              </div>
            </div>
          ) : (
            <>
              {prefs.view === "list" && (
                <ListView
                  {...viewProps}
                  sort={prefs.sort}
                  onSort={(key: SortKey) =>
                    setPrefs({
                      sort: {
                        key,
                        descending:
                          prefs.sort.key === key
                            ? !prefs.sort.descending
                            : false,
                      },
                    })
                  }
                />
              )}
              {prefs.view === "icons" && <IconsView {...viewProps} />}
              {prefs.view === "columns" && (
                <ColumnsView
                  {...viewProps}
                  scope={scope}
                  ancestors={ancestry(dir)}
                  showHidden={prefs.showHidden}
                  onActivate={(folder, name) => navigate(folder, { name })}
                />
              )}
              {!rows.length && (
                <div className="fm-empty" aria-live="polite">
                  {filter
                    ? `Nothing in this folder matches “${filter}”.`
                    : entries.length < (q.data?.entries.length ?? 0)
                      ? "Only hidden files here. Press Ctrl+H to show them."
                      : canWrite
                        ? "This folder is empty. Drop files here to upload them."
                        : "This folder is empty."}
                </div>
              )}
            </>
          )}
          {uploadHover && (
            <div className="fm-drop-hint" aria-hidden="true">
              <Upload size={28} />
              Drop to upload to {describeFolder(dir)} (up to 1 MiB per file)
            </div>
          )}
        </section>
        {prefs.showPreview && (
          <PreviewPanel
            dir={dir}
            scope={scope}
            entries={focusEntries}
            owner={owners.user}
            group={owners.group}
            canWrite={canWrite}
            onOpen={open}
            onEdit={(entry) =>
              setEditor({ path: join(dir, entry.name), isNew: false })
            }
            onHistory={
              scope === "managed"
                ? (entry) =>
                    setRevisionTarget(
                      entry.directory
                        ? { dir: join(dir, entry.name) }
                        : { path: join(dir, entry.name) },
                    )
                : undefined
            }
          />
        )}
      </div>
      <footer className="fm-status" aria-live="polite">
        <span>
          {folders} {folders === 1 ? "folder" : "folders"},{" "}
          {entries.length - folders}{" "}
          {entries.length - folders === 1 ? "file" : "files"}
          {filter && ` · ${rows.length} shown`}
        </span>
        {selection.length > 0 && (
          <span>
            {selection.length} selected
            {selectedSize > 0 && ` (${bytes(selectedSize)})`}
          </span>
        )}
        {working > 0 && <span>Working…</span>}
        <span
          className="fm-status-root"
          title={
            scope === "root"
              ? "System root filesystem (/)"
              : "Every path is confined to this directory"
          }
        >
          <code>
            {q.data?.root
              ? dir === ROOT
                ? q.data.root
                : `${q.data.root.replace(/\/$/, "")}/${dir}`
              : ""}
          </code>
        </span>
      </footer>
      {menu && (
        <ContextMenu
          x={menu.x}
          y={menu.y}
          label={menu.name ? `Actions for ${menu.name}` : "Folder actions"}
          items={
            menu.name && byName.has(menu.name)
              ? itemMenu(menu.name)
              : backgroundMenu()
          }
          onClose={closeMenu}
        />
      )}
      <EditorDialog
        target={editor}
        scope={scope}
        canWrite={canWrite}
        reloadKey={editorReloadKey}
        onHistory={
          scope === "managed" ? (t) => setRevisionTarget(t) : undefined
        }
        onClose={() => setEditor(null)}
        onSaved={(path) => {
          notify(`Saved ${basename(path)}.`);
          void refresh();
        }}
      />
      <RevisionDialog
        target={scope === "managed" ? revisionTarget : null}
        canWrite={canWrite}
        existingPaths={scope === "managed" ? existingPaths : undefined}
        onClose={() => setRevisionTarget(null)}
        onRestored={(restoredPath) => {
          notify(`Restored ${basename(restoredPath)}.`);
          void refresh();
          if (editor?.path === restoredPath) setEditorReloadKey((k) => k + 1);
        }}
      />
      <NameDialog request={nameRequest} onClose={() => setNameRequest(null)} />
      <DeleteDialog
        paths={deletePaths}
        onClose={() => {
          setDeletePaths(null);
          listRef.current?.focus({ preventScroll: true });
        }}
        onDelete={remove}
      />
      <ReplaceDialog
        names={replace?.names ?? null}
        onAnswer={(yes) => {
          replace?.resolve(yes);
          setReplace(null);
        }}
      />
      <ModeDialog
        target={modeTarget}
        scope={scope}
        onClose={() => setModeTarget(null)}
      />
      <OwnerDialog
        target={ownerTarget}
        scope={scope}
        onClose={() => setOwnerTarget(null)}
      />
      <AclDialog
        path={aclTarget?.path ?? null}
        isDirectory={aclTarget?.isDirectory}
        scope={scope}
        onClose={() => setAclTarget(null)}
      />
      <ShortcutsDialog open={shortcuts} onClose={() => setShortcuts(false)} />
    </div>
  );
}
