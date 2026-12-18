// @vitest-environment jsdom
import * as React from "react";
import { act } from "react";
import { createRoot, type Root } from "react-dom/client";
import { afterEach, beforeEach, expect, it, vi } from "vitest";
import { backend } from "@/bridge/client";
import {
  ProjectStartupScreen,
  ProjectSaveAsDialog,
  ProjectLeaveDialog,
  useProjectPersistence,
  useProjectSession,
  useProjectShortcuts,
} from "@/features/projects";
import { MessageViewer } from "@/components/workbench/MessageViewer";
import { ko } from "@/lib/i18n";
import { PreferencesProvider, usePreferences } from "@/lib/preferences";
import type { ProjectSessionDto, ProjectStartupInfoDto } from "@/bridge/types";

const win = vi.hoisted(() => ({
  native: false,
  destroy: vi.fn(async () => {}),
  onCloseRequested: vi.fn(async (_handler: (e: { preventDefault(): void }) => Promise<void>) => () => {}),
}));
vi.mock("@tauri-apps/api/window", () => ({ getCurrentWindow: () => win }));
vi.mock("@/bridge/runtime", () => ({ isTauri: () => win.native }));
vi.mock("@/bridge/client", () => ({
  isTauri: () => win.native,
  backend: {
    getSettings: vi.fn(async () => ({})),
    setSetting: vi.fn(async () => {}),
    projectSave: vi.fn(),
    projectStartupInfo: vi.fn(),
    projectOpenDisk: vi.fn(),
    projectCreateDisk: vi.fn(),
    projectSyncWorkspace: vi.fn(async () => {}),
  },
}));

const disk: ProjectSessionDto = {
  mode: "disk", name: "A", filePath: "A.rsuite", autoSave: true, dirty: false,
  lastSavedAt: null, entryCount: 0, wsCount: 0, organizerCount: 0, fileSizeBytes: 0,
};
const startup: ProjectStartupInfoDto = {
  currentSession: disk, defaultDir: "/test", defaultProjectName: "day",
  recentProjects: ["A", "B"].map(name => ({
    name, filePath: name + ".rsuite", exists: true, lastAccessedMs: 0,
    lastAccessedLabel: "", entryCount: 0, fileSizeBytes: 0,
  })),
};
const result = {session: disk, workspaceState: null, recentProjects: startup.recentProjects};
let root: Root;
const render = async (child: React.ReactNode) => act(async () => { root.render(child); });
const click = async (el: HTMLElement) => act(async () => { el.click(); });
const key = async (el: Element, key: string, init: KeyboardEventInit = {}) => {
  const event = new KeyboardEvent("keydown", {key, bubbles: true, cancelable: true, ...init});
  await act(async () => { el.dispatchEvent(event); });
  return event;
};
const button = (text: string) => [...document.querySelectorAll("button")].find(b => b.textContent === text)!;

beforeEach(() => {
  vi.stubGlobal("IS_REACT_ACT_ENVIRONMENT", true);
  vi.stubGlobal("ResizeObserver", class { observe() {} unobserve() {} disconnect() {} });
  vi.clearAllMocks();
  win.native = false;
  localStorage.clear();
  const mount = document.createElement("div");
  document.body.appendChild(mount);
  root = createRoot(mount);
  vi.mocked(backend.projectSave).mockResolvedValue(disk);
  vi.mocked(backend.projectStartupInfo).mockResolvedValue(startup);
  vi.mocked(backend.projectOpenDisk).mockResolvedValue(result);
});
afterEach(async () => {
  await act(async () => root.unmount());
  document.body.replaceChildren();
  vi.useRealTimers();
  vi.unstubAllGlobals();
});

const notify = vi.fn();
let api: ReturnType<typeof useProjectPersistence>;
let session: ProjectSessionDto | null;
function Harness({text, initial = disk}: {text: string; initial?: ProjectSessionDto}) {
  const [current, setSession] = React.useState<ProjectSessionDto | null>(initial);
  session = current;
  const snapshot = React.useCallback(() => ({text}), [text]);
  api = useProjectPersistence({
    ready: true, epoch: 1, session, snapshot, setSession, notify, setRecents: vi.fn(), opened: vi.fn(),
  });
  return <ProjectLeaveDialog {...api.prompt} />;
}

it("does not mark an already saved edit dirty when the debounce expires", async () => {
  vi.useFakeTimers();
  await render(<Harness text="before" />);
  await render(<Harness text="after" />);
  expect(session?.dirty).toBe(true);
  await act(async () => api.save());
  await act(async () => { await vi.advanceTimersByTimeAsync(1100); });
  expect(session?.dirty).toBe(false);
  expect(backend.projectSyncWorkspace).not.toHaveBeenCalled();
});

it("preserves edits made while a save is pending", async () => {
  let finish!: (session: ProjectSessionDto) => void;
  vi.mocked(backend.projectSave).mockReturnValueOnce(new Promise(resolve => { finish = resolve; }));
  await render(<Harness text="a" />);
  let saving!: Promise<void>;
  await act(async () => { saving = api.save(); });
  await render(<Harness text="b" />);
  await act(async () => { finish(disk); await saving; });
  expect(session?.dirty).toBe(true);
});

it("saves the latest workspace before switching and stays on failure", async () => {
  await render(<Harness text="before" />);
  await render(<Harness text="after" />);
  const request = vi.fn(async () => result);
  vi.mocked(backend.projectSave).mockRejectedValueOnce(new Error("disk full"));
  await act(async () => { await expect(api.open(request)).rejects.toThrow("disk full"); });
  expect(request).not.toHaveBeenCalled();
  await act(async () => api.open(request));
  expect(backend.projectSave).toHaveBeenLastCalledWith({text:"after"});
  expect(backend.projectSave).toHaveBeenCalledBefore(request);
  expect(request).toHaveBeenCalledOnce();
});

it("lets a user cancel or explicitly discard an unsaved temporary project", async () => {
  const temp = {...disk, mode:"temporary" as const, filePath:null, autoSave:false, dirty:true};
  await render(<Harness text="before" initial={temp}/>);
  const request = vi.fn(async () => result);
  await act(async () => { void api.open(request); });
  await click(button(ko["common.cancel"]));
  expect(request).not.toHaveBeenCalled();
  await act(async () => { void api.open(request); });
  await click(button(ko["project.discard"]));
  expect(request).toHaveBeenCalledOnce();
});

it("blocks native close on write failure and retries with current edits", async () => {
  win.native = true;
  await render(<Harness text="before" />);
  await vi.waitFor(() => expect(win.onCloseRequested).toHaveBeenCalled());
  await render(<Harness text="latest" />);
  const close = win.onCloseRequested.mock.calls[0][0];
  const event = { preventDefault: vi.fn() };
  vi.mocked(backend.projectSave).mockRejectedValueOnce(new Error("disk full"));
  await act(async () => close(event));
  expect(event.preventDefault).toHaveBeenCalled();
  expect(win.destroy).not.toHaveBeenCalled();
  await act(async () => close(event));
  expect(backend.projectSave).toHaveBeenLastCalledWith({text:"latest"});
  expect(win.destroy).toHaveBeenCalledOnce();
});

it("opens only the focused project and ignores Enter during IME composition", async () => {
  await render(<ProjectStartupScreen startupInfo={startup} dark={false}
    onToggleTheme={vi.fn()} onOpen={async request => { await request(); }} />);
  const modes = document.querySelectorAll<HTMLButtonElement>('[role="radio"]');
  await click(modes[1]);
  await key(document.getElementById("rs-new-project-name")!, "Enter", {isComposing: true});
  expect(backend.projectCreateDisk).not.toHaveBeenCalled();
  await click(modes[2]);
  const rows = document.querySelectorAll("tbody tr");
  await key(rows[0], "ArrowDown");
  expect(document.activeElement).toBe(rows[1]);
  await key(rows[1], "Enter");
  expect(backend.projectOpenDisk).toHaveBeenCalledExactlyOnceWith("B.rsuite", true, false);
});

it("requires explicit confirmation before replacing another file", async () => {
  const save = vi.fn().mockRejectedValueOnce("PROJECT_FILE_EXISTS").mockResolvedValueOnce(undefined);
  await render(<ProjectSaveAsDialog open initialName="A" defaultDir="/test"
    initialAutoSave onSave={save} onOpenChange={vi.fn()} />);
  await click(button(ko["project.saveNow"]));
  expect(save).toHaveBeenCalledExactlyOnceWith("A", "/test/A.rsuite", true, false);
  await click(button(ko["project.replace"]));
  expect(save).toHaveBeenLastCalledWith("A", "/test/A.rsuite", true, true);
});

it("separates editor find and save", async () => {
  await render(<MessageViewer title="text" value="example" />);
  const control = document.querySelector("button")!;
  expect((await key(control, "s", {ctrlKey: true})).defaultPrevented).toBe(false);
  expect((await key(control, "f", {ctrlKey: true})).defaultPrevented).toBe(true);
  expect(document.activeElement?.getAttribute("type")).toBe("search");
  expect((await key(control, ",", {ctrlKey: true})).defaultPrevented).toBe(true);
});

it("resets the saved theme and reports a failed preferences write", async () => {
  let prefs!: ReturnType<typeof usePreferences>;
  function Probe() { prefs = usePreferences(); return null; }
  await render(<PreferencesProvider><Probe /></PreferencesProvider>);
  await act(async () => prefs.updatePrefs({colorTheme:"github-light"}));
  await act(async () => prefs.resetPrefs());
  const [, saved] = vi.mocked(backend.setSetting).mock.calls.at(-1)!;
  expect(JSON.parse(saved).colorTheme).toBe("rust-light");
  vi.mocked(backend.setSetting).mockRejectedValueOnce(new Error("disk full"));
  await act(async () => prefs.updatePrefs({language:"en"}));
  expect(prefs.writeError).toBe(true);
});

it("does not switch if a pending manual save fails", async () => {
  let fail!: (error: Error) => void;
  vi.mocked(backend.projectSave).mockReturnValueOnce(new Promise((_, reject) => { fail = reject; }));
  await render(<Harness text="edited" />);
  const request = vi.fn(async () => result);
  let manual!: Promise<void>;
  let switching!: Promise<void>;
  await act(async () => {
    manual = api.save();
    switching = api.open(request);
  });
  await act(async () => {
    fail(new Error("disk full"));
    await manual;
    await expect(switching).rejects.toThrow("disk full");
  });
  expect(request).not.toHaveBeenCalled();
  expect(document.querySelector('[role="dialog"]')?.textContent).toContain("disk full");
});

it("keeps the activated session when old startup metadata arrives later", async () => {
  let finish!: (info: ProjectStartupInfoDto) => void;
  vi.mocked(backend.projectStartupInfo).mockReturnValueOnce(new Promise(resolve => { finish = resolve; }));
  let project!: ReturnType<typeof useProjectSession>;
  function Session() { project = useProjectSession(); return null; }
  await render(<Session />);
  const active = { ...disk, name: "B", filePath: "B.rsuite" };
  await act(async () => project.activate({ ...result, session: active, recentProjects: [] }));
  await act(async () => finish(startup));
  expect(project.sessionReady).toBe(true);
  expect(project.projectEpoch).toBe(1);
  expect(project.projectSession).toEqual(active);
  expect(project.recentProjects).toEqual([]);
});

it("routes save shortcuts only for an active session and cleans up on unmount", async () => {
  const save = vi.fn();
  const saveAs = vi.fn();
  function Shortcuts({ ready }: { ready: boolean }) {
    useProjectShortcuts(ready, save, saveAs);
    return null;
  }
  await render(<Shortcuts ready={false} />);
  await key(document.body, "s", { ctrlKey: true });
  await render(<Shortcuts ready />);
  await key(document.body, "s", { ctrlKey: true, isComposing: true });
  expect(save).not.toHaveBeenCalled();
  await key(document.body, "s", { metaKey: true });
  await key(document.body, "S", { ctrlKey: true, shiftKey: true });
  expect(saveAs).toHaveBeenCalledWith(true);
  await render(null);
  await key(document.body, "s", { ctrlKey: true });
  expect(save).toHaveBeenCalledOnce();
});
