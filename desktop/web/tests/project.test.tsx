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
import { SettingsFrame } from "@/features/settings/SettingsFrame";
import type { SettingsPageId } from "@/features/settings/navigation";
import { dirOf, joinDirAndFile, withProjectExtension } from "@/features/projects/paths";
import { ProjectSaveBar } from "@/features/projects/ProjectSaveBar";
import { WindowControls } from "@/components/workbench/WindowControls";
import { MessageViewer } from "@/components/workbench/MessageViewer";
import { ko } from "@/lib/i18n";
import { PreferencesProvider, usePreferences } from "@/lib/preferences";
import type { ProjectSessionDto, ProjectStartupInfoDto } from "@/bridge/types";

const win = vi.hoisted(() => ({
  native: false,
  close: vi.fn(async () => {}),
  destroy: vi.fn(async () => {}),
  isMaximized: vi.fn(async () => false),
  onResized: vi.fn(async () => () => {}),
  onCloseRequested: vi.fn(async (_handler: (e: { preventDefault(): void }) => Promise<void>) => () => {}),
}));
vi.mock("@/bridge/window", () => ({ loadCurrentWindow: async () => win, syncNativeWindowTheme: vi.fn() }));
vi.mock("@/bridge/runtime", () => ({ isTauri: () => win.native }));
vi.mock("@/bridge/client", () => ({
  isTauri: () => win.native,
  backend: {
    getSettings: vi.fn(async () => ({})),
    setSetting: vi.fn(async () => {}),
    projectSave: vi.fn(),
    projectSaveAs: vi.fn(),
    projectStartupInfo: vi.fn(),
    projectOpenDisk: vi.fn(),
    projectRemoveRecent: vi.fn(),
    projectCreateDisk: vi.fn(),
    projectPickFile: vi.fn(),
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
const input = (id: string) => document.getElementById(id) as HTMLInputElement;
const typeText = async (el: HTMLInputElement, value: string) => act(async () => {
  Object.getOwnPropertyDescriptor(HTMLInputElement.prototype, "value")!.set!.call(el, value);
  el.dispatchEvent(new Event("input", {bubbles: true}));
});
const key = async (el: Element, key: string, init: KeyboardEventInit = {}) => {
  const event = new KeyboardEvent("keydown", {key, bubbles: true, cancelable: true, ...init});
  await act(async () => { el.dispatchEvent(event); });
  return event;
};
const button = (text: string) => [...document.querySelectorAll("button")].find(b => b.textContent === text)!;
const closeButton = () => document.querySelector<HTMLButtonElement>(`button[aria-label="${ko["window.close"]}"]`)!;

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
  return <>
    <WindowControls onRequestClose={api.requestClose} />
    <ProjectSaveAsDialog open={api.saveAsOpen} onOpenChange={api.changeSaveAs} defaultDir="/test"
      initialName="A" initialAutoSave={false} onSave={api.saveAs} />
    <ProjectLeaveDialog {...api.prompt} />
  </>;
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

it("asks before closing a temporary project even before any edits are tracked", async () => {
  win.native = true;
  const temp = {...disk, mode: "temporary" as const, filePath: null, autoSave: false};
  await render(<Harness text="" initial={temp} />);
  await click(closeButton());
  expect(document.body.textContent).toContain(ko["project.saveBeforeClose"]);
  expect(win.close).not.toHaveBeenCalled();
  expect(win.destroy).not.toHaveBeenCalled();
  await click(button(ko["common.cancel"]));
  expect(win.destroy).not.toHaveBeenCalled();
  await vi.waitFor(() => expect(win.onCloseRequested).toHaveBeenCalledOnce());
  const event = {preventDefault: vi.fn()};
  await act(async () => { void win.onCloseRequested.mock.calls[0][0](event); });
  expect(event.preventDefault).toHaveBeenCalledOnce();
  expect(document.body.textContent).toContain(ko["project.saveBeforeClose"]);
  await click(button(ko["project.discardAndClose"]));
  expect(win.destroy).toHaveBeenCalledOnce();
  expect(backend.projectSave).not.toHaveBeenCalled();
  expect(backend.projectSaveAs).not.toHaveBeenCalled();
});

it("keeps X from closing a temporary project until Save As succeeds", async () => {
  win.native = true;
  const temp = {...disk, mode: "temporary" as const, filePath: null, autoSave: false, dirty: true};
  await render(<Harness text="draft" initial={temp} />);
  await click(closeButton());
  await click(button(ko["project.save"]));
  await click(button(ko["common.cancel"]));
  expect(win.destroy).not.toHaveBeenCalled();
  await click(closeButton());
  await click(button(ko["project.save"]));
  vi.mocked(backend.projectSaveAs).mockRejectedValueOnce(new Error("disk full")).mockResolvedValueOnce(result);
  await click(button(ko["project.saveNow"]));
  expect(document.querySelector('[role="alert"]')?.textContent).toContain("disk full");
  expect(win.destroy).not.toHaveBeenCalled();
  await click(button(ko["project.saveNow"]));
  expect(backend.projectSaveAs).toHaveBeenLastCalledWith("A", "/test/A.rsuite", false, {text: "draft"}, false);
  expect(win.destroy).toHaveBeenCalledOnce();
});

it("waits for a manual save on X and ignores a simultaneous system close", async () => {
  win.native = true;
  await render(<Harness text="before" initial={{...disk, autoSave: false}} />);
  await render(<Harness text="after" />);
  await vi.waitFor(() => expect(win.onCloseRequested).toHaveBeenCalledOnce());
  await click(closeButton());
  const event = {preventDefault: vi.fn()};
  await act(async () => win.onCloseRequested.mock.calls[0][0](event));
  expect(event.preventDefault).toHaveBeenCalledOnce();
  expect(document.querySelectorAll('[role="dialog"]')).toHaveLength(1);
  expect(win.destroy).not.toHaveBeenCalled();
  await click(button(ko["project.save"]));
  expect(backend.projectSave).toHaveBeenCalledExactlyOnceWith({text: "after"});
  expect(backend.projectSave).toHaveBeenCalledBefore(win.destroy);
  expect(win.destroy).toHaveBeenCalledOnce();
});

it("closes a clean file without asking or saving again", async () => {
  win.native = true;
  await render(<Harness text="saved" initial={{...disk, autoSave: false}} />);
  await click(closeButton());
  expect(document.querySelector('[role="dialog"]')).toBeNull();
  expect(backend.projectSave).not.toHaveBeenCalled();
  expect(win.destroy).toHaveBeenCalledOnce();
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

it("shows the active save state in the title bar and prevents duplicate saves", async () => {
  const save = vi.fn();
  const bar = (session: ProjectSessionDto, saving = false) =>
    <ProjectSaveBar session={session} saving={saving} onSave={save} />;
  const status = () => document.querySelector('[role="status"]')!.textContent;
  await render(bar({...disk, mode: "temporary", filePath: null, autoSave: false}));
  expect(status()).toBe(ko["project.noFile"]);
  await click(button(ko["project.saveToFile"]));
  expect(save).toHaveBeenCalledOnce();
  await render(bar({...disk, dirty: true}));
  expect(status()).toBe(ko["project.unsavedChanges"]);
  await render(bar(disk, true));
  expect(status()).toBe(ko["project.saving"]);
  await click(button(ko["project.save"]));
  expect(save).toHaveBeenCalledOnce();
  await render(bar({...disk, lastSavedAt: "12:34"}));
  expect(status()).toContain("12:34");
  await click(button(ko["project.save"]));
  expect(save).toHaveBeenCalledTimes(2);
});

it("only offers auto-save for files and describes how each recent list opens projects", async () => {
  await render(<ProjectStartupScreen startupInfo={startup} dark={false}
    onToggleTheme={vi.fn()} onOpen={async request => { await request(); }} />);
  const modes = document.querySelectorAll<HTMLButtonElement>('[role="radio"]');
  const autoSave = () => document.querySelector<HTMLButtonElement>('[role="switch"]');
  const text = () => document.body.textContent;
  expect(text()).toContain(ko["project.temporaryHintTitle"]);
  expect(autoSave()).toBeNull();
  expect(text()).toContain(ko["project.quickResumeAuto"]);
  expect(text()).not.toContain(ko["project.enterHint"]);
  await click(modes[1]);
  expect(text()).not.toContain(ko["project.enterHint"]);
  expect(autoSave()?.getAttribute("aria-checked")).toBe("true");
  await click(autoSave()!);
  await click(modes[2]);
  expect(text()).toContain(ko["project.enterHint"]);
  expect(autoSave()?.getAttribute("aria-checked")).toBe("false");
  await click(modes[0]);
  expect(autoSave()).toBeNull();
  expect(text()).toContain(ko["project.quickResumeManual"]);
  await click(document.querySelector<HTMLButtonElement>('button:has([title="A.rsuite"])')!);
  expect(backend.projectOpenDisk).toHaveBeenCalledExactlyOnceWith("A.rsuite", false, false);
});

it("keeps the display name when the folder changes and respects a custom file name", async () => {
  const screen = (info: ProjectStartupInfoDto) => <ProjectStartupScreen startupInfo={info} dark={false}
    onToggleTheme={vi.fn()} onOpen={async request => { await request(); }} />;
  await render(screen(startup));
  const modes = document.querySelectorAll<HTMLButtonElement>('[role="radio"]');
  await click(modes[1]);
  const name = input("rs-new-project-name");
  const path = input("rs-new-project-file");
  await typeText(name, "서울 여행 기록");
  expect(path.value).toBe("/test/서울-여행-기록.rsuite");
  await typeText(path, "/문서/서울-여행-기록.rsuite");
  expect(name.value).toBe("서울 여행 기록");
  await typeText(path, "/문서/trip-04.rsuite");
  await typeText(name, "서울 출장 기록");
  await click(modes[0]);
  await render(screen({...startup, defaultDir: "/late", defaultProjectName: "late"}));
  await click(modes[1]);
  expect(input("rs-new-project-file").value).toBe("/문서/trip-04.rsuite");
  await click(button(ko["project.createDiskCta"]));
  expect(backend.projectCreateDisk).toHaveBeenCalledExactlyOnceWith(
    "서울 출장 기록", "/문서/trip-04.rsuite", true, false,
  );
});

it("preserves Save As edits through browsing and resets suggestions on reopening", async () => {
  const save = vi.fn();
  const dialog = (open: boolean) => <ProjectSaveAsDialog open={open} initialName="A" defaultDir="/test"
    initialAutoSave={false} onSave={save} onOpenChange={vi.fn()} />;
  await render(dialog(true));
  const name = input("rs-saveas-name");
  const path = input("rs-saveas-file");
  await typeText(name, "서울 여행 기록");
  await typeText(path, "/문서/trip.v2.rsuite");
  expect(name.value).toBe("서울 여행 기록");
  vi.mocked(backend.projectPickFile).mockResolvedValueOnce(null).mockResolvedValueOnce("/other/custom");
  await click(button(ko["project.browse"]));
  expect(path.value).toBe("/문서/trip.v2.rsuite");
  expect(backend.projectPickFile).toHaveBeenCalledWith("save", "trip.v2", "/문서");
  await click(button(ko["project.browse"]));
  expect(name.value).toBe("서울 여행 기록");
  await typeText(name, "출장 기록");
  expect(path.value).toBe("/other/custom.rsuite");
  await click(button(ko["project.saveNow"]));
  expect(save).toHaveBeenCalledExactlyOnceWith("출장 기록", "/other/custom.rsuite", false, false);
  await render(dialog(false));
  await render(dialog(true));
  expect(input("rs-saveas-name").value).toBe("A");
  await typeText(input("rs-saveas-name"), "Daily check");
  expect(input("rs-saveas-file").value).toBe("/test/Daily-check.rsuite");
  await typeText(input("rs-saveas-file"), "");
  await typeText(input("rs-saveas-name"), "Edited name");
  expect(input("rs-saveas-file").value).toBe("");
  expect(button(ko["project.saveNow"]).disabled).toBe(true);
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

it("guards the original file while Save As is open, including the auto-save timer", async () => {
  vi.useFakeTimers();
  await render(<Harness text="a" />);
  await render(<Harness text="b" />);
  await act(async () => api.changeSaveAs(true));
  await act(async () => api.save());
  await act(async () => { await vi.advanceTimersByTimeAsync(31_000); });
  expect(backend.projectSave).not.toHaveBeenCalled();
  expect(session?.dirty).toBe(true);
  await act(async () => api.changeSaveAs(false));
  await act(async () => api.save());
  expect(backend.projectSave).toHaveBeenCalledExactlyOnceWith({ text: "b" });
});

it("sends the last auto-save edit on pagehide before the debounce, only once", async () => {
  await render(<Harness text="old" />);
  await render(<Harness text="last" />);
  await act(async () => { window.dispatchEvent(new Event("pagehide")); });
  await render(null);
  expect(backend.projectSyncWorkspace).toHaveBeenCalledExactlyOnceWith({ text: "last" });
});

it("leaves an unchanged file without resetting its save time", async () => {
  await render(<Harness text="unchanged" />);
  const request = vi.fn(async () => result);
  await act(async () => api.open(request));
  expect(backend.projectSave).not.toHaveBeenCalled();
  expect(request).toHaveBeenCalledOnce();
});

it("suggests a separate file for a copy and leaves the name editable", async () => {
  await render(<ProjectSaveAsDialog open initialName="봄" defaultDir="/test"
    sourcePath="/test/봄.rsuite" initialAutoSave={false} onSave={vi.fn()} onOpenChange={vi.fn()} />);
  expect(input("rs-saveas-file").value).toBe("/test/봄-사본.rsuite");
  await typeText(input("rs-saveas-name"), "여름");
  expect(input("rs-saveas-file").value).toBe("/test/여름.rsuite");
});

it("keeps document shortcuts out of modal dialogs", async () => {
  const save = vi.fn(), saveAs = vi.fn();
  function Probe() {
    useProjectShortcuts(true, save, saveAs);
    return <div role="dialog"><input id="field" /></div>;
  }
  await render(<Probe />);
  await key(input("field"), "s", {metaKey: true});
  await key(input("field"), "s", {ctrlKey: true, shiftKey: true});
  expect(save).not.toHaveBeenCalled();
  expect(saveAs).not.toHaveBeenCalled();
});

it("preserves roots, UNC paths, dots and mixed-case extensions", () => {
  expect(dirOf("/봄.rsuite", "/default")).toBe("/");
  expect(joinDirAndFile("/", "봄.rsuite")).toBe("/봄.rsuite");
  expect(dirOf("D:\\file.rsuite", "default")).toBe("D:/");
  expect(dirOf("\\\\?\\UNC\\host\\dir\\file.rsuite", "default")).toBe("//host/dir");
  expect(withProjectExtension("봄.RSUITE")).toBe("봄.RSUITE");
  expect(withProjectExtension("봄.JSON")).toBe("봄.JSON");
  expect(withProjectExtension("봄.v2")).toBe("봄.v2.rsuite");
});

it("keeps filtered settings content in sync and resets the search on close", async () => {
  function Settings({open}: {open: boolean}) {
    const [selected, select] = React.useState<SettingsPageId>("ui.display");
    return <SettingsFrame open={open} onOpenChange={vi.fn()} selected={selected} onSelect={select}>
      <span id="page">{selected}</span>
    </SettingsFrame>;
  }
  await render(<Settings open />);
  const query = () => document.querySelector<HTMLInputElement>('input[type="search"]')!;
  await typeText(query(), "hotkeys");
  expect(document.getElementById("page")?.textContent).toBe("ui.hotkeys");
  await typeText(query(), "zz-no-match-zz");
  expect(document.getElementById("page")).toBeNull();
  expect(document.body.textContent).toContain(ko["settings.emptySearch"]);
  await render(<Settings open={false}/>);
  await render(<Settings open />);
  expect(query().value).toBe("");
  await click(button(ko["settings.project"]));
  expect(document.getElementById("page")?.textContent).not.toMatch(/^ui\./);
  expect(document.querySelectorAll('[aria-current="page"]')).toHaveLength(1);
});

it("uses the file's save preference on quick resume and when navigating recent files", async () => {
  const info = {...startup, recentProjects: startup.recentProjects.map((item, idx) => ({
    ...item, autoSave: idx === 1,
  }))};
  await render(<ProjectStartupScreen startupInfo={info} dark={false}
    onToggleTheme={vi.fn()} onOpen={async request => { await request(); }} />);
  await click(document.querySelector<HTMLButtonElement>('button:has([title="A.rsuite"])')!);
  expect(backend.projectOpenDisk).toHaveBeenLastCalledWith("A.rsuite", false, false);
  await click(document.querySelectorAll<HTMLButtonElement>('[role="radio"]')[2]);
  const toggle = document.querySelector<HTMLButtonElement>('[role="switch"]')!;
  expect(toggle.getAttribute("aria-checked")).toBe("false");
  const rows = document.querySelectorAll<HTMLTableRowElement>("tbody tr");
  await key(rows[1], "Enter");
  expect(backend.projectOpenDisk).toHaveBeenLastCalledWith("B.rsuite", true, false);
  expect(toggle.getAttribute("aria-checked")).toBe("true");
  await click(toggle);
  await key(rows[1], "Enter");
  expect(backend.projectOpenDisk).toHaveBeenLastCalledWith("B.rsuite", false, false);
});

it("keeps a copy in the source directory when the global default differs", async () => {
  await render(<ProjectSaveAsDialog open initialName="봄" defaultDir="/default"
    sourcePath="/other/봄.rsuite" initialAutoSave={false} onSave={vi.fn()} onOpenChange={vi.fn()} />);
  expect(input("rs-saveas-file").value).toBe("/other/봄-사본.rsuite");
});

it("does not write a second time when switching during a successful save", async () => {
  await render(<Harness text="before" />);
  await render(<Harness text="edited" />);
  const request = vi.fn(async () => result);
  await act(async () => { await Promise.all([api.save(), api.open(request)]); });
  expect(backend.projectSave).toHaveBeenCalledOnce();
  expect(request).toHaveBeenCalledOnce();
});

it("keeps the recent list visible and reports a failed removal until retry", async () => {
  vi.mocked(backend.projectRemoveRecent).mockRejectedValueOnce("read only").mockResolvedValueOnce(startup.recentProjects.slice(1));
  await render(<ProjectStartupScreen startupInfo={startup} dark={false}
    onToggleTheme={vi.fn()} onOpen={vi.fn()} />);
  await click(document.querySelectorAll<HTMLButtonElement>('[role="radio"]')[2]);
  const remove = () => document.querySelector<HTMLButtonElement>("tbody tr button")!;
  await click(remove());
  expect(document.querySelector('[role="alert"]')?.textContent).toContain("read only");
  expect(input("rs-open-project-file").value).toBe("A.rsuite");
  await click(remove());
  expect(document.querySelector('[role="alert"]')).toBeNull();
  expect(input("rs-open-project-file").value).toBe("B.rsuite");
});

it("reports unreadable recents while retaining the startup directory", async () => {
  vi.mocked(backend.projectStartupInfo).mockResolvedValueOnce({...startup, recentProjects: [], recentProjectsError: "unreadable list"});
  function Launcher() {
    const { startupInfo, startupError } = useProjectSession();
    return <ProjectStartupScreen startupInfo={startupInfo} startupError={startupError}
      dark={false} onToggleTheme={vi.fn()} onOpen={vi.fn()} />;
  }
  await render(<Launcher />);
  expect(document.querySelector('[role="alert"]')?.textContent).toContain("unreadable list");
  await click(document.querySelectorAll<HTMLButtonElement>('[role="radio"]')[1]);
  expect(input("rs-new-project-file").value).toBe("/test/day.rsuite");
});

it("does not report a failed save if only the recent list refresh failed", async () => {
  vi.mocked(backend.projectStartupInfo).mockRejectedValueOnce(new Error("recent files unavailable"));
  await render(<Harness text="before" />);
  await render(<Harness text="edited" />);
  await act(async () => api.save());
  expect(session?.dirty).toBe(false);
  expect(api.prompt.open).toBe(false);
  expect(notify).toHaveBeenCalledWith("project", "recent files unavailable");
});

it("prevents deferred edits from targeting a new project's reused note IDs", async () => {
  function ActiveProject({ epoch }: { epoch: number }) {
    const snapshot = React.useCallback(() => ({ epoch }), [epoch]);
    const [session, setSession] = React.useState<ProjectSessionDto | null>(disk);
    api = useProjectPersistence({
      ready: true, epoch, session, snapshot, setSession, notify, setRecents: vi.fn(), opened: vi.fn(),
    });
    return null;
  }
  await render(<ActiveProject epoch={1} />);
  const first = api.canEditProject;
  expect(first()).toBe(true);
  let resolve!: (value: typeof result) => void;
  const opening = api.open(() => new Promise<typeof result>(done => { resolve = done; }));
  expect(first()).toBe(false);
  await act(async () => { resolve(result); await opening; });
  await render(<ActiveProject epoch={2} />);
  expect(first()).toBe(false);
  expect(api.canEditProject()).toBe(true);
});

it("explains a damaged project index without losing access to the launcher", async () => {
  await render(<ProjectStartupScreen startupInfo={startup} startupError="Invalid recent projects file recent.json"
    dark={false} onToggleTheme={vi.fn()} onOpen={vi.fn()} />);
  expect(document.querySelector('[role="alert"]')?.textContent).toContain(ko["project.recentsUnavailable"]);
  expect(document.querySelector("button:enabled")).toBeTruthy();
});

it("can retry reading and writing preferences without making another edit", async () => {
  let prefs!: ReturnType<typeof usePreferences>;
  function Screen() {
    prefs = usePreferences();
    return <SettingsFrame open onOpenChange={vi.fn()} selected="ui.display" onSelect={vi.fn()}>
      <span>test</span>
    </SettingsFrame>;
  }
  vi.mocked(backend.getSettings).mockRejectedValueOnce(new Error("read failed"));
  await render(<PreferencesProvider><Screen /></PreferencesProvider>);
  expect(document.querySelector('[role="alert"]')?.textContent).toContain(ko["settings.readError"]);
  vi.mocked(backend.getSettings).mockResolvedValueOnce({ "ui.colorTheme": "nord" });
  await act(async () => button(ko["settings.retrySync"]).click());
  expect(prefs.prefs.colorTheme).toBe("nord");
  expect(backend.setSetting).not.toHaveBeenCalled();
  vi.mocked(backend.setSetting).mockRejectedValueOnce(new Error("write failed"));
  await act(async () => prefs.updatePrefs({ uiFontSize: 18 }));
  expect(document.querySelector('[role="alert"]')?.textContent).toContain(ko["settings.writeError"]);
  await act(async () => button(ko["settings.retrySync"]).click());
  expect(document.querySelector('[role="alert"]')).toBeNull();
  expect(backend.setSetting).toHaveBeenCalledTimes(2);
  expect(JSON.parse(vi.mocked(backend.setSetting).mock.calls.at(-1)![1])).toMatchObject({
    colorTheme: "nord", uiFontSize: 18,
  });
});
