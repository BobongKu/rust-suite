// @vitest-environment jsdom
import { afterEach, expect, it, vi } from "vitest";
import { createProjectApi } from "@/bridge/projectApi";
import { createPreviewProjects } from "@/bridge/previewProjects";
import { baseNameNoExt, dirOf, joinDirAndFile, sanitizeFileSlug, withProjectExtension } from "@/features/projects/paths";

const invoke = vi.hoisted(() => vi.fn());
vi.mock("@tauri-apps/api/core", () => ({ invoke }));

afterEach(() => {
  delete window.__TAURI_INTERNALS__;
  invoke.mockReset();
  localStorage.clear();
});

it("keeps each preview session separate and reopens only saved workspace state", async () => {
  const first = createProjectApi(createPreviewProjects([]));
  await first.projectStartTemporary(false);
  await first.projectSyncWorkspace({ tab: "one" });
  const saved = await first.projectSaveAs("One", "/demo/one.rsuite", true);
  expect(saved.session.dirty).toBe(false);
  await first.projectSyncWorkspace({ tab: "two" });

  const second = createProjectApi(createPreviewProjects([]));
  expect((await second.projectStartupInfo()).currentSession.mode).toBe("temporary");
  const opened = await second.projectOpenDisk("/demo/one.rsuite", true, false);
  expect(opened.workspaceState).toEqual({ tab: "one" });
  expect((await first.projectStartupInfo()).currentSession.dirty).toBe(true);
  await expect(second.projectCreateDisk("Dupe", "/demo/one.rsuite", true, false))
    .rejects.toThrow("PROJECT_FILE_EXISTS");
  expect(invoke).not.toHaveBeenCalled();
});

it("preserves the native command names, null defaults and overwrite flag", async () => {
  window.__TAURI_INTERNALS__ = {};
  const api = createProjectApi(createPreviewProjects([]));
  await api.projectSaveAs("A", "/demo/A.rsuite", false);
  expect(invoke).toHaveBeenLastCalledWith("project_save_as", {
    name: "A", filePath: "/demo/A.rsuite", autoSave: false, overwrite: false, workspaceState: null,
  });
  await api.projectPickFile("save");
  expect(invoke).toHaveBeenLastCalledWith("project_pick_file", {
    mode: "save", defaultName: null, defaultDir: null,
  });
  expect(localStorage.length).toBe(0);
});

it("shares naming rules between the launcher and Save As", () => {
  const path = "\\\\?\\UNC\\share\\team\\한글.v1.rsuite";
  expect(baseNameNoExt(path)).toBe("한글.v1");
  expect(dirOf(path, "/fallback")).toBe("//share/team");
  expect(joinDirAndFile("/projects/", sanitizeFileSlug("분기 1/2"))).toBe("/projects/분기-1-2");
  expect(withProjectExtension("legacy.json")).toBe("legacy.json");
  expect(withProjectExtension("name.rsuite")).toBe("name.rsuite");
  expect(withProjectExtension("name")).toBe("name.rsuite");
});

it("confirms same-file replacement and remembers recent save preferences in preview", async () => {
  const api = createProjectApi(createPreviewProjects([]));
  const first = await api.projectCreateDisk("A", "/v.2/notes", false, false);
  const path = "/v.2/notes.rsuite";
  expect(first.session.filePath).toBe(path);
  expect(first.recentProjects[0].autoSave).toBe(false);
  await expect(api.projectSaveAs("A", path, true, { text: "cancel" })).rejects.toThrow("PROJECT_FILE_EXISTS");
  const confirmed = await api.projectSaveAs("A", path, true, { text: "ok" }, true);
  expect(confirmed.recentProjects[0].autoSave).toBe(true);
  await api.projectStartTemporary(false);
  const reopened = await api.projectOpenDisk(path, false, false);
  expect(reopened.workspaceState).toEqual({ text: "ok" });
  expect(reopened.recentProjects[0].autoSave).toBe(false);
});

it("preserves the original workspace on a failed copy and allows a retry", async () => {
  const api = createProjectApi(createPreviewProjects([]));
  await api.projectSaveAs("One", "/one", false, { text: "one" });
  await api.projectSyncWorkspace({ text: "unsaved" });
  const write = vi.spyOn(Storage.prototype, "setItem").mockImplementationOnce(() => {
    throw new Error("storage full");
  });
  try {
    await expect(api.projectSaveAs("Two", "/two", true, { text: "two" })).rejects.toThrow("storage full");
  } finally {
    write.mockRestore();
  }
  expect((await api.projectStartupInfo()).currentSession).toMatchObject({ name: "One", dirty: true });
  await api.projectSave();
  expect((await api.projectOpenDisk("/one", false, false)).workspaceState).toEqual({ text: "unsaved" });
  await expect(api.projectOpenDisk("/two", false, false)).rejects.toThrow("Project file not found");
});

it("refuses to overwrite unreadable preview data", async () => {
  const key = "rustsuite.preview.projects.v1";
  localStorage.setItem(key, "{");
  const api = createProjectApi(createPreviewProjects([]));
  await expect(api.projectCreateDisk("One", "/one", false, false)).rejects.toThrow();
  expect(localStorage.getItem(key)).toBe("{");
});

it("joins Windows default directories without mixing trailing separators", () => {
  expect(joinDirAndFile("D:\\", "봄.rsuite")).toBe("D:/봄.rsuite");
  expect(joinDirAndFile("\\\\?\\UNC\\host\\folder\\", "봄.rsuite")).toBe("//host/folder/봄.rsuite");
});

it("preserves unreadable recents and can still save and reopen the project", async () => {
  const key = "rustsuite.preview.recents.v1";
  localStorage.setItem(key, "{");
  const api = createProjectApi(createPreviewProjects([]));
  expect((await api.projectStartupInfo()).recentProjectsError).toBeTruthy();
  await api.projectSaveAs("One", "/one", true, { text: "saved" });
  await expect(api.projectRemoveRecent("/one")).rejects.toThrow();
  expect(localStorage.getItem(key)).toBe("{");
  expect((await api.projectOpenDisk("/one", false, false)).workspaceState).toEqual({ text: "saved" });
});

it("does not create a hidden project when a folder is entered", async () => {
  const api = createProjectApi(createPreviewProjects([]));
  await expect(api.projectCreateDisk("One", "/folder/", false, false)).rejects.toThrow("file name");
  await expect(api.projectSaveAs("One", "D:\\folder\\", true)).rejects.toThrow("file name");
  expect(localStorage.length).toBe(0);
});

it("keeps the saved copy and retries a failed recents write without resurrecting removed files", async () => {
  const api = createProjectApi(createPreviewProjects([]));
  await api.projectSaveAs("A", "/a", true, { text: "original" });
  await api.projectRemoveRecent("/Users/demo/RustSuiteProjects/openbank-api-audit.rsuite");
  const key = "rustsuite.preview.recents.v1";
  const oldList = localStorage.getItem(key);
  const original = Storage.prototype.setItem;
  const writes = vi.spyOn(Storage.prototype, "setItem").mockImplementation(function (this: Storage, name, value) {
    if (name === key) throw new Error("recent list full");
    original.call(this, name, value);
  });
  try {
    const result = await api.projectSaveAs("B", "/b", false, { text: "copy" });
    expect(writes).toHaveBeenCalledTimes(2);
    expect(result.session).toMatchObject({ name: "B", dirty: false, autoSave: false });
    expect(result.recentProjects[0]).toMatchObject({ name: "B", autoSave: false });
    expect(localStorage.getItem(key)).toBe(oldList);
    const info = await api.projectStartupInfo();
    expect(info.recentProjectsError).toContain("recent list full");
    expect(info.recentProjects).toEqual(result.recentProjects);
    expect(info.currentSession).toEqual(result.session);
    await expect(api.projectRemoveRecent("/b.rsuite")).rejects.toThrow("recent list full");
    expect((await api.projectStartupInfo()).recentProjects).toEqual(result.recentProjects);
  } finally {
    writes.mockRestore();
  }
  await api.projectCreateDisk("C", "/c", true, false);
  expect((await api.projectStartupInfo()).recentProjectsError).toBeUndefined();
  const reopened = createProjectApi(createPreviewProjects([]));
  const recents = (await reopened.projectStartupInfo()).recentProjects;
  expect(recents.slice(0, 3).map(item => item.name)).toEqual(["C", "B", "A"]);
  expect(recents.some(item => item.name === "openbank-api-audit")).toBe(false);
  expect((await reopened.projectOpenDisk("/b", false, false)).workspaceState).toEqual({ text: "copy" });
});

it.each(["~", "D:", "/draft/bad\0name", "/draft/..", "/draft/."])(
  "rejects an invalid project file %j without changing the active project", async path => {
    const api = createProjectApi(createPreviewProjects([]));
    await api.projectCreateDisk("A", "/a", true, false);
    await api.projectSyncWorkspace({ text: "edited" });
    const before = await api.projectStartupInfo();
    await expect(api.projectSaveAs("B", path, false)).rejects.toThrow("file name");
    await expect(api.projectCreateDisk("B", path, false, false)).rejects.toThrow("file name");
    expect(await api.projectStartupInfo()).toEqual(before);
  },
);

it("uses just the leaf name for a Windows project path when the display name is blank", async () => {
  const api = createProjectApi(createPreviewProjects([]));
  const created = await api.projectCreateDisk(" ", "D:\\기록\\봄.v2.rsuite", false, false);
  expect(created.session.name).toBe("봄.v2");
  const copy = await api.projectSaveAs("", "D:\\다른 폴더\\여름", false);
  expect(copy.recentProjects[0].name).toBe("여름");
});

it("rejects an incomplete stored project before changing the current workspace", async () => {
  const api = createProjectApi(createPreviewProjects([]));
  await api.projectCreateDisk("A", "/a", true, false);
  await api.projectSyncWorkspace({ text: "edited" });
  const before = await api.projectStartupInfo();
  const key = "rustsuite.preview.projects.v1";
  const map = JSON.parse(localStorage.getItem(key)!);
  map["/bad.rsuite"] = { name: "broken", filePath: "/bad.rsuite", entries: [null] };
  localStorage.setItem(key, JSON.stringify(map));
  await expect(api.projectOpenDisk("/bad", false, false)).rejects.toThrow("Invalid project");
  expect((await api.projectStartupInfo()).currentSession).toEqual(before.currentSession);
  await api.projectSave();
  expect((await api.projectOpenDisk("/a", false, false)).workspaceState).toEqual({ text: "edited" });
});

it("retains an ordinary failed save as a dirty draft and retries it without changing the original first", async () => {
  const api = createProjectApi(createPreviewProjects([]));
  const saved = await api.projectSaveAs("A", "/a", false, { text: "original" });
  const files = localStorage.getItem("rustsuite.preview.projects.v1");
  const write = vi.spyOn(Storage.prototype, "setItem").mockImplementationOnce(() => {
    throw new Error("storage full");
  });
  try {
    await expect(api.projectSave({ text: "latest" })).rejects.toThrow("storage full");
  } finally {
    write.mockRestore();
  }
  const info = await api.projectStartupInfo();
  expect(info.currentSession).toEqual({ ...saved.session, dirty: true });
  expect(info.recentProjects).toEqual(saved.recentProjects);
  expect(localStorage.getItem("rustsuite.preview.projects.v1")).toBe(files);
  expect((await api.projectSave()).dirty).toBe(false);
  expect((await api.projectOpenDisk("/a", false, false)).workspaceState).toEqual({ text: "latest" });
});
