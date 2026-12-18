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
