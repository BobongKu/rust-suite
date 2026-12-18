import type {
  ProjectOpenResultDto,
  ProjectSessionDto,
  ProjectStartupInfoDto,
  RecentProjectDto,
} from "./types";
import { isTauri, tauriInvoke } from "./runtime";
import type { PreviewProjects } from "./previewProjects";

export function createProjectApi(preview: PreviewProjects) {
  return {
    async projectStartupInfo(): Promise<ProjectStartupInfoDto> {
      if (isTauri()) return tauriInvoke("project_startup_info");
      return preview.startupInfo();
    },

    async projectStartTemporary(pauseIntercept: boolean): Promise<ProjectOpenResultDto> {
      if (isTauri()) return tauriInvoke("project_start_temporary", { pauseIntercept });
      return preview.startTemporary(pauseIntercept);
    },

    async projectCreateDisk(
      name: string,
      filePath: string,
      autoSave: boolean,
      pauseIntercept: boolean,
    ): Promise<ProjectOpenResultDto> {
      if (isTauri()) {
        return tauriInvoke("project_create_disk", { name, filePath, autoSave, pauseIntercept });
      }
      return preview.createDisk(name, filePath, autoSave, pauseIntercept);
    },

    async projectOpenDisk(
      filePath: string,
      autoSave: boolean,
      pauseIntercept: boolean,
    ): Promise<ProjectOpenResultDto> {
      if (isTauri()) {
        return tauriInvoke("project_open_disk", { filePath, autoSave, pauseIntercept });
      }
      return preview.openDisk(filePath, autoSave, pauseIntercept);
    },

    async projectSave(workspaceState?: Record<string, unknown> | null): Promise<ProjectSessionDto> {
      if (isTauri()) return tauriInvoke("project_save", { workspaceState: workspaceState ?? null });
      return preview.save(workspaceState ?? null);
    },

    async projectSaveAs(
      name: string,
      filePath: string,
      autoSave: boolean,
      workspaceState?: Record<string, unknown> | null,
      overwrite = false,
    ): Promise<ProjectOpenResultDto> {
      if (isTauri()) {
        return tauriInvoke("project_save_as", {
          name,
          filePath,
          autoSave,
          overwrite,
          workspaceState: workspaceState ?? null,
        });
      }
      return preview.saveAs(name, filePath, autoSave, workspaceState ?? null, overwrite);
    },

    async projectSyncWorkspace(workspaceState: Record<string, unknown>): Promise<void> {
      if (isTauri()) return tauriInvoke("project_sync_workspace", { workspaceState });
      preview.syncWorkspace(workspaceState);
    },

    async projectRemoveRecent(filePath: string): Promise<RecentProjectDto[]> {
      if (isTauri()) return tauriInvoke("project_remove_recent", { filePath });
      return preview.removeRecent(filePath);
    },

    async projectPickFile(
      mode: "open" | "save",
      defaultName?: string,
      defaultDir?: string,
    ): Promise<string | null> {
      if (isTauri()) {
        return tauriInvoke("project_pick_file", {
          mode,
          defaultName: defaultName ?? null,
          defaultDir: defaultDir ?? null,
        });
      }
      return null;
    },
  };
}
