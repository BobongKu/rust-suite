import type {
  HttpEntry,
  OrganizerItemDto,
  ProjectOpenResultDto,
  ProjectSessionDto,
  ProjectStartupInfoDto,
  RecentProjectDto,
  ScopeRuleDto,
  WsFrameItem,
} from "./types";

const PREVIEW_RECENTS_KEY = "rustsuite.preview.recents.v1";
const PREVIEW_PROJECTS_KEY = "rustsuite.preview.projects.v1";

interface PreviewStoredProject {
  name: string;
  filePath: string;
  entries: HttpEntry[];
  wsFrames: WsFrameItem[];
  scopeRules: ScopeRuleDto[];
  organizerItems: OrganizerItemDto[];
  workspaceState: Record<string, unknown> | null;
  updatedAt: number;
}

export function formatPreviewClock(ms: number): string {
  const d = new Date(ms);
  const pad = (n: number) => String(n).padStart(2, "0");
  return `${pad(d.getHours())}:${pad(d.getMinutes())}:${pad(d.getSeconds())}`;
}

function formatPreviewDateTime(ms: number): string {
  const d = new Date(ms);
  const pad = (n: number) => String(n).padStart(2, "0");
  return `${d.getFullYear()}-${pad(d.getMonth() + 1)}-${pad(d.getDate())} ${pad(d.getHours())}:${pad(d.getMinutes())}`;
}

// Each preview workbench owns its in-memory session. Only explicit saves write the project map.
export function createPreviewProjects(demoEntries: HttpEntry[]) {
  const data: Pick<PreviewStoredProject, "entries" | "wsFrames" | "scopeRules" | "organizerItems"> = {
    entries: [...demoEntries],
    wsFrames: [],
    organizerItems: [],
    scopeRules: [
      {
        id: "sc-1",
        enabled: true,
        kind: "include",
        prefix: "https://api.openbank.test",
        includeSubdomains: true,
      },
    ],
  };

  function defaultPreviewProjectName(): string {
    const d = new Date();
    const pad = (n: number) => String(n).padStart(2, "0");
    const base = `rust-suite-${d.getFullYear()}-${pad(d.getMonth() + 1)}-${pad(d.getDate())}`;
    const files = loadPreviewProjectsMap();
    let name = base;
    for (let i = 2; files[`/Users/demo/RustSuiteProjects/${name}.rsuite`]; i++) {
      name = `${base}-${i}`;
    }
    return name;
  }

  function normalizePreviewPath(rawPath: string): string {
    const trimmed = rawPath.trim();
    if (!trimmed) throw new Error("Project file path cannot be empty.");
    return trimmed.includes(".") ? trimmed : `${trimmed}.rsuite`;
  }

  function loadPreviewProjectsMap(): Record<string, PreviewStoredProject> {
    try {
      const raw = window.localStorage.getItem(PREVIEW_PROJECTS_KEY);
      if (raw) return JSON.parse(raw) as Record<string, PreviewStoredProject>;
    } catch {
      /* ignore */
    }
    const now = Date.now();
    return {
      "/Users/demo/RustSuiteProjects/openbank-api-audit.rsuite": {
        name: "openbank-api-audit",
        filePath: "/Users/demo/RustSuiteProjects/openbank-api-audit.rsuite",
        entries: [...demoEntries],
        wsFrames: [],
        scopeRules: [...data.scopeRules],
        organizerItems: [...data.organizerItems],
        workspaceState: null,
        updatedAt: now - 3600 * 1000 * 2,
      },
      "/Users/demo/RustSuiteProjects/staging-auth-review.rsuite": {
        name: "staging-auth-review",
        filePath: "/Users/demo/RustSuiteProjects/staging-auth-review.rsuite",
        entries: demoEntries.slice(0, 3),
        wsFrames: [],
        scopeRules: [...data.scopeRules],
        organizerItems: [],
        workspaceState: null,
        updatedAt: now - 3600 * 1000 * 26,
      },
    };
  }

  function savePreviewProjectsMap(map: Record<string, PreviewStoredProject>): void {
    try {
      window.localStorage.setItem(PREVIEW_PROJECTS_KEY, JSON.stringify(map));
    } catch {
      /* ignore */
    }
  }

  function loadPreviewRecents(): RecentProjectDto[] {
    try {
      const raw = window.localStorage.getItem(PREVIEW_RECENTS_KEY);
      if (raw) {
        const parsed = JSON.parse(raw) as RecentProjectDto[];
        if (Array.isArray(parsed)) return parsed;
      }
    } catch {
      /* ignore */
    }
    const map = loadPreviewProjectsMap();
    return Object.values(map)
      .sort((a, b) => b.updatedAt - a.updatedAt)
      .map((p) => ({
        name: p.name,
        filePath: p.filePath,
        lastAccessedMs: p.updatedAt,
        lastAccessedLabel: formatPreviewDateTime(p.updatedAt),
        fileSizeBytes: Math.max(4096, JSON.stringify(p).length),
        entryCount: p.entries.length,
        exists: true,
      }));
  }

  function savePreviewRecents(list: RecentProjectDto[]): void {
    try {
      window.localStorage.setItem(PREVIEW_RECENTS_KEY, JSON.stringify(list));
    } catch {
      /* ignore */
    }
  }

  let previewWorkspaceState: Record<string, unknown> | null = null;
  let previewSession: ProjectSessionDto = {
    mode: "temporary",
    name: "Temporary project",
    filePath: null,
    autoSave: false,
    dirty: false,
    lastSavedAt: null,
    entryCount: demoEntries.length,
    wsCount: 0,
    organizerCount: 0,
    fileSizeBytes: 0,
  };

  function recordPreviewRecent(name: string, filePath: string, entryCount: number, size: number): RecentProjectDto[] {
    const now = Date.now();
    const next = [
      {
        name,
        filePath,
        lastAccessedMs: now,
        lastAccessedLabel: formatPreviewDateTime(now),
        fileSizeBytes: size,
        entryCount,
        exists: true,
      },
      ...loadPreviewRecents().filter((r) => r.filePath !== filePath),
    ].slice(0, 20);
    savePreviewRecents(next);
    return next;
  }

  function previewProjectStartupInfo(): ProjectStartupInfoDto {
    return {
      defaultDir: "/Users/demo/RustSuiteProjects",
      defaultProjectName: defaultPreviewProjectName(),
      currentSession: {
        ...previewSession,
        entryCount: data.entries.length,
        wsCount: data.wsFrames.length,
        organizerCount: data.organizerItems.length,
      },
      recentProjects: loadPreviewRecents(),
    };
  }

  function previewStartTemporary(_pauseIntercept: boolean): ProjectOpenResultDto {
    data.entries = [...demoEntries];
    data.wsFrames = [];
    previewWorkspaceState = null;
    previewSession = {
      mode: "temporary",
      name: "Temporary project",
      filePath: null,
      autoSave: false,
      dirty: false,
      lastSavedAt: null,
      entryCount: data.entries.length,
      wsCount: data.wsFrames.length,
      organizerCount: data.organizerItems.length,
      fileSizeBytes: 0,
    };
    return {
      session: { ...previewSession },
      workspaceState: null,
      recentProjects: loadPreviewRecents(),
    };
  }

  function previewCreateDisk(
    name: string,
    filePath: string,
    autoSave: boolean,
    _pauseIntercept: boolean,
  ): ProjectOpenResultDto {
    const normalized = normalizePreviewPath(filePath);
    if (loadPreviewProjectsMap()[normalized]) throw new Error("PROJECT_FILE_EXISTS");
    const displayName = name.trim() || normalized.split("/").pop()?.replace(/\.[^.]+$/, "") || "Untitled";
    data.entries = [...demoEntries];
    data.wsFrames = [];
    const now = Date.now();
    const stored: PreviewStoredProject = {
      name: displayName,
      filePath: normalized,
      entries: [...data.entries],
      wsFrames: [...data.wsFrames],
      scopeRules: [...data.scopeRules],
      organizerItems: [...data.organizerItems],
      workspaceState: null,
      updatedAt: now,
    };
    const map = loadPreviewProjectsMap();
    map[normalized] = stored;
    savePreviewProjectsMap(map);
    const size = JSON.stringify(stored).length;
    const recents = recordPreviewRecent(displayName, normalized, stored.entries.length, size);
    previewWorkspaceState = null;
    previewSession = {
      mode: "disk",
      name: displayName,
      filePath: normalized,
      autoSave,
      dirty: false,
      lastSavedAt: formatPreviewClock(now),
      entryCount: stored.entries.length,
      wsCount: stored.wsFrames.length,
      organizerCount: stored.organizerItems.length,
      fileSizeBytes: size,
    };
    return {
      session: { ...previewSession },
      workspaceState: null,
      recentProjects: recents,
    };
  }

  function previewOpenDisk(
    filePath: string,
    autoSave: boolean,
    _pauseIntercept: boolean,
  ): ProjectOpenResultDto {
    const normalized = normalizePreviewPath(filePath);
    const map = loadPreviewProjectsMap();
    const stored = map[normalized];
    if (!stored) {
      throw new Error(`Project file not found: ${normalized}`);
    }
    data.entries = [...stored.entries];
    data.wsFrames = [...stored.wsFrames];
    data.scopeRules = [...stored.scopeRules];
    data.organizerItems = [...stored.organizerItems];
    previewWorkspaceState = stored.workspaceState;
    const size = JSON.stringify(stored).length;
    const recents = recordPreviewRecent(stored.name, normalized, stored.entries.length, size);
    previewSession = {
      mode: "disk",
      name: stored.name,
      filePath: normalized,
      autoSave,
      dirty: false,
      lastSavedAt: formatPreviewClock(stored.updatedAt),
      entryCount: stored.entries.length,
      wsCount: stored.wsFrames.length,
      organizerCount: stored.organizerItems.length,
      fileSizeBytes: size,
    };
    return {
      session: { ...previewSession },
      workspaceState: stored.workspaceState,
      recentProjects: recents,
    };
  }

  function previewSave(workspaceState: Record<string, unknown> | null): ProjectSessionDto {
    if (previewSession.mode !== "disk" || !previewSession.filePath) {
      throw new Error("Temporary project has no disk file yet. Use Save As.");
    }
    if (workspaceState !== null) {
      previewWorkspaceState = workspaceState;
    }
    const now = Date.now();
    const stored: PreviewStoredProject = {
      name: previewSession.name,
      filePath: previewSession.filePath,
      entries: [...data.entries],
      wsFrames: [...data.wsFrames],
      scopeRules: [...data.scopeRules],
      organizerItems: [...data.organizerItems],
      workspaceState: previewWorkspaceState,
      updatedAt: now,
    };
    const map = loadPreviewProjectsMap();
    map[previewSession.filePath] = stored;
    savePreviewProjectsMap(map);
    const size = JSON.stringify(stored).length;
    recordPreviewRecent(stored.name, stored.filePath, stored.entries.length, size);
    previewSession = {
      ...previewSession,
      dirty: false,
      lastSavedAt: formatPreviewClock(now),
      entryCount: stored.entries.length,
      wsCount: stored.wsFrames.length,
      organizerCount: stored.organizerItems.length,
      fileSizeBytes: size,
    };
    return { ...previewSession };
  }

  function previewSaveAs(
    name: string,
    filePath: string,
    autoSave: boolean,
    workspaceState: Record<string, unknown> | null,
    overwrite: boolean,
  ): ProjectOpenResultDto {
    const normalized = normalizePreviewPath(filePath);
    if (!overwrite && normalized !== previewSession.filePath && loadPreviewProjectsMap()[normalized]) {
      throw new Error("PROJECT_FILE_EXISTS");
    }
    const displayName = name.trim() || normalized.split("/").pop()?.replace(/\.[^.]+$/, "") || "Untitled";
    if (workspaceState !== null) {
      previewWorkspaceState = workspaceState;
    }
    const now = Date.now();
    const stored: PreviewStoredProject = {
      name: displayName,
      filePath: normalized,
      entries: [...data.entries],
      wsFrames: [...data.wsFrames],
      scopeRules: [...data.scopeRules],
      organizerItems: [...data.organizerItems],
      workspaceState: previewWorkspaceState,
      updatedAt: now,
    };
    const map = loadPreviewProjectsMap();
    map[normalized] = stored;
    savePreviewProjectsMap(map);
    const size = JSON.stringify(stored).length;
    const recents = recordPreviewRecent(displayName, normalized, stored.entries.length, size);
    previewSession = {
      mode: "disk",
      name: displayName,
      filePath: normalized,
      autoSave,
      dirty: false,
      lastSavedAt: formatPreviewClock(now),
      entryCount: stored.entries.length,
      wsCount: stored.wsFrames.length,
      organizerCount: stored.organizerItems.length,
      fileSizeBytes: size,
    };
    return {
      session: { ...previewSession },
      workspaceState: previewWorkspaceState,
      recentProjects: recents,
    };
  }

  function syncWorkspace(workspaceState: Record<string, unknown>) {
    previewWorkspaceState = workspaceState;
    previewSession = { ...previewSession, dirty: true };
  }

  function removeRecent(filePath: string) {
    const next = loadPreviewRecents().filter((r) => r.filePath !== filePath);
    savePreviewRecents(next);
    return next;
  }

  return {
    data,
    startupInfo: previewProjectStartupInfo,
    startTemporary: previewStartTemporary,
    createDisk: previewCreateDisk,
    openDisk: previewOpenDisk,
    save: previewSave,
    saveAs: previewSaveAs,
    syncWorkspace,
    removeRecent,
  };
}

export type PreviewProjects = ReturnType<typeof createPreviewProjects>;
