import * as React from "react";
import { projectErrorMessage } from "./errors";
import { backend } from "@/bridge/client";
import type { ProjectOpenResultDto, ProjectSessionDto, RecentProjectDto } from "@/bridge/types";
import { useI18n } from "@/lib/i18n";
import { useWindowClose } from "./useWindowClose";

export type Choice = "save" | "discard" | "cancel";
type LeaveReason = "switch" | "close";
type Snapshot = () => Record<string, unknown>;

interface Options {
  ready: boolean;
  epoch: number;
  session: ProjectSessionDto | null;
  snapshot: Snapshot;
  setSession: React.Dispatch<React.SetStateAction<ProjectSessionDto | null>>;
  setRecents: (recents: RecentProjectDto[]) => void;
  opened: (result: ProjectOpenResultDto) => void;
  notify: (source: string, message: string) => void;
}

export function useProjectPersistence(options: Options) {
  const { ready, epoch, snapshot, setSession, notify } = options;
  const { t } = useI18n();
  const [saving, setSaving] = React.useState(false);
  const [saveAsOpen, setSaveAsOpen] = React.useState(false);
  const [promptReason, setPromptReason] = React.useState<LeaveReason | null>(null);
  const [error, setError] = React.useState("");
  const latest = React.useRef(options);
  const lastSaved = React.useRef(snapshot);
  const activeEpoch = React.useRef(epoch);
  const synced = React.useRef(snapshot);
  const leaving = React.useRef(false);
  const pendingSave = React.useRef<Promise<ProjectSessionDto | null> | null>(null);
  const saveRevision = React.useRef(0);
  const choice = React.useRef<((value: Choice) => void) | null>(null);
  const promote = React.useRef<((saved: boolean) => void) | null>(null);

  React.useLayoutEffect(() => {
    latest.current = options;
  });

  // A WebView can leave before the debounce fires. Normal window closes
  // await persist() below, while page teardown can only send a final snapshot.
  React.useEffect(() => {
    const syncBeforeExit = () => {
      const current = latest.current;
      if (!current.ready || current.session?.mode !== "disk" || !current.session.autoSave ||
          current.epoch !== activeEpoch.current || current.snapshot === lastSaved.current ||
          current.snapshot === synced.current || leaving.current) return;
      const version = current.snapshot;
      synced.current = version;
      void backend.projectSyncWorkspace(version()).catch(err => current.notify("project", String(err)));
    };
    window.addEventListener("pagehide", syncBeforeExit);
    return () => {
      window.removeEventListener("pagehide", syncBeforeExit);
      syncBeforeExit();
    };
  }, []);

  // A memoized snapshot builder identifies the exact edit included in a save.
  // A later edit must stay dirty even if the first save completes afterwards.
  React.useEffect(() => {
    if (!ready || activeEpoch.current !== epoch) {
      activeEpoch.current = epoch;
      lastSaved.current = snapshot;
      return;
    }
    if (lastSaved.current === snapshot) return;
    setSession(prev => prev && !prev.dirty ? { ...prev, dirty: true } : prev);
    const timer = window.setTimeout(() => {
      if (lastSaved.current === snapshot || leaving.current || latest.current.epoch !== epoch) return;
      void backend.projectSyncWorkspace(snapshot()).then(() => {
        if (latest.current.snapshot === snapshot) synced.current = snapshot;
      }).catch(err => notify("project", String(err)));
    }, 900);
    return () => window.clearTimeout(timer);
  }, [ready, epoch, snapshot, setSession, notify]);

  const persist = React.useCallback((as?: {name: string; path: string; autoSave: boolean; overwrite: boolean}) => {
    if (pendingSave.current) return Promise.reject(new Error(t("project.saving")));
    const { snapshot: version, session } = latest.current;
    saveRevision.current++;
    setSaving(true);
    const save = async () => {
      const result = as
        ? await backend.projectSaveAs(as.name, as.path, as.autoSave, version(), as.overwrite)
        : { session: await backend.projectSave(version()), recentProjects: null };
      lastSaved.current = version;
      setSession(prev => ({
        ...result.session,
        dirty: latest.current.snapshot !== version || (prev !== session && !!prev?.dirty),
      }));
      if (result.recentProjects) latest.current.setRecents(result.recentProjects);
      setError("");
      return session;
    };
    pendingSave.current = save().finally(() => {
      pendingSave.current = null;
      setSaving(false);
    });
    return pendingSave.current;
  }, [setSession, t]);

  const showError = React.useCallback((err: unknown) => {
    const message = projectErrorMessage(err, t);
    notify("project", message);
    setError(message);
  }, [notify, t]);

  React.useEffect(() => {
    if (!ready) return;
    const timer = window.setInterval(() => {
      const cur = latest.current.session;
      if (cur?.mode !== "disk" || !cur.autoSave || !cur.dirty || leaving.current || pendingSave.current || saveAsOpen) return;
      void persist().catch(showError);
    }, 30000);
    return () => window.clearInterval(timer);
  }, [ready, epoch, persist, showError, saveAsOpen]);

  const save = React.useCallback(async () => {
    if (saveAsOpen || leaving.current || pendingSave.current) return;
    if (latest.current.session?.mode !== "disk") {
      setSaveAsOpen(true);
      return;
    }
    const savedEpoch = latest.current.epoch;
    try {
      await persist();
    } catch (err) {
      showError(err);
      return;
    }
    notify("project", t("project.saved"));
    const revision = saveRevision.current;
    try {
      const info = await backend.projectStartupInfo();
      if (latest.current.epoch === savedEpoch && saveRevision.current === revision) {
        if (info.recentProjectsError) notify("project", projectErrorMessage(info.recentProjectsError, t));
        else latest.current.setRecents(info.recentProjects);
      }
    } catch (err) {
      // A metadata refresh failure cannot invalidate a completed write.
      notify("project", err instanceof Error ? err.message : String(err));
    }
  }, [notify, persist, saveAsOpen, showError, t]);

  const saveAs = async (name: string, path: string, autoSave: boolean, overwrite: boolean) => {
    await persist({ name, path, autoSave, overwrite });
    notify("project", t("project.saved"));
    promote.current?.(true);
    promote.current = null;
  };

  const changeSaveAs = React.useCallback((open: boolean) => {
    if (!open) {
      promote.current?.(false);
      promote.current = null;
    }
    setSaveAsOpen(open);
  }, []);

  const answer = (value: Choice) => {
    setError("");
    setPromptReason(null);
    choice.current?.(value);
    choice.current = null;
  };

  // One gate for the switcher, recent menu and native window close.
  const leave = React.useCallback(async (proceed: () => Promise<void>, reason: LeaveReason) => {
    if (leaving.current || saveAsOpen) return false;
    leaving.current = true;
    try {
      const savedSession = pendingSave.current ? await pendingSave.current : null;
      const { session: cur } = latest.current;
      // React may still expose the dirty session used by the completed save.
      const unsaved = (cur?.dirty && cur !== savedSession) || lastSaved.current !== latest.current.snapshot;
      if (cur?.mode === "disk" && cur.autoSave) {
        if (unsaved) await persist();
      } else if (cur && (unsaved || (reason === "close" && cur.mode === "temporary"))) {
        const action = await new Promise<Choice>(resolve => {
          choice.current = resolve;
          setPromptReason(reason);
        });
        if (action === "cancel") return false;
        if (action === "save") {
          if (cur.mode === "temporary") {
            const saved = await new Promise<boolean>(resolve => {
              promote.current = resolve;
              setSaveAsOpen(true);
            });
            if (!saved) return false;
          } else {
            await persist();
          }
        }
        if (action === "discard") {
          await proceed();
          return true;
        }
      }
      if (lastSaved.current !== latest.current.snapshot) throw new Error(t("project.editedDuringSave"));
      await proceed();
      return true;
    } finally {
      leaving.current = false;
    }
  }, [persist, saveAsOpen, t]);

  const open = React.useCallback(async (request: () => Promise<ProjectOpenResultDto>) => {
    const proceed = async () => latest.current.opened(await request());
    if (!latest.current.ready) return proceed();
    await leave(proceed, "switch");
  }, [leave]);

  const requestClose = useWindowClose(ready, proceed => leave(proceed, "close"), showError);

  const prompt = { open: !!promptReason || !!error, closing: promptReason === "close", error, onAnswer: answer };
  const canEditProject = React.useCallback(
    () => !leaving.current && latest.current.epoch === epoch, [epoch],
  );
  return { open, requestClose, save, saving, saveAs, saveAsOpen, changeSaveAs, prompt, showError, canEditProject };
}
