import * as React from "react";
import {
  AlertCircle,
  ArrowRight,
  Clock,
  FilePlus2,
  FolderOpen,
  HardDrive,
  Loader2,
  Zap,
} from "lucide-react";
import { cn } from "@/lib/utils";
import { useI18n } from "@/lib/i18n";
import { formatShortcut } from "@/lib/platform";
import { WindowControls } from "@/components/workbench/WindowControls";
import { isTauri } from "@/bridge/runtime";
import { backend } from "@/bridge/client";
import type { ProjectOpenResultDto, ProjectStartupInfoDto, RecentProjectDto } from "@/bridge/types";
import { Button } from "@/components/ui/button";
import { Badge } from "@/components/ui/badge";
import { Input } from "@/components/ui/input";
import { Switch } from "@/components/ui/switch";
import { Dialog, DialogContent, DialogDescription, DialogTitle } from "@/components/ui/dialog";
import {
  joinDirAndFile,
  baseNameNoExt,
  dirOf,
  sanitizeFileSlug,
  withProjectExtension,
} from "./paths";
import { ProjectLauncherHeader } from "./ProjectLauncherHeader";
import { RecentProjectsTable } from "./RecentProjectsTable";

export type ProjectStartMode = "temporary" | "new" | "open";

interface ProjectStartupScreenProps {
  /** True when launched from inside an active workbench to switch projects. */
  isSwitcher?: boolean;
  startupInfo: ProjectStartupInfoDto | null;
  dark: boolean;
  onToggleTheme: () => void;
  onOpen: (request: () => Promise<ProjectOpenResultDto>) => Promise<void>;
  onRecentsChanged?: (recents: RecentProjectDto[]) => void;
  onCancel?: () => void;
}

export function ProjectStartupScreen({
  isSwitcher = false,
  startupInfo,
  dark,
  onToggleTheme,
  onOpen,
  onRecentsChanged,
  onCancel,
}: ProjectStartupScreenProps) {
  const { t } = useI18n();

  const defaultDir = startupInfo?.defaultDir || "~/RustSuiteProjects";
  const defaultName = startupInfo?.defaultProjectName || "rust-suite-session";

  const [recents, setRecents] = React.useState<RecentProjectDto[]>(
    () => startupInfo?.recentProjects ?? [],
  );
  const [mode, setMode] = React.useState<ProjectStartMode>("temporary");
  const [newName, setNewName] = React.useState(defaultName);
  const [newFile, setNewFile] = React.useState(() =>
    joinDirAndFile(defaultDir, `${defaultName}.rsuite`),
  );
  const [openFile, setOpenFile] = React.useState(
    () => startupInfo?.recentProjects?.find((r) => r.exists)?.filePath ?? "",
  );
  const [autoSave, setAutoSave] = React.useState(true);
  const [pauseIntercept, setPauseIntercept] = React.useState(false);
  const [busy, setBusy] = React.useState(false);
  const [errorMsg, setErrorMsg] = React.useState<string | null>(null);

  const userEditedPathRef = React.useRef(false);

  React.useEffect(() => {
    if (!startupInfo) return;
    setRecents(startupInfo.recentProjects);
    if (!userEditedPathRef.current) {
      setNewName(startupInfo.defaultProjectName);
      setNewFile(
        joinDirAndFile(startupInfo.defaultDir, `${startupInfo.defaultProjectName}.rsuite`),
      );
    }
    setOpenFile((prev) => {
      if (prev) return prev;
      return startupInfo.recentProjects.find((r) => r.exists)?.filePath ?? "";
    });
  }, [startupInfo]);

  const handleNewNameChange = (nextName: string) => {
    userEditedPathRef.current = true;
    setNewName(nextName);
    const parent = dirOf(newFile, defaultDir);
    const slug = sanitizeFileSlug(nextName) || defaultName;
    setNewFile(joinDirAndFile(parent, `${slug}.rsuite`));
    if (errorMsg) setErrorMsg(null);
  };

  const handleNewFileChange = (nextPath: string) => {
    userEditedPathRef.current = true;
    setNewFile(nextPath);
    const stem = baseNameNoExt(nextPath);
    if (stem) setNewName(stem);
    if (errorMsg) setErrorMsg(null);
  };

  const handleBrowseNew = async () => {
    try {
      const picked = await backend.projectPickFile(
        "save",
        sanitizeFileSlug(newName) || defaultName,
        dirOf(newFile, defaultDir),
      );
      if (picked) {
        const normalized = withProjectExtension(picked);
        handleNewFileChange(normalized);
      }
    } catch (err) {
      setErrorMsg(err instanceof Error ? err.message : String(err));
    }
  };

  const handleBrowseOpen = async () => {
    try {
      const picked = await backend.projectPickFile("open", undefined, defaultDir);
      if (picked) {
        setOpenFile(picked);
        setMode("open");
        setErrorMsg(null);
      }
    } catch (err) {
      setErrorMsg(err instanceof Error ? err.message : String(err));
    }
  };

  const handleRemoveRecent = async (filePath: string) => {
    try {
      const updated = await backend.projectRemoveRecent(filePath);
      setRecents(updated);
      onRecentsChanged?.(updated);
      if (openFile === filePath) {
        setOpenFile(updated.find((r) => r.exists)?.filePath ?? "");
      }
    } catch {
      /* ignore */
    }
  };

  const opening = React.useRef(false);
  const runOpen = async (request: () => Promise<ProjectOpenResultDto>) => {
    if (opening.current) return;
    opening.current = true;
    setBusy(true);
    setErrorMsg(null);
    try {
      await onOpen(request);
    } catch (err) {
      const message = err instanceof Error ? err.message : String(err);
      setErrorMsg(message === "PROJECT_FILE_EXISTS" ? t("project.exists") : message);
    } finally {
      opening.current = false;
      setBusy(false);
    }
  };

  const openSpecificPath = (path: string) =>
    runOpen(() => backend.projectOpenDisk(path, autoSave, pauseIntercept));

  const handleSubmit = () => {
    if (mode === "temporary") return runOpen(() => backend.projectStartTemporary(pauseIntercept));
    if (mode === "open") return openSpecificPath(openFile.trim());
    return runOpen(() => backend.projectCreateDisk(
      newName.trim() || baseNameNoExt(newFile), newFile.trim(), autoSave, pauseIntercept,
    ));
  };

  const canSubmit =
    !busy &&
    (mode === "temporary" ||
      (mode === "new" && newFile.trim().length > 0) ||
      (mode === "open" && openFile.trim().length > 0));

  const ctaLabel =
    busy
      ? t("project.opening")
      : mode === "temporary"
        ? t("project.startTempCta")
        : mode === "new"
          ? t("project.createDiskCta")
          : t("project.openDiskCta");

  const cardBody = (
    <div
      className={cn(
        "flex w-full max-w-4xl flex-col overflow-hidden rounded-2xl border border-border bg-background text-foreground shadow-sm",
        isSwitcher ? "h-[min(85vh,38rem)]" : "h-[min(90vh,38rem)]",
      )}
      onKeyDown={(e) => {
        if (e.defaultPrevented || e.nativeEvent.isComposing || e.keyCode === 229 || e.repeat) return;
        if (e.key === "Enter" && !e.shiftKey && !e.metaKey && !e.ctrlKey) {
          const tag = (e.target as HTMLElement | null)?.tagName?.toLowerCase();
          if (tag === "input" && canSubmit) {
            e.preventDefault();
            void handleSubmit();
          }
        }
      }}
    >
      <ProjectLauncherHeader
        isSwitcher={isSwitcher}
        dark={dark}
        onToggleTheme={onToggleTheme}
        onCancel={onCancel}
      />

      {/* Main 2-Column Launcher Body */}
      <div className="flex min-h-0 flex-1 flex-col overflow-y-auto md:flex-row md:overflow-hidden">
        {/* Left Mode Selector Rail */}
        <div className="flex w-full shrink-0 flex-col justify-between gap-4 border-b border-border bg-[var(--chrome)]/60 p-4 md:w-[min(18rem,40%)] md:overflow-y-auto md:border-b-0 md:border-r">
          <div
            className="flex flex-col gap-2"
            role="radiogroup"
            aria-label={t("project.sessionMode")}
          >
            {(
              [
                {
                  id: "temporary" as const,
                  title: t("project.modeTemporary"),
                  desc: t("project.modeTemporaryDesc"),
                  icon: <Zap className="h-4 w-4" />,
                  count: undefined,
                },
                {
                  id: "new" as const,
                  title: t("project.modeNew"),
                  desc: t("project.modeNewDesc"),
                  icon: <FilePlus2 className="h-4 w-4" />,
                  count: undefined,
                },
                {
                  id: "open" as const,
                  title: t("project.modeOpen"),
                  desc: t("project.modeOpenDesc"),
                  icon: <FolderOpen className="h-4 w-4" />,
                  count: recents.length > 0 ? recents.length : undefined,
                },
              ] as const
            ).map((opt) => {
              const selected = mode === opt.id;
              return (
                <button
                  key={opt.id}
                  type="button"
                  role="radio"
                  aria-checked={selected}
                  onClick={() => {
                    setMode(opt.id);
                    setErrorMsg(null);
                  }}
                  className={cn(
                    "flex w-full items-start gap-3 rounded-xl border p-3 text-left transition-colors cursor-pointer focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring",
                    selected
                      ? "border-[var(--selection-border)] bg-background shadow-2xs"
                      : "border-transparent bg-transparent hover:bg-background/60 hover:border-border/70",
                  )}
                >
                  <span
                    className={cn(
                      "mt-0.5 flex h-7 w-7 shrink-0 items-center justify-center rounded-lg border transition-colors",
                      selected
                        ? "border-[var(--selection-border)] bg-[var(--selection-bg)] text-foreground"
                        : "border-border bg-card text-muted-foreground",
                    )}
                  >
                    {opt.icon}
                  </span>
                  <div className="min-w-0 flex-1">
                    <div className="flex items-center justify-between gap-2">
                      <span className="text-xs font-semibold text-foreground">
                        {opt.title}
                      </span>
                      {opt.count !== undefined && (
                        <Badge variant="secondary" className="font-mono text-xs tabular-nums">
                          {opt.count}
                        </Badge>
                      )}
                    </div>
                    <p className="mt-1 text-xs leading-relaxed text-muted-foreground">
                      {opt.desc}
                    </p>
                  </div>
                </button>
              );
            })}
          </div>

          {/* Startup Options */}
          <div className="flex flex-col gap-2.5 border-t border-border pt-3">
            <span className="text-xs font-semibold text-muted-foreground">
              {t("project.options")}
            </span>
            <label className="flex items-center justify-between gap-2 text-xs text-foreground cursor-pointer select-none">
              <span>{t("project.pauseIntercept")}</span>
              <Switch
                checked={pauseIntercept}
                onCheckedChange={(v) => setPauseIntercept(Boolean(v))}
                aria-label={t("project.pauseIntercept")}
              />
            </label>
            <label
              className={cn(
                "flex items-center justify-between gap-2 text-xs select-none",
                mode === "temporary"
                  ? "text-muted-foreground cursor-not-allowed"
                  : "text-foreground cursor-pointer",
              )}
            >
              <span>{t("project.autoSave")}</span>
              <Switch
                checked={autoSave}
                disabled={mode === "temporary"}
                onCheckedChange={(v) => setAutoSave(Boolean(v))}
                aria-label={t("project.autoSave")}
              />
            </label>
          </div>
        </div>

        {/* Right Detail Surface */}
        <div className="flex min-w-0 flex-auto flex-col overscroll-contain p-5 md:flex-1 md:overflow-y-auto">
          {errorMsg && (
            <div
              role="alert"
              className="mb-4 flex items-start gap-2 rounded-lg border border-[var(--err-border)] bg-[var(--err-bg)] px-3 py-2 text-xs text-[var(--err-fg)]"
            >
              <AlertCircle className="mt-0.5 h-3.5 w-3.5 shrink-0" aria-hidden="true" />
              <span className="break-all">{errorMsg}</span>
            </div>
          )}

          {mode === "temporary" && (
            <div className="flex flex-1 flex-col gap-4">
              <div className="rounded-xl border border-border bg-[var(--chrome)]/50 p-4">
                <div className="flex items-center gap-2 text-xs font-semibold text-foreground">
                  <Zap className="h-4 w-4 text-foreground" aria-hidden="true" />
                  <span>{t("project.temporaryHintTitle")}</span>
                </div>
                <p className="mt-1.5 text-xs leading-relaxed text-muted-foreground">
                  {t("project.temporaryHintBody", { shortcut: formatShortcut("Mod+S") })}
                </p>
              </div>

              <div className="flex flex-1 flex-col gap-2 min-h-0">
                <div className="flex items-center justify-between">
                  <span className="text-xs font-semibold text-foreground">
                    {t("project.quickResume")}
                  </span>
                  {recents.length > 0 && (
                    <Badge variant="secondary" className="font-mono text-xs tabular-nums">
                      {recents.length}
                    </Badge>
                  )}
                </div>

                {recents.length === 0 ? (
                  <div className="flex flex-1 flex-col items-center justify-center rounded-xl border border-dashed border-border px-4 py-8 text-center">
                    <HardDrive className="h-5 w-5 text-muted-foreground" />
                    <p className="mt-2 max-w-sm text-xs text-muted-foreground">
                      {t("project.recentEmpty")}
                    </p>
                  </div>
                ) : (
                  <div className="flex flex-col gap-1.5 overflow-y-auto overscroll-contain">
                    {recents.slice(0, 5).map((item) => (
                      <div
                        key={item.filePath}
                        className="flex items-center justify-between gap-3 rounded-lg border border-border bg-card px-3 py-2 transition-colors hover:bg-accent/60"
                      >
                        <button
                          type="button"
                          disabled={!item.exists || busy}
                          onClick={() => void openSpecificPath(item.filePath)}
                          className="flex min-w-0 flex-1 items-center gap-2.5 text-left cursor-pointer disabled:cursor-not-allowed disabled:opacity-55 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring rounded-sm"
                        >
                          <FolderOpen className="h-4 w-4 shrink-0 text-muted-foreground" aria-hidden="true" />
                          <div className="min-w-0 flex-1">
                            <div className="flex items-center gap-2">
                              <span className="truncate text-xs font-semibold text-foreground">
                                {item.name}
                              </span>
                              {!item.exists && (
                                <Badge variant="destructive" className="text-xs">
                                  {t("project.missingFile")}
                                </Badge>
                              )}
                            </div>
                            <div className="truncate font-mono text-xs text-muted-foreground" title={item.filePath}>
                              {item.filePath}
                            </div>
                          </div>
                        </button>
                        <div className="flex shrink-0 items-center gap-2 text-xs text-muted-foreground tabular-nums">
                          <span
                            className="hidden sm:inline font-mono"
                            title={t("project.entriesCount", { count: item.entryCount })}
                          >
                            {t("project.entriesCount", { count: item.entryCount })}
                          </span>
                          <span className="inline-flex items-center gap-1 whitespace-nowrap">
                            <Clock className="h-3 w-3" aria-hidden="true" />
                            {item.lastAccessedLabel}
                          </span>
                        </div>
                      </div>
                    ))}
                  </div>
                )}
              </div>
            </div>
          )}

          {mode === "new" && (
            <div className="flex flex-1 flex-col gap-4">
              <div className="flex flex-col gap-3">
                <div className="flex flex-col gap-1.5">
                  <label
                    htmlFor="rs-new-project-name"
                    className="text-xs font-semibold text-foreground"
                  >
                    {t("project.nameLabel")}
                  </label>
                  <Input
                    id="rs-new-project-name"
                    value={newName}
                    onChange={(e) => handleNewNameChange(e.target.value)}
                    placeholder={t("project.namePlaceholder")}
                    className="h-8 bg-background"
                  />
                </div>

                <div className="flex flex-col gap-1.5">
                  <label
                    htmlFor="rs-new-project-file"
                    className="text-xs font-semibold text-foreground"
                  >
                    {t("project.fileLabel")}
                  </label>
                  <div className="flex items-center gap-2">
                    <Input
                      id="rs-new-project-file"
                      value={newFile}
                      onChange={(e) => handleNewFileChange(e.target.value)}
                      placeholder={t("project.filePlaceholder")}
                      className="h-8 flex-1 bg-background font-mono text-xs"
                    />
                    <Button
                      type="button"
                      variant="outline"
                      size="sm"
                      onClick={() => void handleBrowseNew()}
                    >
                      <FolderOpen className="h-3.5 w-3.5" />
                      <span>{t("project.browse")}</span>
                    </Button>
                  </div>
                </div>
              </div>

              <div className="rounded-xl border border-border bg-[var(--chrome)]/50 p-4">
                <div className="flex items-center gap-2 text-xs font-semibold text-foreground">
                  <HardDrive className="h-4 w-4 text-foreground" />
                  <span>{t("project.diskIncludesTitle")}</span>
                </div>
                <p className="mt-1.5 text-xs leading-relaxed text-muted-foreground">
                  {t("project.diskIncludesItems")}
                </p>
              </div>
            </div>
          )}

          {mode === "open" && (
            <div className="flex flex-1 flex-col gap-3 min-h-0">
              <RecentProjectsTable
                recents={recents}
                openFile={openFile}
                onSelect={(path) => {
                  setOpenFile(path);
                  setErrorMsg(null);
                }}
                onOpen={openSpecificPath}
                onRemove={handleRemoveRecent}
              />

              <div className="flex flex-col gap-1.5 pt-1">
                <label
                  htmlFor="rs-open-project-file"
                  className="text-xs font-semibold text-foreground"
                >
                  {t("project.fileLabel")}
                </label>
                <div className="flex items-center gap-2">
                  <Input
                    id="rs-open-project-file"
                    value={openFile}
                    onChange={(e) => {
                      setOpenFile(e.target.value);
                      if (errorMsg) setErrorMsg(null);
                    }}
                    placeholder={t("project.filePlaceholder")}
                    className="h-8 flex-1 bg-background font-mono text-xs"
                  />
                  <Button
                    type="button"
                    variant="outline"
                    size="sm"
                    onClick={() => void handleBrowseOpen()}
                  >
                    <FolderOpen className="h-3.5 w-3.5" />
                    <span>{t("project.browse")}</span>
                  </Button>
                </div>
              </div>
            </div>
          )}
        </div>
      </div>

      {/* Bottom Action Bar */}
      <div className="flex shrink-0 items-center justify-between gap-3 border-t border-border bg-[var(--chrome)] px-5 py-3">
        <span className="text-xs text-muted-foreground truncate">
          {t("project.enterHint")}
        </span>
        <div className="flex shrink-0 items-center gap-2">
          {isSwitcher && onCancel && (
            <Button type="button" variant="outline" size="default" onClick={onCancel}>
              {t("common.cancel")}
            </Button>
          )}
          <Button
            type="button"
            variant="default"
            size="default"
            disabled={!canSubmit}
            onClick={() => void handleSubmit()}
            className="gap-1.5 px-4 font-semibold"
          >
            {busy ? (
              <Loader2 className="h-3.5 w-3.5 animate-spin" aria-hidden="true" />
            ) : (
              <ArrowRight className="h-3.5 w-3.5" aria-hidden="true" />
            )}
            <span>{ctaLabel}</span>
          </Button>
        </div>
      </div>
    </div>
  );

  if (isSwitcher) {
    return (
      <Dialog open onOpenChange={(next) => !next && onCancel?.()}>
        <DialogContent hideClose className="max-w-4xl border-0 bg-transparent p-0 shadow-none">
          <DialogTitle className="sr-only">{t("project.switchOrNew")}</DialogTitle>
          <DialogDescription className="sr-only">
            {t("project.switcherSubtitle")}
          </DialogDescription>
          {cardBody}
        </DialogContent>
      </Dialog>
    );
  }

  const inDesktop = isTauri();

  return (
    <div className="flex h-full w-full flex-col bg-sidebar overflow-hidden">
      {inDesktop && (
        <div
          data-tauri-drag-region
          className="flex h-10 w-full shrink-0 items-center justify-end select-none"
        >
          <WindowControls />
        </div>
      )}
      <div
        data-tauri-drag-region={inDesktop ? "" : undefined}
        className={cn(
          "flex flex-1 min-h-0 w-full items-center justify-center overflow-auto px-4 sm:px-6",
          inDesktop ? "pb-6 pt-1" : "py-4 sm:py-6",
        )}
      >
        {cardBody}
      </div>
    </div>
  );
}
