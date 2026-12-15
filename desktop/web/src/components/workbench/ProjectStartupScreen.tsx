import * as React from "react";
import {
  AlertCircle,
  ArrowRight,
  Check,
  Clock,
  FilePlus2,
  FolderOpen,
  HardDrive,
  Loader2,
  Moon,
  Palette,
  Save,
  Sun,
  Trash2,
  X,
  Zap,
} from "lucide-react";
import { cn } from "@/lib/utils";
import { useI18n } from "@/lib/i18n";
import { usePreferences } from "@/lib/preferences";
import { THEME_PRESETS } from "@/lib/themes";
import { formatShortcut } from "@/lib/platform";
import { BrandMark } from "@/components/workbench/BrandMark";
import { WindowControls } from "@/components/workbench/WindowControls";
import { isTauri } from "@/bridge/client";
import { backend } from "@/bridge/client";
import type {
  ProjectOpenResultDto,
  ProjectStartupInfoDto,
  RecentProjectDto,
} from "@/bridge/types";
import { Button } from "@/components/ui/button";
import { Badge } from "@/components/ui/badge";
import { Input } from "@/components/ui/input";
import { Switch } from "@/components/ui/switch";
import {
  Dialog,
  DialogContent,
  DialogDescription,
  DialogTitle,
} from "@/components/ui/dialog";
import {
  DropdownMenu,
  DropdownMenuContent,
  DropdownMenuItem,
  DropdownMenuLabel,
  DropdownMenuSeparator,
  DropdownMenuTrigger,
} from "@/components/ui/dropdown-menu";

export type ProjectStartMode = "temporary" | "new" | "open";

function joinDirAndFile(dir: string, fileName: string): string {
  const cleanDir = dir.replace(/\/+$/, "");
  const cleanFile = fileName.replace(/^\/+/, "");
  return cleanDir ? `${cleanDir}/${cleanFile}` : cleanFile;
}

function baseNameNoExt(filePath: string): string {
  const normalized = filePath.replace(/\\/g, "/");
  const last = normalized.split("/").pop() ?? "";
  return last.replace(/\.[^.]+$/, "");
}

function dirOf(filePath: string, fallbackDir: string): string {
  const normalized = filePath.replace(/\\/g, "/");
  const idx = normalized.lastIndexOf("/");
  if (idx <= 0) return fallbackDir;
  return normalized.slice(0, idx);
}

function sanitizeFileSlug(name: string): string {
  return name
    .trim()
    .replace(/[\\/:*?"<>|]+/g, "-")
    .replace(/\s+/g, "-");
}

function formatBytes(bytes: number): string {
  if (bytes <= 0) return "0 B";
  if (bytes < 1024) return `${bytes} B`;
  if (bytes < 1024 * 1024) return `${(bytes / 1024).toFixed(1)} KB`;
  return `${(bytes / (1024 * 1024)).toFixed(1)} MB`;
}

interface ProjectStartupScreenProps {
  /** True when launched from inside an active workbench to switch projects. */
  isSwitcher?: boolean;
  startupInfo: ProjectStartupInfoDto | null;
  dark: boolean;
  onToggleTheme: () => void;
  onOpened: (result: ProjectOpenResultDto) => void;
  onRecentsChanged?: (recents: RecentProjectDto[]) => void;
  onCancel?: () => void;
}

export function ProjectStartupScreen({
  isSwitcher = false,
  startupInfo,
  dark,
  onToggleTheme,
  onOpened,
  onRecentsChanged,
  onCancel,
}: ProjectStartupScreenProps) {
  const { locale, setLocale, t } = useI18n();
  const { prefs, updatePrefs } = usePreferences();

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
        const normalized = picked.endsWith(".rsuite") || picked.endsWith(".json")
          ? picked
          : `${picked}.rsuite`;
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

  const openSpecificPath = React.useCallback(
    async (filePath: string) => {
      if (busy) return;
      setBusy(true);
      setErrorMsg(null);
      try {
        const res = await backend.projectOpenDisk(filePath, autoSave, pauseIntercept);
        setRecents(res.recentProjects);
        onRecentsChanged?.(res.recentProjects);
        onOpened(res);
      } catch (err) {
        setErrorMsg(err instanceof Error ? err.message : String(err));
      } finally {
        setBusy(false);
      }
    },
    [busy, autoSave, pauseIntercept, onOpened, onRecentsChanged],
  );

  const handleSubmit = React.useCallback(async () => {
    if (busy) return;
    setBusy(true);
    setErrorMsg(null);
    try {
      if (mode === "temporary") {
        const res = await backend.projectStartTemporary(pauseIntercept);
        onOpened(res);
        return;
      }
      if (mode === "new") {
        if (!newFile.trim()) {
          setErrorMsg(t("project.filePlaceholder"));
          return;
        }
        const res = await backend.projectCreateDisk(
          newName.trim() || baseNameNoExt(newFile),
          newFile.trim(),
          autoSave,
          pauseIntercept,
        );
        setRecents(res.recentProjects);
        onRecentsChanged?.(res.recentProjects);
        onOpened(res);
        return;
      }
      if (!openFile.trim()) {
        setErrorMsg(t("project.filePlaceholder"));
        return;
      }
      const res = await backend.projectOpenDisk(openFile.trim(), autoSave, pauseIntercept);
      setRecents(res.recentProjects);
      onRecentsChanged?.(res.recentProjects);
      onOpened(res);
    } catch (err) {
      setErrorMsg(err instanceof Error ? err.message : String(err));
    } finally {
      setBusy(false);
    }
  }, [
    busy,
    mode,
    pauseIntercept,
    newFile,
    newName,
    autoSave,
    openFile,
    onOpened,
    onRecentsChanged,
    t,
  ]);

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
        isSwitcher ? "max-h-[85vh]" : "max-h-[90vh]",
      )}
      onKeyDown={(e) => {
        if (e.key === "Enter" && !e.shiftKey && !e.metaKey && !e.ctrlKey) {
          const tag = (e.target as HTMLElement | null)?.tagName?.toLowerCase();
          if (tag !== "button" && canSubmit) {
            e.preventDefault();
            void handleSubmit();
          }
        }
      }}
    >
      {/* Top Launcher Header */}
      <div className="flex h-14 shrink-0 items-center justify-between gap-4 border-b border-border bg-[var(--chrome)] px-5">
        <div className="flex min-w-0 items-center gap-3">
          <BrandMark className="h-9 w-9 rounded-lg shadow-2xs" />
          <div className="min-w-0">
            <div className="flex items-center gap-2">
              <h1 className="text-sm font-semibold tracking-tight text-foreground">
                Rust Suite
              </h1>
              <Badge variant="outline" className="font-mono text-xs bg-background">
                v0.2.0
              </Badge>
            </div>
            <p className="truncate text-xs text-muted-foreground">
              {isSwitcher ? t("project.switcherSubtitle") : t("project.welcome")}
            </p>
          </div>
        </div>

        {/* Language, Theme Palette, Light/Dark controls */}
        <div className="flex shrink-0 items-center gap-1">
          <Button
            type="button"
            variant="ghost"
            size="xs"
            onClick={() => setLocale(locale === "ko" ? "en" : "ko")}
            aria-label={
              locale === "ko"
                ? `KO - ${t("palette.switchLanguageEn")}`
                : `EN - ${t("palette.switchLanguageKo")}`
            }
            className="h-7 px-2 font-mono text-xs font-semibold text-foreground"
          >
            {locale === "ko" ? "KO" : "EN"}
          </Button>

          <DropdownMenu>
            <DropdownMenuTrigger asChild>
              <Button
                type="button"
                variant="ghost"
                size="icon"
                aria-label={t("shell.colorTheme")}
                title={t("shell.colorTheme")}
              >
                <Palette className="h-4 w-4" />
              </Button>
            </DropdownMenuTrigger>
            <DropdownMenuContent align="end" className="w-56">
              <DropdownMenuLabel className="text-xs text-muted-foreground">
                {t("shell.lightThemes")}
              </DropdownMenuLabel>
              {THEME_PRESETS.filter((p) => p.mode === "light").map((preset) => (
                <DropdownMenuItem
                  key={preset.id}
                  onClick={() => updatePrefs({ colorTheme: preset.id })}
                  className="flex items-center justify-between gap-2 text-xs"
                >
                  <span className="flex items-center gap-2 min-w-0">
                    <span
                      className="inline-flex h-3.5 w-3.5 shrink-0 items-center justify-center rounded-xs border"
                      style={{
                        backgroundColor: preset.preview.canvas,
                        borderColor: preset.preview.border,
                      }}
                    >
                      <span
                        className="h-1.5 w-1.5 rounded-full"
                        style={{ backgroundColor: preset.preview.accent }}
                      />
                    </span>
                    <span className="truncate">
                      {locale === "ko" ? preset.koName : preset.name}
                    </span>
                  </span>
                  {prefs.colorTheme === preset.id && (
                    <Check className="h-3.5 w-3.5 shrink-0 text-[var(--selection-solid)]" />
                  )}
                </DropdownMenuItem>
              ))}
              <DropdownMenuSeparator />
              <DropdownMenuLabel className="text-xs text-muted-foreground">
                {t("shell.darkThemes")}
              </DropdownMenuLabel>
              {THEME_PRESETS.filter((p) => p.mode === "dark").map((preset) => (
                <DropdownMenuItem
                  key={preset.id}
                  onClick={() => updatePrefs({ colorTheme: preset.id })}
                  className="flex items-center justify-between gap-2 text-xs"
                >
                  <span className="flex items-center gap-2 min-w-0">
                    <span
                      className="inline-flex h-3.5 w-3.5 shrink-0 items-center justify-center rounded-xs border"
                      style={{
                        backgroundColor: preset.preview.canvas,
                        borderColor: preset.preview.border,
                      }}
                    >
                      <span
                        className="h-1.5 w-1.5 rounded-full"
                        style={{ backgroundColor: preset.preview.accent }}
                      />
                    </span>
                    <span className="truncate">
                      {locale === "ko" ? preset.koName : preset.name}
                    </span>
                  </span>
                  {prefs.colorTheme === preset.id && (
                    <Check className="h-3.5 w-3.5 shrink-0 text-[var(--selection-solid)]" />
                  )}
                </DropdownMenuItem>
              ))}
            </DropdownMenuContent>
          </DropdownMenu>

          <Button
            type="button"
            variant="ghost"
            size="icon"
            onClick={onToggleTheme}
            aria-label={t("shell.toggleTheme")}
            title={dark ? t("shell.switchToLight") : t("shell.switchToDark")}
          >
            {dark ? <Sun className="h-4 w-4" aria-hidden="true" /> : <Moon className="h-4 w-4" aria-hidden="true" />}
          </Button>

          {isSwitcher && onCancel && (
            <Button
              type="button"
              variant="ghost"
              size="icon"
              onClick={onCancel}
              aria-label={t("common.close")}
              title={t("common.close")}
            >
              <X className="h-4 w-4" aria-hidden="true" />
            </Button>
          )}
        </div>
      </div>

      {/* Main 2-Column Launcher Body */}
      <div className="flex min-h-[420px] flex-1 flex-col md:flex-row overflow-hidden">
        {/* Left Mode Selector Rail */}
        <div className="flex w-full shrink-0 flex-col justify-between gap-4 border-b border-border bg-[var(--chrome)]/60 p-4 md:w-72 md:border-b-0 md:border-r">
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
        <div className="flex min-w-0 flex-1 flex-col overflow-y-auto overscroll-contain p-5">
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
                            {item.entryCount}
                            <span className="sr-only">
                              {" "}
                              {t("project.entriesCount", { count: item.entryCount })}
                            </span>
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
              <div className="flex items-center justify-between">
                <span className="text-xs font-semibold text-foreground">
                  {t("project.recentProjects")}
                </span>
                <Badge variant="secondary" className="font-mono text-xs tabular-nums">
                  {recents.length}
                </Badge>
              </div>

              <div className="rs-grid-scroll flex-1 min-h-[180px] max-h-64 overflow-auto overscroll-contain rounded-xl border border-border bg-card">
                <table className="rs-grid text-left text-xs">
                  <thead>
                    <tr>
                      <th className="px-3 py-1.5">{t("project.colName")}</th>
                      <th className="px-3 py-1.5">{t("project.colFile")}</th>
                      <th className="px-2.5 py-1.5 text-right">{t("project.colEntries")}</th>
                      <th className="px-3 py-1.5">{t("project.colLastAccessed")}</th>
                      <th className="w-8 px-1.5 py-1.5">
                        <span className="sr-only">{t("project.removeRecent")}</span>
                      </th>
                    </tr>
                  </thead>
                  <tbody>
                    {recents.length === 0 ? (
                      <tr>
                        <td
                          colSpan={5}
                          className="px-4 py-8 text-center text-xs text-muted-foreground"
                        >
                          {t("project.recentEmpty")}
                        </td>
                      </tr>
                    ) : (
                      recents.map((item, rowIdx) => {
                        const selected = openFile === item.filePath;
                        return (
                          <tr
                            key={item.filePath}
                            tabIndex={0}
                            aria-selected={selected}
                            data-selected={selected ? "true" : undefined}
                            onClick={() => {
                              setOpenFile(item.filePath);
                              setErrorMsg(null);
                            }}
                            onDoubleClick={() => {
                              if (item.exists) void openSpecificPath(item.filePath);
                            }}
                            onKeyDown={(e) => {
                              if ((e.target as HTMLElement).closest("button")) return;
                              if (e.key === "Enter") {
                                e.preventDefault();
                                setOpenFile(item.filePath);
                                setErrorMsg(null);
                                if (item.exists) void openSpecificPath(item.filePath);
                              } else if (e.key === " ") {
                                e.preventDefault();
                                setOpenFile(item.filePath);
                                setErrorMsg(null);
                              } else if (e.key === "ArrowDown" && rowIdx + 1 < recents.length) {
                                e.preventDefault();
                                (e.currentTarget.nextElementSibling as HTMLElement | null)?.focus();
                              } else if (e.key === "ArrowUp" && rowIdx > 0) {
                                e.preventDefault();
                                (e.currentTarget.previousElementSibling as HTMLElement | null)?.focus();
                              }
                            }}
                            className="cursor-pointer focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-inset focus-visible:ring-ring"
                          >
                            <td className="px-3 font-medium whitespace-nowrap">
                              <div className="flex items-center gap-1.5">
                                <span>{item.name}</span>
                                {!item.exists && (
                                  <Badge variant="destructive" className="text-xs">
                                    {t("project.missingFile")}
                                  </Badge>
                                )}
                              </div>
                            </td>
                            <td
                              className="max-w-[168px] truncate px-3 font-mono text-muted-foreground"
                              title={item.filePath}
                            >
                              {item.filePath}
                            </td>
                            <td
                              className="px-2.5 text-right font-mono tabular-nums text-muted-foreground whitespace-nowrap"
                              title={
                                item.fileSizeBytes > 0
                                  ? `${item.entryCount} (${formatBytes(item.fileSizeBytes)})`
                                  : String(item.entryCount)
                              }
                            >
                              {item.entryCount}
                            </td>
                            <td className="px-3 font-mono tabular-nums text-muted-foreground whitespace-nowrap">
                              {item.lastAccessedLabel}
                            </td>
                            <td className="px-1.5 text-center">
                              <Button
                                type="button"
                                variant="ghost"
                                size="icon-xs"
                                aria-label={`${t("project.removeRecent")}: ${item.name}`}
                                title={t("project.removeRecent")}
                                onClick={(e) => {
                                  e.stopPropagation();
                                  void handleRemoveRecent(item.filePath);
                                }}
                              >
                                <Trash2 className="h-3 w-3" />
                              </Button>
                            </td>
                          </tr>
                        );
                      })
                    )}
                  </tbody>
                </table>
              </div>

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
            disabled={busy}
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

interface ProjectSaveAsDialogProps {
  open: boolean;
  onOpenChange: (open: boolean) => void;
  defaultDir: string;
  initialName: string;
  initialAutoSave: boolean;
  onSave: (name: string, filePath: string, autoSave: boolean) => Promise<void>;
}

export function ProjectSaveAsDialog({
  open,
  onOpenChange,
  defaultDir,
  initialName,
  initialAutoSave,
  onSave,
}: ProjectSaveAsDialogProps) {
  const { t } = useI18n();
  const [name, setName] = React.useState(initialName);
  const [filePath, setFilePath] = React.useState(() =>
    joinDirAndFile(defaultDir, `${sanitizeFileSlug(initialName) || "rust-suite-session"}.rsuite`),
  );
  const [autoSave, setAutoSave] = React.useState(initialAutoSave);
  const [saving, setSaving] = React.useState(false);
  const [errorMsg, setErrorMsg] = React.useState<string | null>(null);

  React.useEffect(() => {
    if (!open) return;
    const clean = initialName && initialName !== "Temporary project"
      ? initialName
      : "rust-suite-session";
    setName(clean);
    setFilePath(joinDirAndFile(defaultDir, `${sanitizeFileSlug(clean) || "rust-suite-session"}.rsuite`));
    setAutoSave(initialAutoSave);
    setErrorMsg(null);
  }, [open, initialName, defaultDir, initialAutoSave]);

  const handleNameChange = (nextName: string) => {
    setName(nextName);
    const parent = dirOf(filePath, defaultDir);
    const slug = sanitizeFileSlug(nextName) || "rust-suite-session";
    setFilePath(joinDirAndFile(parent, `${slug}.rsuite`));
  };

  const handleBrowse = async () => {
    try {
      const picked = await backend.projectPickFile(
        "save",
        sanitizeFileSlug(name) || "rust-suite-session",
        dirOf(filePath, defaultDir),
      );
      if (picked) {
        const normalized = picked.endsWith(".rsuite") || picked.endsWith(".json")
          ? picked
          : `${picked}.rsuite`;
        setFilePath(normalized);
        const stem = baseNameNoExt(normalized);
        if (stem) setName(stem);
      }
    } catch (err) {
      setErrorMsg(err instanceof Error ? err.message : String(err));
    }
  };

  const submit = async (e: React.FormEvent) => {
    e.preventDefault();
    if (saving) return;
    if (!filePath.trim()) {
      setErrorMsg(t("project.filePlaceholder"));
      return;
    }
    setSaving(true);
    setErrorMsg(null);
    try {
      await onSave(name.trim() || baseNameNoExt(filePath), filePath.trim(), autoSave);
      onOpenChange(false);
    } catch (err) {
      setErrorMsg(err instanceof Error ? err.message : String(err));
    } finally {
      setSaving(false);
    }
  };

  return (
    <Dialog open={open} onOpenChange={onOpenChange}>
      <DialogContent className="max-w-lg overflow-hidden p-0">
        <form onSubmit={(e) => void submit(e)}>
          <div className="border-b border-border bg-[var(--chrome)] px-5 py-3.5 pr-10">
            <DialogTitle className="text-sm font-semibold text-foreground">
              {t("project.saveAsTitle")}
            </DialogTitle>
            <DialogDescription className="mt-0.5 text-xs text-muted-foreground">
              {t("project.saveAsDesc")}
            </DialogDescription>
          </div>

          <div className="flex flex-col gap-3 p-5">
            {errorMsg && (
              <div
                role="alert"
                className="flex items-start gap-2 rounded-lg border border-[var(--err-border)] bg-[var(--err-bg)] px-3 py-2 text-xs text-[var(--err-fg)]"
              >
                <AlertCircle className="mt-0.5 h-3.5 w-3.5 shrink-0" />
                <span className="break-all">{errorMsg}</span>
              </div>
            )}

            <div className="flex flex-col gap-1.5">
              <label htmlFor="rs-saveas-name" className="text-xs font-semibold text-foreground">
                {t("project.nameLabel")}
              </label>
              <Input
                id="rs-saveas-name"
                value={name}
                onChange={(e) => handleNameChange(e.target.value)}
                placeholder={t("project.namePlaceholder")}
                className="h-8 bg-background"
              />
            </div>

            <div className="flex flex-col gap-1.5">
              <label htmlFor="rs-saveas-file" className="text-xs font-semibold text-foreground">
                {t("project.fileLabel")}
              </label>
              <div className="flex items-center gap-2">
                <Input
                  id="rs-saveas-file"
                  value={filePath}
                  onChange={(e) => {
                    setFilePath(e.target.value);
                    const stem = baseNameNoExt(e.target.value);
                    if (stem) setName(stem);
                  }}
                  placeholder={t("project.filePlaceholder")}
                  className="h-8 flex-1 bg-background font-mono text-xs"
                />
                <Button type="button" variant="outline" size="sm" onClick={() => void handleBrowse()}>
                  <FolderOpen className="h-3.5 w-3.5" />
                  <span>{t("project.browse")}</span>
                </Button>
              </div>
            </div>

            <label className="flex items-center justify-between gap-2 pt-1 text-xs text-foreground cursor-pointer select-none">
              <span>{t("project.autoSave")}</span>
              <Switch
                checked={autoSave}
                onCheckedChange={(v) => setAutoSave(Boolean(v))}
                aria-label={t("project.autoSave")}
              />
            </label>
          </div>

          <div className="flex items-center justify-end gap-2 border-t border-border bg-[var(--chrome)] px-5 py-3">
            <Button type="button" variant="outline" size="sm" onClick={() => onOpenChange(false)}>
              {t("common.cancel")}
            </Button>
            <Button type="submit" variant="default" size="sm" disabled={saving}>
              {saving ? (
                <Loader2 className="h-3.5 w-3.5 animate-spin" />
              ) : (
                <Save className="h-3.5 w-3.5" />
              )}
              <span>{t("project.saveNow")}</span>
            </Button>
          </div>
        </form>
      </DialogContent>
    </Dialog>
  );
}
