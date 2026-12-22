import * as React from "react";
import {
  AlertCircle,
  AlertOctagon,
  ArrowLeftRight,
  Binary,
  Bot,
  Bug,
  Cable,
  ArrowUpDown,
  Check,
  ChevronDown,
  Crosshair,
  Dices,
  FolderKanban,
  FolderOpen,
  Globe,
  HardDrive,
  Info,
  Moon,
  PanelLeftClose,
  PanelLeftOpen,
  Radio,
  Repeat2,
  Save,
  ScrollText,
  Search,
  Settings,
  ShieldAlert,
  Smartphone,
  Sun,
  Trash2,
  Waypoints,
  X,
  Zap,
} from "lucide-react";
import { cn } from "@/lib/utils";
import { usePreferences } from "@/lib/preferences";
import { useI18n, type TranslationKey } from "@/lib/i18n";
import { ThemeMenu } from "@/components/workbench/ThemeMenu";
import { formatShortcut } from "@/lib/platform";
import { ProjectSaveBar } from "@/features/projects/ProjectSaveBar";
import { BrandMark } from "@/components/workbench/BrandMark";
import { CaptureControl } from "@/components/workbench/CaptureControl";
import {
  HeaderCaptureStrip,
  type MobileHeaderState,
} from "@/components/workbench/HeaderCaptureStrip";
import type {
  HeaderTrafficFilter,
  TrafficProcessHint,
} from "@/components/workbench/ProcessTrackerControl";
import {
  WindowControls,
  isFramelessDesktopWindow,
  useMacTrafficLightInset,
} from "@/components/workbench/WindowControls";
import { Button } from "@/components/ui/button";
import { Badge } from "@/components/ui/badge";
import { Input } from "@/components/ui/input";
import {
  DropdownMenu,
  DropdownMenuContent,
  DropdownMenuItem,
  DropdownMenuLabel,
  DropdownMenuSeparator,
  DropdownMenuTrigger,
} from "@/components/ui/dropdown-menu";
import type {
  AlertItem,
  BrowserTlsRejectionEvent,
  IssueItem,
  McpStatusDto,
  MemoryStatsDto,
  ProjectSessionDto,
  ProxyStatusDto,
  RecentProjectDto,
  ToolId,
  TunCaptureScope,
  TunStatusDto,
} from "@/bridge/types";

interface NavItem {
  id: ToolId;
  labelKey: TranslationKey;
  icon: React.ReactNode;
}

const NAV_ITEMS: NavItem[] = [
  { id: "target", labelKey: "nav.target", icon: <Crosshair className="h-4 w-4" /> },
  { id: "intruder", labelKey: "nav.intruder", icon: <Zap className="h-4 w-4" /> },
  { id: "proxy", labelKey: "nav.proxy", icon: <Waypoints className="h-4 w-4" /> },
  { id: "tcp", labelKey: "nav.tcp", icon: <Cable className="h-4 w-4" /> },
  { id: "udp", labelKey: "nav.udp", icon: <ArrowUpDown className="h-4 w-4" /> },
  { id: "mobile", labelKey: "nav.mobile", icon: <Smartphone className="h-4 w-4" /> },
  { id: "repeater", labelKey: "nav.repeater", icon: <Repeat2 className="h-4 w-4" /> },
  { id: "collaborator", labelKey: "nav.collaborator", icon: <Radio className="h-4 w-4" /> },
  { id: "sequencer", labelKey: "nav.sequencer", icon: <Dices className="h-4 w-4" /> },
  { id: "decoder", labelKey: "nav.decoder", icon: <Binary className="h-4 w-4" /> },
  { id: "comparer", labelKey: "nav.comparer", icon: <ArrowLeftRight className="h-4 w-4" /> },
  { id: "logger", labelKey: "nav.logger", icon: <ScrollText className="h-4 w-4" /> },
  { id: "organizer", labelKey: "nav.organizer", icon: <FolderKanban className="h-4 w-4" /> },
  { id: "mcp", labelKey: "nav.mcp", icon: <Bot className="h-4 w-4" /> },
];

type EventLevel = "Critical" | "Error" | "Info" | "Debug";

const EVENT_LEVELS: EventLevel[] = ["Critical", "Error", "Info", "Debug"];

const EVENT_LEVEL_KEYS: Record<EventLevel, TranslationKey> = {
  Critical: "eventLog.critical",
  Error: "eventLog.error",
  Info: "eventLog.info",
  Debug: "eventLog.debug",
};

function classifyAlertLevel(alert: AlertItem): EventLevel {
  const hay = `${alert.source} ${alert.message}`.toLowerCase();
  if (
    hay.includes("critical") ||
    hay.includes("fatal") ||
    hay.includes("panic") ||
    hay.includes("crash") ||
    hay.includes("corrupt")
  ) {
    return "Critical";
  }
  if (
    hay.includes("error") ||
    hay.includes("failed") ||
    hay.includes("could not") ||
    hay.includes("refused") ||
    hay.includes("denied") ||
    hay.includes("timeout") ||
    hay.includes("invalid") ||
    hay.includes("exception") ||
    hay.includes("unable") ||
    hay.includes("already in use") ||
    hay.includes("unreachable")
  ) {
    return "Error";
  }
  if (
    hay.includes("[debug]") ||
    hay.includes("debug:") ||
    hay.includes("trace") ||
    hay.includes("verbose") ||
    hay.includes("polling")
  ) {
    return "Debug";
  }
  return "Info";
}

function EventLevelBadge({ level }: { level: EventLevel }) {
  const { t } = useI18n();
  const label = t(EVENT_LEVEL_KEYS[level]);
  if (level === "Critical") {
    return (
      <span className="inline-flex items-center gap-1 font-medium text-[var(--err-fg)]">
        <AlertOctagon className="h-3.5 w-3.5 shrink-0" />
        <span>{label}</span>
      </span>
    );
  }
  if (level === "Error") {
    return (
      <span className="inline-flex items-center gap-1 font-medium text-[var(--err-fg)]">
        <AlertCircle className="h-3.5 w-3.5 shrink-0" />
        <span>{label}</span>
      </span>
    );
  }
  if (level === "Debug") {
    return (
      <span className="inline-flex items-center gap-1 font-medium text-muted-foreground">
        <Bug className="h-3.5 w-3.5 shrink-0" />
        <span>{label}</span>
      </span>
    );
  }
  return (
    <span className="inline-flex items-center gap-1 font-medium text-muted-foreground">
      <Info className="h-3.5 w-3.5 shrink-0" />
      <span>{label}</span>
    </span>
  );
}

export type BottomDrawerTab = "events" | "issues" | null;

interface WorkbenchShellProps {
  onRequestClose: () => void;
  activeTool: ToolId;
  onSelectTool: (tool: ToolId) => void;
  proxyStatus: ProxyStatusDto;
  captureStatus?: McpStatusDto;
  onCaptureStatusChange?: (next: McpStatusDto) => void;
  tunStatus?: TunStatusDto;
  onTunStatusChange?: (next: TunStatusDto) => void;
  onSelectTunTarget?: (target: TunCaptureScope) => Promise<void> | void;
  onTrustOsCa?: () => Promise<void> | void;
  browserTlsRejection?: BrowserTlsRejectionEvent | null;
  reapplyingCaTrust?: boolean;
  onReapplyOsCaTrust?: () => Promise<void> | void;
  onDismissBrowserTlsRejection?: () => void;
  onCaptureNotifyError?: (message: string) => void;
  tcpRunning?: boolean;
  udpRunning?: boolean;
  mobileState?: MobileHeaderState;
  onToggleMobileCapture?: () => void;
  onReinstallMobileCa?: (deviceId: string) => void;
  onToggleMobilePower?: () => void;
  onToggleMobileQuicFallback?: (enabled: boolean) => void;
  trafficFilter?: HeaderTrafficFilter | null;
  trafficProcesses?: TrafficProcessHint[];
  mobileTrafficCount?: number;
  onTrackMobileOnly?: () => void;
  onTrackProcess?: (
    rootPid: number,
    rootName: string | null,
    includeChildren: boolean,
    scope: "host" | "mobile",
    deviceId: string | null,
  ) => void;
  onToggleTrackChildren?: (includeChildren: boolean) => void;
  onClearTrafficFilter?: () => void;
  mcpRunning?: boolean;
  memory: MemoryStatsDto;
  alerts: AlertItem[];
  issues: IssueItem[];
  unreadTools: Partial<Record<ToolId, boolean>>;
  dark: boolean;
  onToggleTheme: () => void;
  onLaunchBrowser: () => void;
  onOpenSettings: (page?: string) => void;
  projectSession?: ProjectSessionDto | null;
  recentProjects?: RecentProjectDto[];
  savingProject?: boolean;
  onSaveProject?: () => void;
  onOpenSaveAs?: () => void;
  onOpenProjectSwitcher?: () => void;
  onOpenRecentProject?: (filePath: string) => void;
  drawer?: BottomDrawerTab;
  onDrawerChange?: (next: BottomDrawerTab) => void;
  onClearAlerts?: () => void;
  children: React.ReactNode;
}

/**
 * Rust Suite workbench shell geometry styled with shadcn/ui tokens:
 * - 40px title bar with project save status and window controls
 * - Configurable Tool Tabs (Vertical collapsible sidebar with optional hover expand,
 *   or Horizontal top bar in Text and icon / Text / Icon modes)
 * - Main workspace slot
 * - Resizable Bottom Drawer (Event log with Critical/Error/Info/Debug filter + Search + Clear,
 *   or All issues)
 * - 30px Bottom StatusBar (Event log, All issues | Memory readout + pill meter)
 */
export function WorkbenchShell({
  onRequestClose,
  activeTool,
  onSelectTool,
  proxyStatus,
  captureStatus,
  onCaptureStatusChange,
  tunStatus,
  onTunStatusChange,
  onSelectTunTarget,
  onTrustOsCa,
  browserTlsRejection = null,
  reapplyingCaTrust = false,
  onReapplyOsCaTrust,
  onDismissBrowserTlsRejection,
  onCaptureNotifyError,
  tcpRunning = false,
  udpRunning = false,
  mobileState,
  onToggleMobileCapture,
  onReinstallMobileCa,
  onToggleMobilePower,
  onToggleMobileQuicFallback,
  trafficFilter = null,
  trafficProcesses = [],
  mobileTrafficCount = 0,
  onTrackMobileOnly,
  onTrackProcess,
  onToggleTrackChildren,
  onClearTrafficFilter,
  mcpRunning = false,
  memory,
  alerts,
  issues,
  unreadTools,
  dark,
  onToggleTheme,
  onLaunchBrowser,
  onOpenSettings,
  projectSession,
  recentProjects = [],
  savingProject = false,
  onSaveProject,
  onOpenSaveAs,
  onOpenProjectSwitcher,
  onOpenRecentProject,
  drawer: controlledDrawer,
  onDrawerChange,
  onClearAlerts,
  children,
}: WorkbenchShellProps) {
  const { prefs } = usePreferences();
  const { locale, setLocale, t } = useI18n();
  const macTrafficLightInset = useMacTrafficLightInset();
  const framelessDesktop = isFramelessDesktopWindow();
  const [collapsed, setCollapsed] = React.useState(false);
  const [hovered, setHovered] = React.useState(false);
  const [internalDrawer, setInternalDrawer] = React.useState<BottomDrawerTab>(null);
  const [drawerHeight, setDrawerHeight] = React.useState(224);
  const [eventLevels, setEventLevels] = React.useState<Record<EventLevel, boolean>>({
    Critical: true,
    Error: true,
    Info: true,
    Debug: true,
  });
  const [eventSearch, setEventSearch] = React.useState("");
  const [selectedAlertId, setSelectedAlertId] = React.useState<number | null>(null);
  const [hiddenAlertIds, setHiddenAlertIds] = React.useState<Set<number>>(() => new Set());
  const [issueSearch, setIssueSearch] = React.useState("");
  const [browserFlash, setBrowserFlash] = React.useState(false);

  const handleTriggerLaunchBrowser = React.useCallback(() => {
    onLaunchBrowser();
    setBrowserFlash(true);
    window.setTimeout(() => setBrowserFlash(false), 1800);
  }, [onLaunchBrowser]);

  const mcpPort = React.useMemo(() => {
    const addr = captureStatus?.boundAddress ?? "";
    const idx = addr.lastIndexOf(":");
    if (idx > 0) {
      const parsed = Number.parseInt(addr.slice(idx + 1), 10);
      if (Number.isFinite(parsed) && parsed > 0) return parsed;
    }
    return captureStatus?.config.port || 9877;
  }, [captureStatus?.boundAddress, captureStatus?.config.port]);

  const drawer = controlledDrawer !== undefined ? controlledDrawer : internalDrawer;
  const setDrawer = React.useCallback(
    (next: BottomDrawerTab | ((prev: BottomDrawerTab) => BottomDrawerTab)) => {
      const resolved = typeof next === "function" ? next(drawer) : next;
      if (onDrawerChange) {
        onDrawerChange(resolved);
      } else {
        setInternalDrawer(resolved);
      }
    },
    [drawer, onDrawerChange],
  );

  const isVerticalMode = prefs.toolTabsMode === "vertical";
  const baseCompact = collapsed;
  const hoverExpanded = baseCompact && prefs.expandSidebarOnHover && hovered;
  const isCompact = baseCompact && !hoverExpanded;
  const tunRunning = Boolean(tunStatus?.running);
  const tcpAnyLive = tcpRunning || tunRunning;
  const udpAnyLive = udpRunning || tunRunning;
  const toolIsLive = (id: ToolId) =>
    (id === "mcp" && mcpRunning) ||
    (id === "tcp" && tcpAnyLive) ||
    (id === "udp" && udpAnyLive) ||
    (id === "mobile" &&
      Boolean(mobileState?.captureActive) &&
      (!tunRunning || tunStatus?.captureScope !== "host"));

  const sidebarWidthClass = isCompact ? "w-12 px-1.5" : "w-44 px-2";

  const visibleAlerts = React.useMemo(
    () => alerts.filter((a) => !hiddenAlertIds.has(a.id)),
    [alerts, hiddenAlertIds],
  );

  const classifiedAlerts = React.useMemo(
    () => visibleAlerts.map((a) => ({ ...a, level: classifyAlertLevel(a) })),
    [visibleAlerts],
  );

  const filteredAlerts = React.useMemo(() => {
    const q = eventSearch.trim().toLowerCase();
    return classifiedAlerts.filter((a) => {
      if (!eventLevels[a.level]) return false;
      if (!q) return true;
      return (
        a.time.toLowerCase().includes(q) ||
        a.level.toLowerCase().includes(q) ||
        t(EVENT_LEVEL_KEYS[a.level]).toLowerCase().includes(q) ||
        a.source.toLowerCase().includes(q) ||
        a.message.toLowerCase().includes(q)
      );
    });
  }, [classifiedAlerts, eventLevels, eventSearch, t]);

  const filteredIssues = React.useMemo(() => {
    const q = issueSearch.trim().toLowerCase();
    if (!q) return issues;
    return issues.filter((iss) =>
      `${iss.severity} ${iss.confidence} ${iss.name} ${iss.host} ${iss.path} ${iss.detail}`
        .toLowerCase()
        .includes(q),
    );
  }, [issues, issueSearch]);

  const toggleEventLevel = (level: EventLevel) => {
    setEventLevels((prev) => ({ ...prev, [level]: !prev[level] }));
  };

  const handleClearEvents = () => {
    if (onClearAlerts) {
      onClearAlerts();
      setHiddenAlertIds(new Set());
    } else {
      setHiddenAlertIds((prev) => {
        const next = new Set(prev);
        for (const a of alerts) next.add(a.id);
        return next;
      });
    }
    setSelectedAlertId(null);
  };

  const handleStartDrawerResize = (e: React.MouseEvent<HTMLDivElement>) => {
    e.preventDefault();
    const startY = e.clientY;
    const startHeight = drawerHeight;
    const onMove = (ev: MouseEvent) => {
      const delta = startY - ev.clientY;
      setDrawerHeight(Math.max(144, Math.min(440, startHeight + delta)));
    };
    const onUp = () => {
      window.removeEventListener("mousemove", onMove);
      window.removeEventListener("mouseup", onUp);
    };
    window.addEventListener("mousemove", onMove);
    window.addEventListener("mouseup", onUp);
  };

  const toolTabs = React.useRef<HTMLElement>(null);
  React.useLayoutEffect(() => {
    const nav = toolTabs.current;
    if (nav?.contains(document.activeElement)) {
      nav.querySelector<HTMLElement>('[role="tab"][aria-selected="true"]')?.focus();
    }
  }, [activeTool]);

  const handleNavKeyDown = React.useCallback(
    (e: React.KeyboardEvent<HTMLElement>, orientation: "horizontal" | "vertical") => {
      const prevKey = orientation === "vertical" ? "ArrowUp" : "ArrowLeft";
      const nextKey = orientation === "vertical" ? "ArrowDown" : "ArrowRight";
      if (e.key !== prevKey && e.key !== nextKey && e.key !== "Home" && e.key !== "End") {
        return;
      }
      e.preventDefault();
      const idx = NAV_ITEMS.findIndex((it) => it.id === activeTool);
      let nextIdx = idx;
      if (e.key === prevKey) nextIdx = (idx - 1 + NAV_ITEMS.length) % NAV_ITEMS.length;
      else if (e.key === nextKey) nextIdx = (idx + 1) % NAV_ITEMS.length;
      else if (e.key === "Home") nextIdx = 0;
      else if (e.key === "End") nextIdx = NAV_ITEMS.length - 1;
      const target = NAV_ITEMS[nextIdx];
      if (target) {
        onSelectTool(target.id);
        const tabs = e.currentTarget.querySelectorAll<HTMLElement>('[role="tab"]');
        tabs[nextIdx]?.focus();
      }
    },
    [activeTool, onSelectTool],
  );

  return (
    <div className="rs-workbench flex h-full w-full flex-col bg-sidebar text-foreground overflow-hidden">
      <a
        href="#main-content"
        className="sr-only focus:not-sr-only focus:fixed focus:left-2 focus:top-2 focus:z-[100] focus:rounded-md focus:border focus:border-border focus:bg-background focus:px-3 focus:py-1.5 focus:text-xs focus:font-medium focus:text-foreground focus:shadow-md focus:outline-none focus:ring-2 focus:ring-ring"
      >
        {t("shell.skipToWorkspace")}
      </a>
      {/* 1. Seamless Outer Shell Top Bar (40px, integrated OS titlebar + Command Bar + Theme Switcher) */}
      <header
        data-tauri-drag-region
        className={cn(
          "rs-titlebar flex min-h-10 shrink-0 items-center justify-between bg-sidebar gap-x-2 select-none",
          macTrafficLightInset ? "pl-[78px]" : "pl-3",
          framelessDesktop ? "pr-0" : "pr-3",
        )}
      >
        <div data-tauri-drag-region className="rs-project flex h-10 min-w-0 items-center gap-1">
          <BrandMark className="h-6 w-6 rounded-md shadow-2xs" />
          <DropdownMenu modal={false}>
            <DropdownMenuTrigger asChild>
              <Button
                type="button"
                variant="ghost"
                size="xs"
                className="max-w-60 gap-1.5 px-1.5 font-semibold tracking-tight text-foreground hover:bg-sidebar-accent"
              >
                <span className="shrink-0">Rust Suite</span>
                {projectSession && (
                  <span className="rs-project-name hidden md:inline-flex items-center gap-1 truncate border-l border-frame-line pl-2 py-0.5 text-xs font-medium text-muted-foreground">
                    <span className="truncate max-w-[110px]">
                      {projectSession.mode === "temporary"
                        ? t("project.modeTemporary")
                        : projectSession.name}
                    </span>
                    {projectSession.mode === "disk" && projectSession.dirty && (
                      <>
                        <span
                          className="h-1.5 w-1.5 shrink-0 rounded-full bg-[var(--brand-accent)]"
                          aria-hidden="true"
                        />
                        <span className="sr-only">{t("project.unsavedChanges")}</span>
                      </>
                    )}
                  </span>
                )}
                <ChevronDown className="h-3 w-3 shrink-0 text-muted-foreground" />
              </Button>
            </DropdownMenuTrigger>
            <DropdownMenuContent align="start" className="w-64">
              {projectSession && (
                <>
                  <DropdownMenuLabel className="flex flex-col gap-0.5 py-1.5">
                    <span className="text-xs font-semibold text-foreground truncate">
                      {projectSession.mode === "temporary"
                        ? t("project.modeTemporary")
                        : projectSession.name}
                    </span>
                    <span className="font-mono text-xs font-normal text-muted-foreground truncate">
                      {projectSession.filePath ?? t("project.temporaryHintTitle")}
                    </span>
                  </DropdownMenuLabel>
                  <DropdownMenuSeparator />
                </>
              )}
              {onSaveProject && (
                <DropdownMenuItem
                  onClick={onSaveProject}
                  disabled={savingProject}
                  className="flex items-center justify-between gap-2 text-xs"
                >
                  <span className="flex items-center gap-2">
                    <Save className="h-3.5 w-3.5 text-muted-foreground" />
                    <span>{t("project.save")}</span>
                  </span>
                  <span className="font-mono text-xs text-muted-foreground">
                    {formatShortcut("Mod+S")}
                  </span>
                </DropdownMenuItem>
              )}
              {onOpenSaveAs && (
                <DropdownMenuItem
                  onClick={onOpenSaveAs}
                  className="flex items-center justify-between gap-2 text-xs"
                >
                  <span className="flex items-center gap-2">
                    <HardDrive className="h-3.5 w-3.5 text-muted-foreground" />
                    <span>{t("project.saveAs")}</span>
                  </span>
                  <span className="font-mono text-xs text-muted-foreground">
                    {formatShortcut("Mod+Shift+S")}
                  </span>
                </DropdownMenuItem>
              )}
              {onOpenProjectSwitcher && (
                <DropdownMenuItem
                  onClick={onOpenProjectSwitcher}
                  className="flex items-center gap-2 text-xs"
                >
                  <FolderOpen className="h-3.5 w-3.5 text-muted-foreground" />
                  <span>{t("project.switchOrNew")}</span>
                </DropdownMenuItem>
              )}
              {recentProjects.length > 0 && onOpenRecentProject && (
                <>
                  <DropdownMenuSeparator />
                  <DropdownMenuLabel className="text-xs text-muted-foreground">
                    {t("project.recentMenu")}
                  </DropdownMenuLabel>
                  {recentProjects.slice(0, 5).map((item) => (
                    <DropdownMenuItem
                      key={item.filePath}
                      disabled={!item.exists}
                      onClick={() => onOpenRecentProject(item.filePath)}
                      className="flex items-center justify-between gap-2 text-xs"
                    >
                      <span className="truncate">{item.name}</span>
                      <span className="shrink-0 font-mono text-xs text-muted-foreground tabular-nums">
                        {item.entryCount}
                      </span>
                    </DropdownMenuItem>
                  ))}
                </>
              )}
            </DropdownMenuContent>
          </DropdownMenu>
        </div>

        <div data-tauri-drag-region className="rs-capture-slot flex min-w-0 flex-1 items-center gap-2">
          <HeaderCaptureStrip
            proxyStatus={proxyStatus}
            tunStatus={tunStatus}
            onTunStatusChange={onTunStatusChange}
            onSelectTunTarget={onSelectTunTarget}
            certificateTrusted={
              captureStatus?.osCaTrustSupported ? captureStatus.caTrustedInOs : undefined
            }
            onTrustOsCa={onTrustOsCa}
            tcpRunning={tcpRunning}
            udpRunning={udpRunning}
            mobileState={mobileState}
            onToggleMobileCapture={onToggleMobileCapture}
            onReinstallMobileCa={onReinstallMobileCa}
            onToggleMobilePower={onToggleMobilePower}
            onToggleMobileQuicFallback={onToggleMobileQuicFallback}
            trafficFilter={trafficFilter}
            trafficProcesses={trafficProcesses}
            mobileTrafficCount={mobileTrafficCount}
            onTrackMobileOnly={onTrackMobileOnly}
            onTrackProcess={onTrackProcess}
            onToggleTrackChildren={onToggleTrackChildren}
            onClearTrafficFilter={onClearTrafficFilter}
            onSelectTool={onSelectTool}
            onNotifyError={onCaptureNotifyError}
          />
          {projectSession && onSaveProject && (
            <ProjectSaveBar session={projectSession} saving={savingProject} onSave={onSaveProject} />
          )}
        </div>

        {/* Top-Right Action Icons + Integrated OS Window Controls */}
        <div className="flex items-center shrink-0">
          <div className="flex items-center gap-0.5 shrink-0">
          <Button
            variant="ghost"
            size="icon"
            onClick={handleTriggerLaunchBrowser}
            aria-label={t("shell.openBrowser")}
            title={browserFlash ? t("shell.browserLaunched") : t("shell.openBrowser")}
          >
            {browserFlash ? (
              <Check className="h-4 w-4 text-[var(--ok-fg)]" aria-hidden="true" />
            ) : (
              <Globe className="h-4 w-4" aria-hidden="true" />
            )}
          </Button>
          <Button
            type="button"
            variant="ghost"
            size="xs"
            onClick={() => setLocale(locale === "ko" ? "en" : "ko")}
            aria-label={
              locale === "ko"
                ? `KO ${t("shell.switchLanguageEn")}`
                : `EN ${t("shell.switchLanguageKo")}`
            }
            title={
              locale === "ko"
                ? t("shell.switchLanguageEn")
                : t("shell.switchLanguageKo")
            }
            className="h-7 px-1.5 font-mono text-xs font-semibold text-foreground"
          >
            {locale === "ko" ? "KO" : "EN"}
          </Button>
          <ThemeMenu modal={false} />
          <Button
            variant="ghost"
            size="icon"
            onClick={onToggleTheme}
            aria-label={t("shell.toggleTheme")}
            title={dark ? t("shell.switchToLight") : t("shell.switchToDark")}
          >
            {dark ? <Sun className="h-4 w-4" /> : <Moon className="h-4 w-4" />}
          </Button>
          <Button
            variant="ghost"
            size="icon"
            onClick={() => onOpenSettings("tools.proxy")}
            aria-label={t("shell.openSettings")}
            title={t("shell.openSettings")}
          >
            <Settings className="h-4 w-4" />
          </Button>
          </div>
          {framelessDesktop && (
            <>
              <span
                aria-hidden="true"
                className="ml-1.5 mr-0.5 h-4 w-px shrink-0 bg-sidebar-border"
              />
              <WindowControls onRequestClose={onRequestClose} />
            </>
          )}
        </div>
      </header>

      {/* Actionable browser TLS cert-rejection recovery banner (only shown on real rejection) */}
      {browserTlsRejection && (
        <div
          role="alert"
          data-testid="browser-tls-rejection-banner"
          className="flex shrink-0 flex-wrap items-center justify-between gap-2 border-b border-[var(--warn-fg)]/30 bg-[var(--warn-bg)] px-3 py-1.5 text-xs text-[var(--warn-fg)]"
        >
          <div className="flex min-w-0 flex-1 items-center gap-2">
            <ShieldAlert className="h-3.5 w-3.5 shrink-0" aria-hidden="true" />
            <span className="truncate font-medium">
              {t("header.browserTlsRejectedTitle", {
                proc: browserTlsRejection.clientProcess ?? "Browser",
                pid: browserTlsRejection.clientPid != null ? String(browserTlsRejection.clientPid) : "?",
                host: browserTlsRejection.host,
                alert: browserTlsRejection.alert ?? "cert_rejected",
              })}
            </span>
            <span className="hidden xl:inline truncate text-[11px] opacity-90">
              {browserTlsRejection.caTrustedInOs
                ? t("header.browserTlsStaleCacheHint")
                : t("header.browserTlsUntrustedHint")}
            </span>
          </div>
          <div className="flex shrink-0 items-center gap-1.5">
            {browserTlsRejection.caTrustedInOs ? (
              onReapplyOsCaTrust && (
                <Button
                  type="button"
                  size="xs"
                  variant="outline"
                  disabled={reapplyingCaTrust}
                  onClick={() => void onReapplyOsCaTrust()}
                  className="h-6 border-[var(--warn-fg)]/40 bg-background/80 px-2 text-xs text-foreground hover:bg-background"
                >
                  {reapplyingCaTrust
                    ? t("header.browserTlsReapplying")
                    : t("header.browserTlsReapplyBtn")}
                </Button>
              )
            ) : (
              onTrustOsCa && (
                <Button
                  type="button"
                  size="xs"
                  variant="outline"
                  onClick={() => void onTrustOsCa()}
                  className="h-6 border-[var(--warn-fg)]/40 bg-background/80 px-2 text-xs text-foreground hover:bg-background"
                >
                  {t("header.caUntrustedLabel")}
                </Button>
              )
            )}
            {onDismissBrowserTlsRejection && (
              <button
                type="button"
                aria-label={t("common.close")}
                onClick={onDismissBrowserTlsRejection}
                className="inline-flex h-5 w-5 cursor-pointer items-center justify-center rounded hover:bg-black/10 dark:hover:bg-white/10"
              >
                <X className="h-3.5 w-3.5" aria-hidden="true" />
              </button>
            )}
          </div>
        </div>
      )}

      {/* Optional Top Horizontal Tool Bar when toolTabsMode is text-icon, text, or icon */}
      {!isVerticalMode && (
        <div className="rs-scrollbar-slim flex h-9 shrink-0 items-center bg-sidebar px-2 overflow-x-auto">
          <nav
            aria-label={t("settings.toolTabs")}
            ref={toolTabs}
            role="tablist"
            aria-orientation="horizontal"
            onKeyDown={(e) => handleNavKeyDown(e, "horizontal")}
            className="rs-tool-tabs flex items-center gap-0.5"
          >
            {NAV_ITEMS.map((item) => {
              const label = t(item.labelKey);
              const active = activeTool === item.id;
              const live = toolIsLive(item.id);
              const showDot =
                live ||
                (item.id === "proxy" && proxyStatus.interceptEnabled) ||
                Boolean(unreadTools[item.id]);
              const isIconOnly = prefs.toolTabsMode === "icon";
              const isTextOnly = prefs.toolTabsMode === "text";

              return (
                <Button
                  key={item.id}
                  type="button"
                  role="tab"
                  tabIndex={active ? 0 : -1}
                  variant="ghost"
                  size={isIconOnly ? "icon" : "sm"}
                  aria-selected={active}
                  aria-label={isIconOnly ? label : undefined}
                  title={isIconOnly ? label : undefined}
                  onClick={() => onSelectTool(item.id)}
                  className={cn(
                    "relative shrink-0 gap-1.5 rounded-sm text-xs transition-colors",
                    isIconOnly ? "h-7 w-8 px-0" : "h-7 px-2.5",
                    active
                      ? "bg-raised text-foreground font-semibold shadow-control ring-1 ring-pane-line"
                      : "text-sidebar-foreground/90 hover:bg-sidebar-accent hover:text-sidebar-foreground",
                  )}
                >
                  {!isTextOnly && (
                    <span className={cn("shrink-0", active ? "text-foreground" : "text-muted-foreground")}>
                      {item.icon}
                    </span>
                  )}
                  {!isIconOnly && <span>{label}</span>}
                  {showDot && (
                    <>
                      <span
                        className={cn(
                          "h-1.5 w-1.5 rounded-full shrink-0",
                          live ? "bg-[var(--ok-fg)]" : "bg-foreground/65",
                          isIconOnly ? "absolute right-1 top-1" : "ml-0.5",
                        )}
                        aria-hidden="true"
                      />
                      <span className="sr-only">{t("tabs.activeIndicator")}</span>
                    </>
                  )}
                </Button>
              );
            })}
          </nav>
        </div>
      )}

      {/* 2. Body: Left Collapsible Sidebar (in Vertical mode) + Main Tool Workspace */}
      <div className="flex flex-1 min-h-0 overflow-hidden">
        {isVerticalMode && (
          <div className={cn("relative shrink-0", baseCompact ? "w-12" : "w-44")}>
            <aside
              aria-label={t("settings.toolTabs")}
              onMouseEnter={() => setHovered(true)}
              onMouseLeave={() => setHovered(false)}
              className={cn(
                "absolute inset-y-0 left-0 z-30 flex flex-col justify-between overflow-hidden bg-sidebar py-1 transition-[width,box-shadow] duration-150 ease-out",
                sidebarWidthClass,
                hoverExpanded && "rounded-r-lg border-r border-pane-line shadow-floating",
              )}
            >
              <nav
                className="rs-tool-tabs rs-scrollbar-slim -mx-1 flex min-h-0 flex-col gap-0.5 overflow-y-auto overscroll-contain p-1"
                ref={toolTabs}
                role="tablist"
                aria-orientation="vertical"
                aria-label={t("settings.toolTabs")}
                onKeyDown={(e) => handleNavKeyDown(e, "vertical")}
              >
                {NAV_ITEMS.map((item) => {
                  const label = t(item.labelKey);
                  const active = activeTool === item.id;
                  const live = toolIsLive(item.id);
                  const showDot =
                    live ||
                    (item.id === "proxy" && proxyStatus.interceptEnabled) ||
                    Boolean(unreadTools[item.id]);

                  return (
                    <Button
                      key={item.id}
                      type="button"
                      role="tab"
                      tabIndex={active ? 0 : -1}
                      variant="ghost"
                      size="default"
                      aria-selected={active}
                      aria-label={isCompact ? label : undefined}
                      title={isCompact ? label : undefined}
                      onClick={() => onSelectTool(item.id)}
                      className={cn(
                        "relative h-8 w-full shrink-0 justify-start gap-2.5 rounded-md px-2.5 text-[0.8125rem] font-medium transition-colors [&_svg]:size-4",
                        (item.id === "proxy" || item.id === "repeater" || item.id === "logger") && "rs-nav-break",
                        isCompact && "justify-center px-0",
                        active
                          ? "bg-raised text-foreground font-semibold shadow-control ring-1 ring-pane-line hover:bg-background"
                          : "text-sidebar-foreground/90 hover:bg-sidebar-accent hover:text-sidebar-foreground",
                      )}
                    >
                      <span className={cn("shrink-0", active ? "text-foreground" : "text-muted-foreground")}>
                        {item.icon}
                      </span>
                      {!isCompact && <span className="truncate">{label}</span>}
                      {showDot && (
                        <>
                          <span
                            className={cn(
                              "h-1.5 w-1.5 rounded-full shrink-0",
                              live ? "bg-[var(--ok-fg)]" : "bg-foreground/65",
                              isCompact ? "absolute right-1.5 top-1.5" : "ml-auto",
                            )}
                            aria-hidden="true"
                          />
                          <span className="sr-only">{t("tabs.activeIndicator")}</span>
                        </>
                      )}
                    </Button>
                  );
                })}
              </nav>

              {/* Bottom-left sidebar collapse button */}
              <div className={cn("pt-1", isCompact ? "flex justify-center" : "px-0.5")}>
                <Button
                  variant="ghost"
                  size="icon"
                  onClick={() => {
                    setHovered(false);
                    setCollapsed((c) => !c);
                  }}
                  aria-label={baseCompact ? t("shell.expandSidebar") : t("shell.collapseSidebar")}
                  title={baseCompact ? t("shell.expandSidebar") : t("shell.collapseSidebar")}
                >
                  {baseCompact ? (
                    <PanelLeftOpen className="h-4 w-4" />
                  ) : (
                    <PanelLeftClose className="h-4 w-4" />
                  )}
                </Button>
              </div>
            </aside>
          </div>
        )}

        {/* Floating Inset Workspace Card + Optional Resizable Bottom Drawer */}
        <div className={cn("flex flex-1 min-w-0 min-h-0 pb-0.5 pr-2", !isVerticalMode && "pl-2")}>
          <div className="flex flex-1 flex-col min-w-0 min-h-0 overflow-hidden rounded-lg border border-frame-line bg-background shadow-panel">
            <main id="main-content" tabIndex={-1} className="flex flex-1 flex-col min-h-0 overflow-hidden outline-none">
              <React.Suspense fallback={
                <div role="status" className="grid h-full place-items-center text-sm text-muted-foreground">
                  {t("common.loading")}
                </div>
              }>
                {children}
              </React.Suspense>
            </main>

            {drawer && (
            <section
              aria-label={drawer === "events" ? t("shell.eventLog") : t("shell.allIssues")}
              style={{ height: `${drawerHeight}px` }}
              className="flex shrink-0 flex-col border-t border-frame-line bg-card min-h-[144px] shadow-[0_-3px_10px_var(--shadow-soft)]"
            >
              {/* Drag & keyboard resize handle */}
              <div
                role="separator"
                tabIndex={0}
                aria-orientation="horizontal"
                aria-label={t("shell.resizeDrawer")}
                aria-valuenow={drawerHeight}
                aria-valuemin={144}
                aria-valuemax={440}
                onMouseDown={handleStartDrawerResize}
                onKeyDown={(e) => {
                  if (e.key === "ArrowUp") {
                    e.preventDefault();
                    setDrawerHeight((h) => Math.min(440, h + 24));
                  } else if (e.key === "ArrowDown") {
                    e.preventDefault();
                    setDrawerHeight((h) => Math.max(144, h - 24));
                  } else if (e.key === "Home") {
                    e.preventDefault();
                    setDrawerHeight(144);
                  } else if (e.key === "End") {
                    e.preventDefault();
                    setDrawerHeight(440);
                  }
                }}
                className="relative h-1 w-full shrink-0 cursor-row-resize bg-chrome after:absolute after:inset-y-0 after:left-1/2 after:w-8 after:-translate-x-1/2 after:rounded-full after:bg-control hover:bg-ring/30 focus-visible:bg-ring focus-visible:outline-none transition-colors"
              />

              {drawer === "events" ? (
                <>
                  {/* Event log top filter strip */}
                    <div className="rs-toolbar justify-between">
                    <div className="flex flex-wrap items-center gap-1.5">
                      <span className="mr-1 text-xs font-medium text-muted-foreground">
                        {t("eventLog.filter")}
                      </span>
                      {EVENT_LEVELS.map((level) => {
                        const active = eventLevels[level];
                        return (
                          <Button
                            key={level}
                            type="button"
                            variant={active ? "default" : "outline"}
                            size="xs"
                            aria-pressed={active}
                            onClick={() => toggleEventLevel(level)}
                            className="rounded-sm px-2 text-xs"
                          >
                            {t(EVENT_LEVEL_KEYS[level])}
                          </Button>
                        );
                      })}
                    </div>

                    <div className="flex items-center gap-1.5">
                      <div className="relative w-52">
                        <Search className="pointer-events-none absolute left-2 top-1.5 h-3.5 w-3.5 text-muted-foreground" />
                        <Input
                          type="search"
                          value={eventSearch}
                          onChange={(e) => setEventSearch(e.target.value)}
                          placeholder={t("eventLog.searchPlaceholder")}
                          aria-label={t("eventLog.searchPlaceholder")}
                          className="h-6 pl-7 pr-2 text-xs"
                        />
                      </div>
                      <Button
                        type="button"
                        variant="outline"
                        size="xs"
                        disabled={visibleAlerts.length === 0}
                        onClick={handleClearEvents}
                        title={t("common.clear")}
                      >
                        <Trash2 className="h-3 w-3" />
                        <span>{t("common.clear")}</span>
                      </Button>
                      <Button
                        type="button"
                        variant="ghost"
                        size="icon-xs"
                        onClick={() => setDrawer(null)}
                        aria-label={t("common.close")}
                        title={t("common.close")}
                      >
                        <X className="h-3.5 w-3.5" />
                      </Button>
                    </div>
                  </div>

                  {/* Event log 4-column table */}
                  <div
                    tabIndex={0}
                    role="region"
                    aria-label={t("shell.eventLog")}
                    className="flex-1 overflow-auto overscroll-contain focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-inset focus-visible:ring-ring"
                  >
                    <table className="rs-grid text-left text-xs">
                      <thead>
                        <tr>
                          <th className="w-28 px-3 py-1.5">{t("eventLog.time")}</th>
                          <th className="w-24 px-3 py-1.5">{t("eventLog.type")}</th>
                          <th className="w-28 px-3 py-1.5">{t("eventLog.source")}</th>
                          <th className="px-3 py-1.5">{t("eventLog.message")}</th>
                        </tr>
                      </thead>
                      <tbody>
                        {filteredAlerts.length === 0 ? (
                          <tr>
                            <td
                              colSpan={4}
                              className="px-3 py-6 text-center text-xs text-muted-foreground"
                            >
                              <div className="flex flex-col items-center gap-2">
                                <span>
                                  {visibleAlerts.length === 0
                                    ? t("eventLog.empty")
                                    : t("eventLog.emptyFiltered")}
                                </span>
                                {visibleAlerts.length > 0 && (
                                  <Button
                                    type="button"
                                    variant="outline"
                                    size="xs"
                                    onClick={() => {
                                      setEventSearch("");
                                      setEventLevels({
                                        Critical: true,
                                        Error: true,
                                        Info: true,
                                        Debug: true,
                                      });
                                    }}
                                  >
                                    {t("shell.clearFilter")}
                                  </Button>
                                )}
                              </div>
                            </td>
                          </tr>
                        ) : (
                          filteredAlerts.map((a, idx) => {
                            const selected = selectedAlertId === a.id;
                            return (
                              <tr
                                key={a.id}
                                tabIndex={0}
                                aria-selected={selected}
                                data-selected={selected ? "true" : undefined}
                                onClick={() => setSelectedAlertId(a.id)}
                                onKeyDown={(e) => {
                                  if (e.key === "Enter" || e.key === " ") {
                                    e.preventDefault();
                                    setSelectedAlertId(a.id);
                                  } else if (e.key === "ArrowDown" && idx + 1 < filteredAlerts.length) {
                                    e.preventDefault();
                                    (e.currentTarget.nextElementSibling as HTMLElement | null)?.focus();
                                  } else if (e.key === "ArrowUp" && idx > 0) {
                                    e.preventDefault();
                                    (e.currentTarget.previousElementSibling as HTMLElement | null)?.focus();
                                  }
                                }}
                                className="cursor-pointer focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-inset focus-visible:ring-ring"
                              >
                                <td className="px-3 py-1.5 font-mono text-xs tabular-nums text-muted-foreground whitespace-nowrap">
                                  {a.time}
                                </td>
                                <td className="px-3 py-1.5 text-xs whitespace-nowrap">
                                  <EventLevelBadge level={a.level} />
                                </td>
                                <td className="px-3 py-1.5 text-xs font-medium text-foreground whitespace-nowrap">
                                  {a.source}
                                </td>
                                <td className="px-3 py-1.5 text-xs text-foreground break-words">
                                  {a.message}
                                </td>
                              </tr>
                            );
                          })
                        )}
                      </tbody>
                    </table>
                  </div>
                </>
              ) : (
                <>
                  <div className="rs-pane-header py-1.5">
                    <span className="text-xs font-semibold text-foreground">
                      {t("shell.allIssues")}
                    </span>
                    <div className="flex items-center gap-1.5">
                      <div className="relative w-52">
                        <Search className="pointer-events-none absolute left-2 top-1.5 h-3.5 w-3.5 text-muted-foreground" />
                        <Input
                          type="search"
                          value={issueSearch}
                          onChange={(e) => setIssueSearch(e.target.value)}
                          placeholder={t("shell.searchIssues")}
                          aria-label={t("shell.searchIssues")}
                          className="h-6 pl-7 pr-2 text-xs"
                        />
                      </div>
                      <Button
                        type="button"
                        variant="ghost"
                        size="icon-xs"
                        onClick={() => setDrawer(null)}
                        aria-label={t("common.close")}
                        title={t("common.close")}
                      >
                        <X className="h-3.5 w-3.5" />
                      </Button>
                    </div>
                  </div>
                  <div
                    tabIndex={0}
                    role="region"
                    aria-label={t("shell.allIssues")}
                    className="flex-1 overflow-auto overscroll-contain focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-inset focus-visible:ring-ring"
                  >
                    <table className="rs-grid text-left text-xs">
                      <thead>
                        <tr>
                          <th className="w-24 px-3 py-1.5">{t("eventLog.time")}</th>
                          <th className="w-24 px-3 py-1.5">{t("shell.severity")}</th>
                          <th className="w-24 px-3 py-1.5">{t("shell.confidence")}</th>
                          <th className="px-3 py-1.5">{t("shell.issue")}</th>
                          <th className="px-3 py-1.5">{t("shell.location")}</th>
                        </tr>
                      </thead>
                      <tbody>
                        {filteredIssues.length === 0 ? (
                          <tr>
                            <td
                              colSpan={5}
                              className="px-3 py-6 text-center text-xs text-muted-foreground"
                            >
                              {t("shell.noIssues")}
                            </td>
                          </tr>
                        ) : (
                          filteredIssues.map((iss) => (
                            <tr key={iss.id}>
                              <td className="px-3 py-1.5 font-mono text-xs tabular-nums text-muted-foreground whitespace-nowrap">
                                {iss.time}
                              </td>
                              <td className="px-3 py-1.5 whitespace-nowrap">
                                <Badge
                                  variant={
                                    iss.severity === "High"
                                      ? "destructive"
                                      : iss.severity === "Medium"
                                        ? "warning"
                                        : iss.severity === "Low"
                                          ? "info"
                                          : "secondary"
                                  }
                                  className="text-xs"
                                >
                                  {iss.severity}
                                </Badge>
                              </td>
                              <td className="px-3 py-1.5 text-xs text-muted-foreground whitespace-nowrap">
                                {iss.confidence}
                              </td>
                              <td className="px-3 py-1.5 text-xs font-medium text-foreground">
                                {iss.name}
                              </td>
                              <td className="px-3 py-1.5 font-mono text-xs text-muted-foreground">
                                {iss.host}
                                {iss.path}
                              </td>
                            </tr>
                          ))
                        )}
                      </tbody>
                    </table>
                  </div>
                </>
              )}
            </section>
            )}
          </div>
        </div>
      </div>

      {/* 3. VS Code-style Seamless Bottom Monitoring Status Bar (28px) */}
      <footer className="rs-statusbar flex h-[var(--status-height)] shrink-0 items-center justify-between gap-2 bg-sidebar px-2 text-xs text-muted-foreground tabular-nums">
        <div className="flex min-w-0 items-center gap-1">
          <Button
            type="button"
            variant="ghost"
            size="xs"
            aria-pressed={drawer === "events"}
            onClick={() => setDrawer((d) => (d === "events" ? null : "events"))}
            className={cn(
              "h-6 gap-1.5 px-2 text-xs font-medium",
              drawer === "events"
                ? "bg-sidebar-accent text-foreground"
                : "text-foreground/85 hover:bg-sidebar-accent/60",
            )}
          >
            <ScrollText aria-hidden="true" />
            <span>{t("shell.eventLog")}</span>
            {visibleAlerts.length > 0 && (
              <span className="rs-counter">
                {visibleAlerts.length}
              </span>
            )}
          </Button>
          <Button
            type="button"
            variant="ghost"
            size="xs"
            aria-pressed={drawer === "issues"}
            onClick={() => setDrawer((d) => (d === "issues" ? null : "issues"))}
            className={cn(
              "h-6 gap-1.5 px-2 text-xs font-medium",
              drawer === "issues"
                ? "bg-sidebar-accent text-foreground"
                : "text-foreground/85 hover:bg-sidebar-accent/60",
            )}
          >
            <AlertCircle aria-hidden="true" />
            <span>{t("shell.allIssues")}</span>
            {issues.length > 0 && (
              <span className="rs-counter">
                {issues.length}
              </span>
            )}
          </Button>

          <span className="mx-1 hidden h-3.5 w-px bg-border sm:inline-block" aria-hidden="true" />

          {/* Live Engine Monitoring Items (VS Code-style clickable indicators) */}
          <div className="hidden sm:flex items-center gap-0.5">
            <Button
              type="button"
              variant="ghost"
              size="xs"
              onClick={() => onOpenSettings("tools.proxy")}
              title={t("shell.statusHttpTitle", { addr: proxyStatus.address })}
              className="h-6 gap-1.5 px-2 font-mono text-xs font-medium tabular-nums text-foreground/85 hover:bg-sidebar-accent/60 hover:text-foreground"
            >
              <span
                className={cn(
                  "h-1.5 w-1.5 shrink-0 rounded-full",
                  proxyStatus.listening ? "bg-[var(--ok-fg)]" : "bg-muted-foreground/60",
                )}
                aria-hidden="true"
              />
              <span>
                {proxyStatus.listening
                  ? t("shell.statusHttpListening", { port: proxyStatus.port })
                  : t("shell.statusHttpStopped")}
              </span>
            </Button>

            {captureStatus && onCaptureStatusChange ? (
              <CaptureControl
                status={captureStatus}
                onStatusChange={onCaptureStatusChange}
                tunStatus={tunStatus}
                onTunStatusChange={onTunStatusChange}
                tcpRunning={tcpRunning}
                onOpenTcpTab={() => onSelectTool("tcp")}
                onLaunchBrowser={handleTriggerLaunchBrowser}
                onNotifyError={onCaptureNotifyError}
              />
            ) : (
              <Button
                type="button"
                variant="ghost"
                size="xs"
                onClick={() => onSelectTool("tcp")}
                title={t("capture.subtitle")}
                className="h-6 gap-1.5 px-2 font-mono text-xs font-medium tabular-nums text-foreground/85 hover:bg-sidebar-accent/60 hover:text-foreground"
              >
                <span
                  className={cn(
                    "h-1.5 w-1.5 shrink-0 rounded-full",
                    tcpAnyLive
                      ? "bg-[var(--ok-fg)]"
                      : "bg-muted-foreground/60",
                  )}
                  aria-hidden="true"
                />
                <span>
                  {tcpRunning ? t("shell.statusTcpActive") : t("shell.statusTcpStandby")}
                </span>
              </Button>
            )}

            <Button
              type="button"
              variant="ghost"
              size="xs"
              onClick={() => onSelectTool("mcp")}
              title={t("shell.statusMcpTitle", {
                addr: captureStatus?.boundAddress ?? `127.0.0.1:${mcpPort}`,
              })}
              className="h-6 gap-1.5 px-2 font-mono text-xs font-medium tabular-nums text-foreground/85 hover:bg-sidebar-accent/60 hover:text-foreground"
            >
              <span
                className={cn(
                  "h-1.5 w-1.5 shrink-0 rounded-full",
                  mcpRunning ? "bg-[var(--ok-fg)]" : "bg-muted-foreground/60",
                )}
                aria-hidden="true"
              />
              <span>
                {mcpRunning
                  ? t("shell.statusMcpRunning", { port: mcpPort })
                  : t("shell.statusMcpStandby")}
              </span>
            </Button>
          </div>
        </div>

        <div className="hidden lg:flex items-center gap-2 whitespace-nowrap">
          <Info className="h-3.5 w-3.5 text-muted-foreground" aria-hidden="true" />
          <span className="text-xs text-foreground tabular-nums">
            {t("shell.memoryStatus", {
              used: memory.usedMb.toFixed(1),
              total: memory.totalGb.toFixed(2),
            })}
          </span>
          <div
            className="h-1.5 w-14 overflow-hidden rounded-full bg-frame-line"
            role="progressbar"
            aria-label={t("shell.memoryUsage")}
            aria-valuenow={Math.round(memory.fraction * 100)}
            aria-valuemin={0}
            aria-valuemax={100}
          >
            <div
              className="h-full rounded-full bg-foreground/55 transition-[width]"
              style={{
                width: `${Math.max(6, Math.min(100, Math.round(memory.fraction * 100)))}%`,
              }}
            />
          </div>
        </div>
      </footer>
    </div>
  );
}
