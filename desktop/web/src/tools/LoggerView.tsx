import * as React from "react";
import { useVirtualizer } from "@tanstack/react-virtual";
import * as ContextMenuPrimitive from "@radix-ui/react-context-menu";
import * as PopoverPrimitive from "@radix-ui/react-popover";
import {
  Check,
  ChevronRight,
  Copy,
  Download,
  ExternalLink,
  Filter,
  Globe,
  Link2,
  MoreVertical,
  Palette,
  RotateCcw,
  Search,
  Send,
  Shield,
  StickyNote,
  Target,
  Terminal,
  Trash2,
} from "lucide-react";
import { cn } from "@/lib/utils";
import { useI18n, type TranslationKey } from "@/lib/i18n";
import {
  extractLinksFromResponse,
  splitHttp,
  toCurlCommand,
} from "@/lib/http";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import { Switch } from "@/components/ui/switch";
import {
  ContextMenu,
  ContextMenuContent,
  ContextMenuItem,
  ContextMenuSeparator,
  ContextMenuTrigger,
} from "@/components/ui/context-menu";
import {
  ConfirmDialog,
  Dialog,
  DialogContent,
  DialogDescription,
  DialogTitle,
} from "@/components/ui/dialog";
import {
  ResizableHandle,
  ResizablePanel,
  ResizablePanelGroup,
} from "@/components/ui/resizable";
import { MessagePair } from "@/components/workbench/MessagePair";
import {
  DataGridTable,
  DataGridTh,
  useDataGridColumns,
  type DataGridColumnDef,
} from "@/components/workbench/DataGrid";
import { RightRailDock } from "@/components/workbench/RightRailDock";
import { ToolHeader } from "@/components/workbench/SubTabStrip";
import {
  InspectorPanel,
  NotesPanel,
} from "@/components/workbench/InspectorPanel";
import type { MessageContextActions } from "@/components/workbench/MessageViewer";
import {
  DEFAULT_LOGGER_CAPTURE_FILTER,
  DEFAULT_LOGGER_VIEW_FILTER,
  HIGHLIGHT_OPTIONS,
  HttpFilterDialog,
  applyHttpFilter,
  filterToLoggerConfig,
  loggerConfigToFilter,
  summarizeCaptureFilter,
  summarizeHttpFilter,
  type HttpFilterState,
} from "@/components/workbench/HttpFilterDialog";
import { backend, isTauri } from "@/bridge/client";
import {
  ensureEntryDetail,
  entryHasResponse,
  useHydratedEntry,
  useRustBodySearch,
} from "@/lib/entryDetailCache";
import type { HighlightColor, HttpEntry } from "@/bridge/types";

type RowContextActions = MessageContextActions & {
  onSendToSequencer?: () => void;
};

interface LoggerViewProps {
  entries: HttpEntry[];
  makeContextActions: (entry: HttpEntry) => MessageContextActions;
  onOpenSettings: (page: string) => void;
  onClearHistory?: () => void;
  onUpdateNote?: (id: number, notes: string) => void;
  onSetHighlight?: (id: number, color: HighlightColor | null) => void;
  onDeleteItem?: (id: number) => void;
}

type LoggerColumnKey =
  | "id"
  | "time"
  | "tool"
  | "method"
  | "host"
  | "path"
  | "query"
  | "paramCount"
  | "statusCode"
  | "length"
  | "startResponseMs"
  | "comment";

const LOGGER_COLUMNS: readonly {
  key: LoggerColumnKey;
  label: string;
  labelKey?: TranslationKey;
}[] = [
  { key: "id", label: "#" },
  { key: "time", label: "Time", labelKey: "eventLog.time" },
  { key: "tool", label: "Tool", labelKey: "logger.tool" },
  { key: "method", label: "Method", labelKey: "target.method" },
  { key: "host", label: "Host", labelKey: "target.host" },
  { key: "path", label: "Path", labelKey: "logger.path" },
  { key: "query", label: "Query", labelKey: "logger.query" },
  { key: "paramCount", label: "Param count", labelKey: "logger.paramCount" },
  { key: "statusCode", label: "Status code", labelKey: "target.statusCode" },
  { key: "length", label: "Length", labelKey: "target.length" },
  {
    key: "startResponseMs",
    label: "Start response timer",
    labelKey: "logger.startResponseTimer",
  },
  { key: "comment", label: "Comment", labelKey: "logger.comment" },
];

function createDefaultLoggerColumns(): Record<LoggerColumnKey, boolean> {
  const map = {} as Record<LoggerColumnKey, boolean>;
  for (const col of LOGGER_COLUMNS) {
    map[col.key] = true;
  }
  return map;
}

interface NoteDialogDraft {
  entryId: number;
  url: string;
  notes: string;
}

const SUB_TRIGGER_CLASS =
  "relative flex cursor-pointer select-none items-center justify-between gap-2 rounded-sm px-2 py-1.5 text-xs outline-none focus:bg-accent focus:text-accent-foreground data-[state=open]:bg-accent data-[disabled]:pointer-events-none data-[disabled]:opacity-50 [&_svg]:size-3.5";

const SUB_CONTENT_CLASS =
  "z-50 min-w-[11rem] overflow-hidden rounded-md border border-border bg-popover p-1 text-popover-foreground shadow-md";

function buildFullUrl(entry: HttpEntry): string {
  if (/^https?:\/\//i.test(entry.url)) return entry.url;
  const base = entry.host.replace(/\/$/, "");
  const path = entry.url.startsWith("/") ? entry.url : `/${entry.url}`;
  return `${base}${path}`;
}

function saveHttpItemToFile(entry: HttpEntry) {
  const payload = [
    `# Rust Suite Logger Item #${entry.id}`,
    `# Tool: ${entry.tool}`,
    `# URL: ${buildFullUrl(entry)}`,
    `# Time: ${entry.time}`,
    "",
    "=== REQUEST ===",
    entry.requestRaw,
    "",
    "=== RESPONSE ===",
    entry.responseRaw,
  ].join("\n");
  const blob = new Blob([payload], { type: "text/plain;charset=utf-8" });
  const url = URL.createObjectURL(blob);
  const a = document.createElement("a");
  a.href = url;
  a.download = `rust-suite-logger-item-${entry.id}.txt`;
  document.body.appendChild(a);
  a.click();
  a.remove();
  URL.revokeObjectURL(url);
}

function methodPillClass(method: string): string {
  switch (method.toUpperCase()) {
    case "GET":
      return "rs-method-pill rs-method-get";
    case "POST":
      return "rs-method-pill rs-method-post";
    case "PUT":
      return "rs-method-pill rs-method-put";
    case "PATCH":
      return "rs-method-pill rs-method-patch";
    case "DELETE":
      return "rs-method-pill rs-method-delete";
    default:
      return "rs-method-pill rs-method-other";
  }
}

function renderStatusPill(statusCode: number) {
  if (!statusCode) {
    return <span className="text-muted-foreground">-</span>;
  }
  let tone = "text-muted-foreground";
  if (statusCode >= 500) tone = "rs-status-5xx";
  else if (statusCode >= 400) tone = "rs-status-4xx";
  else if (statusCode >= 300) tone = "rs-status-3xx";
  else if (statusCode >= 200) tone = "rs-status-2xx";
  return <span className={cn("rs-status-pill", tone)}>{statusCode}</span>;
}

function getRowHighlightStyle(
  highlight: HighlightColor | null | undefined,
  selected: boolean,
): React.CSSProperties | undefined {
  if (!highlight || selected) return undefined;
  return { backgroundColor: `var(--hl-${highlight})` };
}

/** Logger workspace: Dual stacked Capture/View filter bars + all-tool traffic table + MessagePair. */
export function LoggerView({
  entries,
  makeContextActions,
  onOpenSettings,
  onClearHistory,
  onUpdateNote,
  onSetHighlight,
  onDeleteItem,
}: LoggerViewProps) {
  const { t } = useI18n();
  const [loggingOn, setLoggingOn] = React.useState(true);
  const [captureFilter, setCaptureFilter] = React.useState<HttpFilterState>(
    DEFAULT_LOGGER_CAPTURE_FILTER,
  );
  const [viewFilter, setViewFilter] = React.useState<HttpFilterState>(
    DEFAULT_LOGGER_VIEW_FILTER,
  );
  const [captureDialogOpen, setCaptureDialogOpen] = React.useState(false);
  const [viewDialogOpen, setViewDialogOpen] = React.useState(false);

  const [query, setQuery] = React.useState("");
  const [selectedId, setSelectedId] = React.useState<number | null>(
    entries[0]?.id ?? null,
  );
  const [visibleCols, setVisibleCols] = React.useState<
    Record<LoggerColumnKey, boolean>
  >(createDefaultLoggerColumns);
  const loggerGridCols = React.useMemo<
    readonly DataGridColumnDef<LoggerColumnKey>[]
  >(
    () => [
      { id: "id", defaultWidth: 48, minWidth: 44 },
      { id: "time", defaultWidth: 84, minWidth: 64 },
      { id: "tool", defaultWidth: 78, minWidth: 60 },
      { id: "method", defaultWidth: 70, minWidth: 54 },
      { id: "host", defaultWidth: 168, minWidth: 80 },
      { id: "path", defaultWidth: 200, minWidth: 90 },
      { id: "query", defaultWidth: 124, minWidth: 80 },
      { id: "paramCount", defaultWidth: 104, minWidth: 96, align: "right" },
      { id: "statusCode", defaultWidth: 92, minWidth: 64 },
      { id: "length", defaultWidth: 80, minWidth: 60, align: "right" },
      { id: "startResponseMs", defaultWidth: 112, minWidth: 72, align: "right" },
      { id: "comment", defaultWidth: 140, minWidth: 80 },
    ],
    [],
  );
  const loggerGrid = useDataGridColumns(
    "logger.history",
    loggerGridCols,
    visibleCols,
  );
  const [expandNonce, setExpandNonce] = React.useState(0);
  const [collapseNonce, setCollapseNonce] = React.useState(0);
  const [selectedText, setSelectedText] = React.useState("");

  // Optimistic local overrides for highlights, notes, and deletions
  const [highlightOverrides, setHighlightOverrides] = React.useState<
    Record<number, HighlightColor | null>
  >({});
  const [noteOverrides, setNoteOverrides] = React.useState<
    Record<number, string>
  >({});
  const [deletedIds, setDeletedIds] = React.useState<Set<number>>(
    () => new Set(),
  );
  const [noteDialog, setNoteDialog] = React.useState<NoteDialogDraft | null>(
    null,
  );
  const [clearConfirmOpen, setClearConfirmOpen] = React.useState(false);
  const [statusAnnouncement, setStatusAnnouncement] = React.useState("");
  const announceTimerRef = React.useRef<number | null>(null);

  const announce = React.useCallback((message: string) => {
    setStatusAnnouncement(message);
    if (announceTimerRef.current !== null) {
      window.clearTimeout(announceTimerRef.current);
    }
    announceTimerRef.current = window.setTimeout(() => {
      setStatusAnnouncement("");
    }, 2500);
  }, []);

  React.useEffect(() => {
    return () => {
      if (announceTimerRef.current !== null) {
        window.clearTimeout(announceTimerRef.current);
      }
    };
  }, []);

  // Sync Capture filter & enabled toggle from backend on mount
  React.useEffect(() => {
    let mounted = true;
    void backend
      .getLoggerConfig()
      .then((cfg) => {
        if (mounted) {
          setCaptureFilter(loggerConfigToFilter(cfg));
          if (typeof cfg.enabled === "boolean") {
            setLoggingOn(cfg.enabled);
          }
        }
      })
      .catch(() => {});
    return () => {
      mounted = false;
    };
  }, []);

  const activeEntries = React.useMemo(() => {
    return entries
      .filter((e) => !deletedIds.has(e.id))
      .map((e) => {
        const hasHl = Object.prototype.hasOwnProperty.call(
          highlightOverrides,
          e.id,
        );
        const hasNote = Object.prototype.hasOwnProperty.call(
          noteOverrides,
          e.id,
        );
        if (!hasHl && !hasNote) return e;
        return {
          ...e,
          highlight: hasHl ? highlightOverrides[e.id] : e.highlight,
          notes: hasNote ? noteOverrides[e.id] : e.notes,
        };
      });
  }, [entries, deletedIds, highlightOverrides, noteOverrides]);

  const entriesRevKey = `${activeEntries.length}:${activeEntries[0]?.id ?? 0}`;
  const filterBodyMatchIds = useRustBodySearch(
    viewFilter.searchTerm,
    viewFilter.searchRegex,
    viewFilter.searchCaseSensitive,
    entriesRevKey,
  );
  const quickBodyMatchIds = useRustBodySearch(query, false, false, entriesRevKey);

  const filtered = React.useMemo(() => {
    const base = applyHttpFilter(
      activeEntries,
      viewFilter,
      undefined,
      filterBodyMatchIds,
    );
    const q = query.trim().toLowerCase();
    if (!q) return base;
    return base.filter(
      (e) =>
        quickBodyMatchIds?.has(e.id) ||
        `${e.id} ${e.tool} ${e.method} ${e.host} ${e.path} ${e.query} ${e.notes} ${e.statusCode}`
          .toLowerCase()
          .includes(q),
    );
  }, [activeEntries, viewFilter, filterBodyMatchIds, query, quickBodyMatchIds]);

  const loggerScrollRef = React.useRef<HTMLDivElement | null>(null);
  const loggerVirtualizer = useVirtualizer({
    count: filtered.length,
    getScrollElement: () => loggerScrollRef.current,
    estimateSize: () => 28,
    overscan: 14,
  });

  const active =
    filtered.find((e) => e.id === selectedId) ?? filtered[0] ?? null;
  const hydratedActive = useHydratedEntry(active);

  const handleToggleLogging = async (checked: boolean) => {
    setLoggingOn(checked);
    try {
      const confirmed = await backend.setLoggingEnabled(checked);
      setLoggingOn(confirmed);
    } catch {
      /* keep local toggle if backend call fails */
    }
  };

  const handleApplyCaptureFilter = (next: HttpFilterState) => {
    setCaptureFilter(next);
    const dto = filterToLoggerConfig(next);
    void backend
      .setLoggerConfig(dto)
      .then((saved) => {
        setCaptureFilter(loggerConfigToFilter(saved));
      })
      .catch(() => {});
  };

  const handleSetHighlight = React.useCallback(
    (id: number, color: HighlightColor | null) => {
      setHighlightOverrides((prev) => ({ ...prev, [id]: color }));
      if (onSetHighlight) {
        onSetHighlight(id, color);
      } else {
        void backend.updateEntryHighlight(id, color).catch(() => {});
      }
    },
    [onSetHighlight],
  );

  const handleUpdateNote = React.useCallback(
    (id: number, notes: string) => {
      setNoteOverrides((prev) => ({ ...prev, [id]: notes }));
      if (onUpdateNote) {
        onUpdateNote(id, notes);
      } else {
        void backend.updateEntryNote(id, notes).catch(() => {});
      }
    },
    [onUpdateNote],
  );

  const handleDeleteItem = React.useCallback(
    (id: number) => {
      setDeletedIds((prev) => {
        const next = new Set(prev);
        next.add(id);
        return next;
      });
      if (selectedId === id) {
        setSelectedId(null);
      }
      if (onDeleteItem) {
        onDeleteItem(id);
      } else {
        void backend.deleteProxyItem(id).catch(() => {});
      }
    },
    [selectedId, onDeleteItem],
  );

  const handleClear = () => {
    setDeletedIds(new Set());
    setHighlightOverrides({});
    setNoteOverrides({});
    if (onClearHistory) {
      onClearHistory();
    } else {
      void backend.clearHistory();
    }
    setSelectedId(null);
  };

  const handleOpenResponseInBrowser = React.useCallback((entry: HttpEntry) => {
    void ensureEntryDetail(entry).then((full) => {
      const fullUrl = buildFullUrl(full);
      const { body } = splitHttp(full.responseRaw);
      if (!isTauri() && body.trim()) {
        const blob = new Blob([body], { type: "text/html;charset=utf-8" });
        const blobUrl = URL.createObjectURL(blob);
        window.open(blobUrl, "_blank", "noopener,noreferrer");
        window.setTimeout(() => URL.revokeObjectURL(blobUrl), 60_000);
        return;
      }
      const targetUrl =
        body.trim() && body.length <= 24_000
          ? `data:text/html;charset=utf-8,${encodeURIComponent(body)}`
          : fullUrl;
      void backend.launchBrowser(targetUrl);
    });
  }, []);

  const handleRequestInBrowser = React.useCallback((entry: HttpEntry) => {
    void backend.launchBrowser(buildFullUrl(entry));
  }, []);

  const handleExportJson = () => {
    if (filtered.length === 0) return;
    const blob = new Blob([JSON.stringify(filtered, null, 2)], {
      type: "application/json",
    });
    const url = URL.createObjectURL(blob);
    const stamp = new Date().toISOString().replace(/[:.]/g, "-").slice(0, 19);
    const a = document.createElement("a");
    a.href = url;
    a.download = `rust-suite-logger-${stamp}.json`;
    document.body.appendChild(a);
    a.click();
    a.remove();
    URL.revokeObjectURL(url);
    announce(`${t("common.export")} JSON`);
  };

  const handleSaveNoteDialog = (e: React.FormEvent) => {
    e.preventDefault();
    if (!noteDialog) return;
    handleUpdateNote(noteDialog.entryId, noteDialog.notes);
    setNoteDialog(null);
  };

  const captureSummary = React.useMemo(
    () => summarizeCaptureFilter(captureFilter),
    [captureFilter],
  );

  const viewSummary = React.useMemo(
    () => summarizeHttpFilter(viewFilter, "logger-view"),
    [viewFilter],
  );

  return (
    <div className="flex h-full flex-col overflow-hidden">
      {/* Unified 40px ToolHeader matching all 10 workbench tools */}
      <ToolHeader
        title={t("nav.logger")}
        badge={
          <Badge variant="outline" className="gap-1.5 rounded-full bg-background font-mono text-xs tabular-nums">
            <span
              className={cn(
                "h-1.5 w-1.5 rounded-full shrink-0",
                loggingOn ? "bg-[var(--ok-fg)]" : "bg-muted-foreground",
              )}
              aria-hidden="true"
            />
            {filtered.length} / {activeEntries.length}
          </Badge>
        }
        leftSlot={
          <Button
            type="button"
            variant="outline"
            size="xs"
            onClick={() => setCaptureDialogOpen(true)}
            title={`${t("logger.captureFilter")}: ${captureSummary}`}
            className="flex-1 min-w-0 max-w-2xl justify-start gap-1.5 bg-background font-normal text-foreground"
          >
            <Filter className="h-3 w-3 shrink-0 text-muted-foreground" aria-hidden="true" />
            <span className="truncate">
              {t("logger.captureFilter")}: {captureSummary}
            </span>
          </Button>
        }
        rightSlot={
          <label className="inline-flex shrink-0 items-center gap-1.5 text-xs text-foreground cursor-pointer select-none">
            <Switch
              checked={loggingOn}
              onCheckedChange={handleToggleLogging}
              aria-label={loggingOn ? t("logger.loggingOn") : t("logger.loggingOff")}
            />
            <span>{loggingOn ? t("logger.loggingOn") : t("logger.loggingOff")}</span>
          </label>
        }
        onOpenSettings={() => onOpenSettings("ui.display")}
        settingsLabel={t("settings.title")}
      />

      {/* Unified Filter & Search sub-bar matching Proxy & Target */}
      <div className="flex h-10 shrink-0 items-center gap-2 border-b border-border bg-[var(--chrome)]/50 px-3">
        <Button
          type="button"
          variant="outline"
          size="sm"
          onClick={() => setViewDialogOpen(true)}
          title={`${t("logger.viewFilter")}: ${viewSummary}`}
          className="flex-1 min-w-0 justify-start gap-2 bg-background font-normal text-foreground"
        >
          <Filter className="h-3.5 w-3.5 shrink-0 text-muted-foreground" aria-hidden="true" />
          <span className="truncate">
            {t("logger.viewFilter")}: {viewSummary}
          </span>
        </Button>

        <div className="relative w-56 shrink-0">
          <Input
            type="search"
            value={query}
            onChange={(e) => setQuery(e.target.value)}
            placeholder={t("common.search")}
            aria-label={t("common.search")}
            className="bg-background pr-7"
          />
          <Search className="pointer-events-none absolute right-2 top-1.5 h-3.5 w-3.5 text-muted-foreground" />
        </div>

        <PopoverPrimitive.Root>
          <PopoverPrimitive.Trigger asChild>
            <Button
              variant="ghost"
              size="icon-xs"
              aria-label={t("proxy.columns")}
              title={t("proxy.columns")}
            >
              <MoreVertical className="h-3.5 w-3.5" />
            </Button>
          </PopoverPrimitive.Trigger>
          <PopoverPrimitive.Portal>
            <PopoverPrimitive.Content
              align="end"
              sideOffset={6}
              className="z-50 w-64 rounded-md border border-border bg-popover p-3 text-xs text-popover-foreground shadow-md"
            >
              <div className="flex items-center justify-between border-b border-border pb-2 mb-2">
                <span className="font-semibold text-foreground">
                  {t("proxy.columns")}
                </span>
                <Button
                  type="button"
                  variant="ghost"
                  size="xs"
                  onClick={() => {
                    setVisibleCols(createDefaultLoggerColumns());
                    loggerGrid.resetColumns();
                  }}
                >
                  {t("common.reset")}
                </Button>
              </div>
              <div className="grid grid-cols-2 gap-x-2 gap-y-1.5">
                {LOGGER_COLUMNS.map((col) => (
                  <label
                    key={col.key}
                    className="inline-flex items-center gap-1.5 text-xs text-foreground cursor-pointer select-none"
                  >
                    <input
                      type="checkbox"
                      checked={visibleCols[col.key]}
                      onChange={(e) =>
                        setVisibleCols((prev) => ({
                          ...prev,
                          [col.key]: e.target.checked,
                        }))
                      }
                      className="h-3.5 w-3.5 rounded-xs border border-input accent-primary cursor-pointer"
                    />
                    <span className="truncate">
                      {col.labelKey ? t(col.labelKey) : col.label}
                    </span>
                  </label>
                ))}
              </div>
              <div className="mt-2.5 flex items-center justify-between border-t border-border pt-2">
                <Button
                  type="button"
                  variant="outline"
                  size="xs"
                  disabled={filtered.length === 0}
                  onClick={handleExportJson}
                >
                  <Download className="h-3 w-3" /> {t("common.export")} JSON
                </Button>
                <Button
                  type="button"
                  variant="outline"
                  size="xs"
                  disabled={activeEntries.length === 0}
                  onClick={() => setClearConfirmOpen(true)}
                >
                  <Trash2 className="h-3 w-3" aria-hidden="true" /> {t("common.clear")}
                </Button>
              </div>
            </PopoverPrimitive.Content>
          </PopoverPrimitive.Portal>
        </PopoverPrimitive.Root>
      </div>

      <ResizablePanelGroup direction="vertical" className="flex-1 min-h-0">
        <ResizablePanel defaultSize={42} minSize={18}>
          <div
            ref={loggerScrollRef}
            className="h-full overflow-auto scroll-pt-8"
          >
            <DataGridTable grid={loggerGrid}>
              <thead>
                <tr>
                  {loggerGrid.visibleColumns.map((col, idx) => {
                    const colLabel =
                      col.id === "id"
                        ? "#"
                        : col.id === "time"
                          ? t("eventLog.time")
                          : col.id === "tool"
                            ? t("logger.tool")
                            : col.id === "method"
                              ? t("target.method")
                              : col.id === "host"
                                ? t("target.host")
                                : col.id === "path"
                                  ? t("logger.path")
                                  : col.id === "query"
                                    ? t("logger.query")
                                    : col.id === "paramCount"
                                      ? t("logger.paramCount")
                                      : col.id === "statusCode"
                                        ? t("target.statusCode")
                                        : col.id === "length"
                                          ? t("target.length")
                                          : col.id === "startResponseMs"
                                            ? t("logger.startResponseTimer")
                                            : t("logger.comment");
                    return (
                      <DataGridTh
                        key={col.id}
                        grid={loggerGrid}
                        col={col}
                        colLabel={colLabel}
                        isLast={idx === loggerGrid.visibleColumns.length - 1}
                      >
                        {colLabel}
                      </DataGridTh>
                    );
                  })}
                </tr>
              </thead>
              <tbody>
                {filtered.length === 0 ? (
                  <tr>
                    <td
                      colSpan={loggerGrid.visibleColumns.length}
                      className="px-4 py-10 text-center text-muted-foreground"
                    >
                      {activeEntries.length === 0 ? (
                        <div className="flex flex-col items-center gap-2.5">
                          <div className="space-y-1">
                            <p className="text-sm font-semibold text-foreground">
                              {t("logger.emptyTitle")}
                            </p>
                            <p className="max-w-md text-xs text-muted-foreground">
                              {t("logger.emptyDesc")}
                            </p>
                          </div>
                          {!loggingOn && (
                            <Button
                              type="button"
                              variant="default"
                              size="xs"
                              onClick={() => void handleToggleLogging(true)}
                            >
                              {t("logger.resumeCapture")}
                            </Button>
                          )}
                        </div>
                      ) : (
                        <div className="flex flex-col items-center gap-2">
                          <span>{t("common.noItems")}</span>
                          <Button
                            type="button"
                            variant="outline"
                            size="xs"
                            onClick={() => {
                              setViewFilter(DEFAULT_LOGGER_VIEW_FILTER);
                              setQuery("");
                            }}
                          >
                            <RotateCcw className="h-3 w-3" aria-hidden="true" />{" "}
                            {t("common.reset")}
                          </Button>
                        </div>
                      )}
                    </td>
                  </tr>
                ) : (() => {
                  const virtualRows = loggerVirtualizer.getVirtualItems();
                  const paddingTop =
                    virtualRows.length > 0 ? virtualRows[0].start : 0;
                  const paddingBottom =
                    virtualRows.length > 0
                      ? loggerVirtualizer.getTotalSize() -
                        virtualRows[virtualRows.length - 1].end
                      : 0;
                  const colSpan = loggerGrid.visibleColumns.length;
                  return (
                    <>
                      {paddingTop > 0 && (
                        <tr aria-hidden="true">
                          <td
                            colSpan={colSpan}
                            style={{ height: paddingTop, padding: 0, border: 0 }}
                          />
                        </tr>
                      )}
                      {virtualRows.map((vRow) => {
                        const rowIdx = vRow.index;
                        const e = filtered[rowIdx];
                        if (!e) return null;
                        const sel = active?.id === e.id;
                        const rowActions = makeContextActions(
                          e,
                        ) as RowContextActions;
                        const fullUrl = buildFullUrl(e);
                        const startTimerMs = e.startResponseMs ?? e.responseTimeMs;
                        return (
                          <ContextMenu key={e.id}>
                            <ContextMenuTrigger asChild>
                              <tr
                                tabIndex={0}
                                aria-selected={sel}
                                onClick={() => setSelectedId(e.id)}
                                onContextMenu={() => setSelectedId(e.id)}
                                onKeyDown={(ev) => {
                                  if (ev.key === "Enter" || ev.key === " ") {
                                    ev.preventDefault();
                                    setSelectedId(e.id);
                                  } else if (
                                    ev.key === "ArrowDown" ||
                                    ev.key === "ArrowUp"
                                  ) {
                                    ev.preventDefault();
                                    const delta = ev.key === "ArrowDown" ? 1 : -1;
                                    const nextIdx = rowIdx + delta;
                                    const nextEntry = filtered[nextIdx];
                                    if (!nextEntry) return;
                                    loggerVirtualizer.scrollToIndex(nextIdx, {
                                      align: "auto",
                                    });
                                    setSelectedId(nextEntry.id);
                                  }
                                }}
                            data-selected={sel ? "true" : undefined}
                            data-highlighted={e.highlight ? "true" : undefined}
                            style={getRowHighlightStyle(e.highlight, sel)}
                            className={cn(
                              "cursor-pointer focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-inset focus-visible:ring-ring",
                              sel && "font-medium",
                            )}
                          >
                            {loggerGrid.visibleColumns.map((col) => {
                              switch (col.id) {
                                case "id":
                                  return (
                                    <td
                                      key={col.id}
                                      className="px-2.5 py-1 tabular-nums text-muted-foreground"
                                    >
                                      {e.id}
                                    </td>
                                  );
                                case "time":
                                  return (
                                    <td
                                      key={col.id}
                                      className="px-2.5 py-1 tabular-nums text-muted-foreground whitespace-nowrap"
                                    >
                                      {e.time}
                                    </td>
                                  );
                                case "tool":
                                  return (
                                    <td
                                      key={col.id}
                                      className="px-2.5 py-1 whitespace-nowrap truncate"
                                    >
                                      {e.tool}
                                    </td>
                                  );
                                case "method":
                                  return (
                                    <td
                                      key={col.id}
                                      className="px-2.5 py-1 whitespace-nowrap"
                                    >
                                      <span className={methodPillClass(e.method)}>
                                        {e.method}
                                      </span>
                                    </td>
                                  );
                                case "host":
                                  return (
                                    <td
                                      key={col.id}
                                      className="px-2.5 py-1 font-mono truncate"
                                      title={e.host}
                                    >
                                      {e.host.replace(/^https?:\/\//, "")}
                                    </td>
                                  );
                                case "path":
                                  return (
                                    <td
                                      key={col.id}
                                      className="px-2.5 py-1 font-mono truncate"
                                      title={e.path}
                                    >
                                      {e.path}
                                    </td>
                                  );
                                case "query":
                                  return (
                                    <td
                                      key={col.id}
                                      className="px-2.5 py-1 font-mono text-muted-foreground truncate"
                                      title={e.query}
                                    >
                                      {e.query}
                                    </td>
                                  );
                                case "paramCount":
                                  return (
                                    <td
                                      key={col.id}
                                      className="px-2.5 py-1 text-right tabular-nums whitespace-nowrap"
                                    >
                                      {e.paramCount > 0 ? (
                                        <span className="inline-flex items-center justify-end gap-1 font-medium text-foreground">
                                          <Check className="h-3 w-3 text-muted-foreground" />
                                          {e.paramCount}
                                        </span>
                                      ) : e.hasParams ? (
                                        <span className="inline-flex items-center justify-end text-muted-foreground">
                                          <Check className="h-3 w-3" />
                                        </span>
                                      ) : (
                                        <span className="text-muted-foreground">0</span>
                                      )}
                                    </td>
                                  );
                                case "statusCode":
                                  return (
                                    <td
                                      key={col.id}
                                      className="px-2.5 py-1 whitespace-nowrap"
                                    >
                                      {renderStatusPill(e.statusCode)}
                                    </td>
                                  );
                                case "length":
                                  return (
                                    <td
                                      key={col.id}
                                      className="px-2.5 py-1 text-right tabular-nums"
                                    >
                                      {e.length}
                                    </td>
                                  );
                                case "startResponseMs":
                                  return (
                                    <td
                                      key={col.id}
                                      className="px-2.5 py-1 text-right tabular-nums text-muted-foreground whitespace-nowrap"
                                    >
                                      {startTimerMs} ms
                                    </td>
                                  );
                                case "comment":
                                  return (
                                    <td
                                      key={col.id}
                                      className="px-2.5 py-1 text-muted-foreground truncate"
                                      title={e.notes}
                                    >
                                      {e.notes}
                                    </td>
                                  );
                              }
                            })}
                          </tr>
                        </ContextMenuTrigger>

                        <ContextMenuContent className="w-64">
                          <ContextMenuPrimitive.Label
                            title={fullUrl}
                            className="px-2 py-1 font-mono text-xs text-muted-foreground truncate"
                          >
                            {fullUrl}
                          </ContextMenuPrimitive.Label>
                          <ContextMenuSeparator />

                          <ContextMenuItem
                            disabled={!rowActions.onAddToScope}
                            onClick={() => rowActions.onAddToScope?.()}
                          >
                            <Target /> {t("mindmap.addToScope")}
                          </ContextMenuItem>

                          <ContextMenuSeparator />

                          <ContextMenuItem
                            disabled={!rowActions.onSendToIntruder}
                            onClick={() => rowActions.onSendToIntruder?.()}
                          >
                            {t("common.sendToIntruder")}
                          </ContextMenuItem>
                          <ContextMenuItem
                            disabled={!rowActions.onSendToRepeater}
                            onClick={() => rowActions.onSendToRepeater?.()}
                          >
                            <Send /> {t("common.sendToRepeater")}
                          </ContextMenuItem>
                          <ContextMenuItem
                            disabled={!rowActions.onSendToSequencer}
                            onClick={() => rowActions.onSendToSequencer?.()}
                          >
                            {t("common.sendToSequencer")}
                          </ContextMenuItem>
                          <ContextMenuItem
                            disabled={!rowActions.onSendToComparer}
                            onClick={() => {
                              void ensureEntryDetail(e).then((full) =>
                                rowActions.onSendToComparer?.(full.requestRaw),
                              );
                            }}
                          >
                            {t("common.sendToComparer")} ({t("editor.request")})
                          </ContextMenuItem>
                          <ContextMenuItem
                            disabled={
                              !rowActions.onSendToComparer || !entryHasResponse(e)
                            }
                            onClick={() => {
                              void ensureEntryDetail(e).then((full) =>
                                rowActions.onSendToComparer?.(full.responseRaw),
                              );
                            }}
                          >
                            {t("common.sendToComparer")} ({t("editor.response")})
                          </ContextMenuItem>
                          <ContextMenuItem
                            disabled={!rowActions.onSendToDecoder}
                            onClick={() => {
                              void ensureEntryDetail(e).then((full) =>
                                rowActions.onSendToDecoder?.(full.requestRaw),
                              );
                            }}
                          >
                            {t("common.sendToDecoder")}
                          </ContextMenuItem>
                          <ContextMenuItem
                            disabled={!rowActions.onSendToOrganizer}
                            onClick={() => rowActions.onSendToOrganizer?.()}
                          >
                            {t("common.sendToOrganizer")}
                          </ContextMenuItem>

                          <ContextMenuSeparator />

                          <ContextMenuItem
                            disabled={!entryHasResponse(e)}
                            onClick={() => handleOpenResponseInBrowser(e)}
                          >
                            <ExternalLink /> Open response in browser
                          </ContextMenuItem>
                          <ContextMenuItem
                            onClick={() => handleRequestInBrowser(e)}
                          >
                            <Globe /> Request in browser
                          </ContextMenuItem>

                          <ContextMenuSeparator />

                          <ContextMenuItem
                            onClick={() =>
                              setNoteDialog({
                                entryId: e.id,
                                url: fullUrl,
                                notes: e.notes,
                              })
                            }
                          >
                            <StickyNote /> {t("proxy.addNotes")}
                          </ContextMenuItem>

                          <ContextMenuPrimitive.Sub>
                            <ContextMenuPrimitive.SubTrigger
                              className={SUB_TRIGGER_CLASS}
                            >
                              <span className="inline-flex items-center gap-2">
                                <Palette className="h-3.5 w-3.5" />
                                {t("proxy.highlight")}
                              </span>
                              <ChevronRight className="h-3.5 w-3.5 text-muted-foreground" />
                            </ContextMenuPrimitive.SubTrigger>
                            <ContextMenuPrimitive.Portal>
                              <ContextMenuPrimitive.SubContent
                                className={SUB_CONTENT_CLASS}
                              >
                                {HIGHLIGHT_OPTIONS.map((opt) => (
                                  <ContextMenuItem
                                    key={opt.color}
                                    onClick={() =>
                                      handleSetHighlight(e.id, opt.color)
                                    }
                                  >
                                    <span
                                      className="h-3.5 w-3.5 shrink-0 rounded-xs border border-border"
                                      style={{
                                        backgroundColor: `var(--hl-${opt.color})`,
                                      }}
                                    />
                                    <span>{opt.label}</span>
                                    {e.highlight === opt.color && (
                                      <Check className="ml-auto h-3.5 w-3.5" />
                                    )}
                                  </ContextMenuItem>
                                ))}
                                <ContextMenuSeparator />
                                <ContextMenuItem
                                  onClick={() => handleSetHighlight(e.id, null)}
                                >
                                  {t("common.clear")}
                                </ContextMenuItem>
                              </ContextMenuPrimitive.SubContent>
                            </ContextMenuPrimitive.Portal>
                          </ContextMenuPrimitive.Sub>

                          <ContextMenuSeparator />

                          <ContextMenuItem
                            className="text-[var(--err-fg)] focus:text-[var(--err-fg)]"
                            onClick={() => handleDeleteItem(e.id)}
                          >
                            <Trash2 /> {t("proxy.deleteItem")}
                          </ContextMenuItem>
                          <ContextMenuItem
                            className="text-[var(--err-fg)] focus:text-[var(--err-fg)]"
                            onClick={() => setClearConfirmOpen(true)}
                          >
                            <Trash2 /> {t("proxy.clearHistory")}
                          </ContextMenuItem>

                          <ContextMenuSeparator />

                          <ContextMenuItem
                            onClick={() => {
                              void navigator.clipboard?.writeText(fullUrl);
                              announce(`${t("common.copied")}: ${t("mindmap.copyUrl")}`);
                            }}
                          >
                            <Copy /> {t("mindmap.copyUrl")}
                          </ContextMenuItem>
                          <ContextMenuItem
                            onClick={() => {
                              void ensureEntryDetail(e).then((full) => {
                                void navigator.clipboard?.writeText(
                                  toCurlCommand(full.host, full.requestRaw),
                                );
                                announce(`${t("common.copied")}: ${t("proxy.copyCurlBash")}`);
                              });
                            }}
                          >
                            <Terminal /> {t("proxy.copyCurlBash")}
                          </ContextMenuItem>
                          <ContextMenuItem
                            disabled={!entryHasResponse(e)}
                            onClick={() => {
                              void ensureEntryDetail(e).then((full) => {
                                const links = extractLinksFromResponse(
                                  full.responseRaw,
                                );
                                if (links.length > 0) {
                                  void navigator.clipboard?.writeText(
                                    links.join("\n"),
                                  );
                                  announce(`${t("common.copied")}: ${t("editor.copyLinks")}`);
                                }
                              });
                            }}
                          >
                            <Link2 /> {t("editor.copyLinks")}
                          </ContextMenuItem>
                          <ContextMenuItem
                            onClick={() => {
                              void ensureEntryDetail(e).then((full) => {
                                saveHttpItemToFile(full);
                                announce(`${t("common.save")} #${full.id}`);
                              });
                            }}
                          >
                            <Download /> {t("common.save")}
                          </ContextMenuItem>
                        </ContextMenuContent>
                      </ContextMenu>
                    );
                  })}
                      {paddingBottom > 0 && (
                        <tr aria-hidden="true">
                          <td
                            colSpan={colSpan}
                            style={{ height: paddingBottom, padding: 0, border: 0 }}
                          />
                        </tr>
                      )}
                    </>
                  );
                })()}
              </tbody>
            </DataGridTable>
          </div>
        </ResizablePanel>

        <ResizableHandle />

        <ResizablePanel defaultSize={58} minSize={24}>
          <div className="flex h-full min-h-0">
            <div className="flex-1 min-w-0">
              <MessagePair
                entryId={hydratedActive?.id}
                detectedCharset={hydratedActive?.detectedCharset}
                requestRaw={hydratedActive?.requestRaw ?? ""}
                originalRequestRaw={hydratedActive?.originalRequestRaw ?? undefined}
                responseRaw={hydratedActive?.responseRaw ?? ""}
                requestTruncated={hydratedActive?.requestTruncated}
                responseTruncated={hydratedActive?.responseTruncated}
                requestTotalBytes={hydratedActive?.requestTotalBytes}
                responseTotalBytes={
                  hydratedActive?.responseTotalBytes ?? hydratedActive?.length
                }
                onSelectionChange={setSelectedText}
                contextActions={
                  hydratedActive ? makeContextActions(hydratedActive) : undefined
                }
              />
            </div>
            <RightRailDock
              defaultOpenId={null}
              onExpandAll={() => setExpandNonce((n) => n + 1)}
              onCollapseAll={() => setCollapseNonce((n) => n + 1)}
              onOpenSettings={() => onOpenSettings("ui.sidepanel")}
              tabs={[
                {
                  id: "inspector",
                  label: t("inspector.title"),
                  icon: <Shield />,
                  content: (
                    <InspectorPanel
                      requestRaw={hydratedActive?.requestRaw ?? ""}
                      responseRaw={hydratedActive?.responseRaw ?? ""}
                      selectedText={selectedText}
                      onSendToDecoder={
                        hydratedActive
                          ? makeContextActions(hydratedActive).onSendToDecoder
                          : undefined
                      }
                      expandNonce={expandNonce}
                      collapseNonce={collapseNonce}
                    />
                  ),
                },
                {
                  id: "notes",
                  label: t("inspector.notes"),
                  icon: <StickyNote />,
                  content: (
                    <NotesPanel
                      notes={active?.notes ?? ""}
                      onChange={(val) =>
                        active && handleUpdateNote(active.id, val)
                      }
                    />
                  ),
                },
              ]}
            />
          </div>
        </ResizablePanel>
      </ResizablePanelGroup>

      {/* CAPTURE FILTER DIALOG */}
      <HttpFilterDialog
        open={captureDialogOpen}
        onOpenChange={setCaptureDialogOpen}
        variant="logger-capture"
        value={captureFilter}
        onApply={handleApplyCaptureFilter}
      />

      {/* VIEW FILTER DIALOG */}
      <HttpFilterDialog
        open={viewDialogOpen}
        onOpenChange={setViewDialogOpen}
        variant="logger-view"
        value={viewFilter}
        onApply={setViewFilter}
      />

      {/* QUICK ADD / EDIT NOTES DIALOG */}
      <Dialog
        open={noteDialog !== null}
        onOpenChange={(open) => {
          if (!open) setNoteDialog(null);
        }}
      >
        <DialogContent className="max-w-md p-0 overflow-hidden">
          {noteDialog && (
            <form onSubmit={handleSaveNoteDialog} className="flex flex-col">
              <div className="border-b border-border bg-sidebar px-5 py-3.5 pr-10">
                <DialogTitle>
                  {t("proxy.addNotes")} #{noteDialog.entryId}
                </DialogTitle>
                <DialogDescription className="mt-1 font-mono truncate">
                  {noteDialog.url}
                </DialogDescription>
              </div>
              <div className="px-5 py-4">
                <textarea
                  value={noteDialog.notes}
                  onChange={(e) =>
                    setNoteDialog((prev) =>
                      prev ? { ...prev, notes: e.target.value } : null,
                    )
                  }
                  rows={5}
                  placeholder={t("logger.comment")}
                  aria-label={t("logger.comment")}
                  autoFocus
                  className="w-full rounded-sm border border-input bg-card p-2.5 text-xs text-foreground placeholder:text-muted-foreground focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring"
                />
              </div>
              <div className="flex items-center justify-end gap-2 border-t border-border bg-background/60 px-5 py-3">
                <Button
                  type="button"
                  variant="outline"
                  size="sm"
                  onClick={() => setNoteDialog(null)}
                >
                  {t("common.cancel")}
                </Button>
                <Button type="submit" variant="default" size="sm">
                  {t("common.save")}
                </Button>
              </div>
            </form>
          )}
        </DialogContent>
      </Dialog>

      <ConfirmDialog
        open={clearConfirmOpen}
        onOpenChange={setClearConfirmOpen}
        title={t("confirm.clearHistoryTitle", { count: activeEntries.length })}
        description={t("confirm.clearHistoryDesc")}
        confirmLabel={t("common.clear")}
        onConfirm={handleClear}
      />

      <div
        className="sr-only"
        role="status"
        aria-live="polite"
        aria-atomic="true"
      >
        {statusAnnouncement}
      </div>
    </div>
  );
}
