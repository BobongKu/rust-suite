import * as React from "react";
import { useVirtualizer } from "@tanstack/react-virtual";
import * as ContextMenuPrimitive from "@radix-ui/react-context-menu";
import * as PopoverPrimitive from "@radix-ui/react-popover";
import {
  ArrowRight,
  Check,
  ChevronDown,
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
  ToggleLeft,
  ToggleRight,
  Trash2,
} from "lucide-react";
import { cn } from "@/lib/utils";
import { useI18n, type TranslationKey } from "@/lib/i18n";
import {
  extractLinksFromResponse,
  splitHttp,
  toCurlCommand,
} from "@/lib/http";
import { backend, isTauri } from "@/bridge/client";
import {
  ensureEntryDetail,
  entryHasResponse,
  useHydratedEntry,
  useRustBodySearch,
} from "@/lib/entryDetailCache";
import { Button } from "@/components/ui/button";
import { Badge } from "@/components/ui/badge";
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
  DropdownMenu,
  DropdownMenuContent,
  DropdownMenuItem,
  DropdownMenuTrigger,
} from "@/components/ui/dropdown-menu";
import {
  Select,
  SelectContent,
  SelectItem,
  SelectTrigger,
  SelectValue,
} from "@/components/ui/select";
import {
  ResizableHandle,
  ResizablePanel,
  ResizablePanelGroup,
} from "@/components/ui/resizable";
import { SubTabStrip } from "@/components/workbench/SubTabStrip";
import {
  DataGridTable,
  DataGridTh,
  useDataGridColumns,
  type DataGridColumnDef,
} from "@/components/workbench/DataGrid";
import { MessagePair } from "@/components/workbench/MessagePair";
import {
  MessageViewer,
  type MessageContextActions,
} from "@/components/workbench/MessageViewer";
import { RightRailDock } from "@/components/workbench/RightRailDock";
import {
  InspectorPanel,
  NotesPanel,
} from "@/components/workbench/InspectorPanel";
import { RuleListSection } from "@/components/workbench/RuleListSection";
import {
  DEFAULT_PROXY_FILTER,
  HIGHLIGHT_OPTIONS,
  HttpFilterDialog,
  applyHttpFilter,
  summarizeHttpFilter,
  type HttpFilterState,
} from "@/components/workbench/HttpFilterDialog";
import type {
  HighlightColor,
  HttpEntry,
  InterceptItem,
  MatchReplaceRuleDto,
  ProxyOptionsDto,
  ProxyStatusDto,
  WsFrameItem,
} from "@/bridge/types";

type RowContextActions = MessageContextActions & {
  onSendToSequencer?: () => void;
};

interface ProxyViewProps {
  entries: HttpEntry[];
  interceptQueue: InterceptItem[];
  wsFrames: WsFrameItem[];
  matchReplaceRules: MatchReplaceRuleDto[];
  proxyStatus: ProxyStatusDto;
  onToggleIntercept: (enabled: boolean) => void;
  onResolveIntercept: (
    id: number,
    action: "forward" | "drop",
    editedRaw?: string,
  ) => void;
  onResolveAllIntercept: (action: "forward" | "drop") => void;
  onLaunchBrowser: () => void;
  onOpenSettings: (page: string) => void;
  onSaveMatchReplace: (rules: MatchReplaceRuleDto[]) => void;
  onUpdateNote: (id: number, notes: string) => void;
  onSetHighlight: (id: number, color: HighlightColor | null) => void;
  onDeleteItem: (id: number) => void;
  onIgnoreNoiseHost: (entry: HttpEntry) => void;
  onUpdateWsNote: (id: number, notes: string) => void;
  makeContextActions: (entry: HttpEntry) => MessageContextActions;
  onClearHistory?: () => void;
  onAlert?: (source: string, message: string) => void;
}

type HistoryColumnKey =
  | "id"
  | "clientProcess"
  | "host"
  | "method"
  | "params"
  | "url"
  | "edited"
  | "statusCode"
  | "length"
  | "mimeType"
  | "extension"
  | "title"
  | "notes"
  | "tls"
  | "ip"
  | "cookies"
  | "time"
  | "listenerPort"
  | "responseTimeMs";

const HISTORY_COLUMNS: readonly {
  key: HistoryColumnKey;
  label: string;
  labelKey?: TranslationKey;
  defaultVisible: boolean;
}[] = [
  { key: "id", label: "#", defaultVisible: true },
  { key: "clientProcess", label: "Process", labelKey: "proxy.process", defaultVisible: true },
  { key: "host", label: "Host", labelKey: "target.host", defaultVisible: true },
  { key: "method", label: "Method", labelKey: "target.method", defaultVisible: true },
  { key: "params", label: "Params", labelKey: "target.params", defaultVisible: true },
  { key: "url", label: "URL", labelKey: "target.url", defaultVisible: true },
  { key: "edited", label: "Edited", labelKey: "editor.edited", defaultVisible: true },
  { key: "statusCode", label: "Status code", labelKey: "target.statusCode", defaultVisible: true },
  { key: "length", label: "Length", labelKey: "target.length", defaultVisible: true },
  { key: "mimeType", label: "MIME type", labelKey: "target.mimeType", defaultVisible: true },
  { key: "extension", label: "Extension", labelKey: "proxy.extension", defaultVisible: true },
  { key: "title", label: "Title", labelKey: "target.title", defaultVisible: true },
  { key: "notes", label: "Notes", labelKey: "target.notes", defaultVisible: true },
  { key: "tls", label: "TLS", labelKey: "proxy.tls", defaultVisible: false },
  { key: "ip", label: "IP", labelKey: "proxy.ip", defaultVisible: false },
  { key: "cookies", label: "Cookies", labelKey: "editor.cookies", defaultVisible: false },
  { key: "time", label: "Time", labelKey: "eventLog.time", defaultVisible: false },
  { key: "listenerPort", label: "Listener port", labelKey: "filter.port", defaultVisible: false },
  { key: "responseTimeMs", label: "Response time", labelKey: "proxy.responseTime", defaultVisible: true },
];

function createDefaultVisibleColumns(): Record<HistoryColumnKey, boolean> {
  const map = {} as Record<HistoryColumnKey, boolean>;
  for (const col of HISTORY_COLUMNS) {
    map[col.key] = col.defaultVisible;
  }
  return map;
}

const HTTP_MR_ITEMS = [
  "Request header",
  "Request body",
  "Response header",
  "Response body",
  "Request first line",
  "Request param name",
  "Request param value",
] as const;

const WS_MR_ITEMS = [
  "Client to server",
  "Server to client",
  "Both directions",
] as const;

interface RuleDialogDraft {
  mode: "add" | "edit";
  id: string;
  enabled: boolean;
  scope: "http" | "ws";
  item: string;
  name: string;
  match: string;
  replace: string;
  ruleType: "Literal" | "Regex";
  comment: string;
}

interface NoteDialogDraft {
  entryId: number;
  url: string;
  notes: string;
}

const DEFAULT_PROXY_OPTIONS: ProxyOptionsDto = {
  interceptRequests: true,
  interceptResponses: false,
  fixRequestNewlines: true,
  updateContentLengthRequests: true,
  updateContentLengthResponses: true,
  unpackGzip: true,
  unpackRequests: false,
  unhideHiddenFields: false,
  highlightUnhidden: false,
  enableDisabledFields: false,
  removeLengthLimits: false,
  removeJsValidation: false,
  removeAllJavaScript: false,
  removeObjectTags: false,
  httpsLinksToHttp: false,
  removeSecureFlag: false,
  stripSecurityHeaders: false,
  http10: false,
  http10Responses: false,
  closeRequests: false,
  closeResponses: false,
  stripProxyHeaders: true,
  removeUnsupportedEncodings: true,
  stripWsExtensions: true,
  disableWebInterface: false,
  suppressErrors: false,
  dontLog: false,
  logOutOfScope: true,
  matchReplaceInScopeOnly: false,
  wsMatchReplaceInScopeOnly: false,
};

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

function extractCookiesSummary(entry: HttpEntry): string {
  if (entry.cookies) return entry.cookies;
  const { head } = splitHttp(entry.requestRaw);
  const cookies: string[] = [];
  for (const line of head.split("\n")) {
    const m = line.match(/^cookie\s*:\s*(.+)$/i);
    if (m) cookies.push(m[1].trim());
  }
  return cookies.join("; ");
}

function saveHttpItemToFile(entry: HttpEntry) {
  const payload = [
    `# Rust Suite HTTP Item #${entry.id}`,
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
  a.download = `rust-suite-item-${entry.id}.txt`;
  document.body.appendChild(a);
  a.click();
  a.remove();
  URL.revokeObjectURL(url);
}

const HIGHLIGHT_VAR: Record<HighlightColor, string> = {
  red: "var(--hl-red)",
  orange: "var(--hl-orange)",
  yellow: "var(--hl-yellow)",
  green: "var(--hl-green)",
  cyan: "var(--hl-cyan)",
  blue: "var(--hl-blue)",
  pink: "var(--hl-pink)",
  magenta: "var(--hl-magenta)",
  gray: "var(--hl-gray)",
};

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

function statusPillClass(code: number): string {
  if (code >= 500) return "rs-status-pill rs-status-5xx";
  if (code >= 400) return "rs-status-pill rs-status-4xx";
  if (code >= 300) return "rs-status-pill rs-status-3xx";
  if (code >= 200) return "rs-status-pill rs-status-2xx";
  return "rs-status-pill text-muted-foreground";
}

function handleTableRowKeyDown(
  e: React.KeyboardEvent<HTMLTableRowElement>,
  onSelect: () => void,
  onMove?: (delta: -1 | 1) => void,
  onActivate?: () => void,
) {
  if (
    e.target !== e.currentTarget &&
    (e.target as HTMLElement).closest(
      "button,a,input,select,textarea,[role='switch']",
    )
  ) {
    return;
  }
  if (e.key === "Enter") {
    e.preventDefault();
    onSelect();
    onActivate?.();
  } else if (e.key === " ") {
    e.preventDefault();
    onSelect();
  } else if (e.key === "ArrowDown" || e.key === "ArrowUp") {
    e.preventDefault();
    const tbody = e.currentTarget.parentElement;
    if (!tbody) return;
    const rows = Array.from(
      tbody.querySelectorAll<HTMLTableRowElement>('tr[tabindex="0"]'),
    );
    const idx = rows.indexOf(e.currentTarget);
    const delta: -1 | 1 = e.key === "ArrowDown" ? 1 : -1;
    const nextRow = rows[idx + delta];
    if (nextRow) {
      nextRow.focus();
      onMove?.(delta);
    }
  }
}

export function ProxyView({
  entries,
  interceptQueue,
  wsFrames,
  matchReplaceRules,
  proxyStatus,
  onToggleIntercept,
  onResolveIntercept,
  onResolveAllIntercept,
  onLaunchBrowser,
  onOpenSettings,
  onSaveMatchReplace,
  onUpdateNote,
  onSetHighlight,
  onDeleteItem,
  onIgnoreNoiseHost,
  onUpdateWsNote,
  makeContextActions,
  onClearHistory,
  onAlert,
}: ProxyViewProps) {
  const { t } = useI18n();
  const [subTab, setSubTab] = React.useState<
    "intercept" | "history" | "ws" | "match"
  >("history");
  const [selectedId, setSelectedId] = React.useState<number | null>(
    entries[0]?.id ?? null,
  );
  const [sortCol, setSortCol] = React.useState<
    | "id"
    | "clientProcess"
    | "host"
    | "method"
    | "url"
    | "statusCode"
    | "length"
    | "title"
    | "time"
    | "responseTimeMs"
  >("id");
  const [sortDesc, setSortDesc] = React.useState(true);
  const [expandNonce, setExpandNonce] = React.useState(0);
  const [collapseNonce, setCollapseNonce] = React.useState(0);
  const [selectedText, setSelectedText] = React.useState("");

  // HTTP history filter state (shared HttpFilterDialog)
  const [filterOn, setFilterOn] = React.useState(true);
  const [filterDialogOpen, setFilterDialogOpen] = React.useState(false);
  const [httpFilter, setHttpFilter] =
    React.useState<HttpFilterState>(DEFAULT_PROXY_FILTER);
  const [quickSearch, setQuickSearch] = React.useState("");
  const [visibleCols, setVisibleCols] = React.useState<
    Record<HistoryColumnKey, boolean>
  >(createDefaultVisibleColumns);

  const [noteDialog, setNoteDialog] = React.useState<NoteDialogDraft | null>(
    null,
  );

  // Backend proxy options (Intercept responses + Match & replace in-scope switches)
  const [proxyOptions, setProxyOptions] =
    React.useState<ProxyOptionsDto>(DEFAULT_PROXY_OPTIONS);
  const proxyOptionsRef = React.useRef<ProxyOptionsDto>(proxyOptions);
  proxyOptionsRef.current = proxyOptions;

  // Intercept tab local editing + per-intercept notes state
  const [selectedInterceptId, setSelectedInterceptId] = React.useState<
    number | null
  >(null);
  const [interceptDraft, setInterceptDraft] = React.useState("");
  const [interceptNotes, setInterceptNotes] = React.useState<
    Record<number, string>
  >({});
  const [interceptSelectedText, setInterceptSelectedText] = React.useState("");
  const [interceptSelectedBytes, setInterceptSelectedBytes] =
    React.useState<Uint8Array | null>(null);
  const [interceptSelectedBytesOffset, setInterceptSelectedBytesOffset] =
    React.useState(0);

  // WebSockets history tab state
  const [wsSearch, setWsSearch] = React.useState("");
  const [selectedWsId, setSelectedWsId] = React.useState<number | null>(
    wsFrames[0]?.id ?? null,
  );

  // Match and replace tab state
  const [selectedHttpMrId, setSelectedHttpMrId] = React.useState<string | null>(
    matchReplaceRules.find((r) => r.scope === "http")?.id ?? null,
  );
  const [selectedWsMrId, setSelectedWsMrId] = React.useState<string | null>(
    matchReplaceRules.find((r) => r.scope === "ws")?.id ?? null,
  );
  const [ruleDialog, setRuleDialog] = React.useState<RuleDialogDraft | null>(
    null,
  );
  const [ruleSubmitAttempted, setRuleSubmitAttempted] = React.useState(false);
  const [clearHistoryConfirmOpen, setClearHistoryConfirmOpen] =
    React.useState(false);

  // Transient clipboard feedback
  const [copiedKey, setCopiedKey] = React.useState<string | null>(null);

  const interceptGridCols = React.useMemo<
    readonly DataGridColumnDef<
      "time" | "type" | "direction" | "method" | "url" | "status" | "length"
    >[]
  >(
    () => [
      { id: "time", defaultWidth: 96, minWidth: 64 },
      { id: "type", defaultWidth: 86, minWidth: 60 },
      { id: "direction", defaultWidth: 100, minWidth: 72 },
      { id: "method", defaultWidth: 82, minWidth: 56 },
      { id: "url", defaultWidth: 480, minWidth: 120 },
      { id: "status", defaultWidth: 96, minWidth: 64 },
      { id: "length", defaultWidth: 96, minWidth: 64, align: "right" },
    ],
    [],
  );
  const interceptGrid = useDataGridColumns(
    "proxy.interceptQueue",
    interceptGridCols,
  );

  const httpHistoryGridCols = React.useMemo<
    readonly DataGridColumnDef<HistoryColumnKey>[]
  >(
    () => [
      { id: "id", defaultWidth: 58, minWidth: 44 },
      { id: "clientProcess", defaultWidth: 172, minWidth: 92 },
      { id: "host", defaultWidth: 196, minWidth: 80 },
      { id: "method", defaultWidth: 78, minWidth: 54 },
      { id: "params", defaultWidth: 68, minWidth: 48, align: "center" },
      { id: "url", defaultWidth: 320, minWidth: 100 },
      { id: "edited", defaultWidth: 68, minWidth: 48, align: "center" },
      { id: "statusCode", defaultWidth: 100, minWidth: 64 },
      { id: "length", defaultWidth: 90, minWidth: 60, align: "right" },
      { id: "mimeType", defaultWidth: 100, minWidth: 64 },
      { id: "extension", defaultWidth: 82, minWidth: 56 },
      { id: "title", defaultWidth: 180, minWidth: 80 },
      { id: "notes", defaultWidth: 160, minWidth: 80 },
      { id: "tls", defaultWidth: 86, minWidth: 58 },
      { id: "ip", defaultWidth: 128, minWidth: 84 },
      { id: "cookies", defaultWidth: 180, minWidth: 80 },
      { id: "time", defaultWidth: 98, minWidth: 68 },
      { id: "listenerPort", defaultWidth: 78, minWidth: 54, align: "right" },
      {
        id: "responseTimeMs",
        defaultWidth: 108,
        minWidth: 72,
        align: "right",
      },
    ],
    [],
  );
  const httpHistoryGrid = useDataGridColumns(
    "proxy.httpHistory",
    httpHistoryGridCols,
    visibleCols,
  );

  const wsHistoryGridCols = React.useMemo<
    readonly DataGridColumnDef<
      | "id"
      | "conn"
      | "direction"
      | "opcode"
      | "url"
      | "length"
      | "time"
      | "preview"
    >[]
  >(
    () => [
      { id: "id", defaultWidth: 56, minWidth: 44 },
      { id: "conn", defaultWidth: 72, minWidth: 52 },
      { id: "direction", defaultWidth: 112, minWidth: 78 },
      { id: "opcode", defaultWidth: 92, minWidth: 64 },
      { id: "url", defaultWidth: 280, minWidth: 100 },
      { id: "length", defaultWidth: 90, minWidth: 60, align: "right" },
      { id: "time", defaultWidth: 98, minWidth: 68 },
      { id: "preview", defaultWidth: 360, minWidth: 120 },
    ],
    [],
  );
  const wsHistoryGrid = useDataGridColumns(
    "proxy.wsHistory",
    wsHistoryGridCols,
  );

  const proxyCurlCmd = `curl -x http://${proxyStatus.address} http://example.com`;

  const copyText = React.useCallback(
    (text: string, alertMsg: string, feedbackKey?: string) => {
      void navigator.clipboard?.writeText(text);
      onAlert?.("proxy", alertMsg);
      if (feedbackKey) {
        setCopiedKey(feedbackKey);
        window.setTimeout(() => {
          setCopiedKey((cur) => (cur === feedbackKey ? null : cur));
        }, 1800);
      }
    },
    [onAlert],
  );

  React.useEffect(() => {
    let active = true;
    void backend
      .getProxyOptions()
      .then((opts) => {
        if (active) {
          proxyOptionsRef.current = opts;
          setProxyOptions(opts);
        }
      })
      .catch(() => {});
    return () => {
      active = false;
    };
  }, [subTab]);

  const updateProxyOption = React.useCallback(
    (patch: Partial<ProxyOptionsDto>, alertMsg?: string) => {
      const prev = proxyOptionsRef.current;
      const next: ProxyOptionsDto = { ...prev, ...patch };
      proxyOptionsRef.current = next;
      setProxyOptions(next);
      void backend
        .setProxyOptions(next)
        .then((saved) => {
          proxyOptionsRef.current = saved;
          setProxyOptions(saved);
          if (alertMsg) onAlert?.("proxy", alertMsg);
        })
        .catch((err) => {
          proxyOptionsRef.current = prev;
          setProxyOptions(prev);
          onAlert?.(
            "proxy",
            `Failed to update proxy option: ${err instanceof Error ? err.message : String(err)}`,
          );
        });
    },
    [onAlert],
  );

  React.useEffect(() => {
    if (selectedId == null && entries.length > 0) {
      setSelectedId(entries[0].id);
    }
  }, [entries, selectedId]);

  React.useEffect(() => {
    if (selectedWsId == null && wsFrames.length > 0) {
      setSelectedWsId(wsFrames[0].id);
    }
  }, [wsFrames, selectedWsId]);

  const activeIntercept = React.useMemo(() => {
    if (interceptQueue.length === 0) return null;
    return (
      interceptQueue.find((i) => i.id === selectedInterceptId) ??
      interceptQueue[0]
    );
  }, [interceptQueue, selectedInterceptId]);

  React.useEffect(() => {
    if (activeIntercept) {
      setInterceptDraft(activeIntercept.raw);
    }
  }, [activeIntercept?.id]);

  const handleSetHighlight = onSetHighlight;

  const handleDeleteItem = React.useCallback(
    (id: number) => {
      if (selectedId === id) {
        setSelectedId(null);
      }
      onDeleteItem(id);
    },
    [onDeleteItem, selectedId],
  );

  const handleIgnoreNoiseHost = React.useCallback(
    (entry: HttpEntry) => {
      if (selectedId === entry.id) {
        setSelectedId(null);
      }
      onIgnoreNoiseHost(entry);
    },
    [onIgnoreNoiseHost, selectedId],
  );

  const handleClearAllHistory = React.useCallback(() => {
    setSelectedId(null);
    if (onClearHistory) {
      onClearHistory();
    } else {
      void backend.clearHistory();
      onAlert?.("proxy", "Cleared Proxy HTTP history");
    }
  }, [onAlert, onClearHistory]);

  const handleOpenResponseInBrowser = React.useCallback(
    (entry: HttpEntry) => {
      void ensureEntryDetail(entry).then((full) => {
        const fullUrl = buildFullUrl(full);
        const { body } = splitHttp(full.responseRaw);
        if (!isTauri() && body.trim()) {
          const blob = new Blob([body], { type: "text/html;charset=utf-8" });
          const blobUrl = URL.createObjectURL(blob);
          window.open(blobUrl, "_blank", "noopener,noreferrer");
          window.setTimeout(() => URL.revokeObjectURL(blobUrl), 60_000);
          onAlert?.("proxy", `Opened response #${full.id} in browser tab`);
          return;
        }
        const targetUrl =
          body.trim() && body.length <= 24_000
            ? `data:text/html;charset=utf-8,${encodeURIComponent(body)}`
            : fullUrl;
        void backend.launchBrowser(targetUrl).then((err) => {
          if (err) onAlert?.("browser", err);
          else onAlert?.("proxy", `Opened response #${full.id} in browser`);
        });
      });
    },
    [onAlert],
  );

  const handleRequestInBrowser = React.useCallback(
    (entry: HttpEntry) => {
      const fullUrl = buildFullUrl(entry);
      void backend.launchBrowser(fullUrl).then((err) => {
        if (err) onAlert?.("browser", err);
        else onAlert?.("proxy", `Requested ${fullUrl} in browser`);
      });
    },
    [onAlert],
  );

  const handleCopyLinksInResponse = React.useCallback(
    (entry: HttpEntry) => {
      void ensureEntryDetail(entry).then((full) => {
        const links = extractLinksFromResponse(full.responseRaw);
        if (links.length === 0) {
          onAlert?.("proxy", `No links found in response #${full.id}`);
          return;
        }
        copyText(
          links.join("\n"),
          `Copied ${links.length} ${links.length === 1 ? "link" : "links"} from response #${full.id}`,
        );
      });
    },
    [copyText, onAlert],
  );

  const filterSummary = React.useMemo(() => {
    if (!filterOn) return t("filter.showingAll");
    return summarizeHttpFilter(httpFilter, "proxy");
  }, [filterOn, httpFilter, t]);

  const entriesRevKey = `${entries.length}:${entries[0]?.id ?? 0}`;
  const filterBodyMatchIds = useRustBodySearch(
    filterOn ? httpFilter.searchTerm : "",
    httpFilter.searchRegex,
    httpFilter.searchCaseSensitive,
    entriesRevKey,
  );
  const quickBodyMatchIds = useRustBodySearch(
    quickSearch,
    false,
    false,
    entriesRevKey,
  );

  const filteredEntries = React.useMemo(() => {
    const base = filterOn
      ? applyHttpFilter(entries, httpFilter, undefined, filterBodyMatchIds)
      : entries;
    const q = quickSearch.trim().toLowerCase();
    const list = q
      ? base.filter(
          (e) =>
            quickBodyMatchIds?.has(e.id) ||
            `${e.id} ${e.clientProcess ?? ""} ${e.clientPid ?? ""} ${e.host} ${e.method} ${e.url} ${e.title} ${e.notes} ${e.statusCode} ${e.mimeType}`
              .toLowerCase()
              .includes(q),
        )
      : base;

    const dir = sortDesc ? -1 : 1;
    return [...list].sort((a, b) => {
      const av = a[sortCol];
      const bv = b[sortCol];
      if (typeof av === "number" && typeof bv === "number") {
        return (av - bv) * dir;
      }
      return String(av ?? "").localeCompare(String(bv ?? "")) * dir;
    });
  }, [
    entries,
    filterOn,
    httpFilter,
    filterBodyMatchIds,
    quickSearch,
    quickBodyMatchIds,
    sortCol,
    sortDesc,
  ]);

  const historyScrollRef = React.useRef<HTMLDivElement | null>(null);
  const historyVirtualizer = useVirtualizer({
    count: filteredEntries.length,
    getScrollElement: () => historyScrollRef.current,
    estimateSize: () => 28,
    overscan: 14,
  });

  const selectedEntry = React.useMemo(
    () =>
      filteredEntries.find((e) => e.id === selectedId) ??
      filteredEntries[0] ??
      null,
    [filteredEntries, selectedId],
  );
  const hydratedSelectedEntry = useHydratedEntry(selectedEntry);

  const filteredWsFrames = React.useMemo(() => {
    const q = wsSearch.trim().toLowerCase();
    if (!q) return wsFrames;
    return wsFrames.filter((f) =>
      `${f.id} ${f.connectionId} ${f.direction} ${f.opcode} ${f.host} ${f.url} ${f.preview} ${f.payload}`
        .toLowerCase()
        .includes(q),
    );
  }, [wsFrames, wsSearch]);

  const selectedWsFrame = React.useMemo(
    () =>
      filteredWsFrames.find((f) => f.id === selectedWsId) ??
      filteredWsFrames[0] ??
      null,
    [filteredWsFrames, selectedWsId],
  );

  const httpMrRules = React.useMemo(
    () => matchReplaceRules.filter((r) => r.scope === "http"),
    [matchReplaceRules],
  );
  const wsMrRules = React.useMemo(
    () => matchReplaceRules.filter((r) => r.scope === "ws"),
    [matchReplaceRules],
  );
  const selectedHttpMr = React.useMemo(
    () => httpMrRules.find((r) => r.id === selectedHttpMrId) ?? null,
    [httpMrRules, selectedHttpMrId],
  );
  const selectedWsMr = React.useMemo(
    () => wsMrRules.find((r) => r.id === selectedWsMrId) ?? null,
    [wsMrRules, selectedWsMrId],
  );

  const regexError = React.useMemo(() => {
    if (!ruleDialog || ruleDialog.ruleType !== "Regex" || !ruleDialog.match) {
      return null;
    }
    try {
      new RegExp(ruleDialog.match);
      return null;
    } catch (err) {
      return err instanceof Error ? err.message : t("filter.invalidRegex");
    }
  }, [ruleDialog, t]);

  const ruleMatchError = React.useMemo(() => {
    if (regexError) return regexError;
    if (ruleSubmitAttempted && ruleDialog && !ruleDialog.match.trim()) {
      return "Match pattern is required.";
    }
    return null;
  }, [regexError, ruleSubmitAttempted, ruleDialog]);

  const openAddRuleDialog = (scope: "http" | "ws") => {
    setRuleSubmitAttempted(false);
    setRuleDialog({
      mode: "add",
      id: `${scope === "http" ? "mr" : "mr-ws"}-${Date.now()}`,
      enabled: true,
      scope,
      item: scope === "http" ? HTTP_MR_ITEMS[0] : WS_MR_ITEMS[0],
      name: "",
      match: "",
      replace: "",
      ruleType: scope === "http" ? "Regex" : "Literal",
      comment: "",
    });
  };

  const openEditRuleDialog = (rule: MatchReplaceRuleDto) => {
    setRuleSubmitAttempted(false);
    setRuleDialog({
      mode: "edit",
      ...rule,
    });
  };

  const handleSaveRuleDialog = (e: React.FormEvent) => {
    e.preventDefault();
    setRuleSubmitAttempted(true);
    if (!ruleDialog || !ruleDialog.match.trim() || regexError) {
      document.getElementById("mr-match-input")?.focus();
      return;
    }
    const saved: MatchReplaceRuleDto = {
      id: ruleDialog.id,
      enabled: ruleDialog.enabled,
      scope: ruleDialog.scope,
      item: ruleDialog.item,
      name: ruleDialog.name,
      match: ruleDialog.match,
      replace: ruleDialog.replace,
      ruleType: ruleDialog.ruleType,
      comment: ruleDialog.comment.trim(),
    };
    const nextRules =
      ruleDialog.mode === "add"
        ? [...matchReplaceRules, saved]
        : matchReplaceRules.map((r) => (r.id === saved.id ? saved : r));
    onSaveMatchReplace(nextRules);
    if (saved.scope === "http") setSelectedHttpMrId(saved.id);
    else setSelectedWsMrId(saved.id);
    onAlert?.(
      "proxy",
      `${ruleDialog.mode === "add" ? "Added" : "Updated"} ${saved.scope.toUpperCase()} match and replace rule`,
    );
    setRuleSubmitAttempted(false);
    setRuleDialog(null);
  };

  const handleSaveNoteDialog = (e: React.FormEvent) => {
    e.preventDefault();
    if (!noteDialog) return;
    onUpdateNote(noteDialog.entryId, noteDialog.notes);
    onAlert?.("proxy", `Updated notes for item #${noteDialog.entryId}`);
    setNoteDialog(null);
  };

  const handleSort = (col: typeof sortCol) => {
    if (sortCol === col) setSortDesc((d) => !d);
    else {
      setSortCol(col);
      setSortDesc(col === "id");
    }
  };

  const sortButtonClass = (col: typeof sortCol) =>
    cn(
      "h-5 px-1 whitespace-nowrap",
      sortCol === col
        ? "text-foreground font-semibold"
        : "font-medium text-[var(--grid-header-fg)] hover:text-foreground",
    );

  const renderSortIndicator = (col: typeof sortCol) =>
    sortCol === col ? (
      <span className="ml-0.5 text-foreground" aria-hidden="true">
        {sortDesc ? "↓" : "↑"}
      </span>
    ) : null;

  const getHistorySortDirection = (
    colId: HistoryColumnKey,
  ): "ascending" | "descending" | "none" | undefined => {
    if (
      colId === "id" ||
      colId === "clientProcess" ||
      colId === "host" ||
      colId === "method" ||
      colId === "url" ||
      colId === "statusCode" ||
      colId === "length" ||
      colId === "title" ||
      colId === "time" ||
      colId === "responseTimeMs"
    ) {
      if (sortCol !== colId) return "none";
      return sortDesc ? "descending" : "ascending";
    }
    return undefined;
  };

  const resetHistoryFilters = () => {
    setFilterOn(true);
    setHttpFilter(DEFAULT_PROXY_FILTER);
    setQuickSearch("");
  };

  const interceptNoteKey = activeIntercept?.id ?? 0;

  return (
    <div className="flex h-full flex-col overflow-hidden">
      <SubTabStrip
        activeId={subTab}
        onSelect={(id) => {
          if (id === "settings") onOpenSettings("tools.proxy");
          else setSubTab(id as typeof subTab);
        }}
        tabs={[
          {
            id: "intercept",
            label: t("proxy.intercept"),
            dot: proxyStatus.interceptEnabled,
          },
          { id: "history", label: t("proxy.httpHistory") },
          { id: "ws", label: t("proxy.wsHistory") },
          { id: "match", label: t("proxy.matchReplace") },
          {
            id: "settings",
            label: t("proxy.proxySettings"),
            isSettingsLauncher: true,
          },
        ]}
      />

      {/* INTERCEPT TAB */}
      {subTab === "intercept" && (
        <div className="flex flex-1 min-h-0 overflow-hidden">
          <div className="flex flex-1 flex-col min-w-0">
            {/* Intercept toolbar */}
            <div className="flex min-h-10 shrink-0 flex-wrap items-center justify-between gap-2 border-b border-border bg-[var(--chrome)]/50 px-3 py-1.5">
              <div className="flex flex-wrap items-center gap-2">
                <Button
                  type="button"
                  variant="outline"
                  size="sm"
                  aria-pressed={proxyStatus.interceptEnabled}
                  onClick={() =>
                    onToggleIntercept(!proxyStatus.interceptEnabled)
                  }
                  className={cn(
                    "min-w-[126px] gap-1.5",
                    proxyStatus.interceptEnabled
                      ? "border-foreground/40 bg-[var(--selection-bg)] text-foreground font-semibold"
                      : "text-muted-foreground",
                  )}
                >
                  <span
                    aria-hidden="true"
                    className={cn(
                      "h-2 w-2 shrink-0 rounded-full",
                      proxyStatus.interceptEnabled
                        ? "bg-[var(--warn-fg)]"
                        : "bg-muted-foreground/50",
                    )}
                  />
                  {proxyStatus.interceptEnabled ? (
                    <ToggleRight className="h-4 w-4" aria-hidden="true" />
                  ) : (
                    <ToggleLeft className="h-4 w-4" aria-hidden="true" />
                  )}
                  {proxyStatus.interceptEnabled
                    ? t("proxy.interceptOn")
                    : t("proxy.interceptOff")}
                </Button>

                <div className="inline-flex">
                  <Button
                    variant="default"
                    size="sm"
                    disabled={!activeIntercept}
                    onClick={() =>
                      activeIntercept &&
                      onResolveIntercept(
                        activeIntercept.id,
                        "forward",
                        interceptDraft,
                      )
                    }
                    className="rounded-r-none"
                  >
                    <ArrowRight className="h-3.5 w-3.5" aria-hidden="true" />{" "}
                    {t("proxy.forward")}
                  </Button>
                  <DropdownMenu>
                    <DropdownMenuTrigger asChild>
                      <Button
                        variant="default"
                        size="icon"
                        disabled={interceptQueue.length === 0}
                        aria-label="Forward options"
                        className="rounded-l-none border-l border-primary-foreground/25 w-[24px]"
                      >
                        <ChevronDown className="h-3 w-3" aria-hidden="true" />
                      </Button>
                    </DropdownMenuTrigger>
                    <DropdownMenuContent align="start">
                      <DropdownMenuItem
                        className="tabular-nums"
                        onClick={() => onResolveAllIntercept("forward")}
                      >
                        {t("proxy.forwardAll", { count: interceptQueue.length })}
                      </DropdownMenuItem>
                    </DropdownMenuContent>
                  </DropdownMenu>
                </div>

                <div className="inline-flex">
                  <Button
                    variant="destructive"
                    size="sm"
                    disabled={!activeIntercept}
                    onClick={() =>
                      activeIntercept &&
                      onResolveIntercept(activeIntercept.id, "drop")
                    }
                    className="rounded-r-none"
                  >
                    {t("proxy.drop")}
                  </Button>
                  <DropdownMenu>
                    <DropdownMenuTrigger asChild>
                      <Button
                        variant="destructive"
                        size="icon"
                        disabled={interceptQueue.length === 0}
                        aria-label="Drop options"
                        className="rounded-l-none border-l border-destructive-foreground/20 w-[24px]"
                      >
                        <ChevronDown className="h-3 w-3" aria-hidden="true" />
                      </Button>
                    </DropdownMenuTrigger>
                    <DropdownMenuContent align="start">
                      <DropdownMenuItem
                        className="tabular-nums"
                        onClick={() => onResolveAllIntercept("drop")}
                      >
                        {t("proxy.dropAll", { count: interceptQueue.length })}
                      </DropdownMenuItem>
                    </DropdownMenuContent>
                  </DropdownMenu>
                </div>

                <label className="inline-flex items-center gap-1.5 pl-1 text-xs text-foreground cursor-pointer select-none">
                  <Switch
                    checked={proxyOptions.interceptResponses}
                    onCheckedChange={(checked) =>
                      updateProxyOption(
                        { interceptResponses: checked },
                        `Intercept responses ${checked ? "enabled" : "disabled"}`,
                      )
                    }
                    aria-label="Intercept responses"
                  />
                  <span>Intercept responses</span>
                </label>
              </div>

              <div className="flex items-center gap-2">
                {activeIntercept && (
                  <span className="hidden lg:inline font-mono text-xs text-muted-foreground">
                    {activeIntercept.direction} to {activeIntercept.host}:
                    {activeIntercept.port}
                  </span>
                )}
                <Button variant="outline" size="sm" onClick={onLaunchBrowser}>
                  <Globe className="h-3.5 w-3.5" /> {t("proxy.openBrowser")}
                </Button>
              </div>
            </div>

            {/* Held queue + live editable MessagePair OR clean Idle card */}
            {activeIntercept ? (
              <ResizablePanelGroup
                direction="vertical"
                className="flex-1 min-h-0"
              >
                <ResizablePanel defaultSize={28} minSize={14}>
                  <div className="h-full overflow-auto scroll-pt-8">
                    <DataGridTable grid={interceptGrid}>
                      <thead>
                        <tr>
                          {interceptGrid.visibleColumns.map((col, idx) => {
                            const colLabel =
                              col.id === "time"
                                ? t("eventLog.time")
                                : col.id === "type"
                                  ? t("common.type")
                                  : col.id === "direction"
                                    ? t("proxy.direction")
                                    : col.id === "method"
                                      ? t("target.method")
                                      : col.id === "url"
                                        ? t("target.url")
                                        : col.id === "status"
                                          ? t("common.status")
                                          : t("target.length");
                            return (
                              <DataGridTh
                                key={col.id}
                                grid={interceptGrid}
                                col={col}
                                colLabel={colLabel}
                                isLast={
                                  idx === interceptGrid.visibleColumns.length - 1
                                }
                              >
                                {colLabel}
                              </DataGridTh>
                            );
                          })}
                        </tr>
                      </thead>
                      <tbody>
                        {interceptQueue.map((item, rowIdx) => {
                          const sel = item.id === activeIntercept.id;
                          return (
                            <tr
                              key={item.id}
                              tabIndex={0}
                              aria-selected={sel}
                              onClick={() => setSelectedInterceptId(item.id)}
                              onKeyDown={(ev) =>
                                handleTableRowKeyDown(
                                  ev,
                                  () => setSelectedInterceptId(item.id),
                                  (delta) => {
                                    const next = interceptQueue[rowIdx + delta];
                                    if (next) setSelectedInterceptId(next.id);
                                  },
                                )
                              }
                              data-selected={sel ? "true" : undefined}
                              className="cursor-pointer focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-inset focus-visible:ring-ring"
                            >
                              {interceptGrid.visibleColumns.map((col) => {
                                switch (col.id) {
                                  case "time":
                                    return (
                                      <td
                                        key={col.id}
                                        className="px-2.5 tabular-nums text-muted-foreground whitespace-nowrap"
                                      >
                                        {item.heldAt}
                                      </td>
                                    );
                                  case "type":
                                    return (
                                      <td
                                        key={col.id}
                                        className="px-2.5 whitespace-nowrap"
                                      >
                                        {item.kind}
                                      </td>
                                    );
                                  case "direction":
                                    return (
                                      <td
                                        key={col.id}
                                        className="px-2.5 whitespace-nowrap"
                                      >
                                        {item.direction}
                                      </td>
                                    );
                                  case "method":
                                    return (
                                      <td
                                        key={col.id}
                                        className="px-2.5 whitespace-nowrap"
                                      >
                                        <span
                                          className={methodPillClass(
                                            item.method,
                                          )}
                                        >
                                          {item.method}
                                        </span>
                                      </td>
                                    );
                                  case "url":
                                    return (
                                      <td
                                        key={col.id}
                                        className="px-2.5 font-mono truncate"
                                        title={item.url}
                                      >
                                        {item.url}
                                      </td>
                                    );
                                  case "status":
                                    return (
                                      <td
                                        key={col.id}
                                        className="px-2.5 tabular-nums whitespace-nowrap"
                                      >
                                        {item.statusCode > 0 ? (
                                          <span
                                            className={statusPillClass(
                                              item.statusCode,
                                            )}
                                          >
                                            {item.statusCode}
                                          </span>
                                        ) : null}
                                      </td>
                                    );
                                  case "length":
                                    return (
                                      <td
                                        key={col.id}
                                        className="px-2.5 text-right tabular-nums"
                                      >
                                        {item.length}
                                      </td>
                                    );
                                }
                              })}
                            </tr>
                          );
                        })}
                      </tbody>
                    </DataGridTable>
                  </div>
                </ResizablePanel>
                <ResizableHandle />
                <ResizablePanel defaultSize={72} minSize={30}>
                  <MessagePair
                    defaultMode="tabs"
                    requestTitle={activeIntercept.direction}
                    responseTitle={t("editor.response")}
                    requestRaw={interceptDraft}
                    responseRaw=""
                    editableRequest={true}
                    onChangeRequest={setInterceptDraft}
                    onSelectionChange={setInterceptSelectedText}
                    onSelectionBytesChange={(bytes, offset) => {
                      setInterceptSelectedBytes(bytes);
                      setInterceptSelectedBytesOffset(offset);
                    }}
                  />
                </ResizablePanel>
              </ResizablePanelGroup>
            ) : (
              <div className="flex flex-1 flex-col items-center justify-center gap-3 p-8 text-center">
                <div className="flex h-12 w-12 items-center justify-center rounded-xl border border-border bg-secondary text-foreground">
                  <Globe className="h-5 w-5" />
                </div>
                <h2 className="text-sm font-semibold text-foreground">
                  {proxyStatus.interceptEnabled
                    ? t("proxy.interceptOn")
                    : t("proxy.interceptOff")}
                </h2>
                <p className="max-w-md text-xs text-muted-foreground">
                  {t("proxy.queueEmpty")}
                </p>
                <div className="inline-flex items-center gap-2 rounded-sm border border-border bg-card px-2.5 py-1 text-xs text-muted-foreground">
                  <span>{t("proxy.listener")}:</span>
                  <code className="font-mono text-foreground">
                    {proxyStatus.address}
                  </code>
                </div>
                <div className="flex flex-wrap items-center justify-center gap-2 pt-1">
                  {!proxyStatus.interceptEnabled && (
                    <Button
                      variant="default"
                      size="sm"
                      onClick={() => onToggleIntercept(true)}
                    >
                      {t("proxy.enableIntercept")}
                    </Button>
                  )}
                  <Button
                    variant="outline"
                    size="sm"
                    onClick={() =>
                      copyText(
                        proxyCurlCmd,
                        `Copied proxy test command: ${proxyCurlCmd}`,
                        "intercept-curl",
                      )
                    }
                  >
                    {copiedKey === "intercept-curl" ? (
                      <Check
                        className="h-3.5 w-3.5 text-[var(--ok-fg)]"
                        aria-hidden="true"
                      />
                    ) : (
                      <Terminal className="h-3.5 w-3.5" aria-hidden="true" />
                    )}
                    {copiedKey === "intercept-curl"
                      ? t("common.copied")
                      : t("proxy.copyProxyCurl")}
                  </Button>
                </div>
              </div>
            )}
          </div>

          <RightRailDock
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
                    requestRaw={activeIntercept ? interceptDraft : ""}
                    responseRaw=""
                    editable={Boolean(activeIntercept)}
                    onRequestChange={
                      activeIntercept ? setInterceptDraft : undefined
                    }
                    selectedText={interceptSelectedText}
                    selectedBytes={interceptSelectedBytes}
                    selectedBytesOffset={interceptSelectedBytesOffset}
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
                    notes={interceptNotes[interceptNoteKey] ?? ""}
                    onChange={(val) =>
                      setInterceptNotes((prev) => ({
                        ...prev,
                        [interceptNoteKey]: val,
                      }))
                    }
                  />
                ),
              },
            ]}
          />
        </div>
      )}

      {/* HTTP HISTORY TAB */}
      {subTab === "history" && (
        <div className="flex flex-1 flex-col min-h-0 overflow-hidden">
          {/* Filter bar row */}
          <div className="flex h-10 shrink-0 items-center gap-2 border-b border-border bg-[var(--chrome)]/50 px-3">
            <Button
              type="button"
              variant="outline"
              size="sm"
              onClick={() => setFilterDialogOpen(true)}
              title={`${t("proxy.filterSettings")}: ${filterSummary}`}
              className="flex-1 min-w-0 justify-start gap-2 font-normal text-foreground"
            >
              <Filter className="h-3.5 w-3.5 shrink-0 text-muted-foreground" />
              <span className="truncate">
                {t("proxy.filterSettings")}: {filterSummary}
              </span>
              <Badge
                variant="secondary"
                className="ml-auto shrink-0 tabular-nums"
              >
                {filteredEntries.length} / {entries.length}
              </Badge>
            </Button>

            <div className="relative w-56 shrink-0">
              <Input
                type="search"
                value={quickSearch}
                onChange={(e) => setQuickSearch(e.target.value)}
                placeholder={t("common.search")}
                aria-label={t("common.search")}
                className="pr-7"
              />
              <Search className="pointer-events-none absolute right-2 top-1.5 h-3.5 w-3.5 text-muted-foreground" />
            </div>

            <label className="inline-flex shrink-0 items-center gap-1.5 text-xs text-foreground cursor-pointer select-none">
              <Switch
                checked={filterOn}
                onCheckedChange={setFilterOn}
                aria-label={t("common.filterOn")}
              />
              <span>{t("common.filterOn")}</span>
            </label>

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
                    <div className="flex items-center gap-1">
                      <Button
                        type="button"
                        variant="ghost"
                        size="xs"
                        onClick={() => {
                          const all = {} as Record<HistoryColumnKey, boolean>;
                          for (const c of HISTORY_COLUMNS) all[c.key] = true;
                          setVisibleCols(all);
                        }}
                      >
                        {t("common.all")}
                      </Button>
                      <Button
                        type="button"
                        variant="ghost"
                        size="xs"
                        onClick={() => {
                          setVisibleCols(createDefaultVisibleColumns());
                          httpHistoryGrid.resetColumns();
                        }}
                      >
                        {t("common.reset")}
                      </Button>
                    </div>
                  </div>
                  <div className="grid grid-cols-2 gap-x-2 gap-y-1.5 max-h-64 overflow-y-auto overscroll-contain">
                    {HISTORY_COLUMNS.map((col) => (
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
                      disabled={entries.length === 0}
                      onClick={() => setClearHistoryConfirmOpen(true)}
                    >
                      <Trash2 className="h-3 w-3" aria-hidden="true" />{" "}
                      {t("proxy.clearHistory")}
                    </Button>
                    <Button
                      type="button"
                      variant="ghost"
                      size="xs"
                      onClick={() => onOpenSettings("tools.proxy")}
                    >
                      {t("proxy.proxySettings")}
                    </Button>
                  </div>
                </PopoverPrimitive.Content>
              </PopoverPrimitive.Portal>
            </PopoverPrimitive.Root>
          </div>

          {/* Empty Proxy History panel OR Vertical split table + MessagePair */}
          {entries.length === 0 ? (
            <div className="flex flex-1 flex-col items-center justify-center gap-3 p-8 text-center">
              <div className="flex h-12 w-12 items-center justify-center rounded-xl border border-border bg-secondary text-foreground">
                <Globe className="h-5 w-5" />
              </div>
              <h2 className="text-sm font-semibold text-foreground">
                {t("proxy.noHistoryTitle")}
              </h2>
              <p className="max-w-md text-xs text-muted-foreground">
                Launch Rust Suite's preconfigured Chromium browser or send a
                test request through the active proxy listener to begin
                capturing HTTP traffic.
              </p>
              <div className="flex flex-wrap items-center justify-center gap-2 text-xs">
                <span className="inline-flex items-center gap-1.5 rounded-sm border border-border bg-card px-2.5 py-1 text-muted-foreground">
                  <span
                    aria-hidden="true"
                    className={cn(
                      "h-1.5 w-1.5 rounded-full",
                      proxyStatus.listening
                        ? "bg-[var(--ok-fg)]"
                        : "bg-muted-foreground",
                    )}
                  />
                  <span
                    className={cn(
                      "font-medium",
                      proxyStatus.listening
                        ? "text-[var(--ok-fg)]"
                        : "text-muted-foreground",
                    )}
                  >
                    {proxyStatus.listening
                      ? t("shell.listening")
                      : t("shell.stopped")}
                  </span>
                  <span aria-hidden="true" className="text-border">
                    ·
                  </span>
                  <span>{t("proxy.listener")}:</span>
                  <code className="font-mono text-foreground">
                    {proxyStatus.address}
                  </code>
                </span>
              </div>
              <div className="flex flex-wrap items-center justify-center gap-2 pt-1">
                <Button variant="default" size="sm" onClick={onLaunchBrowser}>
                  <Globe className="h-3.5 w-3.5" aria-hidden="true" />{" "}
                  {t("proxy.openBrowser")}
                </Button>
                <Button
                  variant="outline"
                  size="sm"
                  onClick={() =>
                    copyText(
                      proxyCurlCmd,
                      `Copied curl proxy test: ${proxyCurlCmd}`,
                      "history-curl",
                    )
                  }
                >
                  {copiedKey === "history-curl" ? (
                    <Check
                      className="h-3.5 w-3.5 text-[var(--ok-fg)]"
                      aria-hidden="true"
                    />
                  ) : (
                    <Terminal className="h-3.5 w-3.5" aria-hidden="true" />
                  )}
                  {copiedKey === "history-curl"
                    ? t("common.copied")
                    : t("proxy.copyProxyCurl")}
                </Button>
              </div>
              <code className="mt-1 rounded-sm border border-border bg-muted/50 px-3 py-1.5 font-mono text-xs text-muted-foreground">
                {proxyCurlCmd}
              </code>
            </div>
          ) : (
            <ResizablePanelGroup
              direction="vertical"
              className="flex-1 min-h-0"
            >
              <ResizablePanel defaultSize={38} minSize={18}>
                <div
                  ref={historyScrollRef}
                  className="h-full overflow-auto scroll-pt-8"
                >
                  <DataGridTable grid={httpHistoryGrid}>
                    <thead>
                      <tr>
                        {httpHistoryGrid.visibleColumns.map((col, idx) => {
                          const isLast =
                            idx === httpHistoryGrid.visibleColumns.length - 1;
                          const renderHeaderContent = () => {
                            switch (col.id) {
                              case "id":
                                return (
                                  <Button
                                    type="button"
                                    variant="ghost"
                                    size="xs"
                                    onClick={() => handleSort("id")}
                                    className={sortButtonClass("id")}
                                  >
                                    #{renderSortIndicator("id")}
                                  </Button>
                                );
                              case "clientProcess":
                                return (
                                  <Button
                                    type="button"
                                    variant="ghost"
                                    size="xs"
                                    onClick={() => handleSort("clientProcess")}
                                    className={sortButtonClass("clientProcess")}
                                  >
                                    {t("proxy.process")}
                                    {renderSortIndicator("clientProcess")}
                                  </Button>
                                );
                              case "host":
                                return (
                                  <Button
                                    type="button"
                                    variant="ghost"
                                    size="xs"
                                    onClick={() => handleSort("host")}
                                    className={sortButtonClass("host")}
                                  >
                                    {t("target.host")}
                                    {renderSortIndicator("host")}
                                  </Button>
                                );
                              case "method":
                                return (
                                  <Button
                                    type="button"
                                    variant="ghost"
                                    size="xs"
                                    onClick={() => handleSort("method")}
                                    className={sortButtonClass("method")}
                                  >
                                    {t("target.method")}
                                    {renderSortIndicator("method")}
                                  </Button>
                                );
                              case "params":
                                return t("target.params");
                              case "url":
                                return (
                                  <Button
                                    type="button"
                                    variant="ghost"
                                    size="xs"
                                    onClick={() => handleSort("url")}
                                    className={sortButtonClass("url")}
                                  >
                                    {t("target.url")}
                                    {renderSortIndicator("url")}
                                  </Button>
                                );
                              case "edited":
                                return t("editor.edited");
                              case "statusCode":
                                return (
                                  <Button
                                    type="button"
                                    variant="ghost"
                                    size="xs"
                                    onClick={() => handleSort("statusCode")}
                                    className={sortButtonClass("statusCode")}
                                  >
                                    {t("target.statusCode")}
                                    {renderSortIndicator("statusCode")}
                                  </Button>
                                );
                              case "length":
                                return (
                                  <Button
                                    type="button"
                                    variant="ghost"
                                    size="xs"
                                    onClick={() => handleSort("length")}
                                    className={sortButtonClass("length")}
                                  >
                                    {t("target.length")}
                                    {renderSortIndicator("length")}
                                  </Button>
                                );
                              case "mimeType":
                                return t("target.mimeType");
                              case "extension":
                                return t("proxy.extension");
                              case "title":
                                return (
                                  <Button
                                    type="button"
                                    variant="ghost"
                                    size="xs"
                                    onClick={() => handleSort("title")}
                                    className={sortButtonClass("title")}
                                  >
                                    {t("target.title")}
                                    {renderSortIndicator("title")}
                                  </Button>
                                );
                              case "notes":
                                return t("target.notes");
                              case "tls":
                                return t("proxy.tls");
                              case "ip":
                                return t("proxy.ip");
                              case "cookies":
                                return t("editor.cookies");
                              case "time":
                                return (
                                  <Button
                                    type="button"
                                    variant="ghost"
                                    size="xs"
                                    onClick={() => handleSort("time")}
                                    className={sortButtonClass("time")}
                                  >
                                    {t("eventLog.time")}
                                    {renderSortIndicator("time")}
                                  </Button>
                                );
                              case "listenerPort":
                                return t("filter.port");
                              case "responseTimeMs":
                                return (
                                  <Button
                                    type="button"
                                    variant="ghost"
                                    size="xs"
                                    onClick={() =>
                                      handleSort("responseTimeMs")
                                    }
                                    className={sortButtonClass(
                                      "responseTimeMs",
                                    )}
                                  >
                                    {t("proxy.responseTime")}
                                    {renderSortIndicator("responseTimeMs")}
                                  </Button>
                                );
                            }
                          };
                          const colMeta = HISTORY_COLUMNS.find(
                            (c) => c.key === col.id,
                          );
                          const colLabel = colMeta?.labelKey
                            ? t(colMeta.labelKey)
                            : colMeta?.label ?? col.id;
                          return (
                            <DataGridTh
                              key={col.id}
                              grid={httpHistoryGrid}
                              col={col}
                              colLabel={colLabel}
                              sortDirection={getHistorySortDirection(col.id)}
                              isLast={isLast}
                              className="px-2"
                            >
                              {renderHeaderContent()}
                            </DataGridTh>
                          );
                        })}
                      </tr>
                    </thead>
                    <tbody>
                      {filteredEntries.length === 0 ? (
                        <tr>
                          <td
                            colSpan={httpHistoryGrid.visibleColumns.length}
                            className="px-4 py-8 text-center text-muted-foreground"
                          >
                            <div className="flex flex-col items-center gap-2">
                              <span>
                                No history items match the current filter
                                criteria.
                              </span>
                              <Button
                                variant="outline"
                                size="xs"
                                onClick={resetHistoryFilters}
                              >
                                <RotateCcw className="h-3 w-3" /> {t("common.reset")}
                              </Button>
                            </div>
                          </td>
                        </tr>
                      ) : (() => {
                        const virtualRows = historyVirtualizer.getVirtualItems();
                        const paddingTop =
                          virtualRows.length > 0 ? virtualRows[0].start : 0;
                        const paddingBottom =
                          virtualRows.length > 0
                            ? historyVirtualizer.getTotalSize() -
                              virtualRows[virtualRows.length - 1].end
                            : 0;
                        const colSpan = httpHistoryGrid.visibleColumns.length;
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
                              const e = filteredEntries[rowIdx];
                              if (!e) return null;
                              const sel = selectedEntry?.id === e.id;
                              const ctx = makeContextActions(
                                e,
                              ) as RowContextActions;
                              const fullUrl = buildFullUrl(e);
                              const isEdited =
                                e.edited || Boolean(e.originalRequestRaw);
                              const cookiesPreview = visibleCols.cookies
                                ? extractCookiesSummary(e)
                                : "";
                              return (
                                <ContextMenu key={e.id}>
                                  <ContextMenuTrigger asChild>
                                    <tr
                                      tabIndex={0}
                                      aria-selected={sel}
                                      onClick={() => setSelectedId(e.id)}
                                      onContextMenu={() => setSelectedId(e.id)}
                                      onKeyDown={(ev) =>
                                        handleTableRowKeyDown(
                                          ev,
                                          () => setSelectedId(e.id),
                                          (delta) => {
                                            const nextIdx = rowIdx + delta;
                                            const next = filteredEntries[nextIdx];
                                            if (next) {
                                              setSelectedId(next.id);
                                              historyVirtualizer.scrollToIndex(
                                                nextIdx,
                                                { align: "auto" },
                                              );
                                            }
                                          },
                                        )
                                      }
                                  data-selected={sel ? "true" : undefined}
                                  data-highlighted={
                                    e.highlight ? "true" : undefined
                                  }
                                  style={
                                    e.highlight && !sel
                                      ? {
                                          backgroundColor:
                                            HIGHLIGHT_VAR[e.highlight],
                                        }
                                      : undefined
                                  }
                                  className="cursor-pointer focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-inset focus-visible:ring-ring"
                                >
                                  {httpHistoryGrid.visibleColumns.map((col) => {
                                    switch (col.id) {
                                      case "id":
                                        return (
                                          <td
                                            key={col.id}
                                            className="px-2.5 tabular-nums text-muted-foreground"
                                          >
                                            {e.id}
                                          </td>
                                        );
                                      case "clientProcess": {
                                        const procLabel = e.clientProcess
                                          ? e.clientPid
                                            ? `${e.clientProcess} (${e.clientPid})`
                                            : e.clientProcess
                                          : e.clientPid
                                            ? `PID ${e.clientPid}`
                                            : "";
                                        return (
                                          <td
                                            key={col.id}
                                            className="px-2.5 font-mono text-xs truncate text-muted-foreground"
                                            title={procLabel || undefined}
                                          >
                                            {procLabel ? (
                                              <span className="inline-flex items-center gap-1 max-w-full truncate">
                                                <span className="truncate text-foreground/90">
                                                  {e.clientProcess || `PID ${e.clientPid}`}
                                                </span>
                                                {e.clientProcess && e.clientPid ? (
                                                  <span className="shrink-0 tabular-nums text-[11px] text-muted-foreground">
                                                    {e.clientPid}
                                                  </span>
                                                ) : null}
                                              </span>
                                            ) : (
                                              <span className="opacity-45">—</span>
                                            )}
                                          </td>
                                        );
                                      }
                                      case "host":
                                        return (
                                          <td
                                            key={col.id}
                                            className="px-2.5 font-mono truncate"
                                            title={e.host}
                                          >
                                            {e.host}
                                          </td>
                                        );
                                      case "method":
                                        return (
                                          <td
                                            key={col.id}
                                            className="px-2.5 whitespace-nowrap"
                                          >
                                            <span
                                              className={methodPillClass(
                                                e.method,
                                              )}
                                            >
                                              {e.method}
                                            </span>
                                          </td>
                                        );
                                      case "params":
                                        return (
                                          <td
                                            key={col.id}
                                            className="px-2.5 text-center"
                                          >
                                            {e.hasParams || e.paramCount > 0 ? (
                                              <Check
                                                className="mx-auto h-3.5 w-3.5 text-foreground/75"
                                                aria-label="Has parameters"
                                              />
                                            ) : null}
                                          </td>
                                        );
                                      case "url":
                                        return (
                                          <td
                                            key={col.id}
                                            className="px-2.5 font-mono truncate"
                                            title={e.url}
                                          >
                                            {e.url}
                                          </td>
                                        );
                                      case "edited":
                                        return (
                                          <td
                                            key={col.id}
                                            className="px-2.5 text-center"
                                          >
                                            {isEdited ? (
                                              <Check
                                                className="mx-auto h-3.5 w-3.5 text-foreground/75"
                                                aria-label="Edited"
                                              />
                                            ) : null}
                                          </td>
                                        );
                                      case "statusCode":
                                        return (
                                          <td
                                            key={col.id}
                                            className="px-2.5 tabular-nums whitespace-nowrap"
                                          >
                                            {e.statusCode > 0 ? (
                                              <span
                                                className={statusPillClass(
                                                  e.statusCode,
                                                )}
                                              >
                                                {e.statusCode}
                                              </span>
                                            ) : (
                                              <span className="text-muted-foreground">
                                                -
                                              </span>
                                            )}
                                          </td>
                                        );
                                      case "length":
                                        return (
                                          <td
                                            key={col.id}
                                            className="px-2.5 text-right tabular-nums"
                                          >
                                            {e.length}
                                          </td>
                                        );
                                      case "mimeType":
                                        return (
                                          <td
                                            key={col.id}
                                            className="px-2.5 text-muted-foreground truncate whitespace-nowrap"
                                            title={e.mimeType}
                                          >
                                            {e.mimeType}
                                          </td>
                                        );
                                      case "extension":
                                        return (
                                          <td
                                            key={col.id}
                                            className="px-2.5 font-mono text-muted-foreground truncate"
                                            title={e.extension}
                                          >
                                            {e.extension}
                                          </td>
                                        );
                                      case "title":
                                        return (
                                          <td
                                            key={col.id}
                                            className="px-2.5 truncate"
                                            title={e.title}
                                          >
                                            {e.title}
                                          </td>
                                        );
                                      case "notes":
                                        return (
                                          <td
                                            key={col.id}
                                            className="px-2.5 truncate text-muted-foreground"
                                            title={e.notes}
                                          >
                                            {e.notes}
                                          </td>
                                        );
                                      case "tls":
                                        return (
                                          <td
                                            key={col.id}
                                            className="px-2.5 text-muted-foreground whitespace-nowrap truncate"
                                            title={e.tls}
                                          >
                                            {e.tls}
                                          </td>
                                        );
                                      case "ip":
                                        return (
                                          <td
                                            key={col.id}
                                            className="px-2.5 font-mono tabular-nums text-muted-foreground whitespace-nowrap truncate"
                                            title={e.ip}
                                          >
                                            {e.ip}
                                          </td>
                                        );
                                      case "cookies":
                                        return (
                                          <td
                                            key={col.id}
                                            className="px-2.5 font-mono truncate text-muted-foreground"
                                            title={cookiesPreview}
                                          >
                                            {cookiesPreview}
                                          </td>
                                        );
                                      case "time":
                                        return (
                                          <td
                                            key={col.id}
                                            className="px-2.5 tabular-nums text-muted-foreground whitespace-nowrap"
                                          >
                                            {e.time}
                                          </td>
                                        );
                                      case "listenerPort":
                                        return (
                                          <td
                                            key={col.id}
                                            className="px-2.5 text-right tabular-nums text-muted-foreground"
                                          >
                                            {e.listenerPort}
                                          </td>
                                        );
                                      case "responseTimeMs":
                                        return (
                                          <td
                                            key={col.id}
                                            className="px-2.5 text-right tabular-nums text-muted-foreground whitespace-nowrap"
                                          >
                                            {e.responseTimeMs} ms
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
                                  disabled={!ctx.onAddToScope}
                                  onClick={() => ctx.onAddToScope?.()}
                                >
                                  <Target /> {t("mindmap.addToScope")}
                                </ContextMenuItem>
                                <ContextMenuItem
                                  onClick={() => handleIgnoreNoiseHost(e)}
                                >
                                  <Trash2 /> {t("proxy.ignoreNoiseHost")}
                                </ContextMenuItem>

                                <ContextMenuSeparator />

                                <ContextMenuItem
                                  disabled={!ctx.onSendToIntruder}
                                  onClick={() => ctx.onSendToIntruder?.()}
                                >
                                  {t("common.sendToIntruder")}
                                </ContextMenuItem>
                                <ContextMenuItem
                                  disabled={!ctx.onSendToRepeater}
                                  onClick={() => ctx.onSendToRepeater?.()}
                                >
                                  <Send /> {t("common.sendToRepeater")}
                                </ContextMenuItem>
                                <ContextMenuItem
                                  disabled={!ctx.onSendToSequencer}
                                  onClick={() => ctx.onSendToSequencer?.()}
                                >
                                  {t("common.sendToSequencer")}
                                </ContextMenuItem>
                                <ContextMenuItem
                                  disabled={!ctx.onSendToComparer}
                                  onClick={() => {
                                    void ensureEntryDetail(e).then((full) =>
                                      ctx.onSendToComparer?.(full.requestRaw),
                                    );
                                  }}
                                >
                                  {t("common.sendToComparer")} ({t("editor.request")})
                                </ContextMenuItem>
                                <ContextMenuItem
                                  disabled={
                                    !ctx.onSendToComparer || !entryHasResponse(e)
                                  }
                                  onClick={() => {
                                    void ensureEntryDetail(e).then((full) =>
                                      ctx.onSendToComparer?.(full.responseRaw),
                                    );
                                  }}
                                >
                                  {t("common.sendToComparer")} ({t("editor.response")})
                                </ContextMenuItem>
                                <ContextMenuItem
                                  disabled={!ctx.onSendToDecoder}
                                  onClick={() => {
                                    void ensureEntryDetail(e).then((full) =>
                                      ctx.onSendToDecoder?.(full.requestRaw),
                                    );
                                  }}
                                >
                                  {t("common.sendToDecoder")}
                                </ContextMenuItem>
                                <ContextMenuItem
                                  disabled={!ctx.onSendToOrganizer}
                                  onClick={() => ctx.onSendToOrganizer?.()}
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
                                        onClick={() =>
                                          handleSetHighlight(e.id, null)
                                        }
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
                                  onClick={() =>
                                    setClearHistoryConfirmOpen(true)
                                  }
                                >
                                  <Trash2 /> {t("proxy.clearHistory")}
                                </ContextMenuItem>

                                <ContextMenuSeparator />

                                <ContextMenuItem
                                  onClick={() =>
                                    copyText(fullUrl, `Copied URL: ${fullUrl}`)
                                  }
                                >
                                  <Copy /> {t("mindmap.copyUrl")}
                                </ContextMenuItem>
                                <ContextMenuItem
                                  onClick={() => {
                                    void ensureEntryDetail(e).then((full) =>
                                      copyText(
                                        toCurlCommand(full.host, full.requestRaw),
                                        `Copied curl command for #${full.id}`,
                                      ),
                                    );
                                  }}
                                >
                                  <Terminal /> {t("proxy.copyCurlBash")}
                                </ContextMenuItem>
                                <ContextMenuItem
                                  disabled={!entryHasResponse(e)}
                                  onClick={() => handleCopyLinksInResponse(e)}
                                >
                                  <Link2 /> {t("editor.copyLinks")}
                                </ContextMenuItem>
                                <ContextMenuItem
                                  onClick={() => {
                                    void ensureEntryDetail(e).then((full) => {
                                      saveHttpItemToFile(full);
                                      onAlert?.(
                                        "proxy",
                                        `Saved item #${full.id} to file`,
                                      );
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

              <ResizablePanel defaultSize={62} minSize={24}>
                <div className="flex h-full min-h-0">
                  <div className="flex-1 min-w-0">
                    <MessagePair
                      entryId={hydratedSelectedEntry?.id}
                      detectedCharset={hydratedSelectedEntry?.detectedCharset}
                      requestRaw={hydratedSelectedEntry?.requestRaw ?? ""}
                      originalRequestRaw={
                        hydratedSelectedEntry?.originalRequestRaw ?? undefined
                      }
                      responseRaw={hydratedSelectedEntry?.responseRaw ?? ""}
                      requestTruncated={hydratedSelectedEntry?.requestTruncated}
                      responseTruncated={hydratedSelectedEntry?.responseTruncated}
                      requestTotalBytes={hydratedSelectedEntry?.requestTotalBytes}
                      responseTotalBytes={
                        hydratedSelectedEntry?.responseTotalBytes ??
                        hydratedSelectedEntry?.length
                      }
                      onSelectionChange={setSelectedText}
                      contextActions={
                        hydratedSelectedEntry
                          ? makeContextActions(hydratedSelectedEntry)
                          : undefined
                      }
                    />
                  </div>
                  <RightRailDock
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
                            requestRaw={hydratedSelectedEntry?.requestRaw ?? ""}
                            responseRaw={hydratedSelectedEntry?.responseRaw ?? ""}
                            selectedText={selectedText}
                            onSendToDecoder={
                              hydratedSelectedEntry
                                ? makeContextActions(hydratedSelectedEntry)
                                    .onSendToDecoder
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
                            notes={selectedEntry?.notes ?? ""}
                            onChange={(val) =>
                              selectedEntry &&
                              onUpdateNote(selectedEntry.id, val)
                            }
                          />
                        ),
                      },
                    ]}
                  />
                </div>
              </ResizablePanel>
            </ResizablePanelGroup>
          )}
        </div>
      )}

      {/* WEBSOCKETS HISTORY TAB */}
      {subTab === "ws" && (
        <div className="flex flex-1 flex-col min-h-0 overflow-hidden">
          {wsFrames.length === 0 ? (
            <div className="flex flex-1 flex-col items-center justify-center gap-3 p-8 text-center">
              <div className="flex h-12 w-12 items-center justify-center rounded-xl border border-border bg-secondary text-foreground">
                <Globe className="h-5 w-5" />
              </div>
              <h2 className="text-sm font-semibold text-foreground">
                {t("proxy.noWsHistoryTitle")}
              </h2>
              <p className="max-w-md text-xs text-muted-foreground">
                Displays all WebSocket frames relayed between Rust Suite's
                Chromium browser and target applications.
              </p>
              <Button variant="default" size="sm" onClick={onLaunchBrowser}>
                <Globe className="h-3.5 w-3.5" aria-hidden="true" />{" "}
                {t("proxy.openBrowser")}
              </Button>
            </div>
          ) : (
            <>
              <div className="flex min-h-10 shrink-0 items-center justify-between gap-2 border-b border-border bg-[var(--chrome)]/50 px-3 py-1.5">
                <div className="relative w-72">
                  <Input
                    type="search"
                    value={wsSearch}
                    onChange={(e) => setWsSearch(e.target.value)}
                    placeholder="Search WebSocket URL, opcode, payload..."
                    aria-label="Search WebSocket frames"
                    className="pr-7"
                  />
                  <Search className="pointer-events-none absolute right-2 top-1.5 h-3.5 w-3.5 text-muted-foreground" />
                </div>
                <Badge variant="secondary" className="tabular-nums">
                  {filteredWsFrames.length} / {wsFrames.length} frames
                </Badge>
              </div>

              <ResizablePanelGroup
                direction="vertical"
                className="flex-1 min-h-0"
              >
                <ResizablePanel defaultSize={42} minSize={18}>
                  <div className="h-full overflow-auto scroll-pt-8">
                    <DataGridTable grid={wsHistoryGrid}>
                      <thead>
                        <tr>
                          {wsHistoryGrid.visibleColumns.map((col, idx) => {
                            const colLabel =
                              col.id === "id"
                                ? "#"
                                : col.id === "conn"
                                  ? "Conn"
                                  : col.id === "direction"
                                    ? t("proxy.direction")
                                    : col.id === "opcode"
                                      ? "Opcode"
                                      : col.id === "url"
                                        ? t("target.url")
                                        : col.id === "length"
                                          ? t("target.length")
                                          : col.id === "time"
                                            ? t("eventLog.time")
                                            : "Preview";
                            return (
                              <DataGridTh
                                key={col.id}
                                grid={wsHistoryGrid}
                                col={col}
                                colLabel={colLabel}
                                isLast={
                                  idx === wsHistoryGrid.visibleColumns.length - 1
                                }
                              >
                                {colLabel}
                              </DataGridTh>
                            );
                          })}
                        </tr>
                      </thead>
                      <tbody>
                        {filteredWsFrames.length === 0 ? (
                          <tr>
                            <td
                              colSpan={wsHistoryGrid.visibleColumns.length}
                              className="px-4 py-8 text-center text-muted-foreground"
                            >
                              No WebSocket frames match your search.
                            </td>
                          </tr>
                        ) : (
                          filteredWsFrames.map((f, rowIdx) => {
                            const sel = selectedWsFrame?.id === f.id;
                            return (
                              <tr
                                key={f.id}
                                tabIndex={0}
                                aria-selected={sel}
                                onClick={() => setSelectedWsId(f.id)}
                                onKeyDown={(ev) =>
                                  handleTableRowKeyDown(
                                    ev,
                                    () => setSelectedWsId(f.id),
                                    (delta) => {
                                      const next =
                                        filteredWsFrames[rowIdx + delta];
                                      if (next) setSelectedWsId(next.id);
                                    },
                                  )
                                }
                                data-selected={sel ? "true" : undefined}
                                className="cursor-pointer focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-inset focus-visible:ring-ring"
                              >
                                {wsHistoryGrid.visibleColumns.map((col) => {
                                  switch (col.id) {
                                    case "id":
                                      return (
                                        <td
                                          key={col.id}
                                          className="px-2.5 tabular-nums text-muted-foreground"
                                        >
                                          {f.id}
                                        </td>
                                      );
                                    case "conn":
                                      return (
                                        <td
                                          key={col.id}
                                          className="px-2.5 font-mono tabular-nums"
                                        >
                                          {f.connectionId}
                                        </td>
                                      );
                                    case "direction":
                                      return (
                                        <td
                                          key={col.id}
                                          className="px-2.5 whitespace-nowrap"
                                        >
                                          <Badge
                                            variant={
                                              f.direction === "To server"
                                                ? "outline"
                                                : "secondary"
                                            }
                                          >
                                            {f.direction === "To server"
                                              ? t("proxy.toServer")
                                              : f.direction === "To client"
                                                ? t("proxy.toClient")
                                                : f.direction}
                                          </Badge>
                                        </td>
                                      );
                                    case "opcode":
                                      return (
                                        <td
                                          key={col.id}
                                          className="px-2.5 font-mono whitespace-nowrap"
                                        >
                                          {f.opcode}
                                        </td>
                                      );
                                    case "url":
                                      return (
                                        <td
                                          key={col.id}
                                          className="px-2.5 font-mono truncate"
                                          title={f.url}
                                        >
                                          {f.url}
                                        </td>
                                      );
                                    case "length":
                                      return (
                                        <td
                                          key={col.id}
                                          className="px-2.5 text-right tabular-nums"
                                        >
                                          {f.length}
                                        </td>
                                      );
                                    case "time":
                                      return (
                                        <td
                                          key={col.id}
                                          className="px-2.5 tabular-nums text-muted-foreground whitespace-nowrap"
                                        >
                                          {f.time}
                                        </td>
                                      );
                                    case "preview":
                                      return (
                                        <td
                                          key={col.id}
                                          className="px-2.5 font-mono truncate text-muted-foreground"
                                          title={f.preview}
                                        >
                                          {f.preview}
                                        </td>
                                      );
                                  }
                                })}
                              </tr>
                            );
                          })
                        )}
                      </tbody>
                    </DataGridTable>
                  </div>
                </ResizablePanel>

                <ResizableHandle />

                <ResizablePanel defaultSize={58} minSize={24}>
                  <div className="flex h-full min-h-0">
                    <div className="flex-1 min-w-0">
                      <MessageViewer
                        title={
                          selectedWsFrame
                            ? `WebSocket frame #${selectedWsFrame.id} (${selectedWsFrame.direction})`
                            : "WebSocket payload"
                        }
                        value={selectedWsFrame?.payload ?? ""}
                        headerRight={
                          selectedWsFrame ? (
                            <div className="flex items-center gap-1.5 text-xs text-muted-foreground tabular-nums">
                              <Badge variant="outline">
                                {selectedWsFrame.opcode}
                              </Badge>
                              <span>{selectedWsFrame.length} bytes</span>
                            </div>
                          ) : undefined
                        }
                      />
                    </div>
                    <RightRailDock
                      onOpenSettings={() => onOpenSettings("ui.sidepanel")}
                      tabs={[
                        {
                          id: "notes",
                          label: t("inspector.notes"),
                          icon: <StickyNote />,
                          content: (
                            <NotesPanel
                              notes={selectedWsFrame?.notes ?? ""}
                              onChange={(val) => {
                                if (!selectedWsFrame) return;
                                onUpdateWsNote(selectedWsFrame.id, val);
                              }}
                            />
                          ),
                        },
                      ]}
                    />
                  </div>
                </ResizablePanel>
              </ResizablePanelGroup>
            </>
          )}
        </div>
      )}

      {/* MATCH AND REPLACE TAB */}
      {subTab === "match" && (
        <div className="flex-1 overflow-y-auto">
          <RuleListSection
            title="HTTP match and replace rules"
            description="Automatically replace parts of HTTP requests and responses passing through the Proxy."
            topControl={
              <label className="inline-flex items-center gap-2 text-xs text-foreground cursor-pointer select-none">
                <Switch
                  checked={proxyOptions.matchReplaceInScopeOnly}
                  onCheckedChange={(checked) =>
                    updateProxyOption(
                      { matchReplaceInScopeOnly: checked },
                      `HTTP match and replace in-scope only ${checked ? "enabled" : "disabled"}`,
                    )
                  }
                />
                <span>Only apply to in-scope items</span>
              </label>
            }
            actions={[
              {
                label: t("common.add"),
                variant: "outline",
                onClick: () => openAddRuleDialog("http"),
              },
              {
                label: t("common.edit"),
                variant: "outline",
                disabled: !selectedHttpMr,
                onClick: () =>
                  selectedHttpMr && openEditRuleDialog(selectedHttpMr),
              },
              {
                label: t("common.remove"),
                variant: "outline",
                disabled: !selectedHttpMr,
                onClick: () => {
                  if (!selectedHttpMr) return;
                  onSaveMatchReplace(
                    matchReplaceRules.filter((r) => r.id !== selectedHttpMr.id),
                  );
                  setSelectedHttpMrId(null);
                  onAlert?.("proxy", "Removed HTTP match and replace rule");
                },
              },
            ]}
          >
            <table className="rs-grid text-left text-xs">
              <thead>
                <tr>
                  <th className="px-2.5 py-1.5 whitespace-nowrap">
                    {t("common.enabled")}
                  </th>
                  <th className="px-2.5 py-1.5 whitespace-nowrap">
                    {t("common.type")}
                  </th>
                  <th className="px-2.5 py-1.5 whitespace-nowrap">Match</th>
                  <th className="px-2.5 py-1.5 whitespace-nowrap">Replace</th>
                  <th className="px-2.5 py-1.5 whitespace-nowrap">
                    {t("filter.regex")}
                  </th>
                  <th className="px-2.5 py-1.5 whitespace-nowrap">
                    {t("logger.comment")}
                  </th>
                </tr>
              </thead>
              <tbody>
                {httpMrRules.length === 0 ? (
                  <tr>
                    <td
                      colSpan={6}
                      className="px-3 py-6 text-center text-muted-foreground"
                    >
                      No HTTP match and replace rules configured.
                    </td>
                  </tr>
                ) : (
                  httpMrRules.map((r, rowIdx) => (
                    <tr
                      key={r.id}
                      tabIndex={0}
                      aria-selected={selectedHttpMrId === r.id}
                      onClick={() => setSelectedHttpMrId(r.id)}
                      onDoubleClick={() => openEditRuleDialog(r)}
                      onKeyDown={(ev) =>
                        handleTableRowKeyDown(
                          ev,
                          () => setSelectedHttpMrId(r.id),
                          (delta) => {
                            const next = httpMrRules[rowIdx + delta];
                            if (next) setSelectedHttpMrId(next.id);
                          },
                          () => openEditRuleDialog(r),
                        )
                      }
                      data-selected={
                        selectedHttpMrId === r.id ? "true" : undefined
                      }
                      className="cursor-pointer focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-inset focus-visible:ring-ring"
                    >
                      <td
                        className="px-2.5 py-1.5"
                        onClick={(ev) => ev.stopPropagation()}
                      >
                        <Switch
                          checked={r.enabled}
                          aria-label={`Enable rule ${r.comment || r.match}`}
                          onCheckedChange={(checked) =>
                            onSaveMatchReplace(
                              matchReplaceRules.map((x) =>
                                x.id === r.id ? { ...x, enabled: checked } : x,
                              ),
                            )
                          }
                        />
                      </td>
                      <td className="px-2.5 py-1.5">{r.item}</td>
                      <td
                        className="px-2.5 py-1.5 font-mono text-xs"
                        title={r.match}
                      >
                        {r.match}
                      </td>
                      <td
                        className="px-2.5 py-1.5 font-mono text-xs truncate max-w-xs"
                        title={r.replace}
                      >
                        {r.replace}
                      </td>
                      <td className="px-2.5 py-1.5">
                        {r.ruleType === "Regex" ? (
                          <Check
                            className="inline h-3.5 w-3.5 text-foreground"
                            aria-label="Regex match enabled"
                          />
                        ) : (
                          <span className="text-muted-foreground">Literal</span>
                        )}
                      </td>
                      <td className="px-2.5 py-1.5 text-muted-foreground">
                        {r.comment}
                      </td>
                    </tr>
                  ))
                )}
              </tbody>
            </table>
          </RuleListSection>

          <RuleListSection
            title="WebSocket match and replace rules"
            description="Automatically replace parts of WebSocket messages passing through the Proxy."
            topControl={
              <label className="inline-flex items-center gap-2 text-xs text-foreground cursor-pointer select-none">
                <Switch
                  checked={proxyOptions.wsMatchReplaceInScopeOnly}
                  onCheckedChange={(checked) =>
                    updateProxyOption(
                      { wsMatchReplaceInScopeOnly: checked },
                      `WebSocket match and replace in-scope only ${checked ? "enabled" : "disabled"}`,
                    )
                  }
                />
                <span>Only apply to in-scope items</span>
              </label>
            }
            actions={[
              {
                label: t("common.add"),
                variant: "outline",
                onClick: () => openAddRuleDialog("ws"),
              },
              {
                label: t("common.edit"),
                variant: "outline",
                disabled: !selectedWsMr,
                onClick: () => selectedWsMr && openEditRuleDialog(selectedWsMr),
              },
              {
                label: t("common.remove"),
                variant: "outline",
                disabled: !selectedWsMr,
                onClick: () => {
                  if (!selectedWsMr) return;
                  onSaveMatchReplace(
                    matchReplaceRules.filter((r) => r.id !== selectedWsMr.id),
                  );
                  setSelectedWsMrId(null);
                  onAlert?.("proxy", "Removed WebSocket match and replace rule");
                },
              },
            ]}
          >
            <table className="rs-grid text-left text-xs">
              <thead>
                <tr>
                  <th className="px-2.5 py-1.5 whitespace-nowrap">
                    {t("common.enabled")}
                  </th>
                  <th className="px-2.5 py-1.5 whitespace-nowrap">
                    {t("proxy.direction")}
                  </th>
                  <th className="px-2.5 py-1.5 whitespace-nowrap">Match</th>
                  <th className="px-2.5 py-1.5 whitespace-nowrap">Replace</th>
                  <th className="px-2.5 py-1.5 whitespace-nowrap">
                    {t("filter.regex")}
                  </th>
                  <th className="px-2.5 py-1.5 whitespace-nowrap">
                    {t("logger.comment")}
                  </th>
                </tr>
              </thead>
              <tbody>
                {wsMrRules.length === 0 ? (
                  <tr>
                    <td
                      colSpan={6}
                      className="px-3 py-6 text-center text-muted-foreground"
                    >
                      No WebSocket match and replace rules configured.
                    </td>
                  </tr>
                ) : (
                  wsMrRules.map((r, rowIdx) => (
                    <tr
                      key={r.id}
                      tabIndex={0}
                      aria-selected={selectedWsMrId === r.id}
                      onClick={() => setSelectedWsMrId(r.id)}
                      onDoubleClick={() => openEditRuleDialog(r)}
                      onKeyDown={(ev) =>
                        handleTableRowKeyDown(
                          ev,
                          () => setSelectedWsMrId(r.id),
                          (delta) => {
                            const next = wsMrRules[rowIdx + delta];
                            if (next) setSelectedWsMrId(next.id);
                          },
                          () => openEditRuleDialog(r),
                        )
                      }
                      data-selected={
                        selectedWsMrId === r.id ? "true" : undefined
                      }
                      className="cursor-pointer focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-inset focus-visible:ring-ring"
                    >
                      <td
                        className="px-2.5 py-1.5"
                        onClick={(ev) => ev.stopPropagation()}
                      >
                        <Switch
                          checked={r.enabled}
                          aria-label={`Enable WebSocket rule ${r.comment || r.match}`}
                          onCheckedChange={(checked) =>
                            onSaveMatchReplace(
                              matchReplaceRules.map((x) =>
                                x.id === r.id ? { ...x, enabled: checked } : x,
                              ),
                            )
                          }
                        />
                      </td>
                      <td className="px-2.5 py-1.5">{r.item}</td>
                      <td
                        className="px-2.5 py-1.5 font-mono text-xs"
                        title={r.match}
                      >
                        {r.match}
                      </td>
                      <td
                        className="px-2.5 py-1.5 font-mono text-xs truncate max-w-xs"
                        title={r.replace}
                      >
                        {r.replace}
                      </td>
                      <td className="px-2.5 py-1.5">
                        {r.ruleType === "Regex" ? (
                          <Check
                            className="inline h-3.5 w-3.5 text-foreground"
                            aria-label="Regex match enabled"
                          />
                        ) : (
                          <span className="text-muted-foreground">Literal</span>
                        )}
                      </td>
                      <td className="px-2.5 py-1.5 text-muted-foreground">
                        {r.comment}
                      </td>
                    </tr>
                  ))
                )}
              </tbody>
            </table>
          </RuleListSection>
        </div>
      )}

      {/* SHARED HTTP HISTORY FILTER DIALOG */}
      <HttpFilterDialog
        open={filterDialogOpen}
        onOpenChange={setFilterDialogOpen}
        variant="proxy"
        value={httpFilter}
        onApply={(next) => {
          setHttpFilter(next);
          setFilterOn(true);
        }}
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
                  placeholder="Enter triage notes or observations..."
                  aria-label="Item notes"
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

      {/* ADD / EDIT MATCH AND REPLACE RULE DIALOG */}
      <Dialog
        open={ruleDialog !== null}
        onOpenChange={(open) => {
          if (!open) {
            setRuleSubmitAttempted(false);
            setRuleDialog(null);
          }
        }}
      >
        <DialogContent className="max-w-lg p-0 overflow-hidden">
          {ruleDialog && (
            <form onSubmit={handleSaveRuleDialog} className="flex flex-col">
              <div className="border-b border-border bg-sidebar px-5 py-3.5 pr-10">
                <DialogTitle>
                  {ruleDialog.mode === "add"
                    ? "Add match and replace rule"
                    : "Edit match and replace rule"}
                </DialogTitle>
                <DialogDescription className="mt-1">
                  Configure pattern replacement for proxied HTTP or WebSocket
                  traffic.
                </DialogDescription>
              </div>

              <div className="grid gap-3.5 px-5 py-4">
                <div className="grid grid-cols-2 gap-3">
                  <div className="grid gap-1.5">
                    <label className="text-xs font-medium text-foreground">
                      Scope
                    </label>
                    <Select
                      value={ruleDialog.scope}
                      onValueChange={(val) => {
                        const nextScope = val as "http" | "ws";
                        const validItems =
                          nextScope === "http"
                            ? (HTTP_MR_ITEMS as readonly string[])
                            : (WS_MR_ITEMS as readonly string[]);
                        const nextItem = validItems.includes(ruleDialog.item)
                          ? ruleDialog.item
                          : validItems[0];
                        setRuleDialog((prev) =>
                          prev
                            ? { ...prev, scope: nextScope, item: nextItem }
                            : null,
                        );
                      }}
                    >
                      <SelectTrigger aria-label="Rule scope">
                        <SelectValue />
                      </SelectTrigger>
                      <SelectContent>
                        <SelectItem value="http">HTTP</SelectItem>
                        <SelectItem value="ws">WebSocket</SelectItem>
                      </SelectContent>
                    </Select>
                  </div>

                  <div className="grid gap-1.5">
                    <label className="text-xs font-medium text-foreground">
                      {ruleDialog.scope === "http" ? "Type" : "Direction"}
                    </label>
                    <Select
                      value={ruleDialog.item}
                      onValueChange={(val) =>
                        setRuleDialog((prev) =>
                          prev ? { ...prev, item: val } : null,
                        )
                      }
                    >
                      <SelectTrigger
                        aria-label={
                          ruleDialog.scope === "http"
                            ? "Match and replace type"
                            : "WebSocket direction"
                        }
                      >
                        <SelectValue />
                      </SelectTrigger>
                      <SelectContent>
                        {(ruleDialog.scope === "http"
                          ? HTTP_MR_ITEMS
                          : WS_MR_ITEMS
                        ).map((opt) => (
                          <SelectItem key={opt} value={opt}>
                            {opt}
                          </SelectItem>
                        ))}
                      </SelectContent>
                    </Select>
                  </div>
                </div>

                <div className="grid gap-1.5">
                  <label
                    htmlFor="mr-match-input"
                    className="text-xs font-medium text-foreground"
                  >
                    Match
                  </label>
                  <Input
                    id="mr-match-input"
                    value={ruleDialog.match}
                    aria-invalid={Boolean(ruleMatchError)}
                    aria-describedby={
                      ruleMatchError ? "mr-match-error" : undefined
                    }
                    onChange={(e) =>
                      setRuleDialog((prev) =>
                        prev ? { ...prev, match: e.target.value } : null,
                      )
                    }
                    placeholder={
                      ruleDialog.scope === "http" ? "^User-Agent:.*$" : "ping"
                    }
                    className="font-mono"
                    autoFocus
                  />
                  {ruleMatchError && (
                    <p
                      id="mr-match-error"
                      role="alert"
                      className="text-xs text-[var(--err-fg)]"
                    >
                      {ruleMatchError}
                    </p>
                  )}
                </div>

                <div className="grid gap-1.5">
                  <label
                    htmlFor="mr-replace-input"
                    className="text-xs font-medium text-foreground"
                  >
                    Replace
                  </label>
                  <Input
                    id="mr-replace-input"
                    value={ruleDialog.replace}
                    onChange={(e) =>
                      setRuleDialog((prev) =>
                        prev ? { ...prev, replace: e.target.value } : null,
                      )
                    }
                    placeholder="Replacement text (leave blank to remove match)"
                    className="font-mono"
                  />
                </div>

                <div className="grid gap-1.5">
                  <label
                    htmlFor="mr-comment-input"
                    className="text-xs font-medium text-foreground"
                  >
                    Comment
                  </label>
                  <Input
                    id="mr-comment-input"
                    value={ruleDialog.comment}
                    onChange={(e) =>
                      setRuleDialog((prev) =>
                        prev ? { ...prev, comment: e.target.value } : null,
                      )
                    }
                    placeholder="Optional description"
                  />
                </div>

                <div className="flex flex-wrap items-center gap-5 pt-1">
                  <label className="inline-flex items-center gap-2 text-xs text-foreground cursor-pointer select-none">
                    <input
                      type="checkbox"
                      checked={ruleDialog.ruleType === "Regex"}
                      onChange={(e) =>
                        setRuleDialog((prev) =>
                          prev
                            ? {
                                ...prev,
                                ruleType: e.target.checked
                                  ? "Regex"
                                  : "Literal",
                              }
                            : null,
                        )
                      }
                      className="h-3.5 w-3.5 rounded-xs border border-input accent-primary cursor-pointer"
                    />
                    <span>Regex match</span>
                  </label>

                  <label className="inline-flex items-center gap-2 text-xs text-foreground cursor-pointer select-none">
                    <Switch
                      checked={ruleDialog.enabled}
                      onCheckedChange={(checked) =>
                        setRuleDialog((prev) =>
                          prev ? { ...prev, enabled: checked } : null,
                        )
                      }
                    />
                    <span>Enabled</span>
                  </label>
                </div>
              </div>

              <div className="flex items-center justify-end gap-2 border-t border-border bg-background/60 px-5 py-3">
                <Button
                  type="button"
                  variant="outline"
                  size="sm"
                  onClick={() => {
                    setRuleSubmitAttempted(false);
                    setRuleDialog(null);
                  }}
                >
                  {t("common.cancel")}
                </Button>
                <Button type="submit" variant="default" size="sm">
                  {ruleDialog.mode === "add" ? t("target.addRule") : t("common.save")}
                </Button>
              </div>
            </form>
          )}
        </DialogContent>
      </Dialog>

      <ConfirmDialog
        open={clearHistoryConfirmOpen}
        onOpenChange={setClearHistoryConfirmOpen}
        title={t("confirm.clearHistoryTitle", { count: entries.length })}
        description={t("confirm.clearHistoryDesc")}
        confirmLabel={t("proxy.clearHistory")}
        onConfirm={handleClearAllHistory}
      />
    </div>
  );
}
