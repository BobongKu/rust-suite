import * as React from "react";
import { Filter } from "lucide-react";
import { cn } from "@/lib/utils";
import { useI18n, type TranslationKey } from "@/lib/i18n";
import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import {
  Dialog,
  DialogContent,
  DialogDescription,
  DialogTitle,
} from "@/components/ui/dialog";
import {
  Select,
  SelectContent,
  SelectItem,
  SelectTrigger,
  SelectValue,
} from "@/components/ui/select";
import type { HighlightColor, HttpEntry, LoggerConfigDto } from "@/bridge/types";

export type HttpFilterVariant =
  | "proxy"
  | "target"
  | "logger-view"
  | "logger-capture";

export type CaptureSizeLimit = "1MB" | "5MB" | "10MB" | "Unlimited";

export const CAPTURE_SIZE_OPTIONS: readonly CaptureSizeLimit[] = [
  "1MB",
  "5MB",
  "10MB",
  "Unlimited",
];

export const ALL_LOGGER_TOOLS = [
  "Target",
  "Proxy",
  "Intruder",
  "Repeater",
  "Sequencer",
  "Collaborator",
] as const;

export const HIGHLIGHT_OPTIONS: readonly {
  color: HighlightColor;
  label: string;
}[] = [
  { color: "red", label: "Red" },
  { color: "orange", label: "Orange" },
  { color: "yellow", label: "Yellow" },
  { color: "green", label: "Green" },
  { color: "cyan", label: "Cyan" },
  { color: "blue", label: "Blue" },
  { color: "pink", label: "Pink" },
  { color: "magenta", label: "Magenta" },
  { color: "gray", label: "Gray" },
];

export interface HttpFilterState {
  // Filter by request type
  inScopeOnly: boolean;
  hideNoResponse: boolean;
  parameterizedOnly: boolean;
  requestedOnly: boolean;
  hideNotFound: boolean;
  hideEmptyFolders: boolean;

  // Filter by MIME type (8 checkboxes in 2 columns)
  mimeHtml: boolean;
  mimeScript: boolean;
  mimeXml: boolean;
  mimeCss: boolean;
  mimeOtherText: boolean;
  mimeImages: boolean;
  mimeFlash: boolean;
  mimeOtherBinary: boolean;

  // Filter by status code (4 checkboxes)
  status2xx: boolean;
  status3xx: boolean;
  status4xx: boolean;
  status5xx: boolean;

  // Filter by search term
  searchTerm: string;
  searchRegex: boolean;
  searchCaseSensitive: boolean;
  searchNegative: boolean;

  // Filter by file extension
  showOnlyExtensions: boolean;
  showOnlyExtensionsList: string;
  hideExtensions: boolean;
  hideExtensionsList: string;

  // Filter by annotation
  notesOnly: boolean;
  highlightedOnly: boolean;

  // Filter by listener
  listenerPort: string;

  // Capture / Filter by tool
  applyToolFilter: boolean;
  tools: string[];

  // Capture limits (logger-capture)
  captureLimitMb: number;
  captureRequestMax: CaptureSizeLimit;
  captureResponseMax: CaptureSizeLimit;
  ignoreSessionHandling: boolean;
}

export const DEFAULT_SHOW_EXTENSIONS = "asp,aspx,jsp,php";
export const DEFAULT_HIDE_EXTENSIONS =
  "js,gif,jpg,png,ico,css,woff,woff2,ttf,svg";

export const DEFAULT_PROXY_FILTER: HttpFilterState = {
  inScopeOnly: false,
  hideNoResponse: false,
  parameterizedOnly: false,
  requestedOnly: false,
  hideNotFound: false,
  hideEmptyFolders: false,
  mimeHtml: true,
  mimeScript: true,
  mimeXml: true,
  mimeCss: false,
  mimeOtherText: true,
  mimeImages: false,
  mimeFlash: true,
  mimeOtherBinary: true,
  status2xx: true,
  status3xx: true,
  status4xx: true,
  status5xx: true,
  searchTerm: "",
  searchRegex: false,
  searchCaseSensitive: false,
  searchNegative: false,
  showOnlyExtensions: false,
  showOnlyExtensionsList: DEFAULT_SHOW_EXTENSIONS,
  hideExtensions: false,
  hideExtensionsList: DEFAULT_HIDE_EXTENSIONS,
  notesOnly: false,
  highlightedOnly: false,
  listenerPort: "",
  applyToolFilter: false,
  tools: [...ALL_LOGGER_TOOLS],
  captureLimitMb: 100,
  captureRequestMax: "1MB",
  captureResponseMax: "1MB",
  ignoreSessionHandling: false,
};

export const DEFAULT_TARGET_FILTER: HttpFilterState = {
  ...DEFAULT_PROXY_FILTER,
  tools: [...ALL_LOGGER_TOOLS],
};

export const DEFAULT_LOGGER_VIEW_FILTER: HttpFilterState = {
  ...DEFAULT_PROXY_FILTER,
  mimeCss: true,
  mimeImages: true,
  applyToolFilter: true,
  tools: [...ALL_LOGGER_TOOLS],
};

export const DEFAULT_LOGGER_CAPTURE_FILTER: HttpFilterState = {
  ...DEFAULT_LOGGER_VIEW_FILTER,
  captureLimitMb: 100,
  captureRequestMax: "1MB",
  captureResponseMax: "1MB",
  ignoreSessionHandling: false,
};

type MimeKey =
  | "mimeHtml"
  | "mimeScript"
  | "mimeXml"
  | "mimeCss"
  | "mimeOtherText"
  | "mimeImages"
  | "mimeFlash"
  | "mimeOtherBinary";

const LOGGER_TOOL_KEYS: Record<(typeof ALL_LOGGER_TOOLS)[number], TranslationKey> = {
  Target: "nav.target",
  Proxy: "nav.proxy",
  Intruder: "nav.intruder",
  Repeater: "nav.repeater",
  Sequencer: "nav.sequencer",
  Collaborator: "nav.collaborator",
};

const MIME_ITEMS: readonly { key: MimeKey; label: string; labelKey: TranslationKey }[] = [
  { key: "mimeHtml", label: "HTML", labelKey: "filter.mimeHtml" },
  { key: "mimeOtherText", label: "Other text", labelKey: "filter.mimeOtherText" },
  { key: "mimeScript", label: "Script", labelKey: "filter.mimeScript" },
  { key: "mimeImages", label: "Images", labelKey: "filter.mimeImages" },
  { key: "mimeXml", label: "XML", labelKey: "filter.mimeXml" },
  { key: "mimeFlash", label: "Flash", labelKey: "filter.mimeFlash" },
  { key: "mimeCss", label: "CSS", labelKey: "filter.mimeCss" },
  { key: "mimeOtherBinary", label: "Other binary", labelKey: "filter.mimeOtherBinary" },
];

function kbToCaptureSize(kb: number): CaptureSizeLimit {
  if (!kb || kb <= 0) return "Unlimited";
  if (kb <= 1024) return "1MB";
  if (kb <= 5120) return "5MB";
  if (kb <= 10240) return "10MB";
  return "Unlimited";
}

function captureSizeToKb(size: CaptureSizeLimit): number {
  switch (size) {
    case "1MB":
      return 1024;
    case "5MB":
      return 5120;
    case "10MB":
      return 10240;
    case "Unlimited":
      return 0;
  }
}

export function loggerConfigToFilter(cfg: LoggerConfigDto): HttpFilterState {
  const mimeSet = new Set(cfg.mimeTypes.map((m) => m.toLowerCase()));
  const statusSet = new Set(cfg.statusClasses.map((s) => s.toLowerCase()));
  const toolLower = new Set(cfg.tools.map((t) => t.toLowerCase()));
  const normalizedTools = ALL_LOGGER_TOOLS.filter((tool) => {
    const key = tool.toLowerCase();
    if (toolLower.has(key)) return true;
    if (key === "collaborator" && toolLower.has("extensions")) return true;
    return false;
  });
  return {
    ...DEFAULT_LOGGER_CAPTURE_FILTER,
    inScopeOnly: Boolean(cfg.inScopeOnly),
    hideNoResponse: Boolean(cfg.discardNoResponse),
    parameterizedOnly: Boolean(cfg.parameterizedOnly),
    mimeHtml: mimeSet.has("html"),
    mimeScript: mimeSet.has("script"),
    mimeXml: mimeSet.has("xml"),
    mimeCss: mimeSet.has("css"),
    mimeOtherText: mimeSet.has("other text"),
    mimeImages: mimeSet.has("images"),
    mimeFlash: mimeSet.has("flash"),
    mimeOtherBinary: mimeSet.has("other binary"),
    status2xx: statusSet.has("2xx"),
    status3xx: statusSet.has("3xx"),
    status4xx: statusSet.has("4xx"),
    status5xx: statusSet.has("5xx"),
    searchTerm: cfg.searchTerm ?? "",
    searchRegex: Boolean(cfg.searchRegex),
    searchCaseSensitive: Boolean(cfg.searchCase),
    searchNegative: Boolean(cfg.searchNegative),
    applyToolFilter: true,
    tools: normalizedTools,
    captureLimitMb: cfg.memoryLimitMb > 0 ? cfg.memoryLimitMb : 100,
    captureRequestMax: kbToCaptureSize(cfg.maxRequestKb),
    captureResponseMax: kbToCaptureSize(cfg.maxResponseKb),
    ignoreSessionHandling: Boolean(cfg.ignoreSessionHandling),
  };
}

export function filterToLoggerConfig(filter: HttpFilterState): LoggerConfigDto {
  const mimeTypes: string[] = [];
  if (filter.mimeHtml) mimeTypes.push("HTML");
  if (filter.mimeScript) mimeTypes.push("Script");
  if (filter.mimeXml) mimeTypes.push("XML");
  if (filter.mimeCss) mimeTypes.push("CSS");
  if (filter.mimeOtherText) mimeTypes.push("Other text");
  if (filter.mimeImages) mimeTypes.push("Images");
  if (filter.mimeFlash) mimeTypes.push("Flash");
  if (filter.mimeOtherBinary) mimeTypes.push("Other binary");

  const statusClasses: string[] = [];
  if (filter.status2xx) statusClasses.push("2xx");
  if (filter.status3xx) statusClasses.push("3xx");
  if (filter.status4xx) statusClasses.push("4xx");
  if (filter.status5xx) statusClasses.push("5xx");

  return {
    memoryLimitMb: Math.max(1, Math.round(filter.captureLimitMb || 100)),
    maxRequestKb: captureSizeToKb(filter.captureRequestMax),
    maxResponseKb: captureSizeToKb(filter.captureResponseMax),
    tools: [...filter.tools],
    ignoreSessionHandling: filter.ignoreSessionHandling,
    inScopeOnly: filter.inScopeOnly,
    discardNoResponse: filter.hideNoResponse,
    parameterizedOnly: filter.parameterizedOnly,
    mimeTypes,
    statusClasses,
    searchTerm: filter.searchTerm,
    searchRegex: filter.searchRegex,
    searchCase: filter.searchCaseSensitive,
    searchNegative: filter.searchNegative,
  };
}

function extractExtension(entry: HttpEntry): string {
  if (entry.extension) {
    return entry.extension.toLowerCase().replace(/^\./, "");
  }
  const cleanPath = (entry.path || entry.url.split("?")[0] || "").split("#")[0];
  const lastSegment = cleanPath.slice(cleanPath.lastIndexOf("/") + 1);
  const dot = lastSegment.lastIndexOf(".");
  if (dot <= 0 || dot === lastSegment.length - 1) return "";
  return lastSegment.slice(dot + 1).toLowerCase();
}

function classifyMimeKey(entry: HttpEntry): MimeKey | null {
  const mime = (entry.mimeType || "").trim().toLowerCase();
  const ext = extractExtension(entry);

  if (
    mime.includes("html") ||
    mime.includes("xhtml") ||
    ext === "html" ||
    ext === "htm" ||
    ext === "xhtml"
  ) {
    return "mimeHtml";
  }
  if (
    mime.includes("css") ||
    mime.includes("stylesheet") ||
    ext === "css"
  ) {
    return "mimeCss";
  }
  if (
    mime.includes("image") ||
    mime.includes("png") ||
    mime.includes("jpeg") ||
    mime.includes("jpg") ||
    mime.includes("gif") ||
    mime.includes("webp") ||
    mime.includes("ico") ||
    mime.includes("svg") ||
    mime.includes("avif") ||
    mime.includes("bmp") ||
    ext === "png" ||
    ext === "jpg" ||
    ext === "jpeg" ||
    ext === "gif" ||
    ext === "webp" ||
    ext === "ico" ||
    ext === "svg" ||
    ext === "avif" ||
    ext === "bmp"
  ) {
    return "mimeImages";
  }
  if (
    mime.includes("script") ||
    mime.includes("javascript") ||
    mime.includes("ecmascript") ||
    ext === "js" ||
    ext === "mjs" ||
    ext === "cjs"
  ) {
    return "mimeScript";
  }
  if (
    mime.includes("flash") ||
    mime.includes("shockwave") ||
    ext === "swf" ||
    ext === "flv"
  ) {
    return "mimeFlash";
  }
  if (
    mime.includes("xml") ||
    mime.includes("rss") ||
    mime.includes("atom") ||
    mime.includes("soap") ||
    ext === "xml" ||
    ext === "xsl"
  ) {
    return "mimeXml";
  }
  if (
    mime.includes("json") ||
    mime.includes("text") ||
    mime.includes("plain") ||
    mime.includes("csv") ||
    mime.includes("yaml") ||
    mime.includes("form") ||
    mime.includes("graphql") ||
    mime.includes("event-stream") ||
    ext === "json" ||
    ext === "txt" ||
    ext === "csv" ||
    ext === "md"
  ) {
    return "mimeOtherText";
  }
  if (
    mime.includes("binary") ||
    mime.includes("octet") ||
    mime.includes("font") ||
    mime.includes("woff") ||
    mime.includes("pdf") ||
    mime.includes("zip") ||
    mime.includes("gzip") ||
    mime.includes("wasm") ||
    mime.includes("audio") ||
    mime.includes("video") ||
    mime.includes("protobuf") ||
    ext === "woff" ||
    ext === "woff2" ||
    ext === "ttf" ||
    ext === "otf" ||
    ext === "eot" ||
    ext === "pdf" ||
    ext === "zip" ||
    ext === "wasm"
  ) {
    return "mimeOtherBinary";
  }

  if (!mime && !entry.statusCode && entry.length <= 0 && entry.responseRaw.length === 0) {
    return null;
  }
  return "mimeOtherText";
}

function parseCsvList(csv: string): Set<string> {
  const out = new Set<string>();
  for (const part of csv.split(",")) {
    const clean = part.trim().toLowerCase().replace(/^\./, "");
    if (clean) out.add(clean);
  }
  return out;
}

export function applyHttpFilter(
  entries: HttpEntry[],
  filter: HttpFilterState,
  scopeMatcher?: (entry: HttpEntry) => boolean,
): HttpEntry[] {
  const anyMimeEnabled =
    filter.mimeHtml ||
    filter.mimeScript ||
    filter.mimeXml ||
    filter.mimeCss ||
    filter.mimeOtherText ||
    filter.mimeImages ||
    filter.mimeFlash ||
    filter.mimeOtherBinary;

  const anyStatusEnabled =
    filter.status2xx ||
    filter.status3xx ||
    filter.status4xx ||
    filter.status5xx;

  const showExtSet = filter.showOnlyExtensions
    ? parseCsvList(filter.showOnlyExtensionsList)
    : null;
  const hideExtSet = filter.hideExtensions
    ? parseCsvList(filter.hideExtensionsList)
    : null;

  const listenerPorts = filter.listenerPort
    .split(",")
    .map((p) => Number.parseInt(p.trim(), 10))
    .filter((n) => !Number.isNaN(n) && n > 0);

  const rawTerm = filter.searchTerm.trim();
  let searchRe: RegExp | null = null;
  let invalidRegex = false;
  if (rawTerm && filter.searchRegex) {
    try {
      searchRe = new RegExp(rawTerm, filter.searchCaseSensitive ? "" : "i");
    } catch {
      invalidRegex = true;
    }
  }
  const needleLower = rawTerm.toLowerCase();

  const toolSet = filter.applyToolFilter
    ? new Set(filter.tools.map((t) => t.toLowerCase()))
    : null;
  const allToolsChecked =
    filter.applyToolFilter && filter.tools.length >= ALL_LOGGER_TOOLS.length;

  return entries.filter((entry) => {
    const hasResponse =
      entry.statusCode > 0 || entry.length > 0 || entry.responseRaw.length > 0;

    if (filter.inScopeOnly) {
      const inScope = scopeMatcher ? scopeMatcher(entry) : entry.inScope;
      if (!inScope) return false;
    }

    if (filter.hideNoResponse && !hasResponse) {
      return false;
    }

    if (
      filter.parameterizedOnly &&
      !entry.hasParams &&
      entry.paramCount <= 0 &&
      !entry.query
    ) {
      return false;
    }

    if (
      filter.requestedOnly &&
      entry.requestRaw.length === 0 &&
      !entry.statusCode
    ) {
      return false;
    }

    if (filter.hideNotFound && entry.statusCode === 404) {
      return false;
    }

    // MIME type check
    if (!anyMimeEnabled) return false;
    const mimeKey = classifyMimeKey(entry);
    if (mimeKey !== null && !filter[mimeKey]) {
      return false;
    }

    // Status code check
    if (!anyStatusEnabled) return false;
    const code = entry.statusCode;
    if (code >= 200 && code < 300 && !filter.status2xx) return false;
    if (code >= 300 && code < 400 && !filter.status3xx) return false;
    if (code >= 400 && code < 500 && !filter.status4xx) return false;
    if (code >= 500 && code < 600 && !filter.status5xx) return false;

    // Extension check
    const ext = extractExtension(entry);
    if (showExtSet && showExtSet.size > 0) {
      if (!ext || !showExtSet.has(ext)) return false;
    }
    if (hideExtSet && hideExtSet.size > 0) {
      if (ext && hideExtSet.has(ext)) return false;
    }

    // Annotation check
    if (filter.notesOnly && entry.notes.trim().length === 0) {
      return false;
    }
    if (filter.highlightedOnly && !entry.highlight) {
      return false;
    }

    // Listener port check
    if (listenerPorts.length > 0 && !listenerPorts.includes(entry.listenerPort)) {
      return false;
    }

    // Tool filter check (logger)
    if (toolSet !== null) {
      if (toolSet.size === 0) return false;
      if (!allToolsChecked && !toolSet.has(entry.tool.toLowerCase())) {
        return false;
      }
    }

    // Search term check
    if (rawTerm) {
      if (invalidRegex) return false;
      const hay = `${entry.host}${entry.url}\n${entry.title}\n${entry.notes}\n${entry.requestRaw}\n${entry.responseRaw}`;
      let matched: boolean;
      if (searchRe) {
        matched = searchRe.test(hay);
      } else if (filter.searchCaseSensitive) {
        matched = hay.includes(rawTerm);
      } else {
        matched = hay.toLowerCase().includes(needleLower);
      }
      if (filter.searchNegative) matched = !matched;
      if (!matched) return false;
    }

    return true;
  });
}

export function summarizeHttpFilter(
  filter: HttpFilterState,
  variant?: HttpFilterVariant,
): string {
  if (variant === "logger-capture") {
    return summarizeCaptureFilter(filter);
  }

  const parts: string[] = [];

  if (filter.inScopeOnly) parts.push("In-scope items only");
  if (filter.hideNoResponse) parts.push("Hiding items without responses");
  if (filter.parameterizedOnly) parts.push("Parameterized requests only");
  if (variant === "target") {
    if (filter.requestedOnly) parts.push("Requested items only");
    if (filter.hideNotFound) parts.push("Hiding not-found items");
    if (filter.hideEmptyFolders) parts.push("Hiding empty folders");
  }

  const hiddenMimes = MIME_ITEMS.filter((m) => !filter[m.key]).map(
    (m) => m.label,
  );
  if (hiddenMimes.length === MIME_ITEMS.length) {
    parts.push("Hiding all MIME types");
  } else if (
    hiddenMimes.length === 2 &&
    !filter.mimeCss &&
    !filter.mimeImages
  ) {
    parts.push("Hiding CSS and image content");
  } else if (hiddenMimes.length > 0) {
    parts.push(`Hiding ${hiddenMimes.join(", ")}`);
  }

  const hiddenStatuses: string[] = [];
  if (!filter.status2xx) hiddenStatuses.push("2xx");
  if (!filter.status3xx) hiddenStatuses.push("3xx");
  if (!filter.status4xx) hiddenStatuses.push("4xx");
  if (!filter.status5xx) hiddenStatuses.push("5xx");
  if (hiddenStatuses.length === 4) {
    parts.push("Hiding all status codes");
  } else if (hiddenStatuses.length > 0) {
    parts.push(`Hiding ${hiddenStatuses.join(", ")} responses`);
  }

  if (filter.searchTerm.trim()) {
    const verb = filter.searchNegative ? "Excluding" : "Searching";
    parts.push(
      `${verb} "${filter.searchTerm.trim()}"${filter.searchRegex ? " (regex)" : ""}`,
    );
  }

  if (filter.showOnlyExtensions && filter.showOnlyExtensionsList.trim()) {
    parts.push(`Showing only .${filter.showOnlyExtensionsList.trim()}`);
  }
  if (filter.hideExtensions && filter.hideExtensionsList.trim()) {
    parts.push(`Hiding extensions (${filter.hideExtensionsList.trim()})`);
  }

  if (filter.notesOnly) parts.push("With notes only");
  if (filter.highlightedOnly) parts.push("Highlighted only");
  if (filter.listenerPort.trim()) {
    parts.push(`Port ${filter.listenerPort.trim()}`);
  }

  if (filter.applyToolFilter || variant === "logger-view") {
    if (filter.tools.length === 0) {
      parts.push("No tools selected");
    } else if (filter.tools.length < ALL_LOGGER_TOOLS.length) {
      parts.push(`Tools: ${filter.tools.join(", ")}`);
    }
  }

  return parts.length > 0 ? parts.join("; ") : "Showing all items";
}

export function summarizeCaptureFilter(filter: HttpFilterState): string {
  const base = `Logger memory limit set to ${filter.captureLimitMb || 100}MB | Capturing requests up to ${filter.captureRequestMax}; responses up to ${filter.captureResponseMax}`;
  const extras: string[] = [];
  if (filter.inScopeOnly) extras.push("In-scope only");
  if (filter.hideNoResponse) extras.push("Discarding empty responses");
  if (filter.parameterizedOnly) extras.push("Parameterized only");
  if (filter.ignoreSessionHandling) extras.push("Ignoring session handling");
  if (filter.tools.length === 0) {
    extras.push("No tools");
  } else if (filter.tools.length < ALL_LOGGER_TOOLS.length) {
    extras.push(`Tools: ${filter.tools.join(", ")}`);
  }
  const hiddenMimes = MIME_ITEMS.filter((m) => !filter[m.key]).map(
    (m) => m.label,
  );
  if (hiddenMimes.length > 0) {
    extras.push(`Hiding ${hiddenMimes.join(", ")}`);
  }
  if (filter.searchTerm.trim()) {
    extras.push(
      `${filter.searchNegative ? "Excluding" : "Matching"} "${filter.searchTerm.trim()}"`,
    );
  }
  return extras.length > 0 ? `${base} | ${extras.join("; ")}` : base;
}

interface HttpFilterDialogProps {
  open: boolean;
  onOpenChange: (open: boolean) => void;
  variant: HttpFilterVariant;
  value: HttpFilterState;
  onApply: (next: HttpFilterState) => void;
}

function getDialogTitleKey(variant: HttpFilterVariant): TranslationKey {
  switch (variant) {
    case "proxy":
      return "filter.httpHistoryTitle";
    case "target":
      return "filter.siteMapTitle";
    case "logger-view":
      return "filter.loggerViewTitle";
    case "logger-capture":
      return "filter.loggerCaptureTitle";
  }
}

function getDialogDescription(variant: HttpFilterVariant): string {
  switch (variant) {
    case "proxy":
      return "Configure which proxied HTTP items appear in the Proxy HTTP history table.";
    case "target":
      return "Configure which discovered hosts, paths, and responses appear in the Target Site map.";
    case "logger-view":
      return "Configure which captured entries are visible in the Logger table.";
    case "logger-capture":
      return "Configure memory limits, payload size thresholds, and capture rules for all Rust Suite tools.";
  }
}

interface CheckboxRowProps {
  checked: boolean;
  onChange: (checked: boolean) => void;
  label: string;
  className?: string;
}

function CheckboxRow({ checked, onChange, label, className }: CheckboxRowProps) {
  return (
    <label
      className={cn(
        "inline-flex items-center gap-2 text-xs text-foreground cursor-pointer select-none",
        className,
      )}
    >
      <input
        type="checkbox"
        checked={checked}
        onChange={(e) => onChange(e.target.checked)}
        className="h-3.5 w-3.5 shrink-0 rounded-xs border border-input accent-primary cursor-pointer"
      />
      <span>{label}</span>
    </label>
  );
}

/** Shared HTTP filter dialog used by Proxy HTTP history, Target Site map, and Logger Capture/View filters. */
export function HttpFilterDialog({
  open,
  onOpenChange,
  variant,
  value,
  onApply,
}: HttpFilterDialogProps) {
  const { t } = useI18n();
  const [draft, setDraft] = React.useState<HttpFilterState>(value);
  const [snapshot, setSnapshot] = React.useState<HttpFilterState>(value);

  React.useEffect(() => {
    if (open) {
      setDraft({ ...value, tools: [...value.tools] });
      setSnapshot({ ...value, tools: [...value.tools] });
    }
  }, [open, value]);

  const regexError = React.useMemo(() => {
    if (!draft.searchRegex || !draft.searchTerm.trim()) return null;
    try {
      new RegExp(draft.searchTerm.trim());
      return null;
    } catch (err) {
      return err instanceof Error ? err.message : "Invalid regular expression";
    }
  }, [draft.searchRegex, draft.searchTerm]);

  const updateDraft = (patch: Partial<HttpFilterState>) => {
    setDraft((prev) => ({ ...prev, ...patch }));
  };

  const toggleTool = (tool: string, checked: boolean) => {
    setDraft((prev) => {
      const next = checked
        ? Array.from(new Set([...prev.tools, tool]))
        : prev.tools.filter((t) => t !== tool);
      return { ...prev, tools: next };
    });
  };

  const handleShowAll = () => {
    setDraft((prev) => ({
      ...prev,
      inScopeOnly: false,
      hideNoResponse: false,
      parameterizedOnly: false,
      requestedOnly: false,
      hideNotFound: false,
      hideEmptyFolders: false,
      mimeHtml: true,
      mimeScript: true,
      mimeXml: true,
      mimeCss: true,
      mimeOtherText: true,
      mimeImages: true,
      mimeFlash: true,
      mimeOtherBinary: true,
      status2xx: true,
      status3xx: true,
      status4xx: true,
      status5xx: true,
      searchTerm: "",
      searchRegex: false,
      searchCaseSensitive: false,
      searchNegative: false,
      showOnlyExtensions: false,
      hideExtensions: false,
      notesOnly: false,
      highlightedOnly: false,
      listenerPort: "",
      tools: [...ALL_LOGGER_TOOLS],
      ignoreSessionHandling: false,
    }));
  };

  const handleHideAll = () => {
    setDraft((prev) => ({
      ...prev,
      mimeHtml: false,
      mimeScript: false,
      mimeXml: false,
      mimeCss: false,
      mimeOtherText: false,
      mimeImages: false,
      mimeFlash: false,
      mimeOtherBinary: false,
      status2xx: false,
      status3xx: false,
      status4xx: false,
      status5xx: false,
      tools: variant === "logger-view" || variant === "logger-capture" ? [] : prev.tools,
    }));
  };

  const handleRevert = () => {
    setDraft({ ...snapshot, tools: [...snapshot.tools] });
  };

  const handleApply = () => {
    if (regexError) return;
    const committed: HttpFilterState = { ...draft, tools: [...draft.tools] };
    setSnapshot(committed);
    onApply(committed);
  };

  const handleApplyAndClose = () => {
    if (regexError) return;
    const committed: HttpFilterState = { ...draft, tools: [...draft.tools] };
    setSnapshot(committed);
    onApply(committed);
    onOpenChange(false);
  };

  const showExtensionsSection = variant !== "logger-capture";
  const showAnnotationSection = variant !== "logger-capture";
  const showListenerSection = variant === "proxy";
  const showToolsSection =
    variant === "logger-view" || variant === "logger-capture";
  const showCaptureLimitsSection = variant === "logger-capture";

  return (
    <Dialog open={open} onOpenChange={onOpenChange}>
      <DialogContent className="max-w-4xl p-0 overflow-hidden">
        <div className="flex max-h-[85vh] flex-col">
          {/* Header */}
          <div className="border-b border-border bg-sidebar px-5 py-3.5 pr-10">
            <div className="flex items-center gap-2">
              <Filter className="h-4 w-4 text-muted-foreground shrink-0" />
              <DialogTitle>{t(getDialogTitleKey(variant))}</DialogTitle>
            </div>
            <DialogDescription className="mt-1">
              {getDialogDescription(variant)}
            </DialogDescription>
          </div>

          {/* Body */}
          <div className="flex-1 overflow-y-auto px-5 py-4 space-y-3">
            {/* Row 1: Request type | MIME type | Status code */}
            <div className="grid grid-cols-1 gap-3 md:grid-cols-3">
              <fieldset className="rounded-md border border-border bg-background/40 p-3">
                <legend className="px-1 text-xs font-semibold text-foreground">
                  {t("filter.requestType")}
                </legend>
                <div className="mt-1 flex flex-col gap-2">
                  <CheckboxRow
                    checked={draft.inScopeOnly}
                    onChange={(v) => updateDraft({ inScopeOnly: v })}
                    label={t("filter.inScopeOnly")}
                  />
                  <CheckboxRow
                    checked={draft.hideNoResponse}
                    onChange={(v) => updateDraft({ hideNoResponse: v })}
                    label={
                      variant === "logger-capture"
                        ? t("filter.discardNoResponse")
                        : t("filter.hideNoResponse")
                    }
                  />
                  <CheckboxRow
                    checked={draft.parameterizedOnly}
                    onChange={(v) => updateDraft({ parameterizedOnly: v })}
                    label={t("filter.parameterizedOnly")}
                  />
                  {variant === "target" && (
                    <>
                      <CheckboxRow
                        checked={draft.requestedOnly}
                        onChange={(v) => updateDraft({ requestedOnly: v })}
                        label={t("filter.requestedOnly")}
                      />
                      <CheckboxRow
                        checked={draft.hideNotFound}
                        onChange={(v) => updateDraft({ hideNotFound: v })}
                        label={t("filter.hideNotFound")}
                      />
                      <CheckboxRow
                        checked={draft.hideEmptyFolders}
                        onChange={(v) => updateDraft({ hideEmptyFolders: v })}
                        label={t("filter.hideEmptyFolders")}
                      />
                    </>
                  )}
                </div>
              </fieldset>

              <fieldset className="rounded-md border border-border bg-background/40 p-3">
                <legend className="px-1 text-xs font-semibold text-foreground">
                  {t("filter.mimeType")}
                </legend>
                <div className="mt-1 grid grid-cols-2 gap-x-3 gap-y-2">
                  {MIME_ITEMS.map((item) => (
                    <CheckboxRow
                      key={item.key}
                      checked={draft[item.key]}
                      onChange={(v) => updateDraft({ [item.key]: v })}
                      label={t(item.labelKey)}
                    />
                  ))}
                </div>
              </fieldset>

              <fieldset className="rounded-md border border-border bg-background/40 p-3">
                <legend className="px-1 text-xs font-semibold text-foreground">
                  {t("filter.statusCode")}
                </legend>
                <div className="mt-1 flex flex-col gap-2">
                  <CheckboxRow
                    checked={draft.status2xx}
                    onChange={(v) => updateDraft({ status2xx: v })}
                    label="2xx [success]"
                  />
                  <CheckboxRow
                    checked={draft.status3xx}
                    onChange={(v) => updateDraft({ status3xx: v })}
                    label="3xx [redirection]"
                  />
                  <CheckboxRow
                    checked={draft.status4xx}
                    onChange={(v) => updateDraft({ status4xx: v })}
                    label="4xx [request error]"
                  />
                  <CheckboxRow
                    checked={draft.status5xx}
                    onChange={(v) => updateDraft({ status5xx: v })}
                    label="5xx [server error]"
                  />
                </div>
              </fieldset>
            </div>

            {/* Row 2: Search term | File extension | Annotation | Listener / Tools / Capture limits */}
            <div
              className={cn(
                "grid grid-cols-1 gap-3",
                variant === "proxy"
                  ? "md:grid-cols-12"
                  : variant === "logger-capture"
                    ? "md:grid-cols-3"
                    : "md:grid-cols-12",
              )}
            >
              {/* Search term */}
              <fieldset
                className={cn(
                  "rounded-md border border-border bg-background/40 p-3",
                  variant === "proxy" && "md:col-span-3",
                  variant === "target" && "md:col-span-4",
                  variant === "logger-view" && "md:col-span-4",
                )}
              >
                <legend className="px-1 text-xs font-semibold text-foreground">
                  {t("filter.searchTerm")}
                </legend>
                <div className="mt-1 flex flex-col gap-2">
                  <Input
                    value={draft.searchTerm}
                    onChange={(e) => updateDraft({ searchTerm: e.target.value })}
                    placeholder={t("common.search")}
                    aria-label={t("filter.searchTerm")}
                    className="font-mono"
                  />
                  {regexError && (
                    <p className="text-xs text-[var(--err-fg)]">{regexError}</p>
                  )}
                  <CheckboxRow
                    checked={draft.searchRegex}
                    onChange={(v) => updateDraft({ searchRegex: v })}
                    label={t("filter.regex")}
                  />
                  <div className="flex flex-wrap items-center gap-x-4 gap-y-2">
                    <CheckboxRow
                      checked={draft.searchCaseSensitive}
                      onChange={(v) => updateDraft({ searchCaseSensitive: v })}
                      label={t("filter.caseSensitive")}
                    />
                    <CheckboxRow
                      checked={draft.searchNegative}
                      onChange={(v) => updateDraft({ searchNegative: v })}
                      label={t("filter.negativeSearch")}
                    />
                  </div>
                </div>
              </fieldset>

              {/* File extension */}
              {showExtensionsSection && (
                <fieldset
                  className={cn(
                    "rounded-md border border-border bg-background/40 p-3",
                    variant === "proxy" && "md:col-span-4",
                    variant === "target" && "md:col-span-5",
                    variant === "logger-view" && "md:col-span-4",
                  )}
                >
                  <legend className="px-1 text-xs font-semibold text-foreground">
                    {t("filter.fileExtension")}
                  </legend>
                  <div className="mt-1 flex flex-col gap-2">
                    <div className="flex items-center gap-2">
                      <CheckboxRow
                        checked={draft.showOnlyExtensions}
                        onChange={(v) => updateDraft({ showOnlyExtensions: v })}
                        label={t("filter.showOnly")}
                        className="min-w-28 shrink-0"
                      />
                      <Input
                        value={draft.showOnlyExtensionsList}
                        onChange={(e) =>
                          updateDraft({ showOnlyExtensionsList: e.target.value })
                        }
                        aria-label={t("filter.showOnly")}
                        placeholder={DEFAULT_SHOW_EXTENSIONS}
                        className="font-mono"
                      />
                    </div>
                    <div className="flex items-center gap-2">
                      <CheckboxRow
                        checked={draft.hideExtensions}
                        onChange={(v) => updateDraft({ hideExtensions: v })}
                        label={t("filter.hide")}
                        className="min-w-28 shrink-0"
                      />
                      <Input
                        value={draft.hideExtensionsList}
                        onChange={(e) =>
                          updateDraft({ hideExtensionsList: e.target.value })
                        }
                        aria-label={t("filter.hide")}
                        placeholder={DEFAULT_HIDE_EXTENSIONS}
                        className="font-mono"
                      />
                    </div>
                  </div>
                </fieldset>
              )}

              {/* Annotation */}
              {showAnnotationSection && (
                <fieldset
                  className={cn(
                    "rounded-md border border-border bg-background/40 p-3",
                    variant === "proxy" && "md:col-span-3",
                    variant === "target" && "md:col-span-3",
                    variant === "logger-view" && "md:col-span-4",
                  )}
                >
                  <legend className="px-1 text-xs font-semibold text-foreground">
                    {t("filter.annotation")}
                  </legend>
                  <div className="mt-1 flex flex-col gap-2">
                    <CheckboxRow
                      checked={draft.notesOnly}
                      onChange={(v) => updateDraft({ notesOnly: v })}
                      label={t("filter.withNotes")}
                    />
                    <CheckboxRow
                      checked={draft.highlightedOnly}
                      onChange={(v) => updateDraft({ highlightedOnly: v })}
                      label={t("filter.highlightedOnly")}
                    />
                  </div>
                </fieldset>
              )}

              {/* Listener (proxy only) */}
              {showListenerSection && (
                <fieldset className="rounded-md border border-border bg-background/40 p-3 md:col-span-2">
                  <legend className="px-1 text-xs font-semibold text-foreground">
                    {t("filter.listener")}
                  </legend>
                  <div className="mt-1 flex flex-col gap-1.5">
                    <label
                      htmlFor="http-filter-listener-port"
                      className="text-xs text-muted-foreground"
                    >
                      {t("filter.port")}
                    </label>
                    <Input
                      id="http-filter-listener-port"
                      value={draft.listenerPort}
                      onChange={(e) =>
                        updateDraft({ listenerPort: e.target.value })
                      }
                      placeholder="8080"
                      className="font-mono tabular-nums"
                    />
                  </div>
                </fieldset>
              )}

              {/* Capture / Filter by tool (logger-capture inline in row 2) */}
              {showToolsSection && variant === "logger-capture" && (
                <fieldset className="rounded-md border border-border bg-background/40 p-3">
                  <legend className="px-1 text-xs font-semibold text-foreground">
                    {t("filter.byTool")}
                  </legend>
                  <div className="mt-1 grid grid-cols-2 gap-x-3 gap-y-2">
                    {ALL_LOGGER_TOOLS.map((tool) => (
                      <CheckboxRow
                        key={tool}
                        checked={draft.tools.includes(tool)}
                        onChange={(v) => toggleTool(tool, v)}
                        label={t(LOGGER_TOOL_KEYS[tool])}
                      />
                    ))}
                  </div>
                </fieldset>
              )}

              {/* Capture limits (logger-capture only) */}
              {showCaptureLimitsSection && (
                <fieldset className="rounded-md border border-border bg-background/40 p-3">
                  <legend className="px-1 text-xs font-semibold text-foreground">
                    {t("filter.captureLimits")}
                  </legend>
                  <div className="mt-1 flex flex-col gap-2">
                    <div className="flex items-center justify-between gap-2">
                      <label
                        htmlFor="logger-capture-limit-mb"
                        className="text-xs text-foreground whitespace-nowrap"
                      >
                        {t("filter.captureLimitMb")}
                      </label>
                      <Input
                        id="logger-capture-limit-mb"
                        type="number"
                        min={1}
                        max={4096}
                        value={draft.captureLimitMb}
                        onChange={(e) =>
                          updateDraft({
                            captureLimitMb: Math.max(
                              1,
                              Number.parseInt(e.target.value || "100", 10) || 100,
                            ),
                          })
                        }
                        className="w-24 font-mono tabular-nums"
                      />
                    </div>

                    <div className="flex items-center justify-between gap-2">
                      <span className="text-xs text-foreground whitespace-nowrap">
                        {t("filter.maxReqSize")}
                      </span>
                      <div className="w-28">
                        <Select
                          value={draft.captureRequestMax}
                          onValueChange={(val) =>
                            updateDraft({
                              captureRequestMax: val as CaptureSizeLimit,
                            })
                          }
                        >
                          <SelectTrigger aria-label={t("filter.maxReqSize")}>
                            <SelectValue />
                          </SelectTrigger>
                          <SelectContent>
                            {CAPTURE_SIZE_OPTIONS.map((opt) => (
                              <SelectItem key={opt} value={opt}>
                                {opt === "Unlimited" ? t("filter.unlimited") : opt}
                              </SelectItem>
                            ))}
                          </SelectContent>
                        </Select>
                      </div>
                    </div>

                    <div className="flex items-center justify-between gap-2">
                      <span className="text-xs text-foreground whitespace-nowrap">
                        {t("filter.maxResSize")}
                      </span>
                      <div className="w-28">
                        <Select
                          value={draft.captureResponseMax}
                          onValueChange={(val) =>
                            updateDraft({
                              captureResponseMax: val as CaptureSizeLimit,
                            })
                          }
                        >
                          <SelectTrigger aria-label={t("filter.maxResSize")}>
                            <SelectValue />
                          </SelectTrigger>
                          <SelectContent>
                            {CAPTURE_SIZE_OPTIONS.map((opt) => (
                              <SelectItem key={opt} value={opt}>
                                {opt === "Unlimited" ? t("filter.unlimited") : opt}
                              </SelectItem>
                            ))}
                          </SelectContent>
                        </Select>
                      </div>
                    </div>

                    <CheckboxRow
                      checked={draft.ignoreSessionHandling}
                      onChange={(v) =>
                        updateDraft({ ignoreSessionHandling: v })
                      }
                      label={t("filter.ignoreSession")}
                    />
                  </div>
                </fieldset>
              )}
            </div>

            {/* Row 3 for logger-view: Filter by tool */}
            {variant === "logger-view" && (
              <fieldset className="rounded-md border border-border bg-background/40 p-3">
                <legend className="px-1 text-xs font-semibold text-foreground">
                  {t("filter.byTool")}
                </legend>
                <div className="mt-1 flex flex-wrap items-center gap-x-5 gap-y-2">
                  {ALL_LOGGER_TOOLS.map((tool) => (
                    <CheckboxRow
                      key={tool}
                      checked={draft.tools.includes(tool)}
                      onChange={(v) => toggleTool(tool, v)}
                      label={t(LOGGER_TOOL_KEYS[tool])}
                    />
                  ))}
                </div>
              </fieldset>
            )}
          </div>

          {/* Footer */}
          <div className="flex flex-wrap items-center justify-between gap-2 border-t border-border bg-background/60 px-5 py-3">
            <div className="flex items-center gap-2">
              <Button
                type="button"
                variant="outline"
                size="sm"
                onClick={handleShowAll}
              >
                {t("common.showAll")}
              </Button>
              <Button
                type="button"
                variant="outline"
                size="sm"
                onClick={handleHideAll}
              >
                {t("common.hideAll")}
              </Button>
              <Button
                type="button"
                variant="outline"
                size="sm"
                onClick={handleRevert}
              >
                {t("common.revertChanges")}
              </Button>
            </div>

            <div className="flex items-center gap-2">
              <Button
                type="button"
                variant="outline"
                size="sm"
                onClick={() => onOpenChange(false)}
              >
                {t("common.cancel")}
              </Button>
              <Button
                type="button"
                variant="outline"
                size="sm"
                disabled={Boolean(regexError)}
                onClick={handleApply}
              >
                {t("common.apply")}
              </Button>
              <Button
                type="button"
                variant="default"
                size="sm"
                disabled={Boolean(regexError)}
                onClick={handleApplyAndClose}
              >
                {t("common.applyAndClose")}
              </Button>
            </div>
          </div>
        </div>
      </DialogContent>
    </Dialog>
  );
}
