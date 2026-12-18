import * as React from "react";
import * as ContextMenuPrimitive from "@radix-ui/react-context-menu";
import * as PopoverPrimitive from "@radix-ui/react-popover";
import { useVirtualizer } from "@tanstack/react-virtual";
import {
  ArrowLeft,
  ArrowRight,
  Check,
  ChevronRight,
  ClipboardPaste,
  Copy,
  Download,
  Eye,
  EyeOff,
  FileUp,
  Link2,
  Menu,
  Pilcrow,
  Scissors,
  Search,
  Send,
  Settings,
  Terminal,
  WrapText,
} from "lucide-react";
import { cn } from "@/lib/utils";
import { useI18n } from "@/lib/i18n";
import { formatShortcut } from "@/lib/platform";
import {
  buildRequestFromUrl,
  changeBodyEncoding,
  changeRequestMethod,
  convertSelectionText,
  detectBodyHighlightKind,
  extractHttpHead,
  extractLinksFromResponse,
  filterHiddenHeaders,
  highlightHttpLine,
  parseInspector,
  restoreHiddenHeaders,
  splitHttp,
  stripLeadingBomAndXssi,
  toCurlCommand,
  tryAutoDecodeToken,
  type HttpBodyHighlightKind,
  type SelectionConvertOp,
} from "@/lib/http";
import { usePreferences } from "@/lib/preferences";
import {
  publishLiveByteSelection,
  registerLiveEditableRequest,
  unregisterLiveEditableRequest,
} from "@/lib/liveSelection";
import { Button } from "@/components/ui/button";
import { Switch } from "@/components/ui/switch";
import {
  Select,
  SelectContent,
  SelectItem,
  SelectTrigger,
  SelectValue,
} from "@/components/ui/select";
import {
  ContextMenu,
  ContextMenuContent,
  ContextMenuItem,
  ContextMenuSeparator,
  ContextMenuTrigger,
} from "@/components/ui/context-menu";
import {
  DropdownMenu,
  DropdownMenuContent,
  DropdownMenuItem,
  DropdownMenuSeparator,
  DropdownMenuTrigger,
} from "@/components/ui/dropdown-menu";
import { HexEditor } from "./HexEditor";

export type MessageMode =
  | "pretty"
  | "raw"
  | "hex"
  | "render"
  | "headers"
  | "query"
  | "body"
  | "cookies"
  | "attributes";

export interface MessageContextActions {
  onSendToRepeater?: () => void;
  onSendToIntruder?: () => void;
  onSendToSequencer?: () => void;
  onSendToDecoder?: (text: string) => void;
  onSendToComparer?: (text: string) => void;
  onSendToOrganizer?: () => void;
  onAddToScope?: () => void;
  host?: string;
}

export interface MessageViewerProps {
  title: string;
  value: string;
  editable?: boolean;
  onChange?: (next: string) => void;
  allowRender?: boolean;
  headerRight?: React.ReactNode;
  hideTitleBar?: boolean;
  contextActions?: MessageContextActions;
  charset?: string;
  detectedCharset?: string;
  onCharsetChange?: (charset: string) => void;
  onSelectionChange?: (selected: string) => void;
  originalValue?: string;
  onSelectionBytesChange?: (bytes: Uint8Array | null, offset: number) => void;
  onSendToTool?: (tool: string, text: string) => void;
  onTargetExtracted?: (target: string) => void;
  messageKey?: string | number;
  totalBytes?: number;
  backendTruncated?: boolean;
  onRequestMoreBytes?: (nextMaxBytes: number | null) => Promise<void> | void;
  onSaveFull?: () => Promise<void> | void;
}

const INITIAL_PREVIEW_CHARS = 512 * 1024;
const PREVIEW_STEP_CHARS = 512 * 1024;
const MAX_SYNTAX_HIGHLIGHT_LINE_CHARS = 8_000;
const MAX_SYNTAX_HIGHLIGHT_TOTAL_CHARS = 512 * 1024;
const MAX_BEAUTIFY_BODY_CHARS = 512 * 1024;
const MAX_RENDER_PREVIEW_CHARS = 512 * 1024;
const MAX_DOM_LINES_STEP = 2_500;
const VIRTUAL_TEXT_THRESHOLD_CHARS = 96 * 1024;
const VIRTUAL_MAX_SEARCH_MATCHES = 2_000;

interface VirtualTextIndex {
  source: string;
  starts: Int32Array;
  ends: Int32Array;
  lineNums: Int32Array;
  rowCount: number;
  headerRowCount: number;
}

function buildVirtualTextIndex(source: string, maxCols: number): VirtualTextIndex {
  const len = source.length;
  let cap = Math.max(256, Math.min(1_048_576, Math.ceil(len / Math.max(40, maxCols / 2)) + 64));
  let starts = new Int32Array(cap);
  let ends = new Int32Array(cap);
  let lineNums = new Int32Array(cap);
  let rowCount = 0;

  const ensureCap = (needed: number) => {
    if (needed <= cap) return;
    while (cap < needed) cap *= 2;
    const ns = new Int32Array(cap);
    const ne = new Int32Array(cap);
    const nl = new Int32Array(cap);
    ns.set(starts.subarray(0, rowCount));
    ne.set(ends.subarray(0, rowCount));
    nl.set(lineNums.subarray(0, rowCount));
    starts = ns;
    ends = ne;
    lineNums = nl;
  };

  let headerRowCount = -1;
  let lineNum = 1;
  let pos = 0;

  while (pos <= len) {
    const nlIdx = source.indexOf("\n", pos);
    const rawEnd = nlIdx === -1 ? len : nlIdx;
    const lineEnd = rawEnd > pos && source.charCodeAt(rawEnd - 1) === 13 ? rawEnd - 1 : rawEnd;

    if (headerRowCount < 0 && lineNum > 1 && lineEnd === pos) {
      headerRowCount = rowCount;
    }

    const lineLen = lineEnd - pos;
    if (lineLen > maxCols) {
      const chunks = Math.ceil(lineLen / maxCols);
      ensureCap(rowCount + chunks);
      let first = true;
      for (let p = pos; p < lineEnd; p += maxCols) {
        starts[rowCount] = p;
        ends[rowCount] = Math.min(lineEnd, p + maxCols);
        lineNums[rowCount] = first ? lineNum : 0;
        rowCount += 1;
        first = false;
      }
    } else {
      ensureCap(rowCount + 1);
      starts[rowCount] = pos;
      ends[rowCount] = lineEnd;
      lineNums[rowCount] = lineNum;
      rowCount += 1;
    }

    lineNum += 1;
    if (nlIdx === -1) break;
    pos = nlIdx + 1;
  }

  return {
    source,
    starts: starts.subarray(0, rowCount),
    ends: ends.subarray(0, rowCount),
    lineNums: lineNums.subarray(0, rowCount),
    rowCount,
    headerRowCount: headerRowCount < 0 ? 0 : headerRowCount,
  };
}

function findVirtualRowForOffset(starts: Int32Array, rowCount: number, offset: number): number {
  if (rowCount <= 0) return 0;
  let lo = 0;
  let hi = rowCount - 1;
  let ans = 0;
  while (lo <= hi) {
    const mid = (lo + hi) >>> 1;
    if (starts[mid] <= offset) {
      ans = mid;
      lo = mid + 1;
    } else {
      hi = mid - 1;
    }
  }
  return ans;
}

function formatByteSize(bytes: number): string {
  if (!Number.isFinite(bytes) || bytes < 0) return "0 B";
  if (bytes < 1024) return `${bytes} B`;
  if (bytes < 1024 * 1024) return `${(bytes / 1024).toFixed(bytes >= 100 * 1024 ? 0 : 1)} KB`;
  return `${(bytes / (1024 * 1024)).toFixed(2)} MB`;
}

interface SearchMatch {
  lineIdx: number;
  start: number;
  end: number;
}

interface PrettyLineEntry {
  text: string;
  inBody: boolean;
  isStartLine: boolean;
}

interface HoverDecodeTip {
  x: number;
  y: number;
  label: string;
  decoded: string;
}

const CHARSET_OPTIONS: { value: string; label: string }[] = [
  { value: "auto", label: "Auto" },
  { value: "UTF-8", label: "UTF-8" },
  { value: "EUC-KR", label: "EUC-KR" },
  { value: "ISO-8859-1", label: "ISO-8859-1" },
  { value: "Shift_JIS", label: "Shift_JIS" },
  { value: "GBK", label: "GBK" },
  { value: "UTF-16LE", label: "UTF-16LE" },
  { value: "raw", label: "Raw" },
];

const URL_ENCODE_AS_YOU_TYPE_CHARS = new Set([
  "&",
  "=",
  "+",
  "#",
  "%",
  " ",
  "?",
  ";",
  '"',
  "'",
  "<",
  ">",
]);

const CONVERT_GROUPS: {
  group: string;
  items: { op: SelectionConvertOp; label: string }[];
}[] = [
  {
    group: "URL",
    items: [
      { op: "url-encode-key", label: "URL-encode key characters" },
      { op: "url-encode-all", label: "URL-encode all characters" },
      { op: "url-encode-unicode", label: "URL-encode all (Unicode)" },
      { op: "url-decode", label: "URL-decode" },
    ],
  },
  {
    group: "HTML",
    items: [
      { op: "html-encode-key", label: "HTML-encode key characters" },
      { op: "html-encode-all", label: "HTML-encode all characters" },
      { op: "html-encode-numeric", label: "HTML-encode numeric entities" },
      { op: "html-encode-hex", label: "HTML-encode hex entities" },
      { op: "html-decode", label: "HTML-decode" },
    ],
  },
  {
    group: "Base64",
    items: [
      { op: "base64-encode", label: "Base64-encode" },
      { op: "base64-decode", label: "Base64-decode" },
    ],
  },
  {
    group: "Construct string",
    items: [
      { op: "string-js", label: "JavaScript string" },
      { op: "string-python", label: "Python string" },
      { op: "string-sql", label: "SQL string" },
    ],
  },
];

function formatXml(input: string, tabSize: number): string | null {
  const trimmed = input.trim();
  if (!trimmed.startsWith("<") || !trimmed.endsWith(">")) return null;
  const indentUnit = " ".repeat(tabSize);
  const normalized = trimmed.replace(/>\s*</g, ">\n<");
  const rawLines = normalized.split("\n");
  const out: string[] = [];
  let depth = 0;

  for (const raw of rawLines) {
    const line = raw.trim();
    if (!line) continue;
    const isClosing = /^<\/[^>]+>$/.test(line);
    const isSelfClosing = /\/>$/.test(line) || /^<\?/.test(line) || /^<!/.test(line);
    const isSingleLinePair = /^<([a-zA-Z_][\w:.-]*)(\s[^>]*)?>.*<\/\1>$/.test(line);
    const isOpening =
      !isClosing &&
      !isSelfClosing &&
      !isSingleLinePair &&
      /^<[a-zA-Z_][\w:.-]*(\s[^>]*)?>$/.test(line);

    if (isClosing) {
      depth = Math.max(0, depth - 1);
    }
    out.push(`${indentUnit.repeat(depth)}${line}`);
    if (isOpening) {
      depth += 1;
    }
  }
  return out.length > 0 ? out.join("\n") : null;
}

function tryBeautifyBody(bodyText: string, contentType: string, tabSize: number): string {
  if (bodyText.length > MAX_BEAUTIFY_BODY_CHARS) return bodyText;
  const withoutBom = bodyText.charCodeAt(0) === 0xfeff ? bodyText.slice(1) : bodyText;
  const trimmed = withoutBom.trim();
  if (!trimmed) return bodyText;

  // Preserve XSSI anti-hijacking prefix line while formatting the JSON payload underneath
  const xssiMatch = trimmed.match(/^(\)\]\}'(?:,)?\s*\r?\n)([\s\S]+)$/);
  if (xssiMatch) {
    const prefix = xssiMatch[1].trimEnd();
    const rest = xssiMatch[2].trim();
    if (
      (rest.startsWith("{") && rest.endsWith("}")) ||
      (rest.startsWith("[") && rest.endsWith("]"))
    ) {
      try {
        const parsed = JSON.parse(rest);
        return `${prefix}\n${JSON.stringify(parsed, null, tabSize)}`;
      } catch {
        /* invalid JSON after XSSI prefix */
      }
    }
  }

  if (
    (trimmed.startsWith("{") && trimmed.endsWith("}")) ||
    (trimmed.startsWith("[") && trimmed.endsWith("]"))
  ) {
    try {
      const parsed = JSON.parse(trimmed);
      return JSON.stringify(parsed, null, tabSize);
    } catch {
      /* invalid JSON */
    }
  }

  const isXml =
    contentType.includes("xml") ||
    trimmed.startsWith("<?xml") ||
    (trimmed.startsWith("<") &&
      trimmed.endsWith(">") &&
      !trimmed.includes("\n") &&
      /^<[a-zA-Z_?!]/.test(trimmed));
  if (isXml) {
    const formatted = formatXml(trimmed, tabSize);
    if (formatted) return formatted;
  }

  return bodyText;
}

function extractContentType(head: string): string {
  const ctMatch = head.match(/^content-type\s*:\s*([^\r\n;]+)/im);
  return ctMatch ? ctMatch[1].trim().toLowerCase() : "";
}

function extractRequestUrl(raw: string, hostHint?: string): string | null {
  if (!raw) return null;
  const { head } = splitHttp(raw);
  const lines = head.split("\n").filter(Boolean);
  const parts = (lines[0] ?? "").split(" ");
  const path = parts[1];
  if (!path) return null;
  if (/^https?:\/\//i.test(path)) return path;

  let host = hostHint?.trim() ?? "";
  if (!host) {
    for (let i = 1; i < lines.length; i++) {
      const m = lines[i].match(/^host\s*:\s*(.+)$/i);
      if (m) {
        host = m[1].trim();
        break;
      }
    }
  }
  if (!host) return null;
  const base = /^https?:\/\//i.test(host) ? host.replace(/\/$/, "") : `https://${host.replace(/\/$/, "")}`;
  return `${base}${path.startsWith("/") ? path : `/${path}`}`;
}

function extractTokenAtPoint(clientX: number, clientY: number): string | null {
  const doc = document as Document & {
    caretRangeFromPoint?: (x: number, y: number) => Range | null;
    caretPositionFromPoint?: (
      x: number,
      y: number,
    ) => { offsetNode: Node; offset: number } | null;
  };
  let node: Node | null = null;
  let offset = 0;

  if (typeof doc.caretRangeFromPoint === "function") {
    const range = doc.caretRangeFromPoint(clientX, clientY);
    if (range) {
      node = range.startContainer;
      offset = range.startOffset;
    }
  } else if (typeof doc.caretPositionFromPoint === "function") {
    const pos = doc.caretPositionFromPoint(clientX, clientY);
    if (pos) {
      node = pos.offsetNode;
      offset = pos.offset;
    }
  }

  if (!node || node.nodeType !== Node.TEXT_NODE) return null;
  const text = node.textContent ?? "";
  if (!text) return null;

  const isBoundary = (ch: string) => /[\s"'=&;<>,(){}[\]:]/.test(ch);
  let start = Math.min(offset, text.length);
  let end = start;
  while (start > 0 && !isBoundary(text[start - 1])) start -= 1;
  while (end < text.length && !isBoundary(text[end])) end += 1;

  const token = text.slice(start, end);
  return token.length >= 3 ? token : null;
}

const subTriggerClass =
  "flex cursor-pointer select-none items-center justify-between gap-2 rounded-sm px-2 py-1 text-xs outline-none focus:bg-accent focus:text-accent-foreground data-[state=open]:bg-accent data-[disabled]:pointer-events-none data-[disabled]:opacity-50";

const subContentClass =
  "z-50 min-w-[12rem] max-h-72 overflow-y-auto overscroll-contain rounded-md border border-border bg-popover p-1 text-popover-foreground shadow-md";

/**
 * Rust Suite MessageEditor / MessageViewer:
 * - Optional Edited / Original segmented toggle
 * - Configurable view tabs (Pretty, Raw, Hex, Render + optional Headers/Query/Body/Cookies/Attributes)
 * - Right toolbar: Hide headers (EyeOff + count badge), Wrap, CRLF, and Actions dropdown menu
 * - Interactive 16-byte HexEditor with Inspector selection sync and inline byte editing
 * - Full workbench ContextMenu (Send to, URL-encode as you type, Paste from history, Convert selection)
 * - Search footer with Settings gear popover (Case/Regex/Auto-scroll), N highlights, and Selection: N (0xH)
 * - Hover-decode tooltip in Pretty view
 */
export function MessageViewer({
  title,
  value,
  editable = false,
  onChange,
  allowRender = false,
  headerRight,
  hideTitleBar = false,
  contextActions,
  charset,
  detectedCharset,
  onCharsetChange,
  onSelectionChange,
  originalValue,
  onSelectionBytesChange,
  onSendToTool,
  onTargetExtracted,
  messageKey,
  totalBytes,
  backendTruncated = false,
  onRequestMoreBytes,
  onSaveFull,
}: MessageViewerProps) {
  const { t } = useI18n();
  const { prefs, updatePrefs, pushClipboardHistory } = usePreferences();
  const viewerId = React.useId();
  const isResponse = title.toLowerCase().includes("response");
  const shouldHighlight = isResponse
    ? prefs.editorHighlightResponse
    : prefs.editorHighlightRequest;

  const hasOriginalDiff = originalValue !== undefined && originalValue !== value;
  const [viewVariant, setViewVariant] = React.useState<"edited" | "original">("edited");
  const effectiveVariant = hasOriginalDiff ? viewVariant : "edited";
  const displayedValue = effectiveVariant === "original" && originalValue !== undefined ? originalValue : value;
  const effectiveEditable = Boolean(editable && onChange && effectiveVariant === "edited");

  const [mode, setMode] = React.useState<MessageMode>(() => {
    const preferred: MessageMode = prefs.editorPrettyByDefault ? "pretty" : "raw";
    const configured = isResponse ? prefs.responseViews : prefs.requestViews;
    if (configured.some((v) => v.id === preferred && v.enabled)) {
      return preferred;
    }
    const first = configured.find(
      (v) => v.enabled && (v.id !== "render" || allowRender),
    );
    return (first?.id as MessageMode) ?? preferred;
  });

  const configuredWrap = React.useMemo(() => {
    if (mode === "hex") return false;
    const configured = isResponse ? prefs.responseViews : prefs.requestViews;
    const match = configured.find((v) => v.id === mode);
    return match ? match.wrap : prefs.editorWordWrap;
  }, [isResponse, mode, prefs.responseViews, prefs.requestViews, prefs.editorWordWrap]);

  const [wrap, setWrap] = React.useState(configuredWrap);
  const [showInvisibles, setShowInvisibles] = React.useState(prefs.editorShowInvisibles);
  const [hideHeadersActive, setHideHeadersActive] = React.useState(() =>
    isResponse ? prefs.hideResponseHeadersEnabled : prefs.hideRequestHeadersEnabled,
  );
  const [urlEncodeAsYouType, setUrlEncodeAsYouType] = React.useState(false);

  const [search, setSearch] = React.useState("");
  const [caseSensitive, setCaseSensitive] = React.useState(prefs.searchCaseSensitiveDefault);
  const [regexMode, setRegexMode] = React.useState(prefs.searchRegexDefault);
  const [autoScroll, setAutoScroll] = React.useState(prefs.searchAutoScroll);
  const [activeMatchIdx, setActiveMatchIdx] = React.useState(0);
  const [scrollNonce, setScrollNonce] = React.useState(0);

  const [statusNotice, setStatusNotice] = React.useState<string | null>(null);
  const [selectedText, setSelectedText] = React.useState("");
  const [selectedHexBytes, setSelectedHexBytes] = React.useState<Uint8Array | null>(null);
  const [hoverTip, setHoverTip] = React.useState<HoverDecodeTip | null>(null);
  const [displayLimit, setDisplayLimit] = React.useState<number>(INITIAL_PREVIEW_CHARS);
  const [domLineLimit, setDomLineLimit] = React.useState<number>(MAX_DOM_LINES_STEP);
  const [loadingMore, setLoadingMore] = React.useState(false);
  const [forceRenderLarge, setForceRenderLarge] = React.useState(false);

  const resetScopeKey = `${messageKey ?? ""}|${effectiveVariant}|${displayedValue.slice(0, 128)}`;
  const [prevResetScope, setPrevResetScope] = React.useState(resetScopeKey);
  if (prevResetScope !== resetScopeKey) {
    setPrevResetScope(resetScopeKey);
    if (displayLimit !== INITIAL_PREVIEW_CHARS) {
      setDisplayLimit(INITIAL_PREVIEW_CHARS);
    }
    if (domLineLimit !== MAX_DOM_LINES_STEP) {
      setDomLineLimit(MAX_DOM_LINES_STEP);
    }
    if (forceRenderLarge) {
      setForceRenderLarge(false);
    }
  }

  const lineRefs = React.useRef<Record<number, HTMLElement | null>>({});
  const modeTabRefs = React.useRef<Record<string, HTMLButtonElement | null>>({});
  const regexErrorId = `${viewerId}-regex-err`;
  const surfaceRef = React.useRef<HTMLDivElement | null>(null);
  const textareaRef = React.useRef<HTMLTextAreaElement | null>(null);
  const searchInputRef = React.useRef<HTMLInputElement | null>(null);
  const fileInputRef = React.useRef<HTMLInputElement | null>(null);
  const noticeTimerRef = React.useRef<number | null>(null);
  const selectedTextRef = React.useRef("");
  const lastScrollNonceRef = React.useRef(0);
  const prevPrettyDefaultRef = React.useRef(prefs.editorPrettyByDefault);
  const hoverRafRef = React.useRef<number | null>(null);
  const lastEmittedValueRef = React.useRef<string | null>(null);
  const livePrettyDraftRef = React.useRef<string | null>(null);
  const lastPrettyFormatKeyRef = React.useRef<string>("");

  const flashStatus = React.useCallback((label: string) => {
    setStatusNotice(label);
    if (noticeTimerRef.current !== null) {
      window.clearTimeout(noticeTimerRef.current);
    }
    noticeTimerRef.current = window.setTimeout(() => {
      setStatusNotice(null);
      noticeTimerRef.current = null;
    }, 1500);
  }, []);

  // Register editable request viewer so sibling InspectorPanel can edit even when mounted separately
  React.useEffect(() => {
    if (effectiveEditable && !isResponse && onChange) {
      registerLiveEditableRequest(viewerId, value, onChange);
      return () => {
        unregisterLiveEditableRequest(viewerId);
      };
    }
    unregisterLiveEditableRequest(viewerId);
  }, [viewerId, effectiveEditable, isResponse, value, onChange]);

  React.useEffect(() => {
    return () => {
      publishLiveByteSelection(viewerId, null, 0);
      if (noticeTimerRef.current !== null) {
        window.clearTimeout(noticeTimerRef.current);
      }
      if (hoverRafRef.current !== null) {
        window.cancelAnimationFrame(hoverRafRef.current);
      }
    };
  }, [viewerId]);

  React.useEffect(() => {
    setWrap(configuredWrap);
  }, [configuredWrap]);

  React.useEffect(() => {
    setShowInvisibles(prefs.editorShowInvisibles);
  }, [prefs.editorShowInvisibles]);

  React.useEffect(() => {
    setCaseSensitive(prefs.searchCaseSensitiveDefault);
  }, [prefs.searchCaseSensitiveDefault]);

  React.useEffect(() => {
    setRegexMode(prefs.searchRegexDefault);
  }, [prefs.searchRegexDefault]);

  React.useEffect(() => {
    setAutoScroll(prefs.searchAutoScroll);
  }, [prefs.searchAutoScroll]);

  React.useEffect(() => {
    setHideHeadersActive(
      isResponse ? prefs.hideResponseHeadersEnabled : prefs.hideRequestHeadersEnabled,
    );
  }, [isResponse, prefs.hideRequestHeadersEnabled, prefs.hideResponseHeadersEnabled]);

  const modes = React.useMemo<{ id: MessageMode; label: string }[]>(() => {
    const configured = isResponse ? prefs.responseViews : prefs.requestViews;
    const labelMap: Record<MessageMode, string> = {
      pretty: t("editor.pretty"),
      raw: t("editor.raw"),
      hex: t("editor.hex"),
      render: t("editor.render"),
      headers: t("editor.headers"),
      query: t("editor.queryParams"),
      body: t("editor.bodyParams"),
      cookies: t("editor.cookies"),
      attributes: t("editor.attributes"),
    };
    const validIds = new Set<MessageMode>([
      "pretty",
      "raw",
      "hex",
      "render",
      "headers",
      "query",
      "body",
      "cookies",
      "attributes",
    ]);
    const list: { id: MessageMode; label: string }[] = [];
    for (const view of configured) {
      if (!view.enabled) continue;
      if (view.id === "render" && !allowRender) continue;
      if (validIds.has(view.id as MessageMode)) {
        const id = view.id as MessageMode;
        list.push({ id, label: labelMap[id] ?? view.label });
      }
    }
    if (list.length === 0) {
      return [
        { id: "pretty", label: t("editor.pretty") },
        { id: "raw", label: t("editor.raw") },
        { id: "hex", label: t("editor.hex") },
        ...(allowRender ? [{ id: "render" as const, label: t("editor.render") }] : []),
      ];
    }
    return list;
  }, [isResponse, prefs.requestViews, prefs.responseViews, allowRender, t]);

  const handleModeTabKeyDown = React.useCallback(
    (e: React.KeyboardEvent<HTMLDivElement>) => {
      if (modes.length === 0) return;
      const curIdx = Math.max(
        0,
        modes.findIndex((m) => m.id === mode),
      );
      let nextIdx = -1;
      if (e.key === "ArrowRight") {
        nextIdx = (curIdx + 1) % modes.length;
      } else if (e.key === "ArrowLeft") {
        nextIdx = (curIdx - 1 + modes.length) % modes.length;
      } else if (e.key === "Home") {
        nextIdx = 0;
      } else if (e.key === "End") {
        nextIdx = modes.length - 1;
      }
      if (nextIdx >= 0) {
        e.preventDefault();
        const nextMode = modes[nextIdx].id;
        setMode(nextMode);
        modeTabRefs.current[nextMode]?.focus();
      }
    },
    [modes, mode],
  );

  React.useEffect(() => {
    if (prevPrettyDefaultRef.current !== prefs.editorPrettyByDefault) {
      prevPrettyDefaultRef.current = prefs.editorPrettyByDefault;
      const targetMode: MessageMode = prefs.editorPrettyByDefault ? "pretty" : "raw";
      if (modes.some((m) => m.id === targetMode)) {
        setMode(targetMode);
      }
    }
  }, [prefs.editorPrettyByDefault, modes]);

  React.useEffect(() => {
    if (!modes.some((m) => m.id === mode)) {
      setMode(modes[0]?.id ?? (prefs.editorPrettyByDefault ? "pretty" : "raw"));
    }
  }, [modes, mode, prefs.editorPrettyByDefault]);

  const updateSelection = React.useCallback(
    (next: string) => {
      if (next !== selectedTextRef.current) {
        selectedTextRef.current = next;
        setSelectedText(next);
        onSelectionChange?.(next);
      }
    },
    [onSelectionChange],
  );

  React.useEffect(() => {
    setHoverTip(null);
    if (selectedTextRef.current !== "") {
      selectedTextRef.current = "";
      setSelectedText("");
      onSelectionChange?.("");
    }
    if (mode !== "hex") {
      setSelectedHexBytes(null);
      onSelectionBytesChange?.(null, 0);
      publishLiveByteSelection(viewerId, null, 0);
    }
  }, [mode, onSelectionChange, onSelectionBytesChange, viewerId]);

  const handleHexSelectBytes = React.useCallback(
    (bytes: Uint8Array | null, offset: number) => {
      setSelectedHexBytes(bytes);
      onSelectionBytesChange?.(bytes, offset);
      publishLiveByteSelection(viewerId, bytes, offset);
      if (bytes && bytes.length > 0) {
        const text = new TextDecoder("utf-8", { fatal: false }).decode(bytes);
        updateSelection(text);
      } else {
        updateSelection("");
      }
    },
    [viewerId, onSelectionBytesChange, updateSelection],
  );

  const isLocallyTruncated = !effectiveEditable && displayedValue.length > displayLimit;
  const renderSource = isLocallyTruncated
    ? displayedValue.slice(0, displayLimit)
    : displayedValue;
  const effectiveTotalBytes = Math.max(totalBytes ?? 0, displayedValue.length);
  const isTruncatedView = isLocallyTruncated || backendTruncated;
  const isVirtualLargeMode =
    !effectiveEditable &&
    (mode === "pretty" || mode === "raw") &&
    renderSource.length > VIRTUAL_TEXT_THRESHOLD_CHARS;

  const configuredHiddenHeaders = isResponse
    ? prefs.hiddenResponseHeaders
    : prefs.hiddenRequestHeaders;

  const hiddenFilterResult = React.useMemo(
    () =>
      isVirtualLargeMode
        ? { visible: renderSource, hiddenCount: 0, hiddenNamesFound: [], hiddenLines: [], eol: "\n" as const }
        : filterHiddenHeaders(renderSource || "", configuredHiddenHeaders),
    [isVirtualLargeMode, renderSource, configuredHiddenHeaders],
  );

  const hiddenHeaderCount = hiddenFilterResult.hiddenCount;
  const visibleTextForPretty = hideHeadersActive ? hiddenFilterResult.visible : renderSource;

  const norm = React.useMemo(
    () => (isVirtualLargeMode ? "" : (renderSource ?? "").replace(/\r\n/g, "\n")),
    [isVirtualLargeMode, renderSource],
  );
  const rawLines = React.useMemo(
    () => (isVirtualLargeMode ? [] : norm.split("\n")),
    [isVirtualLargeMode, norm],
  );

  const virtualPrepared = React.useMemo<{
    index: VirtualTextIndex;
    bodyKind: HttpBodyHighlightKind;
  } | null>(() => {
    if (!isVirtualLargeMode) return null;
    const headInfo = extractHttpHead(renderSource);
    const contentType = extractContentType(headInfo.head);
    const bodySample =
      headInfo.bodyStart >= 0
        ? renderSource.slice(headInfo.bodyStart, headInfo.bodyStart + 256)
        : renderSource.slice(0, 256);
    const bodyKind = detectBodyHighlightKind(contentType, bodySample);
    let sourceForIndex = renderSource;
    if (mode === "pretty" && prefs.editorPrettyJsonXml && headInfo.bodyStart >= 0) {
      const bodyLen = renderSource.length - headInfo.bodyStart;
      if (bodyLen > 0 && bodyLen <= MAX_BEAUTIFY_BODY_CHARS && (bodyKind === "json" || bodyKind === "xml")) {
        const rawBody = renderSource.slice(headInfo.bodyStart);
        const formattedBody = tryBeautifyBody(rawBody, contentType, prefs.editorTabSize);
        if (formattedBody !== rawBody) {
          sourceForIndex = `${headInfo.head}\n\n${formattedBody}`;
        }
      }
    }
    const maxCols = wrap ? 96 : 512;
    return {
      index: buildVirtualTextIndex(sourceForIndex, maxCols),
      bodyKind,
    };
  }, [isVirtualLargeMode, renderSource, wrap, mode, prefs.editorPrettyJsonXml, prefs.editorTabSize]);

  const virtualTextIndex = virtualPrepared?.index ?? null;
  const virtualBodyKind: HttpBodyHighlightKind = virtualPrepared?.bodyKind ?? "auto";

  const virtualRowHeightPx = Math.max(
    18,
    Math.ceil(prefs.editorFontSize * prefs.editorLineHeight),
  );

  const rowVirtualizer = useVirtualizer({
    count: virtualTextIndex ? virtualTextIndex.rowCount : 0,
    getScrollElement: () => surfaceRef.current,
    estimateSize: () => virtualRowHeightPx,
    overscan: 16,
    initialRect: { width: 720, height: 480 },
  });

  const { prettyEntries, prettyBodyKind } = React.useMemo<{
    prettyEntries: PrettyLineEntry[];
    prettyBodyKind: HttpBodyHighlightKind;
  }>(() => {
    if (isVirtualLargeMode) return { prettyEntries: [], prettyBodyKind: "auto" };
    const sourceNorm = (visibleTextForPretty ?? "").replace(/\r\n/g, "\n");
    if (!sourceNorm) return { prettyEntries: [], prettyBodyKind: "auto" };

    const sepIdx = sourceNorm.indexOf("\n\n");
    const hasSep = sepIdx >= 0;
    const rawHead = hasSep ? sourceNorm.slice(0, sepIdx) : sourceNorm;
    const rawBody = hasSep ? sourceNorm.slice(sepIdx + 2) : "";

    if (!hasSep && prefs.editorPrettyJsonXml) {
      const trimmed = sourceNorm.trim();
      const standaloneKind = detectBodyHighlightKind("", trimmed);
      const standaloneFormatted = tryBeautifyBody(trimmed, "", prefs.editorTabSize);
      if (standaloneFormatted !== trimmed) {
        return {
          prettyEntries: standaloneFormatted.split("\n").map((text) => ({
            text,
            inBody: true,
            isStartLine: false,
          })),
          prettyBodyKind: standaloneKind,
        };
      }
    }

    const headLines = rawHead.split("\n");
    const entries: PrettyLineEntry[] = headLines.map((text, idx) => ({
      text,
      inBody: false,
      isStartLine: idx === 0,
    }));

    let detectedKind: HttpBodyHighlightKind = "auto";
    if (hasSep) {
      entries.push({ text: "", inBody: true, isStartLine: false });
      const contentType = extractContentType(rawHead);
      detectedKind = detectBodyHighlightKind(contentType, rawBody);
      const bodyText = prefs.editorPrettyJsonXml
        ? tryBeautifyBody(rawBody, contentType, prefs.editorTabSize)
        : rawBody;
      for (const bodyLine of bodyText.split("\n")) {
        entries.push({ text: bodyLine, inBody: true, isStartLine: false });
      }
    }

    return { prettyEntries: entries, prettyBodyKind: detectedKind };
  }, [isVirtualLargeMode, visibleTextForPretty, prefs.editorPrettyJsonXml, prefs.editorTabSize]);

  const prettifiedString = React.useMemo(
    () => prettyEntries.map((e) => e.text).join("\n"),
    [prettyEntries],
  );

  const prettyFormatKey = `${mode}|${hideHeadersActive ? "1" : "0"}|${configuredHiddenHeaders.join(",")}|${prefs.editorPrettyJsonXml ? "1" : "0"}|${prefs.editorTabSize}|${effectiveVariant}`;

  const isTextareaView = effectiveEditable && (mode === "raw" || mode === "pretty");

  // Active string rendered in the editable overlay textarea (Pretty or Raw)
  const editableText = React.useMemo(() => {
    if (mode === "pretty") {
      if (
        lastPrettyFormatKeyRef.current === prettyFormatKey &&
        lastEmittedValueRef.current !== null &&
        lastEmittedValueRef.current === value &&
        livePrettyDraftRef.current !== null
      ) {
        return livePrettyDraftRef.current;
      }
      lastPrettyFormatKeyRef.current = prettyFormatKey;
      livePrettyDraftRef.current = null;
      return prettifiedString;
    }
    return norm;
  }, [mode, value, prettifiedString, norm, prettyFormatKey]);

  const { editableEntries, editableBodyKind } = React.useMemo<{
    editableEntries: PrettyLineEntry[];
    editableBodyKind: HttpBodyHighlightKind;
  }>(() => {
    const lines = editableText.split("\n");
    let seenBlank = false;
    const firstTrim = (lines[0] ?? "").trim();
    const standaloneBody =
      lines.length > 0 &&
      (firstTrim.startsWith("{") || firstTrim.startsWith("[") || firstTrim.startsWith("<")) &&
      !editableText.includes("\n\n");
    const sepIdx = editableText.indexOf("\n\n");
    const headPart = standaloneBody ? "" : sepIdx >= 0 ? editableText.slice(0, sepIdx) : editableText;
    const bodyPart = standaloneBody ? editableText : sepIdx >= 0 ? editableText.slice(sepIdx + 2) : "";
    const detectedKind = detectBodyHighlightKind(extractContentType(headPart), bodyPart);

    const entries = lines.map((text, idx) => {
      if (standaloneBody) {
        return { text, inBody: true, isStartLine: false };
      }
      if (!seenBlank && idx > 0 && text === "") {
        seenBlank = true;
        return { text, inBody: true, isStartLine: false };
      }
      return {
        text,
        inBody: seenBlank,
        isStartLine: !seenBlank && idx === 0,
      };
    });
    return { editableEntries: entries, editableBodyKind: detectedKind };
  }, [editableText]);

  const handleEditorTextChange = React.useCallback(
    (nextText: string) => {
      if (!effectiveEditable || !onChange) return;
      const preferredEol: "\r\n" | "\n" = value.includes("\r\n") ? "\r\n" : "\n";
      let nextWireValue: string;
      if (mode === "pretty") {
        lastPrettyFormatKeyRef.current = prettyFormatKey;
        livePrettyDraftRef.current = nextText;
        nextWireValue =
          hideHeadersActive && hiddenFilterResult.hiddenLines.length > 0
            ? restoreHiddenHeaders(nextText, hiddenFilterResult.hiddenLines, preferredEol)
            : preferredEol === "\r\n"
              ? nextText.replace(/\r\n/g, "\n").replace(/\n/g, "\r\n")
              : nextText;
      } else {
        livePrettyDraftRef.current = null;
        nextWireValue =
          preferredEol === "\r\n"
            ? nextText.replace(/\r\n/g, "\n").replace(/\n/g, "\r\n")
            : nextText;
      }
      lastEmittedValueRef.current = nextWireValue;
      onChange(nextWireValue);
    },
    [
      effectiveEditable,
      onChange,
      value,
      mode,
      prettyFormatKey,
      hideHeadersActive,
      hiddenFilterResult.hiddenLines,
    ],
  );

  const parsedStructured = React.useMemo(
    () =>
      parseInspector(
        isResponse ? "" : displayedValue || "",
        isResponse ? displayedValue || "" : "",
      ),
    [displayedValue, isResponse],
  );

  const searchableLines = React.useMemo(
    () =>
      isTextareaView
        ? editableEntries.map((e) => e.text)
        : mode === "pretty"
          ? prettyEntries.map((e) => e.text)
          : rawLines,
    [isTextareaView, editableEntries, mode, prettyEntries, rawLines],
  );

  const { matches, matchedLines, regexError } = React.useMemo<{
    matches: SearchMatch[];
    matchedLines: Set<number>;
    regexError: string | null;
  }>(() => {
    const q = search;
    if (!q) {
      return { matches: [], matchedLines: new Set<number>(), regexError: null };
    }

    if (isVirtualLargeMode && virtualTextIndex) {
      const src = virtualTextIndex.source;
      const found: SearchMatch[] = [];
      const hitLines = new Set<number>();

      if (regexMode) {
        let re: RegExp;
        try {
          re = new RegExp(q, caseSensitive ? "g" : "gi");
        } catch (err) {
          return {
            matches: [],
            matchedLines: new Set<number>(),
            regexError: err instanceof Error ? err.message : "Invalid regular expression",
          };
        }
        let m: RegExpExecArray | null;
        while ((m = re.exec(src)) !== null && found.length < VIRTUAL_MAX_SEARCH_MATCHES) {
          const rowIdx = findVirtualRowForOffset(
            virtualTextIndex.starts,
            virtualTextIndex.rowCount,
            m.index,
          );
          const rowStart = virtualTextIndex.starts[rowIdx];
          found.push({
            lineIdx: rowIdx,
            start: m.index - rowStart,
            end: m.index - rowStart + m[0].length,
          });
          hitLines.add(rowIdx);
          if (m[0].length === 0) {
            if (re.lastIndex >= src.length) break;
            re.lastIndex += 1;
          }
        }
        return { matches: found, matchedLines: hitLines, regexError: null };
      }

      if (caseSensitive) {
        let pos = 0;
        while (
          (pos = src.indexOf(q, pos)) !== -1 &&
          found.length < VIRTUAL_MAX_SEARCH_MATCHES
        ) {
          const rowIdx = findVirtualRowForOffset(
            virtualTextIndex.starts,
            virtualTextIndex.rowCount,
            pos,
          );
          const rowStart = virtualTextIndex.starts[rowIdx];
          found.push({
            lineIdx: rowIdx,
            start: pos - rowStart,
            end: pos - rowStart + q.length,
          });
          hitLines.add(rowIdx);
          pos += Math.max(1, q.length);
        }
        return { matches: found, matchedLines: hitLines, regexError: null };
      }

      // Case-insensitive fast literal scan across virtual rows without cloning 25MB lowercased string
      const needleLower = q.toLowerCase();
      for (
        let r = 0;
        r < virtualTextIndex.rowCount && found.length < VIRTUAL_MAX_SEARCH_MATCHES;
        r++
      ) {
        const seg = src
          .slice(virtualTextIndex.starts[r], virtualTextIndex.ends[r])
          .toLowerCase();
        let pos = 0;
        while (
          (pos = seg.indexOf(needleLower, pos)) !== -1 &&
          found.length < VIRTUAL_MAX_SEARCH_MATCHES
        ) {
          found.push({ lineIdx: r, start: pos, end: pos + needleLower.length });
          hitLines.add(r);
          pos += Math.max(1, needleLower.length);
        }
      }
      return { matches: found, matchedLines: hitLines, regexError: null };
    }

    if (!norm) {
      return { matches: [], matchedLines: new Set<number>(), regexError: null };
    }

    const found: SearchMatch[] = [];
    const hitLines = new Set<number>();

    if (regexMode) {
      let re: RegExp;
      try {
        re = new RegExp(q, caseSensitive ? "g" : "gi");
      } catch (err) {
        return {
          matches: [],
          matchedLines: new Set<number>(),
          regexError: err instanceof Error ? err.message : "Invalid regular expression",
        };
      }
      for (let i = 0; i < searchableLines.length; i++) {
        const line = searchableLines[i];
        re.lastIndex = 0;
        let m: RegExpExecArray | null;
        while ((m = re.exec(line)) !== null) {
          found.push({ lineIdx: i, start: m.index, end: m.index + m[0].length });
          hitLines.add(i);
          if (m[0].length === 0) {
            if (re.lastIndex >= line.length) break;
            re.lastIndex += 1;
          }
        }
      }
      return { matches: found, matchedLines: hitLines, regexError: null };
    }

    const needle = caseSensitive ? q : q.toLowerCase();
    for (let i = 0; i < searchableLines.length; i++) {
      const hay = caseSensitive ? searchableLines[i] : searchableLines[i].toLowerCase();
      let pos = 0;
      while ((pos = hay.indexOf(needle, pos)) !== -1) {
        found.push({ lineIdx: i, start: pos, end: pos + needle.length });
        hitLines.add(i);
        pos += needle.length;
      }
    }
    return { matches: found, matchedLines: hitLines, regexError: null };
  }, [isVirtualLargeMode, virtualTextIndex, searchableLines, norm, search, caseSensitive, regexMode]);

  React.useEffect(() => {
    setActiveMatchIdx(0);
  }, [search, caseSensitive, regexMode, displayedValue, mode]);

  const safeActiveIdx = matches.length > 0 ? Math.min(activeMatchIdx, matches.length - 1) : -1;
  const activeLineIdx = safeActiveIdx >= 0 ? matches[safeActiveIdx].lineIdx : -1;

  React.useEffect(() => {
    const manualJump = scrollNonce !== lastScrollNonceRef.current;
    lastScrollNonceRef.current = scrollNonce;
    if (activeLineIdx < 0) return;
    if (!manualJump && !autoScroll) return;
    if (isVirtualLargeMode) {
      rowVirtualizer.scrollToIndex(activeLineIdx, { align: "center" });
      return;
    }
    const el = lineRefs.current[activeLineIdx];
    if (el && typeof el.scrollIntoView === "function") {
      el.scrollIntoView({ block: "nearest" });
    }
  }, [activeLineIdx, safeActiveIdx, scrollNonce, mode, autoScroll, isVirtualLargeMode, rowVirtualizer]);

  const jumpPrev = React.useCallback(() => {
    if (matches.length === 0) return;
    setActiveMatchIdx((prev) => (prev - 1 + matches.length) % matches.length);
    setScrollNonce((n) => n + 1);
  }, [matches.length]);

  const jumpNext = React.useCallback(() => {
    if (matches.length === 0) return;
    setActiveMatchIdx((prev) => (prev + 1) % matches.length);
    setScrollNonce((n) => n + 1);
  }, [matches.length]);

  const copyToClipboard = React.useCallback(
    (text: string, label: string) => {
      if (!text) return;
      void navigator.clipboard?.writeText(text);
      pushClipboardHistory(text);
      flashStatus(label);
    },
    [pushClipboardHistory, flashStatus],
  );

  const handleCopyFull = React.useCallback(() => {
    copyToClipboard(displayedValue, "Copied");
  }, [displayedValue, copyToClipboard]);

  const handleCopySelectionOrFull = React.useCallback(() => {
    copyToClipboard(selectedText || displayedValue, selectedText ? "Selection copied" : "Copied");
  }, [selectedText, displayedValue, copyToClipboard]);

  const handleCopyPrettified = React.useCallback(() => {
    copyToClipboard(prettifiedString || displayedValue, "Prettified copied");
  }, [prettifiedString, displayedValue, copyToClipboard]);

  const handleCopyUrl = React.useCallback(() => {
    const url = extractRequestUrl(displayedValue, contextActions?.host);
    if (!url) {
      flashStatus("No URL found");
      return;
    }
    copyToClipboard(url, "URL copied");
  }, [displayedValue, contextActions?.host, copyToClipboard, flashStatus]);

  const handleCopyCurl = React.useCallback(() => {
    const host =
      contextActions?.host ||
      extractRequestUrl(displayedValue)?.replace(/^(https?:\/\/[^/]+).*$/i, "$1") ||
      "https://localhost";
    if (!displayedValue) return;
    copyToClipboard(toCurlCommand(host, displayedValue), "cURL copied");
  }, [displayedValue, contextActions?.host, copyToClipboard]);

  const handleCopyLinksInResponse = React.useCallback(() => {
    const links = extractLinksFromResponse(displayedValue);
    if (links.length === 0) {
      flashStatus("No links found");
      return;
    }
    copyToClipboard(links.join("\n"), `${links.length} links copied`);
  }, [displayedValue, copyToClipboard, flashStatus]);

  const saveTextAsFile = React.useCallback(
    (content: string, suffix = "") => {
      if (!content) return;
      const blob = new Blob([content], { type: "text/plain;charset=utf-8" });
      const url = URL.createObjectURL(blob);
      const slug =
        title.toLowerCase().replace(/[^a-z0-9]+/g, "-").replace(/^-|-$/g, "") || "message";
      const a = document.createElement("a");
      a.href = url;
      a.download = `${slug}${suffix}.txt`;
      document.body.appendChild(a);
      a.click();
      document.body.removeChild(a);
      window.setTimeout(() => URL.revokeObjectURL(url), 1000);
    },
    [title],
  );

  const insertIntoTextarea = React.useCallback(
    (replacement: string, selectReplacement = false) => {
      if (!effectiveEditable || !onChange) return;
      const el = textareaRef.current;
      if (el && isTextareaView) {
        const start = el.selectionStart ?? editableText.length;
        const end = el.selectionEnd ?? editableText.length;
        const nextVal = editableText.slice(0, start) + replacement + editableText.slice(end);
        handleEditorTextChange(nextVal);
        const nextStart = selectReplacement ? start : start + replacement.length;
        const nextEnd = start + replacement.length;
        window.requestAnimationFrame(() => {
          el.focus();
          el.setSelectionRange(nextStart, nextEnd);
          const nextSel = nextEnd > nextStart ? nextVal.slice(nextStart, nextEnd) : "";
          updateSelection(nextSel);
        });
      } else {
        onChange(`${value}${replacement}`);
      }
    },
    [
      effectiveEditable,
      onChange,
      isTextareaView,
      editableText,
      handleEditorTextChange,
      value,
      updateSelection,
    ],
  );

  const handleCutSelection = React.useCallback(() => {
    if (!effectiveEditable || !onChange || !isTextareaView) return;
    const el = textareaRef.current;
    if (!el) return;
    const start = el.selectionStart ?? 0;
    const end = el.selectionEnd ?? 0;
    if (end <= start) return;
    const cutText = editableText.slice(start, end);
    void navigator.clipboard?.writeText(cutText);
    pushClipboardHistory(cutText);
    insertIntoTextarea("", false);
    flashStatus("Cut");
  }, [
    effectiveEditable,
    onChange,
    isTextareaView,
    editableText,
    pushClipboardHistory,
    insertIntoTextarea,
    flashStatus,
  ]);

  const handlePasteFromClipboard = React.useCallback(async () => {
    if (!effectiveEditable) return;
    try {
      const text = await navigator.clipboard?.readText();
      if (text) {
        pushClipboardHistory(text);
        insertIntoTextarea(text, false);
      }
    } catch {
      flashStatus("Clipboard unavailable");
    }
  }, [effectiveEditable, pushClipboardHistory, insertIntoTextarea, flashStatus]);

  const handlePasteUrlAsRequest = React.useCallback(async () => {
    if (!effectiveEditable || !onChange) return;
    try {
      const clip = await navigator.clipboard?.readText();
      if (!clip) {
        flashStatus("Clipboard is empty");
        return;
      }
      const built = buildRequestFromUrl(clip);
      if (!built) {
        flashStatus("Not a valid host or URL");
        return;
      }
      onChange(built.raw);
      onTargetExtracted?.(built.target);
      flashStatus("Request built from URL");
    } catch {
      flashStatus("Clipboard unavailable");
    }
  }, [effectiveEditable, onChange, onTargetExtracted, flashStatus]);

  const handleChangeMethod = React.useCallback(() => {
    if (!effectiveEditable || !onChange || isResponse) return;
    onChange(changeRequestMethod(value));
    flashStatus("Method toggled");
  }, [effectiveEditable, onChange, isResponse, value, flashStatus]);

  const handleChangeBodyEncoding = React.useCallback(() => {
    if (!effectiveEditable || !onChange || isResponse) return;
    onChange(changeBodyEncoding(value));
    flashStatus("Body encoding toggled");
  }, [effectiveEditable, onChange, isResponse, value, flashStatus]);

  const handleConvertSelection = React.useCallback(
    (op: SelectionConvertOp) => {
      if (!selectedText) return;
      const converted = convertSelectionText(selectedText, op);
      if (effectiveEditable && onChange && isTextareaView && textareaRef.current) {
        insertIntoTextarea(converted, true);
        flashStatus("Selection converted");
      } else {
        copyToClipboard(converted, "Converted result copied");
      }
    },
    [selectedText, effectiveEditable, onChange, isTextareaView, insertIntoTextarea, copyToClipboard, flashStatus],
  );

  const handleFilePasteSelected = React.useCallback(
    (e: React.ChangeEvent<HTMLInputElement>) => {
      const file = e.target.files?.[0];
      e.target.value = "";
      if (!file || !effectiveEditable) return;
      const reader = new FileReader();
      reader.onload = () => {
        if (typeof reader.result === "string") {
          insertIntoTextarea(reader.result, false);
          flashStatus(`Pasted ${file.name}`);
        }
      };
      reader.readAsText(file);
    },
    [effectiveEditable, insertIntoTextarea, flashStatus],
  );

  const dispatchSendTo = React.useCallback(
    (tool: "repeater" | "intruder" | "sequencer" | "decoder" | "comparer" | "organizer", payload?: string) => {
      const text = payload ?? displayedValue;
      if (tool === "repeater" && contextActions?.onSendToRepeater) {
        contextActions.onSendToRepeater();
        return;
      }
      if (tool === "intruder" && contextActions?.onSendToIntruder) {
        contextActions.onSendToIntruder();
        return;
      }
      if (tool === "sequencer" && contextActions?.onSendToSequencer) {
        contextActions.onSendToSequencer();
        return;
      }
      if (tool === "decoder" && contextActions?.onSendToDecoder) {
        contextActions.onSendToDecoder(text);
        return;
      }
      if (tool === "comparer" && contextActions?.onSendToComparer) {
        contextActions.onSendToComparer(text);
        return;
      }
      if (tool === "organizer" && contextActions?.onSendToOrganizer) {
        contextActions.onSendToOrganizer();
        return;
      }
      onSendToTool?.(tool, text);
    },
    [contextActions, displayedValue, onSendToTool],
  );

  const canSendRepeater = Boolean(contextActions?.onSendToRepeater || onSendToTool);
  const canSendIntruder = Boolean(contextActions?.onSendToIntruder || onSendToTool);
  const canSendSequencer = Boolean(contextActions?.onSendToSequencer || onSendToTool);
  const canSendDecoder = Boolean(contextActions?.onSendToDecoder || onSendToTool);
  const canSendComparer = Boolean(contextActions?.onSendToComparer || onSendToTool);
  const canSendOrganizer = Boolean(contextActions?.onSendToOrganizer || onSendToTool);
  const hasAnySendAction =
    canSendRepeater ||
    canSendIntruder ||
    canSendSequencer ||
    canSendDecoder ||
    canSendComparer ||
    canSendOrganizer;

  const captureDomSelection = React.useCallback(() => {
    const sel = window.getSelection();
    if (!sel || sel.isCollapsed) {
      updateSelection("");
      return;
    }
    const anchorNode = sel.anchorNode;
    if (surfaceRef.current && anchorNode && !surfaceRef.current.contains(anchorNode)) {
      return;
    }
    updateSelection(sel.toString());
  }, [updateSelection]);

  const captureTextareaSelection = React.useCallback(
    (el: HTMLTextAreaElement) => {
      const start = el.selectionStart ?? 0;
      const end = el.selectionEnd ?? 0;
      const next = end > start ? el.value.slice(start, end) : "";
      updateSelection(next);
    },
    [updateSelection],
  );

  const handleViewerKeyDown = React.useCallback(
    (e: React.KeyboardEvent<HTMLDivElement>) => {
      if ((e.metaKey || e.ctrlKey) && e.altKey && !e.shiftKey && e.key.toLowerCase() === "c") {
        e.preventDefault();
        handleCopyPrettified();
        return;
      }
      if (e.defaultPrevented || e.nativeEvent.isComposing || e.altKey) return;
      if ((e.ctrlKey || e.metaKey) && e.key.toLowerCase() === "f" && !e.shiftKey) {
        e.preventDefault();
        e.stopPropagation();
        searchInputRef.current?.focus();
        searchInputRef.current?.select();
        return;
      }
      if (!e.ctrlKey || e.metaKey) return;
      if (e.key === ".") {
        e.preventDefault();
        jumpNext();
      } else if (e.key === ",") {
        e.preventDefault();
        jumpPrev();
      }
    },
    [handleCopyPrettified, jumpNext, jumpPrev],
  );

  const handleTextareaKeyDown = React.useCallback(
    (e: React.KeyboardEvent<HTMLTextAreaElement>) => {
      const el = e.currentTarget;
      const start = el.selectionStart ?? 0;
      const end = el.selectionEnd ?? 0;

      const applyReplacement = (replacement: string, selectReplacement: boolean) => {
        const nextVal = el.value.slice(0, start) + replacement + el.value.slice(end);
        handleEditorTextChange(nextVal);
        const nextStart = selectReplacement ? start : start + replacement.length;
        const nextEnd = start + replacement.length;
        window.requestAnimationFrame(() => {
          el.focus();
          el.setSelectionRange(nextStart, nextEnd);
          captureTextareaSelection(el);
        });
      };

      if (e.key === "Tab" && !e.ctrlKey && !e.metaKey && !e.altKey && !e.shiftKey) {
        e.preventDefault();
        applyReplacement(" ".repeat(prefs.editorTabSize), false);
        return;
      }

      // URL-encode as you type mode
      if (
        urlEncodeAsYouType &&
        !e.ctrlKey &&
        !e.metaKey &&
        !e.altKey &&
        e.key.length === 1 &&
        URL_ENCODE_AS_YOU_TYPE_CHARS.has(e.key)
      ) {
        e.preventDefault();
        const encoded = `%${e.key.charCodeAt(0).toString(16).toUpperCase().padStart(2, "0")}`;
        applyReplacement(encoded, false);
        return;
      }

      if (!e.ctrlKey || e.metaKey || e.altKey || end <= start) return;

      const key = e.key.toLowerCase();
      const selected = el.value.slice(start, end);

      if (key === "u") {
        e.preventDefault();
        applyReplacement(
          convertSelectionText(selected, e.shiftKey ? "url-decode" : "url-encode-key"),
          true,
        );
      } else if (key === "b") {
        e.preventDefault();
        applyReplacement(
          convertSelectionText(selected, e.shiftKey ? "base64-decode" : "base64-encode"),
          true,
        );
      } else if (key === "h") {
        e.preventDefault();
        applyReplacement(
          convertSelectionText(selected, e.shiftKey ? "html-decode" : "html-encode-key"),
          true,
        );
      }
    },
    [handleEditorTextChange, prefs.editorTabSize, urlEncodeAsYouType, captureTextareaSelection],
  );

  const handlePrettyMouseMove = React.useCallback(
    (e: React.MouseEvent<HTMLDivElement>) => {
      if (mode !== "pretty" || prefs.hideDecodedOnHover || e.buttons !== 0) {
        if (hoverTip) setHoverTip(null);
        return;
      }
      const x = e.clientX;
      const y = e.clientY;
      if (hoverRafRef.current !== null) {
        window.cancelAnimationFrame(hoverRafRef.current);
      }
      hoverRafRef.current = window.requestAnimationFrame(() => {
        hoverRafRef.current = null;
        const ta = textareaRef.current;
        let token: string | null = null;
        if (ta && isTextareaView) {
          const prevPe = ta.style.pointerEvents;
          ta.style.pointerEvents = "none";
          try {
            token = extractTokenAtPoint(x, y);
          } finally {
            ta.style.pointerEvents = prevPe;
          }
        } else {
          token = extractTokenAtPoint(x, y);
        }
        if (!token) {
          setHoverTip(null);
          return;
        }
        const decoded = tryAutoDecodeToken(token);
        if (!decoded) {
          setHoverTip(null);
          return;
        }
        setHoverTip({
          x: Math.min(x + 12, window.innerWidth - 340),
          y: Math.min(y + 16, window.innerHeight - 140),
          label: decoded.label,
          decoded: decoded.decoded.slice(0, 600),
        });
      });
    },
    [mode, prefs.hideDecodedOnHover, hoverTip, isTextareaView],
  );

  const { charsetOptions, effectiveCharsetValue } = React.useMemo(() => {
    const raw = (charset ?? "auto").trim();
    const matched = CHARSET_OPTIONS.find(
      (opt) => opt.value.toLowerCase() === raw.toLowerCase(),
    );
    if (matched) {
      return { charsetOptions: CHARSET_OPTIONS, effectiveCharsetValue: matched.value };
    }
    if (!raw) {
      return { charsetOptions: CHARSET_OPTIONS, effectiveCharsetValue: "auto" };
    }
    return {
      charsetOptions: [...CHARSET_OPTIONS, { value: raw, label: raw }],
      effectiveCharsetValue: raw,
    };
  }, [charset]);

  const selectionByteCount = React.useMemo(() => {
    if (selectedHexBytes && selectedHexBytes.length > 0) return selectedHexBytes.length;
    if (selectedText.length > 0) return new TextEncoder().encode(selectedText).length;
    return 0;
  }, [selectedHexBytes, selectedText]);

  const isHexOrRender = mode === "hex" || mode === "render";

  const renderVariantToggle = () => {
    if (!hasOriginalDiff) return null;
    return (
      <div
        role="group"
        aria-label="Message version"
        className="inline-flex items-center rounded-sm border border-border bg-secondary p-0.5 text-xs"
      >
        <button
          type="button"
          onClick={() => setViewVariant("edited")}
          aria-pressed={effectiveVariant === "edited"}
          className={cn(
            "rounded-xs px-2 py-0.5 text-xs font-medium cursor-pointer transition-colors focus-visible:outline-none focus-visible:ring-1 focus-visible:ring-ring",
            effectiveVariant === "edited"
              ? "bg-primary text-primary-foreground"
              : "text-muted-foreground hover:text-foreground",
          )}
        >
          {t("editor.edited")}
        </button>
        <button
          type="button"
          onClick={() => setViewVariant("original")}
          aria-pressed={effectiveVariant === "original"}
          className={cn(
            "rounded-xs px-2 py-0.5 text-xs font-medium cursor-pointer transition-colors focus-visible:outline-none focus-visible:ring-1 focus-visible:ring-ring",
            effectiveVariant === "original"
              ? "bg-primary text-primary-foreground"
              : "text-muted-foreground hover:text-foreground",
          )}
        >
          {t("editor.original")}
        </button>
      </div>
    );
  };

  const renderCrlfPill = () => (
    <span
      aria-hidden="true"
      className="ml-1 inline-flex select-none items-center rounded-xs border border-border/70 bg-secondary/80 px-1 font-mono text-xs leading-tight text-muted-foreground align-baseline"
    >
      {"\\r\\n"}
    </span>
  );

  // Zero-layout-width CRLF pill for editable overlay so wrapping & caret alignment stay pixel-exact
  const renderOverlayCrlfPill = () => (
    <span
      aria-hidden="true"
      className="pointer-events-none inline-block w-0 overflow-visible whitespace-nowrap select-none align-baseline"
    >
      <span className="ml-1 inline-flex items-center rounded-xs border border-border/70 bg-secondary/80 px-1 font-mono text-xs leading-none text-muted-foreground">
        {"\\r\\n"}
      </span>
    </span>
  );

  const handleLoadMoreChunk = React.useCallback(async () => {
    const nextLimit =
      displayLimit >= Number.MAX_SAFE_INTEGER / 2
        ? displayedValue.length + PREVIEW_STEP_CHARS
        : Math.max(displayLimit, Math.min(displayedValue.length, displayLimit)) +
          PREVIEW_STEP_CHARS;
    setDisplayLimit(nextLimit);
    setDomLineLimit((prev) => prev + MAX_DOM_LINES_STEP);
    if (backendTruncated && nextLimit > displayedValue.length && onRequestMoreBytes) {
      setLoadingMore(true);
      try {
        await onRequestMoreBytes(nextLimit);
      } finally {
        setLoadingMore(false);
      }
    }
  }, [displayLimit, displayedValue.length, backendTruncated, onRequestMoreBytes]);

  const handleLoadAllContent = React.useCallback(async () => {
    setDisplayLimit(Number.MAX_SAFE_INTEGER);
    setDomLineLimit(MAX_DOM_LINES_STEP * 4);
    if (backendTruncated && onRequestMoreBytes) {
      setLoadingMore(true);
      try {
        await onRequestMoreBytes(null);
      } finally {
        setLoadingMore(false);
      }
    }
  }, [backendTruncated, onRequestMoreBytes]);

  const handleSaveFullMessage = React.useCallback(async () => {
    if (onSaveFull) {
      setLoadingMore(true);
      try {
        await onSaveFull();
      } finally {
        setLoadingMore(false);
      }
      return;
    }
    saveTextAsFile(displayedValue);
  }, [onSaveFull, saveTextAsFile, displayedValue]);

  const renderVirtualLargeLines = () => {
    if (!virtualTextIndex) return null;
    const vItems = rowVirtualizer.getVirtualItems();
    const totalSize = rowVirtualizer.getTotalSize();
    return (
      <div
        className="relative py-1"
        style={{ height: `${totalSize + 8}px`, tabSize: prefs.editorTabSize }}
      >
        {vItems.map((vRow) => {
          const r = vRow.index;
          const text = virtualTextIndex.source.slice(
            virtualTextIndex.starts[r],
            virtualTextIndex.ends[r],
          );
          const lineNum = virtualTextIndex.lineNums[r];
          const isHeaderRow = r < virtualTextIndex.headerRowCount;
          const highlightHeader = mode === "pretty" && shouldHighlight && isHeaderRow;
          const highlightBody =
            mode === "pretty" &&
            shouldHighlight &&
            !isHeaderRow &&
            virtualBodyKind !== "plain" &&
            text.length <= MAX_SYNTAX_HIGHLIGHT_LINE_CHARS;
          const doHighlight = highlightHeader || highlightBody;
          const html = highlightHeader
            ? highlightHttpLine(text, r === 0 ? 0 : r + 1, false)
            : highlightBody
              ? highlightHttpLine(text, r + 1, true, virtualBodyKind)
              : null;
          const isHit = matchedLines.has(r);
          const isActive = r === activeLineIdx;
          return (
            <div
              key={vRow.key}
              style={{
                position: "absolute",
                top: 0,
                left: 0,
                width: "100%",
                height: `${virtualRowHeightPx}px`,
                transform: `translateY(${vRow.start + 4}px)`,
              }}
              className={cn(
                "flex items-center",
                isHit && !isActive && "bg-primary/10",
                isActive && "bg-primary/20 ring-1 ring-inset ring-primary/40",
              )}
            >
              {prefs.editorShowLineNumbers && (
                <span
                  className={cn(
                    "http-editor-text w-12 shrink-0 select-none border-r border-border bg-[var(--chrome)]/45 pr-2 text-right tabular-nums",
                    isActive
                      ? "bg-[var(--selection-bg)] font-semibold text-[var(--selection-fg)]"
                      : "text-muted-foreground",
                  )}
                >
                  {lineNum > 0 ? lineNum : "·"}
                </span>
              )}
              <span className="http-editor-text flex-1 whitespace-pre pl-2 pr-2 text-foreground">
                {doHighlight ? (
                  text ? (
                    <span dangerouslySetInnerHTML={{ __html: html ?? "" }} />
                  ) : (
                    "\u00A0"
                  )
                ) : text ? (
                  text
                ) : (
                  "\u00A0"
                )}
                {showInvisibles && lineNum > 0 && renderOverlayCrlfPill()}
              </span>
            </div>
          );
        })}
      </div>
    );
  };

  const renderPrettyLines = () => {
    const totalCount = prettyEntries.length;
    const shownEntries =
      totalCount > domLineLimit ? prettyEntries.slice(0, domLineLimit) : prettyEntries;
    const allowBodyHighlight =
      shouldHighlight && renderSource.length <= MAX_SYNTAX_HIGHLIGHT_TOTAL_CHARS;

    return (
      <>
        {shownEntries.map((entry, i) => {
          const canHighlightLine =
            shouldHighlight &&
            (!entry.inBody ||
              (allowBodyHighlight && entry.text.length <= MAX_SYNTAX_HIGHLIGHT_LINE_CHARS));
          const html = canHighlightLine
            ? highlightHttpLine(
                entry.text,
                entry.isStartLine ? 0 : i + 1,
                entry.inBody,
                entry.inBody ? prettyBodyKind : "auto",
              )
            : null;
          const isHit = matchedLines.has(i);
          const isActive = i === activeLineIdx;
          return (
            <div
              key={i}
              ref={(el) => {
                lineRefs.current[i] = el;
              }}
              className={cn(
                "flex",
                isHit && !isActive && "bg-primary/10",
                isActive && "bg-primary/20 ring-1 ring-inset ring-primary/40",
              )}
            >
              {prefs.editorShowLineNumbers && (
                <span
                  className={cn(
                    "http-editor-text w-10 shrink-0 select-none border-r border-border bg-[var(--chrome)]/45 pr-2 text-right tabular-nums",
                    isActive
                      ? "bg-[var(--selection-bg)] font-semibold text-[var(--selection-fg)]"
                      : "text-muted-foreground",
                  )}
                >
                  {i + 1}
                </span>
              )}
              <span
                className={cn(
                  "http-editor-text flex-1 pl-2 pr-2 text-foreground",
                  wrap ? "whitespace-pre-wrap break-all" : "whitespace-pre",
                )}
              >
                {canHighlightLine ? (
                  entry.text ? (
                    <span dangerouslySetInnerHTML={{ __html: html ?? "" }} />
                  ) : !showInvisibles ? (
                    "\u00A0"
                  ) : null
                ) : entry.text ? (
                  entry.text
                ) : !showInvisibles ? (
                  "\u00A0"
                ) : null}
                {showInvisibles && renderCrlfPill()}
              </span>
            </div>
          );
        })}
        {totalCount > domLineLimit && (
          <div className="flex items-center justify-between gap-2 border-t border-border bg-secondary/40 px-3 py-2 text-xs text-muted-foreground">
            <span className="tabular-nums">
              Showing {domLineLimit.toLocaleString()} / {totalCount.toLocaleString()} lines
            </span>
            <Button
              type="button"
              variant="outline"
              size="xs"
              onClick={() => setDomLineLimit((prev) => prev + MAX_DOM_LINES_STEP)}
            >
              +{MAX_DOM_LINES_STEP.toLocaleString()} lines
            </Button>
          </div>
        )}
      </>
    );
  };

  const renderReadonlyRawLines = () => {
    const totalCount = rawLines.length;
    const shownLines = totalCount > domLineLimit ? rawLines.slice(0, domLineLimit) : rawLines;
    return (
      <>
        {shownLines.map((line, i) => {
          const isHit = matchedLines.has(i);
          const isActive = i === activeLineIdx;
          return (
            <div
              key={i}
              ref={(el) => {
                lineRefs.current[i] = el;
              }}
              className={cn(
                "flex",
                isHit && !isActive && "bg-primary/10",
                isActive && "bg-primary/20 ring-1 ring-inset ring-primary/40",
              )}
            >
              {prefs.editorShowLineNumbers && (
                <span
                  className={cn(
                    "http-editor-text w-10 shrink-0 select-none border-r border-border bg-[var(--chrome)]/45 pr-2 text-right tabular-nums",
                    isActive
                      ? "bg-[var(--selection-bg)] font-semibold text-[var(--selection-fg)]"
                      : "text-muted-foreground",
                  )}
                >
                  {i + 1}
                </span>
              )}
              <span
                className={cn(
                  "http-editor-text flex-1 pl-2 pr-2 text-foreground",
                  wrap ? "whitespace-pre-wrap break-all" : "whitespace-pre",
                )}
              >
                {line ? line : !showInvisibles ? "\u00A0" : null}
                {showInvisibles && renderCrlfPill()}
              </span>
            </div>
          );
        })}
        {totalCount > domLineLimit && (
          <div className="flex items-center justify-between gap-2 border-t border-border bg-secondary/40 px-3 py-2 text-xs text-muted-foreground">
            <span className="tabular-nums">
              Showing {domLineLimit.toLocaleString()} / {totalCount.toLocaleString()} lines
            </span>
            <Button
              type="button"
              variant="outline"
              size="xs"
              onClick={() => setDomLineLimit((prev) => prev + MAX_DOM_LINES_STEP)}
            >
              +{MAX_DOM_LINES_STEP.toLocaleString()} lines
            </Button>
          </div>
        )}
      </>
    );
  };

  const renderStructuredTableTab = (tab: "headers" | "query" | "body" | "cookies" | "attributes") => {
    const rows: [string, string][] =
      tab === "headers"
        ? isResponse
          ? parsedStructured.responseHeaders
          : parsedStructured.requestHeaders
        : tab === "query"
          ? parsedStructured.queryParams
          : tab === "body"
            ? isResponse
              ? parsedStructured.responseBodyParams
              : parsedStructured.bodyParams
            : tab === "cookies"
              ? isResponse
                ? parsedStructured.responseCookies
                : parsedStructured.cookies
              : isResponse
                ? parsedStructured.responseAttributes
                : parsedStructured.attributes;

    const emptyLabel =
      tab === "body"
        ? "body parameters"
        : tab === "query"
          ? "query parameters"
          : tab;

    if (rows.length === 0) {
      return (
        <div className="flex h-full items-center justify-center p-4 text-xs text-muted-foreground">
          No {emptyLabel} found in this message.
        </div>
      );
    }

    return (
      <div className="h-full overflow-auto">
        <table className="rs-grid text-left text-xs">
          <thead>
            <tr>
              <th className="w-10 px-2 py-1.5 tabular-nums">#</th>
              <th className="w-1/3 px-2 py-1.5">{t("common.name")}</th>
              <th className="px-2 py-1.5">{t("common.value")}</th>
              <th className="w-10 px-2 py-1.5 text-right">
                <span className="sr-only">{t("common.copy")}</span>
              </th>
            </tr>
          </thead>
          <tbody>
            {rows.map(([k, v], idx) => (
              <tr key={`${k}-${idx}`} className="border-b border-border/50 hover:bg-accent/50">
                <td className="px-2 py-1 font-mono text-muted-foreground tabular-nums">
                  {idx + 1}
                </td>
                <td className="px-2 py-1 font-mono font-medium text-foreground break-all">
                  {k}
                </td>
                <td
                  className={cn(
                    "px-2 py-1 font-mono text-foreground",
                    wrap ? "whitespace-pre-wrap break-all" : "whitespace-nowrap",
                  )}
                >
                  {v}
                </td>
                <td className="px-2 py-1 text-right">
                  <Button
                    variant="ghost"
                    size="icon-xs"
                    onClick={() => copyToClipboard(v, "Value copied")}
                    aria-label={`Copy value of ${k}`}
                    title="Copy value"
                  >
                    <Copy className="h-3.5 w-3.5" />
                  </Button>
                </td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>
    );
  };

  const renderPreviewTab = () => {
    if (!forceRenderLarge && effectiveTotalBytes > MAX_RENDER_PREVIEW_CHARS) {
      return (
        <div className="flex h-full flex-col items-center justify-center gap-3 p-6 text-center text-xs text-muted-foreground">
          <p className="max-w-md">
            {t("editor.largeRenderSkipped", { total: formatByteSize(effectiveTotalBytes) })}
          </p>
          <div className="flex items-center gap-2">
            <Button
              type="button"
              variant="outline"
              size="xs"
              onClick={() => setForceRenderLarge(true)}
            >
              {t("editor.renderAnyway")}
            </Button>
            <Button
              type="button"
              variant="outline"
              size="xs"
              onClick={() => void handleSaveFullMessage()}
            >
              <Download className="h-3.5 w-3.5" />
              {t("editor.saveFull")}
            </Button>
          </div>
        </div>
      );
    }
    const sepIdx = norm.indexOf("\n\n");
    const head = sepIdx >= 0 ? norm.slice(0, sepIdx) : "";
    const body = sepIdx >= 0 ? norm.slice(sepIdx + 2) : norm;
    const contentType = extractContentType(head);
    const trimmed = body.trimStart();

    const isHtml =
      contentType.includes("text/html") ||
      contentType.includes("application/xhtml") ||
      (!contentType.includes("json") &&
        !contentType.includes("javascript") &&
        /^(<!doctype\s+html|<html\b|<head\b|<body\b|<div\b|<section\b|<main\b|<table\b|<form\b|<p\b|<h[1-6]\b|<article\b)/i.test(
          trimmed,
        ));

    if (isHtml && trimmed.length > 0) {
      return (
        <div className="flex h-full min-h-0 flex-col">
          <div className="flex h-7 shrink-0 items-center justify-between border-b border-border bg-secondary/50 px-2 text-xs text-muted-foreground">
            <span>Sandboxed HTML render (scripts disabled)</span>
            {contentType && <span className="font-mono text-xs">{contentType}</span>}
          </div>
          <iframe
            sandbox=""
            srcDoc={body}
            title="Rendered HTML preview"
            className="h-full w-full flex-1 border-0"
            style={{ backgroundColor: "var(--html-canvas)", colorScheme: "light" }}
          />
        </div>
      );
    }

    const cleanJsonCandidate = stripLeadingBomAndXssi(body, true);
    if (
      cleanJsonCandidate.length > 0 &&
      (contentType.includes("json") ||
        cleanJsonCandidate.startsWith("{") ||
        cleanJsonCandidate.startsWith("["))
    ) {
      try {
        const prettyJson = JSON.stringify(JSON.parse(cleanJsonCandidate), null, prefs.editorTabSize);
        const jsonLines = prettyJson.split("\n");
        return (
          <div className="p-2">
            {jsonLines.map((line, idx) => (
              <div
                key={idx}
                className={cn(
                  "http-editor-text text-foreground",
                  wrap ? "whitespace-pre-wrap break-all" : "whitespace-pre",
                )}
                dangerouslySetInnerHTML={{
                  __html: highlightHttpLine(line, idx + 1, true, "json") || "&nbsp;",
                }}
              />
            ))}
          </div>
        );
      } catch {
        /* fall through */
      }
    }

    return (
      <pre
        className={cn(
          "http-editor-text p-3 text-foreground",
          wrap ? "whitespace-pre-wrap break-all" : "whitespace-pre",
        )}
      >
        {body || "(empty response body)"}
      </pre>
    );
  };

  const editorSurface = (
    <div
      ref={surfaceRef}
      tabIndex={isTextareaView || mode === "hex" ? undefined : 0}
      role="region"
      aria-label={`${title} ${mode} view`}
      onMouseUp={isTextareaView || mode === "hex" ? undefined : captureDomSelection}
      onKeyUp={isTextareaView || mode === "hex" ? undefined : captureDomSelection}
      onMouseMove={mode === "pretty" ? handlePrettyMouseMove : undefined}
      onMouseLeave={mode === "pretty" ? () => setHoverTip(null) : undefined}
      onScroll={mode === "pretty" ? () => setHoverTip(null) : undefined}
      onCopy={() => {
        const sel = selectedText || window.getSelection()?.toString() || "";
        if (sel) pushClipboardHistory(sel);
      }}
      className="flex-1 min-h-0 overflow-auto bg-card focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-inset focus-visible:ring-ring focus-within:ring-2 focus-within:ring-inset focus-within:ring-ring"
    >
      {!displayedValue && !effectiveEditable ? (
        <div className="flex h-full items-center justify-center text-xs text-muted-foreground">
          {t("editor.noMessage")}
        </div>
      ) : mode === "hex" ? (
        <HexEditor
          value={displayedValue}
          editable={effectiveEditable}
          onChange={effectiveEditable ? onChange : undefined}
          onSelectBytes={handleHexSelectBytes}
          title={title}
        />
      ) : mode === "render" ? (
        renderPreviewTab()
      ) : mode === "headers" ||
        mode === "query" ||
        mode === "body" ||
        mode === "cookies" ||
        mode === "attributes" ? (
        renderStructuredTableTab(mode)
      ) : isTextareaView ? (
        <div
          className={cn(
            "relative grid min-h-full",
            wrap ? "w-full" : "min-w-full w-fit",
          )}
          style={{ tabSize: prefs.editorTabSize }}
        >
          {/* Synchronized syntax-highlighted / CRLF / search backdrop */}
          <div
            aria-hidden="true"
            className="pointer-events-none col-start-1 row-start-1 py-2 select-none"
          >
            {editableEntries.map((entry, idx) => {
              const highlightLine =
                mode === "pretty" &&
                shouldHighlight &&
                (!entry.inBody ||
                  (editableText.length <= MAX_SYNTAX_HIGHLIGHT_TOTAL_CHARS &&
                    entry.text.length <= MAX_SYNTAX_HIGHLIGHT_LINE_CHARS));
              const html = highlightLine
                ? highlightHttpLine(
                    entry.text,
                    entry.isStartLine ? 0 : idx + 1,
                    entry.inBody,
                    entry.inBody ? editableBodyKind : "auto",
                  )
                : null;
              const isHit = matchedLines.has(idx);
              const isActive = idx === activeLineIdx;
              return (
                <div
                  key={idx}
                  ref={(el) => {
                    lineRefs.current[idx] = el;
                  }}
                  className={cn(
                    "flex",
                    isHit && !isActive && "bg-primary/10",
                    isActive && "bg-primary/20 ring-1 ring-inset ring-primary/40",
                  )}
                >
                  {prefs.editorShowLineNumbers && (
                    <span
                      className={cn(
                        "http-editor-text http-editor-overlay-sync w-10 shrink-0 select-none border-r border-border bg-[var(--chrome)]/45 pr-2 text-right tabular-nums",
                        isActive
                          ? "bg-[var(--selection-bg)] font-semibold text-[var(--selection-fg)]"
                          : "text-muted-foreground",
                      )}
                    >
                      {idx + 1}
                    </span>
                  )}
                  <span
                    className={cn(
                      "http-editor-text http-editor-overlay-sync flex-1 min-w-0 pl-2 text-foreground",
                      showInvisibles ? "pr-12" : "pr-2",
                      wrap ? "whitespace-pre-wrap break-all" : "whitespace-pre",
                    )}
                  >
                    {highlightLine ? (
                      entry.text ? (
                        <span dangerouslySetInnerHTML={{ __html: html ?? "" }} />
                      ) : (
                        "\u200B"
                      )
                    ) : entry.text ? (
                      entry.text
                    ) : (
                      "\u200B"
                    )}
                    {showInvisibles && renderOverlayCrlfPill()}
                  </span>
                </div>
              );
            })}
          </div>

          {/* Interactive transparent-text textarea aligned pixel-for-pixel over backdrop */}
          <textarea
            ref={textareaRef}
            value={editableText}
            onChange={(e) => handleEditorTextChange(e.target.value)}
            onKeyDown={handleTextareaKeyDown}
            onMouseUp={(e) => captureTextareaSelection(e.currentTarget)}
            onKeyUp={(e) => captureTextareaSelection(e.currentTarget)}
            onSelect={(e) => captureTextareaSelection(e.currentTarget)}
            onCut={() => {
              if (selectedText) pushClipboardHistory(selectedText);
            }}
            spellCheck={false}
            wrap={wrap ? "soft" : "off"}
            aria-label={`${title} editor`}
            style={{
              WebkitTextFillColor: "transparent",
              tabSize: prefs.editorTabSize,
            }}
            className={cn(
              "http-editor-text http-editor-overlay-sync col-start-1 row-start-1 m-0 h-full resize-none overflow-hidden border-0 bg-transparent py-2 pl-2 text-transparent caret-[var(--foreground)] selection:bg-primary/30 focus:outline-none",
              prefs.editorShowLineNumbers ? "ml-10 w-[calc(100%-2.5rem)]" : "w-full",
              showInvisibles ? "pr-12" : "pr-2",
              wrap ? "whitespace-pre-wrap break-all" : "whitespace-pre",
            )}
          />
        </div>
      ) : isVirtualLargeMode ? (
        renderVirtualLargeLines()
      ) : mode === "raw" ? (
        <div className="py-1" style={{ tabSize: prefs.editorTabSize }}>
          {renderReadonlyRawLines()}
        </div>
      ) : !displayedValue ? (
        <div className="flex h-full items-center justify-center text-xs text-muted-foreground">
          {t("editor.noMessage")}
        </div>
      ) : (
        <div className="py-1" style={{ tabSize: prefs.editorTabSize }}>
          {renderPrettyLines()}
        </div>
      )}
    </div>
  );

  return (
    <div
      className="flex h-full min-h-0 flex-col bg-card"
      onKeyDown={handleViewerKeyDown}
    >
      {/* Hidden file picker for Paste text from file */}
      <input
        ref={fileInputRef}
        type="file"
        onChange={handleFilePasteSelected}
        className="hidden"
        tabIndex={-1}
        aria-hidden="true"
      />

      {/* Unified Pane Header (Title + Segmented View Tabs + Tools; wraps cleanly when narrow) */}
      <div className="flex min-h-9 h-auto shrink-0 flex-wrap items-center justify-between gap-x-1.5 gap-y-1 border-b border-border bg-[var(--chrome)] px-2 py-1">
        <div className="flex min-w-0 flex-wrap items-center gap-1.5">
          {!hideTitleBar && (
            <>
              <span className="shrink-0 text-xs font-semibold tracking-tight text-foreground">
                {title}
              </span>
              <span className="h-3.5 w-px shrink-0 bg-border" aria-hidden="true" />
            </>
          )}
          {renderVariantToggle()}
          <div
            className="rs-scrollbar-slim inline-flex max-w-full shrink-0 items-center overflow-x-auto rounded-md border border-border/70 bg-secondary/80 p-0.5"
            role="tablist"
            aria-label={t("editor.messageViews")}
            onKeyDown={handleModeTabKeyDown}
          >
            {modes.map((m) => {
              const active = mode === m.id;
              return (
                <button
                  key={m.id}
                  ref={(el) => {
                    modeTabRefs.current[m.id] = el;
                  }}
                  type="button"
                  role="tab"
                  tabIndex={active ? 0 : -1}
                  aria-selected={active}
                  onClick={() => setMode(m.id)}
                  className={cn(
                    "inline-flex h-5 shrink-0 items-center rounded-sm px-1.5 text-xs cursor-pointer transition-colors focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring",
                    active
                      ? "bg-background font-semibold text-foreground shadow-2xs ring-1 ring-border/70"
                      : "font-medium text-muted-foreground hover:text-foreground",
                  )}
                >
                  {m.label}
                </button>
              );
            })}
          </div>
        </div>

        <div className="ml-auto flex shrink-0 items-center gap-0.5">
          {statusNotice && (
            <span role="status" className="mr-1 text-xs font-medium text-[var(--ok-fg)]">
              {statusNotice}
            </span>
          )}

          {/* 1) Hide headers toggle + count badge */}
          <Button
            variant="ghost"
            size={hideHeadersActive && hiddenHeaderCount > 0 && !isHexOrRender ? "xs" : "icon-xs"}
            disabled={isHexOrRender}
            onClick={() => setHideHeadersActive((v) => !v)}
            aria-pressed={hideHeadersActive}
            aria-label={t("editor.hideHeaders")}
            title={
              hideHeadersActive
                ? `${t("editor.hideHeaders")} (${hiddenHeaderCount})`
                : t("editor.hideHeaders")
            }
            className={cn(
              hideHeadersActive &&
                !isHexOrRender &&
                "bg-[var(--selection-bg)] text-[var(--selection-fg)] hover:bg-[var(--selection-bg)] hover:text-[var(--selection-fg)]",
            )}
          >
            <EyeOff className="h-3.5 w-3.5" />
            {hideHeadersActive && hiddenHeaderCount > 0 && !isHexOrRender && (
              <span className="font-mono text-xs tabular-nums">{hiddenHeaderCount}</span>
            )}
          </Button>

          {/* 2) Wrap text toggle */}
          <Button
            variant="ghost"
            size="icon-xs"
            disabled={isHexOrRender}
            onClick={() => setWrap((w) => !w)}
            aria-pressed={wrap}
            aria-label={t("editor.wrapText")}
            title={t("editor.wrapText")}
            className={cn(
              wrap &&
                !isHexOrRender &&
                "bg-[var(--selection-bg)] text-[var(--selection-fg)] hover:bg-[var(--selection-bg)] hover:text-[var(--selection-fg)]",
            )}
          >
            <WrapText className="h-3.5 w-3.5" />
          </Button>

          {/* 3) Show non-printable (\n) toggle */}
          <Button
            variant="ghost"
            size="icon-xs"
            disabled={isHexOrRender}
            onClick={() => setShowInvisibles((s) => !s)}
            aria-pressed={showInvisibles}
            aria-label={t("editor.showCrlf")}
            title={t("editor.showCrlf")}
            className={cn(
              showInvisibles &&
                !isHexOrRender &&
                "bg-[var(--selection-bg)] text-[var(--selection-fg)] hover:bg-[var(--selection-bg)] hover:text-[var(--selection-fg)]",
            )}
          >
            <Pilcrow className="h-3.5 w-3.5" />
          </Button>

          {/* 4) Actions dropdown menu */}
          <DropdownMenu>
            <DropdownMenuTrigger asChild>
              <Button
                variant="ghost"
                size="icon-xs"
                aria-label={`${title} ${t("editor.actions")}`}
                title={t("editor.actions")}
              >
                <Menu className="h-3.5 w-3.5" />
              </Button>
            </DropdownMenuTrigger>
            <DropdownMenuContent align="end" className="min-w-[14rem]">
              <DropdownMenuItem disabled={!displayedValue} onClick={handleCopyFull}>
                <Copy /> {t("common.copy")}
              </DropdownMenuItem>
              <DropdownMenuItem disabled={!displayedValue} onClick={handleCopyPrettified}>
                <Copy /> {t("editor.copyPrettified")}
              </DropdownMenuItem>
              <DropdownMenuItem
                disabled={!displayedValue}
                onClick={() => saveTextAsFile(displayedValue)}
              >
                <Download /> {t("common.save")}
              </DropdownMenuItem>
              <DropdownMenuSeparator />
              <DropdownMenuItem disabled={!displayedValue} onClick={handleCopyUrl}>
                <Link2 /> {t("mindmap.copyUrl")}
              </DropdownMenuItem>
              <DropdownMenuItem disabled={!displayedValue} onClick={handleCopyCurl}>
                <Terminal /> {t("proxy.copyCurlBash")}
              </DropdownMenuItem>
              <DropdownMenuItem disabled={!displayedValue} onClick={handleCopyLinksInResponse}>
                <Link2 /> {t("editor.copyLinks")}
              </DropdownMenuItem>

              {hasAnySendAction && (
                <>
                  <DropdownMenuSeparator />
                  {canSendRepeater && (
                    <DropdownMenuItem onClick={() => dispatchSendTo("repeater")}>
                      <Send /> {t("common.sendToRepeater")}
                    </DropdownMenuItem>
                  )}
                  {canSendIntruder && (
                    <DropdownMenuItem onClick={() => dispatchSendTo("intruder")}>
                      {t("common.sendToIntruder")}
                    </DropdownMenuItem>
                  )}
                  {canSendSequencer && (
                    <DropdownMenuItem onClick={() => dispatchSendTo("sequencer")}>
                      {t("common.sendToSequencer")}
                    </DropdownMenuItem>
                  )}
                  {canSendComparer && (
                    <DropdownMenuItem onClick={() => dispatchSendTo("comparer")}>
                      {t("common.sendToComparer")}
                    </DropdownMenuItem>
                  )}
                  {canSendDecoder && (
                    <DropdownMenuItem onClick={() => dispatchSendTo("decoder")}>
                      {t("common.sendToDecoder")}
                    </DropdownMenuItem>
                  )}
                  {canSendOrganizer && (
                    <DropdownMenuItem onClick={() => dispatchSendTo("organizer")}>
                      {t("common.sendToOrganizer")}
                    </DropdownMenuItem>
                  )}
                </>
              )}

              {effectiveEditable && !isResponse && (
                <>
                  <DropdownMenuSeparator />
                  <DropdownMenuItem disabled={!value} onClick={handleChangeMethod}>
                    Change request method
                  </DropdownMenuItem>
                  <DropdownMenuItem disabled={!value} onClick={handleChangeBodyEncoding}>
                    Change body encoding
                  </DropdownMenuItem>
                  <DropdownMenuItem onClick={() => void handlePasteUrlAsRequest()}>
                    <ClipboardPaste /> {t("editor.pasteUrlAsRequest")}
                  </DropdownMenuItem>
                </>
              )}
            </DropdownMenuContent>
          </DropdownMenu>

          {!hideTitleBar && headerRight && (
            <>
              <span className="mx-0.5 h-3.5 w-px shrink-0 bg-border" aria-hidden="true" />
              <div className="flex items-center gap-1 shrink-0">{headerRight}</div>
            </>
          )}
        </div>
      </div>

      {/* Large message truncation & progressive loader banner */}
      {isTruncatedView && !isHexOrRender && (
        <div
          role="status"
          className="flex min-h-8 shrink-0 flex-wrap items-center justify-between gap-2 border-b border-[var(--warn-border)] bg-[var(--warn-bg)] px-3 py-1 text-xs text-[var(--warn-fg)]"
        >
          <span className="min-w-0 truncate tabular-nums">
            {t("editor.largeMessageSummary", {
              total: formatByteSize(effectiveTotalBytes),
              shown: formatByteSize(renderSource.length),
            })}
          </span>
          <div className="flex shrink-0 items-center gap-1.5">
            <Button
              type="button"
              variant="outline"
              size="xs"
              disabled={loadingMore}
              onClick={() => void handleLoadMoreChunk()}
              className="h-5 bg-background/80 px-2 text-xs text-foreground"
            >
              {loadingMore
                ? t("editor.loadingFull")
                : t("editor.loadMore", { step: formatByteSize(PREVIEW_STEP_CHARS) })}
            </Button>
            <Button
              type="button"
              variant="outline"
              size="xs"
              disabled={loadingMore}
              onClick={() => void handleLoadAllContent()}
              className="h-5 bg-background/80 px-2 text-xs text-foreground"
            >
              {t("editor.showAll")}
            </Button>
            <Button
              type="button"
              variant="outline"
              size="xs"
              disabled={loadingMore}
              onClick={() => void handleSaveFullMessage()}
              className="h-5 bg-background/80 px-2 text-xs text-foreground"
            >
              <Download className="h-3 w-3" />
              {t("editor.saveFull")}
            </Button>
          </div>
        </div>
      )}

      {/* Hidden headers info bar in Pretty mode */}
      {mode === "pretty" && hideHeadersActive && hiddenHeaderCount > 0 && (
        <button
          type="button"
          onClick={() => setHideHeadersActive(false)}
          className="flex h-7 shrink-0 items-center justify-between border-b border-border bg-secondary/50 px-3 text-xs text-muted-foreground transition-colors hover:bg-secondary hover:text-foreground cursor-pointer focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-inset focus-visible:ring-ring"
        >
          <span className="inline-flex items-center gap-2 truncate">
            <Eye className="h-3.5 w-3.5 shrink-0" />
            <span className="truncate tabular-nums">
              {hiddenHeaderCount} {hiddenHeaderCount === 1 ? "header" : "headers"} hidden (Show all)
            </span>
          </span>
        </button>
      )}

      {/* Main editor surface wrapped in ContextMenu (HexEditor manages its own Hex ContextMenu) */}
      {mode === "hex" ? (
        editorSurface
      ) : (
        <ContextMenu>
          <ContextMenuTrigger asChild>{editorSurface}</ContextMenuTrigger>
          <ContextMenuContent className="min-w-[15rem]">
            {canSendIntruder && (
              <ContextMenuItem onClick={() => dispatchSendTo("intruder")}>
                {t("common.sendToIntruder")}
              </ContextMenuItem>
            )}
            {canSendRepeater && (
              <ContextMenuItem onClick={() => dispatchSendTo("repeater")}>
                <Send /> {t("common.sendToRepeater")}
              </ContextMenuItem>
            )}
            {canSendSequencer && (
              <ContextMenuItem onClick={() => dispatchSendTo("sequencer")}>
                {t("common.sendToSequencer")}
              </ContextMenuItem>
            )}
            {canSendComparer && (
              <ContextMenuItem onClick={() => dispatchSendTo("comparer")}>
                {t("common.sendToComparer")}
              </ContextMenuItem>
            )}
            {canSendDecoder && (
              <ContextMenuItem onClick={() => dispatchSendTo("decoder")}>
                {t("common.sendToDecoder")}
              </ContextMenuItem>
            )}
            {canSendDecoder && selectedText.length > 0 && (
              <ContextMenuItem onClick={() => dispatchSendTo("decoder", selectedText)}>
                {t("decoder.decodeSelection")}
              </ContextMenuItem>
            )}
            {canSendOrganizer && (
              <ContextMenuItem onClick={() => dispatchSendTo("organizer")}>
                {t("common.sendToOrganizer")}
              </ContextMenuItem>
            )}
            {hasAnySendAction && <ContextMenuSeparator />}

            {effectiveEditable && !isResponse && (
              <>
                <ContextMenuItem disabled={!value} onClick={handleChangeMethod}>
                  Change request method
                </ContextMenuItem>
                <ContextMenuItem disabled={!value} onClick={handleChangeBodyEncoding}>
                  Change body encoding
                </ContextMenuItem>
                <ContextMenuItem onClick={() => void handlePasteUrlAsRequest()}>
                  <ClipboardPaste /> {t("editor.pasteUrlAsRequest")}
                </ContextMenuItem>
                <ContextMenuSeparator />
              </>
            )}

            {effectiveEditable && (
              <ContextMenuItem
                disabled={!selectedText || !isTextareaView}
                onClick={handleCutSelection}
              >
                <Scissors /> Cut
              </ContextMenuItem>
            )}
            <ContextMenuItem disabled={!displayedValue} onClick={handleCopySelectionOrFull}>
              <Copy /> {t("common.copy")}
            </ContextMenuItem>
            <ContextMenuItem disabled={!displayedValue} onClick={handleCopyPrettified}>
              <Copy />
              <span className="flex-1">{t("editor.copyPrettified")}</span>
              <span className="text-xs text-muted-foreground">{formatShortcut("Mod+Alt+C")}</span>
            </ContextMenuItem>
            <ContextMenuItem
              disabled={!displayedValue}
              onClick={() =>
                saveTextAsFile(
                  selectedText || displayedValue,
                  selectedText ? "-selection" : "",
                )
              }
            >
              <Download /> {t("common.save")}
            </ContextMenuItem>

            {effectiveEditable && (
              <>
                <ContextMenuItem onClick={() => void handlePasteFromClipboard()}>
                  <ClipboardPaste /> {t("common.paste")}
                </ContextMenuItem>
                <ContextMenuItem onClick={() => fileInputRef.current?.click()}>
                  <FileUp /> Paste text from file
                </ContextMenuItem>

                <ContextMenuPrimitive.CheckboxItem
                  checked={urlEncodeAsYouType}
                  onCheckedChange={(checked) => setUrlEncodeAsYouType(Boolean(checked))}
                  className="relative flex cursor-pointer select-none items-center gap-2 rounded-sm py-1 pl-7 pr-2 text-xs outline-none focus:bg-accent focus:text-accent-foreground"
                >
                  <span className="absolute left-2 flex h-3.5 w-3.5 items-center justify-center">
                    <ContextMenuPrimitive.ItemIndicator>
                      <Check className="h-3.5 w-3.5" />
                    </ContextMenuPrimitive.ItemIndicator>
                  </span>
                  {t("editor.urlEncodeAsYouType")}
                </ContextMenuPrimitive.CheckboxItem>

                {/* Paste from history submenu */}
                <ContextMenuPrimitive.Sub>
                  <ContextMenuPrimitive.SubTrigger className={subTriggerClass}>
                    <span>{t("editor.pasteFromHistory")}</span>
                    <ChevronRight className="h-3.5 w-3.5 text-muted-foreground" />
                  </ContextMenuPrimitive.SubTrigger>
                  <ContextMenuPrimitive.Portal>
                    <ContextMenuPrimitive.SubContent className={subContentClass}>
                      {prefs.clipboardHistory.length === 0 ? (
                        <ContextMenuItem disabled>{t("common.empty")}</ContextMenuItem>
                      ) : (
                        prefs.clipboardHistory.map((item, idx) => (
                          <ContextMenuItem
                            key={`${idx}-${item.slice(0, 16)}`}
                            onClick={() => insertIntoTextarea(item, false)}
                            className="max-w-[260px]"
                          >
                            <span className="truncate font-mono">
                              {item.replace(/\r?\n/g, " ").slice(0, 60)}
                            </span>
                          </ContextMenuItem>
                        ))
                      )}
                    </ContextMenuPrimitive.SubContent>
                  </ContextMenuPrimitive.Portal>
                </ContextMenuPrimitive.Sub>
              </>
            )}

            {/* Convert selection submenu */}
            <ContextMenuPrimitive.Sub>
              <ContextMenuPrimitive.SubTrigger
                disabled={!selectedText}
                className={subTriggerClass}
              >
                <span>{t("editor.convertSelection")}</span>
                <ChevronRight className="h-3.5 w-3.5 text-muted-foreground" />
              </ContextMenuPrimitive.SubTrigger>
              <ContextMenuPrimitive.Portal>
                <ContextMenuPrimitive.SubContent className={subContentClass}>
                  {CONVERT_GROUPS.map((grp, gIdx) => (
                    <React.Fragment key={grp.group}>
                      {gIdx > 0 && <ContextMenuSeparator />}
                      <div className="px-2 py-1 text-xs font-semibold text-muted-foreground">
                        {grp.group}
                      </div>
                      {grp.items.map((item) => (
                        <ContextMenuItem
                          key={item.op}
                          onClick={() => handleConvertSelection(item.op)}
                        >
                          {item.label}
                        </ContextMenuItem>
                      ))}
                    </React.Fragment>
                  ))}
                </ContextMenuPrimitive.SubContent>
              </ContextMenuPrimitive.Portal>
            </ContextMenuPrimitive.Sub>

            <ContextMenuSeparator />
            <ContextMenuItem disabled={!displayedValue} onClick={handleCopyUrl}>
              <Link2 /> {t("mindmap.copyUrl")}
            </ContextMenuItem>
            <ContextMenuItem disabled={!displayedValue} onClick={handleCopyCurl}>
              <Terminal /> {t("proxy.copyCurlBash")}
            </ContextMenuItem>
            <ContextMenuItem disabled={!displayedValue} onClick={handleCopyLinksInResponse}>
              <Link2 /> {t("editor.copyLinks")}
            </ContextMenuItem>
            <ContextMenuItem
              disabled={!displayedValue}
              onClick={() => saveTextAsFile(displayedValue)}
            >
              <Download /> {t("common.save")}
            </ContextMenuItem>
            {contextActions?.onAddToScope && (
              <>
                <ContextMenuSeparator />
                <ContextMenuItem onClick={contextActions.onAddToScope}>
                  {t("mindmap.addToScope")}
                </ContextMenuItem>
              </>
            )}
          </ContextMenuContent>
        </ContextMenu>
      )}

      {/* Hover decode floating tooltip in Pretty view */}
      {hoverTip && mode === "pretty" && !prefs.hideDecodedOnHover && (
        <div
          role="tooltip"
          style={{ left: hoverTip.x, top: hoverTip.y }}
          className="pointer-events-none fixed z-50 max-w-xs rounded-md border border-border bg-popover p-2 text-xs text-popover-foreground shadow-md"
        >
          <div className="font-medium text-muted-foreground">{hoverTip.label}</div>
          <pre className="mt-1 max-h-28 overflow-hidden font-mono text-xs text-foreground whitespace-pre-wrap break-all">
            {hoverTip.decoded}
          </pre>
        </div>
      )}

      {/* Search footer with Settings gear popover, Prev/Next, compact tabular match count, and Selection */}
      <div className="flex min-h-8 h-auto shrink-0 flex-wrap items-center gap-1.5 border-t border-border bg-background/60 px-2 py-1">
        <PopoverPrimitive.Root>
          <PopoverPrimitive.Trigger asChild>
            <Button
              variant={caseSensitive || regexMode ? "secondary" : "ghost"}
              size="icon-xs"
              aria-label="Search settings"
              title="Search settings"
            >
              <Settings className="h-3.5 w-3.5" />
            </Button>
          </PopoverPrimitive.Trigger>
          <PopoverPrimitive.Portal>
            <PopoverPrimitive.Content
              align="start"
              side="top"
              sideOffset={6}
              className="z-50 w-64 rounded-md border border-border bg-popover p-3 text-xs text-popover-foreground shadow-md"
            >
              <div className="flex flex-col gap-2">
                <div className="font-semibold text-foreground">{t("common.search")}</div>
                <label className="flex items-center justify-between gap-2 cursor-pointer">
                  <span>{t("filter.caseSensitive")}</span>
                  <Switch
                    checked={caseSensitive}
                    aria-label={t("filter.caseSensitive")}
                    onCheckedChange={(v) => setCaseSensitive(Boolean(v))}
                  />
                </label>
                <label className="flex items-center justify-between gap-2 cursor-pointer">
                  <span>{t("filter.regex")}</span>
                  <Switch
                    checked={regexMode}
                    aria-label={t("filter.regex")}
                    onCheckedChange={(v) => setRegexMode(Boolean(v))}
                  />
                </label>
                <label className="flex items-center justify-between gap-2 cursor-pointer">
                  <span>{t("editor.autoScroll")}</span>
                  <Switch
                    checked={autoScroll}
                    aria-label={t("editor.autoScroll")}
                    onCheckedChange={(v) => {
                      const next = Boolean(v);
                      setAutoScroll(next);
                      updatePrefs({ searchAutoScroll: next });
                    }}
                  />
                </label>
              </div>
            </PopoverPrimitive.Content>
          </PopoverPrimitive.Portal>
        </PopoverPrimitive.Root>

        <Button
          variant="ghost"
          size="icon-xs"
          onClick={jumpPrev}
          disabled={matches.length === 0}
          aria-label={t("common.prev")}
          title={`${t("common.prev")} (Ctrl+,)`}
        >
          <ArrowLeft className="h-3.5 w-3.5" />
        </Button>
        <Button
          variant="ghost"
          size="icon-xs"
          onClick={jumpNext}
          disabled={matches.length === 0}
          aria-label={t("common.next")}
          title={`${t("common.next")} (Ctrl+.)`}
        >
          <ArrowRight className="h-3.5 w-3.5" />
        </Button>

        <div className="relative min-w-[96px] flex-1 max-w-sm">
          <input
            ref={searchInputRef}
            type="search"
            value={search}
            onChange={(e) => setSearch(e.target.value)}
            onKeyDown={(e) => {
              if (e.key === "Enter" && matches.length > 0) {
                e.preventDefault();
                if (e.shiftKey) jumpPrev();
                else jumpNext();
              }
            }}
            placeholder={regexMode ? t("filter.regex") : t("common.search")}
            aria-label={`${t("common.search")} ${title}`}
            aria-invalid={Boolean(regexError)}
            aria-describedby={regexError ? regexErrorId : undefined}
            className={cn(
              "h-6 w-full min-w-0 rounded-sm border bg-card pl-2 pr-6 text-xs text-foreground placeholder:text-muted-foreground focus:outline-none focus:ring-1 focus:ring-ring",
              regexError ? "border-[var(--err-fg)]" : "border-input",
            )}
          />
          <Search className="pointer-events-none absolute right-2 top-1.5 h-3 w-3 text-muted-foreground" />
        </div>

        {regexError ? (
          <span
            id={regexErrorId}
            role="alert"
            className="shrink-0 text-xs font-medium text-[var(--err-fg)] whitespace-nowrap"
            title={regexError}
          >
            {t("editor.invalidRegex")}
          </span>
        ) : (
          <span
            className="shrink-0 text-xs text-muted-foreground tabular-nums whitespace-nowrap"
            title={t("common.matchesCount", { count: matches.length })}
            aria-label={t("common.matchesCount", { count: matches.length })}
          >
            {matches.length > 0 ? `${safeActiveIdx + 1}/${matches.length}` : search ? "0/0" : "0"}
          </span>
        )}

        {effectiveEditable && urlEncodeAsYouType && (
          <Button
            variant="secondary"
            size="xs"
            onClick={() => setUrlEncodeAsYouType(false)}
            title={t("editor.urlEncodeAsYouType")}
          >
            URL-encode on
          </Button>
        )}

        <div className="ml-auto flex items-center gap-1.5 shrink-0">
          {selectionByteCount > 0 && (
            <div className="flex items-center gap-1 shrink-0">
              <span className="inline-flex h-6 items-center rounded-sm border border-border bg-secondary px-2 font-mono text-xs text-foreground tabular-nums whitespace-nowrap">
                {t("editor.selection")}: {selectionByteCount} (0x{selectionByteCount.toString(16)})
              </span>
              {canSendDecoder && selectedText.length > 0 && (
                <Button
                  variant="outline"
                  size="xs"
                  onMouseDown={(e) => e.preventDefault()}
                  onClick={() => dispatchSendTo("decoder", selectedText)}
                  title={t("common.sendToDecoder")}
                >
                  {t("nav.decoder")}
                </Button>
              )}
            </div>
          )}

          {onCharsetChange && (
            <Select value={effectiveCharsetValue} onValueChange={onCharsetChange}>
              <SelectTrigger
                aria-label={`Character encoding for ${title}`}
                title="Message character encoding"
                className="h-6 w-auto min-w-[68px] max-w-[136px] gap-1 bg-background px-2 py-0 font-mono text-xs"
              >
                <SelectValue />
              </SelectTrigger>
              <SelectContent align="end">
                {charsetOptions.map((opt) => (
                  <SelectItem key={opt.value} value={opt.value} className="font-mono text-xs">
                    {opt.value === "auto" && detectedCharset
                      ? `Auto (${detectedCharset})`
                      : opt.label}
                  </SelectItem>
                ))}
              </SelectContent>
            </Select>
          )}
        </div>
      </div>
    </div>
  );
}
