import * as React from "react";
import * as ContextMenuPrimitive from "@radix-ui/react-context-menu";
import * as PopoverPrimitive from "@radix-ui/react-popover";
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
import {
  buildRequestFromUrl,
  changeBodyEncoding,
  changeRequestMethod,
  convertSelectionText,
  extractLinksFromResponse,
  filterHiddenHeaders,
  highlightHttpLine,
  parseInspector,
  splitHttp,
  toCurlCommand,
  tryAutoDecodeToken,
  type SelectionConvertOp,
} from "@/lib/http";
import {
  publishLiveByteSelection,
  registerLiveEditableRequest,
  unregisterLiveEditableRequest,
  usePreferences,
} from "@/lib/preferences";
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
  const trimmed = bodyText.trim();
  if (!trimmed) return bodyText;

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
  "z-50 min-w-[12rem] max-h-72 overflow-y-auto rounded-md border border-border bg-popover p-1 text-popover-foreground shadow-md";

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
}: MessageViewerProps) {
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

  const [mode, setMode] = React.useState<MessageMode>(() =>
    editable ? "raw" : prefs.editorPrettyByDefault ? "pretty" : "raw",
  );
  const [wrap, setWrap] = React.useState(prefs.editorWordWrap);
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

  const lineRefs = React.useRef<Record<number, HTMLElement | null>>({});
  const surfaceRef = React.useRef<HTMLDivElement | null>(null);
  const textareaRef = React.useRef<HTMLTextAreaElement | null>(null);
  const searchInputRef = React.useRef<HTMLInputElement | null>(null);
  const fileInputRef = React.useRef<HTMLInputElement | null>(null);
  const noticeTimerRef = React.useRef<number | null>(null);
  const selectedTextRef = React.useRef("");
  const lastScrollNonceRef = React.useRef(0);
  const prevPrettyDefaultRef = React.useRef(prefs.editorPrettyByDefault);
  const hoverRafRef = React.useRef<number | null>(null);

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
    setWrap(prefs.editorWordWrap);
  }, [prefs.editorWordWrap]);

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

  React.useEffect(() => {
    if (prevPrettyDefaultRef.current !== prefs.editorPrettyByDefault) {
      prevPrettyDefaultRef.current = prefs.editorPrettyByDefault;
      if (!editable) {
        setMode(prefs.editorPrettyByDefault ? "pretty" : "raw");
      }
    }
  }, [prefs.editorPrettyByDefault, editable]);

  const modes = React.useMemo<{ id: MessageMode; label: string }[]>(() => {
    const configured = isResponse ? prefs.responseViews : prefs.requestViews;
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
        list.push({ id: view.id as MessageMode, label: view.label });
      }
    }
    if (list.length === 0) {
      return [
        { id: "pretty", label: "Pretty" },
        { id: "raw", label: "Raw" },
        { id: "hex", label: "Hex" },
        ...(allowRender ? [{ id: "render" as const, label: "Render" }] : []),
      ];
    }
    return list;
  }, [isResponse, prefs.requestViews, prefs.responseViews, allowRender]);

  React.useEffect(() => {
    if (!modes.some((m) => m.id === mode)) {
      setMode(modes[0]?.id ?? (editable ? "raw" : "pretty"));
    }
  }, [modes, mode, editable]);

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

  const configuredHiddenHeaders = isResponse
    ? prefs.hiddenResponseHeaders
    : prefs.hiddenRequestHeaders;

  const hiddenFilterResult = React.useMemo(
    () => filterHiddenHeaders(displayedValue || "", configuredHiddenHeaders),
    [displayedValue, configuredHiddenHeaders],
  );

  const hiddenHeaderCount = hiddenFilterResult.hiddenCount;
  const visibleTextForPretty = hideHeadersActive ? hiddenFilterResult.visible : displayedValue;

  const norm = React.useMemo(() => (displayedValue ?? "").replace(/\r\n/g, "\n"), [displayedValue]);
  const rawLines = React.useMemo(() => norm.split("\n"), [norm]);

  const prettyEntries = React.useMemo<PrettyLineEntry[]>(() => {
    const sourceNorm = (visibleTextForPretty ?? "").replace(/\r\n/g, "\n");
    if (!sourceNorm) return [];

    const sepIdx = sourceNorm.indexOf("\n\n");
    const hasSep = sepIdx >= 0;
    const rawHead = hasSep ? sourceNorm.slice(0, sepIdx) : sourceNorm;
    const rawBody = hasSep ? sourceNorm.slice(sepIdx + 2) : "";

    if (!hasSep && prefs.editorPrettyJsonXml) {
      const trimmed = sourceNorm.trim();
      const standaloneFormatted = tryBeautifyBody(trimmed, "", prefs.editorTabSize);
      if (standaloneFormatted !== trimmed) {
        return standaloneFormatted.split("\n").map((text) => ({
          text,
          inBody: true,
          isStartLine: false,
        }));
      }
    }

    const headLines = rawHead.split("\n");
    const entries: PrettyLineEntry[] = headLines.map((text, idx) => ({
      text,
      inBody: false,
      isStartLine: idx === 0,
    }));

    if (hasSep) {
      entries.push({ text: "", inBody: true, isStartLine: false });
      const contentType = extractContentType(rawHead);
      const bodyText = prefs.editorPrettyJsonXml
        ? tryBeautifyBody(rawBody, contentType, prefs.editorTabSize)
        : rawBody;
      for (const bodyLine of bodyText.split("\n")) {
        entries.push({ text: bodyLine, inBody: true, isStartLine: false });
      }
    }

    return entries;
  }, [visibleTextForPretty, prefs.editorPrettyJsonXml, prefs.editorTabSize]);

  const prettifiedString = React.useMemo(
    () => prettyEntries.map((e) => e.text).join("\n"),
    [prettyEntries],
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
    () => (mode === "pretty" ? prettyEntries.map((e) => e.text) : rawLines),
    [mode, prettyEntries, rawLines],
  );

  const { matches, matchedLines, regexError } = React.useMemo<{
    matches: SearchMatch[];
    matchedLines: Set<number>;
    regexError: string | null;
  }>(() => {
    const q = search;
    if (!q || !norm) {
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
  }, [searchableLines, norm, search, caseSensitive, regexMode]);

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
    const el = lineRefs.current[activeLineIdx];
    if (el && typeof el.scrollIntoView === "function") {
      el.scrollIntoView({ block: "nearest" });
    }
  }, [activeLineIdx, safeActiveIdx, scrollNonce, mode, autoScroll]);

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
      if (el && mode === "raw") {
        const start = el.selectionStart ?? value.length;
        const end = el.selectionEnd ?? value.length;
        const nextVal = value.slice(0, start) + replacement + value.slice(end);
        onChange(nextVal);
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
    [effectiveEditable, onChange, mode, value, updateSelection],
  );

  const handleCutSelection = React.useCallback(() => {
    if (!effectiveEditable || !onChange || mode !== "raw") return;
    const el = textareaRef.current;
    if (!el) return;
    const start = el.selectionStart ?? 0;
    const end = el.selectionEnd ?? 0;
    if (end <= start) return;
    const cutText = value.slice(start, end);
    void navigator.clipboard?.writeText(cutText);
    pushClipboardHistory(cutText);
    insertIntoTextarea("", false);
    flashStatus("Cut");
  }, [effectiveEditable, onChange, mode, value, pushClipboardHistory, insertIntoTextarea, flashStatus]);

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
      if (effectiveEditable && onChange && mode === "raw" && textareaRef.current) {
        insertIntoTextarea(converted, true);
        flashStatus("Selection converted");
      } else {
        copyToClipboard(converted, "Converted result copied");
      }
    },
    [selectedText, effectiveEditable, onChange, mode, insertIntoTextarea, copyToClipboard, flashStatus],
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
      if (!e.ctrlKey || e.metaKey || e.altKey) return;
      const key = e.key.toLowerCase();
      if (key === "s" && !e.shiftKey) {
        e.preventDefault();
        searchInputRef.current?.focus();
        searchInputRef.current?.select();
      } else if (e.key === ".") {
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
        onChange?.(nextVal);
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
    [onChange, prefs.editorTabSize, urlEncodeAsYouType, captureTextareaSelection],
  );

  const handlePrettyMouseMove = React.useCallback(
    (e: React.MouseEvent<HTMLDivElement>) => {
      if (mode !== "pretty" || prefs.hideDecodedOnHover) {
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
        const token = extractTokenAtPoint(x, y);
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
    [mode, prefs.hideDecodedOnHover, hoverTip],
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
  const isTextareaView = effectiveEditable && mode === "raw";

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
          Edited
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
          Original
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

  const renderPrettyLines = () =>
    prettyEntries.map((entry, i) => {
      const html = shouldHighlight
        ? highlightHttpLine(entry.text, entry.isStartLine ? 0 : i + 1, entry.inBody)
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
            {shouldHighlight ? (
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
    });

  const renderReadonlyRawLines = () =>
    rawLines.map((line, i) => {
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
    });

  const renderStructuredTableTab = (tab: "headers" | "query" | "body" | "cookies" | "attributes") => {
    const rows: [string, string][] =
      tab === "headers"
        ? isResponse
          ? parsedStructured.responseHeaders
          : parsedStructured.requestHeaders
        : tab === "query"
          ? parsedStructured.queryParams
          : tab === "body"
            ? parsedStructured.bodyParams
            : tab === "cookies"
              ? parsedStructured.cookies
              : parsedStructured.attributes;

    if (rows.length === 0) {
      return (
        <div className="flex h-full items-center justify-center p-4 text-xs text-muted-foreground">
          No {tab} found in this message.
        </div>
      );
    }

    return (
      <div className="h-full overflow-auto">
        <table className="rs-grid text-left text-xs">
          <thead>
            <tr>
              <th className="w-10 px-2 py-1.5 tabular-nums">#</th>
              <th className="w-1/3 px-2 py-1.5">Name</th>
              <th className="px-2 py-1.5">Value</th>
              <th className="w-10 px-2 py-1.5 text-right">
                <span className="sr-only">Copy</span>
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

    if (
      trimmed.length > 0 &&
      (contentType.includes("json") || trimmed.startsWith("{") || trimmed.startsWith("["))
    ) {
      try {
        const prettyJson = JSON.stringify(JSON.parse(trimmed), null, prefs.editorTabSize);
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
                  __html: highlightHttpLine(line, idx + 1, true) || "&nbsp;",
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
      className="flex-1 min-h-0 overflow-auto bg-card focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-inset focus-visible:ring-ring"
    >
      {!displayedValue && !effectiveEditable ? (
        <div className="flex h-full items-center justify-center text-xs text-muted-foreground">
          No {title.toLowerCase()}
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
        <div className="flex min-h-full">
          {prefs.editorShowLineNumbers && (
            <div className="http-editor-text w-10 shrink-0 select-none border-r border-border/60 bg-background/40 py-2 pr-2 text-right text-muted-foreground tabular-nums">
              {rawLines.map((_, idx) => {
                const isHit = matchedLines.has(idx);
                const isActive = idx === activeLineIdx;
                return (
                  <div
                    key={idx}
                    ref={(el) => {
                      lineRefs.current[idx] = el;
                    }}
                    className={cn(
                      isHit && !isActive && "bg-primary/10 text-foreground",
                      isActive && "bg-primary/25 font-semibold text-foreground",
                    )}
                  >
                    {idx + 1}
                  </div>
                );
              })}
            </div>
          )}
          <textarea
            ref={textareaRef}
            value={value}
            onChange={(e) => onChange?.(e.target.value)}
            onKeyDown={handleTextareaKeyDown}
            onMouseUp={(e) => captureTextareaSelection(e.currentTarget)}
            onKeyUp={(e) => captureTextareaSelection(e.currentTarget)}
            onSelect={(e) => captureTextareaSelection(e.currentTarget)}
            onCut={() => {
              if (selectedText) pushClipboardHistory(selectedText);
            }}
            spellCheck={false}
            aria-label={`${title} editor`}
            className={cn(
              "http-editor-text min-h-full flex-1 resize-none bg-card p-2 text-foreground focus:outline-none",
              wrap ? "whitespace-pre-wrap break-all" : "whitespace-pre",
            )}
          />
        </div>
      ) : mode === "raw" ? (
        <div className="py-1">{renderReadonlyRawLines()}</div>
      ) : !displayedValue ? (
        <div className="flex h-full items-center justify-center text-xs text-muted-foreground">
          Empty {title.toLowerCase()} (switch to Raw to edit)
        </div>
      ) : (
        <div className="py-1">{renderPrettyLines()}</div>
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

      {/* Unified Single-Row Sleek Pane Header (Title + Segmented View Tabs + Tools) */}
      <div className="flex h-9 shrink-0 items-center justify-between gap-2 border-b border-border bg-[var(--chrome)] px-2.5">
        <div className="flex min-w-0 items-center gap-2 overflow-x-auto">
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
            className="inline-flex shrink-0 items-center rounded-md border border-border/70 bg-secondary/80 p-0.5"
            role="tablist"
          >
            {modes.map((m) => {
              const active = mode === m.id;
              return (
                <button
                  key={m.id}
                  type="button"
                  role="tab"
                  aria-selected={active}
                  onClick={() => setMode(m.id)}
                  className={cn(
                    "inline-flex h-5 shrink-0 items-center rounded-sm px-2 text-xs cursor-pointer transition-colors focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring",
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

        <div className="flex shrink-0 items-center gap-0.5">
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
            aria-label="Hide noisy headers"
            title={
              hideHeadersActive
                ? `Hiding ${hiddenHeaderCount} configured headers`
                : "Hide configured noisy headers"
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
            aria-label="Toggle word wrap"
            title="Wrap text"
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
            aria-label="Show non-printable characters"
            title="Show non-printable characters"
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
                aria-label={`${title} actions menu`}
                title="Message actions"
              >
                <Menu className="h-3.5 w-3.5" />
              </Button>
            </DropdownMenuTrigger>
            <DropdownMenuContent align="end" className="min-w-[14rem]">
              <DropdownMenuItem disabled={!displayedValue} onClick={handleCopyFull}>
                <Copy /> Copy
              </DropdownMenuItem>
              <DropdownMenuItem disabled={!displayedValue} onClick={handleCopyPrettified}>
                <Copy /> Copy prettified
              </DropdownMenuItem>
              <DropdownMenuItem
                disabled={!displayedValue}
                onClick={() => saveTextAsFile(displayedValue)}
              >
                <Download /> Save to file
              </DropdownMenuItem>
              <DropdownMenuSeparator />
              <DropdownMenuItem disabled={!displayedValue} onClick={handleCopyUrl}>
                <Link2 /> Copy URL
              </DropdownMenuItem>
              <DropdownMenuItem disabled={!displayedValue} onClick={handleCopyCurl}>
                <Terminal /> Copy as curl (bash)
              </DropdownMenuItem>
              <DropdownMenuItem disabled={!displayedValue} onClick={handleCopyLinksInResponse}>
                <Link2 /> Copy links in response
              </DropdownMenuItem>

              {hasAnySendAction && (
                <>
                  <DropdownMenuSeparator />
                  {canSendRepeater && (
                    <DropdownMenuItem onClick={() => dispatchSendTo("repeater")}>
                      <Send /> Send to Repeater
                    </DropdownMenuItem>
                  )}
                  {canSendIntruder && (
                    <DropdownMenuItem onClick={() => dispatchSendTo("intruder")}>
                      Send to Intruder
                    </DropdownMenuItem>
                  )}
                  {canSendSequencer && (
                    <DropdownMenuItem onClick={() => dispatchSendTo("sequencer")}>
                      Send to Sequencer
                    </DropdownMenuItem>
                  )}
                  {canSendComparer && (
                    <DropdownMenuItem onClick={() => dispatchSendTo("comparer")}>
                      Send to Comparer
                    </DropdownMenuItem>
                  )}
                  {canSendDecoder && (
                    <DropdownMenuItem onClick={() => dispatchSendTo("decoder")}>
                      Send to Decoder
                    </DropdownMenuItem>
                  )}
                  {canSendOrganizer && (
                    <DropdownMenuItem onClick={() => dispatchSendTo("organizer")}>
                      Send to Organizer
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
                    <ClipboardPaste /> Paste host / URL as request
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
                Send to Intruder
              </ContextMenuItem>
            )}
            {canSendRepeater && (
              <ContextMenuItem onClick={() => dispatchSendTo("repeater")}>
                <Send /> Send to Repeater
              </ContextMenuItem>
            )}
            {canSendSequencer && (
              <ContextMenuItem onClick={() => dispatchSendTo("sequencer")}>
                Send to Sequencer
              </ContextMenuItem>
            )}
            {canSendComparer && (
              <ContextMenuItem onClick={() => dispatchSendTo("comparer")}>
                Send to Comparer
              </ContextMenuItem>
            )}
            {canSendDecoder && (
              <ContextMenuItem onClick={() => dispatchSendTo("decoder")}>
                Send to Decoder
              </ContextMenuItem>
            )}
            {canSendDecoder && selectedText.length > 0 && (
              <ContextMenuItem onClick={() => dispatchSendTo("decoder", selectedText)}>
                Send selection to Decoder
              </ContextMenuItem>
            )}
            {canSendOrganizer && (
              <ContextMenuItem onClick={() => dispatchSendTo("organizer")}>
                Send to Organizer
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
                  <ClipboardPaste /> Paste host / URL as request
                </ContextMenuItem>
                <ContextMenuSeparator />
              </>
            )}

            {effectiveEditable && (
              <ContextMenuItem
                disabled={!selectedText || mode !== "raw"}
                onClick={handleCutSelection}
              >
                <Scissors /> Cut
              </ContextMenuItem>
            )}
            <ContextMenuItem disabled={!displayedValue} onClick={handleCopySelectionOrFull}>
              <Copy /> Copy
            </ContextMenuItem>
            <ContextMenuItem disabled={!displayedValue} onClick={handleCopyPrettified}>
              <Copy />
              <span className="flex-1">Copy prettified</span>
              <span className="text-xs text-muted-foreground">Cmd+Opt+C</span>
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
              <Download /> Save selected text to file
            </ContextMenuItem>

            {effectiveEditable && (
              <>
                <ContextMenuItem onClick={() => void handlePasteFromClipboard()}>
                  <ClipboardPaste /> Paste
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
                  URL-encode as you type
                </ContextMenuPrimitive.CheckboxItem>

                {/* Paste from history submenu */}
                <ContextMenuPrimitive.Sub>
                  <ContextMenuPrimitive.SubTrigger className={subTriggerClass}>
                    <span>Paste from history</span>
                    <ChevronRight className="h-3.5 w-3.5 text-muted-foreground" />
                  </ContextMenuPrimitive.SubTrigger>
                  <ContextMenuPrimitive.Portal>
                    <ContextMenuPrimitive.SubContent className={subContentClass}>
                      {prefs.clipboardHistory.length === 0 ? (
                        <ContextMenuItem disabled>History is empty</ContextMenuItem>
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
                <span>Convert selection</span>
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
              <Link2 /> Copy URL
            </ContextMenuItem>
            <ContextMenuItem disabled={!displayedValue} onClick={handleCopyCurl}>
              <Terminal /> Copy as curl (bash)
            </ContextMenuItem>
            <ContextMenuItem disabled={!displayedValue} onClick={handleCopyLinksInResponse}>
              <Link2 /> Copy links in response
            </ContextMenuItem>
            <ContextMenuItem
              disabled={!displayedValue}
              onClick={() => saveTextAsFile(displayedValue)}
            >
              <Download /> Save item
            </ContextMenuItem>
            {contextActions?.onAddToScope && (
              <>
                <ContextMenuSeparator />
                <ContextMenuItem onClick={contextActions.onAddToScope}>
                  Add host to scope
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

      {/* Search footer with Settings gear popover, Prev/Next, N highlights, and Selection: N (0xH) */}
      <div className="flex h-8 shrink-0 items-center gap-1 border-t border-border bg-background/60 px-2">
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
                <div className="font-semibold text-foreground">Search options</div>
                <label className="flex items-center justify-between gap-2 cursor-pointer">
                  <span>Case sensitive</span>
                  <Switch
                    checked={caseSensitive}
                    onCheckedChange={(v) => setCaseSensitive(Boolean(v))}
                  />
                </label>
                <label className="flex items-center justify-between gap-2 cursor-pointer">
                  <span>Regex</span>
                  <Switch checked={regexMode} onCheckedChange={(v) => setRegexMode(Boolean(v))} />
                </label>
                <label className="flex items-center justify-between gap-2 cursor-pointer">
                  <span>Auto-scroll to match when text changes</span>
                  <Switch
                    checked={autoScroll}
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
          aria-label="Previous match"
          title="Previous match (Ctrl+,)"
        >
          <ArrowLeft className="h-3.5 w-3.5" />
        </Button>
        <Button
          variant="ghost"
          size="icon-xs"
          onClick={jumpNext}
          disabled={matches.length === 0}
          aria-label="Next match"
          title="Next match (Ctrl+.)"
        >
          <ArrowRight className="h-3.5 w-3.5" />
        </Button>

        <div className="relative flex-1 max-w-sm">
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
            placeholder={regexMode ? "Regex search" : "Search"}
            aria-label={`Search ${title}`}
            className={cn(
              "h-6 w-full rounded-sm border bg-card pl-2 pr-6 text-xs text-foreground placeholder:text-muted-foreground focus:outline-none focus:ring-1 focus:ring-ring",
              regexError ? "border-destructive" : "border-input",
            )}
          />
          <Search className="pointer-events-none absolute right-2 top-1.5 h-3 w-3 text-muted-foreground" />
        </div>

        <span
          className={cn(
            "shrink-0 text-xs tabular-nums whitespace-nowrap",
            regexError ? "text-destructive" : "text-muted-foreground",
          )}
          title={regexError ?? undefined}
        >
          {regexError
            ? "Invalid regex"
            : matches.length > 0
              ? `${safeActiveIdx + 1} / ${matches.length} ${matches.length === 1 ? "highlight" : "highlights"}`
              : "0 highlights"}
        </span>

        {effectiveEditable && urlEncodeAsYouType && (
          <Button
            variant="secondary"
            size="xs"
            onClick={() => setUrlEncodeAsYouType(false)}
            title="Click to disable URL-encode as you type"
          >
            URL-encode on
          </Button>
        )}

        <div className="ml-auto flex items-center gap-1.5 shrink-0">
          {selectionByteCount > 0 && (
            <div className="flex items-center gap-1 shrink-0">
              <span className="inline-flex h-6 items-center rounded-sm border border-border bg-secondary px-2 font-mono text-xs text-foreground tabular-nums whitespace-nowrap">
                Selection: {selectionByteCount} (0x{selectionByteCount.toString(16)})
              </span>
              {canSendDecoder && selectedText.length > 0 && (
                <Button
                  variant="outline"
                  size="xs"
                  onMouseDown={(e) => e.preventDefault()}
                  onClick={() => dispatchSendTo("decoder", selectedText)}
                  title="Send selection to Decoder"
                >
                  Decoder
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
