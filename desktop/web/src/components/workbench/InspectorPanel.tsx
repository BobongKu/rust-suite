import * as React from "react";
import {
  AlertCircle,
  ArrowLeft,
  ArrowUpRight,
  Bold,
  Check,
  CheckCircle2,
  ChevronDown,
  ChevronLeft,
  ChevronRight,
  ChevronsDownUp,
  ChevronsUpDown,
  ChevronUp,
  Clock,
  Copy,
  Heading2,
  Italic,
  Link2,
  List,
  ListOrdered,
  PanelLeft,
  PanelRight,
  Play,
  Plus,
  Shield,
  Sparkles,
  Strikethrough,
  Trash2,
  WrapText,
  X,
} from "lucide-react";
import { cn } from "@/lib/utils";
import { useI18n, type TranslationKey } from "@/lib/i18n";
import {
  applyDecodeChain,
  applyEncodeChain,
  highlightHttpLine,
  mutateRequestAttribute,
  mutateRequestBodyParam,
  mutateRequestCookie,
  mutateRequestHeader,
  mutateRequestQueryParam,
  parseInspector,
  type InspectorCodec,
  type ParsedHttpInspector,
} from "@/lib/http";
import { usePreferences } from "@/lib/preferences";
import { useLiveByteSelection, useLiveEditableRequest } from "@/lib/liveSelection";
import { backend } from "@/bridge/client";
import type { RunScriptResponse } from "@/bridge/types";
import {
  Collapsible,
  CollapsibleContent,
  CollapsibleTrigger,
} from "@/components/ui/collapsible";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import {
  Select,
  SelectContent,
  SelectItem,
  SelectTrigger,
  SelectValue,
} from "@/components/ui/select";

export interface InspectorPanelProps {
  requestRaw: string;
  responseRaw: string;
  expandNonce?: number;
  collapseNonce?: number;
  selectedText?: string;
  onSendToDecoder?: (text: string) => void;
  editable?: boolean;
  onRequestChange?: (nextRaw: string) => void;
  selectedBytes?: Uint8Array | null;
  selectedBytesOffset?: number;
  onNotesChange?: (next: string) => void;
  dockSide?: "left" | "right";
  onDockSideChange?: (side: "left" | "right") => void;
  onClose?: () => void;
}

type InspectorSectionId =
  | "attributes"
  | "query"
  | "body"
  | "cookies"
  | "requestHeaders"
  | "responseBody"
  | "responseCookies"
  | "responseHeaders";

function isReadOnlySection(id: InspectorSectionId): boolean {
  return id === "responseHeaders" || id === "responseBody" || id === "responseCookies";
}

interface DrillDownTarget {
  sectionId: InspectorSectionId;
  index: number;
  isNew?: boolean;
}

interface DecodedJwt {
  headerPretty: string;
  payloadPretty: string;
  signature: string;
}

interface SelectionAnalysis {
  charLength: number;
  byteLength: number;
  urlUtf8: string | null;
  base64Decoded: { label: string; text: string } | null;
  hexDecoded: string | null;
  unicodeDecoded: string | null;
  jwt: DecodedJwt | null;
}

interface BinaryInterpretations {
  int8: number;
  uint8: number;
  int16BE: number | null;
  int16LE: number | null;
  uint16BE: number | null;
  uint16LE: number | null;
  int32BE: number | null;
  int32LE: number | null;
  uint32BE: number | null;
  uint32LE: number | null;
  hexPreview: string;
  hexFull: string;
}

const CODEC_OPTIONS: { value: InspectorCodec; label: string }[] = [
  { value: "url", label: "URL encoding" },
  { value: "html", label: "HTML encoding" },
  { value: "base64", label: "Base64" },
  { value: "base64url", label: "Base64 URL" },
];

const SECTION_LABEL_KEYS: Record<InspectorSectionId, TranslationKey> = {
  attributes: "inspector.requestAttributes",
  query: "inspector.requestQueryParams",
  body: "inspector.requestBodyParams",
  cookies: "inspector.requestCookies",
  requestHeaders: "inspector.requestHeaders",
  responseBody: "inspector.responseBodyParams",
  responseCookies: "inspector.responseCookies",
  responseHeaders: "inspector.responseHeaders",
};

function renderHighlightedJsonHtml(jsonText: string): string {
  return jsonText
    .split("\n")
    .map((line, idx) => highlightHttpLine(line, idx + 1, true, "json"))
    .join("\n");
}

function tryDecodeAsciiHex(raw: string): string | null {
  const trimmed = raw.trim();
  if (trimmed.length < 4) return null;

  let hexOnly = "";
  if (/^(?:\\x[0-9a-fA-F]{2}){2,}$/.test(trimmed)) {
    hexOnly = trimmed.replace(/\\x/g, "");
  } else {
    const withoutPrefix = trimmed.replace(/^0x/i, "");
    if (!/^[0-9a-fA-F\s:]+$/.test(withoutPrefix)) return null;
    hexOnly = withoutPrefix.replace(/[\s:]+/g, "");
  }

  if (hexOnly.length < 4 || hexOnly.length % 2 !== 0) return null;

  const bytes = new Uint8Array(hexOnly.length / 2);
  for (let i = 0; i < bytes.length; i++) {
    const byte = parseInt(hexOnly.slice(i * 2, i * 2 + 2), 16);
    if (Number.isNaN(byte)) return null;
    bytes[i] = byte;
  }

  try {
    const decoded = new TextDecoder("utf-8", { fatal: true }).decode(bytes);
    if (!isPrintableUtf8(decoded) || decoded === trimmed) return null;
    return decoded;
  } catch {
    return null;
  }
}

function tryDecodeUnicodeEscapes(raw: string): string | null {
  if (!/\\u[0-9a-fA-F]{4}|\\u\{[0-9a-fA-F]{1,6}\}/.test(raw)) return null;
  const decoded = raw
    .replace(/\\u\{([0-9a-fA-F]{1,6})\}/g, (match, hex: string) => {
      const cp = parseInt(hex, 16);
      if (Number.isNaN(cp) || cp > 0x10ffff) return match;
      return String.fromCodePoint(cp);
    })
    .replace(/\\u([0-9a-fA-F]{4})/g, (_, hex: string) =>
      String.fromCharCode(parseInt(hex, 16)),
    );
  return decoded !== raw ? decoded : null;
}

function decodeBase64UrlToBytes(input: string): Uint8Array | null {
  const normalized = input.replace(/-/g, "+").replace(/_/g, "/");
  if (!normalized || normalized.length % 4 === 1) return null;
  if (!/^[A-Za-z0-9+/]+={0,2}$/.test(normalized)) return null;
  const pad = normalized.length % 4 === 0 ? "" : "=".repeat(4 - (normalized.length % 4));
  try {
    const bin = atob(normalized + pad);
    const bytes = new Uint8Array(bin.length);
    for (let i = 0; i < bin.length; i++) {
      bytes[i] = bin.charCodeAt(i);
    }
    return bytes;
  } catch {
    return null;
  }
}

function isPrintableUtf8(text: string): boolean {
  if (!text) return false;
  for (let i = 0; i < text.length; i++) {
    const code = text.charCodeAt(i);
    const allowedControl = code === 9 || code === 10 || code === 13;
    if ((code < 32 && !allowedControl) || code === 127) {
      return false;
    }
  }
  return true;
}

function tryDecodeUtf8Base64(candidate: string): string | null {
  const trimmed = candidate.trim();
  if (trimmed.length < 4) return null;
  const bytes = decodeBase64UrlToBytes(trimmed);
  if (!bytes || bytes.length < 2) return null;

  let bin = "";
  for (let i = 0; i < bytes.length; i++) bin += String.fromCharCode(bytes[i]);
  const reEncoded = btoa(bin).replace(/=+$/, "");
  const normalizedInput = trimmed.replace(/-/g, "+").replace(/_/g, "/").replace(/=+$/, "");
  if (reEncoded !== normalizedInput) return null;

  try {
    const decoded = new TextDecoder("utf-8", { fatal: true }).decode(bytes);
    if (!isPrintableUtf8(decoded) || decoded === trimmed) return null;
    return decoded;
  } catch {
    return null;
  }
}

function tryDecodeJwt(raw: string): DecodedJwt | null {
  const match = raw.match(/eyJ[A-Za-z0-9_-]+\.eyJ[A-Za-z0-9_-]+(?:\.[A-Za-z0-9_-]*)?/);
  if (!match) return null;
  const parts = match[0].split(".");
  if (parts.length < 2) return null;

  const hdrBytes = decodeBase64UrlToBytes(parts[0]);
  const payBytes = decodeBase64UrlToBytes(parts[1]);
  if (!hdrBytes || !payBytes) return null;

  try {
    const decoder = new TextDecoder("utf-8", { fatal: true });
    const hdrObj = JSON.parse(decoder.decode(hdrBytes));
    const payObj = JSON.parse(decoder.decode(payBytes));
    if (
      typeof hdrObj !== "object" ||
      hdrObj === null ||
      typeof payObj !== "object" ||
      payObj === null
    ) {
      return null;
    }
    return {
      headerPretty: JSON.stringify(hdrObj, null, 2),
      payloadPretty: JSON.stringify(payObj, null, 2),
      signature: parts[2] ?? "",
    };
  } catch {
    return null;
  }
}

function detectInitialDecodeChain(raw: string): InspectorCodec[] {
  if (!raw) return [];
  const chain: InspectorCodec[] = [];
  let cur = raw;

  if (/%[0-9a-fA-F]{2}/.test(cur)) {
    const res = applyDecodeChain(cur, ["url"]);
    if (!res.error && res.text !== cur) {
      chain.push("url");
      cur = res.text;
    }
  }

  if (/&(?:#x[0-9a-fA-F]+|#\d+|amp|lt|gt|quot|apos);/i.test(cur)) {
    const res = applyDecodeChain(cur, ["html"]);
    if (!res.error && res.text !== cur) {
      chain.push("html");
      cur = res.text;
    }
  }

  if (!tryDecodeJwt(cur)) {
    const trimmed = cur.trim();
    if (trimmed.length >= 4 && tryDecodeUtf8Base64(trimmed)) {
      const isUrlSafe = trimmed.includes("-") || trimmed.includes("_");
      chain.push(isUrlSafe ? "base64url" : "base64");
    }
  }

  return chain;
}

function analyzeSelection(raw: string): SelectionAnalysis {
  const charLength = raw.length;
  const byteLength = new TextEncoder().encode(raw).length;

  let urlUtf8: string | null = null;
  if (raw) {
    try {
      const candidate = raw.includes("+") && !raw.includes(" ") ? raw.replace(/\+/g, " ") : raw;
      const decoded = decodeURIComponent(candidate);
      if (decoded !== raw) {
        urlUtf8 = decoded;
      }
    } catch {
      /* invalid UTF-8 percent-encoding */
    }
  }

  const effective = urlUtf8 ?? raw;
  const jwt = tryDecodeJwt(effective) ?? (effective !== raw ? tryDecodeJwt(raw) : null);

  let base64Decoded: { label: string; text: string } | null = null;
  if (!jwt) {
    const basicMatch = effective.trim().match(/^Basic\s+([A-Za-z0-9+/=_-]+)$/i);
    if (basicMatch) {
      const text = tryDecodeUtf8Base64(basicMatch[1]);
      if (text) {
        base64Decoded = { label: "Basic Auth (Base64)", text };
      }
    } else {
      const trimmed = effective.trim();
      const text = tryDecodeUtf8Base64(trimmed);
      if (text) {
        const isUrlSafe = trimmed.includes("-") || trimmed.includes("_");
        base64Decoded = {
          label: isUrlSafe ? "Base64 URL decoded" : "Base64 decoded",
          text,
        };
      }
    }
  }

  const hexDecoded =
    tryDecodeAsciiHex(effective) ?? (effective !== raw ? tryDecodeAsciiHex(raw) : null);
  const unicodeDecoded =
    tryDecodeUnicodeEscapes(effective) ??
    (effective !== raw ? tryDecodeUnicodeEscapes(raw) : null);

  return {
    charLength,
    byteLength,
    urlUtf8,
    base64Decoded,
    hexDecoded,
    unicodeDecoded,
    jwt,
  };
}

function interpretBinaryBytes(bytes: Uint8Array): BinaryInterpretations {
  const view = new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength);
  const hexFull = Array.from(bytes)
    .map((b) => b.toString(16).padStart(2, "0"))
    .join(" ");
  const hexPreview =
    bytes.length > 64
      ? `${Array.from(bytes.slice(0, 64))
          .map((b) => b.toString(16).padStart(2, "0"))
          .join(" ")} ...`
      : hexFull;

  return {
    int8: view.getInt8(0),
    uint8: view.getUint8(0),
    int16BE: bytes.length >= 2 ? view.getInt16(0, false) : null,
    int16LE: bytes.length >= 2 ? view.getInt16(0, true) : null,
    uint16BE: bytes.length >= 2 ? view.getUint16(0, false) : null,
    uint16LE: bytes.length >= 2 ? view.getUint16(0, true) : null,
    int32BE: bytes.length >= 4 ? view.getInt32(0, false) : null,
    int32LE: bytes.length >= 4 ? view.getInt32(0, true) : null,
    uint32BE: bytes.length >= 4 ? view.getUint32(0, false) : null,
    uint32LE: bytes.length >= 4 ? view.getUint32(0, true) : null,
    hexPreview,
    hexFull,
  };
}

function getSectionItems(parsed: ParsedHttpInspector, id: InspectorSectionId): [string, string][] {
  switch (id) {
    case "attributes":
      return parsed.attributes;
    case "query":
      return parsed.queryParams;
    case "body":
      return parsed.bodyParams;
    case "cookies":
      return parsed.cookies;
    case "requestHeaders":
      return parsed.requestHeaders;
    case "responseBody":
      return parsed.responseBodyParams;
    case "responseCookies":
      return parsed.responseCookies;
    case "responseHeaders":
      return parsed.responseHeaders;
  }
}

function mutateSection(
  raw: string,
  sectionId: InspectorSectionId,
  action: "set" | "add" | "delete" | "move",
  index: number,
  name?: string,
  value?: string,
  delta?: number,
): string {
  switch (sectionId) {
    case "attributes": {
      if (action !== "set") return raw;
      const lower = (name ?? "").toLowerCase();
      const attr: "method" | "path" | "version" =
        lower === "method" ? "method" : lower === "path" ? "path" : "version";
      return mutateRequestAttribute(raw, attr, value ?? "");
    }
    case "query":
      return mutateRequestQueryParam(raw, action, index, name, value, delta);
    case "body":
      return mutateRequestBodyParam(raw, action, index, name, value, delta);
    case "cookies":
      return mutateRequestCookie(raw, action, index, name, value, delta);
    case "requestHeaders":
      return mutateRequestHeader(raw, action, index, name, value, delta);
    case "responseBody":
    case "responseCookies":
    case "responseHeaders":
      return raw;
  }
}

interface SectionTableProps {
  sectionId: InspectorSectionId;
  title: string;
  items: [string, string][];
  defaultOpen: boolean;
  expandNonce: number;
  collapseNonce: number;
  editable: boolean;
  selectedIdx: number;
  onFocusIndex: (idx: number) => void;
  onOpenRow: (idx: number) => void;
  onAddRow: () => void;
  onDeleteRow: (idx: number) => void;
  onMoveRow: (idx: number, delta: number) => void;
}

function InspectorSectionTable({
  sectionId,
  title,
  items,
  defaultOpen,
  expandNonce,
  collapseNonce,
  editable,
  selectedIdx,
  onFocusIndex,
  onOpenRow,
  onAddRow,
  onDeleteRow,
  onMoveRow,
}: SectionTableProps) {
  const { t } = useI18n();
  const [open, setOpen] = React.useState(defaultOpen);
  const [wrapValues, setWrapValues] = React.useState(false);
  const prevDefaultOpenRef = React.useRef(defaultOpen);

  React.useEffect(() => {
    if (prevDefaultOpenRef.current !== defaultOpen) {
      prevDefaultOpenRef.current = defaultOpen;
      setOpen(defaultOpen);
    }
  }, [defaultOpen]);

  React.useEffect(() => {
    if (expandNonce > 0) setOpen(true);
  }, [expandNonce]);

  React.useEffect(() => {
    if (collapseNonce > 0) setOpen(false);
  }, [collapseNonce]);

  const canMutateList =
    editable && sectionId !== "attributes" && !isReadOnlySection(sectionId);
  const clampedIdx =
    selectedIdx >= 0 && items.length > 0 ? Math.min(selectedIdx, items.length - 1) : -1;

  return (
    <Collapsible open={open} onOpenChange={setOpen} className="border-b border-border">
      <div className="flex items-center justify-between gap-1 bg-[var(--chrome)]/55 pr-2 hover:bg-[var(--chrome)]">
        <CollapsibleTrigger className="flex min-w-0 flex-1 items-center justify-between px-3 py-2 text-xs font-semibold text-foreground cursor-pointer focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-inset focus-visible:ring-ring">
          <span className="truncate">{title}</span>
          <span className="inline-flex shrink-0 items-center gap-2">
            <Badge variant="secondary" className="tabular-nums">
              {items.length}
            </Badge>
            {open ? (
              <ChevronDown className="h-3.5 w-3.5 text-muted-foreground" />
            ) : (
              <ChevronRight className="h-3.5 w-3.5 text-muted-foreground" />
            )}
          </span>
        </CollapsibleTrigger>
        <Button
          variant={wrapValues ? "secondary" : "ghost"}
          size="icon-xs"
          onClick={() => setWrapValues((w) => !w)}
          aria-pressed={wrapValues}
          aria-label={`Toggle wrap for ${title}`}
          title="Wrap table values"
        >
          <WrapText className="h-3.5 w-3.5" />
        </Button>
      </div>

      <CollapsibleContent className="bg-background/40 px-2 pb-2 pt-1">
        {items.length === 0 ? (
          <div className="flex flex-col items-center justify-center gap-2 rounded-sm border border-dashed border-border bg-card/60 p-3 text-center">
            <span className="text-xs text-muted-foreground">{t("inspector.emptyHere")}</span>
            {canMutateList && (
              <Button variant="outline" size="xs" onClick={onAddRow}>
                <Plus className="h-3.5 w-3.5" /> {t("common.add")}
              </Button>
            )}
          </div>
        ) : (
          <div className="flex flex-col gap-1">
            <div className="grid grid-cols-[minmax(0,38%)_minmax(0,1fr)_20px] gap-2 border-b border-border/70 px-2 py-1 text-xs font-medium text-muted-foreground">
              <span>{t("common.name")}</span>
              <span>{t("common.value")}</span>
              <span className="sr-only">{t("inspector.title")}</span>
            </div>

            <div className="flex flex-col gap-1">
              {items.map(([k, v], idx) => {
                const isTargeted = idx === clampedIdx;
                return (
                  <button
                    key={`${sectionId}-${idx}-${k}`}
                    type="button"
                    onClick={() => {
                      onFocusIndex(idx);
                      onOpenRow(idx);
                    }}
                    onFocus={() => onFocusIndex(idx)}
                    className={cn(
                      "grid w-full grid-cols-[minmax(0,38%)_minmax(0,1fr)_20px] items-start gap-2 rounded-sm px-2 py-1 text-left text-xs cursor-pointer transition-colors focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring",
                      isTargeted
                        ? "bg-accent/70 text-accent-foreground"
                        : "hover:bg-accent/50",
                    )}
                  >
                    <span
                      className={cn(
                        "font-medium text-muted-foreground",
                        wrapValues ? "break-all whitespace-pre-wrap" : "truncate",
                      )}
                      title={k}
                    >
                      {k}
                    </span>
                    <span
                      className={cn(
                        "font-mono text-foreground",
                        wrapValues ? "break-all whitespace-pre-wrap" : "truncate",
                      )}
                      title={v}
                    >
                      {v}
                    </span>
                    <span className="flex items-center justify-end text-muted-foreground">
                      <ChevronRight className="h-3.5 w-3.5" />
                    </span>
                  </button>
                );
              })}
            </div>
          </div>
        )}

        {canMutateList && items.length > 0 && (
          <div className="mt-2 flex items-center justify-end gap-1 border-t border-border/60 pt-2">
            <Button
              variant="outline"
              size="icon-xs"
              disabled={clampedIdx < 0}
              onClick={() => clampedIdx >= 0 && onDeleteRow(clampedIdx)}
              className="text-[var(--err-fg)] hover:text-[var(--err-fg)]"
              aria-label={t("common.delete")}
              title={t("common.delete")}
            >
              <Trash2 className="h-3.5 w-3.5" />
            </Button>
            <Button
              variant="outline"
              size="icon-xs"
              disabled={clampedIdx < 0 || clampedIdx >= items.length - 1}
              onClick={() => clampedIdx >= 0 && onMoveRow(clampedIdx, 1)}
              aria-label={t("common.down")}
              title={t("common.down")}
            >
              <ChevronDown className="h-3.5 w-3.5" />
            </Button>
            <Button
              variant="outline"
              size="icon-xs"
              disabled={clampedIdx <= 0}
              onClick={() => clampedIdx > 0 && onMoveRow(clampedIdx, -1)}
              aria-label={t("common.up")}
              title={t("common.up")}
            >
              <ChevronUp className="h-3.5 w-3.5" />
            </Button>
            <Button
              variant="outline"
              size="icon-xs"
              onClick={onAddRow}
              aria-label={t("common.add")}
              title={t("common.add")}
            >
              <Plus className="h-3.5 w-3.5" />
            </Button>
          </div>
        )}
      </CollapsibleContent>
    </Collapsible>
  );
}

/** Rust Suite Read-Write Inspector (Selection, Attributes, Query/Body params, Cookies, Headers + Drill-down Chained Codec Editor). */
export function InspectorPanel({
  requestRaw,
  responseRaw,
  expandNonce,
  collapseNonce,
  selectedText,
  onSendToDecoder,
  editable,
  onRequestChange,
  selectedBytes,
  selectedBytesOffset,
  dockSide,
  onDockSideChange,
  onClose,
}: InspectorPanelProps) {
  const { prefs, pushClipboardHistory } = usePreferences();
  const { t } = useI18n();
  const liveByteSelection = useLiveByteSelection();
  const liveEditable = useLiveEditableRequest(requestRaw);

  const effectiveEditable = editable ?? Boolean(liveEditable);
  const effectiveOnRequestChange = onRequestChange ?? liveEditable?.onChange;
  const effectiveRequestRaw =
    editable === undefined && liveEditable ? liveEditable.raw : requestRaw;

  const effectiveSelectedBytes =
    selectedBytes !== undefined ? selectedBytes : liveByteSelection.bytes;
  const effectiveSelectedBytesOffset =
    selectedBytes !== undefined
      ? (selectedBytesOffset ?? 0)
      : liveByteSelection.offset;

  const [internalExpandNonce, setInternalExpandNonce] = React.useState(0);
  const [internalCollapseNonce, setInternalCollapseNonce] = React.useState(0);
  const combinedExpandNonce = (expandNonce ?? 0) + internalExpandNonce;
  const combinedCollapseNonce = (collapseNonce ?? 0) + internalCollapseNonce;

  const [drillDown, setDrillDown] = React.useState<DrillDownTarget | null>(null);
  const [draftName, setDraftName] = React.useState("");
  const [draftValue, setDraftValue] = React.useState("");
  const [decodeChain, setDecodeChain] = React.useState<InspectorCodec[]>([]);
  const [pendingCodec, setPendingCodec] = React.useState<InspectorCodec>("url");
  const [sectionFocusIdx, setSectionFocusIdx] = React.useState<Record<InspectorSectionId, number>>({
    attributes: -1,
    query: -1,
    body: -1,
    cookies: -1,
    requestHeaders: -1,
    responseBody: -1,
    responseCookies: -1,
    responseHeaders: -1,
  });

  const [copiedField, setCopiedField] = React.useState<string | null>(null);
  const [selectionEucKr, setSelectionEucKr] = React.useState<string | null>(null);
  const copyTimerRef = React.useRef<number | null>(null);
  const prevMsgIdentityRef = React.useRef<string>("");

  const parsed = React.useMemo(
    () => parseInspector(effectiveRequestRaw, responseRaw),
    [effectiveRequestRaw, responseRaw],
  );

  // Close drill-down only if the underlying message is swapped to an unrelated message (not our own Apply)
  const selfMutatedRef = React.useRef(false);
  React.useEffect(() => {
    const identity = `${effectiveRequestRaw.length}:${effectiveRequestRaw.slice(0, 256)}:::${responseRaw.length}:${responseRaw.slice(0, 256)}`;
    if (prevMsgIdentityRef.current && prevMsgIdentityRef.current !== identity) {
      if (selfMutatedRef.current) {
        selfMutatedRef.current = false;
      } else {
        setDrillDown(null);
        setSectionFocusIdx({
          attributes: -1,
          query: -1,
          body: -1,
          cookies: -1,
          requestHeaders: -1,
          responseBody: -1,
          responseCookies: -1,
          responseHeaders: -1,
        });
      }
    }
    prevMsgIdentityRef.current = identity;
  }, [effectiveRequestRaw, responseRaw]);

  const effectiveSelectionText = React.useMemo(() => {
    if (effectiveSelectedBytes && effectiveSelectedBytes.length > 0) {
      return new TextDecoder("utf-8", { fatal: false }).decode(effectiveSelectedBytes);
    }
    return selectedText ?? "";
  }, [effectiveSelectedBytes, selectedText]);

  React.useEffect(() => {
    if (!effectiveSelectionText || !/%[0-9a-fA-F]{2}/.test(effectiveSelectionText)) {
      setSelectionEucKr(null);
      return;
    }
    let cancelled = false;
    void backend
      .decoderPipeline(effectiveSelectionText, [
        { id: "s", enabled: true, kind: "decode", format: "URL (EUC-KR)" },
      ])
      .then((out) => {
        if (cancelled) return;
        if (out && !out.startsWith("[decode ") && out !== effectiveSelectionText) {
          setSelectionEucKr(out);
        } else {
          setSelectionEucKr(null);
        }
      })
      .catch(() => {
        if (!cancelled) setSelectionEucKr(null);
      });
    return () => {
      cancelled = true;
    };
  }, [effectiveSelectionText]);

  React.useEffect(() => {
    return () => {
      if (copyTimerRef.current !== null) {
        window.clearTimeout(copyTimerRef.current);
      }
    };
  }, []);

  const selectionAnalysis = React.useMemo(
    () => (effectiveSelectionText ? analyzeSelection(effectiveSelectionText) : null),
    [effectiveSelectionText],
  );

  const binaryInterp = React.useMemo(
    () =>
      effectiveSelectedBytes && effectiveSelectedBytes.length > 0
        ? interpretBinaryBytes(effectiveSelectedBytes)
        : null,
    [effectiveSelectedBytes],
  );

  const selectionByteCount =
    effectiveSelectedBytes && effectiveSelectedBytes.length > 0
      ? effectiveSelectedBytes.length
      : (selectionAnalysis?.byteLength ?? 0);

  const showSelectionEucKr =
    selectionEucKr !== null &&
    selectionAnalysis !== null &&
    selectionEucKr !== selectionAnalysis.urlUtf8;

  const hasAnySelectionDecode = Boolean(
    selectionAnalysis &&
      (selectionAnalysis.urlUtf8 !== null ||
        showSelectionEucKr ||
        selectionAnalysis.base64Decoded !== null ||
        selectionAnalysis.hexDecoded !== null ||
        selectionAnalysis.unicodeDecoded !== null ||
        selectionAnalysis.jwt !== null),
  );

  const copyValue = React.useCallback(
    (label: string, text: string) => {
      void navigator.clipboard?.writeText(text);
      pushClipboardHistory(text);
      setCopiedField(label);
      if (copyTimerRef.current !== null) {
        window.clearTimeout(copyTimerRef.current);
      }
      copyTimerRef.current = window.setTimeout(() => {
        setCopiedField(null);
        copyTimerRef.current = null;
      }, 1500);
    },
    [pushClipboardHistory],
  );

  const openDrillDownRow = React.useCallback(
    (sectionId: InspectorSectionId, index: number) => {
      const list = getSectionItems(parsed, sectionId);
      const item = list[index];
      if (!item) return;
      setDrillDown({ sectionId, index, isNew: false });
      setDraftName(item[0]);
      setDraftValue(item[1]);
      setDecodeChain(detectInitialDecodeChain(item[1]));
      setSectionFocusIdx((prev) => ({ ...prev, [sectionId]: index }));
    },
    [parsed],
  );

  const openDrillDownNew = React.useCallback((sectionId: InspectorSectionId) => {
    const list = getSectionItems(parsed, sectionId);
    setDrillDown({ sectionId, index: list.length, isNew: true });
    setDraftName("");
    setDraftValue("");
    setDecodeChain([]);
  }, [parsed]);

  const applyRequestMutation = React.useCallback(
    (nextRaw: string) => {
      if (!effectiveOnRequestChange) return;
      selfMutatedRef.current = true;
      effectiveOnRequestChange(nextRaw);
    },
    [effectiveOnRequestChange],
  );

  const handleSectionDeleteRow = React.useCallback(
    (sectionId: InspectorSectionId, index: number) => {
      if (!effectiveEditable || !effectiveOnRequestChange) return;
      const next = mutateSection(effectiveRequestRaw, sectionId, "delete", index);
      applyRequestMutation(next);
      setSectionFocusIdx((prev) => ({
        ...prev,
        [sectionId]: Math.max(0, index - 1),
      }));
    },
    [effectiveEditable, effectiveOnRequestChange, effectiveRequestRaw, applyRequestMutation],
  );

  const handleSectionMoveRow = React.useCallback(
    (sectionId: InspectorSectionId, index: number, delta: number) => {
      if (!effectiveEditable || !effectiveOnRequestChange) return;
      const next = mutateSection(
        effectiveRequestRaw,
        sectionId,
        "move",
        index,
        undefined,
        undefined,
        delta,
      );
      applyRequestMutation(next);
      setSectionFocusIdx((prev) => ({
        ...prev,
        [sectionId]: Math.max(0, index + delta),
      }));
    },
    [effectiveEditable, effectiveOnRequestChange, effectiveRequestRaw, applyRequestMutation],
  );

  const drillItems = drillDown ? getSectionItems(parsed, drillDown.sectionId) : [];
  const drillCurrentOriginal =
    drillDown && !drillDown.isNew ? drillItems[drillDown.index] ?? null : null;
  const drillCanEdit = Boolean(
    drillDown &&
      effectiveEditable &&
      effectiveOnRequestChange &&
      !isReadOnlySection(drillDown.sectionId),
  );
  const drillNameReadOnly = !drillCanEdit || drillDown?.sectionId === "attributes";
  const drillIsDirty = Boolean(
    drillDown &&
      (drillDown.isNew
        ? draftName.trim().length > 0 || draftValue.length > 0
        : drillCurrentOriginal !== null &&
          (draftName !== drillCurrentOriginal[0] || draftValue !== drillCurrentOriginal[1])),
  );

  const decodedChainResult = React.useMemo(
    () =>
      decodeChain.length > 0
        ? applyDecodeChain(draftValue, decodeChain)
        : { text: draftValue },
    [draftValue, decodeChain],
  );

  const drillJwt = React.useMemo(() => {
    if (!drillDown) return null;
    return tryDecodeJwt(decodedChainResult.text) ?? tryDecodeJwt(draftValue);
  }, [drillDown, decodedChainResult.text, draftValue]);

  const handleDecodedTextChange = React.useCallback(
    (nextPlain: string) => {
      if (!drillCanEdit) return;
      const encoded = applyEncodeChain(nextPlain, decodeChain);
      setDraftValue(encoded);
    },
    [drillCanEdit, decodeChain],
  );

  const handleApplyDrillDown = React.useCallback(() => {
    if (!drillDown || !drillCanEdit) return;
    if (drillDown.isNew) {
      if (!draftName.trim()) return;
      const next = mutateSection(
        effectiveRequestRaw,
        drillDown.sectionId,
        "add",
        -1,
        draftName.trim(),
        draftValue,
      );
      applyRequestMutation(next);
      setDrillDown(null);
      return;
    }
    const next = mutateSection(
      effectiveRequestRaw,
      drillDown.sectionId,
      "set",
      drillDown.index,
      draftName,
      draftValue,
    );
    applyRequestMutation(next);
    setDrillDown(null);
  }, [drillDown, drillCanEdit, draftName, draftValue, effectiveRequestRaw, applyRequestMutation]);

  const handleDeleteFromDrillDown = React.useCallback(() => {
    if (!drillDown || !drillCanEdit || drillDown.isNew || drillDown.sectionId === "attributes") {
      return;
    }
    handleSectionDeleteRow(drillDown.sectionId, drillDown.index);
    setDrillDown(null);
  }, [drillDown, drillCanEdit, handleSectionDeleteRow]);

  const hasSelectionContent = Boolean(
    (effectiveSelectedBytes && effectiveSelectedBytes.length > 0) ||
      (selectedText && selectedText.length > 0),
  );

  if (!effectiveRequestRaw && !responseRaw && !hasSelectionContent) {
    return (
      <div className="flex h-full flex-col items-center justify-center gap-2 p-6 text-center">
        <div className="flex h-11 w-11 items-center justify-center rounded-lg border border-border bg-secondary text-muted-foreground">
          <Shield className="h-5 w-5" />
        </div>
        <h3 className="text-sm font-semibold text-foreground">{t("inspector.title")}</h3>
        <p className="max-w-[26ch] text-xs text-muted-foreground">
          {t("editor.noMessage")}
        </p>
      </div>
    );
  }

  /* ---- DRILL-DOWN INLINE EDITOR VIEW ---- */
  if (drillDown) {
    const sectionLabel = t(SECTION_LABEL_KEYS[drillDown.sectionId]);
    const totalCount = drillItems.length;
    const canPrev = !drillDown.isNew && drillDown.index > 0;
    const canNext = !drillDown.isNew && drillDown.index < totalCount - 1;

    return (
      <div className="flex h-full flex-col bg-card">
        {/* Drill-down top navigation bar */}
        <div className="flex shrink-0 items-center justify-between gap-2 border-b border-border bg-background/60 px-2 py-1">
          <Button
            variant="ghost"
            size="xs"
            onClick={() => setDrillDown(null)}
            aria-label={t("common.back")}
          >
            <ArrowLeft className="h-3.5 w-3.5" /> {t("common.back")}
          </Button>
          <div className="flex items-center gap-1">
            <span className="text-xs text-muted-foreground tabular-nums">
              {drillDown.isNew ? t("common.add") : `${drillDown.index + 1} / ${totalCount}`}
            </span>
            <Button
              variant="ghost"
              size="icon-xs"
              disabled={!canPrev}
              onClick={() => canPrev && openDrillDownRow(drillDown.sectionId, drillDown.index - 1)}
              aria-label={t("common.prev")}
              title={t("common.prev")}
            >
              <ChevronLeft className="h-3.5 w-3.5" />
            </Button>
            <Button
              variant="ghost"
              size="icon-xs"
              disabled={!canNext}
              onClick={() => canNext && openDrillDownRow(drillDown.sectionId, drillDown.index + 1)}
              aria-label={t("common.next")}
              title={t("common.next")}
            >
              <ChevronRight className="h-3.5 w-3.5" />
            </Button>
          </div>
        </div>

        {/* Drill-down body */}
        <div className="flex-1 overflow-y-auto p-3 flex flex-col gap-3">
          <div className="flex items-center justify-between gap-2">
            <Badge variant="outline" className="text-xs">
              {sectionLabel}
            </Badge>
            <div className="flex items-center gap-1">
              {drillJwt && (
                <Badge variant="default" className="text-xs">
                  JWT
                </Badge>
              )}
              {copiedField === "drill-raw" && (
                <span role="status" className="text-xs font-medium text-[var(--ok-fg)]">
                  {t("common.copied")}
                </span>
              )}
              <Button
                variant="outline"
                size="icon-xs"
                onClick={() => copyValue("drill-raw", draftValue)}
                aria-label={t("common.copy")}
                title={t("common.copy")}
              >
                {copiedField === "drill-raw" ? (
                  <Check className="h-3.5 w-3.5 text-[var(--ok-fg)]" />
                ) : (
                  <Copy className="h-3.5 w-3.5" />
                )}
              </Button>
              {onSendToDecoder && (
                <Button
                  variant="outline"
                  size="icon-xs"
                  onClick={() => onSendToDecoder(draftValue)}
                  aria-label={t("common.sendToDecoder")}
                  title={t("common.sendToDecoder")}
                >
                  <ArrowUpRight className="h-3.5 w-3.5" />
                </Button>
              )}
            </div>
          </div>

          {/* Name field */}
          <div className="flex flex-col gap-1">
            <label
              htmlFor="inspector-drill-name"
              className="text-xs font-medium text-muted-foreground"
            >
              {t("common.name")}
            </label>
            <Input
              id="inspector-drill-name"
              value={draftName}
              readOnly={drillNameReadOnly}
              disabled={drillNameReadOnly}
              onChange={(e) => setDraftName(e.target.value)}
              placeholder={t("common.name")}
              className="font-mono text-xs"
            />
          </div>

          {/* Raw value field */}
          <div className="flex flex-col gap-1">
            <label
              htmlFor="inspector-drill-value"
              className="text-xs font-medium text-muted-foreground"
            >
              {t("common.value")} ({t("editor.raw")})
            </label>
            <textarea
              id="inspector-drill-value"
              value={draftValue}
              readOnly={!drillCanEdit}
              onChange={(e) => setDraftValue(e.target.value)}
              rows={3}
              spellCheck={false}
              placeholder={`(${t("common.empty")})`}
              className={cn(
                "w-full resize-y rounded-sm border border-input bg-card p-2 font-mono text-xs text-foreground placeholder:text-muted-foreground focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring",
                !drillCanEdit && "bg-muted/50",
              )}
            />
          </div>

          {/* Decoded from chained codec stack */}
          <div className="flex flex-col gap-2 rounded-sm border border-border bg-secondary/30 p-2">
            <div className="flex items-center justify-between gap-2">
              <span className="text-xs font-medium text-foreground">
                {t("inspector.decodedFrom")}
              </span>
              <span className="text-xs text-muted-foreground tabular-nums">
                {decodeChain.length} {decodeChain.length === 1 ? "layer" : "layers"}
              </span>
            </div>

            {decodeChain.map((codec, layerIdx) => (
              <div key={`${codec}-${layerIdx}`} className="flex items-center gap-1">
                <span className="w-5 shrink-0 text-center font-mono text-xs text-muted-foreground tabular-nums">
                  {layerIdx + 1}.
                </span>
                <Select
                  value={codec}
                  onValueChange={(nextVal) =>
                    setDecodeChain((prev) =>
                      prev.map((c, idx) => (idx === layerIdx ? (nextVal as InspectorCodec) : c)),
                    )
                  }
                >
                  <SelectTrigger aria-label={`Decoder layer ${layerIdx + 1}`} className="flex-1">
                    <SelectValue />
                  </SelectTrigger>
                  <SelectContent>
                    {CODEC_OPTIONS.map((opt) => (
                      <SelectItem key={opt.value} value={opt.value}>
                        {opt.label}
                      </SelectItem>
                    ))}
                  </SelectContent>
                </Select>
                <Button
                  variant="ghost"
                  size="icon-xs"
                  onClick={() =>
                    setDecodeChain((prev) => prev.filter((_, idx) => idx !== layerIdx))
                  }
                  aria-label={`Remove decoder layer ${layerIdx + 1}`}
                  title="Remove decoder"
                >
                  <X className="h-3.5 w-3.5" />
                </Button>
              </div>
            ))}

            {/* Add another decoder row */}
            <div className="flex items-center gap-1">
              <Select
                value={pendingCodec}
                onValueChange={(v) => setPendingCodec(v as InspectorCodec)}
              >
                <SelectTrigger aria-label="Choose decoder to add" className="flex-1">
                  <SelectValue />
                </SelectTrigger>
                <SelectContent>
                  {CODEC_OPTIONS.map((opt) => (
                    <SelectItem key={opt.value} value={opt.value}>
                      {opt.label}
                    </SelectItem>
                  ))}
                </SelectContent>
              </Select>
              <Button
                variant="outline"
                size="icon-xs"
                onClick={() => setDecodeChain((prev) => [...prev, pendingCodec])}
                aria-label={t("inspector.addDecoder")}
                title={t("inspector.addDecoder")}
              >
                <Plus className="h-3.5 w-3.5" />
              </Button>
            </div>

            {decodeChain.length > 0 && (
              <div className="flex flex-col gap-1 pt-1">
                <div className="flex items-center justify-between gap-2">
                  <label
                    htmlFor="inspector-drill-decoded"
                    className="text-xs font-medium text-muted-foreground"
                  >
                    Decoded text
                  </label>
                  <Button
                    variant="ghost"
                    size="icon-xs"
                    onClick={() => copyValue("drill-decoded", decodedChainResult.text)}
                    aria-label="Copy decoded text"
                    title="Copy decoded text"
                  >
                    {copiedField === "drill-decoded" ? (
                      <Check className="h-3.5 w-3.5 text-[var(--ok-fg)]" />
                    ) : (
                      <Copy className="h-3.5 w-3.5" />
                    )}
                  </Button>
                </div>

                {decodedChainResult.error && (
                  <p role="alert" className="text-xs text-[var(--err-fg)]">
                    {decodedChainResult.error}
                  </p>
                )}

                <textarea
                  id="inspector-drill-decoded"
                  value={decodedChainResult.text}
                  readOnly={!drillCanEdit || Boolean(decodedChainResult.error)}
                  onChange={(e) => handleDecodedTextChange(e.target.value)}
                  rows={3}
                  spellCheck={false}
                  className={cn(
                    "w-full resize-y rounded-sm border border-input bg-card p-2 font-mono text-xs text-foreground focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring",
                    (!drillCanEdit || decodedChainResult.error) && "bg-muted/50",
                  )}
                />
                {drillCanEdit && !decodedChainResult.error && (
                  <p className="text-xs text-muted-foreground">
                    Editing decoded text re-encodes Value (raw) in reverse chain order.
                  </p>
                )}
              </div>
            )}
          </div>

          {/* Decoded JWT cards */}
          {drillJwt && (
            <div className="flex flex-col gap-2">
              <div className="flex flex-col gap-1">
                <div className="flex items-center justify-between">
                  <span className="text-xs font-medium text-muted-foreground">JWT Header</span>
                  <Button
                    variant="ghost"
                    size="icon-xs"
                    onClick={() => copyValue("jwt-hdr", drillJwt.headerPretty)}
                    aria-label="Copy JWT header JSON"
                    title="Copy JWT header"
                  >
                    {copiedField === "jwt-hdr" ? (
                      <Check className="h-3.5 w-3.5 text-[var(--ok-fg)]" />
                    ) : (
                      <Copy className="h-3.5 w-3.5" />
                    )}
                  </Button>
                </div>
                <pre
                  tabIndex={0}
                  className="max-h-32 overflow-auto rounded-sm border border-border bg-card p-2 font-mono text-xs text-foreground whitespace-pre focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring"
                  dangerouslySetInnerHTML={{ __html: renderHighlightedJsonHtml(drillJwt.headerPretty) }}
                />
              </div>
              <div className="flex flex-col gap-1">
                <div className="flex items-center justify-between">
                  <span className="text-xs font-medium text-muted-foreground">JWT Payload</span>
                  <Button
                    variant="ghost"
                    size="icon-xs"
                    onClick={() => copyValue("jwt-pay", drillJwt.payloadPretty)}
                    aria-label="Copy JWT payload JSON"
                    title="Copy JWT payload"
                  >
                    {copiedField === "jwt-pay" ? (
                      <Check className="h-3.5 w-3.5 text-[var(--ok-fg)]" />
                    ) : (
                      <Copy className="h-3.5 w-3.5" />
                    )}
                  </Button>
                </div>
                <pre
                  tabIndex={0}
                  className="max-h-40 overflow-auto rounded-sm border border-border bg-card p-2 font-mono text-xs text-foreground whitespace-pre focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring"
                  dangerouslySetInnerHTML={{ __html: renderHighlightedJsonHtml(drillJwt.payloadPretty) }}
                />
              </div>
            </div>
          )}
        </div>

        {/* Bottom action bar for editable request items */}
        {drillCanEdit && (
          <div className="flex shrink-0 items-center justify-between gap-2 border-t border-border bg-background/60 p-2">
            <div>
              {!drillDown.isNew && drillDown.sectionId !== "attributes" && (
                <Button
                  variant="outline"
                  size="xs"
                  onClick={handleDeleteFromDrillDown}
                  className="text-[var(--err-fg)] hover:text-[var(--err-fg)]"
                >
                  {t("common.delete")}
                </Button>
              )}
            </div>
            <div className="flex items-center gap-2">
              <Button variant="outline" size="xs" onClick={() => setDrillDown(null)}>
                {t("common.cancel")}
              </Button>
              <Button
                variant="secondary"
                size="xs"
                disabled={
                  drillDown.isNew ? !draftName.trim() : !drillIsDirty
                }
                onClick={handleApplyDrillDown}
              >
                {t("inspector.applyChanges")}
              </Button>
            </div>
          </div>
        )}
      </div>
    );
  }

  /* ---- OVERVIEW SECTION LIST VIEW ---- */
  const renderSelectionCard = () => {
    if (!hasSelectionContent) {
      return (
        <div
          aria-label={t("inspector.selection")}
          className="border-b border-border bg-secondary/30 p-3 text-xs text-muted-foreground"
        >
          <div className="flex items-center justify-between gap-2">
            <span className="font-semibold text-foreground">{t("inspector.selection")}</span>
            <Badge variant="outline" className="font-mono text-xs tabular-nums">
              0 (0x0)
            </Badge>
          </div>
          <p className="mt-1">{t("inspector.emptyHere")}</p>
        </div>
      );
    }

    return (
      <div
        aria-label={t("inspector.selection")}
        className="border-b border-border bg-secondary/40 p-3 flex flex-col gap-2"
      >
        <div className="flex items-start justify-between gap-2">
          <div className="min-w-0 flex-1">
            <div className="flex flex-wrap items-center gap-2">
              <span className="text-xs font-semibold text-foreground">
                {t("inspector.selection")}
              </span>
              <Badge variant="outline" className="font-mono text-xs tabular-nums">
                {selectionByteCount} (0x{selectionByteCount.toString(16)})
              </Badge>
              {binaryInterp && (
                <Badge variant="secondary" className="font-mono text-xs tabular-nums">
                  0x{effectiveSelectedBytesOffset.toString(16).padStart(8, "0")}
                </Badge>
              )}
              {selectionAnalysis?.jwt && (
                <Badge variant="default" className="text-xs">
                  JWT
                </Badge>
              )}
            </div>
          </div>

          <div className="flex shrink-0 items-center gap-1">
            {copiedField === "sel-raw" && (
              <span role="status" className="text-xs font-medium text-[var(--ok-fg)]">
                {t("common.copied")}
              </span>
            )}
            <Button
              variant="outline"
              size="icon-xs"
              onClick={() => copyValue("sel-raw", effectiveSelectionText)}
              aria-label={t("common.copy")}
              title={t("common.copy")}
            >
              {copiedField === "sel-raw" ? (
                <Check className="h-3.5 w-3.5 text-[var(--ok-fg)]" />
              ) : (
                <Copy className="h-3.5 w-3.5" />
              )}
            </Button>
            {onSendToDecoder && (
              <Button
                variant="outline"
                size="xs"
                onClick={() => onSendToDecoder(effectiveSelectionText)}
                title={t("common.sendToDecoder")}
              >
                {t("nav.decoder")}
                <ArrowUpRight className="h-3.5 w-3.5" />
              </Button>
            )}
          </div>
        </div>

        <div className="flex flex-col gap-1">
          <pre
            tabIndex={0}
            className="max-h-20 overflow-auto rounded-sm border border-border bg-card p-2 font-mono text-xs text-foreground whitespace-pre-wrap break-all focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring"
          >
            {effectiveSelectionText || "(non-printable bytes)"}
          </pre>
        </div>

        {/* Binary / Hex numeric interpretations when selectedBytes has bytes */}
        {binaryInterp && (
          <div className="flex flex-col gap-2 rounded-sm border border-border bg-card p-2">
            <div className="flex items-center justify-between gap-2">
              <span className="text-xs font-medium text-muted-foreground">
                {t("inspector.binaryInterpretations")}
              </span>
              <Button
                variant="ghost"
                size="icon-xs"
                onClick={() => copyValue("sel-bin-hex", binaryInterp.hexFull)}
                aria-label="Copy selected hex bytes"
                title="Copy hex bytes"
              >
                {copiedField === "sel-bin-hex" ? (
                  <Check className="h-3.5 w-3.5 text-[var(--ok-fg)]" />
                ) : (
                  <Copy className="h-3.5 w-3.5" />
                )}
              </Button>
            </div>

            <div className="grid grid-cols-2 gap-x-2 gap-y-1 font-mono text-xs tabular-nums">
              <div className="flex justify-between gap-1">
                <span className="text-muted-foreground">Int8</span>
                <span className="text-foreground">{binaryInterp.int8}</span>
              </div>
              <div className="flex justify-between gap-1">
                <span className="text-muted-foreground">UInt8</span>
                <span className="text-foreground">{binaryInterp.uint8}</span>
              </div>
              {binaryInterp.int16BE !== null && (
                <>
                  <div className="flex justify-between gap-1">
                    <span className="text-muted-foreground">Int16 BE</span>
                    <span className="text-foreground">{binaryInterp.int16BE}</span>
                  </div>
                  <div className="flex justify-between gap-1">
                    <span className="text-muted-foreground">Int16 LE</span>
                    <span className="text-foreground">{binaryInterp.int16LE}</span>
                  </div>
                  <div className="flex justify-between gap-1">
                    <span className="text-muted-foreground">UInt16 BE</span>
                    <span className="text-foreground">{binaryInterp.uint16BE}</span>
                  </div>
                  <div className="flex justify-between gap-1">
                    <span className="text-muted-foreground">UInt16 LE</span>
                    <span className="text-foreground">{binaryInterp.uint16LE}</span>
                  </div>
                </>
              )}
              {binaryInterp.int32BE !== null && (
                <>
                  <div className="flex justify-between gap-1">
                    <span className="text-muted-foreground">Int32 BE</span>
                    <span className="text-foreground">{binaryInterp.int32BE}</span>
                  </div>
                  <div className="flex justify-between gap-1">
                    <span className="text-muted-foreground">Int32 LE</span>
                    <span className="text-foreground">{binaryInterp.int32LE}</span>
                  </div>
                  <div className="flex justify-between gap-1">
                    <span className="text-muted-foreground">UInt32 BE</span>
                    <span className="text-foreground">{binaryInterp.uint32BE}</span>
                  </div>
                  <div className="flex justify-between gap-1">
                    <span className="text-muted-foreground">UInt32 LE</span>
                    <span className="text-foreground">{binaryInterp.uint32LE}</span>
                  </div>
                </>
              )}
            </div>

            <div className="border-t border-border/60 pt-1">
              <span className="text-xs text-muted-foreground">Hex</span>
              <pre className="mt-1 max-h-16 overflow-auto font-mono text-xs text-foreground whitespace-pre-wrap break-all tabular-nums">
                {binaryInterp.hexPreview}
              </pre>
            </div>
          </div>
        )}

        {selectionAnalysis && selectionAnalysis.urlUtf8 !== null && (
          <div className="flex flex-col gap-1">
            <div className="flex items-center justify-between">
              <span className="text-xs font-medium text-muted-foreground">
                URL decoded (UTF-8)
              </span>
              <Button
                variant="ghost"
                size="icon-xs"
                onClick={() => copyValue("sel-url-utf8", selectionAnalysis.urlUtf8!)}
                aria-label="Copy URL decoded UTF-8 value"
                title="Copy decoded text"
              >
                {copiedField === "sel-url-utf8" ? (
                  <Check className="h-3.5 w-3.5 text-[var(--ok-fg)]" />
                ) : (
                  <Copy className="h-3.5 w-3.5" />
                )}
              </Button>
            </div>
            <pre
              tabIndex={0}
              className="max-h-24 overflow-auto rounded-sm border border-border bg-card p-2 font-mono text-xs text-foreground whitespace-pre-wrap break-all focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring"
            >
              {selectionAnalysis.urlUtf8}
            </pre>
          </div>
        )}

        {showSelectionEucKr && selectionEucKr !== null && (
          <div className="flex flex-col gap-1">
            <div className="flex items-center justify-between">
              <span className="text-xs font-medium text-muted-foreground">
                URL decoded (EUC-KR)
              </span>
              <Button
                variant="ghost"
                size="icon-xs"
                onClick={() => copyValue("sel-url-euckr", selectionEucKr)}
                aria-label="Copy URL decoded EUC-KR value"
                title="Copy EUC-KR decoded text"
              >
                {copiedField === "sel-url-euckr" ? (
                  <Check className="h-3.5 w-3.5 text-[var(--ok-fg)]" />
                ) : (
                  <Copy className="h-3.5 w-3.5" />
                )}
              </Button>
            </div>
            <pre
              tabIndex={0}
              className="max-h-24 overflow-auto rounded-sm border border-border bg-card p-2 font-mono text-xs text-foreground whitespace-pre-wrap break-all focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring"
            >
              {selectionEucKr}
            </pre>
          </div>
        )}

        {selectionAnalysis && selectionAnalysis.base64Decoded !== null && (
          <div className="flex flex-col gap-1">
            <div className="flex items-center justify-between">
              <span className="text-xs font-medium text-muted-foreground">
                {selectionAnalysis.base64Decoded.label}
              </span>
              <Button
                variant="ghost"
                size="icon-xs"
                onClick={() => copyValue("sel-b64", selectionAnalysis.base64Decoded!.text)}
                aria-label="Copy Base64 decoded selection"
                title="Copy Base64 decoded text"
              >
                {copiedField === "sel-b64" ? (
                  <Check className="h-3.5 w-3.5 text-[var(--ok-fg)]" />
                ) : (
                  <Copy className="h-3.5 w-3.5" />
                )}
              </Button>
            </div>
            <pre
              tabIndex={0}
              className="max-h-28 overflow-auto rounded-sm border border-border bg-card p-2 font-mono text-xs text-foreground whitespace-pre-wrap break-all focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring"
            >
              {selectionAnalysis.base64Decoded.text}
            </pre>
          </div>
        )}

        {selectionAnalysis && selectionAnalysis.hexDecoded !== null && (
          <div className="flex flex-col gap-1">
            <div className="flex items-center justify-between">
              <span className="text-xs font-medium text-muted-foreground">ASCII Hex decoded</span>
              <Button
                variant="ghost"
                size="icon-xs"
                onClick={() => copyValue("sel-hex", selectionAnalysis.hexDecoded!)}
                aria-label="Copy ASCII Hex decoded selection"
                title="Copy Hex decoded text"
              >
                {copiedField === "sel-hex" ? (
                  <Check className="h-3.5 w-3.5 text-[var(--ok-fg)]" />
                ) : (
                  <Copy className="h-3.5 w-3.5" />
                )}
              </Button>
            </div>
            <pre
              tabIndex={0}
              className="max-h-24 overflow-auto rounded-sm border border-border bg-card p-2 font-mono text-xs text-foreground whitespace-pre-wrap break-all focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring"
            >
              {selectionAnalysis.hexDecoded}
            </pre>
          </div>
        )}

        {selectionAnalysis && selectionAnalysis.unicodeDecoded !== null && (
          <div className="flex flex-col gap-1">
            <div className="flex items-center justify-between">
              <span className="text-xs font-medium text-muted-foreground">Unicode decoded</span>
              <Button
                variant="ghost"
                size="icon-xs"
                onClick={() => copyValue("sel-unicode", selectionAnalysis.unicodeDecoded!)}
                aria-label="Copy Unicode decoded selection"
                title="Copy Unicode decoded text"
              >
                {copiedField === "sel-unicode" ? (
                  <Check className="h-3.5 w-3.5 text-[var(--ok-fg)]" />
                ) : (
                  <Copy className="h-3.5 w-3.5" />
                )}
              </Button>
            </div>
            <pre
              tabIndex={0}
              className="max-h-24 overflow-auto rounded-sm border border-border bg-card p-2 font-mono text-xs text-foreground whitespace-pre-wrap break-all focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring"
            >
              {selectionAnalysis.unicodeDecoded}
            </pre>
          </div>
        )}

        {selectionAnalysis?.jwt && (
          <div className="flex flex-col gap-2">
            <div className="flex flex-col gap-1">
              <div className="flex items-center justify-between">
                <span className="text-xs font-medium text-muted-foreground">JWT Header</span>
                <Button
                  variant="ghost"
                  size="icon-xs"
                  onClick={() => copyValue("sel-jwt-hdr", selectionAnalysis.jwt!.headerPretty)}
                  aria-label="Copy selection JWT header JSON"
                  title="Copy JWT header"
                >
                  {copiedField === "sel-jwt-hdr" ? (
                    <Check className="h-3.5 w-3.5 text-[var(--ok-fg)]" />
                  ) : (
                    <Copy className="h-3.5 w-3.5" />
                  )}
                </Button>
              </div>
              <pre
                tabIndex={0}
                className="max-h-32 overflow-auto rounded-sm border border-border bg-card p-2 font-mono text-xs text-foreground whitespace-pre focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring"
                dangerouslySetInnerHTML={{
                  __html: renderHighlightedJsonHtml(selectionAnalysis.jwt.headerPretty),
                }}
              />
            </div>
            <div className="flex flex-col gap-1">
              <div className="flex items-center justify-between">
                <span className="text-xs font-medium text-muted-foreground">JWT Payload</span>
                <Button
                  variant="ghost"
                  size="icon-xs"
                  onClick={() => copyValue("sel-jwt-pay", selectionAnalysis.jwt!.payloadPretty)}
                  aria-label="Copy selection JWT payload JSON"
                  title="Copy JWT payload"
                >
                  {copiedField === "sel-jwt-pay" ? (
                    <Check className="h-3.5 w-3.5 text-[var(--ok-fg)]" />
                  ) : (
                    <Copy className="h-3.5 w-3.5" />
                  )}
                </Button>
              </div>
              <pre
                tabIndex={0}
                className="max-h-40 overflow-auto rounded-sm border border-border bg-card p-2 font-mono text-xs text-foreground whitespace-pre focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring"
                dangerouslySetInnerHTML={{
                  __html: renderHighlightedJsonHtml(selectionAnalysis.jwt.payloadPretty),
                }}
              />
            </div>
          </div>
        )}

        {!hasAnySelectionDecode && !binaryInterp && (
          <p className="text-xs text-muted-foreground">No encoded representation detected.</p>
        )}
      </div>
    );
  };

  const isHostedInDock = expandNonce !== undefined || collapseNonce !== undefined;

  return (
    <div className="flex flex-col">
      {/* Compact Inspector control header (suppress duplicate Expand/Collapse when hosted inside RightRailDock) */}
      <div className="flex h-8 shrink-0 items-center justify-between gap-2 border-b border-border bg-[var(--chrome)]/70 px-2">
        <span className="text-xs font-medium text-muted-foreground">
          {effectiveEditable ? t("inspector.editable") : t("inspector.readOnly")}
        </span>
        <div className="flex items-center gap-1">
          {onDockSideChange && (
            <>
              <Button
                variant={dockSide === "left" ? "secondary" : "ghost"}
                size="icon-xs"
                onClick={() => onDockSideChange("left")}
                aria-label="Dock Inspector left"
                title="Dock left"
              >
                <PanelLeft className="h-3.5 w-3.5" />
              </Button>
              <Button
                variant={dockSide === "right" ? "secondary" : "ghost"}
                size="icon-xs"
                onClick={() => onDockSideChange("right")}
                aria-label="Dock Inspector right"
                title="Dock right"
              >
                <PanelRight className="h-3.5 w-3.5" />
              </Button>
            </>
          )}
          {!isHostedInDock && (
            <>
              <Button
                variant="ghost"
                size="icon-xs"
                onClick={() => setInternalExpandNonce((n) => n + 1)}
                aria-label={t("inspector.expandAll")}
                title={t("inspector.expandAll")}
              >
                <ChevronsUpDown className="h-3.5 w-3.5" />
              </Button>
              <Button
                variant="ghost"
                size="icon-xs"
                onClick={() => setInternalCollapseNonce((n) => n + 1)}
                aria-label={t("inspector.collapseAll")}
                title={t("inspector.collapseAll")}
              >
                <ChevronsDownUp className="h-3.5 w-3.5" />
              </Button>
            </>
          )}
          {onClose && (
            <Button
              variant="ghost"
              size="icon-xs"
              onClick={onClose}
              aria-label={t("common.close")}
              title={t("common.close")}
            >
              <X className="h-3.5 w-3.5" />
            </Button>
          )}
        </div>
      </div>

      {/* Widgets rendered in prefs.inspectorWidgets order */}
      {prefs.inspectorWidgets.map((widget) => {
        if (!widget.visible) return null;

        if (widget.id === "selection") {
          if (!hasSelectionContent && !widget.showWhenEmpty) return null;
          return <React.Fragment key={widget.id}>{renderSelectionCard()}</React.Fragment>;
        }

        const sectionId = widget.id as InspectorSectionId;
        if (!(sectionId in SECTION_LABEL_KEYS)) return null;

        const items = getSectionItems(parsed, sectionId);
        if (items.length === 0 && !widget.showWhenEmpty) return null;

        return (
          <InspectorSectionTable
            key={widget.id}
            sectionId={sectionId}
            title={t(SECTION_LABEL_KEYS[sectionId])}
            items={items}
            defaultOpen={widget.autoExpand && (items.length > 0 || sectionId === "attributes")}
            expandNonce={combinedExpandNonce}
            collapseNonce={combinedCollapseNonce}
            editable={effectiveEditable}
            selectedIdx={sectionFocusIdx[sectionId] ?? -1}
            onFocusIndex={(idx) =>
              setSectionFocusIdx((prev) => ({ ...prev, [sectionId]: idx }))
            }
            onOpenRow={(idx) => openDrillDownRow(sectionId, idx)}
            onAddRow={() => openDrillDownNew(sectionId)}
            onDeleteRow={(idx) => handleSectionDeleteRow(sectionId, idx)}
            onMoveRow={(idx, delta) => handleSectionMoveRow(sectionId, idx, delta)}
          />
        );
      })}
    </div>
  );
}

interface NotesPanelProps {
  notes: string;
  onChange: (next: string) => void;
}

export function NotesPanel({ notes, onChange }: NotesPanelProps) {
  const { pushClipboardHistory } = usePreferences();
  const { t } = useI18n();
  const textareaRef = React.useRef<HTMLTextAreaElement | null>(null);
  const [copied, setCopied] = React.useState(false);
  const copyTimerRef = React.useRef<number | null>(null);

  React.useEffect(() => {
    return () => {
      if (copyTimerRef.current !== null) window.clearTimeout(copyTimerRef.current);
    };
  }, []);

  const applyFormat = React.useCallback(
    (kind: "h2" | "bold" | "italic" | "strike" | "bullets" | "numbers" | "link") => {
      const el = textareaRef.current;
      const start = el?.selectionStart ?? notes.length;
      const end = el?.selectionEnd ?? notes.length;
      const selected = notes.slice(start, end);

      let replacement = selected;
      let cursorOffsetStart = start;
      let cursorOffsetEnd = end;

      if (kind === "h2") {
        const prefix = start > 0 && notes[start - 1] !== "\n" ? "\n## " : "## ";
        const text = selected || "Heading";
        replacement = `${prefix}${text}`;
        cursorOffsetStart = start + prefix.length;
        cursorOffsetEnd = cursorOffsetStart + text.length;
      } else if (kind === "bold") {
        const text = selected || "bold";
        replacement = `**${text}**`;
        cursorOffsetStart = start + 2;
        cursorOffsetEnd = cursorOffsetStart + text.length;
      } else if (kind === "italic") {
        const text = selected || "italic";
        replacement = `*${text}*`;
        cursorOffsetStart = start + 1;
        cursorOffsetEnd = cursorOffsetStart + text.length;
      } else if (kind === "strike") {
        const text = selected || "strikethrough";
        replacement = `~~${text}~~`;
        cursorOffsetStart = start + 2;
        cursorOffsetEnd = cursorOffsetStart + text.length;
      } else if (kind === "bullets") {
        const lines = (selected || "Item").split("\n");
        const prefix = start > 0 && notes[start - 1] !== "\n" ? "\n" : "";
        replacement = `${prefix}${lines.map((l) => `- ${l}`).join("\n")}`;
        cursorOffsetStart = start + replacement.length;
        cursorOffsetEnd = cursorOffsetStart;
      } else if (kind === "numbers") {
        const lines = (selected || "Item").split("\n");
        const prefix = start > 0 && notes[start - 1] !== "\n" ? "\n" : "";
        replacement = `${prefix}${lines.map((l, i) => `${i + 1}. ${l}`).join("\n")}`;
        cursorOffsetStart = start + replacement.length;
        cursorOffsetEnd = cursorOffsetStart;
      } else if (kind === "link") {
        const label = selected || "link";
        replacement = `[${label}](https://)`;
        cursorOffsetStart = start + label.length + 3;
        cursorOffsetEnd = start + replacement.length - 1;
      }

      const next = `${notes.slice(0, start)}${replacement}${notes.slice(end)}`;
      onChange(next);
      window.requestAnimationFrame(() => {
        if (!textareaRef.current) return;
        textareaRef.current.focus();
        textareaRef.current.setSelectionRange(cursorOffsetStart, cursorOffsetEnd);
      });
    },
    [notes, onChange],
  );

  const handleCopyNotes = React.useCallback(() => {
    if (!notes) return;
    void navigator.clipboard?.writeText(notes);
    pushClipboardHistory(notes);
    setCopied(true);
    if (copyTimerRef.current !== null) window.clearTimeout(copyTimerRef.current);
    copyTimerRef.current = window.setTimeout(() => {
      setCopied(false);
      copyTimerRef.current = null;
    }, 1500);
  }, [notes, pushClipboardHistory]);

  return (
    <div className="flex h-full flex-col gap-2 p-3">
      <p className="text-xs text-muted-foreground">
        Notes are attached to the selected exchange and saved with the project.
      </p>

      {/* Markdown formatting toolbar */}
      <div
        role="toolbar"
        aria-label="Notes formatting toolbar"
        className="flex flex-wrap items-center gap-1 rounded-sm border border-border bg-muted/40 p-1"
      >
        <Button
          variant="ghost"
          size="icon-xs"
          onClick={() => applyFormat("h2")}
          aria-label="Heading 2"
          title="Heading 2"
        >
          <Heading2 className="h-3.5 w-3.5" />
        </Button>
        <Button
          variant="ghost"
          size="icon-xs"
          onClick={() => applyFormat("bold")}
          aria-label="Bold"
          title="Bold"
        >
          <Bold className="h-3.5 w-3.5" />
        </Button>
        <Button
          variant="ghost"
          size="icon-xs"
          onClick={() => applyFormat("italic")}
          aria-label="Italic"
          title="Italic"
        >
          <Italic className="h-3.5 w-3.5" />
        </Button>
        <Button
          variant="ghost"
          size="icon-xs"
          onClick={() => applyFormat("strike")}
          aria-label="Strikethrough"
          title="Strikethrough"
        >
          <Strikethrough className="h-3.5 w-3.5" />
        </Button>
        <Button
          variant="ghost"
          size="icon-xs"
          onClick={() => applyFormat("bullets")}
          aria-label="Bulleted list"
          title="Bullets"
        >
          <List className="h-3.5 w-3.5" />
        </Button>
        <Button
          variant="ghost"
          size="icon-xs"
          onClick={() => applyFormat("numbers")}
          aria-label="Numbered list"
          title="Numbers"
        >
          <ListOrdered className="h-3.5 w-3.5" />
        </Button>
        <Button
          variant="ghost"
          size="icon-xs"
          onClick={() => applyFormat("link")}
          aria-label="Insert link"
          title="Link"
        >
          <Link2 className="h-3.5 w-3.5" />
        </Button>
        <div className="ml-auto">
          <Button
            variant="ghost"
            size="icon-xs"
            disabled={!notes}
            onClick={handleCopyNotes}
            aria-label={t("common.copy")}
            title={copied ? t("common.copied") : t("common.copy")}
          >
            {copied ? (
              <Check className="h-3.5 w-3.5 text-[var(--ok-fg)]" />
            ) : (
              <Copy className="h-3.5 w-3.5" />
            )}
          </Button>
        </div>
      </div>

      <textarea
        ref={textareaRef}
        value={notes}
        onChange={(e) => onChange(e.target.value)}
        placeholder={t("inspector.notes")}
        aria-label={t("inspector.notes")}
        className="min-h-[180px] flex-1 resize-none rounded-sm border border-input bg-background p-2 text-xs text-foreground placeholder:text-muted-foreground focus:outline-none focus:ring-2 focus:ring-ring"
      />
    </div>
  );
}

const RHAI_SNIPPETS: { id: string; label: string; code: string }[] = [
  {
    id: "inspect-headers",
    label: "Inspect headers",
    code: [
      "// Inspect request method, path, and key headers",
      'utilities.log(request.method() + " " + request.path());',
      'utilities.log("Host: " + request.header("Host"));',
      'utilities.log("Content-Type: " + request.header("Content-Type"));',
      'utilities.log("Cookie: " + request.header("Cookie"));',
      "if rr.has_response() {",
      '    utilities.log("Response status: " + response.status_code());',
      "}",
    ].join("\n"),
  },
  {
    id: "log-json-body",
    label: "Log JSON body",
    code: [
      "// Log request and response body contents",
      "let body = request.body_text();",
      "if body.len() > 0 {",
      '    utilities.log("Request body (" + body.len() + " bytes):");',
      "    utilities.log(body);",
      "} else {",
      '    utilities.log("Request body is empty.");',
      "}",
      "if rr.has_response() {",
      '    utilities.log("Response (" + response.mime_type() + "):");',
      "    utilities.log(response.body_text());",
      "}",
    ].join("\n"),
  },
  {
    id: "inject-header",
    label: "Inject custom header",
    code: [
      "// Inject a custom header and return the updated request",
      'let updated = request.with_header("X-RustSuite-Test", "1");',
      "rr.set_request(updated);",
      'utilities.log("Staged request with X-RustSuite-Test: 1");',
    ].join("\n"),
  },
];

export interface CustomActionsPanelProps {
  host?: string;
  port?: number;
  secure?: boolean;
  requestRaw?: string;
  responseRaw?: string;
  onApplyRequest?: (next: string) => void;
  onRunScript?: (script: string) => void;
}

export function CustomActionsPanel({
  host,
  port,
  secure,
  requestRaw,
  responseRaw,
  onApplyRequest,
  onRunScript,
}: CustomActionsPanelProps) {
  const { t } = useI18n();
  const [script, setScript] = React.useState(RHAI_SNIPPETS[0].code);
  const [running, setRunning] = React.useState(false);
  const [result, setResult] = React.useState<RunScriptResponse | null>(null);
  const [invokeError, setInvokeError] = React.useState<string | null>(null);
  const [applied, setApplied] = React.useState(false);

  const handleRun = React.useCallback(async () => {
    setRunning(true);
    setInvokeError(null);
    setApplied(false);
    try {
      onRunScript?.(script);
      const effectiveSecure = secure ?? true;
      const res = await backend.runCustomAction({
        host: host || "127.0.0.1",
        port: port ?? (effectiveSecure ? 443 : 80),
        secure: effectiveSecure,
        requestRaw: requestRaw ?? "",
        responseRaw: responseRaw || undefined,
        script,
      });
      setResult(res);
    } catch (err) {
      setResult(null);
      setInvokeError(err instanceof Error ? err.message : String(err));
    } finally {
      setRunning(false);
    }
  }, [host, port, secure, requestRaw, responseRaw, script, onRunScript]);

  const statusUpper = (result?.status ?? "").toUpperCase();
  const isOk = statusUpper === "OK";
  const isTimeout = statusUpper === "TIMEOUT";

  return (
    <div className="flex h-full flex-col gap-2 p-3">
      <div className="flex items-center justify-between gap-2">
        <span className="text-xs font-medium text-muted-foreground">
          {t("inspector.customActions")}
        </span>
        <Button
          variant="secondary"
          size="xs"
          disabled={running || !script.trim()}
          onClick={() => void handleRun()}
        >
          <Play className="h-3.5 w-3.5" /> {running ? t("common.running") : "Run"}
        </Button>
      </div>

      <div className="flex flex-wrap items-center gap-1">
        {RHAI_SNIPPETS.map((snippet) => (
          <Button
            key={snippet.id}
            variant="outline"
            size="xs"
            onClick={() => {
              setScript(snippet.code);
              setApplied(false);
            }}
          >
            {snippet.label}
          </Button>
        ))}
      </div>

      <textarea
        value={script}
        onChange={(e) => setScript(e.target.value)}
        spellCheck={false}
        aria-label="Custom action Rhai script"
        className="h-40 resize-none rounded-sm border border-input bg-background p-2 font-mono text-xs text-foreground focus:outline-none focus:ring-2 focus:ring-ring"
      />

      <div className="flex flex-1 min-h-0 flex-col gap-2">
        {result && (
          <div className="flex items-center justify-between rounded-sm border border-border bg-secondary/40 px-2 py-1 text-xs">
            <span
              className={cn(
                "inline-flex items-center gap-1 font-semibold",
                isOk
                  ? "text-[var(--ok-fg)]"
                  : isTimeout
                    ? "text-[var(--warn-fg)]"
                    : "text-[var(--err-fg)]",
              )}
            >
              {isOk ? (
                <CheckCircle2 className="h-3.5 w-3.5" />
              ) : isTimeout ? (
                <Clock className="h-3.5 w-3.5" />
              ) : (
                <AlertCircle className="h-3.5 w-3.5" />
              )}
              {statusUpper || "DONE"}
            </span>
            <span className="font-mono text-muted-foreground tabular-nums">
              {result.millis} ms
            </span>
          </div>
        )}

        {(invokeError || result?.error) && (
          <div
            role="alert"
            className="flex items-start gap-2 rounded-sm border border-[var(--err-border)] bg-[var(--err-bg)] p-2 font-mono text-xs text-[var(--err-fg)] break-words"
          >
            <AlertCircle className="mt-0.5 h-3.5 w-3.5 shrink-0" />
            <span>{invokeError || result?.error}</span>
          </div>
        )}

        {result?.newRequest && (
          <div className="flex items-center justify-between gap-2 rounded-sm border border-border bg-secondary/50 px-2 py-1">
            <span className="inline-flex items-center gap-1 text-xs font-medium text-foreground">
              <Sparkles className="h-3.5 w-3.5 text-muted-foreground" />
              Modified request ready
            </span>
            <Button
              variant="secondary"
              size="xs"
              disabled={!onApplyRequest}
              onClick={() => {
                if (result.newRequest && onApplyRequest) {
                  onApplyRequest(result.newRequest);
                  setApplied(true);
                }
              }}
            >
              {applied ? (
                <>
                  <Check className="h-3.5 w-3.5" /> {t("common.apply")}
                </>
              ) : (
                t("inspector.applyChanges")
              )}
            </Button>
          </div>
        )}

        <div
          tabIndex={0}
          role="region"
          aria-label="Custom action output"
          className="min-h-[88px] flex-1 overflow-auto rounded-sm border border-border bg-background/60 p-2 font-mono text-xs text-foreground focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring"
        >
          {!result && !invokeError ? (
            <span className="text-muted-foreground">
              Ready. Select a snippet or write a Rhai script, then click Run.
            </span>
          ) : result && result.log.length > 0 ? (
            <div className="flex flex-col gap-1">
              {result.log.map((line, i) => (
                <div key={i} className="whitespace-pre-wrap break-all">
                  {line}
                </div>
              ))}
            </div>
          ) : (
            <span className="text-muted-foreground">(no log output)</span>
          )}
        </div>
      </div>
    </div>
  );
}
