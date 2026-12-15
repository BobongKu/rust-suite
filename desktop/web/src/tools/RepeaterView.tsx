import * as React from "react";
import * as PopoverPrimitive from "@radix-ui/react-popover";
import {
  ArrowLeftRight,
  Braces,
  Check,
  ChevronDown,
  ChevronLeft,
  ChevronRight,
  ClipboardPaste,
  Copy,
  FileCode2,
  FolderPlus,
  HelpCircle,
  History,
  Layers,
  Link2,
  Pencil,
  Plus,
  RotateCcw,
  Search,
  Send,
  Settings,
  Shield,
  SlidersHorizontal,
  StickyNote,
  Undo2,
  X,
  Zap,
} from "lucide-react";
import { cn } from "@/lib/utils";
import { useI18n } from "@/lib/i18n";
import { formatShortcut } from "@/lib/platform";
import { SUPPORTED_CHARSETS, usePreferences } from "@/lib/preferences";
import { Button } from "@/components/ui/button";
import { Badge } from "@/components/ui/badge";
import { Input } from "@/components/ui/input";
import { Switch } from "@/components/ui/switch";
import { Dialog, DialogContent, DialogDescription, DialogTitle } from "@/components/ui/dialog";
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
import { MessagePair } from "@/components/workbench/MessagePair";
import type { MessageContextActions } from "@/components/workbench/MessageViewer";
import { RightRailDock } from "@/components/workbench/RightRailDock";
import {
  CustomActionsPanel,
  InspectorPanel,
  NotesPanel,
} from "@/components/workbench/InspectorPanel";
import { backend } from "@/bridge/client";
import type { HighlightColor, RepeaterSendOptionsDto } from "@/bridge/types";

export type RepeaterRedirectMode = "never" | "on_site" | "in_scope" | "always";

export interface RepeaterHistoryItem {
  req: string;
  resp: string;
  method?: string;
  path?: string;
  statusCode?: number;
  bytes?: number;
  elapsedMs?: number;
  protocol?: string;
  detectedCharset?: string;
  rawResponseBase64?: string;
  error?: string;
}

export interface RepeaterTabModel {
  id: string;
  title: string;
  host: string;
  port: number;
  secure: boolean;
  http2: boolean;
  requestRaw: string;
  responseRaw: string;
  notes: string;
  statusLine: string;
  history: RepeaterHistoryItem[];
  historyIdx: number;
  redirectMode?: RepeaterRedirectMode;
  cookiesInRedirects?: boolean;
  enforceProtocol?: boolean;
  updateContentLength?: boolean;
  unpackGzip?: boolean;
  normalizeLineEndings?: boolean;
  keepAlive?: boolean;
  reuseH2?: boolean;
  h2StripConnection?: boolean;
  alpnOverride?: boolean;
  streamingTimeoutMs?: number | null;
  overrideSni?: boolean;
  sniOverride?: string;
  requestCharset?: string;
  detectedCharset?: string;
  rawResponseBase64?: string;
  lastResponseBytes?: number;
  lastElapsedMs?: number;
  groupName?: string;
  groupColor?: HighlightColor;
}

interface RepeaterViewProps {
  tabs: RepeaterTabModel[];
  activeId: string;
  onSelectTab: (id: string) => void;
  onAddTab: () => void;
  onCloseTab: (id: string) => void;
  onUpdateTab: (id: string, patch: Partial<RepeaterTabModel>) => void;
  onOpenSettings: (page: string) => void;
  makeContextActions?: (entry: {
    host: string;
    port: number;
    secure: boolean;
    protocol: string;
    requestRaw: string;
    responseRaw: string;
    notes: string;
  }) => MessageContextActions;
}

const REDIRECT_MODE_OPTIONS: { value: RepeaterRedirectMode; label: string; shortLabel: string }[] = [
  { value: "never", label: "Never", shortLabel: "Never" },
  { value: "on_site", label: "On-site only", shortLabel: "On-site" },
  { value: "in_scope", label: "In-scope only", shortLabel: "In-scope" },
  { value: "always", label: "Always", shortLabel: "Always" },
];

const REQUEST_CHARSET_OPTIONS: { value: string; label: string }[] = [
  { value: "UTF-8", label: "UTF-8" },
  { value: "EUC-KR", label: "EUC-KR (Korean)" },
  { value: "ISO-8859-1", label: "ISO-8859-1" },
];

const GROUP_COLOR_TOKENS: { color: HighlightColor; label: string; cssVar: string }[] = [
  { color: "blue", label: "Blue", cssVar: "var(--hl-blue)" },
  { color: "green", label: "Green", cssVar: "var(--hl-green)" },
  { color: "orange", label: "Orange", cssVar: "var(--hl-orange)" },
  { color: "red", label: "Red", cssVar: "var(--hl-red)" },
  { color: "yellow", label: "Yellow", cssVar: "var(--hl-yellow)" },
  { color: "cyan", label: "Cyan", cssVar: "var(--hl-cyan)" },
  { color: "pink", label: "Pink", cssVar: "var(--hl-pink)" },
  { color: "magenta", label: "Magenta", cssVar: "var(--hl-magenta)" },
  { color: "gray", label: "Gray", cssVar: "var(--hl-gray)" },
];

const PRESET_GROUPS: { name: string; color: HighlightColor }[] = [
  { name: "Auth", color: "blue" },
  { name: "API", color: "green" },
  { name: "Admin", color: "red" },
  { name: "Recon", color: "cyan" },
  { name: "Bypass", color: "orange" },
];

const MULTIPART_BOUNDARY = "----RustSuiteBoundary";

function groupBgToken(color?: HighlightColor): string {
  const found = GROUP_COLOR_TOKENS.find((c) => c.color === color);
  return found ? found.cssVar : "var(--hl-blue)";
}

interface NormalizedSendOptions {
  updateContentLength: boolean;
  unpackCompressed: boolean;
  followRedirects: RepeaterRedirectMode;
  processCookies: boolean;
  enforceProtocol: boolean;
  normalizeCrlf: boolean;
  reuseH1: boolean;
  reuseH2: boolean;
  stripConnectionH2: boolean;
  alpnOverride: boolean;
  timeoutMs: number | null;
  requestCharset: string;
}

function getTabSendOptions(
  tab: RepeaterTabModel,
  defaultCharset = "UTF-8",
): NormalizedSendOptions {
  return {
    updateContentLength: tab.updateContentLength ?? true,
    unpackCompressed: tab.unpackGzip ?? true,
    followRedirects: tab.redirectMode ?? "never",
    processCookies: tab.cookiesInRedirects ?? true,
    enforceProtocol: tab.enforceProtocol ?? false,
    normalizeCrlf: tab.normalizeLineEndings ?? true,
    reuseH1: tab.keepAlive ?? false,
    reuseH2: tab.reuseH2 ?? true,
    stripConnectionH2: tab.h2StripConnection ?? true,
    alpnOverride: tab.alpnOverride ?? false,
    timeoutMs: tab.streamingTimeoutMs ?? null,
    requestCharset: tab.requestCharset ?? defaultCharset,
  };
}

function parseHostHeader(rawRequest: string): { host: string; port?: number } {
  const norm = (rawRequest ?? "").replace(/\r\n/g, "\n");
  const headEnd = norm.indexOf("\n\n");
  const head = headEnd >= 0 ? norm.slice(0, headEnd) : norm;
  const lines = head.split("\n");
  for (let i = 1; i < lines.length; i++) {
    const match = /^host:\s*(.+)$/i.exec(lines[i]);
    if (!match) continue;
    const rawVal = match[1].trim();
    if (!rawVal) return { host: "" };
    if (rawVal.startsWith("[")) {
      const closeIdx = rawVal.indexOf("]");
      if (closeIdx > 0) {
        const ipv6Host = rawVal.slice(0, closeIdx + 1);
        const portMatch = /^:(\d+)$/.exec(rawVal.slice(closeIdx + 1));
        return {
          host: ipv6Host,
          port: portMatch ? Number.parseInt(portMatch[1], 10) : undefined,
        };
      }
    }
    const colonIdx = rawVal.lastIndexOf(":");
    if (colonIdx > 0 && /^\d+$/.test(rawVal.slice(colonIdx + 1))) {
      return {
        host: rawVal.slice(0, colonIdx).trim(),
        port: Number.parseInt(rawVal.slice(colonIdx + 1), 10),
      };
    }
    return { host: rawVal };
  }
  return { host: "" };
}

function parseExtractedTarget(target: string): { host: string; port: number; secure: boolean } | null {
  const trimmed = target.trim();
  if (!trimmed) return null;
  const withScheme = /^[a-zA-Z][a-zA-Z0-9+.-]*:\/\//.test(trimmed)
    ? trimmed
    : `https://${trimmed}`;
  try {
    const u = new URL(withScheme);
    if (!u.hostname) return null;
    const secure = u.protocol !== "http:";
    const port = u.port ? Number.parseInt(u.port, 10) : secure ? 443 : 80;
    return { host: u.hostname, port, secure };
  } catch {
    return null;
  }
}

function updateHostHeaderInRaw(
  rawRequest: string,
  host: string,
  port: number,
  secure: boolean,
): string {
  const eol = rawRequest.includes("\r\n") ? "\r\n" : "\n";
  const defaultPort = secure ? 443 : 80;
  const hostValue = port === defaultPort ? host : `${host}:${port}`;
  const lines = rawRequest.replace(/\r\n/g, "\n").split("\n");
  let replaced = false;
  for (let i = 1; i < lines.length; i++) {
    if (lines[i] === "") break;
    if (/^host:/i.test(lines[i])) {
      lines[i] = `Host: ${hostValue}`;
      replaced = true;
      break;
    }
  }
  if (!replaced && lines.length > 0 && lines[0].trim().length > 0) {
    lines.splice(1, 0, `Host: ${hostValue}`);
  }
  return lines.join(eol);
}

interface ParsedRawRequest {
  eol: "\r\n" | "\n";
  method: string;
  target: string;
  version: string;
  headers: { name: string; value: string }[];
  body: string;
}

function parseRawRequest(rawRequest: string): ParsedRawRequest | null {
  if (!rawRequest || !rawRequest.trim()) return null;
  const eol: "\r\n" | "\n" = rawRequest.includes("\r\n") ? "\r\n" : "\n";
  const norm = rawRequest.replace(/\r\n/g, "\n");
  const splitIdx = norm.indexOf("\n\n");
  const head = splitIdx >= 0 ? norm.slice(0, splitIdx) : norm;
  const body = splitIdx >= 0 ? norm.slice(splitIdx + 2) : "";
  const lines = head.split("\n");
  const reqLine = (lines[0] ?? "").trim();
  const m = /^([A-Za-z!#$%&'*+\-.^_`|~]+)\s+(\S+)(?:\s+(\S+))?$/.exec(reqLine);
  if (!m) return null;

  const headers: { name: string; value: string }[] = [];
  for (let i = 1; i < lines.length; i++) {
    const line = lines[i];
    if (!line.trim()) continue;
    const colon = line.indexOf(":");
    if (colon <= 0) continue;
    headers.push({
      name: line.slice(0, colon).trim(),
      value: line.slice(colon + 1).trim(),
    });
  }

  return {
    eol,
    method: m[1].toUpperCase(),
    target: m[2],
    version: m[3] || "HTTP/1.1",
    headers,
    body,
  };
}

function serializeRawRequest(req: ParsedRawRequest): string {
  const headLines = [
    `${req.method} ${req.target} ${req.version}`,
    ...req.headers.map((h) => `${h.name}: ${h.value}`),
  ];
  return `${headLines.join(req.eol)}${req.eol}${req.eol}${req.body}`;
}

function getHeader(headers: { name: string; value: string }[], name: string): string | null {
  const target = name.toLowerCase();
  const found = headers.find((h) => h.name.toLowerCase() === target);
  return found ? found.value : null;
}

function setHeader(headers: { name: string; value: string }[], name: string, value: string): void {
  const target = name.toLowerCase();
  const found = headers.find((h) => h.name.toLowerCase() === target);
  if (found) {
    found.value = value;
  } else {
    headers.push({ name, value });
  }
}

function removeHeader(
  headers: { name: string; value: string }[],
  name: string,
): { name: string; value: string }[] {
  const target = name.toLowerCase();
  return headers.filter((h) => h.name.toLowerCase() !== target);
}

function utf8ByteLength(text: string): number {
  if (!text) return 0;
  return new TextEncoder().encode(text).length;
}

function safeDecodeFormComponent(raw: string): string {
  const plusAsSpace = raw.replace(/\+/g, " ");
  try {
    return decodeURIComponent(plusAsSpace);
  } catch {
    return plusAsSpace;
  }
}

function parseFormUrlEncoded(body: string): [string, string][] {
  const trimmed = body.trim();
  if (!trimmed) return [];
  const entries: [string, string][] = [];
  for (const part of trimmed.split("&")) {
    if (!part) continue;
    const eqIdx = part.indexOf("=");
    if (eqIdx >= 0) {
      entries.push([
        safeDecodeFormComponent(part.slice(0, eqIdx)),
        safeDecodeFormComponent(part.slice(eqIdx + 1)),
      ]);
    } else {
      entries.push([safeDecodeFormComponent(part), ""]);
    }
  }
  return entries;
}

function parseMultipartFormData(body: string, contentType: string): [string, string][] | null {
  const boundaryMatch = /boundary=(?:"([^"]+)"|([^;\s]+))/i.exec(contentType);
  let boundary = boundaryMatch ? (boundaryMatch[1] ?? boundaryMatch[2]) : null;
  if (!boundary) {
    const trimmedStart = body.trimStart();
    if (trimmedStart.startsWith("--")) {
      const firstLine = trimmedStart.split(/\r?\n/, 1)[0] ?? "";
      if (firstLine.length > 2 && !firstLine.endsWith("--") && /content-disposition:/i.test(body)) {
        boundary = firstLine.slice(2).trim();
      }
    }
  }
  if (!boundary) return null;

  const delimiter = `--${boundary}`;
  const rawParts = body.split(delimiter);
  const entries: [string, string][] = [];

  for (let i = 1; i < rawParts.length; i++) {
    let segment = rawParts[i];
    if (segment.startsWith("--")) break;
    if (segment.startsWith("\r\n")) segment = segment.slice(2);
    else if (segment.startsWith("\n")) segment = segment.slice(1);

    if (segment.endsWith("\r\n")) segment = segment.slice(0, -2);
    else if (segment.endsWith("\n")) segment = segment.slice(0, -1);

    const crlfSplit = segment.indexOf("\r\n\r\n");
    const lfSplit = segment.indexOf("\n\n");
    let partHeaders = "";
    let partValue = "";
    if (crlfSplit >= 0 && (lfSplit < 0 || crlfSplit < lfSplit)) {
      partHeaders = segment.slice(0, crlfSplit);
      partValue = segment.slice(crlfSplit + 4);
    } else if (lfSplit >= 0) {
      partHeaders = segment.slice(0, lfSplit);
      partValue = segment.slice(lfSplit + 2);
    } else {
      continue;
    }

    const dispLine = partHeaders
      .split(/\r?\n/)
      .find((line) => /^content-disposition:/i.test(line.trim()));
    if (!dispLine) continue;
    const nameMatch = /\bname=(?:"((?:[^"\\]|\\.)*)"|([^;\s]+))/i.exec(dispLine);
    if (!nameMatch) continue;
    const fieldName = (nameMatch[1] ?? nameMatch[2] ?? "").replace(/\\"/g, '"').replace(/\\\\/g, "\\");
    entries.push([fieldName, partValue]);
  }

  return entries;
}

function extractBodyEntries(contentType: string, body: string): [string, string][] | null {
  const trimmed = body.trim();
  if (!trimmed) return [];
  const ctLower = contentType.toLowerCase();

  if (ctLower.includes("multipart/form-data") || (trimmed.startsWith("--") && /content-disposition:/i.test(body))) {
    const mp = parseMultipartFormData(body, contentType);
    if (mp !== null) return mp;
  }

  if (ctLower.includes("application/json") || ctLower.includes("+json") || (trimmed.startsWith("{") && trimmed.endsWith("}"))) {
    try {
      const parsed: unknown = JSON.parse(trimmed);
      if (parsed && typeof parsed === "object" && !Array.isArray(parsed)) {
        const entries: [string, string][] = [];
        for (const [k, v] of Object.entries(parsed as Record<string, unknown>)) {
          if (Array.isArray(v)) {
            for (const item of v) {
              entries.push([
                k,
                item === null || item === undefined
                  ? ""
                  : typeof item === "object"
                    ? JSON.stringify(item)
                    : String(item),
              ]);
            }
          } else {
            entries.push([
              k,
              v === null || v === undefined
                ? ""
                : typeof v === "object"
                  ? JSON.stringify(v)
                  : String(v),
            ]);
          }
        }
        return entries;
      }
      return null;
    } catch {
      if (ctLower.includes("json")) return null;
    }
  }

  return parseFormUrlEncoded(body);
}

function toggleRequestMethod(rawRequest: string): { ok: true; nextRaw: string; nextMethod: string } | { ok: false; error: string } {
  const parsed = parseRawRequest(rawRequest);
  if (!parsed) {
    return { ok: false, error: "Could not parse HTTP request line" };
  }

  if (parsed.method === "GET") {
    const hashIdx = parsed.target.indexOf("#");
    const targetNoHash = hashIdx >= 0 ? parsed.target.slice(0, hashIdx) : parsed.target;
    const qIdx = targetNoHash.indexOf("?");
    const pathOnly = (qIdx >= 0 ? targetNoHash.slice(0, qIdx) : targetNoHash) || "/";
    const query = qIdx >= 0 ? targetNoHash.slice(qIdx + 1) : "";

    parsed.method = "POST";
    parsed.target = pathOnly;
    if (query) {
      parsed.body = parsed.body.trim() ? `${query}&${parsed.body}` : query;
    }
    if (getHeader(parsed.headers, "content-type") === null) {
      setHeader(parsed.headers, "Content-Type", "application/x-www-form-urlencoded");
    }
    setHeader(parsed.headers, "Content-Length", String(utf8ByteLength(parsed.body)));
    return { ok: true, nextRaw: serializeRawRequest(parsed), nextMethod: "POST" };
  }

  const ct = (getHeader(parsed.headers, "content-type") ?? "").toLowerCase();
  const trimmedBody = parsed.body.trim();
  const isFormBody =
    ct.includes("application/x-www-form-urlencoded") ||
    (!ct &&
      trimmedBody.length > 0 &&
      !trimmedBody.startsWith("{") &&
      !trimmedBody.startsWith("[") &&
      !trimmedBody.startsWith("<") &&
      !trimmedBody.startsWith("--") &&
      trimmedBody.includes("=") &&
      !trimmedBody.includes("\n"));

  if (isFormBody && trimmedBody) {
    if (parsed.target.includes("?")) {
      const sep = parsed.target.endsWith("?") || parsed.target.endsWith("&") ? "" : "&";
      parsed.target = `${parsed.target}${sep}${trimmedBody}`;
    } else {
      parsed.target = `${parsed.target}?${trimmedBody}`;
    }
  }

  parsed.body = "";
  parsed.headers = removeHeader(parsed.headers, "content-type");
  parsed.headers = removeHeader(parsed.headers, "content-length");
  parsed.method = "GET";
  return { ok: true, nextRaw: serializeRawRequest(parsed), nextMethod: "GET" };
}

function convertBodyEncoding(
  rawRequest: string,
  targetEncoding: "form" | "json" | "multipart",
): { ok: true; nextRaw: string; label: string } | { ok: false; error: string } {
  const parsed = parseRawRequest(rawRequest);
  if (!parsed) {
    return { ok: false, error: "Could not parse HTTP request line" };
  }

  const currentCt = getHeader(parsed.headers, "content-type") ?? "";
  const entries = extractBodyEntries(currentCt, parsed.body);
  if (entries === null) {
    return { ok: false, error: "Unable to parse request body for conversion" };
  }

  if (targetEncoding === "form") {
    const formBody = entries
      .map(([k, v]) => `${encodeURIComponent(k)}=${encodeURIComponent(v)}`)
      .join("&");
    parsed.body = formBody;
    setHeader(parsed.headers, "Content-Type", "application/x-www-form-urlencoded");
    setHeader(parsed.headers, "Content-Length", String(utf8ByteLength(formBody)));
    return { ok: true, nextRaw: serializeRawRequest(parsed), label: "Form URL-encoded" };
  }

  if (targetEncoding === "json") {
    const obj: Record<string, unknown> = {};
    for (const [k, v] of entries) {
      if (Object.prototype.hasOwnProperty.call(obj, k)) {
        const existing = obj[k];
        if (Array.isArray(existing)) {
          existing.push(v);
        } else {
          obj[k] = [existing, v];
        }
      } else {
        obj[k] = v;
      }
    }
    const jsonBody = JSON.stringify(obj, null, 2);
    parsed.body = jsonBody;
    setHeader(parsed.headers, "Content-Type", "application/json");
    setHeader(parsed.headers, "Content-Length", String(utf8ByteLength(jsonBody)));
    return { ok: true, nextRaw: serializeRawRequest(parsed), label: "JSON" };
  }

  const parts = entries.map(([k, v]) => {
    const escapedName = k.replace(/\\/g, "\\\\").replace(/"/g, '\\"');
    return `--${MULTIPART_BOUNDARY}\r\nContent-Disposition: form-data; name="${escapedName}"\r\n\r\n${v}`;
  });
  const multipartBody =
    parts.length > 0
      ? `${parts.join("\r\n")}\r\n--${MULTIPART_BOUNDARY}--\r\n`
      : `--${MULTIPART_BOUNDARY}--\r\n`;
  parsed.body = multipartBody;
  setHeader(parsed.headers, "Content-Type", `multipart/form-data; boundary=${MULTIPART_BOUNDARY}`);
  setHeader(parsed.headers, "Content-Length", String(utf8ByteLength(multipartBody)));
  return { ok: true, nextRaw: serializeRawRequest(parsed), label: "Multipart" };
}

function buildRequestFromUrl(
  rawUrl: string,
  http2: boolean,
):
  | { ok: true; host: string; port: number; secure: boolean; requestRaw: string; displayUrl: string }
  | { ok: false; error: string } {
  const trimmed = rawUrl.trim();
  if (!trimmed) {
    return { ok: false, error: "Enter a URL such as https://api.example.com:8443/v2/items?q=test" };
  }
  const withScheme = /^[a-zA-Z][a-zA-Z0-9+.-]*:\/\//.test(trimmed)
    ? trimmed
    : `https://${trimmed}`;

  let parsed: URL;
  try {
    parsed = new URL(withScheme);
  } catch {
    return { ok: false, error: "Invalid URL format" };
  }

  if (parsed.protocol !== "http:" && parsed.protocol !== "https:") {
    return { ok: false, error: "Only http:// and https:// URLs are supported" };
  }
  if (!parsed.hostname) {
    return { ok: false, error: "URL must include a hostname" };
  }

  const secure = parsed.protocol === "https:";
  const host = parsed.hostname;
  const defaultPort = secure ? 443 : 80;
  const port = parsed.port ? Number.parseInt(parsed.port, 10) : defaultPort;
  const hostHeader = port === defaultPort ? host : `${host}:${port}`;
  const pathWithQuery = `${parsed.pathname || "/"}${parsed.search}`;
  const proto = http2 ? "HTTP/2" : "HTTP/1.1";

  const lines = [
    `GET ${pathWithQuery} ${proto}`,
    `Host: ${hostHeader}`,
    "User-Agent: Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/135.0.0.0 Safari/537.36",
    "Accept: text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8",
    "Accept-Language: en-US,en;q=0.9",
    ...(http2 ? [] : ["Connection: close"]),
  ];

  return {
    ok: true,
    host,
    port,
    secure,
    requestRaw: `${lines.join("\r\n")}\r\n\r\n`,
    displayUrl: `${parsed.origin}${pathWithQuery}`,
  };
}

function extractLinksFromResponse(responseRaw: string): string[] {
  if (!responseRaw) return [];
  const seen = new Set<string>();
  const addLink = (candidate: string) => {
    const cleaned = candidate.trim().replace(/[.,;:'")\]}>]+$/, "");
    if (!cleaned) return;
    if (cleaned.startsWith("#")) return;
    const lower = cleaned.toLowerCase();
    if (lower.startsWith("javascript:") || lower.startsWith("data:") || lower.startsWith("mailto:")) {
      return;
    }
    seen.add(cleaned);
  };

  const urlRegex = /https?:\/\/[^\s"'<>`()[\]{}]+/gi;
  let m: RegExpExecArray | null;
  while ((m = urlRegex.exec(responseRaw)) !== null) {
    addLink(m[0]);
  }

  const attrRegex = /\b(?:href|src)\s*=\s*(?:"([^"]+)"|'([^']+)'|([^\s"'=<>`]+))/gi;
  while ((m = attrRegex.exec(responseRaw)) !== null) {
    const val = m[1] ?? m[2] ?? m[3] ?? "";
    addLink(val);
  }

  return Array.from(seen);
}

function parseRequestLineParts(rawRequest: string): { method: string; path: string } {
  const firstLine = (rawRequest ?? "").split(/\r?\n/, 1)[0]?.trim() ?? "";
  const m = /^([A-Za-z!#$%&'*+\-.^_`|~]+)\s+(\S+)/.exec(firstLine);
  if (m) {
    return { method: m[1].toUpperCase(), path: m[2] };
  }
  return { method: "GET", path: "/" };
}

function parseResponseStatusCode(responseRaw: string): number | null {
  const firstLine = (responseRaw ?? "").split(/\r?\n/, 1)[0] ?? "";
  const match = /^HTTP\/\S+\s+(\d{3})\b/i.exec(firstLine.trim());
  return match ? Number.parseInt(match[1], 10) : null;
}

function statusPillClass(code: number): string {
  if (code >= 200 && code < 300) {
    return "rs-status-pill rs-status-2xx";
  }
  if (code >= 300 && code < 400) {
    return "rs-status-pill rs-status-3xx";
  }
  if (code >= 400 && code < 500) {
    return "rs-status-pill rs-status-4xx";
  }
  if (code >= 500) {
    return "rs-status-pill rs-status-5xx";
  }
  return "rs-status-pill text-muted-foreground";
}

function CheckboxRow({
  checked,
  onCheckedChange,
  label,
  description,
  disabled,
}: {
  checked: boolean;
  onCheckedChange: (next: boolean) => void;
  label: string;
  description?: string;
  disabled?: boolean;
}) {
  return (
    <button
      type="button"
      role="checkbox"
      aria-checked={checked}
      disabled={disabled}
      onClick={() => onCheckedChange(!checked)}
      className={cn(
        "flex w-full items-start gap-2.5 rounded-sm px-2 py-1.5 text-left text-xs transition-colors cursor-pointer hover:bg-accent/50 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring disabled:opacity-50 disabled:cursor-not-allowed",
      )}
    >
      <span
        aria-hidden="true"
        className={cn(
          "mt-0.5 inline-flex h-4 w-4 shrink-0 items-center justify-center rounded-xs border transition-colors",
          checked
            ? "border-primary bg-primary text-primary-foreground"
            : "border-input bg-card text-transparent",
        )}
      >
        <Check className="h-3 w-3" />
      </span>
      <span className="flex flex-col min-w-0">
        <span className="text-foreground leading-snug">{label}</span>
        {description && (
          <span className="text-xs text-muted-foreground leading-snug">{description}</span>
        )}
      </span>
    </button>
  );
}

/** Repeater workspace with per-tab settings, SNI override, history jump, and tab groups. */
export function RepeaterView({
  tabs,
  activeId,
  onSelectTab,
  onAddTab,
  onCloseTab,
  onUpdateTab,
  onOpenSettings,
  makeContextActions,
}: RepeaterViewProps) {
  const { t } = useI18n();
  const { prefs } = usePreferences();
  const globalRequestCharset =
    prefs.charsetMode === "specific" && prefs.charsetSpecific
      ? prefs.charsetSpecific
      : "UTF-8";
  const requestCharsetOptions = React.useMemo(() => {
    const hasGlobal = REQUEST_CHARSET_OPTIONS.some(
      (o) => o.value.toUpperCase() === globalRequestCharset.toUpperCase(),
    );
    if (hasGlobal) return REQUEST_CHARSET_OPTIONS;
    const match = SUPPORTED_CHARSETS.find(
      (c) => c.value.toUpperCase() === globalRequestCharset.toUpperCase(),
    );
    return [
      ...REQUEST_CHARSET_OPTIONS,
      { value: globalRequestCharset, label: match?.label ?? globalRequestCharset },
    ];
  }, [globalRequestCharset]);
  const active = tabs.find((t) => t.id === activeId) ?? tabs[0];
  const [sending, setSending] = React.useState(false);
  const [settingsOpen, setSettingsOpen] = React.useState(false);
  const [backHistoryOpen, setBackHistoryOpen] = React.useState(false);
  const [fwdHistoryOpen, setFwdHistoryOpen] = React.useState(false);
  const [targetDialog, setTargetDialog] = React.useState(false);
  const [pasteUrlDialog, setPasteUrlDialog] = React.useState(false);
  const [helpDialog, setHelpDialog] = React.useState(false);
  const [pasteUrlValue, setPasteUrlValue] = React.useState("");
  const [pasteUrlError, setPasteUrlError] = React.useState<string | null>(null);

  // Target details modal draft state
  const [editHost, setEditHost] = React.useState(active?.host ?? "");
  const [editOverrideSni, setEditOverrideSni] = React.useState(Boolean(active?.overrideSni));
  const [editSniHostname, setEditSniHostname] = React.useState(active?.sniOverride ?? "");
  const [editPort, setEditPort] = React.useState(String(active?.port ?? 443));
  const [editSecure, setEditSecure] = React.useState(active?.secure ?? true);
  const [editUpdateHostHeader, setEditUpdateHostHeader] = React.useState(true);

  // Streaming timeout draft for smooth editing inside settings popover
  const [timeoutDraft, setTimeoutDraft] = React.useState(
    active?.streamingTimeoutMs ? String(active.streamingTimeoutMs) : "",
  );

  // Tab bar search, rename, closed-tab undo stack, and group assignment modal
  const [tabSearchOpen, setTabSearchOpen] = React.useState(false);
  const [tabSearchQuery, setTabSearchQuery] = React.useState("");
  const [editingTabId, setEditingTabId] = React.useState<string | null>(null);
  const [renameDraft, setRenameDraft] = React.useState("");
  const [closedTabs, setClosedTabs] = React.useState<RepeaterTabModel[]>([]);
  const [groupDialogTabId, setGroupDialogTabId] = React.useState<string | null>(null);
  const [groupNameDraft, setGroupNameDraft] = React.useState("");
  const [groupColorDraft, setGroupColorDraft] = React.useState<HighlightColor>("blue");

  const [expandNonce, setExpandNonce] = React.useState(0);
  const [collapseNonce, setCollapseNonce] = React.useState(0);
  const [selectedText, setSelectedText] = React.useState("");
  const [selectedBytes, setSelectedBytes] = React.useState<Uint8Array | null>(null);
  const [selectedBytesOffset, setSelectedBytesOffset] = React.useState(0);
  const [actionFeedback, setActionFeedback] = React.useState<{
    message: string;
    tone: "ok" | "error";
  } | null>(null);

  const sendSeqRef = React.useRef(0);
  const feedbackTimerRef = React.useRef<number | null>(null);
  const tabsRef = React.useRef(tabs);
  tabsRef.current = tabs;

  const renameInputRef = React.useRef<HTMLInputElement | null>(null);
  const tabRefs = React.useRef<Record<string, HTMLButtonElement | null>>({});
  const renameCancelledRef = React.useRef(false);
  const prevTabIdsRef = React.useRef<Set<string>>(new Set(tabs.map((t) => t.id)));
  const pendingNewTabPatchRef = React.useRef<Partial<RepeaterTabModel> | null>(null);

  // Apply queued duplicate / reopen patch to a newly created tab from App.tsx onAddTab
  React.useEffect(() => {
    const prevIds = prevTabIdsRef.current;
    const added = tabs.find((t) => !prevIds.has(t.id));
    prevTabIdsRef.current = new Set(tabs.map((t) => t.id));
    if (added && pendingNewTabPatchRef.current) {
      const patch = pendingNewTabPatchRef.current;
      pendingNewTabPatchRef.current = null;
      onUpdateTab(added.id, patch);
      onSelectTab(added.id);
    }
  }, [tabs, onUpdateTab, onSelectTab]);

  React.useEffect(() => {
    if (editingTabId && renameInputRef.current) {
      renameInputRef.current.focus();
      renameInputRef.current.select();
    }
  }, [editingTabId]);

  React.useEffect(() => {
    if (editingTabId && !tabs.some((t) => t.id === editingTabId)) {
      setEditingTabId(null);
    }
  }, [editingTabId, tabs]);

  React.useEffect(() => {
    setSelectedText("");
    setSelectedBytes(null);
    setSelectedBytesOffset(0);
  }, [active?.id]);

  React.useEffect(() => {
    setTimeoutDraft(active?.streamingTimeoutMs ? String(active.streamingTimeoutMs) : "");
  }, [active?.id, active?.streamingTimeoutMs]);

  React.useEffect(() => {
    return () => {
      if (feedbackTimerRef.current !== null) {
        window.clearTimeout(feedbackTimerRef.current);
      }
    };
  }, []);

  const flashFeedback = React.useCallback((message: string, tone: "ok" | "error" = "ok") => {
    setActionFeedback({ message, tone });
    if (feedbackTimerRef.current !== null) {
      window.clearTimeout(feedbackTimerRef.current);
      feedbackTimerRef.current = null;
    }
    if (tone !== "error") {
      feedbackTimerRef.current = window.setTimeout(() => {
        setActionFeedback(null);
        feedbackTimerRef.current = null;
      }, 3200);
    }
  }, []);

  const startTabRename = React.useCallback((tab: RepeaterTabModel) => {
    renameCancelledRef.current = false;
    setEditingTabId(tab.id);
    setRenameDraft(tab.title);
  }, []);

  const commitTabRename = React.useCallback(
    (id: string) => {
      if (renameCancelledRef.current) {
        renameCancelledRef.current = false;
        setEditingTabId(null);
        return;
      }
      const trimmed = renameDraft.trim();
      setEditingTabId(null);
      if (trimmed) {
        onUpdateTab(id, { title: trimmed });
      }
    },
    [renameDraft, onUpdateTab],
  );

  const cancelTabRename = React.useCallback(() => {
    renameCancelledRef.current = true;
    setEditingTabId(null);
  }, []);

  const recordClosedTabs = React.useCallback((closing: RepeaterTabModel[]) => {
    if (closing.length === 0) return;
    setClosedTabs((prev) => [...prev, ...closing].slice(-25));
  }, []);

  const handleCloseSingleTab = React.useCallback(
    (tabId: string) => {
      if (tabsRef.current.length <= 1) return;
      const target = tabsRef.current.find((t) => t.id === tabId);
      if (target) recordClosedTabs([target]);
      onCloseTab(tabId);
    },
    [onCloseTab, recordClosedTabs],
  );

  const handleCloseOtherTabs = React.useCallback(
    (keepId: string) => {
      const others = tabsRef.current.filter((t) => t.id !== keepId);
      if (others.length === 0) return;
      recordClosedTabs(others);
      onSelectTab(keepId);
      for (const tab of others) {
        onCloseTab(tab.id);
      }
      flashFeedback(`Closed ${others.length} other ${others.length === 1 ? "tab" : "tabs"}`);
    },
    [onCloseTab, onSelectTab, recordClosedTabs, flashFeedback],
  );

  const handleCloseTabsToLeft = React.useCallback(
    (tabId: string) => {
      const idx = tabsRef.current.findIndex((t) => t.id === tabId);
      if (idx <= 0) return;
      const toClose = tabsRef.current.slice(0, idx);
      recordClosedTabs(toClose);
      onSelectTab(tabId);
      for (const tab of toClose) {
        onCloseTab(tab.id);
      }
      flashFeedback(`Closed ${toClose.length} ${toClose.length === 1 ? "tab" : "tabs"} to the left`);
    },
    [onCloseTab, onSelectTab, recordClosedTabs, flashFeedback],
  );

  const handleCloseTabsToRight = React.useCallback(
    (tabId: string) => {
      const idx = tabsRef.current.findIndex((t) => t.id === tabId);
      if (idx < 0 || idx >= tabsRef.current.length - 1) return;
      const toClose = tabsRef.current.slice(idx + 1);
      recordClosedTabs(toClose);
      onSelectTab(tabId);
      for (const tab of toClose) {
        onCloseTab(tab.id);
      }
      flashFeedback(`Closed ${toClose.length} ${toClose.length === 1 ? "tab" : "tabs"} to the right`);
    },
    [onCloseTab, onSelectTab, recordClosedTabs, flashFeedback],
  );

  const handleDuplicateTab = React.useCallback(
    (source: RepeaterTabModel) => {
      const { id: _ignore, ...rest } = source;
      void _ignore;
      pendingNewTabPatchRef.current = {
        ...rest,
        title: `${source.title} (copy)`,
        history: [...source.history],
      };
      onAddTab();
      flashFeedback(`Duplicated tab ${source.title}`);
    },
    [onAddTab, flashFeedback],
  );

  const handleReopenClosedTab = React.useCallback(() => {
    if (closedTabs.length === 0) return;
    const restored = closedTabs[closedTabs.length - 1];
    setClosedTabs((prev) => prev.slice(0, -1));
    const { id: _ignore, ...rest } = restored;
    void _ignore;
    pendingNewTabPatchRef.current = {
      ...rest,
      history: [...rest.history],
    };
    onAddTab();
    flashFeedback(`Reopened tab ${restored.title}`);
  }, [closedTabs, onAddTab, flashFeedback]);

  const openGroupModal = React.useCallback((tab: RepeaterTabModel) => {
    setGroupDialogTabId(tab.id);
    setGroupNameDraft(tab.groupName ?? "");
    setGroupColorDraft(tab.groupColor ?? "blue");
  }, []);

  const applyTabGroup = React.useCallback(() => {
    if (!groupDialogTabId) return;
    const trimmed = groupNameDraft.trim();
    if (!trimmed) {
      onUpdateTab(groupDialogTabId, { groupName: undefined, groupColor: undefined });
      flashFeedback("Removed tab from group");
    } else {
      onUpdateTab(groupDialogTabId, { groupName: trimmed, groupColor: groupColorDraft });
      flashFeedback(`Added tab to group ${trimmed}`);
    }
    setGroupDialogTabId(null);
  }, [groupDialogTabId, groupNameDraft, groupColorDraft, onUpdateTab, flashFeedback]);

  const openTargetEditor = React.useCallback(() => {
    if (!active) return;
    const inferred = !active.host.trim() ? parseHostHeader(active.requestRaw) : { host: "" };
    const initialHost = active.host.trim() || inferred.host;
    const initialPort = active.host.trim() ? active.port : (inferred.port ?? active.port);
    const initialSecure =
      !active.host.trim() && inferred.port === 80
        ? false
        : !active.host.trim() && inferred.port === 443
          ? true
          : active.secure;
    setEditHost(initialHost);
    setEditOverrideSni(Boolean(active.overrideSni && active.sniOverride?.trim()));
    setEditSniHostname(active.sniOverride ?? "");
    setEditPort(String(initialPort));
    setEditSecure(initialSecure);
    setEditUpdateHostHeader(true);
    setTargetDialog(true);
  }, [active]);

  const jumpToHistoryIndex = React.useCallback(
    (tab: RepeaterTabModel, idx: number) => {
      const item = tab.history[idx];
      if (!item) return;
      const bytes = item.bytes ?? utf8ByteLength(item.resp);
      const elapsed = item.elapsedMs ?? 0;
      const code = item.statusCode ?? parseResponseStatusCode(item.resp) ?? 0;
      onUpdateTab(tab.id, {
        historyIdx: idx,
        requestRaw: item.req,
        responseRaw: item.resp,
        detectedCharset: item.detectedCharset,
        rawResponseBase64: item.rawResponseBase64,
        lastResponseBytes: bytes,
        lastElapsedMs: elapsed,
        statusLine: item.error
          ? `Error: ${item.error}`
          : code > 0
            ? `${code} (${item.protocol ?? (tab.http2 ? "HTTP/2" : "HTTP/1.1")})`
            : "Ready",
      });
      setBackHistoryOpen(false);
      setFwdHistoryOpen(false);
    },
    [onUpdateTab, globalRequestCharset],
  );

  const sendSingleTab = React.useCallback(
    async (tab: RepeaterTabModel, seq: number): Promise<void> => {
      let host = tab.host.trim();
      let port = tab.port;
      let secure = tab.secure;

      if (!host) {
        const inferred = parseHostHeader(tab.requestRaw);
        if (!inferred.host) {
          onUpdateTab(tab.id, { statusLine: "Error: Target host not specified" });
          return;
        }
        host = inferred.host;
        if (inferred.port) {
          port = inferred.port;
          if (inferred.port === 80) secure = false;
          if (inferred.port === 443) secure = true;
        }
      }

      onUpdateTab(tab.id, {
        host,
        port,
        secure,
        statusLine: "Sending...",
      });

      const opts = getTabSendOptions(tab, globalRequestCharset);
      const sniValue =
        tab.overrideSni && tab.sniOverride && tab.sniOverride.trim().length > 0
          ? tab.sniOverride.trim()
          : null;

      const sendOptions: RepeaterSendOptionsDto = {
        updateContentLength: opts.updateContentLength,
        unpackCompressed: opts.unpackCompressed,
        followRedirects: opts.followRedirects,
        processCookies: opts.processCookies,
        enforceProtocol: opts.enforceProtocol,
        normalizeCrlf: opts.normalizeCrlf,
        reuseH1: opts.reuseH1,
        reuseH2: opts.reuseH2,
        stripConnectionH2: opts.stripConnectionH2,
        alpnOverride: opts.alpnOverride,
        sniOverride: sniValue,
        timeoutMs: opts.timeoutMs && opts.timeoutMs > 0 ? opts.timeoutMs : null,
      };

      try {
        const res = await backend.sendRepeater({
          host,
          port,
          secure,
          http2: tab.http2,
          rawRequest: tab.requestRaw,
          followRedirects: opts.followRedirects !== "never",
          redirectMode: opts.followRedirects,
          cookiesInRedirects: opts.processCookies,
          modeAcrossHosts: opts.enforceProtocol,
          updateContentLength: opts.updateContentLength,
          unpackGzip: opts.unpackCompressed,
          normalizeLineEndings: opts.normalizeCrlf,
          keepAlive: opts.reuseH1,
          h2StripConnection: opts.stripConnectionH2,
          requestCharset: opts.requestCharset,
          options: sendOptions,
        });
        if (sendSeqRef.current !== seq) return;
        const reqLine = parseRequestLineParts(tab.requestRaw);
        const respBytes = res.responseBytes ?? res.length ?? utf8ByteLength(res.rawResponse);
        const nextHist: RepeaterHistoryItem[] = [
          ...tab.history.slice(0, tab.historyIdx + 1),
          {
            req: tab.requestRaw,
            resp: res.rawResponse,
            method: reqLine.method,
            path: reqLine.path,
            statusCode: res.statusCode,
            bytes: respBytes,
            elapsedMs: res.elapsedMs,
            protocol: res.protocol,
            detectedCharset: res.detectedCharset,
            rawResponseBase64: res.rawResponseBase64,
            error: res.error,
          },
        ];
        onUpdateTab(tab.id, {
          host,
          port,
          secure,
          responseRaw: res.rawResponse,
          detectedCharset: res.detectedCharset,
          rawResponseBase64: res.rawResponseBase64,
          lastResponseBytes: respBytes,
          lastElapsedMs: res.elapsedMs,
          history: nextHist,
          historyIdx: nextHist.length - 1,
          statusLine: res.error
            ? `Error: ${res.error}`
            : `Ready (${res.protocol})`,
        });
      } catch (err) {
        if (sendSeqRef.current !== seq) return;
        onUpdateTab(tab.id, { statusLine: `Error: ${String(err)}` });
      }
    },
    [onUpdateTab, globalRequestCharset],
  );

  const handleSend = React.useCallback(async () => {
    if (!active) return;
    if (!active.host.trim() && !parseHostHeader(active.requestRaw).host) {
      openTargetEditor();
      return;
    }
    const seq = ++sendSeqRef.current;
    setSending(true);
    try {
      await sendSingleTab(active, seq);
    } finally {
      if (sendSeqRef.current === seq) {
        setSending(false);
      }
    }
  }, [active, openTargetEditor, sendSingleTab]);

  const handleSendAllSequence = React.useCallback(async () => {
    const batch = [...tabsRef.current];
    if (batch.length === 0) return;
    const seq = ++sendSeqRef.current;
    setSending(true);
    try {
      for (const tab of batch) {
        if (sendSeqRef.current !== seq) break;
        await sendSingleTab(tab, seq);
      }
    } finally {
      if (sendSeqRef.current === seq) {
        setSending(false);
      }
    }
  }, [sendSingleTab]);

  const handleSendAllParallel = React.useCallback(async () => {
    const batch = [...tabsRef.current];
    if (batch.length === 0) return;
    const seq = ++sendSeqRef.current;
    setSending(true);
    try {
      await Promise.all(batch.map((tab) => sendSingleTab(tab, seq)));
    } finally {
      if (sendSeqRef.current === seq) {
        setSending(false);
      }
    }
  }, [sendSingleTab]);

  const handleCancel = React.useCallback(() => {
    sendSeqRef.current += 1;
    setSending(false);
    if (active) {
      onUpdateTab(active.id, { statusLine: "Cancelled" });
    }
  }, [active, onUpdateTab]);

  const handleSendRef = React.useRef(handleSend);
  handleSendRef.current = handleSend;

  React.useEffect(() => {
    const onKeyDown = (e: KeyboardEvent) => {
      if (targetDialog || pasteUrlDialog || helpDialog || groupDialogTabId !== null || sending) {
        return;
      }
      const isCmdOrCtrlEnter = (e.metaKey || e.ctrlKey) && e.key === "Enter";
      const isCtrlSpace =
        e.ctrlKey && !e.metaKey && !e.altKey && (e.code === "Space" || e.key === " ");
      if (isCmdOrCtrlEnter || isCtrlSpace) {
        e.preventDefault();
        void handleSendRef.current();
      }
    };
    window.addEventListener("keydown", onKeyDown);
    return () => window.removeEventListener("keydown", onKeyDown);
  }, [targetDialog, pasteUrlDialog, helpDialog, groupDialogTabId, sending]);

  const handleChangeRequestMethod = React.useCallback(() => {
    if (!active) return;
    const result = toggleRequestMethod(active.requestRaw);
    if (!result.ok) {
      flashFeedback(result.error, "error");
      return;
    }
    onUpdateTab(active.id, { requestRaw: result.nextRaw });
    flashFeedback(`Changed request method to ${result.nextMethod}`);
  }, [active, onUpdateTab, flashFeedback]);

  const handleChangeBodyEncoding = React.useCallback(
    (encoding: "form" | "json" | "multipart") => {
      if (!active) return;
      const result = convertBodyEncoding(active.requestRaw, encoding);
      if (!result.ok) {
        flashFeedback(result.error, "error");
        return;
      }
      onUpdateTab(active.id, { requestRaw: result.nextRaw });
      flashFeedback(`Converted body encoding to ${result.label}`);
    },
    [active, onUpdateTab, flashFeedback],
  );

  const openPasteUrlDialog = React.useCallback(() => {
    setPasteUrlError(null);
    setPasteUrlValue("");
    setPasteUrlDialog(true);
    if (navigator.clipboard?.readText) {
      void navigator.clipboard
        .readText()
        .then((clip) => {
          const trimmed = clip.trim();
          if (/^https?:\/\/\S+$/i.test(trimmed)) {
            setPasteUrlValue(trimmed);
          }
        })
        .catch(() => {
          /* clipboard read permission unavailable */
        });
    }
  }, []);

  const applyPastedUrl = React.useCallback(() => {
    if (!active) return;
    const built = buildRequestFromUrl(pasteUrlValue, active.http2);
    if (!built.ok) {
      setPasteUrlError(built.error);
      return;
    }
    onUpdateTab(active.id, {
      host: built.host,
      port: built.port,
      secure: built.secure,
      requestRaw: built.requestRaw,
    });
    setPasteUrlDialog(false);
    setPasteUrlError(null);
    flashFeedback(`Built request for ${built.displayUrl}`);
  }, [active, pasteUrlValue, onUpdateTab, flashFeedback]);

  const handleTargetExtracted = React.useCallback(
    (extractedTarget: string) => {
      if (!active) return;
      const parsed = parseExtractedTarget(extractedTarget);
      if (!parsed) return;
      onUpdateTab(active.id, {
        host: parsed.host,
        port: parsed.port,
        secure: parsed.secure,
      });
      flashFeedback(
        `Target updated to ${parsed.secure ? "https" : "http"}://${parsed.host}:${parsed.port}`,
      );
    },
    [active, onUpdateTab, flashFeedback],
  );

  const handleCopyLinksInResponse = React.useCallback(() => {
    if (!active || !active.responseRaw) {
      flashFeedback("No response available to extract links", "error");
      return;
    }
    const links = extractLinksFromResponse(active.responseRaw);
    if (links.length === 0) {
      flashFeedback("No links found in response", "error");
      return;
    }
    const payload = links.join("\n");
    if (navigator.clipboard?.writeText) {
      void navigator.clipboard
        .writeText(payload)
        .then(() => {
          flashFeedback(
            `Copied ${links.length} ${links.length === 1 ? "link" : "links"} from response`,
          );
        })
        .catch(() => {
          flashFeedback("Failed to write links to clipboard", "error");
        });
    } else {
      flashFeedback(
        `Extracted ${links.length} ${links.length === 1 ? "link" : "links"} (clipboard unavailable)`,
        "error",
      );
    }
  }, [active, flashFeedback]);

  const contextActions = React.useMemo(() => {
    if (!makeContextActions || !active) return undefined;
    const inferred = !active.host.trim() ? parseHostHeader(active.requestRaw) : { host: "" };
    const effectiveHost = active.host.trim() || inferred.host;
    const effectivePort = active.host.trim() ? active.port : (inferred.port ?? active.port);
    return makeContextActions({
      host: effectiveHost,
      port: effectivePort,
      secure: active.secure,
      protocol: active.http2 ? "HTTP/2" : "HTTP/1.1",
      requestRaw: active.requestRaw,
      responseRaw: active.responseRaw,
      notes: active.notes,
    });
  }, [makeContextActions, active]);

  const existingGroups = React.useMemo(() => {
    const map = new Map<string, HighlightColor>();
    for (const p of PRESET_GROUPS) {
      map.set(p.name, p.color);
    }
    for (const t of tabs) {
      if (t.groupName) {
        map.set(t.groupName, t.groupColor ?? "blue");
      }
    }
    return Array.from(map.entries()).map(([name, color]) => ({ name, color }));
  }, [tabs]);

  if (!active) return null;

  const opts = getTabSendOptions(active, globalRequestCharset);
  const currentMethod = parseRequestLineParts(active.requestRaw).method;
  const isNonUtf8Charset = opts.requestCharset.toUpperCase() !== "UTF-8";
  const hasNonDefaultOptions =
    !opts.updateContentLength ||
    !opts.unpackCompressed ||
    opts.followRedirects !== "never" ||
    !opts.processCookies ||
    opts.enforceProtocol ||
    !opts.normalizeCrlf ||
    opts.reuseH1 ||
    !opts.reuseH2 ||
    !opts.stripConnectionH2 ||
    opts.alpnOverride ||
    (opts.timeoutMs !== null && opts.timeoutMs > 0) ||
    isNonUtf8Charset;

  const activeRedirectOption = REDIRECT_MODE_OPTIONS.find((o) => o.value === opts.followRedirects);
  const activeSni =
    active.overrideSni && active.sniOverride && active.sniOverride.trim().length > 0
      ? active.sniOverride.trim()
      : "";

  const targetSummary = active.host
    ? `${active.secure ? "https" : "http"}://${active.host}${
        (active.secure && active.port === 443) || (!active.secure && active.port === 80)
          ? ""
          : `:${active.port}`
      }`
    : "Not specified";

  const statusText = sending ? t("repeater.sending") : active.statusLine || t("common.ready");
  const isErrorStatus = statusText.startsWith("Error:") || statusText.startsWith("Failed:");
  const currentHistoryItem =
    active.historyIdx >= 0 && active.historyIdx < active.history.length
      ? active.history[active.historyIdx]
      : null;
  const statusCode =
    !isErrorStatus && !sending
      ? (currentHistoryItem?.statusCode ?? parseResponseStatusCode(active.responseRaw))
      : null;

  const responseBytes =
    active.lastResponseBytes ??
    currentHistoryItem?.bytes ??
    utf8ByteLength(active.responseRaw);
  const elapsedMillis = active.lastElapsedMs ?? currentHistoryItem?.elapsedMs ?? 0;

  const saveTargetDetails = () => {
    const cleanHost = editHost
      .trim()
      .replace(/^https?:\/\//i, "")
      .replace(/\/.*$/, "");
    const nextPort = Number.parseInt(editPort, 10) || (editSecure ? 443 : 80);
    const cleanSni = editSniHostname.trim();
    const patch: Partial<RepeaterTabModel> = {
      host: cleanHost,
      port: nextPort,
      secure: editSecure,
      overrideSni: editOverrideSni && cleanSni.length > 0,
      sniOverride: editOverrideSni ? cleanSni : "",
    };
    if (editUpdateHostHeader && cleanHost) {
      patch.requestRaw = updateHostHeaderInRaw(active.requestRaw, cleanHost, nextPort, editSecure);
    }
    onUpdateTab(active.id, patch);
    setTargetDialog(false);
  };

  const restoreGlobalDefaults = () => {
    setTimeoutDraft("");
    onUpdateTab(active.id, {
      updateContentLength: true,
      unpackGzip: true,
      redirectMode: "never",
      cookiesInRedirects: true,
      enforceProtocol: false,
      normalizeLineEndings: true,
      keepAlive: false,
      reuseH2: true,
      h2StripConnection: true,
      alpnOverride: false,
      streamingTimeoutMs: null,
      requestCharset: "UTF-8",
    });
    flashFeedback("Restored global defaults for this tab");
  };

  const visibleTabs = tabSearchQuery.trim()
    ? tabs.filter((t) => {
        const q = tabSearchQuery.toLowerCase();
        const line = parseRequestLineParts(t.requestRaw);
        return (
          t.title.toLowerCase().includes(q) ||
          t.host.toLowerCase().includes(q) ||
          line.path.toLowerCase().includes(q) ||
          (t.groupName ?? "").toLowerCase().includes(q)
        );
      })
    : tabs;

  const renderHistoryEntryRow = (item: RepeaterHistoryItem, idx: number) => {
    const line = parseRequestLineParts(item.req);
    const method = item.method ?? line.method;
    const path = item.path ?? line.path;
    const code = item.statusCode ?? parseResponseStatusCode(item.resp);
    const bytes = item.bytes ?? utf8ByteLength(item.resp);
    const ms = item.elapsedMs ?? 0;
    const isCurrent = idx === active.historyIdx;

    return (
      <button
        key={idx}
        type="button"
        onClick={() => jumpToHistoryIndex(active, idx)}
        className={cn(
          "flex w-full items-center justify-between gap-2 rounded-sm px-2 py-1.5 text-left text-xs transition-colors cursor-pointer focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring",
          isCurrent
            ? "bg-accent text-foreground font-medium"
            : "text-foreground hover:bg-accent/60",
        )}
      >
        <span className="flex items-center gap-1.5 min-w-0 truncate font-mono">
          <span className="shrink-0 text-muted-foreground tabular-nums">#{idx + 1}</span>
          <span className="shrink-0 font-semibold text-[var(--syn-method)]">{method}</span>
          <span className="truncate">{path}</span>
        </span>
        <span className="flex shrink-0 items-center gap-1.5 tabular-nums">
          <span className="text-muted-foreground">-&gt;</span>
          {item.error ? (
            <Badge variant="destructive" className="px-1.5 py-0 font-mono">
              ERR
            </Badge>
          ) : code ? (
            <span className={statusPillClass(code)}>{code}</span>
          ) : (
            <span className="text-muted-foreground">-</span>
          )}
          <span className="text-muted-foreground">
            ({bytes.toLocaleString()} bytes | {ms.toLocaleString()} ms)
          </span>
          {isCurrent && <Check className="h-3.5 w-3.5 text-primary" />}
        </span>
      </button>
    );
  };

  const historyIndicesDesc = active.history.map((_, i) => i).reverse();
  const historyIndicesAsc = active.history.map((_, i) => i);
  const activeInVisible = visibleTabs.some((tab) => tab.id === active.id);

  const handleTabKeyDown = React.useCallback(
    (e: React.KeyboardEvent<HTMLButtonElement>, tab: RepeaterTabModel) => {
      if (editingTabId === tab.id) return;
      const idx = visibleTabs.findIndex((item) => item.id === tab.id);
      if (idx < 0) return;

      let nextIdx = -1;
      if (e.key === "ArrowRight") {
        nextIdx = (idx + 1) % visibleTabs.length;
      } else if (e.key === "ArrowLeft") {
        nextIdx = (idx - 1 + visibleTabs.length) % visibleTabs.length;
      } else if (e.key === "Home") {
        nextIdx = 0;
      } else if (e.key === "End") {
        nextIdx = visibleTabs.length - 1;
      } else if (e.key === "F2") {
        e.preventDefault();
        startTabRename(tab);
        return;
      }

      if (nextIdx >= 0) {
        e.preventDefault();
        const nextTab = visibleTabs[nextIdx];
        if (nextTab) {
          onSelectTab(nextTab.id);
          window.requestAnimationFrame(() => {
            tabRefs.current[nextTab.id]?.focus();
          });
        }
      }
    },
    [editingTabId, visibleTabs, onSelectTab, startTabRename],
  );

  return (
    <div className="flex h-full flex-col overflow-hidden">
      {/* Unified 40px Repeater Tab Strip matching DynamicTabStrip */}
      <div className="flex h-10 shrink-0 items-center justify-between gap-2 border-b border-border bg-[var(--chrome)] px-2.5">
        <div className="rs-scrollbar-slim flex items-center gap-1 overflow-x-auto min-w-0">
          <div className="flex items-center gap-1 min-w-0" role="tablist" aria-label="Repeater tabs">
            {visibleTabs.map((tab, visibleIdx) => {
              const isActive = tab.id === active.id;
              const isTabStop = isActive || (!activeInVisible && visibleIdx === 0);
              const isEditing = editingTabId === tab.id;
              const tabIdx = tabs.findIndex((item) => item.id === tab.id);
              const reqInfo = parseRequestLineParts(tab.requestRaw);
              return (
                <ContextMenu key={tab.id}>
                  <ContextMenuTrigger asChild>
                    <div
                      className={cn(
                        "group relative inline-flex h-7 items-center gap-0.5 rounded-md border text-xs font-medium select-none whitespace-nowrap transition-colors",
                        isActive
                          ? "border-border bg-background font-semibold text-foreground shadow-2xs"
                          : "border-transparent bg-transparent text-muted-foreground hover:bg-accent/70 hover:text-foreground",
                      )}
                    >
                      {isEditing ? (
                        <div className="inline-flex h-full items-center gap-1.5 pl-2.5 pr-1">
                          {isActive && (
                            <span
                              className="h-1.5 w-1.5 shrink-0 rounded-full bg-[var(--brand-accent)]"
                              aria-hidden="true"
                            />
                          )}
                          <Input
                            ref={renameInputRef}
                            type="text"
                            value={renameDraft}
                            aria-label={t("tabs.renameNamed", { name: tab.title })}
                            onClick={(e) => e.stopPropagation()}
                            onDoubleClick={(e) => e.stopPropagation()}
                            onChange={(e) => setRenameDraft(e.target.value)}
                            onBlur={() => commitTabRename(tab.id)}
                            onKeyDown={(e) => {
                              e.stopPropagation();
                              if (e.key === "Enter") {
                                e.preventDefault();
                                commitTabRename(tab.id);
                              } else if (e.key === "Escape") {
                                e.preventDefault();
                                cancelTabRename();
                              }
                            }}
                            className="h-5 w-24 px-1 text-xs font-medium"
                          />
                        </div>
                      ) : (
                        <button
                          ref={(el) => {
                            tabRefs.current[tab.id] = el;
                          }}
                          type="button"
                          role="tab"
                          tabIndex={isTabStop ? 0 : -1}
                          aria-selected={isActive}
                          onClick={() => onSelectTab(tab.id)}
                          onDoubleClick={(e) => {
                            e.stopPropagation();
                            startTabRename(tab);
                          }}
                          onKeyDown={(e) => handleTabKeyDown(e, tab)}
                          title={
                            tab.host
                              ? `${tab.title}: ${reqInfo.method} ${tab.host}${reqInfo.path}`
                              : tab.title
                          }
                          className={cn(
                            "inline-flex h-full items-center gap-1.5 rounded-md pl-2.5 cursor-pointer focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring",
                            tabs.length > 1 ? "pr-1" : "pr-2.5",
                          )}
                        >
                          {isActive && (
                            <span
                              className="h-1.5 w-1.5 shrink-0 rounded-full bg-[var(--brand-accent)]"
                              aria-hidden="true"
                            />
                          )}
                          {tab.groupName && (
                            <span
                              className="inline-flex h-4 items-center rounded-xs border border-border/60 px-1.5 text-xs font-medium text-foreground"
                              style={{ backgroundColor: groupBgToken(tab.groupColor) }}
                            >
                              {tab.groupName}
                            </span>
                          )}
                          <span>{tab.title}</span>
                        </button>
                      )}
                      {tabs.length > 1 && (
                        <button
                          type="button"
                          aria-label={t("tabs.closeNamed", { name: tab.title })}
                          onClick={(e) => {
                            e.stopPropagation();
                            handleCloseSingleTab(tab.id);
                          }}
                          className="mr-0.5 inline-flex h-5 w-5 items-center justify-center rounded-xs text-muted-foreground hover:bg-accent hover:text-foreground cursor-pointer focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring"
                        >
                          <X className="h-3 w-3" />
                        </button>
                      )}
                    </div>
                  </ContextMenuTrigger>

                  <ContextMenuContent className="w-56">
                    <ContextMenuItem onClick={() => startTabRename(tab)}>
                      <Pencil className="text-muted-foreground" />
                      <span>{t("repeater.renameTab")}</span>
                    </ContextMenuItem>
                    <ContextMenuItem onClick={() => handleDuplicateTab(tab)}>
                      <Copy className="text-muted-foreground" />
                      <span>{t("repeater.duplicateTab")}</span>
                    </ContextMenuItem>
                    <ContextMenuItem onClick={() => openGroupModal(tab)}>
                      <FolderPlus className="text-muted-foreground" />
                      <span>
                        {tab.groupName ? `${t("repeater.addTabToGroup")} (${tab.groupName})` : t("repeater.addTabToGroup")}
                      </span>
                    </ContextMenuItem>
                    <ContextMenuSeparator />
                    <ContextMenuItem
                      disabled={tabs.length <= 1}
                      onClick={() => handleCloseSingleTab(tab.id)}
                    >
                      <X className="text-muted-foreground" />
                      <span>{t("repeater.closeTab")}</span>
                    </ContextMenuItem>
                    <ContextMenuItem
                      disabled={tabs.length <= 1}
                      onClick={() => handleCloseOtherTabs(tab.id)}
                    >
                      <span>Close other tabs</span>
                    </ContextMenuItem>
                    <ContextMenuItem
                      disabled={tabIdx <= 0}
                      onClick={() => handleCloseTabsToLeft(tab.id)}
                    >
                      <span>Close tabs to the left</span>
                    </ContextMenuItem>
                    <ContextMenuItem
                      disabled={tabIdx < 0 || tabIdx >= tabs.length - 1}
                      onClick={() => handleCloseTabsToRight(tab.id)}
                    >
                      <span>Close tabs to the right</span>
                    </ContextMenuItem>
                    <ContextMenuSeparator />
                    <ContextMenuItem
                      disabled={closedTabs.length === 0}
                      onClick={handleReopenClosedTab}
                    >
                      <Undo2 className="text-muted-foreground" />
                      <span className="tabular-nums">
                        {t("repeater.reopenClosedTab")}
                        {closedTabs.length > 0 ? ` (${closedTabs.length})` : ""}
                      </span>
                    </ContextMenuItem>
                  </ContextMenuContent>
                </ContextMenu>
              );
            })}
          </div>
          <Button
            variant="ghost"
            size="icon-xs"
            onClick={onAddTab}
            aria-label={t("repeater.newTab")}
            title={t("repeater.newTab")}
          >
            <Plus className="h-3.5 w-3.5" />
          </Button>
        </div>

        {/* Right tab strip controls: + new tab, Search tabs popover/filter, All tabs dropdown */}
        <div className="flex items-center gap-1 shrink-0">
          {tabSearchOpen && (
            <div className="flex items-center gap-1">
              <Input
                type="search"
                value={tabSearchQuery}
                onChange={(e) => setTabSearchQuery(e.target.value)}
                placeholder={t("tabs.filterPlaceholder")}
                aria-label={t("tabs.searchTabs")}
                className="h-6 w-40 px-2 text-xs"
                autoFocus
              />
              {tabSearchQuery && (
                <Button
                  variant="ghost"
                  size="icon-xs"
                  onClick={() => setTabSearchQuery("")}
                  aria-label={t("shell.clearFilter")}
                >
                  <X className="h-3 w-3" />
                </Button>
              )}
            </div>
          )}

          <Button
            variant={tabSearchOpen ? "secondary" : "ghost"}
            size="icon-xs"
            onClick={() => {
              setTabSearchOpen((prev) => {
                if (prev) setTabSearchQuery("");
                return !prev;
              });
            }}
            aria-label={t("tabs.searchTabs")}
            title={t("tabs.searchTabs")}
          >
            <Search className="h-3.5 w-3.5" />
          </Button>

          <DropdownMenu>
            <DropdownMenuTrigger asChild>
              <Button
                variant="ghost"
                size="icon-xs"
                aria-label="All tabs"
                title={`All tabs (${tabs.length})`}
              >
                <ChevronDown className="h-3.5 w-3.5" />
              </Button>
            </DropdownMenuTrigger>
            <DropdownMenuContent align="end" className="w-72 max-h-80 overflow-y-auto overscroll-contain">
              <div className="flex items-center justify-between px-2 py-1 text-xs font-semibold text-muted-foreground tabular-nums">
                <span>
                  {t("common.all")} ({tabs.length})
                </span>
                <button
                  type="button"
                  onClick={onAddTab}
                  className="rounded-xs px-1 text-xs font-medium text-foreground hover:underline cursor-pointer focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring"
                >
                  + {t("repeater.newTab")}
                </button>
              </div>
              <DropdownMenuSeparator />
              {tabs.map((t) => {
                const reqInfo = parseRequestLineParts(t.requestRaw);
                const selected = t.id === active.id;
                return (
                  <DropdownMenuItem
                    key={t.id}
                    onClick={() => onSelectTab(t.id)}
                    className="flex items-center justify-between gap-2"
                  >
                    <span className="flex items-center gap-1.5 min-w-0 truncate">
                      {t.groupName && (
                        <span
                          className="inline-flex h-4 shrink-0 items-center rounded-xs border border-border/60 px-1 text-xs text-foreground"
                          style={{ backgroundColor: groupBgToken(t.groupColor) }}
                        >
                          {t.groupName}
                        </span>
                      )}
                      <span className="font-medium shrink-0">{t.title}</span>
                      <span className="truncate font-mono text-muted-foreground">
                        {reqInfo.method} {t.host ? `${t.host}${reqInfo.path}` : reqInfo.path}
                      </span>
                    </span>
                    {selected && <Check className="h-3.5 w-3.5 shrink-0 text-primary" />}
                  </DropdownMenuItem>
                );
              })}
              {closedTabs.length > 0 && (
                <>
                  <DropdownMenuSeparator />
                  <DropdownMenuItem onClick={handleReopenClosedTab}>
                    <Undo2 className="text-muted-foreground" />
                    <span className="tabular-nums">
                      {t("repeater.reopenClosedTab")} ({closedTabs.length})
                    </span>
                  </DropdownMenuItem>
                </>
              )}
            </DropdownMenuContent>
          </DropdownMenu>
        </div>
      </div>

      {/* Repeater Action Toolbar */}
      <div className="flex min-h-10 h-auto shrink-0 flex-wrap items-center justify-between gap-2 border-b border-border bg-background px-3 py-1">
        <div className="flex flex-wrap items-center gap-1.5 min-w-0">
          {/* Primary Send split button */}
          <div className="inline-flex shrink-0">
            <Button
              variant="default"
              size="sm"
              disabled={sending}
              onClick={() => void handleSend()}
              title={`Send request (Ctrl+Space or ${formatShortcut("Mod+Enter")})`}
              className="rounded-r-none px-3.5 font-semibold"
            >
              <Send className="h-3.5 w-3.5" />
              {sending ? t("repeater.sending") : t("repeater.send")}
            </Button>
            <DropdownMenu>
              <DropdownMenuTrigger asChild>
                <Button
                  variant="default"
                  size="icon"
                  disabled={sending}
                  aria-label="Send mode"
                  title="Send mode"
                  className="rounded-l-none border-l border-[var(--brand-accent-fg)]/25 w-6"
                >
                  <ChevronDown className="h-3 w-3" />
                </Button>
              </DropdownMenuTrigger>
              <DropdownMenuContent align="start">
                <DropdownMenuItem onClick={() => void handleSend()}>
                  Send (current tab)
                </DropdownMenuItem>
                <DropdownMenuItem onClick={() => void handleSendAllSequence()} className="tabular-nums">
                  Send all tabs in sequence ({tabs.length})
                </DropdownMenuItem>
                <DropdownMenuItem onClick={() => void handleSendAllParallel()} className="tabular-nums">
                  Send all tabs in parallel ({tabs.length})
                </DropdownMenuItem>
              </DropdownMenuContent>
            </DropdownMenu>
          </div>

          {/* Per-Tab Repeater Send Settings Gear Popover (11 send options) */}
          <PopoverPrimitive.Root open={settingsOpen} onOpenChange={setSettingsOpen}>
            <PopoverPrimitive.Trigger asChild>
              <Button
                variant={settingsOpen ? "secondary" : "outline"}
                size="icon"
                aria-label="Repeater settings for this tab"
                title="Repeater settings for this tab"
                className="relative shrink-0"
              >
                <Settings className="h-3.5 w-3.5" />
                {hasNonDefaultOptions && (
                  <span
                    className="absolute right-1 top-1 h-1.5 w-1.5 rounded-full bg-primary"
                    aria-hidden="true"
                  />
                )}
              </Button>
            </PopoverPrimitive.Trigger>
            <PopoverPrimitive.Portal>
              <PopoverPrimitive.Content
                align="start"
                sideOffset={4}
                className="z-50 w-[372px] max-h-[84vh] overflow-y-auto overscroll-contain rounded-md border border-border bg-popover text-popover-foreground shadow-md outline-none"
              >
                <div className="flex items-center justify-between gap-2 border-b border-border px-3 py-2">
                  <span className="text-xs font-semibold text-foreground">
                    {t("repeater.tabSettings")}
                  </span>
                  <Button
                    variant="ghost"
                    size="xs"
                    onClick={restoreGlobalDefaults}
                    className="text-muted-foreground hover:text-foreground"
                  >
                    <RotateCcw className="h-3 w-3" />
                    {t("repeater.restoreDefaults")}
                  </Button>
                </div>

                {/* Items 1 & 2: Request/Response processing */}
                <div className="grid gap-0.5 border-b border-border p-1.5">
                  <label className="flex items-center justify-between gap-3 rounded-sm px-2 py-1.5 text-xs hover:bg-accent/50 cursor-pointer">
                    <span className="text-foreground">{t("repeater.updateContentLength")}</span>
                    <Switch
                      checked={opts.updateContentLength}
                      aria-label={t("repeater.updateContentLength")}
                      onCheckedChange={(checked) =>
                        onUpdateTab(active.id, { updateContentLength: checked })
                      }
                    />
                  </label>
                  <label className="flex items-center justify-between gap-3 rounded-sm px-2 py-1.5 text-xs hover:bg-accent/50 cursor-pointer">
                    <span className="text-foreground">Unpack compressed responses</span>
                    <Switch
                      checked={opts.unpackCompressed}
                      aria-label="Unpack compressed responses"
                      onCheckedChange={(checked) =>
                        onUpdateTab(active.id, { unpackGzip: checked })
                      }
                    />
                  </label>
                </div>

                {/* Items 3, 4, 5: Redirections */}
                <div className="border-b border-border px-3 py-2.5">
                  <div className="mb-1.5 text-xs font-medium text-muted-foreground">
                    {t("repeater.followRedirections")}
                  </div>
                  <div
                    role="radiogroup"
                    aria-label="Follow redirections"
                    className="grid grid-cols-2 gap-1.5"
                  >
                    {REDIRECT_MODE_OPTIONS.map((opt) => {
                      const selected = opts.followRedirects === opt.value;
                      return (
                        <button
                          key={opt.value}
                          type="button"
                          role="radio"
                          aria-checked={selected}
                          onClick={() => onUpdateTab(active.id, { redirectMode: opt.value })}
                          className={cn(
                            "inline-flex h-7 items-center justify-between rounded-sm border px-2 text-xs transition-colors cursor-pointer focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring",
                            selected
                              ? "border-primary bg-primary/10 font-medium text-foreground"
                              : "border-border bg-background text-muted-foreground hover:bg-accent hover:text-foreground",
                          )}
                        >
                          <span className="truncate">{opt.label}</span>
                          {selected && <Check className="h-3 w-3 shrink-0 text-primary" />}
                        </button>
                      );
                    })}
                  </div>
                  <div className="mt-2 grid gap-0.5">
                    <label className="flex items-center justify-between gap-3 rounded-sm px-1 py-1.5 text-xs hover:bg-accent/50 cursor-pointer">
                      <span className="text-foreground">Process cookies in redirections</span>
                      <Switch
                        checked={opts.processCookies}
                        aria-label="Process cookies in redirections"
                        onCheckedChange={(checked) =>
                          onUpdateTab(active.id, { cookiesInRedirects: checked })
                        }
                      />
                    </label>
                    <label className="flex items-center justify-between gap-3 rounded-sm px-1 py-1.5 text-xs hover:bg-accent/50 cursor-pointer">
                      <span className="text-foreground">
                        Enforce protocol choice on cross-domain redirections
                      </span>
                      <Switch
                        checked={opts.enforceProtocol}
                        aria-label="Enforce protocol choice on cross-domain redirections"
                        onCheckedChange={(checked) =>
                          onUpdateTab(active.id, { enforceProtocol: checked })
                        }
                      />
                    </label>
                  </div>
                </div>

                {/* Items 6, 7, 8, 9, 10: HTTP/1 & HTTP/2 protocol options */}
                <div className="grid gap-0.5 border-b border-border p-1.5">
                  <label className="flex items-center justify-between gap-3 rounded-sm px-2 py-1.5 text-xs hover:bg-accent/50 cursor-pointer">
                    <span className="text-foreground">Normalize HTTP/1 line endings</span>
                    <Switch
                      checked={opts.normalizeCrlf}
                      aria-label="Normalize HTTP/1 line endings"
                      onCheckedChange={(checked) =>
                        onUpdateTab(active.id, { normalizeLineEndings: checked })
                      }
                    />
                  </label>
                  <label className="flex items-center justify-between gap-3 rounded-sm px-2 py-1.5 text-xs hover:bg-accent/50 cursor-pointer">
                    <span className="text-foreground">Enable HTTP/1 connection reuse</span>
                    <Switch
                      checked={opts.reuseH1}
                      aria-label="Enable HTTP/1 connection reuse"
                      onCheckedChange={(checked) =>
                        onUpdateTab(active.id, { keepAlive: checked })
                      }
                    />
                  </label>
                  <label className="flex items-center justify-between gap-3 rounded-sm px-2 py-1.5 text-xs hover:bg-accent/50 cursor-pointer">
                    <span className="text-foreground">Enable HTTP/2 connection reuse</span>
                    <Switch
                      checked={opts.reuseH2}
                      aria-label="Enable HTTP/2 connection reuse"
                      onCheckedChange={(checked) =>
                        onUpdateTab(active.id, { reuseH2: checked })
                      }
                    />
                  </label>
                  <label className="flex items-center justify-between gap-3 rounded-sm px-2 py-1.5 text-xs hover:bg-accent/50 cursor-pointer">
                    <span className="text-foreground">Strip Connection header over HTTP/2</span>
                    <Switch
                      checked={opts.stripConnectionH2}
                      aria-label="Strip Connection header over HTTP/2"
                      onCheckedChange={(checked) =>
                        onUpdateTab(active.id, { h2StripConnection: checked })
                      }
                    />
                  </label>
                  <label className="flex items-center justify-between gap-3 rounded-sm px-2 py-1.5 text-xs hover:bg-accent/50 cursor-pointer">
                    <span className="text-foreground">Allow HTTP/2 ALPN override</span>
                    <Switch
                      checked={opts.alpnOverride}
                      aria-label="Allow HTTP/2 ALPN override"
                      onCheckedChange={(checked) =>
                        onUpdateTab(active.id, { alpnOverride: checked })
                      }
                    />
                  </label>
                </div>

                {/* Item 11: Streaming response timeout (ms) */}
                <div className="border-b border-border px-3 py-2.5">
                  <label className="grid gap-1 text-xs">
                    <span className="font-medium text-muted-foreground">
                      Streaming response timeout (ms)
                    </span>
                    <div className="flex items-center gap-2">
                      <Input
                        type="number"
                        min={0}
                        step={500}
                        value={timeoutDraft}
                        onChange={(e) => {
                          const raw = e.target.value;
                          setTimeoutDraft(raw);
                          if (!raw.trim()) {
                            onUpdateTab(active.id, { streamingTimeoutMs: null });
                            return;
                          }
                          const parsed = Number.parseInt(raw, 10);
                          if (Number.isFinite(parsed) && parsed > 0) {
                            onUpdateTab(active.id, { streamingTimeoutMs: parsed });
                          }
                        }}
                        onBlur={() => {
                          const parsed = Number.parseInt(timeoutDraft, 10);
                          if (!timeoutDraft.trim() || !Number.isFinite(parsed) || parsed <= 0) {
                            setTimeoutDraft("");
                            onUpdateTab(active.id, { streamingTimeoutMs: null });
                          } else {
                            setTimeoutDraft(String(parsed));
                            onUpdateTab(active.id, { streamingTimeoutMs: parsed });
                          }
                        }}
                        placeholder="Default (30000)"
                        className="font-mono tabular-nums"
                      />
                      {opts.timeoutMs !== null && (
                        <Button
                          variant="ghost"
                          size="xs"
                          onClick={() => {
                            setTimeoutDraft("");
                            onUpdateTab(active.id, { streamingTimeoutMs: null });
                          }}
                        >
                          {t("common.clear")}
                        </Button>
                      )}
                    </div>
                  </label>
                </div>

                {/* Request encoding (charset) */}
                <div className="border-b border-border px-3 py-2.5">
                  <div className="mb-1.5 text-xs font-medium text-muted-foreground">
                    Request encoding (charset)
                  </div>
                  <div
                    role="radiogroup"
                    aria-label="Request encoding charset"
                    className="grid gap-1"
                  >
                    {requestCharsetOptions.map((cs) => {
                      const selected =
                        opts.requestCharset.toUpperCase() === cs.value.toUpperCase();
                      return (
                        <button
                          key={cs.value}
                          type="button"
                          role="radio"
                          aria-checked={selected}
                          onClick={() => onUpdateTab(active.id, { requestCharset: cs.value })}
                          className={cn(
                            "inline-flex h-7 items-center justify-between rounded-sm border px-2 text-xs transition-colors cursor-pointer focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring",
                            selected
                              ? "border-primary bg-primary/10 font-medium text-foreground"
                              : "border-border bg-background text-muted-foreground hover:bg-accent hover:text-foreground",
                          )}
                        >
                          <span>{cs.label}</span>
                          {selected && <Check className="h-3 w-3 shrink-0 text-primary" />}
                        </button>
                      );
                    })}
                  </div>
                </div>

                {/* Global Message editor & Repeater settings links */}
                <div className="p-1 flex flex-col gap-0.5">
                  <button
                    type="button"
                    onClick={() => {
                      setSettingsOpen(false);
                      onOpenSettings("ui.editor");
                    }}
                    className="flex w-full items-center gap-2 rounded-sm px-2 py-1.5 text-xs text-foreground transition-colors hover:bg-accent hover:text-accent-foreground cursor-pointer focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring"
                  >
                    <Settings className="h-3.5 w-3.5 text-muted-foreground" />
                    <span>{t("settings.messageEditor")}...</span>
                  </button>
                  <button
                    type="button"
                    onClick={() => {
                      setSettingsOpen(false);
                      onOpenSettings("ui.editor");
                    }}
                    className="flex w-full items-center gap-2 rounded-sm px-2 py-1.5 text-xs text-foreground transition-colors hover:bg-accent hover:text-accent-foreground cursor-pointer focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring"
                  >
                    <SlidersHorizontal className="h-3.5 w-3.5 text-muted-foreground" />
                    <span>Global Repeater settings...</span>
                  </button>
                </div>
              </PopoverPrimitive.Content>
            </PopoverPrimitive.Portal>
          </PopoverPrimitive.Root>

          <Button
            variant="outline"
            size="sm"
            disabled={!sending}
            onClick={handleCancel}
            className="shrink-0"
          >
            {t("repeater.cancel")}
          </Button>

          {/* History Navigation: < v  and  > v  Jump Popovers */}
          <div className="inline-flex shrink-0 items-center gap-1">
            {/* Back step + Back jump popover (< v) */}
            <div className="inline-flex items-center rounded-sm border border-border bg-card">
              <Button
                variant="ghost"
                size="icon-xs"
                disabled={active.historyIdx <= 0}
                aria-label={t("common.prev")}
                title={t("common.prev")}
                className="rounded-r-none"
                onClick={() => jumpToHistoryIndex(active, active.historyIdx - 1)}
              >
                <ChevronLeft className="h-3.5 w-3.5" />
              </Button>
              <PopoverPrimitive.Root open={backHistoryOpen} onOpenChange={setBackHistoryOpen}>
                <PopoverPrimitive.Trigger asChild>
                  <Button
                    variant="ghost"
                    size="icon-xs"
                    disabled={active.history.length === 0}
                    aria-label="Back history jump list"
                    title="Jump to historical request (newest first)"
                    className="w-5 rounded-l-none border-l border-border px-0"
                  >
                    <ChevronDown className="h-3 w-3" />
                  </Button>
                </PopoverPrimitive.Trigger>
                <PopoverPrimitive.Portal>
                  <PopoverPrimitive.Content
                    align="start"
                    sideOffset={4}
                    className="z-50 w-[440px] max-h-72 overflow-y-auto overscroll-contain rounded-md border border-border bg-popover p-1.5 text-popover-foreground shadow-md outline-none"
                  >
                    <div className="flex items-center justify-between border-b border-border px-2 py-1 text-xs font-semibold text-muted-foreground tabular-nums">
                      <span className="inline-flex items-center gap-1.5">
                        <History className="h-3.5 w-3.5" />
                        Send history ({active.history.length})
                      </span>
                      <span>
                        Viewing {active.historyIdx + 1} / {active.history.length}
                      </span>
                    </div>
                    <div className="mt-1 grid gap-0.5">
                      {historyIndicesDesc.map((idx) =>
                        renderHistoryEntryRow(active.history[idx], idx),
                      )}
                    </div>
                  </PopoverPrimitive.Content>
                </PopoverPrimitive.Portal>
              </PopoverPrimitive.Root>
            </div>

            <span className="px-1 text-xs text-muted-foreground tabular-nums">
              {active.history.length === 0
                ? "0 / 0"
                : `${active.historyIdx + 1} / ${active.history.length}`}
            </span>

            {/* Forward step + Forward jump popover (> v) */}
            <div className="inline-flex items-center rounded-sm border border-border bg-card">
              <Button
                variant="ghost"
                size="icon-xs"
                disabled={active.historyIdx >= active.history.length - 1}
                aria-label={t("common.next")}
                title={t("common.next")}
                className="rounded-r-none"
                onClick={() => jumpToHistoryIndex(active, active.historyIdx + 1)}
              >
                <ChevronRight className="h-3.5 w-3.5" />
              </Button>
              <PopoverPrimitive.Root open={fwdHistoryOpen} onOpenChange={setFwdHistoryOpen}>
                <PopoverPrimitive.Trigger asChild>
                  <Button
                    variant="ghost"
                    size="icon-xs"
                    disabled={active.history.length === 0}
                    aria-label="Forward history jump list"
                    title="Jump to historical request (chronological)"
                    className="w-5 rounded-l-none border-l border-border px-0"
                  >
                    <ChevronDown className="h-3 w-3" />
                  </Button>
                </PopoverPrimitive.Trigger>
                <PopoverPrimitive.Portal>
                  <PopoverPrimitive.Content
                    align="start"
                    sideOffset={4}
                    className="z-50 w-[440px] max-h-72 overflow-y-auto overscroll-contain rounded-md border border-border bg-popover p-1.5 text-popover-foreground shadow-md outline-none"
                  >
                    <div className="flex items-center justify-between border-b border-border px-2 py-1 text-xs font-semibold text-muted-foreground tabular-nums">
                      <span className="inline-flex items-center gap-1.5">
                        <History className="h-3.5 w-3.5" />
                        Send history (chronological)
                      </span>
                      <span>
                        Viewing {active.historyIdx + 1} / {active.history.length}
                      </span>
                    </div>
                    <div className="mt-1 grid gap-0.5">
                      {historyIndicesAsc.map((idx) =>
                        renderHistoryEntryRow(active.history[idx], idx),
                      )}
                    </div>
                  </PopoverPrimitive.Content>
                </PopoverPrimitive.Portal>
              </PopoverPrimitive.Root>
            </div>
          </div>

          {/* Repeater Actions Dropdown Menu */}
          <DropdownMenu>
            <DropdownMenuTrigger asChild>
              <Button variant="outline" size="sm" className="shrink-0 gap-1">
                {t("common.actions")}
                <ChevronDown className="h-3 w-3 text-muted-foreground" />
              </Button>
            </DropdownMenuTrigger>
            <DropdownMenuContent align="start" className="w-64">
              <DropdownMenuItem onClick={handleChangeRequestMethod}>
                <ArrowLeftRight className="text-muted-foreground" />
                <span>
                  Change request method ({currentMethod === "GET" ? "GET -> POST" : `${currentMethod} -> GET`})
                </span>
              </DropdownMenuItem>
              <DropdownMenuSeparator />
              <div className="px-2 py-1 text-xs font-semibold uppercase tracking-wider text-muted-foreground">
                Change body encoding
              </div>
              <DropdownMenuItem onClick={() => handleChangeBodyEncoding("form")}>
                <FileCode2 className="text-muted-foreground" />
                <span>Form URL-encoded</span>
              </DropdownMenuItem>
              <DropdownMenuItem onClick={() => handleChangeBodyEncoding("json")}>
                <Braces className="text-muted-foreground" />
                <span>JSON</span>
              </DropdownMenuItem>
              <DropdownMenuItem onClick={() => handleChangeBodyEncoding("multipart")}>
                <Layers className="text-muted-foreground" />
                <span>Multipart</span>
              </DropdownMenuItem>
              <DropdownMenuSeparator />
              <DropdownMenuItem onClick={openPasteUrlDialog}>
                <ClipboardPaste className="text-muted-foreground" />
                <span>{t("editor.pasteUrlAsRequest")}</span>
              </DropdownMenuItem>
              <DropdownMenuItem
                disabled={!active.responseRaw}
                onClick={handleCopyLinksInResponse}
              >
                <Link2 className="text-muted-foreground" />
                <span>{t("editor.copyLinks")}</span>
              </DropdownMenuItem>
            </DropdownMenuContent>
          </DropdownMenu>

          {/* Active non-UTF-8 request encoding control */}
          {isNonUtf8Charset && (
            <button
              type="button"
              onClick={() => setSettingsOpen(true)}
              className="inline-flex h-5 shrink-0 items-center rounded-sm border border-[var(--info-border)] bg-[var(--info-bg)] px-2 font-mono text-xs font-medium text-[var(--info-fg)] hover:opacity-90 cursor-pointer transition-colors focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring"
              title={`Request encoding: ${opts.requestCharset} (click to change)`}
              aria-label={`Request encoding: ${opts.requestCharset}`}
            >
              {opts.requestCharset}
            </button>
          )}

          {/* Active redirect mode control */}
          {opts.followRedirects !== "never" && activeRedirectOption && (
            <button
              type="button"
              onClick={() => setSettingsOpen(true)}
              className="hidden h-5 shrink-0 items-center rounded-sm border border-border bg-card px-2 font-mono text-xs font-medium text-muted-foreground hover:bg-accent hover:text-foreground cursor-pointer transition-colors focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring lg:inline-flex"
              title={`Follow redirections: ${activeRedirectOption.label} (click to change)`}
              aria-label={`Follow redirections: ${activeRedirectOption.label}`}
            >
              3xx: {activeRedirectOption.shortLabel}
            </button>
          )}
        </div>

        {/* Right: Target + SNI indicator + Protocol toggle + Help */}
        <div className="ml-auto flex shrink-0 items-center gap-1.5">
          <button
            type="button"
            onClick={openTargetEditor}
            className="inline-flex items-center gap-1.5 rounded-sm px-2 py-1 text-xs text-foreground hover:bg-accent cursor-pointer focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring"
          >
            <span className="text-muted-foreground">{t("repeater.target")}:</span>
            <span className="max-w-[140px] xl:max-w-[220px] truncate font-semibold font-mono tabular-nums">
              {targetSummary}
            </span>
            {activeSni && (
              <Badge
                variant="info"
                className="font-mono text-xs"
                title={`Custom TLS SNI override: ${activeSni}`}
              >
                SNI: {activeSni}
              </Badge>
            )}
            <Pencil className="h-3 w-3 shrink-0 text-muted-foreground" />
          </button>
          <button
            type="button"
            aria-pressed={active.http2}
            aria-label={t("repeater.protocolToggle")}
            onClick={() => onUpdateTab(active.id, { http2: !active.http2 })}
            className="inline-flex h-6 shrink-0 items-center rounded-sm border border-border bg-card px-2 font-mono text-xs font-medium text-foreground hover:bg-accent cursor-pointer transition-colors focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring"
            title={t("repeater.protocolToggle")}
          >
            {active.http2 ? "HTTP/2" : "HTTP/1.1"}
          </button>
          <Button
            variant="ghost"
            size="icon-xs"
            onClick={() => setHelpDialog(true)}
            aria-label="Repeater shortcuts and help"
            title="Repeater shortcuts and help"
          >
            <HelpCircle className="h-3.5 w-3.5" />
          </Button>
        </div>
      </div>

      {/* Main 3-column workspace: Request | Response | RightRailDock */}
      <div className="flex flex-1 min-h-0 overflow-hidden">
        <div className="flex-1 min-w-0">
          <MessagePair
            requestRaw={active.requestRaw}
            responseRaw={active.responseRaw}
            editableRequest={true}
            onChangeRequest={(next) => onUpdateTab(active.id, { requestRaw: next })}
            onTargetExtracted={handleTargetExtracted}
            detectedCharset={active.detectedCharset}
            rawResponseBase64={active.rawResponseBase64}
            onSelectionChange={setSelectedText}
            onSelectionBytesChange={(bytes, offset) => {
              setSelectedBytes(bytes);
              setSelectedBytesOffset(offset);
            }}
            contextActions={contextActions}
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
                  requestRaw={active.requestRaw}
                  responseRaw={active.responseRaw}
                  editable={true}
                  onRequestChange={(next) => onUpdateTab(active.id, { requestRaw: next })}
                  selectedText={selectedText}
                  selectedBytes={selectedBytes}
                  selectedBytesOffset={selectedBytesOffset}
                  onSendToDecoder={contextActions?.onSendToDecoder}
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
                  notes={active.notes}
                  onChange={(notes) => onUpdateTab(active.id, { notes })}
                />
              ),
            },
            {
              id: "actions",
              label: t("inspector.customActions"),
              icon: <Zap />,
              content: (
                <CustomActionsPanel
                  host={active.host}
                  port={active.port}
                  secure={active.secure}
                  requestRaw={active.requestRaw}
                  responseRaw={active.responseRaw}
                  onApplyRequest={(next) => onUpdateTab(active.id, { requestRaw: next })}
                />
              ),
            },
          ]}
        />
      </div>

      {/* Status Footer: Left status & persistent error alerts | Right bytes & ms */}
      <div className="flex min-h-7 h-auto shrink-0 flex-wrap items-center justify-between gap-2 border-t border-border bg-background/60 px-3 py-1 text-xs text-muted-foreground tabular-nums">
        <div className="flex flex-wrap items-center gap-2 min-w-0">
          {isErrorStatus ? (
            <div
              role="alert"
              className="flex items-center gap-2 rounded-sm border border-[var(--err-border)] bg-[var(--err-bg)] px-2 py-0.5 text-xs text-[var(--err-fg)]"
              title={statusText}
            >
              <span className="font-semibold shrink-0">{t("eventLog.error")}</span>
              <span className="break-words">
                {statusText.replace(/^(Error|Failed):\s*/, "")}
              </span>
            </div>
          ) : (
            <div role="status" aria-live="polite" className="flex items-center gap-2 min-w-0">
              {statusCode !== null && (
                <span className={statusPillClass(statusCode)}>{statusCode}</span>
              )}
              <span className="truncate" title={statusText}>
                {statusText}
              </span>
            </div>
          )}
          {actionFeedback?.tone === "error" && (
            <span
              role="alert"
              title={actionFeedback.message}
              className="inline-flex items-center gap-1.5 rounded-sm border border-[var(--err-border)] bg-[var(--err-bg)] px-2 py-0.5 text-xs font-medium text-[var(--err-fg)] break-words"
            >
              <span>{actionFeedback.message}</span>
              <button
                type="button"
                onClick={() => setActionFeedback(null)}
                aria-label={t("common.close")}
                title={t("common.close")}
                className="inline-flex h-4 w-4 shrink-0 items-center justify-center rounded-xs hover:bg-background/30 cursor-pointer focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring"
              >
                <X className="h-3 w-3" />
              </button>
            </span>
          )}
          <span role="status" aria-live="polite" className="inline-flex items-center">
            {actionFeedback?.tone === "ok" && (
              <span
                title={actionFeedback.message}
                className="shrink-0 rounded-sm border border-[var(--ok-border)] bg-[var(--ok-bg)] px-1.5 py-0.5 text-xs font-medium text-[var(--ok-fg)]"
              >
                {actionFeedback.message}
              </span>
            )}
          </span>
        </div>
        <span className="ml-auto shrink-0 font-mono text-xs text-muted-foreground tabular-nums">
          {responseBytes.toLocaleString()} bytes | {elapsedMillis.toLocaleString()} ms
        </span>
      </div>

      {/* Configure target details modal (with Override SNI) */}
      <Dialog open={targetDialog} onOpenChange={setTargetDialog}>
        <DialogContent className="max-w-sm p-5 gap-4">
          <div>
            <DialogTitle>{t("repeater.editTarget")}</DialogTitle>
            <DialogDescription className="mt-1">
              The server this Repeater request is sent to.
            </DialogDescription>
          </div>
          <div className="grid gap-3">
            <label className="grid gap-1 text-xs">
              <span className="font-medium text-muted-foreground">{t("target.host")}</span>
              <Input
                value={editHost}
                onChange={(e) => setEditHost(e.target.value)}
                onKeyDown={(e) => {
                  if (e.key === "Enter") saveTargetDetails();
                }}
                placeholder="api.example.com"
                className="font-mono"
              />
            </label>

            <div className="grid gap-2 rounded-sm border border-border bg-muted/40 p-2">
              <CheckboxRow
                checked={editOverrideSni}
                onCheckedChange={(checked) => setEditOverrideSni(checked)}
                label={t("repeater.overrideSni")}
                description="Send a different TLS Server Name Indication hostname during handshake."
              />
              {editOverrideSni && (
                <label className="grid gap-1 px-2 pb-1 text-xs">
                  <span className="font-medium text-muted-foreground">SNI hostname</span>
                  <Input
                    value={editSniHostname}
                    onChange={(e) => setEditSniHostname(e.target.value)}
                    onKeyDown={(e) => {
                      if (e.key === "Enter") saveTargetDetails();
                    }}
                    placeholder="cdn.example.com"
                    className="font-mono"
                  />
                </label>
              )}
            </div>

            <label className="grid gap-1 text-xs">
              <span className="font-medium text-muted-foreground">{t("target.port")}</span>
              <Input
                type="number"
                min={1}
                max={65535}
                value={editPort}
                onChange={(e) => setEditPort(e.target.value)}
                onKeyDown={(e) => {
                  if (e.key === "Enter") saveTargetDetails();
                }}
                placeholder="443"
                className="font-mono tabular-nums"
              />
            </label>

            <div className="grid gap-0.5">
              <CheckboxRow
                checked={editSecure}
                onCheckedChange={(checked) => {
                  setEditSecure(checked);
                  if (checked && editPort === "80") setEditPort("443");
                  if (!checked && editPort === "443") setEditPort("80");
                }}
                label={t("repeater.useHttps")}
              />
              <CheckboxRow
                checked={editUpdateHostHeader}
                onCheckedChange={setEditUpdateHostHeader}
                label="Update Host header in request"
              />
            </div>
          </div>
          <div className="flex justify-end gap-2">
            <Button variant="outline" size="sm" onClick={() => setTargetDialog(false)}>
              {t("common.cancel")}
            </Button>
            <Button variant="default" size="sm" onClick={saveTargetDetails}>
              {t("common.saveTarget")}
            </Button>
          </div>
        </DialogContent>
      </Dialog>

      {/* Add tab to group modal */}
      <Dialog
        open={groupDialogTabId !== null}
        onOpenChange={(open) => {
          if (!open) setGroupDialogTabId(null);
        }}
      >
        <DialogContent className="max-w-sm p-5 gap-4">
          <div>
            <DialogTitle>{t("repeater.addTabToGroup")}</DialogTitle>
            <DialogDescription className="mt-1">
              Assign a named color badge to organize related Repeater tabs.
            </DialogDescription>
          </div>
          <div className="grid gap-3">
            <div className="grid gap-1.5">
              <span className="text-xs font-medium text-muted-foreground">Quick groups</span>
              <div className="flex flex-wrap gap-1.5">
                {existingGroups.map((g) => (
                  <button
                    key={g.name}
                    type="button"
                    onClick={() => {
                      setGroupNameDraft(g.name);
                      setGroupColorDraft(g.color);
                    }}
                    className={cn(
                      "inline-flex h-6 items-center gap-1.5 rounded-sm border px-2 text-xs font-medium text-foreground cursor-pointer transition-colors focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring",
                      groupNameDraft === g.name ? "border-primary" : "border-border",
                    )}
                    style={{ backgroundColor: groupBgToken(g.color) }}
                  >
                    {g.name}
                  </button>
                ))}
              </div>
            </div>

            <label className="grid gap-1 text-xs">
              <span className="font-medium text-muted-foreground">Group name</span>
              <Input
                value={groupNameDraft}
                onChange={(e) => setGroupNameDraft(e.target.value)}
                onKeyDown={(e) => {
                  if (e.key === "Enter") applyTabGroup();
                }}
                placeholder="Auth, API, Admin, or custom name"
              />
            </label>

            <div className="grid gap-1.5">
              <span className="text-xs font-medium text-muted-foreground">Group color</span>
              <div className="flex flex-wrap gap-1.5" role="radiogroup" aria-label="Group color">
                {GROUP_COLOR_TOKENS.map((c) => {
                  const selected = groupColorDraft === c.color;
                  return (
                    <button
                      key={c.color}
                      type="button"
                      role="radio"
                      aria-checked={selected}
                      aria-label={c.label}
                      title={c.label}
                      onClick={() => setGroupColorDraft(c.color)}
                      className={cn(
                        "inline-flex h-6 w-6 items-center justify-center rounded-sm border cursor-pointer focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring",
                        selected ? "border-primary ring-1 ring-primary" : "border-border",
                      )}
                      style={{ backgroundColor: c.cssVar }}
                    >
                      {selected && <Check className="h-3 w-3 text-foreground" />}
                    </button>
                  );
                })}
              </div>
            </div>
          </div>
          <div className="flex items-center justify-between gap-2">
            <Button
              variant="ghost"
              size="sm"
              onClick={() => {
                if (!groupDialogTabId) return;
                onUpdateTab(groupDialogTabId, { groupName: undefined, groupColor: undefined });
                setGroupDialogTabId(null);
                flashFeedback("Removed tab from group");
              }}
            >
              Remove group
            </Button>
            <div className="flex gap-2">
              <Button variant="outline" size="sm" onClick={() => setGroupDialogTabId(null)}>
                {t("common.cancel")}
              </Button>
              <Button variant="default" size="sm" onClick={applyTabGroup}>
                {t("common.apply")}
              </Button>
            </div>
          </div>
        </DialogContent>
      </Dialog>

      {/* Paste URL as request modal */}
      <Dialog open={pasteUrlDialog} onOpenChange={setPasteUrlDialog}>
        <DialogContent className="max-w-md p-5 gap-4">
          <div>
            <DialogTitle>{t("editor.pasteUrlAsRequest")}</DialogTitle>
            <DialogDescription className="mt-1">
              Build an HTTP GET request and update target host, port, and TLS automatically.
            </DialogDescription>
          </div>
          <div className="grid gap-2">
            <label className="grid gap-1 text-xs">
              <span className="font-medium text-muted-foreground">{t("target.url")}</span>
              <Input
                autoFocus
                value={pasteUrlValue}
                onChange={(e) => {
                  setPasteUrlValue(e.target.value);
                  if (pasteUrlError) setPasteUrlError(null);
                }}
                onKeyDown={(e) => {
                  if (e.key === "Enter") {
                    e.preventDefault();
                    applyPastedUrl();
                  }
                }}
                placeholder="https://api.example.com:8443/v2/items?q=test"
                className="font-mono"
              />
            </label>
            {pasteUrlError && (
              <p role="alert" className="text-xs text-[var(--err-fg)]">
                {pasteUrlError}
              </p>
            )}
          </div>
          <div className="flex justify-end gap-2">
            <Button variant="outline" size="sm" onClick={() => setPasteUrlDialog(false)}>
              {t("common.cancel")}
            </Button>
            <Button variant="default" size="sm" onClick={applyPastedUrl}>
              {t("common.apply")}
            </Button>
          </div>
        </DialogContent>
      </Dialog>

      {/* Repeater shortcuts help modal */}
      <Dialog open={helpDialog} onOpenChange={setHelpDialog}>
        <DialogContent className="max-w-sm p-5 gap-4">
          <div>
            <DialogTitle>{t("settings.hotkeys")}</DialogTitle>
            <DialogDescription className="mt-1">
              Quick keyboard and workflow actions for Repeater tabs.
            </DialogDescription>
          </div>
          <div className="grid gap-2 text-xs">
            <div className="flex items-center justify-between gap-2">
              <span className="text-muted-foreground">Send active request</span>
              <span className="font-mono text-foreground">
                Ctrl+Space / {formatShortcut("Mod+Enter")}
              </span>
            </div>
            <div className="flex items-center justify-between gap-2">
              <span className="text-muted-foreground">Toggle HTTP/1.1 or HTTP/2</span>
              <span className="font-mono text-foreground">Click protocol badge</span>
            </div>
            <div className="flex items-center justify-between gap-2">
              <span className="text-muted-foreground">Rename or group tab</span>
              <span className="font-mono text-foreground">Right-click or double-click tab</span>
            </div>
            <div className="flex items-center justify-between gap-2">
              <span className="text-muted-foreground">Jump through send history</span>
              <span className="font-mono text-foreground">Use &lt; v or &gt; v menus</span>
            </div>
          </div>
          <div className="flex justify-end">
            <Button variant="default" size="sm" onClick={() => setHelpDialog(false)}>
              {t("common.close")}
            </Button>
          </div>
        </DialogContent>
      </Dialog>
    </div>
  );
}
