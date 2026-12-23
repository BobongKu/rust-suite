import type {
  AiClientDto,
  AiClientToggleResultDto,
  AlertItem,
  AttackSurfaceSnapshotDto,
  BrowserEngineInfoDto,
  SurfaceAnnotationDto,
  SurfaceAnnotationPatchDto,
  SurfaceEndpointDossierDto,
  SurfaceEndpointDto,
  SurfacePrincipalDto,
  BrowserNoiseConfigDto,
  CaptureDiagnoseDto,
  DecodedMessageDto,
  DecoderAnalysisDto,
  DecoderStep,
  DiffBlockDto,
  HighlightColor,
  HttpEntry,
  HttpEntryDetailDto,
  InterceptItem,
  IntruderAttackRequest,
  IntruderAttackStarted,
  IntruderFinishedDto,
  IntruderResultDto,
  IssueItem,
  LoggerConfigDto,
  MatchReplaceRuleDto,
  McpConfigDto,
  McpLogEntryDto,
  McpRiskLevel,
  McpStatusDto,
  McpToolInfoDto,
  ActiveProbeDto,
  DeclarativeProbeSpec,
  MobileAppControlRequest,
  MobileAppControlResultDto,
  MobileDeviceDto,
  MobileEventQuery,
  ProcessTreeSnapshotDto,
  RunningProcessDto,
  MobileLaunchRequest,
  MobileLaunchResultDto,
  MobileSnapshotDto,
  MobileCaptureSessionDto,
  MobileFirewallStateDto,
  MobileSystemImageDto,
  MobileImageCatalog,
  MobileImageProgress,
  MobileEnvSetupPlan,
  MobileEnvProgress,
  MobileEnvInstallResult,
  MobileHardwareProfileDto,
  MobileCreateAvdRequest,
  MobileCreateAvdResultDto,
  MobileLogEntryDto,
  MobileNetworkConfigReportDto,
  MobileScreenshotResultDto,
  MobileStatusDto,
  MobileSymbolsResultDto,
  MobileUiInteractRequest,
  MobileUiInteractResultDto,
  RuntimeProbeEventDto,
  MemoryStatsDto,
  NetworkOptionsDto,
  OastInteractionDto,
  OastStatusDto,
  OrganizerItemDto,
  PayloadPresetDto,
  PayloadProcessingRuleDto,
  ProtobufFieldEditDto,
  ProtocolInspectionDto,
  ProxyListenerDto,
  ProxyListenerUpdateDto,
  ProxyOptionsDto,
  ProxyRuleDto,
  ProxyStatusDto,
  RepeaterSendRequest,
  RepeaterSendResponse,
  RunScriptRequest,
  RunScriptResponse,
  ScopeRuleDto,
  SequencerAnalysisDto,
  SequencerCaptureRequest,
  SequencerCaptureResponse,
  SystemFontsDto,
  TcpByteSpanDto,
  TcpCodecConfigDto,
  TcpCodecDecryptResultDto,
  TcpCodecProfileDto,
  TcpCodecSaveResultDto,
  TcpConnectionKeysDto,
  TcpConnectionKeysSaveResultDto,
  TcpKeyValueDto,
  TcpListenerConfigDto,
  TcpListenerDto,
  TcpPacketDto,
  TcpRepeaterRequestDto,
  TcpRepeaterResponseDto,
  TcpStageTraceDto,
  TcpStatusDto,
  TlsPassthroughConfigDto,
  TlsPassthroughRuleDto,
  TunCaptureScope,
  TunStatusDto,
  UdpEvent,
  UdpListenerDto,
  UdpSendResult,
  WsFrameItem,
} from "./types";
import {
  createDefaultDirectionPipeline,
  createDefaultFraming,
  createDefaultStage,
  createDefaultTcpCodec,
  summarizeTcpCodec,
} from "@/lib/tcpCodecHelpers";
import { isTauri, tauriInvoke } from "./runtime";
import { createProjectApi } from "./projectApi";
import { createPreviewProjects, formatPreviewClock } from "./previewProjects";

export { isTauri } from "./runtime";

// Local browser event bus so browser preview mode supports streaming Intruder/OAST events too.
type Listener = (payload: unknown) => void;
const localBus = new Map<string, Set<Listener>>();

function emitLocal(eventName: string, payload: unknown) {
  const set = localBus.get(eventName);
  if (!set) return;
  for (const fn of set) fn(payload);
}

export async function listenEvent<T>(
  eventName: string,
  handler: (payload: T) => void,
): Promise<() => void> {
  if (!isTauri()) {
    let set = localBus.get(eventName);
    if (!set) {
      set = new Set();
      localBus.set(eventName, set);
    }
    const wrapped: Listener = (p) => handler(p as T);
    set.add(wrapped);
    return () => {
      set?.delete(wrapped);
    };
  }
  const { listen } = await import("@tauri-apps/api/event");
  const unlisten = await listen<T>(eventName, (ev) => handler(ev.payload));
  return unlisten;
}

// ---- Fallback local dataset for browser preview mode ----
const DEMO_ENTRIES: HttpEntry[] = [
  {
    id: 220,
    tool: "Proxy",
    host: "https://api.openbank.test",
    port: 443,
    secure: true,
    method: "POST",
    url: "/api/v2/transfer",
    path: "/api/v2/transfer",
    query: "",
    hasParams: true,
    paramCount: 3,
    edited: false,
    statusCode: 200,
    length: 618,
    mimeType: "JSON",
    extension: "",
    title: "",
    notes: "",
    tls: "TLS 1.3",
    ip: "127.0.0.1",
    time: "12:30:32 14 Dec 2026",
    listenerPort: 8080,
    responseTimeMs: 42,
    protocol: "HTTP/2",
    inScope: true,
    clientPid: 18420,
    clientProcess: "Google Chrome",
    requestRaw:
      "POST /api/v2/transfer HTTP/2\r\nHost: api.openbank.test\r\nAuthorization: Bearer eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiJ1c2VyXzQyIiwicm9sZSI6ImFuYWx5c3QifQ.sig\r\nContent-Type: application/json\r\nCookie: session=s9f2k18x; theme=light\r\nOrigin: https://app.openbank.test\r\nUser-Agent: Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) Chrome/135.0.0.0\r\n\r\n{\"from\":\"acct_102\",\"to\":\"acct_998\",\"amount\":250.00}",
    responseRaw:
      "HTTP/2 200 OK\r\ncontent-type: application/json\r\ncache-control: no-store\r\nx-request-id: req_01j9x7k\r\nset-cookie: session=s9f2k18x; HttpOnly; Secure; SameSite=Lax\r\n\r\n{\"status\":\"completed\",\"transferId\":\"tx_88412\",\"remainingBalance\":4750.00}",
  },
  {
    id: 219,
    tool: "Proxy",
    host: "https://api.openbank.test",
    port: 443,
    secure: true,
    method: "GET",
    url: "/api/v2/accounts/me?expand=limits",
    path: "/api/v2/accounts/me",
    query: "expand=limits",
    hasParams: true,
    paramCount: 1,
    edited: false,
    statusCode: 200,
    length: 1284,
    mimeType: "JSON",
    extension: "",
    title: "",
    notes: "",
    tls: "TLS 1.3",
    ip: "127.0.0.1",
    time: "12:30:19 14 Dec 2026",
    listenerPort: 8080,
    responseTimeMs: 28,
    protocol: "HTTP/2",
    inScope: true,
    clientPid: 18420,
    clientProcess: "Google Chrome",
    requestRaw:
      "GET /api/v2/accounts/me?expand=limits HTTP/2\r\nHost: api.openbank.test\r\nAccept: application/json\r\nCookie: session=s9f2k18x\r\n\r\n",
    responseRaw:
      "HTTP/2 200 OK\r\ncontent-type: application/json\r\n\r\n{\"user\":\"user_42\",\"accounts\":[{\"id\":\"acct_102\",\"balance\":5000.00,\"dailyLimit\":10000}]}",
  },
  {
    id: 218,
    tool: "Proxy",
    host: "https://api.openbank.test",
    port: 443,
    secure: true,
    method: "DELETE",
    url: "/api/v2/sessions/old_88",
    path: "/api/v2/sessions/old_88",
    query: "",
    hasParams: false,
    paramCount: 0,
    edited: false,
    statusCode: 403,
    length: 198,
    mimeType: "JSON",
    extension: "",
    title: "",
    notes: "Missing CSRF header check",
    tls: "TLS 1.3",
    ip: "127.0.0.1",
    time: "12:29:54 14 Dec 2026",
    listenerPort: 8080,
    responseTimeMs: 18,
    protocol: "HTTP/2",
    inScope: true,
    clientPid: 44102,
    clientProcess: "curl",
    requestRaw:
      "DELETE /api/v2/sessions/old_88 HTTP/2\r\nHost: api.openbank.test\r\nCookie: session=s9f2k18x\r\n\r\n",
    responseRaw:
      "HTTP/2 403 Forbidden\r\ncontent-type: application/json\r\n\r\n{\"error\":\"forbidden\",\"reason\":\"missing_csrf_header\"}",
  },
  {
    id: 217,
    tool: "Proxy",
    host: "https://api.openbank.test",
    port: 443,
    secure: true,
    method: "POST",
    url: "/api/v2/auth/login",
    path: "/api/v2/auth/login",
    query: "",
    hasParams: true,
    paramCount: 2,
    edited: false,
    statusCode: 200,
    length: 412,
    mimeType: "JSON",
    extension: "",
    title: "",
    notes: "",
    tls: "TLS 1.3",
    ip: "127.0.0.1",
    time: "12:29:10 14 Dec 2026",
    listenerPort: 8080,
    responseTimeMs: 64,
    protocol: "HTTP/2",
    inScope: true,
    clientPid: 39210,
    clientProcess: "python3",
    requestRaw:
      "POST /api/v2/auth/login HTTP/2\r\nHost: api.openbank.test\r\nContent-Type: application/json\r\n\r\n{\"email\":\"analyst@openbank.test\",\"mfaCode\":\"482910\"}",
    responseRaw:
      "HTTP/2 200 OK\r\ncontent-type: application/json\r\nset-cookie: session=s9f2k18x; HttpOnly; Secure; SameSite=Lax\r\n\r\n{\"authenticated\":true,\"userId\":\"user_42\"}",
  },
  {
    id: 216,
    tool: "Proxy",
    host: "https://api.openbank.test",
    port: 443,
    secure: true,
    method: "GET",
    url: "/api/v2/reports/export?id=19",
    path: "/api/v2/reports/export",
    query: "id=19",
    hasParams: true,
    paramCount: 1,
    edited: false,
    statusCode: 500,
    length: 244,
    mimeType: "JSON",
    extension: "",
    title: "",
    notes: "",
    tls: "TLS 1.3",
    ip: "127.0.0.1",
    time: "12:28:40 14 Dec 2026",
    listenerPort: 8080,
    responseTimeMs: 112,
    protocol: "HTTP/1.1",
    inScope: true,
    clientPid: 44102,
    clientProcess: "curl",
    requestRaw:
      "GET /api/v2/reports/export?id=19 HTTP/1.1\r\nHost: api.openbank.test\r\nCookie: session=s9f2k18x\r\n\r\n",
    responseRaw:
      "HTTP/1.1 500 Internal Server Error\r\ncontent-type: application/json\r\n\r\n{\"error\":\"internal_error\",\"traceId\":\"tr_55a9c\"}",
  },
  {
    id: 215,
    tool: "Proxy",
    host: "https://cdn.static-assets.example",
    port: 443,
    secure: true,
    method: "GET",
    url: "/assets/app.bundle.js",
    path: "/assets/app.bundle.js",
    query: "",
    hasParams: false,
    paramCount: 0,
    edited: false,
    statusCode: 304,
    length: 0,
    mimeType: "script",
    extension: "js",
    title: "",
    notes: "",
    tls: "TLS 1.3",
    ip: "198.51.100.14",
    time: "12:27:51 14 Dec 2026",
    listenerPort: 8080,
    responseTimeMs: 9,
    protocol: "HTTP/2",
    inScope: false,
    clientPid: 18420,
    clientProcess: "Google Chrome",
    requestRaw:
      "GET /assets/app.bundle.js HTTP/2\r\nHost: cdn.static-assets.example\r\nIf-None-Match: \"v912\"\r\n\r\n",
    responseRaw: "HTTP/2 304 Not Modified\r\netag: \"v912\"\r\n\r\n",
  },
];

let localListeners: ProxyListenerDto[] = [
  {
    id: 0,
    index: 0,
    running: true,
    bind: "loopback",
    bindMode: "loopback",
    bindAddress: "127.0.0.1",
    port: 8080,
    interfaceLabel: "127.0.0.1:8080",
    http2: true,
    redirectHost: "",
    redirectPort: 0,
    forceTls: false,
    invisible: false,
    certMode: "per_host",
    certHostname: "",
    certFile: "",
    tlsProtocols: [],
    redirectLabel: "",
    certLabel: "Per-host",
    tlsLabel: "Default",
  },
];

let localCaFingerprint = "rust-suite-ca-spki-demo";
const DEFAULT_LOCAL_NOISE_HOSTS: string[] = [
  "update.googleapis.com",
  "clients1.google.com",
  "clients2.google.com",
  "clients3.google.com",
  "clients4.google.com",
  "clients5.google.com",
  "clients6.google.com",
  "clients2.googleusercontent.com",
  "clientservices.googleapis.com",
  "safebrowsing.googleapis.com",
  "safebrowsing-cache.google.com",
  "sb-ssl.google.com",
  "optimizationguide-pa.googleapis.com",
  "content-autofill.googleapis.com",
  "chromewebstore.googleapis.com",
  "chromefeedcontentsuggestions-pa.googleapis.com",
  "chromesyncpasswords-pa.googleapis.com",
  "chromiumdash.appspot.com",
  "translate.googleapis.com",
  "translate-pa.googleapis.com",
  "firebaselogging-pa.googleapis.com",
  "*.gvt1.com",
  "*.gvt2.com",
  "mtalk.google.com",
  "*.mtalk.google.com",
  "connectivitycheck.gstatic.com",
  "connectivitycheck.android.com",
  "chrome.cloudflare-dns.com",
  "dns.google",
  "pki.goog",
  "*.pki.goog",
  "ocsp.*",
  "ocsp2.*",
  "crl.*",
  "crl3.*",
  "crl4.*",
  "crls.*",
  "detectportal.firefox.com",
  "firefox.settings.services.mozilla.com",
  "incoming.telemetry.mozilla.org",
  "push.services.mozilla.com",
  "aus5.mozilla.org",
  "shavar.services.mozilla.com",
  "contile.services.mozilla.com",
  "merino.services.mozilla.com",
  "location.services.mozilla.com",
  "snippets.cdn.mozilla.net",
  "normandy.cdn.mozilla.net",
  "captive.apple.com",
  "mask.icloud.com",
  "mask-h2.icloud.com",
  "gsp-ssl.ls.apple.com",
  "gspe1-ssl.ls.apple.com",
  "configuration.apple.com",
  "www.msftconnecttest.com",
  "www.msftncsi.com",
  "config.edge.skype.com",
  "edge.microsoft.com",
  "smartscreen.microsoft.com",
  "nav-edge.smartscreen.microsoft.com",
  "arc.msn.com",
  "ntp.msn.com",
  "events.data.microsoft.com",
];
let localBrowserNoiseConfig: BrowserNoiseConfigDto = {
  enabled: true,
  startUrl: "rustsuite:start",
  hosts: [...DEFAULT_LOCAL_NOISE_HOSTS],
  defaultHosts: [...DEFAULT_LOCAL_NOISE_HOSTS],
  suppressedCount: 0,
};
const localDeletedIds = new Set<number>();
const localHighlights = new Map<number, HighlightColor | null>();
const localNotes = new Map<number, string>();
let localTlsPassthrough: TlsPassthroughConfigDto = {
  rules: [],
  autoAdd: false,
};
let localLoggerConfig: LoggerConfigDto = {
  memoryLimitMb: 100,
  maxRequestKb: 1024,
  maxResponseKb: 1024,
  tools: ["Target", "Proxy", "Intruder", "Repeater", "Sequencer", "Extensions"],
  ignoreSessionHandling: false,
  inScopeOnly: false,
  discardNoResponse: false,
  parameterizedOnly: false,
  mimeTypes: [
    "HTML",
    "Script",
    "XML",
    "CSS",
    "Other text",
    "Images",
    "Flash",
    "Other binary",
  ],
  statusClasses: ["2xx", "3xx", "4xx", "5xx"],
  searchTerm: "",
  searchRegex: false,
  searchCase: false,
  searchNegative: false,
};
let localOrganizerCollections: string[] = ["Inbox"];
const previewProjects = createPreviewProjects(DEMO_ENTRIES, clearPreviewUdpHistory);
const previewData = previewProjects.data;

let localProxyOptions: ProxyOptionsDto = {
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

let localResponseRules: ProxyRuleDto[] = [
  {
    id: "prr-0",
    enabled: false,
    booleanOp: "and",
    matchItem: "content type",
    relationship: "matches",
    condition: "text/html|application/json",
  },
];

let localNetworkOptions: NetworkOptionsDto = {
  connectTimeoutSec: 15,
  readTimeoutSec: 30,
  keepAlive: false,
  upstreamProxies: [],
};

let localProxyRules: ProxyRuleDto[] = [
  {
    id: "pr-0",
    enabled: true,
    booleanOp: "and",
    matchItem: "file extension",
    relationship: "does not match",
    condition: "(^gif$|^jpg$|^png$|^css$|^js$|^ico$)",
  },
];

let localSettings: Record<string, string> = {
  "browser.storeData": "false",
  "browser.noSandbox": "false",
  "browser.relaxSecurity": "false",
  "browser.stealthMode": "true",
  "browser.guestMode": "false",
  "browser.binaryPath": "",
  "oast.server": "https://oast.pro",
  "oast.token": "",
};

const DEFAULT_MATCH_REPLACE: MatchReplaceRuleDto[] = [
  {
    id: "mr-1",
    enabled: false,
    scope: "http",
    item: "Request header",
    name: "",
    match: "^User-Agent.*$",
    replace: "User-Agent: Mozilla/5.0 (Windows NT 10.0; Win64; x64) Edg/135.0",
    ruleType: "Regex",
    comment: "Emulate Edge",
  },
  {
    id: "mr-2",
    enabled: false,
    scope: "http",
    item: "Request header",
    name: "",
    match: "^If-Modified-Since.*$",
    replace: "",
    ruleType: "Regex",
    comment: "Require non-cached response",
  },
  {
    id: "mr-3",
    enabled: false,
    scope: "http",
    item: "Request header",
    name: "",
    match: "^Referer.*$",
    replace: "",
    ruleType: "Regex",
    comment: "Hide Referer header",
  },
];

const DEMO_SQLI_PRESETS: PayloadPresetDto[] = [
  {
    name: "Generic SQLi probes (8)",
    items: [
      "'",
      "\"",
      "' OR '1'='1",
      "' OR 1=1--",
      "\" OR 1=1--",
      "1' ORDER BY 1--+",
      "1' UNION SELECT NULL--",
      "'; WAITFOR DELAY '0:0:5'--",
    ],
  },
];

const UTF8_ENCODER = new TextEncoder();
const UTF8_DECODER = new TextDecoder("utf-8", { fatal: false });

function bytesToBase64(bytes: Uint8Array, urlSafe = false, padding?: boolean): string {
  let bin = "";
  for (let i = 0; i < bytes.length; i++) {
    bin += String.fromCharCode(bytes[i]);
  }
  let out = btoa(bin);
  if (urlSafe) {
    out = out.replace(/\+/g, "-").replace(/\//g, "_");
    if (padding !== true) out = out.replace(/=+$/, "");
  } else if (padding === false) {
    out = out.replace(/=+$/, "");
  }
  return out;
}

function base64ToBytes(input: string, urlSafe = false): Uint8Array {
  let clean = input.replace(/\s+/g, "");
  if (urlSafe || clean.includes("-") || clean.includes("_")) {
    clean = clean.replace(/-/g, "+").replace(/_/g, "/");
  }
  const rem = clean.length % 4;
  if (rem === 1) throw new Error("invalid Base64 length");
  if (rem > 0) clean += "=".repeat(4 - rem);
  const bin = atob(clean);
  const out = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
  return out;
}

function decodeBase64UrlLocal(input: string): string {
  return UTF8_DECODER.decode(base64ToBytes(input, true));
}

function encodeBase64UrlLocal(input: string): string {
  return bytesToBase64(UTF8_ENCODER.encode(input), true, false);
}

function hexLowerBytes(bytes: Uint8Array): string {
  let out = "";
  for (let i = 0; i < bytes.length; i++) {
    out += bytes[i].toString(16).padStart(2, "0");
  }
  return out;
}

function parseHexBytesFlexibleLocal(s: string): Uint8Array {
  let digits = "";
  for (let i = 0; i < s.length; i++) {
    const c = s[i];
    if ((c === "0" || c === "\\") && i + 1 < s.length && (s[i + 1] === "x" || s[i + 1] === "X")) {
      i += 1;
      continue;
    }
    if (/[\s:,;-]/.test(c)) continue;
    if (!/[0-9a-fA-F]/.test(c)) throw new Error(`Invalid hex character '${c}'`);
    digits += c;
  }
  if (digits.length % 2 !== 0) throw new Error("Hex input must have an even number of digits");
  const out = new Uint8Array(digits.length / 2);
  for (let i = 0; i < out.length; i++) {
    out[i] = parseInt(digits.slice(i * 2, i * 2 + 2), 16);
  }
  return out;
}

function formatHexWithDelimiterLocal(bytes: Uint8Array, delim: string): string {
  const d = delim.trim().toLowerCase();
  const arr = Array.from(bytes);
  if (d === "space" || d === "spaced" || d === " ") return arr.map((b) => b.toString(16).padStart(2, "0")).join(" ");
  if (d === "colon" || d === ":") return arr.map((b) => b.toString(16).padStart(2, "0")).join(":");
  if (d === "comma" || d === ",") return arr.map((b) => b.toString(16).padStart(2, "0")).join(",");
  if (d === "slash_x" || d === "\\x") return arr.map((b) => `\\x${b.toString(16).padStart(2, "0")}`).join("");
  if (d === "0x") return arr.map((b) => `0x${b.toString(16).padStart(2, "0")}`).join(" ");
  return hexLowerBytes(bytes);
}

function stepParamStr(step: DecoderStep, direct: string | number | undefined, ...keys: string[]): string {
  if (direct !== undefined && String(direct).trim().length > 0) return String(direct).trim();
  for (const key of keys) {
    const val = step.params?.[key];
    if (typeof val === "string" && val.trim().length > 0) return val.trim();
    if (typeof val === "number" || typeof val === "boolean") return String(val);
  }
  return "";
}

function stepParamRawStr(step: DecoderStep, direct: string | undefined, ...keys: string[]): string | undefined {
  if (direct !== undefined && direct.length > 0) return direct;
  for (const key of keys) {
    const val = step.params?.[key];
    if (typeof val === "string") return val;
  }
  return undefined;
}

function stepParamBool(
  step: DecoderStep,
  direct: boolean | undefined,
  fallback: boolean,
  ...keys: string[]
): boolean {
  if (typeof direct === "boolean") return direct;
  for (const key of keys) {
    const val = step.params?.[key];
    if (typeof val === "boolean") return val;
    if (typeof val === "string") {
      const low = val.trim().toLowerCase();
      if (low === "true" || low === "1" || low === "yes") return true;
      if (low === "false" || low === "0" || low === "no") return false;
    }
  }
  return fallback;
}

function stepParamNum(step: DecoderStep, direct: number | undefined, ...keys: string[]): number | undefined {
  if (typeof direct === "number" && !Number.isNaN(direct)) return direct;
  for (const key of keys) {
    const val = step.params?.[key];
    if (typeof val === "number" && !Number.isNaN(val)) return val;
    if (typeof val === "string" && val.trim().length > 0) {
      const n = Number(val.trim());
      if (!Number.isNaN(n)) return n;
    }
  }
  return undefined;
}

function stepIsDecodeLocal(step: DecoderStep, kind: string): boolean {
  const dir = stepParamStr(step, step.direction, "direction", "dir").toLowerCase();
  if (["decode", "decrypt", "decompress", "refang", "unescape", "reveal", "from_unix"].includes(dir)) {
    return true;
  }
  if (["encode", "encrypt", "compress", "defang", "escape", "hide", "to_unix"].includes(dir)) {
    return false;
  }
  return kind === "decode" || kind === "decrypt" || kind === "decompress";
}

// ---- Encoding Helpers (Base32 / Base58 / Base85 / Punycode / Morse) ----

const BASE32_ALPHA = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";
const BASE58_ALPHA = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz";
const RFC1924_ALPHA =
  "0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz!#$%&()*+-;<=>?@^_`{|}~";

function base32EncodeLocal(data: Uint8Array, padding = true): string {
  let out = "";
  let bits = 0;
  let buf = 0;
  for (let i = 0; i < data.length; i++) {
    buf = (buf << 8) | data[i];
    bits += 8;
    while (bits >= 5) {
      bits -= 5;
      out += BASE32_ALPHA[(buf >>> bits) & 0x1f];
    }
  }
  if (bits > 0) out += BASE32_ALPHA[(buf << (5 - bits)) & 0x1f];
  if (padding) {
    while (out.length % 8 !== 0) out += "=";
  }
  return out;
}

function base32DecodeLocal(input: string): Uint8Array {
  const out: number[] = [];
  let bits = 0;
  let buf = 0;
  for (const ch of input) {
    if (/\s/.test(ch) || ch === "=") continue;
    const idx = BASE32_ALPHA.indexOf(ch.toUpperCase());
    if (idx < 0) throw new Error(`invalid base32 character '${ch}'`);
    buf = (buf << 5) | idx;
    bits += 5;
    if (bits >= 8) {
      bits -= 8;
      out.push((buf >>> bits) & 0xff);
    }
  }
  return new Uint8Array(out);
}

function base58EncodeLocal(data: Uint8Array): string {
  if (data.length === 0) return "";
  let leadingZeros = 0;
  while (leadingZeros < data.length && data[leadingZeros] === 0) leadingZeros++;
  const digits = new Uint8Array(Math.floor((data.length * 138) / 100) + 1);
  let len = 0;
  for (let j = leadingZeros; j < data.length; j++) {
    let carry = data[j];
    let i = 0;
    for (; i < digits.length && (carry !== 0 || i < len); i++) {
      carry += digits[i] << 8;
      digits[i] = carry % 58;
      carry = Math.floor(carry / 58);
    }
    len = i;
  }
  let out = "1".repeat(leadingZeros);
  for (let i = len - 1; i >= 0; i--) out += BASE58_ALPHA[digits[i]];
  return out;
}

function base58DecodeLocal(input: string): Uint8Array {
  const cleaned = input.replace(/\s+/g, "");
  if (cleaned.length === 0) return new Uint8Array(0);
  let leadingOnes = 0;
  while (leadingOnes < cleaned.length && cleaned[leadingOnes] === "1") leadingOnes++;
  const bytes = new Uint8Array(Math.floor((cleaned.length * 733) / 1000) + 1);
  let len = 0;
  for (const ch of cleaned) {
    const val = BASE58_ALPHA.indexOf(ch);
    if (val < 0) throw new Error(`invalid Base58 character '${ch}'`);
    let carry = val;
    let i = 0;
    for (; i < bytes.length && (carry !== 0 || i < len); i++) {
      carry += bytes[i] * 58;
      bytes[i] = carry & 0xff;
      carry >>>= 8;
    }
    len = i;
  }
  const out = new Uint8Array(leadingOnes + len);
  for (let i = 0; i < len; i++) out[leadingOnes + i] = bytes[len - 1 - i];
  return out;
}

function ascii85EncodeLocal(data: Uint8Array): string {
  let out = "";
  for (let i = 0; i < data.length; i += 4) {
    const rem = Math.min(4, data.length - i);
    const b0 = data[i] ?? 0;
    const b1 = rem > 1 ? data[i + 1] : 0;
    const b2 = rem > 2 ? data[i + 2] : 0;
    const b3 = rem > 3 ? data[i + 3] : 0;
    if (rem === 4 && b0 === 0 && b1 === 0 && b2 === 0 && b3 === 0) {
      out += "z";
      continue;
    }
    let v = (((b0 << 24) >>> 0) | (b1 << 16) | (b2 << 8) | b3) >>> 0;
    const enc = new Array<string>(5);
    for (let k = 4; k >= 0; k--) {
      enc[k] = String.fromCharCode((v % 85) + 33);
      v = Math.floor(v / 85);
    }
    out += enc.slice(0, rem === 4 ? 5 : rem + 1).join("");
  }
  return out;
}

function ascii85DecodeLocal(input: string): Uint8Array {
  let s = input.trim();
  if (s.startsWith("<~")) s = s.slice(2);
  if (s.endsWith("~>")) s = s.slice(0, -2);
  const out: number[] = [];
  const group: number[] = [];
  for (const ch of s) {
    if (/\s/.test(ch)) continue;
    if (ch === "z") {
      if (group.length !== 0) throw new Error("'z' inside ASCII85 group");
      out.push(0, 0, 0, 0);
      continue;
    }
    const code = ch.charCodeAt(0);
    if (code < 33 || code > 117) throw new Error(`invalid ASCII85 character '${ch}'`);
    group.push(code - 33);
    if (group.length === 5) {
      let v = 0;
      for (const d of group) v = v * 85 + d;
      if (v > 0xffffffff) throw new Error("ASCII85 overflow");
      out.push((v >>> 24) & 0xff, (v >>> 16) & 0xff, (v >>> 8) & 0xff, v & 0xff);
      group.length = 0;
    }
  }
  if (group.length === 1) throw new Error("truncated ASCII85 group");
  if (group.length > 1) {
    const count = group.length;
    while (group.length < 5) group.push(84);
    let v = 0;
    for (const d of group) v = v * 85 + d;
    if (v > 0xffffffff) throw new Error("ASCII85 overflow");
    const bytes = [(v >>> 24) & 0xff, (v >>> 16) & 0xff, (v >>> 8) & 0xff, v & 0xff];
    for (let i = 0; i < count - 1; i++) out.push(bytes[i]);
  }
  return new Uint8Array(out);
}

function rfc1924EncodeLocal(data: Uint8Array): string {
  let out = "";
  for (let i = 0; i < data.length; i += 4) {
    const rem = Math.min(4, data.length - i);
    const b0 = data[i] ?? 0;
    const b1 = rem > 1 ? data[i + 1] : 0;
    const b2 = rem > 2 ? data[i + 2] : 0;
    const b3 = rem > 3 ? data[i + 3] : 0;
    let v = (((b0 << 24) >>> 0) | (b1 << 16) | (b2 << 8) | b3) >>> 0;
    const enc = new Array<string>(5);
    for (let k = 4; k >= 0; k--) {
      enc[k] = RFC1924_ALPHA[v % 85];
      v = Math.floor(v / 85);
    }
    out += enc.slice(0, rem === 4 ? 5 : rem + 1).join("");
  }
  return out;
}

function rfc1924DecodeLocal(input: string): Uint8Array {
  const out: number[] = [];
  const group: number[] = [];
  for (const ch of input) {
    if (/\s/.test(ch)) continue;
    const idx = RFC1924_ALPHA.indexOf(ch);
    if (idx < 0) throw new Error(`invalid RFC 1924 Base85 character '${ch}'`);
    group.push(idx);
    if (group.length === 5) {
      let v = 0;
      for (const d of group) v = v * 85 + d;
      if (v > 0xffffffff) throw new Error("RFC 1924 Base85 overflow");
      out.push((v >>> 24) & 0xff, (v >>> 16) & 0xff, (v >>> 8) & 0xff, v & 0xff);
      group.length = 0;
    }
  }
  if (group.length === 1) throw new Error("truncated RFC 1924 Base85 group");
  if (group.length > 1) {
    const count = group.length;
    while (group.length < 5) group.push(84);
    let v = 0;
    for (const d of group) v = v * 85 + d;
    if (v > 0xffffffff) throw new Error("RFC 1924 Base85 overflow");
    const bytes = [(v >>> 24) & 0xff, (v >>> 16) & 0xff, (v >>> 8) & 0xff, v & 0xff];
    for (let i = 0; i < count - 1; i++) out.push(bytes[i]);
  }
  return new Uint8Array(out);
}

function punycodeAdaptLocal(delta: number, numPoints: number, firstTime: boolean): number {
  let d = firstTime ? Math.floor(delta / 700) : delta >> 1;
  d += Math.floor(d / numPoints);
  let k = 0;
  while (d > 455) {
    d = Math.floor(d / 35);
    k += 36;
  }
  return k + Math.floor((36 * d) / (d + 38));
}

function punycodeEncodeLabelLocal(input: string): string {
  const cps = Array.from(input, (c) => c.codePointAt(0) ?? 0);
  let out = "";
  for (const cp of cps) {
    if (cp < 0x80) out += String.fromCharCode(cp);
  }
  const basicLen = out.length;
  let h = basicLen;
  if (basicLen > 0) out += "-";
  let n = 128;
  let delta = 0;
  let bias = 72;
  while (h < cps.length) {
    let m = 0x110000;
    for (const cp of cps) {
      if (cp >= n && cp < m) m = cp;
    }
    delta += (m - n) * (h + 1);
    n = m;
    for (const cp of cps) {
      if (cp < n) delta++;
      else if (cp === n) {
        let q = delta;
        for (let k = 36; ; k += 36) {
          const t = k <= bias ? 1 : k >= bias + 26 ? 26 : k - bias;
          if (q < t) break;
          const digit = t + ((q - t) % (36 - t));
          out += String.fromCharCode(digit < 26 ? 97 + digit : 48 + (digit - 26));
          q = Math.floor((q - t) / (36 - t));
        }
        out += String.fromCharCode(q < 26 ? 97 + q : 48 + (q - 26));
        bias = punycodeAdaptLocal(delta, h + 1, h === basicLen);
        delta = 0;
        h++;
      }
    }
    delta++;
    n++;
  }
  return out;
}

function punycodeDecodeLabelLocal(input: string): string {
  const output: number[] = [];
  const delim = input.lastIndexOf("-");
  const basic = delim >= 0 ? input.slice(0, delim) : "";
  const ext = delim >= 0 ? input.slice(delim + 1) : input;
  for (let i = 0; i < basic.length; i++) output.push(basic.charCodeAt(i));
  let n = 128;
  let i = 0;
  let bias = 72;
  let idx = 0;
  while (idx < ext.length) {
    const oldI = i;
    let w = 1;
    for (let k = 36; ; k += 36) {
      if (idx >= ext.length) throw new Error("truncated Punycode");
      const code = ext.charCodeAt(idx++);
      const digit =
        code >= 97 && code <= 122
          ? code - 97
          : code >= 65 && code <= 90
            ? code - 65
            : code >= 48 && code <= 57
              ? code - 48 + 26
              : -1;
      if (digit < 0) throw new Error("invalid Punycode character");
      i += digit * w;
      const t = k <= bias ? 1 : k >= bias + 26 ? 26 : k - bias;
      if (digit < t) break;
      w *= 36 - t;
    }
    const outLen = output.length + 1;
    bias = punycodeAdaptLocal(i - oldI, outLen, oldI === 0);
    n += Math.floor(i / outLen);
    i %= outLen;
    output.splice(i, 0, n);
    i++;
  }
  return String.fromCodePoint(...output);
}

const MORSE_MAP: Record<string, string> = {
  A: ".-", B: "-...", C: "-.-.", D: "-..", E: ".", F: "..-.", G: "--.", H: "....",
  I: "..", J: ".---", K: "-.-", L: ".-..", M: "--", N: "-.", O: "---", P: ".--.",
  Q: "--.-", R: ".-.", S: "...", T: "-", U: "..-", V: "...-", W: ".--", X: "-..-",
  Y: "-.--", Z: "--..", "0": "-----", "1": ".----", "2": "..---", "3": "...--",
  "4": "....-", "5": ".....", "6": "-....", "7": "--...", "8": "---..", "9": "----.",
  ".": ".-.-.-", ",": "--..--", "?": "..--..", "'": ".----.", "!": "-.-.--",
  "/": "-..-.", "(": "-.--.", ")": "-.--.-", "&": ".-...", ":": "---...",
  ";": "-.-.-.", "=": "-...-", "+": ".-.-.", "-": "-....-", "_": "..--.-",
  "\"": ".-..-.", "$": "...-..-", "@": ".--.-.",
};
const MORSE_REV: Record<string, string> = Object.fromEntries(
  Object.entries(MORSE_MAP).map(([k, v]) => [v, k]),
);

function morseEncodeLocal(input: string): string {
  return input
    .split("\n")
    .map((line) =>
      line
        .trim()
        .split(/\s+/)
        .filter(Boolean)
        .map((word) =>
          Array.from(word)
            .map((ch) => MORSE_MAP[ch.toUpperCase()])
            .filter(Boolean)
            .join(" "),
        )
        .filter(Boolean)
        .join(" / "),
    )
    .join("\n");
}

function morseDecodeLocal(input: string): string {
  return input
    .split("\n")
    .map((line) => {
      const norm = line.replace(/[\u00B7\u2022]/g, ".").replace(/[_\u2013\u2014]/g, "-");
      const words = norm.includes("/") ? norm.split("/") : norm.split("  ");
      return words
        .map((w) =>
          w
            .trim()
            .split(/\s+/)
            .filter(Boolean)
            .map((tok) => MORSE_REV[tok] ?? "?")
            .join(""),
        )
        .filter(Boolean)
        .join(" ");
    })
    .join("\n");
}

// ---- Pure-TS Crypto / Hash Primitives (MD5, SHA-1, SHA-224/256/384/512, HMAC, AES, RC4, CRC32, Adler32, FNV-1a, PBKDF2) ----

function rotl32(x: number, n: number): number {
  return ((x << n) | (x >>> (32 - n))) >>> 0;
}

function rotr32(x: number, n: number): number {
  return ((x >>> n) | (x << (32 - n))) >>> 0;
}

function md5BytesLocal(msg: Uint8Array): Uint8Array {
  const S = [
    7, 12, 17, 22, 7, 12, 17, 22, 7, 12, 17, 22, 7, 12, 17, 22,
    5, 9, 14, 20, 5, 9, 14, 20, 5, 9, 14, 20, 5, 9, 14, 20,
    4, 11, 16, 23, 4, 11, 16, 23, 4, 11, 16, 23, 4, 11, 16, 23,
    6, 10, 15, 21, 6, 10, 15, 21, 6, 10, 15, 21, 6, 10, 15, 21,
  ];
  const K = new Uint32Array(64);
  for (let i = 0; i < 64; i++) K[i] = Math.floor(Math.abs(Math.sin(i + 1)) * 0x100000000) >>> 0;
  const bitLen = msg.length * 8;
  const padLen = ((56 - ((msg.length + 1) % 64)) + 64) % 64;
  const buf = new Uint8Array(msg.length + 1 + padLen + 8);
  buf.set(msg);
  buf[msg.length] = 0x80;
  const view = new DataView(buf.buffer);
  view.setUint32(buf.length - 8, bitLen >>> 0, true);
  view.setUint32(buf.length - 4, Math.floor(bitLen / 0x100000000) >>> 0, true);
  let a0 = 0x67452301;
  let b0 = 0xefcdab89;
  let c0 = 0x98badcfe;
  let d0 = 0x10325476;
  for (let off = 0; off < buf.length; off += 64) {
    const M = new Uint32Array(16);
    for (let j = 0; j < 16; j++) M[j] = view.getUint32(off + j * 4, true);
    let A = a0, B = b0, C = c0, D = d0;
    for (let i = 0; i < 64; i++) {
      let F = 0, g = 0;
      if (i < 16) { F = (B & C) | (~B & D); g = i; }
      else if (i < 32) { F = (D & B) | (~D & C); g = (5 * i + 1) % 16; }
      else if (i < 48) { F = B ^ C ^ D; g = (3 * i + 5) % 16; }
      else { F = C ^ (B | ~D); g = (7 * i) % 16; }
      const tmp = (A + F + K[i] + M[g]) >>> 0;
      A = D; D = C; C = B; B = (B + rotl32(tmp, S[i])) >>> 0;
    }
    a0 = (a0 + A) >>> 0; b0 = (b0 + B) >>> 0; c0 = (c0 + C) >>> 0; d0 = (d0 + D) >>> 0;
  }
  const out = new Uint8Array(16);
  const ov = new DataView(out.buffer);
  ov.setUint32(0, a0, true); ov.setUint32(4, b0, true); ov.setUint32(8, c0, true); ov.setUint32(12, d0, true);
  return out;
}

function sha1BytesLocal(msg: Uint8Array): Uint8Array {
  const bitLen = msg.length * 8;
  const padLen = ((56 - ((msg.length + 1) % 64)) + 64) % 64;
  const buf = new Uint8Array(msg.length + 1 + padLen + 8);
  buf.set(msg);
  buf[msg.length] = 0x80;
  const view = new DataView(buf.buffer);
  view.setUint32(buf.length - 8, Math.floor(bitLen / 0x100000000) >>> 0, false);
  view.setUint32(buf.length - 4, bitLen >>> 0, false);
  let h0 = 0x67452301, h1 = 0xefcdab89, h2 = 0x98badcfe, h3 = 0x10325476, h4 = 0xc3d2e1f0;
  const w = new Uint32Array(80);
  for (let off = 0; off < buf.length; off += 64) {
    for (let i = 0; i < 16; i++) w[i] = view.getUint32(off + i * 4, false);
    for (let i = 16; i < 80; i++) w[i] = rotl32(w[i - 3] ^ w[i - 8] ^ w[i - 14] ^ w[i - 16], 1);
    let a = h0, b = h1, c = h2, d = h3, e = h4;
    for (let i = 0; i < 80; i++) {
      let f = 0, k = 0;
      if (i < 20) { f = (b & c) | (~b & d); k = 0x5a827999; }
      else if (i < 40) { f = b ^ c ^ d; k = 0x6ed9eba1; }
      else if (i < 60) { f = (b & c) | (b & d) | (c & d); k = 0x8f1bbcdc; }
      else { f = b ^ c ^ d; k = 0xca62c1d6; }
      const temp = (rotl32(a, 5) + f + e + k + w[i]) >>> 0;
      e = d; d = c; c = rotl32(b, 30); b = a; a = temp;
    }
    h0 = (h0 + a) >>> 0; h1 = (h1 + b) >>> 0; h2 = (h2 + c) >>> 0; h3 = (h3 + d) >>> 0; h4 = (h4 + e) >>> 0;
  }
  const out = new Uint8Array(20);
  const ov = new DataView(out.buffer);
  ov.setUint32(0, h0, false); ov.setUint32(4, h1, false); ov.setUint32(8, h2, false);
  ov.setUint32(12, h3, false); ov.setUint32(16, h4, false);
  return out;
}

const SHA256_K = new Uint32Array([
  0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
  0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
  0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
  0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
  0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
  0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
  0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
  0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2,
]);

function sha256Or224BytesLocal(msg: Uint8Array, is224: boolean): Uint8Array {
  const bitLen = msg.length * 8;
  const padLen = ((56 - ((msg.length + 1) % 64)) + 64) % 64;
  const buf = new Uint8Array(msg.length + 1 + padLen + 8);
  buf.set(msg);
  buf[msg.length] = 0x80;
  const view = new DataView(buf.buffer);
  view.setUint32(buf.length - 8, Math.floor(bitLen / 0x100000000) >>> 0, false);
  view.setUint32(buf.length - 4, bitLen >>> 0, false);
  let h0 = is224 ? 0xc1059ed8 : 0x6a09e667;
  let h1 = is224 ? 0x367cd507 : 0xbb67ae85;
  let h2 = is224 ? 0x3070dd17 : 0x3c6ef372;
  let h3 = is224 ? 0xf70e5939 : 0xa54ff53a;
  let h4 = is224 ? 0xffc00b31 : 0x510e527f;
  let h5 = is224 ? 0x68581511 : 0x9b05688c;
  let h6 = is224 ? 0x64f98fa7 : 0x1f83d9ab;
  let h7 = is224 ? 0xbefa4fa4 : 0x5be0cd19;
  const w = new Uint32Array(64);
  for (let off = 0; off < buf.length; off += 64) {
    for (let i = 0; i < 16; i++) w[i] = view.getUint32(off + i * 4, false);
    for (let i = 16; i < 64; i++) {
      const s0 = rotr32(w[i - 15], 7) ^ rotr32(w[i - 15], 18) ^ (w[i - 15] >>> 3);
      const s1 = rotr32(w[i - 2], 17) ^ rotr32(w[i - 2], 19) ^ (w[i - 2] >>> 10);
      w[i] = (w[i - 16] + s0 + w[i - 7] + s1) >>> 0;
    }
    let a = h0, b = h1, c = h2, d = h3, e = h4, f = h5, g = h6, h = h7;
    for (let i = 0; i < 64; i++) {
      const S1 = rotr32(e, 6) ^ rotr32(e, 11) ^ rotr32(e, 25);
      const ch = (e & f) ^ (~e & g);
      const temp1 = (h + S1 + ch + SHA256_K[i] + w[i]) >>> 0;
      const S0 = rotr32(a, 2) ^ rotr32(a, 13) ^ rotr32(a, 22);
      const maj = (a & b) ^ (a & c) ^ (b & c);
      const temp2 = (S0 + maj) >>> 0;
      h = g; g = f; f = e; e = (d + temp1) >>> 0; d = c; c = b; b = a; a = (temp1 + temp2) >>> 0;
    }
    h0 = (h0 + a) >>> 0; h1 = (h1 + b) >>> 0; h2 = (h2 + c) >>> 0; h3 = (h3 + d) >>> 0;
    h4 = (h4 + e) >>> 0; h5 = (h5 + f) >>> 0; h6 = (h6 + g) >>> 0; h7 = (h7 + h) >>> 0;
  }
  const words = is224 ? [h0, h1, h2, h3, h4, h5, h6] : [h0, h1, h2, h3, h4, h5, h6, h7];
  const out = new Uint8Array(words.length * 4);
  const ov = new DataView(out.buffer);
  words.forEach((word, idx) => ov.setUint32(idx * 4, word, false));
  return out;
}

const MASK64 = (1n << 64n) - 1n;
function rotr64(x: bigint, n: bigint): bigint {
  return ((x >> n) | ((x << (64n - n)) & MASK64)) & MASK64;
}

const SHA512_K: bigint[] = [
  0x428a2f98d728ae22n, 0x7137449123ef65cdn, 0xb5c0fbcfec4d3b2fn, 0xe9b5dba58189dbbcn,
  0x3956c25bf348b538n, 0x59f111f1b605d019n, 0x923f82a4af194f9bn, 0xab1c5ed5da6d8118n,
  0xd807aa98a3030242n, 0x12835b0145706fben, 0x243185be4ee4b28cn, 0x550c7dc3d5ffb4e2n,
  0x72be5d74f27b896fn, 0x80deb1fe3b1696b1n, 0x9bdc06a725c71235n, 0xc19bf174cf692694n,
  0xe49b69c19ef14ad2n, 0xefbe4786384f25e3n, 0x0fc19dc68b8cd5b5n, 0x240ca1cc77ac9c65n,
  0x2de92c6f592b0275n, 0x4a7484aa6ea6e483n, 0x5cb0a9dcbd41fbd4n, 0x76f988da831153b5n,
  0x983e5152ee66dfabn, 0xa831c66d2db43210n, 0xb00327c898fb213fn, 0xbf597fc7beef0ee4n,
  0xc6e00bf33da88fc2n, 0xd5a79147930aa725n, 0x06ca6351e003826fn, 0x142929670a0e6e70n,
  0x27b70a8546d22ffcn, 0x2e1b21385c26c926n, 0x4d2c6dfc5ac42aedn, 0x53380d139d95b3dfn,
  0x650a73548baf63den, 0x766a0abb3c77b2a8n, 0x81c2c92e47edaee6n, 0x92722c851482353bn,
  0xa2bfe8a14cf10364n, 0xa81a664bbc423001n, 0xc24b8b70d0f89791n, 0xc76c51a30654be30n,
  0xd192e819d6ef5218n, 0xd69906245565a910n, 0xf40e35855771202an, 0x106aa07032bbd1b8n,
  0x19a4c116b8d2d0c8n, 0x1e376c085141ab53n, 0x2748774cdf8eeb99n, 0x34b0bcb5e19b48a8n,
  0x391c0cb3c5c95a63n, 0x4ed8aa4ae3418acbn, 0x5b9cca4f7763e373n, 0x682e6ff3d6b2b8a3n,
  0x748f82ee5defb2fcn, 0x78a5636f43172f60n, 0x84c87814a1f0ab72n, 0x8cc702081a6439ecn,
  0x90befffa23631e28n, 0xa4506cebde82bde9n, 0xbef9a3f7b2c67915n, 0xc67178f2e372532bn,
  0xca273eceea26619cn, 0xd186b8c721c0c207n, 0xeada7dd6cde0eb1en, 0xf57d4f7fee6ed178n,
  0x06f067aa72176fban, 0x0a637dc5a2c898a6n, 0x113f9804bef90daen, 0x1b710b35131c471bn,
  0x28db77f523047d84n, 0x32caab7b40c72493n, 0x3c9ebe0a15c9bebcn, 0x431d67c49c100d4cn,
  0x4cc5d4becb3e42b6n, 0x597f299cfc657e2an, 0x5fcb6fab3ad6faecn, 0x6c44198c4a475817n,
];

function sha512Or384BytesLocal(msg: Uint8Array, is384: boolean): Uint8Array {
  const bitLen = BigInt(msg.length) * 8n;
  const padLen = ((112 - ((msg.length + 1) % 128)) + 128) % 128;
  const buf = new Uint8Array(msg.length + 1 + padLen + 16);
  buf.set(msg);
  buf[msg.length] = 0x80;
  const view = new DataView(buf.buffer);
  view.setBigUint64(buf.length - 16, bitLen >> 64n, false);
  view.setBigUint64(buf.length - 8, bitLen & MASK64, false);
  let h0 = is384 ? 0xcbbb9d5dc1059ed8n : 0x6a09e667f3bcc908n;
  let h1 = is384 ? 0x629a292a367cd507n : 0xbb67ae8584caa73bn;
  let h2 = is384 ? 0x9159015a3070dd17n : 0x3c6ef372fe94f82bn;
  let h3 = is384 ? 0x152fecd8f70e5939n : 0xa54ff53a5f1d36f1n;
  let h4 = is384 ? 0x67332667ffc00b31n : 0x510e527fade682d1n;
  let h5 = is384 ? 0x8eb44a8768581511n : 0x9b05688c2b3e6c1fn;
  let h6 = is384 ? 0xdb0c2e0d64f98fa7n : 0x1f83d9abfb41bd6bn;
  let h7 = is384 ? 0x47b5481dbefa4fa4n : 0x5be0cd19137e2179n;
  const w = new Array<bigint>(80);
  for (let off = 0; off < buf.length; off += 128) {
    for (let i = 0; i < 16; i++) w[i] = view.getBigUint64(off + i * 8, false);
    for (let i = 16; i < 80; i++) {
      const s0 = rotr64(w[i - 15], 1n) ^ rotr64(w[i - 15], 8n) ^ (w[i - 15] >> 7n);
      const s1 = rotr64(w[i - 2], 19n) ^ rotr64(w[i - 2], 61n) ^ (w[i - 2] >> 6n);
      w[i] = (w[i - 16] + s0 + w[i - 7] + s1) & MASK64;
    }
    let a = h0, b = h1, c = h2, d = h3, e = h4, f = h5, g = h6, h = h7;
    for (let i = 0; i < 80; i++) {
      const S1 = rotr64(e, 14n) ^ rotr64(e, 18n) ^ rotr64(e, 41n);
      const ch = (e & f) ^ ((~e & MASK64) & g);
      const temp1 = (h + S1 + ch + SHA512_K[i] + w[i]) & MASK64;
      const S0 = rotr64(a, 28n) ^ rotr64(a, 34n) ^ rotr64(a, 39n);
      const maj = (a & b) ^ (a & c) ^ (b & c);
      const temp2 = (S0 + maj) & MASK64;
      h = g; g = f; f = e; e = (d + temp1) & MASK64; d = c; c = b; b = a; a = (temp1 + temp2) & MASK64;
    }
    h0 = (h0 + a) & MASK64; h1 = (h1 + b) & MASK64; h2 = (h2 + c) & MASK64; h3 = (h3 + d) & MASK64;
    h4 = (h4 + e) & MASK64; h5 = (h5 + f) & MASK64; h6 = (h6 + g) & MASK64; h7 = (h7 + h) & MASK64;
  }
  const words = is384 ? [h0, h1, h2, h3, h4, h5] : [h0, h1, h2, h3, h4, h5, h6, h7];
  const out = new Uint8Array(words.length * 8);
  const ov = new DataView(out.buffer);
  words.forEach((word, idx) => ov.setBigUint64(idx * 8, word, false));
  return out;
}

function hashBytesLocal(alg: string, data: Uint8Array): Uint8Array {
  const norm = alg.trim().toLowerCase().replace(/[-_\s]/g, "");
  if (norm === "md5") return md5BytesLocal(data);
  if (norm === "sha1") return sha1BytesLocal(data);
  if (norm === "sha224") return sha256Or224BytesLocal(data, true);
  if (norm === "sha256" || norm === "hs256" || norm === "") return sha256Or224BytesLocal(data, false);
  if (norm === "sha384" || norm === "hs384") return sha512Or384BytesLocal(data, true);
  if (norm === "sha512" || norm === "hs512") return sha512Or384BytesLocal(data, false);
  throw new Error(`Unsupported hash algorithm: ${alg}`);
}

function hmacBytesLocal(alg: string, key: Uint8Array, msg: Uint8Array): Uint8Array {
  const norm = alg.trim().toLowerCase().replace(/[-_\s]/g, "");
  const blockSize = norm === "sha384" || norm === "hs384" || norm === "sha512" || norm === "hs512" ? 128 : 64;
  const kBlock = new Uint8Array(blockSize);
  if (key.length > blockSize) {
    kBlock.set(hashBytesLocal(norm, key));
  } else {
    kBlock.set(key);
  }
  const inner = new Uint8Array(blockSize + msg.length);
  for (let i = 0; i < blockSize; i++) inner[i] = kBlock[i] ^ 0x36;
  inner.set(msg, blockSize);
  const innerHash = hashBytesLocal(norm, inner);
  const outer = new Uint8Array(blockSize + innerHash.length);
  for (let i = 0; i < blockSize; i++) outer[i] = kBlock[i] ^ 0x5c;
  outer.set(innerHash, blockSize);
  return hashBytesLocal(norm, outer);
}

function crc32Local(data: Uint8Array): number {
  let crc = 0xffffffff;
  for (let i = 0; i < data.length; i++) {
    crc ^= data[i];
    for (let b = 0; b < 8; b++) {
      crc = (crc & 1) !== 0 ? (crc >>> 1) ^ 0xedb88320 : crc >>> 1;
    }
  }
  return (~crc) >>> 0;
}

function adler32Local(data: Uint8Array): number {
  let a = 1;
  let b = 0;
  for (let i = 0; i < data.length; i++) {
    a = (a + data[i]) % 65521;
    b = (b + a) % 65521;
  }
  return (((b << 16) >>> 0) | a) >>> 0;
}

function fnv1a32Local(data: Uint8Array): number {
  let h = 0x811c9dc5;
  for (let i = 0; i < data.length; i++) {
    h ^= data[i];
    h = Math.imul(h, 0x01000193) >>> 0;
  }
  return h >>> 0;
}

function fnv1a64Local(data: Uint8Array): bigint {
  let h = 0xcbf29ce484222325n;
  for (let i = 0; i < data.length; i++) {
    h ^= BigInt(data[i]);
    h = (h * 0x00000100000001b3n) & MASK64;
  }
  return h;
}

function pbkdf2Sha256Local(password: Uint8Array, salt: Uint8Array, iterations: number, keyLen: number): Uint8Array {
  const iters = Math.max(1, Math.min(200_000, Math.floor(iterations)));
  const dkLen = Math.max(1, Math.min(1024, Math.floor(keyLen)));
  const hLen = 32;
  const blocks = Math.ceil(dkLen / hLen);
  const dk = new Uint8Array(blocks * hLen);
  for (let blk = 1; blk <= blocks; blk++) {
    const saltBlk = new Uint8Array(salt.length + 4);
    saltBlk.set(salt);
    saltBlk[salt.length] = (blk >>> 24) & 0xff;
    saltBlk[salt.length + 1] = (blk >>> 16) & 0xff;
    saltBlk[salt.length + 2] = (blk >>> 8) & 0xff;
    saltBlk[salt.length + 3] = blk & 0xff;
    let u = hmacBytesLocal("sha256", password, saltBlk);
    const t = new Uint8Array(u);
    for (let i = 1; i < iters; i++) {
      u = hmacBytesLocal("sha256", password, u);
      for (let j = 0; j < hLen; j++) t[j] ^= u[j];
    }
    dk.set(t, (blk - 1) * hLen);
  }
  return dk.slice(0, dkLen);
}

function rc4CryptLocal(key: Uint8Array, data: Uint8Array): Uint8Array {
  if (key.length === 0) throw new Error("RC4 key cannot be empty");
  const s = new Uint8Array(256);
  for (let i = 0; i < 256; i++) s[i] = i;
  let j = 0;
  for (let i = 0; i < 256; i++) {
    j = (j + s[i] + key[i % key.length]) & 0xff;
    const tmp = s[i]; s[i] = s[j]; s[j] = tmp;
  }
  let a = 0;
  let b = 0;
  const out = new Uint8Array(data.length);
  for (let idx = 0; idx < data.length; idx++) {
    a = (a + 1) & 0xff;
    b = (b + s[a]) & 0xff;
    const tmp = s[a]; s[a] = s[b]; s[b] = tmp;
    out[idx] = data[idx] ^ s[(s[a] + s[b]) & 0xff];
  }
  return out;
}

// Pure-TS FIPS-197 AES-128 / 192 / 256 (CBC / CTR / ECB)
const AES_SBOX_TS = new Uint8Array([
  0x63, 0x7c, 0x77, 0x7b, 0xf2, 0x6b, 0x6f, 0xc5, 0x30, 0x01, 0x67, 0x2b, 0xfe, 0xd7, 0xab, 0x76,
  0xca, 0x82, 0xc9, 0x7d, 0xfa, 0x59, 0x47, 0xf0, 0xad, 0xd4, 0xa2, 0xaf, 0x9c, 0xa4, 0x72, 0xc0,
  0xb7, 0xfd, 0x93, 0x26, 0x36, 0x3f, 0xf7, 0xcc, 0x34, 0xa5, 0xe5, 0xf1, 0x71, 0xd8, 0x31, 0x15,
  0x04, 0xc7, 0x23, 0xc3, 0x18, 0x96, 0x05, 0x9a, 0x07, 0x12, 0x80, 0xe2, 0xeb, 0x27, 0xb2, 0x75,
  0x09, 0x83, 0x2c, 0x1a, 0x1b, 0x6e, 0x5a, 0xa0, 0x52, 0x3b, 0xd6, 0xb3, 0x29, 0xe3, 0x2f, 0x84,
  0x53, 0xd1, 0x00, 0xed, 0x20, 0xfc, 0xb1, 0x5b, 0x6a, 0xcb, 0xbe, 0x39, 0x4a, 0x4c, 0x58, 0xcf,
  0xd0, 0xef, 0xaa, 0xfb, 0x43, 0x4d, 0x33, 0x85, 0x45, 0xf9, 0x02, 0x7f, 0x50, 0x3c, 0x9f, 0xa8,
  0x51, 0xa3, 0x40, 0x8f, 0x92, 0x9d, 0x38, 0xf5, 0xbc, 0xb6, 0xda, 0x21, 0x10, 0xff, 0xf3, 0xd2,
  0xcd, 0x0c, 0x13, 0xec, 0x5f, 0x97, 0x44, 0x17, 0xc4, 0xa7, 0x7e, 0x3d, 0x64, 0x5d, 0x19, 0x73,
  0x60, 0x81, 0x4f, 0xdc, 0x22, 0x2a, 0x90, 0x88, 0x46, 0xee, 0xb8, 0x14, 0xde, 0x5e, 0x0b, 0xdb,
  0xe0, 0x32, 0x3a, 0x0a, 0x49, 0x06, 0x24, 0x5c, 0xc2, 0xd3, 0xac, 0x62, 0x91, 0x95, 0xe4, 0x79,
  0xe7, 0xc8, 0x37, 0x6d, 0x8d, 0xd5, 0x4e, 0xa9, 0x6c, 0x56, 0xf4, 0xea, 0x65, 0x7a, 0xae, 0x08,
  0xba, 0x78, 0x25, 0x2e, 0x1c, 0xa6, 0xb4, 0xc6, 0xe8, 0xdd, 0x74, 0x1f, 0x4b, 0xbd, 0x8b, 0x8a,
  0x70, 0x3e, 0xb5, 0x66, 0x48, 0x03, 0xf6, 0x0e, 0x61, 0x35, 0x57, 0xb9, 0x86, 0xc1, 0x1d, 0x9e,
  0xe1, 0xf8, 0x98, 0x11, 0x69, 0xd9, 0x8e, 0x94, 0x9b, 0x1e, 0x87, 0xe9, 0xce, 0x55, 0x28, 0xdf,
  0x8c, 0xa1, 0x89, 0x0d, 0xbf, 0xe6, 0x42, 0x68, 0x41, 0x99, 0x2d, 0x0f, 0xb0, 0x54, 0xbb, 0x16,
]);
const AES_INV_SBOX_TS = new Uint8Array(256);
for (let i = 0; i < 256; i++) AES_INV_SBOX_TS[AES_SBOX_TS[i]] = i;
const AES_RCON_TS = [0x01, 0x02, 0x04, 0x08, 0x10, 0x20, 0x40, 0x80, 0x1b, 0x36];

function gfMulTs(a: number, b: number): number {
  let p = 0;
  for (let i = 0; i < 8; i++) {
    if ((b & 1) !== 0) p ^= a;
    const hi = a & 0x80;
    a = (a << 1) & 0xff;
    if (hi !== 0) a ^= 0x1b;
    b >>>= 1;
  }
  return p;
}

function aesExpandKeyTs(key: Uint8Array): { nr: number; rk: Uint8Array[] } {
  const nk = key.length === 16 ? 4 : key.length === 24 ? 6 : 8;
  const nr = nk + 6;
  const totalWords = 4 * (nr + 1);
  const w: number[][] = Array.from({ length: totalWords }, () => [0, 0, 0, 0]);
  for (let i = 0; i < nk; i++) w[i] = [key[4 * i], key[4 * i + 1], key[4 * i + 2], key[4 * i + 3]];
  for (let i = nk; i < totalWords; i++) {
    let t = [...w[i - 1]];
    if (i % nk === 0) {
      t = [
        AES_SBOX_TS[t[1]] ^ AES_RCON_TS[i / nk - 1],
        AES_SBOX_TS[t[2]],
        AES_SBOX_TS[t[3]],
        AES_SBOX_TS[t[0]],
      ];
    } else if (nk > 6 && i % nk === 4) {
      t = t.map((x) => AES_SBOX_TS[x]);
    }
    w[i] = [w[i - nk][0] ^ t[0], w[i - nk][1] ^ t[1], w[i - nk][2] ^ t[2], w[i - nk][3] ^ t[3]];
  }
  const rk: Uint8Array[] = [];
  for (let r = 0; r <= nr; r++) {
    const k = new Uint8Array(16);
    for (let c = 0; c < 4; c++) k.set(w[4 * r + c], 4 * c);
    rk.push(k);
  }
  return { nr, rk };
}

function aesEncBlockTs(exp: { nr: number; rk: Uint8Array[] }, blk: Uint8Array): Uint8Array {
  let s = new Uint8Array(blk);
  for (let i = 0; i < 16; i++) s[i] ^= exp.rk[0][i];
  for (let r = 1; r < exp.nr; r++) {
    for (let i = 0; i < 16; i++) s[i] = AES_SBOX_TS[s[i]];
    s = new Uint8Array([s[0], s[5], s[10], s[15], s[4], s[9], s[14], s[3], s[8], s[13], s[2], s[7], s[12], s[1], s[6], s[11]]);
    for (let c = 0; c < 4; c++) {
      const i = 4 * c;
      const [a0, a1, a2, a3] = [s[i], s[i + 1], s[i + 2], s[i + 3]];
      s[i] = gfMulTs(a0, 2) ^ gfMulTs(a1, 3) ^ a2 ^ a3;
      s[i + 1] = a0 ^ gfMulTs(a1, 2) ^ gfMulTs(a2, 3) ^ a3;
      s[i + 2] = a0 ^ a1 ^ gfMulTs(a2, 2) ^ gfMulTs(a3, 3);
      s[i + 3] = gfMulTs(a0, 3) ^ a1 ^ a2 ^ gfMulTs(a3, 2);
    }
    for (let i = 0; i < 16; i++) s[i] ^= exp.rk[r][i];
  }
  for (let i = 0; i < 16; i++) s[i] = AES_SBOX_TS[s[i]];
  s = new Uint8Array([s[0], s[5], s[10], s[15], s[4], s[9], s[14], s[3], s[8], s[13], s[2], s[7], s[12], s[1], s[6], s[11]]);
  for (let i = 0; i < 16; i++) s[i] ^= exp.rk[exp.nr][i];
  return s;
}

function aesDecBlockTs(exp: { nr: number; rk: Uint8Array[] }, blk: Uint8Array): Uint8Array {
  let s = new Uint8Array(blk);
  for (let i = 0; i < 16; i++) s[i] ^= exp.rk[exp.nr][i];
  for (let r = exp.nr - 1; r >= 1; r--) {
    s = new Uint8Array([s[0], s[13], s[10], s[7], s[4], s[1], s[14], s[11], s[8], s[5], s[2], s[15], s[12], s[9], s[6], s[3]]);
    for (let i = 0; i < 16; i++) s[i] = AES_INV_SBOX_TS[s[i]];
    for (let i = 0; i < 16; i++) s[i] ^= exp.rk[r][i];
    for (let c = 0; c < 4; c++) {
      const i = 4 * c;
      const [a0, a1, a2, a3] = [s[i], s[i + 1], s[i + 2], s[i + 3]];
      s[i] = gfMulTs(a0, 0x0e) ^ gfMulTs(a1, 0x0b) ^ gfMulTs(a2, 0x0d) ^ gfMulTs(a3, 0x09);
      s[i + 1] = gfMulTs(a0, 0x09) ^ gfMulTs(a1, 0x0e) ^ gfMulTs(a2, 0x0b) ^ gfMulTs(a3, 0x0d);
      s[i + 2] = gfMulTs(a0, 0x0d) ^ gfMulTs(a1, 0x09) ^ gfMulTs(a2, 0x0e) ^ gfMulTs(a3, 0x0b);
      s[i + 3] = gfMulTs(a0, 0x0b) ^ gfMulTs(a1, 0x0d) ^ gfMulTs(a2, 0x09) ^ gfMulTs(a3, 0x0e);
    }
  }
  s = new Uint8Array([s[0], s[13], s[10], s[7], s[4], s[1], s[14], s[11], s[8], s[5], s[2], s[15], s[12], s[9], s[6], s[3]]);
  for (let i = 0; i < 16; i++) s[i] = AES_INV_SBOX_TS[s[i]];
  for (let i = 0; i < 16; i++) s[i] ^= exp.rk[0][i];
  return s;
}

function fitKeyBytesTs(raw: string, validLens: number[]): Uint8Array {
  const trimmed = raw.trim();
  let src: Uint8Array;
  if (trimmed.startsWith("hex:")) {
    try { src = parseHexBytesFlexibleLocal(trimmed.slice(4)); } catch { src = UTF8_ENCODER.encode(raw); }
  } else if (trimmed.length % 2 === 0 && validLens.includes(trimmed.length / 2) && /^[0-9a-fA-F]+$/.test(trimmed)) {
    src = parseHexBytesFlexibleLocal(trimmed);
  } else {
    src = UTF8_ENCODER.encode(raw);
  }
  if (validLens.includes(src.length)) return src;
  const target = validLens.find((l) => l >= src.length) ?? validLens[validLens.length - 1];
  const out = new Uint8Array(target);
  out.set(src.slice(0, target));
  return out;
}

function aesCryptTs(mode: string, encrypt: boolean, key: Uint8Array, iv: Uint8Array, data: Uint8Array): Uint8Array {
  const exp = aesExpandKeyTs(key);
  const m = mode.trim().toLowerCase();
  if (m === "ctr") {
    const ctr = new Uint8Array(iv);
    const out = new Uint8Array(data.length);
    for (let off = 0; off < data.length; off += 16) {
      const ks = aesEncBlockTs(exp, ctr);
      const len = Math.min(16, data.length - off);
      for (let i = 0; i < len; i++) out[off + i] = data[off + i] ^ ks[i];
      for (let i = 15; i >= 0; i--) {
        ctr[i] = (ctr[i] + 1) & 0xff;
        if (ctr[i] !== 0) break;
      }
    }
    return out;
  }
  const pad = (d: Uint8Array) => {
    const p = 16 - (d.length % 16);
    const out = new Uint8Array(d.length + p);
    out.set(d);
    out.fill(p, d.length);
    return out;
  };
  const unpad = (d: Uint8Array) => {
    if (d.length === 0 || d.length % 16 !== 0) throw new Error("Invalid AES block length");
    const p = d[d.length - 1];
    if (p === 0 || p > 16 || p > d.length) throw new Error("Invalid PKCS#7 padding");
    for (let i = d.length - p; i < d.length; i++) {
      if (d[i] !== p) throw new Error("Invalid PKCS#7 padding bytes");
    }
    return d.slice(0, d.length - p);
  };
  if (m === "ecb") {
    if (encrypt) {
      const src = pad(data);
      const out = new Uint8Array(src.length);
      for (let off = 0; off < src.length; off += 16) out.set(aesEncBlockTs(exp, src.subarray(off, off + 16)), off);
      return out;
    }
    if (data.length % 16 !== 0) throw new Error("ECB ciphertext must be a multiple of 16 bytes");
    const out = new Uint8Array(data.length);
    for (let off = 0; off < data.length; off += 16) out.set(aesDecBlockTs(exp, data.subarray(off, off + 16)), off);
    return unpad(out);
  }
  // CBC
  if (encrypt) {
    const src = pad(data);
    let prev: Uint8Array = new Uint8Array(iv);
    const out = new Uint8Array(src.length);
    for (let off = 0; off < src.length; off += 16) {
      const blk = new Uint8Array(16);
      for (let i = 0; i < 16; i++) blk[i] = src[off + i] ^ prev[i];
      const enc = aesEncBlockTs(exp, blk);
      out.set(enc, off);
      prev = enc;
    }
    return out;
  }
  if (data.length % 16 !== 0) throw new Error("CBC ciphertext must be a multiple of 16 bytes");
  let prev: Uint8Array = new Uint8Array(iv);
  const out = new Uint8Array(data.length);
  for (let off = 0; off < data.length; off += 16) {
    const blk = data.subarray(off, off + 16);
    const dec = aesDecBlockTs(exp, blk);
    for (let i = 0; i < 16; i++) out[off + i] = dec[i] ^ prev[i];
    prev = new Uint8Array(blk);
  }
  return unpad(out);
}

// ---- Compression Helper (Web Streams API fallback in browser preview) ----

async function streamTransformBytes(
  stream: TransformStream<Uint8Array, Uint8Array>,
  input: Uint8Array,
): Promise<Uint8Array> {
  const writer = stream.writable.getWriter();
  const copy = new Uint8Array(new ArrayBuffer(input.length));
  copy.set(input);
  const writeP = writer.write(copy).then(() => writer.close());
  const reader = stream.readable.getReader();
  const chunks: Uint8Array[] = [];
  let total = 0;
  for (;;) {
    const { value, done } = await reader.read();
    if (done) break;
    if (value) {
      chunks.push(value);
      total += value.length;
    }
  }
  await writeP;
  const out = new Uint8Array(total);
  let pos = 0;
  for (const c of chunks) {
    out.set(c, pos);
    pos += c.length;
  }
  return out;
}

async function compressBrowserLocal(alg: string, isDecode: boolean, data: Uint8Array): Promise<Uint8Array> {
  if (alg === "brotli" || alg === "br") {
    throw new Error("Brotli compression requires Tauri desktop runtime");
  }
  const fmt: CompressionFormat =
    alg === "gzip" ? "gzip" : alg === "zlib" ? "deflate" : "deflate-raw";
  if (!isDecode) {
    if (typeof CompressionStream === "undefined") {
      throw new Error("CompressionStream unavailable in this browser");
    }
    return streamTransformBytes(new CompressionStream(fmt) as unknown as TransformStream<Uint8Array, Uint8Array>, data);
  }
  if (typeof DecompressionStream === "undefined") {
    throw new Error("DecompressionStream unavailable in this browser");
  }
  const tryDecompress = async (raw: Uint8Array): Promise<Uint8Array> => {
    try {
      return await streamTransformBytes(
        new DecompressionStream(fmt) as unknown as TransformStream<Uint8Array, Uint8Array>,
        raw,
      );
    } catch (e) {
      if (alg === "deflate" || alg === "zlib" || alg === "raw_deflate") {
        const alt: CompressionFormat = fmt === "deflate" ? "deflate-raw" : "deflate";
        return streamTransformBytes(
          new DecompressionStream(alt) as unknown as TransformStream<Uint8Array, Uint8Array>,
          raw,
        );
      }
      throw e;
    }
  };
  try {
    return await tryDecompress(data);
  } catch (origErr) {
    const trimmed = UTF8_DECODER.decode(data).trim();
    try {
      const hexBytes = parseHexBytesFlexibleLocal(trimmed);
      if (hexBytes.length > 0) return await tryDecompress(hexBytes);
    } catch { /* ignore */ }
    try {
      const b64Bytes = base64ToBytes(trimmed, false);
      if (b64Bytes.length > 0) return await tryDecompress(b64Bytes);
    } catch { /* ignore */ }
    throw origErr;
  }
}

// ---- Forensics / File Magic / Entropy / Web Helpers ----

function formatRelativeDurationLocal(deltaSecs: number): string {
  const abs = Math.abs(Math.trunc(deltaSecs));
  let val = abs;
  let unit = abs === 1 ? "second" : "seconds";
  if (abs >= 86400 * 365) {
    val = Math.floor(abs / (86400 * 365));
    unit = val === 1 ? "year" : "years";
  } else if (abs >= 86400) {
    val = Math.floor(abs / 86400);
    unit = val === 1 ? "day" : "days";
  } else if (abs >= 3600) {
    val = Math.floor(abs / 3600);
    unit = val === 1 ? "hour" : "hours";
  } else if (abs >= 60) {
    val = Math.floor(abs / 60);
    unit = val === 1 ? "minute" : "minutes";
  }
  if (deltaSecs < 0) return `${val} ${unit} ago`;
  if (deltaSecs > 0) return `in ${val} ${unit}`;
  return "now";
}

function shannonEntropyLocal(bytes: Uint8Array): number {
  if (bytes.length === 0) return 0;
  const freq = new Uint32Array(256);
  for (let i = 0; i < bytes.length; i++) freq[bytes[i]]++;
  let ent = 0;
  for (let i = 0; i < 256; i++) {
    if (freq[i] > 0) {
      const p = freq[i] / bytes.length;
      ent -= p * Math.log2(p);
    }
  }
  return ent;
}

function startsWithBytes(data: Uint8Array, prefix: number[]): boolean {
  if (data.length < prefix.length) return false;
  for (let i = 0; i < prefix.length; i++) {
    if (data[i] !== prefix[i]) return false;
  }
  return true;
}

function matchBinaryMagicLocal(
  bytes: Uint8Array,
  fromEncoded: boolean,
): { tag: string; mime: string; desc: string } | null {
  if (startsWithBytes(bytes, [0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a])) {
    return { tag: "PNG", mime: "image/png", desc: "PNG image" };
  }
  if (startsWithBytes(bytes, [0xff, 0xd8, 0xff])) return { tag: "JPEG", mime: "image/jpeg", desc: "JPEG image" };
  if (startsWithBytes(bytes, [0x47, 0x49, 0x46, 0x38, 0x37, 0x61]) || startsWithBytes(bytes, [0x47, 0x49, 0x46, 0x38, 0x39, 0x61])) {
    return { tag: "GIF", mime: "image/gif", desc: "GIF image" };
  }
  if (bytes.length >= 12 && startsWithBytes(bytes, [0x52, 0x49, 0x46, 0x46]) && bytes[8] === 0x57 && bytes[9] === 0x45 && bytes[10] === 0x42 && bytes[11] === 0x50) {
    return { tag: "WebP", mime: "image/webp", desc: "WebP image" };
  }
  if (startsWithBytes(bytes, [0x25, 0x50, 0x44, 0x46, 0x2d])) {
    return { tag: "PDF", mime: "application/pdf", desc: "PDF document" };
  }
  if (
    startsWithBytes(bytes, [0x50, 0x4b, 0x03, 0x04]) ||
    startsWithBytes(bytes, [0x50, 0x4b, 0x05, 0x06]) ||
    startsWithBytes(bytes, [0x50, 0x4b, 0x07, 0x08])
  ) {
    const preview = UTF8_DECODER.decode(bytes.subarray(0, Math.min(bytes.length, 4096)));
    if (preview.includes("word/")) return { tag: "DOCX", mime: "application/vnd.openxmlformats-officedocument.wordprocessingml.document", desc: "ZIP / Microsoft Word DOCX archive" };
    if (preview.includes("META-INF/MANIFEST.MF")) return { tag: "JAR", mime: "application/java-archive", desc: "ZIP / Java JAR archive" };
    return { tag: "ZIP", mime: "application/zip", desc: "ZIP / JAR / DOCX archive" };
  }
  if (startsWithBytes(bytes, [0x1f, 0x8b])) return { tag: "GZIP", mime: "application/gzip", desc: "GZIP compressed data" };
  if (startsWithBytes(bytes, [0x42, 0x5a, 0x68])) return { tag: "BZIP2", mime: "application/x-bzip2", desc: "BZIP2 compressed data" };
  if (startsWithBytes(bytes, [0xfd, 0x37, 0x7a, 0x58, 0x5a, 0x00])) return { tag: "XZ", mime: "application/x-xz", desc: "XZ compressed data" };
  if (startsWithBytes(bytes, [0x37, 0x7a, 0xbc, 0xaf, 0x27, 0x1c])) return { tag: "7z", mime: "application/x-7z-compressed", desc: "7-Zip archive" };
  if (startsWithBytes(bytes, [0x7f, 0x45, 0x4c, 0x46])) return { tag: "ELF", mime: "application/x-elf", desc: "ELF executable" };
  if (
    startsWithBytes(bytes, [0xcf, 0xfa, 0xed, 0xfe]) ||
    startsWithBytes(bytes, [0xfe, 0xed, 0xfa, 0xcf]) ||
    startsWithBytes(bytes, [0xce, 0xfa, 0xed, 0xfe]) ||
    startsWithBytes(bytes, [0xfe, 0xed, 0xfa, 0xce]) ||
    startsWithBytes(bytes, [0xca, 0xfe, 0xba, 0xbe])
  ) {
    return { tag: "Mach-O", mime: "application/x-mach-binary", desc: "Mach-O binary" };
  }
  if (startsWithBytes(bytes, [0x53, 0x51, 0x4c, 0x69, 0x74, 0x65, 0x20, 0x66, 0x6f, 0x72, 0x6d, 0x61, 0x74, 0x20, 0x33, 0x00])) {
    return { tag: "SQLite3", mime: "application/vnd.sqlite3", desc: "SQLite 3 database" };
  }
  if (startsWithBytes(bytes, [0x00, 0x61, 0x73, 0x6d])) return { tag: "WebAssembly", mime: "application/wasm", desc: "WebAssembly binary module" };
  if (
    startsWithBytes(bytes, [0x4d, 0x5a]) &&
    (fromEncoded || bytes.length >= 64 || Array.from(bytes.subarray(2, 18)).some((b) => b === 0 || b >= 0x80))
  ) {
    return { tag: "PE/MZ", mime: "application/vnd.microsoft.portable-executable", desc: "PE / DOS MZ executable" };
  }
  if (
    bytes.length >= 2 &&
    bytes[0] === 0x78 &&
    [0x01, 0x5e, 0x9c, 0xda].includes(bytes[1]) &&
    (bytes[0] * 256 + bytes[1]) % 31 === 0 &&
    (fromEncoded || Array.from(bytes).some((b) => b < 0x09 || (b > 0x0d && b < 0x20) || b >= 0x7f))
  ) {
    return { tag: "ZLIB", mime: "application/zlib", desc: "ZLIB compressed stream" };
  }
  return null;
}

function detectFileMagicBinaryOrPemLocal(bytes: Uint8Array): {
  tag: string;
  mime: string;
  desc: string;
  inspected: Uint8Array;
  source: string;
} | null {
  const direct = matchBinaryMagicLocal(bytes, false);
  if (direct) return { ...direct, inspected: bytes, source: "Raw bytes" };
  const txt = UTF8_DECODER.decode(bytes).trim();
  const pemMatch = /^-----BEGIN ([A-Z0-9 ]+)-----/.exec(txt);
  if (pemMatch) {
    return {
      tag: "PEM",
      mime: "application/x-pem-file",
      desc: `PEM encoded ${pemMatch[1]}`,
      inspected: bytes,
      source: "Raw text",
    };
  }
  if (txt.length >= 4) {
    try {
      const hexBytes = parseHexBytesFlexibleLocal(txt);
      const hit = matchBinaryMagicLocal(hexBytes, true);
      if (hit) return { ...hit, inspected: hexBytes, source: "Auto-decoded from Hex" };
    } catch { /* ignore */ }
    const cleaned = txt.replace(/\s+/g, "");
    if (cleaned.length >= 4 && /^[A-Za-z0-9+/=_-]+$/.test(cleaned)) {
      try {
        const b64Bytes = base64ToBytes(cleaned, false);
        const hit = matchBinaryMagicLocal(b64Bytes, true);
        if (hit) return { ...hit, inspected: b64Bytes, source: "Auto-decoded from Base64" };
      } catch { /* ignore */ }
    }
  }
  return null;
}

function isValidIpv6Local(cand: string): boolean {
  if (!cand.includes(":") || cand.split(":").length < 3) return false;
  const parts = cand.split("::");
  if (parts.length > 2) return false;
  const left = parts[0] ? parts[0].split(":") : [];
  const right = parts.length === 2 && parts[1] ? parts[1].split(":") : [];
  const validGroup = (g: string) => /^[0-9a-fA-F]{1,4}$/.test(g);
  if (parts.length === 1) return left.length === 8 && left.every(validGroup);
  return left.length + right.length < 8 && left.every(validGroup) && right.every(validGroup);
}

function formatJsonValueLocal(val: unknown): string {
  if (typeof val === "string") return val;
  if (typeof val === "number" || typeof val === "boolean") return String(val);
  if (val === null) return "null";
  return JSON.stringify(val, null, 2);
}

function queryJsonPathLocal(input: string, path: string): string {
  const root: unknown = JSON.parse(input.trim());
  let p = path.trim();
  if (p.startsWith("$")) p = p.slice(1);
  if (p.startsWith(".")) p = p.slice(1);
  if (!p) return JSON.stringify(root, null, 2);
  type Tok = { kind: "key"; key: string } | { kind: "idx"; idx: number } | { kind: "wild" };
  const tokens: Tok[] = [];
  let i = 0;
  while (i < p.length) {
    if (p[i] === ".") { i++; continue; }
    if (p[i] === "[") {
      i++;
      if (p[i] === "\"" || p[i] === "'") {
        const q = p[i++];
        const start = i;
        while (i < p.length && p[i] !== q) i++;
        tokens.push({ kind: "key", key: p.slice(start, i) });
        i += 2;
      } else {
        const start = i;
        while (i < p.length && p[i] !== "]") i++;
        const inner = p.slice(start, i).trim();
        i++;
        if (inner === "*") tokens.push({ kind: "wild" });
        else tokens.push({ kind: "idx", idx: Number.parseInt(inner, 10) });
      }
    } else {
      const start = i;
      while (i < p.length && p[i] !== "." && p[i] !== "[") i++;
      const seg = p.slice(start, i);
      if (seg === "*") tokens.push({ kind: "wild" });
      else if (seg) tokens.push({ kind: "key", key: seg });
    }
  }
  let current: unknown[] = [root];
  let wild = false;
  for (const tok of tokens) {
    const next: unknown[] = [];
    for (const node of current) {
      if (tok.kind === "key" && node && typeof node === "object" && !Array.isArray(node)) {
        if (tok.key in (node as Record<string, unknown>)) next.push((node as Record<string, unknown>)[tok.key]);
      } else if (tok.kind === "idx" && Array.isArray(node)) {
        if (tok.idx >= 0 && tok.idx < node.length) next.push(node[tok.idx]);
      } else if (tok.kind === "wild") {
        wild = true;
        if (Array.isArray(node)) next.push(...node);
        else if (node && typeof node === "object") next.push(...Object.values(node as Record<string, unknown>));
      }
    }
    current = next;
    if (current.length === 0) throw new Error(`path '${path}' not found`);
  }
  return wild ? JSON.stringify(current, null, 2) : formatJsonValueLocal(current[0]);
}

function unescapeDelimLocal(raw: string): string {
  return raw.replace(/\\(n|r|t|\\)/g, (_, ch: string) =>
    ch === "n" ? "\n" : ch === "r" ? "\r" : ch === "t" ? "\t" : "\\",
  );
}

function splitIdentifierWordsLocal(line: string): string[] {
  return line
    .replace(/([a-z0-9])([A-Z])/g, "$1 $2")
    .replace(/([A-Z]+)([A-Z][a-z])/g, "$1 $2")
    .split(/[^A-Za-z0-9]+/)
    .filter(Boolean);
}

async function applyStepBytesLocal(data: Uint8Array, step: DecoderStep): Promise<Uint8Array> {
  if (!step.enabled) return data;
  const kind = (step.kind || "").toLowerCase().trim();
  const rawOp = (step.op && step.op.trim().length > 0 ? step.op : step.format || "").trim();
  const fmt = rawOp.toLowerCase();
  const op = fmt.replace(/[-\s]+/g, "_");
  const isDecode = [
    "from_base64", "from_base32", "from_base58", "from_base85", "from_hex",
    "from_binary", "from_octal", "from_decimal", "url_decode", "unescape_unicode",
    "from_punycode", "from_morse", "aes_decrypt", "refang", "refang_url", "from_unix_timestamp",
  ].includes(op)
    ? true
    : [
        "to_base64", "to_base32", "to_base58", "to_base85", "to_hex",
        "to_binary", "to_octal", "to_decimal", "url_encode", "escape_unicode",
        "to_punycode", "to_morse", "aes_encrypt", "defang", "to_unix_timestamp",
      ].includes(op)
      ? false
      : stepIsDecodeLocal(step, kind);

  const encText = (s: string) => UTF8_ENCODER.encode(s);
  const input = UTF8_DECODER.decode(data);

  try {
    if (op === "url_(euc_kr)" || fmt === "url (euc-kr)") {
      if (isDecode) {
        const bytes: number[] = [];
        for (let i = 0; i < input.length; i++) {
          if (input[i] === "+") bytes.push(0x20);
          else if (input[i] === "%" && i + 2 < input.length) {
            const hex = parseInt(input.slice(i + 1, i + 3), 16);
            if (!Number.isNaN(hex)) { bytes.push(hex); i += 2; continue; }
            bytes.push(input.charCodeAt(i) & 0xff);
          } else bytes.push(input.charCodeAt(i) & 0xff);
        }
        return encText(new TextDecoder("euc-kr").decode(new Uint8Array(bytes)));
      }
      return encText(encodeURIComponent(input));
    }

    // 1. Data Format & Encoding
    if (["base64", "base64url", "base64_url", "to_base64", "from_base64"].includes(op)) {
      const alpha = stepParamStr(step, step.alphabet, "alphabet") || (op.includes("url") ? "base64url" : "standard");
      const urlSafe = alpha.toLowerCase().includes("url");
      const padVal = step.padding ?? (typeof step.params?.padding === "boolean" ? step.params.padding : undefined);
      return isDecode ? base64ToBytes(input, urlSafe) : encText(bytesToBase64(data, urlSafe, padVal));
    }

    if (["base32", "to_base32", "from_base32"].includes(op)) {
      const pad = stepParamBool(step, step.padding, true, "padding");
      return isDecode ? base32DecodeLocal(input) : encText(base32EncodeLocal(data, pad));
    }

    if (["base58", "to_base58", "from_base58"].includes(op)) {
      return isDecode ? base58DecodeLocal(input) : encText(base58EncodeLocal(data));
    }

    if (["base85", "ascii85", "rfc1924", "to_base85", "from_base85"].includes(op)) {
      const alpha = stepParamStr(step, step.alphabet, "alphabet", "mode") || stepParamStr(step, step.mode, "mode") || (op === "rfc1924" ? "rfc1924" : "ascii85");
      const isRfc = alpha.toLowerCase().includes("1924") || alpha.toLowerCase().includes("rfc");
      if (isDecode) return isRfc ? rfc1924DecodeLocal(input) : ascii85DecodeLocal(input);
      return encText(isRfc ? rfc1924EncodeLocal(data) : ascii85EncodeLocal(data));
    }

    if (["ascii_hex", "hex", "to_hex", "from_hex"].includes(op)) {
      const delim = stepParamStr(step, step.delimiter, "delimiter") || stepParamStr(step, step.mode, "mode") || "none";
      return isDecode ? parseHexBytesFlexibleLocal(input) : encText(formatHexWithDelimiterLocal(data, delim));
    }

    if (["binary", "to_binary", "from_binary"].includes(op)) {
      const delim = stepParamStr(step, step.delimiter, "delimiter") || "space";
      if (isDecode) {
        const clean = input.replace(/0[bB]/g, "").replace(/[\s,:;]+/g, "");
        if (/[^01]/.test(clean) || clean.length % 8 !== 0) throw new Error("invalid binary input");
        const out = new Uint8Array(clean.length / 8);
        for (let i = 0; i < out.length; i++) out[i] = parseInt(clean.slice(i * 8, i * 8 + 8), 2);
        return out;
      }
      const sep = delim === "none" ? "" : delim === "colon" || delim === ":" ? ":" : delim === "comma" || delim === "," ? "," : " ";
      return encText(Array.from(data).map((b) => b.toString(2).padStart(8, "0")).join(sep));
    }

    if (["octal", "to_octal", "from_octal"].includes(op)) {
      const delim = stepParamStr(step, step.delimiter, "delimiter") || stepParamStr(step, step.mode, "mode") || "space";
      if (isDecode) {
        const out: number[] = [];
        for (const tok of input.trim().split(/[\s\\,:;]+/).filter(Boolean)) {
          const v = parseInt(tok.replace(/^0o/i, ""), 8);
          if (Number.isNaN(v) || v > 255) throw new Error(`invalid octal '${tok}'`);
          out.push(v);
        }
        return new Uint8Array(out);
      }
      const d = delim.toLowerCase();
      if (d === "slash" || d === "escaped" || d === "\\") return encText(Array.from(data).map((b) => `\\${b.toString(8).padStart(3, "0")}`).join(""));
      const sep = d === "none" ? "" : d === "colon" || d === ":" ? ":" : d === "comma" || d === "," ? "," : " ";
      return encText(Array.from(data).map((b) => b.toString(8).padStart(3, "0")).join(sep));
    }

    if (["decimal", "to_decimal", "from_decimal", "charcode"].includes(op)) {
      const delim = stepParamStr(step, step.delimiter, "delimiter") || "space";
      if (isDecode) {
        const out: number[] = [];
        for (const tok of input.trim().split(/[\s,:;]+/).filter(Boolean)) {
          const v = Number(tok);
          if (!Number.isInteger(v) || v < 0 || v > 255) throw new Error(`invalid decimal '${tok}'`);
          out.push(v);
        }
        return new Uint8Array(out);
      }
      const sep = delim === "comma" || delim === "," ? "," : delim === "colon" || delim === ":" ? ":" : delim === "newline" ? "\n" : " ";
      return encText(Array.from(data).map((b) => String(b)).join(sep));
    }

    if (["url", "url_encode", "url_decode"].includes(op)) {
      const mode = stepParamStr(step, step.mode, "mode").toLowerCase();
      const plus = stepParamBool(step, step.plusAsSpace, isDecode, "plusAsSpace", "plus_as_space");
      if (isDecode) {
        const pre = plus ? input.replace(/\+/g, " ") : input;
        const withUni = pre.replace(/%u([0-9a-fA-F]{4})/gi, (_, h: string) => String.fromCharCode(parseInt(h, 16)));
        return encText(decodeURIComponent(withUni));
      }
      if (mode === "all") return encText(Array.from(data).map((b) => `%${b.toString(16).toUpperCase().padStart(2, "0")}`).join(""));
      if (mode === "unicode") return encText(Array.from(input).map((ch) => `%u${ch.charCodeAt(0).toString(16).toUpperCase().padStart(4, "0")}`).join(""));
      const enc = encodeURIComponent(input);
      return encText(plus ? enc.replace(/%20/g, "+") : enc);
    }

    if (["html", "html_entity", "html_entities"].includes(op)) {
      if (isDecode) {
        if (typeof document !== "undefined") {
          const el = document.createElement("textarea");
          el.innerHTML = input;
          return encText(el.value);
        }
        return encText(
          input
            .replace(/&#x([0-9a-fA-F]+);/g, (_, h: string) => String.fromCodePoint(parseInt(h, 16)))
            .replace(/&#([0-9]+);/g, (_, d: string) => String.fromCodePoint(parseInt(d, 10)))
            .replace(/&lt;/g, "<").replace(/&gt;/g, ">").replace(/&quot;/g, "\"").replace(/&apos;/g, "'").replace(/&amp;/g, "&"),
        );
      }
      const mode = stepParamStr(step, step.mode, "mode").toLowerCase();
      if (mode === "hex") return encText(Array.from(input).map((c) => `&#x${(c.codePointAt(0) ?? 0).toString(16)};`).join(""));
      if (mode === "all" || mode === "decimal" || mode === "numeric") return encText(Array.from(input).map((c) => `&#${c.codePointAt(0) ?? 0};`).join(""));
      return encText(input.replace(/&/g, "&amp;").replace(/</g, "&lt;").replace(/>/g, "&gt;").replace(/"/g, "&quot;").replace(/'/g, "&#39;"));
    }

    if (["unicode_escape", "escape_unicode", "unescape_unicode"].includes(op)) {
      const mode = stepParamStr(step, step.mode, "mode").toLowerCase();
      if (isDecode) {
        return encText(
          input
            .replace(/\\u\{([0-9a-fA-F]+)\}/gi, (_, h: string) => String.fromCodePoint(parseInt(h, 16)))
            .replace(/%u([0-9a-fA-F]{4})/gi, (_, h: string) => String.fromCharCode(parseInt(h, 16)))
            .replace(/\\u([0-9a-fA-F]{4})/gi, (_, h: string) => String.fromCharCode(parseInt(h, 16)))
            .replace(/\\x([0-9a-fA-F]{2})/gi, (_, h: string) => String.fromCharCode(parseInt(h, 16))),
        );
      }
      if (mode === "braces" || mode === "es6") return encText(Array.from(input).map((c) => `\\u{${(c.codePointAt(0) ?? 0).toString(16)}}`).join(""));
      if (mode === "percent" || mode === "percent_u" || mode === "%u") {
        let out = "";
        for (let i = 0; i < input.length; i++) out += `%u${input.charCodeAt(i).toString(16).toUpperCase().padStart(4, "0")}`;
        return encText(out);
      }
      if (mode === "hex" || mode === "slash_x" || mode === "\\x") {
        return encText(Array.from(data).map((b) => `\\x${b.toString(16).padStart(2, "0")}`).join(""));
      }
      let out = "";
      for (let i = 0; i < input.length; i++) {
        const c = input.charCodeAt(i);
        if (mode === "non_ascii" && c >= 0x20 && c <= 0x7e) out += input[i];
        else out += `\\u${c.toString(16).padStart(4, "0")}`;
      }
      return encText(out);
    }

    if (["punycode", "idna", "to_punycode", "from_punycode"].includes(op)) {
      const raw = stepParamStr(step, step.mode, "mode").toLowerCase() === "raw";
      const trimmed = input.trim();
      if (isDecode) {
        if (raw) return encText(punycodeDecodeLabelLocal(trimmed));
        return encText(trimmed.split(".").map((l) => (l.toLowerCase().startsWith("xn--") ? punycodeDecodeLabelLocal(l.slice(4)) : l)).join("."));
      }
      if (raw) return encText(punycodeEncodeLabelLocal(trimmed));
      return encText(trimmed.split(".").map((l) => (/^[\x00-\x7f]*$/.test(l) ? l : `xn--${punycodeEncodeLabelLocal(l.toLowerCase())}`)).join("."));
    }

    if (["invisible_unicode", "unicode_tags"].includes(op)) {
      const wrap = stepParamBool(step, step.wrapTags, false, "wrapTags", "wrap_tags");
      if (isDecode) {
        let out = "";
        for (const ch of input) {
          const cp = ch.codePointAt(0) ?? 0;
          if (cp === 0xe0001 || cp === 0xe007f) continue;
          if (cp >= 0xe0020 && cp <= 0xe007e) out += String.fromCharCode(cp - 0xe0000);
          else out += ch;
        }
        return encText(out);
      }
      let out = wrap ? String.fromCodePoint(0xe0001) : "";
      for (const ch of input) {
        const cp = ch.codePointAt(0) ?? 0;
        if (cp >= 0x20 && cp <= 0x7e) out += String.fromCodePoint(0xe0000 + cp);
        else out += ch;
      }
      if (wrap) out += String.fromCodePoint(0xe007f);
      return encText(out);
    }

    if (["morse_code", "morse", "to_morse", "from_morse"].includes(op)) {
      return encText(isDecode ? morseDecodeLocal(input) : morseEncodeLocal(input));
    }

    // 2. Encryption & Classical Ciphers
    if (op === "xor") {
      const keyStr = stepParamRawStr(step, step.key, "key") ?? "";
      if (!keyStr) return data;
      const keyEnc = (stepParamStr(step, step.keyEncoding, "keyEncoding", "key_encoding") || "utf8").toLowerCase();
      const keyBytes =
        keyEnc === "hex"
          ? parseHexBytesFlexibleLocal(keyStr)
          : keyEnc === "decimal" || keyEnc === "dec"
            ? new Uint8Array(keyStr.trim().split(/[\s,:;]+/).filter(Boolean).map((n) => Number(n) & 0xff))
            : keyStr.startsWith("hex:")
              ? parseHexBytesFlexibleLocal(keyStr.slice(4))
              : encText(keyStr);
      if (keyBytes.length === 0) return data;
      const out = new Uint8Array(data.length);
      for (let i = 0; i < data.length; i++) out[i] = data[i] ^ keyBytes[i % keyBytes.length];
      const outEnc = stepParamStr(step, step.outputEncoding, "outputEncoding", "output_encoding").toLowerCase();
      if (outEnc === "hex") return encText(hexLowerBytes(out));
      if (outEnc === "base64") return encText(bytesToBase64(out));
      return out;
    }

    if (["xor_brute", "xor_brute_force", "xor_bruteforce"].includes(op)) {
      const enc = (stepParamStr(step, step.encoding, "encoding", "inputEncoding", "input_encoding") || stepParamStr(step, step.mode, "mode")).toLowerCase();
      const src = enc === "hex" ? parseHexBytesFlexibleLocal(input) : enc === "base64" ? base64ToBytes(input) : data;
      const crib = (stepParamRawStr(step, step.crib, "crib") ?? "").trim().toLowerCase();
      const cands: Array<{ score: number; key: number; text: string }> = [];
      for (let k = 0; k < 256; k++) {
        const dec = new Uint8Array(src.length);
        let score = 0;
        for (let i = 0; i < src.length; i++) {
          const b = src[i] ^ k;
          dec[i] = b;
          if (b === 32) score += 3.5;
          else if ("etaoinETAOIN".includes(String.fromCharCode(b))) score += 3.0;
          else if ((b >= 65 && b <= 90) || (b >= 97 && b <= 122)) score += 1.6;
          else if (b >= 48 && b <= 57) score += 1.0;
          else if (b >= 32 && b <= 126) score += 0.4;
          else if (b === 0) score -= 8.0;
          else score -= 4.0;
        }
        const txt = UTF8_DECODER.decode(dec);
        if (!txt.includes("\uFFFD")) score += 15;
        if (crib && !txt.toLowerCase().includes(crib)) continue;
        const preview = txt.slice(0, 120).replace(/\n/g, "\\n").replace(/\r/g, "\\r").replace(/[\x00-\x1f\x7f]/g, ".");
        cands.push({ score: score / Math.max(1, src.length), key: k, text: preview });
      }
      cands.sort((a, b) => b.score - a.score || a.key - b.key);
      return encText(
        cands
          .slice(0, 15)
          .map((c) => {
            const ch = c.key >= 32 && c.key <= 126 ? String.fromCharCode(c.key) : ".";
            return `0x${c.key.toString(16).padStart(2, "0")} ('${ch}'): ${c.text}`;
          })
          .join("\n"),
      );
    }

    if (op === "rot13" || op === "caesar" || op === "caesar_cipher") {
      const rawShift = stepParamNum(step, step.shift, "shift", "amount") ?? (op === "rot13" ? 13 : 3);
      const eff = op === "rot13" ? rawShift : isDecode ? -rawShift : rawShift;
      const s = ((eff % 26) + 26) % 26;
      return encText(
        input.replace(/[A-Za-z]/g, (ch) => {
          const base = ch <= "Z" ? 65 : 97;
          return String.fromCharCode(base + ((ch.charCodeAt(0) - base + s) % 26));
        }),
      );
    }

    if (op === "rot47") {
      return encText(
        Array.from(input)
          .map((ch) => {
            const cp = ch.charCodeAt(0);
            return cp >= 33 && cp <= 126 ? String.fromCharCode(33 + ((cp - 33 + 47) % 94)) : ch;
          })
          .join(""),
      );
    }

    if (op === "atbash" || op === "atbash_cipher") {
      return encText(
        input.replace(/[A-Za-z]/g, (ch) => {
          const code = ch.charCodeAt(0);
          return code <= 90 ? String.fromCharCode(90 - (code - 65)) : String.fromCharCode(122 - (code - 97));
        }),
      );
    }

    if (op === "vigenere" || op === "vigenere_cipher") {
      const key = (stepParamRawStr(step, step.key, "key") ?? "").replace(/[^A-Za-z]/g, "").toUpperCase();
      if (!key) return data;
      let ki = 0;
      return encText(
        input.replace(/[A-Za-z]/g, (ch) => {
          const k = key.charCodeAt(ki++ % key.length) - 65;
          const base = ch <= "Z" ? 65 : 97;
          const v = ch.charCodeAt(0) - base;
          const next = isDecode ? (v + 26 - k) % 26 : (v + k) % 26;
          return String.fromCharCode(base + next);
        }),
      );
    }

    if (op === "rail_fence" || op === "rail_fence_cipher" || op === "railfence") {
      const rails = Math.max(2, Math.min(20, Math.floor(stepParamNum(step, step.rails, "rails") ?? 3)));
      const offset = Math.max(0, Math.min(10, Math.floor(stepParamNum(step, step.offset, "offset") ?? 0)));
      const chars = Array.from(input);
      if (chars.length <= 1) return data;
      const period = 2 * (rails - 1);
      if (!isDecode) {
        const rows = Array.from({ length: rails }, () => "");
        chars.forEach((ch, idx) => {
          const pos = (idx + offset) % period;
          const rail = pos < rails ? pos : period - pos;
          rows[rail] += ch;
        });
        return encText(rows.join(""));
      }
      const railPos: number[] = [];
      const counts = new Array<number>(rails).fill(0);
      for (let i = 0; i < chars.length; i++) {
        const pos = (i + offset) % period;
        const rail = pos < rails ? pos : period - pos;
        railPos.push(rail);
        counts[rail]++;
      }
      const buckets: string[][] = [];
      let cur = 0;
      for (const c of counts) {
        buckets.push(chars.slice(cur, cur + c));
        cur += c;
      }
      const ptrs = new Array<number>(rails).fill(0);
      return encText(railPos.map((r) => buckets[r][ptrs[r]++]).join(""));
    }

    if (op === "aes" || op === "aes_encrypt" || op === "aes_decrypt") {
      const mode = stepParamStr(step, step.mode, "mode") || "cbc";
      const keyStr = stepParamRawStr(step, step.key, "key") ?? "";
      const ivStr = stepParamRawStr(step, step.iv, "iv") ?? "";
      const encFmt = (
        stepParamStr(step, step.encoding, "encoding", "outputEncoding", "output_encoding") ||
        stepParamStr(step, step.outputEncoding, "outputEncoding") ||
        stepParamStr(step, step.alphabet, "alphabet") ||
        "base64"
      ).toLowerCase();
      const keyBytes = fitKeyBytesTs(keyStr, [16, 24, 32]);
      const ivBytes = fitKeyBytesTs(ivStr, [16]);
      if (!isDecode) {
        const ct = aesCryptTs(mode, true, keyBytes, ivBytes, data);
        if (encFmt === "hex") return encText(hexLowerBytes(ct));
        if (encFmt === "raw") return ct;
        return encText(bytesToBase64(ct));
      }
      const trimmed = input.trim();
      const ct = encFmt === "hex" ? parseHexBytesFlexibleLocal(trimmed) : encFmt === "raw" ? data : base64ToBytes(trimmed);
      return aesCryptTs(mode, false, keyBytes, ivBytes, ct);
    }

    if (op === "rc4" || op === "arc4") {
      const keyStr = stepParamRawStr(step, step.key, "key") ?? "";
      if (!keyStr) return data;
      const keyEnc = (stepParamStr(step, step.keyEncoding, "keyEncoding", "key_encoding") || "utf8").toLowerCase();
      const keyBytes = keyEnc === "hex" ? parseHexBytesFlexibleLocal(keyStr) : encText(keyStr);
      const ioEnc = (stepParamStr(step, step.outputEncoding, "outputEncoding", "output_encoding", "encoding") || stepParamStr(step, step.encoding, "encoding") || "hex").toLowerCase();
      if (isDecode) {
        const trimmed = input.trim();
        const ct = ioEnc === "base64" ? base64ToBytes(trimmed) : ioEnc === "utf8" || ioEnc === "raw" ? data : parseHexBytesFlexibleLocal(trimmed);
        return rc4CryptLocal(keyBytes, ct);
      }
      const ct = rc4CryptLocal(keyBytes, data);
      if (ioEnc === "base64") return encText(bytesToBase64(ct));
      if (ioEnc === "utf8" || ioEnc === "raw") return ct;
      return encText(hexLowerBytes(ct));
    }

    // 3. Hashing & Checksums
    if (op === "hmac") {
      const alg = stepParamStr(step, step.algorithm, "algorithm") || "sha256";
      const keyStr = stepParamRawStr(step, step.key, "key") ?? "";
      const keyBytes = keyStr.startsWith("hex:") ? parseHexBytesFlexibleLocal(keyStr.slice(4)) : encText(keyStr);
      const outFmt = (stepParamStr(step, step.mode, "mode") || stepParamStr(step, step.alphabet, "alphabet") || "hex").toLowerCase();
      const mac = hmacBytesLocal(alg, keyBytes, data);
      if (outFmt === "base64") return encText(bytesToBase64(mac));
      if (outFmt === "base64url") return encText(bytesToBase64(mac, true, false));
      return encText(hexLowerBytes(mac));
    }

    if (op === "crc32" || op === "crc_32") return encText(crc32Local(data).toString(16).padStart(8, "0"));
    if (op === "adler32" || op === "adler_32") return encText(adler32Local(data).toString(16).padStart(8, "0"));
    if (["fnv1a", "fnv_1a", "fnv1a_32", "fnv1a_64"].includes(op)) {
      const bits = stepParamStr(step, step.bits, "bits", "mode") || (op === "fnv1a_64" ? "64" : "32");
      return bits === "64"
        ? encText(fnv1a64Local(data).toString(16).padStart(16, "0"))
        : encText(fnv1a32Local(data).toString(16).padStart(8, "0"));
    }
    if (["pbkdf2", "pbkdf2_sha256", "pbkdf2_hmac_sha256"].includes(op)) {
      const saltStr = stepParamRawStr(step, step.salt, "salt") ?? "";
      const saltBytes = saltStr.startsWith("hex:") ? parseHexBytesFlexibleLocal(saltStr.slice(4)) : encText(saltStr);
      const iters = stepParamNum(step, step.iterations, "iterations", "iters") ?? 10000;
      const keyLen = stepParamNum(step, step.keyLen, "keyLen", "key_len", "dkLen", "dk_len") ?? 32;
      return encText(hexLowerBytes(pbkdf2Sha256Local(data, saltBytes, iters, keyLen)));
    }
    if (
      op === "hash" ||
      ["md5", "sha1", "sha_1", "sha224", "sha_224", "sha256", "sha_256", "sha384", "sha_384", "sha512", "sha_512"].includes(op)
    ) {
      const alg = op === "hash" ? stepParamStr(step, step.algorithm, "algorithm") || "sha256" : rawOp;
      return encText(hexLowerBytes(hashBytesLocal(alg, data)));
    }

    // 4. Compression
    if (["compression", "gzip", "zlib", "deflate", "raw_deflate", "brotli"].includes(op)) {
      const alg = (op === "compression" ? stepParamStr(step, step.algorithm, "algorithm") || stepParamStr(step, step.mode, "mode") || "gzip" : op).toLowerCase();
      const res = await compressBrowserLocal(alg, isDecode, data);
      if (!isDecode) {
        const outEnc = stepParamStr(step, step.outputEncoding, "outputEncoding", "output_encoding").toLowerCase();
        if (outEnc === "base64") return encText(bytesToBase64(res));
        if (outEnc === "hex") return encText(hexLowerBytes(res));
      }
      return res;
    }

    // 5. Web, JWT & Networking
    if (op === "jwt_decode" || (op === "jwt" && isDecode)) {
      const parts = input.trim().split(".");
      if (parts.length < 2) return encText("[decode JWT error: expected header.payload.signature]");
      const hdrObj = JSON.parse(decodeBase64UrlLocal(parts[0])) as Record<string, unknown>;
      const payObj = JSON.parse(decodeBase64UrlLocal(parts[1])) as Record<string, unknown>;
      const sig = parts[2] ?? "";
      const sigLen = sig ? base64ToBytes(sig, true).length : 0;
      const meta: string[] = [
        `Algorithm: ${String(hdrObj.alg ?? "unknown")} | Signature: ${sig ? "present" : "unsigned"} (${sigLen} bytes)`,
      ];
      const nowSec = Math.floor(Date.now() / 1000);
      if (typeof payObj.iat === "number") {
        meta.push(`Issued (iat): ${new Date(payObj.iat * 1000).toISOString().replace(".000Z", "Z")} (${formatRelativeDurationLocal(payObj.iat - nowSec)})`);
      }
      if (typeof payObj.nbf === "number") {
        meta.push(`Not Before (nbf): ${new Date(payObj.nbf * 1000).toISOString().replace(".000Z", "Z")} [${nowSec < payObj.nbf ? "NOT YET VALID" : "active"}]`);
      }
      if (typeof payObj.exp === "number") {
        const st = nowSec >= payObj.exp ? "EXPIRED" : "VALID";
        meta.push(`Expires (exp): ${new Date(payObj.exp * 1000).toISOString().replace(".000Z", "Z")} [${st} - ${formatRelativeDurationLocal(payObj.exp - nowSec)}]`);
      }
      return encText(
        `// Header\n${JSON.stringify(hdrObj, null, 2)}\n\n// Payload\n${JSON.stringify(payObj, null, 2)}\n\n// Signature\n${sig || "(unsigned)"}\n\n// Metadata\n${meta.join("\n")}`,
      );
    }

    if (op === "jwt_modify" || op === "jwt") {
      const parts = input.trim().split(".");
      const hasJwt = parts.length >= 2;
      const hdrRaw = stepParamRawStr(step, step.jwtHeader, "jwtHeader", "jwt_header", "header") || (hasJwt ? decodeBase64UrlLocal(parts[0]) : "{\"alg\":\"HS256\",\"typ\":\"JWT\"}");
      const basePayRaw = hasJwt ? decodeBase64UrlLocal(parts[1]) : input.trim().startsWith("{") ? input.trim() : "{}";
      const patchRaw = stepParamRawStr(step, step.jwtPayload, "jwtPayload", "jwt_payload", "payload", "patch");
      const hdrObj = JSON.parse(hdrRaw) as Record<string, unknown>;
      let payObj = JSON.parse(basePayRaw) as Record<string, unknown>;
      if (patchRaw) {
        const p = JSON.parse(patchRaw) as Record<string, unknown>;
        payObj = hasJwt && p && typeof p === "object" && !Array.isArray(p) ? { ...payObj, ...p } : p;
      }
      const alg = stepParamStr(step, step.jwtAlg, "jwtAlg", "jwt_alg", "alg") || stepParamStr(step, step.algorithm, "algorithm");
      if (alg) hdrObj.alg = alg;
      const signing = `${encodeBase64UrlLocal(JSON.stringify(hdrObj))}.${encodeBase64UrlLocal(JSON.stringify(payObj))}`;
      const algLow = String(hdrObj.alg ?? "none").toLowerCase();
      if (algLow === "none") return encText(`${signing}.`);
      if (["hs256", "hs384", "hs512"].includes(algLow)) {
        const secret = stepParamRawStr(step, step.jwtSecret, "jwtSecret", "jwt_secret", "secret") ?? stepParamRawStr(step, step.key, "key") ?? "";
        const sig = bytesToBase64(hmacBytesLocal(algLow, encText(secret), encText(signing)), true, false);
        return encText(`${signing}.${sig}`);
      }
      return encText(`${signing}.${parts[2] ?? ""}`);
    }

    if (op === "parse_url" || op === "url_parse") {
      const u = new URL(input.trim());
      const qp: Record<string, string | string[]> = {};
      u.searchParams.forEach((v, k) => {
        const existing = qp[k];
        if (existing === undefined) qp[k] = v;
        else if (Array.isArray(existing)) existing.push(v);
        else qp[k] = [existing, v];
      });
      return encText(
        JSON.stringify(
          {
            scheme: u.protocol.replace(/:$/, ""),
            username: u.username,
            host: u.hostname,
            port: u.port ? Number(u.port) : null,
            path: u.pathname || "/",
            queryParams: qp,
            fragment: u.hash.replace(/^#/, ""),
          },
          null,
          2,
        ),
      );
    }

    if (op === "parse_cookie" || op === "cookie_parse" || op === "parse_cookies") {
      const lines = input.trim().split(/\r?\n/).map((l) => l.trim()).filter(Boolean);
      const isSetCookie = lines.some((l) => /^set-cookie:/i.test(l) || /;\s*(httponly|secure|samesite=|path=|max-age=|expires=|domain=)/i.test(l));
      if (isSetCookie) {
        const items = lines.map((line) => {
          const body = line.replace(/^set-cookie:\s*/i, "");
          const [first, ...rest] = body.split(";");
          const eq = first.indexOf("=");
          const name = (eq >= 0 ? first.slice(0, eq) : first).trim();
          const value = (eq >= 0 ? first.slice(eq + 1) : "").trim();
          const attributes: Record<string, string | boolean> = {};
          for (const seg of rest) {
            const s = seg.trim();
            if (!s) continue;
            const i = s.indexOf("=");
            if (i >= 0) attributes[s.slice(0, i).trim()] = s.slice(i + 1).trim();
            else attributes[s] = true;
          }
          return { name, value, attributes };
        });
        return encText(JSON.stringify(items.length === 1 ? items[0] : items, null, 2));
      }
      const map: Record<string, string> = {};
      for (const line of lines) {
        const body = line.replace(/^cookie:\s*/i, "");
        for (const pair of body.split(";")) {
          const p = pair.trim();
          if (!p) continue;
          const eq = p.indexOf("=");
          if (eq >= 0) map[p.slice(0, eq).trim()] = p.slice(eq + 1).trim();
          else map[p] = "";
        }
      }
      return encText(JSON.stringify(map, null, 2));
    }

    if (["defang_url", "defang", "refang", "refang_url"].includes(op)) {
      if (isDecode) {
        return encText(
          input
            .replace(/\[:\/\/\]/g, "://")
            .replace(/\[\.\]|(\(\.\))|\{\.\}|\[dot\]/gi, ".")
            .replace(/\[:\]/g, ":")
            .replace(/\[@\]|\[at\]/gi, "@")
            .replace(/\bhxxp(s?):\/\//gi, "http$1://")
            .replace(/\bfxp:\/\//gi, "ftp://"),
        );
      }
      return encText(
        input
          .replace(/:\/\//g, "[://]")
          .replace(/\bhttp(s?)\[:\/\/\]/gi, "hxxp$1[://]")
          .replace(/\./g, "[.]"),
      );
    }

    if (["ip_convert", "ip", "cidr", "parse_ip", "ipv4"].includes(op)) {
      const trimmed = input.trim();
      const slash = trimmed.indexOf("/");
      const ipPart = slash >= 0 ? trimmed.slice(0, slash).trim() : trimmed;
      const prefix = slash >= 0 ? Number(trimmed.slice(slash + 1).trim()) : 32;
      if (!Number.isInteger(prefix) || prefix < 0 || prefix > 32) throw new Error("invalid CIDR prefix");
      let ipNum: number;
      if (/^\d+\.\d+\.\d+\.\d+$/.test(ipPart)) {
        const octs = ipPart.split(".").map(Number);
        if (octs.some((o) => o < 0 || o > 255)) throw new Error("invalid IPv4 octet");
        ipNum = (((octs[0] << 24) >>> 0) | (octs[1] << 16) | (octs[2] << 8) | octs[3]) >>> 0;
      } else if (/^0x[0-9a-f]+$/i.test(ipPart)) {
        ipNum = parseInt(ipPart.slice(2), 16) >>> 0;
      } else if (/^\d+$/.test(ipPart)) {
        ipNum = Number(ipPart) >>> 0;
      } else {
        throw new Error(`invalid IPv4 '${ipPart}'`);
      }
      const toIp = (n: number) => `${(n >>> 24) & 255}.${(n >>> 16) & 255}.${(n >>> 8) & 255}.${n & 255}`;
      const mask = prefix === 0 ? 0 : (0xffffffff << (32 - prefix)) >>> 0;
      const network = (ipNum & mask) >>> 0;
      const broadcast = (network | (~mask >>> 0)) >>> 0;
      const hosts = prefix === 32 ? 1 : prefix === 31 ? 2 : Math.pow(2, 32 - prefix) - 2;
      const binary = [24, 16, 8, 0].map((s) => ((ipNum >>> s) & 255).toString(2).padStart(8, "0")).join(".");
      return encText(
        JSON.stringify(
          {
            ipv4: toIp(ipNum),
            int32: ipNum,
            hex: `0x${ipNum.toString(16).padStart(8, "0")}`,
            binary,
            network: toIp(network),
            broadcast: toIp(broadcast),
            mask: toIp(mask),
            hosts,
          },
          null,
          2,
        ),
      );
    }

    if (op === "basic_auth" || op === "http_basic_auth") {
      const mode = stepParamStr(step, step.mode, "mode").toLowerCase();
      if (isDecode) {
        const clean = input.trim().replace(/^authorization:\s*/i, "").replace(/^basic\s+/i, "");
        return base64ToBytes(clean);
      }
      const b64 = bytesToBase64(data);
      if (mode === "raw" || mode === "token") return encText(b64);
      if (mode === "value") return encText(`Basic ${b64}`);
      return encText(`Authorization: Basic ${b64}`);
    }

    // 6. Extractors
    if (op === "extract_urls" || op === "urls") {
      const seen = new Set<string>();
      const out: string[] = [];
      for (const m of input.match(/https?:\/\/[^\s<>"'`)\]}]+/g) ?? []) {
        const c = m.replace(/[.,;:]+$/, "");
        if (c && !seen.has(c)) { seen.add(c); out.push(c); }
      }
      return encText(out.join("\n"));
    }

    if (op === "extract_ips" || op === "extract_ip_addresses" || op === "ips") {
      const hits: Array<{ pos: number; val: string }> = [];
      for (const m of input.matchAll(/\b(\d{1,3}(?:\.\d{1,3}){3})\b/g)) {
        const idx = m.index ?? 0;
        if ((idx > 0 && input[idx - 1] === ".") || input[idx + m[0].length] === ".") continue;
        if (m[1].split(".").every((o) => Number(o) >= 0 && Number(o) <= 255)) {
          hits.push({ pos: idx, val: m[1] });
        }
      }
      for (const m of input.matchAll(/[0-9a-fA-F:]{2,39}/g)) {
        const raw = m[0];
        const trimmed = raw.replace(/^:+|:+$/g, "");
        if (isValidIpv6Local(raw)) hits.push({ pos: m.index ?? 0, val: raw });
        else if (isValidIpv6Local(trimmed)) hits.push({ pos: m.index ?? 0, val: trimmed });
      }
      hits.sort((a, b) => a.pos - b.pos);
      const seen = new Set<string>();
      return encText(hits.filter((h) => !seen.has(h.val) && (seen.add(h.val), true)).map((h) => h.val).join("\n"));
    }

    if (op === "extract_emails" || op === "extract_email_addresses" || op === "emails") {
      const seen = new Set<string>();
      const out: string[] = [];
      for (const m of input.match(/[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,63}/g) ?? []) {
        const key = m.toLowerCase();
        if (!seen.has(key)) { seen.add(key); out.push(m); }
      }
      return encText(out.join("\n"));
    }

    if (op === "extract_domains" || op === "domains") {
      const seen = new Set<string>();
      const out: string[] = [];
      for (const m of input.match(/\b(?:[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?\.)+[a-zA-Z]{2,63}\b/g) ?? []) {
        const d = m.toLowerCase();
        if (!seen.has(d)) { seen.add(d); out.push(d); }
      }
      return encText(out.join("\n"));
    }

    if (op === "extract_strings" || op === "strings") {
      const minLen = Math.max(1, Math.floor(stepParamNum(step, step.minLen, "minLen", "min_len") ?? 4));
      const out: string[] = [];
      let cur = "";
      for (let i = 0; i < data.length; i++) {
        if (data[i] >= 0x20 && data[i] <= 0x7e) cur += String.fromCharCode(data[i]);
        else { if (cur.length >= minLen) out.push(cur); cur = ""; }
      }
      if (cur.length >= minLen) out.push(cur);
      return encText(out.join("\n"));
    }

    if (op === "regex_extract" || op === "regex" || op === "regular_expression") {
      const pat = stepParamRawStr(step, step.pattern, "pattern", "regex") ?? "";
      if (!pat) return data;
      const cs = stepParamBool(step, step.caseSensitive, true, "caseSensitive", "case_sensitive");
      const unique = stepParamBool(step, step.unique, false, "unique");
      const re = new RegExp(pat, cs ? "g" : "gi");
      const seen = new Set<string>();
      const out: string[] = [];
      for (const m of input.matchAll(re)) {
        const v = m[1] !== undefined ? m[1] : m[0];
        if (!unique || !seen.has(v)) { seen.add(v); out.push(v); }
      }
      return encText(out.join("\n"));
    }

    // 7. Text, Format & Transform
    if (["json_format", "json_pretty", "json_minify", "json"].includes(op)) {
      const mode = stepParamStr(step, step.mode, "mode").toLowerCase();
      const minify = mode === "minify" || op === "json_minify" || (op === "json_format" && kind === "encode");
      const parsed = JSON.parse(input.trim());
      return encText(minify ? JSON.stringify(parsed) : JSON.stringify(parsed, null, 2));
    }

    if (op === "json_path" || op === "jsonpath" || op === "json_query") {
      const path = stepParamRawStr(step, step.path, "path", "query", "expr") ?? stepParamRawStr(step, step.pattern, "pattern") ?? "";
      return encText(queryJsonPathLocal(input, path));
    }

    if (["xml_pretty", "xml_format", "xml_minify", "xml", "html_pretty"].includes(op)) {
      const mode = stepParamStr(step, step.mode, "mode").toLowerCase();
      const minify = mode === "minify" || op === "xml_minify" || kind === "encode";
      const trimmed = input.trim();
      if (minify) return encText(trimmed.replace(/>\s+</g, "><"));
      const tokens = trimmed.match(/<!--[\s\S]*?-->|<!\[CDATA\[[\s\S]*?\]\]>|<[^>]+>|[^<]+/g)?.map((t) => t.trim()).filter(Boolean) ?? [];
      const voids = new Set(["area", "base", "br", "col", "embed", "hr", "img", "input", "link", "meta", "param", "source", "track", "wbr"]);
      const out: string[] = [];
      let depth = 0;
      for (let idx = 0; idx < tokens.length; idx++) {
        const tok = tokens[idx];
        if (tok.startsWith("</")) { depth = Math.max(0, depth - 1); out.push(`${"  ".repeat(depth)}${tok}`); }
        else if (tok.startsWith("<?") || tok.startsWith("<!") || tok.endsWith("/>")) { out.push(`${"  ".repeat(depth)}${tok}`); }
        else if (tok.startsWith("<")) {
          const tag = tok.slice(1).split(/[\s>/]/)[0].toLowerCase();
          const isVoid = voids.has(tag);
          if (!isVoid && idx + 2 < tokens.length && !tokens[idx + 1].startsWith("<") && tokens[idx + 2].startsWith("</")) {
            out.push(`${"  ".repeat(depth)}${tok}${tokens[idx + 1]}${tokens[idx + 2]}`);
            idx += 2;
          } else {
            out.push(`${"  ".repeat(depth)}${tok}`);
            if (!isVoid) depth++;
          }
        } else { out.push(`${"  ".repeat(depth)}${tok}`); }
      }
      return encText(out.join("\n"));
    }

    if (["convert_charset", "charset", "euc_kr", "cp949", "shift_jis", "gbk", "gb18030", "big5", "euc_jp", "utf_16le", "utf_16be"].includes(op)) {
      const fromCs = stepParamStr(step, step.fromCharset, "fromCharset", "from_charset") || (op === "convert_charset" || op === "charset" ? "utf-8" : rawOp);
      const dec = new TextDecoder(fromCs.toLowerCase() === "cp949" ? "euc-kr" : fromCs);
      return encText(dec.decode(data));
    }

    if (op === "string_escape" || op === "unicode") {
      if (isDecode) {
        return encText(
          input
            .replace(/\\u\{([0-9a-fA-F]+)\}/g, (_, h: string) => String.fromCodePoint(parseInt(h, 16)))
            .replace(/\\u([0-9a-fA-F]{4})/g, (_, h: string) => String.fromCharCode(parseInt(h, 16)))
            .replace(/\\x([0-9a-fA-F]{2})/g, (_, h: string) => String.fromCharCode(parseInt(h, 16)))
            .replace(/\\n/g, "\n").replace(/\\r/g, "\r").replace(/\\t/g, "\t")
            .replace(/\\"/g, "\"").replace(/\\'/g, "'").replace(/\\\\/g, "\\"),
        );
      }
      return encText(JSON.stringify(input).slice(1, -1));
    }

    if (op === "reverse") {
      const mode = (stepParamStr(step, step.mode, "mode") || "chars").toLowerCase();
      if (mode === "bytes") return new Uint8Array(data).reverse();
      if (mode === "lines") return encText(input.split("\n").reverse().join("\n"));
      return encText(Array.from(input).reverse().join(""));
    }

    if (["case_transform", "change_case", "case", "to_upper_case", "to_lower_case"].includes(op)) {
      const mode = (stepParamStr(step, step.mode, "mode") || (op === "to_lower_case" ? "lower" : "upper")).toLowerCase();
      if (mode === "lower" || mode === "lowercase") return encText(input.toLowerCase());
      if (mode === "title") return encText(input.replace(/\S+/g, (w) => w[0].toUpperCase() + w.slice(1).toLowerCase()));
      if (mode === "camel") {
        return encText(
          input.split("\n").map((line) =>
            splitIdentifierWordsLocal(line)
              .map((w, i) => (i === 0 ? w.toLowerCase() : w[0].toUpperCase() + w.slice(1).toLowerCase()))
              .join(""),
          ).join("\n"),
        );
      }
      if (mode === "snake") return encText(input.split("\n").map((l) => splitIdentifierWordsLocal(l).map((w) => w.toLowerCase()).join("_")).join("\n"));
      if (mode === "kebab") return encText(input.split("\n").map((l) => splitIdentifierWordsLocal(l).map((w) => w.toLowerCase()).join("-")).join("\n"));
      if (mode === "swap") return encText(Array.from(input).map((c) => (c === c.toUpperCase() ? c.toLowerCase() : c.toUpperCase())).join(""));
      return encText(input.toUpperCase());
    }

    if (["find_replace", "replace", "find_and_replace"].includes(op)) {
      const find = stepParamRawStr(step, step.find, "find", "pattern") ?? "";
      if (!find) return data;
      const rep = stepParamRawStr(step, step.replace, "replace") ?? "";
      const isRe = stepParamBool(step, step.isRegex, false, "isRegex", "is_regex");
      const cs = stepParamBool(step, step.caseSensitive, true, "caseSensitive", "case_sensitive");
      if (isRe) return encText(input.replace(new RegExp(find, cs ? "g" : "gi"), rep));
      if (cs) return encText(input.split(find).join(rep));
      return encText(input.replace(new RegExp(find.replace(/[.*+?^${}()|[\]\\]/g, "\\$&"), "gi"), () => rep));
    }

    if (["split_join", "split", "join"].includes(op)) {
      const sd = unescapeDelimLocal(stepParamRawStr(step, step.splitDelim, "splitDelim", "split_delim", "delimiter") ?? ",");
      const jd = unescapeDelimLocal(stepParamRawStr(step, step.joinDelim, "joinDelim", "join_delim") ?? "\n");
      return encText((sd === "" ? Array.from(input) : input.split(sd)).join(jd));
    }

    if (["sort_unique", "sort", "unique", "count"].includes(op)) {
      const mode = (stepParamStr(step, step.mode, "mode") || (op === "unique" ? "unique" : op === "count" ? "line_count" : "sort_asc")).toLowerCase();
      if (mode === "line_count") return encText(String(input.length === 0 ? 0 : input.split(/\r?\n/).length));
      if (mode === "word_count") return encText(String(input.trim() ? input.trim().split(/\s+/).length : 0));
      if (mode === "char_count") return encText(String(Array.from(input).length));
      const lines = input.split("\n");
      if (mode === "sort_desc") return encText([...lines].sort().reverse().join("\n"));
      if (mode === "unique" || mode === "dedupe") return encText(Array.from(new Set(lines)).join("\n"));
      return encText([...lines].sort().join("\n"));
    }

    if (["slice", "substring", "head_tail"].includes(op)) {
      const start = Math.trunc(stepParamNum(step, step.start, "start", "offset") ?? 0);
      const length = stepParamNum(step, step.length, "length", "len");
      const unit = (stepParamStr(step, step.unit, "unit", "mode") || "chars").toLowerCase();
      const resolve = (n: number) => (start >= 0 ? Math.min(start, n) : Math.max(0, n + start));
      if (unit === "lines") {
        const lines = input.split("\n");
        const s = resolve(lines.length);
        return encText(lines.slice(s, length !== undefined ? s + Math.max(0, length) : undefined).join("\n"));
      }
      if (unit === "bytes") {
        const s = resolve(data.length);
        return data.slice(s, length !== undefined ? s + Math.max(0, length) : undefined);
      }
      const chars = Array.from(input);
      const s = resolve(chars.length);
      return encText(chars.slice(s, length !== undefined ? s + Math.max(0, length) : undefined).join(""));
    }

    // 8. Date, Number & Forensics
    if (["unix_timestamp", "timestamp", "from_unix_timestamp", "to_unix_timestamp"].includes(op)) {
      const mode = stepParamStr(step, step.mode, "mode").toLowerCase();
      const toUnix = !isDecode || mode.startsWith("to_unix") || mode === "ms";
      if (toUnix) {
        const firstLine = (input.trim().split(/\r?\n/).find((l) => l.trim().length > 0) ?? "").trim().replace(/^UTC:\s*/i, "");
        const ms = Date.parse(firstLine);
        if (Number.isNaN(ms)) return encText("[unix_timestamp encode error]");
        return encText(mode === "to_unix_ms" || mode === "ms" ? String(ms) : String(Math.floor(ms / 1000)));
      }
      const num = Number(input.trim());
      if (Number.isNaN(num)) return encText("[unix_timestamp decode error]");
      const isMs = Math.abs(num) >= 1_000_000_000_000;
      const dt = new Date(isMs ? num : num * 1000);
      const iso = isMs ? dt.toISOString() : dt.toISOString().replace(".000Z", "Z");
      if (mode === "iso_only" || mode === "strict") return encText(iso);
      const rel = formatRelativeDurationLocal(Math.floor(dt.getTime() / 1000) - Math.floor(Date.now() / 1000));
      return encText(`${iso}\nLocal: ${dt.toLocaleString()}\nRelative: ${rel}`);
    }

    if (["number_base", "to_base", "from_base", "radix"].includes(op)) {
      const mode = stepParamStr(step, step.mode, "mode").toLowerCase();
      const radix = stepParamNum(step, step.radix, "radix");
      const explicitFrom = stepParamNum(step, step.fromRadix, "fromRadix", "from_radix");
      const explicitTo = stepParamNum(step, step.toRadix, "toRadix", "to_radix");
      const hasPair = explicitFrom !== undefined || explicitTo !== undefined;
      const fromRadix = hasPair
        ? (explicitFrom ?? 10)
        : mode === "dec_to_hex" || mode === "dec_to_bin" || mode === "dec_to_oct"
          ? 10
          : mode === "hex_to_dec" ? 16
          : mode === "bin_to_dec" ? 2
          : mode === "oct_to_dec" ? 8
          : isDecode ? (radix ?? 16) : 10;
      const toRadix = hasPair
        ? (explicitTo ?? radix ?? 16)
        : mode === "dec_to_hex" ? 16
        : mode === "dec_to_bin" ? 2
        : mode === "dec_to_oct" ? 8
        : mode.endsWith("_to_dec") ? 10
        : isDecode ? 10 : (radix ?? 16);
      if (fromRadix < 2 || fromRadix > 36 || toRadix < 2 || toRadix > 36) throw new Error("radix must be 2..36");
      const parseBigIntRadix = (digits: string, r: number) => {
        let acc = 0n;
        const base = BigInt(r);
        for (const ch of digits.toLowerCase()) {
          const d = parseInt(ch, r);
          if (Number.isNaN(d)) throw new Error(`invalid base-${r} digit '${ch}'`);
          acc = acc * base + BigInt(d);
        }
        return acc;
      };
      return encText(
        input
          .trim()
          .split(/\s+/)
          .filter(Boolean)
          .map((tok) => {
            const neg = tok.startsWith("-");
            const u = neg ? tok.slice(1) : tok;
            let eff = fromRadix;
            let digits = u;
            if ((!hasPair || fromRadix === 16) && /^0x/i.test(u)) { eff = 16; digits = u.slice(2); }
            else if ((!hasPair || fromRadix === 2) && /^0b/i.test(u)) { eff = 2; digits = u.slice(2); }
            else if ((!hasPair || fromRadix === 8) && /^0o/i.test(u)) { eff = 8; digits = u.slice(2); }
            const val = parseBigIntRadix(digits, eff).toString(toRadix);
            return neg ? `-${val}` : val;
          })
          .join(" "),
      );
    }

    if (["file_magic", "detect_file_type", "magic", "file_type"].includes(op)) {
      if (data.length === 0) return encText("Type: Empty input\nSize: 0 bytes");
      const binHit = detectFileMagicBinaryOrPemLocal(data);
      let tag = "TEXT", mime = "text/plain", desc = "Plain text (UTF-8)", inspected = data, source = "Raw text";
      if (binHit) {
        ({ tag, mime, desc, inspected, source } = binHit);
      } else {
        const t = input.trim();
        if (t.split(".").length === 3 && /^[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]*$/.test(t)) {
          tag = "JWT"; mime = "application/jwt"; desc = "JSON Web Token (JWT)";
        } else if (t.startsWith("{") || t.startsWith("[")) {
          try { JSON.parse(t); tag = "JSON"; mime = "application/json"; desc = "JSON document"; } catch { /* ignore */ }
        } else if (t.startsWith("<?xml")) {
          tag = "XML"; mime = "application/xml"; desc = "XML document";
        } else if (/^<!doctype html|^<html/i.test(t)) {
          tag = "HTML"; mime = "text/html"; desc = "HTML document";
        }
      }
      const hdrHex = Array.from(inspected.subarray(0, 16)).map((b) => b.toString(16).padStart(2, "0")).join(" ");
      const ent = shannonEntropyLocal(inspected).toFixed(2);
      return encText(`Type: ${desc} (${mime})\nFormat: ${tag}\nSource: ${source}\nSize: ${inspected.length} bytes\nHeader (hex): ${hdrHex}\nEntropy: ${ent} bits/byte`);
    }

    if (["byte_frequency", "frequency", "entropy", "byte_histogram"].includes(op)) {
      if (data.length === 0) return encText("Bytes: 0 | Unique: 0 | Shannon Entropy: 0.00 bits/byte");
      const freq = new Uint32Array(256);
      for (let i = 0; i < data.length; i++) freq[data[i]]++;
      const pairs: Array<[number, number]> = [];
      for (let b = 0; b < 256; b++) if (freq[b] > 0) pairs.push([b, freq[b]]);
      pairs.sort((a, b) => b[1] - a[1] || a[0] - b[0]);
      const lines = [
        `Bytes: ${data.length} | Unique: ${pairs.length} | Shannon Entropy: ${shannonEntropyLocal(data).toFixed(2)} bits/byte`,
        ...pairs.slice(0, 16).map(([b, c]) => {
          const pct = ((c / data.length) * 100).toFixed(1);
          const lbl = b >= 0x20 && b <= 0x7e ? `'${String.fromCharCode(b)}'` : b === 10 ? "'\\n'" : b === 13 ? "'\\r'" : b === 9 ? "'\\t'" : "'.'";
          return `0x${b.toString(16).padStart(2, "0")} ${lbl}: ${c} (${pct}%)`;
        }),
      ];
      return encText(lines.join("\n"));
    }

    if (kind === "hash") {
      return encText(hexLowerBytes(hashBytesLocal(rawOp, data)));
    }
  } catch (err) {
    const msg = err instanceof Error ? err.message : String(err);
    return encText(`[${step.kind} ${rawOp} error: ${msg}]`);
  }
  return data;
}

async function runDecoderPipelineLocal(input: string, steps: DecoderStep[]): Promise<string> {
  let buf: Uint8Array = UTF8_ENCODER.encode(input);
  for (const step of steps) {
    buf = await applyStepBytesLocal(buf, step);
  }
  return UTF8_DECODER.decode(buf);
}

function analyzeDecoderLocal(input: string): DecoderAnalysisDto {
  const bytes = UTF8_ENCODER.encode(input);
  const byteCount = bytes.length;
  const charCount = Array.from(input).length;
  const freq = new Map<number, number>();
  let printable = 0;
  for (const b of bytes) {
    freq.set(b, (freq.get(b) ?? 0) + 1);
    if ((b >= 0x20 && b <= 0x7e) || b === 9 || b === 10 || b === 13) printable += 1;
  }
  let bitsPerByte = 0;
  if (byteCount > 0) {
    for (const c of freq.values()) {
      const p = c / byteCount;
      bitsPerByte -= p * Math.log2(p);
    }
  }
  const entropyAssessment =
    byteCount < 16
      ? "Too short to judge"
      : bitsPerByte < 3.5
        ? "Low (structured text)"
        : bitsPerByte < 6.0
          ? "Medium"
          : "High (likely compressed or encrypted)";
  const printableAsciiPercent = byteCount > 0 ? (printable / byteCount) * 100 : 0;
  const validUtf8 = !input.includes("\uFFFD");
  const recognizedEncoding: string[] = [];
  const suggestedSteps: DecoderStep[] = [];
  const trimmed = input.trim();
  const pushStep = (kind: DecoderStep["kind"], format: string, extra?: Partial<DecoderStep>) => {
    suggestedSteps.push({
      id: `sug-${suggestedSteps.length + 1}`,
      enabled: true,
      kind,
      format,
      ...extra,
    });
  };
  if (trimmed.split(".").length === 3 && /^[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]*$/.test(trimmed)) {
    recognizedEncoding.push("JWT");
    pushStep("decode", "jwt_decode");
  }
  if (/^(authorization:\s*)?basic\s+[A-Za-z0-9+/=_-]+$/i.test(trimmed)) {
    try {
      const dec = UTF8_DECODER.decode(base64ToBytes(trimmed.replace(/^(authorization:\s*)?basic\s+/i, "")));
      if (dec.includes(":")) {
        recognizedEncoding.push("Basic Auth");
        pushStep("decode", "basic_auth");
      }
    } catch { /* ignore */ }
  }
  if (/(hxxps?\[?:\/\/\]?|\[:\/\/\]|\[\.\]|\(\.\)|\[dot\])/i.test(trimmed)) {
    recognizedEncoding.push("Defanged URL");
    pushStep("decode", "defang_url");
  }
  if (/\bxn--[a-z0-9-]{2,}\b/i.test(trimmed)) {
    recognizedEncoding.push("Punycode");
    pushStep("decode", "punycode");
  }
  if (Array.from(input).some((ch) => {
    const cp = ch.codePointAt(0) ?? 0;
    return cp >= 0xe0001 && cp <= 0xe007f;
  })) {
    recognizedEncoding.push("Invisible Unicode");
    pushStep("decode", "invisible_unicode");
  }
  if (/%[0-9A-Fa-f]{2}|%u[0-9A-Fa-f]{4}/.test(trimmed)) {
    recognizedEncoding.push("URL encoding");
    pushStep("decode", "url");
  }
  if (/&(#[0-9]+|#[xX][0-9a-fA-F]+|[a-zA-Z]{2,10});/.test(trimmed)) {
    recognizedEncoding.push("HTML entities");
    pushStep("decode", "html");
  }
  if (/\\(u[0-9a-fA-F]{4}|u\{[0-9a-fA-F]+\}|x[0-9a-fA-F]{2})/.test(trimmed)) {
    recognizedEncoding.push("String escape");
    pushStep("decode", "string_escape");
  }
  if (/^[01\s]+$/.test(trimmed)) {
    const bits = trimmed.replace(/\s+/g, "");
    if (bits.length >= 8 && bits.length % 8 === 0) {
      recognizedEncoding.push("Binary");
      pushStep("decode", "binary");
    }
  }
  if (
    trimmed.length >= 3 &&
    /^[.\-/\s]+$/.test(trimmed) &&
    trimmed.includes(".") &&
    trimmed.includes("-")
  ) {
    const dec = morseDecodeLocal(trimmed);
    if (dec && !dec.includes("?")) {
      recognizedEncoding.push("Morse");
      pushStep("decode", "morse_code");
    }
  }
  if (recognizedEncoding.length === 0 && trimmed.length >= 8) {
    const stripped = trimmed.replace(/\s+/g, "");
    if (/^[A-Z2-7=]+$/.test(stripped) && (stripped.includes("=") || /[2-7]/.test(stripped) || stripped.length >= 16)) {
      try {
        const dec = base32DecodeLocal(stripped);
        const printCount = Array.from(dec).filter((b) => (b >= 32 && b <= 126) || b === 9 || b === 10 || b === 13).length;
        if (dec.length > 0 && (printCount * 100) / dec.length >= 75) {
          recognizedEncoding.push("Base32");
          pushStep("decode", "base32");
        }
      } catch { /* ignore */ }
    }
  }
  if (
    !recognizedEncoding.some((r) => ["JWT", "Binary", "Base32", "Basic Auth"].includes(r)) &&
    trimmed.length >= 4 &&
    /^[A-Za-z0-9+/=_-]+$/.test(trimmed)
  ) {
    const urlSafe = trimmed.includes("-") || trimmed.includes("_");
    try {
      const decBytes = base64ToBytes(trimmed, urlSafe);
      const isGzip = decBytes.length >= 2 && decBytes[0] === 0x1f && decBytes[1] === 0x8b;
      const printCount = Array.from(decBytes).filter((b) => (b >= 32 && b <= 126) || b === 9 || b === 10 || b === 13).length;
      if (decBytes.length > 0 && (isGzip || (printCount * 100) / decBytes.length >= 70)) {
        recognizedEncoding.push(urlSafe ? "Base64URL" : "Base64");
        pushStep("decode", "base64", urlSafe ? { alphabet: "base64url" } : undefined);
        if (isGzip) {
          recognizedEncoding.push("Gzip");
          pushStep("decode", "compression", { algorithm: "gzip" });
        }
      }
    } catch { /* ignore */ }
  }
  if (recognizedEncoding.length === 0 && trimmed.length >= 4 && trimmed.length % 2 === 0 && /^[0-9a-fA-F]+$/.test(trimmed)) {
    try {
      const hexBytes = parseHexBytesFlexibleLocal(trimmed);
      const printCount = Array.from(hexBytes).filter((b) => (b >= 32 && b <= 126) || b === 9 || b === 10 || b === 13).length;
      if (hexBytes.length > 0 && (printCount * 100) / hexBytes.length >= 75) {
        recognizedEncoding.push("ASCII hex");
        pushStep("decode", "ascii_hex");
      }
    } catch { /* ignore */ }
  }
  if (recognizedEncoding.length === 0 && trimmed.length >= 8 && /^[1-9A-HJ-NP-Za-km-z]+$/.test(trimmed)) {
    const hasUpper = /[A-Z]/.test(trimmed);
    const hasLower = /[a-z]/.test(trimmed);
    const hasDigit = /[1-9]/.test(trimmed);
    if ((hasUpper && hasLower) || (hasDigit && (hasUpper || hasLower))) {
      try {
        const dec = base58DecodeLocal(trimmed);
        const printCount = Array.from(dec).filter((b) => (b >= 32 && b <= 126) || b === 9 || b === 10 || b === 13).length;
        if (dec.length >= 4 && (printCount * 100) / dec.length >= 80) {
          recognizedEncoding.push("Base58");
          pushStep("decode", "base58");
        }
      } catch { /* ignore */ }
    }
  }
  if ((trimmed.startsWith("{") || trimmed.startsWith("[")) && !recognizedEncoding.includes("JSON")) {
    try {
      JSON.parse(trimmed);
      recognizedEncoding.push("JSON");
      pushStep("format", "json_format", { mode: "pretty" });
    } catch { /* ignore */ }
  }
  if (/^\d{10}(\d{3})?$/.test(trimmed)) {
    recognizedEncoding.push("Unix timestamp");
    pushStep("decode", "unix_timestamp");
  }
  if (bytes.length >= 2 && bytes[0] === 0x1f && bytes[1] === 0x8b) {
    recognizedEncoding.push("Gzip");
    pushStep("decode", "compression", { algorithm: "gzip" });
  }
  if (detectFileMagicBinaryOrPemLocal(bytes) !== null) {
    recognizedEncoding.push("File Magic");
    pushStep("forensics", "file_magic");
  }
  return {
    byteCount,
    charCount,
    bitsPerByte,
    entropyAssessment,
    printableAsciiPercent,
    validUtf8,
    recognizedEncoding,
    suggestedSteps,
  };
}

function applyPayloadRulesLocal(
  rawPayload: string,
  baseValue: string,
  rules: PayloadProcessingRuleDto[] | undefined,
  urlEncodeChars: string | undefined,
): string | null {
  let val = rawPayload;
  for (const r of rules ?? []) {
    if (!r.enabled) continue;
    const p1 = r.param1 ?? "";
    const p2 = r.param2 ?? "";
    switch (r.ruleType) {
      case "add_prefix":
        val = p1 + val;
        break;
      case "add_suffix":
        val = val + p1;
        break;
      case "match_replace":
        if (p1) {
          val = r.isRegex
            ? val.replace(new RegExp(p1, r.caseSensitive ? "g" : "gi"), p2)
            : r.caseSensitive
              ? val.split(p1).join(p2)
              : val.replace(new RegExp(p1.replace(/[.*+?^${}()|[\]\\]/g, "\\$&"), "gi"), p2);
        }
        break;
      case "substring": {
        const s = parseInt(p1, 10) || 0;
        const l = parseInt(p2, 10);
        val = Number.isNaN(l) ? val.slice(s) : val.slice(s, s + l);
        break;
      }
      case "reverse_substring": {
        const fromEnd = parseInt(p1, 10) || 0;
        const len = parseInt(p2, 10) || val.length;
        const end = Math.max(0, val.length - fromEnd);
        const start = Math.max(0, end - len);
        val = val.slice(start, end);
        break;
      }
      case "modify_case":
        if (p1 === "lower") val = val.toLowerCase();
        else if (p1 === "upper") val = val.toUpperCase();
        else if (p1 === "proper") val = val.slice(0, 1).toUpperCase() + val.slice(1).toLowerCase();
        else if (p1 === "proper_if_lower" && val === val.toLowerCase()) {
          val = val.slice(0, 1).toUpperCase() + val.slice(1).toLowerCase();
        } else if (p1 === "proper_if_upper" && val === val.toUpperCase()) {
          val = val.slice(0, 1).toUpperCase() + val.slice(1).toLowerCase();
        }
        break;
      case "encode":
        if (p1 === "base64") val = btoa(val);
        else if (p1 === "url_all") {
          val = Array.from(new TextEncoder().encode(val))
            .map((b) => `%${b.toString(16).toUpperCase().padStart(2, "0")}`)
            .join("");
        } else if (p1 === "url_key") val = encodeURIComponent(val);
        else if (p1 === "ascii_hex") {
          val = Array.from(new TextEncoder().encode(val))
            .map((b) => b.toString(16).padStart(2, "0"))
            .join("");
        } else if (p1 === "html_key") {
          val = val
            .replace(/&/g, "&amp;")
            .replace(/</g, "&lt;")
            .replace(/>/g, "&gt;")
            .replace(/"/g, "&quot;");
        }
        break;
      case "decode":
        try {
          if (p1 === "url") val = decodeURIComponent(val);
          else if (p1 === "base64") val = atob(val);
        } catch {
          /* ignore */
        }
        break;
      case "add_raw":
        val = p1 === "prefix" ? rawPayload + val : val + rawPayload;
        break;
      case "skip_regex":
        if (p1 && new RegExp(p1, r.caseSensitive ? "" : "i").test(val)) return null;
        break;
      case "replace_placeholder":
        val = val.split(p1 || "{base}").join(baseValue);
        break;
      default:
        break;
    }
  }
  if (urlEncodeChars) {
    let encoded = "";
    for (const ch of val) {
      if (urlEncodeChars.includes(ch)) {
        for (const b of new TextEncoder().encode(ch)) {
          encoded += `%${b.toString(16).toUpperCase().padStart(2, "0")}`;
        }
      } else {
        encoded += ch;
      }
    }
    val = encoded;
  }
  return val;
}

function analyzeTokensLocal(tokens: string[]): SequencerAnalysisDto {
  const clean = tokens.map((t) => t.trim()).filter(Boolean);
  if (clean.length === 0) {
    return {
      count: 0,
      uniqueCount: 0,
      duplicateCount: 0,
      minLen: 0,
      maxLen: 0,
      avgLen: 0,
      shannonPerChar: 0,
      effectiveBits: 0,
      monobitOnesRatio: 0,
      longestBitRun: 0,
      verdict: "No data",
      summary: "Load or capture tokens to compute randomness and entropy metrics.",
      buckets: [],
    };
  }
  const uniqueCount = new Set(clean).size;
  const duplicateCount = clean.length - uniqueCount;
  const lens = clean.map((s) => s.length);
  const minLen = Math.min(...lens);
  const maxLen = Math.max(...lens);
  const totalChars = lens.reduce((a, b) => a + b, 0);
  const avgLen = totalChars / clean.length;

  const freq = new Map<number, number>();
  let digits = 0;
  let lower = 0;
  let upper = 0;
  let symbols = 0;
  let ones = 0;
  let totalBits = 0;
  let longestRun = 0;
  let curRun = 0;
  let prevBit = -1;

  for (const tok of clean) {
    for (let i = 0; i < tok.length; i++) {
      const b = tok.charCodeAt(i) & 0xff;
      freq.set(b, (freq.get(b) ?? 0) + 1);
      if (b >= 48 && b <= 57) digits++;
      else if (b >= 97 && b <= 122) lower++;
      else if (b >= 65 && b <= 90) upper++;
      else symbols++;
      for (let s = 7; s >= 0; s--) {
        const bit = (b >> s) & 1;
        totalBits++;
        if (bit === 1) ones++;
        if (bit === prevBit) curRun++;
        else {
          curRun = 1;
          prevBit = bit;
        }
        if (curRun > longestRun) longestRun = curRun;
      }
    }
  }
  let shannon = 0;
  for (const c of freq.values()) {
    const p = c / Math.max(1, totalChars);
    shannon -= p * Math.log2(p);
  }
  const effectiveBits = shannon * avgLen;
  const verdict =
    duplicateCount > 0 && clean.length >= 10
      ? "Weak (duplicates observed)"
      : effectiveBits >= 128
        ? "Excellent"
        : effectiveBits >= 64
          ? "Good"
          : effectiveBits >= 32
            ? "Fair"
            : "Weak";
  const denom = Math.max(1, totalChars);
  return {
    count: clean.length,
    uniqueCount,
    duplicateCount,
    minLen,
    maxLen,
    avgLen,
    shannonPerChar: shannon,
    effectiveBits,
    monobitOnesRatio: totalBits ? ones / totalBits : 0,
    longestBitRun: longestRun,
    verdict,
    summary: `Estimated ${effectiveBits.toFixed(1)} effective bits (${shannon.toFixed(2)} bits/char across ${clean.length} tokens, ${uniqueCount} unique).`,
    buckets: [
      { label: "0-9 digits", count: digits, percent: (digits / denom) * 100 },
      { label: "a-z lowercase", count: lower, percent: (lower / denom) * 100 },
      { label: "A-Z uppercase", count: upper, percent: (upper / denom) * 100 },
      { label: "Symbols / other", count: symbols, percent: (symbols / denom) * 100 },
    ],
  };
}

let localOastRunning = false;
let localOastPayload: string | null = null;
const localCancelFlags = new Map<number, boolean>();

export const backend = {
  async proxyStatus(): Promise<ProxyStatusDto> {
    if (isTauri()) return tauriInvoke("proxy_status");
    const active = localListeners.find((l) => l.running);
    return {
      listening: Boolean(active),
      address: active?.interfaceLabel ?? "127.0.0.1:8080",
      port: active?.port ?? 8080,
      interceptEnabled: false,
      caFingerprint: localCaFingerprint,
      browserAvailable: true,
    };
  },

  async setIntercept(enabled: boolean): Promise<ProxyStatusDto> {
    if (isTauri()) return tauriInvoke("proxy_set_intercept", { enabled });
    const base = await this.proxyStatus();
    return { ...base, interceptEnabled: enabled };
  },

  async listListeners(): Promise<ProxyListenerDto[]> {
    if (isTauri()) return tauriInvoke("proxy_listeners_list");
    return [...localListeners];
  },

  async addListener(
    bind: "loopback" | "all" | "specific",
    bindAddress: string,
    port: number,
    http2: boolean,
  ): Promise<ProxyListenerDto[]> {
    if (isTauri()) {
      return tauriInvoke("proxy_listener_add", { bind, bindAddress, port, http2 });
    }
    const host = bind === "all" ? "0.0.0.0" : bind === "specific" ? bindAddress || "127.0.0.1" : "127.0.0.1";
    const id = Date.now();
    localListeners = [
      ...localListeners,
      {
        id,
        index: localListeners.length,
        running: true,
        bind,
        bindMode: bind,
        bindAddress: host,
        port,
        interfaceLabel: `${host}:${port}`,
        http2,
        redirectHost: "",
        redirectPort: 0,
        forceTls: false,
        invisible: false,
        certMode: "per_host",
        certHostname: "",
        certFile: "",
        tlsProtocols: [],
        redirectLabel: "",
        certLabel: "Per-host",
        tlsLabel: "Default",
      },
    ];
    return [...localListeners];
  },

  async updateListener(
    id: number,
    cfg: ProxyListenerUpdateDto,
  ): Promise<ProxyListenerDto[]> {
    if (isTauri()) return tauriInvoke("proxy_listener_update", { id, cfg });
    localListeners = localListeners.map((l) => {
      if ((l.id ?? l.index) !== id && l.index !== id) return l;
      const nextBind = cfg.bindMode ?? l.bind;
      const nextPort = cfg.port ?? l.port;
      const nextHost =
        nextBind === "all"
          ? "0.0.0.0"
          : nextBind === "specific"
            ? (cfg.bindAddress ?? l.bindAddress) || "127.0.0.1"
            : "127.0.0.1";
      const nextRedirectHost = cfg.redirectHost ?? l.redirectHost ?? "";
      const nextRedirectPort = cfg.redirectPort ?? l.redirectPort ?? 0;
      const nextCertMode = cfg.certMode ?? l.certMode ?? "per_host";
      const nextCertHost = cfg.certHostname ?? l.certHostname ?? "";
      const nextTls = cfg.tlsProtocols ?? l.tlsProtocols ?? [];
      return {
        ...l,
        running: cfg.running ?? l.running,
        bind: nextBind,
        bindMode: nextBind,
        bindAddress: nextHost,
        port: nextPort,
        interfaceLabel: `${nextHost}:${nextPort}`,
        http2: cfg.http2 ?? l.http2,
        redirectHost: nextRedirectHost,
        redirectPort: nextRedirectPort,
        forceTls: cfg.forceTls ?? l.forceTls ?? false,
        invisible: cfg.invisible ?? l.invisible ?? false,
        certMode: nextCertMode,
        certHostname: nextCertHost,
        certFile: cfg.certFile ?? l.certFile ?? "",
        tlsProtocols: nextTls,
        redirectLabel: nextRedirectHost
          ? nextRedirectPort > 0
            ? `${nextRedirectHost}:${nextRedirectPort}`
            : nextRedirectHost
          : "",
        certLabel:
          nextCertMode === "self_signed"
            ? "Self-signed"
            : nextCertMode === "specific_host"
              ? nextCertHost || "Specific hostname"
              : nextCertMode === "custom_p12"
                ? "Custom"
                : "Per-host",
        tlsLabel: nextTls.length > 0 ? nextTls.join(", ") : "Default",
      };
    });
    return [...localListeners];
  },

  async listNetworkInterfaces(): Promise<string[]> {
    if (isTauri()) return tauriInvoke("proxy_network_interfaces");
    return ["127.0.0.1", "192.168.1.10", "::1"];
  },

  async listTlsPassthrough(): Promise<TlsPassthroughConfigDto> {
    if (isTauri()) return tauriInvoke("proxy_tls_passthrough_list");
    return { rules: [...localTlsPassthrough.rules], autoAdd: localTlsPassthrough.autoAdd };
  },

  async saveTlsPassthrough(
    rules: TlsPassthroughRuleDto[],
    autoAdd: boolean,
  ): Promise<TlsPassthroughConfigDto> {
    if (isTauri()) return tauriInvoke("proxy_tls_passthrough_save", { rules, autoAdd });
    localTlsPassthrough = { rules: [...rules], autoAdd };
    return { rules: [...localTlsPassthrough.rules], autoAdd: localTlsPassthrough.autoAdd };
  },

  async toggleListener(index: number, running: boolean): Promise<ProxyListenerDto[]> {
    if (isTauri()) return tauriInvoke("proxy_listener_toggle", { index, running });
    localListeners = localListeners.map((l) => (l.index === index ? { ...l, running } : l));
    return [...localListeners];
  },

  async removeListener(index: number): Promise<ProxyListenerDto[]> {
    if (isTauri()) return tauriInvoke("proxy_listener_remove", { index });
    localListeners = localListeners
      .filter((l) => l.index !== index)
      .map((l, idx) => ({ ...l, index: idx }));
    return [...localListeners];
  },

  async exportCaPem(): Promise<string> {
    if (isTauri()) return tauriInvoke("proxy_ca_pem");
    return "-----BEGIN CERTIFICATE-----\n(Demo CA certificate in browser preview mode)\n-----END CERTIFICATE-----\n";
  },

  async regenerateCa(): Promise<string> {
    if (isTauri()) return tauriInvoke("proxy_ca_regenerate");
    localCaFingerprint = `rust-suite-ca-spki-${Math.random().toString(36).slice(2, 10)}`;
    return localCaFingerprint;
  },

  async getProxyOptions(): Promise<ProxyOptionsDto> {
    if (isTauri()) return tauriInvoke("proxy_options_get");
    return { ...localProxyOptions };
  },

  async setProxyOptions(opts: ProxyOptionsDto): Promise<ProxyOptionsDto> {
    if (isTauri()) return tauriInvoke("proxy_options_set", { opts });
    localProxyOptions = { ...opts };
    return { ...localProxyOptions };
  },

  async listProxyRules(): Promise<ProxyRuleDto[]> {
    if (isTauri()) return tauriInvoke("proxy_rules_list");
    return [...localProxyRules];
  },

  async saveProxyRules(rules: ProxyRuleDto[]): Promise<void> {
    if (isTauri()) return tauriInvoke("proxy_rules_save", { rules });
    localProxyRules = [...rules];
  },

  async listResponseRules(): Promise<ProxyRuleDto[]> {
    if (isTauri()) return tauriInvoke("proxy_response_rules_list");
    return [...localResponseRules];
  },

  async saveResponseRules(rules: ProxyRuleDto[]): Promise<void> {
    if (isTauri()) return tauriInvoke("proxy_response_rules_save", { rules });
    localResponseRules = [...rules];
  },

  async proxyEntryDetail(id: number): Promise<HttpEntryDetailDto> {
    if (isTauri()) {
      return tauriInvoke("proxy_entry_detail", { id });
    }
    const found = DEMO_ENTRIES.find((e) => e.id === id);
    return {
      id,
      detectedCharset: found?.detectedCharset ?? "UTF-8",
      protocol: found?.protocol ?? "HTTP/1.1",
      originalRequestRaw: found?.originalRequestRaw ?? null,
      requestRaw: found?.requestRaw ?? "",
      responseRaw: found?.responseRaw ?? "",
      requestTruncated: Boolean(found?.requestTruncated),
      responseTruncated: Boolean(found?.responseTruncated),
      requestTotalBytes: found?.requestTotalBytes ?? found?.requestRaw.length ?? 0,
      responseTotalBytes: found?.responseTotalBytes ?? found?.responseRaw.length ?? 0,
    };
  },

  async proxySearchEntryIds(
    query: string,
    regex: boolean,
    caseSensitive: boolean,
  ): Promise<number[]> {
    if (isTauri()) {
      return tauriInvoke("proxy_search_entry_ids", {
        query,
        regex,
        caseSensitive,
      });
    }
    const q = query.trim();
    if (!q) return [];
    let re: RegExp | null = null;
    if (regex) {
      try {
        re = new RegExp(q, caseSensitive ? "" : "i");
      } catch {
        return [];
      }
    }
    const lower = q.toLowerCase();
    return DEMO_ENTRIES.filter((e) => {
      const hay = `${e.method} ${e.host} ${e.url} ${e.title} ${e.notes} ${e.cookies ?? ""} ${e.requestRaw} ${e.responseRaw}`;
      if (re) return re.test(hay);
      return caseSensitive ? hay.includes(q) : hay.toLowerCase().includes(lower);
    }).map((e) => e.id);
  },

  async decodeEntryBytes(
    id: number,
    part: "request" | "response",
    charset: string,
    maxBytes?: number | null,
  ): Promise<DecodedMessageDto> {
    if (isTauri()) {
      return tauriInvoke("decode_entry_bytes", {
        id,
        part,
        charset,
        maxBytes: maxBytes === undefined ? null : maxBytes,
      });
    }
    const found = DEMO_ENTRIES.find((e) => e.id === id);
    const full = found ? (part === "request" ? found.requestRaw : found.responseRaw) : "";
    const truncated = typeof maxBytes === "number" && maxBytes > 0 && full.length > maxBytes;
    const text = truncated ? full.slice(0, maxBytes) : full;
    return {
      text,
      charset: charset === "auto" ? "UTF-8" : charset,
      totalBytes: full.length,
      truncated,
    };
  },

  async decodeBase64WithCharset(
    rawBase64: string,
    charset: string,
    maxBytes?: number | null,
  ): Promise<DecodedMessageDto> {
    if (isTauri()) {
      return tauriInvoke("decode_base64_with_charset", {
        rawBase64,
        charset,
        maxBytes: maxBytes === undefined ? null : maxBytes,
      });
    }
    try {
      const bin = atob(rawBase64.trim());
      const totalBytes = bin.length;
      const truncated = typeof maxBytes === "number" && maxBytes > 0 && totalBytes > maxBytes;
      const len = truncated ? maxBytes : totalBytes;
      const bytes = new Uint8Array(len);
      for (let i = 0; i < len; i++) bytes[i] = bin.charCodeAt(i);
      const label = charset.toLowerCase() === "raw" ? "iso-8859-1" : charset.toLowerCase() === "auto" ? "utf-8" : charset.toLowerCase();
      return {
        text: new TextDecoder(label).decode(bytes),
        charset: label.toUpperCase(),
        totalBytes,
        truncated,
      };
    } catch {
      return { text: "", charset, totalBytes: 0, truncated: false };
    }
  },

  async listSystemFonts(): Promise<SystemFontsDto> {
    if (isTauri()) return tauriInvoke("system_fonts_list");
    return {
      ui: [
        "System UI",
        "Segoe UI",
        "Malgun Gothic",
        "Apple SD Gothic Neo",
        "Pretendard",
        "Inter",
        "Geist",
        "Noto Sans KR",
      ],
      mono: [
        "Cascadia Mono",
        "Cascadia Code",
        "Consolas",
        "SF Mono",
        "JetBrains Mono",
        "D2Coding",
        "Menlo",
        "Monaco",
        "Fira Code",
        "NanumGothicCoding",
        "Geist Mono",
      ],
      all: [
        "Apple SD Gothic Neo",
        "Cascadia Code",
        "Cascadia Mono",
        "Consolas",
        "D2Coding",
        "Fira Code",
        "Inter",
        "JetBrains Mono",
        "Malgun Gothic",
        "Menlo",
        "Monaco",
        "Noto Sans KR",
        "Pretendard",
        "Segoe UI",
        "SF Mono",
      ],
    };
  },

  async getNetworkOptions(): Promise<NetworkOptionsDto> {
    if (isTauri()) return tauriInvoke("network_options_get");
    return { ...localNetworkOptions, upstreamProxies: [...localNetworkOptions.upstreamProxies] };
  },

  async setNetworkOptions(opts: NetworkOptionsDto): Promise<NetworkOptionsDto> {
    if (isTauri()) return tauriInvoke("network_options_set", { opts });
    localNetworkOptions = { ...opts, upstreamProxies: [...opts.upstreamProxies] };
    return { ...localNetworkOptions };
  },

  async clearHistory(): Promise<void> {
    if (isTauri()) return tauriInvoke("proxy_clear_history");
    localDeletedIds.clear();
    localHighlights.clear();
  },

  async deleteProxyItem(id: number): Promise<void> {
    if (isTauri()) return tauriInvoke("proxy_delete_item", { id });
    localDeletedIds.add(id);
  },

  async updateEntryHighlight(id: number, color: HighlightColor | null): Promise<void> {
    if (isTauri()) return tauriInvoke("update_entry_highlight", { id, color });
    localHighlights.set(id, color);
  },

  async setLoggingEnabled(enabled: boolean): Promise<boolean> {
    if (isTauri()) return tauriInvoke("logger_set_enabled", { enabled });
    return enabled;
  },

  async getLoggerConfig(): Promise<LoggerConfigDto> {
    if (isTauri()) return tauriInvoke("logger_config_get");
    return {
      ...localLoggerConfig,
      tools: [...localLoggerConfig.tools],
      mimeTypes: [...localLoggerConfig.mimeTypes],
      statusClasses: [...localLoggerConfig.statusClasses],
    };
  },

  async setLoggerConfig(cfg: LoggerConfigDto): Promise<LoggerConfigDto> {
    if (isTauri()) return tauriInvoke("logger_config_set", { cfg });
    localLoggerConfig = {
      ...cfg,
      tools: [...cfg.tools],
      mimeTypes: [...cfg.mimeTypes],
      statusClasses: [...cfg.statusClasses],
    };
    return this.getLoggerConfig();
  },

  async launchBrowser(startUrl?: string): Promise<string | null> {
    if (isTauri()) return tauriInvoke("launch_browser", { startUrl: startUrl ?? null });
    return null;
  },

  async getBrowserEngineInfo(): Promise<BrowserEngineInfoDto> {
    if (isTauri()) return tauriInvoke("browser_engine_info");
    const configured = localSettings["browser.binaryPath"] ?? "";
    const activePath = configured || "/Applications/Google Chrome.app/Contents/MacOS/Google Chrome";
    return {
      activePath,
      activeLabel: configured ? "Custom Chromium Binary" : "Google Chrome",
      activeDegoogled: activePath.toLowerCase().includes("chromium") || activePath.toLowerCase().includes("ungoogled"),
      configuredPath: configured,
      configuredValid: configured.length > 0,
      detected: [
        {
          kind: "chrome",
          label: "Google Chrome",
          path: "/Applications/Google Chrome.app/Contents/MacOS/Google Chrome",
          degoogled: false,
          active: !configured,
        },
      ],
      ungoogledInstallHint: "brew install --cask ungoogled-chromium",
      platform: "macos",
    };
  },

  async getBrowserNoiseConfig(): Promise<BrowserNoiseConfigDto> {
    if (isTauri()) return tauriInvoke("browser_noise_config_get");
    return {
      ...localBrowserNoiseConfig,
      hosts: [...localBrowserNoiseConfig.hosts],
      defaultHosts: [...DEFAULT_LOCAL_NOISE_HOSTS],
    };
  },

  async saveBrowserNoiseConfig(
    enabled: boolean,
    startUrl: string,
    hosts: string[],
  ): Promise<BrowserNoiseConfigDto> {
    if (isTauri()) {
      return tauriInvoke("browser_noise_config_save", { enabled, startUrl, hosts });
    }
    const cleaned = Array.from(
      new Set(
        hosts
          .map((h) => h.trim().toLowerCase().replace(/^https?:\/\//, "").split("/")[0] ?? "")
          .filter((h) => h && !h.startsWith("#")),
      ),
    );
    localBrowserNoiseConfig = {
      ...localBrowserNoiseConfig,
      enabled,
      startUrl: startUrl.trim() || "rustsuite:start",
      hosts: cleaned,
    };
    return this.getBrowserNoiseConfig();
  },

  async resetBrowserNoiseConfig(): Promise<BrowserNoiseConfigDto> {
    if (isTauri()) return tauriInvoke("browser_noise_config_reset");
    localBrowserNoiseConfig = {
      enabled: true,
      startUrl: "rustsuite:start",
      hosts: [...DEFAULT_LOCAL_NOISE_HOSTS],
      defaultHosts: [...DEFAULT_LOCAL_NOISE_HOSTS],
      suppressedCount: localBrowserNoiseConfig.suppressedCount,
    };
    return this.getBrowserNoiseConfig();
  },

  async addBrowserNoiseHost(host: string): Promise<BrowserNoiseConfigDto> {
    if (isTauri()) return tauriInvoke("browser_noise_add_host", { host });
    const norm = host.trim().toLowerCase().replace(/^https?:\/\//, "").split("/")[0] ?? "";
    if (norm && !localBrowserNoiseConfig.hosts.includes(norm)) {
      localBrowserNoiseConfig.hosts = [...localBrowserNoiseConfig.hosts, norm];
      localBrowserNoiseConfig.enabled = true;
    }
    return this.getBrowserNoiseConfig();
  },

  async listHistory(): Promise<HttpEntry[]> {
    if (isTauri()) return tauriInvoke("proxy_history");
    return previewData.entries.filter((e) => !localDeletedIds.has(e.id)).map((e) => ({
      ...e,
      startResponseMs: e.startResponseMs ?? e.responseTimeMs,
      notes: localNotes.get(e.id) ?? e.notes,
      highlight: localHighlights.has(e.id) ? localHighlights.get(e.id) ?? null : e.highlight ?? null,
    }));
  },

  async listWsHistory(): Promise<WsFrameItem[]> {
    if (isTauri()) return tauriInvoke("ws_history");
    return [...previewData.wsFrames];
  },

  async listInterceptQueue(): Promise<InterceptItem[]> {
    if (isTauri()) return tauriInvoke("proxy_intercept_queue");
    return [];
  },

  async resolveIntercept(
    id: number,
    action: "forward" | "drop",
    editedRaw?: string,
  ): Promise<void> {
    if (isTauri()) {
      return tauriInvoke("proxy_intercept_resolve", { id, action, editedRaw: editedRaw ?? null });
    }
  },

  async resolveAllIntercept(action: "forward" | "drop"): Promise<void> {
    if (isTauri()) return tauriInvoke("proxy_intercept_resolve_all", { action });
  },

  async updateEntryNote(id: number, notes: string): Promise<void> {
    if (isTauri()) return tauriInvoke("update_entry_note", { id, notes });
    localNotes.set(id, notes);
  },

  async listMatchReplace(): Promise<MatchReplaceRuleDto[]> {
    if (isTauri()) return tauriInvoke("match_replace_list");
    return DEFAULT_MATCH_REPLACE;
  },

  async saveMatchReplace(rules: MatchReplaceRuleDto[]): Promise<void> {
    if (isTauri()) return tauriInvoke("match_replace_save", { rules });
  },

  async listScope(): Promise<ScopeRuleDto[]> {
    if (isTauri()) return tauriInvoke("scope_list");
    return [...previewData.scopeRules];
  },

  async saveScope(rules: ScopeRuleDto[]): Promise<void> {
    if (isTauri()) return tauriInvoke("scope_save", { rules });
    previewData.scopeRules = [...rules];
  },

  async sendRepeater(req: RepeaterSendRequest): Promise<RepeaterSendResponse> {
    if (isTauri()) return tauriInvoke("repeater_send", { req });
    const t0 = performance.now();
    await new Promise((r) => setTimeout(r, 80));
    const body = JSON.stringify({
      status: "ok",
      echoHost: req.host,
      protocol: req.http2 ? "HTTP/2" : "HTTP/1.1",
      receivedBytes: req.rawRequest.length,
    });
    const rawResponse = `${req.http2 ? "HTTP/2" : "HTTP/1.1"} 200 OK\r\ncontent-type: application/json\r\ncontent-length: ${body.length}\r\n\r\n${body}`;
    return {
      statusCode: 200,
      length: rawResponse.length,
      responseBytes: rawResponse.length,
      elapsedMs: Math.max(12, Math.round(performance.now() - t0)),
      protocol: req.http2 ? "HTTP/2" : "HTTP/1.1",
      rawResponse,
    };
  },

  async runCustomAction(req: RunScriptRequest): Promise<RunScriptResponse> {
    if (isTauri()) return tauriInvoke("repeater_run_script", { req });
    return {
      status: "OK",
      log: [`Preview mode: executed script (${req.script.length} chars) against ${req.host}`],
      millis: 4,
    };
  },

  async intruderSqliLists(): Promise<PayloadPresetDto[]> {
    if (isTauri()) return tauriInvoke("intruder_sqli_lists");
    return DEMO_SQLI_PRESETS;
  },

  async intruderStartAttack(req: IntruderAttackRequest): Promise<IntruderAttackStarted> {
    if (isTauri()) return tauriInvoke("intruder_start_attack", { req });
    const attackId = Date.now();
    localCancelFlags.set(attackId, false);
    const sets = req.payloadSets && req.payloadSets.length > 0 ? req.payloadSets : [req.payloads];
    const parts: string[] = [];
    const defaults: string[] = [];
    let rest = req.markedRequest;
    while (rest.includes("§")) {
      const s = rest.indexOf("§");
      parts.push(rest.slice(0, s));
      const after = rest.slice(s + 1);
      const e = after.indexOf("§");
      if (e >= 0) {
        defaults.push(after.slice(0, e));
        rest = after.slice(e + 1);
      } else {
        parts.push(rest.slice(s));
        rest = "";
        break;
      }
    }
    parts.push(rest);
    const assemble = (vals: string[]) =>
      parts.map((part, i) => part + (i < vals.length ? vals[i] : "")).join("");

    interface LocalJob {
      index: number;
      position: number;
      payload: string;
      submitted: string[];
      isBaseline: boolean;
      rawReq: string;
    }
    const jobs: LocalJob[] = [];
    let seq = 1;
    if (req.makeBaseline && defaults.length > 0) {
      jobs.push({
        index: 0,
        position: 0,
        payload: "(baseline)",
        submitted: [],
        isBaseline: true,
        rawReq: assemble(defaults),
      });
    }
    const posCount = Math.max(1, defaults.length);
    if (req.attackType === "Pitchfork") {
      const minLen = Math.min(...Array.from({ length: posCount }, (_, p) => (sets[p] ?? sets[0] ?? []).length));
      for (let i = 0; i < minLen; i++) {
        const vals: string[] = [];
        let skip = false;
        for (let p = 0; p < posCount; p++) {
          const rawP = (sets[p] ?? sets[0] ?? [])[i] ?? "";
          const proc = applyPayloadRulesLocal(rawP, defaults[p] ?? "", req.processingRules, req.urlEncodeChars);
          if (proc === null) {
            skip = true;
            break;
          }
          vals.push(proc);
        }
        if (!skip) {
          jobs.push({
            index: seq++,
            position: 0,
            payload: vals.join(" | "),
            submitted: vals,
            isBaseline: false,
            rawReq: assemble(vals),
          });
        }
      }
    } else if (req.attackType === "Cluster bomb") {
      const perPos = Array.from({ length: posCount }, (_, p) =>
        (sets[p] ?? sets[0] ?? [])
          .map((item) => applyPayloadRulesLocal(item, defaults[p] ?? "", req.processingRules, req.urlEncodeChars))
          .filter((x): x is string => x !== null),
      );
      const combos: string[][] = [];
      const walk = (d: number, cur: string[]) => {
        if (combos.length >= 250) return;
        if (d === perPos.length) {
          combos.push([...cur]);
          return;
        }
        for (const item of perPos[d] ?? []) {
          cur.push(item);
          walk(d + 1, cur);
          cur.pop();
        }
      };
      walk(0, []);
      for (const vals of combos) {
        jobs.push({
          index: seq++,
          position: 0,
          payload: vals.join(" | "),
          submitted: vals,
          isBaseline: false,
          rawReq: assemble(vals),
        });
      }
    } else {
      const primary = sets[0] ?? [];
      for (const rawP of primary) {
        const proc = applyPayloadRulesLocal(rawP, defaults[0] ?? "", req.processingRules, req.urlEncodeChars);
        if (proc === null) continue;
        const vals = req.attackType === "Battering ram" ? Array(posCount).fill(proc) : [proc, ...defaults.slice(1)];
        jobs.push({
          index: seq++,
          position: req.attackType === "Battering ram" ? 0 : 1,
          payload: proc,
          submitted: [proc],
          isBaseline: false,
          rawReq: assemble(vals),
        });
      }
    }
    const total = Math.max(1, jobs.length);
    void (async () => {
      let completed = 0;
      let autoPaused = false;
      for (let i = 0; i < jobs.length; i++) {
        if (localCancelFlags.get(attackId)) break;
        const job = jobs[i];
        await new Promise((r) => setTimeout(r, Math.max(25, req.delayMs)));
        const body = JSON.stringify({ payload: job.payload, index: job.index });
        const rawResp = `HTTP/1.1 200 OK\r\ncontent-type: application/json\r\n\r\n${body}`;
        const grepHits: string[] = [];
        for (const gm of req.grepMatch ?? []) {
          if (!gm.enabled || !gm.pattern) continue;
          const hay = gm.excludeHeaders ? body : rawResp;
          const hit = gm.isRegex
            ? new RegExp(gm.pattern, gm.caseSensitive ? "" : "i").test(hay)
            : gm.caseSensitive
              ? hay.includes(gm.pattern)
              : hay.toLowerCase().includes(gm.pattern.toLowerCase());
          if (hit) grepHits.push(gm.pattern);
        }
        const extracted: Record<string, string> = {};
        for (const ge of req.grepExtract ?? []) {
          if (!ge.enabled || !ge.name) continue;
          const maxLen = ge.maxLen ?? 100;
          if (ge.regex) {
            const m = rawResp.match(new RegExp(ge.regex));
            if (m) extracted[ge.name] = (m[1] ?? m[0]).slice(0, maxLen);
          } else if (ge.startDelim) {
            const si = rawResp.indexOf(ge.startDelim);
            if (si >= 0) {
              const after = rawResp.slice(si + ge.startDelim.length);
              const ei = ge.endDelim ? after.indexOf(ge.endDelim) : -1;
              extracted[ge.name] = (ei >= 0 ? after.slice(0, ei) : after).slice(0, maxLen);
            }
          }
        }
        const payloadReflected =
          Boolean(req.grepPayloads) &&
          !job.isBaseline &&
          job.submitted.some((p) => p.length > 0 && rawResp.includes(p));
        let triggeredPause = false;
        if (req.autoPause?.enabled && req.autoPause.pattern) {
          const ap = req.autoPause;
          const hit = ap.isRegex
            ? new RegExp(ap.pattern, ap.caseSensitive ? "" : "i").test(rawResp)
            : ap.caseSensitive
              ? rawResp.includes(ap.pattern)
              : rawResp.toLowerCase().includes(ap.pattern.toLowerCase());
          if ((!ap.pauseWhenMissing && hit) || (ap.pauseWhenMissing && !hit)) {
            triggeredPause = true;
            autoPaused = true;
            localCancelFlags.set(attackId, true);
          }
        }
        completed += 1;
        const result: IntruderResultDto = {
          attackId,
          tabId: req.tabId,
          index: job.index,
          position: job.position,
          payload: job.payload,
          isBaseline: job.isBaseline,
          statusCode: job.payload.includes("'") ? 500 : 200,
          length: rawResp.length,
          elapsedMs: 18 + i * 3,
          grepMatched:
            Boolean(req.grepRegex && new RegExp(req.grepRegex).test(rawResp)) || grepHits.length > 0,
          grepHits,
          extracted,
          payloadReflected,
          autoPaused: triggeredPause,
          requestRaw: job.rawReq,
          responseRaw: rawResp,
        };
        emitLocal("intruder-result", result);
      }
      const fin: IntruderFinishedDto = {
        attackId,
        tabId: req.tabId,
        completed,
        total,
        stopped: Boolean(localCancelFlags.get(attackId)),
        autoPaused,
      };
      emitLocal("intruder-finished", fin);
    })();
    return { attackId, totalRequests: total };
  },

  async intruderStopAttack(attackId: number): Promise<void> {
    if (isTauri()) return tauriInvoke("intruder_stop_attack", { attackId });
    localCancelFlags.set(attackId, true);
  },

  async decoderPipeline(input: string, steps: DecoderStep[]): Promise<string> {
    if (isTauri()) return tauriInvoke("decoder_pipeline", { input, steps });
    return runDecoderPipelineLocal(input, steps);
  },

  async decoderAnalyze(input: string): Promise<DecoderAnalysisDto> {
    if (isTauri()) {
      const res = await tauriInvoke<DecoderAnalysisDto>("decoder_analyze", { input });
      return {
        ...res,
        suggestedSteps: (res.suggestedSteps ?? []).map((s, i) => ({
          ...s,
          id: s.id || `sug-${i + 1}`,
        })),
      };
    }
    return analyzeDecoderLocal(input);
  },

  async decoderSmartDecode(input: string): Promise<{ output: string; format: string }> {
    if (isTauri()) return tauriInvoke("decoder_smart_decode", { input });
    const trimmed = input.trim();
    if (trimmed.split(".").length === 3) {
      const out = await runDecoderPipelineLocal(trimmed, [
        { id: "jwt", enabled: true, kind: "decode", format: "JWT" },
      ]);
      if (!out.startsWith("[decode JWT")) return { output: out, format: "JWT" };
    }
    if (/^[A-Za-z0-9+/]+=*$/.test(trimmed) && trimmed.length >= 4 && trimmed.length % 4 === 0) {
      try {
        return { output: UTF8_DECODER.decode(base64ToBytes(trimmed)), format: "Base64" };
      } catch {
        /* ignore */
      }
    }
    if (/%[0-9A-Fa-f]{2}/.test(trimmed)) {
      try {
        return { output: decodeURIComponent(trimmed), format: "URL" };
      } catch {
        /* ignore */
      }
    }
    return { output: input, format: "None" };
  },

  async comparerDiff(left: string, right: string, words: boolean): Promise<DiffBlockDto[]> {
    if (isTauri()) return tauriInvoke("comparer_diff", { left, right, words });
    const a = words ? left.split(/(\s+)/) : left.split("");
    const b = words ? right.split(/(\s+)/) : right.split("");
    const max = Math.max(a.length, b.length);
    const out: DiffBlockDto[] = [];
    for (let i = 0; i < max; i++) {
      const l = a[i] ?? "";
      const r = b[i] ?? "";
      if (l === r) out.push({ kind: "equal", left: l, right: r });
      else if (!l) out.push({ kind: "inserted", left: "", right: r });
      else if (!r) out.push({ kind: "deleted", left: l, right: "" });
      else out.push({ kind: "modified", left: l, right: r });
    }
    return out;
  },

  async sequencerCapture(req: SequencerCaptureRequest): Promise<SequencerCaptureResponse> {
    if (isTauri()) return tauriInvoke("sequencer_capture", { req });
    const tokens = Array.from({ length: Math.min(req.count, 40) }, () => {
      const arr = new Uint8Array(16);
      crypto.getRandomValues(arr);
      return Array.from(arr)
        .map((b) => b.toString(16).padStart(2, "0"))
        .join("");
    });
    return { tokens, attempted: tokens.length, errors: 0 };
  },

  async sequencerAnalyze(tokens: string[]): Promise<SequencerAnalysisDto> {
    if (isTauri()) return tauriInvoke("sequencer_analyze", { tokens });
    return analyzeTokensLocal(tokens);
  },

  async collaboratorStatus(): Promise<OastStatusDto> {
    if (isTauri()) return tauriInvoke("collaborator_status");
    return {
      running: localOastRunning,
      server: localSettings["oast.server"] || "https://oast.pro",
      status: localOastRunning ? "polling https://oast.pro" : "not started",
      correlationId: localOastRunning ? "c8f1a9b2d4e5f6a7b8c9" : "",
      payloadHost: localOastPayload,
    };
  },

  async collaboratorStart(): Promise<OastStatusDto> {
    if (isTauri()) return tauriInvoke("collaborator_start");
    localOastRunning = true;
    localOastPayload = `${Math.random().toString(36).slice(2, 10)}.oast.pro`;
    return this.collaboratorStatus();
  },

  async collaboratorStop(): Promise<OastStatusDto> {
    if (isTauri()) return tauriInvoke("collaborator_stop");
    localOastRunning = false;
    localOastPayload = null;
    return this.collaboratorStatus();
  },

  async collaboratorNewPayload(): Promise<string> {
    if (isTauri()) return tauriInvoke("collaborator_new_payload");
    localOastPayload = `${Math.random().toString(36).slice(2, 12)}.oast.pro`;
    return localOastPayload;
  },

  async collaboratorPoll(): Promise<void> {
    if (isTauri()) return tauriInvoke("collaborator_poll");
  },

  async collaboratorInteractions(): Promise<OastInteractionDto[]> {
    if (isTauri()) return tauriInvoke("collaborator_interactions");
    return [];
  },

  async collaboratorClear(): Promise<void> {
    if (isTauri()) return tauriInvoke("collaborator_clear");
  },

  async listOrganizer(): Promise<OrganizerItemDto[]> {
    if (isTauri()) return tauriInvoke("organizer_list");
    return [...previewData.organizerItems];
  },

  async addOrganizer(item: Omit<OrganizerItemDto, "id" | "time">): Promise<OrganizerItemDto> {
    if (isTauri()) return tauriInvoke("organizer_add", { item });
    const col = item.collection?.trim() || "Inbox";
    if (!localOrganizerCollections.includes(col)) {
      localOrganizerCollections = [...localOrganizerCollections, col];
    }
    const created: OrganizerItemDto = {
      ...item,
      collection: col,
      id: Date.now() + Math.floor(Math.random() * 1000),
      time: new Date().toLocaleTimeString(),
    };
    previewData.organizerItems = [created, ...previewData.organizerItems];
    return created;
  },

  async updateOrganizer(
    id: number,
    patch: { collection?: string; status?: string; notes?: string },
  ): Promise<OrganizerItemDto | null> {
    if (isTauri()) {
      return tauriInvoke("organizer_update", {
        id,
        collection: patch.collection ?? null,
        status: patch.status ?? null,
        notes: patch.notes ?? null,
      });
    }
    let updated: OrganizerItemDto | null = null;
    previewData.organizerItems = previewData.organizerItems.map((it) => {
      if (it.id !== id) return it;
      updated = {
        ...it,
        collection: patch.collection ?? it.collection,
        status: (patch.status as OrganizerItemDto["status"]) ?? it.status,
        notes: patch.notes ?? it.notes,
      };
      return updated;
    });
    return updated;
  },

  async deleteOrganizer(id: number): Promise<void> {
    if (isTauri()) return tauriInvoke("organizer_delete", { id });
    previewData.organizerItems = previewData.organizerItems.filter((it) => it.id !== id);
  },

  async listOrganizerCollections(): Promise<string[]> {
    if (isTauri()) return tauriInvoke("organizer_collections_list");
    return [...localOrganizerCollections];
  },

  async createOrganizerCollection(name: string): Promise<string[]> {
    if (isTauri()) return tauriInvoke("organizer_collection_create", { name });
    const trimmed = name.trim();
    if (trimmed && !localOrganizerCollections.some((c) => c.toLowerCase() === trimmed.toLowerCase())) {
      localOrganizerCollections = [...localOrganizerCollections, trimmed];
    }
    return [...localOrganizerCollections];
  },

  async deleteOrganizerCollection(name: string): Promise<string[]> {
    if (isTauri()) return tauriInvoke("organizer_collection_delete", { name });
    const trimmed = name.trim();
    if (trimmed.toLowerCase() !== "inbox") {
      localOrganizerCollections = localOrganizerCollections.filter(
        (c) => c.toLowerCase() !== trimmed.toLowerCase(),
      );
      previewData.organizerItems = previewData.organizerItems.map((it) =>
        it.collection.toLowerCase() === trimmed.toLowerCase() ? { ...it, collection: "Inbox" } : it,
      );
    }
    return [...localOrganizerCollections];
  },

  async setOrganizerItemCollection(
    id: number,
    collection: string,
  ): Promise<OrganizerItemDto | null> {
    if (isTauri()) return tauriInvoke("organizer_item_set_collection", { id, collection });
    const col = collection.trim() || "Inbox";
    if (!localOrganizerCollections.some((c) => c.toLowerCase() === col.toLowerCase())) {
      localOrganizerCollections = [...localOrganizerCollections, col];
    }
    return this.updateOrganizer(id, { collection: col });
  },

  async getSettings(): Promise<Record<string, string>> {
    if (isTauri()) return tauriInvoke("settings_get_all");
    return { ...localSettings };
  },

  async setSetting(key: string, value: string): Promise<void> {
    if (isTauri()) return tauriInvoke("settings_set", { key, value });
    if (key === "ui.prefs.json") {
      const prefs = JSON.parse(value);
      localSettings["ui.language"] = prefs.language;
      localSettings["ui.colorTheme"] = prefs.colorTheme;
      localSettings["ui.charset.mode"] = prefs.charsetMode;
      localSettings["ui.charset.specific"] = prefs.charsetSpecific;
    }
    localSettings[key] = value;
  },

  async listAlerts(): Promise<AlertItem[]> {
    if (isTauri()) return tauriInvoke("alerts_list");
    return [
      { id: 1, time: "12:27:02", source: "proxy", message: "Listener started on 127.0.0.1:8080 (MITM TLS active)" },
      { id: 2, time: "12:27:14", source: "browser", message: "Bundled Chromium ready with CA SPKI pin" },
    ];
  },

  async listIssues(): Promise<IssueItem[]> {
    if (isTauri()) return tauriInvoke("issues_list");
    return [
      {
        id: 1,
        time: "12:29:54",
        severity: "Medium",
        confidence: "Firm",
        name: "Missing anti-CSRF header on state-changing endpoint",
        host: "api.openbank.test",
        path: "/api/v2/sessions/old_88",
        detail: "DELETE request returned 403 due to missing CSRF protection header.",
      },
    ];
  },

  async memoryStats(): Promise<MemoryStatsDto> {
    if (isTauri()) return tauriInvoke("memory_stats");
    return { usedMb: 148.2, totalGb: 16.0, fraction: 0.09 };
  },

  ...createProjectApi(previewProjects),

  // ---- Dedicated MCP server ----

  async mcpStatus(): Promise<McpStatusDto> {
    if (isTauri()) return tauriInvoke("mcp_status");
    return buildPreviewMcpStatus();
  },

  async mcpStart(): Promise<McpStatusDto> {
    if (isTauri()) return tauriInvoke("mcp_start");
    previewMcpRunning = true;
    previewMcpLastError = null;
    const st = buildPreviewMcpStatus();
    emitLocal("tcp-listeners-updated", [...previewTcpListeners]);
    emitLocal("tcp-status-changed", buildPreviewTcpStatus());
    emitLocal("mcp-status-changed", st);
    return st;
  },

  async mcpStop(): Promise<McpStatusDto> {
    if (isTauri()) return tauriInvoke("mcp_stop");
    previewMcpRunning = false;
    const st = buildPreviewMcpStatus();
    emitLocal("tcp-listeners-updated", [...previewTcpListeners]);
    emitLocal("tcp-status-changed", buildPreviewTcpStatus());
    emitLocal("mcp-status-changed", st);
    return st;
  },

  async mcpSaveConfig(config: McpConfigDto): Promise<McpStatusDto> {
    if (isTauri()) return tauriInvoke("mcp_config_save", { config });
    previewMcpConfig = {
      ...config,
      host: config.host.trim() || "127.0.0.1",
      port: Math.max(1024, Math.min(65535, Math.round(config.port || 9877))),
      maxBodyBytes: Math.max(1024, Math.min(2 * 1024 * 1024, Math.round(config.maxBodyBytes || 16384))),
    };
    const nextProfile =
      previewMcpConfig.defaultProfile === "full" ? "core" : previewMcpConfig.defaultProfile;
    const syncedUrl = `http://${previewMcpConfig.host}:${previewMcpConfig.port}/mcp?profile=${nextProfile}`;
    previewAiClients = previewAiClients.map((c) =>
      c.connected
        ? { ...c, configuredUrl: syncedUrl, inSync: true, skillsInstalled: c.skillsTotal }
        : c,
    );
    emitLocal("ai-clients-changed", previewAiClients.map((c) => ({ ...c })));
    const st = buildPreviewMcpStatus();
    emitLocal("tcp-listeners-updated", [...previewTcpListeners]);
    emitLocal("tcp-status-changed", buildPreviewTcpStatus());
    emitLocal("mcp-status-changed", st);
    return st;
  },

  async mcpSetOsCaTrust(trusted: boolean): Promise<McpStatusDto> {
    if (isTauri()) return tauriInvoke("mcp_set_os_ca_trust", { trusted });
    previewCaTrustedInOs = trusted;
    const st = buildPreviewMcpStatus();
    emitLocal("tcp-listeners-updated", [...previewTcpListeners]);
    emitLocal("tcp-status-changed", buildPreviewTcpStatus());
    emitLocal("mcp-status-changed", st);
    return st;
  },

  async mcpReapplyOsCaTrust(expectedCaSha256?: string): Promise<McpStatusDto> {
    if (isTauri()) {
      return tauriInvoke("mcp_reapply_os_ca_trust", {
        expectedCaSha256: expectedCaSha256 ?? null,
      });
    }
    previewCaTrustedInOs = true;
    const st = buildPreviewMcpStatus();
    emitLocal("mcp-status-changed", st);
    return st;
  },

  async mcpClearAutoBypassedHosts(): Promise<McpStatusDto> {
    if (isTauri()) return tauriInvoke("mcp_clear_auto_bypassed_hosts");
    previewAutoBypassedHosts = [];
    const st = buildPreviewMcpStatus();
    emitLocal("tcp-listeners-updated", [...previewTcpListeners]);
    emitLocal("tcp-status-changed", buildPreviewTcpStatus());
    emitLocal("mcp-status-changed", st);
    return st;
  },

  async proxyLaunchTerminal(): Promise<string> {
    if (isTauri()) return tauriInvoke("proxy_launch_terminal");
    return "Terminal (preview)";
  },

  async proxyCaptureDiagnose(): Promise<CaptureDiagnoseDto> {
    if (isTauri()) return tauriInvoke("proxy_capture_diagnose");
    const activeSocks = previewTcpListeners.find((l) => l.running && l.mode === "socks5");
    const socksListening = Boolean(activeSocks) || previewMcpConfig.tcpCaptureEnabled;
    const socksPort = activeSocks?.listenPort ?? (previewMcpConfig.tcpCaptureEnabled ? 8080 : null);
    const socksUrl = socksPort ? `socks5h://127.0.0.1:${socksPort}` : null;
    const connected = previewAiClients.filter((c) => c.connected);
    const drifted = connected.filter((c) => !c.inSync);
    return {
      ok: drifted.length === 0,
      captureMode: "off",
      proxyListening: true,
      proxyUrl: "http://127.0.0.1:8080",
      interceptActive: false,
      caPemExists: true,
      caBundleExists: true,
      caTrustedInOs: previewCaTrustedInOs,
      osCaTrustSupported: true,
      cliBridgeActive: false,
      systemProxyActive: false,
      systemSocksActive: false,
      watchdogActive: false,
      curlTlsBackend: "OpenSSL / LibreSSL (CA bundle)",
      autoBypassedHosts: [...previewAutoBypassedHosts],
      liveProbeOk: true,
      liveProbeDetail: "HTTP proxy 127.0.0.1:8080 responded 200 OK (/cert/spki)",
      socks5Listening: socksListening,
      socks5Url: socksUrl,
      socks5ProbeOk: socksListening,
      socks5ProbeDetail: socksPort
        ? `SOCKS5 127.0.0.1:${socksPort} relayed TCP roundtrip (19B echo OK)`
        : "TCP (SOCKS5) capture is OFF — enable TCP capture to route raw TCP/gRPC/MQTT/DB traffic.",
      pluginsConnectedCount: connected.length,
      pluginsOutOfSyncCount: drifted.length,
      pluginsOutOfSyncNames: drifted.map((c) => c.name),
      hints:
        previewTunStatus.running && !previewCaTrustedInOs
          ? ["Transparent TUN capture is active, but Rust Suite CA is not yet trusted by the OS."]
          : [],
    };
  },

  async tunUdpHistory(cursor?: Pick<UdpEvent, "id" | "timeMs">): Promise<UdpEvent[]> {
    if (isTauri()) return tauriInvoke("tun_udp_history", { fromId: cursor?.id, fromTimeMs: cursor?.timeMs });
    const index = cursor ? previewUdpEvents.findIndex(row => row.id === cursor.id && row.timeMs === cursor.timeMs) : -1;
    return previewUdpEvents.slice(0, index < 0 ? undefined : index + 1);
  },

  async tunUdpHistoryClear(): Promise<TunStatusDto> {
    if (isTauri()) return tauriInvoke("tun_udp_history_clear");
    return clearPreviewUdpHistory();
  },

  async udpSendDemoPacket(): Promise<TunStatusDto> {
    if (isTauri()) return tauriInvoke("udp_send_demo_packet");
    const id = (previewTunStatus.udpLatest ?? 0) + 1;
    const payload = "Rust Suite UDP demo";
    const sent: UdpEvent = {
      id, timeMs: Date.now(), localPort: 49152, remotePort: 49153, remoteIp: "127.0.0.1",
      bytes: payload.length, payloadBase64: btoa(payload), inbound: false, outcome: "sent",
    };
    const received: UdpEvent = { ...sent, id: id + 1, inbound: true, outcome: "received" };
    previewUdpEvents = [received, sent, ...previewUdpEvents].slice(0, 2000);
    previewTunStatus = { ...previewTunStatus, udpLatest: id + 1 };
    emitLocal("tun-status-changed", { ...previewTunStatus });
    return { ...previewTunStatus };
  },

  async udpSend(host: string, port: number, payloadBase64: string, timeoutMs = 1000): Promise<UdpSendResult> {
    if (isTauri()) return tauriInvoke("udp_send", { host, port, payloadBase64, timeoutMs });
    return { sentBytes: 0, responseBase64: null, responseBytes: 0, responseFrom: null };
  },

  async udpListenersList(): Promise<UdpListenerDto[]> {
    if (isTauri()) return tauriInvoke("udp_listeners_list");
    return [];
  },

  async udpListenerAdd(bindHost: string, bindPort: number, targetHost: string, targetPort: number, name?: string): Promise<UdpListenerDto> {
    return tauriInvoke("udp_listener_add", { bindHost, bindPort, targetHost, targetPort, name });
  },

  async udpListenerSetActive(id: number, active: boolean): Promise<UdpListenerDto> {
    return tauriInvoke("udp_listener_set_active", { id, active });
  },

  async udpListenerRemove(id: number): Promise<void> {
    return tauriInvoke("udp_listener_remove", { id });
  },

  async mobileStatus(): Promise<MobileStatusDto> {
    if (isTauri()) return tauriInvoke("mobile_status");
    return {
      sdk: {
        adbPath: null,
        emulatorPath: null,
        avdmanagerPath: null,
        sdkRoot: null,
        lldbPath: null,
        ebpfAgentDir: "~/.rustsuite/mobile/agents",
        availableEbpfAgents: [],
        ready: false,
        warnings: ["Preview mode: native Android SDK detection requires the desktop app."],
      },
      devicesCount: 0,
      runningEmulators: 0,
      activeProbes: 0,
      bufferedEvents: 0,
      droppedEvents: 0,
      proxyPort: 8080,
      caPemPath: "",
      caSubjectHashOld: null,
    };
  },

  async mobileGetSnapshot(): Promise<MobileSnapshotDto> {
    if (isTauri()) return tauriInvoke("mobile_get_snapshot");
    const status = await this.mobileStatus();
    return { status, devices: [], probes: [], captureSession: null, firewall: null };
  },

  async mobileStartCapture(
    deviceId: string,
    quicFallback?: boolean,
    ipv6TcpBlock?: boolean,
  ): Promise<MobileCaptureSessionDto> {
    if (isTauri()) {
      return tauriInvoke("mobile_start_capture", {
        deviceId,
        quicFallback: quicFallback ?? null,
        ipv6TcpBlock: ipv6TcpBlock ?? null,
      });
    }
    return {
      sessionId: "preview-1",
      deviceId,
      revision: 1,
      state: "running",
      tunScope: "mobile",
      caStatus: "verified",
      ebpfStatus: "running",
      pidTrackingStatus: "enabled",
      quicFallback: quicFallback ?? true,
      ipv6TcpBlock: ipv6TcpBlock ?? true,
      ownedProbeIds: [],
      warnings: [],
      lastError: null,
    };
  },

  async mobileStopCapture(deviceId?: string | null): Promise<MobileCaptureSessionDto | null> {
    if (isTauri()) {
      return tauriInvoke("mobile_stop_capture", { deviceId: deviceId ?? null });
    }
    return null;
  },

  async mobileSetFirewallPolicy(
    deviceId: string,
    quicFallback: boolean,
    ipv6TcpBlock: boolean,
  ): Promise<MobileFirewallStateDto> {
    if (isTauri()) {
      return tauriInvoke("mobile_set_firewall_policy", {
        deviceId,
        quicFallback,
        ipv6TcpBlock,
      });
    }
    return {
      quicFallback: quicFallback ? "enabled" : "disabled",
      ipv6TcpBlock: ipv6TcpBlock ? "enabled" : "disabled",
      chainInstalled: quicFallback || ipv6TcpBlock,
      verified: true,
      error: null,
    };
  },

  async mobileRemoveProbe(probeId: string): Promise<void> {
    if (isTauri()) return tauriInvoke("mobile_remove_probe", { probeId });
  },

  async mobileListSystemImages(): Promise<MobileSystemImageDto[]> {
    if (isTauri()) return tauriInvoke("mobile_list_system_images");
    return [
      {
        id: "system-images/android-35/google_apis/arm64-v8a@preview",
        apiLevel: 35,
        tag: "google_apis",
        tagDisplay: "Google APIs",
        abi: "arm64-v8a",
        revision: "9",
        sdkRoot: "/opt/homebrew/share/android-commandlinetools",
        relPath: "system-images/android-35/google_apis/arm64-v8a",
        hostCompatible: true,
        recommendedForCapture: true,
      },
    ];
  },

  async mobileListDownloadableImages(): Promise<MobileImageCatalog> {
    return tauriInvoke("mobile_list_downloadable_images");
  },

  async mobileInstallSystemImage(
    requestId: string,
    packageId: string,
    sdkRoot: string,
    onProgress: (update: MobileImageProgress) => void,
  ): Promise<MobileSystemImageDto | null> {
    const { Channel } = await import("@tauri-apps/api/core");
    const progress = new Channel<MobileImageProgress>();
    progress.onmessage = onProgress;
    return tauriInvoke("mobile_install_system_image", { requestId, packageId, sdkRoot, progress });
  },

  async mobileImageInstallAction(requestId: string, license: string | null): Promise<void> {
    return tauriInvoke("mobile_image_install_action", { requestId, license });
  },

  async mobileInspectEnvPlan(): Promise<MobileEnvSetupPlan> {
    if (isTauri()) return tauriInvoke("mobile_inspect_env_plan");
    return {
      sdkRoot: "~/.rustsuite/mobile/android-sdk",
      ready: true,
      canInstall: false,
      linuxKvmMissing: false,
      installedImagesCount: 1,
      components: [
        { id: "platform-tools", name: "Platform-Tools (ADB)", installed: true, installedPath: "/opt/homebrew/bin/adb", version: null, downloadBytes: null, supported: true },
        { id: "emulator", name: "Android Emulator", installed: true, installedPath: "/opt/homebrew/share/android-commandlinetools/emulator/emulator", version: null, downloadBytes: null, supported: true },
      ],
    };
  },

  async mobileInstallAndroidEnv(
    requestId: string,
    sdkRoot: string,
    onProgress: (update: MobileEnvProgress) => void,
  ): Promise<MobileEnvInstallResult | null> {
    const { Channel } = await import("@tauri-apps/api/core");
    const progress = new Channel<MobileEnvProgress>();
    progress.onmessage = onProgress;
    return tauriInvoke("mobile_install_android_env", { requestId, sdkRoot, progress });
  },

  async mobileEnvInstallAction(requestId: string, license: string | null): Promise<void> {
    return tauriInvoke("mobile_env_install_action", { requestId, license });
  },

  async mobileListHardwareProfiles(): Promise<MobileHardwareProfileDto[]> {
    if (isTauri()) return tauriInvoke("mobile_list_hardware_profiles");
    return [
      { id: "pixel_8", name: "Pixel 8", manufacturer: "Google", width: 1080, height: 2400, density: 420, ramMb: 4096, dataPartitionGb: 8 },
      { id: "pixel_7", name: "Pixel 7", manufacturer: "Google", width: 1080, height: 2400, density: 420, ramMb: 3072, dataPartitionGb: 8 },
      { id: "pixel_6", name: "Pixel 6", manufacturer: "Google", width: 1080, height: 2400, density: 411, ramMb: 3072, dataPartitionGb: 8 },
      { id: "medium_phone", name: "Medium Phone", manufacturer: "Generic", width: 1080, height: 2400, density: 420, ramMb: 2048, dataPartitionGb: 6 },
    ];
  },

  async mobileCreateAvd(req: MobileCreateAvdRequest): Promise<MobileCreateAvdResultDto> {
    if (isTauri()) return tauriInvoke("mobile_create_avd", { req });
    return {
      avdName: req.name,
      deviceId: `avd:${req.name}`,
      avdDir: `~/.android/avd/${req.name}.avd`,
      sdkRoot: "/opt/homebrew/share/android-commandlinetools",
      imageRelPath: "system-images/android-35/google_apis/arm64-v8a",
      launched: req.launchAfterCreate,
    };
  },

  async mobileDeleteAvd(avdName: string): Promise<void> {
    if (isTauri()) return tauriInvoke("mobile_delete_avd", { avdName });
  },

  async mobileClearLogs(deviceId: string): Promise<void> {
    if (isTauri()) return tauriInvoke("mobile_clear_logs", { deviceId });
  },

  async mobilePickApkFile(): Promise<string | null> {
    if (isTauri()) return tauriInvoke("mobile_pick_apk_file");
    return null;
  },

  async mobileListDevices(): Promise<MobileDeviceDto[]> {
    if (isTauri()) return tauriInvoke("mobile_list_devices");
    return [];
  },

  async mobileLaunchEmulator(req: MobileLaunchRequest): Promise<MobileLaunchResultDto> {
    return tauriInvoke("mobile_launch_emulator", { req });
  },

  async mobileStopEmulator(deviceId: string): Promise<void> {
    return tauriInvoke("mobile_stop_emulator", { deviceId });
  },

  async mobileConfigureNetwork(
    deviceId: string,
    proxyPort: number | null,
    installSystemCa: boolean,
    clearProxy = false,
  ): Promise<MobileNetworkConfigReportDto> {
    return tauriInvoke("mobile_configure_network", {
      deviceId,
      proxyPort,
      installSystemCa,
      clearProxy,
    });
  },

  async mobileAppControl(req: MobileAppControlRequest): Promise<MobileAppControlResultDto> {
    if (isTauri()) return tauriInvoke("mobile_app_control", { req });
    return {
      deviceId: req.deviceId,
      action: req.action,
      ok: true,
      message: "Preview mode",
      items:
        req.action === "list_user_apps" || req.action === "list_packages"
          ? ["com.android.chrome", "com.android.settings"]
          : [],
    };
  },

  async mobileScreenshot(deviceId: string): Promise<MobileScreenshotResultDto> {
    return tauriInvoke("mobile_screenshot", { deviceId });
  },

  async mobileReadLogs(
    deviceId: string,
    opts?: { appId?: string; pid?: number; tag?: string; minLevel?: string; limit?: number },
  ): Promise<MobileLogEntryDto[]> {
    if (isTauri()) {
      return tauriInvoke("mobile_read_logs", {
        deviceId,
        appId: opts?.appId ?? null,
        pid: opts?.pid ?? null,
        tag: opts?.tag ?? null,
        minLevel: opts?.minLevel ?? null,
        limit: opts?.limit ?? 200,
      });
    }
    return [];
  },

  async mobileUiInteract(req: MobileUiInteractRequest): Promise<MobileUiInteractResultDto> {
    return tauriInvoke("mobile_ui_interact", { req });
  },

  async mobileListSymbols(
    deviceId: string,
    opts?: { appId?: string; pid?: number; filter?: string; source?: string; limit?: number },
  ): Promise<MobileSymbolsResultDto> {
    return tauriInvoke("mobile_list_symbols", {
      deviceId,
      appId: opts?.appId ?? null,
      pid: opts?.pid ?? null,
      filter: opts?.filter ?? null,
      source: opts?.source ?? "auto",
      limit: opts?.limit ?? 150,
    });
  },

  async mobileListProbes(): Promise<ActiveProbeDto[]> {
    if (isTauri()) return tauriInvoke("mobile_list_probes");
    return [];
  },

  async mobileAttachProbe(spec: DeclarativeProbeSpec): Promise<ActiveProbeDto> {
    return tauriInvoke("mobile_attach_probe", { spec });
  },

  async mobileDetachProbe(probeId: string): Promise<ActiveProbeDto> {
    return tauriInvoke("mobile_detach_probe", { probeId });
  },

  async mobileQueryEvents(query: MobileEventQuery = {}): Promise<RuntimeProbeEventDto[]> {
    if (isTauri()) return tauriInvoke("mobile_query_events", { query });
    return [];
  },

  async mobileClearEvents(): Promise<number> {
    if (isTauri()) return tauriInvoke("mobile_clear_events");
    return 0;
  },

  async mobileSetCaptureActive(deviceId: string | null, active: boolean): Promise<boolean> {
    if (isTauri()) return tauriInvoke("mobile_set_capture_active", { deviceId, active });
    return active;
  },

  async mobileSetQuicFallback(deviceId: string, enabled: boolean): Promise<boolean> {
    if (isTauri()) return tauriInvoke("mobile_set_quic_fallback", { deviceId, enabled });
    return enabled;
  },

  async mobileListProcesses(deviceId: string): Promise<RunningProcessDto[]> {
    if (isTauri()) return tauriInvoke("mobile_list_processes", { deviceId });
    return [
      { pid: 20527, ppid: 374, name: "com.android.chrome", childCount: 4 },
      { pid: 16357, ppid: 374, name: "com.android.youtube", childCount: 0 },
      { pid: 1109, ppid: 374, name: "com.google.android.gms.persistent", childCount: 0 },
    ];
  },

  async mobileResolveProcessTree(
    deviceId: string,
    rootPid: number,
    includeChildren: boolean,
  ): Promise<ProcessTreeSnapshotDto> {
    if (isTauri()) {
      return tauriInvoke("mobile_resolve_process_tree", { deviceId, rootPid, includeChildren });
    }
    return {
      rootPid,
      rootName: `com.android.app (${rootPid})`,
      alive: true,
      includeChildren,
      pids: includeChildren ? [rootPid, rootPid + 1, rootPid + 2] : [rootPid],
      childCount: includeChildren ? 2 : 0,
    };
  },

  async processListRunning(): Promise<RunningProcessDto[]> {
    if (isTauri()) return tauriInvoke("process_list_running");
    return [
      { pid: 1000, ppid: 1, name: "Google Chrome", childCount: 4 },
      { pid: 2000, ppid: 1, name: "adb", childCount: 0 },
    ];
  },

  async processResolveTree(
    rootPid: number,
    includeChildren: boolean,
  ): Promise<ProcessTreeSnapshotDto> {
    if (isTauri()) return tauriInvoke("process_resolve_tree", { rootPid, includeChildren });
    return {
      rootPid,
      rootName: `PID ${rootPid}`,
      alive: true,
      includeChildren,
      pids: includeChildren ? [rootPid, rootPid + 1, rootPid + 2] : [rootPid],
      childCount: includeChildren ? 2 : 0,
    };
  },

  async tunStatus(): Promise<TunStatusDto> {
    if (isTauri()) return tauriInvoke("tun_status");
    return { ...previewTunStatus };
  },

  async tunInstall(): Promise<TunStatusDto> {
    if (isTauri()) return tauriInvoke("tun_install");
    previewTunStatus = {
      ...previewTunStatus,
      installed: true,
      lastError: null,
    };
    const next = { ...previewTunStatus };
    emitLocal("tun-status-changed", next);
    return next;
  },

  async tunUninstall(): Promise<TunStatusDto> {
    if (isTauri()) return tauriInvoke("tun_uninstall");
    previewTunStatus = {
      ...previewTunStatus,
      installed: false,
      running: false,
      interfaceName: null,
      activeFlows: 0,
      lastError: null,
    };
    const next = { ...previewTunStatus };
    emitLocal("tun-status-changed", next);
    return next;
  },

  async tunStart(captureScope?: TunCaptureScope): Promise<TunStatusDto> {
    if (isTauri()) {
      return tauriInvoke("tun_start", captureScope ? { captureScope } : undefined);
    }
    if (!previewTunStatus.installed) {
      throw new Error("Transparent TUN capture is not installed yet.");
    }
    previewTunStatus = {
      ...previewTunStatus,
      running: true,
      captureScope: captureScope ?? previewTunStatus.captureScope ?? "all",
      interfaceName: "utun9",
      outboundInterface: "en0",
      activeFlows: 4,
      totalTcpFlows: previewTunStatus.totalTcpFlows + 12,
      droppedQuicPackets: previewTunStatus.droppedQuicPackets + 19,
      dnsCachedHosts: 28,
      bypassedLlmFlows: previewTunStatus.bypassedLlmFlows + 3,
      lastError: null,
    };
    const next = { ...previewTunStatus };
    emitLocal("tun-status-changed", next);
    return next;
  },

  async tunSetCaptureScope(captureScope: TunCaptureScope): Promise<TunStatusDto> {
    if (isTauri()) return tauriInvoke("tun_set_capture_scope", { captureScope });
    previewTunStatus = {
      ...previewTunStatus,
      captureScope,
    };
    const next = { ...previewTunStatus };
    emitLocal("tun-status-changed", next);
    return next;
  },

  async tunStop(): Promise<TunStatusDto> {
    if (isTauri()) return tauriInvoke("tun_stop");
    previewTunStatus = {
      ...previewTunStatus,
      running: false,
      interfaceName: null,
      activeFlows: 0,
      lastError: null,
    };
    const next = { ...previewTunStatus };
    emitLocal("tun-status-changed", next);
    return next;
  },

  async aiClientsList(): Promise<AiClientDto[]> {
    if (isTauri()) return tauriInvoke("ai_clients_list");
    return previewAiClients.map((c) => ({ ...c }));
  },

  async aiClientsSyncAll(): Promise<AiClientDto[]> {
    if (isTauri()) return tauriInvoke("ai_clients_sync_all");
    const nextProfile =
      previewMcpConfig.defaultProfile === "full" ? "core" : previewMcpConfig.defaultProfile;
    const syncedUrl = `http://${previewMcpConfig.host}:${previewMcpConfig.port}/mcp?profile=${nextProfile}`;
    previewAiClients = previewAiClients.map((c) =>
      c.connected
        ? { ...c, configuredUrl: syncedUrl, inSync: true, skillsInstalled: c.skillsTotal }
        : c,
    );
    emitLocal("ai-clients-changed", previewAiClients.map((c) => ({ ...c })));
    return previewAiClients.map((c) => ({ ...c }));
  },

  async aiClientToggle(id: string, connect: boolean): Promise<AiClientToggleResultDto> {
    if (isTauri()) return tauriInvoke("ai_client_toggle", { id, connect });
    if (connect) {
      previewMcpRunning = true;
      previewMcpConfig = { ...previewMcpConfig, autoStart: true };
    }
    const nextProfile =
      previewMcpConfig.defaultProfile === "full" ? "core" : previewMcpConfig.defaultProfile;
    const syncedUrl = `http://${previewMcpConfig.host}:${previewMcpConfig.port}/mcp?profile=${nextProfile}`;
    previewAiClients = previewAiClients.map((c) =>
      c.id === id
        ? {
            ...c,
            connected: connect,
            detected: connect ? true : c.detected,
            configuredUrl: connect ? syncedUrl : null,
            inSync: true,
            skillsInstalled: connect ? c.skillsTotal : 0,
          }
        : c,
    );
    emitLocal("ai-clients-changed", previewAiClients.map((c) => ({ ...c })));
    const st = buildPreviewMcpStatus();
    emitLocal("mcp-status-changed", st);
    return {
      clients: previewAiClients.map((c) => ({ ...c })),
      mcpStatus: st,
    };
  },

  async mcpRotateToken(): Promise<McpStatusDto> {
    if (isTauri()) return tauriInvoke("mcp_rotate_token");
    previewMcpConfig = {
      ...previewMcpConfig,
      authToken: randomPreviewMcpToken(),
    };
    const nextProfile =
      previewMcpConfig.defaultProfile === "full" ? "core" : previewMcpConfig.defaultProfile;
    const syncedUrl = `http://${previewMcpConfig.host}:${previewMcpConfig.port}/mcp?profile=${nextProfile}`;
    previewAiClients = previewAiClients.map((c) =>
      c.connected
        ? { ...c, configuredUrl: syncedUrl, inSync: true, skillsInstalled: c.skillsTotal }
        : c,
    );
    emitLocal("ai-clients-changed", previewAiClients.map((c) => ({ ...c })));
    const st = buildPreviewMcpStatus();
    emitLocal("tcp-listeners-updated", [...previewTcpListeners]);
    emitLocal("tcp-status-changed", buildPreviewTcpStatus());
    emitLocal("mcp-status-changed", st);
    return st;
  },

  async mcpListLogs(): Promise<McpLogEntryDto[]> {
    if (isTauri()) return tauriInvoke("mcp_logs_list");
    return [...previewMcpLogs];
  },

  async mcpClearLogs(): Promise<void> {
    if (isTauri()) return tauriInvoke("mcp_logs_clear");
    previewMcpLogs = [];
  },

  // ---- Non-HTTP TCP / TLS / SOCKS5, MQTT & gRPC / Protobuf ----

  async tcpStatus(): Promise<TcpStatusDto> {
    if (isTauri()) return tauriInvoke("tcp_status");
    return buildPreviewTcpStatus();
  },

  async tcpListenersList(): Promise<TcpListenerDto[]> {
    if (isTauri()) return tauriInvoke("tcp_listeners_list");
    return [...previewTcpListeners];
  },

  async tcpListenerAdd(
    config: TcpListenerConfigDto,
    startNow = true,
  ): Promise<TcpListenerDto> {
    if (isTauri()) return tauriInvoke("tcp_listener_add", { config, startNow });
    const created: TcpListenerDto = {
      ...config,
      listenPort: config.listenPort > 0 ? config.listenPort : 19000 + previewTcpListenerSeq,
      id: previewTcpListenerSeq++,
      running: startNow,
      activeConnections: 0,
      totalPackets: 0,
      lastError: null,
      codec: config.codec ? structuredClone(config.codec) : createDefaultTcpCodec(),
      codecSummary: summarizeTcpCodec(config.codec),
    };
    previewTcpListeners = [...previewTcpListeners, created];
    emitLocal("tcp-listeners-updated", [...previewTcpListeners]);
    emitLocal("tcp-status-changed", buildPreviewTcpStatus());
    return created;
  },

  async tcpListenerToggle(id: number, running: boolean): Promise<TcpListenerDto> {
    if (isTauri()) return tauriInvoke("tcp_listener_toggle", { id, running });
    previewTcpListeners = previewTcpListeners.map((l) =>
      l.id === id ? { ...l, running, lastError: null } : l,
    );
    emitLocal("tcp-status-changed", buildPreviewTcpStatus());
    const found = previewTcpListeners.find((l) => l.id === id);
    if (!found) throw new Error("Listener not found");
    return found;
  },

  async tcpListenerDelete(id: number): Promise<TcpListenerDto[]> {
    if (isTauri()) return tauriInvoke("tcp_listener_delete", { id });
    previewTcpListeners = previewTcpListeners.filter((l) => l.id !== id);
    emitLocal("tcp-status-changed", buildPreviewTcpStatus());
    return [...previewTcpListeners];
  },

  async tcpSendDemoPacket(): Promise<TcpPacketDto[]> {
    if (isTauri()) return tauriInvoke("tcp_send_demo_packet");
    previewMcpConfig = {
      ...previewMcpConfig,
      tcpCaptureEnabled: true,
    };
    emitLocal("tcp-listeners-updated", [...previewTcpListeners]);
    emitLocal("mcp-status-changed", buildPreviewMcpStatus());
    const socks = previewTcpListeners.find((l) => l.running && l.mode === "socks5");
    const lid = socks?.id ?? 1;
    const now = new Date().toTimeString().slice(0, 8);
    const connId = previewTcpPacketSeq + 100;
    const reqJson = JSON.stringify({ hello: "rust-suite-tcp", transport: "socks5" });
    const ackJson = JSON.stringify({ status: "captured", from: "echo-server" });
    const reqB64 = btoa(reqJson);
    const ackB64 = btoa(ackJson);
    const p1: TcpPacketDto = {
      id: previewTcpPacketSeq++,
      listenerId: lid,
      connectionId: connId,
      packetSeq: 1,
      listenerName: socks?.name ?? "Managed SOCKS5 Capture",
      time: now,
      direction: "C->S",
      target: "127.0.0.1:1883",
      tls: false,
      protocol: "mqtt",
      summary: "MQTT PUBLISH rustsuite/demo/ping (47 B)",
      length: reqJson.length,
      edited: false,
      rawBase64: reqB64,
      hexPreview: "30 43 00 13 72 75 73 74 73 75 69 74 65 2f 64 65",
      textPreview: `rustsuite/demo/ping ${reqJson}`,
      notes: "",
      highlight: null,
      parsed: {
        detectedProtocol: "mqtt",
        summary: "MQTT PUBLISH rustsuite/demo/ping (47 B)",
        byteLen: reqJson.length,
        hexPreview: "30 43 00 13 72 75 73 74",
        textUtf8: `rustsuite/demo/ping ${reqJson}`,
        textEuckr: `rustsuite/demo/ping ${reqJson}`,
        mqtt: {
          packetType: "PUBLISH",
          packetTypeCode: 3,
          dup: false,
          qos: 0,
          retain: false,
          remainingLength: reqJson.length,
          totalLength: reqJson.length + 2,
          topic: "rustsuite/demo/ping",
          topics: [],
          payloadUtf8: reqJson,
          payloadLen: reqJson.length,
          payloadIsJson: true,
        },
        grpc: null,
        protobuf: null,
      },
      decryptedBase64: null,
      decryptedParsed: null,
      decryptError: null,
      decryptedAlgorithm: null,
    };
    const p2: TcpPacketDto = {
      ...p1,
      id: previewTcpPacketSeq++,
      packetSeq: 2,
      direction: "S->C",
      summary: "MQTT PUBLISH rustsuite/demo/ack (44 B)",
      length: ackJson.length,
      rawBase64: ackB64,
      textPreview: `rustsuite/demo/ack ${ackJson}`,
      parsed: {
        ...p1.parsed,
        summary: "MQTT PUBLISH rustsuite/demo/ack (44 B)",
        byteLen: ackJson.length,
        textUtf8: `rustsuite/demo/ack ${ackJson}`,
        textEuckr: `rustsuite/demo/ack ${ackJson}`,
        mqtt: {
          ...p1.parsed.mqtt!,
          topic: "rustsuite/demo/ack",
          payloadUtf8: ackJson,
          payloadLen: ackJson.length,
        },
      },
    };
    previewTcpPackets = [...previewTcpPackets, p1, p2];
    emitLocal("tcp-history-updated", [...previewTcpPackets]);
    emitLocal("tcp-status-changed", buildPreviewTcpStatus());
    return [...previewTcpPackets];
  },

  async tcpHistoryList(): Promise<TcpPacketDto[]> {
    if (isTauri()) return tauriInvoke("tcp_history_list");
    return [...previewTcpPackets];
  },

  async tcpHistoryClear(): Promise<void> {
    if (isTauri()) return tauriInvoke("tcp_history_clear");
    previewTcpPackets = [];
    emitLocal("tcp-status-changed", buildPreviewTcpStatus());
  },

  async tcpRepeaterSend(request: TcpRepeaterRequestDto): Promise<TcpRepeaterResponseDto> {
    if (isTauri()) return tauriInvoke("tcp_repeater_send", { request });
    return runPreviewTcpRepeater(request);
  },

  async protocolBuildMqttPublish(args: {
    topic: string;
    payload: string;
    payloadEncoding?: "utf8" | "hex" | "base64";
    qos: number;
    retain: boolean;
    dup?: boolean;
    packetId?: number;
  }): Promise<string> {
    if (isTauri()) {
      return tauriInvoke("protocol_build_mqtt_publish", {
        topic: args.topic,
        payload: args.payload,
        payloadEncoding: args.payloadEncoding ?? "utf8",
        qos: args.qos,
        retain: args.retain,
        dup: Boolean(args.dup),
        packetId: args.packetId ?? null,
      });
    }
    return buildPreviewMqttPublishBase64(
      args.topic,
      args.payload,
      args.qos,
      args.retain,
      args.packetId,
    );
  },

  async protocolBuildMqttConnect(args: {
    clientId: string;
    username?: string;
    password?: string;
    keepAlive?: number;
    cleanSession?: boolean;
  }): Promise<string> {
    if (isTauri()) {
      return tauriInvoke("protocol_build_mqtt_connect", {
        clientId: args.clientId,
        username: args.username || null,
        password: args.password || null,
        keepAlive: args.keepAlive ?? 60,
        cleanSession: args.cleanSession ?? true,
      });
    }
    return buildPreviewMqttConnectBase64(args.clientId, args.username, args.password);
  },

  async protocolBuildMqttSubscribe(packetId: number, topic: string, qos: number): Promise<string> {
    if (isTauri()) {
      return tauriInvoke("protocol_build_mqtt_subscribe", { packetId, topic, qos });
    }
    return buildPreviewMqttPublishBase64(topic, "", qos, false, packetId);
  },

  async protocolEncodeProtobuf(
    fields: ProtobufFieldEditDto[],
    grpcFrame = false,
    compressed = false,
  ): Promise<string> {
    if (isTauri()) {
      return tauriInvoke("protocol_encode_protobuf", { fields, grpcFrame, compressed });
    }
    return encodePreviewProtobufBase64(fields, grpcFrame);
  },

  async tcpCodecGet(listenerId?: number | null): Promise<TcpCodecConfigDto> {
    if (isTauri()) return tauriInvoke("tcp_codec_get", { listenerId: listenerId ?? null });
    if (listenerId && listenerId > 0) {
      const found = previewTcpListeners.find((l) => l.id === listenerId);
      if (found) return structuredClone(found.codec);
    }
    return structuredClone(previewTcpCodec);
  },

  async tcpCodecSave(
    config: TcpCodecConfigDto,
    listenerId?: number | null,
    redecryptHistory = true,
  ): Promise<TcpCodecSaveResultDto> {
    if (isTauri()) {
      return tauriInvoke("tcp_codec_save", {
        config,
        listenerId: listenerId ?? null,
        redecryptHistory,
      });
    }
    return savePreviewTcpCodec(config, listenerId ?? null, redecryptHistory);
  },

  async tcpCodecDecryptPreview(args: {
    rawBase64: string;
    config: TcpCodecConfigDto;
    direction?: "C->S" | "S->C";
    target?: string;
    connectionId?: number;
    packetSeq?: number;
    verifyRoundTrip?: boolean;
  }): Promise<TcpCodecDecryptResultDto> {
    if (isTauri()) {
      return tauriInvoke("tcp_codec_decrypt_preview", {
        rawBase64: args.rawBase64,
        config: args.config,
        direction: args.direction ?? "C->S",
        target: args.target ?? "",
        connectionId: args.connectionId ?? 0,
        packetSeq: args.packetSeq ?? 1,
        verifyRoundTrip: args.verifyRoundTrip ?? true,
      });
    }
    return runPreviewTcpDecryptDetailed(
      args.rawBase64,
      args.config,
      args.direction ?? "C->S",
      args.connectionId ?? 0,
    );
  },

  async tcpCodecEncryptPayload(
    plaintextBase64: string,
    origBase64?: string | null,
    config?: TcpCodecConfigDto | null,
    listenerId?: number | null,
    direction: "C->S" | "S->C" = "C->S",
    connectionId = 0,
  ): Promise<string> {
    if (isTauri()) {
      return tauriInvoke("tcp_codec_encrypt_payload", {
        plaintextBase64,
        origBase64: origBase64 ?? null,
        config: config ?? null,
        listenerId: listenerId ?? null,
        direction,
        connectionId,
      });
    }
    const cfg =
      config ??
      (listenerId ? previewTcpListeners.find((l) => l.id === listenerId)?.codec : null) ??
      previewTcpCodec;
    const pt = base64ToBytesLocal(plaintextBase64);
    const enc = previewSimpleXorTransform(pt, cfg, direction, origBase64 ? base64ToBytesLocal(origBase64) : null);
    return bytesToBase64Local(enc);
  },

  async tcpCodecProfilesList(): Promise<TcpCodecProfileDto[]> {
    if (isTauri()) return tauriInvoke("tcp_codec_profiles_list");
    return structuredClone(previewTcpCodecProfiles);
  },

  async tcpCodecProfileSave(profile: TcpCodecProfileDto): Promise<TcpCodecProfileDto[]> {
    if (isTauri()) return tauriInvoke("tcp_codec_profile_save", { profile });
    const next = { ...profile, id: profile.id || `prof-${Date.now()}` };
    const idx = previewTcpCodecProfiles.findIndex((p) => p.id === next.id);
    if (idx >= 0) {
      previewTcpCodecProfiles[idx] = structuredClone(next);
    } else {
      previewTcpCodecProfiles = [...previewTcpCodecProfiles, structuredClone(next)];
    }
    return structuredClone(previewTcpCodecProfiles);
  },

  async tcpConnectionKeysGet(connectionId: number): Promise<TcpConnectionKeysDto> {
    if (isTauri()) return tauriInvoke("tcp_connection_keys_get", { connectionId });
    return {
      connectionId,
      extractedHex: {},
      overrides: structuredClone(previewTcpConnOverrides[connectionId] ?? {}),
    };
  },

  async tcpConnectionKeysSet(
    connectionId: number,
    overrides: Record<string, TcpKeyValueDto>,
    redecryptHistory = true,
  ): Promise<TcpConnectionKeysSaveResultDto> {
    if (isTauri()) {
      return tauriInvoke("tcp_connection_keys_set", {
        connectionId,
        overrides,
        redecryptHistory,
      });
    }
    previewTcpConnOverrides[connectionId] = structuredClone(overrides);
    if (redecryptHistory) {
      previewTcpPackets = previewTcpPackets.map((pkt) => {
        if (pkt.connectionId !== connectionId) return pkt;
        const listener = previewTcpListeners.find((l) => l.id === pkt.listenerId);
        const cfg = listener?.codec.enabled ? listener.codec : previewTcpCodec;
        if (!cfg.enabled) return pkt;
        const res = runPreviewTcpDecryptDetailed(pkt.rawBase64, cfg, pkt.direction, pkt.connectionId);
        return applyPreviewDecryptResult(pkt, res);
      });
      emitLocal("tcp-history-updated", [...previewTcpPackets]);
    }
    return {
      keys: {
        connectionId,
        extractedHex: {},
        overrides: structuredClone(previewTcpConnOverrides[connectionId] ?? {}),
      },
      packets: [...previewTcpPackets],
    };
  },

  async attackSurfaceSnapshot(): Promise<AttackSurfaceSnapshotDto> {
    if (isTauri()) return tauriInvoke("attack_surface_snapshot");
    return buildPreviewAttackSurfaceSnapshot();
  },

  async attackSurfaceDossier(endpointId: string): Promise<SurfaceEndpointDossierDto> {
    if (isTauri()) return tauriInvoke("attack_surface_dossier", { endpointId });
    return buildPreviewAttackSurfaceDossier(endpointId);
  },

  async attackSurfaceAnnotate(
    patch: SurfaceAnnotationPatchDto,
  ): Promise<SurfaceAnnotationDto> {
    if (isTauri()) return tauriInvoke("attack_surface_annotate", { patch });
    const prev = previewSurfaceAnnotations[patch.endpointId] ?? {
      endpointId: patch.endpointId,
      coverageStatus: "untested",
      humanPriority: false,
      notes: "",
      customTags: [],
      hypotheses: [],
      updatedBy: "human",
      updatedAt: formatPreviewClock(Date.now()),
    };
    const next: SurfaceAnnotationDto = {
      ...prev,
      coverageStatus: patch.coverageStatus ?? prev.coverageStatus,
      humanPriority: patch.humanPriority ?? prev.humanPriority,
      notes: patch.notes ?? prev.notes,
      customTags: patch.customTags
        ? [...patch.customTags]
        : [
            ...prev.customTags.filter((t) => !(patch.removeTags ?? []).includes(t)),
            ...(patch.addTags ?? []).filter((t) => !prev.customTags.includes(t)),
          ],
      hypotheses: [...prev.hypotheses],
      updatedBy: patch.author ?? "human",
      updatedAt: formatPreviewClock(Date.now()),
    };
    if (patch.addHypothesis) {
      const title = patch.addHypothesis.title.trim();
      if (!title) {
        throw new Error("Hypothesis title cannot be empty.");
      }
      const severity = patch.addHypothesis.severity ?? "info";
      const status = patch.addHypothesis.status ?? "open";
      const existingIdx = next.hypotheses.findIndex(
        (h) => h.title.toLowerCase() === title.toLowerCase(),
      );
      if (existingIdx >= 0) {
        const cur = next.hypotheses[existingIdx];
        next.hypotheses[existingIdx] = {
          ...cur,
          author: patch.author ?? "human",
          category: patch.addHypothesis.category ?? cur.category,
          severity,
          status,
          detail: patch.addHypothesis.detail ?? cur.detail,
          updatedAt: formatPreviewClock(Date.now()),
        };
      } else {
        next.hypotheses.push({
          id: `hyp_${Date.now().toString(16)}_${next.hypotheses.length + 1}`,
          author: patch.author ?? "human",
          title,
          category: patch.addHypothesis.category ?? "General",
          severity,
          status,
          detail: patch.addHypothesis.detail ?? "",
          updatedAt: formatPreviewClock(Date.now()),
        });
      }
    }
    if (patch.updateHypothesisStatus) {
      next.hypotheses = next.hypotheses.map((h) =>
        h.id === patch.updateHypothesisStatus?.id
          ? { ...h, status: patch.updateHypothesisStatus.status }
          : h,
      );
    }
    if (patch.removeHypothesisId) {
      next.hypotheses = next.hypotheses.filter((h) => h.id !== patch.removeHypothesisId);
    }
    previewSurfaceAnnotations[patch.endpointId] = next;
    previewSurfaceVersion += 1;
    emitLocal("attack-surface-updated", { version: previewSurfaceVersion, reason: "annotated" });
    return structuredClone(next);
  },

  async attackSurfaceRenamePrincipal(
    principalId: string,
    label: string,
  ): Promise<string> {
    if (isTauri()) {
      return tauriInvoke("attack_surface_rename_principal", { principalId, label });
    }
    if (label.trim()) {
      previewPrincipalLabels[principalId] = label.trim();
    } else {
      delete previewPrincipalLabels[principalId];
    }
    previewSurfaceVersion += 1;
    emitLocal("attack-surface-updated", { version: previewSurfaceVersion, reason: "principal_renamed" });
    return label.trim();
  },

  async attackSurfaceTogglePin(pathKey: string, pinned: boolean): Promise<string[]> {
    if (isTauri()) {
      return tauriInvoke("attack_surface_toggle_pin", { pathKey, pinned });
    }
    if (pinned) previewPinnedPaths.add(pathKey);
    else previewPinnedPaths.delete(pathKey);
    previewSurfaceVersion += 1;
    emitLocal("attack-surface-updated", { version: previewSurfaceVersion, reason: "pin_toggled" });
    return [...previewPinnedPaths].sort();
  },

  async attackSurfaceAiExport(opts?: {
    inScopeOnly?: boolean;
    host?: string;
  }): Promise<Record<string, unknown>> {
    if (isTauri()) {
      return tauriInvoke("attack_surface_ai_export", {
        inScopeOnly: opts?.inScopeOnly ?? false,
        host: opts?.host ?? null,
      });
    }
    const snap = buildPreviewAttackSurfaceSnapshot();
    const inScopeOnly = opts?.inScopeOnly ?? false;
    const hq = opts?.host ? opts.host.toLowerCase() : null;
    const filteredEps = snap.endpoints.filter((ep) => {
      if (ep.isStatic) return false;
      if (inScopeOnly && !ep.inScope) return false;
      if (hq && !ep.host.toLowerCase().includes(hq)) return false;
      return true;
    });
    const filteredIds = new Set(filteredEps.map((ep) => ep.id));
    const filteredPrinIds = new Set(filteredEps.flatMap((ep) => ep.principalIds));
    const hosts = snap.hosts.filter((h) => {
      if (inScopeOnly && !h.inScope) return false;
      if (hq && !h.host.toLowerCase().includes(hq)) return false;
      return true;
    });
    const principals =
      hq || inScopeOnly
        ? snap.principals.filter((p) => filteredPrinIds.has(p.id))
        : snap.principals;
    const statusDiffs = snap.statusDiffs.filter((d) => filteredIds.has(d.endpointId));
    const dataFlowsCount = snap.dataFlows.filter(
      (f) => filteredIds.has(f.fromEndpointId) || filteredIds.has(f.toEndpointId),
    ).length;
    const protocolCounts: Record<string, number> = {};
    const categoryCounts: Record<string, number> = {};
    const traitCounts: Record<string, number> = {};
    const coverage = {
      total: 0,
      untested: 0,
      inProgress: 0,
      needsReview: 0,
      vulnerable: 0,
      safe: 0,
      ignored: 0,
      focused: 0,
    };
    for (const ep of filteredEps) {
      protocolCounts[ep.protocol] = (protocolCounts[ep.protocol] ?? 0) + 1;
      categoryCounts[ep.category] = (categoryCounts[ep.category] ?? 0) + 1;
      for (const tr of ep.traits) {
        traitCounts[tr.key] = (traitCounts[tr.key] ?? 0) + 1;
      }
      if (!ep.isStatic) {
        coverage.total += 1;
        switch (ep.annotation.coverageStatus) {
          case "in_progress":
            coverage.inProgress += 1;
            break;
          case "needs_review":
            coverage.needsReview += 1;
            break;
          case "vulnerable":
            coverage.vulnerable += 1;
            break;
          case "safe":
            coverage.safe += 1;
            break;
          case "ignored":
            coverage.ignored += 1;
            break;
          default:
            coverage.untested += 1;
            break;
        }
        if (ep.annotation.humanPriority) coverage.focused += 1;
      }
    }
    const endpointsCompact = filteredEps
      .filter((ep) => ep.observed)
      .slice(0, 40)
      .map((ep) => ({
        id: ep.id,
        protocol: ep.protocol,
        host: ep.host,
        method: ep.method,
        canonicalPath: ep.canonicalPath,
        category: ep.category,
        requestCount: ep.requestCount,
        statuses: ep.statuses,
        traits: ep.traits.map((t) => t.key),
        params: ep.params.map((p) => `${p.location}:${p.name}(${p.inferredType})`),
        principals: ep.authCells.map((c) => c.principalLabel),
        coverageStatus: ep.annotation.coverageStatus,
        humanPriority: ep.annotation.humanPriority,
        sampleEntryId: ep.sampleEntryIds[0] ?? null,
      }));
    const unvisitedEndpoints = filteredEps
      .filter((ep) => !ep.observed)
      .slice(0, 25)
      .map((ep) => ({
        id: ep.id,
        host: ep.host,
        canonicalPath: ep.canonicalPath,
        category: ep.category,
        discoveredFrom: ep.discoveredFrom,
      }));
    return {
      generatedAt: snap.generatedAt,
      version: snap.version,
      totals: {
        httpEntries: snap.totalHttpEntries,
        wsFrames: snap.totalWsFrames,
        tcpPackets: snap.totalTcpPackets,
        canonicalEndpoints: filteredEps.length,
        observedEndpoints: filteredEps.filter((e) => e.observed).length,
        unvisitedDiscovered: filteredEps.filter((e) => !e.observed).length,
        principals: principals.length,
        dataFlows: dataFlowsCount,
        statusDiffs: statusDiffs.length,
      },
      coverage,
      protocolCounts,
      categoryCounts,
      traitCounts,
      hosts,
      principals,
      statusDiffs: statusDiffs.slice(0, 15),
      endpoints: endpointsCompact,
      unvisitedEndpoints,
    };
  },
};

const previewSurfaceAnnotations: Record<string, SurfaceAnnotationDto> = {};
const previewPrincipalLabels: Record<string, string> = {};
const previewPinnedPaths = new Set<string>();
let previewSurfaceVersion = 1;

function previewCanonicalizePath(
  rawPath: string,
  host: string,
  method: string,
): { canonical: string; samples: string[] } {
  const base = rawPath.split("?")[0] || "/";
  const pinKey = `${host}|${method.toUpperCase()}|${base}`;
  if (previewPinnedPaths.has(pinKey) || previewPinnedPaths.has(base)) {
    return { canonical: base, samples: [] };
  }
  const samples: string[] = [];
  const segs = base
    .split("/")
    .filter(Boolean)
    .map((seg) => {
      if (/^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i.test(seg)) {
        samples.push(seg);
        return "{uuid}";
      }
      if (/^\d+$/.test(seg)) {
        samples.push(seg);
        return "{int}";
      }
      return seg;
    });
  return { canonical: `/${segs.join("/")}`, samples };
}

function buildPreviewAttackSurfaceSnapshot(): AttackSurfaceSnapshotDto {
  const epMap = new Map<string, SurfaceEndpointDto>();
  const principalsMap = new Map<string, SurfacePrincipalDto>();
  const hostTechMap = new Map<string, Set<string>>();
  const activeEntries = previewData.entries.filter((e) => !localDeletedIds.has(e.id));

  const inferPreviewType = (v: unknown): string => {
    if (typeof v === "number") return Number.isInteger(v) ? "int" : "number";
    if (typeof v === "boolean") return "bool";
    const s = String(v ?? "").trim();
    if (/^\d+$/.test(s)) return "int";
    if (/^\d+\.\d+$/.test(s)) return "number";
    if (/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(s)) return "email";
    if (/^https?:\/\//i.test(s)) return "url";
    return "string";
  };

  const addPreviewParam = (
    ep: SurfaceEndpointDto,
    location: string,
    name: string,
    rawVal: unknown,
  ) => {
    const clean = name.trim();
    if (!clean) return;
    const isSensitive = /(pass|secret|token|auth|key|mfa|otp|code|cookie|session)/i.test(clean);
    const sample = isSensitive ? "[redacted]" : String(rawVal ?? "").slice(0, 48);
    const existing = ep.params.find((p) => p.location === location && p.name === clean);
    if (existing) {
      if (sample && !existing.samples.includes(sample) && existing.samples.length < 3) {
        existing.samples.push(sample);
      }
      return;
    }
    ep.params.push({
      name: clean,
      location,
      inferredType: inferPreviewType(rawVal),
      samples: sample ? [sample] : [],
      sensitive: isSensitive,
    });
  };

  for (const e of activeEntries) {
    const host = e.host.replace(/^https?:\/\//i, "");
    const method = e.method.toUpperCase();
    const rawPath = e.path || "/";
    const { canonical, samples } = previewCanonicalizePath(rawPath, host, method);
    const id = `ep_prev_${host}_${method}_${canonical}`.replace(/[^a-zA-Z0-9_]/g, "_");
    const isMut = ["POST", "PUT", "PATCH", "DELETE"].includes(method);
    const hasAuth = /authorization:|cookie:.*(session|sid|token|auth)/i.test(e.requestRaw);
    const pid = hasAuth ? "prin_preview_user" : "prin_anon";
    const autoLbl = hasAuth ? "Cookie: session#a1b2" : "Anonymous";
    const plbl = previewPrincipalLabels[pid] ?? autoLbl;
    if (!principalsMap.has(pid)) {
      principalsMap.set(pid, {
        id: pid,
        label: plbl,
        autoLabel: autoLbl,
        authKind: hasAuth ? "cookie" : "anonymous",
        claimsSummary: null,
        endpointCount: 0,
        requestCount: 0,
        hosts: [host],
      });
    }
    const pRef = principalsMap.get(pid)!;
    pRef.requestCount += 1;
    if (!pRef.hosts.includes(host)) pRef.hosts.push(host);

    let ep = epMap.get(id);
    if (!ep) {
      const isStatic = /\.(js|css|png|jpg|svg|ico|woff2?)$/i.test(canonical);
      const traits: SurfaceEndpointDto["traits"] = [];
      if (canonical.includes("{int}") || canonical.includes("{uuid}")) {
        traits.push({
          key: "path_param",
          label: "path-param",
          detail: samples.join(", ") || canonical,
        });
      }
      if (isMut) {
        traits.push({
          key: "mutating",
          label: "write",
          detail: `${method} ${canonical}`,
        });
      }
      const ann = previewSurfaceAnnotations[id] ?? {
        endpointId: id,
        coverageStatus: "untested",
        humanPriority: false,
        notes: "",
        customTags: [],
        hypotheses: [],
        updatedBy: "",
        updatedAt: "",
      };
      ep = {
        id,
        protocol: "http",
        host,
        port: e.port,
        secure: e.secure,
        inScope: e.inScope,
        method,
        canonicalPath: canonical,
        rawPathsSample: [rawPath],
        pathParamSamples: [...samples],
        category: isStatic ? "static" : isMut || canonical.includes("/api") ? "core_api" : "page",
        isStatic,
        isMutating: isMut,
        observed: true,
        discoveredFrom: [],
        requestCount: 0,
        statuses: [],
        mimeTypes: [],
        avgResponseBytes: e.length,
        traits,
        params: [],
        responseFields: [],
        principalIds: [],
        authCells: [],
        statusDiffSummary: null,
        sampleEntryIds: [],
        sampleTcpPacketIds: [],
        sampleWsFrameIds: [],
        codecAlgorithm: null,
        annotation: ann,
        lastSeen: e.time,
      };
      epMap.set(id, ep);
    }
    ep.requestCount += 1;
    ep.lastSeen = e.time;
    if (!ep.rawPathsSample.includes(rawPath) && ep.rawPathsSample.length < 6) {
      ep.rawPathsSample.push(rawPath);
    }
    for (const s of samples) {
      if (!ep.pathParamSamples.includes(s) && ep.pathParamSamples.length < 8) {
        ep.pathParamSamples.push(s);
      }
    }
    if (e.statusCode > 0 && !ep.statuses.includes(e.statusCode)) ep.statuses.push(e.statusCode);
    if (e.mimeType && !ep.mimeTypes.includes(e.mimeType)) ep.mimeTypes.push(e.mimeType);
    if (!ep.sampleEntryIds.includes(e.id) && ep.sampleEntryIds.length < 6) ep.sampleEntryIds.push(e.id);

    // Extract query parameters factually from entry.query / path
    const qStr = e.query || (rawPath.includes("?") ? rawPath.split("?").slice(1).join("?") : "");
    if (qStr) {
      for (const pair of qStr.split("&")) {
        const eq = pair.indexOf("=");
        if (eq > 0) {
          addPreviewParam(ep, "query", pair.slice(0, eq), pair.slice(eq + 1));
        }
      }
    }
    // Extract top-level JSON request body parameters factually
    const reqSplit = e.requestRaw.indexOf("\r\n\r\n");
    if (reqSplit >= 0) {
      const reqBody = e.requestRaw.slice(reqSplit + 4).trim();
      if (reqBody.startsWith("{")) {
        try {
          const parsed = JSON.parse(reqBody) as Record<string, unknown>;
          for (const [k, v] of Object.entries(parsed)) {
            addPreviewParam(ep, "json", k, typeof v === "object" ? JSON.stringify(v) : v);
          }
        } catch {
          /* ignore non-JSON body */
        }
      }
    }
    // Extract response JSON fields and Server / X-Powered-By headers factually
    if (e.responseRaw) {
      const respSplit = e.responseRaw.indexOf("\r\n\r\n");
      const respHeaders = respSplit >= 0 ? e.responseRaw.slice(0, respSplit) : e.responseRaw;
      const techSet = hostTechMap.get(host) ?? new Set<string>();
      for (const line of respHeaders.split(/\r?\n/)) {
        const m = line.match(/^(server|x-powered-by|x-aspnet-version|x-runtime)\s*:\s*(.+)$/i);
        if (m) {
          const val = m[2].trim().split(/[;\s]/)[0];
          if (val) techSet.add(val);
        }
      }
      if (/content-type:\s*application\/json/i.test(respHeaders)) {
        techSet.add("JSON API");
      }
      if (techSet.size > 0) hostTechMap.set(host, techSet);
      if (respSplit >= 0) {
        const respBody = e.responseRaw.slice(respSplit + 4).trim();
        if (respBody.startsWith("{")) {
          try {
            const parsed = JSON.parse(respBody) as Record<string, unknown>;
            for (const k of Object.keys(parsed)) {
              if (!ep.responseFields.includes(k) && ep.responseFields.length < 24) {
                ep.responseFields.push(k);
              }
            }
          } catch {
            /* ignore non-JSON response */
          }
        }
      }
    }
    const existingCell = ep.authCells.find((c) => c.principalId === pid);
    if (!existingCell) {
      ep.principalIds.push(pid);
      ep.authCells.push({
        principalId: pid,
        principalLabel: plbl,
        statuses: e.statusCode > 0 ? [e.statusCode] : [],
        requestCount: 1,
        avgLength: e.length,
        sampleEntryId: e.id,
        has2xx: e.statusCode >= 200 && e.statusCode < 300,
        hasAuthError: e.statusCode === 401 || e.statusCode === 403,
      });
    } else {
      const prevTotal = existingCell.avgLength * existingCell.requestCount;
      existingCell.requestCount += 1;
      existingCell.avgLength = Math.round((prevTotal + e.length) / existingCell.requestCount);
      existingCell.sampleEntryId = e.id;
      if (e.statusCode > 0 && !existingCell.statuses.includes(e.statusCode)) {
        existingCell.statuses.push(e.statusCode);
      }
      if (e.statusCode >= 200 && e.statusCode < 300) existingCell.has2xx = true;
      if (e.statusCode === 401 || e.statusCode === 403) existingCell.hasAuthError = true;
    }
  }

  const endpoints = [...epMap.values()];
  for (const p of principalsMap.values()) {
    p.endpointCount = endpoints.filter((ep) => ep.principalIds.includes(p.id)).length;
  }
  const principals = [...principalsMap.values()];
  const hostMap = new Map<string, AttackSurfaceSnapshotDto["hosts"][number]>();
  const traitCounts: Record<string, number> = {};
  const categoryCounts: Record<string, number> = {};
  for (const ep of endpoints) {
    categoryCounts[ep.category] = (categoryCounts[ep.category] ?? 0) + 1;
    for (const tr of ep.traits) {
      traitCounts[tr.key] = (traitCounts[tr.key] ?? 0) + 1;
    }
    const existing = hostMap.get(ep.host) ?? {
      host: ep.host,
      secure: ep.secure,
      inScope: ep.inScope,
      protocols: ["http"],
      technologies: [...(hostTechMap.get(ep.host) ?? [])],
      endpointCount: 0,
      unvisitedCount: 0,
      paramEndpointCount: 0,
      requestCount: 0,
    };
    if (!ep.isStatic) existing.endpointCount += 1;
    if (!ep.observed) existing.unvisitedCount += 1;
    if (ep.params.length > 0) existing.paramEndpointCount += 1;
    existing.requestCount += ep.requestCount;
    hostMap.set(ep.host, existing);
  }
  const nonStatic = endpoints.filter((e) => !e.isStatic);
  return {
    generatedAt: formatPreviewClock(Date.now()),
    version: previewSurfaceVersion,
    totalHttpEntries: activeEntries.length,
    totalWsFrames: previewData.wsFrames.length,
    totalTcpPackets: previewTcpPackets.length,
    hosts: [...hostMap.values()],
    principals,
    endpoints,
    dataFlows: [],
    statusDiffs: [],
    traitCounts,
    categoryCounts,
    protocolCounts: { http: endpoints.length },
    coverage: {
      total: nonStatic.length,
      untested: nonStatic.filter((e) => e.annotation.coverageStatus === "untested").length,
      inProgress: nonStatic.filter((e) => e.annotation.coverageStatus === "in_progress").length,
      needsReview: nonStatic.filter((e) => e.annotation.coverageStatus === "needs_review").length,
      vulnerable: nonStatic.filter((e) => e.annotation.coverageStatus === "vulnerable").length,
      safe: nonStatic.filter((e) => e.annotation.coverageStatus === "safe").length,
      ignored: nonStatic.filter((e) => e.annotation.coverageStatus === "ignored").length,
      focused: nonStatic.filter((e) => e.annotation.humanPriority).length,
    },
    pinnedPaths: [...previewPinnedPaths].sort(),
  };
}

function buildPreviewAttackSurfaceDossier(endpointId: string): SurfaceEndpointDossierDto {
  const snap = buildPreviewAttackSurfaceSnapshot();
  const ep = snap.endpoints.find((e) => e.id === endpointId);
  if (!ep) throw new Error(`Endpoint ${endpointId} not found`);
  return {
    endpoint: ep,
    hostTechnologies: [],
    incomingFlows: [],
    outgoingFlows: [],
    relatedEndpoints: snap.endpoints
      .filter((o) => o.id !== ep.id && o.host === ep.host && !o.isStatic)
      .slice(0, 8)
      .map((o) => ({
        id: o.id,
        method: o.method,
        canonicalPath: o.canonicalPath,
        category: o.category,
        observed: o.observed,
        coverageStatus: o.annotation.coverageStatus,
      })),
    samplePreviews: [],
  };
}

// ---- Browser preview simulation for Dedicated MCP server ----

interface PreviewMcpToolDef {
  name: string;
  risk: McpRiskLevel;
  description: string;
  inputSchema: Record<string, unknown>;
}

const PREVIEW_MCP_TOOLS: PreviewMcpToolDef[] = [
  {
    name: "get_proxy_status",
    risk: "read",
    description: "Return live Rust Suite proxy listener address, intercept state, history counts, and active .rsuite project session info.",
    inputSchema: { type: "object", properties: {} },
  },
  {
    name: "list_proxy_history",
    risk: "read",
    description: "List captured HTTP requests and responses with optional filters (host, method, status range, search substring, in_scope_only, limit, offset).",
    inputSchema: { type: "object", properties: { host: { type: "string" }, method: { type: "string" }, search: { type: "string" }, limit: { type: "integer" } } },
  },
  {
    name: "get_http_message",
    risk: "read",
    description: "Fetch full raw HTTP request and response headers/body, metadata, notes, and highlight color for a specific history entry id.",
    inputSchema: { type: "object", required: ["id"], properties: { id: { type: "integer" } } },
  },
  {
    name: "search_http_traffic",
    risk: "read",
    description: "Search across all captured HTTP requests and responses using plain text or regex and return matching entry IDs with line snippets.",
    inputSchema: { type: "object", required: ["query"], properties: { query: { type: "string" }, regex: { type: "boolean" } } },
  },
  {
    name: "get_site_map",
    risk: "read",
    description: "Return aggregated Target site map grouped by host with discovered paths, HTTP methods, status codes, and scope status.",
    inputSchema: { type: "object", properties: { in_scope_only: { type: "boolean" } } },
  },
  {
    name: "list_scope_rules",
    risk: "read",
    description: "List current Target scope include and exclude rules.",
    inputSchema: { type: "object", properties: {} },
  },
  {
    name: "list_ws_history",
    risk: "read",
    description: "List captured WebSocket frames with optional host, direction, and payload substring filters.",
    inputSchema: { type: "object", properties: { host: { type: "string" }, limit: { type: "integer" } } },
  },
  {
    name: "list_organizer_items",
    risk: "read",
    description: "List saved Organizer collections and bookmarked HTTP items with statuses and analyst notes.",
    inputSchema: { type: "object", properties: { collection: { type: "string" } } },
  },
  {
    name: "list_issues",
    risk: "read",
    description: "List recorded security issues and findings in the current session.",
    inputSchema: { type: "object", properties: {} },
  },
  {
    name: "decoder_transform",
    risk: "read",
    description: "Transform data using Rust Suite's built-in multi-operation Decoder engine (from_base64, to_base64, url_decode, jwt_decode, sha256, from_hex, to_hex).",
    inputSchema: { type: "object", required: ["input", "op"], properties: { input: { type: "string" }, op: { type: "string" } } },
  },
  {
    name: "decoder_smart_decode",
    risk: "read",
    description: "Automatically detect and recursively decode multi-layer encodings (Base64, URL, Hex, HTML, Unicode, Base32/58/85, Gzip, JWT).",
    inputSchema: { type: "object", required: ["input"], properties: { input: { type: "string" } } },
  },
  {
    name: "decoder_recipe",
    risk: "read",
    description: "Execute a multi-step Decoder recipe pipeline in order.",
    inputSchema: { type: "object", required: ["input", "steps"], properties: { input: { type: "string" }, steps: { type: "array" } } },
  },
  {
    name: "decoder_analyze",
    risk: "read",
    description: "Analyze text/bytes for likely encodings, hash types, JWT structure, magic bytes, and entropy.",
    inputSchema: { type: "object", required: ["input"], properties: { input: { type: "string" } } },
  },
  {
    name: "update_entry_note",
    risk: "write",
    description: "Annotate or clear a Proxy/Target history entry note and/or highlight color.",
    inputSchema: { type: "object", required: ["id"], properties: { id: { type: "integer" }, notes: { type: "string" }, highlight: { type: "string" }, clear: { type: "boolean" } } },
  },
  {
    name: "add_organizer_item",
    risk: "write",
    description: "Bookmark an HTTP exchange into an Organizer collection with analyst notes.",
    inputSchema: { type: "object", properties: { entry_id: { type: "integer" }, collection: { type: "string" }, notes: { type: "string" } } },
  },
  {
    name: "delete_organizer_item",
    risk: "write",
    description: "Delete a single Organizer item by id, or delete all items in a specific collection.",
    inputSchema: { type: "object", properties: { id: { type: "integer" }, collection: { type: "string" }, remove_empty_collection: { type: "boolean" } } },
  },
  {
    name: "set_scope_rules",
    risk: "write",
    description: "Replace or append Target scope include/exclude URL prefix rules.",
    inputSchema: { type: "object", required: ["rules"], properties: { append: { type: "boolean" }, rules: { type: "array" } } },
  },
  {
    name: "send_to_repeater",
    risk: "write",
    description: "Open a new Repeater tab inside the live Rust Suite desktop UI populated with the given HTTP request.",
    inputSchema: { type: "object", required: ["host", "raw_request"], properties: { title: { type: "string" }, host: { type: "string" }, raw_request: { type: "string" } } },
  },
  {
    name: "send_to_intruder",
    risk: "write",
    description: "Open a new Intruder tab inside the live Rust Suite desktop UI with a payload-marked request.",
    inputSchema: { type: "object", required: ["target", "marked_request"], properties: { target: { type: "string" }, marked_request: { type: "string" } } },
  },
  {
    name: "save_project",
    risk: "write",
    description: "Save the active .rsuite disk project file immediately.",
    inputSchema: { type: "object", properties: {} },
  },
  {
    name: "send_http_request",
    risk: "active",
    description: "Send a live HTTP/1.1 or HTTP/2 request through Rust Suite's HTTP engine, log the exchange to history, and return the response.",
    inputSchema: { type: "object", required: ["host", "raw_request"], properties: { host: { type: "string" }, port: { type: "integer" }, secure: { type: "boolean" }, raw_request: { type: "string" } } },
  },
  {
    name: "list_tcp_history",
    risk: "read",
    description: "List captured non-HTTP TCP/TLS/SOCKS5 packets (Raw binary, MQTT, gRPC, Protobuf).",
    inputSchema: { type: "object", properties: { target: { type: "string" }, protocol: { type: "string" }, limit: { type: "integer" } } },
  },
  {
    name: "get_tcp_packet",
    risk: "read",
    description: "Fetch full parsed MQTT / gRPC / Protobuf structure, Hex dump, UTF-8 and EUC-KR previews for a TCP packet id.",
    inputSchema: { type: "object", required: ["id"], properties: { id: { type: "integer" } } },
  },
  {
    name: "inspect_binary_payload",
    risk: "read",
    description: "Decode arbitrary Base64 or Hex bytes as MQTT, gRPC, Protobuf wire-format, UTF-8, or EUC-KR.",
    inputSchema: { type: "object", required: ["data"], properties: { data: { type: "string" }, encoding: { type: "string" }, protocol_hint: { type: "string" } } },
  },
  {
    name: "list_tcp_listeners",
    risk: "read",
    description: "List configured non-HTTP TCP/TLS port-forward and SOCKS5 listeners with live ports and packet counts.",
    inputSchema: { type: "object", properties: {} },
  },
  {
    name: "build_protocol_packet",
    risk: "read",
    description: "Build valid wire-format bytes (Base64 and Hex) for MQTT or Protobuf / 5-byte gRPC frames.",
    inputSchema: { type: "object", required: ["protocol"], properties: { protocol: { type: "string" }, topic: { type: "string" }, payload: { type: "string" } } },
  },
  {
    name: "tcp_send_packet",
    risk: "active",
    description: "Send a raw Hex, UTF-8, Base64, MQTT, or gRPC/Protobuf payload over TCP or TLS and return the parsed response.",
    inputSchema: { type: "object", required: ["host", "port", "data"], properties: { host: { type: "string" }, port: { type: "integer" }, tls: { type: "boolean" }, data: { type: "string" } } },
  },
  {
    name: "get_tcp_codec",
    risk: "read",
    description: "Return the active TCP auto-decrypt / re-encrypt codec configuration.",
    inputSchema: { type: "object", properties: {} },
  },
  {
    name: "decrypt_tcp_payload",
    risk: "read",
    description: "Decrypt a captured TCP packet or raw Base64/Hex bytes using AES-CBC/ECB/CTR, XOR, RC4, Gzip, or Deflate.",
    inputSchema: { type: "object", required: ["algorithm"], properties: { packet_id: { type: "integer" }, data: { type: "string" }, algorithm: { type: "string" }, key: { type: "string" } } },
  },
  {
    name: "set_intercept",
    risk: "active",
    description: "Turn Proxy Intercept on or off in real time.",
    inputSchema: { type: "object", required: ["enabled"], properties: { enabled: { type: "boolean" } } },
  },
  {
    name: "browser_status",
    risk: "read",
    description: "Return Rust Suite proxied Chromium status, loopback CDP readiness, proxy port, open tab count, and active tab metadata.",
    inputSchema: { type: "object", properties: {} },
  },
  {
    name: "browser_list_tabs",
    risk: "read",
    description: "List all open page tabs in Rust Suite's proxied Chromium browser with tab IDs, titles, URLs, and active state.",
    inputSchema: { type: "object", properties: {} },
  },
  {
    name: "browser_get_page_info",
    risk: "read",
    description: "Inspect the active (or specified) Chromium tab: URL, title, viewport dimensions, visible text excerpt, links, forms, input selectors, and buttons.",
    inputSchema: { type: "object", properties: { tab_id: { type: "string" }, max_text_chars: { type: "integer" } } },
  },
  {
    name: "browser_screenshot",
    risk: "read",
    description: "Capture a PNG or JPEG screenshot of the active (or specified) Chromium tab and return it as a native MCP image content block plus page metadata.",
    inputSchema: { type: "object", properties: { tab_id: { type: "string" }, format: { type: "string" }, quality: { type: "integer" }, full_page: { type: "boolean" } } },
  },
  {
    name: "browser_get_storage",
    risk: "read",
    description: "Read browser cookies (including HttpOnly, Secure, and SameSite flags via CDP), localStorage, and sessionStorage for the active or specified tab.",
    inputSchema: { type: "object", properties: { tab_id: { type: "string" }, all_cookies: { type: "boolean" } } },
  },
  {
    name: "browser_launch",
    risk: "write",
    description: "Launch Rust Suite's proxied Chromium browser with loopback CDP control enabled (or reuse the already running instance).",
    inputSchema: { type: "object", properties: { url: { type: "string" }, relax_security: { type: "boolean" } } },
  },
  {
    name: "browser_manage_tabs",
    risk: "write",
    description: "Open a new tab (auto-recovering with a new window if all tabs were closed), activate or close a tab, or cleanly close the browser process.",
    inputSchema: { type: "object", required: ["action"], properties: { action: { type: "string" }, tab_id: { type: "string" }, url: { type: "string" } } },
  },
  {
    name: "browser_navigate",
    risk: "active",
    description: "Navigate a Chromium tab (goto, reload, back, forward) through Rust Suite Proxy and return page metadata along with newly captured Proxy HTTP history entries.",
    inputSchema: { type: "object", properties: { action: { type: "string" }, url: { type: "string" }, tab_id: { type: "string" }, wait_ms: { type: "integer" }, wait_until: { type: "string" } } },
  },
  {
    name: "browser_interact",
    risk: "active",
    description: "Interact with page elements in Chromium (click, fill, type, press, select, scroll, accept_dialog, dismiss_dialog) using real CDP input events, auto-tracking target=_blank new tabs and returning newly captured Proxy HTTP history entries.",
    inputSchema: { type: "object", required: ["action"], properties: { action: { type: "string" }, tab_id: { type: "string" }, selector: { type: "string" }, text: { type: "string" }, value: { type: "string" }, key: { type: "string" }, submit: { type: "boolean" }, clear: { type: "boolean" }, prompt_text: { type: "string" } } },
  },
  {
    name: "browser_eval_js",
    risk: "active",
    description: "Evaluate an arbitrary JavaScript expression inside a Chromium tab via CDP Runtime.evaluate. Disabled by default in MCP Permissions.",
    inputSchema: { type: "object", required: ["expression"], properties: { expression: { type: "string" }, tab_id: { type: "string" }, await_promise: { type: "boolean" } } },
  },
  {
    name: "get_attack_surface_overview",
    risk: "read",
    description: "Return a compact, structured overview of the unified Attack Surface across HTTP, WebSocket, gRPC, MQTT, and TCP.",
    inputSchema: { type: "object", properties: { host: { type: "string" }, in_scope_only: { type: "boolean" }, include_static: { type: "boolean" } } },
  },
  {
    name: "query_attack_surface",
    risk: "read",
    description: "Query normalized Attack Surface endpoints by host, protocol, category, structural trait, auth principal, coverage status, or keyword.",
    inputSchema: { type: "object", properties: { host: { type: "string" }, protocol: { type: "string" }, category: { type: "string" }, trait: { type: "string" }, principal_id: { type: "string" }, coverage_status: { type: "string" }, search: { type: "string" }, in_scope_only: { type: "boolean" }, include_static: { type: "boolean" }, has_params_only: { type: "boolean" }, unvisited_only: { type: "boolean" }, mutating_only: { type: "boolean" }, human_priority_only: { type: "boolean" }, limit: { type: "integer" }, offset: { type: "integer" } } },
  },
  {
    name: "get_endpoint_dossier",
    risk: "read",
    description: "Fetch the complete structured dossier for one canonical Attack Surface endpoint.",
    inputSchema: { type: "object", required: ["endpoint_id"], properties: { endpoint_id: { type: "string" } } },
  },
  {
    name: "get_auth_matrix",
    risk: "read",
    description: "Return the Principal x Endpoint authorization matrix and observed cross-principal status diffs.",
    inputSchema: { type: "object", properties: { host: { type: "string" }, in_scope_only: { type: "boolean" }, diffs_only: { type: "boolean" } } },
  },
  {
    name: "get_data_flows",
    risk: "read",
    description: "Return tracked Producer -> Consumer token, cookie, CSRF, and entity-ID data flow edges.",
    inputSchema: { type: "object", properties: { endpoint_id: { type: "string" }, value_kind: { type: "string" }, limit: { type: "integer" } } },
  },
  {
    name: "annotate_attack_surface",
    risk: "write",
    description: "Update shared Human + AI annotations on an Attack Surface endpoint or rename an auth principal.",
    inputSchema: { type: "object", properties: { endpoint_id: { type: "string" }, coverage_status: { type: "string" }, human_priority: { type: "boolean" }, notes: { type: "string" }, add_tags: { type: "array" }, remove_tags: { type: "array" }, hypothesis: { type: "object" }, principal_id: { type: "string" }, principal_label: { type: "string" } } },
  },
  {
    name: "mobile_status",
    risk: "read",
    description: "Return Android SDK/ADB/emulator/LLDB/eBPF agent readiness, active emulator/probe counts, buffered event count, active proxy port, and CA subject_hash_old.",
    inputSchema: { type: "object", properties: {} },
  },
  {
    name: "mobile_list_devices",
    risk: "read",
    description: "List connected ADB devices/emulators and configured AVDs with API level, ABI, kernel version, BTF/eBPF readiness, and supported Non-Frida probe backends.",
    inputSchema: { type: "object", properties: {} },
  },
  {
    name: "mobile_launch_emulator",
    risk: "write",
    description: "Launch an Android AVD proxy-free by default (TUN + CA + eBPF path). Pass proxy_port only for explicit legacy HTTP proxy wiring.",
    inputSchema: { type: "object", required: ["avd_name"], properties: { avd_name: { type: "string" }, proxy_port: { type: "integer" }, headless: { type: "boolean" }, writable_system: { type: "boolean" }, wait_boot: { type: "boolean" } } },
  },
  {
    name: "mobile_stop_emulator",
    risk: "write",
    description: "Stop a running Android emulator via adb emu kill.",
    inputSchema: { type: "object", required: ["device_id"], properties: { device_id: { type: "string" } } },
  },
  {
    name: "mobile_configure_network",
    risk: "write",
    description: "Install Rust Suite CA PEM (<subject_hash_old>.0) and optionally clear or wire Android http_proxy.",
    inputSchema: { type: "object", required: ["device_id"], properties: { device_id: { type: "string" }, proxy_port: { type: "integer" }, install_system_ca: { type: "boolean" }, clear_proxy: { type: "boolean" } } },
  },
  {
    name: "mobile_app_control",
    risk: "write",
    description: "List installed packages/apps/processes, install an .apk, launch, restart, or force-stop an app on an Android device.",
    inputSchema: { type: "object", required: ["device_id", "action"], properties: { device_id: { type: "string" }, action: { type: "string" }, app_id: { type: "string" }, apk_path: { type: "string" }, filter: { type: "string" } } },
  },
  {
    name: "mobile_list_system_images",
    risk: "read",
    description: "List installed Android system images across all local SDK roots without requiring Java.",
    inputSchema: { type: "object", properties: {} },
  },
  {
    name: "mobile_create_avd",
    risk: "write",
    description: "Create a new Android AVD offline (zero Java required) from an installed system image ID and hardware profile preset.",
    inputSchema: { type: "object", required: ["name", "image_id"], properties: { name: { type: "string" }, image_id: { type: "string" }, profile_id: { type: "string" }, ram_mb: { type: "integer" }, data_partition_gb: { type: "integer" }, cpu_cores: { type: "integer" }, launch_after_create: { type: "boolean" } } },
  },
  {
    name: "mobile_delete_avd",
    risk: "write",
    description: "Delete a stopped Android AVD.",
    inputSchema: { type: "object", required: ["avd_name"], properties: { avd_name: { type: "string" } } },
  },
  {
    name: "mobile_manage_capture",
    risk: "write",
    description: "Start, stop, inspect, or update firewall policies for the managed Android capture session.",
    inputSchema: { type: "object", required: ["action"], properties: { action: { type: "string" }, device_id: { type: "string" }, quic_fallback: { type: "boolean" }, ipv6_tcp_block: { type: "boolean" } } },
  },
  {
    name: "mobile_screenshot",
    risk: "read",
    description: "Capture a PNG screenshot from an Android device via adb exec-out screencap -p.",
    inputSchema: { type: "object", required: ["device_id"], properties: { device_id: { type: "string" } } },
  },
  {
    name: "mobile_read_logs",
    risk: "read",
    description: "Read filtered Android logcat entries (threadtime format).",
    inputSchema: { type: "object", required: ["device_id"], properties: { device_id: { type: "string" }, app_id: { type: "string" }, pid: { type: "integer" }, tag: { type: "string" }, min_level: { type: "string" }, limit: { type: "integer" } } },
  },
  {
    name: "mobile_ui_interact",
    risk: "active",
    description: "Interact with an Android device screen via adb input (tap, swipe, text, keyevent) or ui_dump.",
    inputSchema: { type: "object", required: ["device_id", "action"], properties: { device_id: { type: "string" }, action: { type: "string" }, x: { type: "integer" }, y: { type: "integer" }, text: { type: "string" }, keyevent: { type: "string" } } },
  },
  {
    name: "mobile_list_symbols",
    risk: "read",
    description: "Inspect Android app classes/methods via pure-Rust JDWP or loaded native .so modules via /proc/<pid>/maps.",
    inputSchema: { type: "object", required: ["device_id"], properties: { device_id: { type: "string" }, app_id: { type: "string" }, pid: { type: "integer" }, filter: { type: "string" }, source: { type: "string" }, limit: { type: "integer" } } },
  },
  {
    name: "mobile_list_probes",
    risk: "read",
    description: "List active and stopped Non-Frida mobile probes with backend type, event counts, dropped counts, and errors.",
    inputSchema: { type: "object", properties: {} },
  },
  {
    name: "mobile_manage_probe",
    risk: "write",
    description: "Attach a declarative Non-Frida probe (auto | ebpf_uprobe | jdwp_art | lldb_native | android_trace), detach a probe, or clear buffered events.",
    inputSchema: { type: "object", required: ["action"], properties: { action: { type: "string" }, probe_id: { type: "string" }, device_id: { type: "string" }, app_id: { type: "string" }, pid: { type: "integer" }, backend: { type: "string" }, probe_type: { type: "string" }, class_filter: { type: "string" }, module_filter: { type: "string" }, symbols: { type: "array" }, categories: { type: "array" } } },
  },
  {
    name: "mobile_query_events",
    risk: "read",
    description: "Query buffered Non-Frida mobile probe events with correlated HTTP Proxy and TCP stream IDs.",
    inputSchema: { type: "object", properties: { event_id: { type: "integer" }, device_id: { type: "string" }, probe_id: { type: "string" }, app_id: { type: "string" }, backend: { type: "string" }, symbol: { type: "string" }, correlated_http_id: { type: "integer" }, limit: { type: "integer" } } },
  },
  {
    name: "mobile_debug_eval",
    risk: "active",
    description: "Evaluate an LLDB expression against a running Android process via loopback lldb-server. Disabled by default in MCP Permissions.",
    inputSchema: { type: "object", required: ["device_id", "expression"], properties: { device_id: { type: "string" }, app_id: { type: "string" }, pid: { type: "integer" }, expression: { type: "string" } } },
  },
  {
    name: "discover_tools",
    risk: "read",
    description: "Search all Rust Suite MCP tools by keyword or profile (core, surface, web, tcp, browser, mobile, full) without loading full schemas.",
    inputSchema: { type: "object", properties: { query: { type: "string" }, profile: { type: "string" } } },
  },
];

function randomPreviewMcpToken(): string {
  const chars = "0123456789abcdef";
  let out = "rsmcp_";
  for (let i = 0; i < 34; i += 1) {
    out += chars[Math.floor(Math.random() * chars.length)];
  }
  return out;
}

let previewMcpRunning = true;
let previewMcpLastError: string | null = null;
let previewMcpTotalCalls = 6;
const previewMcpToolCounts: Record<string, number> = {
  list_proxy_history: 1,
  get_http_message: 1,
  decoder_transform: 1,
  update_entry_note: 1,
  send_to_repeater: 1,
  send_http_request: 1,
};
let previewMcpLogs: McpLogEntryDto[] = [
  {
    id: 1,
    time: "18:24:02",
    transport: "http",
    method: "initialize",
    toolName: null,
    status: "ok",
    durationMs: 1,
    summary: "protocol 2025-03-26",
    requestJson: JSON.stringify(
      {
        jsonrpc: "2.0",
        id: 1,
        method: "initialize",
        params: {
          protocolVersion: "2025-03-26",
          clientInfo: { name: "claude-code", version: "1.0.34" },
        },
      },
      null,
      2,
    ),
    responseJson: JSON.stringify(
      {
        jsonrpc: "2.0",
        id: 1,
        result: {
          protocolVersion: "2025-03-26",
          serverInfo: { name: "rust-suite-mcp", version: "0.5.0" },
        },
      },
      null,
      2,
    ),
  },
  {
    id: 2,
    time: "18:24:08",
    transport: "http",
    method: "tools/call",
    toolName: "list_proxy_history",
    status: "ok",
    durationMs: 4,
    summary: "3 entries",
    requestJson: JSON.stringify(
      {
        jsonrpc: "2.0",
        id: 2,
        method: "tools/call",
        params: {
          name: "list_proxy_history",
          arguments: { host: "api.openbank.test", method: "POST", limit: 10 },
        },
      },
      null,
      2,
    ),
    responseJson: JSON.stringify(
      {
        jsonrpc: "2.0",
        id: 2,
        result: {
          structuredContent: {
            totalMatched: 3,
            returned: 3,
            items: [
              {
                id: 102,
                method: "POST",
                url: "https://api.openbank.test/api/v2/transfer",
                host: "api.openbank.test",
                statusCode: 200,
                length: 418,
                mimeType: "JSON",
                inScope: true,
                notes: "Check IDOR on source account",
              },
              {
                id: 105,
                method: "POST",
                url: "https://api.openbank.test/api/v2/auth/token",
                host: "api.openbank.test",
                statusCode: 200,
                length: 792,
                mimeType: "JSON",
                inScope: true,
                notes: "",
              },
              {
                id: 108,
                method: "POST",
                url: "https://api.openbank.test/api/v2/webhooks/test",
                host: "api.openbank.test",
                statusCode: 403,
                length: 146,
                mimeType: "JSON",
                inScope: true,
                notes: "",
              },
            ],
          },
        },
      },
      null,
      2,
    ),
  },
  {
    id: 3,
    time: "18:24:15",
    transport: "http",
    method: "tools/call",
    toolName: "get_http_message",
    status: "ok",
    durationMs: 2,
    summary: "POST api.openbank.test/api/v2/transfer",
    requestJson: JSON.stringify(
      {
        jsonrpc: "2.0",
        id: 3,
        method: "tools/call",
        params: {
          name: "get_http_message",
          arguments: { id: 102 },
        },
      },
      null,
      2,
    ),
    responseJson: JSON.stringify(
      {
        jsonrpc: "2.0",
        id: 3,
        result: {
          structuredContent: {
            id: 102,
            method: "POST",
            url: "https://api.openbank.test/api/v2/transfer",
            statusCode: 200,
            length: 418,
            requestRaw:
              "POST /api/v2/transfer HTTP/2\r\nHost: api.openbank.test\r\nAuthorization: Bearer eyJzdWIiOiJ1c2VyXzQyIn0\r\nContent-Type: application/json\r\n\r\n{\"from\":\"acct_102\",\"to\":\"acct_998\",\"amount\":100.00}",
            responseRaw:
              "HTTP/2 200 OK\r\nContent-Type: application/json\r\n\r\n{\"status\":\"queued\",\"txId\":\"tx_88412\"}",
          },
        },
      },
      null,
      2,
    ),
  },
  {
    id: 4,
    time: "18:24:22",
    transport: "http",
    method: "tools/call",
    toolName: "decoder_transform",
    status: "ok",
    durationMs: 1,
    summary: "from_base64 (29 bytes)",
    requestJson: JSON.stringify(
      {
        jsonrpc: "2.0",
        id: 4,
        method: "tools/call",
        params: {
          name: "decoder_transform",
          arguments: {
            input: "eyJzdWIiOiJ1c2VyXzQyIiwicm9sZSI6InVzZXIifQ==",
            op: "from_base64",
            kind: "decode",
          },
        },
      },
      null,
      2,
    ),
    responseJson: JSON.stringify(
      {
        jsonrpc: "2.0",
        id: 4,
        result: {
          structuredContent: {
            op: "from_base64",
            output: "{\"sub\":\"user_42\",\"role\":\"user\"}",
          },
        },
      },
      null,
      2,
    ),
  },
  {
    id: 5,
    time: "18:24:31",
    transport: "http",
    method: "tools/call",
    toolName: "update_entry_note",
    status: "ok",
    durationMs: 3,
    summary: "updated #102 (orange)",
    requestJson: JSON.stringify(
      {
        jsonrpc: "2.0",
        id: 5,
        method: "tools/call",
        params: {
          name: "update_entry_note",
          arguments: {
            id: 102,
            notes: "Verify acct_102 ownership check on /api/v2/transfer",
            highlight: "orange",
          },
        },
      },
      null,
      2,
    ),
    responseJson: JSON.stringify(
      {
        jsonrpc: "2.0",
        id: 5,
        result: {
          structuredContent: {
            updated: true,
            id: 102,
            highlight: "orange",
          },
        },
      },
      null,
      2,
    ),
  },
  {
    id: 6,
    time: "18:24:44",
    transport: "http",
    method: "tools/call",
    toolName: "send_to_repeater",
    status: "ok",
    durationMs: 2,
    summary: "sent to Repeater (api.openbank.test:443)",
    requestJson: JSON.stringify(
      {
        jsonrpc: "2.0",
        id: 6,
        method: "tools/call",
        params: {
          name: "send_to_repeater",
          arguments: {
            title: "IDOR transfer test",
            host: "api.openbank.test",
            port: 443,
            secure: true,
            http2: true,
            raw_request:
              "POST /api/v2/transfer HTTP/2\r\nHost: api.openbank.test\r\nContent-Type: application/json\r\n\r\n{\"from\":\"acct_101\",\"to\":\"acct_998\",\"amount\":1.00}",
          },
        },
      },
      null,
      2,
    ),
    responseJson: JSON.stringify(
      {
        jsonrpc: "2.0",
        id: 6,
        result: {
          structuredContent: {
            sent: true,
            host: "api.openbank.test",
            port: 443,
          },
        },
      },
      null,
      2,
    ),
  },
  {
    id: 7,
    time: "18:25:01",
    transport: "http",
    method: "tools/call",
    toolName: "send_http_request",
    status: "blocked",
    durationMs: 1,
    summary: "Blocked by read-only safety mode (active)",
    requestJson: JSON.stringify(
      {
        jsonrpc: "2.0",
        id: 7,
        method: "tools/call",
        params: {
          name: "send_http_request",
          arguments: {
            host: "api.openbank.test",
            port: 443,
            secure: true,
            raw_request:
              "POST /api/v2/transfer HTTP/1.1\r\nHost: api.openbank.test\r\nContent-Type: application/json\r\n\r\n{\"from\":\"acct_101\",\"to\":\"acct_998\",\"amount\":1.00}",
          },
        },
      },
      null,
      2,
    ),
    responseJson: JSON.stringify(
      {
        jsonrpc: "2.0",
        id: 7,
        result: {
          isError: true,
          content: [
            {
              type: "text",
              text: "Tool 'send_http_request' is blocked while MCP read-only safety mode is enabled.",
            },
          ],
        },
      },
      null,
      2,
    ),
  },
];
let previewCaTrustedInOs = false;
let previewAutoBypassedHosts: string[] = [];
function clearPreviewUdpHistory(): TunStatusDto {
  previewUdpEvents = [];
  previewTunStatus = { ...previewTunStatus, udpLatest: 0, historyEpoch: (previewTunStatus.historyEpoch ?? 0) + 1 };
  emitLocal("tun-status-changed", { ...previewTunStatus });
  return { ...previewTunStatus };
}
let previewUdpEvents: UdpEvent[] = [];
let previewTunStatus: TunStatusDto = {
  supported: true,
  platform: "macos",
  installSummary:
    "macOS built-in utun kernel interface (no external driver needed). Starting TUN asks for administrator approval via Touch ID / password.",
  installed: false,
  running: false,
  captureScope: "all",
  interfaceName: null,
  outboundInterface: "en0",
  activeFlows: 0,
  totalTcpFlows: 0,
  droppedQuicPackets: 0,
  dnsCachedHosts: 0,
  bypassedLlmFlows: 0,
  lastError: null,
};
let previewAiClients: AiClientDto[] = [
  { id: "antigravity", name: "Antigravity", detected: true, connected: false, configPath: "~/.gemini/config/mcp_config.json", configuredUrl: null, inSync: true, skillsInstalled: 0, skillsTotal: 3 },
  { id: "opencode", name: "OpenCode", detected: true, connected: false, configPath: "~/.config/opencode/opencode.json", configuredUrl: null, inSync: true, skillsInstalled: 0, skillsTotal: 3 },
  { id: "dsh", name: "DSH (DeepSeek)", detected: true, connected: false, configPath: "~/.dsh/cordis.patch.yml", configuredUrl: null, inSync: true, skillsInstalled: 0, skillsTotal: 3 },
  { id: "claude-code", name: "Claude Code", detected: true, connected: false, configPath: "~/.claude.json", configuredUrl: null, inSync: true, skillsInstalled: 0, skillsTotal: 3 },
  { id: "gemini", name: "Gemini CLI", detected: false, connected: false, configPath: "~/.gemini/settings.json", configuredUrl: null, inSync: true, skillsInstalled: 0, skillsTotal: 3 },
  { id: "cursor", name: "Cursor", detected: false, connected: false, configPath: "~/.cursor/mcp.json", configuredUrl: null, inSync: true, skillsInstalled: 0, skillsTotal: 3 },
  { id: "codex", name: "Codex CLI", detected: false, connected: false, configPath: "~/.codex/config.toml", configuredUrl: null, inSync: true, skillsInstalled: 0, skillsTotal: 3 },
  { id: "windsurf", name: "Windsurf", detected: false, connected: false, configPath: "~/.codeium/windsurf/mcp_config.json", configuredUrl: null, inSync: true, skillsInstalled: 0, skillsTotal: 3 },
];
let previewMcpConfig: McpConfigDto = {
  host: "127.0.0.1",
  port: 9877,
  autoStart: false,
  requireAuth: true,
  authToken: "rsmcp_8b4e2f7a1c9043d6e10b5f2a9c4d7e310a",
  readOnly: false,
  maxBodyBytes: 16384,
  disabledTools: ["browser_eval_js", "mobile_debug_eval"],
  defaultProfile: "full",
  bypassLlmApis: true,
  redactSecrets: true,
  enforceScopeForActive: false,
  agentProxyEnabled: false,
  tcpCaptureEnabled: true,
};

function buildPreviewMcpStatus(): McpStatusDto {
  const addr = `${previewMcpConfig.host}:${previewMcpConfig.port}`;
  const activeSocks = previewTcpListeners.find((l) => l.running && l.mode === "socks5");
  const socksPort = activeSocks?.listenPort ?? (previewMcpConfig.tcpCaptureEnabled ? 8080 : null);
  const socksUrl = socksPort ? `socks5h://127.0.0.1:${socksPort}` : null;
  const tools: McpToolInfoDto[] = PREVIEW_MCP_TOOLS.map((spec) => ({
    name: spec.name,
    risk: spec.risk,
    description: spec.description,
    enabled: !previewMcpConfig.disabledTools.includes(spec.name),
    blockedByReadOnly: previewMcpConfig.readOnly && spec.risk !== "read",
    callCount: previewMcpToolCounts[spec.name] ?? 0,
    inputSchema: spec.inputSchema,
  }));
  return {
    running: previewMcpRunning,
    boundAddress: addr,
    endpointUrl: `http://${addr}/mcp`,
    sseUrl: `http://${addr}/sse`,
    protocolVersion: "2025-06-18",
    serverName: "rust-suite-mcp",
    serverVersion: "0.5.0",
    totalCalls: previewMcpTotalCalls,
    activeSseSessions: 0,
    lastError: previewMcpLastError,
    config: {
      ...previewMcpConfig,
      disabledTools: [...previewMcpConfig.disabledTools],
    },
    tools,
    proxyUrl: "http://127.0.0.1:8080",
    socks5Url: socksUrl,
    socks5Port: socksPort,
    tcpCaptureEnabled: previewMcpConfig.tcpCaptureEnabled || socksPort !== null,
    systemSocksEnabled: false,
    proxychainsConfPath: "~/.rustsuite/proxychains.conf",
    tcpWrapperPath: "~/.rustsuite/bin/rustsuite-tcp",
    caPemPath: "~/.rustsuite/ca/public/ca.pem",
    caBundlePath: "~/.rustsuite/ca/public/ca-bundle.pem",
    caSpki: "preview-spki-fingerprint",
    proxyEnvPath: "~/.rustsuite/proxy-active.env",
    runtimeJsonPath: "~/.rustsuite/runtime.json",
    systemProxyEnabled: false,
    systemProxySupported: true,
    systemProxyError: null,
    captureMode: "off",
    watchdogActive: false,
    caTrustedInOs: previewCaTrustedInOs,
    osCaTrustSupported: true,
    autoBypassedHosts: [...previewAutoBypassedHosts],
    llmBypassHosts: [
      "api.openai.com",
      "api.anthropic.com",
      "api.deepseek.com",
      "generativelanguage.googleapis.com",
      "openrouter.ai",
    ],
  };
}

// ---- Browser preview simulation for Non-HTTP TCP / TLS / MQTT / gRPC ----

function bytesToBase64Local(bytes: Uint8Array): string {
  let bin = "";
  for (let i = 0; i < bytes.length; i += 1) {
    bin += String.fromCharCode(bytes[i]);
  }
  return btoa(bin);
}

function base64ToBytesLocal(b64: string): Uint8Array {
  try {
    const bin = atob(b64.trim());
    const out = new Uint8Array(bin.length);
    for (let i = 0; i < bin.length; i += 1) {
      out[i] = bin.charCodeAt(i);
    }
    return out;
  } catch {
    return new Uint8Array();
  }
}

function bytesToHexPreviewLocal(bytes: Uint8Array, limit = 256): string {
  const n = Math.min(bytes.length, limit);
  const parts: string[] = [];
  for (let i = 0; i < n; i += 1) {
    parts.push(bytes[i].toString(16).padStart(2, "0"));
  }
  return parts.join(" ") + (bytes.length > n ? ` ... (+${bytes.length - n} B)` : "");
}

function buildPreviewMqttPublishBase64(
  topic: string,
  payload: string,
  qos: number,
  retain: boolean,
  packetId?: number,
): string {
  const te = new TextEncoder();
  const topicBytes = te.encode(topic);
  const payloadBytes = te.encode(payload);
  const q = Math.min(2, Math.max(0, qos));
  const bodyLen = 2 + topicBytes.length + (q > 0 ? 2 : 0) + payloadBytes.length;
  const vlq: number[] = [];
  let rem = bodyLen;
  do {
    let b = rem % 128;
    rem = Math.floor(rem / 128);
    if (rem > 0) b |= 0x80;
    vlq.push(b);
  } while (rem > 0);
  const out = new Uint8Array(1 + vlq.length + bodyLen);
  let p = 0;
  out[p++] = (3 << 4) | ((q & 3) << 1) | (retain ? 1 : 0);
  for (const b of vlq) out[p++] = b;
  out[p++] = (topicBytes.length >> 8) & 0xff;
  out[p++] = topicBytes.length & 0xff;
  out.set(topicBytes, p);
  p += topicBytes.length;
  if (q > 0) {
    const pid = packetId ?? 1;
    out[p++] = (pid >> 8) & 0xff;
    out[p++] = pid & 0xff;
  }
  out.set(payloadBytes, p);
  return bytesToBase64Local(out);
}

function buildPreviewMqttConnectBase64(
  clientId: string,
  username?: string,
  password?: string,
): string {
  const te = new TextEncoder();
  const parts: Uint8Array[] = [];
  const pushStr = (s: string) => {
    const b = te.encode(s);
    const frame = new Uint8Array(2 + b.length);
    frame[0] = (b.length >> 8) & 0xff;
    frame[1] = b.length & 0xff;
    frame.set(b, 2);
    parts.push(frame);
  };
  pushStr("MQTT");
  let flags = 0x02;
  if (username) flags |= 0x80;
  if (password) flags |= 0x40;
  parts.push(new Uint8Array([4, flags, 0, 60]));
  pushStr(clientId || "rustsuite-cli");
  if (username) pushStr(username);
  if (password) pushStr(password);
  const bodyLen = parts.reduce((acc, p) => acc + p.length, 0);
  const out = new Uint8Array(2 + bodyLen);
  out[0] = 0x10;
  out[1] = bodyLen & 0x7f;
  let off = 2;
  for (const part of parts) {
    out.set(part, off);
    off += part.length;
  }
  return bytesToBase64Local(out);
}

function encodePreviewProtobufBase64(
  fields: ProtobufFieldEditDto[],
  grpcFrame: boolean,
): string {
  const te = new TextEncoder();
  const bytes: number[] = [];
  const writeVarint = (v: number) => {
    let n = Math.max(0, Math.floor(v));
    do {
      let b = n & 0x7f;
      n = Math.floor(n / 128);
      if (n > 0) b |= 0x80;
      bytes.push(b);
    } while (n > 0);
  };
  for (const f of fields) {
    if (f.wireType === "varint") {
      writeVarint((f.fieldNumber << 3) | 0);
      writeVarint(Number.parseInt(f.value || "0", 10) || 0);
    } else {
      writeVarint((f.fieldNumber << 3) | 2);
      const data = te.encode(f.value || "");
      writeVarint(data.length);
      for (const b of data) bytes.push(b);
    }
  }
  if (!grpcFrame) {
    return bytesToBase64Local(new Uint8Array(bytes));
  }
  const framed = new Uint8Array(5 + bytes.length);
  framed[0] = 0;
  framed[1] = (bytes.length >>> 24) & 0xff;
  framed[2] = (bytes.length >>> 16) & 0xff;
  framed[3] = (bytes.length >>> 8) & 0xff;
  framed[4] = bytes.length & 0xff;
  framed.set(bytes, 5);
  return bytesToBase64Local(framed);
}

function previewInspectBase64(rawBase64: string, _protocolHint: string): ProtocolInspectionDto {
  const bytes = base64ToBytesLocal(rawBase64);
  const textUtf8 = new TextDecoder("utf-8", { fatal: false }).decode(bytes);
  const hexPreview = bytesToHexPreviewLocal(bytes, 512);
  return {
    detectedProtocol: textUtf8.trim().length > 0 ? "text" : "binary",
    summary: `Binary (${bytes.length} B)`,
    byteLen: bytes.length,
    hexPreview,
    textUtf8,
    textEuckr: textUtf8,
    mqtt: null,
    grpc: null,
    protobuf: null,
  };
}

let previewTcpListenerSeq = 5;
let previewTcpPacketSeq = 5;

const SAMPLE_HTS_CODEC: TcpCodecConfigDto = createDefaultTcpCodec({
  enabled: false,
  mode: "pipeline",
  splitDirections: false,
  both: createDefaultDirectionPipeline({
    enabled: true,
    stages: [
      createDefaultStage("xor", {
        id: "hts-xor-1",
        key: "hts-key-2026",
        keyEncoding: "utf8",
      }),
    ],
    framing: createDefaultFraming({
      targetScope: "offset",
      skipPrefixBytes: 2,
      lengthFieldKind: "u16_be",
      lengthFieldOffset: 0,
      lengthIncludesHeader: false,
    }),
  }),
});

let previewTcpCodec: TcpCodecConfigDto = structuredClone(SAMPLE_HTS_CODEC);
let previewTcpCodecProfiles: TcpCodecProfileDto[] = [
  {
    id: "prof-hts-xor",
    name: "HTS v2 (2B Len + XOR)",
    description: "2-byte big-endian length header + repeating XOR payload",
    codec: { ...structuredClone(SAMPLE_HTS_CODEC), enabled: true },
  },
];
const previewTcpConnOverrides: Record<number, Record<string, TcpKeyValueDto>> = {};

let previewTcpListeners: TcpListenerDto[] = [
  {
    id: 1,
    name: "MQTTS Broker MITM",
    mode: "forward",
    bindHost: "127.0.0.1",
    listenPort: 18830,
    targetHost: "mqtt.iot-lab.test",
    targetPort: 8883,
    clientTls: true,
    upstreamTls: true,
    protocol: "mqtt",
    framing: "mqtt",
    running: true,
    activeConnections: 1,
    totalPackets: 2,
    lastError: null,
    codec: createDefaultTcpCodec(),
    codecSummary: "",
  },
  {
    id: 2,
    name: "gRPC Payment Service",
    mode: "forward",
    bindHost: "127.0.0.1",
    listenPort: 50051,
    targetHost: "grpc.openbank.test",
    targetPort: 443,
    clientTls: true,
    upstreamTls: true,
    protocol: "grpc",
    framing: "grpc",
    running: true,
    activeConnections: 1,
    totalPackets: 1,
    lastError: null,
    codec: createDefaultTcpCodec(),
    codecSummary: "",
  },
  {
    id: 3,
    name: "HTS Binary Forward",
    mode: "forward",
    bindHost: "127.0.0.1",
    listenPort: 9100,
    targetHost: "hts.finance.internal",
    targetPort: 9100,
    clientTls: false,
    upstreamTls: false,
    protocol: "raw",
    framing: "len2_be",
    running: true,
    activeConnections: 1,
    totalPackets: 1,
    lastError: null,
    codec: structuredClone(SAMPLE_HTS_CODEC),
    codecSummary: "",
  },
  {
    id: 4,
    name: "SOCKS5 Auto-TLS",
    mode: "socks5",
    bindHost: "127.0.0.1",
    listenPort: 10808,
    targetHost: "",
    targetPort: 0,
    clientTls: true,
    upstreamTls: true,
    protocol: "auto",
    framing: "auto",
    running: false,
    activeConnections: 0,
    totalPackets: 0,
    lastError: null,
    codec: createDefaultTcpCodec(),
    codecSummary: "",
  },
];

const SAMPLE_MQTT_PUB_B64 = buildPreviewMqttPublishBase64(
  "devices/smartlock-04/cmd",
  '{"action":"unlock","user":"admin","ttl":30}',
  1,
  false,
  14,
);
const SAMPLE_MQTT_CONN_B64 = buildPreviewMqttConnectBase64(
  "gateway-edge-04",
  "iot_svc",
  "spring2026!",
);
const SAMPLE_GRPC_B64 = encodePreviewProtobufBase64(
  [
    { fieldNumber: 1, wireType: "length_delimited", value: "acct_102" },
    { fieldNumber: 2, wireType: "length_delimited", value: "acct_998" },
    { fieldNumber: 3, wireType: "varint", value: "250000" },
  ],
  true,
);
const SAMPLE_HTS_PLAIN = new TextEncoder().encode(
  '{"tr":"HTS1002","cmd":"BUY","code":"005930","qty":100,"acct":"102-8841"}',
);
const SAMPLE_XOR_KEY = new TextEncoder().encode("hts-key-2026");
const SAMPLE_HTS_ENC_BODY = new Uint8Array(
  SAMPLE_HTS_PLAIN.map((b, i) => b ^ SAMPLE_XOR_KEY[i % SAMPLE_XOR_KEY.length]),
);
const SAMPLE_CUSTOM_BIN = new Uint8Array(2 + SAMPLE_HTS_ENC_BODY.length);
SAMPLE_CUSTOM_BIN[0] = (SAMPLE_HTS_ENC_BODY.length >> 8) & 0xff;
SAMPLE_CUSTOM_BIN[1] = SAMPLE_HTS_ENC_BODY.length & 0xff;
SAMPLE_CUSTOM_BIN.set(SAMPLE_HTS_ENC_BODY, 2);
const SAMPLE_CUSTOM_B64 = bytesToBase64Local(SAMPLE_CUSTOM_BIN);

function decodeKeyBytesLocal(val: string, encoding: string): Uint8Array {
  if (encoding === "hex") {
    const cleaned = val.replace(/\s+/g, "");
    const out = new Uint8Array(Math.floor(cleaned.length / 2));
    for (let i = 0; i < out.length; i += 1) {
      out[i] = Number.parseInt(cleaned.slice(i * 2, i * 2 + 2), 16) || 0;
    }
    return out;
  }
  if (encoding === "base64") {
    try {
      return base64ToBytesLocal(val);
    } catch {
      return new Uint8Array(0);
    }
  }
  return new TextEncoder().encode(val);
}

function previewSimpleXorTransform(
  pt: Uint8Array,
  cfg: TcpCodecConfigDto,
  direction: "C->S" | "S->C",
  origRaw: Uint8Array | null,
): Uint8Array {
  const pipe = cfg.splitDirections ? (direction === "S->C" ? cfg.s2c : cfg.c2s) : cfg.both;
  let cur = new Uint8Array(pt);
  for (let i = pipe.stages.length - 1; i >= 0; i -= 1) {
    const st = pipe.stages[i];
    if (!st.enabled) continue;
    if (st.kind === "xor") {
      const k = decodeKeyBytesLocal(st.key, st.keyEncoding);
      if (k.length > 0) {
        cur = new Uint8Array(cur.map((b, idx) => b ^ k[idx % k.length]));
      }
    } else if (st.kind === "base64") {
      cur = new TextEncoder().encode(bytesToBase64Local(cur));
    } else if (st.kind === "reverse") {
      cur = new Uint8Array([...cur].reverse());
    }
  }
  const prefix = pipe.framing.targetScope === "offset" ? pipe.framing.skipPrefixBytes : 0;
  if (prefix > 0) {
    const hdr = origRaw && origRaw.length >= prefix ? origRaw.slice(0, prefix) : new Uint8Array(prefix);
    if (pipe.framing.lengthFieldKind === "u16_be" && pipe.framing.lengthFieldOffset + 2 <= hdr.length) {
      hdr[pipe.framing.lengthFieldOffset] = (cur.length >> 8) & 0xff;
      hdr[pipe.framing.lengthFieldOffset + 1] = cur.length & 0xff;
    }
    const out = new Uint8Array(hdr.length + cur.length);
    out.set(hdr, 0);
    out.set(cur, hdr.length);
    return out;
  }
  return cur;
}

function runPreviewTcpDecryptDetailed(
  rawBase64: string,
  cfg: TcpCodecConfigDto,
  direction: "C->S" | "S->C",
  connectionId: number,
): TcpCodecDecryptResultDto {
  const raw = base64ToBytesLocal(rawBase64);
  const emptyParsed = previewInspectBase64("", "auto");
  const algoLabel = summarizeTcpCodec({ ...cfg, enabled: true }) || cfg.mode;
  const pipe = cfg.splitDirections ? (direction === "S->C" ? cfg.s2c : cfg.c2s) : cfg.both;
  const activeStages = pipe.stages.filter((s) => s.enabled);

  if (cfg.mode === "script") {
    return {
      ok: true,
      skipped: false,
      skipReason: null,
      algorithm: "Rhai Script",
      plaintextBase64: rawBase64,
      parsed: previewInspectBase64(rawBase64, "auto"),
      byteSpans: [{ start: 0, end: raw.length, kind: "ciphertext", label: `Script Input (${raw.length} B)` }],
      stageTraces: [{ index: 0, kind: "rhai::decrypt", inputLen: raw.length, outputLen: raw.length, ok: true, error: null }],
      roundTripOk: true,
      roundTripNote: `Script preview (${raw.length} B)`,
      error: null,
    };
  }

  if (!pipe.enabled || activeStages.length === 0) {
    return {
      ok: false,
      skipped: true,
      skipReason: `No active stages for ${direction}`,
      algorithm: algoLabel,
      plaintextBase64: "",
      parsed: emptyParsed,
      byteSpans: [],
      stageTraces: [],
      roundTripOk: null,
      roundTripNote: null,
      error: null,
    };
  }

  const spans: TcpByteSpanDto[] = [];
  const prefix = pipe.framing.targetScope === "offset" ? pipe.framing.skipPrefixBytes : 0;
  const suffix = pipe.framing.targetScope === "offset" ? pipe.framing.skipSuffixBytes : 0;
  if (raw.length <= prefix + suffix) {
    return {
      ok: false,
      skipped: false,
      skipReason: null,
      algorithm: algoLabel,
      plaintextBase64: "",
      parsed: emptyParsed,
      byteSpans: [],
      stageTraces: [],
      roundTripOk: null,
      roundTripNote: null,
      error: `Packet (${raw.length} B) shorter than prefix (${prefix} B) + suffix (${suffix} B)`,
    };
  }
  if (prefix > 0) {
    const lenW = pipe.framing.lengthFieldKind === "u16_be" || pipe.framing.lengthFieldKind === "u16_le" ? 2 : pipe.framing.lengthFieldKind === "u32_be" || pipe.framing.lengthFieldKind === "u32_le" ? 4 : 0;
    if (lenW > 0 && pipe.framing.lengthFieldOffset + lenW <= prefix) {
      if (pipe.framing.lengthFieldOffset > 0) {
        spans.push({ start: 0, end: pipe.framing.lengthFieldOffset, kind: "header", label: `Header (${pipe.framing.lengthFieldOffset} B)` });
      }
      spans.push({
        start: pipe.framing.lengthFieldOffset,
        end: pipe.framing.lengthFieldOffset + lenW,
        kind: "length",
        label: `Length (${pipe.framing.lengthFieldKind})`,
      });
      if (pipe.framing.lengthFieldOffset + lenW < prefix) {
        spans.push({ start: pipe.framing.lengthFieldOffset + lenW, end: prefix, kind: "header", label: `Header (${prefix - (pipe.framing.lengthFieldOffset + lenW)} B)` });
      }
    } else {
      spans.push({ start: 0, end: prefix, kind: "header", label: `Plaintext Header (${prefix} B)` });
    }
  }
  const bodyEnd = raw.length - suffix;
  if (suffix > 0) {
    const isCk = pipe.framing.checksumKind !== "none";
    spans.push({
      start: bodyEnd,
      end: raw.length,
      kind: isCk ? "checksum" : "trailer",
      label: isCk ? `Checksum (${pipe.framing.checksumKind.toUpperCase()})` : `Trailer (${suffix} B)`,
    });
  }
  spans.push({ start: prefix, end: bodyEnd, kind: "ciphertext", label: `Ciphertext (${bodyEnd - prefix} B)` });
  spans.sort((a, b) => a.start - b.start);

  let cur: Uint8Array = raw.slice(prefix, bodyEnd);
  const traces: TcpStageTraceDto[] = [];
  const connOverrides = previewTcpConnOverrides[connectionId] ?? {};

  for (let i = 0; i < activeStages.length; i += 1) {
    const st = activeStages[i];
    const inLen = cur.length;
    if (st.kind === "xor") {
      const ov = st.keyVar ? connOverrides[st.keyVar] : undefined;
      const k = ov ? decodeKeyBytesLocal(ov.value, ov.encoding) : decodeKeyBytesLocal(st.key, st.keyEncoding);
      if (k.length === 0) {
        traces.push({ index: i, kind: st.kind, inputLen: inLen, outputLen: 0, ok: false, error: "XOR key cannot be empty" });
        return {
          ok: false,
          skipped: false,
          skipReason: null,
          algorithm: algoLabel,
          plaintextBase64: "",
          parsed: emptyParsed,
          byteSpans: spans,
          stageTraces: traces,
          roundTripOk: null,
          roundTripNote: null,
          error: `Stage #${i + 1} (XOR): key cannot be empty`,
        };
      }
      cur = new Uint8Array(cur.map((b, idx) => b ^ k[idx % k.length]));
      traces.push({ index: i, kind: st.kind, inputLen: inLen, outputLen: cur.length, ok: true, error: null });
    } else if (st.kind === "base64" || st.kind === "base64url") {
      try {
        cur = base64ToBytesLocal(new TextDecoder().decode(cur).replace(/\s+/g, ""));
        traces.push({ index: i, kind: st.kind, inputLen: inLen, outputLen: cur.length, ok: true, error: null });
      } catch {
        traces.push({ index: i, kind: st.kind, inputLen: inLen, outputLen: 0, ok: false, error: "Invalid Base64" });
        return {
          ok: false,
          skipped: false,
          skipReason: null,
          algorithm: algoLabel,
          plaintextBase64: "",
          parsed: emptyParsed,
          byteSpans: spans,
          stageTraces: traces,
          roundTripOk: null,
          roundTripNote: null,
          error: `Stage #${i + 1} (BASE64): Invalid Base64 input`,
        };
      }
    } else if (st.kind === "reverse") {
      cur = new Uint8Array([...cur].reverse());
      traces.push({ index: i, kind: st.kind, inputLen: inLen, outputLen: cur.length, ok: true, error: null });
    } else {
      traces.push({ index: i, kind: st.kind, inputLen: inLen, outputLen: cur.length, ok: true, error: null });
    }
  }

  const ptB64 = bytesToBase64Local(cur);
  const text = new TextDecoder("utf-8", { fatal: false }).decode(cur);
  const re = previewSimpleXorTransform(cur, cfg, direction, raw);
  const exactMatch = re.length === raw.length && re.every((v, idx) => v === raw[idx]);
  return {
    ok: true,
    skipped: false,
    skipReason: null,
    algorithm: algoLabel,
    plaintextBase64: ptB64,
    parsed: {
      detectedProtocol: "text",
      summary: text.slice(0, 80),
      byteLen: cur.length,
      hexPreview: bytesToHexPreviewLocal(cur, 512),
      textUtf8: text,
      textEuckr: text,
      mqtt: null,
      grpc: null,
      protobuf: null,
    },
    byteSpans: spans,
    stageTraces: traces,
    roundTripOk: exactMatch,
    roundTripNote: exactMatch ? `Exact wire match (${re.length} B)` : `Re-encrypted ${re.length} B`,
    error: null,
  };
}

function applyPreviewDecryptResult(pkt: TcpPacketDto, res: TcpCodecDecryptResultDto): TcpPacketDto {
  if (res.ok) {
    return {
      ...pkt,
      decryptedBase64: res.plaintextBase64,
      decryptedParsed: res.parsed,
      decryptError: null,
      decryptedAlgorithm: res.algorithm || null,
    };
  }
  if (res.skipped) {
    return {
      ...pkt,
      decryptedBase64: null,
      decryptedParsed: null,
      decryptError: null,
      decryptedAlgorithm: null,
    };
  }
  return {
    ...pkt,
    decryptedBase64: null,
    decryptedParsed: null,
    decryptError: res.error ?? null,
    decryptedAlgorithm: null,
  };
}

function savePreviewTcpCodec(
  config: TcpCodecConfigDto,
  listenerId: number | null,
  redecryptHistory: boolean,
): TcpCodecSaveResultDto {
  let updatedListener: TcpListenerDto | null = null;
  if (listenerId && listenerId > 0) {
    previewTcpListeners = previewTcpListeners.map((l) => {
      if (l.id !== listenerId) return l;
      updatedListener = {
        ...l,
        codec: structuredClone(config),
        codecSummary: summarizeTcpCodec(config),
      };
      return updatedListener;
    });
    emitLocal("tcp-listeners-updated", [...previewTcpListeners]);
  } else {
    previewTcpCodec = structuredClone(config);
  }

  if (redecryptHistory) {
    previewTcpPackets = previewTcpPackets.map((pkt) => {
      if (listenerId && listenerId > 0 && pkt.listenerId !== listenerId) return pkt;
      if (!config.enabled) {
        return {
          ...pkt,
          decryptedBase64: null,
          decryptedParsed: null,
          decryptError: null,
          decryptedAlgorithm: null,
        };
      }
      const res = runPreviewTcpDecryptDetailed(pkt.rawBase64, config, pkt.direction, pkt.connectionId);
      return applyPreviewDecryptResult(pkt, res);
    });
    emitLocal("tcp-history-updated", [...previewTcpPackets]);
  }

  emitLocal("tcp-codec-changed", structuredClone(config));
  return {
    listenerId,
    listener: updatedListener,
    config: structuredClone(config),
    packets: [...previewTcpPackets],
  };
}

let previewTcpPackets: TcpPacketDto[] = [
  {
    id: 1,
    listenerId: 1,
    connectionId: 1,
    packetSeq: 1,
    listenerName: "MQTTS Broker MITM",
    time: "19:18:04",
    direction: "C->S",
    target: "mqtt.iot-lab.test:8883",
    tls: true,
    protocol: "mqtt",
    summary: 'MQTT CONNECT client="gateway-edge-04" user=iot_svc',
    length: base64ToBytesLocal(SAMPLE_MQTT_CONN_B64).length,
    edited: false,
    rawBase64: SAMPLE_MQTT_CONN_B64,
    hexPreview: bytesToHexPreviewLocal(base64ToBytesLocal(SAMPLE_MQTT_CONN_B64)),
    textPreview: "MQTT gateway-edge-04 iot_svc",
    notes: "Plaintext MQTT credentials captured inside MQTTS MITM",
    highlight: "orange",
    clientPid: 46210,
    clientProcess: "mosquitto_pub",
    parsed: {
      detectedProtocol: "mqtt",
      summary: 'MQTT CONNECT client="gateway-edge-04" user=iot_svc',
      byteLen: base64ToBytesLocal(SAMPLE_MQTT_CONN_B64).length,
      hexPreview: bytesToHexPreviewLocal(base64ToBytesLocal(SAMPLE_MQTT_CONN_B64)),
      textUtf8: "MQTT gateway-edge-04 iot_svc spring2026!",
      textEuckr: "MQTT gateway-edge-04 iot_svc spring2026!",
      mqtt: {
        packetType: "CONNECT",
        packetTypeCode: 1,
        dup: false,
        qos: 0,
        retain: false,
        remainingLength: base64ToBytesLocal(SAMPLE_MQTT_CONN_B64).length - 2,
        totalLength: base64ToBytesLocal(SAMPLE_MQTT_CONN_B64).length,
        protocolName: "MQTT",
        protocolLevel: 4,
        cleanSession: true,
        keepAlive: 60,
        clientId: "gateway-edge-04",
        username: "iot_svc",
        password: "spring2026!",
        topics: [],
        payloadLen: 0,
        payloadIsJson: false,
      },
      grpc: null,
      protobuf: null,
    },
  },
  {
    id: 2,
    listenerId: 1,
    connectionId: 1,
    packetSeq: 2,
    listenerName: "MQTTS Broker MITM",
    time: "19:18:09",
    direction: "C->S",
    target: "mqtt.iot-lab.test:8883",
    tls: true,
    protocol: "mqtt",
    summary: 'MQTT PUBLISH qos=1 topic="devices/smartlock-04/cmd" (43 B)',
    length: base64ToBytesLocal(SAMPLE_MQTT_PUB_B64).length,
    edited: false,
    rawBase64: SAMPLE_MQTT_PUB_B64,
    hexPreview: bytesToHexPreviewLocal(base64ToBytesLocal(SAMPLE_MQTT_PUB_B64)),
    textPreview: 'devices/smartlock-04/cmd {"action":"unlock","user":"admin","ttl":30}',
    notes: "",
    highlight: null,
    clientPid: 46210,
    clientProcess: "mosquitto_pub",
    parsed: {
      detectedProtocol: "mqtt",
      summary: 'MQTT PUBLISH qos=1 topic="devices/smartlock-04/cmd" (43 B)',
      byteLen: base64ToBytesLocal(SAMPLE_MQTT_PUB_B64).length,
      hexPreview: bytesToHexPreviewLocal(base64ToBytesLocal(SAMPLE_MQTT_PUB_B64)),
      textUtf8: 'devices/smartlock-04/cmd {"action":"unlock","user":"admin","ttl":30}',
      textEuckr: 'devices/smartlock-04/cmd {"action":"unlock","user":"admin","ttl":30}',
      mqtt: {
        packetType: "PUBLISH",
        packetTypeCode: 3,
        dup: false,
        qos: 1,
        retain: false,
        remainingLength: base64ToBytesLocal(SAMPLE_MQTT_PUB_B64).length - 2,
        totalLength: base64ToBytesLocal(SAMPLE_MQTT_PUB_B64).length,
        topic: "devices/smartlock-04/cmd",
        packetId: 14,
        topics: [],
        payloadUtf8: '{"action":"unlock","user":"admin","ttl":30}',
        payloadHex: bytesToHexPreviewLocal(
          new TextEncoder().encode('{"action":"unlock","user":"admin","ttl":30}'),
        ),
        payloadLen: 43,
        payloadIsJson: true,
      },
      grpc: null,
      protobuf: null,
    },
  },
  {
    id: 3,
    listenerId: 2,
    connectionId: 2,
    packetSeq: 1,
    listenerName: "gRPC Payment Service",
    time: "19:18:18",
    direction: "C->S",
    target: "grpc.openbank.test:443",
    tls: true,
    protocol: "grpc",
    summary: "gRPC frame (3 fields, 24 B)",
    length: base64ToBytesLocal(SAMPLE_GRPC_B64).length,
    edited: false,
    rawBase64: SAMPLE_GRPC_B64,
    hexPreview: bytesToHexPreviewLocal(base64ToBytesLocal(SAMPLE_GRPC_B64)),
    textPreview: "acct_102 acct_998",
    notes: "Protobuf transfer payload decoded without .proto",
    highlight: "cyan",
    parsed: {
      detectedProtocol: "grpc",
      summary: "gRPC frame (3 fields, 24 B)",
      byteLen: base64ToBytesLocal(SAMPLE_GRPC_B64).length,
      hexPreview: bytesToHexPreviewLocal(base64ToBytesLocal(SAMPLE_GRPC_B64)),
      textUtf8: "acct_102 acct_998",
      textEuckr: "acct_102 acct_998",
      mqtt: null,
      grpc: {
        compressed: false,
        frameLength: base64ToBytesLocal(SAMPLE_GRPC_B64).length - 5,
        totalLength: base64ToBytesLocal(SAMPLE_GRPC_B64).length,
        rawPayloadHex: bytesToHexPreviewLocal(base64ToBytesLocal(SAMPLE_GRPC_B64).slice(5)),
        fields: [
          {
            fieldNumber: 1,
            wireType: "length_delimited",
            wireTypeCode: 2,
            stringValue: "acct_102",
            hexValue: "61 63 63 74 5f 31 30 32",
            byteLen: 8,
            nested: null,
          },
          {
            fieldNumber: 2,
            wireType: "length_delimited",
            wireTypeCode: 2,
            stringValue: "acct_998",
            hexValue: "61 63 63 74 5f 39 39 38",
            byteLen: 8,
            nested: null,
          },
          {
            fieldNumber: 3,
            wireType: "varint",
            wireTypeCode: 0,
            intValue: "250000",
            signedValue: "125000",
            nested: null,
          },
        ],
      },
      protobuf: null,
    },
  },
  {
    id: 4,
    listenerId: 3,
    connectionId: 3,
    packetSeq: 1,
    listenerName: "HTS Binary Forward",
    time: "19:18:27",
    direction: "C->S",
    target: "hts.finance.internal:9100",
    tls: false,
    protocol: "binary",
    summary: "Binary (24 B)",
    length: SAMPLE_CUSTOM_BIN.length,
    edited: false,
    rawBase64: SAMPLE_CUSTOM_B64,
    hexPreview: bytesToHexPreviewLocal(SAMPLE_CUSTOM_BIN),
    textPreview: "HTS1002|ORDER|005930|1",
    notes: "2-byte BE length-prefixed custom binary telegram",
    highlight: null,
    parsed: {
      detectedProtocol: "binary",
      summary: "Binary (24 B)",
      byteLen: SAMPLE_CUSTOM_BIN.length,
      hexPreview: bytesToHexPreviewLocal(SAMPLE_CUSTOM_BIN),
      textUtf8: "\u0000\u0016HTS1002|ORDER|005930|1",
      textEuckr: "\u0000\u0016HTS1002|ORDER|005930|1",
      mqtt: null,
      grpc: null,
      protobuf: null,
    },
  },
];

function buildPreviewTcpStatus(): TcpStatusDto {
  return {
    runningListeners: previewTcpListeners.filter((l) => l.running).length,
    totalListeners: previewTcpListeners.length,
    packetCount: previewTcpPackets.length,
  };
}

function runPreviewTcpRepeater(req: TcpRepeaterRequestDto): TcpRepeaterResponseDto {
  const sentBytes = base64ToBytesLocal(req.payloadBase64);
  const replyBytes =
    req.protocolHint === "mqtt"
      ? new Uint8Array([0x20, 0x02, 0x00, 0x00]) // MQTT CONNACK Accepted
      : sentBytes;
  const replyB64 = bytesToBase64Local(replyBytes);
  const parsed: ProtocolInspectionDto =
    req.protocolHint === "mqtt"
      ? {
          detectedProtocol: "mqtt",
          summary: "MQTT CONNACK rc=0 (Connection Accepted)",
          byteLen: 4,
          hexPreview: "20 02 00 00",
          textUtf8: " ",
          textEuckr: " ",
          mqtt: {
            packetType: "CONNACK",
            packetTypeCode: 2,
            dup: false,
            qos: 0,
            retain: false,
            remainingLength: 2,
            totalLength: 4,
            cleanSession: false,
            returnCode: 0,
            returnCodeLabel: "Connection Accepted",
            topics: [],
            payloadLen: 0,
            payloadIsJson: false,
          },
          grpc: null,
          protobuf: null,
        }
      : previewInspectBase64(replyB64, req.protocolHint);

  const sentPkt: TcpPacketDto = {
    id: previewTcpPacketSeq++,
    listenerId: req.codecListenerId ?? 0,
    connectionId: 99,
    packetSeq: 1,
    listenerName: "TCP Repeater",
    time: formatPreviewClock(Date.now()),
    direction: "C->S",
    target: `${req.host}:${req.port}`,
    tls: req.tls,
    protocol: parsed.detectedProtocol,
    summary: `TCP Repeater (${sentBytes.length} B)`,
    length: sentBytes.length,
    edited: false,
    rawBase64: req.payloadBase64,
    hexPreview: bytesToHexPreviewLocal(sentBytes),
    textPreview: new TextDecoder("utf-8", { fatal: false }).decode(sentBytes).slice(0, 120),
    notes: "",
    highlight: null,
    parsed: previewInspectBase64(req.payloadBase64, req.protocolHint),
  };
  previewTcpPackets = [...previewTcpPackets, sentPkt];
  emitLocal("tcp-packet-added", sentPkt);

  return {
    connected: true,
    elapsedMs: 14,
    sentBytes: sentBytes.length,
    receivedBytes: replyBytes.length,
    responseBase64: replyB64,
    parsed,
    sentPacketId: sentPkt.id,
    recvPacketId: null,
    error: null,
  };
}
