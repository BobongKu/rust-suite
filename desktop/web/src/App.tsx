import * as React from "react";
import { backend, isTauri, listenEvent } from "@/bridge/client";
import { clearEntryDetailCache, fetchEntryDetail, invalidateEntryDetail } from "@/lib/entryDetailCache";
import { usePreferences } from "@/lib/preferences";
import { useI18n, type TranslationKey } from "@/lib/i18n";
import type {
  AlertItem,
  BrowserTlsRejectionEvent,
  HighlightColor,
  HttpEntry,
  InterceptItem,
  IssueItem,
  MatchReplaceRuleDto,
  McpLogEntryDto,
  McpSendToIntruderEvent,
  McpSendToRepeaterEvent,
  McpStatusDto,
  MemoryStatsDto,
  OrganizerItemDto,
  ProjectOpenResultDto,
  ProxyStatusDto,
  ScopeRuleDto,
  TcpCodecConfigDto,
  TcpCodecProfileDto,
  TcpListenerDto,
  TcpPacketDto,
  TcpStatusDto,
  ToolId,
  TunCaptureScope,
  TunStatusDto,
  WsFrameItem,
} from "@/bridge/types";
import { createDefaultTcpCodec } from "@/lib/tcpCodecHelpers";
import { WorkbenchShell, type BottomDrawerTab } from "@/components/workbench/WorkbenchShell";
import type { MobileHeaderState } from "@/components/workbench/HeaderCaptureStrip";
import type {
  HeaderTrafficFilter,
  TrafficProcessHint,
} from "@/components/workbench/ProcessTrackerControl";
import {
  ProjectSaveAsDialog,
  ProjectStartupScreen,
  ProjectLeaveDialog,
  useProjectSession,
  useProjectPersistence,
  useProjectShortcuts,
} from "@/features/projects";
import type { MessageContextActions } from "@/components/workbench/MessageViewer";
import type { RepeaterTabModel } from "@/tools/RepeaterView";
import type { IntruderTabModel } from "@/tools/IntruderView";
import type { DecoderTabModel } from "@/tools/DecoderView";
import type { ComparerItemModel } from "@/tools/ComparerView";
import { mergeNoteColors } from "@/features/projects/legacyNoteColors";
import { afterCollectionRemoval, restoreLocalDocuments, withNoteHighlight, type NoteHighlights } from "@/features/projects/localDocuments";
import { isMobileHttpEntry } from "@/lib/mobileTraffic";
import type { SequencerRequestItem } from "@/tools/SequencerAndCollaborator";
import {
  ProxyView,
  TcpView,
  UdpView,
  MobileView,
  RepeaterView,
  TargetView,
  IntruderView,
  DecoderView,
  ComparerView,
  LoggerView,
  OrganizerView,
  McpView,
  CollaboratorView,
  SequencerView,
} from "@/tools/lazyViews";

const SettingsDialog = React.lazy(() =>
  import("@/features/settings/SettingsDialog").then(({ SettingsDialog }) => ({ default: SettingsDialog })),
);

interface MinimalExchange {
  id?: number;
  tool?: string;
  host: string;
  port: number;
  secure: boolean;
  method?: string;
  url?: string;
  statusCode?: number;
  length?: number;
  protocol: string;
  requestRaw: string;
  responseRaw: string;
  notes: string;
}

function normalizeHostName(host: string): string {
  const cleaned = host.trim().replace(/^https?:\/\//i, "");
  if (cleaned.startsWith("[")) {
    const closeIdx = cleaned.indexOf("]");
    if (closeIdx > 0) return cleaned.slice(0, closeIdx + 1);
    return cleaned;
  }
  // Only strip :port when there is a single colon (IPv4 / hostname), never bare IPv6 like "::1".
  const firstColon = cleaned.indexOf(":");
  const lastColon = cleaned.lastIndexOf(":");
  if (firstColon > 0 && firstColon === lastColon && /^\d+$/.test(cleaned.slice(lastColon + 1))) {
    return cleaned.slice(0, lastColon);
  }
  return cleaned;
}

function extractCleanHost(host: string): string {
  const withoutScheme = host.trim().replace(/^https?:\/\//i, "").split("/")[0] ?? "";
  return normalizeHostName(withoutScheme).trim();
}

function maxIdSuffix(items: ReadonlyArray<{ id: string }>): number {
  let max = items.length;
  for (const item of items) {
    const suffix = Number.parseInt(item.id.split("-").pop() ?? "0", 10);
    if (Number.isFinite(suffix) && suffix > max) {
      max = suffix;
    }
  }
  return max;
}

function hostHasExplicitPort(hostWithoutScheme: string): boolean {
  if (hostWithoutScheme.startsWith("[")) {
    return /\]:\d+$/.test(hostWithoutScheme);
  }
  const firstColon = hostWithoutScheme.indexOf(":");
  const lastColon = hostWithoutScheme.lastIndexOf(":");
  return (
    firstColon > 0 &&
    firstColon === lastColon &&
    /^\d+$/.test(hostWithoutScheme.slice(lastColon + 1))
  );
}

function normalizeHostUrl(host: string, secure: boolean): string {
  const trimmed = host.trim();
  if (/^https?:\/\//i.test(trimmed)) return trimmed;
  const isBareIpv6 = trimmed.includes(":") && !trimmed.startsWith("[") && trimmed.indexOf(":") !== trimmed.lastIndexOf(":");
  const formatted = isBareIpv6 ? `[${trimmed}]` : trimmed;
  return `${secure ? "https" : "http"}://${formatted}`;
}

function buildIntruderTargetUrl(host: string, port: number, secure: boolean): string {
  const scheme = secure ? "https" : "http";
  const withoutScheme = host.trim().replace(/^https?:\/\//i, "");
  if (hostHasExplicitPort(withoutScheme)) {
    return `${scheme}://${withoutScheme}`;
  }
  const isBareIpv6 = withoutScheme.includes(":") && !withoutScheme.startsWith("[");
  const formattedHost = isBareIpv6 ? `[${withoutScheme}]` : withoutScheme;
  const resolvedPort = port > 0 ? port : secure ? 443 : 80;
  return `${scheme}://${formattedHost}:${resolvedPort}`;
}

const MAX_FRONTEND_HTTP_ENTRIES = 10000;
const MAX_FRONTEND_WS_FRAMES = 5000;

function parseFirstLine(raw: string): { method: string; url: string } {
  const first = raw.split(/\r?\n/, 1)[0] ?? "";
  const parts = first.trim().split(/\s+/);
  return {
    method: parts[0] || "GET",
    url: parts[1] || "/",
  };
}

const TOOL_TITLE_KEYS: Record<ToolId, TranslationKey> = {
  target: "nav.target",
  intruder: "nav.intruder",
  proxy: "nav.proxy",
  tcp: "nav.tcp",
  udp: "nav.udp",
  mobile: "nav.mobile",
  repeater: "nav.repeater",
  collaborator: "nav.collaborator",
  sequencer: "nav.sequencer",
  decoder: "nav.decoder",
  comparer: "nav.comparer",
  logger: "nav.logger",
  organizer: "nav.organizer",
  mcp: "nav.mcp",
};

export default function App() {
  const native = isTauri();
  const { prefs, updatePrefs } = usePreferences();
  const { t } = useI18n();
  const dark = prefs.theme === "dark";
  const toggleTheme = React.useCallback(
    () => updatePrefs({ theme: dark ? "light" : "dark" }),
    [dark, updatePrefs],
  );
  const [activeTool, setActiveTool] = React.useState<ToolId>("proxy");
  const [proxyJumpRequest, setProxyJumpRequest] = React.useState<{
    entryId?: number;
    nonce: number;
  } | null>(null);
  const [tcpJumpRequest, setTcpJumpRequest] = React.useState<{
    packetId?: number;
    nonce: number;
  } | null>(null);
  const [unreadTools, setUnreadTools] = React.useState<Partial<Record<ToolId, boolean>>>({});
  // Defer the settings bundle until first use, then retain the navigation state.
  const [settingsOpen, setSettingsOpen] = React.useState<boolean | null>(null);
  const [settingsPage, setSettingsPage] = React.useState("tools.proxy");
  const [bottomDrawer, setBottomDrawer] = React.useState<BottomDrawerTab>(null);

  const {
    sessionReady, projectEpoch, projectSession, setProjectSession, activate,
    startupInfo, startupError, recentProjects, setRecentProjects, projectSwitcherOpen, setProjectSwitcherOpen,
  } = useProjectSession();

  // Live backend state
  const [proxyStatus, setProxyStatus] = React.useState<ProxyStatusDto>({
    listening: false,
    address: "127.0.0.1:8080",
    port: 8080,
    interceptEnabled: false,
    caFingerprint: "",
    browserAvailable: true,
  });
  const [entries, setEntries] = React.useState<HttpEntry[]>([]);
  const [interceptQueue, setInterceptQueue] = React.useState<InterceptItem[]>([]);
  const [wsFrames, setWsFrames] = React.useState<WsFrameItem[]>([]);
  const [matchReplaceRules, setMatchReplaceRules] = React.useState<MatchReplaceRuleDto[]>([]);
  const [scopeRules, setScopeRules] = React.useState<ScopeRuleDto[]>([]);
  const [scopeRevision, setScopeRevision] = React.useState(0);
  const [organizerHighlights, setOrganizerHighlights] = React.useState<NoteHighlights>({});
  const noteProject = React.useRef(0);
  const [organizerItems, setOrganizerItems] = React.useState<OrganizerItemDto[]>([]);
  const [alerts, setAlerts] = React.useState<AlertItem[]>([]);
  const [issues, setIssues] = React.useState<IssueItem[]>([]);
  const [browserTlsRejection, setBrowserTlsRejection] =
    React.useState<BrowserTlsRejectionEvent | null>(null);
  const [reapplyingCaTrust, setReapplyingCaTrust] = React.useState(false);
  const [memory, setMemory] = React.useState<MemoryStatsDto>({
    usedMb: 0,
    totalGb: 16.0,
    fraction: 0.02,
  });
  const [mcpStatus, setMcpStatus] = React.useState<McpStatusDto>({
    running: false,
    boundAddress: "127.0.0.1:9877",
    endpointUrl: "http://127.0.0.1:9877/mcp",
    sseUrl: "http://127.0.0.1:9877/sse",
    protocolVersion: "2025-06-18",
    serverName: "rust-suite-mcp",
    serverVersion: "0.5.0",
    totalCalls: 0,
    activeSseSessions: 0,
    lastError: null,
    config: {
      host: "127.0.0.1",
      port: 9877,
      autoStart: false,
      requireAuth: true,
      authToken: "",
      readOnly: false,
      maxBodyBytes: 16384,
      disabledTools: [],
      defaultProfile: "full",
      bypassLlmApis: true,
      redactSecrets: true,
      enforceScopeForActive: false,
      agentProxyEnabled: false,
      tcpCaptureEnabled: false,
    },
    tools: [],
    proxyUrl: "http://127.0.0.1:8080",
    socks5Url: null,
    socks5Port: null,
    tcpCaptureEnabled: false,
    systemSocksEnabled: false,
    proxychainsConfPath: "",
    tcpWrapperPath: "",
    caPemPath: "",
    caBundlePath: "",
    caSpki: "",
    proxyEnvPath: "",
    runtimeJsonPath: "",
    systemProxyEnabled: false,
    systemProxySupported: false,
    systemProxyError: null,
    captureMode: "off",
    watchdogActive: false,
    caTrustedInOs: false,
    osCaTrustSupported: false,
    autoBypassedHosts: [],
    llmBypassHosts: [],
  });
  const [mcpLogs, setMcpLogs] = React.useState<McpLogEntryDto[]>([]);
  const [tunStatus, applyTunStatus] = React.useState<TunStatusDto>({
    supported: true,
    platform: "macos",
    installSummary: "",
    installed: false,
    running: false,
    captureScope: "all",
    interfaceName: null,
    outboundInterface: null,
    activeFlows: 0,
    totalTcpFlows: 0,
    droppedQuicPackets: 0,
    dnsCachedHosts: 0,
    bypassedLlmFlows: 0,
    lastError: null,
  });
  const setTunStatus = React.useCallback((next: TunStatusDto) => {
    applyTunStatus(current => (next.revision ?? 0) < (current.revision ?? 0) ? current : next);
  }, []);
  const [tcpStatus, setTcpStatus] = React.useState<TcpStatusDto>({
    runningListeners: 0,
    totalListeners: 0,
    packetCount: 0,
  });
  const [udpRunningListeners, setUdpRunningListeners] = React.useState(0);
  const [mobileHeaderState, setMobileHeaderState] = React.useState<MobileHeaderState>({
    runningDeviceId: null,
    runningDeviceName: null,
    runningDeviceApiLevel: null,
    runningDeviceSerial: null,
    runningDeviceIsEmulator: true,
    runningDeviceState: null,
    firstStoppedAvdName: null,
    proxyWired: false,
    caInstalled: false,
    caStatus: null,
    ebpfRunning: false,
    ebpfStatus: null,
    captureActive: false,
    captureSessionState: null,
    quicFallback: true,
    ipv6TcpBlock: true,
    busy: false,
  });
  const [selectedMobileDeviceId, setSelectedMobileDeviceId] = React.useState<string | null>(null);
  const captureTransitionGenRef = React.useRef(0);
  const [mobileRefreshNonce, setMobileRefreshNonce] = React.useState(0);
  const [trafficFilter, setTrafficFilter] = React.useState<HeaderTrafficFilter | null>(null);
  const trackedPidSet = React.useMemo(
    () => (trafficFilter?.mode === "pid" ? new Set(trafficFilter.trackedPids) : null),
    [trafficFilter],
  );
  const trackedMobilePids = React.useMemo(
    () =>
      trafficFilter?.mode === "pid" && trafficFilter.scope === "mobile"
        ? new Set(trafficFilter.trackedPids)
        : null,
    [trafficFilter],
  );
  const trackedMobileLabel = React.useMemo(
    () =>
      trafficFilter?.mode === "pid" && trafficFilter.scope === "mobile"
        ? trafficFilter.rootName
        : null,
    [trafficFilter],
  );
  const globalMobileOnly =
    trafficFilter?.mode === "mobile" ||
    (trafficFilter?.mode === "pid" && trafficFilter.scope === "mobile");
  const globalHostOnly = trafficFilter?.mode === "pid" && trafficFilter.scope === "host";
  const [tcpListeners, setTcpListeners] = React.useState<TcpListenerDto[]>([]);
  const [tcpPackets, setTcpPackets] = React.useState<TcpPacketDto[]>([]);
  const [tcpCodec, setTcpCodec] = React.useState<TcpCodecConfigDto>(() => createDefaultTcpCodec());
  const [tcpCodecProfiles, setTcpCodecProfiles] = React.useState<TcpCodecProfileDto[]>([]);

  // Dynamic tool tabs state (clean templates in live Tauri mode; sample data in preview mode)
  const [repeaterTabs, setRepeaterTabs] = React.useState<RepeaterTabModel[]>(() =>
    native
      ? [
          {
            id: "rep-1",
            title: "1",
            host: "",
            port: 443,
            secure: true,
            http2: false,
            requestRaw: "GET / HTTP/1.1\r\nHost: example.com\r\nUser-Agent: RustSuite/0.1\r\nAccept: */*\r\n\r\n",
            responseRaw: "",
            notes: "",
            statusLine: "Ready (set Target or right-click any Proxy request -> Send to Repeater)",
            history: [],
            historyIdx: -1,
          },
        ]
      : [
          {
            id: "rep-1",
            title: "1",
            host: "api.openbank.test",
            port: 443,
            secure: true,
            http2: true,
            requestRaw:
              "POST /api/v2/transfer HTTP/2\r\nHost: api.openbank.test\r\nContent-Type: application/json\r\n\r\n{\"from\":\"acct_102\",\"to\":\"acct_998\",\"amount\":100.00}",
            responseRaw: "",
            notes: "",
            statusLine: "Ready",
            history: [],
            historyIdx: -1,
          },
        ],
  );
  const [activeRepId, setActiveRepId] = React.useState("rep-1");
  const repSeq = React.useRef(1);

  const [intruderTabs, setIntruderTabs] = React.useState<IntruderTabModel[]>(() =>
    native
      ? [
          {
            id: "int-1",
            title: "1",
            attackType: "Sniper",
            target: "http://127.0.0.1:8080",
            updateHostHeader: true,
            markedRequest: "GET /?id=§1§ HTTP/1.1\nHost: 127.0.0.1:8080\nAccept: */*\n\n",
            payloads: ["1", "2", "3", "admin"],
            threads: 8,
            delayMs: 0,
            http2: false,
            grepRegex: "",
          },
        ]
      : [
          {
            id: "int-1",
            title: "1",
            attackType: "Sniper",
            target: "https://api.openbank.test:443",
            updateHostHeader: true,
            markedRequest:
              "POST /api/v2/transfer?id=§102§ HTTP/1.1\nHost: api.openbank.test\nCookie: session=§s9f2k18x§\nContent-Type: application/json\n\n{\"amount\":§100§}",
            payloads: ["1", "2", "admin", "' OR 1=1--"],
            threads: 8,
            delayMs: 0,
            http2: false,
            grepRegex: "",
          },
        ],
  );
  const [activeIntId, setActiveIntId] = React.useState("int-1");
  const intSeq = React.useRef(1);

  const [decoderTabs, setDecoderTabs] = React.useState<DecoderTabModel[]>([
    {
      id: "dec-1",
      title: "1",
      input: "eyJzdWIiOiJ1c2VyXzQyIiwicm9sZSI6ImFkbWluIn0=",
      steps: [{ id: "st-1", enabled: true, kind: "decode", format: "Base64" }],
    },
  ]);
  const [activeDecId, setActiveDecId] = React.useState("dec-1");
  const decSeq = React.useRef(1);

  const [comparerItems, setComparerItems] = React.useState<ComparerItemModel[]>([]);
  const cmpSeq = React.useRef(0);

  const [sequencerRequests, setSequencerRequests] = React.useState<SequencerRequestItem[]>([]);
  const seqReqCounter = React.useRef(0);

  React.useEffect(() => {
    if (!sessionReady || !projectSession) {
      document.title = "Rust Suite";
      return;
    }
    const label =
      projectSession.mode === "temporary"
        ? t("project.modeTemporary")
        : projectSession.name;
    const toolLabel = t(TOOL_TITLE_KEYS[activeTool]);
    document.title = `${toolLabel} — ${label} — Rust Suite`;
  }, [sessionReady, projectSession, activeTool, t]);

  const buildWorkspaceSnapshot = React.useCallback((): Record<string, unknown> => {
    return {
      activeTool,
      repeaterTabs,
      activeRepId,
      intruderTabs,
      activeIntId,
      decoderTabs,
      activeDecId,
      comparerItems,
      organizerHighlights,
      sequencerRequests,
    };
  }, [
    activeTool,
    repeaterTabs,
    activeRepId,
    intruderTabs,
    activeIntId,
    decoderTabs,
    activeDecId,
    comparerItems,
    organizerHighlights,
    sequencerRequests,
  ]);

  const makeDefaultRepeaterTabs = React.useCallback((): RepeaterTabModel[] => {
    return native
      ? [
          {
            id: "rep-1",
            title: "1",
            host: "",
            port: 443,
            secure: true,
            http2: false,
            requestRaw: "GET / HTTP/1.1\r\nHost: example.com\r\nUser-Agent: RustSuite/0.1\r\nAccept: */*\r\n\r\n",
            responseRaw: "",
            notes: "",
            statusLine: "Ready (set Target or right-click any Proxy request -> Send to Repeater)",
            history: [],
            historyIdx: -1,
          },
        ]
      : [
          {
            id: "rep-1",
            title: "1",
            host: "api.openbank.test",
            port: 443,
            secure: true,
            http2: true,
            requestRaw:
              "POST /api/v2/transfer HTTP/2\r\nHost: api.openbank.test\r\nContent-Type: application/json\r\n\r\n{\"from\":\"acct_102\",\"to\":\"acct_998\",\"amount\":100.00}",
            responseRaw: "",
            notes: "",
            statusLine: "Ready",
            history: [],
            historyIdx: -1,
          },
        ];
  }, [native]);

  const makeDefaultIntruderTabs = React.useCallback((): IntruderTabModel[] => {
    return native
      ? [
          {
            id: "int-1",
            title: "1",
            attackType: "Sniper",
            target: "http://127.0.0.1:8080",
            updateHostHeader: true,
            markedRequest: "GET /?id=§1§ HTTP/1.1\nHost: 127.0.0.1:8080\nAccept: */*\n\n",
            payloads: ["1", "2", "3", "admin"],
            threads: 8,
            delayMs: 0,
            http2: false,
            grepRegex: "",
          },
        ]
      : [
          {
            id: "int-1",
            title: "1",
            attackType: "Sniper",
            target: "https://api.openbank.test:443",
            updateHostHeader: true,
            markedRequest:
              "POST /api/v2/transfer?id=§102§ HTTP/1.1\nHost: api.openbank.test\nCookie: session=§s9f2k18x§\nContent-Type: application/json\n\n{\"amount\":§100§}",
            payloads: ["1", "2", "admin", "' OR 1=1--"],
            threads: 8,
            delayMs: 0,
            http2: false,
            grepRegex: "",
          },
        ];
  }, [native]);

  const applyWorkspaceSnapshot = React.useCallback(
    (ws: Record<string, unknown> | null) => {
      const local = restoreLocalDocuments(ws);
      setOrganizerHighlights(local.organizerHighlights);
      setComparerItems(local.comparerItems);
      cmpSeq.current = local.lastId;
      if (!ws || typeof ws !== "object") {
        const defaultRep = makeDefaultRepeaterTabs();
        const defaultInt = makeDefaultIntruderTabs();
        setActiveTool("proxy");
        setRepeaterTabs(defaultRep);
        setActiveRepId(defaultRep[0].id);
        repSeq.current = defaultRep.length;
        setIntruderTabs(defaultInt);
        setActiveIntId(defaultInt[0].id);
        intSeq.current = defaultInt.length;
        setDecoderTabs([
          {
            id: "dec-1",
            title: "1",
            input: "eyJzdWIiOiJ1c2VyXzQyIiwicm9sZSI6ImFkbWluIn0=",
            steps: [{ id: "st-1", enabled: true, kind: "decode", format: "Base64" }],
          },
        ]);
        setActiveDecId("dec-1");
        decSeq.current = 1;
        setSequencerRequests([]);
        seqReqCounter.current = 0;
        return;
      }

      if (typeof ws.activeTool === "string") {
        setActiveTool(ws.activeTool as ToolId);
      }
      if (Array.isArray(ws.repeaterTabs) && ws.repeaterTabs.length > 0) {
        const tabs = ws.repeaterTabs as RepeaterTabModel[];
        setRepeaterTabs(tabs);
        repSeq.current = maxIdSuffix(tabs);
        setActiveRepId(
          typeof ws.activeRepId === "string" && tabs.some((t) => t.id === ws.activeRepId)
            ? ws.activeRepId
            : tabs[0].id,
        );
      }
      if (Array.isArray(ws.intruderTabs) && ws.intruderTabs.length > 0) {
        const tabs = ws.intruderTabs as IntruderTabModel[];
        setIntruderTabs(tabs);
        intSeq.current = maxIdSuffix(tabs);
        setActiveIntId(
          typeof ws.activeIntId === "string" && tabs.some((t) => t.id === ws.activeIntId)
            ? ws.activeIntId
            : tabs[0].id,
        );
      }
      if (Array.isArray(ws.decoderTabs) && ws.decoderTabs.length > 0) {
        const tabs = ws.decoderTabs as DecoderTabModel[];
        setDecoderTabs(tabs);
        decSeq.current = maxIdSuffix(tabs);
        setActiveDecId(
          typeof ws.activeDecId === "string" && tabs.some((t) => t.id === ws.activeDecId)
            ? ws.activeDecId
            : tabs[0].id,
        );
      }
      if (Array.isArray(ws.sequencerRequests)) {
        const reqs = ws.sequencerRequests as SequencerRequestItem[];
        setSequencerRequests(reqs);
        seqReqCounter.current = maxIdSuffix(reqs);
      }
    },
    [makeDefaultRepeaterTabs, makeDefaultIntruderTabs],
  );

  // Global workbench keyboard shortcuts
  React.useEffect(() => {
    const onKey = (e: KeyboardEvent) => {
      if (!sessionReady || e.defaultPrevented || e.isComposing || e.keyCode === 229) return;
      if (document.querySelector('[role="dialog"], [role="alertdialog"]')) return;
      if ((e.metaKey || e.ctrlKey) && !e.shiftKey && e.key === ",") {
        e.preventDefault();
        setSettingsOpen(true);
        return;
      }
      if (e.ctrlKey && e.shiftKey && !e.metaKey && !e.altKey) {
        const code = e.code;
        if (code === "KeyT") { e.preventDefault(); setActiveTool("target"); return; }
        if (code === "KeyP") { e.preventDefault(); setActiveTool("proxy"); return; }
        if (code === "KeyI") { e.preventDefault(); setActiveTool("intruder"); return; }
        if (code === "KeyR") { e.preventDefault(); setActiveTool("repeater"); return; }
        if (code === "KeyL") { e.preventDefault(); setActiveTool("logger"); return; }
        if (code === "KeyO") { e.preventDefault(); setActiveTool("organizer"); return; }
        if (code === "KeyM") { e.preventDefault(); setActiveTool("mcp"); return; }
        if (code === "KeyB") { e.preventDefault(); setActiveTool("tcp"); return; }
      }
      const tag = (e.target as HTMLElement | null)?.tagName?.toLowerCase();
      const inEditable = tag === "input" || tag === "textarea" || (e.target as HTMLElement | null)?.isContentEditable;
      if (!inEditable && e.ctrlKey && !e.shiftKey && !e.metaKey && !e.altKey && e.code === "KeyT") {
        e.preventDefault();
        void backend.setIntercept(!proxyStatus.interceptEnabled).then((next) => {
          setProxyStatus(next);
          if (!next.interceptEnabled) setInterceptQueue([]);
        });
      }
    };
    window.addEventListener("keydown", onKey);
    return () => window.removeEventListener("keydown", onKey);
  }, [proxyStatus.interceptEnabled, sessionReady]);

  const selectedMobileDeviceIdRef = React.useRef<string | null>(selectedMobileDeviceId);
  selectedMobileDeviceIdRef.current = selectedMobileDeviceId;

  const applyMobileHeaderStateIfChanged = React.useCallback(
    (next: Omit<MobileHeaderState, "busy">, forceBusy?: boolean) => {
      setMobileHeaderState((prev) => {
        const busy = forceBusy !== undefined ? forceBusy : prev.busy;
        if (
          prev.runningDeviceId === next.runningDeviceId &&
          prev.runningDeviceName === next.runningDeviceName &&
          prev.runningDeviceApiLevel === next.runningDeviceApiLevel &&
          prev.runningDeviceSerial === next.runningDeviceSerial &&
          prev.runningDeviceIsEmulator === next.runningDeviceIsEmulator &&
          prev.runningDeviceState === next.runningDeviceState &&
          prev.firstStoppedAvdName === next.firstStoppedAvdName &&
          prev.proxyWired === next.proxyWired &&
          prev.caInstalled === next.caInstalled &&
          prev.caStatus === next.caStatus &&
          prev.ebpfRunning === next.ebpfRunning &&
          prev.ebpfStatus === next.ebpfStatus &&
          prev.captureActive === next.captureActive &&
          prev.captureSessionState === next.captureSessionState &&
          prev.quicFallback === next.quicFallback &&
          prev.ipv6TcpBlock === next.ipv6TcpBlock &&
          prev.busy === busy
        ) {
          return prev;
        }
        return { ...next, busy };
      });
    },
    [],
  );

  const refreshMobileHeaderState = React.useCallback(async () => {
    try {
      const snap = await backend.mobileGetSnapshot();
      const devs = snap.devices;
      const probes = snap.probes;
      const session = snap.captureSession ?? null;
      const preferredId = selectedMobileDeviceIdRef.current;
      const preferredRunning = preferredId
        ? devs.find((d) => d.id === preferredId && d.state === "running") ?? null
        : null;
      const sessionRunning = session
        ? devs.find((d) => d.id === session.deviceId && d.state === "running") ?? null
        : null;
      const running = sessionRunning ?? preferredRunning ?? devs.find((d) => d.state === "running") ?? null;
      const booting = devs.find((d) => d.state === "booting") ?? null;
      const firstStoppedAvd = devs.find((d) => d.state === "stopped" && d.avdName) ?? null;
      const ebpfRunning = Boolean(
        running &&
          probes.some(
            (p) =>
              p.deviceId === running.id &&
              p.backend === "ebpf_uprobe" &&
              p.state === "running",
          ),
      );
      const quicState = snap.firewall?.quicFallback;
      const v6State = snap.firewall?.ipv6TcpBlock;
      applyMobileHeaderStateIfChanged(
        {
          runningDeviceId: running?.id ?? null,
          runningDeviceName: running?.name ?? booting?.name ?? null,
          runningDeviceApiLevel: running?.capabilities.apiLevel ?? null,
          runningDeviceSerial: running?.serial ?? null,
          runningDeviceIsEmulator: running?.isEmulator ?? true,
          runningDeviceState: running?.state ?? booting?.state ?? null,
          firstStoppedAvdName: firstStoppedAvd?.avdName ?? null,
          proxyWired: Boolean(running?.proxyWired),
          caInstalled: Boolean(running?.caInstalled),
          caStatus: session && running && session.deviceId === running.id ? session.caStatus : running?.caInstalled ? "verified" : null,
          ebpfRunning,
          ebpfStatus: session && running && session.deviceId === running.id ? session.ebpfStatus : ebpfRunning ? "running" : "idle",
          captureActive: Boolean(running && (session?.deviceId === running.id || running.captureActive || ebpfRunning)),
          captureSessionState: session && running && session.deviceId === running.id ? session.state : null,
          quicFallback: quicState === "enabled" ? true : quicState === "disabled" ? false : (session?.quicFallback ?? true),
          ipv6TcpBlock: v6State === "enabled" ? true : v6State === "disabled" ? false : (session?.ipv6TcpBlock ?? true),
        },
        false,
      );
    } catch {
      // Keep previous snapshot when ADB is unavailable or slow.
    }
  }, [applyMobileHeaderStateIfChanged]);

  // Background poll ONLY while an emulator is actively booting (even outside Mobile tab).
  React.useEffect(() => {
    if (mobileHeaderState.runningDeviceState !== "booting") return;
    const timer = window.setInterval(() => {
      void refreshMobileHeaderState();
    }, 2500);
    return () => window.clearInterval(timer);
  }, [mobileHeaderState.runningDeviceState, refreshMobileHeaderState]);

  const handleMobileStateSync = React.useCallback(
    (summary: Omit<MobileHeaderState, "busy">) => {
      applyMobileHeaderStateIfChanged(summary);
    },
    [applyMobileHeaderStateIfChanged],
  );

  // Initial load + live Tauri events + periodic memory poll
  const refreshAll = React.useCallback(async () => {
    const notesEpoch = noteProject.current;
    void backend.tunStatus().then(setTunStatus).catch(() => {});
    void backend
      .udpListenersList()
      .then((list) => setUdpRunningListeners(list.filter((l) => l.active !== false).length))
      .catch(() => {});
    void refreshMobileHeaderState();
    const [
      st,
      hist,
      ws,
      q,
      mr,
      sc,
      org,
      al,
      iss,
      mem,
      mcpSt,
      mcpLg,
      tcpSt,
      tcpL,
      tcpH,
      tcpC,
      tcpP,
    ] = await Promise.all([
      backend.proxyStatus(),
      backend.listHistory(),
      backend.listWsHistory(),
      backend.listInterceptQueue(),
      backend.listMatchReplace(),
      backend.listScope(),
      backend.listOrganizer(),
      backend.listAlerts(),
      backend.listIssues(),
      backend.memoryStats(),
      backend.mcpStatus(),
      backend.mcpListLogs(),
      backend.tcpStatus(),
      backend.tcpListenersList(),
      backend.tcpHistoryList(),
      backend.tcpCodecGet(),
      backend.tcpCodecProfilesList(),
    ]);
    setProxyStatus(st);
    knownEntryIdsRef.current = new Set(hist.map((e) => e.id));
    setEntries(hist);
    setWsFrames(ws);
    setInterceptQueue(q);
    setMatchReplaceRules(mr);
    setScopeRules(sc);
    if (notesEpoch === noteProject.current) setOrganizerItems(org);
    setAlerts(al);
    setIssues(iss);
    setMemory(mem);
    setMcpStatus(mcpSt);
    setMcpLogs(mcpLg);
    setTcpStatus(tcpSt);
    setTcpListeners(tcpL);
    setTcpPackets(tcpH);
    setTcpCodec(tcpC);
    setTcpCodecProfiles(tcpP);
  }, [setTunStatus, refreshMobileHeaderState]);

  const entriesRef = React.useRef<HttpEntry[]>(entries);
  entriesRef.current = entries;
  const mobileEntries = React.useMemo(() => entries.filter(isMobileHttpEntry), [entries]);
  const trafficProcesses = React.useMemo<TrafficProcessHint[]>(() => {
    const map = new Map<number, { name: string; count: number }>();
    const add = (pid: number | null | undefined, name: string | null | undefined) => {
      if (pid == null || pid <= 0) return;
      const prev = map.get(pid);
      if (prev) {
        prev.count += 1;
        if (!prev.name && name) prev.name = name;
      } else {
        map.set(pid, { name: (name ?? "").trim() || `PID ${pid}`, count: 1 });
      }
    };
    for (const e of entries) add(e.clientPid, e.clientProcess);
    for (const p of tcpPackets) add(p.clientPid, p.clientProcess);
    return Array.from(map.entries())
      .map(([pid, info]) => ({ pid, name: info.name, count: info.count }))
      .sort((a, b) => b.count - a.count || a.pid - b.pid)
      .slice(0, 12);
  }, [entries, tcpPackets]);

  const handleTrackMobileOnly = React.useCallback(() => {
    setTrafficFilter({ mode: "mobile" });
  }, []);

  const handleTrackProcess = React.useCallback(
    (
      rootPid: number,
      rootName: string | null,
      includeChildren: boolean,
      scope: "host" | "mobile" = "host",
      deviceId: string | null = null,
    ) => {
      const resolvedDeviceId = scope === "mobile" ? (deviceId ?? mobileHeaderState.runningDeviceId) : null;
      setTrafficFilter({
        mode: "pid",
        scope,
        deviceId: resolvedDeviceId,
        rootPid,
        rootName: (rootName ?? "").trim() || `PID ${rootPid}`,
        alive: true,
        includeChildren,
        liveChildCount: 0,
        trackedPids: [rootPid],
      });
      const resolver =
        scope === "mobile" && resolvedDeviceId
          ? backend.mobileResolveProcessTree(resolvedDeviceId, rootPid, includeChildren)
          : backend.processResolveTree(rootPid, includeChildren);
      void resolver
        .then((snap) => {
          setTrafficFilter((prev) => {
            if (
              !prev ||
              prev.mode !== "pid" ||
              prev.scope !== scope ||
              prev.rootPid !== rootPid ||
              prev.includeChildren !== includeChildren
            ) {
              return prev;
            }
            const merged = includeChildren
              ? Array.from(new Set([...prev.trackedPids, ...snap.pids])).sort((a, b) => a - b)
              : [snap.rootPid];
            return {
              ...prev,
              rootName: snap.rootName?.trim() || prev.rootName,
              alive: snap.alive,
              liveChildCount: snap.childCount,
              trackedPids: merged,
            };
          });
        })
        .catch(() => {});
    },
    [mobileHeaderState.runningDeviceId],
  );

  const handleToggleTrackChildren = React.useCallback((includeChildren: boolean) => {
    setTrafficFilter((prev) => {
      if (!prev || prev.mode !== "pid") return prev;
      const rootPid = prev.rootPid;
      const scope = prev.scope;
      const deviceId = prev.deviceId ?? null;
      const resolver =
        scope === "mobile" && deviceId
          ? backend.mobileResolveProcessTree(deviceId, rootPid, includeChildren)
          : backend.processResolveTree(rootPid, includeChildren);
      void resolver
        .then((snap) => {
          setTrafficFilter((curr) => {
            if (
              !curr ||
              curr.mode !== "pid" ||
              curr.scope !== scope ||
              curr.rootPid !== rootPid ||
              curr.includeChildren !== includeChildren
            ) {
              return curr;
            }
            return {
              ...curr,
              rootName: snap.rootName?.trim() || curr.rootName,
              alive: snap.alive,
              liveChildCount: snap.childCount,
              trackedPids: includeChildren ? snap.pids : [snap.rootPid],
            };
          });
        })
        .catch(() => {});
      return {
        ...prev,
        includeChildren,
        liveChildCount: includeChildren ? prev.liveChildCount : 0,
        trackedPids: includeChildren ? prev.trackedPids : [prev.rootPid],
      };
    });
  }, []);

  const handleClearTrafficFilter = React.useCallback(() => {
    setTrafficFilter(null);
  }, []);

  // Poll descendant PIDs every 2s while PID tracking is active so newly spawned children are captured.
  const trackedRootPid = trafficFilter?.mode === "pid" ? trafficFilter.rootPid : null;
  const trackedScope = trafficFilter?.mode === "pid" ? trafficFilter.scope : "host";
  const trackedDeviceId = trafficFilter?.mode === "pid" ? (trafficFilter.deviceId ?? null) : null;
  const trackedIncludeChildren = trafficFilter?.mode === "pid" ? trafficFilter.includeChildren : true;
  React.useEffect(() => {
    if (trackedRootPid == null) return;
    let disposed = false;
    const poll = () => {
      const resolver =
        trackedScope === "mobile" && trackedDeviceId
          ? backend.mobileResolveProcessTree(trackedDeviceId, trackedRootPid, trackedIncludeChildren)
          : backend.processResolveTree(trackedRootPid, trackedIncludeChildren);
      void resolver
        .then((snap) => {
          if (disposed) return;
          setTrafficFilter((prev) => {
            if (
              !prev ||
              prev.mode !== "pid" ||
              prev.scope !== trackedScope ||
              prev.rootPid !== trackedRootPid ||
              prev.includeChildren !== trackedIncludeChildren
            ) {
              return prev;
            }
            const nextPids = trackedIncludeChildren
              ? Array.from(new Set([...prev.trackedPids, ...snap.pids])).sort((a, b) => a - b)
              : [snap.rootPid];
            const changed =
              prev.alive !== snap.alive ||
              prev.liveChildCount !== snap.childCount ||
              nextPids.length !== prev.trackedPids.length ||
              (snap.rootName && snap.rootName.trim() !== prev.rootName);
            if (!changed) return prev;
            return {
              ...prev,
              rootName: snap.rootName?.trim() || prev.rootName,
              alive: snap.alive,
              liveChildCount: snap.childCount,
              trackedPids: nextPids,
            };
          });
        })
        .catch(() => {});
    };
    const timer = window.setInterval(poll, 2000);
    return () => {
      disposed = true;
      window.clearInterval(timer);
    };
  }, [trackedRootPid, trackedScope, trackedDeviceId, trackedIncludeChildren]);
  const knownEntryIdsRef = React.useRef<Set<number>>(new Set());
  const scopeRulesRef = React.useRef<ScopeRuleDto[]>(scopeRules);
  scopeRulesRef.current = scopeRules;
  const activeToolRef = React.useRef<ToolId>(activeTool);
  activeToolRef.current = activeTool;

  const trafficBatchRef = React.useRef<HttpEntry[]>([]);
  const trafficFlushTimerRef = React.useRef<number | null>(null);
  const wsBatchRef = React.useRef<WsFrameItem[]>([]);
  const wsFlushTimerRef = React.useRef<number | null>(null);
  const tcpBatchRef = React.useRef<TcpPacketDto[]>([]);
  const tcpFlushTimerRef = React.useRef<number | null>(null);

  const resetLiveBatches = React.useCallback(() => {
    trafficBatchRef.current = [];
    if (trafficFlushTimerRef.current !== null) {
      window.clearTimeout(trafficFlushTimerRef.current);
      trafficFlushTimerRef.current = null;
    }
    wsBatchRef.current = [];
    if (wsFlushTimerRef.current !== null) {
      window.clearTimeout(wsFlushTimerRef.current);
      wsFlushTimerRef.current = null;
    }
    tcpBatchRef.current = [];
    if (tcpFlushTimerRef.current !== null) {
      window.clearTimeout(tcpFlushTimerRef.current);
      tcpFlushTimerRef.current = null;
    }
  }, []);

  React.useEffect(() => {
    resetLiveBatches();
    void refreshAll();
    let disposed = false;
    const unsubs: Array<() => void> = [];
    const register = (p: Promise<() => void>) => {
      void p.then((fn) => {
        if (disposed) {
          fn();
        } else {
          unsubs.push(fn);
        }
      });
    };

    const flushTrafficBatch = () => {
      trafficFlushTimerRef.current = null;
      if (disposed || trafficBatchRef.current.length === 0) return;
      const incomingRaw = trafficBatchRef.current.reverse();
      trafficBatchRef.current = [];
      const seen = new Set<number>();
      const dedupIncoming: HttpEntry[] = [];
      let addedCount = 0;
      for (const item of incomingRaw) {
        if (!seen.has(item.id)) {
          seen.add(item.id);
          dedupIncoming.push(item);
          if (!knownEntryIdsRef.current.has(item.id)) {
            knownEntryIdsRef.current.add(item.id);
            addedCount += 1;
          } else {
            // Existing entry updated (e.g., eBPF response arrived or PID backfilled) -> invalidate cached detail!
            invalidateEntryDetail(item.id);
          }
        }
      }
      setEntries((prev) => {
        const filteredPrev = prev.filter((e) => !seen.has(e.id));
        const merged = [...dedupIncoming, ...filteredPrev];
        return merged.length > MAX_FRONTEND_HTTP_ENTRIES
          ? merged.slice(0, MAX_FRONTEND_HTTP_ENTRIES)
          : merged;
      });
      if (addedCount > 0) {
        setProjectSession((prev) =>
          prev ? { ...prev, dirty: true, entryCount: prev.entryCount + addedCount } : prev,
        );
        // Verified recovery auto-clear: dismiss browser cert-rejection banner ONLY once
        // the rejected browser itself delivers a real HTTP response.
        setBrowserTlsRejection((rej) => {
          if (!rej) return null;
          const recovered = dedupIncoming.some((e) => {
            if (!e.statusCode || e.statusCode <= 0) return false;
            if (rej.clientPid != null && e.clientPid != null) {
              return e.clientPid === rej.clientPid;
            }
            if (rej.clientProcess && e.clientProcess) {
              return e.clientProcess.toLowerCase() === rej.clientProcess.toLowerCase();
            }
            return false;
          });
          return recovered ? null : rej;
        });
      }
    };

    const flushWsBatch = () => {
      wsFlushTimerRef.current = null;
      if (disposed || wsBatchRef.current.length === 0) return;
      const incoming = wsBatchRef.current.reverse();
      const addedCount = incoming.length;
      wsBatchRef.current = [];
      setWsFrames((prev) => {
        const merged = [...incoming, ...prev];
        return merged.length > MAX_FRONTEND_WS_FRAMES
          ? merged.slice(0, MAX_FRONTEND_WS_FRAMES)
          : merged;
      });
      setProjectSession((prev) =>
        prev ? { ...prev, dirty: true, wsCount: prev.wsCount + addedCount } : prev,
      );
    };

    const flushTcpBatch = () => {
      tcpFlushTimerRef.current = null;
      if (disposed || tcpBatchRef.current.length === 0) return;
      const incoming = tcpBatchRef.current;
      tcpBatchRef.current = [];
      setTcpPackets((prev) => [...prev, ...incoming].slice(-2000));
    };

    register(
      listenEvent<HttpEntry>("traffic-added", (entry) => {
        if (disposed) return;
        trafficBatchRef.current.push(entry);
        if (trafficFlushTimerRef.current === null) {
          trafficFlushTimerRef.current = window.setTimeout(flushTrafficBatch, 80);
        }
      }),
    );

    register(
      listenEvent<WsFrameItem>("ws-added", (frame) => {
        if (disposed) return;
        wsBatchRef.current.push(frame);
        if (wsFlushTimerRef.current === null) {
          wsFlushTimerRef.current = window.setTimeout(flushWsBatch, 100);
        }
      }),
    );

    register(
      listenEvent<InterceptItem[]>("intercept-updated", (queue) => {
        if (!disposed) setInterceptQueue(queue);
      }),
    );

    register(
      listenEvent<AlertItem>("alert-added", (alert) => {
        if (!disposed) setAlerts((prev) => [alert, ...prev]);
      }),
    );

    register(
      listenEvent<ProxyStatusDto>("proxy-status-changed", (st) => {
        if (!disposed) setProxyStatus(st);
      }),
    );

    register(
      listenEvent<McpStatusDto>("mcp-status-changed", (st) => {
        if (!disposed) setMcpStatus(st);
      }),
    );

    register(
      listenEvent<TunStatusDto>("tun-status-changed", (st) => {
        if (!disposed) setTunStatus(st);
      }),
    );

    register(
      listenEvent<BrowserTlsRejectionEvent>("browser-tls-rejected", (ev) => {
        if (!disposed) setBrowserTlsRejection(ev);
      }),
    );

    register(
      listenEvent<McpLogEntryDto>("mcp-log-added", (entry) => {
        if (!disposed) setMcpLogs((prev) => [...prev, entry].slice(-500));
      }),
    );

    register(
      listenEvent<McpSendToRepeaterEvent>("mcp-send-to-repeater", (ev) => {
        if (disposed) return;
        repSeq.current += 1;
        const id = `rep-${repSeq.current}`;
        setRepeaterTabs((prev) => [
          ...prev,
          {
            id,
            title: ev.title?.trim() || `MCP ${repSeq.current}`,
            host: normalizeHostName(ev.host),
            port: ev.port || (ev.secure ? 443 : 80),
            secure: ev.secure,
            http2: Boolean(ev.http2),
            requestRaw: ev.requestRaw,
            responseRaw: "",
            notes: "Created by MCP client",
            statusLine: "Loaded from MCP send_to_repeater",
            history: [],
            historyIdx: -1,
          },
        ]);
        setActiveRepId(id);
        setUnreadTools((prev) => ({ ...prev, repeater: true }));
      }),
    );

    register(
      listenEvent<McpSendToIntruderEvent>("mcp-send-to-intruder", (ev) => {
        if (disposed) return;
        intSeq.current += 1;
        const id = `int-${intSeq.current}`;
        setIntruderTabs((prev) => [
          ...prev,
          {
            id,
            title: ev.title?.trim() || `MCP ${intSeq.current}`,
            attackType: (ev.attackType as IntruderTabModel["attackType"]) || "Sniper",
            target: ev.target,
            updateHostHeader: true,
            markedRequest: ev.markedRequest,
            payloads: Array.isArray(ev.payloads) ? ev.payloads : [],
            threads: 8,
            delayMs: 0,
            http2: false,
            grepRegex: "",
          },
        ]);
        setActiveIntId(id);
        setUnreadTools((prev) => ({ ...prev, intruder: true }));
      }),
    );

    register(
      listenEvent<Record<string, unknown>>("mcp-state-changed", () => {
        if (!disposed) {
          resetLiveBatches();
          void refreshAll();
        }
      }),
    );

    register(
      listenEvent<TcpPacketDto>("tcp-packet-added", (pkt) => {
        if (disposed) return;
        tcpBatchRef.current.push(pkt);
        if (tcpFlushTimerRef.current === null) {
          tcpFlushTimerRef.current = window.setTimeout(flushTcpBatch, 100);
        }
      }),
    );

    register(
      listenEvent<TcpStatusDto>("tcp-status-changed", (st) => {
        if (!disposed) setTcpStatus(st);
      }),
    );

    register(
      listenEvent<TcpCodecConfigDto>("tcp-codec-changed", (cfg) => {
        if (!disposed) setTcpCodec(cfg);
      }),
    );

    register(
      listenEvent<TcpPacketDto[]>("tcp-history-updated", (all) => {
        if (!disposed) {
          tcpBatchRef.current = [];
          setTcpPackets(all);
        }
      }),
    );

    register(
      listenEvent<TcpListenerDto[]>("tcp-listeners-updated", (all) => {
        if (!disposed) setTcpListeners(all);
      }),
    );

    const timer = window.setInterval(() => {
      void backend.memoryStats().then((m) => {
        if (!disposed) setMemory(m);
      });
    }, 3000);

    return () => {
      disposed = true;
      resetLiveBatches();
      for (const unsub of unsubs) {
        try {
          unsub();
        } catch {
          // ignore
        }
      }
      window.clearInterval(timer);
    };
  }, [refreshAll, resetLiveBatches]);

  const selectTool = (tool: ToolId) => {
    setActiveTool(tool);
    setUnreadTools((prev) => ({ ...prev, [tool]: false }));
  };

  const openSettings = (page = "tools.proxy") => {
    setSettingsPage(page);
    setSettingsOpen(true);
  };

  const pushAlert = React.useCallback((source: string, message: string) => {
    setAlerts((prev) => [
      { id: Date.now() + Math.random(), time: new Date().toLocaleTimeString(), source, message },
      ...prev,
    ]);
  }, []);

  const handleMobileNotifyError = React.useCallback(
    (msg: string) => pushAlert("mobile", msg),
    [pushAlert],
  );

  const handleCaptureNotifyError = React.useCallback(
    (msg: string) => pushAlert("proxy", msg),
    [pushAlert],
  );

  const startMobileCapture = React.useCallback(
    async (devId: string, skipTunStart = false): Promise<string> => {
      const gen = ++captureTransitionGenRef.current;
      setMobileHeaderState((prev) => ({ ...prev, busy: true }));
      try {
        // 1. Ensure transparent TUN capture covers mobile traffic (proxy-free path).
        if (!skipTunStart) {
          if (!tunStatus.running) {
            if (!tunStatus.installed) {
              const msg = "TUN is not installed yet. Enable/install TUN from the header first.";
              pushAlert("mobile", msg);
              return msg;
            }
            const nextTun = await backend.tunStart("mobile");
            if (gen !== captureTransitionGenRef.current) return "";
            setTunStatus(nextTun);
          } else if (tunStatus.captureScope === "host") {
            // Promote PC -> All so existing PC capture is preserved!
            const nextTun = await backend.tunSetCaptureScope("all");
            if (gen !== captureTransitionGenRef.current) return "";
            setTunStatus(nextTun);
          }
        }

        // 2. Delegate atomic CA + dedicated firewall + socket tracker + owned eBPF probe to Rust.
        const session = await backend.mobileStartCapture(devId);
        if (gen !== captureTransitionGenRef.current) {
          // Superseded by a newer transition (e.g., switched back to PC): roll back!
          void backend.mobileStopCapture(devId).catch(() => {});
          return "";
        }

        await refreshMobileHeaderState();
        setMobileRefreshNonce((n) => n + 1);

        const parts: string[] = [];
        parts.push(
          session.caStatus === "verified"
            ? t("mobile.quickStartProxyCaOk")
            : `${t("mobile.quickStartProxyPartial")} (${session.caStatus})`,
        );
        if (session.ebpfStatus === "running") {
          parts.push(t("mobile.quickStartEbpfOk"));
        } else if (session.ebpfStatus === "error") {
          parts.push(t("mobile.quickStartEbpfFail"));
        } else {
          parts.push(t("mobile.quickStartEbpfSkipped"));
        }
        parts.push(t("mobile.quickStartReopenHint"));
        return parts.join(" · ");
      } finally {
        if (gen === captureTransitionGenRef.current) {
          setMobileHeaderState((prev) => ({ ...prev, busy: false }));
        }
      }
    },
    [tunStatus.running, tunStatus.installed, tunStatus.captureScope, setTunStatus, refreshMobileHeaderState, pushAlert, t],
  );

  const stopMobileCapture = React.useCallback(
    async (devId: string, adjustTunScope = true): Promise<string> => {
      const gen = ++captureTransitionGenRef.current;
      setMobileHeaderState((prev) => ({ ...prev, busy: true }));
      try {
        await backend.mobileStopCapture(devId);
        if (adjustTunScope && gen === captureTransitionGenRef.current) {
          if (tunStatus.running && tunStatus.captureScope === "all") {
            const nextTun = await backend.tunSetCaptureScope("host");
            setTunStatus(nextTun);
          } else if (tunStatus.running && tunStatus.captureScope === "mobile") {
            const nextTun = await backend.tunStop();
            setTunStatus(nextTun);
          }
        }
        setTrafficFilter((prev) =>
          prev?.mode === "pid" && prev.scope === "mobile" ? null : prev,
        );
        await refreshMobileHeaderState();
        setMobileRefreshNonce((n) => n + 1);
        return t("mobile.quickStopDone");
      } finally {
        if (gen === captureTransitionGenRef.current) {
          setMobileHeaderState((prev) => ({ ...prev, busy: false }));
        }
      }
    },
    [tunStatus.running, tunStatus.captureScope, setTunStatus, refreshMobileHeaderState, t],
  );

  const handleToggleMobileCapture = React.useCallback(async () => {
    const devId = mobileHeaderState.runningDeviceId;
    if (!devId) {
      setActiveTool("mobile");
      return;
    }
    try {
      if (mobileHeaderState.captureActive) {
        await stopMobileCapture(devId);
      } else {
        await startMobileCapture(devId);
      }
    } catch (err) {
      pushAlert("mobile", err instanceof Error ? err.message : String(err));
    }
  }, [mobileHeaderState.runningDeviceId, mobileHeaderState.captureActive, startMobileCapture, stopMobileCapture, pushAlert]);

  const handleTunStatusChange = React.useCallback(
    (next: TunStatusDto) => {
      const wasRunning = tunStatus.running;
      setTunStatus(next);
      // Switching back to Proxy mode: clean up hidden filters & deactivate mobile capture rules.
      if (wasRunning && !next.running) {
        setTrafficFilter(null);
        if (mobileHeaderState.captureActive && mobileHeaderState.runningDeviceId) {
          const devId = mobileHeaderState.runningDeviceId;
          void stopMobileCapture(devId, false).catch(() => {});
        }
        return;
      }
      // Automatically ensure Android emulator CA is installed (proxy-free) when TUN turns ON for All/Mobile.
      if (
        !wasRunning &&
        next.running &&
        next.captureScope !== "host" &&
        mobileHeaderState.runningDeviceId &&
        !mobileHeaderState.caInstalled
      ) {
        const devId = mobileHeaderState.runningDeviceId;
        void backend
          .mobileConfigureNetwork(devId, proxyStatus.port || null, true, true)
          .then(() => {
            void refreshMobileHeaderState();
            setMobileRefreshNonce((n) => n + 1);
            pushAlert("mobile", "TUN enabled — synced Android CA trust store automatically (no proxy)");
          })
          .catch(() => {});
      }
    },
    [
      tunStatus.running,
      setTunStatus,
      mobileHeaderState.captureActive,
      mobileHeaderState.runningDeviceId,
      mobileHeaderState.caInstalled,
      proxyStatus.port,
      stopMobileCapture,
      refreshMobileHeaderState,
      pushAlert,
    ],
  );

  const handleTrustOsCa = React.useCallback(async () => {
    try {
      const next = await backend.mcpSetOsCaTrust(true);
      setMcpStatus(next);
    } catch (err) {
      pushAlert("proxy", err instanceof Error ? err.message : String(err));
    }
  }, [pushAlert]);

  const handleReapplyOsCaTrust = React.useCallback(async () => {
    if (reapplyingCaTrust) return;
    setReapplyingCaTrust(true);
    try {
      const next = await backend.mcpReapplyOsCaTrust();
      setMcpStatus(next);
      pushAlert("proxy", t("header.browserTlsReappliedNotice"));
    } catch (err) {
      pushAlert("proxy", err instanceof Error ? err.message : String(err));
    } finally {
      setReapplyingCaTrust(false);
    }
  }, [reapplyingCaTrust, pushAlert, t]);

  const handleSelectTunTarget = React.useCallback(
    async (target: TunCaptureScope) => {
      const nextTun = tunStatus.running
        ? await backend.tunSetCaptureScope(target)
        : await backend.tunStart(target);
      setTunStatus(nextTun);

      const devId = mobileHeaderState.runningDeviceId;
      if (target === "host") {
        setTrafficFilter((prev) =>
          prev?.mode === "mobile" || (prev?.mode === "pid" && prev.scope === "mobile")
            ? null
            : prev,
        );
        if (devId && mobileHeaderState.captureActive) {
          await stopMobileCapture(devId, false).catch(() => {});
        } else {
          // Cancel any in-flight mobile start transition cleanly!
          captureTransitionGenRef.current += 1;
          setMobileHeaderState((prev) => ({ ...prev, busy: false }));
        }
      } else if (target === "mobile") {
        setTrafficFilter((prev) =>
          prev?.mode === "pid" && prev.scope === "host" ? null : prev,
        );
        if (devId && !mobileHeaderState.captureActive) {
          await startMobileCapture(devId, true).catch((err) =>
            pushAlert("mobile", err instanceof Error ? err.message : String(err)),
          );
        }
      } else if (target === "all") {
        if (devId && !mobileHeaderState.captureActive) {
          await startMobileCapture(devId, true).catch((err) =>
            pushAlert("mobile", err instanceof Error ? err.message : String(err)),
          );
        } else if (devId && !mobileHeaderState.caInstalled) {
          await backend
            .mobileConfigureNetwork(devId, null, true, true)
            .then(() => {
              void refreshMobileHeaderState();
              setMobileRefreshNonce((n) => n + 1);
            })
            .catch(() => {});
        }
      }
    },
    [
      tunStatus.running,
      setTunStatus,
      mobileHeaderState.runningDeviceId,
      mobileHeaderState.captureActive,
      mobileHeaderState.caInstalled,
      startMobileCapture,
      stopMobileCapture,
      refreshMobileHeaderState,
      pushAlert,
    ],
  );

  const handleReinstallMobileCa = React.useCallback(
    (devId: string) => {
      setMobileHeaderState((prev) => ({ ...prev, busy: true }));
      void backend
        .mobileConfigureNetwork(devId, null, true, true)
        .then((rep) => {
          void refreshMobileHeaderState();
          setMobileRefreshNonce((n) => n + 1);
          const caStatus = rep.caReport?.status ?? (rep.systemCaInstalled ? "verified" : "failed");
          pushAlert(
            "mobile",
            caStatus === "verified"
              ? "Android CA trust store verified (proxy-free)"
              : `Android CA install status: ${caStatus}`,
          );
        })
        .catch((err) => {
          setMobileHeaderState((prev) => ({ ...prev, busy: false }));
          pushAlert("mobile", err instanceof Error ? err.message : String(err));
        });
    },
    [refreshMobileHeaderState, pushAlert],
  );

  const handleToggleMobilePower = React.useCallback(() => {
    const devId = mobileHeaderState.runningDeviceId;
    if (devId) {
      if (mobileHeaderState.runningDeviceIsEmulator === false) return;
      setMobileHeaderState((prev) => ({ ...prev, busy: true }));
      void backend
        .mobileStopEmulator(devId)
        .then(() => {
          void refreshMobileHeaderState();
          setMobileRefreshNonce((n) => n + 1);
        })
        .catch((err) => {
          setMobileHeaderState((prev) => ({ ...prev, busy: false }));
          pushAlert("mobile", err instanceof Error ? err.message : String(err));
        });
      return;
    }
    const avdName =
      (selectedMobileDeviceId?.startsWith("avd:") ? selectedMobileDeviceId.slice(4) : null) ||
      mobileHeaderState.firstStoppedAvdName;
    if (!avdName) {
      setActiveTool("mobile");
      return;
    }
    setMobileHeaderState((prev) => ({ ...prev, busy: true }));
    void backend
      .mobileLaunchEmulator({
        avdName,
        proxyPort: null,
        headless: false,
        writableSystem: true,
        waitBoot: false,
      })
      .then(() => {
        void refreshMobileHeaderState();
        setMobileRefreshNonce((n) => n + 1);
      })
      .catch((err) => {
        setMobileHeaderState((prev) => ({ ...prev, busy: false }));
        pushAlert("mobile", err instanceof Error ? err.message : String(err));
      });
  }, [
    mobileHeaderState.runningDeviceId,
    mobileHeaderState.runningDeviceIsEmulator,
    mobileHeaderState.firstStoppedAvdName,
    selectedMobileDeviceId,
    refreshMobileHeaderState,
    pushAlert,
  ]);

  const handleToggleMobileQuicFallback = React.useCallback(
    (enabled: boolean) => {
      const devId = mobileHeaderState.runningDeviceId;
      if (!devId) return;
      setMobileHeaderState((prev) => ({ ...prev, quicFallback: enabled, busy: true }));
      void backend
        .mobileSetQuicFallback(devId, enabled)
        .then((ok) => {
          setMobileHeaderState((prev) => ({ ...prev, quicFallback: ok, busy: false }));
        })
        .catch((err) => {
          setMobileHeaderState((prev) => ({ ...prev, quicFallback: !enabled, busy: false }));
          pushAlert("mobile", err instanceof Error ? err.message : String(err));
        });
    },
    [mobileHeaderState.runningDeviceId, pushAlert],
  );

  const handleStartTunFromMobile = React.useCallback(() => {
    void backend
      .tunStart()
      .then((next) => handleTunStatusChange(next))
      .catch((err) => pushAlert("mobile", err instanceof Error ? err.message : String(err)));
  }, [handleTunStatusChange, pushAlert]);

  const handleProjectOpened = React.useCallback(
    (result: ProjectOpenResultDto) => {
      resetLiveBatches();
      clearEntryDetailCache();
      noteProject.current += 1;
      setOrganizerItems([]);
      activate(result);
      applyWorkspaceSnapshot(result.workspaceState);
      void refreshAll();
      pushAlert(
        "project",
        result.session.mode === "temporary"
          ? "Started temporary in-memory session"
          : `Opened project ${result.session.name} (${result.session.filePath ?? ""})`,
      );
    },
    [activate, applyWorkspaceSnapshot, refreshAll, pushAlert, resetLiveBatches],
  );

  const persistence = useProjectPersistence({
    ready: sessionReady,
    epoch: projectEpoch,
    session: projectSession,
    snapshot: buildWorkspaceSnapshot,
    setSession: setProjectSession,
    setRecents: setRecentProjects,
    opened: handleProjectOpened,
    notify: pushAlert,
  });
  const { save: handleSaveProject, saving: savingProject, changeSaveAs: setSaveAsOpen } = persistence;
  useProjectShortcuts(sessionReady, handleSaveProject, setSaveAsOpen);

  const handleOpenRecentProject = (filePath: string) => {
    const autoSave = recentProjects.find(item => item.filePath === filePath)?.autoSave ?? false;
    return persistence.open(() => backend.projectOpenDisk(filePath, autoSave, false)).catch(persistence.showError);
  };

  const markOrganizerEdited = () => {
    setProjectSession(prev => prev ? { ...prev, dirty: true } : prev);
  };

  const handleOpenProjectSwitcher = () => setProjectSwitcherOpen(true);

  const handleLaunchBrowser = async () => {
    const err = await backend.launchBrowser();
    if (err) pushAlert("browser", err);
    else pushAlert("browser", `Launched Chromium routed through ${proxyStatus.address}`);
  };

  const handleToggleIntercept = async (enabled: boolean) => {
    const next = await backend.setIntercept(enabled);
    setProxyStatus(next);
    if (!enabled) setInterceptQueue([]);
  };

  const handleResolveIntercept = async (
    id: number,
    action: "forward" | "drop",
    editedRaw?: string,
  ) => {
    await backend.resolveIntercept(id, action, editedRaw);
    setInterceptQueue((prev) => prev.filter((item) => item.id !== id));
  };

  const handleResolveAllIntercept = async (action: "forward" | "drop") => {
    await backend.resolveAllIntercept(action);
    setInterceptQueue([]);
  };

  const handleUpdateNote = React.useCallback((id: number, notes: string) => {
    setEntries((prev) => prev.map((e) => (e.id === id ? { ...e, notes } : e)));
    void backend.updateEntryNote(id, notes).catch(() => {});
    setProjectSession((prev) => (prev && prev.mode === "disk" ? { ...prev, dirty: true } : prev));
  }, []);

  const handleSetEntryHighlight = React.useCallback(
    (id: number, color: HighlightColor | null) => {
      setEntries((prev) => prev.map((e) => (e.id === id ? { ...e, highlight: color } : e)));
      void backend.updateEntryHighlight(id, color).catch(() => {});
      setProjectSession((prev) => (prev && prev.mode === "disk" ? { ...prev, dirty: true } : prev));
      pushAlert(
        "proxy",
        color ? `Highlighted item #${id} (${color})` : `Cleared highlight on item #${id}`,
      );
    },
    [pushAlert],
  );

  const handleDeleteProxyItem = React.useCallback(
    (id: number) => {
      knownEntryIdsRef.current.delete(id);
      setEntries((prev) => prev.filter((e) => e.id !== id));
      void backend.deleteProxyItem(id).catch(() => {});
      setProjectSession((prev) => (prev && prev.mode === "disk" ? { ...prev, dirty: true } : prev));
      pushAlert("proxy", `Deleted item #${id} from HTTP history`);
    },
    [pushAlert],
  );

  const handleIgnoreNoiseHost = React.useCallback(
    (entry: HttpEntry) => {
      const cleanHost = extractCleanHost(entry.host);
      if (!cleanHost) return;
      const lower = cleanHost.toLowerCase();
      void backend.addBrowserNoiseHost(cleanHost).catch(() => {});
      const matchingIds = entriesRef.current
        .filter((item) => extractCleanHost(item.host).toLowerCase() === lower)
        .map((item) => item.id);
      for (const id of matchingIds) {
        knownEntryIdsRef.current.delete(id);
        void backend.deleteProxyItem(id).catch(() => {});
      }
      setEntries((prev) =>
        prev.filter((item) => extractCleanHost(item.host).toLowerCase() !== lower),
      );
      if (matchingIds.length > 0) {
        setProjectSession((prev) =>
          prev && prev.mode === "disk" ? { ...prev, dirty: true } : prev,
        );
      }
      pushAlert("proxy", t("proxy.ignoredNoiseHostFeedback", { host: cleanHost }));
    },
    [pushAlert, t],
  );

  const handleUpdateWsNote = React.useCallback((id: number, notes: string) => {
    setWsFrames((prev) => prev.map((f) => (f.id === id ? { ...f, notes } : f)));
  }, []);

  const handleClearHistory = () => {
    resetLiveBatches();
    clearEntryDetailCache();
    knownEntryIdsRef.current.clear();
    setEntries([]);
    void backend.clearHistory();
    pushAlert("proxy", "Cleared HTTP history and Logger buffer");
  };

  const handleSaveScope = React.useCallback((rules: ScopeRuleDto[]) => {
    setScopeRules(rules);
    setScopeRevision((n) => n + 1);
    void backend.saveScope(rules);
  }, []);

  const getEntryById = React.useCallback(
    (id: number): HttpEntry | undefined => entriesRef.current.find((e) => e.id === id),
    [],
  );

  const makeContextActionsFromExchange = React.useCallback(
    (entry: MinimalExchange): MessageContextActions => {
      const hostName = normalizeHostName(entry.host);
      const hostUrl = normalizeHostUrl(entry.host, entry.secure);
      const resolveRaw = async (): Promise<{
        requestRaw: string;
        responseRaw: string;
        protocol: string;
      }> => {
        if (entry.requestRaw || entry.responseRaw || !entry.id || !isTauri()) {
          return {
            requestRaw: entry.requestRaw,
            responseRaw: entry.responseRaw,
            protocol: entry.protocol,
          };
        }
        const detail = await fetchEntryDetail(entry.id);
        return {
          requestRaw: detail?.requestRaw ?? entry.requestRaw,
          responseRaw: detail?.responseRaw ?? entry.responseRaw,
          protocol: detail?.protocol ?? entry.protocol,
        };
      };
      const parsedLine = parseFirstLine(entry.requestRaw);
      const method = entry.method || parsedLine.method;
      const url = entry.url || parsedLine.url;
      const labelPrefix = entry.id ? `#${entry.id}` : "Item";

      return {
        host: hostUrl,
        onSendToRepeater: () => {
          void resolveRaw().then(({ requestRaw, responseRaw, protocol }) => {
            repSeq.current += 1;
            const id = `rep-${repSeq.current}`;
            const tab: RepeaterTabModel = {
              id,
              title: String(repSeq.current),
              host: hostName,
              port: entry.port,
              secure: entry.secure,
              http2: protocol.includes("2"),
              requestRaw,
              responseRaw,
              notes: entry.notes,
              statusLine: entry.id ? `Loaded from #${entry.id}` : "Loaded into Repeater",
              history: [],
              historyIdx: -1,
            };
            setRepeaterTabs((prev) => [...prev, tab]);
            setActiveRepId(id);
            setUnreadTools((prev) => ({ ...prev, repeater: activeToolRef.current !== "repeater" }));
          });
        },
        onSendToIntruder: () => {
          void resolveRaw().then(({ requestRaw, protocol }) => {
            intSeq.current += 1;
            const id = `int-${intSeq.current}`;
            setIntruderTabs((prev) => [
              ...prev,
              {
                id,
                title: String(intSeq.current),
                attackType: "Sniper",
                target: buildIntruderTargetUrl(entry.host, entry.port, entry.secure),
                updateHostHeader: true,
                markedRequest: requestRaw,
                payloads: [],
                threads: 8,
                delayMs: 0,
                http2: protocol.includes("2"),
                grepRegex: "",
              },
            ]);
            setActiveIntId(id);
            setUnreadTools((prev) => ({ ...prev, intruder: activeToolRef.current !== "intruder" }));
          });
        },
        onSendToSequencer: () => {
          void resolveRaw().then(({ requestRaw, responseRaw }) => {
            const p = parseFirstLine(requestRaw);
            seqReqCounter.current += 1;
            const id = `seq-${seqReqCounter.current}`;
            setSequencerRequests((prev) => [
              ...prev,
              {
                id,
                host: hostName,
                port: entry.port,
                secure: entry.secure,
                method: entry.method || p.method,
                url: entry.url || p.url,
                rawRequest: requestRaw,
                responseRaw: responseRaw || undefined,
              },
            ]);
            setUnreadTools((prev) => ({ ...prev, sequencer: activeToolRef.current !== "sequencer" }));
          });
        },
        onSendToDecoder: (text) => {
          decSeq.current += 1;
          const id = `dec-${decSeq.current}`;
          setDecoderTabs((prev) => [
            ...prev,
            { id, title: String(decSeq.current), input: text, steps: [] },
          ]);
          setActiveDecId(id);
          setUnreadTools((prev) => ({ ...prev, decoder: activeToolRef.current !== "decoder" }));
        },
        onSendToComparer: (text) => {
          cmpSeq.current += 1;
          setComparerItems((prev) => [
            ...prev,
            { id: cmpSeq.current, label: `${labelPrefix} ${method} ${url}`, data: text },
          ]);
          setUnreadTools((prev) => ({ ...prev, comparer: activeToolRef.current !== "comparer" }));
        },
        onSendToOrganizer: () => {
          void resolveRaw().then(({ requestRaw, responseRaw }) => {
            const p = parseFirstLine(requestRaw);
            void backend
              .addOrganizer({
                collection: "Inbox",
                tool: entry.tool ?? activeToolRef.current,
                status: "New",
                host: hostUrl,
                method: entry.method || p.method,
                url: entry.url || p.url,
                statusCode: entry.statusCode ?? 0,
                length: entry.length ?? responseRaw.length,
                notes: entry.notes,
                requestRaw,
                responseRaw,
              })
              .then((added) => {
                markOrganizerEdited();
                setOrganizerItems((prev) => [added, ...prev]);
                setUnreadTools((prev) => ({ ...prev, organizer: activeToolRef.current !== "organizer" }));
              });
          });
        },
        onAddToScope: () => {
          const next: ScopeRuleDto[] = [
            ...scopeRulesRef.current,
            {
              id: `sc-${Date.now()}`,
              enabled: true,
              kind: "include",
              prefix: hostUrl,
              includeSubdomains: true,
            },
          ];
          setScopeRules(next);
          setScopeRevision((n) => n + 1);
          void backend.saveScope(next);
          pushAlert("scope", `Added ${hostUrl} to target scope`);
        },
      };
    },
    [pushAlert],
  );

  const makeContextActions = React.useCallback(
    (entry: HttpEntry): MessageContextActions => makeContextActionsFromExchange(entry),
    [makeContextActionsFromExchange],
  );

  const surfaceTrafficSignal = `${entries.length}:${entries[0]?.id ?? 0}|${wsFrames.length}:${wsFrames[0]?.id ?? 0}|${tcpPackets.length}:${tcpPackets[tcpPackets.length - 1]?.id ?? 0}|${scopeRevision}`;

  const makeOrganizerContextActions = (item: OrganizerItemDto): MessageContextActions => {
    const secure = !item.host.toLowerCase().startsWith("http://");
    const portMatch = item.host.match(/:(\d+)$/);
    const port = portMatch ? Number.parseInt(portMatch[1], 10) : secure ? 443 : 80;
    return makeContextActionsFromExchange({
      id: item.id,
      tool: item.tool,
      host: item.host,
      port,
      secure,
      method: item.method,
      url: item.url,
      statusCode: item.statusCode,
      length: item.length,
      protocol: "HTTP/1.1",
      requestRaw: item.requestRaw,
      responseRaw: item.responseRaw,
      notes: item.notes,
    });
  };

  if (!sessionReady) {
    return (
      <ProjectStartupScreen
        startupInfo={startupInfo}
        startupError={startupError}
        dark={dark}
        onToggleTheme={toggleTheme}
        onOpen={persistence.open}
        onRecentsChanged={setRecentProjects}
      />
    );
  }

  return (
    <>
      <WorkbenchShell
        onRequestClose={persistence.requestClose}
        activeTool={activeTool}
        onSelectTool={selectTool}
        proxyStatus={proxyStatus}
        captureStatus={mcpStatus}
        onCaptureStatusChange={setMcpStatus}
        tunStatus={tunStatus}
        onTunStatusChange={handleTunStatusChange}
        onSelectTunTarget={handleSelectTunTarget}
        onTrustOsCa={handleTrustOsCa}
        browserTlsRejection={browserTlsRejection}
        reapplyingCaTrust={reapplyingCaTrust}
        onReapplyOsCaTrust={handleReapplyOsCaTrust}
        onDismissBrowserTlsRejection={() => setBrowserTlsRejection(null)}
        onCaptureNotifyError={handleCaptureNotifyError}
        tcpRunning={tcpStatus.runningListeners > 0}
        udpRunning={udpRunningListeners > 0}
        mobileState={mobileHeaderState}
        onToggleMobileCapture={() => void handleToggleMobileCapture()}
        onReinstallMobileCa={handleReinstallMobileCa}
        onToggleMobilePower={handleToggleMobilePower}
        onToggleMobileQuicFallback={handleToggleMobileQuicFallback}
        trafficFilter={trafficFilter}
        trafficProcesses={trafficProcesses}
        mobileTrafficCount={mobileEntries.length}
        onTrackMobileOnly={handleTrackMobileOnly}
        onTrackProcess={handleTrackProcess}
        onToggleTrackChildren={handleToggleTrackChildren}
        onClearTrafficFilter={handleClearTrafficFilter}
        mcpRunning={mcpStatus.running}
        memory={memory}
        alerts={alerts}
        issues={issues}
        unreadTools={unreadTools}
        dark={dark}
        onToggleTheme={toggleTheme}
        onLaunchBrowser={handleLaunchBrowser}
        onOpenSettings={openSettings}
        projectSession={projectSession}
        recentProjects={recentProjects}
        savingProject={savingProject}
        onSaveProject={() => void handleSaveProject()}
        onOpenSaveAs={() => setSaveAsOpen(true)}
        onOpenProjectSwitcher={handleOpenProjectSwitcher}
        onOpenRecentProject={(fp) => void handleOpenRecentProject(fp)}
        drawer={bottomDrawer}
        onDrawerChange={setBottomDrawer}
        onClearAlerts={() => setAlerts([])}
      >
        {activeTool === "proxy" && (
          <ProxyView
            key={`proxy-${projectEpoch}`}
            entries={entries}
            interceptQueue={interceptQueue}
            wsFrames={wsFrames}
            matchReplaceRules={matchReplaceRules}
            proxyStatus={proxyStatus}
            onToggleIntercept={handleToggleIntercept}
            onResolveIntercept={handleResolveIntercept}
            onResolveAllIntercept={handleResolveAllIntercept}
            onLaunchBrowser={handleLaunchBrowser}
            onOpenSettings={openSettings}
            onSaveMatchReplace={(rules) => {
              setMatchReplaceRules(rules);
              void backend.saveMatchReplace(rules);
            }}
            onUpdateNote={handleUpdateNote}
            onSetHighlight={handleSetEntryHighlight}
            onDeleteItem={handleDeleteProxyItem}
            onIgnoreNoiseHost={handleIgnoreNoiseHost}
            onUpdateWsNote={handleUpdateWsNote}
            onClearHistory={handleClearHistory}
            onAlert={pushAlert}
            makeContextActions={makeContextActions}
            onJumpToMobile={() => selectTool("mobile")}
            jumpRequest={proxyJumpRequest}
            trackedPids={trackedPidSet}
            globalMobileOnly={globalMobileOnly}
            globalHostOnly={globalHostOnly}
          />
        )}

        {activeTool === "udp" && (
          <UdpView
            key={projectEpoch}
            certificateTrusted={mcpStatus.osCaTrustSupported ? mcpStatus.caTrustedInOs : undefined}
            status={tunStatus}
            onStatusChange={handleTunStatusChange}
            trackedPids={trackedPidSet}
            mobileOnly={globalMobileOnly}
          />
        )}
        {activeTool === "mobile" && (
          <MobileView
            proxyPort={proxyStatus.port}
            mobileTrafficCount={mobileEntries.length}
            trackedMobilePids={trackedMobilePids}
            trackedMobileLabel={trackedMobileLabel}
            onClearMobileFilter={handleClearTrafficFilter}
            selectedDeviceId={selectedMobileDeviceId}
            onSelectDeviceId={setSelectedMobileDeviceId}
            tunRunning={tunStatus.running}
            tunInstalled={tunStatus.installed}
            tunCaptureScope={tunStatus.running ? tunStatus.captureScope : undefined}
            onStartTun={tunStatus.supported && tunStatus.installed ? handleStartTunFromMobile : undefined}
            onStartMobileCapture={startMobileCapture}
            onStopMobileCapture={stopMobileCapture}
            onActivateMobileFilter={handleTrackMobileOnly}
            refreshNonce={mobileRefreshNonce}
            onMobileStateSync={handleMobileStateSync}
            onOpenProxyHistory={(opts) => {
              if (opts?.mobileOnly && tunStatus.running && tunStatus.captureScope !== "host") {
                handleTrackMobileOnly();
              }
              setProxyJumpRequest({
                entryId: opts?.entryId,
                nonce: Date.now(),
              });
              selectTool("proxy");
            }}
            onOpenTcpHistory={(opts) => {
              setTcpJumpRequest({
                packetId: opts?.packetId,
                nonce: Date.now(),
              });
              selectTool("tcp");
            }}
            onJumpToTool={selectTool}
            onNotifyError={handleMobileNotifyError}
          />
        )}
        {activeTool === "tcp" && (
          <TcpView
            certificateTrusted={mcpStatus.osCaTrustSupported ? mcpStatus.caTrustedInOs : undefined}
            status={tcpStatus}
            listeners={tcpListeners}
            packets={tcpPackets}
            codec={tcpCodec}
            profiles={tcpCodecProfiles}
            onStatusChange={setTcpStatus}
            onListenersChange={setTcpListeners}
            onPacketsChange={setTcpPackets}
            onPacketsCleared={() => setTcpPackets([])}
            onCodecChange={setTcpCodec}
            onProfilesChange={setTcpCodecProfiles}
            tunStatus={tunStatus}
            onTunStatusChange={handleTunStatusChange}
            onNotifyError={(msg) => pushAlert("tcp", msg)}
            trackedPids={trackedPidSet}
            mobileOnly={globalMobileOnly}
            hostOnly={globalHostOnly}
            jumpRequest={tcpJumpRequest}
          />
        )}

        {activeTool === "repeater" && (
          <RepeaterView
            tabs={repeaterTabs}
            activeId={activeRepId}
            onSelectTab={setActiveRepId}
            onAddTab={() => {
              repSeq.current += 1;
              const id = `rep-${repSeq.current}`;
              setRepeaterTabs((prev) => [
                ...prev,
                {
                  id,
                  title: String(repSeq.current),
                  host: "",
                  port: 443,
                  secure: true,
                  http2: false,
                  requestRaw: "GET / HTTP/1.1\r\nHost: \r\n\r\n",
                  responseRaw: "",
                  notes: "",
                  statusLine: "Ready",
                  history: [],
                  historyIdx: -1,
                },
              ]);
              setActiveRepId(id);
            }}
            onCloseTab={(id) => {
              setRepeaterTabs((prev) => {
                const next = prev.filter((t) => t.id !== id);
                if (activeRepId === id && next[0]) setActiveRepId(next[0].id);
                return next;
              });
            }}
            onUpdateTab={(id, patch) => {
              setRepeaterTabs((prev) =>
                prev.map((t) => (t.id === id ? { ...t, ...patch } : t)),
              );
            }}
            makeContextActions={(ex) => makeContextActionsFromExchange(ex)}
            onOpenSettings={openSettings}
          />
        )}

        {activeTool === "target" && (
          <TargetView
            surfaceTrafficSignal={surfaceTrafficSignal}
            getEntryById={getEntryById}
            scopeRules={scopeRules}
            onSaveScope={handleSaveScope}
            makeContextActions={makeContextActions}
          />
        )}

        {activeTool === "intruder" && (
          <IntruderView
            tabs={intruderTabs}
            activeId={activeIntId}
            onSelectTab={setActiveIntId}
            onAddTab={() => {
              intSeq.current += 1;
              const id = `int-${intSeq.current}`;
              setIntruderTabs((prev) => [
                ...prev,
                {
                  id,
                  title: String(intSeq.current),
                  attackType: "Sniper",
                  target: "http://127.0.0.1:8080",
                  updateHostHeader: true,
                  markedRequest: "GET /?p=§val§ HTTP/1.1\nHost: 127.0.0.1:8080\n\n",
                  payloads: [],
                  threads: 8,
                  delayMs: 0,
                  http2: false,
                  grepRegex: "",
                },
              ]);
              setActiveIntId(id);
            }}
            onCloseTab={(id) => {
              setIntruderTabs((prev) => {
                const next = prev.filter((t) => t.id !== id);
                if (activeIntId === id && next[0]) setActiveIntId(next[0].id);
                return next;
              });
            }}
            onUpdateTab={(id, patch) => {
              setIntruderTabs((prev) =>
                prev.map((t) => (t.id === id ? { ...t, ...patch } : t)),
              );
            }}
            makeContextActions={(ex) => makeContextActionsFromExchange(ex)}
            onOpenSettings={openSettings}
          />
        )}

        {activeTool === "decoder" && (
          <DecoderView
            tabs={decoderTabs}
            activeId={activeDecId}
            onSelectTab={setActiveDecId}
            onAddTab={() => {
              decSeq.current += 1;
              const id = `dec-${decSeq.current}`;
              setDecoderTabs((prev) => [
                ...prev,
                { id, title: String(decSeq.current), input: "", steps: [] },
              ]);
              setActiveDecId(id);
            }}
            onCloseTab={(id) => {
              setDecoderTabs((prev) => {
                const next = prev.filter((t) => t.id !== id);
                if (activeDecId === id && next[0]) setActiveDecId(next[0].id);
                return next;
              });
            }}
            onUpdateTab={(id, patch) => {
              setDecoderTabs((prev) =>
                prev.map((t) => (t.id === id ? { ...t, ...patch } : t)),
              );
            }}
            onOpenSettings={openSettings}
          />
        )}

        {activeTool === "comparer" && (
          <ComparerView
            key={projectEpoch}
            items={comparerItems}
            onAddItem={(label, data) => {
              cmpSeq.current += 1;
              setComparerItems((prev) => [...prev, { id: cmpSeq.current, label, data }]);
            }}
            onRemoveItem={(id) =>
              setComparerItems((prev) => prev.filter((i) => i.id !== id))
            }
            onClearItems={() => setComparerItems([])}
          />
        )}

        {activeTool === "logger" && (
          <LoggerView
            key={`logger-${projectEpoch}`}
            entries={entries}
            makeContextActions={makeContextActions}
            onClearHistory={handleClearHistory}
            onOpenSettings={openSettings}
            onUpdateNote={handleUpdateNote}
            onSetHighlight={handleSetEntryHighlight}
            onDeleteItem={handleDeleteProxyItem}
            trackedPids={trackedPidSet}
            mobileOnly={globalMobileOnly}
          />
        )}

        {activeTool === "organizer" && (
          <OrganizerView
            key={projectEpoch}
            items={organizerItems}
            highlights={organizerHighlights}
            onImportColors={selected => {
              if (persistence.canEditProject()) {
                setOrganizerHighlights(prev => mergeNoteColors(prev, selected));
              }
            }}
            setItemHighlight={(id, color) => {
              setOrganizerHighlights(prev => withNoteHighlight(prev, id, color));
            }}
            onCollectionsChanged={removed => {
              if (!persistence.canEditProject()) return;
              markOrganizerEdited();
              if (removed) setOrganizerItems(prev => afterCollectionRemoval(prev, removed));
            }}
            onUpdateItem={(id, patch) => {
              markOrganizerEdited();
              setOrganizerItems((prev) =>
                prev.map((i) => (i.id === id ? { ...i, ...patch } : i)),
              );
              void backend.updateOrganizer(id, {
                collection: patch.collection,
                status: patch.status,
                notes: patch.notes,
              });
            }}
            onDeleteItem={(id) => {
              // The five-second Undo timer can outlive its original project.
              if (!persistence.canEditProject()) return;
              void backend.deleteOrganizer(id).then(() => {
                if (!persistence.canEditProject()) return;
                markOrganizerEdited();
                setOrganizerHighlights(prev => withNoteHighlight(prev, id, null));
                setOrganizerItems(prev => prev.filter(item => item.id !== id));
              }).catch(persistence.showError);
            }}
            makeContextActions={makeOrganizerContextActions}
            onOpenSettings={openSettings}
          />
        )}

        {activeTool === "sequencer" && (
          <SequencerView
            captureRequests={sequencerRequests}
            onRemoveRequest={(id) =>
              setSequencerRequests((prev) => prev.filter((r) => r.id !== id))
            }
            onClearRequests={() => setSequencerRequests([])}
            onOpenSettings={openSettings}
          />
        )}

        {activeTool === "collaborator" && (
          <CollaboratorView onOpenSettings={openSettings} />
        )}

        {activeTool === "mcp" && (
          <McpView
            status={mcpStatus}
            logs={mcpLogs}
            onStatusChange={setMcpStatus}
            onLogsCleared={() => setMcpLogs([])}
            onJumpToTool={selectTool}
            onNotifyError={(msg) => pushAlert("mcp", msg)}
          />
        )}
      </WorkbenchShell>

      {projectSwitcherOpen && (
        <ProjectStartupScreen
          isSwitcher
          startupInfo={startupInfo}
          startupError={startupError}
          dark={dark}
          onToggleTheme={toggleTheme}
          onOpen={persistence.open}
          onRecentsChanged={setRecentProjects}
          onCancel={() => setProjectSwitcherOpen(false)}
        />
      )}

      <ProjectSaveAsDialog
        open={persistence.saveAsOpen}
        onOpenChange={setSaveAsOpen}
        defaultDir={startupInfo?.defaultDir || "~/RustSuiteProjects"}
        initialName={
          projectSession && projectSession.mode === "disk"
            ? projectSession.name
            : startupInfo?.defaultProjectName || "rust-suite-session"
        }
        sourcePath={projectSession?.filePath}
        initialAutoSave={projectSession?.autoSave ?? true}
        onSave={persistence.saveAs}
      />

      <ProjectLeaveDialog {...persistence.prompt} />
      {settingsOpen !== null && (
        <React.Suspense fallback={null}>
          <SettingsDialog
            open={settingsOpen}
            onOpenChange={setSettingsOpen}
            initialPage={settingsPage}
            proxyStatus={proxyStatus}
            onLaunchBrowser={handleLaunchBrowser}
            onProxyStatusChange={setProxyStatus}
            onAlert={pushAlert}
            onCharsetChanged={() => {
              void backend.listHistory().then((hist) => {
                knownEntryIdsRef.current = new Set(hist.map((e) => e.id));
                setEntries(hist);
              });
            }}
          />
        </React.Suspense>
      )}
    </>
  );
}
