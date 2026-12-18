import * as React from "react";
import { backend, isTauri, listenEvent } from "@/bridge/client";
import { clearEntryDetailCache, fetchEntryDetail } from "@/lib/entryDetailCache";
import { usePreferences } from "@/lib/preferences";
import { useI18n, type TranslationKey } from "@/lib/i18n";
import type {
  AlertItem,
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
  TcpInterceptItemDto,
  TcpListenerDto,
  TcpPacketDto,
  TcpStatusDto,
  ToolId,
  TunStatusDto,
  WsFrameItem,
} from "@/bridge/types";
import { createDefaultTcpCodec } from "@/lib/tcpCodecHelpers";
import { WorkbenchShell, type BottomDrawerTab } from "@/components/workbench/WorkbenchShell";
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
import type { SequencerRequestItem } from "@/tools/SequencerAndCollaborator";
import {
  ProxyView,
  TcpView,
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
    serverVersion: "0.3.0",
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
  const [tunStatus, setTunStatus] = React.useState<TunStatusDto>({
    supported: true,
    platform: "macos",
    installSummary: "",
    installed: false,
    running: false,
    interfaceName: null,
    outboundInterface: null,
    activeFlows: 0,
    totalTcpFlows: 0,
    droppedQuicPackets: 0,
    dnsCachedHosts: 0,
    bypassedLlmFlows: 0,
    lastError: null,
  });
  const [tcpStatus, setTcpStatus] = React.useState<TcpStatusDto>({
    runningListeners: 0,
    totalListeners: 0,
    interceptEnabled: false,
    interceptC2s: true,
    interceptS2c: false,
    heldCount: 0,
    packetCount: 0,
  });
  const [tcpListeners, setTcpListeners] = React.useState<TcpListenerDto[]>([]);
  const [tcpPackets, setTcpPackets] = React.useState<TcpPacketDto[]>([]);
  const [tcpInterceptQueue, setTcpInterceptQueue] = React.useState<TcpInterceptItemDto[]>([]);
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

  // Initial load + live Tauri events + periodic memory poll
  const refreshAll = React.useCallback(async () => {
    const notesEpoch = noteProject.current;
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
      tcpQ,
      tcpC,
      tcpP,
      tunSt,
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
      backend.tcpInterceptList(),
      backend.tcpCodecGet(),
      backend.tcpCodecProfilesList(),
      backend.tunStatus(),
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
    setTcpInterceptQueue(tcpQ);
    setTcpCodec(tcpC);
    setTcpCodecProfiles(tcpP);
    setTunStatus(tunSt);
  }, []);

  const entriesRef = React.useRef<HttpEntry[]>(entries);
  entriesRef.current = entries;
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
      listenEvent<TcpInterceptItemDto[]>("tcp-intercept-updated", (queue) => {
        if (!disposed) setTcpInterceptQueue(queue);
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
        activeTool={activeTool}
        onSelectTool={selectTool}
        proxyStatus={proxyStatus}
        captureStatus={mcpStatus}
        onCaptureStatusChange={setMcpStatus}
        tunStatus={tunStatus}
        onTunStatusChange={setTunStatus}
        onCaptureNotifyError={(msg) => pushAlert("proxy", msg)}
        tcpRunning={tcpStatus.runningListeners > 0}
        tcpInterceptActive={tcpStatus.interceptEnabled || tcpInterceptQueue.length > 0}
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
          />
        )}

        {activeTool === "tcp" && (
          <TcpView
            certificateTrusted={mcpStatus.osCaTrustSupported ? mcpStatus.caTrustedInOs : undefined}
            status={tcpStatus}
            listeners={tcpListeners}
            packets={tcpPackets}
            interceptQueue={tcpInterceptQueue}
            codec={tcpCodec}
            profiles={tcpCodecProfiles}
            onStatusChange={setTcpStatus}
            onListenersChange={setTcpListeners}
            onPacketsChange={setTcpPackets}
            onPacketsCleared={() => setTcpPackets([])}
            onInterceptQueueChange={setTcpInterceptQueue}
            onCodecChange={setTcpCodec}
            onProfilesChange={setTcpCodecProfiles}
            tunStatus={tunStatus}
            onTunStatusChange={setTunStatus}
            onNotifyError={(msg) => pushAlert("tcp", msg)}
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
