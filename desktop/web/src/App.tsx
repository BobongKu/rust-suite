import * as React from "react";
import { backend, isTauri, listenEvent } from "@/bridge/client";
import { usePreferences, type ToolTabsMode } from "@/lib/preferences";
import type {
  AlertItem,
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
  ProjectSessionDto,
  ProjectStartupInfoDto,
  ProxyStatusDto,
  RecentProjectDto,
  ScopeRuleDto,
  TcpCodecConfigDto,
  TcpCodecProfileDto,
  TcpInterceptItemDto,
  TcpListenerDto,
  TcpPacketDto,
  TcpStatusDto,
  ToolId,
  WsFrameItem,
} from "@/bridge/types";
import { createDefaultTcpCodec } from "@/lib/tcpCodecHelpers";
import { WorkbenchShell, type BottomDrawerTab } from "@/components/workbench/WorkbenchShell";
import { CommandPalette } from "@/components/workbench/CommandPalette";
import { SettingsDialog } from "@/components/workbench/SettingsDialog";
import {
  ProjectSaveAsDialog,
  ProjectStartupScreen,
} from "@/components/workbench/ProjectStartupScreen";
import type { MessageContextActions } from "@/components/workbench/MessageViewer";
import { ProxyView } from "@/tools/ProxyView";
import { TcpView } from "@/tools/TcpView";
import { RepeaterView, type RepeaterTabModel } from "@/tools/RepeaterView";
import { TargetView } from "@/tools/TargetView";
import { IntruderView, type IntruderTabModel } from "@/tools/IntruderView";
import { DecoderView, type DecoderTabModel } from "@/tools/DecoderView";
import { ComparerView, type ComparerItemModel } from "@/tools/ComparerView";
import { LoggerView } from "@/tools/LoggerView";
import { OrganizerView } from "@/tools/OrganizerView";
import { McpView } from "@/tools/McpView";
import {
  CollaboratorView,
  SequencerView,
  type SequencerRequestItem,
} from "@/tools/SequencerAndCollaborator";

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
  return host.replace(/^https?:\/\//, "").replace(/:\d+$/, "");
}

function normalizeHostUrl(host: string, secure: boolean): string {
  if (/^https?:\/\//i.test(host)) return host;
  return `${secure ? "https" : "http"}://${host}`;
}

function parseFirstLine(raw: string): { method: string; url: string } {
  const first = raw.split(/\r?\n/, 1)[0] ?? "";
  const parts = first.trim().split(/\s+/);
  return {
    method: parts[0] || "GET",
    url: parts[1] || "/",
  };
}

export default function App() {
  const native = isTauri();
  const { prefs, updatePrefs } = usePreferences();
  const dark = prefs.theme === "dark";
  const toggleTheme = React.useCallback(
    () => updatePrefs({ theme: dark ? "light" : "dark" }),
    [dark, updatePrefs],
  );
  const [activeTool, setActiveTool] = React.useState<ToolId>("proxy");
  const [unreadTools, setUnreadTools] = React.useState<Partial<Record<ToolId, boolean>>>({});
  const [commandOpen, setCommandOpen] = React.useState(false);
  const [settingsOpen, setSettingsOpen] = React.useState(false);
  const [settingsPage, setSettingsPage] = React.useState("tools.proxy");
  const [bottomDrawer, setBottomDrawer] = React.useState<BottomDrawerTab>(null);

  // Startup project launcher & active saved session state
  const [sessionReady, setSessionReady] = React.useState(false);
  const [projectSwitcherOpen, setProjectSwitcherOpen] = React.useState(false);
  const [saveAsOpen, setSaveAsOpen] = React.useState(false);
  const [savingProject, setSavingProject] = React.useState(false);
  const [startupInfo, setStartupInfo] = React.useState<ProjectStartupInfoDto | null>(null);
  const [projectSession, setProjectSession] = React.useState<ProjectSessionDto | null>(null);
  const [recentProjects, setRecentProjects] = React.useState<RecentProjectDto[]>([]);

  const cycleToolTabsMode = React.useCallback(() => {
    const order: ToolTabsMode[] = ["vertical", "text-icon", "text", "icon"];
    const idx = order.indexOf(prefs.toolTabsMode);
    const next = order[(idx + 1) % order.length];
    updatePrefs({ toolTabsMode: next });
  }, [prefs.toolTabsMode, updatePrefs]);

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
    protocolVersion: "2025-03-26",
    serverName: "rust-suite-mcp",
    serverVersion: "0.1.2",
    totalCalls: 0,
    activeSseSessions: 0,
    lastError: null,
    config: {
      host: "127.0.0.1",
      port: 9877,
      autoStart: false,
      requireAuth: false,
      authToken: "",
      readOnly: false,
      maxBodyBytes: 32768,
      disabledTools: [],
    },
    tools: [],
  });
  const [mcpLogs, setMcpLogs] = React.useState<McpLogEntryDto[]>([]);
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

  // Load startup project launcher metadata (default dir, default name, recent projects)
  React.useEffect(() => {
    let alive = true;
    void backend.projectStartupInfo().then((info) => {
      if (!alive) return;
      setStartupInfo(info);
      setProjectSession(info.currentSession);
      setRecentProjects(info.recentProjects);
    });
    return () => {
      alive = false;
    };
  }, []);

  React.useEffect(() => {
    if (!sessionReady || !projectSession) {
      document.title = "Rust Suite";
      return;
    }
    const label =
      projectSession.mode === "temporary"
        ? "Temporary project"
        : projectSession.name;
    document.title = `Rust Suite - ${label}`;
  }, [sessionReady, projectSession]);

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
        setComparerItems([]);
        cmpSeq.current = 0;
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
        repSeq.current = tabs.length;
        setActiveRepId(
          typeof ws.activeRepId === "string" && tabs.some((t) => t.id === ws.activeRepId)
            ? ws.activeRepId
            : tabs[0].id,
        );
      }
      if (Array.isArray(ws.intruderTabs) && ws.intruderTabs.length > 0) {
        const tabs = ws.intruderTabs as IntruderTabModel[];
        setIntruderTabs(tabs);
        intSeq.current = tabs.length;
        setActiveIntId(
          typeof ws.activeIntId === "string" && tabs.some((t) => t.id === ws.activeIntId)
            ? ws.activeIntId
            : tabs[0].id,
        );
      }
      if (Array.isArray(ws.decoderTabs) && ws.decoderTabs.length > 0) {
        const tabs = ws.decoderTabs as DecoderTabModel[];
        setDecoderTabs(tabs);
        decSeq.current = tabs.length;
        setActiveDecId(
          typeof ws.activeDecId === "string" && tabs.some((t) => t.id === ws.activeDecId)
            ? ws.activeDecId
            : tabs[0].id,
        );
      }
      if (Array.isArray(ws.comparerItems)) {
        const items = ws.comparerItems as ComparerItemModel[];
        setComparerItems(items);
        cmpSeq.current = items.reduce((m, it) => Math.max(m, it.id), 0);
      }
      if (Array.isArray(ws.sequencerRequests)) {
        const reqs = ws.sequencerRequests as SequencerRequestItem[];
        setSequencerRequests(reqs);
        seqReqCounter.current = reqs.length;
      }
    },
    [makeDefaultRepeaterTabs, makeDefaultIntruderTabs],
  );

  // Global workbench keyboard shortcuts (Cmd+K, Cmd+S, Cmd+Shift+S, Cmd+,, Ctrl+Shift+T/P/I/R/L/O, Ctrl+T)
  const handleSaveProjectRef = React.useRef<() => void>(() => {});
  React.useEffect(() => {
    const onKey = (e: KeyboardEvent) => {
      if (!sessionReady) return;
      if ((e.metaKey || e.ctrlKey) && !e.shiftKey && e.key.toLowerCase() === "s") {
        e.preventDefault();
        handleSaveProjectRef.current();
        return;
      }
      if ((e.metaKey || e.ctrlKey) && e.shiftKey && e.key.toLowerCase() === "s") {
        e.preventDefault();
        setSaveAsOpen(true);
        return;
      }
      if ((e.metaKey || e.ctrlKey) && !e.shiftKey && e.key.toLowerCase() === "k") {
        e.preventDefault();
        setCommandOpen((o) => !o);
        return;
      }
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
    ]);
    setProxyStatus(st);
    setEntries(hist);
    setWsFrames(ws);
    setInterceptQueue(q);
    setMatchReplaceRules(mr);
    setScopeRules(sc);
    setOrganizerItems(org);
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
  }, []);

  React.useEffect(() => {
    void refreshAll();
    let stopTraffic = () => {};
    let stopWs = () => {};
    let stopIntercept = () => {};
    let stopAlert = () => {};
    let stopProxyStatus = () => {};
    let stopMcpStatus = () => {};
    let stopMcpLog = () => {};
    let stopMcpRepeater = () => {};
    let stopMcpIntruder = () => {};
    let stopMcpState = () => {};
    let stopTcpPacket = () => {};
    let stopTcpStatus = () => {};
    let stopTcpIntercept = () => {};
    let stopTcpCodec = () => {};
    let stopTcpHistUpd = () => {};
    let stopTcpListenersUpd = () => {};

    let trafficBatch: HttpEntry[] = [];
    let trafficFlushTimer: number | null = null;
    const flushTrafficBatch = () => {
      trafficFlushTimer = null;
      if (trafficBatch.length === 0) return;
      const incoming = trafficBatch.reverse();
      const addedCount = incoming.length;
      trafficBatch = [];
      setEntries((prev) => [...incoming, ...prev]);
      setProjectSession((prev) =>
        prev ? { ...prev, dirty: true, entryCount: prev.entryCount + addedCount } : prev,
      );
    };

    void listenEvent<HttpEntry>("traffic-added", (entry) => {
      trafficBatch.push(entry);
      if (trafficFlushTimer === null) {
        trafficFlushTimer = window.setTimeout(flushTrafficBatch, 80);
      }
    }).then((fn) => {
      stopTraffic = () => {
        if (trafficFlushTimer !== null) {
          window.clearTimeout(trafficFlushTimer);
          trafficFlushTimer = null;
        }
        fn();
      };
    });

    void listenEvent<WsFrameItem>("ws-added", (frame) => {
      setWsFrames((prev) => [frame, ...prev]);
      setProjectSession((prev) => (prev ? { ...prev, dirty: true, wsCount: prev.wsCount + 1 } : prev));
    }).then((fn) => {
      stopWs = fn;
    });

    void listenEvent<InterceptItem[]>("intercept-updated", (queue) => {
      setInterceptQueue(queue);
    }).then((fn) => {
      stopIntercept = fn;
    });

    void listenEvent<AlertItem>("alert-added", (alert) => {
      setAlerts((prev) => [alert, ...prev]);
    }).then((fn) => {
      stopAlert = fn;
    });

    void listenEvent<ProxyStatusDto>("proxy-status-changed", (st) => {
      setProxyStatus(st);
    }).then((fn) => {
      stopProxyStatus = fn;
    });

    void listenEvent<McpStatusDto>("mcp-status-changed", (st) => {
      setMcpStatus(st);
    }).then((fn) => {
      stopMcpStatus = fn;
    });

    void listenEvent<McpLogEntryDto>("mcp-log-added", (entry) => {
      setMcpLogs((prev) => [...prev, entry].slice(-500));
    }).then((fn) => {
      stopMcpLog = fn;
    });

    void listenEvent<McpSendToRepeaterEvent>("mcp-send-to-repeater", (ev) => {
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
    }).then((fn) => {
      stopMcpRepeater = fn;
    });

    void listenEvent<McpSendToIntruderEvent>("mcp-send-to-intruder", (ev) => {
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
    }).then((fn) => {
      stopMcpIntruder = fn;
    });

    void listenEvent<Record<string, unknown>>("mcp-state-changed", () => {
      void refreshAll();
    }).then((fn) => {
      stopMcpState = fn;
    });

    void listenEvent<TcpPacketDto>("tcp-packet-added", (pkt) => {
      setTcpPackets((prev) => [...prev, pkt].slice(-2000));
    }).then((fn) => {
      stopTcpPacket = fn;
    });

    void listenEvent<TcpStatusDto>("tcp-status-changed", (st) => {
      setTcpStatus(st);
    }).then((fn) => {
      stopTcpStatus = fn;
    });

    void listenEvent<TcpInterceptItemDto[]>("tcp-intercept-updated", (queue) => {
      setTcpInterceptQueue(queue);
    }).then((fn) => {
      stopTcpIntercept = fn;
    });

    void listenEvent<TcpCodecConfigDto>("tcp-codec-changed", (cfg) => {
      setTcpCodec(cfg);
    }).then((fn) => {
      stopTcpCodec = fn;
    });

    void listenEvent<TcpPacketDto[]>("tcp-history-updated", (all) => {
      setTcpPackets(all);
    }).then((fn) => {
      stopTcpHistUpd = fn;
    });

    void listenEvent<TcpListenerDto[]>("tcp-listeners-updated", (all) => {
      setTcpListeners(all);
    }).then((fn) => {
      stopTcpListenersUpd = fn;
    });

    const timer = window.setInterval(() => {
      void backend.memoryStats().then(setMemory);
    }, 3000);

    return () => {
      stopTraffic();
      stopWs();
      stopIntercept();
      stopAlert();
      stopProxyStatus();
      stopMcpStatus();
      stopMcpLog();
      stopMcpRepeater();
      stopMcpIntruder();
      stopMcpState();
      stopTcpPacket();
      stopTcpStatus();
      stopTcpIntercept();
      stopTcpCodec();
      stopTcpHistUpd();
      stopTcpListenersUpd();
      window.clearInterval(timer);
    };
  }, [refreshAll]);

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

  // Debounced workspace sync so Tauri exit auto-save always has latest tabs
  const skipNextSyncRef = React.useRef(true);
  React.useEffect(() => {
    if (!sessionReady) return;
    if (skipNextSyncRef.current) {
      skipNextSyncRef.current = false;
      return;
    }
    const handle = window.setTimeout(() => {
      void backend.projectSyncWorkspace(buildWorkspaceSnapshot());
      setProjectSession((prev) => (prev && prev.mode === "disk" ? { ...prev, dirty: true } : prev));
    }, 900);
    return () => window.clearTimeout(handle);
  }, [sessionReady, buildWorkspaceSnapshot]);

  // Periodic 30-second auto-save for disk projects with unsaved changes
  React.useEffect(() => {
    if (!sessionReady || !projectSession || projectSession.mode !== "disk" || !projectSession.autoSave) {
      return;
    }
    const timer = window.setInterval(() => {
      setProjectSession((cur) => {
        if (cur && cur.mode === "disk" && cur.autoSave && cur.dirty) {
          void backend
            .projectSave(buildWorkspaceSnapshot())
            .then((saved) => setProjectSession(saved))
            .catch(() => {});
        }
        return cur;
      });
    }, 30000);
    return () => window.clearInterval(timer);
  }, [sessionReady, projectSession?.mode, projectSession?.autoSave, buildWorkspaceSnapshot]);

  const handleProjectOpened = React.useCallback(
    (result: ProjectOpenResultDto) => {
      skipNextSyncRef.current = true;
      setProjectSession(result.session);
      setRecentProjects(result.recentProjects);
      applyWorkspaceSnapshot(result.workspaceState);
      setProjectSwitcherOpen(false);
      setSessionReady(true);
      void refreshAll();
      pushAlert(
        "project",
        result.session.mode === "temporary"
          ? "Started temporary in-memory session"
          : `Opened project ${result.session.name} (${result.session.filePath ?? ""})`,
      );
    },
    [applyWorkspaceSnapshot, refreshAll, pushAlert],
  );

  const handleSaveProject = React.useCallback(async () => {
    if (!projectSession || projectSession.mode !== "disk") {
      setSaveAsOpen(true);
      return;
    }
    if (savingProject) return;
    setSavingProject(true);
    try {
      const saved = await backend.projectSave(buildWorkspaceSnapshot());
      setProjectSession(saved);
      const info = await backend.projectStartupInfo();
      setStartupInfo(info);
      setRecentProjects(info.recentProjects);
      pushAlert("project", `Saved project ${saved.name}`);
    } catch (err) {
      pushAlert("project", `Failed to save project: ${err instanceof Error ? err.message : String(err)}`);
    } finally {
      setSavingProject(false);
    }
  }, [projectSession, savingProject, buildWorkspaceSnapshot, pushAlert]);

  React.useEffect(() => {
    handleSaveProjectRef.current = () => {
      void handleSaveProject();
    };
  }, [handleSaveProject]);

  const handleSaveProjectAs = React.useCallback(
    async (name: string, filePath: string, autoSave: boolean) => {
      const result = await backend.projectSaveAs(name, filePath, autoSave, buildWorkspaceSnapshot());
      setProjectSession(result.session);
      setRecentProjects(result.recentProjects);
      pushAlert("project", `Saved project as ${result.session.filePath ?? result.session.name}`);
    },
    [buildWorkspaceSnapshot, pushAlert],
  );

  const handleOpenRecentProject = React.useCallback(
    async (filePath: string) => {
      try {
        if (projectSession?.mode === "disk" && projectSession.autoSave && projectSession.dirty) {
          await backend.projectSave(buildWorkspaceSnapshot());
        }
        const res = await backend.projectOpenDisk(filePath, true, false);
        handleProjectOpened(res);
      } catch (err) {
        pushAlert("project", `Failed to open project: ${err instanceof Error ? err.message : String(err)}`);
      }
    },
    [projectSession, buildWorkspaceSnapshot, handleProjectOpened, pushAlert],
  );

  const handleOpenProjectSwitcher = React.useCallback(() => {
    void backend.projectStartupInfo().then((info) => {
      setStartupInfo(info);
      setRecentProjects(info.recentProjects);
    });
    setProjectSwitcherOpen(true);
  }, []);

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

  const handleUpdateNote = (id: number, notes: string) => {
    setEntries((prev) => prev.map((e) => (e.id === id ? { ...e, notes } : e)));
    void backend.updateEntryNote(id, notes);
  };

  const handleClearHistory = () => {
    setEntries([]);
    void backend.clearHistory();
    pushAlert("proxy", "Cleared HTTP history and Logger buffer");
  };

  const makeContextActionsFromExchange = (entry: MinimalExchange): MessageContextActions => {
    const hostName = normalizeHostName(entry.host);
    const hostUrl = normalizeHostUrl(entry.host, entry.secure);
    const parsedLine = parseFirstLine(entry.requestRaw);
    const method = entry.method || parsedLine.method;
    const url = entry.url || parsedLine.url;
    const labelPrefix = entry.id ? `#${entry.id}` : "Item";

    return {
      host: hostUrl,
      onSendToRepeater: () => {
        repSeq.current += 1;
        const id = `rep-${repSeq.current}`;
        const tab: RepeaterTabModel = {
          id,
          title: String(repSeq.current),
          host: hostName,
          port: entry.port,
          secure: entry.secure,
          http2: entry.protocol.includes("2"),
          requestRaw: entry.requestRaw,
          responseRaw: entry.responseRaw,
          notes: entry.notes,
          statusLine: entry.id ? `Loaded from #${entry.id}` : "Loaded into Repeater",
          history: [],
          historyIdx: -1,
        };
        setRepeaterTabs((prev) => [...prev, tab]);
        setActiveRepId(id);
        setUnreadTools((prev) => ({ ...prev, repeater: activeTool !== "repeater" }));
      },
      onSendToIntruder: () => {
        intSeq.current += 1;
        const id = `int-${intSeq.current}`;
        setIntruderTabs((prev) => [
          ...prev,
          {
            id,
            title: String(intSeq.current),
            attackType: "Sniper",
            target: `${hostUrl}:${entry.port}`,
            updateHostHeader: true,
            markedRequest: entry.requestRaw,
            payloads: [],
            threads: 8,
            delayMs: 0,
            http2: entry.protocol.includes("2"),
            grepRegex: "",
          },
        ]);
        setActiveIntId(id);
        setUnreadTools((prev) => ({ ...prev, intruder: activeTool !== "intruder" }));
      },
      onSendToSequencer: () => {
        seqReqCounter.current += 1;
        const id = `seq-${seqReqCounter.current}`;
        setSequencerRequests((prev) => [
          ...prev,
          {
            id,
            host: hostName,
            port: entry.port,
            secure: entry.secure,
            method,
            url,
            rawRequest: entry.requestRaw,
          },
        ]);
        setUnreadTools((prev) => ({ ...prev, sequencer: activeTool !== "sequencer" }));
      },
      onSendToDecoder: (text) => {
        decSeq.current += 1;
        const id = `dec-${decSeq.current}`;
        setDecoderTabs((prev) => [
          ...prev,
          { id, title: String(decSeq.current), input: text, steps: [] },
        ]);
        setActiveDecId(id);
        setUnreadTools((prev) => ({ ...prev, decoder: activeTool !== "decoder" }));
      },
      onSendToComparer: (text) => {
        cmpSeq.current += 1;
        setComparerItems((prev) => [
          ...prev,
          { id: cmpSeq.current, label: `${labelPrefix} ${method} ${url}`, data: text },
        ]);
        setUnreadTools((prev) => ({ ...prev, comparer: activeTool !== "comparer" }));
      },
      onSendToOrganizer: () => {
        void backend
          .addOrganizer({
            collection: "Inbox",
            tool: entry.tool ?? activeTool,
            status: "New",
            host: hostUrl,
            method,
            url,
            statusCode: entry.statusCode ?? 0,
            length: entry.length ?? entry.responseRaw.length,
            notes: entry.notes,
            requestRaw: entry.requestRaw,
            responseRaw: entry.responseRaw,
          })
          .then((added) => {
            setOrganizerItems((prev) => [added, ...prev]);
            setUnreadTools((prev) => ({ ...prev, organizer: activeTool !== "organizer" }));
          });
      },
      onAddToScope: () => {
        const next: ScopeRuleDto[] = [
          ...scopeRules,
          {
            id: `sc-${Date.now()}`,
            enabled: true,
            kind: "include",
            prefix: hostUrl,
            includeSubdomains: true,
          },
        ];
        setScopeRules(next);
        void backend.saveScope(next);
        pushAlert("scope", `Added ${hostUrl} to target scope`);
      },
    };
  };

  const makeContextActions = (entry: HttpEntry): MessageContextActions =>
    makeContextActionsFromExchange(entry);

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
        dark={dark}
        onToggleTheme={toggleTheme}
        onOpened={handleProjectOpened}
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
        tcpRunning={tcpStatus.runningListeners > 0}
        tcpInterceptActive={tcpStatus.interceptEnabled || tcpInterceptQueue.length > 0}
        mcpRunning={mcpStatus.running}
        memory={memory}
        alerts={alerts}
        issues={issues}
        unreadTools={unreadTools}
        dark={dark}
        onToggleTheme={toggleTheme}
        onOpenCommand={() => setCommandOpen(true)}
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
            onClearHistory={handleClearHistory}
            onAlert={pushAlert}
            makeContextActions={makeContextActions}
          />
        )}

        {activeTool === "tcp" && (
          <TcpView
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
            entries={entries}
            scopeRules={scopeRules}
            issues={issues}
            onSaveScope={(rules) => {
              setScopeRules(rules);
              void backend.saveScope(rules);
            }}
            onUpdateNote={handleUpdateNote}
            makeContextActions={makeContextActions}
            onOpenSettings={openSettings}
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
            entries={entries}
            makeContextActions={makeContextActions}
            onClearHistory={handleClearHistory}
            onOpenSettings={openSettings}
          />
        )}

        {activeTool === "organizer" && (
          <OrganizerView
            items={organizerItems}
            onUpdateItem={(id, patch) => {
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
              setOrganizerItems((prev) => prev.filter((i) => i.id !== id));
              void backend.deleteOrganizer(id);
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

      <CommandPalette
        open={commandOpen}
        onOpenChange={setCommandOpen}
        onSelectTool={selectTool}
        onLaunchBrowser={handleLaunchBrowser}
        onOpenSettings={openSettings}
        onOpenEventLog={() => setBottomDrawer("events")}
        onCycleToolTabsMode={cycleToolTabsMode}
        toolTabsMode={prefs.toolTabsMode}
        dark={dark}
        onToggleTheme={toggleTheme}
        onSaveProject={() => void handleSaveProject()}
        onOpenSaveAs={() => setSaveAsOpen(true)}
        onOpenProjectSwitcher={handleOpenProjectSwitcher}
      />

      {projectSwitcherOpen && (
        <ProjectStartupScreen
          isSwitcher
          startupInfo={startupInfo}
          dark={dark}
          onToggleTheme={toggleTheme}
          onOpened={handleProjectOpened}
          onRecentsChanged={setRecentProjects}
          onCancel={() => setProjectSwitcherOpen(false)}
        />
      )}

      <ProjectSaveAsDialog
        open={saveAsOpen}
        onOpenChange={setSaveAsOpen}
        defaultDir={startupInfo?.defaultDir || "~/RustSuiteProjects"}
        initialName={
          projectSession && projectSession.mode === "disk"
            ? projectSession.name
            : startupInfo?.defaultProjectName || "rust-suite-session"
        }
        initialAutoSave={projectSession?.autoSave ?? true}
        onSave={handleSaveProjectAs}
      />

      <SettingsDialog
        open={settingsOpen}
        onOpenChange={setSettingsOpen}
        initialPage={settingsPage}
        proxyStatus={proxyStatus}
        dark={dark}
        onToggleTheme={toggleTheme}
        onLaunchBrowser={handleLaunchBrowser}
        onProxyStatusChange={setProxyStatus}
        onAlert={pushAlert}
        onCharsetChanged={() => {
          void backend.listHistory().then(setEntries);
        }}
      />
    </>
  );
}
