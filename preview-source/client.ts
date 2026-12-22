// Browser-only data provider. No native bridge, remote requests, or server process.
import type { backend as desktop } from "./desktopContract";
import type { McpStatusDto, TcpPacketDto, UdpEvent } from "./types";
import { createDefaultTcpCodec } from "@/lib/tcpCodecHelpers";
import { createProjectApi } from "./projectApi";
import { createPreviewProjects } from "./previewProjects";
import { http, frames, streams, packets, logs, notes, pages, workspace } from "./fixtures";
import { defaults } from "./defaults";
import { mobile } from "./mobile";
export { isTauri } from "./runtime";

export async function listenEvent<T>(_name: string, _handler: (value: T) => void) {
  return () => {};
}
const requestedLanguage = new URLSearchParams(location.search).get("lang");
const locale = requestedLanguage === "en" ? "en" : "ko";
const settings: Record<string, string> = {"ui.language": locale};
if (parent !== window) {
  document.documentElement.dataset.embedded = "true";
  settings["ui.colorTheme"] = "rust-dark";
}
const projects = createPreviewProjects(http);
const api = createProjectApi(projects);
const data = projects.data;
let udp: UdpEvent[] = packets.slice();
let tcp: TcpPacketDto[] = streams.slice();
let mcpLogs = logs.slice();
const tun = {...defaults.tunStatus, captureScope: "all" as const, supported: false, platform: "web", udpLatest: packets.length, historyEpoch: 0};
const mcp: McpStatusDto = {
  ...defaults.mcpStatus, captureMode: "off", totalCalls: logs.length,
  config: {...defaults.mcpStatus.config, readOnly: true, defaultProfile: "core"},
  tools: ["list_proxy_history", "get_http_message", "list_ws_history", "list_tcp_history"].map(name => ({
    name, risk: "read", description: name.split("_").join(" "), enabled: true, blockedByReadOnly: false,
    callCount: logs.filter(row => row.toolName === name).length, inputSchema: {}
  }))
};
const unavailable = () => document.documentElement.lang === "ko"
  ? "데스크톱 앱에서 사용할 수 있습니다." : "Available in the desktop app.";
const empty = async () => [];
const sample: Partial<typeof desktop> = {
  ...api,
  ...mobile,
  async projectStartTemporary(pause: boolean) {
    const project = await api.projectStartTemporary(pause);
    data.wsFrames = frames.slice();
    data.organizerItems = notes.slice();
    data.scopeRules = [];
    return {...project, workspaceState: workspace(),
      session: {...project.session, wsCount: frames.length, organizerCount: notes.length}};
  },
  async getSettings() { return {...settings}; },
  async setSetting(key, value) { settings[key] = value; },
  async proxyStatus() { return {...defaults.proxyStatus, browserAvailable: false}; },
  async listHistory() { return [...data.entries]; },
  async listWsHistory() { return [...data.wsFrames]; },
  async listScope() { return [...data.scopeRules]; },
  async saveScope(rules) { data.scopeRules = rules; },
  async listOrganizer() { return [...data.organizerItems]; },
  async updateEntryNote(id, notes) { data.entries = data.entries.map(row => row.id === id ? {...row, notes} : row); },
  async updateEntryHighlight(id, highlight) { data.entries = data.entries.map(row => row.id === id ? {...row, highlight} : row); },
  async deleteProxyItem(id) { data.entries = data.entries.filter(row => row.id !== id); },
  async clearHistory() { data.entries = []; },
  listInterceptQueue: empty, listMatchReplace: empty, listAlerts: empty, listIssues: empty,
  listListeners: empty, listProxyRules: empty, listResponseRules: empty, listNetworkInterfaces: empty,
  async listTlsPassthrough() { return {rules: [], autoAdd: false}; },
  async getNetworkOptions() { return defaults.localNetworkOptions; },
  async getProxyOptions() { return defaults.localProxyOptions; },
  async getLoggerConfig() { return defaults.localLoggerConfig; },
  async setLoggingEnabled(enabled) { return enabled; },
  async memoryStats() { return {usedMb: 58, totalGb: 16, fraction: .004}; },
  async getBrowserNoiseConfig() { return {enabled: false, startUrl: "", hosts: [], defaultHosts: [], suppressedCount: 0}; },
  async getBrowserEngineInfo() {
    return {activePath: null, activeLabel: "", activeDegoogled: false, configuredPath: "", configuredValid: false,
      detected: [], ungoogledInstallHint: "", platform: "web"};
  },
  async launchBrowser() { return unavailable(); },
  async tunStatus() { return {...tun}; },
  async tunUdpHistory(cursor) {
    const index = cursor ? udp.findIndex(row => row.id === cursor.id && row.timeMs === cursor.timeMs) : -1;
    return udp.slice(0, index < 0 ? undefined : index + 1);
  },
  async tunUdpHistoryClear() { udp = []; tun.udpLatest = 0; tun.historyEpoch++; return {...tun}; },
  async udpSendDemoPacket() {
    const now = Date.now();
    const pair = packets.slice(0, 2).map((row, i) => ({...row, timeMs: now - i, id: tun.udpLatest + 2 - i}));
    udp = [...pair, ...udp].slice(0, 256);
    tun.udpLatest += 2;
    return {...tun};
  },
  udpListenersList: empty,
  async tcpStatus() { return {runningListeners: 0, totalListeners: 0, packetCount: tcp.length}; },
  async tcpHistoryList() { return tcp.slice(); },
  async tcpHistoryClear() { tcp = []; },
  async tcpSendDemoPacket() {
    const last = tcp.at(-1)?.id ?? 0;
    tcp = [...tcp, ...streams.slice(0, 2).map((item, i) => ({...item, id: last + i + 1, packetSeq: last + i + 1}))].slice(-256);
    return tcp.slice();
  },
  tcpListenersList: empty, tcpCodecProfilesList: empty,
  async tcpCodecGet() { return createDefaultTcpCodec(); },
  async mcpStatus() { return {...mcp}; },
  async mcpListLogs() { return mcpLogs.slice(); },
  async mcpClearLogs() { mcpLogs = []; },
  async aiClientsList() { return defaults.previewAiClients; },
  async collaboratorStatus() { return {running: false, server: "", status: "offline", correlationId: "", payloadHost: null}; },
  collaboratorInteractions: empty, intruderSqliLists: empty,
  async attackSurfaceSnapshot() {
    return {
      version: 1, generatedAt: "", totalHttpEntries: data.entries.length, totalWsFrames: data.wsFrames.length,
      totalTcpPackets: tcp.length, hosts: [{host: "www.example.test", secure: true, inScope: true,
        protocols: ["http"], technologies: [], endpointCount: pages.length, unvisitedCount: 0,
        paramEndpointCount: 0, requestCount: pages.length}], principals: [], endpoints: pages,
      dataFlows: [], statusDiffs: [], traitCounts: {}, categoryCounts: {page: pages.length},
      protocolCounts: {http: pages.length}, pinnedPaths: [],
      coverage: {total: pages.length, untested: pages.length, inProgress: 0, needsReview: 0, vulnerable: 0, safe: 0, ignored: 0, focused: 0}
    };
  },
  async decoderPipeline(input, steps) { if (!steps.length) return input; throw new Error(unavailable()); },
  async setProxyOptions(next) { return defaults.localProxyOptions = next; },
  async setNetworkOptions(next) { return defaults.localNetworkOptions = next; },
  async setLoggerConfig(next) { return defaults.localLoggerConfig = next; },
  ...defaults.localMethods(data),
};

export const backend = new Proxy(sample as typeof desktop, {
  get(obj, key, receiver) {
    if (Reflect.has(obj, key)) return Reflect.get(obj, key, receiver);
    return async () => { throw new Error(unavailable()); };
  },
});
