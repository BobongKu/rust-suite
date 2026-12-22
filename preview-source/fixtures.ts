import type {
  HttpEntry, WsFrameItem, UdpEvent, TcpPacketDto, McpLogEntryDto, OrganizerItemDto, SurfaceEndpointDto
} from "./types";

const size = (text: string) => new TextEncoder().encode(text).length;
const stamp = (i: number) => "14:28:" + String(57 - i).padStart(2, "0");
const sample: [string, string, number, Record<string, unknown>, string?][] = [
  ["GET", "/v1/metrics?range=1h", 200, {region: "ap-northeast", requests: 1284, p95Ms: 64, cached: true}],
  ["GET", "/api/orders/42/receipt", 409, {error: "receipt_pending", retryAfterSeconds: 5}],
  ["POST", "/api/checkout", 201, {orderId: 42, status: "created"}],
  ["GET", "/v2/search?q=workspace", 200, {results: ["Workspace settings", "New workspace"]}, "search"],
  ["GET", "/v1/health", 200, {status: "ok", uptime: 76352}, "status"],
  ["GET", "/assets/logo.svg", 304, {}, "static"],
  ["PATCH", "/v1/preferences", 200, {locale: "ko", theme: "light"}],
  ["GET", "/v3/forecast?city=Seoul", 200, {temperature: 21, humidity: 58, wind: 2.7}, "weather"],
  ["GET", "/v1/catalog/844", 404, {error: "not_found", id: 844}, "catalog"],
  ["PUT", "/v2/layout", 204, {}, "dashboard"],
  ["GET", "/v1/notifications?limit=10", 200, {items: [], unread: 0}],
  ["POST", "/v1/builds", 202, {id: 721, state: "queued"}, "ci"],
  ["GET", "/v1/releases/latest", 200, {tag: "v0.5.0", channel: "stable"}, "releases"],
  ["GET", "/v2/reports?format=json", 503, {error: "maintenance"}, "dashboard"],
  ["GET", "/v1/metrics?range=24h", 200, {region: "ap-northeast", requests: 32781, p95Ms: 92, cached: false}],
  ["POST", "/v1/feedback", 400, {message: "Missing rating"}],
  ["GET", "/v1/status", 200, {region: "eu-west", online: true}, "status"],
  ["GET", "/v3/images?tag=design", 200, {total: 37, page: 1}, "static"],
  ["GET", "/v2/devices", 200, {online: 12, offline: 2}, "dashboard"],
  ["GET", "/v1/catalog?sort=name", 200, {list: ["Nori", "Lumen", "Kite"]}, "catalog"],
  ["GET", "/v1/regions", 200, {regions: ["Seoul", "Tokyo", "Sydney"]}],
  ["GET", "/v2/dashboard/widgets", 200, {columns: 3, widgets: 6}, "dashboard"],
  ["GET", "/v1/health", 200, {status: "ok", uptime: 76330}, "status"],
  ["GET", "/v2/search?q=docs", 200, {results: ["Documentation"]}, "search"],
];
const phrases: Record<number, string> = {
  200: "OK", 201: "Created", 202: "Accepted", 204: "No Content", 304: "Not Modified",
  400: "Bad Request", 404: "Not Found", 409: "Conflict", 503: "Service Unavailable"
};
const apps = ["node", "Chrome", "Code", "python", "curl"];
export const http: HttpEntry[] = sample.map(([method, url, code, data, host = "api"], i) => {
  const domain = host + ".example.test";
  const app = url.startsWith("/api/") ? 0 : i % apps.length;
  const [path, query = ""] = url.split("?");
  const payload = method === "GET" ? "" : path === "/api/checkout" ? '{"cartId":42}' : JSON.stringify({
    POST: {event: "view", page: "home"}, PUT: {columns: 3}, PATCH: {theme: "light"}
  }[method]);
  const json = code === 204 || code === 304 ? "" : JSON.stringify(data);
  const mime = "Content-Type: application/json; charset=utf-8";
  const requestRaw = [
    method + " " + url + " HTTP/2", "Host: " + domain, "Accept: application/json",
    "User-Agent: " + apps[app] + "/Demo", ...(payload ? [mime] : []), "", payload
  ].join("\r\n");
  const responseRaw = [
    "HTTP/2 " + code + " " + phrases[code], ...(json ? [mime] : []),
    "Cache-Control: no-cache", "Content-Length: " + size(json), "", json
  ].join("\r\n");
  return {
    id: 324 - i, host: "https://" + domain, port: 443, secure: true, tool: "Proxy", method, url, path, query,
    hasParams: !!(query || payload), paramCount: query ? 1 : payload ? Object.keys(JSON.parse(payload)).length : 0,
    statusCode: code, edited: false, length: size(responseRaw), mimeType: json ? "JSON" : "Other",
    extension: path.endsWith(".svg") ? "svg" : "", title: "", notes: "", tls: "TLS 1.3", ip: "192.0.2." + (10 + i),
    time: stamp(i), listenerPort: 8081, responseTimeMs: 12 + i * 17 % 148, protocol: "HTTP/2",
    inScope: true, clientPid: 24500 + app, clientProcess: apps[app], requestRaw, responseRaw
  };
});

export const frames: WsFrameItem[] = Array.from({length: 12}, (_, i) => {
  const payload = JSON.stringify({channel: "telemetry", event: i % 2 ? "ping" : "pong", seq: 36 - (i >> 1)});
  return {id: 72 - i, connectionId: 3, host: "stream.example.test", url: "/live", opcode: "Text",
    direction: i % 2 ? "To server" : "To client", length: size(payload), payload, preview: payload,
    edited: false, time: stamp(i), notes: ""};
});

export const streams: TcpPacketDto[] = Array.from({length: 16}, (_, i) => {
  const inbound = i % 2 === 1;
  const text = JSON.stringify(inbound ? {seq: i >> 1, state: "ok"} : {seq: i >> 1, sensor: "env", temp: 18 + i / 2});
  const hexPreview = Array.from(new TextEncoder().encode(text), n => n.toString(16).padStart(2, "0")).join(" ");
  const summary = "JSON · " + size(text) + " B";
  return {id: 1 + i, connectionId: 2, packetSeq: i + 1, listenerName: "Telemetry", listenerId: 1, time: stamp(15 - i),
    direction: inbound ? "S->C" : "C->S", target: "stream.example.test:9000", tls: false, protocol: "TCP",
    summary, length: size(text), rawBase64: btoa(text), hexPreview, textPreview: text, notes: "", edited: false,
    clientProcess: "node", clientPid: 24500, parsed: {
      detectedProtocol: "TCP", summary, byteLen: size(text), hexPreview, textUtf8: text, textEuckr: text
    }};
});

export const packets: UdpEvent[] = Array.from({length: 18}, (_, i) => {
  const seq = 9 - (i >> 1);
  const text = seq === 9 ? "Rust Suite UDP demo" : "Rust Suite UDP demo " + seq;
  const inbound = i % 2 === 0;
  return {id: 18 - i, timeMs: Date.now() - (i >> 1) * 1000 - (i % 2) * 16, inbound,
    localPort: 64501, remotePort: 64502, remoteIp: "192.0.2.35", bytes: size(text), process: {name: "node", pid: 24500},
    payloadBase64: btoa(text), outcome: inbound ? "received" : "sent"};
});

export const logs: McpLogEntryDto[] = http.slice(0, 4).reverse().flatMap(row => [row, row]).map((row, i) => {
  const toolName = i % 2 ? "get_http_message" : "list_proxy_history";
  const args = i % 2 ? {id: row.id} : {limit: 5};
  const values = i % 2 ? row : http.slice(0, 5).map(({id, method, url, statusCode}) => ({id, method, url, statusCode}));
  return {id: i + 1, time: stamp(7 - i), transport: "http", method: "tools/call", toolName,
    status: "ok", durationMs: 1 + i % 3, summary: i % 2 ? row.method + " " + row.url + " (" + row.statusCode + ")" : "5 entries",
    requestJson: JSON.stringify({jsonrpc: "2.0", id: i + 1, method: "tools/call", params: {name: toolName, arguments: args}}),
    responseJson: JSON.stringify({jsonrpc: "2.0", id: i + 1, result: {content: [{type: "text", text: JSON.stringify(values)}]}})};
});
export const notes: OrganizerItemDto[] = http.slice(0, 5).map((row, i) => ({
  ...row, collection: i < 3 ? "Inbox" : "Example", status: i % 2 ? "Done" : "New", notes: row.url
}));

// A fixed sample of public catalog pages for the read-only overview.
export const pages: SurfaceEndpointDto[] = ["/", "/catalog", "/help", "/news", "/about"].map((path, i) => ({
  id: "site-" + i, protocol: "http", host: "www.example.test", port: 443, secure: true, inScope: true,
  method: "GET", canonicalPath: path, rawPathsSample: [path], pathParamSamples: [], category: "page",
  isStatic: false, isMutating: false, observed: true, discoveredFrom: [], requestCount: 1,
  statuses: [200], mimeTypes: ["text/html"], avgResponseBytes: 4180 + i * 28, traits: [],
  params: [], responseFields: [], principalIds: [], authCells: [], sampleEntryIds: [], sampleTcpPacketIds: [],
  sampleWsFrameIds: [], lastSeen: stamp(i), annotation: {endpointId: "site-" + i, coverageStatus: "untested",
    humanPriority: false, notes: "", customTags: [], hypotheses: [], updatedBy: "", updatedAt: ""}
}));

export function workspace() {
  const view = new URLSearchParams(location.search).get("view");
  const activeTool = view === "udp" || view === "tcp" || view === "mcp" || view === "mobile" ? view : "proxy";
  return {
    activeTool,
    comparerItems: [http[0], http[14]].map((row, index) => ({id: index + 1, label: row.url, data: row.responseRaw})),
    repeaterTabs: http.slice(0, 2).map((row, i) => ({
      id: "rep-" + (i + 1), title: String(i + 1), host: "api.example.test", port: 443, secure: true,
      http2: true, requestRaw: row.requestRaw, responseRaw: row.responseRaw, notes: "",
      statusLine: row.responseRaw.split("\r\n")[0], history: [], historyIdx: -1
    })),
    decoderTabs: [{id: "dec-1", title: "1", input: "Rust Suite", steps: []}],
  };
}
