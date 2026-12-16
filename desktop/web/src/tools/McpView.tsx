import * as React from "react";
import {
  Activity,
  AlertTriangle,
  ArrowUpRight,
  Check,
  ChevronDown,
  ChevronRight,
  Copy,
  Globe,
  Link2,
  Play,
  RefreshCw,
  Search,
  Settings2,
  Shield,
  ShieldCheck,
  Square,
  Terminal,
  Trash2,
} from "lucide-react";
import { cn } from "@/lib/utils";
import { useI18n, type TranslationKey } from "@/lib/i18n";
import { backend, listenEvent } from "@/bridge/client";
import type {
  AiClientDto,
  CaptureDiagnoseDto,
  CaptureMode,
  McpConfigDto,
  McpLogEntryDto,
  McpProfileId,
  McpRiskLevel,
  McpStatusDto,
  ToolId,
} from "@/bridge/types";
import { SubTabStrip } from "@/components/workbench/SubTabStrip";
import { Button } from "@/components/ui/button";
import {
  ConfirmDialog,
  Dialog,
  DialogContent,
  DialogDescription,
  DialogTitle,
} from "@/components/ui/dialog";
import { Input } from "@/components/ui/input";
import {
  Select,
  SelectContent,
  SelectItem,
  SelectTrigger,
  SelectValue,
} from "@/components/ui/select";
import { Switch } from "@/components/ui/switch";
import {
  ResizableHandle,
  ResizablePanel,
  ResizablePanelGroup,
} from "@/components/ui/resizable";
import {
  DataGridTable,
  DataGridTh,
  useDataGridColumns,
  type DataGridColumnDef,
} from "@/components/workbench/DataGrid";

interface McpViewProps {
  status: McpStatusDto;
  logs: McpLogEntryDto[];
  onStatusChange: (next: McpStatusDto) => void;
  onLogsCleared: () => void;
  onJumpToTool?: (tool: ToolId) => void;
  onLaunchBrowser?: () => void;
  onNotifyError?: (message: string) => void;
}

type McpSubTab = "capture" | "plugins" | "activity";
type AdvancedModalTab = "engine" | "tools";
type ClientSnippetTab = "plugin" | "claude-code" | "dsh" | "live-proxy" | "sse";
type RiskFilter = "all" | McpRiskLevel;
type HistoryFilter = "all" | McpRiskLevel | "blocked";
type DetailViewMode = "summary" | "raw";

const TOOL_RISK_MAP: Record<string, McpRiskLevel> = {
  get_proxy_status: "read",
  list_proxy_history: "read",
  get_http_message: "read",
  search_http_traffic: "read",
  get_site_map: "read",
  list_scope_rules: "read",
  list_ws_history: "read",
  list_organizer_items: "read",
  list_issues: "read",
  decoder_transform: "read",
  decoder_smart_decode: "read",
  decoder_recipe: "read",
  decoder_analyze: "read",
  list_tcp_history: "read",
  get_tcp_packet: "read",
  inspect_binary_payload: "read",
  list_tcp_listeners: "read",
  build_protocol_packet: "read",
  get_tcp_codec: "read",
  decrypt_tcp_payload: "read",
  update_entry_note: "write",
  add_organizer_item: "write",
  delete_organizer_item: "write",
  set_scope_rules: "write",
  send_to_repeater: "write",
  send_to_intruder: "write",
  save_project: "write",
  send_http_request: "active",
  tcp_send_packet: "active",
  set_intercept: "active",
  browser_status: "read",
  browser_list_tabs: "read",
  browser_get_page_info: "read",
  browser_screenshot: "read",
  browser_get_storage: "read",
  browser_launch: "write",
  browser_manage_tabs: "write",
  browser_navigate: "active",
  browser_interact: "active",
  browser_eval_js: "active",
  get_attack_surface_overview: "read",
  query_attack_surface: "read",
  get_endpoint_dossier: "read",
  get_auth_matrix: "read",
  get_data_flows: "read",
  annotate_attack_surface: "write",
  discover_tools: "read",
};

const TOOL_ACTION_KEYS: Record<string, TranslationKey> = {
  get_proxy_status: "mcp.action.get_proxy_status",
  list_proxy_history: "mcp.action.list_proxy_history",
  get_http_message: "mcp.action.get_http_message",
  search_http_traffic: "mcp.action.search_http_traffic",
  get_site_map: "mcp.action.get_site_map",
  list_scope_rules: "mcp.action.list_scope_rules",
  list_ws_history: "mcp.action.list_ws_history",
  list_organizer_items: "mcp.action.list_organizer_items",
  list_issues: "mcp.action.list_issues",
  decoder_transform: "mcp.action.decoder_transform",
  decoder_smart_decode: "mcp.action.decoder_smart_decode",
  decoder_recipe: "mcp.action.decoder_recipe",
  decoder_analyze: "mcp.action.decoder_analyze",
  list_tcp_history: "mcp.action.list_tcp_history",
  get_tcp_packet: "mcp.action.get_tcp_packet",
  inspect_binary_payload: "mcp.action.inspect_binary_payload",
  list_tcp_listeners: "mcp.action.list_tcp_listeners",
  build_protocol_packet: "mcp.action.build_protocol_packet",
  get_tcp_codec: "mcp.action.get_tcp_codec",
  decrypt_tcp_payload: "mcp.action.decrypt_tcp_payload",
  update_entry_note: "mcp.action.update_entry_note",
  add_organizer_item: "mcp.action.add_organizer_item",
  delete_organizer_item: "mcp.action.delete_organizer_item",
  set_scope_rules: "mcp.action.set_scope_rules",
  send_to_repeater: "mcp.action.send_to_repeater",
  send_to_intruder: "mcp.action.send_to_intruder",
  save_project: "mcp.action.save_project",
  send_http_request: "mcp.action.send_http_request",
  tcp_send_packet: "mcp.action.tcp_send_packet",
  set_intercept: "mcp.action.set_intercept",
  browser_status: "mcp.action.browser_status",
  browser_list_tabs: "mcp.action.browser_list_tabs",
  browser_get_page_info: "mcp.action.browser_get_page_info",
  browser_screenshot: "mcp.action.browser_screenshot",
  browser_get_storage: "mcp.action.browser_get_storage",
  browser_launch: "mcp.action.browser_launch",
  browser_manage_tabs: "mcp.action.browser_manage_tabs",
  browser_navigate: "mcp.action.browser_navigate",
  browser_interact: "mcp.action.browser_interact",
  browser_eval_js: "mcp.action.browser_eval_js",
  get_attack_surface_overview: "mcp.action.get_attack_surface_overview",
  query_attack_surface: "mcp.action.query_attack_surface",
  get_endpoint_dossier: "mcp.action.get_endpoint_dossier",
  get_auth_matrix: "mcp.action.get_auth_matrix",
  get_data_flows: "mcp.action.get_data_flows",
  annotate_attack_surface: "mcp.action.annotate_attack_surface",
  discover_tools: "mcp.action.discover_tools",
};

const TOOL_DEST_MAP: Record<string, { tool: ToolId; navKey: TranslationKey }> = {
  get_proxy_status: { tool: "proxy", navKey: "nav.proxy" },
  list_proxy_history: { tool: "proxy", navKey: "nav.proxy" },
  get_http_message: { tool: "proxy", navKey: "nav.proxy" },
  search_http_traffic: { tool: "logger", navKey: "nav.logger" },
  get_site_map: { tool: "target", navKey: "nav.target" },
  list_scope_rules: { tool: "target", navKey: "nav.target" },
  set_scope_rules: { tool: "target", navKey: "nav.target" },
  list_ws_history: { tool: "proxy", navKey: "nav.proxy" },
  list_organizer_items: { tool: "organizer", navKey: "nav.organizer" },
  add_organizer_item: { tool: "organizer", navKey: "nav.organizer" },
  delete_organizer_item: { tool: "organizer", navKey: "nav.organizer" },
  decoder_transform: { tool: "decoder", navKey: "nav.decoder" },
  decoder_smart_decode: { tool: "decoder", navKey: "nav.decoder" },
  decoder_recipe: { tool: "decoder", navKey: "nav.decoder" },
  decoder_analyze: { tool: "decoder", navKey: "nav.decoder" },
  update_entry_note: { tool: "proxy", navKey: "nav.proxy" },
  send_to_repeater: { tool: "repeater", navKey: "nav.repeater" },
  send_to_intruder: { tool: "intruder", navKey: "nav.intruder" },
  send_http_request: { tool: "proxy", navKey: "nav.proxy" },
  set_intercept: { tool: "proxy", navKey: "nav.proxy" },
  list_tcp_history: { tool: "tcp", navKey: "nav.tcp" },
  get_tcp_packet: { tool: "tcp", navKey: "nav.tcp" },
  inspect_binary_payload: { tool: "tcp", navKey: "nav.tcp" },
  list_tcp_listeners: { tool: "tcp", navKey: "nav.tcp" },
  build_protocol_packet: { tool: "tcp", navKey: "nav.tcp" },
  tcp_send_packet: { tool: "tcp", navKey: "nav.tcp" },
  get_tcp_codec: { tool: "tcp", navKey: "nav.tcp" },
  decrypt_tcp_payload: { tool: "tcp", navKey: "nav.tcp" },
  browser_status: { tool: "proxy", navKey: "nav.proxy" },
  browser_list_tabs: { tool: "proxy", navKey: "nav.proxy" },
  browser_get_page_info: { tool: "proxy", navKey: "nav.proxy" },
  browser_screenshot: { tool: "proxy", navKey: "nav.proxy" },
  browser_get_storage: { tool: "proxy", navKey: "nav.proxy" },
  browser_launch: { tool: "proxy", navKey: "nav.proxy" },
  browser_manage_tabs: { tool: "proxy", navKey: "nav.proxy" },
  browser_navigate: { tool: "proxy", navKey: "nav.proxy" },
  browser_interact: { tool: "proxy", navKey: "nav.proxy" },
  browser_eval_js: { tool: "proxy", navKey: "nav.proxy" },
  get_attack_surface_overview: { tool: "target", navKey: "nav.target" },
  query_attack_surface: { tool: "target", navKey: "nav.target" },
  get_endpoint_dossier: { tool: "target", navKey: "nav.target" },
  get_auth_matrix: { tool: "target", navKey: "nav.target" },
  get_data_flows: { tool: "target", navKey: "nav.target" },
  annotate_attack_surface: { tool: "target", navKey: "nav.target" },
};

const SYSTEM_METHODS = new Set([
  "initialize",
  "notifications/initialized",
  "ping",
  "tools/list",
  "resources/list",
]);

function isLoopbackHost(host: string): boolean {
  const h = host.trim().toLowerCase();
  return h === "127.0.0.1" || h === "localhost" || h === "::1";
}

function safeParseJson(raw: string): Record<string, unknown> | null {
  try {
    const parsed = JSON.parse(raw);
    if (parsed && typeof parsed === "object" && !Array.isArray(parsed)) {
      return parsed as Record<string, unknown>;
    }
  } catch {
    // ignore malformed json
  }
  return null;
}

function extractCallArguments(row: McpLogEntryDto): Record<string, unknown> {
  const parsed = safeParseJson(row.requestJson);
  if (!parsed) return {};
  const params = parsed.params as Record<string, unknown> | undefined;
  if (!params || typeof params !== "object") return {};
  if (row.method === "tools/call") {
    const args = params.arguments;
    if (args && typeof args === "object" && !Array.isArray(args)) {
      return args as Record<string, unknown>;
    }
    return {};
  }
  return params;
}

interface ExtractedMcpImage {
  mimeType: string;
  data: string;
  omitted: boolean;
}

function extractStructuredResult(row: McpLogEntryDto): {
  data: Record<string, unknown> | null;
  errorText: string | null;
  image: ExtractedMcpImage | null;
} {
  const parsed = safeParseJson(row.responseJson);
  if (!parsed) return { data: null, errorText: null, image: null };

  const rpcErr = parsed.error as Record<string, unknown> | undefined;
  if (rpcErr && typeof rpcErr === "object") {
    return {
      data: null,
      errorText: String(rpcErr.message ?? "JSON-RPC error"),
      image: null,
    };
  }

  const res = parsed.result as Record<string, unknown> | undefined;
  if (!res || typeof res !== "object") return { data: null, errorText: null, image: null };

  const content = Array.isArray(res.content)
    ? (res.content as Array<Record<string, unknown>>)
    : [];
  const firstText = content.find((c) => typeof c?.text === "string")?.text as
    | string
    | undefined;
  const imageBlock = content.find(
    (c) => c?.type === "image" && typeof c?.mimeType === "string",
  );
  const image: ExtractedMcpImage | null = imageBlock
    ? typeof imageBlock.data === "string" && imageBlock.data.length > 0
      ? {
          mimeType: String(imageBlock.mimeType),
          data: imageBlock.data,
          omitted: false,
        }
      : imageBlock.omittedFromLog
        ? {
            mimeType: String(imageBlock.mimeType ?? "image/png"),
            data: "",
            omitted: true,
          }
        : null
    : null;

  if (res.isError) {
    return { data: null, errorText: firstText || row.summary, image: null };
  }

  if (
    res.structuredContent &&
    typeof res.structuredContent === "object" &&
    !Array.isArray(res.structuredContent)
  ) {
    return {
      data: res.structuredContent as Record<string, unknown>,
      errorText: null,
      image,
    };
  }

  if (firstText) {
    const unwrapped = safeParseJson(firstText);
    if (unwrapped) {
      return { data: unwrapped, errorText: null, image };
    }
    return { data: { text: firstText }, errorText: null, image };
  }

  if (Array.isArray(res.contents) && res.contents.length > 0) {
    const firstItem = res.contents[0] as Record<string, unknown>;
    if (typeof firstItem?.text === "string") {
      const unwrapped = safeParseJson(firstItem.text);
      if (unwrapped) return { data: unwrapped, errorText: null, image };
      return { data: { uri: firstItem.uri, text: firstItem.text }, errorText: null, image };
    }
  }

  return { data: res, errorText: null, image };
}

function formatRawResponseForDisplay(raw: string): string {
  if (raw.length < 4096 || !raw.includes('"type": "image"')) {
    return raw;
  }
  return raw.replace(
    /("data"\s*:\s*")([A-Za-z0-9+/=]{2048,})(")/g,
    (_m, pre, b64: string, post) =>
      `${pre}<base64 image omitted in raw view: ${b64.length} chars>${post}`,
  );
}

function firstRequestLine(raw: string): string {
  const line = raw.split(/\r?\n/, 1)[0]?.trim() ?? "";
  return line.length > 64 ? `${line.slice(0, 61)}...` : line;
}

function summarizeTarget(row: McpLogEntryDto, args: Record<string, unknown>): string {
  const tool = row.toolName;
  if (row.method === "resources/read") {
    return String(args.uri ?? "-");
  }
  if (row.method === "initialize") {
    const ci = args.clientInfo as Record<string, unknown> | undefined;
    if (ci?.name) {
      return `${String(ci.name)}${ci.version ? ` v${String(ci.version)}` : ""}`;
    }
    return String(args.protocolVersion ?? "-");
  }
  if (!tool) return "-";

  switch (tool) {
    case "list_proxy_history": {
      const parts: string[] = [];
      if (args.host) parts.push(`host=${String(args.host)}`);
      if (args.method) parts.push(String(args.method).toUpperCase());
      if (args.search) parts.push(`"${String(args.search)}"`);
      if (args.in_scope_only) parts.push("in-scope");
      if (args.limit != null) parts.push(`limit=${String(args.limit)}`);
      return parts.length ? parts.join(", ") : "all recent";
    }
    case "get_http_message":
      return args.id != null ? `#${String(args.id)}` : "-";
    case "search_http_traffic":
      return args.query ? `"${String(args.query)}"${args.regex ? " (regex)" : ""}` : "-";
    case "get_site_map":
      return args.in_scope_only ? "in-scope hosts" : "all hosts";
    case "get_attack_surface_overview": {
      const parts: string[] = [];
      if (args.host) parts.push(`host=${String(args.host)}`);
      if (args.in_scope_only) parts.push("in-scope");
      return parts.length ? parts.join(", ") : "full attack surface";
    }
    case "query_attack_surface": {
      const parts: string[] = [];
      if (args.host) parts.push(`host=${String(args.host)}`);
      if (args.protocol) parts.push(String(args.protocol).toUpperCase());
      if (args.category) parts.push(String(args.category));
      if (args.trait || args.trait_key) parts.push(String(args.trait ?? args.trait_key));
      if (args.principal_id) parts.push(`principal=${String(args.principal_id)}`);
      if (args.coverage_status) parts.push(`[${String(args.coverage_status)}]`);
      if (args.in_scope_only) parts.push("in-scope");
      if (args.include_static) parts.push("+static");
      if (args.has_params_only) parts.push("has-params");
      if (args.mutating_only) parts.push("mutating");
      if (args.unvisited_only) parts.push("unvisited");
      if (args.human_priority_only) parts.push("starred");
      if (args.search) parts.push(`"${String(args.search)}"`);
      return parts.length ? parts.join(", ") : "canonical endpoints";
    }
    case "get_endpoint_dossier":
      return args.endpoint_id ? String(args.endpoint_id) : "-";
    case "get_auth_matrix": {
      const parts: string[] = [];
      if (args.host) parts.push(`host=${String(args.host)}`);
      if (args.in_scope_only) parts.push("in-scope");
      if (args.diffs_only || args.anomalies_only) parts.push("status diffs only");
      return parts.length ? parts.join(", ") : "all principals";
    }
    case "get_data_flows": {
      const parts: string[] = [];
      if (args.value_kind) parts.push(String(args.value_kind).toUpperCase());
      if (args.endpoint_id) parts.push(String(args.endpoint_id));
      return parts.length ? parts.join(", ") : "all flows";
    }
    case "annotate_attack_surface": {
      const parts: string[] = [];
      if (args.endpoint_id) parts.push(String(args.endpoint_id));
      if (args.coverage_status) parts.push(`[${String(args.coverage_status)}]`);
      if (args.human_priority === true) parts.push("★");
      if (args.human_priority === false) parts.push("☆");
      if (typeof args.notes === "string" && args.notes.trim()) {
        const n = args.notes.trim();
        parts.push(`"${n.length > 20 ? `${n.slice(0, 20)}...` : n}"`);
      }
      if (Array.isArray(args.add_tags) && args.add_tags.length > 0) {
        parts.push(`+${args.add_tags.length} tags`);
      }
      if (Array.isArray(args.remove_tags) && args.remove_tags.length > 0) {
        parts.push(`-${args.remove_tags.length} tags`);
      }
      const hyp = args.hypothesis as Record<string, unknown> | undefined;
      if (hyp && typeof hyp.title === "string" && hyp.title.trim()) {
        parts.push(`hyp="${hyp.title.trim().slice(0, 24)}"`);
      }
      if (args.principal_id && typeof args.principal_label === "string") {
        parts.push(
          args.principal_label.trim()
            ? `label="${args.principal_label.trim()}"`
            : `clear label (${String(args.principal_id)})`,
        );
      }
      return parts.join(" ") || "-";
    }
    case "list_ws_history":
      return args.host ? `host=${String(args.host)}` : "all frames";
    case "list_organizer_items":
      return args.collection ? String(args.collection) : "all collections";
    case "decoder_transform": {
      const op = String(args.op ?? "");
      const inp = String(args.input ?? "");
      const preview = inp.length > 26 ? `${inp.slice(0, 26)}...` : inp;
      return op ? `${op} (${preview})` : preview || "-";
    }
    case "update_entry_note": {
      const parts: string[] = [];
      if (args.id != null) parts.push(`#${String(args.id)}`);
      if (args.highlight) parts.push(`[${String(args.highlight)}]`);
      if (args.notes) {
        const note = String(args.notes);
        parts.push(note.length > 36 ? `${note.slice(0, 36)}...` : note);
      }
      return parts.join(" ") || "-";
    }
    case "add_organizer_item": {
      const col = String(args.collection ?? "Inbox");
      if (args.entry_id != null) return `#${String(args.entry_id)} → ${col}`;
      return `${String(args.host ?? "item")} → ${col}`;
    }
    case "delete_organizer_item": {
      if (args.id != null) return `#${String(args.id)}`;
      return args.collection ? `collection=${String(args.collection)}` : "-";
    }
    case "set_scope_rules": {
      const rules = Array.isArray(args.rules) ? args.rules : [];
      const first = rules[0] as Record<string, unknown> | undefined;
      const prefix = first?.prefix ? String(first.prefix) : "";
      return rules.length > 1
        ? `${prefix} (+${rules.length - 1})`
        : prefix || `${rules.length} rules`;
    }
    case "send_to_repeater": {
      const host = String(args.host ?? "");
      const reqLine = typeof args.raw_request === "string" ? firstRequestLine(args.raw_request) : "";
      const pathPart = reqLine.split(/\s+/).slice(0, 2).join(" ");
      return [args.title ? `[${String(args.title)}]` : "", pathPart || host].filter(Boolean).join(" ");
    }
    case "send_to_intruder":
      return String(args.target ?? args.title ?? "-");
    case "send_http_request": {
      const host = String(args.host ?? "");
      const reqLine = typeof args.raw_request === "string" ? firstRequestLine(args.raw_request) : "";
      const parts = reqLine.split(/\s+/);
      if (parts.length >= 2) {
        return `${parts[0]} ${host}${parts[1]}`;
      }
      return host || "-";
    }
    case "set_intercept":
      return args.enabled ? "Intercept ON" : "Intercept OFF";
    case "browser_launch":
      return args.url ? String(args.url) : "proxied Chromium";
    case "browser_navigate": {
      const act = String(args.action ?? "goto");
      return args.url ? `${act} ${String(args.url)}` : act;
    }
    case "browser_interact": {
      const act = String(args.action ?? "interact");
      const target = args.selector ?? args.text ?? args.key ?? "";
      return target ? `${act} ${String(target)}` : act;
    }
    case "browser_manage_tabs": {
      const act = String(args.action ?? "tab");
      const target = args.url ?? args.tab_id ?? "";
      return target ? `${act} ${String(target)}` : act;
    }
    case "browser_screenshot": {
      const fmt = String(args.format ?? "png").toUpperCase();
      return args.full_page ? `${fmt} (full page)` : fmt;
    }
    case "browser_get_page_info":
    case "browser_get_storage":
      return args.tab_id ? `tab ${String(args.tab_id).slice(0, 10)}` : "active tab";
    case "browser_eval_js": {
      const expr = String(args.expression ?? "");
      return expr.length > 44 ? `${expr.slice(0, 41)}...` : expr || "-";
    }
    default: {
      const entries = Object.entries(args);
      if (!entries.length) return "-";
      return entries
        .slice(0, 3)
        .map(([k, v]) => `${k}=${typeof v === "string" ? v : JSON.stringify(v)}`)
        .join(", ");
    }
  }
}

function getRowCategory(row: McpLogEntryDto): McpRiskLevel | "system" {
  if (row.toolName && TOOL_RISK_MAP[row.toolName]) {
    return TOOL_RISK_MAP[row.toolName];
  }
  if (row.method === "resources/read") return "read";
  return "system";
}

function buildEndpointWithProfile(baseUrl: string, profile: McpProfileId): string {
  if (profile === "full") return baseUrl;
  return `${baseUrl}?profile=${profile}`;
}

function buildClientSnippet(
  tab: ClientSnippetTab,
  profile: McpProfileId,
  status: McpStatusDto,
): string {
  const { endpointUrl, sseUrl, config } = status;
  const profiledUrl = buildEndpointWithProfile(endpointUrl, profile);
  if (tab === "plugin") {
    const serverDef: Record<string, unknown> = {
      type: "streamable-http",
      url: profiledUrl,
    };
    if (config.requireAuth && config.authToken) {
      serverDef.headers = {
        Authorization: `Bearer ${config.authToken}`,
      };
    }
    return JSON.stringify(
      {
        $schema: "https://agent-plugins.org/schemas/1.0.0/mcp.schema.json",
        mcpServers: {
          "rust-suite": serverDef,
        },
      },
      null,
      2,
    );
  }
  if (tab === "claude-code") {
    const authFlag =
      config.requireAuth && config.authToken
        ? ` \\\n  --header "Authorization: Bearer ${config.authToken}"`
        : "";
    return [
      `# 1. Direct MCP connection (${profile} profile)`,
      `claude mcp add --transport http rust-suite "${profiledUrl}"${authFlag}`,
      ``,
      `# 2. Or load the bundled cross-agent plugin (skills + MCP)`,
      `#    open-suite-rs/plugin/.claude-plugin/plugin.json`,
    ].join("\n");
  }
  if (tab === "dsh") {
    const authLines =
      config.requireAuth && config.authToken
        ? `      headers:\n        Authorization: !!js "'Bearer ' + (process.env.RUST_SUITE_MCP_TOKEN || '')"\n`
        : "";
    const tokenHint = config.requireAuth
      ? `# Export once before launching DSH:\n# export RUST_SUITE_MCP_TOKEN="$(cat ~/.rustsuite/mcp.token)"\n`
      : "";
    return `${tokenHint}# Add to $DSH_HOME/profiles/web/cordis.patch.yml (or: dsh plugin add ./plugin/dsh)
- insert:
    id: rust-suite-mcp
    name: "@deepseek-ai/dsh-mcp-client"
    config:
      serverName: rustsuite
      transport: streamable-http
      url: "${profiledUrl}"
      toolLoading: on-demand
${authLines}`;
  }
  if (tab === "live-proxy") {
    const envPath = status.proxyEnvPath || "~/.rustsuite/proxy-active.env";
    const bundlePath = status.caBundlePath || "~/.rustsuite/ca/public/ca-bundle.pem";
    const proxyUrl = status.proxyUrl || "http://127.0.0.1:8080";
    const proxyPort = proxyUrl.split(":").pop() || "8080";
    return `# 1. Live toggle for already-running shell/coding agents (zero restart):
#    Turn ON/OFF "Live agent proxy env" above — next command picks it up automatically.
[ -f "${envPath}" ] && . "${envPath}"

# 2. One-shot command with public CA bundle (LLM APIs auto-bypassed):
HTTP_PROXY="${proxyUrl}" HTTPS_PROXY="${proxyUrl}" \\
SSL_CERT_FILE="${bundlePath}" REQUESTS_CA_BUNDLE="${bundlePath}" \\
NODE_EXTRA_CA_CERTS="${status.caPemPath || "~/.rustsuite/ca/public/ca.pem"}" \\
  curl -i https://target.example

# 3. Docker-isolated agent sidecar (read-only public CA only, never ca.p12):
docker run --rm \\
  --add-host=host.docker.internal:host-gateway \\
  -v "${bundlePath}:/etc/rustsuite/ca-bundle.pem:ro" \\
  -e HTTP_PROXY="http://host.docker.internal:${proxyPort}" \\
  -e HTTPS_PROXY="http://host.docker.internal:${proxyPort}" \\
  -e SSL_CERT_FILE="/etc/rustsuite/ca-bundle.pem" \\
  <agent-image>`;
  }
  const sseDef: Record<string, unknown> = {
    url: sseUrl,
    transport: "sse",
  };
  if (config.requireAuth && config.authToken) {
    sseDef.headers = {
      Authorization: `Bearer ${config.authToken}`,
    };
  }
  return JSON.stringify(
    {
      mcpServers: {
        "rust-suite-sse": sseDef,
      },
    },
    null,
    2,
  );
}

function CategoryPill({
  category,
  blocked,
}: {
  category: McpRiskLevel | "system";
  blocked?: boolean;
}) {
  const { t } = useI18n();
  const label =
    category === "read"
      ? t("mcp.riskRead")
      : category === "write"
        ? t("mcp.riskWrite")
        : category === "active"
          ? t("mcp.riskActive")
          : t("mcp.riskSystem");

  const colorClass =
    category === "system"
      ? "bg-secondary/60 text-muted-foreground border-border"
      : "bg-secondary/70 text-foreground border-border";

  const dotClass =
    category === "read"
      ? "bg-muted-foreground/75"
      : category === "write"
        ? "bg-[var(--warn-fg)]"
        : category === "active"
          ? "bg-[var(--err-fg)]"
          : "bg-muted-foreground/45";

  return (
    <span className="inline-flex items-center gap-1.5">
      <span
        className={cn(
          "inline-flex items-center gap-1.5 rounded-sm border px-1.5 py-0.5 text-xs font-medium leading-none whitespace-nowrap",
          colorClass,
        )}
      >
        <span className={cn("h-1.5 w-1.5 rounded-full shrink-0", dotClass)} aria-hidden="true" />
        <span>{label}</span>
      </span>
      {blocked && (
        <span className="rounded-sm border border-border bg-muted px-1.5 py-0.5 text-xs font-medium leading-none text-muted-foreground whitespace-nowrap">
          {t("mcp.blockedTag")}
        </span>
      )}
    </span>
  );
}

function OutcomeCell({ status, summary }: { status: McpLogEntryDto["status"]; summary: string }) {
  const dot =
    status === "ok"
      ? "bg-[var(--ok-fg)]"
      : status === "blocked"
        ? "bg-[var(--warn-fg)]"
        : "bg-[var(--err-fg)]";
  const textTone =
    status === "ok"
      ? "text-foreground"
      : status === "blocked"
        ? "text-[var(--warn-fg)] font-medium"
        : "text-[var(--err-fg)] font-medium";
  return (
    <span className={cn("inline-flex max-w-full items-center gap-1.5 text-xs", textTone)}>
      <span className={cn("h-1.5 w-1.5 rounded-full shrink-0", dot)} aria-hidden="true" />
      <span className="truncate">{summary}</span>
    </span>
  );
}

function renderHttpStatusDot(code: number) {
  const tone =
    code >= 500
      ? "rs-status-5xx"
      : code >= 400
        ? "rs-status-4xx"
        : code >= 300
          ? "rs-status-3xx"
          : code >= 200
            ? "rs-status-2xx"
            : "text-muted-foreground";
  return <span className={cn("rs-status-pill", tone)}>{code}</span>;
}

export function McpView({
  status,
  logs,
  onStatusChange,
  onLogsCleared,
  onJumpToTool,
  onLaunchBrowser,
  onNotifyError,
}: McpViewProps) {
  const { t } = useI18n();
  const [subTab, setSubTab] = React.useState<McpSubTab>("capture");
  const [busy, setBusy] = React.useState(false);
  const [localError, setLocalError] = React.useState<string | null>(null);

  // Agent traffic capture tab state
  const [captureBusy, setCaptureBusy] = React.useState(false);
  const [tcpCaptureBusy, setTcpCaptureBusy] = React.useState(false);
  const [caBusy, setCaBusy] = React.useState(false);
  const [clearBypassBusy, setClearBypassBusy] = React.useState(false);
  const [diagBusy, setDiagBusy] = React.useState(false);
  const [diagResult, setDiagResult] = React.useState<CaptureDiagnoseDto | null>(null);
  const [terminalNotice, setTerminalNotice] = React.useState<string | null>(null);

  // Auto-detected local AI clients for one-click plugin install
  const [aiClients, setAiClients] = React.useState<AiClientDto[]>([]);
  const [clientBusyId, setClientBusyId] = React.useState<string | null>(null);
  const [syncAllBusy, setSyncAllBusy] = React.useState(false);
  const [clientNotice, setClientNotice] = React.useState<{
    kind: "connected" | "disconnected" | "synced";
    name: string;
  } | null>(null);
  const [manualSetupOpen, setManualSetupOpen] = React.useState(false);

  // Advanced settings modal (power-user engine & per-tool permissions)
  const [advancedOpen, setAdvancedOpen] = React.useState(false);
  const [advancedTab, setAdvancedTab] = React.useState<AdvancedModalTab>("engine");

  React.useEffect(() => {
    void backend
      .aiClientsList()
      .then(setAiClients)
      .catch(() => {});
    let disposed = false;
    let unlisten: (() => void) | null = null;
    void listenEvent<AiClientDto[]>("ai-clients-changed", (next) => {
      if (!disposed) setAiClients(next);
    }).then((fn) => {
      if (disposed) {
        fn();
      } else {
        unlisten = fn;
      }
    });
    return () => {
      disposed = true;
      unlisten?.();
    };
  }, []);

  // Connection form drafts synced when server config changes
  const [hostDraft, setHostDraft] = React.useState(status.config.host);
  const [portDraft, setPortDraft] = React.useState(String(status.config.port));
  const [maxBodyDraft, setMaxBodyDraft] = React.useState(String(status.config.maxBodyBytes));

  React.useEffect(() => {
    setHostDraft(status.config.host);
    setPortDraft(String(status.config.port));
    setMaxBodyDraft(String(status.config.maxBodyBytes));
  }, [status.config.host, status.config.port, status.config.maxBodyBytes]);

  // Copy feedback
  const [copiedKey, setCopiedKey] = React.useState<string | null>(null);
  const copyText = React.useCallback((key: string, text: string) => {
    if (navigator.clipboard?.writeText) {
      void navigator.clipboard.writeText(text);
    }
    setCopiedKey(key);
    window.setTimeout(() => {
      setCopiedKey((prev) => (prev === key ? null : prev));
    }, 1600);
  }, []);

  // Client setup tab & snippet profile (inside collapsed Manual setup)
  const [snippetTab, setSnippetTab] = React.useState<ClientSnippetTab>("plugin");
  const [snippetProfile, setSnippetProfile] = React.useState<McpProfileId>("core");

  // Activity history filters & inspector state
  const [historySearch, setHistorySearch] = React.useState("");
  const [historyFilter, setHistoryFilter] = React.useState<HistoryFilter>("all");
  const [showSystemEvents, setShowSystemEvents] = React.useState(false);
  const [selectedLogId, setSelectedLogId] = React.useState<number | null>(null);
  const [detailViewMode, setDetailViewMode] = React.useState<DetailViewMode>("summary");

  // Permissions tab filters
  const [toolSearch, setToolSearch] = React.useState("");
  const [riskFilter, setRiskFilter] = React.useState<RiskFilter>("all");

  // Confirmation dialogs
  const [confirmClearLogsOpen, setConfirmClearLogsOpen] = React.useState(false);
  const [confirmRotateTokenOpen, setConfirmRotateTokenOpen] = React.useState(false);
  const activityRowRefs = React.useRef<Map<number, HTMLTableRowElement>>(new Map());

  const mcpActivityGridCols = React.useMemo<
    readonly DataGridColumnDef<
      | "id"
      | "time"
      | "category"
      | "action"
      | "target"
      | "outcome"
      | "duration"
    >[]
  >(
    () => [
      { id: "id", defaultWidth: 48, minWidth: 40, align: "right" },
      { id: "time", defaultWidth: 86, minWidth: 68 },
      { id: "category", defaultWidth: 92, minWidth: 72 },
      { id: "action", defaultWidth: 220, minWidth: 120 },
      { id: "target", defaultWidth: 270, minWidth: 120 },
      { id: "outcome", defaultWidth: 220, minWidth: 100 },
      { id: "duration", defaultWidth: 78, minWidth: 60, align: "right" },
    ],
    [],
  );
  const mcpActivityGrid = useDataGridColumns(
    "mcp.activityHistory",
    mcpActivityGridCols,
  );

  const reportError = React.useCallback(
    (err: unknown) => {
      const msg = err instanceof Error ? err.message : String(err);
      setLocalError(msg);
      onNotifyError?.(msg);
    },
    [onNotifyError],
  );

  const handleToggleServer = React.useCallback(async () => {
    setBusy(true);
    setLocalError(null);
    try {
      const next = status.running ? await backend.mcpStop() : await backend.mcpStart();
      onStatusChange(next);
    } catch (err) {
      reportError(err);
    } finally {
      setBusy(false);
    }
  }, [status.running, onStatusChange, reportError]);

  const saveConfigPatch = React.useCallback(
    async (patch: Partial<McpConfigDto>) => {
      setLocalError(null);
      try {
        const nextCfg: McpConfigDto = {
          ...status.config,
          ...patch,
        };
        const next = await backend.mcpSaveConfig(nextCfg);
        onStatusChange(next);
      } catch (err) {
        reportError(err);
      }
    },
    [status.config, onStatusChange, reportError],
  );

  const handleApplyNetworkConfig = React.useCallback(async () => {
    const parsedPort = Number.parseInt(portDraft, 10);
    const parsedMax = Number.parseInt(maxBodyDraft, 10);
    const port = Number.isFinite(parsedPort) ? Math.max(1024, Math.min(65535, parsedPort)) : 9877;
    const maxBodyBytes = Number.isFinite(parsedMax)
      ? Math.max(1024, Math.min(2 * 1024 * 1024, parsedMax))
      : 16384;
    await saveConfigPatch({
      host: hostDraft.trim() || "127.0.0.1",
      port,
      maxBodyBytes,
    });
    void backend.aiClientsList().then(setAiClients).catch(() => {});
    if (aiClients.some((c) => c.connected)) {
      setClientNotice({
        kind: "synced",
        name: `http://${hostDraft.trim() || "127.0.0.1"}:${port}/mcp`,
      });
    }
  }, [hostDraft, portDraft, maxBodyDraft, saveConfigPatch, aiClients]);

  const handleToggleTcpCapture = React.useCallback(
    async (enabled: boolean) => {
      if (tcpCaptureBusy) return;
      setTcpCaptureBusy(true);
      setLocalError(null);
      setDiagResult(null);
      try {
        const next = await backend.proxyCaptureSetTcp(enabled);
        onStatusChange(next);
      } catch (err) {
        reportError(err);
      } finally {
        setTcpCaptureBusy(false);
      }
    },
    [tcpCaptureBusy, onStatusChange, reportError],
  );

  const handleSyncAllClients = React.useCallback(async () => {
    setSyncAllBusy(true);
    setLocalError(null);
    try {
      const updated = await backend.aiClientsSyncAll();
      setAiClients(updated);
      setClientNotice({ kind: "synced", name: status.endpointUrl });
      if (diagResult) {
        const refreshed = await backend.proxyCaptureDiagnose();
        setDiagResult(refreshed);
      }
    } catch (err) {
      reportError(err);
    } finally {
      setSyncAllBusy(false);
    }
  }, [status.endpointUrl, diagResult, reportError]);

  const handleSetCaptureMode = React.useCallback(
    async (mode: CaptureMode) => {
      if (captureBusy) return;
      setCaptureBusy(true);
      setLocalError(null);
      setDiagResult(null);
      try {
        const next = await backend.proxyCaptureSetMode(mode);
        onStatusChange(next);
      } catch (err) {
        reportError(err);
      } finally {
        setCaptureBusy(false);
      }
    },
    [captureBusy, onStatusChange, reportError],
  );

  const handleToggleOsCaTrust = React.useCallback(
    async (trusted: boolean) => {
      setCaBusy(true);
      setLocalError(null);
      try {
        const next = await backend.mcpSetOsCaTrust(trusted);
        onStatusChange(next);
      } catch (err) {
        reportError(err);
      } finally {
        setCaBusy(false);
      }
    },
    [onStatusChange, reportError],
  );

  const handleClearAutoBypassed = React.useCallback(async () => {
    setClearBypassBusy(true);
    setLocalError(null);
    try {
      const next = await backend.mcpClearAutoBypassedHosts();
      onStatusChange(next);
    } catch (err) {
      reportError(err);
    } finally {
      setClearBypassBusy(false);
    }
  }, [onStatusChange, reportError]);

  const handleLaunchProxyTerminal = React.useCallback(async () => {
    setLocalError(null);
    try {
      const app = await backend.proxyLaunchTerminal();
      setTerminalNotice(t("capture.terminalLaunched", { app }));
      window.setTimeout(() => setTerminalNotice(null), 3200);
    } catch (err) {
      reportError(err);
    }
  }, [reportError, t]);

  const handleRunCaptureDiagnose = React.useCallback(async () => {
    setDiagBusy(true);
    setLocalError(null);
    try {
      const res = await backend.proxyCaptureDiagnose();
      setDiagResult(res);
    } catch (err) {
      reportError(err);
    } finally {
      setDiagBusy(false);
    }
  }, [reportError]);

  const handleToggleAiClient = React.useCallback(
    async (client: AiClientDto) => {
      setClientBusyId(client.id);
      setLocalError(null);
      setClientNotice(null);
      const nextConnect = !client.connected;
      try {
        const res = await backend.aiClientToggle(client.id, nextConnect);
        setAiClients(res.clients);
        onStatusChange(res.mcpStatus);
        setClientNotice({
          kind: nextConnect ? "connected" : "disconnected",
          name: client.name,
        });
      } catch (err) {
        reportError(err);
      } finally {
        setClientBusyId(null);
      }
    },
    [onStatusChange, reportError],
  );

  const handleRotateToken = React.useCallback(async () => {
    setLocalError(null);
    try {
      const next = await backend.mcpRotateToken();
      onStatusChange(next);
      void backend.aiClientsList().then(setAiClients).catch(() => {});
      if (aiClients.some((c) => c.connected)) {
        setClientNotice({ kind: "synced", name: next.endpointUrl });
      }
    } catch (err) {
      reportError(err);
    }
  }, [onStatusChange, reportError, aiClients]);

  const handleToggleTool = React.useCallback(
    async (toolName: string, enable: boolean) => {
      const current = new Set(status.config.disabledTools);
      if (enable) {
        current.delete(toolName);
      } else {
        current.add(toolName);
      }
      await saveConfigPatch({ disabledTools: Array.from(current) });
    },
    [status.config.disabledTools, saveConfigPatch],
  );

  const handleApplyPreset = React.useCallback(
    async (preset: "all" | "readonly" | "none") => {
      if (preset === "all") {
        await saveConfigPatch({ readOnly: false, disabledTools: [] });
      } else if (preset === "readonly") {
        await saveConfigPatch({ readOnly: true, disabledTools: [] });
      } else {
        await saveConfigPatch({
          disabledTools: status.tools.map((item) => item.name),
        });
      }
    },
    [status.tools, saveConfigPatch],
  );

  const handleClearLogs = React.useCallback(async () => {
    try {
      await backend.mcpClearLogs();
      setSelectedLogId(null);
      onLogsCleared();
    } catch (err) {
      reportError(err);
    }
  }, [onLogsCleared, reportError]);

  const resolveActionTitle = React.useCallback(
    (row: McpLogEntryDto): string => {
      if (row.toolName && TOOL_ACTION_KEYS[row.toolName]) {
        return t(TOOL_ACTION_KEYS[row.toolName]);
      }
      if (row.method === "resources/read") return t("mcp.action.resources_read");
      if (row.method === "initialize") return t("mcp.action.initialize");
      if (row.method === "tools/list") return t("mcp.action.tools_list");
      if (row.method === "resources/list") return t("mcp.action.resources_list");
      if (row.method === "ping") return t("mcp.action.ping");
      return row.toolName || row.method;
    },
    [t],
  );

  const enrichedLogs = React.useMemo(() => {
    return [...logs].reverse().map((row) => {
      const args = extractCallArguments(row);
      const category = getRowCategory(row);
      const isSystem = SYSTEM_METHODS.has(row.method) && !row.toolName;
      const actionTitle = resolveActionTitle(row);
      const targetText = summarizeTarget(row, args);
      return { row, args, category, isSystem, actionTitle, targetText };
    });
  }, [logs, resolveActionTitle]);

  const actionCounts = React.useMemo(() => {
    let meaningful = 0;
    let read = 0;
    let write = 0;
    let active = 0;
    let blocked = 0;
    for (const item of enrichedLogs) {
      if (!item.isSystem) meaningful += 1;
      if (item.row.status !== "ok") blocked += 1;
      if (item.category === "read") read += 1;
      else if (item.category === "write") write += 1;
      else if (item.category === "active") active += 1;
    }
    return { meaningful, read, write, active, blocked };
  }, [enrichedLogs]);

  const filteredActivity = React.useMemo(() => {
    const q = historySearch.trim().toLowerCase();
    return enrichedLogs.filter((item) => {
      if (!showSystemEvents && item.isSystem) return false;
      if (historyFilter === "blocked") {
        if (item.row.status === "ok") return false;
      } else if (historyFilter !== "all") {
        if (item.category !== historyFilter) return false;
      }
      if (!q) return true;
      return `${item.actionTitle} ${item.row.toolName ?? ""} ${item.row.method} ${item.targetText} ${item.row.summary}`
        .toLowerCase()
        .includes(q);
    });
  }, [enrichedLogs, showSystemEvents, historyFilter, historySearch]);

  const selectedItem = React.useMemo(() => {
    if (selectedLogId != null) {
      const found = filteredActivity.find((item) => item.row.id === selectedLogId);
      if (found) return found;
    }
    return filteredActivity[0] ?? null;
  }, [filteredActivity, selectedLogId]);

  const selectedParsedResult = React.useMemo(() => {
    if (!selectedItem) return { data: null, errorText: null, image: null };
    return extractStructuredResult(selectedItem.row);
  }, [selectedItem]);

  const filteredTools = React.useMemo(() => {
    const q = toolSearch.trim().toLowerCase();
    return status.tools.filter((tool) => {
      if (riskFilter !== "all" && tool.risk !== riskFilter) return false;
      if (!q) return true;
      const actionLabel = TOOL_ACTION_KEYS[tool.name] ? t(TOOL_ACTION_KEYS[tool.name]) : "";
      return (
        tool.name.toLowerCase().includes(q) ||
        actionLabel.toLowerCase().includes(q) ||
        tool.description.toLowerCase().includes(q)
      );
    });
  }, [status.tools, toolSearch, riskFilter, t]);

  const enabledToolCount = React.useMemo(
    () => status.tools.filter((tool) => tool.enabled && !tool.blockedByReadOnly).length,
    [status.tools],
  );

  const snippetText = React.useMemo(
    () => buildClientSnippet(snippetTab, snippetProfile, status),
    [snippetTab, snippetProfile, status],
  );

  const showNonLoopbackWarn =
    !isLoopbackHost(status.config.host) && !status.config.requireAuth;

  const activeError = localError || status.lastError || status.systemProxyError;
  const captureMode: CaptureMode =
    status.captureMode ??
    (status.systemProxyEnabled
      ? "system"
      : status.config.agentProxyEnabled
        ? "cli"
        : "off");
  const isCaptureActive = captureMode !== "off";
  const connectedClientCount = React.useMemo(
    () => aiClients.filter((c) => c.connected).length,
    [aiClients],
  );

  const subTabs = React.useMemo(
    () => [
      {
        id: "capture",
        label: t("ai.tabCapture"),
        dot: isCaptureActive,
        dotTone: "ok" as const,
      },
      {
        id: "plugins",
        label:
          connectedClientCount > 0
            ? `${t("ai.tabPlugins")} (${connectedClientCount})`
            : t("ai.tabPlugins"),
      },
      {
        id: "activity",
        label:
          actionCounts.meaningful > 0
            ? `${t("ai.tabActivity")} (${actionCounts.meaningful})`
            : t("ai.tabActivity"),
        dot: actionCounts.meaningful > 0,
      },
    ],
    [t, isCaptureActive, connectedClientCount, actionCounts.meaningful],
  );

  const jumpDest = selectedItem?.row.toolName
    ? TOOL_DEST_MAP[selectedItem.row.toolName] ?? null
    : null;

  return (
    <div className="flex h-full min-h-0 flex-col bg-background">
      <span className="sr-only" role="status" aria-live="polite">
        {copiedKey ? t("mcp.copied") : ""}
      </span>
      <SubTabStrip
        tabs={subTabs}
        activeId={subTab}
        onSelect={(id) => setSubTab(id as McpSubTab)}
        rightSlot={
          <div className="flex items-center gap-2">
            <span className="inline-flex items-center gap-1.5 text-xs text-muted-foreground">
              <span
                className={cn(
                  "h-1.5 w-1.5 rounded-full",
                  status.running ? "bg-[var(--ok-fg)]" : "bg-muted-foreground/60",
                )}
                aria-hidden="true"
              />
              <span>{status.running ? t("ai.readyBadge") : t("ai.standbyBadge")}</span>
            </span>

            <Button
              type="button"
              size="xs"
              variant="ghost"
              onClick={() => setAdvancedOpen(true)}
              className="gap-1.5 text-muted-foreground hover:text-foreground"
            >
              <Settings2 className="h-3.5 w-3.5" aria-hidden="true" />
              <span>{t("ai.advancedBtn")}</span>
            </Button>
          </div>
        }
      />

      {activeError && (
        <div
          role="alert"
          className="flex shrink-0 items-center gap-2 border-b border-[var(--err-border)] bg-[var(--err-bg)] px-3 py-1.5 text-xs text-[var(--err-fg)]"
        >
          <AlertTriangle className="h-3.5 w-3.5 shrink-0" />
          <span className="font-mono break-all">{activeError}</span>
        </div>
      )}

      {/* 1. ACTIVITY HISTORY (Primary Operational View) */}
      {subTab === "activity" && (
        <div className="flex min-h-0 flex-1 flex-col">
          <div className="flex flex-wrap items-center justify-between gap-2 border-b border-border bg-background px-3 py-2">
            <div className="flex min-w-0 flex-1 flex-wrap items-center gap-2">
              <div className="relative min-w-[240px] flex-1 max-w-sm">
                <Search className="pointer-events-none absolute left-2.5 top-1/2 h-3.5 w-3.5 -translate-y-1/2 text-muted-foreground" />
                <Input
                  type="search"
                  value={historySearch}
                  onChange={(e) => setHistorySearch(e.target.value)}
                  placeholder={t("mcp.historySearch")}
                  aria-label={t("mcp.historySearch")}
                  className="h-7 pl-8 text-xs"
                />
              </div>

              <div
                role="group"
                aria-label={t("mcp.colCategory")}
                className="inline-flex items-center rounded-md border border-border bg-[var(--chrome)] p-0.5"
              >
                {(
                  [
                    ["all", t("common.all")],
                    ["read", `${t("mcp.riskRead")} (${actionCounts.read})`],
                    ["write", `${t("mcp.riskWrite")} (${actionCounts.write})`],
                    ["active", `${t("mcp.riskActive")} (${actionCounts.active})`],
                    ["blocked", `${t("mcp.filterBlocked")} (${actionCounts.blocked})`],
                  ] as [HistoryFilter, string][]
                ).map(([id, label]) => (
                  <button
                    key={id}
                    type="button"
                    aria-pressed={historyFilter === id}
                    onClick={() => setHistoryFilter(id)}
                    className={cn(
                      "h-6 rounded-sm px-2 text-xs font-medium tabular-nums transition-colors cursor-pointer focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring",
                      historyFilter === id
                        ? "bg-background text-foreground shadow-xs"
                        : "text-muted-foreground hover:text-foreground",
                    )}
                  >
                    {label}
                  </button>
                ))}
              </div>
            </div>

            <div className="flex shrink-0 items-center gap-3">
              <label className="inline-flex h-6 cursor-pointer items-center gap-2 text-xs text-muted-foreground">
                <Switch
                  checked={showSystemEvents}
                  onCheckedChange={setShowSystemEvents}
                  aria-label={t("mcp.showSystemEvents")}
                />
                <span>{t("mcp.showSystemEvents")}</span>
              </label>

              <Button
                type="button"
                size="xs"
                variant="ghost"
                disabled={logs.length === 0}
                onClick={() => setConfirmClearLogsOpen(true)}
                className="gap-1.5"
              >
                <Trash2 className="h-3 w-3" />
                <span>{t("mcp.historyClear")}</span>
              </Button>
            </div>
          </div>

          <div className="min-h-0 flex-1">
            {filteredActivity.length === 0 ? (
              <div className="flex h-full flex-col items-center justify-center gap-3 px-6 text-center">
                <div className="flex h-10 w-10 items-center justify-center rounded-lg border border-border bg-[var(--chrome)] text-muted-foreground">
                  <Activity className="h-5 w-5" />
                </div>
                <div className="max-w-md space-y-1">
                  <h3 className="text-sm font-semibold text-foreground">
                    {t("mcp.historyEmptyTitle")}
                  </h3>
                  <p className="text-xs leading-relaxed text-muted-foreground">
                    {t("mcp.historyEmptyBody")}
                  </p>
                </div>
                <div className="flex items-center gap-2 pt-1">
                  <Button
                    type="button"
                    size="sm"
                    variant="outline"
                    onClick={() => setSubTab("plugins")}
                    className="gap-1.5"
                  >
                    <Link2 className="h-3.5 w-3.5" />
                    <span>{t("mcp.goToConnect")}</span>
                  </Button>
                </div>
              </div>
            ) : (
              <ResizablePanelGroup direction="vertical" className="h-full min-h-0">
                <ResizablePanel defaultSize={55} minSize={26}>
                  <div className="h-full overflow-auto overscroll-contain scroll-pt-8">
                    <DataGridTable grid={mcpActivityGrid}>
                      <thead>
                        <tr>
                          {mcpActivityGrid.visibleColumns.map((col, idx) => (
                            <DataGridTh
                              key={col.id}
                              grid={mcpActivityGrid}
                              col={col}
                              isLast={
                                idx ===
                                mcpActivityGrid.visibleColumns.length - 1
                              }
                            >
                              {col.id === "id"
                                ? "#"
                                : col.id === "time"
                                  ? t("mcp.colTime")
                                  : col.id === "category"
                                    ? t("mcp.colCategory")
                                    : col.id === "action"
                                      ? t("mcp.colAction")
                                      : col.id === "target"
                                        ? t("mcp.colTarget")
                                        : col.id === "outcome"
                                          ? t("mcp.colOutcome")
                                          : t("mcp.colDuration")}
                            </DataGridTh>
                          ))}
                        </tr>
                      </thead>
                      <tbody>
                        {filteredActivity.map((item, rowIdx) => {
                          const selected = selectedItem?.row.id === item.row.id;
                          return (
                            <tr
                              key={item.row.id}
                              ref={(el) => {
                                if (el) activityRowRefs.current.set(item.row.id, el);
                                else activityRowRefs.current.delete(item.row.id);
                              }}
                              tabIndex={0}
                              aria-selected={selected}
                              data-selected={selected ? "true" : undefined}
                              onClick={() => setSelectedLogId(item.row.id)}
                              onKeyDown={(e) => {
                                if (e.target !== e.currentTarget) return;
                                if (e.key === "Enter" || e.key === " ") {
                                  e.preventDefault();
                                  setSelectedLogId(item.row.id);
                                } else if (e.key === "ArrowDown") {
                                  e.preventDefault();
                                  const next = filteredActivity[rowIdx + 1];
                                  if (next) {
                                    setSelectedLogId(next.row.id);
                                    activityRowRefs.current.get(next.row.id)?.focus();
                                  }
                                } else if (e.key === "ArrowUp") {
                                  e.preventDefault();
                                  const prev = filteredActivity[rowIdx - 1];
                                  if (prev) {
                                    setSelectedLogId(prev.row.id);
                                    activityRowRefs.current.get(prev.row.id)?.focus();
                                  }
                                }
                              }}
                              className="cursor-pointer focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-inset focus-visible:ring-ring"
                            >
                              {mcpActivityGrid.visibleColumns.map((col) => {
                                switch (col.id) {
                                  case "id":
                                    return (
                                      <td
                                        key={col.id}
                                        className="px-2.5 text-right font-mono tabular-nums text-muted-foreground"
                                      >
                                        {item.row.id}
                                      </td>
                                    );
                                  case "time":
                                    return (
                                      <td
                                        key={col.id}
                                        className="px-2.5 font-mono tabular-nums text-muted-foreground whitespace-nowrap"
                                      >
                                        {item.row.time}
                                      </td>
                                    );
                                  case "category":
                                    return (
                                      <td key={col.id} className="px-2.5">
                                        <CategoryPill category={item.category} />
                                      </td>
                                    );
                                  case "action":
                                    return (
                                      <td
                                        key={col.id}
                                        className="px-2.5"
                                        title={item.actionTitle}
                                      >
                                        <div className="flex items-center gap-2 min-w-0">
                                          <span className="truncate font-medium text-foreground">
                                            {item.actionTitle}
                                          </span>
                                          {item.row.toolName && (
                                            <span className="hidden shrink-0 font-mono text-xs text-muted-foreground xl:inline">
                                              {item.row.toolName}
                                            </span>
                                          )}
                                        </div>
                                      </td>
                                    );
                                  case "target":
                                    return (
                                      <td
                                        key={col.id}
                                        className="truncate px-2.5 font-mono text-foreground"
                                        title={item.targetText}
                                      >
                                        {item.targetText}
                                      </td>
                                    );
                                  case "outcome":
                                    return (
                                      <td
                                        key={col.id}
                                        className="px-2.5"
                                        title={item.row.summary}
                                      >
                                        <OutcomeCell
                                          status={item.row.status}
                                          summary={item.row.summary}
                                        />
                                      </td>
                                    );
                                  case "duration":
                                    return (
                                      <td
                                        key={col.id}
                                        className="px-2.5 text-right font-mono tabular-nums text-muted-foreground whitespace-nowrap"
                                      >
                                        {item.row.durationMs} ms
                                      </td>
                                    );
                                }
                              })}
                            </tr>
                          );
                        })}
                      </tbody>
                    </DataGridTable>
                  </div>
                </ResizablePanel>

                <ResizableHandle />

                <ResizablePanel defaultSize={45} minSize={24}>
                  {selectedItem ? (
                    <div className="flex h-full min-h-0 flex-col bg-background">
                      {/* Action Inspector Header */}
                      <div className="flex h-9 shrink-0 items-center justify-between gap-2 border-b border-border bg-[var(--chrome)] px-3">
                        <div className="flex min-w-0 items-center gap-2">
                          <CategoryPill
                            category={selectedItem.category}
                            blocked={selectedItem.row.status === "blocked"}
                          />
                          <span className="truncate text-xs font-semibold text-foreground">
                            {selectedItem.actionTitle}
                          </span>
                          {selectedItem.row.toolName && (
                            <span className="hidden font-mono text-xs text-muted-foreground sm:inline">
                              {selectedItem.row.toolName}
                            </span>
                          )}
                          <span className="hidden text-border sm:inline" aria-hidden="true">
                            |
                          </span>
                          <span className="hidden font-mono text-xs text-muted-foreground tabular-nums md:inline">
                            {selectedItem.row.time}
                          </span>
                          <span className="hidden font-mono text-xs text-muted-foreground tabular-nums md:inline">
                            {selectedItem.row.durationMs} ms
                          </span>
                        </div>

                        <div className="flex shrink-0 items-center gap-2">
                          {jumpDest && onJumpToTool && selectedItem.row.status === "ok" && (
                            <Button
                              type="button"
                              size="xs"
                              variant="outline"
                              onClick={() => onJumpToTool(jumpDest.tool)}
                              className="gap-1"
                            >
                              <span>{t("mcp.jumpOpenTool", { tool: t(jumpDest.navKey) })}</span>
                              <ArrowUpRight className="h-3 w-3" />
                            </Button>
                          )}

                          <div
                            role="group"
                            aria-label={t("editor.messageViews")}
                            className="inline-flex items-center rounded-md border border-border bg-background p-0.5"
                          >
                            {(
                              [
                                ["summary", t("mcp.viewSummary")],
                                ["raw", t("mcp.viewRaw")],
                              ] as [DetailViewMode, string][]
                            ).map(([mode, label]) => (
                              <button
                                key={mode}
                                type="button"
                                aria-pressed={detailViewMode === mode}
                                onClick={() => setDetailViewMode(mode)}
                                className={cn(
                                  "h-6 rounded-sm px-2 text-xs font-medium transition-colors cursor-pointer focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring",
                                  detailViewMode === mode
                                    ? "bg-secondary text-foreground"
                                    : "text-muted-foreground hover:text-foreground",
                                )}
                              >
                                {label}
                              </button>
                            ))}
                          </div>
                        </div>
                      </div>

                      {/* Inspector Body */}
                      {detailViewMode === "summary" ? (
                        <div className="grid min-h-0 flex-1 grid-cols-1 divide-y divide-border overflow-hidden lg:grid-cols-2 lg:divide-x lg:divide-y-0">
                          {/* Left: AI Request Parameters */}
                          <div
                            tabIndex={0}
                            aria-label={t("mcp.detailInput")}
                            className="flex min-h-0 flex-col gap-2.5 overflow-auto p-3.5 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-inset focus-visible:ring-ring"
                          >
                            <div className="text-xs font-semibold text-foreground">
                              {t("mcp.detailInput")}
                            </div>

                            {Object.keys(selectedItem.args).length === 0 ? (
                              <div className="text-xs text-muted-foreground">
                                {t("mcp.detailNoParams")}
                              </div>
                            ) : (
                              <div className="space-y-2.5">
                                {(() => {
                                  const rawReq =
                                    typeof selectedItem.args.raw_request === "string"
                                      ? selectedItem.args.raw_request
                                      : typeof selectedItem.args.marked_request === "string"
                                        ? selectedItem.args.marked_request
                                        : null;
                                  const otherEntries = Object.entries(selectedItem.args).filter(
                                    ([k]) => k !== "raw_request" && k !== "marked_request",
                                  );
                                  return (
                                    <>
                                      {otherEntries.length > 0 && (
                                        <div className="divide-y divide-border rounded-md border border-border bg-card">
                                          {otherEntries.map(([key, val]) => (
                                            <div
                                              key={key}
                                              className="grid grid-cols-[120px_minmax(0,1fr)] gap-2 px-3 py-1.5 text-xs"
                                            >
                                              <span className="truncate font-mono text-muted-foreground">
                                                {key}
                                              </span>
                                              <span className="break-all font-mono text-foreground">
                                                {typeof val === "string"
                                                  ? val
                                                  : JSON.stringify(val)}
                                              </span>
                                            </div>
                                          ))}
                                        </div>
                                      )}
                                      {rawReq && (
                                        <div className="overflow-hidden rounded-md border border-border">
                                          <div className="flex h-7 items-center justify-between border-b border-border bg-[var(--chrome)] px-2.5">
                                            <span className="font-mono text-xs text-muted-foreground">
                                              {t("editor.request")}
                                            </span>
                                            <Button
                                              type="button"
                                              size="icon-xs"
                                              variant="ghost"
                                              aria-label={t("common.copy")}
                                              onClick={() => copyText("detail-req", rawReq)}
                                            >
                                              {copiedKey === "detail-req" ? (
                                                <Check className="h-3 w-3 text-[var(--ok-fg)]" />
                                              ) : (
                                                <Copy className="h-3 w-3" />
                                              )}
                                            </Button>
                                          </div>
                                          <pre className="http-editor-text overflow-x-auto bg-background p-2.5 text-foreground">
                                            {rawReq}
                                          </pre>
                                        </div>
                                      )}
                                    </>
                                  );
                                })()}
                              </div>
                            )}
                          </div>

                          {/* Right: Rust Suite Structured Outcome */}
                          <div
                            tabIndex={0}
                            aria-label={t("mcp.detailOutput")}
                            className="flex min-h-0 flex-col gap-2.5 overflow-auto p-3.5 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-inset focus-visible:ring-ring"
                          >
                            <div className="text-xs font-semibold text-foreground">
                              {t("mcp.detailOutput")}
                            </div>

                            {selectedParsedResult.errorText ? (
                              <div
                                className={cn(
                                  "rounded-md border px-3 py-2.5 text-xs",
                                  selectedItem.row.status === "blocked"
                                    ? "border-[var(--warn-border)] bg-[var(--warn-bg)] text-[var(--warn-fg)]"
                                    : "border-[var(--err-border)] bg-[var(--err-bg)] text-[var(--err-fg)]",
                                )}
                              >
                                <div className="font-semibold">
                                  {selectedItem.row.status === "blocked"
                                    ? t("mcp.detailBlockedTitle")
                                    : t("mcp.detailErrorTitle")}
                                </div>
                                <div className="mt-1 font-mono leading-relaxed">
                                  {selectedParsedResult.errorText}
                                </div>
                              </div>
                            ) : selectedParsedResult.data ? (
                              <div className="space-y-2.5">
                                {(() => {
                                  const data = selectedParsedResult.data;
                                  const warningText =
                                    typeof data.warning === "string" && data.warning.length > 0
                                      ? data.warning
                                      : null;
                                  const dialogInfo =
                                    data.dialog &&
                                    typeof data.dialog === "object" &&
                                    !Array.isArray(data.dialog)
                                      ? (data.dialog as Record<string, unknown>)
                                      : null;
                                  const scalarEntries = Object.entries(data).filter(
                                    ([k, v]) =>
                                      k !== "requestRaw" &&
                                      k !== "responseRaw" &&
                                      k !== "output" &&
                                      k !== "warning" &&
                                      (typeof v === "string" ||
                                        typeof v === "number" ||
                                        typeof v === "boolean"),
                                  );
                                  const totalsObj =
                                    data.totals &&
                                    typeof data.totals === "object" &&
                                    !Array.isArray(data.totals)
                                      ? (data.totals as Record<string, unknown>)
                                      : null;
                                  const totalsScalars = totalsObj
                                    ? Object.entries(totalsObj).filter(
                                        ([, v]) =>
                                          typeof v === "string" ||
                                          typeof v === "number" ||
                                          typeof v === "boolean",
                                      )
                                    : [];
                                  const itemsList = Array.isArray(data.capturedRequests)
                                    ? (data.capturedRequests as Array<Record<string, unknown>>)
                                    : Array.isArray(data.endpoints)
                                      ? (data.endpoints as Array<Record<string, unknown>>)
                                      : Array.isArray(data.rows)
                                        ? (data.rows as Array<Record<string, unknown>>)
                                        : Array.isArray(data.flows)
                                          ? (data.flows as Array<Record<string, unknown>>)
                                          : Array.isArray(data.statusDiffs)
                                            ? (data.statusDiffs as Array<Record<string, unknown>>)
                                            : Array.isArray(data.tabs)
                                              ? (data.tabs as Array<Record<string, unknown>>)
                                              : Array.isArray(data.cookies)
                                                ? (data.cookies as Array<Record<string, unknown>>)
                                                : Array.isArray(data.items)
                                                  ? (data.items as Array<Record<string, unknown>>)
                                                  : Array.isArray(data.entries)
                                                    ? (data.entries as Array<Record<string, unknown>>)
                                                    : Array.isArray(data.packets)
                                                      ? (data.packets as Array<Record<string, unknown>>)
                                                      : Array.isArray(data.matches)
                                                        ? (data.matches as Array<Record<string, unknown>>)
                                                        : Array.isArray(data.hosts)
                                                          ? (data.hosts as Array<Record<string, unknown>>)
                                                          : Array.isArray(data.rules)
                                                            ? (data.rules as Array<Record<string, unknown>>)
                                                            : Array.isArray(data.listeners)
                                                              ? (data.listeners as Array<Record<string, unknown>>)
                                                              : null;
                                  const hasUnrenderedComplexFields = Object.entries(data).some(
                                    ([k, v]) =>
                                      v !== null &&
                                      typeof v === "object" &&
                                      k !== "dialog" &&
                                      k !== "totals" &&
                                      k !== "capturedRequests" &&
                                      k !== "endpoints" &&
                                      k !== "rows" &&
                                      k !== "flows" &&
                                      k !== "statusDiffs" &&
                                      k !== "tabs" &&
                                      k !== "cookies" &&
                                      k !== "items" &&
                                      k !== "entries" &&
                                      k !== "packets" &&
                                      k !== "matches" &&
                                      k !== "hosts" &&
                                      k !== "rules" &&
                                      k !== "listeners",
                                  );
                                  const outputText =
                                    typeof data.output === "string" ? data.output : null;
                                  const reqRaw =
                                    typeof data.requestRaw === "string" ? data.requestRaw : null;
                                  const respRaw =
                                    typeof data.responseRaw === "string" ? data.responseRaw : null;

                                  return (
                                    <>
                                      {warningText && (
                                        <div className="rounded-md border border-[var(--warn-border)] bg-[var(--warn-bg)] px-3 py-2 text-xs text-[var(--warn-fg)]">
                                          {warningText}
                                        </div>
                                      )}

                                      {dialogInfo && (
                                        <div className="rounded-md border border-[var(--warn-border)] bg-[var(--warn-bg)] px-3 py-2 font-mono text-xs text-[var(--warn-fg)]">
                                          JS {String(dialogInfo.type ?? "alert")} dialog:{" "}
                                          {String(dialogInfo.message ?? "")}
                                        </div>
                                      )}

                                      {(scalarEntries.length > 0 || totalsScalars.length > 0) && (
                                        <div className="flex flex-wrap gap-1.5">
                                          {scalarEntries.map(([k, v]) => (
                                            <span
                                              key={k}
                                              className="inline-flex items-center gap-1.5 rounded-sm border border-border bg-[var(--chrome)] px-2 py-1 font-mono text-xs tabular-nums"
                                            >
                                              <span className="text-muted-foreground">{k}</span>
                                              <span className="font-medium text-foreground">
                                                {String(v)}
                                              </span>
                                            </span>
                                          ))}
                                          {totalsScalars.map(([k, v]) => (
                                            <span
                                              key={`totals.${k}`}
                                              className="inline-flex items-center gap-1.5 rounded-sm border border-border bg-[var(--chrome)] px-2 py-1 font-mono text-xs tabular-nums"
                                            >
                                              <span className="text-muted-foreground">{k}</span>
                                              <span className="font-medium text-foreground">
                                                {String(v)}
                                              </span>
                                            </span>
                                          ))}
                                        </div>
                                      )}

                                      {selectedParsedResult.image && (
                                        <div className="overflow-hidden rounded-md border border-border bg-card">
                                          <div className="flex h-7 items-center justify-between border-b border-border bg-[var(--chrome)] px-2.5">
                                            <span className="font-mono text-xs text-muted-foreground">
                                              {t("mcp.screenshotPreview")} ({selectedParsedResult.image.mimeType})
                                            </span>
                                          </div>
                                          {selectedParsedResult.image.data ? (
                                            <div className="bg-background p-2">
                                              <img
                                                src={`data:${selectedParsedResult.image.mimeType};base64,${selectedParsedResult.image.data}`}
                                                alt={t("mcp.screenshotPreview")}
                                                className="max-h-72 w-full rounded-sm border border-border object-contain"
                                              />
                                            </div>
                                          ) : (
                                            <div className="px-3 py-2 text-xs text-muted-foreground">
                                              {t("mcp.screenshotOmitted")}
                                            </div>
                                          )}
                                        </div>
                                      )}

                                      {outputText !== null && (
                                        <div className="overflow-hidden rounded-md border border-border">
                                          <div className="flex h-7 items-center justify-between border-b border-border bg-[var(--chrome)] px-2.5">
                                            <span className="font-mono text-xs text-muted-foreground">
                                              {t("decoder.output")}
                                            </span>
                                            <Button
                                              type="button"
                                              size="icon-xs"
                                              variant="ghost"
                                              aria-label={t("common.copy")}
                                              onClick={() => copyText("detail-out", outputText)}
                                            >
                                              {copiedKey === "detail-out" ? (
                                                <Check className="h-3 w-3 text-[var(--ok-fg)]" />
                                              ) : (
                                                <Copy className="h-3 w-3" />
                                              )}
                                            </Button>
                                          </div>
                                          <pre className="http-editor-text overflow-x-auto bg-background p-2.5 text-foreground">
                                            {outputText}
                                          </pre>
                                        </div>
                                      )}

                                      {itemsList && itemsList.length > 0 && (
                                        <div className="overflow-hidden rounded-md border border-border">
                                          <div className="divide-y divide-border">
                                            {itemsList.slice(0, 12).map((entry, idx) => (
                                              <div
                                                key={String(entry.id ?? idx)}
                                                className="flex items-center justify-between gap-2 bg-card px-2.5 py-1.5 text-xs"
                                              >
                                                <div className="flex min-w-0 items-center gap-2">
                                                  {(entry.id != null || entry.endpointId != null) && (
                                                    <span className="font-mono text-muted-foreground tabular-nums">
                                                      {typeof entry.id === "number"
                                                        ? `#${entry.id}`
                                                        : String(entry.id ?? entry.endpointId).slice(0, 10)}
                                                    </span>
                                                  )}
                                                  {typeof entry.method === "string" && (
                                                    <span className="font-mono font-semibold text-foreground">
                                                      {entry.method}
                                                    </span>
                                                  )}
                                                  <span className="truncate font-mono text-foreground">
                                                    {typeof entry.fromLabel === "string" &&
                                                    typeof entry.toLabel === "string"
                                                      ? `${entry.fromLabel} → ${entry.toLabel} (${String(entry.fieldName ?? "")})`
                                                      : typeof entry.canonicalPath === "string"
                                                        ? `${typeof entry.host === "string" ? `${entry.host}` : ""}${entry.canonicalPath}`
                                                        : typeof entry.name === "string" && "domain" in entry
                                                          ? `${entry.name}=${String(entry.value ?? "").slice(0, 36)} (${String(entry.domain ?? "")})${entry.httpOnly ? " [HttpOnly]" : ""}`
                                                          : String(
                                                              entry.url ??
                                                                entry.summary ??
                                                                entry.prefix ??
                                                                entry.host ??
                                                                JSON.stringify(entry),
                                                            )}
                                                  </span>
                                                </div>
                                                <div className="flex shrink-0 items-center gap-2">
                                                  {typeof entry.statusCode === "number" &&
                                                    entry.statusCode > 0 &&
                                                    renderHttpStatusDot(entry.statusCode)}
                                                  {Array.isArray(entry.statuses) &&
                                                    entry.statuses.length > 0 && (
                                                      <span className="font-mono text-muted-foreground tabular-nums">
                                                        {(entry.statuses as unknown[]).slice(0, 3).join("/")}
                                                      </span>
                                                    )}
                                                  {typeof entry.length === "number" && (
                                                    <span className="font-mono text-muted-foreground tabular-nums">
                                                      {entry.length} B
                                                    </span>
                                                  )}
                                                </div>
                                              </div>
                                            ))}
                                          </div>
                                        </div>
                                      )}

                                      {reqRaw && (
                                        <div className="overflow-hidden rounded-md border border-border">
                                          <div className="flex h-7 items-center border-b border-border bg-[var(--chrome)] px-2.5 font-mono text-xs text-muted-foreground">
                                            {t("editor.request")}
                                          </div>
                                          <pre className="http-editor-text max-h-36 overflow-auto bg-background p-2.5 text-foreground">
                                            {reqRaw}
                                          </pre>
                                        </div>
                                      )}

                                      {respRaw && (
                                        <div className="overflow-hidden rounded-md border border-border">
                                          <div className="flex h-7 items-center border-b border-border bg-[var(--chrome)] px-2.5 font-mono text-xs text-muted-foreground">
                                            {t("editor.response")}
                                          </div>
                                          <pre className="http-editor-text max-h-36 overflow-auto bg-background p-2.5 text-foreground">
                                            {respRaw}
                                          </pre>
                                        </div>
                                      )}

                                      {!outputText &&
                                        !itemsList &&
                                        !reqRaw &&
                                        !respRaw &&
                                        !selectedParsedResult.image &&
                                        (scalarEntries.length === 0 || hasUnrenderedComplexFields) && (
                                          <pre className="http-editor-text overflow-auto rounded-md border border-border bg-[var(--chrome)] p-2.5 text-foreground">
                                            {JSON.stringify(data, null, 2)}
                                          </pre>
                                        )}
                                    </>
                                  );
                                })()}
                              </div>
                            ) : (
                              <div className="text-xs text-muted-foreground">
                                {selectedItem.row.summary}
                              </div>
                            )}
                          </div>
                        </div>
                      ) : (
                        <ResizablePanelGroup direction="horizontal" className="min-h-0 flex-1">
                          <ResizablePanel defaultSize={50} minSize={25}>
                            <div className="flex h-full flex-col bg-background">
                              <div className="flex h-8 shrink-0 items-center justify-between border-b border-border bg-[var(--chrome)] px-3">
                                <span className="text-xs font-semibold text-foreground">
                                  {t("mcp.logRequest")}
                                </span>
                                <Button
                                  type="button"
                                  size="icon-xs"
                                  variant="ghost"
                                  aria-label={t("common.copy")}
                                  onClick={() => copyText("req-log", selectedItem.row.requestJson)}
                                >
                                  {copiedKey === "req-log" ? (
                                    <Check className="h-3 w-3 text-[var(--ok-fg)]" />
                                  ) : (
                                    <Copy className="h-3 w-3" />
                                  )}
                                </Button>
                              </div>
                              <pre
                                tabIndex={0}
                                aria-label={t("mcp.logRequest")}
                                className="http-editor-text min-h-0 flex-1 overflow-auto p-3 text-foreground focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-inset focus-visible:ring-ring"
                              >
                                {selectedItem.row.requestJson}
                              </pre>
                            </div>
                          </ResizablePanel>

                          <ResizableHandle />

                          <ResizablePanel defaultSize={50} minSize={25}>
                            <div className="flex h-full flex-col bg-background">
                              <div className="flex h-8 shrink-0 items-center justify-between border-b border-border bg-[var(--chrome)] px-3">
                                <span className="text-xs font-semibold text-foreground">
                                  {t("mcp.logResponse")}
                                </span>
                                <Button
                                  type="button"
                                  size="icon-xs"
                                  variant="ghost"
                                  aria-label={t("common.copy")}
                                  onClick={() => copyText("resp-log", selectedItem.row.responseJson)}
                                >
                                  {copiedKey === "resp-log" ? (
                                    <Check className="h-3 w-3 text-[var(--ok-fg)]" />
                                  ) : (
                                    <Copy className="h-3 w-3" />
                                  )}
                                </Button>
                              </div>
                              <pre
                                tabIndex={0}
                                aria-label={t("mcp.logResponse")}
                                className="http-editor-text min-h-0 flex-1 overflow-auto p-3 text-foreground focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-inset focus-visible:ring-ring"
                              >
                                {formatRawResponseForDisplay(selectedItem.row.responseJson)}
                              </pre>
                            </div>
                          </ResizablePanel>
                        </ResizablePanelGroup>
                      )}
                    </div>
                  ) : (
                    <div className="flex h-full items-center justify-center px-6 text-xs text-muted-foreground">
                      {t("mcp.historySelectPrompt")}
                    </div>
                  )}
                </ResizablePanel>
              </ResizablePanelGroup>
            )}
          </div>
        </div>
      )}

      {/* 1. AGENT TRAFFIC CAPTURE (Primary Hero Tab) */}
      {subTab === "capture" && (
        <div className="min-h-0 flex-1 overflow-y-auto px-6 py-7">
          <div className="mx-auto flex max-w-3xl flex-col gap-5">
            {/* Hero Header */}
            <div className="flex flex-wrap items-start justify-between gap-3">
              <div>
                <h2 className="text-base font-semibold tracking-tight text-foreground">
                  {t("ai.captureHeroTitle")}
                </h2>
                <p className="mt-1 text-xs leading-relaxed text-muted-foreground">
                  {t("ai.captureHeroSubtitle")}
                </p>
              </div>
              <div className="flex flex-wrap items-center gap-1.5">
                <span className="inline-flex items-center gap-1.5 rounded-full border border-border bg-[var(--chrome)] px-2.5 py-1 font-mono text-xs text-foreground tabular-nums">
                  <span
                    className={cn(
                      "h-1.5 w-1.5 rounded-full",
                      isCaptureActive ? "bg-[var(--ok-fg)]" : "bg-muted-foreground/60",
                    )}
                    aria-hidden="true"
                  />
                  <span>
                    HTTP{" "}
                    {status.proxyUrl
                      ? status.proxyUrl.replace(/^http:\/\//, "")
                      : t("shell.stopped")}
                  </span>
                </span>
                <span className="inline-flex items-center gap-1.5 rounded-full border border-border bg-[var(--chrome)] px-2.5 py-1 font-mono text-xs text-foreground tabular-nums">
                  <span
                    className={cn(
                      "h-1.5 w-1.5 rounded-full",
                      status.socks5Url ? "bg-[var(--ok-fg)]" : "bg-muted-foreground/60",
                    )}
                    aria-hidden="true"
                  />
                  <span>
                    {status.socks5Port
                      ? `TCP 127.0.0.1:${status.socks5Port}`
                      : t("capture.tcpOffPill")}
                  </span>
                </span>
              </div>
            </div>

            {/* 3 Prominent Mode Selection Cards */}
            <div
              role="radiogroup"
              aria-label={t("capture.modeGroupLabel")}
              className="grid grid-cols-1 gap-3 md:grid-cols-3"
            >
              {(
                [
                  {
                    id: "off" as CaptureMode,
                    title: t("capture.modeOff"),
                    desc: t("capture.modeOffDesc"),
                    badge: undefined as string | undefined,
                    disabled: false,
                  },
                  {
                    id: "cli" as CaptureMode,
                    title: t("capture.modeCli"),
                    desc: t("capture.modeCliDesc"),
                    badge: t("capture.modeCliBadge"),
                    disabled: false,
                  },
                  {
                    id: "system" as CaptureMode,
                    title: t("capture.modeSystem"),
                    desc: status.systemProxySupported
                      ? t("capture.modeSystemDesc")
                      : t("capture.modeSystemUnsupported"),
                    badge: undefined as string | undefined,
                    disabled: !status.systemProxySupported,
                  },
                ]
              ).map((opt) => {
                const selected = captureMode === opt.id;
                return (
                  <button
                    key={opt.id}
                    type="button"
                    role="radio"
                    aria-checked={selected}
                    disabled={captureBusy || opt.disabled}
                    onClick={() => void handleSetCaptureMode(opt.id)}
                    className={cn(
                      "flex flex-col justify-start gap-2 rounded-lg border p-4 text-left transition-colors cursor-pointer focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring",
                      selected
                        ? "border-foreground/45 bg-secondary/75 text-foreground shadow-2xs"
                        : "border-border bg-card text-foreground hover:bg-accent/50",
                      (captureBusy || opt.disabled) && "cursor-not-allowed opacity-55",
                    )}
                  >
                    <div className="flex items-center justify-between gap-2">
                      <div className="flex items-center gap-2 min-w-0">
                        <span
                          className={cn(
                            "flex h-4 w-4 shrink-0 items-center justify-center rounded-full border",
                            selected ? "border-foreground" : "border-muted-foreground/60",
                          )}
                          aria-hidden="true"
                        >
                          {selected && (
                            <span
                              className={cn(
                                "h-2 w-2 rounded-full",
                                opt.id === "off" ? "bg-foreground" : "bg-[var(--ok-fg)]",
                              )}
                            />
                          )}
                        </span>
                        <span className="truncate text-xs font-semibold text-foreground">
                          {opt.title}
                        </span>
                      </div>
                      {opt.badge && (
                        <span className="shrink-0 rounded-sm border border-border bg-background px-1.5 py-0.5 text-[10px] font-medium text-muted-foreground">
                          {opt.badge}
                        </span>
                      )}
                    </div>
                    <p className="break-keep text-xs leading-relaxed text-muted-foreground">
                      {opt.desc}
                    </p>
                  </button>
                );
              })}
            </div>

            {/* Live Status Line */}
            <div className="flex items-center gap-2 rounded-md border border-border bg-[var(--chrome)]/60 px-3.5 py-2 text-xs text-muted-foreground">
              <span
                className={cn(
                  "h-1.5 w-1.5 shrink-0 rounded-full",
                  isCaptureActive ? "bg-[var(--ok-fg)]" : "bg-muted-foreground/60",
                )}
                aria-hidden="true"
              />
              <span>
                {captureMode === "system"
                  ? t("ai.captureSystemNotice", {
                      proxy: status.proxyUrl ?? "127.0.0.1:8080",
                    })
                  : captureMode === "cli"
                    ? t("ai.captureActiveNotice", {
                        proxy: status.proxyUrl ?? "127.0.0.1:8080",
                      })
                    : t("ai.captureOffNotice")}
              </span>
            </div>

            {/* Single Hairline Control Container (Launchers + Trust/Watchdog/Diagnose + LLM Protection) */}
            <section className="overflow-hidden rounded-lg border border-border bg-card divide-y divide-border">
              {/* Row 1: 100%-Guaranteed Isolated Launchers */}
              <div className="flex flex-wrap items-center justify-between gap-3 px-4 py-3">
                <div className="min-w-0">
                  <div className="text-xs font-medium text-foreground">
                    {t("ai.captureLaunchLabel")}
                  </div>
                  <div className="text-xs text-muted-foreground">
                    {t("ai.captureLaunchHint")}
                  </div>
                </div>
                <div className="flex shrink-0 items-center gap-2">
                  <Button
                    type="button"
                    variant="outline"
                    size="xs"
                    disabled={!status.proxyUrl}
                    onClick={() => void handleLaunchProxyTerminal()}
                    className="h-7 gap-1.5 px-3 text-xs"
                  >
                    <Terminal className="h-3.5 w-3.5 text-muted-foreground" aria-hidden="true" />
                    <span>{t("capture.openTerminal")}</span>
                  </Button>
                  {onLaunchBrowser && (
                    <Button
                      type="button"
                      variant="outline"
                      size="xs"
                      disabled={!status.proxyUrl}
                      onClick={onLaunchBrowser}
                      className="h-7 gap-1.5 px-3 text-xs"
                    >
                      <Globe className="h-3.5 w-3.5 text-muted-foreground" aria-hidden="true" />
                      <span>{t("capture.openBrowser")}</span>
                    </Button>
                  )}
                </div>
              </div>

              {terminalNotice && (
                <div
                  role="status"
                  aria-live="polite"
                  className="flex items-center gap-2 bg-[var(--ok-bg)] px-4 py-2 text-xs text-[var(--ok-fg)]"
                >
                  <Check className="h-3.5 w-3.5 shrink-0" aria-hidden="true" />
                  <span>{terminalNotice}</span>
                </div>
              )}

              {/* Row 2: OS CA Trust + Crash-Safe Watchdog + Live Self-Check */}
              <div className="space-y-2.5 px-4 py-3">
                <div className="flex flex-wrap items-center justify-between gap-3">
                  <div className="flex flex-wrap items-center gap-3 text-xs">
                    {status.osCaTrustSupported && (
                      <span className="inline-flex items-center gap-1.5 font-medium text-foreground">
                        <span
                          className={cn(
                            "h-1.5 w-1.5 rounded-full",
                            status.caTrustedInOs ? "bg-[var(--ok-fg)]" : "bg-[var(--warn-fg)]",
                          )}
                          aria-hidden="true"
                        />
                        <span>
                          {status.caTrustedInOs
                            ? t("mcp.caTrustedBadge")
                            : t("mcp.caUntrustedBadge")}
                        </span>
                      </span>
                    )}
                    <span className="inline-flex items-center gap-1.5 text-muted-foreground">
                      <ShieldCheck
                        className={cn(
                          "h-3.5 w-3.5",
                          status.watchdogActive ? "text-[var(--ok-fg)]" : "text-muted-foreground/70",
                        )}
                        aria-hidden="true"
                      />
                      <span>
                        {status.watchdogActive
                          ? t("capture.watchdogOn")
                          : t("ai.captureWatchdogStandby")}
                      </span>
                    </span>
                  </div>

                  <div className="flex shrink-0 items-center gap-1.5">
                    {status.osCaTrustSupported && (
                      <Button
                        type="button"
                        variant={status.caTrustedInOs ? "ghost" : "outline"}
                        size="xs"
                        disabled={caBusy}
                        onClick={() => void handleToggleOsCaTrust(!status.caTrustedInOs)}
                        className="h-7 px-2.5 text-xs"
                      >
                        {caBusy
                          ? t("mcp.caTrustBusy")
                          : status.caTrustedInOs
                            ? t("mcp.caUntrustBtn")
                            : t("mcp.caTrustBtn")}
                      </Button>
                    )}
                    <Button
                      type="button"
                      variant="outline"
                      size="xs"
                      disabled={diagBusy}
                      onClick={() => void handleRunCaptureDiagnose()}
                      className="h-7 gap-1.5 px-2.5 text-xs"
                    >
                      <Activity className="h-3.5 w-3.5 text-muted-foreground" aria-hidden="true" />
                      <span>
                        {diagBusy ? t("capture.diagnoseRunning") : t("capture.diagnoseLabel")}
                      </span>
                    </Button>
                  </div>
                </div>

                {diagResult && (
                  <div className="space-y-2 rounded-md border border-border bg-[var(--chrome)]/60 px-3 py-2.5 text-xs">
                    <div className="flex flex-wrap items-center justify-between gap-2">
                      <span className="inline-flex items-center gap-1.5 font-semibold text-foreground">
                        <span
                          className={cn(
                            "h-1.5 w-1.5 rounded-full",
                            diagResult.ok && diagResult.hints.length === 0
                              ? "bg-[var(--ok-fg)]"
                              : "bg-[var(--warn-fg)]",
                          )}
                          aria-hidden="true"
                        />
                        <span>
                          {diagResult.ok && diagResult.hints.length === 0
                            ? t("capture.diagnoseOk")
                            : t("capture.diagnoseWarn")}
                        </span>
                      </span>
                      <span className="font-mono text-[11px] text-muted-foreground">
                        {diagResult.curlTlsBackend}
                      </span>
                    </div>

                    <div className="space-y-1.5 border-t border-border/70 pt-2">
                      <div className="flex items-start gap-2">
                        <span
                          className={cn(
                            "mt-1 h-1.5 w-1.5 shrink-0 rounded-full",
                            diagResult.liveProbeOk ? "bg-[var(--ok-fg)]" : "bg-[var(--err-fg)]",
                          )}
                          aria-hidden="true"
                        />
                        <div className="min-w-0">
                          <span className="font-medium text-foreground">
                            {t("capture.diagnoseHttpLabel")}:{" "}
                          </span>
                          <span className="font-mono text-[11px] text-muted-foreground break-all">
                            {diagResult.liveProbeDetail}
                          </span>
                        </div>
                      </div>

                      <div className="flex items-start gap-2">
                        <span
                          className={cn(
                            "mt-1 h-1.5 w-1.5 shrink-0 rounded-full",
                            !diagResult.socks5Listening
                              ? "bg-muted-foreground/60"
                              : diagResult.socks5ProbeOk
                                ? "bg-[var(--ok-fg)]"
                                : "bg-[var(--err-fg)]",
                          )}
                          aria-hidden="true"
                        />
                        <div className="min-w-0">
                          <span className="font-medium text-foreground">
                            {t("capture.diagnoseTcpLabel")}:{" "}
                          </span>
                          <span className="font-mono text-[11px] text-muted-foreground break-all">
                            {diagResult.socks5ProbeDetail}
                          </span>
                        </div>
                      </div>

                      <div className="flex flex-wrap items-center justify-between gap-2">
                        <div className="flex items-start gap-2 min-w-0">
                          <span
                            className={cn(
                              "mt-1 h-1.5 w-1.5 shrink-0 rounded-full",
                              diagResult.pluginsOutOfSyncCount > 0
                                ? "bg-[var(--warn-fg)]"
                                : diagResult.pluginsConnectedCount > 0
                                  ? "bg-[var(--ok-fg)]"
                                  : "bg-muted-foreground/60",
                            )}
                            aria-hidden="true"
                          />
                          <div className="min-w-0">
                            <span className="font-medium text-foreground">
                              {t("capture.diagnosePluginsLabel")}:{" "}
                            </span>
                            <span className="text-[11px] text-muted-foreground">
                              {diagResult.pluginsOutOfSyncCount > 0
                                ? t("capture.diagnosePluginsDrift", {
                                    count: diagResult.pluginsOutOfSyncCount,
                                    names: diagResult.pluginsOutOfSyncNames.join(", "),
                                  })
                                : diagResult.pluginsConnectedCount > 0
                                  ? t("capture.diagnosePluginsOk", {
                                      count: diagResult.pluginsConnectedCount,
                                    })
                                  : t("capture.diagnosePluginsNone")}
                            </span>
                          </div>
                        </div>
                        {diagResult.pluginsOutOfSyncCount > 0 && (
                          <Button
                            type="button"
                            size="xs"
                            variant="outline"
                            disabled={syncAllBusy}
                            onClick={() => void handleSyncAllClients()}
                            className="h-6 px-2 text-[11px]"
                          >
                            {t("ai.syncAllBtn")}
                          </Button>
                        )}
                      </div>
                    </div>

                    {diagResult.hints.map((hint, idx) => (
                      <div key={idx} className="text-[11px] text-[var(--warn-fg)]">
                        • {hint}
                      </div>
                    ))}
                  </div>
                )}
              </div>

              {/* Row 3: Turnkey TCP (SOCKS5) Capture */}
              <div className="space-y-2 px-4 py-3">
                <label className="flex cursor-pointer items-center justify-between gap-3">
                  <div className="min-w-0">
                    <div className="flex flex-wrap items-center gap-2">
                      <span className="text-xs font-medium text-foreground">
                        {t("capture.tcpToggleLabel")}
                      </span>
                      {status.socks5Url && (
                        <span className="rounded-sm border border-[var(--ok-border)] bg-[var(--ok-bg)] px-1.5 py-0.5 font-mono text-[11px] text-[var(--ok-fg)]">
                          {status.socks5Url}
                        </span>
                      )}
                    </div>
                    <div className="text-xs text-muted-foreground">
                      {t("capture.tcpToggleDesc")}
                    </div>
                  </div>
                  <Switch
                    checked={Boolean(status.socks5Url || status.tcpCaptureEnabled)}
                    disabled={tcpCaptureBusy}
                    onCheckedChange={(checked) => void handleToggleTcpCapture(checked)}
                    aria-label={t("capture.tcpToggleLabel")}
                  />
                </label>

                {status.socks5Port && (
                  <div className="flex flex-wrap items-center justify-between gap-2 rounded-md border border-border bg-[var(--chrome)]/50 px-3 py-1.5 text-[11px]">
                    <div className="min-w-0 flex flex-wrap items-center gap-2">
                      <span className="text-muted-foreground">
                        {t("capture.tcpActiveCommandHint")}
                      </span>
                      <code className="font-mono text-foreground">
                        rustsuite-tcp &lt;cmd&gt;
                      </code>
                      <span className="text-muted-foreground/60">·</span>
                      <code className="font-mono text-muted-foreground">
                        ALL_PROXY={status.socks5Url}
                      </code>
                    </div>
                    <Button
                      type="button"
                      size="xs"
                      variant="ghost"
                      onClick={() =>
                        copyText(
                          "tcp-cmd",
                          `ALL_PROXY=${status.socks5Url} ${status.tcpWrapperPath} `,
                        )
                      }
                      className="h-6 shrink-0 gap-1 px-2 text-[11px] text-muted-foreground hover:text-foreground"
                    >
                      {copiedKey === "tcp-cmd" ? (
                        <>
                          <Check className="h-3 w-3 text-[var(--ok-fg)]" aria-hidden="true" />
                          <span>{t("mcp.copied")}</span>
                        </>
                      ) : (
                        <>
                          <Copy className="h-3 w-3" aria-hidden="true" />
                          <span>{t("common.copy")}</span>
                        </>
                      )}
                    </Button>
                  </div>
                )}
              </div>

              {/* Row 4: Bypass LLM & IDE APIs */}
              <label className="flex cursor-pointer items-center justify-between gap-3 px-4 py-3">
                <div className="min-w-0">
                  <div className="text-xs font-medium text-foreground">
                    {t("capture.bypassLlmLabel")}
                  </div>
                  <div className="text-xs text-muted-foreground">
                    {t("capture.bypassLlmShort")}
                  </div>
                </div>
                <Switch
                  checked={status.config.bypassLlmApis}
                  onCheckedChange={(checked) =>
                    void saveConfigPatch({ bypassLlmApis: checked })
                  }
                  aria-label={t("capture.bypassLlmLabel")}
                />
              </label>

              {/* Conditional Auto-Bypassed Hosts Warning */}
              {status.autoBypassedHosts.length > 0 && (
                <div className="flex flex-wrap items-center justify-between gap-2 bg-[var(--warn-bg)] px-4 py-2.5 text-xs text-[var(--warn-fg)]">
                  <div className="flex min-w-0 flex-1 items-start gap-2">
                    <AlertTriangle className="mt-0.5 h-3.5 w-3.5 shrink-0" aria-hidden="true" />
                    <div className="min-w-0">
                      <div className="flex flex-wrap items-center gap-1.5">
                        <span className="font-semibold">
                          {t("mcp.autoBypassedTitle", {
                            count: status.autoBypassedHosts.length,
                          })}
                        </span>
                        <span
                          className="truncate font-mono"
                          title={status.autoBypassedHosts.join(", ")}
                        >
                          {status.autoBypassedHosts.slice(0, 4).join(", ")}
                          {status.autoBypassedHosts.length > 4
                            ? ` +${status.autoBypassedHosts.length - 4}`
                            : ""}
                        </span>
                      </div>
                      <div className="mt-0.5 opacity-90">{t("mcp.autoBypassedHint")}</div>
                    </div>
                  </div>
                  <Button
                    type="button"
                    size="xs"
                    variant="outline"
                    disabled={clearBypassBusy}
                    onClick={() => void handleClearAutoBypassed()}
                    className="h-6 shrink-0 border-[var(--warn-border)] bg-background px-2 text-xs text-foreground"
                  >
                    {t("mcp.autoBypassedClear")}
                  </Button>
                </div>
              )}
            </section>
          </div>
        </div>
      )}

      {/* 2. ONE-CLICK AI PLUGINS TAB */}
      {subTab === "plugins" && (
        <div className="min-h-0 flex-1 overflow-y-auto px-6 py-7">
          <div className="mx-auto flex max-w-3xl flex-col gap-5">
            <div>
              <h2 className="text-base font-semibold tracking-tight text-foreground">
                {t("ai.connectTitle")}
              </h2>
              <p className="mt-1 text-xs leading-relaxed text-muted-foreground">
                {t("ai.connectSubtitle")}
              </p>
            </div>

            {showNonLoopbackWarn && (
              <div
                role="status"
                className="flex items-center gap-2 rounded-md border border-[var(--warn-border)] bg-[var(--warn-bg)] px-3 py-2 text-xs text-[var(--warn-fg)]"
              >
                <Shield className="h-4 w-4 shrink-0" aria-hidden="true" />
                <span>{t("mcp.nonLoopbackWarn")}</span>
              </div>
            )}

            {clientNotice && (
              <div
                role="status"
                aria-live="polite"
                className="flex items-center gap-2 rounded-md border border-[var(--ok-border)] bg-[var(--ok-bg)] px-3 py-2 text-xs text-[var(--ok-fg)]"
              >
                <Check className="h-3.5 w-3.5 shrink-0" aria-hidden="true" />
                <span>
                  {clientNotice.kind === "connected"
                    ? t("ai.connectedNote", { name: clientNotice.name })
                    : clientNotice.kind === "synced"
                      ? t("ai.syncedAllNote", { url: clientNotice.name })
                      : t("ai.disconnectedNote", { name: clientNotice.name })}
                </span>
              </div>
            )}

            {aiClients.some((c) => c.connected && !c.inSync) && (
              <div
                role="status"
                className="flex flex-wrap items-center justify-between gap-2 rounded-md border border-[var(--warn-border)] bg-[var(--warn-bg)] px-3 py-2 text-xs text-[var(--warn-fg)]"
              >
                <div className="flex items-center gap-2 min-w-0">
                  <AlertTriangle className="h-3.5 w-3.5 shrink-0" aria-hidden="true" />
                  <span>{t("ai.driftBanner")}</span>
                </div>
                <Button
                  type="button"
                  size="xs"
                  variant="outline"
                  disabled={syncAllBusy}
                  onClick={() => void handleSyncAllClients()}
                  className="h-6 shrink-0 border-[var(--warn-border)] bg-background px-2.5 text-xs text-foreground"
                >
                  {t("ai.syncAllBtn")}
                </Button>
              </div>
            )}

            {/* One-Click Auto-Detected AI Clients List */}
            <section className="overflow-hidden rounded-lg border border-border bg-card divide-y divide-border">
              {aiClients.map((client) => {
                const isBusy = clientBusyId === client.id;
                const isDrifted = client.connected && !client.inSync;
                return (
                  <div
                    key={client.id}
                    className="flex items-center justify-between gap-4 px-4 py-3"
                  >
                    <div className="min-w-0">
                      <div className="flex flex-wrap items-center gap-2">
                        <span className="text-xs font-medium text-foreground">
                          {client.name}
                        </span>
                        {isDrifted ? (
                          <span className="inline-flex items-center gap-1 rounded-sm border border-[var(--warn-border)] bg-[var(--warn-bg)] px-1.5 py-0.5 text-[11px] font-medium text-[var(--warn-fg)]">
                            <span
                              className="h-1.5 w-1.5 rounded-full bg-[var(--warn-fg)]"
                              aria-hidden="true"
                            />
                            <span>{t("ai.outOfSyncBadge")}</span>
                          </span>
                        ) : client.connected ? (
                          <span className="inline-flex items-center gap-1 rounded-sm border border-[var(--ok-border)] bg-[var(--ok-bg)] px-1.5 py-0.5 text-[11px] font-medium text-[var(--ok-fg)]">
                            <span
                              className="h-1.5 w-1.5 rounded-full bg-[var(--ok-fg)]"
                              aria-hidden="true"
                            />
                            <span>{t("ai.connectedBadge")}</span>
                          </span>
                        ) : client.detected ? (
                          <span className="rounded-sm border border-border bg-[var(--chrome)] px-1.5 py-0.5 text-[11px] font-medium text-muted-foreground">
                            {t("ai.detectedBadge")}
                          </span>
                        ) : (
                          <span className="text-[11px] text-muted-foreground/70">
                            {t("ai.notInstalledBadge")}
                          </span>
                        )}
                      </div>
                      <div
                        className="mt-0.5 truncate font-mono text-[11px] text-muted-foreground"
                        title={
                          client.configuredUrl
                            ? `${client.configPath} -> ${client.configuredUrl}`
                            : client.configPath
                        }
                      >
                        {client.configPath}
                        {client.connected && client.configuredUrl
                          ? ` · ${client.configuredUrl.replace(/^http:\/\//, "")}`
                          : ""}
                      </div>
                    </div>

                    <div className="flex shrink-0 items-center gap-1.5">
                      {isDrifted && (
                        <Button
                          type="button"
                          size="xs"
                          variant="default"
                          disabled={syncAllBusy}
                          onClick={() => void handleSyncAllClients()}
                          className="h-7 px-2.5 text-xs"
                        >
                          {t("ai.syncBtn")}
                        </Button>
                      )}
                      <Button
                        type="button"
                        size="xs"
                        variant={client.connected ? "outline" : client.detected ? "default" : "outline"}
                        disabled={isBusy}
                        onClick={() => void handleToggleAiClient(client)}
                        className="h-7 shrink-0 px-3 text-xs"
                      >
                        {isBusy
                          ? t("ai.connectingBtn")
                          : client.connected
                            ? t("ai.disconnectBtn")
                            : t("ai.connectBtn")}
                      </Button>
                    </div>
                  </div>
                );
              })}
            </section>

            {/* Collapsed Manual Setup Disclosure (Zero JSON noise by default) */}
            <section className="overflow-hidden rounded-lg border border-border bg-[var(--chrome)]/40">
              <div className="flex items-center justify-between gap-2 px-4 py-2.5">
                <button
                  type="button"
                  aria-expanded={manualSetupOpen}
                  onClick={() => setManualSetupOpen((v) => !v)}
                  className="inline-flex items-center gap-1.5 text-xs font-medium text-muted-foreground hover:text-foreground cursor-pointer focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring rounded-sm"
                >
                  {manualSetupOpen ? (
                    <ChevronDown className="h-3.5 w-3.5" aria-hidden="true" />
                  ) : (
                    <ChevronRight className="h-3.5 w-3.5" aria-hidden="true" />
                  )}
                  <span>{t("ai.manualSetupToggle")}</span>
                </button>

                <Button
                  type="button"
                  size="xs"
                  variant="ghost"
                  onClick={() =>
                    copyText("quick-url", buildEndpointWithProfile(status.endpointUrl, "core"))
                  }
                  className="h-6 gap-1.5 px-2 text-xs text-muted-foreground hover:text-foreground"
                >
                  {copiedKey === "quick-url" ? (
                    <>
                      <Check className="h-3 w-3 text-[var(--ok-fg)]" aria-hidden="true" />
                      <span>{t("mcp.copied")}</span>
                    </>
                  ) : (
                    <>
                      <Copy className="h-3 w-3" aria-hidden="true" />
                      <span>{t("ai.copyEndpointUrl")}</span>
                    </>
                  )}
                </Button>
              </div>

              {manualSetupOpen && (
                <div className="space-y-3 border-t border-border bg-card p-4">
                  <div className="flex flex-wrap items-center justify-between gap-2">
                    <div
                      role="group"
                      aria-label={t("mcp.clientSetup")}
                      className="inline-flex flex-wrap items-center rounded-md border border-border bg-[var(--chrome)] p-0.5"
                    >
                      {(
                        [
                          ["plugin", t("mcp.clientPlugin")],
                          ["claude-code", t("mcp.clientClaudeCode")],
                          ["dsh", t("mcp.clientDsh")],
                          ["live-proxy", t("mcp.clientLiveProxy")],
                          ["sse", t("mcp.clientSse")],
                        ] as [ClientSnippetTab, string][]
                      ).map(([id, label]) => (
                        <button
                          key={id}
                          type="button"
                          aria-pressed={snippetTab === id}
                          onClick={() => setSnippetTab(id)}
                          className={cn(
                            "h-6 rounded-sm px-2 text-xs font-medium transition-colors cursor-pointer focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring",
                            snippetTab === id
                              ? "bg-background text-foreground shadow-2xs"
                              : "text-muted-foreground hover:text-foreground",
                          )}
                        >
                          {label}
                        </button>
                      ))}
                    </div>

                    <div className="flex items-center gap-1.5">
                      {snippetTab !== "live-proxy" && snippetTab !== "sse" && (
                        <Select
                          value={snippetProfile}
                          onValueChange={(v) => setSnippetProfile(v as McpProfileId)}
                        >
                          <SelectTrigger
                            aria-label={t("mcp.defaultProfile")}
                            className="h-6 w-auto min-w-[92px] px-2 font-mono text-xs"
                          >
                            <SelectValue />
                          </SelectTrigger>
                          <SelectContent>
                            <SelectItem value="core">core (12)</SelectItem>
                            <SelectItem value="surface">surface (9)</SelectItem>
                            <SelectItem value="web">web (18)</SelectItem>
                            <SelectItem value="tcp">tcp (13)</SelectItem>
                            <SelectItem value="browser">browser (13)</SelectItem>
                            <SelectItem value="full">full (all)</SelectItem>
                          </SelectContent>
                        </Select>
                      )}
                      <Button
                        type="button"
                        size="xs"
                        variant="outline"
                        onClick={() => copyText("snippet", snippetText)}
                        className="h-6 gap-1.5 px-2 text-xs"
                      >
                        {copiedKey === "snippet" ? (
                          <>
                            <Check className="h-3 w-3 text-[var(--ok-fg)]" />
                            <span>{t("mcp.copied")}</span>
                          </>
                        ) : (
                          <>
                            <Copy className="h-3 w-3" />
                            <span>{t("mcp.copySnippet")}</span>
                          </>
                        )}
                      </Button>
                    </div>
                  </div>

                  <pre
                    tabIndex={0}
                    aria-label={t("mcp.clientSetup")}
                    className="overflow-x-auto rounded-md border border-border bg-[var(--chrome)] px-3.5 py-3 font-mono text-xs leading-relaxed text-foreground focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring"
                  >
                    {snippetText}
                  </pre>
                </div>
              )}
            </section>
          </div>
        </div>
      )}

      {/* ADVANCED SETTINGS DIALOG (Power-user engine knobs & 47-tool permissions tucked cleanly away) */}
      <Dialog open={advancedOpen} onOpenChange={setAdvancedOpen}>
        <DialogContent className="flex max-h-[82vh] max-w-4xl flex-col overflow-hidden p-0">
          <div className="flex flex-wrap items-center justify-between gap-3 border-b border-border bg-[var(--chrome)] px-5 py-3 pr-12">
            <div>
              <DialogTitle>{t("ai.advancedTitle")}</DialogTitle>
              <DialogDescription className="mt-1">{t("ai.advancedDesc")}</DialogDescription>
            </div>
            <div
              role="group"
              aria-label={t("ai.advancedTitle")}
              className="inline-flex items-center rounded-md border border-border bg-background p-0.5"
            >
              {(
                [
                  ["engine", t("ai.advancedEngineTab")],
                  ["tools", `${t("ai.advancedToolsTab")} (${enabledToolCount}/${status.tools.length})`],
                ] as [AdvancedModalTab, string][]
              ).map(([id, label]) => (
                <button
                  key={id}
                  type="button"
                  aria-pressed={advancedTab === id}
                  onClick={() => setAdvancedTab(id)}
                  className={cn(
                    "h-6 rounded-sm px-2.5 text-xs font-medium transition-colors cursor-pointer focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring",
                    advancedTab === id
                      ? "bg-secondary text-foreground"
                      : "text-muted-foreground hover:text-foreground",
                  )}
                >
                  {label}
                </button>
              ))}
            </div>
          </div>

          {advancedTab === "engine" ? (
            <div className="min-h-0 flex-1 overflow-y-auto overscroll-contain p-5">
              <div className="space-y-4">
                {/* Server status + start/stop + endpoints */}
                <div className="flex flex-wrap items-center justify-between gap-3 rounded-lg border border-border bg-[var(--chrome)]/50 px-4 py-3">
                  <div className="min-w-0 space-y-0.5">
                    <div className="flex items-center gap-2">
                      <span
                        className={cn(
                          "h-2 w-2 rounded-full",
                          status.running ? "bg-[var(--ok-fg)]" : "bg-muted-foreground",
                        )}
                        aria-hidden="true"
                      />
                      <span className="text-xs font-semibold text-foreground">
                        {status.running ? t("mcp.statusRunning") : t("mcp.statusStopped")}
                      </span>
                      <span className="font-mono text-xs text-muted-foreground">
                        {status.serverName} v{status.serverVersion} · {status.protocolVersion}
                      </span>
                    </div>
                    <div className="truncate font-mono text-xs text-muted-foreground">
                      {status.endpointUrl} · {status.sseUrl}
                    </div>
                  </div>
                  <Button
                    type="button"
                    size="xs"
                    variant={status.running ? "outline" : "default"}
                    disabled={busy}
                    onClick={() => void handleToggleServer()}
                    className="gap-1.5"
                  >
                    {status.running ? (
                      <>
                        <Square className="h-3 w-3" />
                        <span>{busy ? t("mcp.stopping") : t("mcp.stopServer")}</span>
                      </>
                    ) : (
                      <>
                        <Play className="h-3 w-3" />
                        <span>{busy ? t("mcp.starting") : t("mcp.startServer")}</span>
                      </>
                    )}
                  </Button>
                </div>

                {/* Network & profile */}
                <div className="grid grid-cols-1 gap-4 md:grid-cols-2">
                  <div className="space-y-3 rounded-lg border border-border p-4">
                    <div className="grid grid-cols-12 items-end gap-2.5">
                      <div className="col-span-8 space-y-1">
                        <label
                          htmlFor="mcp-bind-host"
                          className="block text-xs font-medium text-muted-foreground"
                        >
                          {t("mcp.bindHost")}
                        </label>
                        <Input
                          id="mcp-bind-host"
                          value={hostDraft}
                          onChange={(e) => setHostDraft(e.target.value)}
                          className="h-8 font-mono text-xs"
                        />
                      </div>
                      <div className="col-span-4 space-y-1">
                        <label
                          htmlFor="mcp-bind-port"
                          className="block text-xs font-medium text-muted-foreground"
                        >
                          {t("mcp.port")}
                        </label>
                        <Input
                          id="mcp-bind-port"
                          type="number"
                          min={1024}
                          max={65535}
                          value={portDraft}
                          onChange={(e) => setPortDraft(e.target.value)}
                          className="h-8 font-mono text-xs tabular-nums"
                        />
                      </div>
                    </div>
                    <div className="flex items-end gap-2.5">
                      <div className="min-w-0 flex-1 space-y-1">
                        <label
                          htmlFor="mcp-max-body"
                          className="block text-xs font-medium text-muted-foreground"
                        >
                          {t("mcp.maxBodyBytes")}
                        </label>
                        <Input
                          id="mcp-max-body"
                          type="number"
                          min={1024}
                          max={2097152}
                          step={4096}
                          value={maxBodyDraft}
                          onChange={(e) => setMaxBodyDraft(e.target.value)}
                          className="h-8 font-mono text-xs tabular-nums"
                        />
                      </div>
                      <Button
                        type="button"
                        size="sm"
                        variant="outline"
                        onClick={() => void handleApplyNetworkConfig()}
                        className="h-8 shrink-0 px-3 text-xs"
                      >
                        {t("mcp.applyRestart")}
                      </Button>
                    </div>
                    <div className="space-y-1">
                      <label
                        htmlFor="mcp-default-profile"
                        className="block text-xs font-medium text-muted-foreground"
                      >
                        {t("mcp.defaultProfile")}
                      </label>
                      <Select
                        value={status.config.defaultProfile}
                        onValueChange={(val) =>
                          void saveConfigPatch({ defaultProfile: val as McpProfileId })
                        }
                      >
                        <SelectTrigger id="mcp-default-profile" className="h-8 text-xs">
                          <SelectValue />
                        </SelectTrigger>
                        <SelectContent>
                          <SelectItem value="full">{t("mcp.profileFull")}</SelectItem>
                          <SelectItem value="core">{t("mcp.profileCore")}</SelectItem>
                          <SelectItem value="surface">{t("mcp.profileSurface")}</SelectItem>
                          <SelectItem value="web">{t("mcp.profileWeb")}</SelectItem>
                          <SelectItem value="tcp">{t("mcp.profileTcp")}</SelectItem>
                          <SelectItem value="browser">{t("mcp.profileBrowser")}</SelectItem>
                        </SelectContent>
                      </Select>
                    </div>

                    <div className="space-y-1.5 pt-1">
                      <div className="flex items-center justify-between">
                        <span className="text-xs font-medium text-muted-foreground">
                          {t("mcp.authToken")}
                        </span>
                        <div className="flex items-center gap-1">
                          <Button
                            type="button"
                            size="xs"
                            variant="ghost"
                            onClick={() => copyText("token", status.config.authToken)}
                            className="h-6 gap-1 px-2 text-xs"
                          >
                            {copiedKey === "token" ? (
                              <>
                                <Check className="h-3 w-3 text-[var(--ok-fg)]" />
                                <span>{t("mcp.copied")}</span>
                              </>
                            ) : (
                              <>
                                <Copy className="h-3 w-3" />
                                <span>{t("common.copy")}</span>
                              </>
                            )}
                          </Button>
                          <Button
                            type="button"
                            size="xs"
                            variant="ghost"
                            onClick={() => setConfirmRotateTokenOpen(true)}
                            className="h-6 gap-1 px-2 text-xs"
                          >
                            <RefreshCw className="h-3 w-3" />
                            <span>{t("mcp.rotateToken")}</span>
                          </Button>
                        </div>
                      </div>
                      <div className="truncate rounded-md border border-border bg-[var(--chrome)] px-2.5 py-1.5 font-mono text-xs text-foreground">
                        {status.config.authToken}
                      </div>
                    </div>
                  </div>

                  {/* Safety switches */}
                  <div className="divide-y divide-border rounded-lg border border-border">
                    <label className="flex min-h-10 cursor-pointer items-center justify-between gap-3 px-3.5 py-2.5">
                      <span className="text-xs font-medium text-foreground">
                        {t("mcp.autoStart")}
                      </span>
                      <Switch
                        checked={status.config.autoStart}
                        onCheckedChange={(checked) =>
                          void saveConfigPatch({ autoStart: checked })
                        }
                        aria-label={t("mcp.autoStart")}
                      />
                    </label>
                    <label className="flex min-h-10 cursor-pointer items-center justify-between gap-3 px-3.5 py-2.5">
                      <div className="min-w-0">
                        <div className="text-xs font-medium text-foreground">
                          {t("mcp.readOnly")}
                        </div>
                        <div className="text-xs text-muted-foreground">
                          {t("mcp.readOnlyHint")}
                        </div>
                      </div>
                      <Switch
                        checked={status.config.readOnly}
                        onCheckedChange={(checked) =>
                          void saveConfigPatch({ readOnly: checked })
                        }
                        aria-label={t("mcp.readOnly")}
                      />
                    </label>
                    <label className="flex min-h-10 cursor-pointer items-center justify-between gap-3 px-3.5 py-2.5">
                      <div className="min-w-0">
                        <div className="text-xs font-medium text-foreground">
                          {t("mcp.requireAuth")}
                        </div>
                        <div className="text-xs text-muted-foreground">
                          {t("mcp.requireAuthHint")}
                        </div>
                      </div>
                      <Switch
                        checked={status.config.requireAuth}
                        onCheckedChange={(checked) =>
                          void saveConfigPatch({ requireAuth: checked })
                        }
                        aria-label={t("mcp.requireAuth")}
                      />
                    </label>
                    <label className="flex min-h-10 cursor-pointer items-center justify-between gap-3 px-3.5 py-2.5">
                      <div className="min-w-0">
                        <div className="text-xs font-medium text-foreground">
                          {t("mcp.redactSecrets")}
                        </div>
                        <div className="text-xs text-muted-foreground">
                          {t("mcp.redactSecretsHint")}
                        </div>
                      </div>
                      <Switch
                        checked={status.config.redactSecrets}
                        onCheckedChange={(checked) =>
                          void saveConfigPatch({ redactSecrets: checked })
                        }
                        aria-label={t("mcp.redactSecrets")}
                      />
                    </label>
                    <label className="flex min-h-10 cursor-pointer items-center justify-between gap-3 px-3.5 py-2.5">
                      <div className="min-w-0">
                        <div className="text-xs font-medium text-foreground">
                          {t("mcp.enforceScopeActive")}
                        </div>
                        <div className="text-xs text-muted-foreground">
                          {t("mcp.enforceScopeActiveHint")}
                        </div>
                      </div>
                      <Switch
                        checked={status.config.enforceScopeForActive}
                        onCheckedChange={(checked) =>
                          void saveConfigPatch({ enforceScopeForActive: checked })
                        }
                        aria-label={t("mcp.enforceScopeActive")}
                      />
                    </label>
                  </div>
                </div>
              </div>
            </div>
          ) : (
            <div className="flex min-h-0 flex-1 flex-col">
              <div className="flex flex-wrap items-center justify-between gap-2 border-b border-border bg-background px-4 py-2">
                <div className="flex min-w-0 flex-1 flex-wrap items-center gap-2">
                  <div className="relative min-w-[200px] flex-1 max-w-xs">
                    <Search className="pointer-events-none absolute left-2.5 top-1/2 h-3.5 w-3.5 -translate-y-1/2 text-muted-foreground" />
                    <Input
                      type="search"
                      value={toolSearch}
                      onChange={(e) => setToolSearch(e.target.value)}
                      placeholder={t("mcp.searchTools")}
                      aria-label={t("mcp.searchTools")}
                      className="h-7 pl-8 text-xs"
                    />
                  </div>
                  <div
                    role="group"
                    aria-label={t("mcp.colRisk")}
                    className="inline-flex items-center rounded-md border border-border bg-[var(--chrome)] p-0.5"
                  >
                    {(
                      [
                        ["all", t("common.all")],
                        ["read", t("mcp.riskRead")],
                        ["write", t("mcp.riskWrite")],
                        ["active", t("mcp.riskActive")],
                      ] as [RiskFilter, string][]
                    ).map(([id, label]) => (
                      <button
                        key={id}
                        type="button"
                        aria-pressed={riskFilter === id}
                        onClick={() => setRiskFilter(id)}
                        className={cn(
                          "h-6 rounded-sm px-2 text-xs font-medium transition-colors cursor-pointer focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring",
                          riskFilter === id
                            ? "bg-background text-foreground shadow-2xs"
                            : "text-muted-foreground hover:text-foreground",
                        )}
                      >
                        {label}
                      </button>
                    ))}
                  </div>
                </div>

                <div className="flex items-center gap-1.5">
                  <Button
                    type="button"
                    size="xs"
                    variant="outline"
                    onClick={() => void handleApplyPreset("all")}
                  >
                    {t("mcp.presetAll")}
                  </Button>
                  <Button
                    type="button"
                    size="xs"
                    variant="outline"
                    onClick={() => void handleApplyPreset("readonly")}
                  >
                    {t("mcp.presetReadOnly")}
                  </Button>
                  <Button
                    type="button"
                    size="xs"
                    variant="ghost"
                    onClick={() => void handleApplyPreset("none")}
                  >
                    {t("mcp.presetDisableAll")}
                  </Button>
                </div>
              </div>

              <div className="min-h-0 flex-1 overflow-auto overscroll-contain scroll-pt-8">
                <table className="rs-grid w-full text-left text-xs">
                  <thead>
                    <tr>
                      <th className="w-16 px-2.5 py-1.5 text-center">{t("mcp.colEnabled")}</th>
                      <th className="w-64 px-2.5 py-1.5">{t("mcp.colTool")}</th>
                      <th className="w-28 px-2.5 py-1.5">{t("mcp.colRisk")}</th>
                      <th className="px-2.5 py-1.5">{t("mcp.colDescription")}</th>
                      <th className="w-16 px-2.5 py-1.5 text-right">{t("mcp.colCalls")}</th>
                    </tr>
                  </thead>
                  <tbody>
                    {filteredTools.map((tool) => {
                      const actionTitle = TOOL_ACTION_KEYS[tool.name]
                        ? t(TOOL_ACTION_KEYS[tool.name])
                        : tool.name;
                      return (
                        <tr key={tool.name}>
                          <td className="px-2.5 text-center">
                            <div className="inline-flex h-6 items-center justify-center">
                              <Switch
                                checked={tool.enabled}
                                onCheckedChange={(checked) => void handleToggleTool(tool.name, checked)}
                                aria-label={`Toggle ${tool.name}`}
                              />
                            </div>
                          </td>
                          <td className="px-2.5">
                            <div className="flex flex-col gap-0.5">
                              <span className="font-medium text-foreground">{actionTitle}</span>
                              <span className="font-mono text-xs text-muted-foreground">
                                {tool.name}
                              </span>
                            </div>
                          </td>
                          <td className="px-2.5">
                            <CategoryPill category={tool.risk} blocked={tool.blockedByReadOnly} />
                          </td>
                          <td className="px-2.5 text-muted-foreground">{tool.description}</td>
                          <td className="px-2.5 text-right font-mono tabular-nums text-foreground">
                            {tool.callCount}
                          </td>
                        </tr>
                      );
                    })}
                  </tbody>
                </table>
              </div>
            </div>
          )}
        </DialogContent>
      </Dialog>

      <ConfirmDialog
        open={confirmClearLogsOpen}
        onOpenChange={setConfirmClearLogsOpen}
        title={t("confirm.clearHistoryTitle", { count: logs.length })}
        description={t("confirm.clearHistoryDesc")}
        confirmLabel={t("mcp.historyClear")}
        destructive
        onConfirm={handleClearLogs}
      />

      <ConfirmDialog
        open={confirmRotateTokenOpen}
        onOpenChange={setConfirmRotateTokenOpen}
        title={t("confirm.rotateTokenTitle")}
        description={t("confirm.rotateTokenDesc")}
        confirmLabel={t("mcp.rotateToken")}
        destructive
        onConfirm={handleRotateToken}
      />
    </div>
  );
}
