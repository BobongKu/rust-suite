import * as React from "react";
import {
  ArrowRight,
  Bot,
  Check,
  Copy,
  Crosshair,
  Lock,
  LockOpen,
  Pencil,
  Pin,
  PinOff,
  Plus,
  RefreshCw,
  Search,
  Send,
  Star,
  Trash2,
  User,
  X,
  Zap,
} from "lucide-react";
import { cn } from "@/lib/utils";
import { backend, listenEvent } from "@/bridge/client";
import { useI18n } from "@/lib/i18n";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import { Switch } from "@/components/ui/switch";
import {
  Dialog,
  DialogContent,
  DialogTitle,
} from "@/components/ui/dialog";
import {
  Select,
  SelectContent,
  SelectItem,
  SelectTrigger,
  SelectValue,
} from "@/components/ui/select";
import type { MessageContextActions } from "@/components/workbench/MessageViewer";
import type {
  AttackSurfaceSnapshotDto,
  HttpEntry,
  ScopeRuleDto,
  SurfaceCategory,
  SurfaceCoverageStatus,
  SurfaceDataFlowDto,
  SurfaceEndpointDossierDto,
  SurfaceEndpointDto,
  SurfaceHostSummaryDto,
  SurfacePrincipalDto,
  SurfaceProtocol,
  SurfaceRiskLevel,
} from "@/bridge/types";

export interface AttackSurfaceViewProps {
  surfaceTrafficSignal: string;
  getEntryById: (id: number) => HttpEntry | undefined;
  scopeRules: ScopeRuleDto[];
  onSaveScope: (rules: ScopeRuleDto[]) => void;
  makeContextActions: (entry: HttpEntry) => MessageContextActions;
}

type SurfaceTab = "overview" | "sitemap" | "endpoints" | "auth";
type SegmentFilter = null | "params" | "authDiff" | "unvisited" | "focused";

const COVERAGE_STATUSES: SurfaceCoverageStatus[] = [
  "untested",
  "in_progress",
  "needs_review",
  "vulnerable",
  "safe",
  "ignored",
];

const MULTI_PART_TLDS = new Set([
  "co.kr",
  "or.kr",
  "go.kr",
  "ac.kr",
  "ne.kr",
  "re.kr",
  "co.uk",
  "org.uk",
  "gov.uk",
  "ac.uk",
  "co.jp",
  "ne.jp",
  "or.jp",
  "go.jp",
  "com.au",
  "net.au",
  "org.au",
  "com.br",
  "com.cn",
  "com.sg",
  "com.hk",
  "com.tw",
  "co.in",
  "co.nz",
  "co.id",
]);

function splitHostAndPort(host: string): { bare: string; portSuffix: string; portNum: number | null } {
  const trimmed = host.trim();
  if (trimmed.startsWith("[")) {
    const end = trimmed.indexOf("]");
    if (end >= 0) {
      const rest = trimmed.slice(end + 1);
      const m = rest.match(/^:(\d+)$/);
      return {
        bare: trimmed.slice(0, end + 1),
        portSuffix: m ? rest : "",
        portNum: m ? Number.parseInt(m[1], 10) : null,
      };
    }
    return { bare: trimmed, portSuffix: "", portNum: null };
  }
  // Only split :port when there is a single colon (not bare IPv6 like "::1" or "::ffff:192.0.2.128")
  const first = trimmed.indexOf(":");
  const last = trimmed.lastIndexOf(":");
  if (first > 0 && first === last && /^\d+$/.test(trimmed.slice(last + 1))) {
    return {
      bare: trimmed.slice(0, last),
      portSuffix: trimmed.slice(last),
      portNum: Number.parseInt(trimmed.slice(last + 1), 10),
    };
  }
  return { bare: trimmed, portSuffix: "", portNum: null };
}

function stripPort(host: string): string {
  return splitHostAndPort(host).bare;
}

function extractRootDomain(host: string): string {
  const bare = stripPort(host).toLowerCase();
  if (
    bare === "localhost" ||
    bare.startsWith("[") ||
    bare.includes(":") ||
    /^\d{1,3}(\.\d{1,3}){3}$/.test(bare)
  ) {
    return bare;
  }
  const parts = bare.split(".").filter(Boolean);
  if (parts.length <= 2) return bare;
  const lastTwo = `${parts[parts.length - 2]}.${parts[parts.length - 1]}`;
  if (MULTI_PART_TLDS.has(lastTwo) && parts.length >= 3) {
    return `${parts[parts.length - 3]}.${lastTwo}`;
  }
  return lastTwo;
}

function shortHostLabel(host: string, rootDomain: string): string {
  const { bare, portSuffix } = splitHostAndPort(host);
  const lowerBare = bare.toLowerCase();
  if (lowerBare === rootDomain) return host;
  if (lowerBare.endsWith(`.${rootDomain}`)) {
    return `${lowerBare.slice(0, lowerBare.length - rootDomain.length - 1)}${portSuffix}`;
  }
  return host;
}

function formatMethodBadge(method: string): string {
  const u = method.toUpperCase();
  if (u === "DISCOVERED") return "NEW";
  if (u === "MQTT PUBLISH") return "PUB";
  if (u === "MQTT SUBSCRIBE") return "SUB";
  if (u === "MQTT UNSUBSCRIBE") return "UNSUB";
  if (u === "MQTT CONNECT") return "CONN";
  if (u === "MQTT PUBACK") return "PACK";
  if (u.startsWith("MQTT ")) return u.slice(5, 11);
  return u.slice(0, 6);
}

function derivePathCluster(ep: SurfaceEndpointDto): string {
  if (ep.protocol !== "http") {
    const cleanPath = ep.canonicalPath.replace(/^topic:/i, "");
    const first = cleanPath.split("/").filter(Boolean)[0];
    return first ? `${ep.protocol.toUpperCase()} /${first}` : `${ep.protocol.toUpperCase()} stream`;
  }
  if (ep.canonicalPath.toLowerCase().includes("graphql")) {
    return "/graphql";
  }
  const base = ep.canonicalPath.split("#")[0] || "/";
  const segs = base.split("/").filter(Boolean);
  if (segs.length === 0) return "/";
  let i = 0;
  const pref: string[] = [];
  while (
    i < segs.length - 1 &&
    /^(api|v\d+|rest|rpc|admin|internal|public|realms|protocol|app)$/i.test(segs[i])
  ) {
    pref.push(segs[i]);
    i += 1;
  }
  const res = segs[i];
  if (!res || res.startsWith("{")) {
    return `/${pref.join("/")}`;
  }
  return `/${[...pref, res].join("/")}`;
}

function relativeSubpath(fullPath: string, clusterName: string): string {
  if (clusterName === "/graphql" && fullPath.includes("#")) {
    return fullPath.slice(fullPath.indexOf("#"));
  }
  if (fullPath.startsWith(clusterName)) {
    const rest = fullPath.slice(clusterName.length);
    return rest || "/";
  }
  return fullPath;
}

function methodColor(method: string): string {
  const u = method.toUpperCase();
  if (u === "GET") return "var(--method-get-fg)";
  if (u === "POST") return "var(--method-post-fg)";
  if (u === "PUT" || u === "PATCH") return "var(--method-put-fg)";
  if (u === "DELETE") return "var(--method-delete-fg)";
  if (u === "DISCOVERED") return "var(--muted-foreground)";
  return "var(--info-fg)";
}

function coverageAccent(status: SurfaceCoverageStatus): {
  fg: string;
  bg: string;
  dot: string;
} {
  switch (status) {
    case "vulnerable":
      return { fg: "var(--err-fg)", bg: "var(--err-bg)", dot: "#dc2626" };
    case "needs_review":
      return { fg: "var(--warn-fg)", bg: "var(--warn-bg)", dot: "#d97706" };
    case "in_progress":
      return { fg: "var(--info-fg)", bg: "var(--info-bg)", dot: "#2563eb" };
    case "safe":
      return { fg: "var(--ok-fg)", bg: "var(--ok-bg)", dot: "#059669" };
    case "ignored":
      return { fg: "var(--muted-foreground)", bg: "var(--muted)", dot: "#71717a" };
    default:
      return { fg: "var(--muted-foreground)", bg: "transparent", dot: "#94a3b8" };
  }
}

function categoryLabel(cat: SurfaceCategory, observed: boolean): string {
  if (!observed) return "Unvisited";
  switch (cat) {
    case "core_api":
      return "API";
    case "auth":
      return "Auth";
    case "admin":
      return "Admin";
    case "realtime":
      return "Realtime";
    case "static":
      return "Static";
    case "third_party":
      return "3rd-Party";
    default:
      return "Page";
  }
}

function flowKindStyle(kind: string): { bg: string; fg: string; border: string } {
  switch (kind) {
    case "jwt":
      return { bg: "var(--warn-bg)", fg: "var(--warn-fg)", border: "var(--warn-border)" };
    case "cookie":
      return { bg: "var(--info-bg)", fg: "var(--info-fg)", border: "var(--info-border)" };
    case "csrf":
      return { bg: "var(--err-bg)", fg: "var(--err-fg)", border: "var(--err-border)" };
    case "entity_id":
      return { bg: "var(--ok-bg)", fg: "var(--ok-fg)", border: "var(--ok-border)" };
    default:
      return { bg: "var(--info-bg)", fg: "var(--info-fg)", border: "var(--info-border)" };
  }
}

function severityBadgeStyle(sev: string): { bg: string; fg: string } {
  switch (sev.toLowerCase()) {
    case "high":
      return { bg: "var(--err-bg)", fg: "var(--err-fg)" };
    case "medium":
      return { bg: "var(--warn-bg)", fg: "var(--warn-fg)" };
    case "low":
      return { bg: "var(--ok-bg)", fg: "var(--ok-fg)" };
    default:
      return { bg: "var(--info-bg)", fg: "var(--info-fg)" };
  }
}

function isEndpointPathPinned(ep: SurfaceEndpointDto, pinnedPaths: string[] | undefined): boolean {
  const rawPath = ep.rawPathsSample[0];
  if (!rawPath || !pinnedPaths || pinnedPaths.length === 0) return false;
  const pinKey = `${ep.host}|${ep.method}|${rawPath}`;
  return pinnedPaths.includes(pinKey) || pinnedPaths.includes(rawPath);
}

function renderCanonicalPathTokens(path: string): React.ReactNode {
  const parts = path.split(/(\{[a-z_]+\}|#[a-z]+:[A-Za-z0-9_]+)/g);
  return parts.map((part, idx) => {
    if (part.startsWith("{") && part.endsWith("}")) {
      return (
        <span
          key={idx}
          className="rounded-[3px] bg-[var(--warn-bg)] px-1 py-0 text-[var(--warn-fg)] font-semibold"
        >
          {part}
        </span>
      );
    }
    if (part.startsWith("#")) {
      return (
        <span
          key={idx}
          className="rounded-[3px] bg-[var(--info-bg)] px-1 py-0 text-[var(--info-fg)] font-medium"
        >
          {part}
        </span>
      );
    }
    return <React.Fragment key={idx}>{part}</React.Fragment>;
  });
}

function makeSyntheticEntryForEndpoint(
  ep: SurfaceEndpointDto,
  getEntryById: (id: number) => HttpEntry | undefined,
): HttpEntry {
  const targetId = ep.sampleEntryIds[0];
  if (targetId !== undefined) {
    const existing = getEntryById(targetId);
    if (existing) return existing;
  }
  const baseCanonical = ep.canonicalPath.split("#")[0] || "/";
  const rawProbe =
    ep.rawPathsSample[0] ||
    baseCanonical
      .replace(/\{int\}/g, "1")
      .replace(/\{uuid\}/g, "00000000-0000-0000-0000-000000000000")
      .replace(/\{date\}/g, "2026-01-01")
      .replace(/\{hex_id\}/g, "507f1f77bcf86cd799439011")
      .replace(/\{email\}/g, "user@example.com")
      .replace(/\{token\}/g, "sample_token_value")
      .replace(/\{param\}/g, "1");
  const probePath = rawProbe.startsWith("/") ? rawProbe : `/${rawProbe}`;
  const probeMethod = ep.method === "DISCOVERED" ? "GET" : ep.method;
  const { bare, portNum } = splitHostAndPort(ep.host);
  const resolvedPort = portNum ?? (ep.port > 0 ? ep.port : ep.secure ? 443 : 80);
  const isBareIpv6 = bare.includes(":") && !bare.startsWith("[");
  const formattedHostHeader = isBareIpv6
    ? portNum
      ? `[${bare}]:${portNum}`
      : `[${bare}]`
    : ep.host;
  const reqRaw = `${probeMethod} ${probePath} HTTP/1.1\r\nHost: ${formattedHostHeader}\r\nUser-Agent: RustSuite-Probe/1.0\r\nAccept: application/json, */*\r\n\r\n`;
  const scheme = ep.secure ? "https" : "http";
  return {
    id: 0,
    tool: "Target",
    host: `${scheme}://${formattedHostHeader}`,
    port: resolvedPort,
    secure: ep.secure,
    method: probeMethod,
    url: `${scheme}://${formattedHostHeader}${probePath}`,
    path: probePath,
    query: "",
    hasParams: ep.params.length > 0,
    paramCount: ep.params.length,
    edited: false,
    statusCode: 0,
    length: 0,
    mimeType: "",
    extension: "",
    title: "",
    notes:
      ep.annotation.notes ||
      (ep.observed ? "" : `Passively discovered from ${ep.discoveredFrom.join(", ")}`),
    tls: ep.secure ? "TLS" : "",
    ip: "",
    time: ep.lastSeen || "",
    listenerPort: 0,
    responseTimeMs: 0,
    protocol: "HTTP/1.1",
    inScope: ep.inScope,
    requestRaw: reqRaw,
    responseRaw: "",
  };
}

// ---- Pre-Indexed O(N) Surface Aggregates ----

interface HostBoardEntry {
  host: string;
  rootDomain: string;
  shortLabel: string;
  summary: SurfaceHostSummaryDto;
  endpoints: SurfaceEndpointDto[];
  clusters: Array<{
    key: string;
    name: string;
    endpoints: SurfaceEndpointDto[];
    paramCount: number;
    unvisitedCount: number;
  }>;
  totalParams: number;
  unvisitedCount: number;
  outFlows: Array<{ toHost: string; field: string }>;
}

interface StackAggregate {
  name: string;
  hostCount: number;
  endpointCount: number;
}

function buildHostBoards(
  hosts: SurfaceHostSummaryDto[],
  endpoints: SurfaceEndpointDto[],
  dataFlows: SurfaceDataFlowDto[],
): HostBoardEntry[] {
  const summaryMap = new Map<string, SurfaceHostSummaryDto>();
  for (const h of hosts) summaryMap.set(h.host, h);

  const epsByHost = new Map<string, SurfaceEndpointDto[]>();
  for (const ep of endpoints) {
    let arr = epsByHost.get(ep.host);
    if (!arr) {
      arr = [];
      epsByHost.set(ep.host, arr);
    }
    arr.push(ep);
  }

  // Pre-index host -> outgoing cross-host flow summaries in O(F)
  const epHostMap = new Map<string, string>();
  for (const ep of endpoints) epHostMap.set(ep.id, ep.host);
  const outFlowsByHost = new Map<string, Map<string, { toHost: string; field: string }>>();
  for (const f of dataFlows) {
    const fromHost = epHostMap.get(f.fromEndpointId);
    const toHost = epHostMap.get(f.toEndpointId);
    if (!fromHost || !toHost || fromHost === toHost) continue;
    let m = outFlowsByHost.get(fromHost);
    if (!m) {
      m = new Map();
      outFlowsByHost.set(fromHost, m);
    }
    const dedupKey = `${toHost}::${f.fieldName}`;
    if (!m.has(dedupKey)) {
      m.set(dedupKey, { toHost, field: f.fieldName });
    }
  }

  const boards: HostBoardEntry[] = [];
  for (const [hostName, hEps] of epsByHost.entries()) {
    const summary: SurfaceHostSummaryDto = summaryMap.get(hostName) ?? {
      host: hostName,
      secure: hEps.some((e) => e.secure),
      inScope: hEps.some((e) => e.inScope),
      protocols: [...new Set(hEps.map((e) => e.protocol))],
      technologies: [],
      endpointCount: hEps.length,
      unvisitedCount: hEps.filter((e) => !e.observed).length,
      paramEndpointCount: hEps.filter((e) => e.params.length > 0).length,
      requestCount: hEps.reduce((acc, e) => acc + e.requestCount, 0),
    };
    const rootDomain = extractRootDomain(hostName);
    const clusterMap = new Map<
      string,
      {
        key: string;
        name: string;
        endpoints: SurfaceEndpointDto[];
        paramCount: number;
        unvisitedCount: number;
      }
    >();
    let totalParams = 0;
    let unvisitedCount = 0;

    for (const ep of hEps) {
      totalParams += ep.params.length;
      if (!ep.observed) unvisitedCount += 1;
      const cname = derivePathCluster(ep);
      let cl = clusterMap.get(cname);
      if (!cl) {
        cl = {
          key: `${hostName}::${cname}`,
          name: cname,
          endpoints: [],
          paramCount: 0,
          unvisitedCount: 0,
        };
        clusterMap.set(cname, cl);
      }
      cl.endpoints.push(ep);
      cl.paramCount += ep.params.length;
      if (!ep.observed) cl.unvisitedCount += 1;
    }

    const clusters = [...clusterMap.values()].sort((a, b) => {
      if (a.endpoints.length !== b.endpoints.length) {
        return b.endpoints.length - a.endpoints.length;
      }
      return a.name.localeCompare(b.name);
    });

    boards.push({
      host: hostName,
      rootDomain,
      shortLabel: shortHostLabel(hostName, rootDomain),
      summary,
      endpoints: hEps,
      clusters,
      totalParams,
      unvisitedCount,
      outFlows: [...(outFlowsByHost.get(hostName)?.values() ?? [])],
    });
  }

  boards.sort((a, b) => {
    if (a.summary.inScope !== b.summary.inScope) return a.summary.inScope ? -1 : 1;
    if (a.endpoints.length !== b.endpoints.length) {
      return b.endpoints.length - a.endpoints.length;
    }
    return a.host.localeCompare(b.host);
  });

  return boards;
}

// ---- Reusable Tick Strip Bar (Nafiur Rahman #7 signature) ----

const TickStrip = React.memo(function TickStrip({
  ratio,
  color,
  count = 28,
}: {
  ratio: number;
  color: string;
  count?: number;
}) {
  const filled =
    ratio <= 0 ? 0 : Math.min(count, Math.max(2, Math.round(ratio * count)));
  return (
    <div className="rs-tick-bar" aria-hidden="true">
      {Array.from({ length: count }, (_, i) => (
        <span
          key={i}
          style={{
            backgroundColor: i < filled ? color : "var(--border)",
            opacity: i < filled ? 0.88 : 0.45,
          }}
        />
      ))}
    </div>
  );
});

// ---- Radial Segmented Arc Gauge (Nafiur Rahman #7 Coverage Gauge) ----

const RadialTickGauge = React.memo(function RadialTickGauge({
  done,
  total,
  subtitle,
}: {
  done: number;
  total: number;
  subtitle: string;
}) {
  const segs = 22;
  const filled =
    total > 0 && done > 0 ? Math.max(1, Math.round((done / total) * segs)) : 0;

  return (
    <svg viewBox="0 0 180 100" className="h-28 w-48" role="img" aria-label={`${done} of ${total}`}>
      {Array.from({ length: segs }, (_, i) => {
        const angle = -180 + (i / (segs - 1)) * 180;
        const rad = (angle * Math.PI) / 180;
        const r1 = 50;
        const r2 = 66;
        const x1 = 90 + Math.cos(rad) * r1;
        const y1 = 84 + Math.sin(rad) * r1;
        const x2 = 90 + Math.cos(rad) * r2;
        const y2 = 84 + Math.sin(rad) * r2;
        const active = i < filled;
        return (
          <line
            key={i}
            x1={x1.toFixed(1)}
            y1={y1.toFixed(1)}
            x2={x2.toFixed(1)}
            y2={y2.toFixed(1)}
            stroke={active ? "var(--brand-accent)" : "var(--border)"}
            strokeWidth={4}
            strokeLinecap="round"
            opacity={active ? 0.92 : 0.45}
          />
        );
      })}
      <text
        x="90"
        y="74"
        textAnchor="middle"
        fontSize="20"
        fontWeight="600"
        fill="var(--foreground)"
        className="font-mono"
      >
        {done}/{total}
      </text>
      <text
        x="90"
        y="92"
        textAnchor="middle"
        fontSize="10.5"
        fill="var(--muted-foreground)"
      >
        {subtitle}
      </text>
    </svg>
  );
});

// ---- VIEW 1: OVERVIEW LENS (#7 Hero Tick-Strip + Primary Domains + Coverage/Stack/Hosts) ----

interface OverviewLensProps {
  baseEndpoints: SurfaceEndpointDto[];
  hostBoards: HostBoardEntry[];
  stackStats: StackAggregate[];
  principalsCount: number;
  flowsCount: number;
  segmentFilter: SegmentFilter;
  inspectorOpen: boolean;
  onSelectSegment: (seg: SegmentFilter) => void;
  onJumpHost: (host: string) => void;
  onJumpStack: (stack: string) => void;
  onOpenBoard: () => void;
}

const OverviewLens = React.memo(function OverviewLens({
  baseEndpoints,
  hostBoards,
  stackStats,
  principalsCount,
  flowsCount,
  segmentFilter,
  inspectorOpen,
  onSelectSegment,
  onJumpHost,
  onJumpStack,
  onOpenBoard,
}: OverviewLensProps) {
  const { t } = useI18n();
  const [hostDirLimit, setHostDirLimit] = React.useState(36);

  const metrics = React.useMemo(() => {
    let paramEpCount = 0;
    let totalParams = 0;
    let authDiffCount = 0;
    let unvisitedCount = 0;
    let reviewedCount = 0;
    let vulnerableCount = 0;

    for (const ep of baseEndpoints) {
      if (ep.params.length > 0) paramEpCount += 1;
      totalParams += ep.params.length;
      if (ep.statusDiffSummary) authDiffCount += 1;
      if (!ep.observed) unvisitedCount += 1;
      const st = ep.annotation.coverageStatus;
      if (st === "safe" || st === "vulnerable" || st === "ignored" || st === "in_progress") {
        reviewedCount += 1;
      }
      if (st === "vulnerable") vulnerableCount += 1;
    }
    const inScopeHosts = hostBoards.filter((b) => b.summary.inScope).length;
    return {
      paramEpCount,
      totalParams,
      authDiffCount,
      unvisitedCount,
      reviewedCount,
      vulnerableCount,
      inScopeHosts,
    };
  }, [baseEndpoints, hostBoards]);

  const totalEps = Math.max(1, baseEndpoints.length);
  const top3Hosts = hostBoards.slice(0, 3);
  const pctReviewed = Math.round((metrics.reviewedCount / totalEps) * 100);

  return (
    <div
      className={cn(
        "flex-1 min-h-0 overflow-y-auto p-5 md:p-6 transition-[padding]",
        inspectorOpen && "pr-[396px]",
      )}
    >
      <div className="mx-auto max-w-6xl space-y-5">
        {/* HERO SURFACE CARD + 4-SEGMENT VERTICAL TICK-STRIP */}
        <section className="rounded-2xl border border-border bg-[var(--card)] p-5 space-y-4">
          <div className="flex flex-wrap items-start justify-between gap-3">
            <div>
              <div className="text-xs font-medium text-muted-foreground">
                {t("surface.mappedTitle")}
              </div>
              <div className="mt-1 flex flex-wrap items-baseline gap-2.5">
                <span className="text-3xl font-semibold tracking-tight text-foreground tabular-nums">
                  {baseEndpoints.length}
                </span>
                <span className="text-xs text-muted-foreground">
                  {t("surface.mappedSubtitle", {
                    hosts: hostBoards.length,
                    params: metrics.totalParams,
                  })}
                </span>
              </div>
            </div>
            <Button
              type="button"
              variant="outline"
              size="sm"
              onClick={onOpenBoard}
              className="gap-1.5 rounded-lg text-xs"
            >
              <span>{t("surface.openSitemapBoard")}</span>
              <ArrowRight className="h-3.5 w-3.5" />
            </Button>
          </div>

          {/* 4-Segment Proportional Vertical Tick-Strip */}
          <div className="rs-dot-grid-dense grid grid-cols-2 lg:grid-cols-4 divide-y lg:divide-y-0 lg:divide-x divide-border overflow-hidden rounded-xl border border-border bg-[var(--background)]">
            {[
              {
                key: null as SegmentFilter,
                val: hostBoards.length,
                label: t("surface.segHosts"),
                badge:
                  metrics.inScopeHosts > 0
                    ? `${metrics.inScopeHosts} in-scope`
                    : `${hostBoards.length} total`,
                color: "#3b82f6",
                ratio: hostBoards.length > 0 ? Math.min(1, 0.35 + hostBoards.length / 20) : 0,
              },
              {
                key: "params" as SegmentFilter,
                val: metrics.paramEpCount,
                label: t("surface.segParams"),
                badge: `${metrics.totalParams} params`,
                color: "#d97706",
                ratio: metrics.paramEpCount / totalEps,
              },
              {
                key: "authDiff" as SegmentFilter,
                val: metrics.authDiffCount,
                label: t("surface.segAuthDiff"),
                badge: `${principalsCount} principals`,
                color: "#059669",
                ratio: metrics.authDiffCount / totalEps,
              },
              {
                key: "unvisited" as SegmentFilter,
                val: metrics.unvisitedCount,
                label: t("surface.segUnvisited"),
                badge: "passive",
                color: "#0284c7",
                ratio: metrics.unvisitedCount / totalEps,
              },
            ].map((seg, idx) => {
              const active = seg.key !== null && segmentFilter === seg.key;
              return (
                <button
                  key={idx}
                  type="button"
                  onClick={() => {
                    if (seg.key === null) {
                      onOpenBoard();
                    } else {
                      onSelectSegment(segmentFilter === seg.key ? null : seg.key);
                    }
                  }}
                  className={cn(
                    "space-y-2.5 p-3.5 text-left transition-colors cursor-pointer",
                    active ? "bg-[var(--selection-bg)]" : "hover:bg-[var(--grid-hover)]",
                  )}
                >
                  <div className="flex items-start justify-between gap-2">
                    <div className="min-w-0">
                      <div className="text-lg font-semibold leading-tight text-foreground tabular-nums">
                        {seg.val}
                      </div>
                      <div className="mt-0.5 truncate text-xs text-muted-foreground">
                        {seg.label}
                      </div>
                    </div>
                    <span className="shrink-0 rounded-md border border-border bg-[var(--card)] px-1.5 py-0.5 font-mono text-[11px] text-muted-foreground tabular-nums">
                      {seg.badge}
                    </span>
                  </div>
                  <TickStrip ratio={seg.ratio} color={seg.color} />
                </button>
              );
            })}
          </div>
        </section>

        {/* ROW 2: PRIMARY DOMAIN SURFACES (Top 3 Hosts — airy cards) */}
        {top3Hosts.length > 0 && (
          <section className="rounded-2xl border border-border bg-[var(--card)] p-5 space-y-3.5">
            <div className="flex items-center justify-between gap-2">
              <h2 className="text-sm font-semibold text-foreground">
                {t("surface.topDomainsHeading")}
              </h2>
              <Button
                type="button"
                variant="outline"
                size="xs"
                onClick={onOpenBoard}
                className="text-xs text-muted-foreground"
              >
                {t("surface.viewAllHosts", { count: hostBoards.length })}
              </Button>
            </div>

            <div className="grid grid-cols-1 gap-3.5 md:grid-cols-3">
              {top3Hosts.map((hb) => (
                <button
                  key={hb.host}
                  type="button"
                  onClick={() => onJumpHost(hb.host)}
                  className="flex flex-col justify-between gap-3 rounded-xl border border-border bg-[var(--background)] p-4 text-left transition-colors hover:border-[var(--brand-accent)] cursor-pointer"
                >
                  <div className="space-y-1.5">
                    <div className="flex items-center gap-2.5">
                      <span className="flex h-7 w-7 shrink-0 items-center justify-center rounded-lg border border-border bg-[var(--card)] font-mono text-[11px] font-bold text-[var(--info-fg)]">
                        {hb.shortLabel.slice(0, 2).toUpperCase()}
                      </span>
                      <div className="min-w-0">
                        <div className="truncate font-mono text-xs font-semibold text-foreground">
                          {hb.host}
                        </div>
                        <div className="truncate text-[11px] text-muted-foreground">
                          {hb.summary.technologies.slice(0, 3).join(" · ") ||
                            hb.summary.protocols.join(" / ").toUpperCase()}
                        </div>
                      </div>
                    </div>
                    <div className="pt-1 text-xs text-muted-foreground">
                      {hb.clusters.length} path groups ·{" "}
                      {hb.summary.protocols.join("/").toUpperCase()}
                      {hb.unvisitedCount > 0 ? ` · +${hb.unvisitedCount} unvisited` : ""}
                    </div>
                  </div>

                  <div className="flex items-end justify-between pt-1">
                    <div className="flex items-baseline gap-1.5">
                      <span className="text-2xl font-semibold text-foreground tabular-nums">
                        {hb.endpoints.length}
                      </span>
                      <span className="text-xs text-muted-foreground">endpoints</span>
                    </div>
                    <span className="rounded-full border border-border bg-[var(--card)] px-2 py-0.5 font-mono text-[11px] text-muted-foreground tabular-nums">
                      {hb.totalParams} params
                    </span>
                  </div>
                </button>
              ))}
            </div>
          </section>
        )}

        {/* ROW 3: 3-COLUMN STRUCTURAL INVENTORY (Radial Gauge | Tech Stack | Host Directory) */}
        <section className="rounded-2xl border border-border bg-[var(--card)] p-5 space-y-3.5">
          <div className="flex flex-wrap items-center justify-between gap-2">
            <h2 className="text-sm font-semibold text-foreground">
              {t("surface.inventoryHeading")}
            </h2>
            <span className="text-xs text-muted-foreground">
              {t("surface.inventoryHint")}
            </span>
          </div>

          <div className="grid grid-cols-1 gap-3.5 lg:grid-cols-3">
            {/* Col 1: Radial Segmented Coverage Gauge */}
            <div className="flex flex-col justify-between rounded-xl border border-border bg-[var(--background)] p-4">
              <div className="flex items-center justify-between text-xs">
                <span className="font-semibold text-foreground">
                  {t("surface.coverageTitle")}
                </span>
                <span className="font-mono text-muted-foreground tabular-nums">
                  {pctReviewed}%
                </span>
              </div>
              <div className="flex flex-col items-center justify-center py-2">
                <RadialTickGauge
                  done={metrics.reviewedCount}
                  total={baseEndpoints.length}
                  subtitle={t("surface.coverageSub")}
                />
              </div>
              <div className="flex items-center justify-between border-t border-border pt-2 text-[11px] text-muted-foreground">
                <span>{t("surface.coverageFooter")}</span>
                <div className="flex items-center gap-1.5 font-mono tabular-nums">
                  {metrics.vulnerableCount > 0 && (
                    <span className="rounded-xs bg-[var(--err-bg)] px-1.5 py-0 font-semibold text-[var(--err-fg)]">
                      {metrics.vulnerableCount} vuln
                    </span>
                  )}
                  <span>{flowsCount} flows</span>
                </div>
              </div>
            </div>

            {/* Col 2: Detected Tech Stack Breakdown */}
            <div className="flex flex-col rounded-xl border border-border bg-[var(--background)] p-4">
              <div className="mb-2.5 text-xs font-semibold text-foreground">
                {t("surface.detectedStackTitle")}
              </div>
              {stackStats.length === 0 ? (
                <div className="flex flex-1 items-center justify-center text-xs text-muted-foreground">
                  {t("surface.noStackDetected")}
                </div>
              ) : (
                <div className="flex-1 divide-y divide-[var(--grid-line)]">
                  {stackStats.slice(0, 7).map((st) => (
                    <button
                      key={st.name}
                      type="button"
                      onClick={() => onJumpStack(st.name)}
                      className="flex w-full items-center justify-between gap-2 rounded-md px-1.5 py-2 text-xs transition-colors hover:bg-[var(--grid-hover)] cursor-pointer"
                    >
                      <span className="truncate font-medium text-foreground">
                        {st.name}
                      </span>
                      <div className="flex shrink-0 items-center gap-2 font-mono text-[11px] text-muted-foreground tabular-nums">
                        <span>{st.hostCount}h</span>
                        <span className="rounded-sm border border-border bg-[var(--card)] px-1.5 py-0.5 text-foreground">
                          {st.endpointCount} ep
                        </span>
                      </div>
                    </button>
                  ))}
                </div>
              )}
            </div>

            {/* Col 3: Compact Host Directory */}
            <div className="flex flex-col rounded-xl border border-border bg-[var(--background)] p-4">
              <div className="mb-2.5 flex items-center justify-between text-xs">
                <span className="font-semibold text-foreground">
                  {t("surface.hostDirectoryTitle", { count: hostBoards.length })}
                </span>
                <span className="font-mono text-[11px] text-muted-foreground">
                  ep · params
                </span>
              </div>
              <div className="max-h-[228px] flex-1 divide-y divide-[var(--grid-line)] overflow-y-auto pr-1">
                {hostBoards.slice(0, hostDirLimit).map((hb) => (
                  <button
                    key={hb.host}
                    type="button"
                    onClick={() => onJumpHost(hb.host)}
                    className="flex w-full items-center justify-between gap-2 rounded-md px-1.5 py-2 text-xs transition-colors hover:bg-[var(--grid-hover)] cursor-pointer"
                  >
                    <div className="flex min-w-0 items-center gap-2">
                      <span
                        className="h-1.5 w-1.5 shrink-0 rounded-full"
                        style={{
                          backgroundColor: hb.summary.inScope
                            ? "var(--ok-fg)"
                            : "var(--muted-foreground)",
                        }}
                      />
                      <span className="truncate font-mono font-medium text-foreground">
                        {hb.host}
                      </span>
                    </div>
                    <span className="shrink-0 font-mono text-[11px] text-muted-foreground tabular-nums">
                      {hb.endpoints.length} · {hb.totalParams}p
                    </span>
                  </button>
                ))}
                {hostBoards.length > hostDirLimit && (
                  <button
                    type="button"
                    onClick={() => setHostDirLimit((n) => n + 40)}
                    className="w-full py-2 text-center text-xs text-muted-foreground hover:text-foreground cursor-pointer"
                  >
                    {t("surface.showMoreItems", { count: hostBoards.length - hostDirLimit })}
                  </button>
                )}
              </div>
            </div>
          </div>
        </section>
      </div>
    </div>
  );
});

// ---- VIEW 2: SITEMAP BOARD LENS (SiteAI #7 Airy Domain Columns + Path Group Cards + Zoom Rail) ----

interface SitemapBoardLensProps {
  allScopedHostBoards: HostBoardEntry[];
  hostBoards: HostBoardEntry[];
  hostFilter: string | null;
  selectedEndpointId: string | null;
  selectedClusterKey: string | null;
  inspectorOpen: boolean;
  onSelectHostFilter: (host: string | null) => void;
  onSelectEndpoint: (id: string) => void;
  onSelectCluster: (key: string) => void;
  onToggleFocus: (ep: SurfaceEndpointDto) => void;
}

const SitemapBoardLens = React.memo(function SitemapBoardLens({
  allScopedHostBoards,
  hostBoards,
  hostFilter,
  selectedEndpointId,
  selectedClusterKey,
  inspectorOpen,
  onSelectHostFilter,
  onSelectEndpoint,
  onSelectCluster,
  onToggleFocus,
}: SitemapBoardLensProps) {
  const { t } = useI18n();
  const [boardZoom, setBoardZoom] = React.useState(1);
  const [visibleHostCap, setVisibleHostCap] = React.useState(16);
  const [showAllHostPills, setShowAllHostPills] = React.useState(false);
  const [expandedClusters, setExpandedClusters] = React.useState<Record<string, boolean>>({});
  const [expandedColumns, setExpandedColumns] = React.useState<Record<string, boolean>>({});

  React.useEffect(() => {
    setVisibleHostCap(16);
  }, [hostFilter]);

  const toggleCluster = React.useCallback((key: string) => {
    setExpandedClusters((prev) => ({ ...prev, [key]: !prev[key] }));
  }, []);

  const toggleColumn = React.useCallback((host: string) => {
    setExpandedColumns((prev) => ({ ...prev, [host]: !prev[host] }));
  }, []);

  const visibleBoards = hostBoards.slice(0, visibleHostCap);
  const hiddenBoardCount = Math.max(0, hostBoards.length - visibleBoards.length);

  // Always include the active hostFilter pill even if it ranks past #28
  const quickJumpPills = React.useMemo(() => {
    if (showAllHostPills) return allScopedHostBoards;
    const top = allScopedHostBoards.slice(0, 28);
    if (hostFilter && !top.some((hb) => hb.host === hostFilter)) {
      const activeBoard = allScopedHostBoards.find((hb) => hb.host === hostFilter);
      if (activeBoard) return [activeBoard, ...top];
    }
    return top;
  }, [allScopedHostBoards, hostFilter, showAllHostPills]);
  const hiddenPillCount = Math.max(0, allScopedHostBoards.length - quickJumpPills.length);

  return (
    <div className="rs-dot-grid relative flex flex-1 flex-col min-h-0 overflow-hidden bg-[var(--background)]">
      {/* Top Host Quick-Jump Pill Strip (fast 1-click navigation across dozens of domains) */}
      <div className="flex shrink-0 items-center gap-1.5 overflow-x-auto border-b border-border bg-[var(--card)]/90 px-4 py-2 text-xs">
        <button
          type="button"
          onClick={() => onSelectHostFilter(null)}
          className={cn(
            "shrink-0 rounded-full border px-2.5 py-1 transition-colors cursor-pointer",
            !hostFilter
              ? "border-[var(--brand-accent)] bg-[var(--selection-bg)] font-semibold text-[var(--selection-fg)]"
              : "border-border bg-[var(--background)] text-muted-foreground hover:text-foreground",
          )}
        >
          {t("surface.allDomains")} ({allScopedHostBoards.length})
        </button>
        {quickJumpPills.map((hb) => {
          const active = hostFilter === hb.host;
          return (
            <button
              key={hb.host}
              type="button"
              onClick={() => onSelectHostFilter(active ? null : hb.host)}
              title={hb.host}
              className={cn(
                "inline-flex shrink-0 items-center gap-1.5 rounded-full border px-2.5 py-1 transition-colors cursor-pointer",
                active
                  ? "border-[var(--brand-accent)] bg-[var(--selection-bg)] font-semibold text-[var(--selection-fg)]"
                  : "border-border bg-[var(--background)] text-foreground hover:bg-accent",
              )}
            >
              <span className="max-w-[130px] truncate font-mono text-[11.5px]">
                {hb.shortLabel}
              </span>
              <span className="font-mono text-[10.5px] opacity-75 tabular-nums">
                {hb.endpoints.length}
              </span>
            </button>
          );
        })}
        {allScopedHostBoards.length > 28 && (
          <button
            type="button"
            onClick={() => setShowAllHostPills((v) => !v)}
            className="shrink-0 rounded-full border border-dashed border-border px-2.5 py-1 font-mono text-[11px] text-muted-foreground hover:border-[var(--brand-accent)] hover:text-foreground cursor-pointer"
          >
            {showAllHostPills ? t("surface.collapseZone") : `+${hiddenPillCount}`}
          </button>
        )}
      </div>

      {/* Airy Horizontal Domain Columns Canvas */}
      <div
        className={cn(
          "flex-1 min-h-0 overflow-auto p-6 transition-[padding]",
          inspectorOpen ? "pr-[444px]" : "pr-20",
        )}
      >
        {visibleBoards.length === 0 ? (
          <div className="flex h-full items-center justify-center text-xs text-muted-foreground">
            {t("surface.noMatchingEndpoints")}
          </div>
        ) : (
          <div
            style={
              boardZoom === 1
                ? undefined
                : ({ zoom: boardZoom } as React.CSSProperties)
            }
            className="flex items-start gap-5 pb-12"
          >
            {visibleBoards.map((hb) => {
              const defaultClusterCap = hostFilter ? 12 : 8;
              const colExpanded = Boolean(expandedColumns[hb.host]);
              const visibleClusters = colExpanded
                ? hb.clusters
                : hb.clusters.slice(0, defaultClusterCap);
              const hiddenClusterCount = hb.clusters.length - visibleClusters.length;

              return (
                <div key={hb.host} className="w-[312px] shrink-0 space-y-3">
                  {/* Clean Domain Column Header Card */}
                  <div className="space-y-1.5 rounded-xl border border-border bg-[var(--card)] px-3.5 py-2.5 shadow-xs">
                    <div className="flex items-center justify-between gap-2">
                      <div className="flex min-w-0 items-center gap-2">
                        {hb.summary.secure ? (
                          <Lock className="h-3 w-3 shrink-0 text-[var(--ok-fg)]" />
                        ) : (
                          <LockOpen className="h-3 w-3 shrink-0 text-[var(--warn-fg)]" />
                        )}
                        <span
                          className="truncate font-mono text-xs font-semibold text-foreground"
                          title={hb.host}
                        >
                          {hb.host}
                        </span>
                      </div>
                      <span className="shrink-0 font-mono text-xs text-muted-foreground tabular-nums">
                        {hb.endpoints.length}
                      </span>
                    </div>

                    {(hb.summary.technologies.length > 0 || hb.summary.protocols.length > 0) && (
                      <div className="flex flex-wrap items-center gap-1">
                        {hb.summary.protocols.map((proto) => (
                          <span
                            key={proto}
                            className="rounded-sm bg-muted px-1.5 py-0 font-mono text-[10px] uppercase text-muted-foreground"
                          >
                            {proto}
                          </span>
                        ))}
                        {hb.summary.technologies.slice(0, 3).map((tech) => (
                          <span
                            key={tech}
                            className="rounded-sm border border-border bg-[var(--background)] px-1.5 py-0 text-[10.5px] text-muted-foreground"
                          >
                            {tech}
                          </span>
                        ))}
                      </div>
                    )}

                    {hb.outFlows.length > 0 && (
                      <div className="flex flex-wrap gap-x-2 gap-y-0.5 border-t border-border pt-1.5 font-mono text-[10.5px] text-[var(--info-fg)]">
                        {hb.outFlows.slice(0, 2).map((fl) => (
                          <span
                            key={`${fl.toHost}:${fl.field}`}
                            className="truncate"
                            title={`${hb.host} -> ${fl.toHost} (${fl.field})`}
                          >
                            → {shortHostLabel(fl.toHost, extractRootDomain(fl.toHost))} ({fl.field})
                          </span>
                        ))}
                      </div>
                    )}
                  </div>

                  {/* Path Group Cards Stacked Inside Column */}
                  <div className="space-y-2.5">
                    {visibleClusters.map((cl) => {
                      const defaultEpCap = hostFilter ? 8 : 3;
                      const isExpanded =
                        Boolean(expandedClusters[cl.key]) ||
                        cl.endpoints.length <= defaultEpCap;
                      const isFocused = selectedClusterKey === cl.key;
                      const shownEps = isExpanded
                        ? cl.endpoints
                        : cl.endpoints.slice(0, defaultEpCap);

                      return (
                        <div
                          key={cl.key}
                          className={cn(
                            "overflow-hidden rounded-xl border bg-[var(--card)] transition-colors",
                            isFocused
                              ? "border-[var(--brand-accent)] ring-1 ring-[var(--brand-accent)] shadow-sm"
                              : "border-border hover:border-muted-foreground/45",
                          )}
                        >
                          {/* Path Group Header */}
                          <button
                            type="button"
                            onClick={() => onSelectCluster(cl.key)}
                            className="flex w-full items-center justify-between gap-2 border-b border-border bg-[var(--chrome)]/60 px-3 py-2 text-left cursor-pointer hover:bg-accent/60"
                          >
                            <span
                              className="truncate font-mono text-xs font-semibold text-foreground"
                              title={cl.name}
                            >
                              {cl.name}
                            </span>
                            <div className="flex shrink-0 items-center gap-1.5 font-mono text-[11px] text-muted-foreground tabular-nums">
                              {cl.paramCount > 0 && <span>{cl.paramCount}p</span>}
                              {cl.unvisitedCount > 0 && (
                                <span className="text-[var(--info-fg)]">
                                  +{cl.unvisitedCount}
                                </span>
                              )}
                              <span className="rounded-sm border border-border bg-[var(--background)] px-1.5 py-0 text-foreground">
                                {cl.endpoints.length}
                              </span>
                            </div>
                          </button>

                          {/* Clean Endpoint Rows */}
                          <div className="divide-y divide-[var(--grid-line)]">
                            {shownEps.map((ep) => {
                              const epSel = selectedEndpointId === ep.id;
                              const cov = coverageAccent(ep.annotation.coverageStatus);
                              const sub = relativeSubpath(ep.canonicalPath, cl.name);

                              return (
                                <button
                                  key={ep.id}
                                  type="button"
                                  onClick={() => onSelectEndpoint(ep.id)}
                                  onDoubleClick={() => onToggleFocus(ep)}
                                  className={cn(
                                    "w-full space-y-1 px-3 py-2 text-left transition-colors cursor-pointer",
                                    epSel
                                      ? "bg-[var(--selection-bg)] text-[var(--selection-fg)]"
                                      : "hover:bg-[var(--grid-hover)]",
                                  )}
                                >
                                  <div className="flex items-center gap-1.5">
                                    <span
                                      className="h-1.5 w-1.5 shrink-0 rounded-full"
                                      style={{ backgroundColor: cov.dot }}
                                    />
                                    <span
                                      className="w-11 shrink-0 font-mono text-[11px] font-bold"
                                      style={{
                                        color: epSel
                                          ? "var(--selection-fg)"
                                          : methodColor(ep.method),
                                      }}
                                    >
                                      {formatMethodBadge(ep.method)}
                                    </span>
                                    <span
                                      className={cn(
                                        "min-w-0 flex-1 truncate font-mono text-xs",
                                        epSel ? "text-[var(--selection-fg)]" : "text-foreground",
                                      )}
                                      title={ep.canonicalPath}
                                    >
                                      {renderCanonicalPathTokens(sub)}
                                    </span>
                                    {ep.annotation.humanPriority && (
                                      <Star className="h-3 w-3 shrink-0 fill-[#d97706] text-[#d97706]" />
                                    )}
                                    {!ep.observed ? (
                                      <span
                                        className={cn(
                                          "shrink-0 rounded-xs border border-dashed px-1 font-mono text-[10px]",
                                          epSel
                                            ? "border-[var(--selection-fg)]/45 text-[var(--selection-fg)]/90"
                                            : "border-border text-muted-foreground",
                                        )}
                                      >
                                        JS
                                      </span>
                                    ) : (
                                      <span
                                        className={cn(
                                          "shrink-0 font-mono text-[10.5px] tabular-nums",
                                          epSel
                                            ? "text-[var(--selection-fg)]/85"
                                            : "text-muted-foreground",
                                        )}
                                      >
                                        {ep.statuses[0] ?? ""}
                                      </span>
                                    )}
                                  </div>

                                  {ep.params.length > 0 && (
                                    <div className="flex flex-wrap gap-1 pl-14">
                                      {ep.params.slice(0, 3).map((p) => (
                                        <span
                                          key={`${p.location}:${p.name}`}
                                          title={`${p.location} · ${p.inferredType}`}
                                          className={cn(
                                            "rounded-xs border px-1.5 py-0 font-mono text-[10px]",
                                            epSel
                                              ? "border-[var(--selection-fg)]/30 bg-[var(--selection-fg)]/10 text-[var(--selection-fg)]"
                                              : "border-border bg-[var(--background)] text-muted-foreground",
                                          )}
                                        >
                                          {p.name}
                                        </span>
                                      ))}
                                      {ep.params.length > 3 && (
                                        <span
                                          className={cn(
                                            "font-mono text-[10px]",
                                            epSel
                                              ? "text-[var(--selection-fg)]/80"
                                              : "text-muted-foreground",
                                          )}
                                        >
                                          +{ep.params.length - 3}
                                        </span>
                                      )}
                                    </div>
                                  )}
                                </button>
                              );
                            })}
                          </div>

                          {cl.endpoints.length > defaultEpCap && (
                            <button
                              type="button"
                              onClick={() => toggleCluster(cl.key)}
                              className="w-full border-t border-border py-1.5 text-center text-[11px] text-muted-foreground transition-colors hover:bg-accent/60 hover:text-foreground cursor-pointer"
                            >
                              {isExpanded
                                ? t("surface.collapseZone")
                                : t("surface.showMoreInZone", {
                                    count: cl.endpoints.length - defaultEpCap,
                                  })}
                            </button>
                          )}
                        </div>
                      );
                    })}

                    {(hiddenClusterCount > 0 || colExpanded) && hb.clusters.length > defaultClusterCap && (
                      <button
                        type="button"
                        onClick={() => toggleColumn(hb.host)}
                        className="w-full rounded-xl border border-dashed border-border bg-[var(--card)]/70 py-2 text-center text-xs font-medium text-muted-foreground transition-colors hover:border-[var(--brand-accent)] hover:text-foreground cursor-pointer"
                      >
                        {colExpanded
                          ? t("surface.collapseZone")
                          : t("surface.showMoreItems", { count: hiddenClusterCount })}
                      </button>
                    )}
                  </div>
                </div>
              );
            })}

            {hiddenBoardCount > 0 && (
              <button
                type="button"
                onClick={() => setVisibleHostCap((n) => n + 16)}
                className="flex h-36 w-[220px] shrink-0 flex-col items-center justify-center gap-1.5 rounded-xl border border-dashed border-border bg-[var(--card)]/70 text-xs font-medium text-muted-foreground transition-colors hover:border-[var(--brand-accent)] hover:text-foreground cursor-pointer"
              >
                <span>{t("surface.showMoreDomains", { count: hiddenBoardCount })}</span>
              </button>
            )}
          </div>
        )}
      </div>

      {/* FLOATING VERTICAL ZOOM PILL RAIL (SiteAI #7 signature) */}
      <div className="absolute bottom-5 right-4 z-20 flex flex-col items-center gap-1 rounded-2xl border border-border bg-[var(--card)] p-1.5 text-xs shadow-md">
        <button
          type="button"
          onClick={() => setBoardZoom((z) => Math.min(1.2, +(z + 0.1).toFixed(2)))}
          title="Zoom in"
          className="flex h-7 w-7 items-center justify-center rounded-xl font-mono font-semibold text-foreground hover:bg-accent cursor-pointer"
        >
          +
        </button>
        <span className="py-0.5 font-mono text-[10.5px] text-muted-foreground tabular-nums">
          {Math.round(boardZoom * 100)}%
        </span>
        <button
          type="button"
          onClick={() => setBoardZoom((z) => Math.max(0.65, +(z - 0.1).toFixed(2)))}
          title="Zoom out"
          className="flex h-7 w-7 items-center justify-center rounded-xl font-mono font-semibold text-foreground hover:bg-accent cursor-pointer"
        >
          −
        </button>
        <div className="my-0.5 h-px w-5 bg-border" />
        <button
          type="button"
          onClick={() => setBoardZoom(1)}
          title="Reset 100%"
          className="flex h-7 w-7 items-center justify-center rounded-xl font-mono text-[10.5px] text-muted-foreground hover:bg-accent hover:text-foreground cursor-pointer"
        >
          1:1
        </button>
      </div>
    </div>
  );
});

// ---- VIEW 3: ENDPOINTS PRECISION TABLE (Windowed Pagination) ----

interface EndpointsLensProps {
  endpoints: SurfaceEndpointDto[];
  filterKey: string;
  hostTechByHost: Map<string, string[]>;
  selectedEndpointId: string | null;
  inspectorOpen: boolean;
  coverageLabel: (st: SurfaceCoverageStatus) => string;
  onSelectEndpoint: (id: string) => void;
  onToggleFocus: (ep: SurfaceEndpointDto) => void;
}

const EndpointsLens = React.memo(function EndpointsLens({
  endpoints,
  filterKey,
  hostTechByHost,
  selectedEndpointId,
  inspectorOpen,
  coverageLabel,
  onSelectEndpoint,
  onToggleFocus,
}: EndpointsLensProps) {
  const { t } = useI18n();
  const [limit, setLimit] = React.useState(150);

  React.useEffect(() => {
    setLimit(150);
  }, [filterKey]);

  const visible = endpoints.slice(0, limit);

  return (
    <div
      className={cn(
        "flex flex-1 flex-col min-h-0 p-5 transition-[padding]",
        inspectorOpen && "pr-[396px]",
      )}
    >
      <div className="mx-auto flex w-full max-w-6xl flex-1 flex-col min-h-0 rounded-2xl border border-border bg-[var(--card)] overflow-auto">
        <table className="w-full min-w-[780px] border-collapse text-left text-xs">
          <thead className="sticky top-0 z-10 border-b border-border bg-[var(--grid-header)] text-[11px] font-medium text-[var(--grid-header-fg)]">
            <tr>
              <th className="w-9 px-2.5 py-2.5 text-center">★</th>
              <th className="w-20 px-2.5 py-2.5">Method</th>
              <th className="px-2.5 py-2.5">Canonical Endpoint</th>
              <th className="w-40 px-2.5 py-2.5">Stack</th>
              <th className="w-56 px-2.5 py-2.5">Parameters</th>
              <th className="w-20 px-2.5 py-2.5">Status</th>
              <th className="w-16 px-2.5 py-2.5 text-right">Hits</th>
              <th className="w-28 px-3 py-2.5">Coverage</th>
            </tr>
          </thead>
          <tbody className="divide-y divide-[var(--grid-line)]">
            {visible.map((ep) => {
              const isSel = selectedEndpointId === ep.id;
              const cov = coverageAccent(ep.annotation.coverageStatus);
              const stack = hostTechByHost.get(ep.host) ?? [];
              return (
                <tr
                  key={ep.id}
                  data-selected={isSel ? "true" : undefined}
                  onClick={() => onSelectEndpoint(ep.id)}
                  className={cn(
                    "cursor-pointer transition-colors",
                    isSel
                      ? "bg-[var(--selection-bg)] text-[var(--selection-fg)]"
                      : "hover:bg-[var(--grid-hover)]",
                  )}
                >
                  <td
                    className="px-2.5 py-2 text-center"
                    onClick={(ev) => {
                      ev.stopPropagation();
                      onToggleFocus(ep);
                    }}
                  >
                    <Star
                      className={cn(
                        "mx-auto h-3.5 w-3.5 transition-colors",
                        ep.annotation.humanPriority
                          ? "fill-[#d97706] text-[#d97706]"
                          : isSel
                            ? "text-[var(--selection-fg)]/50 hover:text-[var(--selection-fg)]"
                            : "text-muted-foreground/35 hover:text-muted-foreground",
                      )}
                    />
                  </td>
                  <td
                    className="px-2.5 py-2 font-mono text-[11px] font-bold"
                    style={{
                      color: isSel ? "var(--selection-fg)" : methodColor(ep.method),
                    }}
                  >
                    {ep.method}
                  </td>
                  <td className="px-2.5 py-2">
                    <div className="flex items-center gap-1.5">
                      <span
                        className={cn(
                          "font-mono text-xs",
                          isSel ? "text-[var(--selection-fg)]" : "text-foreground",
                        )}
                      >
                        {renderCanonicalPathTokens(ep.canonicalPath)}
                      </span>
                      {!ep.observed && (
                        <span
                          className={cn(
                            "rounded-xs border border-dashed px-1 font-mono text-[10px]",
                            isSel
                              ? "border-[var(--selection-fg)]/45 text-[var(--selection-fg)]/90"
                              : "border-border text-muted-foreground",
                          )}
                        >
                          JS
                        </span>
                      )}
                      {ep.annotation.hypotheses.length > 0 && (
                        <span className="inline-flex items-center gap-0.5 rounded-xs bg-[var(--info-bg)] px-1 text-[10px] font-medium text-[var(--info-fg)]">
                          <Bot className="h-2.5 w-2.5" />
                          {ep.annotation.hypotheses.length}
                        </span>
                      )}
                    </div>
                    <div
                      className={cn(
                        "mt-0.5 font-mono text-[10.5px]",
                        isSel ? "text-[var(--selection-fg)]/80" : "text-muted-foreground",
                      )}
                    >
                      {ep.host} · {ep.protocol.toUpperCase()}
                    </div>
                  </td>
                  <td
                    className={cn(
                      "px-2.5 py-2 text-[11px]",
                      isSel ? "text-[var(--selection-fg)]/85" : "text-muted-foreground",
                    )}
                  >
                    {stack.slice(0, 2).join(" · ") || "—"}
                  </td>
                  <td className="px-2.5 py-2">
                    {ep.params.length === 0 ? (
                      <span
                        className={cn(
                          "text-[11px]",
                          isSel ? "text-[var(--selection-fg)]/75" : "text-muted-foreground",
                        )}
                      >
                        —
                      </span>
                    ) : (
                      <div className="flex flex-wrap items-center gap-1">
                        {ep.params.slice(0, 4).map((p) => (
                          <span
                            key={`${p.location}:${p.name}`}
                            title={`${p.location} · ${p.inferredType}`}
                            className={cn(
                              "rounded-xs border px-1.5 py-0 font-mono text-[10px]",
                              isSel
                                ? "border-[var(--selection-fg)]/30 bg-[var(--selection-fg)]/10 text-[var(--selection-fg)]"
                                : "border-border bg-[var(--background)] text-foreground",
                            )}
                          >
                            {p.name}
                          </span>
                        ))}
                        {ep.params.length > 4 && (
                          <span
                            className={cn(
                              "font-mono text-[10px]",
                              isSel ? "text-[var(--selection-fg)]/80" : "text-muted-foreground",
                            )}
                          >
                            +{ep.params.length - 4}
                          </span>
                        )}
                      </div>
                    )}
                  </td>
                  <td
                    className={cn(
                      "px-2.5 py-2 font-mono text-[11px] tabular-nums",
                      isSel ? "text-[var(--selection-fg)]/90" : "text-muted-foreground",
                    )}
                  >
                    {ep.observed ? ep.statuses.slice(0, 2).join("/") || "—" : t("surface.unvisitedBadge")}
                  </td>
                  <td
                    className={cn(
                      "px-2.5 py-2 text-right font-mono text-[11px] tabular-nums",
                      isSel ? "text-[var(--selection-fg)]/90" : "text-muted-foreground",
                    )}
                  >
                    {ep.observed ? ep.requestCount : "—"}
                  </td>
                  <td className="px-3 py-2">
                    <span
                      className="inline-flex items-center gap-1.5 rounded-sm px-1.5 py-0.5 text-[11px] font-medium"
                      style={{ color: cov.fg, backgroundColor: cov.bg }}
                    >
                      <span
                        className="h-1.5 w-1.5 rounded-full"
                        style={{ backgroundColor: cov.dot }}
                      />
                      {coverageLabel(ep.annotation.coverageStatus)}
                    </span>
                  </td>
                </tr>
              );
            })}
          </tbody>
        </table>

        {endpoints.length > limit && (
          <button
            type="button"
            onClick={() => setLimit((n) => n + 200)}
            className="w-full shrink-0 border-t border-border bg-[var(--chrome)]/50 py-2.5 text-center text-xs font-medium text-muted-foreground hover:bg-accent hover:text-foreground cursor-pointer"
          >
            {t("surface.showMoreItems", { count: endpoints.length - limit })}
          </button>
        )}
      </div>
    </div>
  );
});

// ---- Isolated Principal Header Cell (keeps rename keystrokes out of O(E x P) matrix) ----

const PrincipalHeaderCell = React.memo(function PrincipalHeaderCell({
  principal,
  onRenamePrincipal,
}: {
  principal: SurfacePrincipalDto;
  onRenamePrincipal: (principalId: string, label: string) => Promise<void>;
}) {
  const { t } = useI18n();
  const [editing, setEditing] = React.useState(false);
  const [draft, setDraft] = React.useState(principal.label);
  const [saving, setSaving] = React.useState(false);

  React.useEffect(() => {
    if (!editing) setDraft(principal.label);
  }, [principal.label, editing]);

  return (
    <th className="min-w-[144px] border-r border-[var(--grid-col-line)] px-3 py-2 font-medium text-foreground">
      {editing ? (
        <form
          className="flex items-center gap-1"
          onSubmit={(ev) => {
            ev.preventDefault();
            if (saving) return;
            setSaving(true);
            void onRenamePrincipal(principal.id, draft)
              .then(() => setEditing(false))
              .catch(() => {
                // error surfaced by parent
              })
              .finally(() => setSaving(false));
          }}
        >
          <Input
            autoFocus
            value={draft}
            onChange={(e) => setDraft(e.target.value)}
            onKeyDown={(e) => {
              if (e.key === "Escape") {
                e.preventDefault();
                e.stopPropagation();
                setEditing(false);
                setDraft(principal.label);
              }
            }}
            placeholder={t("surface.principalNamePlaceholder")}
            className="h-6 text-[11px]"
          />
          <Button type="submit" size="icon-xs" variant="ghost" disabled={saving}>
            <Check className="h-3 w-3" />
          </Button>
          <Button
            type="button"
            size="icon-xs"
            variant="ghost"
            onClick={() => {
              setEditing(false);
              setDraft(principal.label);
            }}
          >
            <X className="h-3 w-3" />
          </Button>
        </form>
      ) : (
        <div className="flex items-start justify-between gap-1">
          <div className="min-w-0">
            <div className="truncate font-semibold" title={principal.label}>
              {principal.label}
            </div>
            <div className="truncate text-[10px] font-normal text-muted-foreground">
              {principal.authKind} · {principal.requestCount} req
            </div>
          </div>
          <button
            type="button"
            title={t("surface.renamePrincipal")}
            onClick={() => {
              setDraft(principal.label);
              setEditing(true);
            }}
            className="shrink-0 rounded-xs p-0.5 text-muted-foreground hover:bg-accent hover:text-foreground cursor-pointer"
          >
            <Pencil className="h-3 w-3" />
          </button>
        </div>
      )}
    </th>
  );
});

// ---- VIEW 4: AUTH MATRIX + DATA FLOWS LENS ----

interface AuthFlowsLensProps {
  snapshot: AttackSurfaceSnapshotDto;
  endpoints: SurfaceEndpointDto[];
  selectedEndpointId: string | null;
  inspectorOpen: boolean;
  onSelectEndpoint: (id: string) => void;
  onRenamePrincipal: (principalId: string, label: string) => Promise<void>;
}

const AuthFlowsLens = React.memo(function AuthFlowsLens({
  snapshot,
  endpoints,
  selectedEndpointId,
  inspectorOpen,
  onSelectEndpoint,
  onRenamePrincipal,
}: AuthFlowsLensProps) {
  const { t } = useI18n();
  const [flowKind, setFlowKind] = React.useState("all");
  const [authLimit, setAuthLimit] = React.useState(80);
  const [flowLimit, setFlowLimit] = React.useState(80);
  const [prinCap, setPrinCap] = React.useState(10);

  const authEndpoints = React.useMemo(
    () => endpoints.filter((ep) => ep.observed && ep.authCells.length > 0),
    [endpoints],
  );

  // Scope principals, status diffs, and data flows to active filtered endpoints
  const { scopedPrincipals, scopedDiffCount, cellLookupByEp, scopedFlows } = React.useMemo(() => {
    const epIdSet = new Set(endpoints.map((e) => e.id));
    const prinIdSet = new Set<string>();
    const cellLookup = new Map<string, Map<string, SurfaceEndpointDto["authCells"][number]>>();
    let diffs = 0;

    for (const ep of authEndpoints) {
      if (ep.statusDiffSummary) diffs += 1;
      const m = new Map<string, SurfaceEndpointDto["authCells"][number]>();
      for (const c of ep.authCells) {
        prinIdSet.add(c.principalId);
        m.set(c.principalId, c);
      }
      cellLookup.set(ep.id, m);
    }

    const prins = snapshot.principals.filter((p) => prinIdSet.has(p.id));
    const flows = snapshot.dataFlows.filter(
      (f) => epIdSet.has(f.fromEndpointId) || epIdSet.has(f.toEndpointId),
    );
    return {
      scopedPrincipals: prins,
      scopedDiffCount: diffs,
      cellLookupByEp: cellLookup,
      scopedFlows: flows,
    };
  }, [endpoints, authEndpoints, snapshot.principals, snapshot.dataFlows]);

  const visiblePrincipals = scopedPrincipals.slice(0, prinCap);
  const hiddenPrincipalCount = Math.max(0, scopedPrincipals.length - visiblePrincipals.length);

  const visibleFlows = React.useMemo(() => {
    if (flowKind === "all") return scopedFlows;
    return scopedFlows.filter((f) => f.valueKind === flowKind);
  }, [scopedFlows, flowKind]);

  return (
    <div
      className={cn(
        "flex-1 min-h-0 overflow-y-auto p-5 transition-[padding]",
        inspectorOpen && "pr-[396px]",
      )}
    >
      <div className="mx-auto max-w-6xl space-y-5">
        {/* Auth Matrix Card */}
        <section className="overflow-hidden rounded-2xl border border-border bg-[var(--card)]">
          <div className="flex flex-wrap items-center justify-between gap-2 border-b border-border px-5 py-3.5">
            <div>
              <h2 className="text-sm font-semibold text-foreground">
                {t("surface.lensAuthMatrix")}
              </h2>
              <p className="mt-0.5 text-xs text-muted-foreground">
                {t("surface.authMatrixSubtitle")}
              </p>
            </div>
            <div className="flex flex-wrap items-center gap-2 font-mono text-xs text-muted-foreground tabular-nums">
              {scopedDiffCount > 0 && (
                <span className="rounded-md border border-[var(--info-border)] bg-[var(--info-bg)] px-2 py-0.5 font-medium text-[var(--info-fg)]">
                  ≠ {t("surface.statusDiffsCount", { count: scopedDiffCount })}
                </span>
              )}
              <span>{authEndpoints.length} endpoints</span>
              {hiddenPrincipalCount > 0 && (
                <button
                  type="button"
                  onClick={() => setPrinCap((c) => c + 10)}
                  className="rounded-md border border-border bg-[var(--background)] px-2 py-0.5 text-[11px] text-foreground hover:border-[var(--brand-accent)] cursor-pointer"
                >
                  +{hiddenPrincipalCount} principals
                </button>
              )}
            </div>
          </div>

          {visiblePrincipals.length === 0 || authEndpoints.length === 0 ? (
            <div className="p-8 text-center text-xs text-muted-foreground">
              {t("surface.noAuthData")}
            </div>
          ) : (
            <div className="overflow-x-auto">
              <table className="w-full border-collapse text-left text-xs">
                <thead className="border-b border-border bg-[var(--grid-header)] text-[11px]">
                  <tr>
                    <th className="sticky left-0 z-10 min-w-[260px] border-r border-[var(--grid-col-line)] bg-[var(--grid-header)] px-4 py-2.5 font-medium text-[var(--grid-header-fg)]">
                      Canonical Endpoint
                    </th>
                    {visiblePrincipals.map((p) => (
                      <PrincipalHeaderCell
                        key={p.id}
                        principal={p}
                        onRenamePrincipal={onRenamePrincipal}
                      />
                    ))}
                  </tr>
                </thead>
                <tbody className="divide-y divide-[var(--grid-line)]">
                  {authEndpoints.slice(0, authLimit).map((ep) => {
                    const cellMap = cellLookupByEp.get(ep.id);
                    const isSel = selectedEndpointId === ep.id;
                    return (
                      <tr
                        key={ep.id}
                        data-selected={isSel ? "true" : undefined}
                        onClick={() => onSelectEndpoint(ep.id)}
                        className={cn(
                          "cursor-pointer",
                          isSel
                            ? "bg-[var(--selection-bg)] text-[var(--selection-fg)]"
                            : "hover:bg-[var(--grid-hover)]",
                        )}
                      >
                        <td
                          className={cn(
                            "sticky left-0 z-10 border-r border-[var(--grid-col-line)] px-4 py-2",
                            isSel ? "bg-[var(--selection-bg)]" : "bg-[var(--card)]",
                          )}
                        >
                          <div className="flex items-center gap-1.5">
                            <span
                              className="font-mono text-[11px] font-bold"
                              style={{
                                color: isSel ? "var(--selection-fg)" : methodColor(ep.method),
                              }}
                            >
                              {ep.method}
                            </span>
                            <span className="truncate font-mono text-xs">
                              {renderCanonicalPathTokens(ep.canonicalPath)}
                            </span>
                            {ep.statusDiffSummary && (
                              <span
                                title={ep.statusDiffSummary}
                                className="ml-auto shrink-0 rounded-xs bg-[var(--info-bg)] px-1 font-mono text-[10px] font-semibold text-[var(--info-fg)]"
                              >
                                ≠
                              </span>
                            )}
                          </div>
                          <div
                            className={cn(
                              "mt-0.5 font-mono text-[10px]",
                              isSel ? "text-[var(--selection-fg)]/80" : "text-muted-foreground",
                            )}
                          >
                            {ep.host}
                          </div>
                        </td>
                        {visiblePrincipals.map((p) => {
                          const cell = cellMap?.get(p.id);
                          if (!cell) {
                            return (
                              <td
                                key={p.id}
                                className="border-r border-[var(--grid-col-line)] px-3 py-2 text-center font-mono text-[11px] text-muted-foreground/40"
                              >
                                —
                              </td>
                            );
                          }
                          return (
                            <td
                              key={p.id}
                              className="border-r border-[var(--grid-col-line)] px-3 py-2"
                            >
                              <div className="flex items-center gap-1.5">
                                <span
                                  className="rounded-md border px-2 py-0.5 font-mono text-[11px] font-semibold tabular-nums"
                                  style={{
                                    backgroundColor: cell.hasAuthError
                                      ? "var(--warn-bg)"
                                      : cell.has2xx
                                        ? "var(--ok-bg)"
                                        : "var(--muted)",
                                    borderColor: cell.hasAuthError
                                      ? "var(--warn-border)"
                                      : cell.has2xx
                                        ? "var(--ok-border)"
                                        : "var(--border)",
                                    color: cell.hasAuthError
                                      ? "var(--warn-fg)"
                                      : cell.has2xx
                                        ? "var(--ok-fg)"
                                        : "var(--foreground)",
                                  }}
                                >
                                  {cell.statuses.join("/") || "OK"}
                                </span>
                                <span
                                  className={cn(
                                    "font-mono text-[10px] tabular-nums",
                                    isSel ? "text-[var(--selection-fg)]/80" : "text-muted-foreground",
                                  )}
                                >
                                  ×{cell.requestCount}
                                </span>
                              </div>
                            </td>
                          );
                        })}
                      </tr>
                    );
                  })}
                </tbody>
              </table>
              {authEndpoints.length > authLimit && (
                <button
                  type="button"
                  onClick={() => setAuthLimit((n) => n + 100)}
                  className="w-full border-t border-border bg-[var(--chrome)]/40 py-2 text-center text-xs text-muted-foreground hover:text-foreground cursor-pointer"
                >
                  {t("surface.showMoreItems", { count: authEndpoints.length - authLimit })}
                </button>
              )}
            </div>
          )}
        </section>

        {/* Data Flows Card */}
        <section className="overflow-hidden rounded-2xl border border-border bg-[var(--card)]">
          <div className="flex flex-wrap items-center justify-between gap-2 border-b border-border px-5 py-3.5">
            <div>
              <h2 className="text-sm font-semibold text-foreground">
                {t("surface.lensFlows")}
              </h2>
              <p className="mt-0.5 text-xs text-muted-foreground">
                {t("surface.dataFlowsSubtitle")}
              </p>
            </div>
            <div className="flex flex-wrap items-center gap-1">
              {["all", "jwt", "cookie", "csrf", "entity_id", "token"].map((k) => (
                <button
                  key={k}
                  type="button"
                  onClick={() => setFlowKind(k)}
                  className={cn(
                    "rounded-md border px-2 py-0.5 text-[11px] font-medium transition-colors cursor-pointer",
                    flowKind === k
                      ? "border-[var(--brand-accent)] bg-[var(--selection-bg)] text-[var(--selection-fg)]"
                      : "border-border text-muted-foreground hover:text-foreground",
                  )}
                >
                  {k === "all" ? "All" : k.toUpperCase()}
                </button>
              ))}
            </div>
          </div>

          {visibleFlows.length === 0 ? (
            <div className="p-8 text-center text-xs text-muted-foreground">
              {t("surface.noFlowsData")}
            </div>
          ) : (
            <div className="divide-y divide-[var(--grid-line)]">
              {visibleFlows.slice(0, flowLimit).map((flow) => {
                const fst = flowKindStyle(flow.valueKind);
                return (
                  <div
                    key={flow.id}
                    className="flex flex-wrap items-center gap-2 px-5 py-2.5 text-xs hover:bg-[var(--grid-hover)]"
                  >
                    <button
                      type="button"
                      onClick={() => onSelectEndpoint(flow.fromEndpointId)}
                      className="rounded-lg border border-border bg-[var(--background)] px-2.5 py-1 font-mono text-[11px] text-foreground hover:border-[var(--brand-accent)] cursor-pointer"
                    >
                      {flow.fromLabel}
                    </button>
                    <span
                      className="rounded-full border px-2 py-0.5 font-mono text-[10.5px] font-semibold"
                      style={{
                        backgroundColor: fst.bg,
                        color: fst.fg,
                        borderColor: fst.border,
                      }}
                    >
                      {flow.fieldName}
                    </span>
                    <ArrowRight className="h-3.5 w-3.5 text-muted-foreground" />
                    <button
                      type="button"
                      onClick={() => onSelectEndpoint(flow.toEndpointId)}
                      className="rounded-lg border border-border bg-[var(--background)] px-2.5 py-1 font-mono text-[11px] text-foreground hover:border-[var(--brand-accent)] cursor-pointer"
                    >
                      {flow.toLabel}
                    </button>
                    <span className="ml-auto font-mono text-[10.5px] text-muted-foreground tabular-nums">
                      {flow.sourceLocation} → {flow.sinkLocation} · ×{flow.count}
                    </span>
                  </div>
                );
              })}
              {visibleFlows.length > flowLimit && (
                <button
                  type="button"
                  onClick={() => setFlowLimit((n) => n + 100)}
                  className="w-full bg-[var(--chrome)]/40 py-2 text-center text-xs text-muted-foreground hover:text-foreground cursor-pointer"
                >
                  {t("surface.showMoreItems", { count: visibleFlows.length - flowLimit })}
                </button>
              )}
            </div>
          )}
        </section>
      </div>
    </div>
  );
});

// ---- Lightweight Target Scope Rules Modal ----

function ScopeRulesDialog({
  open,
  onOpenChange,
  rules,
  onSaveScope,
}: {
  open: boolean;
  onOpenChange: (open: boolean) => void;
  rules: ScopeRuleDto[];
  onSaveScope: (next: ScopeRuleDto[]) => void;
}) {
  const { t } = useI18n();
  const [prefixInput, setPrefixInput] = React.useState("");
  const [kind, setKind] = React.useState<"include" | "exclude">("include");
  const [subdomains, setSubdomains] = React.useState(true);

  const addRule = (rawPrefix?: string) => {
    const clean = (rawPrefix ?? prefixInput).trim();
    if (!clean) return;
    const next: ScopeRuleDto[] = [
      ...rules,
      {
        id: `sc-${Date.now()}-${Math.random().toString(16).slice(2, 6)}`,
        enabled: true,
        kind,
        prefix: clean,
        includeSubdomains: subdomains,
      },
    ];
    onSaveScope(next);
    setPrefixInput("");
  };

  const handlePasteUrl = async () => {
    try {
      const txt = await navigator.clipboard?.readText();
      if (txt?.trim()) addRule(txt.trim());
    } catch {
      // clipboard permission denied
    }
  };

  const toggleRule = (id: string) => {
    onSaveScope(rules.map((r) => (r.id === id ? { ...r, enabled: !r.enabled } : r)));
  };

  const removeRule = (id: string) => {
    onSaveScope(rules.filter((r) => r.id !== id));
  };

  const includeRules = rules.filter((r) => r.kind === "include");
  const excludeRules = rules.filter((r) => r.kind === "exclude");

  return (
    <Dialog open={open} onOpenChange={onOpenChange}>
      <DialogContent className="max-w-xl p-0 overflow-hidden">
        <div className="border-b border-border bg-[var(--chrome)] px-4 py-3">
          <DialogTitle className="text-sm font-semibold text-foreground">
            {t("target.scopeSettings")}
          </DialogTitle>
        </div>

        <div className="space-y-4 p-4 text-xs max-h-[70vh] overflow-y-auto">
          <form
            className="flex flex-wrap items-center gap-2"
            onSubmit={(e) => {
              e.preventDefault();
              addRule();
            }}
          >
            <Select value={kind} onValueChange={(v) => setKind(v as "include" | "exclude")}>
              <SelectTrigger className="h-7 w-[112px] text-xs">
                <SelectValue />
              </SelectTrigger>
              <SelectContent>
                <SelectItem value="include">{t("target.includeInScope")}</SelectItem>
                <SelectItem value="exclude">{t("target.excludeFromScope")}</SelectItem>
              </SelectContent>
            </Select>
            <Input
              value={prefixInput}
              onChange={(e) => setPrefixInput(e.target.value)}
              placeholder={`${t("target.prefix")} (e.g. https://api.example.com)`}
              className="h-7 flex-1 min-w-[180px] font-mono text-xs"
            />
            <label className="inline-flex items-center gap-1 text-[11px] text-muted-foreground select-none cursor-pointer">
              <Switch checked={subdomains} onCheckedChange={setSubdomains} />
              <span>*.sub</span>
            </label>
            <Button type="submit" size="xs" className="gap-1">
              <Plus className="h-3 w-3" />
              <span>{t("target.addRule")}</span>
            </Button>
            <Button
              type="button"
              size="xs"
              variant="outline"
              onClick={() => void handlePasteUrl()}
            >
              {t("target.pasteUrl")}
            </Button>
          </form>

          {(
            [
              { label: t("target.includeInScope"), items: includeRules, tone: "var(--ok-fg)" },
              { label: t("target.excludeFromScope"), items: excludeRules, tone: "var(--warn-fg)" },
            ] as const
          ).map((group) => (
            <div key={group.label} className="space-y-1.5">
              <div className="flex items-center justify-between text-[11px] font-semibold text-muted-foreground">
                <span style={{ color: group.tone }}>
                  {group.label} ({group.items.length})
                </span>
              </div>
              {group.items.length === 0 ? (
                <div className="rounded-lg border border-dashed border-border px-3 py-2 text-[11px] text-muted-foreground">
                  —
                </div>
              ) : (
                <div className="divide-y divide-border rounded-lg border border-border bg-[var(--background)]">
                  {group.items.map((r) => (
                    <div key={r.id} className="flex items-center gap-2 px-2.5 py-1.5">
                      <Switch
                        checked={r.enabled}
                        onCheckedChange={() => toggleRule(r.id)}
                      />
                      <span className="min-w-0 flex-1 truncate font-mono text-xs text-foreground">
                        {r.prefix}
                      </span>
                      {r.includeSubdomains && (
                        <span className="rounded-xs bg-muted px-1 font-mono text-[10px] text-muted-foreground">
                          *.sub
                        </span>
                      )}
                      <button
                        type="button"
                        title={t("target.removeFromScope")}
                        onClick={() => removeRule(r.id)}
                        className="rounded-xs p-1 text-muted-foreground hover:text-[var(--err-fg)] cursor-pointer"
                      >
                        <Trash2 className="h-3.5 w-3.5" />
                      </button>
                    </div>
                  ))}
                </div>
              )}
            </div>
          ))}
        </div>
      </DialogContent>
    </Dialog>
  );
}

// ---- Main AttackSurfaceView Component ----

export function AttackSurfaceView({
  surfaceTrafficSignal,
  getEntryById,
  scopeRules,
  onSaveScope,
  makeContextActions,
}: AttackSurfaceViewProps) {
  const { t } = useI18n();
  const [snapshot, setSnapshot] = React.useState<AttackSurfaceSnapshotDto | null>(null);
  const [loading, setLoading] = React.useState(true);
  const [actionError, setActionError] = React.useState<string | null>(null);
  const [scopeDialogOpen, setScopeDialogOpen] = React.useState(false);

  // Navigation & Filters
  const [tab, setTab] = React.useState<SurfaceTab>("overview");
  const [rootFilter, setRootFilter] = React.useState<string>("all");
  const [protocolFilter, setProtocolFilter] = React.useState<"all" | SurfaceProtocol>("all");
  const [hideStatic, setHideStatic] = React.useState(true);
  const [inScopeOnly, setInScopeOnly] = React.useState(false);
  const [search, setSearch] = React.useState("");
  const deferredSearch = React.useDeferredValue(search);

  // Interactive Facet Filters (from Hero Tick-Strip, Stack list, or Host cards)
  const [segmentFilter, setSegmentFilter] = React.useState<SegmentFilter>(null);
  const [stackFilter, setStackFilter] = React.useState<string | null>(null);
  const [hostFilter, setHostFilter] = React.useState<string | null>(null);

  // Floating Right Inspector State (Endpoint OR Path Group)
  const [selectedEndpointId, setSelectedEndpointId] = React.useState<string | null>(null);
  const [selectedClusterKey, setSelectedClusterKey] = React.useState<string | null>(null);
  const [dossier, setDossier] = React.useState<SurfaceEndpointDossierDto | null>(null);
  const [notesDraft, setNotesDraft] = React.useState("");
  const [notesDirty, setNotesDirty] = React.useState(false);
  const notesDirtyRef = React.useRef(false);
  notesDirtyRef.current = notesDirty;
  const lastDossierEndpointIdRef = React.useRef<string | null>(null);

  const [hypOpen, setHypOpen] = React.useState(false);
  const [hypTitle, setHypTitle] = React.useState("");
  const [hypCategory, setHypCategory] = React.useState("AuthZ");
  const [hypSeverity, setHypSeverity] = React.useState<SurfaceRiskLevel>("info");
  const [hypDetail, setHypDetail] = React.useState("");

  // Inspector pagination limits
  const [inspectorParamLimit, setInspectorParamLimit] = React.useState(24);
  const [clusterEpLimit, setClusterEpLimit] = React.useState(30);

  // Clipboard feedback + timer refs
  const [copiedBrief, setCopiedBrief] = React.useState(false);
  const [copiedDossier, setCopiedDossier] = React.useState(false);
  const copiedBriefTimerRef = React.useRef<number | null>(null);
  const copiedDossierTimerRef = React.useRef<number | null>(null);

  // Coalesced snapshot loading & lifecycle refs
  const mountedRef = React.useRef(true);
  const inFlightPromiseRef = React.useRef<Promise<AttackSurfaceSnapshotDto | null> | null>(null);
  const pendingReloadRef = React.useRef(false);
  const retryTimerRef = React.useRef<number | null>(null);
  const lastFetchAtRef = React.useRef(0);
  const throttleTimerRef = React.useRef<number | null>(null);

  React.useEffect(() => {
    mountedRef.current = true;
    return () => {
      mountedRef.current = false;
      if (retryTimerRef.current !== null) {
        window.clearTimeout(retryTimerRef.current);
        retryTimerRef.current = null;
      }
      if (throttleTimerRef.current !== null) {
        window.clearTimeout(throttleTimerRef.current);
        throttleTimerRef.current = null;
      }
      if (copiedBriefTimerRef.current !== null) {
        window.clearTimeout(copiedBriefTimerRef.current);
      }
      if (copiedDossierTimerRef.current !== null) {
        window.clearTimeout(copiedDossierTimerRef.current);
      }
    };
  }, []);

  const loadSnapshot = React.useCallback((): Promise<AttackSurfaceSnapshotDto | null> => {
    if (inFlightPromiseRef.current) {
      pendingReloadRef.current = true;
      return inFlightPromiseRef.current;
    }
    if (mountedRef.current) setLoading(true);
    lastFetchAtRef.current = Date.now();
    const promise = (async () => {
      try {
        const snap = await backend.attackSurfaceSnapshot();
        if (mountedRef.current) {
          setSnapshot(snap);
        }
        return snap;
      } catch {
        return null;
      } finally {
        inFlightPromiseRef.current = null;
        if (mountedRef.current) {
          setLoading(false);
          if (pendingReloadRef.current) {
            pendingReloadRef.current = false;
            if (retryTimerRef.current !== null) {
              window.clearTimeout(retryTimerRef.current);
            }
            retryTimerRef.current = window.setTimeout(() => {
              retryTimerRef.current = null;
              if (mountedRef.current) void loadSnapshot();
            }, 200);
          }
        }
      }
    })();
    inFlightPromiseRef.current = promise;
    return promise;
  }, []);

  // Leading + trailing throttle (maxWait 1200ms) across HTTP/WS/TCP/Scope signal changes
  React.useEffect(() => {
    if (throttleTimerRef.current !== null) {
      window.clearTimeout(throttleTimerRef.current);
      throttleTimerRef.current = null;
    }
    const elapsed = Date.now() - lastFetchAtRef.current;
    if (lastFetchAtRef.current === 0 || elapsed >= 1200) {
      void loadSnapshot();
      return;
    }
    const delay = Math.max(200, Math.min(450, 1200 - elapsed));
    throttleTimerRef.current = window.setTimeout(() => {
      throttleTimerRef.current = null;
      if (mountedRef.current) void loadSnapshot();
    }, delay);
  }, [surfaceTrafficSignal, loadSnapshot]);

  // Listen for explicit backend invalidation events with StrictMode disposed guard
  React.useEffect(() => {
    let disposed = false;
    let unlisten: (() => void) | null = null;
    void listenEvent("attack-surface-updated", () => {
      if (!disposed) void loadSnapshot();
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
  }, [loadSnapshot]);

  // Reset per-endpoint draft/pagination state whenever selectedEndpointId changes
  React.useEffect(() => {
    setHypOpen(false);
    setHypTitle("");
    setHypCategory("AuthZ");
    setHypSeverity("info");
    setHypDetail("");
    setCopiedDossier(false);
    setInspectorParamLimit(24);
    setNotesDirty(false);
    if (!selectedEndpointId) {
      setDossier(null);
      setNotesDraft("");
      lastDossierEndpointIdRef.current = null;
    }
  }, [selectedEndpointId]);

  React.useEffect(() => {
    setClusterEpLimit(30);
  }, [selectedClusterKey]);

  // Escape closes hyp form first, then floating right inspector, without interfering with modals/popovers/inputs
  React.useEffect(() => {
    if (!selectedEndpointId && !selectedClusterKey) return;
    const onKey = (ev: KeyboardEvent) => {
      if (ev.key !== "Escape" || ev.defaultPrevented) return;
      const active = document.activeElement as HTMLElement | null;
      if (
        active &&
        (active.tagName === "INPUT" ||
          active.tagName === "TEXTAREA" ||
          active.tagName === "SELECT" ||
          active.isContentEditable)
      ) {
        return;
      }
      if (
        document.querySelector(
          '[role="dialog"], [role="listbox"], [data-radix-popper-content-wrapper]',
        )
      ) {
        return;
      }
      if (hypOpen) {
        setHypOpen(false);
        return;
      }
      setSelectedEndpointId(null);
      setSelectedClusterKey(null);
    };
    window.addEventListener("keydown", onKey);
    return () => window.removeEventListener("keydown", onKey);
  }, [selectedEndpointId, selectedClusterKey, hypOpen]);

  // Load detailed dossier on demand and refresh on live traffic updates without clobbering unsaved notes
  const dossierRefreshKey = `${snapshot?.version ?? 0}:${snapshot?.totalHttpEntries ?? 0}:${snapshot?.totalWsFrames ?? 0}:${snapshot?.totalTcpPackets ?? 0}`;
  React.useEffect(() => {
    if (!selectedEndpointId) {
      return;
    }
    let cancelled = false;
    const targetId = selectedEndpointId;
    void backend
      .attackSurfaceDossier(targetId)
      .then((d) => {
        if (cancelled) return;
        setDossier(d);
        const switchedEndpoint = lastDossierEndpointIdRef.current !== d.endpoint.id;
        lastDossierEndpointIdRef.current = d.endpoint.id;
        if (switchedEndpoint || !notesDirtyRef.current) {
          setNotesDraft(d.endpoint.annotation.notes || "");
          setNotesDirty(false);
        }
      })
      .catch(() => {
        if (!cancelled) setDossier(null);
      });
    return () => {
      cancelled = true;
    };
  }, [selectedEndpointId, dossierRefreshKey]);

  // Single-pass O(H) lookup maps
  const { hostTechByHost, rootDomainOptions } = React.useMemo(() => {
    const techMap = new Map<string, string[]>();
    const rootCount = new Map<string, number>();
    if (snapshot) {
      for (const h of snapshot.hosts) {
        techMap.set(h.host, h.technologies);
        const r = extractRootDomain(h.host);
        rootCount.set(r, (rootCount.get(r) ?? 0) + 1);
      }
    }
    const opts = [...rootCount.entries()].sort((a, b) => b[1] - a[1]);
    return { hostTechByHost: techMap, rootDomainOptions: opts };
  }, [snapshot]);

  // Reset stale filters & selections when snapshot changes (e.g. Clear History or project switch)
  React.useEffect(() => {
    if (!snapshot) return;
    if (rootFilter !== "all" && !rootDomainOptions.some(([r]) => r === rootFilter)) {
      setRootFilter("all");
    }
    if (hostFilter && !snapshot.hosts.some((h) => h.host === hostFilter)) {
      setHostFilter(null);
    }
    if (
      stackFilter &&
      !snapshot.hosts.some((h) => h.technologies.includes(stackFilter))
    ) {
      setStackFilter(null);
    }
    if (
      selectedEndpointId &&
      !snapshot.endpoints.some((e) => e.id === selectedEndpointId)
    ) {
      setSelectedEndpointId(null);
    }
    if (
      selectedClusterKey &&
      !snapshot.hosts.some((h) => selectedClusterKey.startsWith(`${h.host}::`))
    ) {
      setSelectedClusterKey(null);
    }
  }, [snapshot, rootDomainOptions, rootFilter, hostFilter, stackFilter, selectedEndpointId, selectedClusterKey]);

  // Base endpoints (after global hideStatic, inScopeOnly, protocolFilter, rootFilter — before facet filters)
  const baseEndpoints = React.useMemo(() => {
    if (!snapshot) return [];
    return snapshot.endpoints.filter((ep) => {
      if (hideStatic && ep.isStatic) return false;
      if (inScopeOnly && !ep.inScope) return false;
      if (protocolFilter !== "all" && ep.protocol !== protocolFilter) return false;
      if (rootFilter !== "all" && extractRootDomain(ep.host) !== rootFilter) return false;
      return true;
    });
  }, [snapshot, hideStatic, inScopeOnly, protocolFilter, rootFilter]);

  // Base host boards & stack stats (for Overview & Quick-Jump pill bar)
  const { baseHostBoards, stackStats } = React.useMemo(() => {
    if (!snapshot) return { baseHostBoards: [] as HostBoardEntry[], stackStats: [] as StackAggregate[] };
    const boards = buildHostBoards(snapshot.hosts, baseEndpoints, snapshot.dataFlows);
    const stMap = new Map<string, StackAggregate>();
    for (const hb of boards) {
      for (const tech of hb.summary.technologies) {
        let row = stMap.get(tech);
        if (!row) {
          row = { name: tech, hostCount: 0, endpointCount: 0 };
          stMap.set(tech, row);
        }
        row.hostCount += 1;
        row.endpointCount += hb.endpoints.length;
      }
    }
    const stacks = [...stMap.values()].sort((a, b) => b.endpointCount - a.endpointCount);
    return { baseHostBoards: boards, stackStats: stacks };
  }, [snapshot, baseEndpoints]);

  // Fully filtered endpoints (applying search, segmentFilter, stackFilter, hostFilter)
  const filteredEndpoints = React.useMemo(() => {
    const q = deferredSearch.trim().toLowerCase();
    return baseEndpoints.filter((ep) => {
      if (hostFilter && ep.host !== hostFilter) return false;
      if (stackFilter) {
        const techs = hostTechByHost.get(ep.host) ?? [];
        if (!techs.includes(stackFilter)) return false;
      }
      if (segmentFilter === "params" && ep.params.length === 0) return false;
      if (segmentFilter === "authDiff" && !ep.statusDiffSummary) return false;
      if (segmentFilter === "unvisited" && ep.observed) return false;
      if (segmentFilter === "focused" && !ep.annotation.humanPriority) return false;
      if (q) {
        const techs = hostTechByHost.get(ep.host) ?? [];
        const hit =
          ep.host.toLowerCase().includes(q) ||
          ep.canonicalPath.toLowerCase().includes(q) ||
          ep.method.toLowerCase().includes(q) ||
          ep.annotation.notes.toLowerCase().includes(q) ||
          ep.params.some((p) => p.name.toLowerCase().includes(q)) ||
          ep.responseFields.some((f) => f.toLowerCase().includes(q)) ||
          ep.traits.some((tr) => tr.key.toLowerCase().includes(q)) ||
          techs.some((tech) => tech.toLowerCase().includes(q)) ||
          ep.annotation.customTags.some((tg) => tg.toLowerCase().includes(q));
        if (!hit) return false;
      }
      return true;
    });
  }, [baseEndpoints, hostFilter, stackFilter, segmentFilter, deferredSearch, hostTechByHost]);

  // Filtered boards for Sitemap Board tab
  const filteredHostBoards = React.useMemo(() => {
    if (!snapshot) return [];
    if (
      !hostFilter &&
      !stackFilter &&
      !segmentFilter &&
      !deferredSearch.trim()
    ) {
      return baseHostBoards;
    }
    return buildHostBoards(snapshot.hosts, filteredEndpoints, snapshot.dataFlows);
  }, [
    snapshot,
    baseHostBoards,
    filteredEndpoints,
    hostFilter,
    stackFilter,
    segmentFilter,
    deferredSearch,
  ]);

  // Selected path-group cluster data for Floating Inspector
  const selectedClusterData = React.useMemo(() => {
    if (!selectedClusterKey || selectedEndpointId) return null;
    for (const hb of filteredHostBoards) {
      const cl = hb.clusters.find((c) => c.key === selectedClusterKey);
      if (cl) return { hostBoard: hb, cluster: cl };
    }
    for (const hb of baseHostBoards) {
      const cl = hb.clusters.find((c) => c.key === selectedClusterKey);
      if (cl) return { hostBoard: hb, cluster: cl };
    }
    return null;
  }, [selectedClusterKey, selectedEndpointId, filteredHostBoards, baseHostBoards]);

  // Stable callbacks
  const handleSelectEndpoint = React.useCallback((id: string) => {
    setSelectedEndpointId(id);
    setSelectedClusterKey(null);
  }, []);

  const handleSelectCluster = React.useCallback((key: string) => {
    setSelectedEndpointId(null);
    setSelectedClusterKey(key);
  }, []);

  const handleJumpHost = React.useCallback((host: string) => {
    setHostFilter(host);
    setTab("sitemap");
  }, []);

  const handleJumpStack = React.useCallback((stack: string) => {
    setStackFilter(stack);
    setTab("sitemap");
  }, []);

  const handleSelectSegment = React.useCallback((seg: SegmentFilter) => {
    setSegmentFilter(seg);
    if (seg !== null) setTab("sitemap");
  }, []);

  const handleOpenBoard = React.useCallback(() => {
    setHostFilter(null);
    setTab("sitemap");
  }, []);

  const handleToggleFocus = React.useCallback(
    async (ep: SurfaceEndpointDto) => {
      try {
        setActionError(null);
        await backend.attackSurfaceAnnotate({
          endpointId: ep.id,
          humanPriority: !ep.annotation.humanPriority,
          author: "human",
        });
        await loadSnapshot();
      } catch (err) {
        setActionError(err instanceof Error ? err.message : String(err));
      }
    },
    [loadSnapshot],
  );

  const handleChangeCoverage = React.useCallback(
    async (endpointId: string, status: SurfaceCoverageStatus) => {
      try {
        setActionError(null);
        await backend.attackSurfaceAnnotate({
          endpointId,
          coverageStatus: status,
          author: "human",
        });
        await loadSnapshot();
      } catch (err) {
        setActionError(err instanceof Error ? err.message : String(err));
      }
    },
    [loadSnapshot],
  );

  const handleSaveNotes = async (endpointId: string) => {
    try {
      setActionError(null);
      await backend.attackSurfaceAnnotate({
        endpointId,
        notes: notesDraft,
        author: "human",
      });
      setNotesDirty(false);
      await loadSnapshot();
    } catch (err) {
      setActionError(err instanceof Error ? err.message : String(err));
    }
  };

  const handleAddHypothesis = async (e: React.FormEvent, endpointId: string) => {
    e.preventDefault();
    if (!hypTitle.trim()) return;
    try {
      setActionError(null);
      await backend.attackSurfaceAnnotate({
        endpointId,
        addHypothesis: {
          title: hypTitle.trim(),
          category: hypCategory,
          severity: hypSeverity,
          status: "open",
          detail: hypDetail.trim(),
        },
        author: "human",
      });
      setHypTitle("");
      setHypDetail("");
      setHypOpen(false);
      await loadSnapshot();
    } catch (err) {
      setActionError(err instanceof Error ? err.message : String(err));
    }
  };

  const handleUpdateHypothesisStatus = async (
    endpointId: string,
    hypId: string,
    status: "open" | "confirmed" | "rejected",
  ) => {
    try {
      setActionError(null);
      await backend.attackSurfaceAnnotate({
        endpointId,
        updateHypothesisStatus: { id: hypId, status },
        author: "human",
      });
      await loadSnapshot();
    } catch (err) {
      setActionError(err instanceof Error ? err.message : String(err));
    }
  };

  const handleDeleteHypothesis = async (endpointId: string, hypId: string) => {
    try {
      setActionError(null);
      await backend.attackSurfaceAnnotate({
        endpointId,
        removeHypothesisId: hypId,
        author: "human",
      });
      await loadSnapshot();
    } catch (err) {
      setActionError(err instanceof Error ? err.message : String(err));
    }
  };

  const handleRenamePrincipal = React.useCallback(
    async (principalId: string, label: string) => {
      try {
        setActionError(null);
        await backend.attackSurfaceRenamePrincipal(principalId, label);
        await loadSnapshot();
      } catch (err) {
        setActionError(err instanceof Error ? err.message : String(err));
        throw err;
      }
    },
    [loadSnapshot],
  );

  const handleTogglePin = async (ep: SurfaceEndpointDto) => {
    const rawPath = ep.rawPathsSample[0];
    if (!rawPath) return;
    const pinKey = `${ep.host}|${ep.method}|${rawPath}`;
    const hasScopedPin = Boolean(snapshot?.pinnedPaths.includes(pinKey));
    const hasBarePin = Boolean(snapshot?.pinnedPaths.includes(rawPath));
    const alreadyPinned = hasScopedPin || hasBarePin;
    try {
      setActionError(null);
      if (alreadyPinned) {
        if (hasScopedPin) await backend.attackSurfaceTogglePin(pinKey, false);
        if (hasBarePin) await backend.attackSurfaceTogglePin(rawPath, false);
      } else {
        await backend.attackSurfaceTogglePin(pinKey, true);
      }
      const nextSnap = await loadSnapshot();
      if (nextSnap) {
        const matched = nextSnap.endpoints.find(
          (cand) =>
            cand.host === ep.host &&
            cand.method === ep.method &&
            (cand.rawPathsSample.includes(rawPath) || cand.canonicalPath === rawPath),
        );
        setSelectedEndpointId(matched ? matched.id : null);
      }
    } catch (err) {
      setActionError(err instanceof Error ? err.message : String(err));
    }
  };

  const handleCopyAiBrief = async () => {
    try {
      setActionError(null);
      if (!navigator.clipboard?.writeText) {
        setActionError("Clipboard API unavailable in this environment.");
        return;
      }
      const brief = await backend.attackSurfaceAiExport({
        inScopeOnly,
        host: hostFilter ?? undefined,
      });
      await navigator.clipboard.writeText(JSON.stringify(brief, null, 2));
      setCopiedBrief(true);
      if (copiedBriefTimerRef.current !== null) {
        window.clearTimeout(copiedBriefTimerRef.current);
      }
      copiedBriefTimerRef.current = window.setTimeout(() => {
        if (mountedRef.current) setCopiedBrief(false);
      }, 2000);
    } catch (err) {
      setActionError(err instanceof Error ? err.message : String(err));
    }
  };

  const handleCopyDossierJson = async (target: SurfaceEndpointDossierDto) => {
    try {
      setActionError(null);
      if (!navigator.clipboard?.writeText) {
        setActionError("Clipboard API unavailable in this environment.");
        return;
      }
      await navigator.clipboard.writeText(JSON.stringify(target, null, 2));
      setCopiedDossier(true);
      if (copiedDossierTimerRef.current !== null) {
        window.clearTimeout(copiedDossierTimerRef.current);
      }
      copiedDossierTimerRef.current = window.setTimeout(() => {
        if (mountedRef.current) setCopiedDossier(false);
      }, 2000);
    } catch (err) {
      setActionError(err instanceof Error ? err.message : String(err));
    }
  };

  const coverageLabel = React.useCallback(
    (st: SurfaceCoverageStatus): string => {
      switch (st) {
        case "in_progress":
          return t("surface.statusInProgress");
        case "needs_review":
          return t("surface.statusNeedsReview");
        case "vulnerable":
          return t("surface.statusVulnerable");
        case "safe":
          return t("surface.statusSafe");
        case "ignored":
          return t("surface.statusIgnored");
        default:
          return t("surface.statusUntested");
      }
    },
    [t],
  );

  const isInitialLoading = snapshot === null && loading;
  const isEmpty =
    snapshot !== null &&
    snapshot.endpoints.length === 0 &&
    snapshot.totalHttpEntries === 0 &&
    snapshot.totalTcpPackets === 0 &&
    snapshot.totalWsFrames === 0;
  const staticOnlyHidden =
    snapshot !== null &&
    !isEmpty &&
    hideStatic &&
    baseEndpoints.length === 0 &&
    snapshot.endpoints.length > 0;

  const activeDossier =
    dossier && selectedEndpointId && dossier.endpoint.id === selectedEndpointId
      ? dossier
      : null;

  const hasActiveFacetPills = Boolean(segmentFilter || stackFilter || hostFilter);
  const inspectorVisible = Boolean(selectedEndpointId || selectedClusterData);
  const endpointsFilterKey = `${rootFilter}|${protocolFilter}|${hideStatic}|${inScopeOnly}|${segmentFilter ?? ""}|${stackFilter ?? ""}|${hostFilter ?? ""}|${deferredSearch}`;
  const enabledScopeCount = scopeRules.filter((r) => r.enabled).length;

  return (
    <div className="relative flex flex-1 flex-col min-h-0 overflow-hidden bg-[var(--background)]">
      {/* TOP WORKBENCH HEADER (SiteAI centered segmented switcher + clean quiet chrome) */}
      <header className="flex shrink-0 flex-wrap items-center justify-between gap-2.5 border-b border-border bg-[var(--chrome)]/70 px-3.5 py-2">
        {/* Left: Root Domain Scope & Protocol Selectors */}
        <div className="flex items-center gap-2">
          <Select
            value={rootFilter}
            onValueChange={(v) => {
              setRootFilter(v);
              setHostFilter(null);
            }}
          >
            <SelectTrigger className="h-7 w-[164px] text-xs font-mono">
              <SelectValue />
            </SelectTrigger>
            <SelectContent>
              <SelectItem value="all">
                {t("surface.allTargets", { count: snapshot?.hosts.length ?? 0 })}
              </SelectItem>
              {rootDomainOptions.map(([root, cnt]) => (
                <SelectItem key={root} value={root}>
                  *.{root} ({cnt})
                </SelectItem>
              ))}
            </SelectContent>
          </Select>

          <Select
            value={protocolFilter}
            onValueChange={(v) => setProtocolFilter(v as typeof protocolFilter)}
          >
            <SelectTrigger className="h-7 w-[108px] text-xs">
              <SelectValue />
            </SelectTrigger>
            <SelectContent>
              <SelectItem value="all">{t("surface.allProtocols")}</SelectItem>
              <SelectItem value="http">HTTP</SelectItem>
              <SelectItem value="ws">WebSocket</SelectItem>
              <SelectItem value="grpc">gRPC</SelectItem>
              <SelectItem value="mqtt">MQTT</SelectItem>
              <SelectItem value="tcp">TCP</SelectItem>
            </SelectContent>
          </Select>
        </div>

        {/* Center: Crisp Segmented View Switcher */}
        <nav
          role="tablist"
          aria-label="Attack surface views"
          className="inline-flex items-center rounded-lg border border-border bg-[var(--background)] p-0.5 text-xs"
        >
          {(
            [
              { id: "overview", label: t("surface.tabOverview") },
              { id: "sitemap", label: t("surface.tabSitemap") },
              { id: "endpoints", label: t("surface.tabEndpoints") },
              { id: "auth", label: t("surface.tabAuthFlows") },
            ] as const
          ).map(({ id, label }) => (
            <button
              key={id}
              type="button"
              role="tab"
              aria-selected={tab === id}
              onClick={() => setTab(id)}
              className={cn(
                "rounded-md px-3 py-1 font-medium transition-colors cursor-pointer",
                tab === id
                  ? "border border-border bg-[var(--card)] text-foreground shadow-2xs"
                  : "border border-transparent text-muted-foreground hover:text-foreground",
              )}
            >
              {label}
            </button>
          ))}
        </nav>

        {/* Right: Search + Static/Scope Switches + Copy AI JSON + Refresh */}
        <div className="flex flex-wrap items-center gap-2">
          <div className="relative w-48 lg:w-56">
            <Input
              type="search"
              value={search}
              onChange={(e) => {
                setSearch(e.target.value);
                if (e.target.value.trim() && tab === "overview") {
                  setTab("sitemap");
                }
              }}
              placeholder={t("surface.searchPlaceholder")}
              aria-label={t("surface.searchPlaceholder")}
              className="h-7 pr-7 text-xs"
            />
            <Search className="pointer-events-none absolute right-2 top-1.5 h-3.5 w-3.5 text-muted-foreground" />
          </div>

          <label className="inline-flex items-center gap-1.5 text-xs text-muted-foreground cursor-pointer select-none">
            <Switch checked={hideStatic} onCheckedChange={setHideStatic} />
            <span>{t("surface.hideStatic")}</span>
          </label>

          <label className="inline-flex items-center gap-1.5 text-xs text-muted-foreground cursor-pointer select-none">
            <Switch checked={inScopeOnly} onCheckedChange={setInScopeOnly} />
            <span>{t("surface.inScopeOnly")}</span>
          </label>

          <Button
            type="button"
            variant={segmentFilter === "focused" ? "default" : "outline"}
            size="xs"
            onClick={() => {
              const next = segmentFilter === "focused" ? null : "focused";
              setSegmentFilter(next);
              if (next && tab === "overview") setTab("endpoints");
            }}
            className="gap-1"
            title={t("surface.focusedOnly")}
          >
            <Star
              className={cn(
                "h-3 w-3",
                segmentFilter === "focused" && "fill-current",
              )}
            />
            <span>{t("surface.focusedOnly")}</span>
          </Button>

          <Button
            type="button"
            variant="outline"
            size="xs"
            onClick={() => setScopeDialogOpen(true)}
            className="gap-1"
            title={t("target.scopeSettings")}
          >
            <Crosshair className="h-3 w-3 text-muted-foreground" />
            <span>
              {t("target.scope")}
              {enabledScopeCount > 0 ? ` (${enabledScopeCount})` : ""}
            </span>
          </Button>

          <Button
            type="button"
            variant="outline"
            size="xs"
            onClick={() => void handleCopyAiBrief()}
            className="gap-1.5"
          >
            {copiedBrief ? (
              <Check className="h-3.5 w-3.5 text-[var(--ok-fg)]" />
            ) : (
              <Bot className="h-3.5 w-3.5 text-[var(--info-fg)]" />
            )}
            <span>{copiedBrief ? t("surface.copiedAiBrief") : t("surface.copyAiBrief")}</span>
          </Button>

          <Button
            type="button"
            variant="ghost"
            size="icon-xs"
            title={t("surface.refresh")}
            onClick={() => void loadSnapshot()}
          >
            <RefreshCw className={cn("h-3.5 w-3.5", loading && "animate-spin")} />
          </Button>
        </div>
      </header>

      {/* Inline Action Error Banner */}
      {actionError && (
        <div className="flex shrink-0 items-center justify-between gap-2 border-b border-[var(--err-border)] bg-[var(--err-bg)] px-4 py-1.5 text-xs text-[var(--err-fg)]">
          <span className="truncate">{actionError}</span>
          <button
            type="button"
            onClick={() => setActionError(null)}
            className="shrink-0 rounded-xs p-0.5 hover:opacity-80 cursor-pointer"
          >
            <X className="h-3.5 w-3.5" />
          </button>
        </div>
      )}

      {/* ACTIVE FACET FILTER BAR (shown only on filtered lenses, not Overview) */}
      {hasActiveFacetPills && tab !== "overview" && (
        <div className="flex shrink-0 flex-wrap items-center gap-2 border-b border-border bg-[var(--card)] px-4 py-1.5 text-xs">
          <span className="text-muted-foreground">{t("surface.activeFilters")}</span>
          {segmentFilter && (
            <button
              type="button"
              onClick={() => setSegmentFilter(null)}
              className="inline-flex items-center gap-1.5 rounded-full border border-[var(--brand-accent)]/40 bg-[var(--selection-bg)] px-2.5 py-0.5 text-[var(--selection-fg)] cursor-pointer"
            >
              <span>
                {segmentFilter === "params"
                  ? t("surface.segParams")
                  : segmentFilter === "authDiff"
                    ? t("surface.segAuthDiff")
                    : segmentFilter === "unvisited"
                      ? t("surface.segUnvisited")
                      : t("surface.focusedOnly")}
              </span>
              <X className="h-3 w-3 opacity-75" />
            </button>
          )}
          {stackFilter && (
            <button
              type="button"
              onClick={() => setStackFilter(null)}
              className="inline-flex items-center gap-1.5 rounded-full border border-[var(--brand-accent)]/40 bg-[var(--selection-bg)] px-2.5 py-0.5 text-[var(--selection-fg)] cursor-pointer"
            >
              <span>
                {t("surface.hostStack")}: {stackFilter}
              </span>
              <X className="h-3 w-3 opacity-75" />
            </button>
          )}
          {hostFilter && (
            <button
              type="button"
              onClick={() => setHostFilter(null)}
              className="inline-flex items-center gap-1.5 rounded-full border border-[var(--brand-accent)]/40 bg-[var(--selection-bg)] px-2.5 py-0.5 font-mono text-[var(--selection-fg)] cursor-pointer"
            >
              <span>{hostFilter}</span>
              <X className="h-3 w-3 opacity-75" />
            </button>
          )}
          <button
            type="button"
            onClick={() => {
              setSegmentFilter(null);
              setStackFilter(null);
              setHostFilter(null);
            }}
            className="ml-auto text-muted-foreground hover:text-foreground cursor-pointer"
          >
            {t("surface.resetFilters")}
          </button>
        </div>
      )}

      {/* MAIN STAGE */}
      {isInitialLoading ? (
        <div className="flex flex-1 flex-col items-center justify-center gap-3 p-8 text-center">
          <RefreshCw className="h-5 w-5 animate-spin text-muted-foreground" />
          <p className="text-xs text-muted-foreground">{t("surface.refresh")}…</p>
        </div>
      ) : isEmpty ? (
        <div className="flex flex-1 flex-col items-center justify-center gap-3 p-8 text-center">
          <div className="flex h-12 w-12 items-center justify-center rounded-xl border border-border bg-secondary text-foreground">
            <Crosshair className="h-5 w-5 text-[var(--info-fg)]" />
          </div>
          <h2 className="text-sm font-semibold text-foreground">
            {t("surface.emptyTitle")}
          </h2>
          <p className="max-w-lg text-xs leading-relaxed text-muted-foreground">
            {t("surface.emptyDesc")}
          </p>
        </div>
      ) : staticOnlyHidden && snapshot ? (
        <div className="flex flex-1 flex-col items-center justify-center gap-3 p-8 text-center">
          <div className="text-sm font-semibold text-foreground">
            {t("surface.noMatchingEndpoints")}
          </div>
          <p className="max-w-md text-xs text-muted-foreground">
            {snapshot.endpoints.length} static endpoints are currently hidden by "{t("surface.hideStatic")}".
          </p>
          <Button
            type="button"
            variant="outline"
            size="sm"
            onClick={() => setHideStatic(false)}
          >
            Show {snapshot.endpoints.length} hidden static endpoints
          </Button>
        </div>
      ) : (
        <div className="relative flex flex-1 flex-col min-h-0 overflow-hidden">
          {tab === "overview" && snapshot && (
            <OverviewLens
              baseEndpoints={baseEndpoints}
              hostBoards={baseHostBoards}
              stackStats={stackStats}
              principalsCount={snapshot.principals.length}
              flowsCount={snapshot.dataFlows.length}
              segmentFilter={segmentFilter}
              inspectorOpen={inspectorVisible}
              onSelectSegment={handleSelectSegment}
              onJumpHost={handleJumpHost}
              onJumpStack={handleJumpStack}
              onOpenBoard={handleOpenBoard}
            />
          )}

          {tab === "sitemap" && snapshot && (
            <SitemapBoardLens
              allScopedHostBoards={baseHostBoards}
              hostBoards={filteredHostBoards}
              hostFilter={hostFilter}
              selectedEndpointId={selectedEndpointId}
              selectedClusterKey={selectedClusterKey}
              inspectorOpen={inspectorVisible}
              onSelectHostFilter={setHostFilter}
              onSelectEndpoint={handleSelectEndpoint}
              onSelectCluster={handleSelectCluster}
              onToggleFocus={handleToggleFocus}
            />
          )}

          {tab === "endpoints" && snapshot && (
            <EndpointsLens
              endpoints={filteredEndpoints}
              filterKey={endpointsFilterKey}
              hostTechByHost={hostTechByHost}
              selectedEndpointId={selectedEndpointId}
              inspectorOpen={inspectorVisible}
              coverageLabel={coverageLabel}
              onSelectEndpoint={handleSelectEndpoint}
              onToggleFocus={handleToggleFocus}
            />
          )}

          {tab === "auth" && snapshot && (
            <AuthFlowsLens
              snapshot={snapshot}
              endpoints={filteredEndpoints}
              selectedEndpointId={selectedEndpointId}
              inspectorOpen={inspectorVisible}
              onSelectEndpoint={handleSelectEndpoint}
              onRenamePrincipal={handleRenamePrincipal}
            />
          )}

          {/* FLOATING DETACHED RIGHT INSPECTOR CARD (SiteAI #7 signature — offset clear of zoom rail) */}
          {inspectorVisible && (
            <aside
              className={cn(
                "absolute top-3 bottom-4 z-30 flex w-[364px] max-w-[calc(100%-5rem)] flex-col overflow-hidden rounded-2xl border border-border bg-[var(--card)] shadow-2xl",
                tab === "sitemap" ? "right-[68px]" : "right-4",
              )}
            >
              {selectedEndpointId ? (
                !activeDossier ? (
                  <div className="flex flex-1 items-center justify-center gap-2 p-6 text-xs text-muted-foreground">
                    <RefreshCw className="h-3.5 w-3.5 animate-spin" />
                    <span>{t("surface.dossierSelectHint")}</span>
                  </div>
                ) : (
                  <>
                    {/* Endpoint Dossier Header */}
                    <div className="shrink-0 space-y-2.5 border-b border-border bg-[var(--chrome)]/70 p-3.5">
                      <div className="flex items-start justify-between gap-2">
                        <div className="min-w-0 space-y-1">
                          <div className="flex flex-wrap items-center gap-1.5">
                            <span
                              className="font-mono text-xs font-bold"
                              style={{ color: methodColor(activeDossier.endpoint.method) }}
                            >
                              {activeDossier.endpoint.method}
                            </span>
                            <Badge
                              variant="outline"
                              className="h-4 px-1.5 font-mono text-[10px] uppercase"
                            >
                              {activeDossier.endpoint.protocol}
                            </Badge>
                            <Badge variant="secondary" className="h-4 px-1.5 text-[10px]">
                              {categoryLabel(
                                activeDossier.endpoint.category,
                                activeDossier.endpoint.observed,
                              )}
                            </Badge>
                            {activeDossier.endpoint.codecAlgorithm && (
                              <Badge variant="secondary" className="h-4 px-1.5 text-[10px]">
                                {activeDossier.endpoint.codecAlgorithm}
                              </Badge>
                            )}
                          </div>
                          <div className="break-all font-mono text-xs font-semibold text-foreground">
                            {renderCanonicalPathTokens(activeDossier.endpoint.canonicalPath)}
                          </div>
                          <div className="flex items-center gap-1.5 text-[11px] text-muted-foreground">
                            {activeDossier.endpoint.secure ? (
                              <Lock className="h-3 w-3 text-[var(--ok-fg)]" />
                            ) : (
                              <LockOpen className="h-3 w-3 text-[var(--warn-fg)]" />
                            )}
                            <span className="truncate font-mono">{activeDossier.endpoint.host}</span>
                          </div>
                        </div>

                        <Button
                          type="button"
                          variant="ghost"
                          size="icon-xs"
                          onClick={() => {
                            setSelectedEndpointId(null);
                            setSelectedClusterKey(null);
                          }}
                        >
                          <X className="h-3.5 w-3.5" />
                        </Button>
                      </div>

                      {/* Star + Coverage + Pin */}
                      <div className="flex flex-wrap items-center gap-1.5">
                        <Button
                          type="button"
                          size="xs"
                          variant={
                            activeDossier.endpoint.annotation.humanPriority
                              ? "default"
                              : "outline"
                          }
                          onClick={() => void handleToggleFocus(activeDossier.endpoint)}
                          className="gap-1"
                        >
                          <Star
                            className={cn(
                              "h-3 w-3",
                              activeDossier.endpoint.annotation.humanPriority && "fill-current",
                            )}
                          />
                          <span>
                            {activeDossier.endpoint.annotation.humanPriority
                              ? t("surface.unfocusStar")
                              : t("surface.focusStar")}
                          </span>
                        </Button>

                        <Select
                          value={activeDossier.endpoint.annotation.coverageStatus}
                          onValueChange={(v) =>
                            void handleChangeCoverage(
                              activeDossier.endpoint.id,
                              v as SurfaceCoverageStatus,
                            )
                          }
                        >
                          <SelectTrigger className="h-7 w-[124px] text-xs">
                            <SelectValue />
                          </SelectTrigger>
                          <SelectContent>
                            {COVERAGE_STATUSES.map((st) => (
                              <SelectItem key={st} value={st}>
                                {coverageLabel(st)}
                              </SelectItem>
                            ))}
                          </SelectContent>
                        </Select>

                        {activeDossier.endpoint.protocol === "http" &&
                          activeDossier.endpoint.rawPathsSample[0] && (() => {
                            const pinned = isEndpointPathPinned(
                              activeDossier.endpoint,
                              snapshot?.pinnedPaths,
                            );
                            return (
                              <Button
                                type="button"
                                size="xs"
                                variant="ghost"
                                onClick={() => void handleTogglePin(activeDossier.endpoint)}
                                title={
                                  pinned
                                    ? t("surface.unpinLiteralPath")
                                    : t("surface.pinLiteralPath")
                                }
                              >
                                {pinned ? (
                                  <PinOff className="h-3.5 w-3.5" />
                                ) : (
                                  <Pin className="h-3.5 w-3.5" />
                                )}
                              </Button>
                            );
                          })()}
                      </div>

                      {/* Quick Actions: Repeater / Intruder / Copy JSON */}
                      <div className="flex flex-wrap items-center gap-1.5">
                        {activeDossier.endpoint.protocol === "http" && (
                          <>
                            <Button
                              type="button"
                              size="xs"
                              variant="outline"
                              className="gap-1"
                              onClick={() => {
                                const synthetic = makeSyntheticEntryForEndpoint(
                                  activeDossier.endpoint,
                                  getEntryById,
                                );
                                makeContextActions(synthetic).onSendToRepeater?.();
                              }}
                            >
                              <Send className="h-3 w-3" />
                              <span>{t("surface.openInRepeater")}</span>
                            </Button>
                            <Button
                              type="button"
                              size="xs"
                              variant="outline"
                              className="gap-1"
                              onClick={() => {
                                const synthetic = makeSyntheticEntryForEndpoint(
                                  activeDossier.endpoint,
                                  getEntryById,
                                );
                                makeContextActions(synthetic).onSendToIntruder?.();
                              }}
                            >
                              <Zap className="h-3 w-3" />
                              <span>{t("surface.openInIntruder")}</span>
                            </Button>
                          </>
                        )}
                        <Button
                          type="button"
                          size="xs"
                          variant="outline"
                          className="ml-auto gap-1"
                          onClick={() => void handleCopyDossierJson(activeDossier)}
                        >
                          {copiedDossier ? (
                            <Check className="h-3 w-3 text-[var(--ok-fg)]" />
                          ) : (
                            <Copy className="h-3 w-3" />
                          )}
                          <span>
                            {copiedDossier
                              ? t("surface.copiedDossierJson")
                              : t("surface.copyDossierJson")}
                          </span>
                        </Button>
                      </div>
                    </div>

                    {/* Endpoint Dossier Body (100% Pure Structural Facts + Notes) */}
                    <div className="flex-1 min-h-0 divide-y divide-border overflow-y-auto text-xs">
                      {/* 1. Host Stack + Observed Paths + Structure Traits */}
                      {(activeDossier.hostTechnologies.length > 0 ||
                        activeDossier.endpoint.rawPathsSample.length > 0 ||
                        activeDossier.endpoint.traits.length > 0) && (
                        <section className="space-y-2.5 p-3.5">
                          {activeDossier.hostTechnologies.length > 0 && (
                            <div className="space-y-1">
                              <h3 className="text-[11px] font-semibold text-muted-foreground">
                                {t("surface.hostStack")}
                              </h3>
                              <div className="flex flex-wrap gap-1">
                                {activeDossier.hostTechnologies.map((tech) => (
                                  <span
                                    key={tech}
                                    className="rounded-md border border-border bg-[var(--background)] px-2 py-0.5 text-[11px] text-foreground"
                                  >
                                    {tech}
                                  </span>
                                ))}
                              </div>
                            </div>
                          )}

                          {activeDossier.endpoint.rawPathsSample.length > 0 && (
                            <div className="space-y-1">
                              <h3 className="text-[11px] font-semibold text-muted-foreground">
                                {t("surface.observedPaths")}
                              </h3>
                              <div className="space-y-0.5 rounded-lg border border-border bg-[var(--background)] p-2 font-mono text-[10.5px] text-muted-foreground">
                                {activeDossier.endpoint.rawPathsSample.map((raw) => (
                                  <div key={raw} className="truncate" title={raw}>
                                    {raw}
                                  </div>
                                ))}
                              </div>
                            </div>
                          )}

                          {activeDossier.endpoint.traits.length > 0 && (
                            <div className="space-y-1">
                              <h3 className="text-[11px] font-semibold text-muted-foreground">
                                {t("surface.traitsHeading")}
                              </h3>
                              <div className="flex flex-wrap gap-1">
                                {activeDossier.endpoint.traits.map((tr) => (
                                  <span
                                    key={tr.key}
                                    title={tr.detail}
                                    className="rounded-md border border-border bg-[var(--background)] px-1.5 py-0.5 text-[10.5px] text-foreground"
                                  >
                                    {tr.label}
                                  </span>
                                ))}
                              </div>
                            </div>
                          )}
                        </section>
                      )}

                      {/* 2. Input Parameters & Response Fields (paginated) */}
                      {(activeDossier.endpoint.params.length > 0 ||
                        activeDossier.endpoint.responseFields.length > 0) && (
                        <section className="space-y-2.5 p-3.5">
                          {activeDossier.endpoint.params.length > 0 && (
                            <div className="space-y-1.5">
                              <h3 className="text-[11px] font-semibold text-muted-foreground">
                                {t("surface.inputSchema")} ({activeDossier.endpoint.params.length})
                              </h3>
                              <div className="divide-y divide-[var(--grid-line)] rounded-lg border border-border bg-[var(--background)]">
                                {activeDossier.endpoint.params
                                  .slice(0, inspectorParamLimit)
                                  .map((p) => (
                                    <div
                                      key={`${p.location}:${p.name}`}
                                      className="flex flex-col gap-0.5 px-2.5 py-1.5"
                                    >
                                      <div className="flex items-center gap-1.5">
                                        <span className="rounded-xs bg-muted px-1 font-mono text-[10px] text-muted-foreground">
                                          {p.location}
                                        </span>
                                        <span className="font-mono text-[11px] font-semibold text-foreground">
                                          {p.name}
                                        </span>
                                        <span className="ml-auto font-mono text-[10px] text-[var(--syn-number)]">
                                          {p.inferredType}
                                        </span>
                                      </div>
                                      {p.samples.length > 0 && (
                                        <div className="truncate font-mono text-[10px] text-muted-foreground">
                                          {p.samples.join(" , ")}
                                        </div>
                                      )}
                                    </div>
                                  ))}
                                {activeDossier.endpoint.params.length > inspectorParamLimit && (
                                  <button
                                    type="button"
                                    onClick={() => setInspectorParamLimit((n) => n + 32)}
                                    className="w-full py-1.5 text-center text-[11px] text-muted-foreground hover:text-foreground cursor-pointer"
                                  >
                                    {t("surface.showMoreItems", {
                                      count:
                                        activeDossier.endpoint.params.length - inspectorParamLimit,
                                    })}
                                  </button>
                                )}
                              </div>
                            </div>
                          )}

                          {activeDossier.endpoint.responseFields.length > 0 && (
                            <div className="space-y-1.5">
                              <h4 className="text-[11px] font-semibold text-muted-foreground">
                                {t("surface.responseFields")}
                              </h4>
                              <div className="flex flex-wrap gap-1">
                                {activeDossier.endpoint.responseFields.slice(0, 24).map((f) => (
                                  <span
                                    key={f}
                                    className="rounded-xs border border-border bg-[var(--background)] px-1.5 py-0.5 font-mono text-[10px] text-muted-foreground"
                                  >
                                    {f}
                                  </span>
                                ))}
                              </div>
                            </div>
                          )}
                        </section>
                      )}

                      {/* 3. Observed Responses by Principal */}
                      {activeDossier.endpoint.authCells.length > 0 && (
                        <section className="space-y-1.5 p-3.5">
                          <h3 className="text-[11px] font-semibold text-muted-foreground">
                            {t("surface.authBehavior")}
                          </h3>
                          {activeDossier.endpoint.statusDiffSummary && (
                            <div className="rounded-lg border border-[var(--info-border)] bg-[var(--info-bg)] px-2.5 py-1.5 text-[11px] text-[var(--info-fg)]">
                              {activeDossier.endpoint.statusDiffSummary}
                            </div>
                          )}
                          <div className="space-y-1">
                            {activeDossier.endpoint.authCells.map((c) => (
                              <div
                                key={c.principalId}
                                className="flex items-center justify-between gap-2 rounded-lg border border-border bg-[var(--background)] px-2.5 py-1.5"
                              >
                                <span className="truncate font-medium text-foreground">
                                  {c.principalLabel}
                                </span>
                                <div className="flex items-center gap-2 font-mono text-[11px] tabular-nums">
                                  <span
                                    style={{
                                      color: c.hasAuthError
                                        ? "var(--warn-fg)"
                                        : c.has2xx
                                          ? "var(--ok-fg)"
                                          : "var(--muted-foreground)",
                                    }}
                                  >
                                    {c.statuses.join("/") || "—"}
                                  </span>
                                  <span className="text-[10px] text-muted-foreground">
                                    ×{c.requestCount} (~{c.avgLength} B)
                                  </span>
                                </div>
                              </div>
                            ))}
                          </div>
                        </section>
                      )}

                      {/* 4. Data Lineage */}
                      {(activeDossier.incomingFlows.length > 0 ||
                        activeDossier.outgoingFlows.length > 0) && (
                        <section className="space-y-1.5 p-3.5">
                          <h3 className="text-[11px] font-semibold text-muted-foreground">
                            {t("surface.dataLineage")}
                          </h3>
                          <div className="space-y-1">
                            {activeDossier.incomingFlows.map((f) => {
                              const fst = flowKindStyle(f.valueKind);
                              return (
                                <button
                                  key={f.id}
                                  type="button"
                                  onClick={() => handleSelectEndpoint(f.fromEndpointId)}
                                  className="flex w-full items-center gap-1.5 rounded-lg border border-border bg-[var(--background)] px-2.5 py-1.5 text-left hover:border-[var(--brand-accent)] cursor-pointer"
                                >
                                  <span className="text-[10px] font-semibold text-muted-foreground">
                                    IN
                                  </span>
                                  <span className="truncate font-mono text-[10.5px] text-foreground">
                                    {f.fromLabel}
                                  </span>
                                  <span
                                    className="ml-auto shrink-0 rounded-sm border px-1 py-0 font-mono text-[10px] font-semibold"
                                    style={{
                                      backgroundColor: fst.bg,
                                      color: fst.fg,
                                      borderColor: fst.border,
                                    }}
                                  >
                                    {f.fieldName}
                                  </span>
                                </button>
                              );
                            })}
                            {activeDossier.outgoingFlows.map((f) => {
                              const fst = flowKindStyle(f.valueKind);
                              return (
                                <button
                                  key={f.id}
                                  type="button"
                                  onClick={() => handleSelectEndpoint(f.toEndpointId)}
                                  className="flex w-full items-center gap-1.5 rounded-lg border border-border bg-[var(--background)] px-2.5 py-1.5 text-left hover:border-[var(--brand-accent)] cursor-pointer"
                                >
                                  <span className="text-[10px] font-semibold text-[var(--info-fg)]">
                                    OUT
                                  </span>
                                  <span className="truncate font-mono text-[10.5px] text-foreground">
                                    {f.toLabel}
                                  </span>
                                  <span
                                    className="ml-auto shrink-0 rounded-sm border px-1 py-0 font-mono text-[10px] font-semibold"
                                    style={{
                                      backgroundColor: fst.bg,
                                      color: fst.fg,
                                      borderColor: fst.border,
                                    }}
                                  >
                                    {f.fieldName}
                                  </span>
                                </button>
                              );
                            })}
                          </div>
                        </section>
                      )}

                      {/* 5. Human + AI Collaborative Notes & Findings */}
                      <section className="space-y-2 p-3.5">
                        <div className="flex items-center justify-between">
                          <h3 className="text-[11px] font-semibold text-muted-foreground">
                            {t("surface.hypotheses")} (
                            {activeDossier.endpoint.annotation.hypotheses.length})
                          </h3>
                          <Button
                            type="button"
                            size="xs"
                            variant="outline"
                            onClick={() => setHypOpen((v) => !v)}
                            className="h-6 gap-1 px-2 text-[11px]"
                          >
                            <Plus className="h-3 w-3" />
                            <span>{t("surface.addHypothesis")}</span>
                          </Button>
                        </div>

                        {hypOpen && (
                          <form
                            onSubmit={(e) =>
                              void handleAddHypothesis(e, activeDossier.endpoint.id)
                            }
                            className="space-y-1.5 rounded-lg border border-border bg-[var(--background)] p-2.5"
                          >
                            <Input
                              value={hypTitle}
                              onChange={(e) => setHypTitle(e.target.value)}
                              placeholder={t("surface.hypothesisTitlePlaceholder")}
                              className="h-7 text-xs"
                            />
                            <div className="flex items-center gap-1.5">
                              <Input
                                value={hypCategory}
                                onChange={(e) => setHypCategory(e.target.value)}
                                placeholder="AuthZ / Logic / Note"
                                className="h-7 flex-1 text-xs"
                              />
                              <Select
                                value={hypSeverity}
                                onValueChange={(v) => setHypSeverity(v as SurfaceRiskLevel)}
                              >
                                <SelectTrigger className="h-7 w-24 text-xs">
                                  <SelectValue />
                                </SelectTrigger>
                                <SelectContent>
                                  <SelectItem value="info">Info</SelectItem>
                                  <SelectItem value="low">Low</SelectItem>
                                  <SelectItem value="medium">Medium</SelectItem>
                                  <SelectItem value="high">High</SelectItem>
                                </SelectContent>
                              </Select>
                            </div>
                            <textarea
                              value={hypDetail}
                              onChange={(e) => setHypDetail(e.target.value)}
                              placeholder={t("surface.hypothesisDetailPlaceholder")}
                              rows={2}
                              className="w-full rounded-md border border-input bg-transparent px-2 py-1 text-xs text-foreground outline-none focus:border-[var(--ring)]"
                            />
                            <div className="flex justify-end gap-1">
                              <Button
                                type="button"
                                size="xs"
                                variant="ghost"
                                onClick={() => setHypOpen(false)}
                              >
                                Cancel
                              </Button>
                              <Button type="submit" size="xs">
                                Save
                              </Button>
                            </div>
                          </form>
                        )}

                        {activeDossier.endpoint.annotation.hypotheses.map((h) => {
                          const sevStyle = severityBadgeStyle(h.severity);
                          return (
                            <div
                              key={h.id}
                              className="space-y-1 rounded-lg border border-border bg-[var(--background)] p-2.5"
                            >
                              <div className="flex items-start justify-between gap-1.5">
                                <div className="flex items-center gap-1.5">
                                  {h.author === "ai" ? (
                                    <Bot className="h-3.5 w-3.5 shrink-0 text-[var(--info-fg)]" />
                                  ) : (
                                    <User className="h-3.5 w-3.5 shrink-0 text-muted-foreground" />
                                  )}
                                  <span className="font-semibold text-foreground">{h.title}</span>
                                </div>
                                <button
                                  type="button"
                                  onClick={() =>
                                    void handleDeleteHypothesis(activeDossier.endpoint.id, h.id)
                                  }
                                  className="text-muted-foreground hover:text-[var(--err-fg)] cursor-pointer"
                                >
                                  <Trash2 className="h-3 w-3" />
                                </button>
                              </div>
                              {h.detail && (
                                <p className="text-[11px] text-muted-foreground">{h.detail}</p>
                              )}
                              <div className="flex items-center gap-1.5 pt-0.5">
                                <Badge variant="secondary" className="h-4 px-1.5 text-[10px]">
                                  {h.category}
                                </Badge>
                                <span
                                  className="rounded-sm px-1.5 py-0 font-mono text-[10px] font-semibold uppercase"
                                  style={{
                                    backgroundColor: sevStyle.bg,
                                    color: sevStyle.fg,
                                  }}
                                >
                                  {h.severity}
                                </span>
                                <div className="ml-auto inline-flex rounded-sm border border-border">
                                  {(["open", "confirmed", "rejected"] as const).map((st) => (
                                    <button
                                      key={st}
                                      type="button"
                                      onClick={() =>
                                        void handleUpdateHypothesisStatus(
                                          activeDossier.endpoint.id,
                                          h.id,
                                          st,
                                        )
                                      }
                                      className={cn(
                                        "px-1.5 py-0.5 text-[10px] capitalize cursor-pointer",
                                        h.status === st
                                          ? st === "confirmed"
                                            ? "bg-[var(--err-bg)] font-semibold text-[var(--err-fg)]"
                                            : st === "rejected"
                                              ? "bg-muted font-semibold text-muted-foreground"
                                              : "bg-[var(--selection-bg)] font-semibold text-[var(--selection-fg)]"
                                          : "text-muted-foreground hover:text-foreground",
                                      )}
                                    >
                                      {st}
                                    </button>
                                  ))}
                                </div>
                              </div>
                            </div>
                          );
                        })}

                        <div className="space-y-1.5 pt-1">
                          <textarea
                            value={notesDraft}
                            onChange={(e) => {
                              setNotesDraft(e.target.value);
                              setNotesDirty(true);
                            }}
                            placeholder={t("surface.notesPlaceholder")}
                            rows={2}
                            className="w-full rounded-lg border border-input bg-[var(--background)] px-2.5 py-1.5 text-xs text-foreground outline-none focus:border-[var(--ring)]"
                          />
                          <div className="flex items-center justify-between text-[10px] text-muted-foreground">
                            <span>
                              {notesDirty
                                ? "Unsaved edits"
                                : activeDossier.endpoint.annotation.updatedBy
                                  ? `${activeDossier.endpoint.annotation.updatedBy} · ${activeDossier.endpoint.annotation.updatedAt}`
                                  : ""}
                            </span>
                            <Button
                              type="button"
                              size="xs"
                              variant={notesDirty ? "default" : "outline"}
                              onClick={() => void handleSaveNotes(activeDossier.endpoint.id)}
                              className="h-6 px-2 text-[11px]"
                            >
                              {t("surface.saveNotes")}
                            </Button>
                          </div>
                        </div>
                      </section>

                      {/* 6. Referenced In & Sibling Endpoints */}
                      {(activeDossier.endpoint.discoveredFrom.length > 0 ||
                        activeDossier.relatedEndpoints.length > 0) && (
                        <section className="space-y-2.5 p-3.5">
                          {activeDossier.endpoint.discoveredFrom.length > 0 && (
                            <div className="space-y-1">
                              <h4 className="text-[11px] font-semibold text-muted-foreground">
                                {t("surface.discoveredFrom")}
                              </h4>
                              <div className="space-y-0.5 font-mono text-[10.5px] text-muted-foreground">
                                {activeDossier.endpoint.discoveredFrom.map((src) => (
                                  <div key={src} className="truncate">
                                    {src}
                                  </div>
                                ))}
                              </div>
                            </div>
                          )}

                          {activeDossier.relatedEndpoints.length > 0 && (
                            <div className="space-y-1">
                              <h4 className="text-[11px] font-semibold text-muted-foreground">
                                {t("surface.relatedEndpoints")}
                              </h4>
                              <div className="flex flex-wrap gap-1">
                                {activeDossier.relatedEndpoints.map((rel) => (
                                  <button
                                    key={rel.id}
                                    type="button"
                                    onClick={() => handleSelectEndpoint(rel.id)}
                                    className="inline-flex items-center gap-1 rounded-md border border-border bg-[var(--background)] px-1.5 py-0.5 font-mono text-[10.5px] hover:border-[var(--brand-accent)] cursor-pointer"
                                  >
                                    <span
                                      className="font-bold"
                                      style={{ color: methodColor(rel.method) }}
                                    >
                                      {formatMethodBadge(rel.method)}
                                    </span>
                                    <span className="max-w-[160px] truncate text-foreground">
                                      {rel.canonicalPath}
                                    </span>
                                  </button>
                                ))}
                              </div>
                            </div>
                          )}
                        </section>
                      )}
                    </div>
                  </>
                )
              ) : (
                /* Path Group Inspector (paginated) */
                selectedClusterData && (
                  <>
                    <div className="flex shrink-0 items-start justify-between gap-2 border-b border-border bg-[var(--chrome)]/70 p-3.5">
                      <div className="min-w-0 space-y-1">
                        <div className="truncate font-mono text-[11px] text-muted-foreground">
                          {selectedClusterData.hostBoard.host}
                        </div>
                        <div className="truncate font-mono text-sm font-semibold text-foreground">
                          {selectedClusterData.cluster.name}
                        </div>
                        {selectedClusterData.hostBoard.summary.technologies.length > 0 && (
                          <div className="flex flex-wrap gap-1 pt-0.5">
                            {selectedClusterData.hostBoard.summary.technologies
                              .slice(0, 4)
                              .map((tech) => (
                                <span
                                  key={tech}
                                  className="rounded-sm border border-border bg-[var(--background)] px-1.5 py-0 text-[10.5px] text-muted-foreground"
                                >
                                  {tech}
                                </span>
                              ))}
                          </div>
                        )}
                      </div>
                      <Button
                        type="button"
                        variant="ghost"
                        size="icon-xs"
                        onClick={() => setSelectedClusterKey(null)}
                      >
                        <X className="h-3.5 w-3.5" />
                      </Button>
                    </div>
                    <div className="flex-1 min-h-0 divide-y divide-[var(--grid-line)] overflow-y-auto">
                      {selectedClusterData.cluster.endpoints
                        .slice(0, clusterEpLimit)
                        .map((ep) => (
                          <button
                            key={ep.id}
                            type="button"
                            onClick={() => handleSelectEndpoint(ep.id)}
                            className="w-full space-y-1 px-3.5 py-2.5 text-left transition-colors hover:bg-[var(--grid-hover)] cursor-pointer"
                          >
                            <div className="flex items-center gap-2">
                              <span
                                className="w-12 shrink-0 font-mono text-[11px] font-bold"
                                style={{ color: methodColor(ep.method) }}
                              >
                                {formatMethodBadge(ep.method)}
                              </span>
                              <span className="min-w-0 flex-1 truncate font-mono text-xs text-foreground">
                                {renderCanonicalPathTokens(ep.canonicalPath)}
                              </span>
                              <span className="shrink-0 font-mono text-[10.5px] text-muted-foreground tabular-nums">
                                {ep.observed ? ep.statuses[0] ?? "" : "JS"}
                              </span>
                            </div>
                            {ep.params.length > 0 && (
                              <div className="flex flex-wrap gap-1 pl-14">
                                {ep.params.slice(0, 5).map((p) => (
                                  <span
                                    key={`${p.location}:${p.name}`}
                                    className="rounded-xs border border-border bg-[var(--background)] px-1.5 py-0 font-mono text-[10px] text-muted-foreground"
                                  >
                                    {p.name}
                                  </span>
                                ))}
                              </div>
                            )}
                          </button>
                        ))}
                      {selectedClusterData.cluster.endpoints.length > clusterEpLimit && (
                        <button
                          type="button"
                          onClick={() => setClusterEpLimit((n) => n + 40)}
                          className="w-full py-2 text-center text-xs text-muted-foreground hover:text-foreground cursor-pointer"
                        >
                          {t("surface.showMoreItems", {
                            count: selectedClusterData.cluster.endpoints.length - clusterEpLimit,
                          })}
                        </button>
                      )}
                    </div>
                  </>
                )
              )}
            </aside>
          )}
        </div>
      )}

      <ScopeRulesDialog
        open={scopeDialogOpen}
        onOpenChange={setScopeDialogOpen}
        rules={scopeRules}
        onSaveScope={onSaveScope}
      />
    </div>
  );
}
