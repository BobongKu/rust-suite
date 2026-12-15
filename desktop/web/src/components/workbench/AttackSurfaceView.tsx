import * as React from "react";
import {
  ArrowLeft,
  ArrowRight,
  Bot,
  Check,
  CheckCircle2,
  ChevronDown,
  ChevronRight,
  Columns3,
  Copy,
  Crosshair,
  EyeOff,
  FolderTree,
  Globe,
  KeyRound,
  Layers,
  LayoutGrid,
  Lock,
  LockOpen,
  Network,
  PanelLeftClose,
  PanelLeftOpen,
  Pencil,
  Pin,
  PinOff,
  Plus,
  Radio,
  RefreshCw,
  Search,
  Send,
  Settings2,
  Sparkles,
  Star,
  Table2,
  Trash2,
  User,
  Users,
  Waypoints,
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
  Select,
  SelectContent,
  SelectItem,
  SelectTrigger,
  SelectValue,
} from "@/components/ui/select";
import {
  ResizableHandle,
  ResizablePanel,
  ResizablePanelGroup,
} from "@/components/ui/resizable";
import type { MessageContextActions } from "@/components/workbench/MessageViewer";
import type {
  AttackSurfaceSnapshotDto,
  HttpEntry,
  SurfaceCategory,
  SurfaceCoverageStatus,
  SurfaceDataFlowDto,
  SurfaceEndpointDossierDto,
  SurfaceEndpointDto,
  SurfaceHostSummaryDto,
  SurfaceProtocol,
  SurfaceRiskLevel,
  SurfaceTraitDto,
} from "@/bridge/types";

export interface AttackSurfaceViewProps {
  entries: HttpEntry[];
  makeContextActions: (entry: HttpEntry) => MessageContextActions;
}

type SurfaceLens = "map" | "endpoints" | "auth" | "flows";
type StructFilter = "all" | "params" | "mutating" | "diff";
type MapVisualMode = "heatmap" | "blueprint";
type MapColorMode = "category" | "coverage";

type ZoomFocus =
  | { level: "all" }
  | { level: "root"; rootDomain: string }
  | { level: "host"; rootDomain: string; host: string }
  | { level: "cluster"; rootDomain: string; host: string; clusterKey: string };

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
  "com.mx",
  "com.tr",
]);

function stripPort(host: string): string {
  if (host.startsWith("[")) {
    const end = host.indexOf("]");
    return end >= 0 ? host.slice(0, end + 1) : host;
  }
  const idx = host.lastIndexOf(":");
  if (idx > 0 && /^\d+$/.test(host.slice(idx + 1))) {
    return host.slice(0, idx);
  }
  return host;
}

function extractRootDomain(host: string): string {
  const bare = stripPort(host).toLowerCase();
  if (
    bare === "localhost" ||
    bare.startsWith("[") ||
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

function shortSubdomainLabel(host: string, rootDomain: string): string {
  const bare = stripPort(host).toLowerCase();
  if (bare === rootDomain) return host;
  if (bare.endsWith(`.${rootDomain}`)) {
    const sub = bare.slice(0, bare.length - rootDomain.length - 1);
    const portPart = host.includes(":") && !host.startsWith("[") ? host.slice(host.lastIndexOf(":")) : "";
    return `${sub}.${portPart}`;
  }
  return host;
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
  border: string;
  dot: string;
} {
  switch (status) {
    case "vulnerable":
      return {
        fg: "var(--err-fg)",
        bg: "var(--err-bg)",
        border: "var(--err-border)",
        dot: "#dc2626",
      };
    case "needs_review":
      return {
        fg: "var(--warn-fg)",
        bg: "var(--warn-bg)",
        border: "var(--warn-border)",
        dot: "#d97706",
      };
    case "in_progress":
      return {
        fg: "var(--info-fg)",
        bg: "var(--info-bg)",
        border: "var(--info-border)",
        dot: "#2563eb",
      };
    case "safe":
      return {
        fg: "var(--ok-fg)",
        bg: "var(--ok-bg)",
        border: "var(--ok-border)",
        dot: "#059669",
      };
    case "ignored":
      return {
        fg: "var(--muted-foreground)",
        bg: "var(--muted)",
        border: "var(--border)",
        dot: "#71717a",
      };
    default:
      return {
        fg: "var(--muted-foreground)",
        bg: "transparent",
        border: "var(--border)",
        dot: "#94a3b8",
      };
  }
}

function categoryAccent(
  category: SurfaceCategory,
  observed = true,
): { bg: string; border: string; bar: string; fg: string; label: string } {
  if (!observed) {
    return {
      bg: "rgba(14, 165, 233, 0.08)",
      border: "rgba(14, 165, 233, 0.34)",
      bar: "#0284c7",
      fg: "#0284c7",
      label: "Unvisited",
    };
  }
  switch (category) {
    case "core_api":
      return {
        bg: "rgba(59, 130, 246, 0.08)",
        border: "rgba(59, 130, 246, 0.28)",
        bar: "#3b82f6",
        fg: "#2563eb",
        label: "API",
      };
    case "auth":
      return {
        bg: "rgba(217, 119, 6, 0.08)",
        border: "rgba(217, 119, 6, 0.28)",
        bar: "#d97706",
        fg: "#b45309",
        label: "Auth",
      };
    case "admin":
      return {
        bg: "rgba(124, 58, 237, 0.08)",
        border: "rgba(124, 58, 237, 0.28)",
        bar: "#7c3aed",
        fg: "#7c3aed",
        label: "Admin",
      };
    case "realtime":
      return {
        bg: "rgba(13, 148, 136, 0.08)",
        border: "rgba(13, 148, 136, 0.28)",
        bar: "#0d9488",
        fg: "#0f766e",
        label: "Realtime",
      };
    case "third_party":
      return {
        bg: "var(--muted)",
        border: "var(--border)",
        bar: "#64748b",
        fg: "var(--muted-foreground)",
        label: "3rd-Party",
      };
    default:
      return {
        bg: "var(--card)",
        border: "var(--border)",
        bar: "#94a3b8",
        fg: "var(--muted-foreground)",
        label: category === "static" ? "Static" : "Page",
      };
  }
}

function flowKindColor(kind: string): string {
  switch (kind) {
    case "jwt":
      return "#d97706";
    case "cookie":
      return "#0284c7";
    case "csrf":
      return "#7c3aed";
    case "entity_id":
      return "#0d9488";
    default:
      return "#2563eb";
  }
}

function traitShortLabel(trait: SurfaceTraitDto): string {
  switch (trait.key) {
    case "unvisited":
      return "unvisited";
    case "path_param":
      return "{param}";
    case "mutating":
      return "write";
    case "graphql":
      return "graphql";
    case "file_upload":
      return "multipart";
    case "json_body":
      return "json";
    case "form_body":
      return "form";
    case "sets_session":
      return "set-cookie";
    case "status_diff":
      return "auth-diff";
    case "encrypted_payload":
      return "encoded";
    case "server_error":
      return "5xx";
    case "cors_header":
      return "cors";
    case "cleartext":
      return "http";
    default:
      return trait.label || trait.key;
  }
}

function pickNotableTraits(traits: SurfaceTraitDto[]): SurfaceTraitDto[] {
  // Prioritize the most structurally informative traits for compact inline display
  const priority = new Map<string, number>([
    ["graphql", 0],
    ["file_upload", 1],
    ["status_diff", 2],
    ["sets_session", 3],
    ["server_error", 4],
    ["encrypted_payload", 5],
    ["unvisited", 6],
    ["json_body", 7],
    ["form_body", 8],
    ["cors_header", 9],
    ["cleartext", 10],
  ]);
  return traits
    .filter((t) => t.key !== "mutating" && t.key !== "path_param")
    .sort((a, b) => (priority.get(a.key) ?? 99) - (priority.get(b.key) ?? 99));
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
  entriesById: Map<number, HttpEntry>,
  preferredEntryId?: number | null,
): HttpEntry {
  const targetId = preferredEntryId ?? ep.sampleEntryIds[0];
  if (targetId !== undefined && entriesById.has(targetId)) {
    return entriesById.get(targetId)!;
  }
  const probePath =
    ep.rawPathsSample[0] ||
    ep.canonicalPath
      .replace(/\{int\}/g, "1")
      .replace(/\{uuid\}/g, "00000000-0000-0000-0000-000000000000");
  const probeMethod = ep.method === "DISCOVERED" ? "GET" : ep.method;
  const hostHeader = ep.host;
  const reqRaw = `${probeMethod} ${probePath} HTTP/1.1\r\nHost: ${hostHeader}\r\nUser-Agent: RustSuite-Probe/1.0\r\nAccept: application/json, */*\r\n\r\n`;
  return {
    id: 0,
    tool: "Target",
    host: `${ep.secure ? "https" : "http"}://${ep.host}`,
    port: ep.port || (ep.secure ? 443 : 80),
    secure: ep.secure,
    method: probeMethod,
    url: `${ep.secure ? "https" : "http"}://${ep.host}${probePath}`,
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

// ---- Hierarchical Surface Model (Root Domain -> Host -> Path Cluster -> Endpoint) ----

interface PathCluster {
  key: string;
  host: string;
  rootDomain: string;
  title: string;
  kind: "admin" | "auth" | "realtime" | "api" | "pages";
  category: SurfaceCategory;
  endpoints: SurfaceEndpointDto[];
  paramEndpointCount: number;
  totalParams: number;
  unvisitedCount: number;
  statusDiffCount: number;
  methodCounts: Record<string, number>;
  weight: number;
}

interface HostNode {
  host: string;
  rootDomain: string;
  summary: SurfaceHostSummaryDto;
  endpoints: SurfaceEndpointDto[];
  clusters: PathCluster[];
  paramEndpointCount: number;
  unvisitedCount: number;
  statusDiffCount: number;
  dominantCategory: SurfaceCategory;
  weight: number;
}

interface RootDomainGroup {
  rootDomain: string;
  hosts: HostNode[];
  endpointCount: number;
  paramEndpointCount: number;
  unvisitedCount: number;
  inScope: boolean;
  technologies: string[];
  weight: number;
}

function derivePathClusterInfo(ep: SurfaceEndpointDto): {
  key: string;
  title: string;
  kind: PathCluster["kind"];
  category: SurfaceCategory;
} {
  if (ep.protocol !== "http") {
    const protoUpper = ep.protocol.toUpperCase();
    const firstSeg = ep.canonicalPath.split("/").filter(Boolean)[0];
    const title = firstSeg ? `${protoUpper} /${firstSeg}` : `${protoUpper} Stream`;
    return {
      key: `proto:${ep.protocol}:${firstSeg || "root"}`,
      title,
      kind: "realtime",
      category: "realtime",
    };
  }
  if (ep.category === "admin") {
    return { key: "admin", title: "Admin / Internal", kind: "admin", category: "admin" };
  }
  if (ep.category === "auth") {
    return { key: "auth", title: "Auth / Session", kind: "auth", category: "auth" };
  }
  const basePath = ep.canonicalPath.split("#")[0] || "/";
  if (basePath.toLowerCase().includes("graphql")) {
    return { key: "api:/graphql", title: "/graphql", kind: "api", category: "core_api" };
  }
  const segs = basePath.split("/").filter(Boolean);
  if (segs.length === 0) {
    return { key: "pages", title: "Pages / Other", kind: "pages", category: "page" };
  }
  let idx = 0;
  const prefixParts: string[] = [];
  while (
    idx < segs.length - 1 &&
    /^(api|v\d+|rest|rpc|public|private|internal|app|services?)$/i.test(segs[idx])
  ) {
    prefixParts.push(segs[idx]);
    idx += 1;
  }
  const resource = segs[idx];
  if (!resource || resource.startsWith("{")) {
    return { key: "pages", title: "Pages / Other", kind: "pages", category: "page" };
  }
  if (
    ep.category === "page" &&
    !ep.isMutating &&
    ep.params.length === 0 &&
    prefixParts.length === 0
  ) {
    return { key: "pages", title: "Pages / Other", kind: "pages", category: "page" };
  }
  const label = `/${[...prefixParts, resource].join("/")}`;
  return {
    key: `api:${label.toLowerCase()}`,
    title: label,
    kind: "api",
    category: ep.category === "static" ? "static" : "core_api",
  };
}

function endpointSurfaceWeight(ep: SurfaceEndpointDto): number {
  return Math.max(
    14,
    14 +
      ep.params.length * 6 +
      Math.min(ep.responseFields.length, 12) +
      Math.round(Math.log2(ep.requestCount + 1) * 7) +
      (ep.annotation.humanPriority ? 20 : 0) +
      (ep.statusDiffSummary ? 8 : 0) +
      (!ep.observed ? 6 : 0),
  );
}

function buildHierarchy(
  hosts: SurfaceHostSummaryDto[],
  endpoints: SurfaceEndpointDto[],
): RootDomainGroup[] {
  const epsByHost = new Map<string, SurfaceEndpointDto[]>();
  for (const ep of endpoints) {
    const arr = epsByHost.get(ep.host) ?? [];
    arr.push(ep);
    epsByHost.set(ep.host, arr);
  }

  const hostMetaByName = new Map<string, SurfaceHostSummaryDto>();
  for (const h of hosts) {
    hostMetaByName.set(h.host, h);
  }

  const hostNodes: HostNode[] = [];
  for (const [hostName, eps] of epsByHost.entries()) {
    const summary: SurfaceHostSummaryDto = hostMetaByName.get(hostName) ?? {
      host: hostName,
      secure: eps.some((e) => e.secure),
      inScope: eps.some((e) => e.inScope),
      protocols: [...new Set(eps.map((e) => e.protocol))],
      technologies: [],
      endpointCount: eps.length,
      unvisitedCount: eps.filter((e) => !e.observed).length,
      paramEndpointCount: eps.filter((e) => e.params.length > 0).length,
      requestCount: eps.reduce((acc, e) => acc + e.requestCount, 0),
    };
    const rootDomain = extractRootDomain(hostName);

    const clusterMap = new Map<string, PathCluster>();
    const catFreq = new Map<SurfaceCategory, number>();
    let paramEndpointCount = 0;
    let unvisitedCount = 0;
    let statusDiffCount = 0;

    for (const ep of eps) {
      if (ep.params.length > 0) paramEndpointCount += 1;
      if (!ep.observed) unvisitedCount += 1;
      if (ep.statusDiffSummary) statusDiffCount += 1;
      catFreq.set(ep.category, (catFreq.get(ep.category) ?? 0) + 1);

      const info = derivePathClusterInfo(ep);
      let c = clusterMap.get(info.key);
      if (!c) {
        c = {
          key: info.key,
          host: hostName,
          rootDomain,
          title: info.title,
          kind: info.kind,
          category: info.category,
          endpoints: [],
          paramEndpointCount: 0,
          totalParams: 0,
          unvisitedCount: 0,
          statusDiffCount: 0,
          methodCounts: {},
          weight: 0,
        };
        clusterMap.set(info.key, c);
      }
      c.endpoints.push(ep);
      if (ep.params.length > 0) c.paramEndpointCount += 1;
      c.totalParams += ep.params.length;
      if (!ep.observed) c.unvisitedCount += 1;
      if (ep.statusDiffSummary) c.statusDiffCount += 1;
      const mKey = ep.method === "DISCOVERED" ? "UNV" : ep.method.toUpperCase();
      c.methodCounts[mKey] = (c.methodCounts[mKey] ?? 0) + 1;
    }

    // If a host has too many tiny 1-endpoint non-param API clusters (>18), fold leaf singletons into Pages / Other
    const rawClusters = [...clusterMap.values()];
    if (rawClusters.length > 18) {
      let pages = clusterMap.get("pages");
      for (const c of rawClusters) {
        if (
          c.kind === "api" &&
          c.endpoints.length === 1 &&
          c.paramEndpointCount === 0 &&
          c.unvisitedCount === 0 &&
          !c.endpoints[0].isMutating &&
          !c.endpoints[0].annotation.humanPriority
        ) {
          if (!pages) {
            pages = {
              key: "pages",
              host: hostName,
              rootDomain,
              title: "Pages / Other",
              kind: "pages",
              category: "page",
              endpoints: [],
              paramEndpointCount: 0,
              totalParams: 0,
              unvisitedCount: 0,
              statusDiffCount: 0,
              methodCounts: {},
              weight: 0,
            };
            clusterMap.set("pages", pages);
          }
          const ep = c.endpoints[0];
          pages.endpoints.push(ep);
          const mKey = ep.method === "DISCOVERED" ? "UNV" : ep.method.toUpperCase();
          pages.methodCounts[mKey] = (pages.methodCounts[mKey] ?? 0) + 1;
          clusterMap.delete(c.key);
        }
      }
    }

    const clusters = [...clusterMap.values()]
      .map((c) => ({
        ...c,
        // Sublinear damping keeps huge clusters prominent without crushing smaller API clusters to invisibility
        weight: Math.max(
          10,
          Math.pow(c.endpoints.length * 10 + c.totalParams * 2 + c.unvisitedCount * 3, 0.78),
        ),
      }))
      .sort((a, b) => {
        if (a.endpoints.length !== b.endpoints.length) {
          return b.endpoints.length - a.endpoints.length;
        }
        return a.title.localeCompare(b.title);
      });

    let dominantCategory: SurfaceCategory = "page";
    let bestFreq = -1;
    for (const [cat, cnt] of catFreq.entries()) {
      if (cat === "static") continue;
      if (cnt > bestFreq) {
        bestFreq = cnt;
        dominantCategory = cat;
      }
    }

    hostNodes.push({
      host: hostName,
      rootDomain,
      summary,
      endpoints: eps,
      clusters,
      paramEndpointCount,
      unvisitedCount,
      statusDiffCount,
      dominantCategory,
      weight: Math.max(
        14,
        Math.pow(eps.length * 10 + paramEndpointCount * 4 + unvisitedCount * 2, 0.76),
      ),
    });
  }

  // Group HostNodes by Root Domain (eTLD+1)
  const rootMap = new Map<string, RootDomainGroup>();
  for (const hn of hostNodes) {
    let g = rootMap.get(hn.rootDomain);
    if (!g) {
      g = {
        rootDomain: hn.rootDomain,
        hosts: [],
        endpointCount: 0,
        paramEndpointCount: 0,
        unvisitedCount: 0,
        inScope: false,
        technologies: [],
        weight: 0,
      };
      rootMap.set(hn.rootDomain, g);
    }
    g.hosts.push(hn);
    g.endpointCount += hn.endpoints.length;
    g.paramEndpointCount += hn.paramEndpointCount;
    g.unvisitedCount += hn.unvisitedCount;
    if (hn.summary.inScope) g.inScope = true;
    for (const tech of hn.summary.technologies) {
      if (!g.technologies.includes(tech)) g.technologies.push(tech);
    }
  }

  const groups = [...rootMap.values()].map((g) => {
    g.hosts.sort((a, b) => {
      if (a.summary.inScope !== b.summary.inScope) return a.summary.inScope ? -1 : 1;
      if (a.endpoints.length !== b.endpoints.length) {
        return b.endpoints.length - a.endpoints.length;
      }
      return a.host.localeCompare(b.host);
    });
    g.weight = Math.max(
      18,
      Math.pow(g.endpointCount * 10 + g.hosts.length * 8 + g.paramEndpointCount * 3, 0.76),
    );
    return g;
  });

  groups.sort((a, b) => {
    if (a.inScope !== b.inScope) return a.inScope ? -1 : 1;
    if (a.endpointCount !== b.endpointCount) return b.endpointCount - a.endpointCount;
    return a.rootDomain.localeCompare(b.rootDomain);
  });

  return groups;
}

// ---- Bruls-Huizing-van Wijk Squarified Treemap Layout ----

interface TreemapItem<T> {
  weight: number;
  data: T;
}

interface TreemapRect<T> {
  x: number;
  y: number;
  w: number;
  h: number;
  data: T;
}

function squarifyLayout<T>(
  items: TreemapItem<T>[],
  x: number,
  y: number,
  w: number,
  h: number,
): TreemapRect<T>[] {
  if (items.length === 0 || w <= 1 || h <= 1) return [];
  const sorted = [...items].sort((a, b) => b.weight - a.weight);
  const totalWeight = sorted.reduce((acc, it) => acc + Math.max(it.weight, 0.001), 0);
  const totalArea = w * h;
  const scaled = sorted.map((it) => ({
    area: (Math.max(it.weight, 0.001) / totalWeight) * totalArea,
    data: it.data,
  }));

  const results: TreemapRect<T>[] = [];
  let rx = x;
  let ry = y;
  let rw = w;
  let rh = h;
  let idx = 0;

  const worstAspect = (row: Array<{ area: number }>, side: number): number => {
    if (row.length === 0 || side <= 0) return Infinity;
    let sum = 0;
    let minA = Infinity;
    let maxA = 0;
    for (const r of row) {
      sum += r.area;
      if (r.area < minA) minA = r.area;
      if (r.area > maxA) maxA = r.area;
    }
    if (minA <= 0) return Infinity;
    const s2 = side * side;
    return Math.max((s2 * maxA) / (sum * sum), (sum * sum) / (s2 * minA));
  };

  while (idx < scaled.length && rw > 1 && rh > 1) {
    const horizontal = rw >= rh;
    const side = horizontal ? rh : rw;
    const row: Array<{ area: number; data: T }> = [scaled[idx]];
    idx += 1;
    let currentWorst = worstAspect(row, side);
    while (idx < scaled.length) {
      const candidate = [...row, scaled[idx]];
      const nextWorst = worstAspect(candidate, side);
      if (nextWorst <= currentWorst) {
        row.push(scaled[idx]);
        currentWorst = nextWorst;
        idx += 1;
      } else {
        break;
      }
    }

    const rowArea = row.reduce((acc, r) => acc + r.area, 0);
    const thickness = side > 0 ? rowArea / side : 0;
    let cursor = horizontal ? ry : rx;
    for (const r of row) {
      const len = thickness > 0 ? r.area / thickness : 0;
      if (horizontal) {
        results.push({ x: rx, y: cursor, w: thickness, h: len, data: r.data });
      } else {
        results.push({ x: cursor, y: ry, w: len, h: thickness, data: r.data });
      }
      cursor += len;
    }
    if (horizontal) {
      rx += thickness;
      rw = Math.max(0, rw - thickness);
    } else {
      ry += thickness;
      rh = Math.max(0, rh - thickness);
    }
  }
  return results;
}

function endpointTileStyle(
  ep: SurfaceEndpointDto,
  colorMode: MapColorMode,
): { bg: string; border: string; bar: string; fg: string } {
  if (colorMode === "coverage") {
    const c = coverageAccent(ep.annotation.coverageStatus);
    return {
      bg: ep.annotation.coverageStatus === "untested" ? "var(--card)" : c.bg,
      border: c.border,
      bar: c.dot,
      fg: c.fg,
    };
  }
  const cat = categoryAccent(ep.category, ep.observed);
  return { bg: cat.bg, border: cat.border, bar: cat.bar, fg: cat.fg };
}

function clusterTileStyle(
  cluster: PathCluster,
  colorMode: MapColorMode,
): { bg: string; border: string; bar: string; fg: string } {
  if (colorMode === "coverage") {
    const hasVuln = cluster.endpoints.some((e) => e.annotation.coverageStatus === "vulnerable");
    const hasReview = cluster.endpoints.some((e) => e.annotation.coverageStatus === "needs_review");
    const allDone =
      cluster.endpoints.length > 0 &&
      cluster.endpoints.every((e) =>
        ["safe", "vulnerable", "ignored"].includes(e.annotation.coverageStatus),
      );
    const anyProgress = cluster.endpoints.some(
      (e) => e.annotation.coverageStatus !== "untested",
    );
    const st: SurfaceCoverageStatus = hasVuln
      ? "vulnerable"
      : hasReview
        ? "needs_review"
        : allDone
          ? "safe"
          : anyProgress
            ? "in_progress"
            : "untested";
    const c = coverageAccent(st);
    return {
      bg: st === "untested" ? "var(--card)" : c.bg,
      border: c.border,
      bar: c.dot,
      fg: c.fg,
    };
  }
  const allUnvisited = cluster.unvisitedCount === cluster.endpoints.length;
  const cat = categoryAccent(cluster.category, !allUnvisited);
  return { bg: cat.bg, border: cat.border, bar: cat.bar, fg: cat.fg };
}

// ---- Left Persistent Domain Navigator Rail (handles 10s-100s of domains cleanly) ----

interface SurfaceDomainRailProps {
  rootGroups: RootDomainGroup[];
  zoomFocus: ZoomFocus;
  totalEndpoints: number;
  totalHosts: number;
  onSetZoom: (z: ZoomFocus) => void;
  onCollapse: () => void;
}

const SurfaceDomainRail = React.memo(function SurfaceDomainRail({
  rootGroups,
  zoomFocus,
  totalEndpoints,
  totalHosts,
  onSetZoom,
  onCollapse,
}: SurfaceDomainRailProps) {
  const { t } = useI18n();
  const [domainSearch, setDomainSearch] = React.useState("");
  const [collapsedRoots, setCollapsedRoots] = React.useState<Record<string, boolean>>({});

  const filteredRoots = React.useMemo(() => {
    const q = domainSearch.trim().toLowerCase();
    if (!q) return rootGroups;
    return rootGroups
      .map((rg) => {
        const rootMatch =
          rg.rootDomain.includes(q) ||
          rg.technologies.some((tech) => tech.toLowerCase().includes(q));
        if (rootMatch) return rg;
        const matchedHosts = rg.hosts.filter(
          (h) =>
            h.host.toLowerCase().includes(q) ||
            h.summary.technologies.some((tech) => tech.toLowerCase().includes(q)),
        );
        if (matchedHosts.length === 0) return null;
        return { ...rg, hosts: matchedHosts };
      })
      .filter((x): x is RootDomainGroup => x !== null);
  }, [rootGroups, domainSearch]);

  const maxHostEps = React.useMemo(() => {
    let m = 1;
    for (const rg of rootGroups) {
      for (const h of rg.hosts) {
        if (h.endpoints.length > m) m = h.endpoints.length;
      }
    }
    return m;
  }, [rootGroups]);

  return (
    <aside className="flex h-full w-[244px] shrink-0 flex-col border-r border-border bg-[var(--chrome)]/50">
      <div className="flex shrink-0 items-center justify-between gap-1 border-b border-border px-2.5 py-1.5">
        <div className="flex items-center gap-1.5 text-[11px] font-semibold text-foreground">
          <Globe className="h-3.5 w-3.5 text-muted-foreground" />
          <span>{t("surface.domainsHeading", { count: totalHosts })}</span>
        </div>
        <button
          type="button"
          onClick={onCollapse}
          className="rounded-xs p-0.5 text-muted-foreground hover:bg-accent hover:text-foreground cursor-pointer"
          title="Hide domain panel"
        >
          <PanelLeftClose className="h-3.5 w-3.5" />
        </button>
      </div>

      {/* Quick filter inside Domain Rail */}
      {totalHosts > 5 && (
        <div className="shrink-0 border-b border-border px-2 py-1.5">
          <Input
            type="search"
            value={domainSearch}
            onChange={(e) => setDomainSearch(e.target.value)}
            placeholder={t("surface.filterDomainsPlaceholder")}
            className="h-6 text-[11px]"
          />
        </div>
      )}

      <div className="flex-1 min-h-0 overflow-y-auto py-1">
        {/* All Domains Macro Entry */}
        <button
          type="button"
          onClick={() => onSetZoom({ level: "all" })}
          className={cn(
            "flex w-full items-center justify-between gap-2 px-2.5 py-1.5 text-left text-xs transition-colors cursor-pointer",
            zoomFocus.level === "all"
              ? "bg-[var(--selection-bg)] font-semibold text-[var(--selection-fg)]"
              : "text-foreground hover:bg-[var(--grid-hover)]",
          )}
        >
          <span className="inline-flex items-center gap-1.5 truncate">
            <Layers className="h-3.5 w-3.5 shrink-0 text-muted-foreground" />
            <span className="truncate">{t("surface.allDomains")}</span>
          </span>
          <span className="shrink-0 font-mono text-[10.5px] text-muted-foreground tabular-nums">
            {totalEndpoints}
          </span>
        </button>

        {/* Root Domain -> Subdomain Tree */}
        <div className="mt-1 space-y-0.5">
          {filteredRoots.map((rg) => {
            const multiHost = rg.hosts.length > 1;
            const isCollapsed = Boolean(collapsedRoots[rg.rootDomain]);
            const isRootSelected =
              zoomFocus.level === "root" && zoomFocus.rootDomain === rg.rootDomain;

            if (!multiHost) {
              const h = rg.hosts[0];
              const isHostSelected =
                (zoomFocus.level === "host" || zoomFocus.level === "cluster") &&
                zoomFocus.host === h.host;
              const barPct = Math.max(6, Math.round((h.endpoints.length / maxHostEps) * 100));
              return (
                <button
                  key={h.host}
                  type="button"
                  onClick={() =>
                    onSetZoom({ level: "host", rootDomain: rg.rootDomain, host: h.host })
                  }
                  className={cn(
                    "group flex w-full flex-col gap-0.5 px-2.5 py-1.5 text-left transition-colors cursor-pointer",
                    isHostSelected
                      ? "bg-[var(--selection-bg)] text-[var(--selection-fg)]"
                      : "hover:bg-[var(--grid-hover)]",
                  )}
                >
                  <div className="flex items-center gap-1.5">
                    {h.summary.inScope && (
                      <span
                        className="h-1.5 w-1.5 shrink-0 rounded-full bg-[var(--ok-fg)]"
                        title="In Scope"
                      />
                    )}
                    <span className="min-w-0 flex-1 truncate font-mono text-[11.5px] font-medium text-foreground">
                      {h.host}
                    </span>
                    <span className="shrink-0 font-mono text-[10px] text-muted-foreground tabular-nums">
                      {h.endpoints.length}
                    </span>
                  </div>
                  <div className="flex items-center gap-1.5">
                    <div className="h-1 flex-1 overflow-hidden rounded-full bg-muted">
                      <div
                        className="h-full rounded-full"
                        style={{
                          width: `${barPct}%`,
                          backgroundColor: categoryAccent(h.dominantCategory).bar,
                          opacity: 0.7,
                        }}
                      />
                    </div>
                    {h.summary.technologies[0] && (
                      <span className="max-w-[92px] truncate text-[9.5px] text-muted-foreground">
                        {h.summary.technologies[0]}
                      </span>
                    )}
                    {h.paramEndpointCount > 0 && (
                      <span className="shrink-0 font-mono text-[9.5px] text-muted-foreground tabular-nums">
                        {h.paramEndpointCount}p
                      </span>
                    )}
                  </div>
                </button>
              );
            }

            return (
              <div key={rg.rootDomain} className="py-0.5">
                {/* Root Domain Group Header */}
                <div
                  className={cn(
                    "flex items-center gap-1 px-1.5 py-1 text-xs transition-colors",
                    isRootSelected
                      ? "bg-[var(--selection-bg)] text-[var(--selection-fg)]"
                      : "hover:bg-[var(--grid-hover)]",
                  )}
                >
                  <button
                    type="button"
                    onClick={() =>
                      setCollapsedRoots((prev) => ({
                        ...prev,
                        [rg.rootDomain]: !prev[rg.rootDomain],
                      }))
                    }
                    className="rounded-xs p-0.5 text-muted-foreground hover:text-foreground cursor-pointer"
                  >
                    {isCollapsed ? (
                      <ChevronRight className="h-3 w-3" />
                    ) : (
                      <ChevronDown className="h-3 w-3" />
                    )}
                  </button>
                  <button
                    type="button"
                    onClick={() =>
                      onSetZoom({ level: "root", rootDomain: rg.rootDomain })
                    }
                    className="flex min-w-0 flex-1 items-center gap-1.5 text-left cursor-pointer"
                  >
                    {rg.inScope && (
                      <span
                        className="h-1.5 w-1.5 shrink-0 rounded-full bg-[var(--ok-fg)]"
                        title="In Scope"
                      />
                    )}
                    <span className="truncate font-mono text-[11.5px] font-semibold text-foreground">
                      *.{rg.rootDomain}
                    </span>
                    <span className="ml-auto shrink-0 font-mono text-[10px] text-muted-foreground tabular-nums">
                      {rg.hosts.length}h · {rg.endpointCount}
                    </span>
                  </button>
                </div>

                {/* Subdomain Rows */}
                {!isCollapsed && (
                  <div className="ml-3.5 border-l border-border/80 pl-1">
                    {rg.hosts.map((h) => {
                      const isHostSelected =
                        (zoomFocus.level === "host" || zoomFocus.level === "cluster") &&
                        zoomFocus.host === h.host;
                      const barPct = Math.max(
                        6,
                        Math.round((h.endpoints.length / maxHostEps) * 100),
                      );
                      return (
                        <button
                          key={h.host}
                          type="button"
                          onClick={() =>
                            onSetZoom({
                              level: "host",
                              rootDomain: rg.rootDomain,
                              host: h.host,
                            })
                          }
                          title={h.host}
                          className={cn(
                            "flex w-full flex-col gap-0.5 rounded-sm px-2 py-1 text-left transition-colors cursor-pointer",
                            isHostSelected
                              ? "bg-[var(--selection-bg)] text-[var(--selection-fg)]"
                              : "hover:bg-[var(--grid-hover)]",
                          )}
                        >
                          <div className="flex items-center gap-1.5">
                            <span className="min-w-0 flex-1 truncate font-mono text-[11px] font-medium text-foreground">
                              {shortSubdomainLabel(h.host, rg.rootDomain)}
                            </span>
                            <span className="shrink-0 font-mono text-[10px] text-muted-foreground tabular-nums">
                              {h.endpoints.length}
                            </span>
                          </div>
                          <div className="flex items-center gap-1.5">
                            <div className="h-1 flex-1 overflow-hidden rounded-full bg-muted">
                              <div
                                className="h-full rounded-full"
                                style={{
                                  width: `${barPct}%`,
                                  backgroundColor: categoryAccent(h.dominantCategory).bar,
                                  opacity: 0.7,
                                }}
                              />
                            </div>
                            {h.summary.technologies[0] && (
                              <span className="max-w-[78px] truncate text-[9.5px] text-muted-foreground">
                                {h.summary.technologies[0]}
                              </span>
                            )}
                            {h.paramEndpointCount > 0 && (
                              <span className="shrink-0 font-mono text-[9.5px] text-muted-foreground tabular-nums">
                                {h.paramEndpointCount}p
                              </span>
                            )}
                          </div>
                        </button>
                      );
                    })}
                  </div>
                )}
              </div>
            );
          })}
        </div>
      </div>
    </aside>
  );
});

// ---- 3-Level Zoomable Squarified Treemap (Macro Domains -> Hosts -> Clusters -> Endpoints) ----

interface SurfaceZoomTreemapProps {
  rootGroups: RootDomainGroup[];
  effectiveZoom: ZoomFocus;
  colorMode: MapColorMode;
  selectedEndpointId: string | null;
  activePrincipalId: string | null;
  connectedFlowMap: Map<string, { dir: "in" | "out"; field: string }>;
  onSetZoom: (z: ZoomFocus) => void;
  onSelectEndpoint: (id: string) => void;
  onToggleFocus: (ep: SurfaceEndpointDto) => void;
}

type HoverTarget =
  | { kind: "host"; host: HostNode }
  | { kind: "cluster"; cluster: PathCluster }
  | { kind: "endpoint"; ep: SurfaceEndpointDto };

type HoverPayload = HoverTarget & { x: number; y: number };

const SurfaceZoomTreemap = React.memo(function SurfaceZoomTreemap({
  rootGroups,
  effectiveZoom,
  colorMode,
  selectedEndpointId,
  activePrincipalId,
  connectedFlowMap,
  onSetZoom,
  onSelectEndpoint,
  onToggleFocus,
}: SurfaceZoomTreemapProps) {
  const { t } = useI18n();
  const containerRef = React.useRef<HTMLDivElement | null>(null);
  const [box, setBox] = React.useState({ w: 920, h: 540 });
  const [hovered, setHovered] = React.useState<HoverPayload | null>(null);

  React.useEffect(() => {
    const el = containerRef.current;
    if (!el) return;
    const update = () => {
      const r = el.getBoundingClientRect();
      if (r.width > 50 && r.height > 50) {
        setBox({ w: Math.floor(r.width), h: Math.floor(r.height) });
      }
    };
    update();
    const ro = new ResizeObserver(update);
    ro.observe(el);
    return () => ro.disconnect();
  }, []);

  // Clear hover whenever zoom changes
  React.useEffect(() => {
    setHovered(null);
  }, [effectiveZoom]);

  const placeHover = (e: React.MouseEvent, payload: HoverTarget) => {
    const cr = containerRef.current?.getBoundingClientRect();
    if (!cr) return;
    const x = Math.min(cr.width - 295, Math.max(12, e.clientX - cr.left + 14));
    const y = Math.min(cr.height - 165, Math.max(12, e.clientY - cr.top + 14));
    setHovered({ ...payload, x, y });
  };

  // Resolve active host / root / cluster targets for the current zoom level
  const activeRoot =
    effectiveZoom.level !== "all"
      ? rootGroups.find((r) => r.rootDomain === effectiveZoom.rootDomain) ?? null
      : null;
  const activeHost =
    effectiveZoom.level === "host" || effectiveZoom.level === "cluster"
      ? activeRoot?.hosts.find((h) => h.host === effectiveZoom.host) ?? null
      : null;
  const activeCluster =
    effectiveZoom.level === "cluster"
      ? activeHost?.clusters.find((c) => c.key === effectiveZoom.clusterKey) ?? null
      : null;

  const pad = 10;
  const innerW = Math.max(200, box.w - pad * 2);
  const innerH = Math.max(180, box.h - pad * 2);

  // LEVEL 0: ALL DOMAINS -> Root Domain outer boxes -> Host inner tiles
  const levelAllLayout = React.useMemo(() => {
    if (effectiveZoom.level !== "all") return [];
    const rootRects = squarifyLayout(
      rootGroups.map((rg) => ({ weight: rg.weight, data: rg })),
      pad,
      pad,
      innerW,
      innerH,
    );
    return rootRects.map((rr) => {
      const showGroupHeader = rr.data.hosts.length > 1 && rr.h >= 66 && rr.w >= 130;
      const headerH = showGroupHeader ? 22 : 0;
      const gap = 3;
      const hostRects = squarifyLayout(
        rr.data.hosts.map((h) => ({ weight: h.weight, data: h })),
        rr.x + gap,
        rr.y + headerH + gap,
        Math.max(0, rr.w - gap * 2),
        Math.max(0, rr.h - headerH - gap * 2),
      );
      return { rootRect: rr, headerH, hostRects };
    });
  }, [effectiveZoom.level, rootGroups, innerW, innerH]);

  // LEVEL 1: ROOT DOMAIN -> Subdomain Host outer boxes -> Path Cluster inner tiles
  const levelRootLayout = React.useMemo(() => {
    if (effectiveZoom.level !== "root" || !activeRoot) return [];
    const hostRects = squarifyLayout(
      activeRoot.hosts.map((h) => ({ weight: h.weight, data: h })),
      pad,
      pad,
      innerW,
      innerH,
    );
    return hostRects.map((hr) => {
      const headerH = hr.h >= 68 && hr.w >= 120 ? 24 : 0;
      const gap = 3;
      const clusterRects = squarifyLayout(
        hr.data.clusters.map((c) => ({ weight: c.weight, data: c })),
        hr.x + gap,
        hr.y + headerH + gap,
        Math.max(0, hr.w - gap * 2),
        Math.max(0, hr.h - headerH - gap * 2),
      );
      return { hostRect: hr, headerH, clusterRects };
    });
  }, [effectiveZoom.level, activeRoot, innerW, innerH]);

  // LEVEL 2: SINGLE HOST -> Path Cluster outer boxes -> Endpoint tiles (if spacious)
  const levelHostLayout = React.useMemo(() => {
    if (effectiveZoom.level !== "host" || !activeHost) return [];
    const clusterRects = squarifyLayout(
      activeHost.clusters.map((c) => ({ weight: c.weight, data: c })),
      pad,
      pad,
      innerW,
      innerH,
    );
    return clusterRects.map((cr) => {
      const canShowNestedEndpoints =
        cr.w >= 165 && cr.h >= 88 && cr.data.endpoints.length <= 16;
      const headerH = cr.h >= 64 && cr.w >= 115 ? 24 : 0;
      const gap = 3;
      const epRects = canShowNestedEndpoints
        ? squarifyLayout(
            cr.data.endpoints.map((ep) => ({ weight: endpointSurfaceWeight(ep), data: ep })),
            cr.x + gap,
            cr.y + headerH + gap,
            Math.max(0, cr.w - gap * 2),
            Math.max(0, cr.h - headerH - gap * 2),
          )
        : [];
      return { clusterRect: cr, headerH, canShowNestedEndpoints, epRects };
    });
  }, [effectiveZoom.level, activeHost, innerW, innerH]);

  // LEVEL 3: SINGLE CLUSTER -> Individual Canonical Endpoint tiles
  const levelClusterLayout = React.useMemo(() => {
    if (effectiveZoom.level !== "cluster" || !activeCluster) return [];
    return squarifyLayout(
      activeCluster.endpoints.map((ep) => ({ weight: endpointSurfaceWeight(ep), data: ep })),
      pad,
      pad,
      innerW,
      innerH,
    );
  }, [effectiveZoom.level, activeCluster, innerW, innerH]);

  const renderEndpointTile = (
    tile: TreemapRect<SurfaceEndpointDto>,
    offsetX: number,
    offsetY: number,
  ) => {
    const ep = tile.data;
    const style = endpointTileStyle(ep, colorMode);
    const isSel = selectedEndpointId === ep.id;
    const flowLink = connectedFlowMap.get(ep.id);
    const activeCell = activePrincipalId
      ? ep.authCells.find((c) => c.principalId === activePrincipalId)
      : null;
    const dimmed = Boolean(activePrincipalId && !activeCell);
    const showPath = tile.w >= 92 && tile.h >= 30;
    const showMeta = tile.w >= 132 && tile.h >= 52;
    const showParamsRow = tile.w >= 175 && tile.h >= 72 && ep.params.length > 0;
    const notable = pickNotableTraits(ep.traits)[0];
    const cov = coverageAccent(ep.annotation.coverageStatus);

    return (
      <button
        key={ep.id}
        type="button"
        onClick={() => onSelectEndpoint(ep.id)}
        onDoubleClick={() => onToggleFocus(ep)}
        onMouseEnter={(e) => placeHover(e, { kind: "endpoint", ep })}
        style={{
          left: tile.x - offsetX,
          top: tile.y - offsetY,
          width: Math.max(4, tile.w - 3),
          height: Math.max(4, tile.h - 3),
          backgroundColor: isSel ? "var(--selection-bg)" : style.bg,
          borderColor: isSel
            ? "var(--brand-accent)"
            : flowLink
              ? "#d97706"
              : style.border,
          borderStyle: ep.observed ? "solid" : "dashed",
        }}
        className={cn(
          "absolute flex flex-col justify-between overflow-hidden rounded-[4px] border p-1.5 text-left transition-opacity cursor-pointer",
          isSel && "ring-1 ring-[var(--brand-accent)] z-10",
          dimmed && "opacity-25",
        )}
      >
        {showPath ? (
          <>
            <div className="flex items-center gap-1 min-w-0">
              <span
                className="h-1.5 w-1.5 shrink-0 rounded-full"
                style={{ backgroundColor: cov.dot }}
              />
              <span
                className="shrink-0 font-mono text-[10px] font-bold"
                style={{ color: methodColor(ep.method) }}
              >
                {ep.method === "DISCOVERED" ? "NEW" : ep.method.slice(0, 6)}
              </span>
              <span className="truncate font-mono text-[10.5px] font-medium text-foreground">
                {ep.canonicalPath}
              </span>
              {ep.annotation.humanPriority && (
                <span className="ml-auto shrink-0 text-[10px] text-[#d97706]">★</span>
              )}
            </div>

            {showParamsRow && (
              <div className="flex flex-wrap items-center gap-1 overflow-hidden">
                {ep.params.slice(0, 4).map((p) => (
                  <span
                    key={`${p.location}:${p.name}`}
                    className="rounded-xs border border-border/80 bg-[var(--background)]/75 px-1 py-0 font-mono text-[9.5px] text-muted-foreground"
                  >
                    {p.name}
                  </span>
                ))}
                {ep.params.length > 4 && (
                  <span className="font-mono text-[9.5px] text-muted-foreground">
                    +{ep.params.length - 4}
                  </span>
                )}
              </div>
            )}

            {showMeta && (
              <div className="flex items-center justify-between gap-1 text-[9.5px]">
                <span className="truncate font-mono text-muted-foreground">
                  {ep.params.length > 0
                    ? `${ep.params.length}p`
                    : notable
                      ? traitShortLabel(notable)
                      : ep.observed
                        ? `×${ep.requestCount}`
                        : "unvisited"}
                  {ep.params.length > 0 && notable ? ` · ${traitShortLabel(notable)}` : ""}
                </span>
                <span className="shrink-0 font-mono text-muted-foreground tabular-nums">
                  {activeCell
                    ? activeCell.statuses.join("/")
                    : flowLink
                      ? flowLink.dir === "in"
                        ? "← IN"
                        : "OUT →"
                      : ep.annotation.hypotheses.length > 0
                        ? `N:${ep.annotation.hypotheses.length}`
                        : ep.statuses[0] ?? ""}
                </span>
              </div>
            )}
          </>
        ) : (
          <span
            className="block h-full w-full rounded-[2px]"
            style={{ backgroundColor: style.bar, opacity: 0.35 }}
          />
        )}
      </button>
    );
  };

  return (
    <div
      ref={containerRef}
      className="relative flex-1 min-h-0 w-full overflow-hidden bg-[var(--background)] select-none"
      onMouseLeave={() => setHovered(null)}
    >
      {/* LEVEL 0: ALL DOMAINS */}
      {effectiveZoom.level === "all" &&
        levelAllLayout.map(({ rootRect, headerH, hostRects }) => (
          <div
            key={rootRect.data.rootDomain}
            style={{
              left: rootRect.x,
              top: rootRect.y,
              width: Math.max(0, rootRect.w - 4),
              height: Math.max(0, rootRect.h - 4),
            }}
            className="absolute overflow-hidden rounded-md border border-border bg-[var(--chrome)]/55"
          >
            {headerH > 0 && (
              <button
                type="button"
                onClick={() =>
                  onSetZoom({ level: "root", rootDomain: rootRect.data.rootDomain })
                }
                className="flex h-[22px] w-full items-center justify-between gap-1 border-b border-border/80 bg-[var(--chrome)] px-2 text-[10.5px] hover:bg-accent cursor-pointer"
              >
                <span className="truncate font-mono font-semibold text-foreground">
                  *.{rootRect.data.rootDomain}
                </span>
                <span className="shrink-0 font-mono text-[10px] text-muted-foreground tabular-nums">
                  {rootRect.data.hosts.length}h · {rootRect.data.endpointCount} ep
                </span>
              </button>
            )}
            {hostRects.map((hr) => {
              const h = hr.data;
              const cat = categoryAccent(h.dominantCategory);
              const principalHit = activePrincipalId
                ? h.endpoints.some((e) => e.principalIds.includes(activePrincipalId))
                : true;
              const showTitle = hr.w >= 96 && hr.h >= 34;
              const showStack = hr.w >= 145 && hr.h >= 66 && h.summary.technologies.length > 0;
              const showClusters = hr.w >= 165 && hr.h >= 94;

              return (
                <button
                  key={h.host}
                  type="button"
                  onClick={() =>
                    onSetZoom({ level: "host", rootDomain: h.rootDomain, host: h.host })
                  }
                  onMouseEnter={(e) => placeHover(e, { kind: "host", host: h })}
                  style={{
                    left: hr.x - rootRect.x,
                    top: hr.y - rootRect.y,
                    width: Math.max(4, hr.w - 3),
                    height: Math.max(4, hr.h - 3),
                    backgroundColor: cat.bg,
                    borderColor: h.summary.inScope ? "var(--ok-border)" : cat.border,
                  }}
                  className={cn(
                    "absolute flex flex-col justify-between overflow-hidden rounded-[5px] border p-2 text-left transition-all hover:brightness-95 cursor-pointer",
                    !principalHit && "opacity-25",
                  )}
                >
                  {showTitle ? (
                    <>
                      <div className="space-y-1 min-w-0">
                        <div className="flex items-center gap-1 min-w-0">
                          {h.summary.inScope && (
                            <span className="h-1.5 w-1.5 shrink-0 rounded-full bg-[var(--ok-fg)]" />
                          )}
                          <span className="truncate font-mono text-[11.5px] font-semibold text-foreground">
                            {headerH > 0
                              ? shortSubdomainLabel(h.host, h.rootDomain)
                              : h.host}
                          </span>
                          <span className="ml-auto shrink-0 font-mono text-[10px] font-semibold text-muted-foreground tabular-nums">
                            {h.endpoints.length}
                          </span>
                        </div>

                        {showStack && (
                          <div className="flex flex-wrap gap-1 overflow-hidden">
                            {h.summary.technologies.slice(0, 3).map((tech) => (
                              <span
                                key={tech}
                                className="rounded-xs border border-border/80 bg-[var(--background)]/80 px-1 py-0 text-[9.5px] text-muted-foreground"
                              >
                                {tech}
                              </span>
                            ))}
                          </div>
                        )}

                        {showClusters && (
                          <div className="space-y-0.5 pt-0.5">
                            {h.clusters.slice(0, 3).map((c) => (
                              <div
                                key={c.key}
                                className="flex items-center justify-between gap-1 font-mono text-[10px] text-muted-foreground"
                              >
                                <span className="truncate">{c.title}</span>
                                <span className="shrink-0 tabular-nums">{c.endpoints.length}</span>
                              </div>
                            ))}
                          </div>
                        )}
                      </div>

                      {hr.h >= 52 && (
                        <div className="flex items-center justify-between gap-1 pt-1 font-mono text-[9.5px] text-muted-foreground tabular-nums">
                          <span>
                            {h.paramEndpointCount}p · {h.clusters.length} grp
                          </span>
                          {h.unvisitedCount > 0 && (
                            <span className="text-[var(--info-fg)]">+{h.unvisitedCount} unv</span>
                          )}
                        </div>
                      )}
                    </>
                  ) : (
                    <span
                      className="block h-full w-full rounded-[2px]"
                      style={{ backgroundColor: cat.bar, opacity: 0.35 }}
                    />
                  )}
                </button>
              );
            })}
          </div>
        ))}

      {/* LEVEL 1: ROOT DOMAIN -> HOSTS -> PATH CLUSTERS */}
      {effectiveZoom.level === "root" &&
        levelRootLayout.map(({ hostRect, headerH, clusterRects }) => (
          <div
            key={hostRect.data.host}
            style={{
              left: hostRect.x,
              top: hostRect.y,
              width: Math.max(0, hostRect.w - 4),
              height: Math.max(0, hostRect.h - 4),
            }}
            className="absolute overflow-hidden rounded-md border border-border bg-[var(--chrome)]/55"
          >
            {headerH > 0 && (
              <button
                type="button"
                onClick={() =>
                  onSetZoom({
                    level: "host",
                    rootDomain: hostRect.data.rootDomain,
                    host: hostRect.data.host,
                  })
                }
                className="flex h-[24px] w-full items-center justify-between gap-2 border-b border-border/80 bg-[var(--chrome)] px-2 text-[11px] hover:bg-accent cursor-pointer"
              >
                <span className="truncate font-mono font-semibold text-foreground">
                  {hostRect.data.host}
                </span>
                <span className="shrink-0 font-mono text-[10px] text-muted-foreground tabular-nums">
                  {hostRect.data.summary.technologies.slice(0, 2).join(" · ")
                    ? `${hostRect.data.summary.technologies.slice(0, 2).join(" · ")} · `
                    : ""}
                  {hostRect.data.endpoints.length} ep
                </span>
              </button>
            )}
            {clusterRects.map((cr) => {
              const c = cr.data;
              const style = clusterTileStyle(c, colorMode);
              const principalHit = activePrincipalId
                ? c.endpoints.some((e) => e.principalIds.includes(activePrincipalId))
                : true;
              const showTitle = cr.w >= 90 && cr.h >= 34;
              const showSamplePaths = cr.w >= 150 && cr.h >= 72;

              return (
                <button
                  key={c.key}
                  type="button"
                  onClick={() =>
                    onSetZoom({
                      level: "cluster",
                      rootDomain: c.rootDomain,
                      host: c.host,
                      clusterKey: c.key,
                    })
                  }
                  onMouseEnter={(e) => placeHover(e, { kind: "cluster", cluster: c })}
                  style={{
                    left: cr.x - hostRect.x,
                    top: cr.y - hostRect.y,
                    width: Math.max(4, cr.w - 3),
                    height: Math.max(4, cr.h - 3),
                    backgroundColor: style.bg,
                    borderColor: style.border,
                    borderStyle:
                      c.unvisitedCount === c.endpoints.length ? "dashed" : "solid",
                  }}
                  className={cn(
                    "absolute flex flex-col justify-between overflow-hidden rounded-[4px] border p-1.5 text-left transition-all hover:brightness-95 cursor-pointer",
                    !principalHit && "opacity-25",
                  )}
                >
                  {showTitle ? (
                    <>
                      <div className="flex items-center justify-between gap-1 min-w-0">
                        <span className="truncate font-mono text-[11px] font-semibold text-foreground">
                          {c.title}
                        </span>
                        <span className="shrink-0 font-mono text-[10px] text-muted-foreground tabular-nums">
                          {c.endpoints.length}
                        </span>
                      </div>
                      {showSamplePaths && (
                        <div className="space-y-0.5 overflow-hidden">
                          {c.endpoints.slice(0, 2).map((ep) => (
                            <div
                              key={ep.id}
                              className="truncate font-mono text-[9.5px] text-muted-foreground"
                            >
                              <span style={{ color: methodColor(ep.method) }}>
                                {ep.method === "DISCOVERED" ? "NEW" : ep.method}
                              </span>{" "}
                              {ep.canonicalPath}
                            </div>
                          ))}
                        </div>
                      )}
                      {cr.h >= 50 && (
                        <div className="flex items-center justify-between gap-1 font-mono text-[9.5px] text-muted-foreground tabular-nums">
                          <span>{c.totalParams} params</span>
                          {c.unvisitedCount > 0 && (
                            <span className="text-[var(--info-fg)]">+{c.unvisitedCount}</span>
                          )}
                        </div>
                      )}
                    </>
                  ) : (
                    <span
                      className="block h-full w-full rounded-[2px]"
                      style={{ backgroundColor: style.bar, opacity: 0.35 }}
                    />
                  )}
                </button>
              );
            })}
          </div>
        ))}

      {/* LEVEL 2: SINGLE HOST -> PATH CLUSTERS (with nested endpoints where spacious) */}
      {effectiveZoom.level === "host" &&
        levelHostLayout.map(({ clusterRect, headerH, canShowNestedEndpoints, epRects }) => {
          const c = clusterRect.data;
          const style = clusterTileStyle(c, colorMode);
          const principalHit = activePrincipalId
            ? c.endpoints.some((e) => e.principalIds.includes(activePrincipalId))
            : true;

          if (canShowNestedEndpoints) {
            return (
              <div
                key={c.key}
                style={{
                  left: clusterRect.x,
                  top: clusterRect.y,
                  width: Math.max(0, clusterRect.w - 4),
                  height: Math.max(0, clusterRect.h - 4),
                }}
                className={cn(
                  "absolute overflow-hidden rounded-md border border-border bg-[var(--chrome)]/50",
                  !principalHit && "opacity-30",
                )}
              >
                {headerH > 0 && (
                  <button
                    type="button"
                    onClick={() =>
                      onSetZoom({
                        level: "cluster",
                        rootDomain: c.rootDomain,
                        host: c.host,
                        clusterKey: c.key,
                      })
                    }
                    className="flex h-[24px] w-full items-center justify-between gap-1 border-b border-border/75 bg-[var(--chrome)] px-2 text-[10.5px] hover:bg-accent cursor-pointer"
                  >
                    <span className="truncate font-mono font-semibold text-foreground">
                      {c.title}
                    </span>
                    <span className="shrink-0 font-mono text-[10px] text-muted-foreground tabular-nums">
                      {c.endpoints.length} ep · {c.totalParams}p
                    </span>
                  </button>
                )}
                {epRects.map((tile) => renderEndpointTile(tile, clusterRect.x, clusterRect.y))}
              </div>
            );
          }

          // Compact summary tile for dense or smaller cluster — clicking zooms into Level 3
          const showTitle = clusterRect.w >= 86 && clusterRect.h >= 34;
          const showMeta = clusterRect.w >= 120 && clusterRect.h >= 54;
          return (
            <button
              key={c.key}
              type="button"
              onClick={() =>
                onSetZoom({
                  level: "cluster",
                  rootDomain: c.rootDomain,
                  host: c.host,
                  clusterKey: c.key,
                })
              }
              onMouseEnter={(e) => placeHover(e, { kind: "cluster", cluster: c })}
              style={{
                left: clusterRect.x,
                top: clusterRect.y,
                width: Math.max(4, clusterRect.w - 4),
                height: Math.max(4, clusterRect.h - 4),
                backgroundColor: style.bg,
                borderColor: style.border,
                borderStyle: c.unvisitedCount === c.endpoints.length ? "dashed" : "solid",
              }}
              className={cn(
                "absolute flex flex-col justify-between overflow-hidden rounded-md border p-2 text-left transition-all hover:brightness-95 cursor-pointer",
                !principalHit && "opacity-25",
              )}
            >
              {showTitle ? (
                <>
                  <div className="flex items-center justify-between gap-1">
                    <span className="truncate font-mono text-[11px] font-semibold text-foreground">
                      {c.title}
                    </span>
                    <span className="shrink-0 font-mono text-[10px] text-muted-foreground tabular-nums">
                      {c.endpoints.length}
                    </span>
                  </div>
                  {showMeta && (
                    <div className="flex items-center justify-between gap-1 font-mono text-[10px] text-muted-foreground tabular-nums">
                      <span>{c.totalParams} params</span>
                      <span>{t("surface.clickToZoom")}</span>
                    </div>
                  )}
                </>
              ) : (
                <span
                  className="block h-full w-full rounded-[2px]"
                  style={{ backgroundColor: style.bar, opacity: 0.35 }}
                />
              )}
            </button>
          );
        })}

      {/* LEVEL 3: SINGLE PATH CLUSTER -> FULL ENDPOINT TILES */}
      {effectiveZoom.level === "cluster" &&
        levelClusterLayout.map((tile) => renderEndpointTile(tile, 0, 0))}

      {/* Crisp Factual Hover Tooltip */}
      {hovered && (
        <div
          style={{ left: hovered.x, top: hovered.y }}
          className="pointer-events-none absolute z-30 w-[280px] rounded-md border border-border bg-[var(--popover)] p-2.5 text-xs shadow-md"
        >
          {hovered.kind === "host" && (
            <>
              <div className="flex items-center justify-between gap-2">
                <span className="truncate font-mono text-[11.5px] font-semibold text-foreground">
                  {hovered.host.host}
                </span>
                <span className="shrink-0 font-mono text-[10px] text-muted-foreground">
                  {hovered.host.summary.protocols.join("/").toUpperCase()}
                </span>
              </div>
              {hovered.host.summary.technologies.length > 0 && (
                <div className="mt-1 flex flex-wrap gap-1">
                  {hovered.host.summary.technologies.slice(0, 6).map((tech) => (
                    <span
                      key={tech}
                      className="rounded-xs border border-border bg-[var(--chrome)] px-1 py-0 text-[9.5px] text-muted-foreground"
                    >
                      {tech}
                    </span>
                  ))}
                </div>
              )}
              <div className="mt-1.5 flex items-center justify-between text-[10px] text-muted-foreground tabular-nums">
                <span>
                  {hovered.host.endpoints.length} endpoints · {hovered.host.clusters.length} path
                  groups
                </span>
                <span>{hovered.host.paramEndpointCount} with params</span>
              </div>
              <div className="mt-1 text-[10px] text-[var(--brand-accent)]">
                {t("surface.clickToZoom")}
              </div>
            </>
          )}

          {hovered.kind === "cluster" && (
            <>
              <div className="flex items-center justify-between gap-2">
                <span className="truncate font-mono text-[11.5px] font-semibold text-foreground">
                  {hovered.cluster.title}
                </span>
                <span className="shrink-0 font-mono text-[10px] text-muted-foreground tabular-nums">
                  {hovered.cluster.endpoints.length} ep
                </span>
              </div>
              <div className="mt-0.5 font-mono text-[10px] text-muted-foreground">
                {hovered.cluster.host}
              </div>
              <div className="mt-1.5 flex flex-wrap gap-1">
                {Object.entries(hovered.cluster.methodCounts).map(([m, cnt]) => (
                  <span
                    key={m}
                    className="rounded-xs border border-border bg-[var(--chrome)] px-1 py-0 font-mono text-[9.5px]"
                    style={{ color: methodColor(m) }}
                  >
                    {m} {cnt}
                  </span>
                ))}
              </div>
              <div className="mt-1.5 flex items-center justify-between text-[10px] text-muted-foreground tabular-nums">
                <span>
                  {hovered.cluster.totalParams} params · {hovered.cluster.unvisitedCount} unvisited
                </span>
                <span className="text-[var(--brand-accent)]">{t("surface.clickToZoom")}</span>
              </div>
            </>
          )}

          {hovered.kind === "endpoint" && (
            <>
              <div className="flex items-center gap-1.5">
                <span
                  className="font-mono text-[11px] font-bold"
                  style={{ color: methodColor(hovered.ep.method) }}
                >
                  {hovered.ep.method}
                </span>
                <span className="truncate font-mono text-[11px] font-semibold text-foreground">
                  {hovered.ep.canonicalPath}
                </span>
              </div>
              <div className="mt-0.5 font-mono text-[10px] text-muted-foreground">
                {hovered.ep.host} · {hovered.ep.protocol.toUpperCase()} ·{" "}
                {hovered.ep.observed ? `×${hovered.ep.requestCount}` : "Unvisited"}
              </div>
              {hovered.ep.params.length > 0 && (
                <div className="mt-1.5 flex flex-wrap gap-1">
                  {hovered.ep.params.slice(0, 6).map((p) => (
                    <span
                      key={`${p.location}:${p.name}`}
                      className="rounded-xs border border-border bg-[var(--chrome)] px-1 py-0 font-mono text-[9.5px] text-foreground"
                    >
                      {p.name}
                      <span className="text-muted-foreground">:{p.inferredType}</span>
                    </span>
                  ))}
                  {hovered.ep.params.length > 6 && (
                    <span className="font-mono text-[9.5px] text-muted-foreground">
                      +{hovered.ep.params.length - 6}
                    </span>
                  )}
                </div>
              )}
              <div className="mt-1.5 flex items-center justify-between text-[10px] text-muted-foreground tabular-nums">
                <span>
                  {hovered.ep.params.length} params · {hovered.ep.authCells.length} principals
                </span>
                <span>{hovered.ep.statuses.slice(0, 3).join("/") || "—"}</span>
              </div>
            </>
          )}
        </div>
      )}
    </div>
  );
});

// ---- Main Visual Atlas (Domain Rail + Breadcrumb + Zoomable Treemap / Path Explorer) ----

interface SurfaceVisualAtlasProps {
  snapshot: AttackSurfaceSnapshotDto;
  endpoints: SurfaceEndpointDto[];
  selectedEndpointId: string | null;
  activePrincipalId: string | null;
  visualMode: MapVisualMode;
  colorMode: MapColorMode;
  onVisualModeChange: (m: MapVisualMode) => void;
  onColorModeChange: (m: MapColorMode) => void;
  onSelectEndpoint: (id: string) => void;
  onSelectPrincipal: (id: string | null) => void;
  onToggleFocus: (ep: SurfaceEndpointDto) => void;
}

const SurfaceVisualAtlas = React.memo(function SurfaceVisualAtlas({
  snapshot,
  endpoints,
  selectedEndpointId,
  activePrincipalId,
  visualMode,
  colorMode,
  onVisualModeChange,
  onColorModeChange,
  onSelectEndpoint,
  onSelectPrincipal,
  onToggleFocus,
}: SurfaceVisualAtlasProps) {
  const { t } = useI18n();
  const [domainRailOpen, setDomainRailOpen] = React.useState(true);
  const [zoomFocus, setZoomFocus] = React.useState<ZoomFocus>({ level: "all" });
  const [explorerClusterKey, setExplorerClusterKey] = React.useState<string | null>(null);
  const [explorerLimit, setExplorerLimit] = React.useState(120);

  const rootGroups = React.useMemo(
    () => buildHierarchy(snapshot.hosts, endpoints),
    [snapshot.hosts, endpoints],
  );

  const totalHosts = React.useMemo(
    () => rootGroups.reduce((acc, rg) => acc + rg.hosts.length, 0),
    [rootGroups],
  );

  // Resolve valid zoom focus (and auto-skip Level 0 when there is only 1 host)
  const effectiveZoom = React.useMemo<ZoomFocus>(() => {
    if (rootGroups.length === 0) return { level: "all" };
    if (zoomFocus.level === "all") {
      if (totalHosts === 1 && rootGroups[0]?.hosts[0]) {
        return {
          level: "host",
          rootDomain: rootGroups[0].rootDomain,
          host: rootGroups[0].hosts[0].host,
        };
      }
      return { level: "all" };
    }
    const rg = rootGroups.find((r) => r.rootDomain === zoomFocus.rootDomain);
    if (!rg) return { level: "all" };
    if (zoomFocus.level === "root") {
      if (rg.hosts.length === 1) {
        return { level: "host", rootDomain: rg.rootDomain, host: rg.hosts[0].host };
      }
      return zoomFocus;
    }
    const hn = rg.hosts.find((h) => h.host === zoomFocus.host);
    if (!hn) return { level: "root", rootDomain: rg.rootDomain };
    if (zoomFocus.level === "cluster") {
      const cl = hn.clusters.find((c) => c.key === zoomFocus.clusterKey);
      if (!cl) return { level: "host", rootDomain: rg.rootDomain, host: hn.host };
    }
    return zoomFocus;
  }, [zoomFocus, rootGroups, totalHosts]);

  // Reset cluster sub-selection & pagination when domain focus changes
  React.useEffect(() => {
    if (effectiveZoom.level === "cluster") {
      setExplorerClusterKey(`${effectiveZoom.host}::${effectiveZoom.clusterKey}`);
    } else {
      setExplorerClusterKey(null);
    }
    setExplorerLimit(120);
  }, [effectiveZoom]);

  // Endpoints & clusters in the currently focused domain scope (for Path Explorer + Scope Summary)
  const scopedData = React.useMemo(() => {
    const activeHosts: HostNode[] = [];
    if (effectiveZoom.level === "all") {
      for (const rg of rootGroups) activeHosts.push(...rg.hosts);
    } else if (effectiveZoom.level === "root") {
      const rg = rootGroups.find((r) => r.rootDomain === effectiveZoom.rootDomain);
      if (rg) activeHosts.push(...rg.hosts);
    } else {
      const rg = rootGroups.find((r) => r.rootDomain === effectiveZoom.rootDomain);
      const hn = rg?.hosts.find((h) => h.host === effectiveZoom.host);
      if (hn) activeHosts.push(hn);
    }

    const clusters: Array<PathCluster & { compositeKey: string }> = [];
    const techSet = new Set<string>();
    const protoSet = new Set<string>();
    const methodCounts: Record<string, number> = {};
    let totalEp = 0;

    for (const h of activeHosts) {
      for (const tech of h.summary.technologies) techSet.add(tech);
      for (const p of h.summary.protocols) protoSet.add(p);
      for (const c of h.clusters) {
        clusters.push({ ...c, compositeKey: `${h.host}::${c.key}` });
        totalEp += c.endpoints.length;
        for (const [m, cnt] of Object.entries(c.methodCounts)) {
          methodCounts[m] = (methodCounts[m] ?? 0) + cnt;
        }
      }
    }

    clusters.sort((a, b) => {
      if (a.endpoints.length !== b.endpoints.length) {
        return b.endpoints.length - a.endpoints.length;
      }
      return a.title.localeCompare(b.title);
    });

    const visibleEndpoints = explorerClusterKey
      ? clusters.find((c) => c.compositeKey === explorerClusterKey)?.endpoints ?? []
      : activeHosts.flatMap((h) => h.endpoints);

    return {
      activeHosts,
      clusters,
      technologies: [...techSet],
      protocols: [...protoSet],
      methodCounts,
      totalEp,
      visibleEndpoints,
    };
  }, [rootGroups, effectiveZoom, explorerClusterKey]);

  // Connected Data Flow lineage for the currently selected endpoint
  const { connectedFlowMap, incomingFlows, outgoingFlows, selectedEp } = React.useMemo(() => {
    const map = new Map<string, { dir: "in" | "out"; field: string }>();
    const inc: SurfaceDataFlowDto[] = [];
    const out: SurfaceDataFlowDto[] = [];
    const sel = selectedEndpointId
      ? snapshot.endpoints.find((e) => e.id === selectedEndpointId) ?? null
      : null;
    if (selectedEndpointId) {
      for (const f of snapshot.dataFlows) {
        if (f.toEndpointId === selectedEndpointId) {
          inc.push(f);
          map.set(f.fromEndpointId, { dir: "in", field: f.fieldName });
        }
        if (f.fromEndpointId === selectedEndpointId) {
          out.push(f);
          map.set(f.toEndpointId, { dir: "out", field: f.fieldName });
        }
      }
    }
    return {
      connectedFlowMap: map,
      incomingFlows: inc,
      outgoingFlows: out,
      selectedEp: sel,
    };
  }, [selectedEndpointId, snapshot.dataFlows, snapshot.endpoints]);

  const handleZoomOut = () => {
    if (effectiveZoom.level === "cluster") {
      setZoomFocus({
        level: "host",
        rootDomain: effectiveZoom.rootDomain,
        host: effectiveZoom.host,
      });
    } else if (effectiveZoom.level === "host") {
      const rg = rootGroups.find((r) => r.rootDomain === effectiveZoom.rootDomain);
      if (rg && rg.hosts.length > 1) {
        setZoomFocus({ level: "root", rootDomain: effectiveZoom.rootDomain });
      } else {
        setZoomFocus({ level: "all" });
      }
    } else if (effectiveZoom.level === "root") {
      setZoomFocus({ level: "all" });
    }
  };

  const clusterTitleLabel = (c: PathCluster): string => {
    if (c.kind === "admin") return t("surface.zoneAdmin");
    if (c.kind === "auth") return t("surface.zoneAuth");
    if (c.kind === "pages") return t("surface.zonePages");
    return c.title;
  };

  const clusterIcon = (kind: PathCluster["kind"]) => {
    switch (kind) {
      case "admin":
        return <Settings2 className="h-3.5 w-3.5 text-[#7c3aed]" />;
      case "auth":
        return <KeyRound className="h-3.5 w-3.5 text-[#d97706]" />;
      case "realtime":
        return <Radio className="h-3.5 w-3.5 text-[#0d9488]" />;
      case "api":
        return <FolderTree className="h-3.5 w-3.5 text-[#3b82f6]" />;
      default:
        return <LayoutGrid className="h-3.5 w-3.5 text-muted-foreground" />;
    }
  };

  const maxClusterEps = React.useMemo(
    () => scopedData.clusters.reduce((m, c) => Math.max(m, c.endpoints.length), 1),
    [scopedData.clusters],
  );

  const canZoomOut =
    effectiveZoom.level === "cluster" ||
    effectiveZoom.level === "root" ||
    (effectiveZoom.level === "host" && totalHosts > 1);

  return (
    <div className="flex flex-1 flex-col min-h-0 overflow-hidden bg-[var(--background)]">
      {/* Sub-bar: Breadcrumb Zoom Navigation + Principal Spotlight + View/Color Switch */}
      <div className="flex shrink-0 flex-wrap items-center gap-2 border-b border-border bg-[var(--chrome)]/45 px-2.5 py-1.5">
        {!domainRailOpen && (
          <button
            type="button"
            onClick={() => setDomainRailOpen(true)}
            className="inline-flex h-6 items-center gap-1 rounded-md border border-border bg-[var(--background)] px-1.5 text-[11px] text-muted-foreground hover:text-foreground cursor-pointer"
            title="Show domain panel"
          >
            <PanelLeftOpen className="h-3.5 w-3.5" />
          </button>
        )}

        {/* Spatial Zoom Breadcrumb */}
        <nav className="flex items-center gap-1 text-[11.5px]" aria-label="Zoom navigation">
          {canZoomOut && (
            <button
              type="button"
              onClick={handleZoomOut}
              title={t("surface.zoomOut")}
              className="mr-0.5 inline-flex h-6 items-center gap-1 rounded-md border border-border bg-[var(--background)] px-1.5 text-[11px] text-muted-foreground hover:bg-accent hover:text-foreground cursor-pointer"
            >
              <ArrowLeft className="h-3 w-3" />
            </button>
          )}
          <button
            type="button"
            onClick={() => setZoomFocus({ level: "all" })}
            className={cn(
              "rounded-xs px-1.5 py-0.5 transition-colors cursor-pointer",
              effectiveZoom.level === "all"
                ? "font-semibold text-foreground"
                : "text-muted-foreground hover:bg-accent hover:text-foreground",
            )}
          >
            {t("surface.allDomains")} ({totalHosts})
          </button>

          {effectiveZoom.level !== "all" && (
            <>
              <ChevronRight className="h-3 w-3 text-muted-foreground/70" />
              <button
                type="button"
                onClick={() =>
                  setZoomFocus({ level: "root", rootDomain: effectiveZoom.rootDomain })
                }
                className={cn(
                  "rounded-xs px-1.5 py-0.5 font-mono transition-colors cursor-pointer",
                  effectiveZoom.level === "root"
                    ? "font-semibold text-foreground"
                    : "text-muted-foreground hover:bg-accent hover:text-foreground",
                )}
              >
                {effectiveZoom.rootDomain}
              </button>
            </>
          )}

          {(effectiveZoom.level === "host" || effectiveZoom.level === "cluster") &&
            effectiveZoom.host !== effectiveZoom.rootDomain && (
              <>
                <ChevronRight className="h-3 w-3 text-muted-foreground/70" />
                <button
                  type="button"
                  onClick={() =>
                    setZoomFocus({
                      level: "host",
                      rootDomain: effectiveZoom.rootDomain,
                      host: effectiveZoom.host,
                    })
                  }
                  className={cn(
                    "rounded-xs px-1.5 py-0.5 font-mono transition-colors cursor-pointer",
                    effectiveZoom.level === "host"
                      ? "font-semibold text-foreground"
                      : "text-muted-foreground hover:bg-accent hover:text-foreground",
                  )}
                >
                  {effectiveZoom.host}
                </button>
              </>
            )}

          {effectiveZoom.level === "cluster" && (
            <>
              <ChevronRight className="h-3 w-3 text-muted-foreground/70" />
              <span className="rounded-xs bg-[var(--selection-bg)] px-1.5 py-0.5 font-mono font-semibold text-[var(--selection-fg)]">
                {scopedData.clusters.find(
                  (c) =>
                    c.host === effectiveZoom.host && c.key === effectiveZoom.clusterKey,
                )?.title ?? effectiveZoom.clusterKey}
              </span>
            </>
          )}
        </nav>

        {/* Principal Spotlight Chips (when principals exist) */}
        {snapshot.principals.length > 0 && (
          <div className="flex items-center gap-1 overflow-x-auto border-l border-border pl-2">
            <span className="shrink-0 text-[10.5px] font-medium text-muted-foreground">
              {t("surface.principalSpotlight")}:
            </span>
            <button
              type="button"
              onClick={() => onSelectPrincipal(null)}
              className={cn(
                "shrink-0 rounded-full border px-2 py-0.5 text-[10.5px] transition-colors cursor-pointer",
                activePrincipalId === null
                  ? "border-[var(--brand-accent)] bg-[var(--selection-bg)] font-semibold text-[var(--selection-fg)]"
                  : "border-border bg-[var(--background)] text-muted-foreground hover:text-foreground",
              )}
            >
              {t("surface.allIdentities")}
            </button>
            {snapshot.principals.map((p) => {
              const active = activePrincipalId === p.id;
              return (
                <button
                  key={p.id}
                  type="button"
                  onClick={() => onSelectPrincipal(active ? null : p.id)}
                  className={cn(
                    "inline-flex shrink-0 items-center gap-1 rounded-full border px-2 py-0.5 text-[10.5px] transition-colors cursor-pointer",
                    active
                      ? "border-[var(--brand-accent)] bg-[var(--selection-bg)] font-semibold text-[var(--selection-fg)]"
                      : "border-border bg-[var(--background)] text-foreground hover:border-muted-foreground/50",
                  )}
                >
                  <span
                    className="h-1.5 w-1.5 rounded-full"
                    style={{
                      backgroundColor:
                        p.authKind === "anonymous"
                          ? "var(--muted-foreground)"
                          : "var(--brand-accent)",
                    }}
                  />
                  <span className="max-w-[120px] truncate">{p.label}</span>
                  <span className="font-mono text-[9.5px] text-muted-foreground tabular-nums">
                    {p.endpointCount}
                  </span>
                </button>
              );
            })}
          </div>
        )}

        {/* Right: Zoomable Map / Path Explorer toggle + Color Mode toggle */}
        <div className="ml-auto flex shrink-0 items-center gap-1.5">
          <div className="inline-flex items-center rounded-md border border-border bg-[var(--background)] p-0.5">
            <button
              type="button"
              onClick={() => onVisualModeChange("heatmap")}
              className={cn(
                "inline-flex items-center gap-1 rounded-[4px] px-2 py-0.5 text-[11px] font-medium cursor-pointer",
                visualMode === "heatmap"
                  ? "bg-[var(--selection-bg)] text-[var(--selection-fg)]"
                  : "text-muted-foreground hover:text-foreground",
              )}
            >
              <LayoutGrid className="h-3 w-3" />
              <span>{t("surface.viewHeatmap")}</span>
            </button>
            <button
              type="button"
              onClick={() => onVisualModeChange("blueprint")}
              className={cn(
                "inline-flex items-center gap-1 rounded-[4px] px-2 py-0.5 text-[11px] font-medium cursor-pointer",
                visualMode === "blueprint"
                  ? "bg-[var(--selection-bg)] text-[var(--selection-fg)]"
                  : "text-muted-foreground hover:text-foreground",
              )}
            >
              <Columns3 className="h-3 w-3" />
              <span>{t("surface.viewBlueprint")}</span>
            </button>
          </div>

          <button
            type="button"
            onClick={() =>
              onColorModeChange(colorMode === "category" ? "coverage" : "category")
            }
            className="inline-flex h-6 items-center gap-1 rounded-md border border-border bg-[var(--background)] px-2 text-[11px] font-medium text-foreground hover:bg-accent cursor-pointer"
          >
            <span
              className="h-2 w-2 rounded-full"
              style={{
                backgroundColor:
                  colorMode === "category" ? "#3b82f6" : "var(--ok-fg)",
              }}
            />
            <span>
              {colorMode === "category"
                ? t("surface.colorByCategory")
                : t("surface.colorByCoverage")}
            </span>
          </button>
        </div>
      </div>

      {/* Observed Data Flow Chain Banner for currently selected endpoint */}
      {selectedEp && (incomingFlows.length > 0 || outgoingFlows.length > 0) && (
        <div className="flex shrink-0 flex-wrap items-center gap-1.5 border-b border-border bg-[var(--selection-bg)]/50 px-3 py-1 text-[11px]">
          <span className="font-semibold text-[var(--selection-fg)]">
            {t("surface.connectedFlowTitle")}:
          </span>
          {incomingFlows.slice(0, 3).map((f) => (
            <React.Fragment key={f.id}>
              <button
                type="button"
                onClick={() => onSelectEndpoint(f.fromEndpointId)}
                className="rounded-xs border border-border bg-[var(--background)] px-1.5 py-0.5 font-mono text-[10.5px] text-foreground hover:border-[var(--brand-accent)] cursor-pointer"
              >
                {f.fromLabel.replace(`${selectedEp.host}`, "")}
              </button>
              <span
                className="rounded-xs px-1 py-0 font-mono text-[9.5px] font-bold text-white"
                style={{ backgroundColor: flowKindColor(f.valueKind) }}
              >
                {f.fieldName}
              </span>
              <ArrowRight className="h-3 w-3 text-muted-foreground" />
            </React.Fragment>
          ))}
          <span className="rounded-xs border border-[var(--brand-accent)] bg-[var(--background)] px-1.5 py-0.5 font-mono text-[10.5px] font-bold text-[var(--selection-fg)]">
            {selectedEp.method} {selectedEp.canonicalPath}
          </span>
          {outgoingFlows.slice(0, 3).map((f) => (
            <React.Fragment key={f.id}>
              <ArrowRight className="h-3 w-3 text-muted-foreground" />
              <span
                className="rounded-xs px-1 py-0 font-mono text-[9.5px] font-bold text-white"
                style={{ backgroundColor: flowKindColor(f.valueKind) }}
              >
                {f.fieldName}
              </span>
              <button
                type="button"
                onClick={() => onSelectEndpoint(f.toEndpointId)}
                className="rounded-xs border border-border bg-[var(--background)] px-1.5 py-0.5 font-mono text-[10.5px] text-foreground hover:border-[var(--brand-accent)] cursor-pointer"
              >
                {f.toLabel.replace(`${selectedEp.host}`, "")}
              </button>
            </React.Fragment>
          ))}
        </div>
      )}

      {/* Main Split: Left Domain Rail + Right Visual Workspace */}
      <div className="flex flex-1 min-h-0 overflow-hidden">
        {domainRailOpen && (
          <SurfaceDomainRail
            rootGroups={rootGroups}
            zoomFocus={effectiveZoom}
            totalEndpoints={endpoints.length}
            totalHosts={totalHosts}
            onSetZoom={setZoomFocus}
            onCollapse={() => setDomainRailOpen(false)}
          />
        )}

        {/* Right Area: Scope Stack Bar + Zoomable Treemap OR Column Path Explorer */}
        <div className="flex flex-1 flex-col min-w-0 min-h-0 overflow-hidden">
          {/* Compact Tech Stack & Method Breakdown Strip for current zoom scope */}
          {scopedData.totalEp > 0 && (
            <div className="flex shrink-0 flex-wrap items-center gap-1.5 border-b border-border bg-[var(--chrome)]/25 px-3 py-1 text-[10.5px]">
              {scopedData.protocols.map((proto) => (
                <Badge
                  key={proto}
                  variant="secondary"
                  className="h-4 px-1.5 font-mono text-[9.5px] uppercase"
                >
                  {proto}
                </Badge>
              ))}
              {scopedData.technologies.slice(0, 8).map((tech) => (
                <span
                  key={tech}
                  className="rounded-xs border border-border bg-[var(--background)] px-1.5 py-0 text-[10px] text-foreground"
                >
                  {tech}
                </span>
              ))}
              {scopedData.technologies.length > 8 && (
                <span className="text-[10px] text-muted-foreground">
                  +{scopedData.technologies.length - 8}
                </span>
              )}
              <div className="ml-auto flex items-center gap-2 font-mono text-[10px] tabular-nums">
                {Object.entries(scopedData.methodCounts)
                  .sort((a, b) => b[1] - a[1])
                  .slice(0, 6)
                  .map(([m, cnt]) => (
                    <span key={m} style={{ color: methodColor(m) }}>
                      <span className="font-semibold">{m}</span>{" "}
                      <span className="text-muted-foreground">{cnt}</span>
                    </span>
                  ))}
              </div>
            </div>
          )}

          {endpoints.length === 0 ? (
            <div className="flex flex-1 items-center justify-center p-8 text-xs text-muted-foreground">
              {t("surface.noMatchingEndpoints")}
            </div>
          ) : visualMode === "heatmap" ? (
            /* VISUAL MODE 1: 3-LEVEL ZOOMABLE SQUARIFIED TREEMAP */
            <SurfaceZoomTreemap
              rootGroups={rootGroups}
              effectiveZoom={effectiveZoom}
              colorMode={colorMode}
              selectedEndpointId={selectedEndpointId}
              activePrincipalId={activePrincipalId}
              connectedFlowMap={connectedFlowMap}
              onSetZoom={setZoomFocus}
              onSelectEndpoint={onSelectEndpoint}
              onToggleFocus={onToggleFocus}
            />
          ) : (
            /* VISUAL MODE 2: SYNCHRONIZED PATH GROUP + ENDPOINT COLUMN EXPLORER */
            <div className="flex flex-1 min-h-0 overflow-hidden">
              {/* Column 1: Path Prefix / Resource Clusters */}
              <div className="flex w-[248px] shrink-0 flex-col border-r border-border bg-[var(--chrome)]/25">
                <div className="shrink-0 border-b border-border px-2.5 py-1.5 text-[11px] font-semibold text-muted-foreground">
                  {t("surface.pathGroupsHeading", { count: scopedData.clusters.length })}
                </div>
                <div className="flex-1 min-h-0 overflow-y-auto py-1">
                  <button
                    type="button"
                    onClick={() => setExplorerClusterKey(null)}
                    className={cn(
                      "flex w-full items-center justify-between gap-2 px-2.5 py-1.5 text-left text-xs transition-colors cursor-pointer",
                      explorerClusterKey === null
                        ? "bg-[var(--selection-bg)] font-semibold text-[var(--selection-fg)]"
                        : "text-foreground hover:bg-[var(--grid-hover)]",
                    )}
                  >
                    <span className="truncate">{t("surface.allClusters")}</span>
                    <span className="shrink-0 font-mono text-[10px] text-muted-foreground tabular-nums">
                      {scopedData.totalEp}
                    </span>
                  </button>

                  {scopedData.clusters.map((c) => {
                    const active = explorerClusterKey === c.compositeKey;
                    const barPct = Math.max(
                      6,
                      Math.round((c.endpoints.length / maxClusterEps) * 100),
                    );
                    const cat = categoryAccent(
                      c.category,
                      c.unvisitedCount < c.endpoints.length,
                    );
                    return (
                      <button
                        key={c.compositeKey}
                        type="button"
                        onClick={() => setExplorerClusterKey(active ? null : c.compositeKey)}
                        className={cn(
                          "flex w-full flex-col gap-0.5 px-2.5 py-1.5 text-left transition-colors cursor-pointer",
                          active
                            ? "bg-[var(--selection-bg)] text-[var(--selection-fg)]"
                            : "hover:bg-[var(--grid-hover)]",
                        )}
                      >
                        <div className="flex items-center gap-1.5 min-w-0">
                          {clusterIcon(c.kind)}
                          <span className="min-w-0 flex-1 truncate font-mono text-[11.5px] font-medium text-foreground">
                            {clusterTitleLabel(c)}
                          </span>
                          <span className="shrink-0 font-mono text-[10px] text-muted-foreground tabular-nums">
                            {c.endpoints.length}
                          </span>
                        </div>
                        <div className="flex items-center gap-1.5 pl-5">
                          <div className="h-1 flex-1 overflow-hidden rounded-full bg-muted">
                            <div
                              className="h-full rounded-full"
                              style={{
                                width: `${barPct}%`,
                                backgroundColor: cat.bar,
                                opacity: 0.7,
                              }}
                            />
                          </div>
                          {scopedData.activeHosts.length > 1 && (
                            <span className="max-w-[82px] truncate font-mono text-[9.5px] text-muted-foreground">
                              {shortSubdomainLabel(c.host, c.rootDomain)}
                            </span>
                          )}
                          {c.totalParams > 0 && (
                            <span className="shrink-0 font-mono text-[9.5px] text-muted-foreground tabular-nums">
                              {c.totalParams}p
                            </span>
                          )}
                          {c.unvisitedCount > 0 && (
                            <span className="shrink-0 font-mono text-[9.5px] text-[var(--info-fg)] tabular-nums">
                              +{c.unvisitedCount}
                            </span>
                          )}
                        </div>
                      </button>
                    );
                  })}
                </div>
              </div>

              {/* Column 2: Canonical Endpoints List (fast, scannable, inline params) */}
              <div className="flex-1 min-w-0 min-h-0 overflow-y-auto divide-y divide-[var(--grid-line)]">
                {scopedData.visibleEndpoints.slice(0, explorerLimit).map((ep) => {
                  const isSel = selectedEndpointId === ep.id;
                  const style = endpointTileStyle(ep, colorMode);
                  const cov = coverageAccent(ep.annotation.coverageStatus);
                  const flowLink = connectedFlowMap.get(ep.id);
                  const activeCell = activePrincipalId
                    ? ep.authCells.find((c) => c.principalId === activePrincipalId)
                    : null;
                  const dimmed = Boolean(activePrincipalId && !activeCell);
                  const notable = pickNotableTraits(ep.traits)[0];

                  return (
                    <div
                      key={ep.id}
                      role="button"
                      tabIndex={0}
                      onClick={() => onSelectEndpoint(ep.id)}
                      onDoubleClick={() => onToggleFocus(ep)}
                      onKeyDown={(ev) => {
                        if (ev.key === "Enter" || ev.key === " ") {
                          ev.preventDefault();
                          onSelectEndpoint(ep.id);
                        }
                      }}
                      className={cn(
                        "flex items-center gap-2 px-3 py-1.5 text-xs transition-colors cursor-pointer",
                        isSel
                          ? "bg-[var(--selection-bg)] text-[var(--selection-fg)]"
                          : "hover:bg-[var(--grid-hover)]",
                        !ep.observed && "border-l-2 border-dashed border-[var(--info-fg)]",
                        dimmed && "opacity-30",
                      )}
                    >
                      {ep.observed && (
                        <span
                          className="h-4 w-[3px] shrink-0 rounded-full"
                          style={{ backgroundColor: style.bar }}
                        />
                      )}
                      <span
                        className="h-1.5 w-1.5 shrink-0 rounded-full"
                        style={{ backgroundColor: cov.dot }}
                        title={ep.annotation.coverageStatus}
                      />
                      <span
                        className="w-12 shrink-0 font-mono text-[10.5px] font-bold"
                        style={{ color: methodColor(ep.method) }}
                      >
                        {ep.method === "DISCOVERED" ? "HIDDEN" : ep.method.slice(0, 7)}
                      </span>

                      <div className="min-w-0 flex-1">
                        <div className="flex items-center gap-1.5 min-w-0">
                          {scopedData.activeHosts.length > 1 && (
                            <span className="shrink-0 font-mono text-[10.5px] text-muted-foreground">
                              {ep.host}
                            </span>
                          )}
                          <span
                            className="truncate font-mono text-[11.5px] text-foreground"
                            title={ep.canonicalPath}
                          >
                            {renderCanonicalPathTokens(ep.canonicalPath)}
                          </span>
                        </div>
                        {ep.params.length > 0 && (
                          <div className="mt-0.5 flex flex-wrap items-center gap-1">
                            {ep.params.slice(0, 5).map((p) => (
                              <span
                                key={`${p.location}:${p.name}`}
                                className="rounded-xs border border-border/80 bg-[var(--chrome)] px-1 py-0 font-mono text-[9.5px] text-muted-foreground"
                                title={`${p.location} · ${p.inferredType}`}
                              >
                                {p.name}
                              </span>
                            ))}
                            {ep.params.length > 5 && (
                              <span className="font-mono text-[9.5px] text-muted-foreground">
                                +{ep.params.length - 5}
                              </span>
                            )}
                          </div>
                        )}
                      </div>

                      <div className="flex shrink-0 items-center gap-1.5">
                        {flowLink && (
                          <span className="rounded-xs bg-[#d97706] px-1 py-0 font-mono text-[9.5px] font-bold text-white">
                            {flowLink.dir === "in" ? "← IN" : "OUT →"}
                          </span>
                        )}

                        {activeCell ? (
                          <span
                            className="rounded-xs px-1.5 py-0 font-mono text-[10px] font-semibold tabular-nums"
                            style={{
                              backgroundColor: activeCell.hasAuthError
                                ? "var(--warn-bg)"
                                : activeCell.has2xx
                                  ? "var(--ok-bg)"
                                  : "var(--muted)",
                              color: activeCell.hasAuthError
                                ? "var(--warn-fg)"
                                : activeCell.has2xx
                                  ? "var(--ok-fg)"
                                  : "var(--muted-foreground)",
                            }}
                          >
                            {activeCell.statuses.join("/") || "OK"}
                          </span>
                        ) : (
                          <>
                            {notable && (
                              <span
                                className={cn(
                                  "rounded-xs border px-1 py-0 font-mono text-[9.5px]",
                                  notable.key === "server_error"
                                    ? "border-[var(--warn-border)] bg-[var(--warn-bg)] text-[var(--warn-fg)]"
                                    : notable.key === "unvisited" ||
                                        notable.key === "status_diff" ||
                                        notable.key === "graphql"
                                      ? "border-[var(--info-border)] bg-[var(--info-bg)] text-[var(--info-fg)]"
                                      : "border-border bg-[var(--chrome)] text-muted-foreground",
                                )}
                                title={notable.detail}
                              >
                                {traitShortLabel(notable)}
                              </span>
                            )}
                            {ep.statuses.length > 0 && (
                              <span className="font-mono text-[10px] text-muted-foreground tabular-nums">
                                {ep.statuses.slice(0, 2).join("/")}
                              </span>
                            )}
                          </>
                        )}

                        {ep.annotation.hypotheses.length > 0 && (
                          <span className="inline-flex items-center gap-0.5 rounded-xs bg-[var(--info-bg)] px-1 py-0 text-[9.5px] font-semibold text-[var(--info-fg)]">
                            <Bot className="h-2.5 w-2.5" />
                            {ep.annotation.hypotheses.length}
                          </span>
                        )}

                        {ep.annotation.humanPriority && (
                          <Star className="h-3 w-3 fill-[#d97706] text-[#d97706]" />
                        )}

                        {ep.observed && (
                          <span className="font-mono text-[10px] text-muted-foreground tabular-nums">
                            ×{ep.requestCount}
                          </span>
                        )}
                      </div>
                    </div>
                  );
                })}

                {scopedData.visibleEndpoints.length > explorerLimit && (
                  <button
                    type="button"
                    onClick={() => setExplorerLimit((n) => n + 150)}
                    className="w-full bg-[var(--chrome)]/40 py-2 text-center text-xs font-medium text-muted-foreground hover:bg-accent hover:text-foreground cursor-pointer"
                  >
                    {t("surface.showMoreInZone", {
                      count: scopedData.visibleEndpoints.length - explorerLimit,
                    })}
                  </button>
                )}
              </div>
            </div>
          )}
        </div>
      </div>
    </div>
  );
});

// ---- Main AttackSurfaceView Component ----

export function AttackSurfaceView({
  entries,
  makeContextActions,
}: AttackSurfaceViewProps) {
  const { t } = useI18n();
  const [snapshot, setSnapshot] = React.useState<AttackSurfaceSnapshotDto | null>(null);
  const [loading, setLoading] = React.useState(false);
  const [lens, setLens] = React.useState<SurfaceLens>("map");

  // Structural filters (100% factual — zero risk scoring)
  const [search, setSearch] = React.useState("");
  const [hideStatic, setHideStatic] = React.useState(true);
  const [inScopeOnly, setInScopeOnly] = React.useState(false);
  const [focusedOnly, setFocusedOnly] = React.useState(false);
  const [unvisitedOnly, setUnvisitedOnly] = React.useState(false);
  const [structFilter, setStructFilter] = React.useState<StructFilter>("all");
  const [protocolFilter, setProtocolFilter] = React.useState<"all" | SurfaceProtocol>("all");
  const [activePrincipalId, setActivePrincipalId] = React.useState<string | null>(null);
  const [visualMode, setVisualMode] = React.useState<MapVisualMode>("heatmap");
  const [colorMode, setColorMode] = React.useState<MapColorMode>("category");
  const [flowKindFilter, setFlowKindFilter] = React.useState<string>("all");

  // Selected endpoint & live dossier
  const [selectedEndpointId, setSelectedEndpointId] = React.useState<string | null>(null);
  const [dossier, setDossier] = React.useState<SurfaceEndpointDossierDto | null>(null);
  const [notesDraft, setNotesDraft] = React.useState("");
  const [hypOpen, setHypOpen] = React.useState(false);
  const [hypTitle, setHypTitle] = React.useState("");
  const [hypCategory, setHypCategory] = React.useState("AuthZ");
  const [hypSeverity, setHypSeverity] = React.useState<SurfaceRiskLevel>("info");
  const [hypDetail, setHypDetail] = React.useState("");

  // Principal inline rename state
  const [renamingPrincipalId, setRenamingPrincipalId] = React.useState<string | null>(null);
  const [renameDraft, setRenameDraft] = React.useState("");

  // Clipboard feedback
  const [copiedBrief, setCopiedBrief] = React.useState(false);
  const [copiedDossier, setCopiedDossier] = React.useState(false);

  const entriesById = React.useMemo(() => {
    const m = new Map<number, HttpEntry>();
    for (const e of entries) m.set(e.id, e);
    return m;
  }, [entries]);

  const hostTechByHost = React.useMemo(() => {
    const m = new Map<string, string[]>();
    if (snapshot) {
      for (const h of snapshot.hosts) {
        m.set(h.host, h.technologies);
      }
    }
    return m;
  }, [snapshot]);

  const inFlightRef = React.useRef(false);
  const pendingReloadRef = React.useRef(false);

  const loadSnapshot = React.useCallback(async () => {
    if (inFlightRef.current) {
      pendingReloadRef.current = true;
      return;
    }
    inFlightRef.current = true;
    setLoading(true);
    try {
      const snap = await backend.attackSurfaceSnapshot();
      setSnapshot(snap);
    } catch {
      // ignore transient startup errors
    } finally {
      inFlightRef.current = false;
      setLoading(false);
      if (pendingReloadRef.current) {
        pendingReloadRef.current = false;
        window.setTimeout(() => {
          void loadSnapshot();
        }, 250);
      }
    }
  }, []);

  // Refresh snapshot when traffic count changes (450ms debounce to coalesce bursts)
  React.useEffect(() => {
    const delay = snapshot === null ? 0 : 450;
    const timer = window.setTimeout(() => {
      void loadSnapshot();
    }, delay);
    return () => window.clearTimeout(timer);
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [entries.length, loadSnapshot]);

  React.useEffect(() => {
    let unlisten: (() => void) | null = null;
    void listenEvent("attack-surface-updated", () => {
      void loadSnapshot();
    }).then((fn) => {
      unlisten = fn;
    });
    return () => {
      unlisten?.();
    };
  }, [loadSnapshot]);

  // Load detailed dossier whenever selected endpoint or snapshot version changes
  React.useEffect(() => {
    if (!selectedEndpointId) {
      setDossier(null);
      return;
    }
    let cancelled = false;
    void backend
      .attackSurfaceDossier(selectedEndpointId)
      .then((d) => {
        if (!cancelled) {
          setDossier(d);
          setNotesDraft(d.endpoint.annotation.notes || "");
        }
      })
      .catch(() => {
        if (!cancelled) setDossier(null);
      });
    return () => {
      cancelled = true;
    };
  }, [selectedEndpointId, snapshot?.version]);

  const filteredEndpoints = React.useMemo(() => {
    if (!snapshot) return [];
    const q = search.trim().toLowerCase();
    return snapshot.endpoints.filter((ep) => {
      if (hideStatic && ep.isStatic) return false;
      if (inScopeOnly && !ep.inScope) return false;
      if (focusedOnly && !ep.annotation.humanPriority) return false;
      if (unvisitedOnly && ep.observed) return false;
      if (protocolFilter !== "all" && ep.protocol !== protocolFilter) return false;
      if (structFilter === "params" && ep.params.length === 0) return false;
      if (structFilter === "mutating" && !ep.isMutating) return false;
      if (structFilter === "diff" && !ep.statusDiffSummary) return false;
      if (lens !== "map" && activePrincipalId && !ep.principalIds.includes(activePrincipalId)) {
        return false;
      }
      if (q) {
        const techs = hostTechByHost.get(ep.host) ?? [];
        const hit =
          ep.host.toLowerCase().includes(q) ||
          ep.canonicalPath.toLowerCase().includes(q) ||
          ep.method.toLowerCase().includes(q) ||
          ep.annotation.notes.toLowerCase().includes(q) ||
          ep.params.some((p) => p.name.toLowerCase().includes(q)) ||
          ep.responseFields.some((f) => f.toLowerCase().includes(q)) ||
          ep.traits.some(
            (tr) =>
              tr.key.toLowerCase().includes(q) || tr.label.toLowerCase().includes(q),
          ) ||
          techs.some((tech) => tech.toLowerCase().includes(q)) ||
          ep.annotation.customTags.some((tg) => tg.toLowerCase().includes(q));
        if (!hit) return false;
      }
      return true;
    });
  }, [
    snapshot,
    search,
    hideStatic,
    inScopeOnly,
    focusedOnly,
    unvisitedOnly,
    structFilter,
    protocolFilter,
    activePrincipalId,
    lens,
    hostTechByHost,
  ]);

  const handleToggleFocus = React.useCallback(
    async (ep: SurfaceEndpointDto) => {
      await backend.attackSurfaceAnnotate({
        endpointId: ep.id,
        humanPriority: !ep.annotation.humanPriority,
        author: "human",
      });
      await loadSnapshot();
    },
    [loadSnapshot],
  );

  const handleSelectEndpointCb = React.useCallback((id: string) => {
    setSelectedEndpointId(id);
  }, []);

  const handleSelectPrincipalCb = React.useCallback((pid: string | null) => {
    setActivePrincipalId(pid);
  }, []);

  const handleChangeCoverage = async (
    endpointId: string,
    status: SurfaceCoverageStatus,
  ) => {
    await backend.attackSurfaceAnnotate({
      endpointId,
      coverageStatus: status,
      author: "human",
    });
    await loadSnapshot();
  };

  const handleSaveNotes = async () => {
    if (!selectedEndpointId) return;
    await backend.attackSurfaceAnnotate({
      endpointId: selectedEndpointId,
      notes: notesDraft,
      author: "human",
    });
    await loadSnapshot();
  };

  const handleAddHypothesis = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!selectedEndpointId || !hypTitle.trim()) return;
    await backend.attackSurfaceAnnotate({
      endpointId: selectedEndpointId,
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
  };

  const handleUpdateHypothesisStatus = async (
    hypId: string,
    status: "open" | "confirmed" | "rejected",
  ) => {
    if (!selectedEndpointId) return;
    await backend.attackSurfaceAnnotate({
      endpointId: selectedEndpointId,
      updateHypothesisStatus: { id: hypId, status },
      author: "human",
    });
    await loadSnapshot();
  };

  const handleDeleteHypothesis = async (hypId: string) => {
    if (!selectedEndpointId) return;
    await backend.attackSurfaceAnnotate({
      endpointId: selectedEndpointId,
      removeHypothesisId: hypId,
      author: "human",
    });
    await loadSnapshot();
  };

  const handleRenamePrincipal = async (principalId: string) => {
    await backend.attackSurfaceRenamePrincipal(principalId, renameDraft);
    setRenamingPrincipalId(null);
    await loadSnapshot();
  };

  const handleTogglePin = async (ep: SurfaceEndpointDto) => {
    const rawPath = ep.rawPathsSample[0];
    if (!rawPath) return;
    const pinKey = `${ep.host}|${ep.method}|${rawPath}`;
    const alreadyPinned = Boolean(
      snapshot?.pinnedPaths.includes(pinKey) || snapshot?.pinnedPaths.includes(rawPath),
    );
    await backend.attackSurfaceTogglePin(pinKey, !alreadyPinned);
    await loadSnapshot();
  };

  const handleCopyAiBrief = async () => {
    const brief = await backend.attackSurfaceAiExport({ inScopeOnly });
    await navigator.clipboard?.writeText(JSON.stringify(brief, null, 2));
    setCopiedBrief(true);
    window.setTimeout(() => setCopiedBrief(false), 2000);
  };

  const handleCopyDossierJson = async () => {
    if (!dossier) return;
    await navigator.clipboard?.writeText(JSON.stringify(dossier, null, 2));
    setCopiedDossier(true);
    window.setTimeout(() => setCopiedDossier(false), 2000);
  };

  const coverageLabel = (st: SurfaceCoverageStatus): string => {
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
  };

  const reviewedCount = snapshot
    ? snapshot.coverage.safe + snapshot.coverage.vulnerable + snapshot.coverage.ignored
    : 0;
  const unvisitedTotal = snapshot
    ? snapshot.endpoints.filter((e) => !e.observed && !e.isStatic).length
    : 0;

  const isEmpty =
    !snapshot ||
    (snapshot.endpoints.length === 0 &&
      snapshot.totalHttpEntries === 0 &&
      snapshot.totalTcpPackets === 0 &&
      snapshot.totalWsFrames === 0);

  const visibleFlows = React.useMemo(() => {
    if (!snapshot) return [];
    if (flowKindFilter === "all") return snapshot.dataFlows;
    return snapshot.dataFlows.filter((f) => f.valueKind === flowKindFilter);
  }, [snapshot, flowKindFilter]);

  return (
    <div className="flex flex-1 flex-col min-h-0 overflow-hidden bg-[var(--background)]">
      {/* Top Toolbar: Lenses + Structural Filters + AI JSON Export */}
      <div className="flex shrink-0 flex-wrap items-center gap-2 border-b border-border bg-[var(--chrome)]/60 px-3 py-1.5">
        {/* 4 Lenses */}
        <div
          role="tablist"
          aria-label="Attack surface visual lenses"
          className="inline-flex items-center rounded-md border border-border bg-[var(--background)] p-0.5"
        >
          {(
            [
              { id: "map", label: t("surface.lensMap"), icon: Network },
              { id: "endpoints", label: t("surface.lensEndpoints"), icon: Table2 },
              { id: "auth", label: t("surface.lensAuthMatrix"), icon: Users },
              { id: "flows", label: t("surface.lensFlows"), icon: Waypoints },
            ] as const
          ).map(({ id, label, icon: Icon }) => (
            <button
              key={id}
              type="button"
              role="tab"
              aria-selected={lens === id}
              onClick={() => setLens(id)}
              className={cn(
                "inline-flex items-center gap-1.5 rounded-[5px] px-2.5 py-1 text-xs font-medium transition-colors cursor-pointer",
                lens === id
                  ? "bg-[var(--selection-bg)] text-[var(--selection-fg)]"
                  : "text-muted-foreground hover:text-foreground",
              )}
            >
              <Icon className="h-3.5 w-3.5" />
              <span>{label}</span>
              {id === "auth" && (snapshot?.statusDiffs.length ?? 0) > 0 && (
                <span className="rounded-full bg-[var(--info-bg)] px-1.5 text-[10px] font-semibold text-[var(--info-fg)] tabular-nums">
                  {snapshot?.statusDiffs.length}
                </span>
              )}
              {id === "flows" && (snapshot?.dataFlows.length ?? 0) > 0 && (
                <span className="text-[10px] text-muted-foreground tabular-nums">
                  {snapshot?.dataFlows.length}
                </span>
              )}
            </button>
          ))}
        </div>

        {/* Search input */}
        <div className="relative min-w-[190px] flex-1 max-w-xs">
          <Input
            type="search"
            value={search}
            onChange={(e) => setSearch(e.target.value)}
            placeholder={t("surface.searchPlaceholder")}
            aria-label={t("surface.searchPlaceholder")}
            className="h-7 pr-7 text-xs"
          />
          <Search className="pointer-events-none absolute right-2 top-1.5 h-3.5 w-3.5 text-muted-foreground" />
        </div>

        {/* Pure Structural Filter & Protocol selectors */}
        <Select
          value={structFilter}
          onValueChange={(v) => setStructFilter(v as StructFilter)}
        >
          <SelectTrigger className="h-7 w-[132px] text-xs">
            <SelectValue />
          </SelectTrigger>
          <SelectContent>
            <SelectItem value="all">{t("surface.allTraits")}</SelectItem>
            <SelectItem value="params">{t("surface.hasParams")}</SelectItem>
            <SelectItem value="mutating">{t("surface.mutatingOnly")}</SelectItem>
            <SelectItem value="diff">{t("surface.statusDiffOnly")}</SelectItem>
          </SelectContent>
        </Select>

        <Select
          value={protocolFilter}
          onValueChange={(v) => setProtocolFilter(v as typeof protocolFilter)}
        >
          <SelectTrigger className="h-7 w-[112px] text-xs">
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

        {/* Compact toggle chips */}
        <button
          type="button"
          onClick={() => setFocusedOnly((v) => !v)}
          className={cn(
            "inline-flex h-7 items-center gap-1 rounded-md border px-2 text-xs transition-colors cursor-pointer",
            focusedOnly
              ? "border-[var(--warn-border)] bg-[var(--warn-bg)] text-[var(--warn-fg)] font-medium"
              : "border-border bg-transparent text-muted-foreground hover:text-foreground",
          )}
        >
          <Star className="h-3 w-3" />
          <span>{t("surface.focusedOnly")}</span>
        </button>

        <button
          type="button"
          onClick={() => setUnvisitedOnly((v) => !v)}
          className={cn(
            "inline-flex h-7 items-center gap-1 rounded-md border px-2 text-xs transition-colors cursor-pointer",
            unvisitedOnly
              ? "border-[var(--info-border)] bg-[var(--info-bg)] text-[var(--info-fg)] font-medium"
              : "border-border bg-transparent text-muted-foreground hover:text-foreground",
          )}
        >
          <EyeOff className="h-3 w-3" />
          <span>{t("surface.unvisitedOnly")}</span>
        </button>

        <label className="inline-flex items-center gap-1.5 text-xs text-muted-foreground cursor-pointer select-none">
          <Switch checked={hideStatic} onCheckedChange={setHideStatic} />
          <span>{t("surface.hideStatic")}</span>
        </label>

        <label className="inline-flex items-center gap-1.5 text-xs text-muted-foreground cursor-pointer select-none">
          <Switch checked={inScopeOnly} onCheckedChange={setInScopeOnly} />
          <span>{t("surface.inScopeOnly")}</span>
        </label>

        {/* Right actions: Copy AI JSON + Refresh */}
        <div className="ml-auto flex items-center gap-1.5">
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
              <Bot className="h-3.5 w-3.5 text-[var(--brand-accent)]" />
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
      </div>

      {/* Slim Single-Line Live Telemetry Ribbon (pure counts) */}
      {snapshot && !isEmpty && (
        <div className="flex shrink-0 flex-wrap items-center gap-x-4 gap-y-1 border-b border-border bg-[var(--chrome)]/30 px-3 py-1 text-[11px] text-muted-foreground">
          <span className="tabular-nums font-medium text-foreground">
            {t("surface.hostsCount", { count: snapshot.hosts.length })}
          </span>
          <span className="tabular-nums">
            {t("surface.endpointsCount", { count: filteredEndpoints.length })}
          </span>
          {unvisitedTotal > 0 && (
            <span className="inline-flex items-center gap-1 text-[var(--info-fg)] tabular-nums">
              <Sparkles className="h-3 w-3" />
              {t("surface.unvisitedCount", { count: unvisitedTotal })}
            </span>
          )}
          <span className="tabular-nums">
            {t("surface.principalsCount", { count: snapshot.principals.length })}
          </span>
          <span className="tabular-nums">
            {t("surface.flowsCount", { count: snapshot.dataFlows.length })}
          </span>
          {snapshot.statusDiffs.length > 0 && (
            <button
              type="button"
              onClick={() => setLens("auth")}
              className="inline-flex items-center gap-1 font-medium text-[var(--info-fg)] hover:underline cursor-pointer tabular-nums"
            >
              <span>≠</span>
              {t("surface.statusDiffsCount", { count: snapshot.statusDiffs.length })}
            </button>
          )}
          {activePrincipalId && (
            <button
              type="button"
              onClick={() => setActivePrincipalId(null)}
              className="inline-flex items-center gap-1 rounded-sm bg-[var(--selection-bg)] px-1.5 py-0.5 text-[var(--selection-fg)] cursor-pointer"
            >
              <User className="h-3 w-3" />
              <span>
                {snapshot.principals.find((p) => p.id === activePrincipalId)?.label ??
                  activePrincipalId}
              </span>
              <X className="h-3 w-3" />
            </button>
          )}
          <span className="ml-auto inline-flex items-center gap-1.5 tabular-nums">
            <CheckCircle2 className="h-3 w-3 text-[var(--ok-fg)]" />
            <span>
              {t("surface.coverageProgress", {
                done: reviewedCount,
                total: snapshot.coverage.total,
              })}
            </span>
            {snapshot.coverage.vulnerable > 0 && (
              <Badge
                variant="outline"
                className="h-4 border-[var(--err-border)] bg-[var(--err-bg)] px-1.5 text-[10px] text-[var(--err-fg)]"
              >
                {snapshot.coverage.vulnerable} vuln
              </Badge>
            )}
          </span>
        </div>
      )}

      {/* Main Content Area: Empty State OR Centerpiece Lens + Right Endpoint Dossier Rail */}
      {isEmpty ? (
        <div className="flex flex-1 flex-col items-center justify-center gap-3 p-8 text-center">
          <div className="flex h-12 w-12 items-center justify-center rounded-xl border border-border bg-secondary text-foreground">
            <Crosshair className="h-5 w-5 text-[var(--brand-accent)]" />
          </div>
          <h2 className="text-sm font-semibold text-foreground">
            {t("surface.emptyTitle")}
          </h2>
          <p className="max-w-lg text-xs leading-relaxed text-muted-foreground">
            {t("surface.emptyDesc")}
          </p>
        </div>
      ) : (
        <ResizablePanelGroup direction="horizontal" className="flex-1 min-h-0">
          {/* Left / Main Visual Lens Pane */}
          <ResizablePanel defaultSize={selectedEndpointId ? 68 : 100} minSize={42}>
            <div className="flex h-full flex-col min-h-0 overflow-hidden">
              {/* LENS 1: SCALABLE MULTI-DOMAIN ZOOMABLE ATLAS & PATH EXPLORER */}
              {lens === "map" && snapshot && (
                <SurfaceVisualAtlas
                  snapshot={snapshot}
                  endpoints={filteredEndpoints}
                  selectedEndpointId={selectedEndpointId}
                  activePrincipalId={activePrincipalId}
                  visualMode={visualMode}
                  colorMode={colorMode}
                  onVisualModeChange={setVisualMode}
                  onColorModeChange={setColorMode}
                  onSelectEndpoint={handleSelectEndpointCb}
                  onSelectPrincipal={handleSelectPrincipalCb}
                  onToggleFocus={handleToggleFocus}
                />
              )}

              {/* LENS 2: CANONICAL ENDPOINTS PRECISION TABLE */}
              {lens === "endpoints" && (
                <div className="flex-1 min-h-0 overflow-auto">
                  <table className="w-full border-collapse text-left text-xs">
                    <thead className="sticky top-0 z-10 border-b border-border bg-[var(--grid-header)] text-[11px] font-medium text-[var(--grid-header-fg)]">
                      <tr>
                        <th className="w-8 px-2 py-1.5 text-center">★</th>
                        <th className="w-16 px-2 py-1.5">Proto</th>
                        <th className="w-20 px-2 py-1.5">Method</th>
                        <th className="px-2 py-1.5">Canonical Endpoint</th>
                        <th className="w-52 px-2 py-1.5">Parameters</th>
                        <th className="w-36 px-2 py-1.5">Structure</th>
                        <th className="w-14 px-2 py-1.5 text-right">Hits</th>
                        <th className="w-20 px-2 py-1.5">Status</th>
                        <th className="w-28 px-2 py-1.5">Coverage</th>
                      </tr>
                    </thead>
                    <tbody className="divide-y divide-[var(--grid-line)]">
                      {filteredEndpoints.map((ep) => {
                        const isSel = selectedEndpointId === ep.id;
                        const cov = coverageAccent(ep.annotation.coverageStatus);
                        const notableTraits = pickNotableTraits(ep.traits).slice(0, 2);
                        return (
                          <tr
                            key={ep.id}
                            onClick={() => setSelectedEndpointId(ep.id)}
                            className={cn(
                              "cursor-pointer transition-colors",
                              isSel
                                ? "bg-[var(--selection-bg)] text-[var(--selection-fg)]"
                                : "hover:bg-[var(--grid-hover)]",
                            )}
                          >
                            <td
                              className="px-2 py-1.5 text-center"
                              onClick={(ev) => {
                                ev.stopPropagation();
                                void handleToggleFocus(ep);
                              }}
                            >
                              <Star
                                className={cn(
                                  "mx-auto h-3.5 w-3.5 transition-colors",
                                  ep.annotation.humanPriority
                                    ? "fill-[#d97706] text-[#d97706]"
                                    : "text-muted-foreground/40 hover:text-muted-foreground",
                                )}
                              />
                            </td>
                            <td className="px-2 py-1.5 font-mono text-[11px] uppercase text-muted-foreground">
                              {ep.protocol}
                            </td>
                            <td
                              className="px-2 py-1.5 font-mono text-[11px] font-semibold"
                              style={{ color: methodColor(ep.method) }}
                            >
                              {ep.method}
                            </td>
                            <td className="px-2 py-1.5">
                              <div className="flex items-center gap-1.5">
                                <span className="font-mono text-[11px] text-muted-foreground">
                                  {ep.host}
                                </span>
                                <span className="font-mono text-xs text-foreground">
                                  {renderCanonicalPathTokens(ep.canonicalPath)}
                                </span>
                                {!ep.observed && (
                                  <Badge
                                    variant="outline"
                                    className="h-4 border-dashed px-1 text-[10px] text-muted-foreground"
                                  >
                                    {t("surface.unvisitedBadge")}
                                  </Badge>
                                )}
                                {ep.annotation.hypotheses.length > 0 && (
                                  <Badge
                                    variant="outline"
                                    className="h-4 gap-0.5 border-[var(--info-border)] bg-[var(--info-bg)] px-1 text-[10px] text-[var(--info-fg)]"
                                  >
                                    <Bot className="h-2.5 w-2.5" />
                                    {ep.annotation.hypotheses.length}
                                  </Badge>
                                )}
                              </div>
                            </td>
                            <td className="px-2 py-1.5">
                              {ep.params.length > 0 ? (
                                <div className="flex flex-wrap items-center gap-1">
                                  {ep.params.slice(0, 3).map((p) => (
                                    <span
                                      key={`${p.location}:${p.name}`}
                                      className="rounded-xs border border-border bg-[var(--chrome)] px-1 py-0 font-mono text-[10px] text-foreground"
                                      title={`${p.location} · ${p.inferredType}`}
                                    >
                                      {p.name}
                                    </span>
                                  ))}
                                  {ep.params.length > 3 && (
                                    <span className="font-mono text-[10px] text-muted-foreground">
                                      +{ep.params.length - 3}
                                    </span>
                                  )}
                                </div>
                              ) : (
                                <span className="text-[10px] text-muted-foreground">—</span>
                              )}
                            </td>
                            <td className="px-2 py-1.5">
                              <div className="flex flex-wrap gap-1">
                                {notableTraits.map((tr) => (
                                  <span
                                    key={tr.key}
                                    title={tr.detail}
                                    className="rounded-[3px] border border-border bg-[var(--chrome)] px-1 py-0 font-mono text-[10px] text-muted-foreground"
                                  >
                                    {traitShortLabel(tr)}
                                  </span>
                                ))}
                                {notableTraits.length === 0 && (
                                  <span className="font-mono text-[10px] text-muted-foreground">
                                    {ep.mimeTypes[0] || ep.category}
                                  </span>
                                )}
                              </div>
                            </td>
                            <td className="px-2 py-1.5 text-right font-mono tabular-nums text-muted-foreground">
                              {ep.observed ? ep.requestCount : "—"}
                            </td>
                            <td className="px-2 py-1.5 font-mono text-[11px] tabular-nums text-muted-foreground">
                              {ep.statuses.slice(0, 3).join(", ") || "—"}
                            </td>
                            <td className="px-2 py-1.5">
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
                </div>
              )}

              {/* LENS 3: AUTH MATRIX (Principal x Canonical Endpoint, purely observational) */}
              {lens === "auth" && snapshot && (
                <div className="flex flex-1 flex-col min-h-0 overflow-hidden">
                  {snapshot.statusDiffs.length > 0 && (
                    <div className="flex shrink-0 flex-col gap-1 border-b border-[var(--info-border)] bg-[var(--info-bg)] px-3 py-2 text-xs">
                      <div className="flex items-center gap-1.5 font-semibold text-[var(--info-fg)]">
                        <span>≠</span>
                        <span>
                          {t("surface.statusDiffBanner", {
                            count: snapshot.statusDiffs.length,
                          })}
                        </span>
                      </div>
                      <div className="flex flex-wrap gap-1.5">
                        {snapshot.statusDiffs.slice(0, 8).map((d) => (
                          <button
                            key={d.endpointId}
                            type="button"
                            onClick={() => setSelectedEndpointId(d.endpointId)}
                            title={d.summary}
                            className="rounded-sm border border-[var(--info-border)] bg-[var(--background)]/85 px-2 py-0.5 font-mono text-[11px] text-foreground hover:bg-[var(--background)] cursor-pointer"
                          >
                            {d.method} {d.canonicalPath}
                          </button>
                        ))}
                      </div>
                    </div>
                  )}

                  {snapshot.principals.length === 0 ? (
                    <div className="flex flex-1 items-center justify-center p-8 text-xs text-muted-foreground">
                      {t("surface.noAuthData")}
                    </div>
                  ) : (
                    <div className="flex-1 min-h-0 overflow-auto">
                      <table className="w-full border-collapse text-left text-xs">
                        <thead className="sticky top-0 z-10 border-b border-border bg-[var(--grid-header)] text-[11px]">
                          <tr>
                            <th className="min-w-[280px] border-r border-[var(--grid-col-line)] px-3 py-2 font-medium text-[var(--grid-header-fg)]">
                              Canonical Endpoint
                            </th>
                            {snapshot.principals.map((p) => (
                              <th
                                key={p.id}
                                className="min-w-[148px] border-r border-[var(--grid-col-line)] px-2.5 py-2 font-medium text-foreground"
                              >
                                {renamingPrincipalId === p.id ? (
                                  <form
                                    className="flex items-center gap-1"
                                    onSubmit={(ev) => {
                                      ev.preventDefault();
                                      void handleRenamePrincipal(p.id);
                                    }}
                                  >
                                    <Input
                                      autoFocus
                                      value={renameDraft}
                                      onChange={(e) => setRenameDraft(e.target.value)}
                                      placeholder={t("surface.principalNamePlaceholder")}
                                      className="h-6 text-[11px]"
                                    />
                                    <Button type="submit" size="icon-xs" variant="ghost">
                                      <Check className="h-3 w-3" />
                                    </Button>
                                    <Button
                                      type="button"
                                      size="icon-xs"
                                      variant="ghost"
                                      onClick={() => setRenamingPrincipalId(null)}
                                    >
                                      <X className="h-3 w-3" />
                                    </Button>
                                  </form>
                                ) : (
                                  <div className="flex items-start justify-between gap-1">
                                    <div className="min-w-0">
                                      <div
                                        className="truncate font-semibold text-foreground"
                                        title={p.label}
                                      >
                                        {p.label}
                                      </div>
                                      <div className="truncate text-[10px] font-normal text-muted-foreground">
                                        {p.authKind} · {p.requestCount} req
                                      </div>
                                    </div>
                                    <button
                                      type="button"
                                      title={t("surface.renamePrincipal")}
                                      onClick={() => {
                                        setRenamingPrincipalId(p.id);
                                        setRenameDraft(p.label);
                                      }}
                                      className="shrink-0 rounded-xs p-0.5 text-muted-foreground hover:bg-accent hover:text-foreground cursor-pointer"
                                    >
                                      <Pencil className="h-3 w-3" />
                                    </button>
                                  </div>
                                )}
                              </th>
                            ))}
                          </tr>
                        </thead>
                        <tbody className="divide-y divide-[var(--grid-line)]">
                          {filteredEndpoints
                            .filter((ep) => ep.observed && ep.authCells.length > 0)
                            .map((ep) => {
                              const cellByPrincipal = new Map(
                                ep.authCells.map((c) => [c.principalId, c]),
                              );
                              const isSel = selectedEndpointId === ep.id;
                              return (
                                <tr
                                  key={ep.id}
                                  onClick={() => setSelectedEndpointId(ep.id)}
                                  className={cn(
                                    "cursor-pointer",
                                    isSel
                                      ? "bg-[var(--selection-bg)]"
                                      : "hover:bg-[var(--grid-hover)]",
                                  )}
                                >
                                  <td className="border-r border-[var(--grid-col-line)] px-3 py-1.5">
                                    <div className="flex items-center gap-1.5">
                                      <span
                                        className="font-mono text-[11px] font-bold"
                                        style={{ color: methodColor(ep.method) }}
                                      >
                                        {ep.method}
                                      </span>
                                      <span className="truncate font-mono text-xs">
                                        {renderCanonicalPathTokens(ep.canonicalPath)}
                                      </span>
                                      {ep.statusDiffSummary && (
                                        <span
                                          title={ep.statusDiffSummary}
                                          className="ml-auto shrink-0 rounded-xs bg-[var(--info-bg)] px-1 py-0 font-mono text-[10px] font-semibold text-[var(--info-fg)]"
                                        >
                                          ≠
                                        </span>
                                      )}
                                    </div>
                                    <div className="text-[10px] text-muted-foreground">
                                      {ep.host}
                                    </div>
                                  </td>
                                  {snapshot.principals.map((p) => {
                                    const cell = cellByPrincipal.get(p.id);
                                    if (!cell) {
                                      return (
                                        <td
                                          key={p.id}
                                          className="border-r border-[var(--grid-col-line)] px-2.5 py-1.5 text-center font-mono text-[11px] text-muted-foreground/40"
                                        >
                                          —
                                        </td>
                                      );
                                    }
                                    const tone = cell.hasAuthError
                                      ? { bg: "var(--warn-bg)", fg: "var(--warn-fg)" }
                                      : cell.has2xx
                                        ? { bg: "var(--ok-bg)", fg: "var(--ok-fg)" }
                                        : { bg: "var(--muted)", fg: "var(--foreground)" };
                                    return (
                                      <td
                                        key={p.id}
                                        className="border-r border-[var(--grid-col-line)] px-2.5 py-1.5"
                                        style={{ backgroundColor: tone.bg, color: tone.fg }}
                                      >
                                        <div className="flex items-center justify-between font-mono text-[11px] font-semibold tabular-nums">
                                          <span>{cell.statuses.join("/") || "OK"}</span>
                                          <span className="text-[10px] font-normal opacity-80">
                                            ×{cell.requestCount}
                                          </span>
                                        </div>
                                        <div className="font-mono text-[10px] opacity-75 tabular-nums">
                                          ~{cell.avgLength} B
                                        </div>
                                      </td>
                                    );
                                  })}
                                </tr>
                              );
                            })}
                        </tbody>
                      </table>
                    </div>
                  )}
                </div>
              )}

              {/* LENS 4: PRODUCER -> CONSUMER DATA FLOWS */}
              {lens === "flows" && snapshot && (
                <div className="flex flex-1 flex-col min-h-0 overflow-hidden">
                  <div className="flex shrink-0 items-center gap-1.5 border-b border-border bg-[var(--chrome)]/40 px-3 py-1.5">
                    {["all", "jwt", "cookie", "csrf", "entity_id", "token"].map((k) => (
                      <button
                        key={k}
                        type="button"
                        onClick={() => setFlowKindFilter(k)}
                        className={cn(
                          "rounded-md border px-2 py-0.5 text-[11px] font-medium transition-colors cursor-pointer",
                          flowKindFilter === k
                            ? "border-[var(--brand-accent)] bg-[var(--selection-bg)] text-[var(--selection-fg)]"
                            : "border-border text-muted-foreground hover:text-foreground",
                        )}
                      >
                        {k === "all" ? "All" : k.toUpperCase()}
                      </button>
                    ))}
                  </div>

                  {visibleFlows.length === 0 ? (
                    <div className="flex flex-1 items-center justify-center p-8 text-xs text-muted-foreground">
                      {t("surface.noFlowsData")}
                    </div>
                  ) : (
                    <div className="flex-1 min-h-0 overflow-auto divide-y divide-[var(--grid-line)]">
                      {visibleFlows.map((flow) => (
                        <div
                          key={flow.id}
                          className="flex flex-wrap items-center gap-2 px-3 py-2 text-xs hover:bg-[var(--grid-hover)]"
                        >
                          <button
                            type="button"
                            onClick={() => setSelectedEndpointId(flow.fromEndpointId)}
                            className="rounded-sm border border-border bg-[var(--card)] px-2 py-1 font-mono text-[11px] text-foreground hover:border-[var(--brand-accent)] cursor-pointer"
                          >
                            {flow.fromLabel}
                          </button>

                          <div className="flex items-center gap-1.5 px-1">
                            <span
                              className="rounded-[3px] px-1.5 py-0.5 font-mono text-[10px] font-bold text-white"
                              style={{ backgroundColor: flowKindColor(flow.valueKind) }}
                            >
                              {flow.valueKind.toUpperCase()}
                            </span>
                            <span className="font-mono text-[11px] font-semibold text-foreground">
                              {flow.fieldName}
                            </span>
                            <span className="text-[10px] text-muted-foreground">
                              ({flow.sourceLocation} → {flow.sinkLocation})
                            </span>
                            <ArrowRight className="h-3.5 w-3.5 text-muted-foreground" />
                          </div>

                          <button
                            type="button"
                            onClick={() => setSelectedEndpointId(flow.toEndpointId)}
                            className="rounded-sm border border-border bg-[var(--card)] px-2 py-1 font-mono text-[11px] text-foreground hover:border-[var(--brand-accent)] cursor-pointer"
                          >
                            {flow.toLabel}
                          </button>

                          <span className="ml-auto font-mono text-[10px] text-muted-foreground tabular-nums">
                            {flow.sampleRedacted} · ×{flow.count}
                          </span>
                        </div>
                      ))}
                    </div>
                  )}
                </div>
              )}
            </div>
          </ResizablePanel>

          {/* Right Pane: Endpoint Structural Dossier Rail (100% Factual + Shared Human/AI Notes) */}
          {selectedEndpointId && (
            <>
              <ResizableHandle />
              <ResizablePanel defaultSize={32} minSize={24} maxSize={50}>
                <div className="flex h-full flex-col min-h-0 overflow-hidden border-l border-border bg-[var(--chrome)]/30">
                  {!dossier ? (
                    <div className="flex flex-1 items-center justify-center p-6 text-xs text-muted-foreground">
                      {t("surface.dossierSelectHint")}
                    </div>
                  ) : (
                    <>
                      {/* Dossier Header */}
                      <div className="shrink-0 space-y-2 border-b border-border bg-[var(--chrome)]/70 p-3">
                        <div className="flex items-start justify-between gap-2">
                          <div className="min-w-0 space-y-0.5">
                            <div className="flex flex-wrap items-center gap-1.5">
                              <Badge
                                variant="outline"
                                className="h-4 px-1.5 font-mono text-[10px] uppercase"
                              >
                                {dossier.endpoint.protocol}
                              </Badge>
                              <span
                                className="font-mono text-xs font-bold"
                                style={{ color: methodColor(dossier.endpoint.method) }}
                              >
                                {dossier.endpoint.method}
                              </span>
                              <Badge variant="secondary" className="h-4 px-1.5 text-[10px]">
                                {categoryAccent(
                                  dossier.endpoint.category,
                                  dossier.endpoint.observed,
                                ).label}
                              </Badge>
                              {dossier.endpoint.codecAlgorithm && (
                                <Badge variant="secondary" className="h-4 px-1.5 text-[10px]">
                                  {dossier.endpoint.codecAlgorithm}
                                </Badge>
                              )}
                            </div>
                            <div className="break-all font-mono text-xs font-semibold text-foreground">
                              {renderCanonicalPathTokens(dossier.endpoint.canonicalPath)}
                            </div>
                            <div className="flex items-center gap-1.5 text-[11px] text-muted-foreground">
                              {dossier.endpoint.secure ? (
                                <Lock className="h-3 w-3 text-[var(--ok-fg)]" />
                              ) : (
                                <LockOpen className="h-3 w-3 text-[var(--warn-fg)]" />
                              )}
                              <span className="font-mono">{dossier.endpoint.host}</span>
                              <span>·</span>
                              <span className="font-mono text-[10px]">
                                {dossier.endpoint.id}
                              </span>
                            </div>
                          </div>

                          <Button
                            type="button"
                            variant="ghost"
                            size="icon-xs"
                            onClick={() => setSelectedEndpointId(null)}
                          >
                            <X className="h-3.5 w-3.5" />
                          </Button>
                        </div>

                        {/* Star + Coverage Status + Pin */}
                        <div className="flex flex-wrap items-center gap-1.5">
                          <Button
                            type="button"
                            size="xs"
                            variant={
                              dossier.endpoint.annotation.humanPriority
                                ? "default"
                                : "outline"
                            }
                            onClick={() => void handleToggleFocus(dossier.endpoint)}
                            className="gap-1"
                          >
                            <Star
                              className={cn(
                                "h-3 w-3",
                                dossier.endpoint.annotation.humanPriority && "fill-current",
                              )}
                            />
                            <span>
                              {dossier.endpoint.annotation.humanPriority
                                ? t("surface.unfocusStar")
                                : t("surface.focusStar")}
                            </span>
                          </Button>

                          <Select
                            value={dossier.endpoint.annotation.coverageStatus}
                            onValueChange={(v) =>
                              void handleChangeCoverage(
                                dossier.endpoint.id,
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

                          {dossier.endpoint.protocol === "http" &&
                            dossier.endpoint.rawPathsSample[0] && (
                              <Button
                                type="button"
                                size="xs"
                                variant="ghost"
                                onClick={() => void handleTogglePin(dossier.endpoint)}
                                title={t("surface.pinLiteralPath")}
                              >
                                {snapshot?.pinnedPaths.some((p) =>
                                  p.endsWith(dossier.endpoint.rawPathsSample[0]),
                                ) ? (
                                  <PinOff className="h-3.5 w-3.5" />
                                ) : (
                                  <Pin className="h-3.5 w-3.5" />
                                )}
                              </Button>
                            )}
                        </div>

                        {/* Action Strip: Repeater / Intruder / Copy Endpoint JSON */}
                        <div className="flex flex-wrap items-center gap-1.5">
                          {dossier.endpoint.protocol === "http" && (
                            <>
                              <Button
                                type="button"
                                size="xs"
                                variant="outline"
                                className="gap-1"
                                onClick={() => {
                                  const synthetic = makeSyntheticEntryForEndpoint(
                                    dossier.endpoint,
                                    entriesById,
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
                                    dossier.endpoint,
                                    entriesById,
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
                            onClick={() => void handleCopyDossierJson()}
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

                      {/* Dossier Body: 100% Pure Structural Facts + User/AI Shared Notes */}
                      <div className="flex-1 min-h-0 overflow-y-auto divide-y divide-border text-xs">
                        {/* 1. Host Tech Stack + Observed Path Samples + Observed Structural Traits */}
                        {(dossier.hostTechnologies.length > 0 ||
                          dossier.endpoint.rawPathsSample.length > 0 ||
                          dossier.endpoint.traits.length > 0) && (
                          <section className="space-y-2.5 p-3">
                            {dossier.hostTechnologies.length > 0 && (
                              <div className="space-y-1">
                                <h3 className="text-[11px] font-semibold text-foreground">
                                  {t("surface.hostStack")}
                                </h3>
                                <div className="flex flex-wrap gap-1">
                                  {dossier.hostTechnologies.map((tech) => (
                                    <span
                                      key={tech}
                                      className="rounded-xs border border-border bg-[var(--background)] px-1.5 py-0.5 text-[10.5px] text-foreground"
                                    >
                                      {tech}
                                    </span>
                                  ))}
                                </div>
                              </div>
                            )}

                            {dossier.endpoint.rawPathsSample.length > 0 && (
                              <div className="space-y-1">
                                <h3 className="text-[11px] font-semibold text-foreground">
                                  {t("surface.observedPaths")}
                                </h3>
                                <div className="space-y-0.5 rounded-md border border-border bg-[var(--background)] p-1.5 font-mono text-[10.5px] text-muted-foreground">
                                  {dossier.endpoint.rawPathsSample.map((raw) => (
                                    <div key={raw} className="truncate" title={raw}>
                                      {raw}
                                    </div>
                                  ))}
                                </div>
                              </div>
                            )}

                            {dossier.endpoint.traits.length > 0 && (
                              <div className="space-y-1">
                                <h3 className="text-[11px] font-semibold text-foreground">
                                  {t("surface.traitsHeading")}
                                </h3>
                                <div className="flex flex-wrap gap-1">
                                  {dossier.endpoint.traits.map((tr) => (
                                    <span
                                      key={tr.key}
                                      title={tr.detail}
                                      className="rounded-xs border border-border bg-[var(--background)] px-1.5 py-0.5 text-[10.5px] text-foreground"
                                    >
                                      {tr.label}
                                      {tr.detail && (
                                        <span className="ml-1 text-[10px] text-muted-foreground">
                                          · {tr.detail}
                                        </span>
                                      )}
                                    </span>
                                  ))}
                                </div>
                              </div>
                            )}
                          </section>
                        )}

                        {/* 2. Input Parameters & Response Fields */}
                        {(dossier.endpoint.params.length > 0 ||
                          dossier.endpoint.responseFields.length > 0) && (
                          <section className="space-y-2 p-3">
                            {dossier.endpoint.params.length > 0 && (
                              <div className="space-y-1">
                                <h3 className="text-[11px] font-semibold text-foreground">
                                  {t("surface.inputSchema")} ({dossier.endpoint.params.length})
                                </h3>
                                <div className="divide-y divide-[var(--grid-line)] rounded-md border border-border bg-[var(--background)]">
                                  {dossier.endpoint.params.map((p) => (
                                    <div
                                      key={`${p.location}:${p.name}`}
                                      className="flex flex-col gap-0.5 px-2 py-1.5"
                                    >
                                      <div className="flex items-center gap-1.5">
                                        <span className="rounded-xs bg-muted px-1 py-0 font-mono text-[10px] text-muted-foreground">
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
                                </div>
                              </div>
                            )}

                            {dossier.endpoint.responseFields.length > 0 && (
                              <div className="space-y-1">
                                <h4 className="text-[11px] font-semibold text-foreground">
                                  {t("surface.responseFields")}
                                </h4>
                                <div className="flex flex-wrap gap-1">
                                  {dossier.endpoint.responseFields.slice(0, 24).map((f) => (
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
                        {dossier.endpoint.authCells.length > 0 && (
                          <section className="space-y-1.5 p-3">
                            <h3 className="text-[11px] font-semibold text-foreground">
                              {t("surface.authBehavior")}
                            </h3>
                            {dossier.endpoint.statusDiffSummary && (
                              <div className="rounded-md border border-[var(--info-border)] bg-[var(--info-bg)] px-2 py-1 text-[10.5px] text-[var(--info-fg)]">
                                {dossier.endpoint.statusDiffSummary}
                              </div>
                            )}
                            <div className="space-y-1">
                              {dossier.endpoint.authCells.map((c) => (
                                <div
                                  key={c.principalId}
                                  className="flex items-center justify-between gap-2 rounded-md border border-border bg-[var(--background)] px-2 py-1"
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

                        {/* 4. Observed Data Lineage */}
                        {(dossier.incomingFlows.length > 0 ||
                          dossier.outgoingFlows.length > 0) && (
                          <section className="space-y-1.5 p-3">
                            <h3 className="text-[11px] font-semibold text-foreground">
                              {t("surface.dataLineage")}
                            </h3>
                            <div className="space-y-1">
                              {dossier.incomingFlows.map((f) => (
                                <button
                                  key={f.id}
                                  type="button"
                                  onClick={() => setSelectedEndpointId(f.fromEndpointId)}
                                  className="flex w-full items-center gap-1.5 rounded-md border border-border bg-[var(--background)] px-2 py-1 text-left hover:border-[var(--brand-accent)] cursor-pointer"
                                >
                                  <span className="text-[10px] font-semibold text-muted-foreground">
                                    IN
                                  </span>
                                  <span className="truncate font-mono text-[10.5px] text-foreground">
                                    {f.fromLabel}
                                  </span>
                                  <span
                                    className="ml-auto shrink-0 font-mono text-[10px] font-semibold"
                                    style={{ color: flowKindColor(f.valueKind) }}
                                  >
                                    {f.fieldName}
                                  </span>
                                </button>
                              ))}
                              {dossier.outgoingFlows.map((f) => (
                                <button
                                  key={f.id}
                                  type="button"
                                  onClick={() => setSelectedEndpointId(f.toEndpointId)}
                                  className="flex w-full items-center gap-1.5 rounded-md border border-border bg-[var(--background)] px-2 py-1 text-left hover:border-[var(--brand-accent)] cursor-pointer"
                                >
                                  <span className="text-[10px] font-semibold text-[var(--brand-accent)]">
                                    OUT
                                  </span>
                                  <span className="truncate font-mono text-[10.5px] text-foreground">
                                    {f.toLabel}
                                  </span>
                                  <span
                                    className="ml-auto shrink-0 font-mono text-[10px] font-semibold"
                                    style={{ color: flowKindColor(f.valueKind) }}
                                  >
                                    {f.fieldName}
                                  </span>
                                </button>
                              ))}
                            </div>
                          </section>
                        )}

                        {/* 5. Human + AI Collaborative Notes & Findings (explicitly authored only) */}
                        <section className="space-y-2 p-3">
                          <div className="flex items-center justify-between">
                            <h3 className="text-[11px] font-semibold text-foreground">
                              {t("surface.hypotheses")} (
                              {dossier.endpoint.annotation.hypotheses.length})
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
                              onSubmit={(e) => void handleAddHypothesis(e)}
                              className="space-y-1.5 rounded-md border border-border bg-[var(--background)] p-2"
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
                                  onValueChange={(v) =>
                                    setHypSeverity(v as SurfaceRiskLevel)
                                  }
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

                          {dossier.endpoint.annotation.hypotheses.map((h) => (
                            <div
                              key={h.id}
                              className="space-y-1 rounded-md border border-border bg-[var(--background)] p-2"
                            >
                              <div className="flex items-start justify-between gap-1.5">
                                <div className="flex items-center gap-1.5">
                                  {h.author === "ai" ? (
                                    <Bot className="h-3.5 w-3.5 shrink-0 text-[var(--brand-accent)]" />
                                  ) : (
                                    <User className="h-3.5 w-3.5 shrink-0 text-muted-foreground" />
                                  )}
                                  <span className="font-semibold text-foreground">
                                    {h.title}
                                  </span>
                                </div>
                                <button
                                  type="button"
                                  onClick={() => void handleDeleteHypothesis(h.id)}
                                  className="text-muted-foreground hover:text-[var(--err-fg)] cursor-pointer"
                                >
                                  <Trash2 className="h-3 w-3" />
                                </button>
                              </div>
                              {h.detail && (
                                <p className="text-[11px] text-muted-foreground">
                                  {h.detail}
                                </p>
                              )}
                              <div className="flex items-center gap-1.5 pt-0.5">
                                <Badge variant="secondary" className="h-4 px-1.5 text-[10px]">
                                  {h.category}
                                </Badge>
                                <div className="ml-auto inline-flex rounded-sm border border-border">
                                  {(["open", "confirmed", "rejected"] as const).map((st) => (
                                    <button
                                      key={st}
                                      type="button"
                                      onClick={() =>
                                        void handleUpdateHypothesisStatus(h.id, st)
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
                          ))}

                          {/* Shared Analyst/AI Notes */}
                          <div className="space-y-1 pt-1">
                            <textarea
                              value={notesDraft}
                              onChange={(e) => setNotesDraft(e.target.value)}
                              placeholder={t("surface.notesPlaceholder")}
                              rows={2}
                              className="w-full rounded-md border border-input bg-[var(--background)] px-2 py-1.5 text-xs text-foreground outline-none focus:border-[var(--ring)]"
                            />
                            <div className="flex items-center justify-between text-[10px] text-muted-foreground">
                              <span>
                                {dossier.endpoint.annotation.updatedBy
                                  ? `Updated by ${dossier.endpoint.annotation.updatedBy} · ${dossier.endpoint.annotation.updatedAt}`
                                  : ""}
                              </span>
                              <Button
                                type="button"
                                size="xs"
                                variant="outline"
                                onClick={() => void handleSaveNotes()}
                                className="h-6 px-2 text-[11px]"
                              >
                                {t("surface.saveNotes")}
                              </Button>
                            </div>
                          </div>
                        </section>

                        {/* 6. Referenced In (Passive Discovery Source) & Sibling Endpoints */}
                        {(dossier.endpoint.discoveredFrom.length > 0 ||
                          dossier.relatedEndpoints.length > 0) && (
                          <section className="space-y-2 p-3">
                            {dossier.endpoint.discoveredFrom.length > 0 && (
                              <div className="space-y-1">
                                <h4 className="text-[11px] font-semibold text-foreground">
                                  {t("surface.discoveredFrom")}
                                </h4>
                                <div className="space-y-0.5 font-mono text-[10.5px] text-muted-foreground">
                                  {dossier.endpoint.discoveredFrom.map((src) => (
                                    <div key={src} className="truncate">
                                      {src}
                                    </div>
                                  ))}
                                </div>
                              </div>
                            )}

                            {dossier.relatedEndpoints.length > 0 && (
                              <div className="space-y-1">
                                <h4 className="text-[11px] font-semibold text-foreground">
                                  {t("surface.relatedEndpoints")}
                                </h4>
                                <div className="flex flex-wrap gap-1">
                                  {dossier.relatedEndpoints.map((rel) => (
                                    <button
                                      key={rel.id}
                                      type="button"
                                      onClick={() => setSelectedEndpointId(rel.id)}
                                      className="inline-flex items-center gap-1 rounded-sm border border-border bg-[var(--background)] px-1.5 py-0.5 font-mono text-[10.5px] hover:border-[var(--brand-accent)] cursor-pointer"
                                    >
                                      <span
                                        className="font-bold"
                                        style={{ color: methodColor(rel.method) }}
                                      >
                                        {rel.method}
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
                  )}
                </div>
              </ResizablePanel>
            </>
          )}
        </ResizablePanelGroup>
      )}
    </div>
  );
}
