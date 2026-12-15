import * as React from "react";
import {
  AlertTriangle,
  ArrowRight,
  Bot,
  Check,
  CheckCircle2,
  Copy,
  Crosshair,
  EyeOff,
  KeyRound,
  LayoutGrid,
  Lock,
  LockOpen,
  Network,
  Pencil,
  Pin,
  PinOff,
  Plus,
  Radio,
  RefreshCw,
  Search,
  Send,
  Shield,
  ShieldAlert,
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
  SurfaceCoverageStatus,
  SurfaceDataFlowDto,
  SurfaceEndpointDossierDto,
  SurfaceEndpointDto,
  SurfaceProtocol,
  SurfaceRiskLevel,
} from "@/bridge/types";

export interface AttackSurfaceViewProps {
  entries: HttpEntry[];
  makeContextActions: (entry: HttpEntry) => MessageContextActions;
}

type SurfaceLens = "map" | "endpoints" | "auth" | "flows";

const COVERAGE_STATUSES: SurfaceCoverageStatus[] = [
  "untested",
  "in_progress",
  "needs_review",
  "vulnerable",
  "safe",
  "ignored",
];

function methodColor(method: string): string {
  const u = method.toUpperCase();
  if (u === "GET") return "var(--method-get-fg)";
  if (u === "POST") return "var(--method-post-fg)";
  if (u === "PUT" || u === "PATCH") return "var(--method-put-fg)";
  if (u === "DELETE") return "var(--method-delete-fg)";
  if (u === "DISCOVERED") return "var(--muted-foreground)";
  return "var(--info-fg)";
}

function riskAccent(level: SurfaceRiskLevel): { fg: string; bg: string; border: string } {
  if (level === "high") {
    return { fg: "var(--err-fg)", bg: "var(--err-bg)", border: "var(--err-border)" };
  }
  if (level === "medium") {
    return { fg: "var(--warn-fg)", bg: "var(--warn-bg)", border: "var(--warn-border)" };
  }
  if (level === "low") {
    return { fg: "var(--info-fg)", bg: "var(--info-bg)", border: "var(--info-border)" };
  }
  return { fg: "var(--muted-foreground)", bg: "var(--muted)", border: "var(--border)" };
}

function coverageAccent(status: SurfaceCoverageStatus): { fg: string; bg: string; dot: string } {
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

function flowKindColor(kind: string): string {
  switch (kind) {
    case "jwt":
      return "#d97706";
    case "cookie":
      return "#0284c7";
    case "csrf":
      return "#7c3aed";
    case "entity_id":
      return "#dc2626";
    default:
      return "#059669";
  }
}

function shortRiskTag(tag: string): string {
  switch (tag) {
    case "IDOR_CANDIDATE":
      return "IDOR";
    case "BROKEN_ACCESS_HINT":
      return "AUTHZ";
    case "AUTH_SENSITIVE":
      return "AUTH";
    case "ADMIN_SURFACE":
      return "ADMIN";
    case "SSRF_REDIRECT":
      return "SSRF";
    case "FILE_OP":
      return "FILE";
    case "INJECTION_SINK":
      return "INJ";
    case "MASS_ASSIGNMENT":
      return "MASS-ASSIGN";
    case "ENCRYPTED_PAYLOAD":
      return "ENC";
    case "SENSITIVE_LEAK":
      return "LEAK";
    case "UNVISITED_DISCOVERED":
      return "UNVISITED";
    case "RACE_CANDIDATE":
      return "RACE";
    case "CSRF_CANDIDATE":
      return "CSRF";
    case "CORS_MISCONFIG":
      return "CORS";
    case "UNENCRYPTED_TRANSPORT":
      return "CLEARTEXT";
    default:
      return tag;
  }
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
  const probePath = ep.rawPathsSample[0] || ep.canonicalPath.replace(/\{int\}/g, "1").replace(/\{uuid\}/g, "00000000-0000-0000-0000-000000000000");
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
    notes: ep.annotation.notes || (ep.observed ? "" : `Passively discovered from ${ep.discoveredFrom.join(", ")}`),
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

// ---- Semantic Zone Grouping & Squarified Treemap Layout ----

type MapVisualMode = "blueprint" | "heatmap";
type MapColorMode = "risk" | "coverage";

interface SemanticZone {
  id: string;
  host: string;
  title: string;
  kind: "admin" | "auth" | "realtime" | "api" | "pages";
  endpoints: SurfaceEndpointDto[];
  highRiskCount: number;
  unvisitedCount: number;
  anomalyCount: number;
  maxRiskScore: number;
  totalWeight: number;
}

function deriveResourceZone(ep: SurfaceEndpointDto): {
  key: string;
  title: string;
  kind: SemanticZone["kind"];
} {
  if (ep.protocol !== "http") {
    return { key: "realtime", title: "Realtime & Binary", kind: "realtime" };
  }
  if (ep.category === "admin") {
    return { key: "admin", title: "Admin & Internal", kind: "admin" };
  }
  if (ep.category === "auth") {
    return { key: "auth", title: "Auth & Session", kind: "auth" };
  }
  const basePath = ep.canonicalPath.split("#")[0] || "/";
  if (basePath.toLowerCase().includes("graphql")) {
    return { key: "api:/graphql", title: "/graphql", kind: "api" };
  }
  const segs = basePath.split("/").filter(Boolean);
  if (segs.length === 0) {
    return { key: "pages", title: "Pages & Misc", kind: "pages" };
  }
  // Skip prefix namespace segments like api, v1, v2, rest, rpc to find the domain resource
  let idx = 0;
  const prefixParts: string[] = [];
  while (
    idx < segs.length - 1 &&
    /^(api|v\d+|rest|rpc|public|private|internal|app)$/i.test(segs[idx])
  ) {
    prefixParts.push(segs[idx]);
    idx += 1;
  }
  const resource = segs[idx];
  if (!resource || resource.startsWith("{")) {
    return { key: "pages", title: "Pages & Misc", kind: "pages" };
  }
  if (ep.category === "page" && !ep.isMutating && ep.params.length === 0 && prefixParts.length === 0) {
    return { key: "pages", title: "Pages & Misc", kind: "pages" };
  }
  const label = `/${[...prefixParts, resource].join("/")}`;
  return { key: `api:${label.toLowerCase()}`, title: label, kind: "api" };
}

function endpointWeight(ep: SurfaceEndpointDto): number {
  return Math.max(
    14,
    ep.riskScore +
      ep.params.length * 4 +
      Math.round(Math.log2(ep.requestCount + 1) * 7) +
      (ep.annotation.humanPriority ? 26 : 0) +
      (ep.authAnomaly ? 28 : 0) +
      (!ep.observed ? 14 : 0),
  );
}

function buildZonesForHost(host: string, eps: SurfaceEndpointDto[]): SemanticZone[] {
  const map = new Map<string, SemanticZone>();
  for (const ep of eps) {
    const z = deriveResourceZone(ep);
    const id = `${host}::${z.key}`;
    let zone = map.get(id);
    if (!zone) {
      zone = {
        id,
        host,
        title: z.title,
        kind: z.kind,
        endpoints: [],
        highRiskCount: 0,
        unvisitedCount: 0,
        anomalyCount: 0,
        maxRiskScore: 0,
        totalWeight: 0,
      };
      map.set(id, zone);
    }
    zone.endpoints.push(ep);
    if (ep.riskLevel === "high") zone.highRiskCount += 1;
    if (!ep.observed) zone.unvisitedCount += 1;
    if (ep.authAnomaly) zone.anomalyCount += 1;
    zone.maxRiskScore = Math.max(zone.maxRiskScore, ep.riskScore);
    zone.totalWeight += endpointWeight(ep);
  }

  // Roll tiny low-risk single-endpoint API zones into Pages & Misc only when there are many zones
  const rawZones = [...map.values()];
  if (rawZones.length > 9) {
    const pagesId = `${host}::pages`;
    let pagesZone = map.get(pagesId);
    for (const z of rawZones) {
      if (
        z.kind === "api" &&
        z.endpoints.length === 1 &&
        z.highRiskCount === 0 &&
        z.unvisitedCount === 0 &&
        !z.endpoints[0].annotation.humanPriority
      ) {
        if (!pagesZone) {
          pagesZone = {
            id: pagesId,
            host,
            title: "Pages & Misc",
            kind: "pages",
            endpoints: [],
            highRiskCount: 0,
            unvisitedCount: 0,
            anomalyCount: 0,
            maxRiskScore: 0,
            totalWeight: 0,
          };
          map.set(pagesId, pagesZone);
        }
        pagesZone.endpoints.push(z.endpoints[0]);
        pagesZone.maxRiskScore = Math.max(pagesZone.maxRiskScore, z.maxRiskScore);
        pagesZone.totalWeight += z.totalWeight;
        map.delete(z.id);
      }
    }
  }

  const kindOrder: Record<SemanticZone["kind"], number> = {
    admin: 0,
    auth: 1,
    api: 2,
    realtime: 3,
    pages: 4,
  };
  return [...map.values()].sort((a, b) => {
    if (a.anomalyCount !== b.anomalyCount) return b.anomalyCount - a.anomalyCount;
    if (a.highRiskCount !== b.highRiskCount) return b.highRiskCount - a.highRiskCount;
    if (kindOrder[a.kind] !== kindOrder[b.kind]) return kindOrder[a.kind] - kindOrder[b.kind];
    if (a.maxRiskScore !== b.maxRiskScore) return b.maxRiskScore - a.maxRiskScore;
    return b.endpoints.length - a.endpoints.length;
  });
}

// Bruls-Huizing-van Wijk Squarified Treemap layout (produces crisp near-square tiles)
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

function tileVisualStyle(
  ep: SurfaceEndpointDto,
  colorMode: MapColorMode,
): { bg: string; border: string; fg: string; bar: string } {
  if (colorMode === "coverage") {
    switch (ep.annotation.coverageStatus) {
      case "vulnerable":
        return { bg: "var(--err-bg)", border: "var(--err-border)", fg: "var(--err-fg)", bar: "var(--err-fg)" };
      case "needs_review":
        return { bg: "var(--warn-bg)", border: "var(--warn-border)", fg: "var(--warn-fg)", bar: "var(--warn-fg)" };
      case "in_progress":
        return { bg: "var(--info-bg)", border: "var(--info-border)", fg: "var(--info-fg)", bar: "var(--info-fg)" };
      case "safe":
        return { bg: "var(--ok-bg)", border: "var(--ok-border)", fg: "var(--ok-fg)", bar: "var(--ok-fg)" };
      case "ignored":
        return { bg: "var(--muted)", border: "var(--border)", fg: "var(--muted-foreground)", bar: "var(--muted-foreground)" };
      default:
        return { bg: "var(--card)", border: "var(--border)", fg: "var(--foreground)", bar: "var(--border)" };
    }
  }
  if (!ep.observed) {
    return {
      bg: "var(--info-bg)",
      border: "var(--info-border)",
      fg: "var(--info-fg)",
      bar: "var(--info-fg)",
    };
  }
  if (ep.riskLevel === "high") {
    return { bg: "var(--err-bg)", border: "var(--err-border)", fg: "var(--err-fg)", bar: "var(--err-fg)" };
  }
  if (ep.riskLevel === "medium") {
    return { bg: "var(--warn-bg)", border: "var(--warn-border)", fg: "var(--warn-fg)", bar: "var(--warn-fg)" };
  }
  if (ep.riskLevel === "low") {
    return { bg: "var(--info-bg)", border: "var(--info-border)", fg: "var(--info-fg)", bar: "var(--info-fg)" };
  }
  return { bg: "var(--card)", border: "var(--border)", fg: "var(--muted-foreground)", bar: "var(--border)" };
}

// ---- Proportional Squarified Risk / Coverage Heatmap ----

interface SurfaceRiskHeatmapProps {
  zones: SemanticZone[];
  colorMode: MapColorMode;
  selectedEndpointId: string | null;
  activePrincipalId: string | null;
  connectedFlowMap: Map<string, { dir: "in" | "out"; field: string }>;
  onSelectEndpoint: (id: string) => void;
  onToggleFocus: (ep: SurfaceEndpointDto) => void;
}

const SurfaceRiskHeatmap = React.memo(function SurfaceRiskHeatmap({
  zones,
  colorMode,
  selectedEndpointId,
  activePrincipalId,
  connectedFlowMap,
  onSelectEndpoint,
  onToggleFocus,
}: SurfaceRiskHeatmapProps) {
  const containerRef = React.useRef<HTMLDivElement | null>(null);
  const [box, setBox] = React.useState({ w: 960, h: 560 });
  const [hovered, setHovered] = React.useState<{
    ep: SurfaceEndpointDto;
    x: number;
    y: number;
  } | null>(null);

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

  const layout = React.useMemo(() => {
    const pad = 12;
    const innerW = Math.max(200, box.w - pad * 2);
    const innerH = Math.max(200, box.h - pad * 2);
    const zoneRects = squarifyLayout(
      zones.map((z) => ({ weight: z.totalWeight, data: z })),
      pad,
      pad,
      innerW,
      innerH,
    );
    return zoneRects.map((zr) => {
      const headerH = zr.h >= 72 && zr.w >= 110 ? 22 : 0;
      const gap = 3;
      const tiles = squarifyLayout(
        zr.data.endpoints.map((ep) => ({ weight: endpointWeight(ep), data: ep })),
        zr.x + gap,
        zr.y + headerH + gap,
        Math.max(0, zr.w - gap * 2),
        Math.max(0, zr.h - headerH - gap * 2),
      );
      return { zoneRect: zr, headerH, tiles };
    });
  }, [zones, box.w, box.h]);

  return (
    <div
      ref={containerRef}
      className="relative flex-1 min-h-0 w-full overflow-hidden bg-[var(--background)] select-none"
      onMouseLeave={() => setHovered(null)}
    >
      {layout.map(({ zoneRect, headerH, tiles }) => (
        <div
          key={zoneRect.data.id}
          style={{
            left: zoneRect.x,
            top: zoneRect.y,
            width: Math.max(0, zoneRect.w - 4),
            height: Math.max(0, zoneRect.h - 4),
          }}
          className="absolute overflow-hidden rounded-md border border-border bg-[var(--chrome)]/50"
        >
          {headerH > 0 && (
            <div className="flex h-[22px] items-center justify-between gap-1 border-b border-border/70 bg-[var(--chrome)] px-2 text-[10.5px]">
              <span className="truncate font-semibold text-foreground">
                {zoneRect.data.title}
              </span>
              <span className="shrink-0 font-mono text-[10px] text-muted-foreground tabular-nums">
                {zoneRect.data.host.split(":")[0]} · {zoneRect.data.endpoints.length}
              </span>
            </div>
          )}
          {tiles.map((tile) => {
            const ep = tile.data;
            const style = tileVisualStyle(ep, colorMode);
            const isSel = selectedEndpointId === ep.id;
            const flowLink = connectedFlowMap.get(ep.id);
            const activeCell = activePrincipalId
              ? ep.authCells.find((c) => c.principalId === activePrincipalId)
              : null;
            const dimmed = Boolean(activePrincipalId && !activeCell);
            const showPath = tile.w >= 96 && tile.h >= 34;
            const showMeta = tile.w >= 132 && tile.h >= 54;
            const relX = tile.x - zoneRect.x;
            const relY = tile.y - zoneRect.y;

            return (
              <button
                key={ep.id}
                type="button"
                onClick={() => onSelectEndpoint(ep.id)}
                onDoubleClick={() => onToggleFocus(ep)}
                onMouseEnter={(e) => {
                  const cr = containerRef.current?.getBoundingClientRect();
                  if (cr) {
                    setHovered({
                      ep,
                      x: Math.min(cr.width - 280, Math.max(12, e.clientX - cr.left + 14)),
                      y: Math.min(cr.height - 140, Math.max(12, e.clientY - cr.top + 14)),
                    });
                  }
                }}
                style={{
                  left: relX,
                  top: relY,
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
                    {showMeta && (
                      <div className="flex items-center justify-between gap-1 text-[9.5px]">
                        <span className="truncate font-semibold" style={{ color: style.fg }}>
                          {ep.authAnomaly
                            ? "AUTHZ!"
                            : ep.riskSignals[0]
                              ? shortRiskTag(ep.riskSignals[0].tag)
                              : ep.observed
                                ? `×${ep.requestCount}`
                                : "UNVISITED"}
                        </span>
                        <span className="shrink-0 font-mono text-muted-foreground tabular-nums">
                          {activeCell
                            ? activeCell.statuses.join("/")
                            : flowLink
                              ? flowLink.dir === "in"
                                ? "← IN"
                                : "OUT →"
                              : ep.annotation.hypotheses.length > 0
                                ? `AI:${ep.annotation.hypotheses.length}`
                                : ep.statuses[0] ?? ""}
                        </span>
                      </div>
                    )}
                  </>
                ) : (
                  <span
                    className="h-full w-full block rounded-[2px]"
                    style={{ backgroundColor: style.bar, opacity: 0.35 }}
                  />
                )}
              </button>
            );
          })}
        </div>
      ))}

      {/* Crisp Hover Tooltip */}
      {hovered && (
        <div
          style={{ left: hovered.x, top: hovered.y }}
          className="pointer-events-none absolute z-30 w-[268px] rounded-md border border-border bg-[var(--popover)] p-2.5 text-xs shadow-md"
        >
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
          {hovered.ep.riskSignals.length > 0 && (
            <div className="mt-1.5 flex flex-wrap gap-1">
              {hovered.ep.riskSignals.slice(0, 4).map((s) => (
                <span
                  key={s.tag}
                  className="rounded-xs border px-1 py-0 text-[9.5px] font-semibold"
                  style={{
                    color: riskAccent(s.severity).fg,
                    backgroundColor: riskAccent(s.severity).bg,
                    borderColor: riskAccent(s.severity).border,
                  }}
                >
                  {shortRiskTag(s.tag)}
                </span>
              ))}
            </div>
          )}
          <div className="mt-1.5 flex items-center justify-between text-[10px] text-muted-foreground">
            <span>{hovered.ep.params.length} params · {hovered.ep.authCells.length} principals</span>
            <span>score {hovered.ep.riskScore}</span>
          </div>
        </div>
      )}
    </div>
  );
});

// ---- Main Visual Atlas (Zone Blueprint + Risk/Coverage Heatmap + Identity Lens) ----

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
  const [expandedZones, setExpandedZones] = React.useState<Record<string, boolean>>({});

  // Build host -> semantic capability zones cleanly
  const hostSections = React.useMemo(() => {
    const byHost = new Map<string, SurfaceEndpointDto[]>();
    for (const ep of endpoints) {
      const list = byHost.get(ep.host) ?? [];
      list.push(ep);
      byHost.set(ep.host, list);
    }
    return snapshot.hosts
      .filter((h) => byHost.has(h.host))
      .map((host) => {
        const eps = byHost.get(host.host) ?? [];
        const zones = buildZonesForHost(host.host, eps);
        const high = eps.filter((e) => e.riskLevel === "high").length;
        const med = eps.filter((e) => e.riskLevel === "medium").length;
        const unv = eps.filter((e) => !e.observed).length;
        const other = Math.max(0, eps.length - high - med - unv);
        return { host, eps, zones, high, med, unv, other };
      });
  }, [snapshot.hosts, endpoints]);

  const allZones = React.useMemo(
    () => hostSections.flatMap((s) => s.zones),
    [hostSections],
  );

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

  const zoneTitleLabel = (z: SemanticZone): string => {
    if (z.kind === "admin") return t("surface.zoneAdmin");
    if (z.kind === "auth") return t("surface.zoneAuth");
    if (z.kind === "realtime") return t("surface.zoneRealtime");
    if (z.kind === "pages") return t("surface.zonePages");
    return z.title;
  };

  const zoneIcon = (kind: SemanticZone["kind"]) => {
    switch (kind) {
      case "admin":
        return <ShieldAlert className="h-3.5 w-3.5 text-[var(--err-fg)]" />;
      case "auth":
        return <KeyRound className="h-3.5 w-3.5 text-[var(--warn-fg)]" />;
      case "realtime":
        return <Radio className="h-3.5 w-3.5 text-[var(--info-fg)]" />;
      case "api":
        return <Shield className="h-3.5 w-3.5 text-[var(--brand-accent)]" />;
      default:
        return <LayoutGrid className="h-3.5 w-3.5 text-muted-foreground" />;
    }
  };

  return (
    <div className="flex flex-1 flex-col min-h-0 overflow-hidden bg-[var(--background)]">
      {/* Sub-bar: Identity Lens Spotlight + Blueprint/Heatmap & Color Mode switches */}
      <div className="flex shrink-0 flex-wrap items-center gap-2 border-b border-border bg-[var(--chrome)]/45 px-3 py-1.5">
        <div className="flex items-center gap-1.5 overflow-x-auto">
          <span className="shrink-0 text-[11px] font-medium text-muted-foreground">
            {t("surface.principalSpotlight")}:
          </span>
          <button
            type="button"
            onClick={() => onSelectPrincipal(null)}
            className={cn(
              "shrink-0 rounded-full border px-2 py-0.5 text-[11px] transition-colors cursor-pointer",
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
                  "inline-flex shrink-0 items-center gap-1.5 rounded-full border px-2 py-0.5 text-[11px] transition-colors cursor-pointer",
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
                <span className="max-w-[150px] truncate">{p.label}</span>
                <span className="font-mono text-[10px] text-muted-foreground tabular-nums">
                  {p.endpointCount}
                </span>
              </button>
            );
          })}
        </div>

        {/* Right side: Blueprint / Heatmap switch + Color-by switch */}
        <div className="ml-auto flex shrink-0 items-center gap-1.5">
          <div className="inline-flex items-center rounded-md border border-border bg-[var(--background)] p-0.5">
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
              <LayoutGrid className="h-3 w-3" />
              <span>{t("surface.viewBlueprint")}</span>
            </button>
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
              <Crosshair className="h-3 w-3" />
              <span>{t("surface.viewHeatmap")}</span>
            </button>
          </div>

          <button
            type="button"
            onClick={() =>
              onColorModeChange(colorMode === "risk" ? "coverage" : "risk")
            }
            className="inline-flex h-6 items-center gap-1 rounded-md border border-border bg-[var(--background)] px-2 text-[11px] font-medium text-foreground hover:bg-accent cursor-pointer"
          >
            <span
              className="h-2 w-2 rounded-full"
              style={{
                backgroundColor:
                  colorMode === "risk" ? "var(--err-fg)" : "var(--ok-fg)",
              }}
            />
            <span>
              {colorMode === "risk"
                ? t("surface.colorByRisk")
                : t("surface.colorByCoverage")}
            </span>
          </button>
        </div>
      </div>

      {/* Focused Data-Flow Lineage Banner (replaces spaghetti arcs with crisp chain!) */}
      {selectedEp && (incomingFlows.length > 0 || outgoingFlows.length > 0) && (
        <div className="flex shrink-0 flex-wrap items-center gap-1.5 border-b border-border bg-[var(--selection-bg)]/50 px-3 py-1.5 text-[11px]">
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

      {/* VIEW MODE B: PROPORTIONAL SQUARIFIED RISK / COVERAGE HEATMAP */}
      {visualMode === "heatmap" ? (
        <SurfaceRiskHeatmap
          zones={allZones}
          colorMode={colorMode}
          selectedEndpointId={selectedEndpointId}
          activePrincipalId={activePrincipalId}
          connectedFlowMap={connectedFlowMap}
          onSelectEndpoint={onSelectEndpoint}
          onToggleFocus={onToggleFocus}
        />
      ) : (
        /* VIEW MODE A: ARCHITECTURAL ZONE BLUEPRINT BOARD */
        <div className="flex-1 min-h-0 overflow-y-auto p-3 space-y-5">
          {hostSections.map(({ host, eps, zones, high, med, unv, other }) => {
            const total = Math.max(1, eps.length);
            return (
              <section key={host.host} className="space-y-2.5">
                {/* Host Architectural Header + Visual Risk Proportion Bar */}
                <div className="space-y-1.5">
                  <div className="flex flex-wrap items-center gap-2">
                    <div className="flex items-center gap-1.5">
                      {host.secure ? (
                        <Lock className="h-3.5 w-3.5 text-[var(--ok-fg)]" />
                      ) : (
                        <LockOpen className="h-3.5 w-3.5 text-[var(--err-fg)]" />
                      )}
                      <h3 className="font-mono text-xs font-semibold text-foreground">
                        {host.host}
                      </h3>
                    </div>
                    {host.inScope && (
                      <Badge
                        variant="outline"
                        className="h-4 border-[var(--ok-border)] bg-[var(--ok-bg)] px-1.5 text-[10px] text-[var(--ok-fg)]"
                      >
                        In Scope
                      </Badge>
                    )}
                    {host.protocols.map((proto) => (
                      <Badge
                        key={proto}
                        variant="secondary"
                        className="h-4 px-1.5 font-mono text-[10px] uppercase"
                      >
                        {proto}
                      </Badge>
                    ))}
                    {host.technologies.slice(0, 4).map((tech) => (
                      <span
                        key={tech}
                        className="rounded-xs border border-border bg-[var(--chrome)] px-1.5 py-0 text-[10px] text-muted-foreground"
                      >
                        {tech}
                      </span>
                    ))}
                    <span className="ml-auto font-mono text-[11px] text-muted-foreground tabular-nums">
                      {eps.length} ep · {zones.length} zones
                      {high > 0 && (
                        <span className="ml-2 font-semibold text-[var(--err-fg)]">
                          {high} high
                        </span>
                      )}
                      {unv > 0 && (
                        <span className="ml-2 text-[var(--info-fg)]">
                          {unv} unvisited
                        </span>
                      )}
                    </span>
                  </div>

                  {/* Proportional 4px Risk Strip */}
                  <div className="flex h-1 w-full overflow-hidden rounded-full bg-muted">
                    {high > 0 && (
                      <div
                        style={{
                          width: `${(high / total) * 100}%`,
                          backgroundColor: "var(--err-fg)",
                        }}
                      />
                    )}
                    {med > 0 && (
                      <div
                        style={{
                          width: `${(med / total) * 100}%`,
                          backgroundColor: "var(--warn-fg)",
                        }}
                      />
                    )}
                    {unv > 0 && (
                      <div
                        style={{
                          width: `${(unv / total) * 100}%`,
                          backgroundColor: "var(--info-fg)",
                        }}
                      />
                    )}
                    {other > 0 && (
                      <div
                        style={{
                          width: `${(other / total) * 100}%`,
                          backgroundColor: "var(--border)",
                        }}
                      />
                    )}
                  </div>
                </div>

                {/* Semantic Capability Zones Grid */}
                <div className="grid grid-cols-1 gap-2.5 lg:grid-cols-2 2xl:grid-cols-3">
                  {zones.map((zone) => {
                    const isExpanded = Boolean(expandedZones[zone.id]);
                    const visibleList = isExpanded
                      ? zone.endpoints
                      : zone.endpoints.slice(0, 8);
                    const hiddenCount = zone.endpoints.length - visibleList.length;

                    return (
                      <div
                        key={zone.id}
                        className="flex flex-col overflow-hidden rounded-lg border border-border bg-[var(--card)]"
                      >
                        {/* Zone Header */}
                        <div className="flex items-center justify-between gap-2 border-b border-border bg-[var(--chrome)]/60 px-2.5 py-1.5">
                          <div className="flex min-w-0 items-center gap-1.5">
                            {zoneIcon(zone.kind)}
                            <span className="truncate font-mono text-xs font-semibold text-foreground">
                              {zoneTitleLabel(zone)}
                            </span>
                          </div>
                          <div className="flex shrink-0 items-center gap-1 text-[10px] tabular-nums">
                            {zone.anomalyCount > 0 && (
                              <span className="rounded-xs bg-[var(--err-bg)] px-1.5 py-0.5 font-semibold text-[var(--err-fg)]">
                                AUTHZ!
                              </span>
                            )}
                            {zone.highRiskCount > 0 && (
                              <span className="rounded-xs bg-[var(--err-bg)] px-1.5 py-0.5 font-semibold text-[var(--err-fg)]">
                                {zone.highRiskCount}H
                              </span>
                            )}
                            {zone.unvisitedCount > 0 && (
                              <span className="rounded-xs bg-[var(--info-bg)] px-1.5 py-0.5 font-medium text-[var(--info-fg)]">
                                +{zone.unvisitedCount}
                              </span>
                            )}
                            <span className="text-muted-foreground">
                              {zone.endpoints.length}
                            </span>
                          </div>
                        </div>

                        {/* Endpoint Rows Inside Zone */}
                        <div className="divide-y divide-[var(--grid-line)]">
                          {visibleList.map((ep) => {
                            const isSel = selectedEndpointId === ep.id;
                            const style = tileVisualStyle(ep, colorMode);
                            const cov = coverageAccent(ep.annotation.coverageStatus);
                            const flowLink = connectedFlowMap.get(ep.id);
                            const activeCell = activePrincipalId
                              ? ep.authCells.find((c) => c.principalId === activePrincipalId)
                              : null;
                            const dimmed = Boolean(activePrincipalId && !activeCell);
                            const topTag = ep.riskSignals[0]?.tag;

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
                                  "group relative flex items-center gap-2 px-2.5 py-1.5 text-xs transition-colors cursor-pointer",
                                  isSel
                                    ? "bg-[var(--selection-bg)] text-[var(--selection-fg)]"
                                    : "hover:bg-[var(--grid-hover)]",
                                  !ep.observed && "border-l-2 border-dashed border-[var(--info-fg)]",
                                  dimmed && "opacity-30",
                                )}
                              >
                                {/* Left risk/coverage bar for observed routes */}
                                {ep.observed && (
                                  <span
                                    className="h-4 w-[3px] shrink-0 rounded-full"
                                    style={{ backgroundColor: style.bar }}
                                  />
                                )}

                                {/* Coverage status dot */}
                                <span
                                  className="h-1.5 w-1.5 shrink-0 rounded-full"
                                  style={{ backgroundColor: cov.dot }}
                                  title={ep.annotation.coverageStatus}
                                />

                                {/* Method */}
                                <span
                                  className="w-12 shrink-0 font-mono text-[10.5px] font-bold"
                                  style={{ color: methodColor(ep.method) }}
                                >
                                  {ep.method === "DISCOVERED"
                                    ? "HIDDEN"
                                    : ep.method.slice(0, 7)}
                                </span>

                                {/* Canonical path */}
                                <span
                                  className="min-w-0 flex-1 truncate font-mono text-[11.5px] text-foreground"
                                  title={ep.canonicalPath}
                                >
                                  {renderCanonicalPathTokens(ep.canonicalPath)}
                                </span>

                                {/* Inline relational / status / risk badges */}
                                <div className="flex shrink-0 items-center gap-1">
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
                                    topTag && (
                                      <span
                                        className="rounded-xs border px-1 py-0 text-[9.5px] font-semibold"
                                        style={{
                                          color: riskAccent(ep.riskSignals[0].severity).fg,
                                          backgroundColor: riskAccent(ep.riskSignals[0].severity).bg,
                                          borderColor: riskAccent(ep.riskSignals[0].severity).border,
                                        }}
                                      >
                                        {shortRiskTag(topTag)}
                                      </span>
                                    )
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
                        </div>

                        {hiddenCount > 0 && (
                          <button
                            type="button"
                            onClick={() =>
                              setExpandedZones((prev) => ({
                                ...prev,
                                [zone.id]: true,
                              }))
                            }
                            className="border-t border-border bg-[var(--chrome)]/30 py-1 text-center text-[11px] font-medium text-muted-foreground hover:bg-accent hover:text-foreground cursor-pointer"
                          >
                            {t("surface.showMoreInZone", { count: hiddenCount })}
                          </button>
                        )}
                        {isExpanded && zone.endpoints.length > 8 && (
                          <button
                            type="button"
                            onClick={() =>
                              setExpandedZones((prev) => ({
                                ...prev,
                                [zone.id]: false,
                              }))
                            }
                            className="border-t border-border bg-[var(--chrome)]/30 py-1 text-center text-[11px] font-medium text-muted-foreground hover:bg-accent hover:text-foreground cursor-pointer"
                          >
                            {t("surface.collapseZone")}
                          </button>
                        )}
                      </div>
                    );
                  })}
                </div>
              </section>
            );
          })}
        </div>
      )}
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

  // Filter controls
  const [search, setSearch] = React.useState("");
  const [hideStatic, setHideStatic] = React.useState(true);
  const [inScopeOnly, setInScopeOnly] = React.useState(false);
  const [focusedOnly, setFocusedOnly] = React.useState(false);
  const [unvisitedOnly, setUnvisitedOnly] = React.useState(false);
  const [riskFilter, setRiskFilter] = React.useState<"all" | "high" | "medium">("all");
  const [protocolFilter, setProtocolFilter] = React.useState<"all" | SurfaceProtocol>("all");
  const [activePrincipalId, setActivePrincipalId] = React.useState<string | null>(null);
  const [visualMode, setVisualMode] = React.useState<MapVisualMode>("blueprint");
  const [colorMode, setColorMode] = React.useState<MapColorMode>("risk");
  const [flowKindFilter, setFlowKindFilter] = React.useState<string>("all");

  // Selected endpoint & live dossier
  const [selectedEndpointId, setSelectedEndpointId] = React.useState<string | null>(null);
  const [dossier, setDossier] = React.useState<SurfaceEndpointDossierDto | null>(null);
  const [notesDraft, setNotesDraft] = React.useState("");
  const [hypOpen, setHypOpen] = React.useState(false);
  const [hypTitle, setHypTitle] = React.useState("");
  const [hypCategory, setHypCategory] = React.useState("IDOR");
  const [hypSeverity, setHypSeverity] = React.useState<SurfaceRiskLevel>("high");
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
      if (riskFilter === "high" && ep.riskLevel !== "high") return false;
      if (riskFilter === "medium" && ep.riskLevel !== "high" && ep.riskLevel !== "medium") {
        return false;
      }
      if (lens !== "map" && activePrincipalId && !ep.principalIds.includes(activePrincipalId)) {
        return false;
      }
      if (q) {
        const hit =
          ep.host.toLowerCase().includes(q) ||
          ep.canonicalPath.toLowerCase().includes(q) ||
          ep.method.toLowerCase().includes(q) ||
          ep.annotation.notes.toLowerCase().includes(q) ||
          ep.params.some((p) => p.name.toLowerCase().includes(q)) ||
          ep.riskSignals.some((s) => s.tag.toLowerCase().includes(q)) ||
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
    riskFilter,
    protocolFilter,
    activePrincipalId,
    lens,
  ]);

  const handleToggleFocus = React.useCallback(async (ep: SurfaceEndpointDto) => {
    await backend.attackSurfaceAnnotate({
      endpointId: ep.id,
      humanPriority: !ep.annotation.humanPriority,
      author: "human",
    });
    await loadSnapshot();
  }, [loadSnapshot]);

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
    ? snapshot.coverage.safe +
      snapshot.coverage.vulnerable +
      snapshot.coverage.ignored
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
      {/* Top Toolbar: Lenses + Structured Filters + AI Context Copy */}
      <div className="flex shrink-0 flex-wrap items-center gap-2 border-b border-border bg-[var(--chrome)]/60 px-3 py-1.5">
        {/* 4 Visual Lenses */}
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
              {id === "auth" && (snapshot?.authAnomalies.length ?? 0) > 0 && (
                <span className="rounded-full bg-[var(--err-bg)] px-1.5 text-[10px] font-semibold text-[var(--err-fg)] tabular-nums">
                  {snapshot?.authAnomalies.length}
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

        {/* Risk & Protocol quick selectors */}
        <Select
          value={riskFilter}
          onValueChange={(v) => setRiskFilter(v as typeof riskFilter)}
        >
          <SelectTrigger className="h-7 w-[108px] text-xs">
            <SelectValue />
          </SelectTrigger>
          <SelectContent>
            <SelectItem value="all">{t("surface.allRisk")}</SelectItem>
            <SelectItem value="high">{t("surface.highRisk")}</SelectItem>
            <SelectItem value="medium">{t("surface.mediumPlus")}</SelectItem>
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

        {/* Right actions: Copy AI Brief + Refresh */}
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

      {/* Slim Single-Line Live Telemetry Ribbon (no card bloat) */}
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
          {snapshot.authAnomalies.length > 0 && (
            <button
              type="button"
              onClick={() => setLens("auth")}
              className="inline-flex items-center gap-1 font-semibold text-[var(--err-fg)] hover:underline cursor-pointer tabular-nums"
            >
              <AlertTriangle className="h-3 w-3" />
              {t("surface.anomaliesCount", { count: snapshot.authAnomalies.length })}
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
                {snapshot.principals.find((p) => p.id === activePrincipalId)?.label ?? activePrincipalId}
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
          <ResizablePanel defaultSize={selectedEndpointId ? 66 : 100} minSize={42}>
            <div className="flex h-full flex-col min-h-0 overflow-hidden">
              {/* LENS 1: ARCHITECTURAL ZONE BLUEPRINT & PROPORTIONAL RISK HEATMAP */}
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
                        <th className="w-20 px-2 py-1.5">Proto</th>
                        <th className="w-24 px-2 py-1.5">Method</th>
                        <th className="px-2 py-1.5">Canonical Endpoint</th>
                        <th className="w-40 px-2 py-1.5">Risk Signals</th>
                        <th className="w-16 px-2 py-1.5 text-right">Params</th>
                        <th className="w-16 px-2 py-1.5 text-right">Hits</th>
                        <th className="w-24 px-2 py-1.5">Status</th>
                        <th className="w-32 px-2 py-1.5">Coverage</th>
                      </tr>
                    </thead>
                    <tbody className="divide-y divide-[var(--grid-line)]">
                      {filteredEndpoints.map((ep) => {
                        const isSel = selectedEndpointId === ep.id;
                        const risk = riskAccent(ep.riskLevel);
                        const cov = coverageAccent(ep.annotation.coverageStatus);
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
                              <div className="flex flex-wrap gap-1">
                                {ep.riskSignals.slice(0, 3).map((sig) => (
                                  <span
                                    key={sig.tag}
                                    className="rounded-[3px] border px-1 py-0 text-[10px] font-semibold"
                                    style={{
                                      color: riskAccent(sig.severity).fg,
                                      backgroundColor: riskAccent(sig.severity).bg,
                                      borderColor: riskAccent(sig.severity).border,
                                    }}
                                  >
                                    {shortRiskTag(sig.tag)}
                                  </span>
                                ))}
                                {ep.riskSignals.length === 0 && (
                                  <span
                                    className="text-[10px]"
                                    style={{ color: risk.fg }}
                                  >
                                    —
                                  </span>
                                )}
                              </div>
                            </td>
                            <td className="px-2 py-1.5 text-right font-mono tabular-nums text-muted-foreground">
                              {ep.params.length}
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

              {/* LENS 3: AUTH MATRIX HEATMAP (Principal x Canonical Endpoint) */}
              {lens === "auth" && snapshot && (
                <div className="flex flex-1 flex-col min-h-0 overflow-hidden">
                  {snapshot.authAnomalies.length > 0 && (
                    <div className="flex shrink-0 flex-col gap-1 border-b border-[var(--err-border)] bg-[var(--err-bg)] px-3 py-2 text-xs">
                      <div className="flex items-center gap-1.5 font-semibold text-[var(--err-fg)]">
                        <ShieldAlert className="h-3.5 w-3.5" />
                        <span>
                          {t("surface.authAnomaliesBanner", {
                            count: snapshot.authAnomalies.length,
                          })}
                        </span>
                      </div>
                      <div className="flex flex-wrap gap-1.5">
                        {snapshot.authAnomalies.slice(0, 6).map((a) => (
                          <button
                            key={a.endpointId}
                            type="button"
                            onClick={() => setSelectedEndpointId(a.endpointId)}
                            className="rounded-sm border border-[var(--err-border)] bg-[var(--background)]/80 px-2 py-0.5 font-mono text-[11px] text-[var(--err-fg)] hover:bg-[var(--background)] cursor-pointer"
                          >
                            {a.method} {a.canonicalPath}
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
                                      <div className="truncate font-semibold text-foreground" title={p.label}>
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
                                    isSel ? "bg-[var(--selection-bg)]" : "hover:bg-[var(--grid-hover)]",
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
                                      {ep.authAnomaly && (
                                        <AlertTriangle className="ml-auto h-3.5 w-3.5 shrink-0 text-[var(--err-fg)]" />
                                      )}
                                    </div>
                                    <div className="text-[10px] text-muted-foreground">{ep.host}</div>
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

          {/* Right Pane: Endpoint Dossier Rail (Shared Human + AI Workspace) */}
          {selectedEndpointId && (
            <>
              <ResizableHandle />
              <ResizablePanel defaultSize={34} minSize={24} maxSize={52}>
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
                              <Badge variant="outline" className="h-4 px-1.5 font-mono text-[10px] uppercase">
                                {dossier.endpoint.protocol}
                              </Badge>
                              <span
                                className="font-mono text-xs font-bold"
                                style={{ color: methodColor(dossier.endpoint.method) }}
                              >
                                {dossier.endpoint.method}
                              </span>
                              {!dossier.endpoint.observed && (
                                <Badge variant="outline" className="h-4 border-dashed px-1.5 text-[10px]">
                                  {t("surface.unvisitedBadge")}
                                </Badge>
                              )}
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
                                <LockOpen className="h-3 w-3 text-[var(--err-fg)]" />
                              )}
                              <span className="font-mono">{dossier.endpoint.host}</span>
                              <span>·</span>
                              <span className="font-mono text-[10px]">{dossier.endpoint.id}</span>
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

                        {/* Focus + Coverage Status + Pin */}
                        <div className="flex flex-wrap items-center gap-1.5">
                          <Button
                            type="button"
                            size="xs"
                            variant={dossier.endpoint.annotation.humanPriority ? "default" : "outline"}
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

                        {/* Action Strip: Repeater / Intruder / Copy AI Dossier JSON */}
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

                      {/* Dossier Body (Scrollable Structured Intelligence) */}
                      <div className="flex-1 min-h-0 overflow-y-auto divide-y divide-border text-xs">
                        {/* 1. Risk Signals */}
                        {dossier.endpoint.riskSignals.length > 0 && (
                          <section className="space-y-1.5 p-3">
                            <h3 className="text-[11px] font-semibold text-foreground">
                              {t("surface.riskSignals")} ({dossier.endpoint.riskSignals.length})
                            </h3>
                            <div className="space-y-1.5">
                              {dossier.endpoint.riskSignals.map((sig) => {
                                const tone = riskAccent(sig.severity);
                                return (
                                  <div
                                    key={sig.tag}
                                    className="rounded-md border px-2.5 py-1.5"
                                    style={{
                                      borderColor: tone.border,
                                      backgroundColor: tone.bg,
                                    }}
                                  >
                                    <div className="flex items-center justify-between gap-2">
                                      <span
                                        className="font-mono text-[11px] font-bold"
                                        style={{ color: tone.fg }}
                                      >
                                        {sig.tag}
                                      </span>
                                      <span
                                        className="text-[10px] font-semibold uppercase"
                                        style={{ color: tone.fg }}
                                      >
                                        {sig.severity}
                                      </span>
                                    </div>
                                    <p className="mt-0.5 text-[11px] text-foreground">
                                      {sig.reason}
                                    </p>
                                    {sig.evidence && (
                                      <div className="mt-0.5 break-all font-mono text-[10px] text-muted-foreground">
                                        {sig.evidence}
                                      </div>
                                    )}
                                  </div>
                                );
                              })}
                            </div>
                          </section>
                        )}

                        {/* 2. Inferred Input Schema + Response Fields */}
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
                                        <span className="font-mono text-[10px] text-[var(--syn-number)]">
                                          {p.inferredType}
                                        </span>
                                        {p.riskHints.map((h) => (
                                          <span
                                            key={h}
                                            className="ml-auto rounded-xs bg-[var(--warn-bg)] px-1 text-[9.5px] font-semibold text-[var(--warn-fg)]"
                                          >
                                            {h}
                                          </span>
                                        ))}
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
                                  {dossier.endpoint.responseFields.slice(0, 20).map((f) => (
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

                        {/* 3. Auth Behavior */}
                        {dossier.endpoint.authCells.length > 0 && (
                          <section className="space-y-1.5 p-3">
                            <h3 className="text-[11px] font-semibold text-foreground">
                              {t("surface.authBehavior")}
                            </h3>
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

                        {/* 4. Data Lineage */}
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

                        {/* 5. Human + AI Collaborative Hypotheses & Notes */}
                        <section className="space-y-2 p-3">
                          <div className="flex items-center justify-between">
                            <h3 className="text-[11px] font-semibold text-foreground">
                              {t("surface.hypotheses")} ({dossier.endpoint.annotation.hypotheses.length})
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
                                  placeholder="IDOR / AuthZ / SSRF"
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
                                    <SelectItem value="high">High</SelectItem>
                                    <SelectItem value="medium">Medium</SelectItem>
                                    <SelectItem value="low">Low</SelectItem>
                                    <SelectItem value="info">Info</SelectItem>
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
                                <p className="text-[11px] text-muted-foreground">{h.detail}</p>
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
                                      onClick={() => void handleUpdateHypothesisStatus(h.id, st)}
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

                        {/* 6. Suggested Checks & Sibling Endpoints & Passive Discovery Source */}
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

                          {dossier.suggestedTests.length > 0 && (
                            <div className="space-y-1">
                              <h4 className="text-[11px] font-semibold text-foreground">
                                {t("surface.suggestedChecks")}
                              </h4>
                              <ul className="space-y-1 pl-3.5 text-[11px] text-muted-foreground list-disc">
                                {dossier.suggestedTests.map((chk, idx) => (
                                  <li key={idx}>{chk}</li>
                                ))}
                              </ul>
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
