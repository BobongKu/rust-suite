import * as React from "react";
import {
  AlertTriangle,
  ArrowRight,
  Bot,
  Check,
  CheckCircle2,
  Copy,
  Crosshair,
  Download,
  EyeOff,
  Lock,
  LockOpen,
  Maximize2,
  Minus,
  Network,
  Pencil,
  Pin,
  PinOff,
  Plus,
  RefreshCw,
  Search,
  Send,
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

// ---- Visual Topology Canvas (Columnar Architectural Surface Map) ----

interface SurfaceTopologyMapProps {
  snapshot: AttackSurfaceSnapshotDto;
  endpoints: SurfaceEndpointDto[];
  selectedEndpointId: string | null;
  activePrincipalId: string | null;
  showFlowOverlay: boolean;
  onSelectEndpoint: (id: string) => void;
  onSelectPrincipal: (id: string | null) => void;
  onToggleFocus: (ep: SurfaceEndpointDto) => void;
}

const SurfaceTopologyMap = React.memo(function SurfaceTopologyMap({
  snapshot,
  endpoints,
  selectedEndpointId,
  activePrincipalId,
  showFlowOverlay,
  onSelectEndpoint,
  onSelectPrincipal,
  onToggleFocus,
}: SurfaceTopologyMapProps) {
  const { t } = useI18n();
  const svgRef = React.useRef<SVGSVGElement | null>(null);
  const gRef = React.useRef<SVGGElement | null>(null);
  const containerRef = React.useRef<HTMLDivElement | null>(null);
  const [zoom, setZoom] = React.useState(1);
  const zoomRef = React.useRef(1);
  const [pan, setPan] = React.useState({ x: 24, y: 20 });
  const panRef = React.useRef({ x: 24, y: 20 });
  const [dragging, setDragging] = React.useState(false);
  const draggingRef = React.useRef(false);
  const dragOrigin = React.useRef({ x: 0, y: 0, panX: 0, panY: 0 });
  const rafRef = React.useRef<number | null>(null);
  const hoverTimerRef = React.useRef<number | null>(null);
  const didAutoFitRef = React.useRef(false);
  const [hoveredEpId, setHoveredEpId] = React.useState<string | null>(null);

  const scheduleHover = React.useCallback((id: string | null) => {
    if (hoverTimerRef.current !== null) {
      window.clearTimeout(hoverTimerRef.current);
      hoverTimerRef.current = null;
    }
    if (draggingRef.current) return;
    hoverTimerRef.current = window.setTimeout(() => {
      hoverTimerRef.current = null;
      setHoveredEpId(id);
    }, id ? 65 : 40);
  }, []);

  React.useEffect(() => {
    zoomRef.current = zoom;
  }, [zoom]);
  React.useEffect(() => {
    panRef.current = pan;
  }, [pan]);

  // Limit map nodes cleanly to keep visual clarity sharp
  const visibleEndpoints = React.useMemo(() => endpoints.slice(0, 80), [endpoints]);
  const visibleEpIds = React.useMemo(
    () => new Set(visibleEndpoints.map((e) => e.id)),
    [visibleEndpoints],
  );

  // Compute deterministic 3-tier architectural layout:
  // Col 0 (Principals) -> Col 1 (Hosts) -> Col 2 (Canonical Endpoints grouped by host)
  const layout = React.useMemo(() => {
    const prinW = 196;
    const prinH = 44;
    const hostW = 224;
    const hostH = 56;
    const epW = 368;
    const epH = 42;
    const col0X = 24;
    const col1X = col0X + prinW + 92;
    const col2X = col1X + hostW + 96;

    // Group visible endpoints by host
    const byHost = new Map<string, SurfaceEndpointDto[]>();
    for (const ep of visibleEndpoints) {
      const list = byHost.get(ep.host) ?? [];
      list.push(ep);
      byHost.set(ep.host, list);
    }
    const hostList = snapshot.hosts.filter((h) => byHost.has(h.host));

    const epPos = new Map<string, { x: number; y: number; w: number; h: number; ep: SurfaceEndpointDto }>();
    const hostPos = new Map<
      string,
      { x: number; y: number; w: number; h: number; host: AttackSurfaceSnapshotDto["hosts"][number] }
    >();

    let curY = 24;
    for (const host of hostList) {
      const eps = byHost.get(host.host) ?? [];
      const groupStartY = curY;
      for (const ep of eps) {
        epPos.set(ep.id, { x: col2X, y: curY, w: epW, h: epH, ep });
        curY += epH + 10;
      }
      const groupEndY = Math.max(groupStartY + epH, curY - 10);
      const midY = (groupStartY + groupEndY) / 2 - hostH / 2;
      hostPos.set(host.host, { x: col1X, y: midY, w: hostW, h: hostH, host });
      curY += 22;
    }

    const totalH = Math.max(curY + 24, snapshot.principals.length * (prinH + 14) + 60, 360);
    const prinTotalH = snapshot.principals.length * (prinH + 14);
    let prinY = Math.max(24, (totalH - prinTotalH) / 2);
    const prinPos = new Map<
      string,
      { x: number; y: number; w: number; h: number; principal: AttackSurfaceSnapshotDto["principals"][number] }
    >();
    for (const p of snapshot.principals) {
      prinPos.set(p.id, { x: col0X, y: prinY, w: prinW, h: prinH, principal: p });
      prinY += prinH + 14;
    }

    // Principal -> Host edges
    const prinHostEdges: Array<{
      key: string;
      prinId: string;
      host: string;
      x1: number;
      y1: number;
      x2: number;
      y2: number;
    }> = [];
    for (const p of snapshot.principals) {
      const pp = prinPos.get(p.id);
      if (!pp) continue;
      for (const h of p.hosts) {
        const hp = hostPos.get(h);
        if (!hp) continue;
        prinHostEdges.push({
          key: `${p.id}->${h}`,
          prinId: p.id,
          host: h,
          x1: pp.x + pp.w,
          y1: pp.y + pp.h / 2,
          x2: hp.x,
          y2: hp.y + hp.h / 2,
        });
      }
    }

    // Host -> Endpoint edges
    const hostEpEdges: Array<{
      key: string;
      host: string;
      epId: string;
      observed: boolean;
      riskLevel: SurfaceRiskLevel;
      x1: number;
      y1: number;
      x2: number;
      y2: number;
    }> = [];
    for (const ep of visibleEndpoints) {
      const hp = hostPos.get(ep.host);
      const epRect = epPos.get(ep.id);
      if (!hp || !epRect) continue;
      hostEpEdges.push({
        key: `${ep.host}->${ep.id}`,
        host: ep.host,
        epId: ep.id,
        observed: ep.observed,
        riskLevel: ep.riskLevel,
        x1: hp.x + hp.w,
        y1: hp.y + hp.h / 2,
        x2: epRect.x,
        y2: epRect.y + epRect.h / 2,
      });
    }

    // Data Flow arcs on right side of endpoints
    const flowArcs: Array<{
      flow: SurfaceDataFlowDto;
      x1: number;
      y1: number;
      x2: number;
      y2: number;
      arcOffset: number;
    }> = [];
    if (showFlowOverlay) {
      let arcIdx = 0;
      for (const f of snapshot.dataFlows) {
        if (!visibleEpIds.has(f.fromEndpointId) || !visibleEpIds.has(f.toEndpointId)) continue;
        const fromRect = epPos.get(f.fromEndpointId);
        const toRect = epPos.get(f.toEndpointId);
        if (!fromRect || !toRect) continue;
        flowArcs.push({
          flow: f,
          x1: fromRect.x + fromRect.w,
          y1: fromRect.y + fromRect.h / 2,
          x2: toRect.x + toRect.w,
          y2: toRect.y + toRect.h / 2,
          arcOffset: 44 + (arcIdx % 5) * 24,
        });
        arcIdx += 1;
        if (arcIdx >= 40) break;
      }
    }

    const totalW = col2X + epW + (flowArcs.length > 0 ? 190 : 48);
    return {
      prinPos,
      hostPos,
      epPos,
      prinHostEdges,
      hostEpEdges,
      flowArcs,
      totalW,
      totalH,
      col0X,
      col1X,
      col2X,
    };
  }, [snapshot, visibleEndpoints, visibleEpIds, showFlowOverlay]);

  const handleFitView = React.useCallback(() => {
    const el = containerRef.current;
    if (!el) return;
    const rect = el.getBoundingClientRect();
    if (rect.width <= 0 || rect.height <= 0) return;
    const scaleX = (rect.width - 32) / Math.max(layout.totalW, 1);
    const scaleY = (rect.height - 32) / Math.max(layout.totalH, 1);
    const nextZoom = Math.max(0.45, Math.min(1.05, Math.min(scaleX, scaleY)));
    const nextPan = {
      x: Math.max(16, (rect.width - layout.totalW * nextZoom) / 2),
      y: Math.max(16, (rect.height - layout.totalH * nextZoom) / 2),
    };
    zoomRef.current = nextZoom;
    panRef.current = nextPan;
    setZoom(nextZoom);
    setPan(nextPan);
  }, [layout.totalW, layout.totalH]);

  React.useEffect(() => {
    if (!didAutoFitRef.current && endpoints.length > 0) {
      didAutoFitRef.current = true;
      handleFitView();
    }
  }, [endpoints.length, handleFitView]);

  React.useEffect(() => {
    return () => {
      if (rafRef.current !== null) {
        window.cancelAnimationFrame(rafRef.current);
      }
      if (hoverTimerRef.current !== null) {
        window.clearTimeout(hoverTimerRef.current);
      }
    };
  }, []);

  const handleWheel = (e: React.WheelEvent<HTMLDivElement>) => {
    e.preventDefault();
    const delta = e.deltaY < 0 ? 0.1 : -0.1;
    setZoom((z) => {
      const next = Math.max(0.35, Math.min(2.0, Number((z + delta).toFixed(2))));
      zoomRef.current = next;
      return next;
    });
  };

  const handleMouseDown = (e: React.MouseEvent<HTMLDivElement>) => {
    if ((e.target as HTMLElement).closest("[data-node='true']")) return;
    draggingRef.current = true;
    setDragging(true);
    dragOrigin.current = {
      x: e.clientX,
      y: e.clientY,
      panX: panRef.current.x,
      panY: panRef.current.y,
    };
  };

  const handleMouseMove = (e: React.MouseEvent<HTMLDivElement>) => {
    if (!draggingRef.current) return;
    const nextX = dragOrigin.current.panX + (e.clientX - dragOrigin.current.x);
    const nextY = dragOrigin.current.panY + (e.clientY - dragOrigin.current.y);
    panRef.current = { x: nextX, y: nextY };
    if (rafRef.current === null) {
      rafRef.current = window.requestAnimationFrame(() => {
        rafRef.current = null;
        if (gRef.current) {
          gRef.current.setAttribute(
            "transform",
            `translate(${panRef.current.x}, ${panRef.current.y}) scale(${zoomRef.current})`,
          );
        }
      });
    }
  };

  const handleMouseUp = () => {
    if (!draggingRef.current) return;
    draggingRef.current = false;
    setDragging(false);
    setPan({ ...panRef.current });
  };

  const handleExportSvg = () => {
    const svg = svgRef.current;
    if (!svg) return;
    const blob = new Blob([svg.outerHTML], { type: "image/svg+xml;charset=utf-8" });
    const url = URL.createObjectURL(blob);
    const a = document.createElement("a");
    a.href = url;
    a.download = `rust-suite-attack-surface-${Date.now()}.svg`;
    a.click();
    URL.revokeObjectURL(url);
  };

  const highlightEpId = hoveredEpId ?? selectedEndpointId;
  const connectedEpIds = React.useMemo(() => {
    const set = new Set<string>();
    if (!highlightEpId) return set;
    set.add(highlightEpId);
    for (const f of snapshot.dataFlows) {
      if (f.fromEndpointId === highlightEpId) set.add(f.toEndpointId);
      if (f.toEndpointId === highlightEpId) set.add(f.fromEndpointId);
    }
    return set;
  }, [highlightEpId, snapshot.dataFlows]);

  return (
    <div
      ref={containerRef}
      onWheel={handleWheel}
      onMouseDown={handleMouseDown}
      onMouseMove={handleMouseMove}
      onMouseUp={handleMouseUp}
      onMouseLeave={handleMouseUp}
      className={cn(
        "relative h-full w-full overflow-hidden bg-[var(--background)] select-none",
        dragging ? "cursor-grabbing" : "cursor-grab",
      )}
    >
      {/* Subtle architectural dot grid background */}
      <div
        className="pointer-events-none absolute inset-0 opacity-40"
        style={{
          backgroundImage:
            "radial-gradient(circle, var(--border) 1px, transparent 1px)",
          backgroundSize: "20px 20px",
        }}
      />

      {/* Floating zoom / view controls */}
      <div className="absolute right-3 top-3 z-10 flex items-center gap-1 rounded-md border border-border bg-[var(--popover)] p-1 shadow-xs">
        <Button
          type="button"
          variant="ghost"
          size="icon-xs"
          title="Zoom out"
          onClick={() => setZoom((z) => Math.max(0.35, Number((z - 0.15).toFixed(2))))}
        >
          <Minus className="h-3.5 w-3.5" />
        </Button>
        <span className="min-w-10 text-center font-mono text-[11px] tabular-nums text-muted-foreground">
          {Math.round(zoom * 100)}%
        </span>
        <Button
          type="button"
          variant="ghost"
          size="icon-xs"
          title="Zoom in"
          onClick={() => setZoom((z) => Math.min(2.0, Number((z + 0.15).toFixed(2))))}
        >
          <Plus className="h-3.5 w-3.5" />
        </Button>
        <div className="mx-0.5 h-3.5 w-px bg-border" />
        <Button
          type="button"
          variant="ghost"
          size="icon-xs"
          title={t("mindmap.fitView")}
          onClick={handleFitView}
        >
          <Maximize2 className="h-3.5 w-3.5" />
        </Button>
        <Button
          type="button"
          variant="ghost"
          size="icon-xs"
          title={t("mindmap.exportSvg")}
          onClick={handleExportSvg}
        >
          <Download className="h-3.5 w-3.5" />
        </Button>
      </div>

      {/* Bottom-left visual legend */}
      <div className="pointer-events-none absolute bottom-3 left-3 z-10 flex flex-wrap items-center gap-3 rounded-md border border-border bg-[var(--popover)] px-2.5 py-1 text-[11px] text-muted-foreground">
        <span className="inline-flex items-center gap-1.5">
          <span className="h-2.5 w-1 rounded-xs bg-[var(--err-fg)]" /> High risk
        </span>
        <span className="inline-flex items-center gap-1.5">
          <span className="h-2.5 w-1 rounded-xs bg-[var(--warn-fg)]" /> Medium
        </span>
        <span className="inline-flex items-center gap-1.5">
          <span className="h-2.5 w-4 rounded-xs border border-dashed border-muted-foreground" /> {t("surface.unvisitedBadge")}
        </span>
        {showFlowOverlay && (
          <span className="inline-flex items-center gap-1.5">
            <span className="h-0.5 w-4 bg-[#d97706]" /> JWT/Token flow
          </span>
        )}
        {endpoints.length > 80 && (
          <span className="text-[var(--warn-fg)]">
            Showing top 80 of {endpoints.length} endpoints (use filters or Table lens)
          </span>
        )}
      </div>

      <svg
        ref={svgRef}
        className="h-full w-full"
        xmlns="http://www.w3.org/2000/svg"
      >
        <defs>
          <marker
            id="surface-flow-arrow"
            viewBox="0 0 10 10"
            refX="8"
            refY="5"
            markerWidth="6"
            markerHeight="6"
            orient="auto-start-reverse"
          >
            <path d="M 0 1 L 10 5 L 0 9 z" fill="currentColor" />
          </marker>
        </defs>

        <g ref={gRef} transform={`translate(${pan.x}, ${pan.y}) scale(${zoom})`}>
          {/* Column headers */}
          <text
            x={layout.col0X}
            y={12}
            fontSize={10}
            fontWeight={600}
            fill="var(--muted-foreground)"
          >
            Principals ({snapshot.principals.length})
          </text>
          <text
            x={layout.col1X}
            y={12}
            fontSize={10}
            fontWeight={600}
            fill="var(--muted-foreground)"
          >
            Hosts ({layout.hostPos.size})
          </text>
          <text
            x={layout.col2X}
            y={12}
            fontSize={10}
            fontWeight={600}
            fill="var(--muted-foreground)"
          >
            Canonical Endpoints ({visibleEndpoints.length})
          </text>

          {/* Principal -> Host curves */}
          {layout.prinHostEdges.map((edge) => {
            const active = !activePrincipalId || activePrincipalId === edge.prinId;
            const cx = (edge.x1 + edge.x2) / 2;
            return (
              <path
                key={edge.key}
                d={`M ${edge.x1} ${edge.y1} C ${cx} ${edge.y1}, ${cx} ${edge.y2}, ${edge.x2} ${edge.y2}`}
                fill="none"
                stroke={
                  activePrincipalId === edge.prinId
                    ? "var(--brand-accent)"
                    : "var(--border)"
                }
                strokeWidth={activePrincipalId === edge.prinId ? 2 : 1.25}
                opacity={active ? 0.9 : 0.2}
              />
            );
          })}

          {/* Host -> Endpoint curves */}
          {layout.hostEpEdges.map((edge) => {
            const dimmed = Boolean(
              highlightEpId && !connectedEpIds.has(edge.epId),
            );
            const isSelected = selectedEndpointId === edge.epId;
            const cx = (edge.x1 + edge.x2) / 2;
            return (
              <path
                key={edge.key}
                d={`M ${edge.x1} ${edge.y1} C ${cx} ${edge.y1}, ${cx} ${edge.y2}, ${edge.x2} ${edge.y2}`}
                fill="none"
                stroke={
                  isSelected
                    ? "var(--brand-accent)"
                    : edge.riskLevel === "high"
                      ? "var(--err-border)"
                      : "var(--border)"
                }
                strokeDasharray={edge.observed ? undefined : "4 3"}
                strokeWidth={isSelected ? 2 : 1.25}
                opacity={dimmed ? 0.16 : 0.85}
              />
            );
          })}

          {/* Data Flow Overlay Arcs (Producer -> Consumer) */}
          {layout.flowArcs.map((arc) => {
            const isHighlighted =
              highlightEpId === arc.flow.fromEndpointId ||
              highlightEpId === arc.flow.toEndpointId;
            const dimmed = Boolean(highlightEpId && !isHighlighted);
            const color = flowKindColor(arc.flow.valueKind);
            const ctrlX = Math.max(arc.x1, arc.x2) + arc.arcOffset;
            const midY = (arc.y1 + arc.y2) / 2;
            return (
              <g key={arc.flow.id} style={{ color }} opacity={dimmed ? 0.1 : isHighlighted ? 1 : 0.65}>
                <path
                  d={`M ${arc.x1} ${arc.y1} C ${ctrlX} ${arc.y1}, ${ctrlX} ${arc.y2}, ${arc.x2 + 2} ${arc.y2}`}
                  fill="none"
                  stroke={color}
                  strokeWidth={isHighlighted ? 2.2 : 1.4}
                  strokeDasharray="5 3"
                  markerEnd="url(#surface-flow-arrow)"
                />
                {isHighlighted && (
                  <g transform={`translate(${ctrlX + 4}, ${midY - 8})`}>
                    <rect
                      x={0}
                      y={0}
                      width={Math.min(130, arc.flow.fieldName.length * 6.5 + 16)}
                      height={16}
                      rx={3}
                      fill="var(--popover)"
                      stroke={color}
                      strokeWidth={1}
                    />
                    <text
                      x={6}
                      y={11}
                      fontSize={9.5}
                      fontFamily="var(--editor-font-family)"
                      fill={color}
                    >
                      {arc.flow.fieldName.slice(0, 18)}
                    </text>
                  </g>
                )}
              </g>
            );
          })}

          {/* Column 0: Principal Nodes */}
          {[...layout.prinPos.values()].map(({ x, y, w, h, principal }) => {
            const isActive = activePrincipalId === principal.id;
            const isAnon = principal.authKind === "anonymous";
            return (
              <g
                key={principal.id}
                data-node="true"
                transform={`translate(${x}, ${y})`}
                onClick={() => onSelectPrincipal(isActive ? null : principal.id)}
                className="cursor-pointer"
              >
                <rect
                  width={w}
                  height={h}
                  rx={6}
                  fill={isActive ? "var(--selection-bg)" : "var(--card)"}
                  stroke={isActive ? "var(--brand-accent)" : "var(--border)"}
                  strokeWidth={isActive ? 1.8 : 1}
                />
                <rect
                  x={0}
                  y={6}
                  width={3}
                  height={h - 12}
                  rx={1.5}
                  fill={isAnon ? "var(--muted-foreground)" : "var(--brand-accent)"}
                />
                <text
                  x={12}
                  y={18}
                  fontSize={11}
                  fontWeight={600}
                  fill={isActive ? "var(--selection-fg)" : "var(--foreground)"}
                >
                  {principal.label.length > 24
                    ? `${principal.label.slice(0, 23)}…`
                    : principal.label}
                </text>
                <text
                  x={12}
                  y={33}
                  fontSize={9.5}
                  fill="var(--muted-foreground)"
                >
                  {principal.authKind} · {principal.endpointCount} ep · {principal.requestCount} req
                </text>
              </g>
            );
          })}

          {/* Column 1: Host Nodes */}
          {[...layout.hostPos.values()].map(({ x, y, w, h, host }) => (
            <g key={host.host} data-node="true" transform={`translate(${x}, ${y})`}>
              <rect
                width={w}
                height={h}
                rx={7}
                fill="var(--chrome)"
                stroke={host.inScope ? "var(--ok-border)" : "var(--border)"}
                strokeWidth={1.2}
              />
              <circle
                cx={14}
                cy={20}
                r={4}
                fill={host.secure ? "var(--ok-fg)" : "var(--err-fg)"}
              />
              <text
                x={24}
                y={24}
                fontSize={11.5}
                fontWeight={600}
                fontFamily="var(--editor-font-family)"
                fill="var(--foreground)"
              >
                {host.host.length > 24 ? `${host.host.slice(0, 23)}…` : host.host}
              </text>
              <text x={12} y={42} fontSize={9.5} fill="var(--muted-foreground)">
                {host.protocols.join("/").toUpperCase()} · {host.endpointCount} ep
                {host.unvisitedCount > 0 ? ` · ${host.unvisitedCount} hidden` : ""}
                {host.highRiskCount > 0 ? ` · ${host.highRiskCount} high` : ""}
              </text>
            </g>
          ))}

          {/* Column 2: Canonical Endpoint Nodes */}
          {[...layout.epPos.values()].map(({ x, y, w, h, ep }) => {
            const isSelected = selectedEndpointId === ep.id;
            const dimmed = Boolean(highlightEpId && !connectedEpIds.has(ep.id));
            const risk = riskAccent(ep.riskLevel);
            const cov = coverageAccent(ep.annotation.coverageStatus);
            const topTag = ep.riskSignals[0]?.tag;
            const hasAiHyp = ep.annotation.hypotheses.some((hyp) => hyp.author === "ai");
            const pathDisplay =
              ep.canonicalPath.length > 34
                ? `${ep.canonicalPath.slice(0, 33)}…`
                : ep.canonicalPath;

            return (
              <g
                key={ep.id}
                data-node="true"
                transform={`translate(${x}, ${y})`}
                opacity={dimmed ? 0.25 : 1}
                onMouseEnter={() => scheduleHover(ep.id)}
                onMouseLeave={() => scheduleHover(null)}
                onClick={() => onSelectEndpoint(ep.id)}
                onDoubleClick={() => onToggleFocus(ep)}
                className="cursor-pointer"
              >
                <rect
                  width={w}
                  height={h}
                  rx={6}
                  fill={isSelected ? "var(--selection-bg)" : "var(--card)"}
                  stroke={
                    isSelected
                      ? "var(--brand-accent)"
                      : ep.annotation.humanPriority
                        ? "#d97706"
                        : ep.observed
                          ? "var(--border)"
                          : "var(--muted-foreground)"
                  }
                  strokeWidth={isSelected ? 2 : ep.annotation.humanPriority ? 1.5 : 1}
                  strokeDasharray={ep.observed ? undefined : "4 3"}
                />
                {/* Left severity rail */}
                <rect
                  x={0}
                  y={4}
                  width={3.5}
                  height={h - 8}
                  rx={1.5}
                  fill={risk.fg}
                />
                {/* Coverage status dot */}
                <circle cx={14} cy={15} r={3.5} fill={cov.dot} />
                {/* Method label */}
                <text
                  x={23}
                  y={18.5}
                  fontSize={10}
                  fontWeight={700}
                  fontFamily="var(--editor-font-family)"
                  fill={methodColor(ep.method)}
                >
                  {ep.method.slice(0, 10)}
                </text>
                {/* Canonical path */}
                <text
                  x={ep.method.length > 6 ? 94 : 68}
                  y={18.5}
                  fontSize={11}
                  fontFamily="var(--editor-font-family)"
                  fill={isSelected ? "var(--selection-fg)" : "var(--foreground)"}
                >
                  {pathDisplay}
                </text>
                {/* Bottom metadata strip */}
                <text
                  x={12}
                  y={34}
                  fontSize={9.5}
                  fill="var(--muted-foreground)"
                >
                  {ep.observed ? `×${ep.requestCount}` : "unvisited"}
                  {ep.statuses.length > 0 ? ` · ${ep.statuses.slice(0, 3).join(",")}` : ""}
                  {ep.params.length > 0 ? ` · ${ep.params.length}p` : ""}
                  {ep.authAnomaly ? " · AUTHZ!" : ""}
                  {hasAiHyp ? " · AI" : ""}
                </text>
                {/* Right-aligned top risk badge */}
                {topTag && (
                  <g transform={`translate(${w - 78}, 22)`}>
                    <rect
                      width={70}
                      height={15}
                      rx={3}
                      fill={risk.bg}
                      stroke={risk.border}
                      strokeWidth={0.8}
                    />
                    <text
                      x={35}
                      y={10.5}
                      textAnchor="middle"
                      fontSize={8.5}
                      fontWeight={700}
                      fill={risk.fg}
                    >
                      {shortRiskTag(topTag)}
                    </text>
                  </g>
                )}
                {/* Star indicator if human focused */}
                {ep.annotation.humanPriority && (
                  <text x={w - 16} y={15} fontSize={11} fill="#d97706">
                    ★
                  </text>
                )}
              </g>
            );
          })}
        </g>
      </svg>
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
  const [showFlowOverlay, setShowFlowOverlay] = React.useState(true);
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
      if (activePrincipalId && !ep.principalIds.includes(activePrincipalId)) return false;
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

        {lens === "map" && (
          <label className="inline-flex items-center gap-1.5 text-xs text-muted-foreground cursor-pointer select-none">
            <Switch checked={showFlowOverlay} onCheckedChange={setShowFlowOverlay} />
            <span>{t("surface.showFlowOverlay")}</span>
          </label>
        )}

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
              {/* LENS 1: INTERACTIVE VISUAL TOPOLOGY MAP */}
              {lens === "map" && snapshot && (
                <SurfaceTopologyMap
                  snapshot={snapshot}
                  endpoints={filteredEndpoints}
                  selectedEndpointId={selectedEndpointId}
                  activePrincipalId={activePrincipalId}
                  showFlowOverlay={showFlowOverlay}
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
