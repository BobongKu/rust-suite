import * as React from "react";
import {
  Bookmark,
  ChevronsDownUp,
  ChevronsUpDown,
  Copy,
  Crosshair,
  Download,
  GitFork,
  LocateFixed,
  Maximize2,
  Minus,
  Orbit,
  Plus,
  RotateCcw,
  Search,
  Send,
  Target,
  X,
  Zap,
} from "lucide-react";
import { cn } from "@/lib/utils";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import type {
  HighlightColor,
  HttpEntry,
  ScopeRuleDto,
} from "@/bridge/types";

export type MindMapLayoutMode = "horizontal" | "radial";

export interface TargetMindMapLabels {
  rootTitle: string;
  horizontalLayout: string;
  radialLayout: string;
  searchPlaceholder: string;
  searchAriaLabel: string;
  clearSearch: string;
  jumpToMatch: string;
  filterInScope: string;
  filterParams: string;
  filterErrors: string;
  filterMutations: string;
  resetFilters: string;
  expandAll: string;
  collapseHosts: string;
  fitView: string;
  zoomIn: string;
  zoomOut: string;
  zoomReset: string;
  exportSvg: string;
  inScopeBadge: string;
  paramsBadge: string;
  hostsUnit: string;
  hostUnit: string;
  endpointsUnit: string;
  endpointUnit: string;
  parameterizedUnit: string;
  errorsUnit: string;
  errorUnit: string;
  bytesUnit: string;
  emptyTitle: string;
  emptyDescription: string;
  noMatchesTitle: string;
  noMatchesDescription: string;
  interactionHint: string;
  contextAddHostToScope: string;
  contextSendToRepeater: string;
  contextSendToIntruder: string;
  contextSendToOrganizer: string;
  contextCopyUrl: string;
  contextExpandBranch: string;
  contextCollapseBranch: string;
  copiedFeedback: string;
  exportedFeedback: string;
}

export const DEFAULT_TARGET_MIND_MAP_LABELS: TargetMindMapLabels = {
  rootTitle: "Target Map",
  horizontalLayout: "Horizontal",
  radialLayout: "Radial",
  searchPlaceholder: "Search host, path, method...",
  searchAriaLabel: "Search mind map nodes",
  clearSearch: "Clear search",
  jumpToMatch: "Jump to match",
  filterInScope: "In-scope",
  filterParams: "Params",
  filterErrors: "4xx/5xx",
  filterMutations: "Mutations (POST/PUT/DELETE)",
  resetFilters: "Reset filters",
  expandAll: "Expand all",
  collapseHosts: "Collapse hosts",
  fitView: "Fit view",
  zoomIn: "Zoom in",
  zoomOut: "Zoom out",
  zoomReset: "Reset zoom to 100%",
  exportSvg: "Export SVG",
  inScopeBadge: "In Scope",
  paramsBadge: "Params",
  hostsUnit: "hosts",
  hostUnit: "host",
  endpointsUnit: "endpoints",
  endpointUnit: "endpoint",
  parameterizedUnit: "parameterized",
  errorsUnit: "errors",
  errorUnit: "error",
  bytesUnit: "bytes",
  emptyTitle: "No target traffic mapped yet",
  emptyDescription:
    "Hosts, grouped paths, and deduplicated endpoints appear here automatically as HTTP traffic flows through the Proxy.",
  noMatchesTitle: "No endpoints match the active filters",
  noMatchesDescription:
    "Relax one or more quick filter chips above to restore hidden target branches.",
  interactionHint: "Drag to pan · Scroll to zoom · Click node to inspect",
  contextAddHostToScope: "Add host to scope",
  contextSendToRepeater: "Send to Repeater",
  contextSendToIntruder: "Send to Intruder",
  contextSendToOrganizer: "Send to Organizer",
  contextCopyUrl: "Copy URL",
  contextExpandBranch: "Expand branch",
  contextCollapseBranch: "Collapse branch",
  copiedFeedback: "Copied URL",
  exportedFeedback: "Exported SVG",
};

export interface TargetMindMapProps {
  entries: HttpEntry[];
  scopeRules: ScopeRuleDto[];
  isEntryInScope: (entry: HttpEntry) => boolean;
  selectedEntryId: number | null;
  onSelectEntry: (entry: HttpEntry) => void;
  onAddHostToScope: (host: string, secure: boolean) => void;
  onSendToRepeater?: (entry: HttpEntry) => void;
  onSendToIntruder?: (entry: HttpEntry) => void;
  onSendToOrganizer?: (entry: HttpEntry) => void;
  labels?: Partial<TargetMindMapLabels>;
}

export interface MindMapQuickFilters {
  inScopeOnly: boolean;
  paramsOnly: boolean;
  errorsOnly: boolean;
  mutationsOnly: boolean;
}

export interface MindMapEndpointNode {
  id: string;
  kind: "endpoint";
  parentId: string;
  hostNodeId: string;
  hostRaw: string;
  hostDisplay: string;
  secure: boolean;
  groupPath: string;
  method: string;
  fullPath: string;
  shortLabel: string;
  fullUrl: string;
  latestEntry: HttpEntry;
  entryIds: Set<number>;
  requestCount: number;
  statusCode: number;
  hasParams: boolean;
  paramCount: number;
  inScope: boolean;
  highlight: HighlightColor | null;
  searchHaystack: string;
}

export interface MindMapGroupNode {
  id: string;
  kind: "group";
  parentId: string;
  hostNodeId: string;
  hostRaw: string;
  hostDisplay: string;
  secure: boolean;
  groupPath: string;
  fullUrl: string;
  inScope: boolean;
  endpointCount: number;
  requestCount: number;
  errorCount: number;
  paramCount: number;
  representativeEntry: HttpEntry;
  children: MindMapEndpointNode[];
  searchHaystack: string;
}

export interface MindMapHostNode {
  id: string;
  kind: "host";
  parentId: "root";
  rawHost: string;
  displayHost: string;
  secure: boolean;
  originUrl: string;
  inScope: boolean;
  endpointCount: number;
  requestCount: number;
  errorCount: number;
  paramCount: number;
  representativeEntry: HttpEntry;
  children: MindMapGroupNode[];
  searchHaystack: string;
}

export interface MindMapRootNode {
  id: "root";
  kind: "root";
  hostCount: number;
  inScopeHostCount: number;
  endpointCount: number;
  paramEndpointCount: number;
  errorEndpointCount: number;
  totalRequests: number;
  children: MindMapHostNode[];
}

export type MindMapNodeData =
  | MindMapRootNode
  | MindMapHostNode
  | MindMapGroupNode
  | MindMapEndpointNode;

interface LayoutNode {
  id: string;
  data: MindMapNodeData;
  depth: 0 | 1 | 2 | 3;
  cx: number;
  cy: number;
  w: number;
  h: number;
  angle: number;
  radius: number;
  collapsed: boolean;
  hasChildren: boolean;
  parentId: string | null;
}

interface LayoutEdge {
  id: string;
  sourceId: string;
  targetId: string;
  depth: 1 | 2 | 3;
  pathD: string;
  x1: number;
  y1: number;
  x2: number;
  y2: number;
}

interface LayoutResult {
  nodes: LayoutNode[];
  nodeById: Map<string, LayoutNode>;
  edges: LayoutEdge[];
  bounds: { minX: number; minY: number; maxX: number; maxY: number };
}

interface ContextMenuState {
  x: number;
  y: number;
  node: MindMapNodeData;
}

const MIN_SCALE = 0.2;
const MAX_SCALE = 2.2;

const ROOT_SIZE = { w: 228, h: 72 };
const HOST_SIZE = { w: 260, h: 56 };
const GROUP_SIZE = { w: 204, h: 40 };
const ENDPOINT_SIZE = { w: 344, h: 40 };

const H_GAP_01 = 84;
const H_GAP_12 = 76;
const H_GAP_23 = 76;
const V_GAP_ENDPOINT = 10;
const V_GAP_GROUP = 16;
const V_GAP_HOST = 28;

const RADIAL_H_GAP_01 = 48;
const RADIAL_H_GAP_12 = 40;
const RADIAL_H_GAP_23 = 40;

const METHOD_ORDER: Record<string, number> = {
  GET: 0,
  POST: 1,
  PUT: 2,
  PATCH: 3,
  DELETE: 4,
  HEAD: 5,
  OPTIONS: 6,
};

const MUTATION_METHODS = new Set(["POST", "PUT", "DELETE", "PATCH"]);

const EXPORT_CSS_VARS = [
  "--background",
  "--foreground",
  "--card",
  "--card-foreground",
  "--popover",
  "--popover-foreground",
  "--chrome",
  "--primary",
  "--primary-foreground",
  "--secondary",
  "--secondary-foreground",
  "--muted",
  "--muted-foreground",
  "--accent",
  "--accent-foreground",
  "--destructive",
  "--destructive-foreground",
  "--border",
  "--input",
  "--ring",
  "--sidebar-accent",
  "--brand-accent",
  "--brand-accent-fg",
  "--selection-bg",
  "--selection-border",
  "--selection-fg",
  "--selection-solid",
  "--grid-header",
  "--ok-fg",
  "--ok-bg",
  "--warn-fg",
  "--warn-bg",
  "--err-fg",
  "--err-bg",
  "--info-fg",
  "--info-bg",
  "--info-border",
  "--diff-add-border",
  "--diff-del-border",
  "--diff-mod-border",
  "--hl-red",
  "--hl-orange",
  "--hl-yellow",
  "--hl-green",
  "--hl-cyan",
  "--hl-blue",
  "--hl-pink",
  "--hl-magenta",
  "--hl-gray",
  "--ui-font-family",
  "--editor-font-family",
];

function clamp(val: number, min: number, max: number): number {
  return Math.max(min, Math.min(max, val));
}

function estimateCharWidth(ch: string, fontSize: number, mono: boolean): number {
  const code = ch.charCodeAt(0);
  if (code > 0x2e80) return fontSize * 1.02;
  if (mono) return fontSize * 0.62;
  if (ch === "i" || ch === "l" || ch === "I" || ch === "." || ch === "/" || ch === ":") {
    return fontSize * 0.34;
  }
  if (ch === "m" || ch === "w" || ch === "M" || ch === "W") {
    return fontSize * 0.78;
  }
  return fontSize * 0.56;
}

function estimateTextWidth(text: string, fontSize = 12, mono = false): number {
  let total = 0;
  for (let i = 0; i < text.length; i++) {
    total += estimateCharWidth(text[i], fontSize, mono);
  }
  return total;
}

function truncateToWidth(
  text: string,
  maxWidth: number,
  fontSize = 12,
  mono = false,
): string {
  if (estimateTextWidth(text, fontSize, mono) <= maxWidth) return text;
  const ellipsisW = estimateTextWidth("...", fontSize, mono);
  const budget = Math.max(fontSize, maxWidth - ellipsisW);
  let width = 0;
  let end = 0;
  for (let i = 0; i < text.length; i++) {
    const cw = estimateCharWidth(text[i], fontSize, mono);
    if (width + cw > budget) break;
    width += cw;
    end = i + 1;
  }
  return `${text.slice(0, Math.max(1, end))}...`;
}

function cleanHostName(rawHost: string, port: number, secure: boolean): string {
  const stripped = rawHost
    .trim()
    .replace(/^https?:\/\//i, "")
    .replace(/\/+$/, "");
  if (!stripped) return "(unknown host)";
  const hasPort = /:\d+$/.test(stripped);
  if (
    !hasPort &&
    port > 0 &&
    ((secure && port !== 443) || (!secure && port !== 80))
  ) {
    return `${stripped}:${port}`;
  }
  return stripped;
}

function buildOriginUrl(rawHost: string, displayHost: string, secure: boolean): string {
  if (/^https?:\/\//i.test(rawHost.trim())) {
    return rawHost.trim().replace(/\/+$/, "");
  }
  return `${secure ? "https" : "http"}://${displayHost}`;
}

function normalizePathname(entry: HttpEntry): string {
  let raw = (entry.path || "").trim();
  if (!raw) {
    const rawUrl = (entry.url || "/").trim();
    if (/^https?:\/\//i.test(rawUrl)) {
      try {
        raw = new URL(rawUrl).pathname;
      } catch {
        raw = rawUrl.split("?")[0] || "/";
      }
    } else {
      raw = rawUrl.split("?")[0] || "/";
    }
  }
  if (!raw.startsWith("/")) raw = `/${raw}`;
  if (raw.length > 1) raw = raw.replace(/\/+$/, "");
  return raw || "/";
}

function buildFullEntryUrl(entry: HttpEntry, originUrl: string): string {
  const rawUrl = (entry.url || "").trim();
  if (/^https?:\/\//i.test(rawUrl)) return rawUrl;
  const pathPart = rawUrl
    ? rawUrl.startsWith("/")
      ? rawUrl
      : `/${rawUrl}`
    : normalizePathname(entry);
  return `${originUrl}${pathPart}`;
}

function isParameterizedEntry(entry: HttpEntry): boolean {
  return Boolean(entry.hasParams || entry.paramCount > 0 || (entry.query && entry.query.length > 0));
}

function isErrorEntry(entry: HttpEntry): boolean {
  return entry.statusCode >= 400;
}

function isMutationEntry(entry: HttpEntry): boolean {
  return MUTATION_METHODS.has(entry.method.toUpperCase());
}

function computeRelativePath(fullPath: string, groupPath: string): string {
  if (groupPath === "/") return fullPath;
  if (fullPath === groupPath) return "/";
  if (fullPath.startsWith(`${groupPath}/`)) {
    return fullPath.slice(groupPath.length);
  }
  return fullPath;
}

interface EndpointAccumulator {
  method: string;
  fullPath: string;
  latestEntry: HttpEntry;
  entryIds: Set<number>;
  requestCount: number;
  hasParams: boolean;
  paramCount: number;
  inScope: boolean;
  highlight: HighlightColor | null;
  titles: Set<string>;
  notes: Set<string>;
}

/**
 * Builds the 4-level hierarchical Mind Map graph from HTTP entries:
 * Root -> Host (grouped by host + secure) -> Path Group (smart 1-2 segment collapse) -> Deduplicated Endpoint.
 */
export function buildMindMapGraph(
  entries: HttpEntry[],
  isEntryInScope: (entry: HttpEntry) => boolean,
  filters: MindMapQuickFilters,
): MindMapRootNode {
  const filteredEntries = entries.filter((entry) => {
    if (filters.inScopeOnly && !isEntryInScope(entry)) return false;
    if (filters.paramsOnly && !isParameterizedEntry(entry)) return false;
    if (filters.errorsOnly && !isErrorEntry(entry)) return false;
    if (filters.mutationsOnly && !isMutationEntry(entry)) return false;
    return true;
  });

  interface HostBucket {
    id: string;
    rawHost: string;
    displayHost: string;
    secure: boolean;
    originUrl: string;
    inScope: boolean;
    representativeEntry: HttpEntry;
    requestCount: number;
    endpoints: Map<string, EndpointAccumulator>;
  }

  const hostBuckets = new Map<string, HostBucket>();

  for (const entry of filteredEntries) {
    const displayHost = cleanHostName(entry.host, entry.port, entry.secure);
    const originUrl = buildOriginUrl(entry.host, displayHost, entry.secure);
    const hostKey = `host::${entry.secure ? "https" : "http"}::${displayHost.toLowerCase()}`;
    const entryScope = isEntryInScope(entry);

    let hostBucket = hostBuckets.get(hostKey);
    if (!hostBucket) {
      hostBucket = {
        id: hostKey,
        rawHost: entry.host || originUrl,
        displayHost,
        secure: entry.secure,
        originUrl,
        inScope: entryScope,
        representativeEntry: entry,
        requestCount: 0,
        endpoints: new Map(),
      };
      hostBuckets.set(hostKey, hostBucket);
    }

    hostBucket.requestCount += 1;
    if (entryScope) hostBucket.inScope = true;
    if (entry.id >= hostBucket.representativeEntry.id) {
      hostBucket.representativeEntry = entry;
    }

    const method = (entry.method || "GET").toUpperCase();
    const pathname = normalizePathname(entry);
    const epKey = `${method} ${pathname}`;

    let acc = hostBucket.endpoints.get(epKey);
    if (!acc) {
      acc = {
        method,
        fullPath: pathname,
        latestEntry: entry,
        entryIds: new Set([entry.id]),
        requestCount: 1,
        hasParams: isParameterizedEntry(entry),
        paramCount: entry.paramCount || (entry.query ? 1 : 0),
        inScope: entryScope,
        highlight: entry.highlight ?? null,
        titles: new Set(entry.title ? [entry.title] : []),
        notes: new Set(entry.notes ? [entry.notes] : []),
      };
      hostBucket.endpoints.set(epKey, acc);
    } else {
      acc.requestCount += 1;
      acc.entryIds.add(entry.id);
      if (isParameterizedEntry(entry)) acc.hasParams = true;
      acc.paramCount = Math.max(acc.paramCount, entry.paramCount || 0);
      if (entryScope) acc.inScope = true;
      if (entry.title) acc.titles.add(entry.title);
      if (entry.notes) acc.notes.add(entry.notes);
      if (entry.id >= acc.latestEntry.id) {
        acc.latestEntry = entry;
        if (entry.highlight !== undefined) {
          acc.highlight = entry.highlight ?? acc.highlight;
        }
      } else if (!acc.highlight && entry.highlight) {
        acc.highlight = entry.highlight;
      }
    }
  }

  let totalEndpoints = 0;
  let totalParamEndpoints = 0;
  let totalErrorEndpoints = 0;
  let inScopeHostCount = 0;

  const hostNodes: MindMapHostNode[] = [];

  for (const hb of hostBuckets.values()) {
    // Group deduplicated endpoints cleanly by first 1-2 path segments with single-child chain collapse.
    const rootLevelAccs: EndpointAccumulator[] = [];
    const firstSegmentBuckets = new Map<
      string,
      {
        direct: EndpointAccumulator[];
        secondLevel: Map<string, EndpointAccumulator[]>;
      }
    >();

    for (const acc of hb.endpoints.values()) {
      const segments = acc.fullPath.split("/").filter(Boolean);
      if (segments.length <= 1) {
        rootLevelAccs.push(acc);
        continue;
      }
      const s0 = segments[0];
      let bucket = firstSegmentBuckets.get(s0);
      if (!bucket) {
        bucket = { direct: [], secondLevel: new Map() };
        firstSegmentBuckets.set(s0, bucket);
      }
      if (segments.length === 2) {
        bucket.direct.push(acc);
      } else {
        const s1 = segments[1];
        const sub = bucket.secondLevel.get(s1);
        if (sub) {
          sub.push(acc);
        } else {
          bucket.secondLevel.set(s1, [acc]);
        }
      }
    }

    const groupedBuckets = new Map<string, EndpointAccumulator[]>();
    if (rootLevelAccs.length > 0) {
      groupedBuckets.set("/", rootLevelAccs);
    }

    for (const [s0, bucket] of firstSegmentBuckets.entries()) {
      const subEntries = Array.from(bucket.secondLevel.entries());
      if (bucket.direct.length === 0 && subEntries.length === 1) {
        // Collapse single-child redundant chain (e.g. /api -> /api/v2)
        const [s1, items] = subEntries[0];
        let collapsedPrefix = `/${s0}/${s1}`;
        // If all endpoints share a 3rd directory segment before their leaf, collapse one more tidy step
        if (items.length > 0) {
          const thirdSegs = new Set<string>();
          let allDeepEnough = true;
          for (const item of items) {
            const parts = item.fullPath.split("/").filter(Boolean);
            if (parts.length < 4) {
              allDeepEnough = false;
              break;
            }
            thirdSegs.add(parts[2]);
          }
          if (allDeepEnough && thirdSegs.size === 1) {
            const onlyThird = Array.from(thirdSegs)[0];
            collapsedPrefix = `${collapsedPrefix}/${onlyThird}`;
          }
        }
        groupedBuckets.set(collapsedPrefix, items);
      } else if (
        subEntries.length > 1 &&
        (subEntries.some(([, items]) => items.length >= 2) ||
          subEntries.reduce((sum, [, items]) => sum + items.length, 0) > 6)
      ) {
        // Split into crisp 2-segment groups (e.g. /api/v1 and /api/v2)
        if (bucket.direct.length > 0) {
          groupedBuckets.set(`/${s0}`, bucket.direct);
        }
        for (const [s1, items] of subEntries) {
          groupedBuckets.set(`/${s0}/${s1}`, items);
        }
      } else {
        // Keep a single tidy 1-segment group (e.g. /auth, /assets)
        const merged: EndpointAccumulator[] = [...bucket.direct];
        for (const [, items] of subEntries) {
          merged.push(...items);
        }
        groupedBuckets.set(`/${s0}`, merged);
      }
    }

    const groupNodes: MindMapGroupNode[] = [];
    let hostErrorCount = 0;
    let hostParamCount = 0;

    for (const [groupPath, accs] of groupedBuckets.entries()) {
      const groupId = `grp::${hb.id}::${groupPath}`;
      const endpointNodes: MindMapEndpointNode[] = accs.map((acc) => {
        const fullUrl = buildFullEntryUrl(acc.latestEntry, hb.originUrl);
        const shortLabel = computeRelativePath(acc.fullPath, groupPath);
        const epId = `ep::${hb.id}::${acc.method}::${acc.fullPath}`;
        const statusCode = acc.latestEntry.statusCode || 0;
        const searchHaystack = [
          hb.displayHost,
          acc.method,
          acc.fullPath,
          shortLabel,
          fullUrl,
          String(statusCode),
          acc.latestEntry.mimeType,
          ...acc.titles,
          ...acc.notes,
        ]
          .filter(Boolean)
          .join(" ")
          .toLowerCase();

        return {
          id: epId,
          kind: "endpoint",
          parentId: groupId,
          hostNodeId: hb.id,
          hostRaw: hb.rawHost,
          hostDisplay: hb.displayHost,
          secure: hb.secure,
          groupPath,
          method: acc.method,
          fullPath: acc.fullPath,
          shortLabel,
          fullUrl,
          latestEntry: acc.latestEntry,
          entryIds: acc.entryIds,
          requestCount: acc.requestCount,
          statusCode,
          hasParams: acc.hasParams,
          paramCount: acc.paramCount,
          inScope: acc.inScope,
          highlight: acc.highlight,
          searchHaystack,
        };
      });

      endpointNodes.sort((a, b) => {
        const pathCmp = a.shortLabel.localeCompare(b.shortLabel);
        if (pathCmp !== 0) return pathCmp;
        const ma = METHOD_ORDER[a.method] ?? 99;
        const mb = METHOD_ORDER[b.method] ?? 99;
        if (ma !== mb) return ma - mb;
        return a.method.localeCompare(b.method);
      });

      let groupRep = endpointNodes[0].latestEntry;
      let groupRequests = 0;
      let groupErrors = 0;
      let groupParams = 0;
      let groupInScope = false;

      for (const ep of endpointNodes) {
        groupRequests += ep.requestCount;
        if (ep.statusCode >= 400) groupErrors += 1;
        if (ep.hasParams) groupParams += 1;
        if (ep.inScope) groupInScope = true;
        if (ep.latestEntry.id >= groupRep.id) groupRep = ep.latestEntry;
      }

      hostErrorCount += groupErrors;
      hostParamCount += groupParams;

      const groupFullUrl =
        groupPath === "/" ? `${hb.originUrl}/` : `${hb.originUrl}${groupPath}`;

      groupNodes.push({
        id: groupId,
        kind: "group",
        parentId: hb.id,
        hostNodeId: hb.id,
        hostRaw: hb.rawHost,
        hostDisplay: hb.displayHost,
        secure: hb.secure,
        groupPath,
        fullUrl: groupFullUrl,
        inScope: groupInScope,
        endpointCount: endpointNodes.length,
        requestCount: groupRequests,
        errorCount: groupErrors,
        paramCount: groupParams,
        representativeEntry: groupRep,
        children: endpointNodes,
        searchHaystack: `${hb.displayHost} ${groupPath} ${groupFullUrl}`.toLowerCase(),
      });
    }

    groupNodes.sort((a, b) => {
      if (a.groupPath === "/") return -1;
      if (b.groupPath === "/") return 1;
      return a.groupPath.localeCompare(b.groupPath);
    });

    const hostEndpointCount = hb.endpoints.size;
    totalEndpoints += hostEndpointCount;
    totalParamEndpoints += hostParamCount;
    totalErrorEndpoints += hostErrorCount;
    if (hb.inScope) inScopeHostCount += 1;

    hostNodes.push({
      id: hb.id,
      kind: "host",
      parentId: "root",
      rawHost: hb.rawHost,
      displayHost: hb.displayHost,
      secure: hb.secure,
      originUrl: hb.originUrl,
      inScope: hb.inScope,
      endpointCount: hostEndpointCount,
      requestCount: hb.requestCount,
      errorCount: hostErrorCount,
      paramCount: hostParamCount,
      representativeEntry: hb.representativeEntry,
      children: groupNodes,
      searchHaystack: `${hb.displayHost} ${hb.originUrl} ${hb.secure ? "https" : "http"}`.toLowerCase(),
    });
  }

  hostNodes.sort((a, b) => {
    if (a.inScope !== b.inScope) return a.inScope ? -1 : 1;
    const hostCmp = a.displayHost.localeCompare(b.displayHost);
    if (hostCmp !== 0) return hostCmp;
    if (a.secure !== b.secure) return a.secure ? -1 : 1;
    return 0;
  });

  return {
    id: "root",
    kind: "root",
    hostCount: hostNodes.length,
    inScopeHostCount,
    endpointCount: totalEndpoints,
    paramEndpointCount: totalParamEndpoints,
    errorEndpointCount: totalErrorEndpoints,
    totalRequests: filteredEntries.length,
    children: hostNodes,
  };
}

function getNodeChildren(node: MindMapNodeData): MindMapNodeData[] {
  if (node.kind === "endpoint") return [];
  return node.children;
}

function getNodeSize(kind: MindMapNodeData["kind"]): { w: number; h: number } {
  switch (kind) {
    case "root":
      return ROOT_SIZE;
    case "host":
      return HOST_SIZE;
    case "group":
      return GROUP_SIZE;
    case "endpoint":
      return ENDPOINT_SIZE;
  }
}

function computeHorizontalLayout(
  root: MindMapRootNode,
  collapsedIds: Set<string>,
): LayoutResult {
  const nodes: LayoutNode[] = [];
  const nodeById = new Map<string, LayoutNode>();
  const edges: LayoutEdge[] = [];

  const xLeftByDepth: Record<0 | 1 | 2 | 3, number> = {
    0: 0,
    1: ROOT_SIZE.w + H_GAP_01,
    2: ROOT_SIZE.w + H_GAP_01 + HOST_SIZE.w + H_GAP_12,
    3: ROOT_SIZE.w + H_GAP_01 + HOST_SIZE.w + H_GAP_12 + GROUP_SIZE.w + H_GAP_23,
  };

  const gapForParentDepth = (depth: 0 | 1 | 2 | 3): number => {
    if (depth === 0) return V_GAP_HOST;
    if (depth === 1) return V_GAP_GROUP;
    return V_GAP_ENDPOINT;
  };

  const subtreeHeight = new Map<string, number>();

  const measure = (node: MindMapNodeData, depth: 0 | 1 | 2 | 3): number => {
    const size = getNodeSize(node.kind);
    const children = getNodeChildren(node);
    const isCollapsed = collapsedIds.has(node.id);
    if (children.length === 0 || isCollapsed) {
      subtreeHeight.set(node.id, size.h);
      return size.h;
    }
    const gap = gapForParentDepth(depth);
    let total = 0;
    for (let i = 0; i < children.length; i++) {
      total += measure(children[i], (depth + 1) as 0 | 1 | 2 | 3);
      if (i > 0) total += gap;
    }
    const h = Math.max(size.h, total);
    subtreeHeight.set(node.id, h);
    return h;
  };

  measure(root, 0);

  const place = (
    node: MindMapNodeData,
    depth: 0 | 1 | 2 | 3,
    topY: number,
    parentId: string | null,
  ) => {
    const size = getNodeSize(node.kind);
    const hTotal = subtreeHeight.get(node.id) ?? size.h;
    const cx = xLeftByDepth[depth] + size.w / 2;
    const cy = topY + hTotal / 2;
    const children = getNodeChildren(node);
    const isCollapsed = collapsedIds.has(node.id);

    const layoutNode: LayoutNode = {
      id: node.id,
      data: node,
      depth,
      cx,
      cy,
      w: size.w,
      h: size.h,
      angle: 0,
      radius: 0,
      collapsed: isCollapsed,
      hasChildren: children.length > 0,
      parentId,
    };
    nodes.push(layoutNode);
    nodeById.set(node.id, layoutNode);

    if (children.length > 0 && !isCollapsed) {
      const gap = gapForParentDepth(depth);
      let childrenSum = 0;
      for (let i = 0; i < children.length; i++) {
        childrenSum += subtreeHeight.get(children[i].id) ?? getNodeSize(children[i].kind).h;
        if (i > 0) childrenSum += gap;
      }
      let cursorY = topY + (hTotal - childrenSum) / 2;
      for (const child of children) {
        const ch = subtreeHeight.get(child.id) ?? getNodeSize(child.kind).h;
        place(child, (depth + 1) as 0 | 1 | 2 | 3, cursorY, node.id);
        cursorY += ch + gap;
      }
    }
  };

  place(root, 0, 0, null);

  for (const node of nodes) {
    if (!node.parentId) continue;
    const parent = nodeById.get(node.parentId);
    if (!parent) continue;
    const x1 = parent.cx + parent.w / 2;
    const y1 = parent.cy;
    const x2 = node.cx - node.w / 2;
    const y2 = node.cy;
    const mx = (x1 + x2) / 2;
    edges.push({
      id: `edge::${parent.id}::${node.id}`,
      sourceId: parent.id,
      targetId: node.id,
      depth: node.depth as 1 | 2 | 3,
      pathD: `M ${x1} ${y1} C ${mx} ${y1}, ${mx} ${y2}, ${x2} ${y2}`,
      x1,
      y1,
      x2,
      y2,
    });
  }

  return {
    nodes,
    nodeById,
    edges,
    bounds: computeBounds(nodes),
  };
}

function computeRadialLayout(
  root: MindMapRootNode,
  collapsedIds: Set<string>,
): LayoutResult {
  const nodes: LayoutNode[] = [];
  const nodeById = new Map<string, LayoutNode>();
  const edges: LayoutEdge[] = [];

  const gapForParentDepth = (depth: 0 | 1 | 2 | 3): number => {
    if (depth === 0) return V_GAP_HOST;
    if (depth === 1) return V_GAP_GROUP;
    return V_GAP_ENDPOINT;
  };

  const subtreeHeight = new Map<string, number>();
  const measure = (node: MindMapNodeData, depth: 0 | 1 | 2 | 3): number => {
    const size = getNodeSize(node.kind);
    const children = getNodeChildren(node);
    const isCollapsed = collapsedIds.has(node.id);
    if (children.length === 0 || isCollapsed) {
      subtreeHeight.set(node.id, size.h);
      return size.h;
    }
    const gap = gapForParentDepth(depth);
    let total = 0;
    for (let i = 0; i < children.length; i++) {
      total += measure(children[i], (depth + 1) as 0 | 1 | 2 | 3);
      if (i > 0) total += gap;
    }
    const h = Math.max(size.h, total);
    subtreeHeight.set(node.id, h);
    return h;
  };
  measure(root, 0);

  const rootNode: LayoutNode = {
    id: root.id,
    data: root,
    depth: 0,
    cx: 0,
    cy: 0,
    w: ROOT_SIZE.w,
    h: ROOT_SIZE.h,
    angle: 0,
    radius: 0,
    collapsed: collapsedIds.has(root.id),
    hasChildren: root.children.length > 0,
    parentId: null,
  };
  nodes.push(rootNode);
  nodeById.set(root.id, rootNode);

  if (root.children.length > 0 && !collapsedIds.has(root.id)) {
    const distByDepth: Record<1 | 2 | 3, number> = {
      1: ROOT_SIZE.w / 2 + RADIAL_H_GAP_01 + HOST_SIZE.w / 2,
      2:
        ROOT_SIZE.w / 2 +
        RADIAL_H_GAP_01 +
        HOST_SIZE.w +
        RADIAL_H_GAP_12 +
        GROUP_SIZE.w / 2,
      3:
        ROOT_SIZE.w / 2 +
        RADIAL_H_GAP_01 +
        HOST_SIZE.w +
        RADIAL_H_GAP_12 +
        GROUP_SIZE.w +
        RADIAL_H_GAP_23 +
        ENDPOINT_SIZE.w / 2,
    };

    // Split hosts symmetrically across Right (+1) and Left (-1) wings around the central hub.
    const rightHosts: MindMapHostNode[] = [];
    const leftHosts: MindMapHostNode[] = [];
    let rightLoad = 0;
    let leftLoad = 0;

    for (let i = 0; i < root.children.length; i++) {
      const host = root.children[i];
      const h = subtreeHeight.get(host.id) ?? HOST_SIZE.h;
      if (i === 0) {
        rightHosts.push(host);
        rightLoad += h;
      } else if (i === 1) {
        leftHosts.push(host);
        leftLoad += h;
      } else if (rightLoad <= leftLoad) {
        rightHosts.push(host);
        rightLoad += h + V_GAP_HOST;
      } else {
        leftHosts.push(host);
        leftLoad += h + V_GAP_HOST;
      }
    }

    const nodeSide = new Map<string, 1 | -1>();

    const placeWingNode = (
      node: MindMapNodeData,
      depth: 1 | 2 | 3,
      topY: number,
      parentId: string,
      side: 1 | -1,
    ) => {
      const size = getNodeSize(node.kind);
      const hTotal = subtreeHeight.get(node.id) ?? size.h;
      const cx = side * distByDepth[depth];
      const cy = topY + hTotal / 2;
      const children = getNodeChildren(node);
      const isCollapsed = collapsedIds.has(node.id);

      const layoutNode: LayoutNode = {
        id: node.id,
        data: node,
        depth,
        cx,
        cy,
        w: size.w,
        h: size.h,
        angle: Math.atan2(cy, cx),
        radius: distByDepth[depth],
        collapsed: isCollapsed,
        hasChildren: children.length > 0,
        parentId,
      };
      nodes.push(layoutNode);
      nodeById.set(node.id, layoutNode);
      nodeSide.set(node.id, side);

      if (children.length > 0 && !isCollapsed && depth < 3) {
        const gap = gapForParentDepth(depth);
        let childrenSum = 0;
        for (let i = 0; i < children.length; i++) {
          childrenSum +=
            subtreeHeight.get(children[i].id) ?? getNodeSize(children[i].kind).h;
          if (i > 0) childrenSum += gap;
        }
        let cursorY = topY + (hTotal - childrenSum) / 2;
        for (const child of children) {
          const ch = subtreeHeight.get(child.id) ?? getNodeSize(child.kind).h;
          placeWingNode(
            child,
            (depth + 1) as 1 | 2 | 3,
            cursorY,
            node.id,
            side,
          );
          cursorY += ch + gap;
        }
      }
    };

    const layoutWing = (wingHosts: MindMapHostNode[], side: 1 | -1) => {
      if (wingHosts.length === 0) return;
      let totalH = 0;
      for (let i = 0; i < wingHosts.length; i++) {
        totalH += subtreeHeight.get(wingHosts[i].id) ?? HOST_SIZE.h;
        if (i > 0) totalH += V_GAP_HOST;
      }
      let cursorY = -totalH / 2;
      for (const host of wingHosts) {
        const hh = subtreeHeight.get(host.id) ?? HOST_SIZE.h;
        placeWingNode(host, 1, cursorY, root.id, side);
        cursorY += hh + V_GAP_HOST;
      }
    };

    layoutWing(rightHosts, 1);
    layoutWing(leftHosts, -1);

    for (const node of nodes) {
      if (!node.parentId) continue;
      const parent = nodeById.get(node.parentId);
      if (!parent) continue;
      const side = nodeSide.get(node.id) ?? 1;
      const x1 = side > 0 ? parent.cx + parent.w / 2 : parent.cx - parent.w / 2;
      const y1 = parent.cy;
      const x2 = side > 0 ? node.cx - node.w / 2 : node.cx + node.w / 2;
      const y2 = node.cy;
      const mx = (x1 + x2) / 2;
      edges.push({
        id: `edge::${parent.id}::${node.id}`,
        sourceId: parent.id,
        targetId: node.id,
        depth: node.depth as 1 | 2 | 3,
        pathD: `M ${x1} ${y1} C ${mx} ${y1}, ${mx} ${y2}, ${x2} ${y2}`,
        x1,
        y1,
        x2,
        y2,
      });
    }
  }

  return {
    nodes,
    nodeById,
    edges,
    bounds: computeBounds(nodes),
  };
}

function computeBounds(nodes: LayoutNode[]): {
  minX: number;
  minY: number;
  maxX: number;
  maxY: number;
} {
  if (nodes.length === 0) {
    return { minX: -120, minY: -60, maxX: 120, maxY: 60 };
  }
  let minX = Infinity;
  let minY = Infinity;
  let maxX = -Infinity;
  let maxY = -Infinity;
  for (const n of nodes) {
    minX = Math.min(minX, n.cx - n.w / 2);
    minY = Math.min(minY, n.cy - n.h / 2);
    maxX = Math.max(maxX, n.cx + n.w / 2);
    maxY = Math.max(maxY, n.cy + n.h / 2);
  }
  return { minX, minY, maxX, maxY };
}

function getMethodTone(method: string): { fg: string; border: string } {
  const m = method.toUpperCase();
  if (m === "POST") {
    return { fg: "var(--ok-fg)", border: "var(--diff-add-border)" };
  }
  if (m === "PUT" || m === "PATCH") {
    return { fg: "var(--warn-fg)", border: "var(--diff-mod-border)" };
  }
  if (m === "DELETE") {
    return { fg: "var(--err-fg)", border: "var(--diff-del-border)" };
  }
  return { fg: "var(--info-fg)", border: "var(--info-border)" };
}

function getStatusTone(statusCode: number): { fg: string; border: string } {
  if (statusCode >= 500) {
    return { fg: "var(--err-fg)", border: "var(--diff-del-border)" };
  }
  if (statusCode >= 400) {
    return { fg: "var(--warn-fg)", border: "var(--diff-mod-border)" };
  }
  if (statusCode >= 300) {
    return { fg: "var(--info-fg)", border: "var(--info-border)" };
  }
  if (statusCode >= 200) {
    return { fg: "var(--ok-fg)", border: "var(--diff-add-border)" };
  }
  return { fg: "var(--muted-foreground)", border: "var(--border)" };
}

function formatByteCount(length: number, unit: string): string {
  return `${length.toLocaleString()} ${unit}`;
}

function copyTextToClipboard(text: string): boolean {
  if (typeof navigator !== "undefined" && navigator.clipboard?.writeText) {
    void navigator.clipboard.writeText(text).catch(() => {});
    return true;
  }
  if (typeof document === "undefined") return false;
  try {
    const ta = document.createElement("textarea");
    ta.value = text;
    ta.style.position = "fixed";
    ta.style.opacity = "0";
    document.body.appendChild(ta);
    ta.focus();
    ta.select();
    document.execCommand("copy");
    ta.remove();
    return true;
  } catch {
    return false;
  }
}

/**
 * Interactive SVG Mind Map visualization for Target HTTP traffic.
 * Supports Horizontal and Radial layouts, pan/zoom, live search with match jump,
 * quick filter chips, branch collapse/expand, context menu actions, and standalone SVG export.
 */
export function TargetMindMap({
  entries,
  scopeRules,
  isEntryInScope,
  selectedEntryId,
  onSelectEntry,
  onAddHostToScope,
  onSendToRepeater,
  onSendToIntruder,
  onSendToOrganizer,
  labels: labelOverrides,
}: TargetMindMapProps) {
  const labels = React.useMemo<TargetMindMapLabels>(
    () => ({ ...DEFAULT_TARGET_MIND_MAP_LABELS, ...labelOverrides }),
    [labelOverrides],
  );

  const [layoutMode, setLayoutMode] =
    React.useState<MindMapLayoutMode>("horizontal");
  const [searchQuery, setSearchQuery] = React.useState("");
  const [matchCursor, setMatchCursor] = React.useState(0);
  const [filters, setFilters] = React.useState<MindMapQuickFilters>({
    inScopeOnly: false,
    paramsOnly: false,
    errorsOnly: false,
    mutationsOnly: false,
  });
  const [collapsedIds, setCollapsedIds] = React.useState<Set<string>>(
    () => new Set(),
  );
  const [selectedNodeId, setSelectedNodeId] = React.useState<string | null>(
    null,
  );
  const [hoveredNodeId, setHoveredNodeId] = React.useState<string | null>(null);
  const [viewport, setViewport] = React.useState({ x: 48, y: 48, scale: 1 });
  const [isPanning, setIsPanning] = React.useState(false);
  const [contextMenu, setContextMenu] = React.useState<ContextMenuState | null>(
    null,
  );
  const [hudFeedback, setHudFeedback] = React.useState<string | null>(null);

  const containerRef = React.useRef<HTMLDivElement | null>(null);
  const svgRef = React.useRef<SVGSVGElement | null>(null);
  const contextMenuRef = React.useRef<HTMLDivElement | null>(null);
  const panOriginRef = React.useRef<{
    pointerId: number;
    startX: number;
    startY: number;
    originX: number;
    originY: number;
  } | null>(null);
  const hasAutoFittedRef = React.useRef(false);
  const feedbackTimerRef = React.useRef<number | null>(null);

  const showFeedback = React.useCallback((message: string) => {
    setHudFeedback(message);
    if (feedbackTimerRef.current !== null) {
      window.clearTimeout(feedbackTimerRef.current);
    }
    feedbackTimerRef.current = window.setTimeout(() => {
      setHudFeedback((cur) => (cur === message ? null : cur));
      feedbackTimerRef.current = null;
    }, 2400);
  }, []);

  React.useEffect(() => {
    return () => {
      if (feedbackTimerRef.current !== null) {
        window.clearTimeout(feedbackTimerRef.current);
      }
    };
  }, []);

  const hasActiveFilters =
    filters.inScopeOnly ||
    filters.paramsOnly ||
    filters.errorsOnly ||
    filters.mutationsOnly;

  // Build hierarchical graph (recomputes cleanly when entries, scopeRules, or filters change).
  const graph = React.useMemo(
    () => buildMindMapGraph(entries, isEntryInScope, filters),
    // eslint-disable-next-line react-hooks/exhaustive-deps
    [entries, scopeRules, isEntryInScope, filters],
  );

  // Build ancestor map & node lookup across the full graph (including collapsed branches).
  const fullGraphIndex = React.useMemo(() => {
    const byId = new Map<string, MindMapNodeData>();
    const ancestors = new Map<string, string[]>();
    const allNodes: MindMapNodeData[] = [];

    const walk = (node: MindMapNodeData, trail: string[]) => {
      byId.set(node.id, node);
      ancestors.set(node.id, trail);
      allNodes.push(node);
      const nextTrail = [...trail, node.id];
      for (const child of getNodeChildren(node)) {
        walk(child, nextTrail);
      }
    };
    walk(graph, []);

    return { byId, ancestors, allNodes };
  }, [graph]);

  // Compute layout from graph + mode + collapsed branches.
  const layout = React.useMemo<LayoutResult>(() => {
    if (layoutMode === "radial") {
      return computeRadialLayout(graph, collapsedIds);
    }
    return computeHorizontalLayout(graph, collapsedIds);
  }, [graph, layoutMode, collapsedIds]);

  // Determine which node corresponds to the active selection (endpoint matching selectedEntryId or clicked node).
  const activeSelectedNodeId = React.useMemo(() => {
    if (selectedNodeId && fullGraphIndex.byId.has(selectedNodeId)) {
      const candidate = fullGraphIndex.byId.get(selectedNodeId);
      if (candidate?.kind === "endpoint") {
        if (selectedEntryId === null || candidate.entryIds.has(selectedEntryId)) {
          return candidate.id;
        }
      } else if (candidate) {
        if (
          selectedEntryId === null ||
          (candidate.kind === "host" &&
            candidate.representativeEntry.id === selectedEntryId) ||
          (candidate.kind === "group" &&
            candidate.representativeEntry.id === selectedEntryId)
        ) {
          return candidate.id;
        }
      }
    }
    if (selectedEntryId !== null) {
      for (const node of fullGraphIndex.allNodes) {
        if (node.kind === "endpoint" && node.entryIds.has(selectedEntryId)) {
          return node.id;
        }
      }
    }
    return null;
  }, [selectedNodeId, selectedEntryId, fullGraphIndex]);

  // Ancestor chain for active selected node so its path back to root illuminates.
  const selectedChainIds = React.useMemo(() => {
    const set = new Set<string>();
    if (!activeSelectedNodeId) return set;
    set.add(activeSelectedNodeId);
    const trail = fullGraphIndex.ancestors.get(activeSelectedNodeId);
    if (trail) {
      for (const id of trail) set.add(id);
    }
    return set;
  }, [activeSelectedNodeId, fullGraphIndex]);

  // Live search matching (across all hosts, groups, endpoints; highlights matches + dims non-matches).
  const normalizedQuery = searchQuery.trim().toLowerCase();
  const searchState = React.useMemo(() => {
    const directMatches: string[] = [];
    const directMatchSet = new Set<string>();
    const ancestorMatchSet = new Set<string>();

    if (!normalizedQuery) {
      return { directMatches, directMatchSet, ancestorMatchSet };
    }

    for (const node of fullGraphIndex.allNodes) {
      if (node.kind === "root") continue;
      if (node.searchHaystack.includes(normalizedQuery)) {
        directMatches.push(node.id);
        directMatchSet.add(node.id);
        const trail = fullGraphIndex.ancestors.get(node.id);
        if (trail) {
          for (const ancId of trail) ancestorMatchSet.add(ancId);
        }
      }
    }

    return { directMatches, directMatchSet, ancestorMatchSet };
  }, [normalizedQuery, fullGraphIndex]);

  React.useEffect(() => {
    setMatchCursor(0);
  }, [normalizedQuery]);

  const layoutRef = React.useRef<LayoutResult>(layout);
  layoutRef.current = layout;

  const fitView = React.useCallback((targetLayout?: LayoutResult) => {
    const el = containerRef.current;
    const activeLayout = targetLayout ?? layoutRef.current;
    if (!el) return;
    const cw = el.clientWidth;
    const ch = el.clientHeight;
    if (cw <= 0 || ch <= 0) return;

    const { minX, minY, maxX, maxY } = activeLayout.bounds;
    const pad = 44;
    const bw = Math.max(1, maxX - minX);
    const bh = Math.max(1, maxY - minY);
    const scale = clamp(
      Math.min((cw - pad * 2) / bw, (ch - pad * 2) / bh),
      MIN_SCALE,
      1.1,
    );
    const cx = (minX + maxX) / 2;
    const cy = (minY + maxY) / 2;
    setViewport({
      scale,
      x: cw / 2 - cx * scale,
      y: ch / 2 - cy * scale,
    });
  }, []);

  const hasHosts = graph.hostCount > 0;

  // Auto-fit once when graph becomes populated, and whenever the user switches layout mode.
  React.useEffect(() => {
    if (!hasHosts) return;
    const el = containerRef.current;
    if (!el) return;
    if (el.clientWidth > 0 && el.clientHeight > 0) {
      fitView();
      hasAutoFittedRef.current = true;
      return;
    }
    const ro = new ResizeObserver(() => {
      if (!hasAutoFittedRef.current && el.clientWidth > 0 && el.clientHeight > 0) {
        fitView();
        hasAutoFittedRef.current = true;
      }
    });
    ro.observe(el);
    return () => ro.disconnect();
  }, [layoutMode, hasHosts, fitView]);

  const zoomAtPoint = React.useCallback(
    (factor: number, clientOffsetX?: number, clientOffsetY?: number) => {
      const el = containerRef.current;
      if (!el) return;
      const px = clientOffsetX ?? el.clientWidth / 2;
      const py = clientOffsetY ?? el.clientHeight / 2;
      setViewport((prev) => {
        const nextScale = clamp(prev.scale * factor, MIN_SCALE, MAX_SCALE);
        const ratio = nextScale / prev.scale;
        return {
          scale: nextScale,
          x: px - (px - prev.x) * ratio,
          y: py - (py - prev.y) * ratio,
        };
      });
    },
    [],
  );

  const resetZoomTo100 = React.useCallback(() => {
    const el = containerRef.current;
    if (!el) return;
    const cw = el.clientWidth;
    const ch = el.clientHeight;
    const { minX, minY, maxX, maxY } = layout.bounds;
    const cx = (minX + maxX) / 2;
    const cy = (minY + maxY) / 2;
    setViewport({
      scale: 1,
      x: cw / 2 - cx,
      y: ch / 2 - cy,
    });
  }, [layout.bounds]);

  // Attach non-passive wheel listener so zooming toward cursor never scrolls the outer container.
  React.useEffect(() => {
    const el = containerRef.current;
    if (!el) return;
    const onWheel = (e: WheelEvent) => {
      e.preventDefault();
      setContextMenu(null);
      const rect = el.getBoundingClientRect();
      const px = e.clientX - rect.left;
      const py = e.clientY - rect.top;
      const clampedDelta = clamp(e.deltaY, -160, 160);
      const factor = Math.exp(-clampedDelta * 0.0018);
      zoomAtPoint(factor, px, py);
    };
    el.addEventListener("wheel", onWheel, { passive: false });
    return () => el.removeEventListener("wheel", onWheel);
  }, [zoomAtPoint]);

  // Dismiss floating context menu on outside click, Escape, or window blur, and focus first item on open.
  React.useEffect(() => {
    if (!contextMenu) return;
    const firstItem = contextMenuRef.current?.querySelector<HTMLButtonElement>(
      'button[role="menuitem"]:not(:disabled)',
    );
    firstItem?.focus();
    const handlePointerDown = (e: PointerEvent) => {
      if (
        contextMenuRef.current &&
        contextMenuRef.current.contains(e.target as Node)
      ) {
        return;
      }
      setContextMenu(null);
    };
    const handleKeyDown = (e: KeyboardEvent) => {
      if (e.key === "Escape") {
        setContextMenu(null);
      }
    };
    const handleBlur = () => setContextMenu(null);
    window.addEventListener("pointerdown", handlePointerDown, true);
    window.addEventListener("keydown", handleKeyDown);
    window.addEventListener("blur", handleBlur);
    return () => {
      window.removeEventListener("pointerdown", handlePointerDown, true);
      window.removeEventListener("keydown", handleKeyDown);
      window.removeEventListener("blur", handleBlur);
    };
  }, [contextMenu]);

  const handleContextMenuKeyDown = (e: React.KeyboardEvent<HTMLDivElement>) => {
    const items = Array.from(
      e.currentTarget.querySelectorAll<HTMLButtonElement>(
        'button[role="menuitem"]:not(:disabled)',
      ),
    );
    if (items.length === 0) return;
    const activeIdx = items.indexOf(document.activeElement as HTMLButtonElement);
    if (e.key === "ArrowDown") {
      e.preventDefault();
      items[(activeIdx + 1 + items.length) % items.length]?.focus();
    } else if (e.key === "ArrowUp") {
      e.preventDefault();
      items[(activeIdx - 1 + items.length) % items.length]?.focus();
    } else if (e.key === "Home") {
      e.preventDefault();
      items[0]?.focus();
    } else if (e.key === "End") {
      e.preventDefault();
      items[items.length - 1]?.focus();
    }
  };

  const toggleCollapseNode = React.useCallback((nodeId: string) => {
    setCollapsedIds((prev) => {
      const next = new Set(prev);
      if (next.has(nodeId)) {
        next.delete(nodeId);
      } else {
        next.add(nodeId);
      }
      return next;
    });
  }, []);

  const handleExpandAll = React.useCallback(() => {
    setCollapsedIds(new Set());
  }, []);

  const handleCollapseHosts = React.useCallback(() => {
    const next = new Set<string>();
    for (const host of graph.children) {
      next.add(host.id);
    }
    setCollapsedIds(next);
  }, [graph.children]);

  const centerOnNode = React.useCallback((node: LayoutNode) => {
    const el = containerRef.current;
    if (!el) return;
    const cw = el.clientWidth;
    const ch = el.clientHeight;
    setViewport((prev) => {
      const nextScale = clamp(Math.max(prev.scale, 0.9), MIN_SCALE, MAX_SCALE);
      return {
        scale: nextScale,
        x: cw / 2 - node.cx * nextScale,
        y: ch / 2 - node.cy * nextScale,
      };
    });
  }, []);

  // Pending jump target when expanding collapsed ancestors before centering.
  const pendingJumpIdRef = React.useRef<string | null>(null);

  React.useEffect(() => {
    const pendingId = pendingJumpIdRef.current;
    if (!pendingId) return;
    const found = layout.nodeById.get(pendingId);
    if (found) {
      pendingJumpIdRef.current = null;
      centerOnNode(found);
    }
  }, [layout, centerOnNode]);

  const handleJumpToMatch = React.useCallback(() => {
    const list = searchState.directMatches;
    if (list.length === 0) return;
    const idx = matchCursor % list.length;
    const targetId = list[idx];
    setMatchCursor((idx + 1) % list.length);

    const targetData = fullGraphIndex.byId.get(targetId);
    if (targetData) {
      setSelectedNodeId(targetData.id);
      if (targetData.kind === "endpoint") {
        onSelectEntry(targetData.latestEntry);
      } else if (targetData.kind === "host" || targetData.kind === "group") {
        onSelectEntry(targetData.representativeEntry);
      }
    }

    const trail = fullGraphIndex.ancestors.get(targetId) ?? [];
    const needsExpand = trail.some((ancId) => collapsedIds.has(ancId));
    if (needsExpand) {
      pendingJumpIdRef.current = targetId;
      setCollapsedIds((prev) => {
        const next = new Set(prev);
        for (const ancId of trail) next.delete(ancId);
        return next;
      });
      return;
    }

    const laidOut = layout.nodeById.get(targetId);
    if (laidOut) {
      centerOnNode(laidOut);
    }
  }, [
    searchState.directMatches,
    matchCursor,
    fullGraphIndex,
    collapsedIds,
    layout.nodeById,
    centerOnNode,
    onSelectEntry,
  ]);

  const handleExportSvg = React.useCallback(() => {
    const svgEl = svgRef.current;
    const containerEl = containerRef.current;
    if (!svgEl || !containerEl) return;

    const computed = window.getComputedStyle(containerEl);
    const resolvedTokens: string[] = [];
    for (const token of EXPORT_CSS_VARS) {
      const val = computed.getPropertyValue(token).trim();
      if (val) {
        resolvedTokens.push(`  ${token}: ${val};`);
      }
    }

    const pad = 48;
    const minX = Math.floor(layout.bounds.minX - pad);
    const minY = Math.floor(layout.bounds.minY - pad);
    const width = Math.ceil(layout.bounds.maxX - layout.bounds.minX + pad * 2);
    const height = Math.ceil(layout.bounds.maxY - layout.bounds.minY + pad * 2);

    const clone = svgEl.cloneNode(true) as SVGSVGElement;
    clone.setAttribute("xmlns", "http://www.w3.org/2000/svg");
    clone.setAttribute("width", String(width));
    clone.setAttribute("height", String(height));
    clone.setAttribute("viewBox", `${minX} ${minY} ${width} ${height}`);
    clone.removeAttribute("class");
    clone.removeAttribute("style");

    // Reset viewport transform on the cloned graph layer so the full map exports cleanly at 1:1.
    const viewportGroup = clone.querySelector("[data-mindmap-viewport]");
    if (viewportGroup) {
      viewportGroup.removeAttribute("transform");
    }

    // Remove screen-space dot background rect and replace with a graph-bounds canvas fill.
    const screenBg = clone.querySelector("[data-mindmap-screen-bg]");
    if (screenBg) {
      screenBg.remove();
    }

    const svgNs = "http://www.w3.org/2000/svg";
    const styleEl = document.createElementNS(svgNs, "style");
    styleEl.textContent = [
      ":root {",
      ...resolvedTokens,
      "}",
      "svg { font-family: var(--ui-font-family); background: var(--background); }",
      ".mm-mono { font-family: var(--editor-font-family); }",
      ".mm-nums { font-variant-numeric: tabular-nums; }",
    ].join("\n");

    const bgRect = document.createElementNS(svgNs, "rect");
    bgRect.setAttribute("x", String(minX));
    bgRect.setAttribute("y", String(minY));
    bgRect.setAttribute("width", String(width));
    bgRect.setAttribute("height", String(height));
    bgRect.setAttribute("fill", "var(--background)");

    clone.insertBefore(bgRect, clone.firstChild);
    clone.insertBefore(styleEl, clone.firstChild);

    const serializer = new XMLSerializer();
    const rawSvg = `<?xml version="1.0" encoding="UTF-8"?>\n${serializer.serializeToString(clone)}`;
    const blob = new Blob([rawSvg], { type: "image/svg+xml;charset=utf-8" });
    const url = URL.createObjectURL(blob);
    const a = document.createElement("a");
    a.href = url;
    a.download = `rust-suite-target-mindmap-${layoutMode}.svg`;
    document.body.appendChild(a);
    a.click();
    a.remove();
    URL.revokeObjectURL(url);
    showFeedback(labels.exportedFeedback);
  }, [layout.bounds, layoutMode, labels.exportedFeedback, showFeedback]);

  const handleCanvasPointerDown = (e: React.PointerEvent<SVGSVGElement>) => {
    if (e.button !== 0) return;
    if ((e.target as Element).closest("[data-mindmap-node]")) return;
    setContextMenu(null);
    e.currentTarget.setPointerCapture(e.pointerId);
    panOriginRef.current = {
      pointerId: e.pointerId,
      startX: e.clientX,
      startY: e.clientY,
      originX: viewport.x,
      originY: viewport.y,
    };
    setIsPanning(true);
  };

  const handleCanvasPointerMove = (e: React.PointerEvent<SVGSVGElement>) => {
    const pan = panOriginRef.current;
    if (!pan || pan.pointerId !== e.pointerId) return;
    const dx = e.clientX - pan.startX;
    const dy = e.clientY - pan.startY;
    setViewport((prev) => ({
      ...prev,
      x: pan.originX + dx,
      y: pan.originY + dy,
    }));
  };

  const handleCanvasPointerUp = (e: React.PointerEvent<SVGSVGElement>) => {
    const pan = panOriginRef.current;
    if (!pan || pan.pointerId !== e.pointerId) return;
    panOriginRef.current = null;
    setIsPanning(false);
    if (e.currentTarget.hasPointerCapture(e.pointerId)) {
      e.currentTarget.releasePointerCapture(e.pointerId);
    }
  };

  const handleCanvasKeyDown = (e: React.KeyboardEvent<HTMLDivElement>) => {
    const target = e.target as HTMLElement | null;
    if (target && (target.tagName === "INPUT" || target.tagName === "TEXTAREA")) {
      return;
    }
    if (e.key === "+" || e.key === "=") {
      e.preventDefault();
      zoomAtPoint(1.18);
    } else if (e.key === "-" || e.key === "_") {
      e.preventDefault();
      zoomAtPoint(1 / 1.18);
    } else if (e.key === "0") {
      e.preventDefault();
      resetZoomTo100();
    } else if (e.key === "f" || e.key === "F") {
      e.preventDefault();
      fitView();
    } else if (e.key === "ArrowLeft") {
      e.preventDefault();
      setViewport((prev) => ({ ...prev, x: prev.x + 56 }));
    } else if (e.key === "ArrowRight") {
      e.preventDefault();
      setViewport((prev) => ({ ...prev, x: prev.x - 56 }));
    } else if (e.key === "ArrowUp") {
      e.preventDefault();
      setViewport((prev) => ({ ...prev, y: prev.y + 56 }));
    } else if (e.key === "ArrowDown") {
      e.preventDefault();
      setViewport((prev) => ({ ...prev, y: prev.y - 56 }));
    }
  };

  const handleNodeClick = (node: MindMapNodeData) => {
    setContextMenu(null);
    setSelectedNodeId(node.id);
    if (node.kind === "endpoint") {
      onSelectEntry(node.latestEntry);
    } else if (node.kind === "host" || node.kind === "group") {
      onSelectEntry(node.representativeEntry);
    }
  };

  const handleNodeDoubleClick = (node: MindMapNodeData) => {
    if (node.kind === "host" || node.kind === "group") {
      toggleCollapseNode(node.id);
    }
  };

  const handleNodeContextMenu = (
    e: React.MouseEvent<SVGGElement>,
    node: MindMapNodeData,
  ) => {
    e.preventDefault();
    e.stopPropagation();
    const containerRect = containerRef.current?.getBoundingClientRect();
    const menuWidth = 212;
    const menuHeight = 228;
    let x = e.clientX;
    let y = e.clientY;
    if (containerRect) {
      x = clamp(
        e.clientX - containerRect.left,
        8,
        Math.max(8, containerRect.width - menuWidth - 8),
      );
      y = clamp(
        e.clientY - containerRect.top,
        8,
        Math.max(8, containerRect.height - menuHeight - 8),
      );
    }
    setSelectedNodeId(node.id);
    setContextMenu({ x, y, node });
  };

  const getContextEntry = (node: MindMapNodeData): HttpEntry | null => {
    if (node.kind === "endpoint") return node.latestEntry;
    if (node.kind === "host" || node.kind === "group") {
      return node.representativeEntry;
    }
    return graph.children[0]?.representativeEntry ?? null;
  };

  const getContextHostInfo = (
    node: MindMapNodeData,
  ): { host: string; secure: boolean } | null => {
    if (node.kind === "host") {
      return { host: node.rawHost, secure: node.secure };
    }
    if (node.kind === "group" || node.kind === "endpoint") {
      return { host: node.hostRaw, secure: node.secure };
    }
    return null;
  };

  const getContextUrl = (node: MindMapNodeData): string | null => {
    if (node.kind === "endpoint") return node.fullUrl;
    if (node.kind === "group") return node.fullUrl;
    if (node.kind === "host") return node.originUrl;
    return null;
  };

  const selectedNodeData = activeSelectedNodeId
    ? fullGraphIndex.byId.get(activeSelectedNodeId) ?? null
    : null;

  const zoomPercent = Math.round(viewport.scale * 100);
  const patternId = React.useId();

  const graphSummaryText = [
    `${graph.hostCount} ${graph.hostCount === 1 ? labels.hostUnit : labels.hostsUnit}`,
    `${graph.endpointCount} ${graph.endpointCount === 1 ? labels.endpointUnit : labels.endpointsUnit}`,
    `${graph.paramEndpointCount} ${labels.parameterizedUnit}`,
    `${graph.errorEndpointCount} ${graph.errorEndpointCount === 1 ? labels.errorUnit : labels.errorsUnit}`,
  ].join(" · ");

  const renderNodeCard = (ln: LayoutNode) => {
    const node = ln.data;
    const x = ln.cx - ln.w / 2;
    const y = ln.cy - ln.h / 2;
    const isSelected = activeSelectedNodeId === node.id;
    const isHovered = hoveredNodeId === node.id;
    const isDirectMatch =
      normalizedQuery.length > 0 && searchState.directMatchSet.has(node.id);
    const isAncestorOfMatch =
      normalizedQuery.length > 0 && searchState.ancestorMatchSet.has(node.id);
    const isDimmed =
      normalizedQuery.length > 0 &&
      !isDirectMatch &&
      !isAncestorOfMatch &&
      node.kind !== "root";

    const nodeOpacity = isDimmed ? 0.28 : 1;

    // 1. ROOT NODE
    if (node.kind === "root") {
      const hostStr = `${node.hostCount} ${node.hostCount === 1 ? labels.hostUnit : labels.hostsUnit}`;
      const epStr = `${node.endpointCount} ${node.endpointCount === 1 ? labels.endpointUnit : labels.endpointsUnit}`;
      const paramStr = `${node.paramEndpointCount} ${labels.paramsBadge}`;
      const errStr = `${node.errorEndpointCount} ${node.errorEndpointCount === 1 ? labels.errorUnit : labels.errorsUnit}`;
      const maxPillRowW = ln.w - 28;
      const rawParamW = Math.max(66, Math.ceil(estimateTextWidth(paramStr, 12, false) + 14));
      const rawErrW = Math.max(62, Math.ceil(estimateTextWidth(errStr, 12, false) + 14));
      const paramPillW = Math.min(rawParamW, Math.floor((maxPillRowW - 6) * 0.54));
      const errPillW = Math.min(rawErrW, maxPillRowW - paramPillW - 6);

      return (
        <g
          key={node.id}
          data-mindmap-node="root"
          transform={`translate(${x} ${y})`}
          role="button"
          tabIndex={0}
          aria-label={`${labels.rootTitle}: ${graphSummaryText}`}
          onClick={() => handleNodeClick(node)}
          onContextMenu={(e) => handleNodeContextMenu(e, node)}
          onMouseEnter={() => setHoveredNodeId(node.id)}
          onMouseLeave={() =>
            setHoveredNodeId((cur) => (cur === node.id ? null : cur))
          }
          onKeyDown={(e) => {
            if (e.key === "Enter" || e.key === " ") {
              e.preventDefault();
              handleNodeClick(node);
            }
          }}
          style={{ cursor: "pointer", opacity: nodeOpacity }}
        >
          <title>{`${labels.rootTitle}: ${graphSummaryText}`}</title>
          {isSelected && (
            <rect
              x={-4}
              y={-4}
              width={ln.w + 8}
              height={ln.h + 8}
              rx={15}
              fill="none"
              stroke="var(--ring)"
              strokeWidth={2}
            />
          )}
          <rect
            x={0}
            y={0}
            width={ln.w}
            height={ln.h}
            rx={12}
            fill="var(--card)"
            stroke={isSelected || isHovered ? "var(--primary)" : "var(--border)"}
            strokeWidth={isSelected ? 2 : 1.5}
          />
          {/* Subtle top accent bar */}
          <rect
            x={10}
            y={0}
            width={ln.w - 20}
            height={3}
            rx={1.5}
            fill="var(--primary)"
          />
          {/* Target concentric icon */}
          <g transform="translate(14, 13)" stroke="var(--foreground)" fill="none" strokeWidth={1.6}>
            <circle cx={7} cy={7} r={6} />
            <circle cx={7} cy={7} r={3} />
            <circle cx={7} cy={7} r={0.9} fill="var(--foreground)" stroke="none" />
          </g>
          <text
            x={34}
            y={24}
            fill="var(--foreground)"
            fontSize={13}
            fontWeight={600}
          >
            {truncateToWidth(labels.rootTitle, ln.w - 48, 13, false)}
          </text>
          <text
            x={14}
            y={42}
            className="tabular-nums mm-nums"
            fill="var(--muted-foreground)"
            fontSize={12}
          >
            {truncateToWidth(`${hostStr} · ${epStr}`, ln.w - 28, 12, false)}
          </text>
          {/* Param pill */}
          <g transform="translate(14, 48)">
            <rect
              x={0}
              y={0}
              width={paramPillW}
              height={18}
              rx={4}
              fill={node.paramEndpointCount > 0 ? "var(--warn-fg)" : "var(--secondary)"}
              fillOpacity={node.paramEndpointCount > 0 ? 0.12 : 1}
              stroke={
                node.paramEndpointCount > 0
                  ? "var(--diff-mod-border)"
                  : "var(--border)"
              }
              strokeWidth={1}
            />
            <text
              x={paramPillW / 2}
              y={13}
              textAnchor="middle"
              className="tabular-nums mm-nums"
              fill={
                node.paramEndpointCount > 0
                  ? "var(--warn-fg)"
                  : "var(--muted-foreground)"
              }
              fontSize={12}
              fontWeight={500}
            >
              {truncateToWidth(paramStr, paramPillW - 8, 12, false)}
            </text>
          </g>
          {/* Error pill */}
          <g transform={`translate(${14 + paramPillW + 6}, 48)`}>
            <rect
              x={0}
              y={0}
              width={errPillW}
              height={18}
              rx={4}
              fill={node.errorEndpointCount > 0 ? "var(--err-fg)" : "var(--secondary)"}
              fillOpacity={node.errorEndpointCount > 0 ? 0.12 : 1}
              stroke={
                node.errorEndpointCount > 0
                  ? "var(--diff-del-border)"
                  : "var(--border)"
              }
              strokeWidth={1}
            />
            <text
              x={errPillW / 2}
              y={13}
              textAnchor="middle"
              className="tabular-nums mm-nums"
              fill={
                node.errorEndpointCount > 0
                  ? "var(--err-fg)"
                  : "var(--muted-foreground)"
              }
              fontSize={12}
              fontWeight={500}
            >
              {truncateToWidth(errStr, errPillW - 8, 12, false)}
            </text>
          </g>
        </g>
      );
    }

    // 2. HOST NODE (Level 1)
    if (node.kind === "host") {
      const toggleSize = 20;
      const toggleX = ln.w - toggleSize - 10;
      const toggleY = (ln.h - toggleSize) / 2;
      const hostMaxW = Math.max(60, toggleX - 38);
      const countText = `${node.endpointCount}`;
      const countPillW = Math.max(28, Math.ceil(estimateTextWidth(countText, 12, true) + 14));
      const scopePillW = node.inScope
        ? Math.min(96, Math.max(58, Math.ceil(estimateTextWidth(labels.inScopeBadge, 12, false) + 14)))
        : 0;
      const errText = `${node.errorCount} ${node.errorCount === 1 ? labels.errorUnit : labels.errorsUnit}`;
      const errPillW =
        node.errorCount > 0
          ? Math.min(92, Math.max(54, Math.ceil(estimateTextWidth(errText, 12, false) + 12)))
          : 0;

      const countX = 14 + (node.inScope ? scopePillW + 6 : 0);
      const errX = countX + countPillW + 6;

      return (
        <g
          key={node.id}
          data-mindmap-node="host"
          transform={`translate(${x} ${y})`}
          role="button"
          tabIndex={0}
          aria-label={`${node.secure ? "HTTPS" : "HTTP"} ${node.displayHost}, ${node.endpointCount} ${labels.endpointsUnit}${node.inScope ? `, ${labels.inScopeBadge}` : ""}`}
          onClick={() => handleNodeClick(node)}
          onDoubleClick={() => handleNodeDoubleClick(node)}
          onContextMenu={(e) => handleNodeContextMenu(e, node)}
          onMouseEnter={() => setHoveredNodeId(node.id)}
          onMouseLeave={() =>
            setHoveredNodeId((cur) => (cur === node.id ? null : cur))
          }
          onKeyDown={(e) => {
            if (e.key === "Enter" || e.key === " ") {
              e.preventDefault();
              handleNodeClick(node);
            }
          }}
          style={{ cursor: "pointer", opacity: nodeOpacity }}
        >
          <title>
            {`${node.originUrl} (${node.endpointCount} ${labels.endpointsUnit}, ${node.requestCount} req)`}
          </title>
          {isDirectMatch && (
            <rect
              x={-4}
              y={-4}
              width={ln.w + 8}
              height={ln.h + 8}
              rx={13}
              fill="none"
              stroke="var(--info-fg)"
              strokeWidth={2.5}
            />
          )}
          {isSelected && !isDirectMatch && (
            <rect
              x={-3.5}
              y={-3.5}
              width={ln.w + 7}
              height={ln.h + 7}
              rx={12.5}
              fill="none"
              stroke="var(--ring)"
              strokeWidth={2}
            />
          )}
          <rect
            x={0}
            y={0}
            width={ln.w}
            height={ln.h}
            rx={10}
            fill="var(--card)"
            stroke={
              isDirectMatch
                ? "var(--info-fg)"
                : isSelected
                  ? "var(--primary)"
                  : isHovered
                    ? "var(--ring)"
                    : node.inScope
                      ? "var(--diff-add-border)"
                      : "var(--border)"
            }
            strokeWidth={isSelected || isDirectMatch ? 1.8 : 1.25}
          />
          {/* Left scope accent bar */}
          <rect
            x={3}
            y={7}
            width={3}
            height={ln.h - 14}
            rx={1.5}
            fill={node.inScope ? "var(--ok-fg)" : "var(--border)"}
          />
          {/* Lock (HTTPS) / LockOpen (HTTP) vector icon */}
          {node.secure ? (
            <g
              transform="translate(13, 10)"
              fill="none"
              stroke="var(--ok-fg)"
              strokeWidth={1.6}
              strokeLinecap="round"
              strokeLinejoin="round"
            >
              <rect x={2.5} y={6.5} width={9} height={6} rx={1.5} />
              <path d="M4.5 6.5V4.5a2.5 2.5 0 0 1 5 0v2" />
            </g>
          ) : (
            <g
              transform="translate(13, 10)"
              fill="none"
              stroke="var(--err-fg)"
              strokeWidth={1.6}
              strokeLinecap="round"
              strokeLinejoin="round"
            >
              <rect x={2.5} y={6.5} width={9} height={6} rx={1.5} />
              <path d="M4.5 6.5V4.5a2.5 2.5 0 0 1 4.7-1.2" />
            </g>
          )}
          {/* Hostname */}
          <text
            x={32}
            y={22}
            className="font-mono mm-mono"
            fill="var(--foreground)"
            fontSize={12}
            fontWeight={600}
          >
            {truncateToWidth(node.displayHost, hostMaxW, 12, true)}
          </text>
          {/* In Scope badge */}
          {node.inScope && (
            <g transform="translate(14, 31)">
              <rect
                x={0}
                y={0}
                width={scopePillW}
                height={18}
                rx={4}
                fill="var(--ok-fg)"
                fillOpacity={0.12}
                stroke="var(--diff-add-border)"
                strokeWidth={1}
              />
              <text
                x={scopePillW / 2}
                y={13}
                textAnchor="middle"
                fill="var(--ok-fg)"
                fontSize={12}
                fontWeight={500}
              >
                {truncateToWidth(labels.inScopeBadge, scopePillW - 8, 12, false)}
              </text>
            </g>
          )}
          {/* Total endpoint count badge */}
          <g transform={`translate(${countX}, 31)`}>
            <rect
              x={0}
              y={0}
              width={countPillW}
              height={18}
              rx={4}
              fill="var(--secondary)"
              stroke="var(--border)"
              strokeWidth={1}
            />
            <text
              x={countPillW / 2}
              y={13}
              textAnchor="middle"
              className="tabular-nums mm-nums"
              fill="var(--secondary-foreground)"
              fontSize={12}
              fontWeight={500}
            >
              {countText}
            </text>
          </g>
          {/* Host error badge when errors exist */}
          {node.errorCount > 0 && errX + errPillW < toggleX - 4 && (
            <g transform={`translate(${errX}, 31)`}>
              <rect
                x={0}
                y={0}
                width={errPillW}
                height={18}
                rx={4}
                fill="var(--err-fg)"
                fillOpacity={0.12}
                stroke="var(--diff-del-border)"
                strokeWidth={1}
              />
              <text
                x={errPillW / 2}
                y={13}
                textAnchor="middle"
                className="tabular-nums mm-nums"
                fill="var(--err-fg)"
                fontSize={12}
                fontWeight={500}
              >
                {truncateToWidth(errText, errPillW - 8, 12, false)}
              </text>
            </g>
          )}
          {/* Collapse / Expand toggle button */}
          {ln.hasChildren && (
            <g
              transform={`translate(${toggleX}, ${toggleY})`}
              role="button"
              aria-label={
                ln.collapsed
                  ? `${labels.contextExpandBranch} ${node.displayHost}`
                  : `${labels.contextCollapseBranch} ${node.displayHost}`
              }
              onClick={(e) => {
                e.stopPropagation();
                toggleCollapseNode(node.id);
              }}
              style={{ cursor: "pointer" }}
            >
              <rect
                x={0}
                y={0}
                width={toggleSize}
                height={toggleSize}
                rx={5}
                fill={ln.collapsed ? "var(--primary)" : "var(--secondary)"}
                stroke={ln.collapsed ? "var(--primary)" : "var(--border)"}
                strokeWidth={1}
              />
              <line
                x1={6}
                y1={10}
                x2={14}
                y2={10}
                stroke={
                  ln.collapsed
                    ? "var(--primary-foreground)"
                    : "var(--foreground)"
                }
                strokeWidth={1.6}
                strokeLinecap="round"
              />
              {ln.collapsed && (
                <line
                  x1={10}
                  y1={6}
                  x2={10}
                  y2={14}
                  stroke="var(--primary-foreground)"
                  strokeWidth={1.6}
                  strokeLinecap="round"
                />
              )}
            </g>
          )}
        </g>
      );
    }

    // 3. PATH GROUP NODE (Level 2)
    if (node.kind === "group") {
      const toggleSize = 20;
      const toggleX = ln.w - toggleSize - 8;
      const toggleY = (ln.h - toggleSize) / 2;
      const countText = String(node.endpointCount);
      const countPillW = Math.max(24, Math.ceil(estimateTextWidth(countText, 12, true) + 12));
      const countX = toggleX - countPillW - 6;
      const labelMaxW = Math.max(44, countX - 36);

      return (
        <g
          key={node.id}
          data-mindmap-node="group"
          transform={`translate(${x} ${y})`}
          role="button"
          tabIndex={0}
          aria-label={`${node.groupPath} (${node.endpointCount} ${labels.endpointsUnit})`}
          onClick={() => handleNodeClick(node)}
          onDoubleClick={() => handleNodeDoubleClick(node)}
          onContextMenu={(e) => handleNodeContextMenu(e, node)}
          onMouseEnter={() => setHoveredNodeId(node.id)}
          onMouseLeave={() =>
            setHoveredNodeId((cur) => (cur === node.id ? null : cur))
          }
          onKeyDown={(e) => {
            if (e.key === "Enter" || e.key === " ") {
              e.preventDefault();
              handleNodeClick(node);
            }
          }}
          style={{ cursor: "pointer", opacity: nodeOpacity }}
        >
          <title>
            {`${node.fullUrl} (${node.endpointCount} ${labels.endpointsUnit})`}
          </title>
          {isDirectMatch && (
            <rect
              x={-4}
              y={-4}
              width={ln.w + 8}
              height={ln.h + 8}
              rx={11}
              fill="none"
              stroke="var(--info-fg)"
              strokeWidth={2.5}
            />
          )}
          {isSelected && !isDirectMatch && (
            <rect
              x={-3}
              y={-3}
              width={ln.w + 6}
              height={ln.h + 6}
              rx={10.5}
              fill="none"
              stroke="var(--ring)"
              strokeWidth={2}
            />
          )}
          <rect
            x={0}
            y={0}
            width={ln.w}
            height={ln.h}
            rx={8}
            fill="var(--card)"
            stroke={
              isDirectMatch
                ? "var(--info-fg)"
                : isSelected
                  ? "var(--primary)"
                  : isHovered
                    ? "var(--ring)"
                    : "var(--border)"
            }
            strokeWidth={isSelected || isDirectMatch ? 1.8 : 1.2}
          />
          {/* Folder icon */}
          <g
            transform="translate(10, 13)"
            fill="none"
            stroke="var(--muted-foreground)"
            strokeWidth={1.5}
            strokeLinecap="round"
            strokeLinejoin="round"
          >
            <path d="M1.5 3.5a1 1 0 0 1 1-1h3l1.3 1.5h4.7a1 1 0 0 1 1 1v5.5a1 1 0 0 1-1 1h-9a1 1 0 0 1-1-1z" />
          </g>
          {/* Path group label */}
          <text
            x={30}
            y={24}
            className="font-mono mm-mono"
            fill="var(--foreground)"
            fontSize={12}
            fontWeight={500}
          >
            {truncateToWidth(node.groupPath, labelMaxW, 12, true)}
          </text>
          {/* Endpoint count pill */}
          <g transform={`translate(${countX}, 11)`}>
            <rect
              x={0}
              y={0}
              width={countPillW}
              height={18}
              rx={4}
              fill="var(--secondary)"
              stroke="var(--border)"
              strokeWidth={1}
            />
            <text
              x={countPillW / 2}
              y={13}
              textAnchor="middle"
              className="tabular-nums mm-nums"
              fill="var(--muted-foreground)"
              fontSize={12}
              fontWeight={500}
            >
              {countText}
            </text>
          </g>
          {/* Collapse / Expand toggle */}
          {ln.hasChildren && (
            <g
              transform={`translate(${toggleX}, ${toggleY})`}
              role="button"
              aria-label={
                ln.collapsed
                  ? `${labels.contextExpandBranch} ${node.groupPath}`
                  : `${labels.contextCollapseBranch} ${node.groupPath}`
              }
              onClick={(e) => {
                e.stopPropagation();
                toggleCollapseNode(node.id);
              }}
              style={{ cursor: "pointer" }}
            >
              <rect
                x={0}
                y={0}
                width={toggleSize}
                height={toggleSize}
                rx={5}
                fill={ln.collapsed ? "var(--primary)" : "var(--secondary)"}
                stroke={ln.collapsed ? "var(--primary)" : "var(--border)"}
                strokeWidth={1}
              />
              <line
                x1={6}
                y1={10}
                x2={14}
                y2={10}
                stroke={
                  ln.collapsed
                    ? "var(--primary-foreground)"
                    : "var(--foreground)"
                }
                strokeWidth={1.6}
                strokeLinecap="round"
              />
              {ln.collapsed && (
                <line
                  x1={10}
                  y1={6}
                  x2={10}
                  y2={14}
                  stroke="var(--primary-foreground)"
                  strokeWidth={1.6}
                  strokeLinecap="round"
                />
              )}
            </g>
          )}
        </g>
      );
    }

    // 4. ENDPOINT LEAF NODE (Level 3)
    const methodTone = getMethodTone(node.method);
    const statusTone = getStatusTone(node.statusCode);
    const methodPillW = Math.max(46, Math.ceil(estimateTextWidth(node.method, 12, true) + 12));
    const methodX = node.highlight ? 12 : 10;

    // Right-aligned badges laid out right-to-left so nothing collides.
    let rightCursor = ln.w - 10;
    const statusText = node.statusCode > 0 ? String(node.statusCode) : "-";
    const statusPillW = 36;
    const statusX = rightCursor - statusPillW;
    rightCursor = statusX - 5;

    let countX = 0;
    let countPillW = 0;
    const countText = `${node.requestCount}\u00d7`;
    if (node.requestCount > 1) {
      countPillW = Math.max(30, Math.ceil(estimateTextWidth(countText, 12, true) + 10));
      countX = rightCursor - countPillW;
      rightCursor = countX - 5;
    }

    let paramsX = 0;
    let paramsPillW = 0;
    if (node.hasParams) {
      paramsPillW = Math.min(
        80,
        Math.max(50, Math.ceil(estimateTextWidth(labels.paramsBadge, 12, false) + 12)),
      );
      paramsX = rightCursor - paramsPillW;
      rightCursor = paramsX - 5;
    }

    const pathStartX = methodX + methodPillW + 8;
    const availablePathW = Math.max(44, rightCursor - pathStartX - 2);

    return (
      <g
        key={node.id}
        data-mindmap-node="endpoint"
        transform={`translate(${x} ${y})`}
        role="button"
        tabIndex={0}
        aria-label={`${node.method} ${node.fullPath}, status ${statusText}${node.hasParams ? `, ${labels.paramsBadge}` : ""}`}
        aria-pressed={isSelected}
        onClick={() => handleNodeClick(node)}
        onContextMenu={(e) => handleNodeContextMenu(e, node)}
        onMouseEnter={() => setHoveredNodeId(node.id)}
        onMouseLeave={() =>
          setHoveredNodeId((cur) => (cur === node.id ? null : cur))
        }
        onKeyDown={(e) => {
          if (e.key === "Enter" || e.key === " ") {
            e.preventDefault();
            handleNodeClick(node);
          }
        }}
        style={{ cursor: "pointer", opacity: nodeOpacity }}
      >
        <title>
          {`${node.method} ${node.fullUrl} (${statusText} · ${formatByteCount(node.latestEntry.length, labels.bytesUnit)})${node.requestCount > 1 ? ` · ${countText}` : ""}`}
        </title>
        {isDirectMatch && (
          <rect
            x={-4}
            y={-4}
            width={ln.w + 8}
            height={ln.h + 8}
            rx={11}
            fill="none"
            stroke="var(--info-fg)"
            strokeWidth={2.5}
          />
        )}
        {isSelected && !isDirectMatch && (
          <rect
            x={-3.5}
            y={-3.5}
            width={ln.w + 7}
            height={ln.h + 7}
            rx={10.5}
            fill="none"
            stroke="var(--ring)"
            strokeWidth={2}
          />
        )}
        {/* Card base */}
        <rect
          x={0}
          y={0}
          width={ln.w}
          height={ln.h}
          rx={8}
          fill={isSelected ? "var(--sidebar-accent)" : "var(--card)"}
          stroke={
            isDirectMatch
              ? "var(--info-fg)"
              : isSelected
                ? "var(--primary)"
                : isHovered
                  ? "var(--ring)"
                  : "var(--border)"
          }
          strokeWidth={isSelected || isDirectMatch ? 1.8 : 1.15}
        />
        {/* Row highlight tint + left indicator bar when highlighted */}
        {node.highlight && (
          <>
            <rect
              x={1}
              y={1}
              width={ln.w - 2}
              height={ln.h - 2}
              rx={7}
              fill={`var(--hl-${node.highlight})`}
              pointerEvents="none"
            />
            <rect
              x={3}
              y={6}
              width={3.5}
              height={ln.h - 12}
              rx={1.75}
              fill={`var(--hl-${node.highlight})`}
              stroke="var(--foreground)"
              strokeOpacity={0.28}
              strokeWidth={0.75}
              pointerEvents="none"
            />
          </>
        )}
        {/* HTTP Method badge */}
        <g transform={`translate(${methodX}, 10)`}>
          <rect
            x={0}
            y={0}
            width={methodPillW}
            height={20}
            rx={4}
            fill={methodTone.fg}
            fillOpacity={0.12}
            stroke={methodTone.border}
            strokeWidth={1}
          />
          <text
            x={methodPillW / 2}
            y={14}
            textAnchor="middle"
            className="font-mono mm-mono"
            fill={methodTone.fg}
            fontSize={12}
            fontWeight={600}
          >
            {node.method}
          </text>
        </g>
        {/* Endpoint relative path */}
        <text
          x={pathStartX}
          y={24}
          className="font-mono mm-mono"
          fill="var(--foreground)"
          fontSize={12}
          fontWeight={isSelected ? 600 : 400}
        >
          {truncateToWidth(node.shortLabel, availablePathW, 12, true)}
        </text>
        {/* Parameterized pill */}
        {node.hasParams && (
          <g transform={`translate(${paramsX}, 10)`}>
            <rect
              x={0}
              y={0}
              width={paramsPillW}
              height={20}
              rx={4}
              fill="var(--warn-fg)"
              fillOpacity={0.12}
              stroke="var(--diff-mod-border)"
              strokeWidth={1}
            />
            <text
              x={paramsPillW / 2}
              y={14}
              textAnchor="middle"
              fill="var(--warn-fg)"
              fontSize={12}
              fontWeight={500}
            >
              {truncateToWidth(labels.paramsBadge, paramsPillW - 8, 12, false)}
            </text>
          </g>
        )}
        {/* Multi-hit request count pill */}
        {node.requestCount > 1 && (
          <g transform={`translate(${countX}, 10)`}>
            <rect
              x={0}
              y={0}
              width={countPillW}
              height={20}
              rx={4}
              fill="var(--secondary)"
              stroke="var(--border)"
              strokeWidth={1}
            />
            <text
              x={countPillW / 2}
              y={14}
              textAnchor="middle"
              className="tabular-nums mm-nums"
              fill="var(--muted-foreground)"
              fontSize={12}
              fontWeight={500}
            >
              {countText}
            </text>
          </g>
        )}
        {/* Latest status code pill */}
        <g transform={`translate(${statusX}, 10)`}>
          <rect
            x={0}
            y={0}
            width={statusPillW}
            height={20}
            rx={4}
            fill={statusTone.fg}
            fillOpacity={node.statusCode > 0 ? 0.13 : 0.06}
            stroke={statusTone.border}
            strokeWidth={1}
          />
          <text
            x={statusPillW / 2}
            y={14}
            textAnchor="middle"
            className="tabular-nums mm-nums"
            fill={statusTone.fg}
            fontSize={12}
            fontWeight={600}
          >
            {statusText}
          </text>
        </g>
      </g>
    );
  };

  const renderHudLeft = () => {
    if (selectedNodeData?.kind === "endpoint") {
      const ep = selectedNodeData;
      const statusTone = getStatusTone(ep.statusCode);
      return (
        <div className="flex min-w-0 items-center gap-2 text-xs">
          <span className="shrink-0 font-mono font-semibold text-foreground">
            {ep.method}
          </span>
          <span
            className="truncate font-mono text-foreground"
            title={ep.fullUrl}
          >
            {ep.fullUrl}
          </span>
          <span className="shrink-0 text-muted-foreground tabular-nums">
            (
            <span style={{ color: statusTone.fg }} className="font-medium">
              {ep.statusCode || "-"}
            </span>
            {` · ${formatByteCount(ep.latestEntry.length, labels.bytesUnit)}`}
            {ep.requestCount > 1 ? ` · ${ep.requestCount}\u00d7` : ""})
          </span>
        </div>
      );
    }

    if (selectedNodeData?.kind === "host") {
      return (
        <div className="flex min-w-0 items-center gap-2 text-xs">
          <span className="truncate font-mono font-medium text-foreground">
            {selectedNodeData.originUrl}
          </span>
          <span className="shrink-0 text-muted-foreground tabular-nums">
            {`${selectedNodeData.endpointCount} ${selectedNodeData.endpointCount === 1 ? labels.endpointUnit : labels.endpointsUnit} · ${selectedNodeData.paramCount} ${labels.parameterizedUnit} · ${selectedNodeData.errorCount} ${selectedNodeData.errorCount === 1 ? labels.errorUnit : labels.errorsUnit}`}
          </span>
        </div>
      );
    }

    if (selectedNodeData?.kind === "group") {
      return (
        <div className="flex min-w-0 items-center gap-2 text-xs">
          <span className="truncate font-mono font-medium text-foreground">
            {selectedNodeData.fullUrl}
          </span>
          <span className="shrink-0 text-muted-foreground tabular-nums">
            {`${selectedNodeData.endpointCount} ${selectedNodeData.endpointCount === 1 ? labels.endpointUnit : labels.endpointsUnit} · ${selectedNodeData.paramCount} ${labels.parameterizedUnit} · ${selectedNodeData.errorCount} ${selectedNodeData.errorCount === 1 ? labels.errorUnit : labels.errorsUnit}`}
          </span>
        </div>
      );
    }

    return (
      <span className="truncate text-xs text-muted-foreground tabular-nums">
        {graphSummaryText}
      </span>
    );
  };

  const menuTargetEntry = contextMenu ? getContextEntry(contextMenu.node) : null;
  const menuHostInfo = contextMenu ? getContextHostInfo(contextMenu.node) : null;
  const menuCopyUrl = contextMenu ? getContextUrl(contextMenu.node) : null;
  const menuBranchTargetId = contextMenu
    ? contextMenu.node.kind === "host" || contextMenu.node.kind === "group"
      ? contextMenu.node.id
      : contextMenu.node.kind === "endpoint"
        ? contextMenu.node.parentId
        : null
    : null;
  const menuBranchCollapsed = menuBranchTargetId
    ? collapsedIds.has(menuBranchTargetId)
    : false;

  return (
    <div className="flex h-full min-h-0 flex-col overflow-hidden bg-background text-foreground">
      {/* Top Interactive Toolbar */}
      <div className="flex shrink-0 flex-wrap items-center gap-2 border-b border-border bg-card px-2 py-1.5">
        {/* Layout Switcher */}
        <div
          role="group"
          aria-label="Mind map layout"
          className="inline-flex shrink-0 items-center rounded-md border border-border bg-secondary/50 p-0.5"
        >
          <Button
            type="button"
            variant={layoutMode === "horizontal" ? "default" : "ghost"}
            size="xs"
            aria-pressed={layoutMode === "horizontal"}
            onClick={() => setLayoutMode("horizontal")}
            className="h-6 px-2"
          >
            <GitFork className="h-3.5 w-3.5" />
            <span>{labels.horizontalLayout}</span>
          </Button>
          <Button
            type="button"
            variant={layoutMode === "radial" ? "default" : "ghost"}
            size="xs"
            aria-pressed={layoutMode === "radial"}
            onClick={() => setLayoutMode("radial")}
            className="h-6 px-2"
          >
            <Orbit className="h-3.5 w-3.5" />
            <span>{labels.radialLayout}</span>
          </Button>
        </div>

        {/* Search + Jump to match */}
        <div className="flex items-center gap-1">
          <div className="relative w-52">
            <Search className="pointer-events-none absolute left-2 top-1.5 h-3.5 w-3.5 text-muted-foreground" />
            <Input
              type="text"
              value={searchQuery}
              onChange={(e) => setSearchQuery(e.target.value)}
              onKeyDown={(e) => {
                if (e.key === "Enter" && searchState.directMatches.length > 0) {
                  e.preventDefault();
                  handleJumpToMatch();
                } else if (e.key === "Escape" && searchQuery) {
                  e.preventDefault();
                  setSearchQuery("");
                }
              }}
              placeholder={labels.searchPlaceholder}
              aria-label={labels.searchAriaLabel}
              className="h-7 pl-7 pr-7 text-xs"
            />
            {searchQuery && (
              <Button
                type="button"
                variant="ghost"
                size="icon-xs"
                aria-label={labels.clearSearch}
                onClick={() => setSearchQuery("")}
                className="absolute right-0.5 top-0.5 h-6 w-6"
              >
                <X className="h-3 w-3" />
              </Button>
            )}
          </div>

          {normalizedQuery.length > 0 && (
            <>
              <Badge variant="secondary" className="tabular-nums">
                {searchState.directMatches.length}
              </Badge>
              <Button
                type="button"
                variant="outline"
                size="xs"
                disabled={searchState.directMatches.length === 0}
                onClick={handleJumpToMatch}
              >
                <LocateFixed className="h-3.5 w-3.5" />
                <span>{labels.jumpToMatch}</span>
              </Button>
            </>
          )}
        </div>

        {/* Quick Filter Chips */}
        <div
          role="group"
          aria-label="Quick filters"
          className="flex flex-wrap items-center gap-1"
        >
          <Button
            type="button"
            variant={filters.inScopeOnly ? "secondary" : "outline"}
            size="xs"
            aria-pressed={filters.inScopeOnly}
            onClick={() =>
              setFilters((prev) => ({
                ...prev,
                inScopeOnly: !prev.inScopeOnly,
              }))
            }
            className={cn(
              filters.inScopeOnly &&
                "border border-[var(--diff-add-border)] text-[var(--ok-fg)]",
            )}
          >
            {labels.filterInScope}
          </Button>
          <Button
            type="button"
            variant={filters.paramsOnly ? "secondary" : "outline"}
            size="xs"
            aria-pressed={filters.paramsOnly}
            onClick={() =>
              setFilters((prev) => ({ ...prev, paramsOnly: !prev.paramsOnly }))
            }
            className={cn(
              filters.paramsOnly &&
                "border border-[var(--diff-mod-border)] text-[var(--warn-fg)]",
            )}
          >
            {labels.filterParams}
          </Button>
          <Button
            type="button"
            variant={filters.errorsOnly ? "secondary" : "outline"}
            size="xs"
            aria-pressed={filters.errorsOnly}
            onClick={() =>
              setFilters((prev) => ({ ...prev, errorsOnly: !prev.errorsOnly }))
            }
            className={cn(
              filters.errorsOnly &&
                "border border-[var(--diff-del-border)] text-[var(--err-fg)]",
            )}
          >
            {labels.filterErrors}
          </Button>
          <Button
            type="button"
            variant={filters.mutationsOnly ? "secondary" : "outline"}
            size="xs"
            aria-pressed={filters.mutationsOnly}
            onClick={() =>
              setFilters((prev) => ({
                ...prev,
                mutationsOnly: !prev.mutationsOnly,
              }))
            }
            className={cn(
              filters.mutationsOnly &&
                "border border-[var(--info-border)] text-[var(--info-fg)]",
            )}
          >
            {labels.filterMutations}
          </Button>
        </div>

        {/* Right-aligned Branch, Zoom, and Export Controls */}
        <div className="ml-auto flex flex-wrap items-center gap-1">
          <Button
            type="button"
            variant="outline"
            size="xs"
            disabled={graph.hostCount === 0}
            onClick={handleExpandAll}
          >
            <ChevronsUpDown className="h-3.5 w-3.5" />
            <span>{labels.expandAll}</span>
          </Button>
          <Button
            type="button"
            variant="outline"
            size="xs"
            disabled={graph.hostCount === 0}
            onClick={handleCollapseHosts}
          >
            <ChevronsDownUp className="h-3.5 w-3.5" />
            <span>{labels.collapseHosts}</span>
          </Button>
          <Button
            type="button"
            variant="outline"
            size="xs"
            disabled={graph.hostCount === 0}
            onClick={() => fitView()}
          >
            <Maximize2 className="h-3.5 w-3.5" />
            <span>{labels.fitView}</span>
          </Button>

          <div className="inline-flex items-center rounded-sm border border-input bg-card">
            <Button
              type="button"
              variant="ghost"
              size="icon-xs"
              aria-label={labels.zoomOut}
              disabled={viewport.scale <= MIN_SCALE + 0.001}
              onClick={() => zoomAtPoint(1 / 1.18)}
              className="rounded-none border-r border-border"
            >
              <Minus className="h-3.5 w-3.5" />
            </Button>
            <Button
              type="button"
              variant="ghost"
              size="xs"
              aria-label={labels.zoomReset}
              onClick={resetZoomTo100}
              className="min-w-12 rounded-none px-1.5 font-mono text-xs text-foreground tabular-nums"
            >
              {zoomPercent}%
            </Button>
            <Button
              type="button"
              variant="ghost"
              size="icon-xs"
              aria-label={labels.zoomIn}
              disabled={viewport.scale >= MAX_SCALE - 0.001}
              onClick={() => zoomAtPoint(1.18)}
              className="rounded-none border-l border-border"
            >
              <Plus className="h-3.5 w-3.5" />
            </Button>
          </div>

          <Button
            type="button"
            variant="outline"
            size="xs"
            disabled={graph.hostCount === 0}
            onClick={handleExportSvg}
          >
            <Download className="h-3.5 w-3.5" />
            <span>{labels.exportSvg}</span>
          </Button>
        </div>
      </div>

      {/* Interactive SVG Mind Map Canvas */}
      <div
        ref={containerRef}
        tabIndex={0}
        role="region"
        aria-label={`${labels.rootTitle} canvas`}
        onKeyDown={handleCanvasKeyDown}
        className="relative flex-1 min-h-0 overflow-hidden bg-background focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-inset focus-visible:ring-ring"
      >
        {entries.length === 0 ? (
          <div className="flex h-full flex-col items-center justify-center gap-2 p-8 text-center">
            <div className="flex h-11 w-11 items-center justify-center rounded-xl border border-border bg-secondary text-foreground">
              <Target className="h-5 w-5" />
            </div>
            <h3 className="text-sm font-semibold text-foreground">
              {labels.emptyTitle}
            </h3>
            <p className="max-w-md text-xs text-muted-foreground">
              {labels.emptyDescription}
            </p>
          </div>
        ) : graph.hostCount === 0 ? (
          <div className="flex h-full flex-col items-center justify-center gap-2 p-8 text-center">
            <div className="flex h-11 w-11 items-center justify-center rounded-xl border border-border bg-secondary text-foreground">
              <Crosshair className="h-5 w-5" />
            </div>
            <h3 className="text-sm font-semibold text-foreground">
              {labels.noMatchesTitle}
            </h3>
            <p className="max-w-md text-xs text-muted-foreground">
              {labels.noMatchesDescription}
            </p>
            {hasActiveFilters && (
              <Button
                type="button"
                variant="outline"
                size="sm"
                onClick={() =>
                  setFilters({
                    inScopeOnly: false,
                    paramsOnly: false,
                    errorsOnly: false,
                    mutationsOnly: false,
                  })
                }
                className="mt-1"
              >
                <RotateCcw className="h-3.5 w-3.5" />
                <span>{labels.resetFilters}</span>
              </Button>
            )}
          </div>
        ) : (
          <svg
            ref={svgRef}
            width="100%"
            height="100%"
            onPointerDown={handleCanvasPointerDown}
            onPointerMove={handleCanvasPointerMove}
            onPointerUp={handleCanvasPointerUp}
            onPointerCancel={handleCanvasPointerUp}
            onContextMenu={(e) => {
              if (!(e.target as Element).closest("[data-mindmap-node]")) {
                setContextMenu(null);
              }
            }}
            className={cn(
              "block h-full w-full select-none font-sans",
              isPanning ? "cursor-grabbing" : "cursor-grab",
            )}
          >
            <defs>
              <pattern
                id={patternId}
                width={24}
                height={24}
                patternUnits="userSpaceOnUse"
                patternTransform={`translate(${viewport.x % 24} ${viewport.y % 24})`}
              >
                <circle
                  cx={2}
                  cy={2}
                  r={1}
                  fill="var(--border)"
                  fillOpacity={0.75}
                />
              </pattern>
            </defs>

            {/* Subtle spatial canvas dot grid */}
            <rect
              data-mindmap-screen-bg="true"
              width="100%"
              height="100%"
              fill={`url(#${patternId})`}
            />

            {/* Transformed Mind Map Graph Layer */}
            <g
              data-mindmap-viewport="true"
              transform={`translate(${viewport.x} ${viewport.y}) scale(${viewport.scale})`}
            >
              {/* Subtle concentric hub halos in balanced radial layout */}
              {layoutMode === "radial" && (
                <g pointerEvents="none">
                  {Array.from(
                    new Set(
                      layout.nodes
                        .filter((n) => n.radius > 0)
                        .map((n) => Math.round(n.radius)),
                    ),
                  ).map((rx) => (
                    <ellipse
                      key={`ring-${rx}`}
                      cx={0}
                      cy={0}
                      rx={rx}
                      ry={Math.max(108, Math.round(rx * 0.24))}
                      fill="none"
                      stroke="var(--border)"
                      strokeOpacity={0.38}
                      strokeDasharray="4 6"
                      strokeWidth={1}
                    />
                  ))}
                </g>
              )}

              {/* Smooth Cubic Bezier Branch Edges */}
              <g data-mindmap-edges="true">
                {layout.edges.map((edge) => {
                  const isOnSelectedChain =
                    selectedChainIds.has(edge.sourceId) &&
                    selectedChainIds.has(edge.targetId);
                  const isOnSearchChain =
                    normalizedQuery.length > 0 &&
                    (searchState.directMatchSet.has(edge.targetId) ||
                      searchState.ancestorMatchSet.has(edge.targetId));
                  const isDimmed =
                    normalizedQuery.length > 0 && !isOnSearchChain;
                  const baseWidth =
                    edge.depth === 1 ? 2.1 : edge.depth === 2 ? 1.65 : 1.3;

                  return (
                    <g key={edge.id} opacity={isDimmed ? 0.22 : 1}>
                      <path
                        d={edge.pathD}
                        fill="none"
                        stroke={
                          isOnSearchChain
                            ? "var(--info-fg)"
                            : isOnSelectedChain
                              ? "var(--primary)"
                              : "var(--border)"
                        }
                        strokeWidth={
                          isOnSelectedChain || isOnSearchChain
                            ? baseWidth + 0.75
                            : baseWidth
                        }
                        strokeLinecap="round"
                      />
                      <circle
                        cx={edge.x2}
                        cy={edge.y2}
                        r={2.4}
                        fill={
                          isOnSearchChain
                            ? "var(--info-fg)"
                            : isOnSelectedChain
                              ? "var(--primary)"
                              : "var(--muted-foreground)"
                        }
                        fillOpacity={
                          isOnSelectedChain || isOnSearchChain ? 0.95 : 0.45
                        }
                      />
                    </g>
                  );
                })}
              </g>

              {/* Interactive Mind Map Node Cards */}
              <g data-mindmap-nodes="true">
                {layout.nodes.map((ln) => renderNodeCard(ln))}
              </g>
            </g>
          </svg>
        )}

        {/* Right-click Node Context Menu */}
        {contextMenu && (
          <div
            ref={contextMenuRef}
            role="menu"
            aria-label="Node actions"
            onKeyDown={handleContextMenuKeyDown}
            style={{ left: contextMenu.x, top: contextMenu.y }}
            className="absolute z-50 min-w-52 overflow-hidden rounded-md border border-border bg-popover p-1 text-popover-foreground shadow-md"
          >
            {menuHostInfo && (
              <button
                type="button"
                role="menuitem"
                onClick={() => {
                  onAddHostToScope(menuHostInfo.host, menuHostInfo.secure);
                  setContextMenu(null);
                }}
                className="flex w-full cursor-pointer select-none items-center gap-2 rounded-sm px-2 py-1.5 text-left text-xs outline-none hover:bg-accent hover:text-accent-foreground focus-visible:bg-accent focus-visible:text-accent-foreground"
              >
                <Target className="h-3.5 w-3.5 shrink-0" />
                <span>{labels.contextAddHostToScope}</span>
              </button>
            )}

            {menuHostInfo && <div className="-mx-1 my-1 h-px bg-border" />}

            <button
              type="button"
              role="menuitem"
              disabled={!onSendToRepeater || !menuTargetEntry}
              onClick={() => {
                if (onSendToRepeater && menuTargetEntry) {
                  onSendToRepeater(menuTargetEntry);
                }
                setContextMenu(null);
              }}
              className="flex w-full cursor-pointer select-none items-center gap-2 rounded-sm px-2 py-1.5 text-left text-xs outline-none hover:bg-accent hover:text-accent-foreground focus-visible:bg-accent focus-visible:text-accent-foreground disabled:pointer-events-none disabled:opacity-45"
            >
              <Send className="h-3.5 w-3.5 shrink-0" />
              <span>{labels.contextSendToRepeater}</span>
            </button>

            <button
              type="button"
              role="menuitem"
              disabled={!onSendToIntruder || !menuTargetEntry}
              onClick={() => {
                if (onSendToIntruder && menuTargetEntry) {
                  onSendToIntruder(menuTargetEntry);
                }
                setContextMenu(null);
              }}
              className="flex w-full cursor-pointer select-none items-center gap-2 rounded-sm px-2 py-1.5 text-left text-xs outline-none hover:bg-accent hover:text-accent-foreground focus-visible:bg-accent focus-visible:text-accent-foreground disabled:pointer-events-none disabled:opacity-45"
            >
              <Zap className="h-3.5 w-3.5 shrink-0" />
              <span>{labels.contextSendToIntruder}</span>
            </button>

            <button
              type="button"
              role="menuitem"
              disabled={!onSendToOrganizer || !menuTargetEntry}
              onClick={() => {
                if (onSendToOrganizer && menuTargetEntry) {
                  onSendToOrganizer(menuTargetEntry);
                }
                setContextMenu(null);
              }}
              className="flex w-full cursor-pointer select-none items-center gap-2 rounded-sm px-2 py-1.5 text-left text-xs outline-none hover:bg-accent hover:text-accent-foreground focus-visible:bg-accent focus-visible:text-accent-foreground disabled:pointer-events-none disabled:opacity-45"
            >
              <Bookmark className="h-3.5 w-3.5 shrink-0" />
              <span>{labels.contextSendToOrganizer}</span>
            </button>

            <div className="-mx-1 my-1 h-px bg-border" />

            <button
              type="button"
              role="menuitem"
              disabled={!menuCopyUrl}
              onClick={() => {
                if (menuCopyUrl && copyTextToClipboard(menuCopyUrl)) {
                  showFeedback(labels.copiedFeedback);
                }
                setContextMenu(null);
              }}
              className="flex w-full cursor-pointer select-none items-center gap-2 rounded-sm px-2 py-1.5 text-left text-xs outline-none hover:bg-accent hover:text-accent-foreground focus-visible:bg-accent focus-visible:text-accent-foreground disabled:pointer-events-none disabled:opacity-45"
            >
              <Copy className="h-3.5 w-3.5 shrink-0" />
              <span>{labels.contextCopyUrl}</span>
            </button>

            {menuBranchTargetId && (
              <button
                type="button"
                role="menuitem"
                onClick={() => {
                  toggleCollapseNode(menuBranchTargetId);
                  setContextMenu(null);
                }}
                className="flex w-full cursor-pointer select-none items-center gap-2 rounded-sm px-2 py-1.5 text-left text-xs outline-none hover:bg-accent hover:text-accent-foreground focus-visible:bg-accent focus-visible:text-accent-foreground"
              >
                {menuBranchCollapsed ? (
                  <ChevronsUpDown className="h-3.5 w-3.5 shrink-0" />
                ) : (
                  <ChevronsDownUp className="h-3.5 w-3.5 shrink-0" />
                )}
                <span>
                  {menuBranchCollapsed
                    ? labels.contextExpandBranch
                    : labels.contextCollapseBranch}
                </span>
              </button>
            )}
          </div>
        )}
      </div>

      {/* Bottom HUD Status Strip */}
      <div className="flex shrink-0 items-center justify-between gap-4 border-t border-border bg-card px-3 py-1.5 text-xs">
        <div className="flex min-w-0 flex-1 items-center gap-2">
          {renderHudLeft()}
          {hudFeedback && (
            <Badge
              variant="outline"
              className="shrink-0 border-[var(--diff-add-border)] text-[var(--ok-fg)]"
            >
              {hudFeedback}
            </Badge>
          )}
        </div>

        <div className="flex shrink-0 items-center gap-2 text-xs text-muted-foreground">
          <span className="font-mono font-medium text-foreground tabular-nums">
            {zoomPercent}%
          </span>
          <span aria-hidden="true">·</span>
          <span className="hidden sm:inline">{labels.interactionHint}</span>
        </div>
      </div>
    </div>
  );
}
