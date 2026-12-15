import * as React from "react";
import * as ContextMenuPrimitive from "@radix-ui/react-context-menu";
import {
  Check,
  ChevronDown,
  ChevronRight,
  Copy,
  Download,
  ExternalLink,
  FileText,
  Filter,
  Folder,
  FolderOpen,
  Globe,
  HelpCircle,
  Link2,
  Lock,
  LockOpen,
  Palette,
  RotateCcw,
  Search,
  Send,
  Shield,
  ShieldCheck,
  SlidersHorizontal,
  StickyNote,
  Target,
  Terminal,
  Trash2,
  X,
} from "lucide-react";
import { cn } from "@/lib/utils";
import {
  extractLinksFromResponse,
  splitHttp,
  toCurlCommand,
} from "@/lib/http";
import { backend, isTauri } from "@/bridge/client";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import { Switch } from "@/components/ui/switch";
import {
  ContextMenu,
  ContextMenuContent,
  ContextMenuItem,
  ContextMenuSeparator,
  ContextMenuTrigger,
} from "@/components/ui/context-menu";
import {
  Dialog,
  DialogContent,
  DialogDescription,
  DialogTitle,
} from "@/components/ui/dialog";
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
import { SubTabStrip } from "@/components/workbench/SubTabStrip";
import {
  DataGridTable,
  DataGridTh,
  useDataGridColumns,
  type DataGridColumnDef,
} from "@/components/workbench/DataGrid";
import { MessagePair } from "@/components/workbench/MessagePair";
import { RightRailDock } from "@/components/workbench/RightRailDock";
import {
  InspectorPanel,
  NotesPanel,
} from "@/components/workbench/InspectorPanel";
import { RuleListSection } from "@/components/workbench/RuleListSection";
import {
  DEFAULT_TARGET_FILTER,
  HIGHLIGHT_OPTIONS,
  HttpFilterDialog,
  applyHttpFilter,
  summarizeHttpFilter,
  type HttpFilterState,
} from "@/components/workbench/HttpFilterDialog";
import {
  TargetMindMap,
  type TargetMindMapLabels,
} from "@/components/workbench/TargetMindMap";
import { AttackSurfaceView } from "@/components/workbench/AttackSurfaceView";
import { useI18n } from "@/lib/i18n";
import type { MessageContextActions } from "@/components/workbench/MessageViewer";
import type {
  HighlightColor,
  HttpEntry,
  IssueItem,
  ScopeRuleDto,
} from "@/bridge/types";

type RowContextActions = MessageContextActions & {
  onSendToSequencer?: () => void;
};

interface TargetViewProps {
  entries: HttpEntry[];
  scopeRules: ScopeRuleDto[];
  issues: IssueItem[];
  onSaveScope: (rules: ScopeRuleDto[]) => void;
  onUpdateNote: (id: number, notes: string) => void;
  makeContextActions: (entry: HttpEntry) => MessageContextActions;
  onOpenSettings: (page: string) => void;
}

interface PathNode {
  segment: string;
  fullPath: string;
  count: number;
  directCount: number;
  hasParams: boolean;
  hasPost: boolean;
  postBodyPreview: string;
  children: PathNode[];
}

interface HostTreeNode {
  host: string;
  secure: boolean;
  count: number;
  inScope: boolean;
  children: PathNode[];
}

type ScopeProtocol = "Any" | "HTTP" | "HTTPS";

interface AdvancedScopeMeta {
  protocol: ScopeProtocol;
  hostRegex: string;
  portRegex: string;
  fileRegex: string;
}

interface ScopeDialogDraft {
  mode: "add" | "edit";
  id: string;
  enabled: boolean;
  kind: "include" | "exclude";
  prefix: string;
  includeSubdomains: boolean;
  protocol: ScopeProtocol;
  hostRegex: string;
  portRegex: string;
  fileRegex: string;
}

interface NoteDialogDraft {
  entryId: number;
  url: string;
  notes: string;
}

const SUB_TRIGGER_CLASS =
  "relative flex cursor-pointer select-none items-center justify-between gap-2 rounded-sm px-2 py-1.5 text-xs outline-none focus:bg-accent focus:text-accent-foreground data-[state=open]:bg-accent data-[disabled]:pointer-events-none data-[disabled]:opacity-50 [&_svg]:size-3.5";

const SUB_CONTENT_CLASS =
  "z-50 min-w-[11rem] overflow-hidden rounded-md border border-border bg-popover p-1 text-popover-foreground shadow-md";

function buildFullUrl(entry: HttpEntry): string {
  if (/^https?:\/\//i.test(entry.url)) return entry.url;
  const base = entry.host.replace(/\/$/, "");
  const path = entry.url.startsWith("/") ? entry.url : `/${entry.url}`;
  return `${base}${path}`;
}

function normalizeEntryPath(entry: HttpEntry): string {
  const raw = entry.path || entry.url.split("?")[0] || "/";
  return raw.startsWith("/") ? raw : `/${raw}`;
}

function entryMatchesPathPrefix(entry: HttpEntry, prefix: string): boolean {
  const p = normalizeEntryPath(entry).replace(/\/+$/, "") || "/";
  const normPrefix = prefix.replace(/\/+$/, "") || "/";
  if (normPrefix === "/") return true;
  return p === normPrefix || p.startsWith(`${normPrefix}/`);
}

function extractPostBodyPreview(entry: HttpEntry): string {
  const method = entry.method.toUpperCase();
  if (method !== "POST" && method !== "PUT" && method !== "PATCH") return "";
  const { body } = splitHttp(entry.requestRaw);
  const compact = body.replace(/\s+/g, " ").trim();
  if (!compact) return method;
  const clipped =
    compact.length > 28 ? `${compact.slice(0, 28)}...` : compact;
  return `${method} ${clipped}`;
}

function buildPathTree(
  hostEntries: HttpEntry[],
  hideEmptyFolders: boolean,
): PathNode[] {
  interface MutableNode {
    segment: string;
    fullPath: string;
    count: number;
    directCount: number;
    hasParams: boolean;
    hasPost: boolean;
    postBodyPreview: string;
    children: Map<string, MutableNode>;
  }

  const rootMap = new Map<string, MutableNode>();

  for (const entry of hostEntries) {
    const cleanPath = normalizeEntryPath(entry);
    const parts = cleanPath.split("/").filter(Boolean);
    let currentMap = rootMap;
    let builtPath = "";

    for (let i = 0; i < parts.length; i++) {
      const seg = parts[i];
      const isLeaf = i === parts.length - 1;
      builtPath = `${builtPath}/${seg}`;
      let node = currentMap.get(seg);
      if (!node) {
        node = {
          segment: seg,
          fullPath: builtPath,
          count: 0,
          directCount: 0,
          hasParams: false,
          hasPost: false,
          postBodyPreview: "",
          children: new Map(),
        };
        currentMap.set(seg, node);
      }
      node.count += 1;
      if (isLeaf) {
        node.directCount += 1;
        if (entry.hasParams || entry.paramCount > 0 || Boolean(entry.query)) {
          node.hasParams = true;
        }
        const m = entry.method.toUpperCase();
        if (m === "POST" || m === "PUT" || m === "PATCH") {
          node.hasPost = true;
          if (!node.postBodyPreview) {
            node.postBodyPreview = extractPostBodyPreview(entry);
          }
        }
      }
      currentMap = node.children;
    }
  }

  const finalize = (map: Map<string, MutableNode>): PathNode[] => {
    const arr: PathNode[] = [];
    for (const node of map.values()) {
      const children = finalize(node.children);
      if (hideEmptyFolders && node.directCount === 0 && children.length === 0) {
        continue;
      }
      arr.push({
        segment: node.segment,
        fullPath: node.fullPath,
        count: node.count,
        directCount: node.directCount,
        hasParams: node.hasParams,
        hasPost: node.hasPost,
        postBodyPreview: node.postBodyPreview,
        children,
      });
    }
    arr.sort((a, b) => {
      const aFolder = a.children.length > 0 ? 0 : 1;
      const bFolder = b.children.length > 0 ? 0 : 1;
      if (aFolder !== bFolder) return aFolder - bFolder;
      return a.segment.localeCompare(b.segment);
    });
    return arr;
  };

  return finalize(rootMap);
}

function escapeHostRegex(host: string): string {
  return `^${host.replace(/[.*+?^${}()|[\]\\]/g, "\\$&")}$`;
}

function deriveAdvancedMeta(
  rule: ScopeRuleDto,
  cache: Record<string, AdvancedScopeMeta>,
): AdvancedScopeMeta {
  if (cache[rule.id]) return cache[rule.id];
  const raw = rule.prefix.trim();
  if (!raw) {
    return { protocol: "Any", hostRegex: "", portRegex: "", fileRegex: "" };
  }
  const hasProto = /^https?:\/\//i.test(raw);
  try {
    const u = new URL(hasProto ? raw : `https://${raw}`);
    const protocol: ScopeProtocol = !hasProto
      ? "Any"
      : u.protocol === "http:"
        ? "HTTP"
        : "HTTPS";
    const hostRegex = rule.includeSubdomains
      ? `(^|\\.)${u.hostname.replace(/[.*+?^${}()|[\]\\]/g, "\\$&")}$`
      : escapeHostRegex(u.hostname);
    const portRegex = u.port ? `^${u.port}$` : "";
    const pathPart = `${u.pathname === "/" ? "" : u.pathname}${u.search}`;
    const fileRegex = pathPart
      ? `^${pathPart.replace(/[.*+?^${}()|[\]\\]/g, "\\$&")}`
      : "";
    return { protocol, hostRegex, portRegex, fileRegex };
  } catch {
    return { protocol: "Any", hostRegex: raw, portRegex: "", fileRegex: "" };
  }
}

function buildPrefixFromAdvanced(meta: AdvancedScopeMeta): string {
  const cleanHost = meta.hostRegex
    .replace(/^\(\^\|\\\.\)/, "")
    .replace(/^\^/, "")
    .replace(/\$$/, "")
    .replace(/\\\./g, ".")
    .trim();
  const cleanPort = meta.portRegex.replace(/^\^/, "").replace(/\$$/, "").trim();
  const cleanFile = meta.fileRegex
    .replace(/^\^/, "")
    .replace(/\$$/, "")
    .replace(/\\\//g, "/")
    .trim();
  const proto =
    meta.protocol === "HTTP"
      ? "http://"
      : meta.protocol === "HTTPS"
        ? "https://"
        : "https://";
  const portPart = /^\d+$/.test(cleanPort) ? `:${cleanPort}` : "";
  const filePart = cleanFile
    ? cleanFile.startsWith("/")
      ? cleanFile
      : `/${cleanFile}`
    : "";
  return `${proto}${cleanHost || "example.com"}${portPart}${filePart}`;
}

function parseUrlLinesToPrefixes(rawText: string): string[] {
  const out: string[] = [];
  const seen = new Set<string>();
  for (const line of rawText.split(/\r?\n/)) {
    const trimmed = line.trim();
    if (!trimmed || trimmed.startsWith("#")) continue;
    const candidate = /^https?:\/\//i.test(trimmed)
      ? trimmed
      : `https://${trimmed}`;
    try {
      const u = new URL(candidate);
      if (u.protocol !== "http:" && u.protocol !== "https:") continue;
      const prefix =
        u.pathname && u.pathname !== "/"
          ? `${u.origin}${u.pathname}`
          : u.origin;
      if (!seen.has(prefix)) {
        seen.add(prefix);
        out.push(prefix);
      }
    } catch {
      /* skip non-URL line */
    }
  }
  return out;
}

function saveHttpItemToFile(entry: HttpEntry) {
  const payload = [
    `# Rust Suite HTTP Item #${entry.id}`,
    `# URL: ${buildFullUrl(entry)}`,
    `# Time: ${entry.time}`,
    "",
    "=== REQUEST ===",
    entry.requestRaw,
    "",
    "=== RESPONSE ===",
    entry.responseRaw,
  ].join("\n");
  const blob = new Blob([payload], { type: "text/plain;charset=utf-8" });
  const url = URL.createObjectURL(blob);
  const a = document.createElement("a");
  a.href = url;
  a.download = `rust-suite-target-item-${entry.id}.txt`;
  document.body.appendChild(a);
  a.click();
  a.remove();
  URL.revokeObjectURL(url);
}

const HIGHLIGHT_VAR: Record<HighlightColor, string> = {
  red: "var(--hl-red)",
  orange: "var(--hl-orange)",
  yellow: "var(--hl-yellow)",
  green: "var(--hl-green)",
  cyan: "var(--hl-cyan)",
  blue: "var(--hl-blue)",
  pink: "var(--hl-pink)",
  magenta: "var(--hl-magenta)",
  gray: "var(--hl-gray)",
};

function methodPillClass(method: string): string {
  switch (method.toUpperCase()) {
    case "GET":
      return "rs-method-pill rs-method-get";
    case "POST":
      return "rs-method-pill rs-method-post";
    case "PUT":
      return "rs-method-pill rs-method-put";
    case "PATCH":
      return "rs-method-pill rs-method-patch";
    case "DELETE":
      return "rs-method-pill rs-method-delete";
    default:
      return "rs-method-pill rs-method-other";
  }
}

function statusPillClass(code: number): string {
  if (code >= 500) return "rs-status-pill rs-status-5xx";
  if (code >= 400) return "rs-status-pill rs-status-4xx";
  if (code >= 300) return "rs-status-pill rs-status-3xx";
  if (code >= 200) return "rs-status-pill rs-status-2xx";
  return "";
}

function renderSeverityBadge(severity: IssueItem["severity"]) {
  if (severity === "High") {
    return <Badge variant="destructive">{severity}</Badge>;
  }
  if (severity === "Medium") {
    return (
      <Badge
        variant="outline"
        className="border-[var(--diff-mod-border)] bg-[var(--hl-orange)] text-[var(--warn-fg)]"
      >
        {severity}
      </Badge>
    );
  }
  if (severity === "Low") {
    return (
      <Badge
        variant="outline"
        className="border-[var(--info-border)] bg-[var(--hl-blue)] text-[var(--info-fg)]"
      >
        {severity}
      </Badge>
    );
  }
  return <Badge variant="secondary">{severity}</Badge>;
}

/** Target view with expandable Site map tree, Scope management, and Issues inspector. */
export function TargetView({
  entries,
  scopeRules,
  issues,
  onSaveScope,
  onUpdateNote,
  makeContextActions,
  onOpenSettings,
}: TargetViewProps) {
  const { t, locale } = useI18n();
  const [subTab, setSubTab] = React.useState<"surface" | "sitemap" | "mindmap" | "scope" | "issues">(
    "surface",
  );

  const mindMapLabels = React.useMemo<Partial<TargetMindMapLabels>>(
    () => ({
      rootTitle: t("mindmap.rootHub"),
      horizontalLayout: t("mindmap.horizontal"),
      radialLayout: t("mindmap.radial"),
      searchPlaceholder: t("mindmap.searchPlaceholder"),
      filterInScope: t("mindmap.inScopeOnly"),
      filterParams: t("mindmap.parameterizedOnly"),
      filterErrors: t("mindmap.errorsOnly"),
      filterMutations: t("mindmap.mutationsOnly"),
      expandAll: t("mindmap.expandAll"),
      collapseHosts: t("mindmap.collapseAll"),
      fitView: t("mindmap.fitView"),
      zoomReset: t("mindmap.resetZoom"),
      exportSvg: t("mindmap.exportSvg"),
      emptyTitle: t("mindmap.emptyTitle"),
      emptyDescription: t("mindmap.emptyDesc"),
      interactionHint: t("mindmap.selectHint"),
      contextAddHostToScope: t("mindmap.addToScope"),
      contextSendToRepeater: t("mindmap.sendToRepeater"),
      contextSendToIntruder: t("mindmap.sendToIntruder"),
      contextSendToOrganizer: t("mindmap.sendToOrganizer"),
      contextCopyUrl: t("mindmap.copyUrl"),
      contextExpandBranch: t("mindmap.expandBranch"),
      contextCollapseBranch: t("mindmap.collapseBranch"),
      hostsUnit: locale === "ko" ? "호스트" : "hosts",
      hostUnit: locale === "ko" ? "호스트" : "host",
      endpointsUnit: locale === "ko" ? "엔드포인트" : "endpoints",
      endpointUnit: locale === "ko" ? "엔드포인트" : "endpoint",
      parameterizedUnit: locale === "ko" ? "파라미터" : "parameterized",
      errorsUnit: locale === "ko" ? "오류" : "errors",
      errorUnit: locale === "ko" ? "오류" : "error",
    }),
    [t, locale],
  );

  // Site map filter and selection state
  const [filterOn, setFilterOn] = React.useState(true);
  const [filterDialogOpen, setFilterDialogOpen] = React.useState(false);
  const [siteFilter, setSiteFilter] = React.useState<HttpFilterState>(
    DEFAULT_TARGET_FILTER,
  );
  const [siteSearch, setSiteSearch] = React.useState("");
  const [selectedHost, setSelectedHost] = React.useState<string | null>(null);
  const [selectedPathPrefix, setSelectedPathPrefix] = React.useState<
    string | null
  >(null);

  const siteMapGridCols = React.useMemo<
    readonly DataGridColumnDef<
      | "host"
      | "method"
      | "url"
      | "params"
      | "statusCode"
      | "length"
      | "mimeType"
      | "title"
      | "notes"
      | "time"
    >[]
  >(
    () => [
      { id: "host", defaultWidth: 190, minWidth: 80 },
      { id: "method", defaultWidth: 78, minWidth: 54 },
      { id: "url", defaultWidth: 280, minWidth: 100 },
      { id: "params", defaultWidth: 68, minWidth: 48, align: "center" },
      { id: "statusCode", defaultWidth: 100, minWidth: 64 },
      { id: "length", defaultWidth: 88, minWidth: 60, align: "right" },
      { id: "mimeType", defaultWidth: 96, minWidth: 60 },
      { id: "title", defaultWidth: 170, minWidth: 80 },
      { id: "notes", defaultWidth: 150, minWidth: 80 },
      { id: "time", defaultWidth: 112, minWidth: 72 },
    ],
    [],
  );
  const siteMapGrid = useDataGridColumns(
    "target.siteMapContents",
    siteMapGridCols,
  );
  const [selectedEntryId, setSelectedEntryId] = React.useState<number | null>(
    null,
  );
  const [expandedNodes, setExpandedNodes] = React.useState<
    Record<string, boolean>
  >({});
  const [expandNonce, setExpandNonce] = React.useState(0);
  const [collapseNonce, setCollapseNonce] = React.useState(0);
  const [selectedText, setSelectedText] = React.useState("");

  // Optimistic row highlights and deletions
  const [highlightOverrides, setHighlightOverrides] = React.useState<
    Record<number, HighlightColor | null>
  >({});
  const [deletedIds, setDeletedIds] = React.useState<Set<number>>(
    () => new Set(),
  );
  const [noteDialog, setNoteDialog] = React.useState<NoteDialogDraft | null>(
    null,
  );

  // Scope tab state
  const [advancedScope, setAdvancedScope] = React.useState(false);
  const [advancedMetaMap, setAdvancedMetaMap] = React.useState<
    Record<string, AdvancedScopeMeta>
  >({});
  const [selectedScopeId, setSelectedScopeId] = React.useState<string | null>(
    scopeRules[0]?.id ?? null,
  );
  const [scopeDialog, setScopeDialog] = React.useState<ScopeDialogDraft | null>(
    null,
  );
  const [scopeFeedback, setScopeFeedback] = React.useState<string | null>(null);
  const includeFileRef = React.useRef<HTMLInputElement | null>(null);
  const excludeFileRef = React.useRef<HTMLInputElement | null>(null);

  // Issues tab state
  const [selectedIssueId, setSelectedIssueId] = React.useState<number | null>(
    null,
  );

  const showScopeFeedback = React.useCallback((msg: string) => {
    setScopeFeedback(msg);
    window.setTimeout(() => {
      setScopeFeedback((cur) => (cur === msg ? null : cur));
    }, 3500);
  }, []);

  const activeEntries = React.useMemo(() => {
    return entries
      .filter((e) => !deletedIds.has(e.id))
      .map((e) => {
        const hasOverride = Object.prototype.hasOwnProperty.call(
          highlightOverrides,
          e.id,
        );
        return hasOverride ? { ...e, highlight: highlightOverrides[e.id] } : e;
      });
  }, [entries, deletedIds, highlightOverrides]);

  const isEntryInScope = React.useCallback(
    (entry: HttpEntry): boolean => {
      const enabled = scopeRules.filter((r) => r.enabled && r.prefix.trim());
      if (enabled.length === 0) return Boolean(entry.inScope);
      const fullUrl = buildFullUrl(entry).toLowerCase();
      const entryHost = entry.host.toLowerCase();
      let entryHostname = entryHost;
      try {
        entryHostname = new URL(
          entryHost.includes("://") ? entryHost : `https://${entryHost}`,
        ).hostname.toLowerCase();
      } catch {
        /* keep entryHost */
      }

      const matchesRule = (rule: ScopeRuleDto): boolean => {
        const prefix = rule.prefix.trim().toLowerCase().replace(/\/+$/, "");
        if (!prefix) return false;
        if (fullUrl.startsWith(prefix) || entryHost.startsWith(prefix)) {
          return true;
        }
        if (rule.includeSubdomains) {
          try {
            const ruleHostname = new URL(
              prefix.includes("://") ? prefix : `https://${prefix}`,
            ).hostname.toLowerCase();
            if (
              entryHostname === ruleHostname ||
              entryHostname.endsWith(`.${ruleHostname}`)
            ) {
              return true;
            }
          } catch {
            /* ignore malformed rule prefix */
          }
        }
        return false;
      };

      const excludes = enabled.filter((r) => r.kind === "exclude");
      if (excludes.some(matchesRule)) return false;
      const includes = enabled.filter((r) => r.kind === "include");
      if (includes.length === 0) return Boolean(entry.inScope);
      return includes.some(matchesRule);
    },
    [scopeRules],
  );

  const filteredSiteEntries = React.useMemo(() => {
    if (subTab !== "sitemap") return [];
    const base = filterOn
      ? applyHttpFilter(activeEntries, siteFilter)
      : activeEntries;
    const q = siteSearch.trim().toLowerCase();
    if (!q) return base;
    return base.filter((e) =>
      `${e.host}${e.url} ${e.title} ${e.notes} ${e.method} ${e.statusCode}`
        .toLowerCase()
        .includes(q),
    );
  }, [subTab, activeEntries, filterOn, siteFilter, siteSearch]);

  const hostTree = React.useMemo<HostTreeNode[]>(() => {
    if (subTab !== "sitemap") return [];
    const grouped = new Map<
      string,
      { host: string; secure: boolean; inScope: boolean; items: HttpEntry[] }
    >();
    for (const e of filteredSiteEntries) {
      const prev = grouped.get(e.host);
      if (prev) {
        prev.items.push(e);
        if (e.inScope) prev.inScope = true;
      } else {
        grouped.set(e.host, {
          host: e.host,
          secure: e.secure,
          inScope: e.inScope,
          items: [e],
        });
      }
    }
    return Array.from(grouped.values())
      .sort((a, b) => a.host.localeCompare(b.host))
      .map((g) => ({
        host: g.host,
        secure: g.secure,
        count: g.items.length,
        inScope: g.inScope,
        children: buildPathTree(g.items, filterOn && siteFilter.hideEmptyFolders),
      }));
  }, [filteredSiteEntries, filterOn, siteFilter.hideEmptyFolders]);

  const activeHost = React.useMemo(() => {
    if (selectedHost && hostTree.some((h) => h.host === selectedHost)) {
      return selectedHost;
    }
    return hostTree[0]?.host ?? null;
  }, [hostTree, selectedHost]);

  const effectivePathPrefix =
    activeHost === selectedHost ? selectedPathPrefix : null;

  const visibleEntries = React.useMemo(() => {
    if (!activeHost) return filteredSiteEntries;
    const forHost = filteredSiteEntries.filter((e) => e.host === activeHost);
    if (!effectivePathPrefix) return forHost;
    return forHost.filter((e) =>
      entryMatchesPathPrefix(e, effectivePathPrefix),
    );
  }, [filteredSiteEntries, activeHost, effectivePathPrefix]);

  const activeEntry = React.useMemo(
    () =>
      visibleEntries.find((e) => e.id === selectedEntryId) ??
      visibleEntries[0] ??
      null,
    [visibleEntries, selectedEntryId],
  );

  const selectedIssue = React.useMemo(
    () => issues.find((i) => i.id === selectedIssueId) ?? null,
    [issues, selectedIssueId],
  );

  const siteFilterSummary = React.useMemo(() => {
    if (!filterOn) return "Filter off: Showing all items";
    return summarizeHttpFilter(siteFilter, "target");
  }, [filterOn, siteFilter]);

  const toggleExpanded = (key: string, defaultOpen: boolean) => {
    setExpandedNodes((prev) => {
      const current = prev[key] ?? defaultOpen;
      return { ...prev, [key]: !current };
    });
  };

  const handleSetHighlight = React.useCallback(
    (id: number, color: HighlightColor | null) => {
      setHighlightOverrides((prev) => ({ ...prev, [id]: color }));
      void backend.updateEntryHighlight(id, color).catch(() => {});
    },
    [],
  );

  const handleDeleteItem = React.useCallback(
    (id: number) => {
      setDeletedIds((prev) => {
        const next = new Set(prev);
        next.add(id);
        return next;
      });
      if (selectedEntryId === id) {
        setSelectedEntryId(null);
      }
      void backend.deleteProxyItem(id).catch(() => {});
    },
    [selectedEntryId],
  );

  const handleOpenResponseInBrowser = React.useCallback((entry: HttpEntry) => {
    const fullUrl = buildFullUrl(entry);
    const { body } = splitHttp(entry.responseRaw);
    if (!isTauri() && body.trim()) {
      const blob = new Blob([body], { type: "text/html;charset=utf-8" });
      const blobUrl = URL.createObjectURL(blob);
      window.open(blobUrl, "_blank", "noopener,noreferrer");
      window.setTimeout(() => URL.revokeObjectURL(blobUrl), 60_000);
      return;
    }
    const targetUrl =
      body.trim() && body.length <= 24_000
        ? `data:text/html;charset=utf-8,${encodeURIComponent(body)}`
        : fullUrl;
    void backend.launchBrowser(targetUrl);
  }, []);

  const handleRequestInBrowser = React.useCallback((entry: HttpEntry) => {
    void backend.launchBrowser(buildFullUrl(entry));
  }, []);

  const upsertHostScope = (host: string, kind: "include" | "exclude") => {
    const existing = scopeRules.find(
      (r) => r.kind === kind && r.prefix === host,
    );
    if (existing) {
      if (!existing.enabled) {
        onSaveScope(
          scopeRules.map((r) =>
            r.id === existing.id ? { ...r, enabled: true } : r,
          ),
        );
      }
      return;
    }
    onSaveScope([
      ...scopeRules,
      {
        id: `sc-${Date.now()}`,
        enabled: true,
        kind,
        prefix: host,
        includeSubdomains: true,
      },
    ]);
  };

  const openAddScopeDialog = (kind: "include" | "exclude") => {
    const defaultPrefix = activeHost || "https://example.com";
    let hostRegex = "^example\\.com$";
    try {
      const parsed = new URL(defaultPrefix);
      hostRegex = escapeHostRegex(parsed.hostname);
    } catch {
      /* fallback */
    }
    setScopeDialog({
      mode: "add",
      id: `sc-${Date.now()}`,
      enabled: true,
      kind,
      prefix: defaultPrefix,
      includeSubdomains: true,
      protocol: "HTTPS",
      hostRegex,
      portRegex: "",
      fileRegex: "",
    });
  };

  const openEditScopeDialog = (rule: ScopeRuleDto) => {
    const meta = deriveAdvancedMeta(rule, advancedMetaMap);
    setScopeDialog({
      mode: "edit",
      id: rule.id,
      enabled: rule.enabled,
      kind: rule.kind,
      prefix: rule.prefix,
      includeSubdomains: rule.includeSubdomains,
      protocol: meta.protocol,
      hostRegex: meta.hostRegex,
      portRegex: meta.portRegex,
      fileRegex: meta.fileRegex,
    });
  };

  const handleSaveScopeDialog = (e: React.FormEvent) => {
    e.preventDefault();
    if (!scopeDialog) return;

    const advMeta: AdvancedScopeMeta = {
      protocol: scopeDialog.protocol,
      hostRegex: scopeDialog.hostRegex.trim(),
      portRegex: scopeDialog.portRegex.trim(),
      fileRegex: scopeDialog.fileRegex.trim(),
    };
    const finalPrefix = advancedScope
      ? buildPrefixFromAdvanced(advMeta)
      : scopeDialog.prefix.trim();
    if (!finalPrefix) return;

    const savedRule: ScopeRuleDto = {
      id: scopeDialog.id,
      enabled: scopeDialog.enabled,
      kind: scopeDialog.kind,
      prefix: finalPrefix,
      includeSubdomains: scopeDialog.includeSubdomains,
    };

    if (advancedScope) {
      setAdvancedMetaMap((prev) => ({ ...prev, [savedRule.id]: advMeta }));
    }

    const nextRules =
      scopeDialog.mode === "add"
        ? [...scopeRules, savedRule]
        : scopeRules.map((r) => (r.id === savedRule.id ? savedRule : r));
    onSaveScope(nextRules);
    setSelectedScopeId(savedRule.id);
    setScopeDialog(null);
  };

  const appendPrefixesToScope = (
    prefixes: string[],
    kind: "include" | "exclude",
    sourceLabel: string,
  ) => {
    if (prefixes.length === 0) {
      showScopeFeedback(`No valid URLs or hosts found in ${sourceLabel}.`);
      return;
    }
    const existingSet = new Set(
      scopeRules
        .filter((r) => r.kind === kind)
        .map((r) => r.prefix.toLowerCase()),
    );
    const created: ScopeRuleDto[] = [];
    const now = Date.now();
    prefixes.forEach((prefix, idx) => {
      if (!existingSet.has(prefix.toLowerCase())) {
        existingSet.add(prefix.toLowerCase());
        created.push({
          id: `sc-${now}-${idx}`,
          enabled: true,
          kind,
          prefix,
          includeSubdomains: true,
        });
      }
    });
    if (created.length === 0) {
      showScopeFeedback(`All URLs from ${sourceLabel} are already in scope.`);
      return;
    }
    onSaveScope([...scopeRules, ...created]);
    setSelectedScopeId(created[created.length - 1].id);
    showScopeFeedback(
      `Added ${created.length} ${created.length === 1 ? "rule" : "rules"} from ${sourceLabel}.`,
    );
  };

  const handlePasteUrlToScope = async (kind: "include" | "exclude") => {
    try {
      const text = await navigator.clipboard.readText();
      const prefixes = parseUrlLinesToPrefixes(text);
      appendPrefixesToScope(prefixes, kind, "clipboard");
    } catch {
      showScopeFeedback(
        "Clipboard read was unavailable. Use Add or Load... instead.",
      );
    }
  };

  const handleLoadScopeFile = (
    kind: "include" | "exclude",
    file: File | null,
  ) => {
    if (!file) return;
    void file.text().then((content) => {
      const prefixes = parseUrlLinesToPrefixes(content);
      appendPrefixesToScope(prefixes, kind, file.name);
    });
  };

  const handleSaveNoteDialog = (e: React.FormEvent) => {
    e.preventDefault();
    if (!noteDialog) return;
    onUpdateNote(noteDialog.entryId, noteDialog.notes);
    setNoteDialog(null);
  };

  const renderPathNodes = (
    host: string,
    nodes: PathNode[],
    depth: number,
  ): React.ReactNode => {
    return nodes.map((node) => {
      const nodeKey = `${host}::${node.fullPath}`;
      const hasChildren = node.children.length > 0;
      const defaultOpen = depth < 1;
      const isOpen = expandedNodes[nodeKey] ?? defaultOpen;
      const isSelected =
        activeHost === host && effectivePathPrefix === node.fullPath;

      const leafIcon = node.hasPost ? (
        <Send
          className="h-3.5 w-3.5 shrink-0 text-[var(--info-fg)]"
          aria-label="POST endpoint"
        />
      ) : node.hasParams ? (
        <SlidersHorizontal
          className="h-3.5 w-3.5 shrink-0 text-[var(--warn-fg)]"
          aria-label="Parameterized endpoint"
        />
      ) : (
        <FileText
          className="h-3.5 w-3.5 shrink-0 text-muted-foreground"
          aria-label="Static endpoint"
        />
      );

      return (
        <div key={nodeKey}>
          <div
            style={{ paddingLeft: `${depth * 14 + 8}px` }}
            className={cn(
              "flex items-center gap-0.5 rounded-sm transition-colors",
              isSelected
                ? "bg-[var(--selection-bg)] text-[var(--selection-fg)] font-semibold"
                : "text-foreground hover:bg-accent/50",
            )}
          >
            {hasChildren ? (
              <Button
                type="button"
                variant="ghost"
                size="icon-xs"
                aria-expanded={isOpen}
                aria-label={`${isOpen ? "Collapse" : "Expand"} ${node.fullPath}`}
                onClick={() => toggleExpanded(nodeKey, defaultOpen)}
                className="shrink-0"
              >
                {isOpen ? (
                  <ChevronDown className="h-3 w-3" />
                ) : (
                  <ChevronRight className="h-3 w-3" />
                )}
              </Button>
            ) : (
              <span className="inline-flex h-6 w-6 shrink-0 items-center justify-center">
                {leafIcon}
              </span>
            )}

            <Button
              type="button"
              variant="ghost"
              size="xs"
              onClick={() => {
                setSelectedHost(host);
                setSelectedPathPrefix(node.fullPath);
              }}
              title={
                node.postBodyPreview
                  ? `${node.fullPath} (${node.postBodyPreview})`
                  : node.fullPath
              }
              className={cn(
                "flex min-w-0 flex-1 justify-start gap-1.5 px-1.5 text-inherit hover:bg-transparent hover:text-inherit",
                isSelected ? "font-semibold" : "font-normal",
              )}
            >
              {hasChildren &&
                (isOpen ? (
                  <FolderOpen className="h-3.5 w-3.5 shrink-0 text-muted-foreground" />
                ) : (
                  <Folder className="h-3.5 w-3.5 shrink-0 text-muted-foreground" />
                ))}
              <span className="truncate font-mono text-xs">
                /{node.segment}
              </span>
              {!hasChildren && node.postBodyPreview && (
                <span className="truncate font-mono text-xs text-muted-foreground">
                  {node.postBodyPreview}
                </span>
              )}
              <span className="ml-auto shrink-0 text-xs text-muted-foreground tabular-nums">
                {node.count}
              </span>
            </Button>
          </div>

          {hasChildren &&
            isOpen &&
            renderPathNodes(host, node.children, depth + 1)}
        </div>
      );
    });
  };

  return (
    <div className="flex h-full flex-col overflow-hidden">
      <SubTabStrip
        activeId={subTab}
        onSelect={(id) => setSubTab(id as typeof subTab)}
        tabs={[
          { id: "surface", label: t("target.attackSurface") },
          { id: "sitemap", label: t("target.siteMap") },
          { id: "mindmap", label: t("target.mindMap") },
          { id: "scope", label: t("target.scope") },
          { id: "issues", label: t("shell.allIssues") },
        ]}
      />

      {/* ATTACK SURFACE INTELLIGENCE WORKBENCH (DUAL HUMAN VISUAL + AI MCP) */}
      {subTab === "surface" && (
        <AttackSurfaceView
          entries={activeEntries}
          makeContextActions={makeContextActions}
        />
      )}

      {/* SITE MAP TAB */}
      {subTab === "sitemap" && (
        <div className="flex flex-1 flex-col min-h-0 overflow-hidden">
          {/* Interactive Site map filter bar */}
          <div className="flex shrink-0 flex-wrap items-center gap-2 border-b border-border bg-[var(--chrome)]/50 px-3 py-1.5">
            <Button
              type="button"
              variant="outline"
              size="sm"
              onClick={() => setFilterDialogOpen(true)}
              className="flex-1 min-w-[220px] justify-start gap-2 font-normal text-foreground"
            >
              <Filter className="h-3.5 w-3.5 shrink-0 text-muted-foreground" />
              <span className="truncate">
                {t("proxy.filterSettings")}: {siteFilterSummary}
              </span>
            </Button>

            <div className="relative w-52 shrink-0">
              <Input
                type="search"
                value={siteSearch}
                onChange={(e) => setSiteSearch(e.target.value)}
                placeholder={t("target.searchHostPath")}
                aria-label={t("target.searchHostPath")}
                className="pr-7"
              />
              <Search className="pointer-events-none absolute right-2 top-1.5 h-3.5 w-3.5 text-muted-foreground" />
            </div>

            <label className="inline-flex shrink-0 items-center gap-1.5 text-xs text-foreground cursor-pointer select-none">
              <Switch
                checked={filterOn}
                onCheckedChange={setFilterOn}
                aria-label={t("target.filterOn")}
              />
              <span>{t("target.filterOn")}</span>
            </label>

            <div className="flex items-center gap-1.5 shrink-0">
              <Badge variant="secondary" className="tabular-nums">
                {t("target.hostsCount", { count: hostTree.length })}
              </Badge>
              <Badge variant="outline" className="tabular-nums">
                {t("target.endpointsCount", { count: filteredSiteEntries.length })}
              </Badge>
              <Button
                variant="ghost"
                size="icon-xs"
                aria-label="Site map settings"
                title="Open Target scope settings"
                onClick={() => onOpenSettings("project.scope")}
              >
                <HelpCircle className="h-3.5 w-3.5" />
              </Button>
            </div>
          </div>

          {activeEntries.length === 0 ? (
            <div className="flex flex-1 flex-col items-center justify-center gap-3 p-8 text-center">
              <div className="flex h-12 w-12 items-center justify-center rounded-xl border border-border bg-secondary text-foreground">
                <Globe className="h-5 w-5" />
              </div>
              <h2 className="text-sm font-semibold text-foreground">
                Site map is empty
              </h2>
              <p className="max-w-md text-xs text-muted-foreground">
                Discovered hosts and nested path hierarchies appear here
                automatically as HTTP requests pass through the Proxy listener.
              </p>
              <div className="flex items-center gap-2 pt-1">
                <Button
                  variant="default"
                  size="sm"
                  onClick={() => setSubTab("scope")}
                >
                  <Target className="h-3.5 w-3.5" /> Configure scope
                </Button>
                <Button
                  variant="outline"
                  size="sm"
                  onClick={() => onOpenSettings("tools.proxy")}
                >
                  Proxy settings
                </Button>
              </div>
            </div>
          ) : (
            <ResizablePanelGroup
              direction="horizontal"
              className="flex-1 min-h-0"
            >
              <ResizablePanel defaultSize={24} minSize={15} maxSize={40}>
                <div
                  role="region"
                  tabIndex={0}
                  aria-label="Discovered hosts and path tree"
                  className="h-full overflow-y-auto bg-[var(--chrome)]/40 p-1.5"
                >
                  {hostTree.length === 0 ? (
                    <div className="flex flex-col items-center justify-center gap-2 px-3 py-8 text-center text-xs text-muted-foreground">
                      <span>No hosts match the current site map filter.</span>
                      <Button
                        type="button"
                        variant="outline"
                        size="xs"
                        onClick={() => {
                          setSiteFilter(DEFAULT_TARGET_FILTER);
                          setSiteSearch("");
                          setFilterOn(true);
                        }}
                      >
                        <RotateCcw className="h-3 w-3" /> Reset filter
                      </Button>
                    </div>
                  ) : (
                    hostTree.map((h) => {
                      const hasChildren = h.children.length > 0;
                      const isExpanded = expandedNodes[h.host] ?? true;
                      const isHostSelected =
                        h.host === activeHost && !effectivePathPrefix;

                      return (
                        <div key={h.host} className="mb-0.5">
                          <ContextMenu>
                            <ContextMenuTrigger asChild>
                              <div
                                className={cn(
                                  "flex items-center gap-0.5 rounded-sm transition-colors",
                                  isHostSelected
                                    ? "bg-[var(--selection-bg)] text-[var(--selection-fg)] font-semibold"
                                    : h.inScope
                                      ? "text-foreground hover:bg-accent/50"
                                      : "text-muted-foreground hover:bg-accent/50",
                                )}
                              >
                                {hasChildren ? (
                                  <Button
                                    type="button"
                                    variant="ghost"
                                    size="icon-xs"
                                    aria-expanded={isExpanded}
                                    aria-label={`${isExpanded ? "Collapse" : "Expand"} ${h.host}`}
                                    onClick={() => toggleExpanded(h.host, true)}
                                    className="shrink-0"
                                  >
                                    {isExpanded ? (
                                      <ChevronDown className="h-3 w-3" />
                                    ) : (
                                      <ChevronRight className="h-3 w-3" />
                                    )}
                                  </Button>
                                ) : (
                                  <span className="h-6 w-6 shrink-0" />
                                )}

                                <Button
                                  type="button"
                                  variant="ghost"
                                  size="xs"
                                  onClick={() => {
                                    setSelectedHost(h.host);
                                    setSelectedPathPrefix(null);
                                  }}
                                  className={cn(
                                    "flex min-w-0 flex-1 justify-start gap-1.5 px-1.5 text-inherit hover:bg-transparent hover:text-inherit",
                                    isHostSelected
                                      ? "font-semibold"
                                      : "font-normal",
                                  )}
                                >
                                  {h.secure ? (
                                    <Lock
                                      className="h-3.5 w-3.5 shrink-0 text-[var(--ok-fg)]"
                                      aria-label="HTTPS"
                                    />
                                  ) : (
                                    <LockOpen
                                      className="h-3.5 w-3.5 shrink-0 text-[var(--err-fg)]"
                                      aria-label="HTTP"
                                    />
                                  )}
                                  <span
                                    className="truncate font-mono text-xs"
                                    title={h.host}
                                  >
                                    {h.host.replace(/^https?:\/\//, "")}
                                  </span>
                                  {h.inScope && (
                                    <span
                                      title="In target scope"
                                      className="inline-flex shrink-0 items-center text-[var(--ok-fg)]"
                                    >
                                      <Target className="h-3 w-3" />
                                      <span className="sr-only">In scope</span>
                                    </span>
                                  )}
                                  <Badge
                                    variant="secondary"
                                    className="ml-auto shrink-0 px-1.5 py-0 text-xs tabular-nums"
                                  >
                                    {h.count}
                                  </Badge>
                                </Button>
                              </div>
                            </ContextMenuTrigger>
                            <ContextMenuContent>
                              <ContextMenuItem
                                onClick={() =>
                                  upsertHostScope(h.host, "include")
                                }
                              >
                                <Target /> Add host to scope
                              </ContextMenuItem>
                              <ContextMenuItem
                                onClick={() =>
                                  upsertHostScope(h.host, "exclude")
                                }
                              >
                                Exclude host from scope
                              </ContextMenuItem>
                            </ContextMenuContent>
                          </ContextMenu>

                          {hasChildren &&
                            isExpanded &&
                            renderPathNodes(h.host, h.children, 0)}
                        </div>
                      );
                    })
                  )}
                </div>
              </ResizablePanel>

              <ResizableHandle />

              <ResizablePanel defaultSize={76} minSize={40}>
                <ResizablePanelGroup direction="vertical" className="h-full">
                  <ResizablePanel defaultSize={38} minSize={18}>
                    <div className="flex h-full flex-col min-h-0">
                      {effectivePathPrefix && activeHost && (
                        <div className="flex shrink-0 items-center justify-between gap-2 border-b border-border bg-muted/40 px-2.5 py-1 text-xs">
                          <div className="flex items-center gap-1.5 truncate">
                            <span className="text-muted-foreground">
                              Filtered path:
                            </span>
                            <code className="font-mono text-foreground">
                              {effectivePathPrefix}
                            </code>
                            <Badge variant="secondary" className="tabular-nums">
                              {visibleEntries.length}
                            </Badge>
                          </div>
                          <Button
                            type="button"
                            variant="ghost"
                            size="xs"
                            onClick={() => setSelectedPathPrefix(null)}
                          >
                            Show all host paths
                          </Button>
                        </div>
                      )}

                      <div
                        tabIndex={0}
                        aria-label="Site map contents"
                        className="flex-1 min-h-0 overflow-auto"
                      >
                        <DataGridTable grid={siteMapGrid}>
                          <thead>
                            <tr>
                              {siteMapGrid.visibleColumns.map((col, idx) => (
                                <DataGridTh
                                  key={col.id}
                                  grid={siteMapGrid}
                                  col={col}
                                  isLast={
                                    idx ===
                                    siteMapGrid.visibleColumns.length - 1
                                  }
                                >
                                  {col.id === "host"
                                    ? t("target.host")
                                    : col.id === "method"
                                      ? t("target.method")
                                      : col.id === "url"
                                        ? t("target.url")
                                        : col.id === "params"
                                          ? t("target.params")
                                          : col.id === "statusCode"
                                            ? t("target.statusCode")
                                            : col.id === "length"
                                              ? t("target.length")
                                              : col.id === "mimeType"
                                                ? t("target.mimeType")
                                                : col.id === "title"
                                                  ? t("target.title")
                                                  : col.id === "notes"
                                                    ? t("target.notes")
                                                    : t("target.timeRequested")}
                                </DataGridTh>
                              ))}
                            </tr>
                          </thead>
                          <tbody>
                            {visibleEntries.length === 0 ? (
                              <tr>
                                <td
                                  colSpan={siteMapGrid.visibleColumns.length}
                                  className="px-4 py-8 text-center text-muted-foreground"
                                >
                                  {t("target.noEndpointsMatch")}
                                </td>
                              </tr>
                            ) : (
                              visibleEntries.map((e) => {
                                const sel = activeEntry?.id === e.id;
                                const ctx = makeContextActions(
                                  e,
                                ) as RowContextActions;
                                const fullUrl = buildFullUrl(e);
                                return (
                                  <ContextMenu key={e.id}>
                                    <ContextMenuTrigger asChild>
                                      <tr
                                        onClick={() => setSelectedEntryId(e.id)}
                                        onContextMenu={() =>
                                          setSelectedEntryId(e.id)
                                        }
                                        data-selected={sel ? "true" : undefined}
                                        data-highlighted={
                                          e.highlight ? "true" : undefined
                                        }
                                        style={
                                          e.highlight && !sel
                                            ? {
                                                backgroundColor:
                                                  HIGHLIGHT_VAR[e.highlight],
                                              }
                                            : undefined
                                        }
                                        className="cursor-pointer"
                                      >
                                        {siteMapGrid.visibleColumns.map(
                                          (col) => {
                                            switch (col.id) {
                                              case "host":
                                                return (
                                                  <td
                                                    key={col.id}
                                                    className="px-2.5 font-mono truncate"
                                                    title={e.host}
                                                  >
                                                    {e.host}
                                                  </td>
                                                );
                                              case "method":
                                                return (
                                                  <td
                                                    key={col.id}
                                                    className="px-2.5 whitespace-nowrap"
                                                  >
                                                    <span
                                                      className={methodPillClass(
                                                        e.method,
                                                      )}
                                                    >
                                                      {e.method}
                                                    </span>
                                                  </td>
                                                );
                                              case "url":
                                                return (
                                                  <td
                                                    key={col.id}
                                                    className="px-2.5 font-mono truncate"
                                                    title={e.url}
                                                  >
                                                    {e.url}
                                                  </td>
                                                );
                                              case "params":
                                                return (
                                                  <td
                                                    key={col.id}
                                                    className="px-2.5 text-center"
                                                  >
                                                    {e.hasParams ||
                                                    e.paramCount > 0 ? (
                                                      <Check
                                                        className="mx-auto h-3.5 w-3.5 text-[var(--info-fg)]"
                                                        aria-label="Has parameters"
                                                      />
                                                    ) : null}
                                                  </td>
                                                );
                                              case "statusCode":
                                                return (
                                                  <td
                                                    key={col.id}
                                                    className="px-2.5 tabular-nums whitespace-nowrap"
                                                  >
                                                    {e.statusCode > 0 ? (
                                                      <span
                                                        className={statusPillClass(
                                                          e.statusCode,
                                                        )}
                                                      >
                                                        {e.statusCode}
                                                      </span>
                                                    ) : (
                                                      <span className="text-muted-foreground">
                                                        -
                                                      </span>
                                                    )}
                                                  </td>
                                                );
                                              case "length":
                                                return (
                                                  <td
                                                    key={col.id}
                                                    className="px-2.5 text-right tabular-nums"
                                                  >
                                                    {e.length}
                                                  </td>
                                                );
                                              case "mimeType":
                                                return (
                                                  <td
                                                    key={col.id}
                                                    className="px-2.5 text-muted-foreground whitespace-nowrap truncate"
                                                    title={e.mimeType}
                                                  >
                                                    {e.mimeType}
                                                  </td>
                                                );
                                              case "title":
                                                return (
                                                  <td
                                                    key={col.id}
                                                    className="px-2.5 truncate"
                                                    title={e.title}
                                                  >
                                                    {e.title}
                                                  </td>
                                                );
                                              case "notes":
                                                return (
                                                  <td
                                                    key={col.id}
                                                    className="px-2.5 truncate text-muted-foreground"
                                                    title={e.notes}
                                                  >
                                                    {e.notes}
                                                  </td>
                                                );
                                              case "time":
                                                return (
                                                  <td
                                                    key={col.id}
                                                    className="px-2.5 text-muted-foreground tabular-nums whitespace-nowrap"
                                                  >
                                                    {e.time}
                                                  </td>
                                                );
                                            }
                                          },
                                        )}
                                      </tr>
                                    </ContextMenuTrigger>

                                    <ContextMenuContent className="w-64">
                                      <ContextMenuPrimitive.Label
                                        title={fullUrl}
                                        className="px-2 py-1 font-mono text-xs text-muted-foreground truncate"
                                      >
                                        {fullUrl}
                                      </ContextMenuPrimitive.Label>
                                      <ContextMenuSeparator />

                                      <ContextMenuItem
                                        onClick={() =>
                                          upsertHostScope(e.host, "include")
                                        }
                                      >
                                        <Target /> Add to scope
                                      </ContextMenuItem>
                                      <ContextMenuItem
                                        onClick={() =>
                                          upsertHostScope(e.host, "exclude")
                                        }
                                      >
                                        Exclude from scope
                                      </ContextMenuItem>

                                      <ContextMenuSeparator />

                                      <ContextMenuItem
                                        disabled={!ctx.onSendToIntruder}
                                        onClick={() => ctx.onSendToIntruder?.()}
                                      >
                                        Send to Intruder
                                      </ContextMenuItem>
                                      <ContextMenuItem
                                        disabled={!ctx.onSendToRepeater}
                                        onClick={() => ctx.onSendToRepeater?.()}
                                      >
                                        <Send /> Send to Repeater
                                      </ContextMenuItem>
                                      <ContextMenuItem
                                        disabled={!ctx.onSendToSequencer}
                                        onClick={() =>
                                          ctx.onSendToSequencer?.()
                                        }
                                      >
                                        Send to Sequencer
                                      </ContextMenuItem>
                                      <ContextMenuItem
                                        disabled={!ctx.onSendToComparer}
                                        onClick={() =>
                                          ctx.onSendToComparer?.(e.requestRaw)
                                        }
                                      >
                                        Send to Comparer (request)
                                      </ContextMenuItem>
                                      <ContextMenuItem
                                        disabled={
                                          !ctx.onSendToComparer ||
                                          !e.responseRaw
                                        }
                                        onClick={() =>
                                          ctx.onSendToComparer?.(e.responseRaw)
                                        }
                                      >
                                        Send to Comparer (response)
                                      </ContextMenuItem>
                                      <ContextMenuItem
                                        disabled={!ctx.onSendToDecoder}
                                        onClick={() =>
                                          ctx.onSendToDecoder?.(e.requestRaw)
                                        }
                                      >
                                        Send to Decoder
                                      </ContextMenuItem>
                                      <ContextMenuItem
                                        disabled={!ctx.onSendToOrganizer}
                                        onClick={() =>
                                          ctx.onSendToOrganizer?.()
                                        }
                                      >
                                        Send to Organizer
                                      </ContextMenuItem>

                                      <ContextMenuSeparator />

                                      <ContextMenuItem
                                        disabled={!e.responseRaw}
                                        onClick={() =>
                                          handleOpenResponseInBrowser(e)
                                        }
                                      >
                                        <ExternalLink /> Open response in
                                        browser
                                      </ContextMenuItem>
                                      <ContextMenuItem
                                        onClick={() =>
                                          handleRequestInBrowser(e)
                                        }
                                      >
                                        <Globe /> Request in browser
                                      </ContextMenuItem>

                                      <ContextMenuSeparator />

                                      <ContextMenuItem
                                        onClick={() =>
                                          setNoteDialog({
                                            entryId: e.id,
                                            url: fullUrl,
                                            notes: e.notes,
                                          })
                                        }
                                      >
                                        <StickyNote /> Add notes
                                      </ContextMenuItem>

                                      <ContextMenuPrimitive.Sub>
                                        <ContextMenuPrimitive.SubTrigger
                                          className={SUB_TRIGGER_CLASS}
                                        >
                                          <span className="inline-flex items-center gap-2">
                                            <Palette className="h-3.5 w-3.5" />
                                            Highlight
                                          </span>
                                          <ChevronRight className="h-3.5 w-3.5 text-muted-foreground" />
                                        </ContextMenuPrimitive.SubTrigger>
                                        <ContextMenuPrimitive.Portal>
                                          <ContextMenuPrimitive.SubContent
                                            className={SUB_CONTENT_CLASS}
                                          >
                                            {HIGHLIGHT_OPTIONS.map((opt) => (
                                              <ContextMenuItem
                                                key={opt.color}
                                                onClick={() =>
                                                  handleSetHighlight(
                                                    e.id,
                                                    opt.color,
                                                  )
                                                }
                                              >
                                                <span
                                                  className="h-3.5 w-3.5 shrink-0 rounded-xs border border-border"
                                                  style={{
                                                    backgroundColor: `var(--hl-${opt.color})`,
                                                  }}
                                                />
                                                <span>{opt.label}</span>
                                                {e.highlight === opt.color && (
                                                  <Check className="ml-auto h-3.5 w-3.5" />
                                                )}
                                              </ContextMenuItem>
                                            ))}
                                            <ContextMenuSeparator />
                                            <ContextMenuItem
                                              onClick={() =>
                                                handleSetHighlight(e.id, null)
                                              }
                                            >
                                              Clear
                                            </ContextMenuItem>
                                          </ContextMenuPrimitive.SubContent>
                                        </ContextMenuPrimitive.Portal>
                                      </ContextMenuPrimitive.Sub>

                                      <ContextMenuSeparator />

                                      <ContextMenuItem
                                        onClick={() => handleDeleteItem(e.id)}
                                      >
                                        <Trash2 /> Delete item
                                      </ContextMenuItem>

                                      <ContextMenuSeparator />

                                      <ContextMenuItem
                                        onClick={() => {
                                          void navigator.clipboard?.writeText(
                                            fullUrl,
                                          );
                                        }}
                                      >
                                        <Copy /> Copy URL
                                      </ContextMenuItem>
                                      <ContextMenuItem
                                        onClick={() => {
                                          void navigator.clipboard?.writeText(
                                            toCurlCommand(e.host, e.requestRaw),
                                          );
                                        }}
                                      >
                                        <Terminal /> Copy as curl command (bash)
                                      </ContextMenuItem>
                                      <ContextMenuItem
                                        disabled={!e.responseRaw}
                                        onClick={() => {
                                          const links =
                                            extractLinksFromResponse(
                                              e.responseRaw,
                                            );
                                          if (links.length > 0) {
                                            void navigator.clipboard?.writeText(
                                              links.join("\n"),
                                            );
                                          }
                                        }}
                                      >
                                        <Link2 /> Copy links in response
                                      </ContextMenuItem>
                                      <ContextMenuItem
                                        onClick={() => saveHttpItemToFile(e)}
                                      >
                                        <Download /> Save item
                                      </ContextMenuItem>
                                    </ContextMenuContent>
                                  </ContextMenu>
                                );
                              })
                            )}
                          </tbody>
                        </DataGridTable>
                      </div>
                    </div>
                  </ResizablePanel>

                  <ResizableHandle />

                  <ResizablePanel defaultSize={62} minSize={24}>
                    <div className="flex h-full min-h-0">
                      <div className="flex-1 min-w-0">
                        <MessagePair
                          defaultMode="tabs"
                          entryId={activeEntry?.id}
                          detectedCharset={activeEntry?.detectedCharset}
                          requestRaw={activeEntry?.requestRaw ?? ""}
                          originalRequestRaw={
                            activeEntry?.originalRequestRaw ?? undefined
                          }
                          responseRaw={activeEntry?.responseRaw ?? ""}
                          requestTruncated={activeEntry?.requestTruncated}
                          responseTruncated={activeEntry?.responseTruncated}
                          requestTotalBytes={activeEntry?.requestTotalBytes}
                          responseTotalBytes={activeEntry?.responseTotalBytes ?? activeEntry?.length}
                          onSelectionChange={setSelectedText}
                          contextActions={
                            activeEntry
                              ? makeContextActions(activeEntry)
                              : undefined
                          }
                        />
                      </div>
                      <RightRailDock
                        onExpandAll={() => setExpandNonce((n) => n + 1)}
                        onCollapseAll={() => setCollapseNonce((n) => n + 1)}
                        onOpenSettings={() => onOpenSettings("ui.display")}
                        tabs={[
                          {
                            id: "inspector",
                            label: t("inspector.title"),
                            icon: <Shield />,
                            content: (
                              <InspectorPanel
                                requestRaw={activeEntry?.requestRaw ?? ""}
                                responseRaw={activeEntry?.responseRaw ?? ""}
                                selectedText={selectedText}
                                onSendToDecoder={
                                  activeEntry
                                    ? makeContextActions(activeEntry)
                                        .onSendToDecoder
                                    : undefined
                                }
                                expandNonce={expandNonce}
                                collapseNonce={collapseNonce}
                              />
                            ),
                          },
                          {
                            id: "notes",
                            label: t("target.notes"),
                            icon: <StickyNote />,
                            content: (
                              <NotesPanel
                                notes={activeEntry?.notes ?? ""}
                                onChange={(val) =>
                                  activeEntry &&
                                  onUpdateNote(activeEntry.id, val)
                                }
                              />
                            ),
                          },
                        ]}
                      />
                    </div>
                  </ResizablePanel>
                </ResizablePanelGroup>
              </ResizablePanel>
            </ResizablePanelGroup>
          )}
        </div>
      )}

      {/* MIND MAP VISUALIZATION TAB */}
      {subTab === "mindmap" && (
        <div className="flex flex-1 flex-col min-h-0 overflow-hidden">
          <ResizablePanelGroup direction="vertical" className="flex-1 min-h-0">
            <ResizablePanel defaultSize={62} minSize={30}>
              <TargetMindMap
                entries={activeEntries}
                scopeRules={scopeRules}
                isEntryInScope={isEntryInScope}
                selectedEntryId={activeEntry?.id ?? null}
                onSelectEntry={(entry) => {
                  setSelectedHost(entry.host);
                  setSelectedPathPrefix(null);
                  setSelectedEntryId(entry.id);
                }}
                onAddHostToScope={(host) => upsertHostScope(host, "include")}
                onSendToRepeater={(entry) => makeContextActions(entry).onSendToRepeater?.()}
                onSendToIntruder={(entry) => makeContextActions(entry).onSendToIntruder?.()}
                onSendToOrganizer={(entry) => makeContextActions(entry).onSendToOrganizer?.()}
                labels={mindMapLabels}
              />
            </ResizablePanel>

            <ResizableHandle />

            <ResizablePanel defaultSize={38} minSize={20}>
              <div className="flex h-full min-h-0">
                <div className="flex-1 min-w-0">
                  <MessagePair
                    defaultMode="side"
                    entryId={activeEntry?.id}
                    detectedCharset={activeEntry?.detectedCharset}
                    requestRaw={activeEntry?.requestRaw ?? ""}
                    originalRequestRaw={
                      activeEntry?.originalRequestRaw ?? undefined
                    }
                    responseRaw={activeEntry?.responseRaw ?? ""}
                    requestTruncated={activeEntry?.requestTruncated}
                    responseTruncated={activeEntry?.responseTruncated}
                    requestTotalBytes={activeEntry?.requestTotalBytes}
                    responseTotalBytes={activeEntry?.responseTotalBytes ?? activeEntry?.length}
                    onSelectionChange={setSelectedText}
                    contextActions={
                      activeEntry
                        ? makeContextActions(activeEntry)
                        : undefined
                    }
                  />
                </div>
                <RightRailDock
                  onExpandAll={() => setExpandNonce((n) => n + 1)}
                  onCollapseAll={() => setCollapseNonce((n) => n + 1)}
                  onOpenSettings={() => onOpenSettings("ui.display")}
                  tabs={[
                    {
                      id: "inspector",
                      label: t("inspector.title"),
                      icon: <Shield />,
                      content: (
                        <InspectorPanel
                          requestRaw={activeEntry?.requestRaw ?? ""}
                          responseRaw={activeEntry?.responseRaw ?? ""}
                          selectedText={selectedText}
                          onSendToDecoder={
                            activeEntry
                              ? makeContextActions(activeEntry).onSendToDecoder
                              : undefined
                          }
                          expandNonce={expandNonce}
                          collapseNonce={collapseNonce}
                        />
                      ),
                    },
                    {
                      id: "notes",
                      label: t("inspector.notes"),
                      icon: <StickyNote />,
                      content: (
                        <NotesPanel
                          notes={activeEntry?.notes ?? ""}
                          onChange={(val) =>
                            activeEntry && onUpdateNote(activeEntry.id, val)
                          }
                        />
                      ),
                    },
                  ]}
                />
              </div>
            </ResizablePanel>
          </ResizablePanelGroup>
        </div>
      )}

      {/* SCOPE TAB */}
      {subTab === "scope" && (
        <div className="flex-1 overflow-y-auto">
          <input
            ref={includeFileRef}
            type="file"
            accept=".txt,.csv,.list,text/plain"
            className="hidden"
            onChange={(e) => {
              handleLoadScopeFile("include", e.target.files?.[0] ?? null);
              e.target.value = "";
            }}
          />
          <input
            ref={excludeFileRef}
            type="file"
            accept=".txt,.csv,.list,text/plain"
            className="hidden"
            onChange={(e) => {
              handleLoadScopeFile("exclude", e.target.files?.[0] ?? null);
              e.target.value = "";
            }}
          />

          <div className="flex flex-wrap items-center justify-between gap-3 border-b border-border px-5 py-3">
            <label className="inline-flex items-center gap-2 text-xs text-foreground cursor-pointer select-none">
              <input
                type="checkbox"
                checked={advancedScope}
                onChange={(e) => setAdvancedScope(e.target.checked)}
                className="h-3.5 w-3.5 rounded-xs border border-input accent-primary cursor-pointer"
              />
              <span>Use advanced scope control</span>
            </label>

            {scopeFeedback && (
              <span className="text-xs text-[var(--info-fg)]">
                {scopeFeedback}
              </span>
            )}
          </div>

          {(["include", "exclude"] as const).map((kind) => {
            const list = scopeRules.filter((r) => r.kind === kind);
            const selectedInSection =
              list.find((r) => r.id === selectedScopeId) ?? null;

            return (
              <RuleListSection
                key={kind}
                title={
                  kind === "include" ? "Include in scope" : "Exclude from scope"
                }
                description={
                  kind === "include"
                    ? "Hosts, URL prefixes, or regex rules that define the active target for your engagement."
                    : "Out-of-scope URLs excluded from Proxy logging and Target filtering."
                }
                actions={[
                  {
                    label: "Add",
                    variant: "outline",
                    onClick: () => openAddScopeDialog(kind),
                  },
                  {
                    label: "Edit",
                    variant: "outline",
                    disabled: !selectedInSection,
                    onClick: () =>
                      selectedInSection &&
                      openEditScopeDialog(selectedInSection),
                  },
                  {
                    label: "Remove",
                    variant: "outline",
                    disabled: !selectedInSection,
                    onClick: () => {
                      if (!selectedInSection) return;
                      onSaveScope(
                        scopeRules.filter((r) => r.id !== selectedInSection.id),
                      );
                      setSelectedScopeId(null);
                    },
                  },
                  {
                    label: "Paste URL",
                    variant: "outline",
                    onClick: () => void handlePasteUrlToScope(kind),
                  },
                  {
                    label: "Load...",
                    variant: "outline",
                    onClick: () =>
                      (kind === "include"
                        ? includeFileRef
                        : excludeFileRef
                      ).current?.click(),
                  },
                ]}
              >
                <table className="rs-grid text-left text-xs">
                  <thead>
                    {advancedScope ? (
                      <tr>
                        <th className="px-3 py-1.5 whitespace-nowrap">
                          Enabled
                        </th>
                        <th className="px-3 py-1.5 whitespace-nowrap">
                          Protocol
                        </th>
                        <th className="px-3 py-1.5 whitespace-nowrap">
                          Host / IP range
                        </th>
                        <th className="px-3 py-1.5 whitespace-nowrap">Port</th>
                        <th className="px-3 py-1.5 whitespace-nowrap">File</th>
                      </tr>
                    ) : (
                      <tr>
                        <th className="px-3 py-1.5 whitespace-nowrap">
                          Enabled
                        </th>
                        <th className="px-3 py-1.5 whitespace-nowrap">
                          Prefix
                        </th>
                        <th className="px-3 py-1.5 whitespace-nowrap">
                          Include subdomains
                        </th>
                      </tr>
                    )}
                  </thead>
                  <tbody>
                    {list.length === 0 ? (
                      <tr>
                        <td
                          colSpan={advancedScope ? 5 : 3}
                          className="px-3 py-6 text-center text-muted-foreground"
                        >
                          No {kind} rules defined.
                        </td>
                      </tr>
                    ) : (
                      list.map((r) => {
                        const meta = advancedScope
                          ? deriveAdvancedMeta(r, advancedMetaMap)
                          : null;
                        return (
                          <tr
                            key={r.id}
                            onClick={() => setSelectedScopeId(r.id)}
                            onDoubleClick={() => openEditScopeDialog(r)}
                            data-selected={
                              selectedScopeId === r.id ? "true" : undefined
                            }
                            className="cursor-pointer"
                          >
                            <td
                              className="px-3 py-1.5"
                              onClick={(ev) => ev.stopPropagation()}
                            >
                              <Switch
                                checked={r.enabled}
                                aria-label={`Enable scope rule ${r.prefix}`}
                                onCheckedChange={(checked) =>
                                  onSaveScope(
                                    scopeRules.map((x) =>
                                      x.id === r.id
                                        ? { ...x, enabled: checked }
                                        : x,
                                    ),
                                  )
                                }
                              />
                            </td>
                            {advancedScope && meta ? (
                              <>
                                <td className="px-3 py-1.5">{meta.protocol}</td>
                                <td className="px-3 py-1.5 font-mono">
                                  {meta.hostRegex}
                                </td>
                                <td className="px-3 py-1.5 font-mono tabular-nums text-muted-foreground">
                                  {meta.portRegex || "Any"}
                                </td>
                                <td className="px-3 py-1.5 font-mono text-muted-foreground">
                                  {meta.fileRegex || "Any"}
                                </td>
                              </>
                            ) : (
                              <>
                                <td className="px-3 py-1.5 font-mono">
                                  {r.prefix}
                                </td>
                                <td
                                  className="px-3 py-1.5"
                                  onClick={(ev) => ev.stopPropagation()}
                                >
                                  <label className="inline-flex items-center gap-2 cursor-pointer select-none">
                                    <Switch
                                      checked={r.includeSubdomains}
                                      aria-label={`Include subdomains for ${r.prefix}`}
                                      onCheckedChange={(checked) =>
                                        onSaveScope(
                                          scopeRules.map((x) =>
                                            x.id === r.id
                                              ? {
                                                  ...x,
                                                  includeSubdomains: checked,
                                                }
                                              : x,
                                          ),
                                        )
                                      }
                                    />
                                    <span className="text-muted-foreground">
                                      {r.includeSubdomains ? "Yes" : "No"}
                                    </span>
                                  </label>
                                </td>
                              </>
                            )}
                          </tr>
                        );
                      })
                    )}
                  </tbody>
                </table>
              </RuleListSection>
            );
          })}
        </div>
      )}

      {/* ISSUES TAB */}
      {subTab === "issues" && (
        <div className="flex flex-1 flex-col min-h-0 overflow-hidden">
          {issues.length === 0 ? (
            <div className="flex flex-1 flex-col items-center justify-center gap-3 p-8 text-center">
              <div className="flex h-12 w-12 items-center justify-center rounded-xl border border-border bg-secondary text-foreground">
                <ShieldCheck className="h-5 w-5" />
              </div>
              <h2 className="text-sm font-semibold text-foreground">
                No issues reported
              </h2>
              <p className="max-w-md text-xs text-muted-foreground">
                Findings and passive observations reported across your target
                hosts will be listed here for review.
              </p>
            </div>
          ) : selectedIssue ? (
            <ResizablePanelGroup
              key="issues-split"
              direction="vertical"
              className="flex-1 min-h-0"
            >
              <ResizablePanel defaultSize={55} minSize={24}>
                <div className="h-full overflow-auto p-4 pb-2">
                  <div className="rounded-md border border-border bg-card overflow-hidden">
                    <table className="rs-grid text-left text-xs">
                      <thead>
                        <tr>
                          <th className="px-3 py-1.5 whitespace-nowrap">
                            Severity
                          </th>
                          <th className="px-3 py-1.5 whitespace-nowrap">
                            Issue
                          </th>
                          <th className="px-3 py-1.5 whitespace-nowrap">
                            Host
                          </th>
                          <th className="px-3 py-1.5 whitespace-nowrap">
                            Path
                          </th>
                          <th className="px-3 py-1.5 whitespace-nowrap">
                            Confidence
                          </th>
                          <th className="px-3 py-1.5 whitespace-nowrap">
                            Time
                          </th>
                        </tr>
                      </thead>
                      <tbody>
                        {issues.map((iss) => {
                          const sel = selectedIssue.id === iss.id;
                          return (
                            <tr
                              key={iss.id}
                              onClick={() => setSelectedIssueId(iss.id)}
                              data-selected={sel ? "true" : undefined}
                              className="cursor-pointer"
                            >
                              <td className="px-3 whitespace-nowrap">
                                {renderSeverityBadge(iss.severity)}
                              </td>
                              <td className="px-3 font-medium">
                                {iss.name}
                              </td>
                              <td className="px-3 font-mono">
                                {iss.host}
                              </td>
                              <td className="px-3 font-mono">
                                {iss.path}
                              </td>
                              <td className="px-3 text-muted-foreground whitespace-nowrap">
                                {iss.confidence}
                              </td>
                              <td className="px-3 text-muted-foreground tabular-nums whitespace-nowrap">
                                {iss.time}
                              </td>
                            </tr>
                          );
                        })}
                      </tbody>
                    </table>
                  </div>
                </div>
              </ResizablePanel>

              <ResizableHandle />

              <ResizablePanel defaultSize={45} minSize={20}>
                <div className="flex h-full flex-col bg-card">
                  <div className="flex shrink-0 items-center justify-between gap-2 border-b border-border bg-background/60 px-4 py-2">
                    <div className="flex items-center gap-2 min-w-0">
                      {renderSeverityBadge(selectedIssue.severity)}
                      <h3 className="text-xs font-semibold text-foreground truncate">
                        {selectedIssue.name}
                      </h3>
                      <Badge variant="outline">
                        {selectedIssue.confidence}
                      </Badge>
                    </div>
                    <div className="flex items-center gap-2 shrink-0">
                      <span className="text-xs text-muted-foreground tabular-nums">
                        {selectedIssue.time}
                      </span>
                      <Button
                        variant="ghost"
                        size="icon-xs"
                        aria-label="Close issue detail"
                        title="Close detail"
                        onClick={() => setSelectedIssueId(null)}
                      >
                        <X className="h-3.5 w-3.5" />
                      </Button>
                    </div>
                  </div>
                  <div className="flex shrink-0 flex-wrap items-center gap-4 border-b border-border/60 bg-muted/30 px-4 py-1.5 text-xs">
                    <span className="text-muted-foreground">
                      Host:{" "}
                      <code className="font-mono text-foreground">
                        {selectedIssue.host}
                      </code>
                    </span>
                    <span className="text-muted-foreground">
                      Path:{" "}
                      <code className="font-mono text-foreground">
                        {selectedIssue.path}
                      </code>
                    </span>
                  </div>
                  <div className="flex-1 overflow-auto p-4">
                    <p className="whitespace-pre-wrap text-xs leading-relaxed text-foreground">
                      {selectedIssue.detail ||
                        "No additional details recorded for this issue."}
                    </p>
                  </div>
                </div>
              </ResizablePanel>
            </ResizablePanelGroup>
          ) : (
            <div className="flex-1 overflow-auto p-4">
              <div className="rounded-md border border-border bg-card overflow-hidden">
                <table className="rs-grid text-left text-xs">
                  <thead>
                    <tr>
                      <th className="px-3 py-1.5 whitespace-nowrap">
                        Severity
                      </th>
                      <th className="px-3 py-1.5 whitespace-nowrap">Issue</th>
                      <th className="px-3 py-1.5 whitespace-nowrap">Host</th>
                      <th className="px-3 py-1.5 whitespace-nowrap">Path</th>
                      <th className="px-3 py-1.5 whitespace-nowrap">
                        Confidence
                      </th>
                      <th className="px-3 py-1.5 whitespace-nowrap">Time</th>
                    </tr>
                  </thead>
                  <tbody>
                    {issues.map((iss) => (
                      <tr
                        key={iss.id}
                        onClick={() => setSelectedIssueId(iss.id)}
                        className="cursor-pointer"
                      >
                        <td className="px-3 whitespace-nowrap">
                          {renderSeverityBadge(iss.severity)}
                        </td>
                        <td className="px-3 font-medium">{iss.name}</td>
                        <td className="px-3 font-mono">{iss.host}</td>
                        <td className="px-3 font-mono">{iss.path}</td>
                        <td className="px-3 text-muted-foreground whitespace-nowrap">
                          {iss.confidence}
                        </td>
                        <td className="px-3 text-muted-foreground tabular-nums whitespace-nowrap">
                          {iss.time}
                        </td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            </div>
          )}
        </div>
      )}

      {/* SHARED SITE MAP FILTER DIALOG */}
      <HttpFilterDialog
        open={filterDialogOpen}
        onOpenChange={setFilterDialogOpen}
        variant="target"
        value={siteFilter}
        onApply={(next) => {
          setSiteFilter(next);
          setFilterOn(true);
        }}
      />

      {/* QUICK ADD / EDIT NOTES DIALOG */}
      <Dialog
        open={noteDialog !== null}
        onOpenChange={(open) => {
          if (!open) setNoteDialog(null);
        }}
      >
        <DialogContent className="max-w-md p-0 overflow-hidden">
          {noteDialog && (
            <form onSubmit={handleSaveNoteDialog} className="flex flex-col">
              <div className="border-b border-border bg-sidebar px-5 py-3.5 pr-10">
                <DialogTitle>
                  Edit notes for item #{noteDialog.entryId}
                </DialogTitle>
                <DialogDescription className="mt-1 font-mono truncate">
                  {noteDialog.url}
                </DialogDescription>
              </div>
              <div className="px-5 py-4">
                <textarea
                  value={noteDialog.notes}
                  onChange={(e) =>
                    setNoteDialog((prev) =>
                      prev ? { ...prev, notes: e.target.value } : null,
                    )
                  }
                  rows={5}
                  placeholder="Enter triage notes or observations..."
                  aria-label="Item notes"
                  autoFocus
                  className="w-full rounded-sm border border-input bg-card p-2.5 text-xs text-foreground placeholder:text-muted-foreground focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring"
                />
              </div>
              <div className="flex items-center justify-end gap-2 border-t border-border bg-background/60 px-5 py-3">
                <Button
                  type="button"
                  variant="outline"
                  size="sm"
                  onClick={() => setNoteDialog(null)}
                >
                  Cancel
                </Button>
                <Button type="submit" variant="default" size="sm">
                  Save notes
                </Button>
              </div>
            </form>
          )}
        </DialogContent>
      </Dialog>

      {/* ADD / EDIT SCOPE RULE DIALOG */}
      <Dialog
        open={scopeDialog !== null}
        onOpenChange={(open) => {
          if (!open) setScopeDialog(null);
        }}
      >
        <DialogContent className="max-w-md p-0 overflow-hidden">
          {scopeDialog && (
            <form onSubmit={handleSaveScopeDialog} className="flex flex-col">
              <div className="border-b border-border bg-sidebar px-5 py-3.5 pr-10">
                <DialogTitle>
                  {scopeDialog.mode === "add"
                    ? "Add scope rule"
                    : "Edit scope rule"}
                </DialogTitle>
                <DialogDescription className="mt-1">
                  {advancedScope
                    ? "Define protocol, host, port, and file path patterns using regular expressions."
                    : "Define a target URL prefix and subdomain matching behavior."}
                </DialogDescription>
              </div>

              <div className="grid gap-3.5 px-5 py-4">
                <div className="grid gap-1.5">
                  <label className="text-xs font-medium text-foreground">
                    Rule kind
                  </label>
                  <Select
                    value={scopeDialog.kind}
                    onValueChange={(val) =>
                      setScopeDialog((prev) =>
                        prev
                          ? { ...prev, kind: val as "include" | "exclude" }
                          : null,
                      )
                    }
                  >
                    <SelectTrigger aria-label="Scope rule kind">
                      <SelectValue />
                    </SelectTrigger>
                    <SelectContent>
                      <SelectItem value="include">Include in scope</SelectItem>
                      <SelectItem value="exclude">
                        Exclude from scope
                      </SelectItem>
                    </SelectContent>
                  </Select>
                </div>

                {advancedScope ? (
                  <>
                    <div className="grid gap-1.5">
                      <label className="text-xs font-medium text-foreground">
                        Protocol
                      </label>
                      <Select
                        value={scopeDialog.protocol}
                        onValueChange={(val) =>
                          setScopeDialog((prev) =>
                            prev
                              ? { ...prev, protocol: val as ScopeProtocol }
                              : null,
                          )
                        }
                      >
                        <SelectTrigger aria-label="Scope protocol">
                          <SelectValue />
                        </SelectTrigger>
                        <SelectContent>
                          <SelectItem value="Any">Any</SelectItem>
                          <SelectItem value="HTTP">HTTP</SelectItem>
                          <SelectItem value="HTTPS">HTTPS</SelectItem>
                        </SelectContent>
                      </Select>
                    </div>

                    <div className="grid gap-1.5">
                      <label
                        htmlFor="scope-host-regex"
                        className="text-xs font-medium text-foreground"
                      >
                        Host or IP range (regex)
                      </label>
                      <Input
                        id="scope-host-regex"
                        value={scopeDialog.hostRegex}
                        onChange={(e) =>
                          setScopeDialog((prev) =>
                            prev ? { ...prev, hostRegex: e.target.value } : null,
                          )
                        }
                        placeholder="^api\.openbank\.test$"
                        className="font-mono"
                        autoFocus
                      />
                    </div>

                    <div className="grid grid-cols-2 gap-3">
                      <div className="grid gap-1.5">
                        <label
                          htmlFor="scope-port-regex"
                          className="text-xs font-medium text-foreground"
                        >
                          Port (regex)
                        </label>
                        <Input
                          id="scope-port-regex"
                          value={scopeDialog.portRegex}
                          onChange={(e) =>
                            setScopeDialog((prev) =>
                              prev
                                ? { ...prev, portRegex: e.target.value }
                                : null,
                            )
                          }
                          placeholder="^443$"
                          className="font-mono tabular-nums"
                        />
                      </div>

                      <div className="grid gap-1.5">
                        <label
                          htmlFor="scope-file-regex"
                          className="text-xs font-medium text-foreground"
                        >
                          File (regex)
                        </label>
                        <Input
                          id="scope-file-regex"
                          value={scopeDialog.fileRegex}
                          onChange={(e) =>
                            setScopeDialog((prev) =>
                              prev
                                ? { ...prev, fileRegex: e.target.value }
                                : null,
                            )
                          }
                          placeholder="^/api/v2/"
                          className="font-mono"
                        />
                      </div>
                    </div>
                  </>
                ) : (
                  <>
                    <div className="grid gap-1.5">
                      <label
                        htmlFor="scope-prefix-edit"
                        className="text-xs font-medium text-foreground"
                      >
                        URL prefix
                      </label>
                      <Input
                        id="scope-prefix-edit"
                        value={scopeDialog.prefix}
                        onChange={(e) =>
                          setScopeDialog((prev) =>
                            prev ? { ...prev, prefix: e.target.value } : null,
                          )
                        }
                        placeholder="https://api.openbank.test"
                        className="font-mono"
                        autoFocus
                      />
                    </div>

                    <label className="inline-flex items-center gap-2 text-xs text-foreground cursor-pointer select-none pt-1">
                      <Switch
                        checked={scopeDialog.includeSubdomains}
                        onCheckedChange={(checked) =>
                          setScopeDialog((prev) =>
                            prev
                              ? { ...prev, includeSubdomains: checked }
                              : null,
                          )
                        }
                      />
                      <span>Include subdomains</span>
                    </label>
                  </>
                )}

                <label className="inline-flex items-center gap-2 text-xs text-foreground cursor-pointer select-none">
                  <Switch
                    checked={scopeDialog.enabled}
                    onCheckedChange={(checked) =>
                      setScopeDialog((prev) =>
                        prev ? { ...prev, enabled: checked } : null,
                      )
                    }
                  />
                  <span>Rule enabled</span>
                </label>
              </div>

              <div className="flex items-center justify-end gap-2 border-t border-border bg-background/60 px-5 py-3">
                <Button
                  type="button"
                  variant="outline"
                  size="sm"
                  onClick={() => setScopeDialog(null)}
                >
                  Cancel
                </Button>
                <Button
                  type="submit"
                  variant="default"
                  size="sm"
                  disabled={
                    advancedScope
                      ? !scopeDialog.hostRegex.trim()
                      : !scopeDialog.prefix.trim()
                  }
                >
                  {scopeDialog.mode === "add" ? "Add rule" : "Save changes"}
                </Button>
              </div>
            </form>
          )}
        </DialogContent>
      </Dialog>
    </div>
  );
}
