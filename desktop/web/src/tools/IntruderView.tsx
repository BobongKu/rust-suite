import * as React from "react";
import {
  AlertCircle,
  ChevronDown,
  ChevronUp,
  Cpu,
  Download,
  HelpCircle,
  Play,
  Search,
  Settings,
  Sliders,
  Square,
  X,
} from "lucide-react";
import { cn } from "@/lib/utils";
import { useI18n } from "@/lib/i18n";
import { Button } from "@/components/ui/button";
import { Badge } from "@/components/ui/badge";
import { Input } from "@/components/ui/input";
import { Switch } from "@/components/ui/switch";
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
import { DynamicTabStrip } from "@/components/workbench/SubTabStrip";
import {
  DataGridTable,
  DataGridTh,
  useDataGridColumns,
  type DataGridColumnDef,
} from "@/components/workbench/DataGrid";
import { MessagePair } from "@/components/workbench/MessagePair";
import type { MessageContextActions } from "@/components/workbench/MessageViewer";
import { RightRailDock } from "@/components/workbench/RightRailDock";
import {
  getNormalizedSets,
  IntruderPayloadsPanel,
  IntruderResourcePoolPanel,
  IntruderSettingsPanel,
  type IntruderTabExtendedConfig,
} from "@/components/workbench/IntruderConfigPanels";
import {
  DEFAULT_GREP_EXPRESSIONS,
  DEFAULT_URL_ENCODE_CHARS,
  extractMarkedPositions,
} from "@/lib/intruder-generators";
import { backend, listenEvent } from "@/bridge/client";
import type {
  GrepMatchRuleDto,
  IntruderFinishedDto,
  IntruderResultDto,
  PayloadPresetDto,
} from "@/bridge/types";

export interface IntruderTabModel extends IntruderTabExtendedConfig {
  id: string;
  title: string;
  attackType: "Sniper" | "Battering ram" | "Pitchfork" | "Cluster bomb";
  target: string;
  updateHostHeader: boolean;
  markedRequest: string;
  payloads: string[];
  threads?: number;
  delayMs?: number;
  http2?: boolean;
  grepRegex?: string;
}

interface IntruderViewProps {
  tabs: IntruderTabModel[];
  activeId: string;
  onSelectTab: (id: string) => void;
  onAddTab: () => void;
  onCloseTab: (id: string) => void;
  onUpdateTab: (id: string, patch: Partial<IntruderTabModel>) => void;
  onOpenSettings: (page: string) => void;
  makeContextActions?: (entry: {
    host: string;
    port: number;
    secure: boolean;
    protocol: string;
    requestRaw: string;
    responseRaw: string;
    notes: string;
  }) => MessageContextActions;
}

interface TabAttackState {
  attackId: number;
  running: boolean;
  completed: number;
  total: number;
  stopped: boolean;
  error?: string;
}

type SortColumn =
  | "index"
  | "position"
  | "payload"
  | "statusCode"
  | "length"
  | "elapsedMs"
  | "grepMatched"
  | "error";

function parseTargetUrl(target: string): { host: string; port: number; secure: boolean } {
  const trimmed = target.trim();
  if (!trimmed) return { host: "", port: 443, secure: true };
  try {
    const withScheme = trimmed.includes("://") ? trimmed : `https://${trimmed}`;
    const u = new URL(withScheme);
    const secure = u.protocol === "https:";
    const port = u.port ? Number.parseInt(u.port, 10) : secure ? 443 : 80;
    return { host: u.hostname, port, secure };
  } catch {
    const secure = !trimmed.toLowerCase().startsWith("http://");
    const noScheme = trimmed.replace(/^https?:\/\//i, "").replace(/\/.*$/, "");
    const colon = noScheme.lastIndexOf(":");
    if (colon > 0 && /^\d+$/.test(noScheme.slice(colon + 1))) {
      return {
        host: noScheme.slice(0, colon),
        port: Number.parseInt(noScheme.slice(colon + 1), 10),
        secure,
      };
    }
    return { host: noScheme, port: secure ? 443 : 80, secure };
  }
}

function autoMarkRequest(raw: string): string {
  const plain = raw.replace(/§/g, "");
  const eol = plain.includes("\r\n") ? "\r\n" : "\n";
  const sep = eol + eol;
  const sepIdx = plain.indexOf(sep);
  const head = sepIdx >= 0 ? plain.slice(0, sepIdx) : plain;
  const body = sepIdx >= 0 ? plain.slice(sepIdx + sep.length) : "";

  const headLines = head.split(eol);
  if (headLines.length > 0) {
    const startLine = headLines[0];
    const firstSpace = startLine.indexOf(" ");
    if (firstSpace > 0) {
      const rest = startLine.slice(firstSpace + 1);
      const secondSpace = rest.indexOf(" ");
      const reqTarget = secondSpace >= 0 ? rest.slice(0, secondSpace) : rest;
      const protoPart = secondSpace >= 0 ? rest.slice(secondSpace) : "";
      const qIdx = reqTarget.indexOf("?");
      if (qIdx >= 0) {
        const pathPart = reqTarget.slice(0, qIdx + 1);
        const queryPart = reqTarget.slice(qIdx + 1);
        const markedQuery = queryPart.replace(/([^=&]+)=([^&]+)/g, "$1=§$2§");
        headLines[0] = `${startLine.slice(0, firstSpace + 1)}${pathPart}${markedQuery}${protoPart}`;
      }
    }
  }

  for (let i = 1; i < headLines.length; i++) {
    const cookieMatch = /^(cookie:\s*)(.+)$/i.exec(headLines[i]);
    if (cookieMatch) {
      const prefix = cookieMatch[1];
      const val = cookieMatch[2];
      const markedCookies = val.replace(/([^;=\s][^;=]*=)(\s*)([^;\r\n]+)/g, "$1$2§$3§");
      headLines[i] = `${prefix}${markedCookies}`;
    }
  }

  let markedBody = body;
  const trimmedBody = body.trim();
  if (trimmedBody.startsWith("{") || trimmedBody.startsWith("[")) {
    markedBody = body.replace(
      /("(?:[^"\\]|\\.)*"\s*:\s*)(?:"((?:[^"\\]|\\.)*)"|(-?\d+(?:\.\d+)?(?:[eE][+-]?\d+)?))/g,
      (_match, keyColon: string, strVal: string | undefined, numVal: string | undefined) => {
        if (strVal !== undefined) return `${keyColon}"§${strVal}§"`;
        if (numVal !== undefined) return `${keyColon}§${numVal}§`;
        return _match;
      },
    );
  } else if (
    trimmedBody.length > 0 &&
    !trimmedBody.startsWith("<") &&
    !trimmedBody.includes("\n") &&
    trimmedBody.includes("=")
  ) {
    markedBody = body.replace(/([^=&\r\n]+)=([^&\r\n]+)/g, "$1=§$2§");
  }

  const nextHead = headLines.join(eol);
  return sepIdx >= 0 ? `${nextHead}${sep}${markedBody}` : nextHead;
}

function estimateRequestCount(
  attackType: IntruderTabModel["attackType"],
  positionCount: number,
  sets: string[][],
  makeBaseline: boolean,
): number {
  const baseExtra = makeBaseline ? 1 : 0;
  if (positionCount === 0) return baseExtra;
  if (attackType === "Sniper") {
    const n = sets[0]?.length ?? 0;
    return n === 0 ? 0 : positionCount * n + baseExtra;
  }
  if (attackType === "Battering ram") {
    const n = sets[0]?.length ?? 0;
    return n === 0 ? 0 : n + baseExtra;
  }
  if (attackType === "Pitchfork") {
    const counts = sets.slice(0, positionCount).map((s) => s.length);
    const minLen = counts.length > 0 ? Math.min(...counts) : 0;
    return minLen === 0 ? 0 : minLen + baseExtra;
  }
  const counts = sets.slice(0, positionCount).map((s) => s.length);
  if (counts.length === 0 || counts.some((c) => c === 0)) return 0;
  const prod = counts.reduce((acc, c) => Math.min(5000, acc * c), 1);
  return prod + baseExtra;
}

function renderStatusPill(statusCode: number) {
  if (!statusCode || statusCode <= 0) {
    return <span className="text-muted-foreground">-</span>;
  }
  let tone = "bg-muted text-muted-foreground border-border";
  if (statusCode >= 500) tone = "rs-status-5xx";
  else if (statusCode >= 400) tone = "rs-status-4xx";
  else if (statusCode >= 300) tone = "rs-status-3xx";
  else if (statusCode >= 200) tone = "rs-status-2xx";
  return <span className={cn("rs-status-pill", tone)}>{statusCode}</span>;
}

function csvEscape(value: string | number | boolean): string {
  const s = String(value);
  if (/[",\r\n]/.test(s)) {
    return `"${s.replace(/"/g, '""')}"`;
  }
  return s;
}

/** Intruder workspace with live multi-threaded attack engine. */
export function IntruderView({
  tabs,
  activeId,
  onSelectTab,
  onAddTab,
  onCloseTab,
  onUpdateTab,
  onOpenSettings,
  makeContextActions,
}: IntruderViewProps) {
  const { t } = useI18n();
  const active = tabs.find((t) => t.id === activeId) ?? tabs[0];

  const [sqliPresets, setSqliPresets] = React.useState<PayloadPresetDto[]>([]);
  const [sqliLoading, setSqliLoading] = React.useState(false);

  const loadBuiltInPresets = React.useCallback(() => {
    if (sqliPresets.length > 0 || sqliLoading) return;
    setSqliLoading(true);
    void backend
      .intruderSqliLists()
      .then((lists) => setSqliPresets(lists))
      .catch(() => {})
      .finally(() => setSqliLoading(false));
  }, [sqliPresets.length, sqliLoading]);

  // Per-tab live attack state & results
  const [resultsByTab, setResultsByTab] = React.useState<Record<string, IntruderResultDto[]>>({});
  const [attackStateByTab, setAttackStateByTab] = React.useState<Record<string, TabAttackState>>(
    {},
  );
  const [viewModeByTab, setViewModeByTab] = React.useState<
    Record<string, "configure" | "results">
  >({});
  const [selectedResultIdxByTab, setSelectedResultIdxByTab] = React.useState<
    Record<string, number | null>
  >({});

  // Results table filter & sort state
  const [resultSearch, setResultSearch] = React.useState("");
  const [grepMatchesOnly, setGrepMatchesOnly] = React.useState(false);
  const [sortCol, setSortCol] = React.useState<SortColumn>("index");
  const [sortAsc, setSortAsc] = React.useState(true);
  const [helpDialogOpen, setHelpDialogOpen] = React.useState(false);

  const textareaRef = React.useRef<HTMLTextAreaElement | null>(null);
  const configTabRef = React.useRef<HTMLButtonElement | null>(null);
  const resultsTabRef = React.useRef<HTMLButtonElement | null>(null);
  const resultRowRefs = React.useRef<Record<number, HTMLTableRowElement | null>>({});
  const ignoredAttackIdsRef = React.useRef<Set<number>>(new Set());

  // Subscribe to live Intruder result & finished events
  React.useEffect(() => {
    let activeSub = true;
    let unlistenResult = () => {};
    let unlistenFinished = () => {};

    void listenEvent<IntruderResultDto>("intruder-result", (res) => {
      if (!activeSub || ignoredAttackIdsRef.current.has(res.attackId)) return;
      setResultsByTab((prev) => {
        const list = prev[res.tabId] ?? [];
        if (list.length > 0 && list[0].attackId !== res.attackId) {
          return { ...prev, [res.tabId]: [res] };
        }
        return { ...prev, [res.tabId]: [...list, res] };
      });
      setSelectedResultIdxByTab((prev) => {
        if (prev[res.tabId] != null) return prev;
        return { ...prev, [res.tabId]: res.index };
      });
      setAttackStateByTab((prev) => {
        const cur = prev[res.tabId];
        if (cur && cur.attackId > 0 && cur.attackId !== res.attackId) {
          return prev;
        }
        const prevCompleted = cur && (cur.attackId === res.attackId || cur.attackId === 0)
          ? cur.completed
          : 0;
        return {
          ...prev,
          [res.tabId]: {
            attackId: res.attackId,
            running: cur ? cur.running : true,
            completed: prevCompleted + 1,
            total: Math.max(cur?.total ?? 0, prevCompleted + 1),
            stopped: cur?.stopped ?? false,
          },
        };
      });
    }).then((fn) => {
      if (!activeSub) fn();
      else unlistenResult = fn;
    });

    void listenEvent<IntruderFinishedDto>("intruder-finished", (fin) => {
      if (!activeSub || ignoredAttackIdsRef.current.has(fin.attackId)) return;
      setAttackStateByTab((prev) => {
        const cur = prev[fin.tabId];
        if (cur && cur.attackId > 0 && cur.attackId !== fin.attackId) {
          return prev;
        }
        return {
          ...prev,
          [fin.tabId]: {
            attackId: fin.attackId,
            running: false,
            completed: fin.completed,
            total: fin.total,
            stopped: fin.stopped,
          },
        };
      });
    }).then((fn) => {
      if (!activeSub) fn();
      else unlistenFinished = fn;
    });

    return () => {
      activeSub = false;
      unlistenResult();
      unlistenFinished();
    };
  }, []);

  const activeTabId = active?.id ?? "";
  const tabResults = React.useMemo(
    () => (activeTabId ? (resultsByTab[activeTabId] ?? []) : []),
    [resultsByTab, activeTabId],
  );
  const attackState = activeTabId ? attackStateByTab[activeTabId] : undefined;
  const viewMode = (activeTabId ? viewModeByTab[activeTabId] : undefined) ?? "configure";
  const selectedResultIdx = activeTabId ? (selectedResultIdxByTab[activeTabId] ?? null) : null;

  const filteredAndSortedResults = React.useMemo(() => {
    const q = resultSearch.trim().toLowerCase();
    const filtered = tabResults.filter((r) => {
      if (grepMatchesOnly && !r.grepMatched) return false;
      if (!q) return true;
      return (
        r.payload.toLowerCase().includes(q) ||
        String(r.statusCode).includes(q) ||
        (r.error ?? "").toLowerCase().includes(q) ||
        r.responseRaw.toLowerCase().includes(q)
      );
    });
    const dir = sortAsc ? 1 : -1;
    return [...filtered].sort((a, b) => {
      let cmp = 0;
      switch (sortCol) {
        case "index":
          cmp = a.index - b.index;
          break;
        case "position":
          cmp = a.position - b.position;
          break;
        case "payload":
          cmp = a.payload.localeCompare(b.payload);
          break;
        case "statusCode":
          cmp = a.statusCode - b.statusCode;
          break;
        case "length":
          cmp = a.length - b.length;
          break;
        case "elapsedMs":
          cmp = a.elapsedMs - b.elapsedMs;
          break;
        case "grepMatched":
          cmp = Number(a.grepMatched) - Number(b.grepMatched);
          break;
        case "error":
          cmp = (a.error ?? "").localeCompare(b.error ?? "");
          break;
      }
      return cmp !== 0 ? cmp * dir : a.index - b.index;
    });
  }, [tabResults, resultSearch, grepMatchesOnly, sortCol, sortAsc]);

  const selectedResult = React.useMemo(() => {
    if (filteredAndSortedResults.length === 0) return null;
    return (
      filteredAndSortedResults.find((r) => r.index === selectedResultIdx) ??
      filteredAndSortedResults[0]
    );
  }, [filteredAndSortedResults, selectedResultIdx]);

  const grepMatchCount = React.useMemo(
    () => tabResults.reduce((acc, r) => acc + (r.grepMatched ? 1 : 0), 0),
    [tabResults],
  );

  const resultContextActions = React.useMemo(() => {
    if (!makeContextActions || !selectedResult || !active) return undefined;
    const parsed = parseTargetUrl(active.target);
    return makeContextActions({
      host: parsed.host,
      port: parsed.port,
      secure: parsed.secure,
      protocol: active.http2 ? "HTTP/2" : "HTTP/1.1",
      requestRaw: selectedResult.requestRaw,
      responseRaw: selectedResult.responseRaw,
      notes: `Intruder #${selectedResult.index} payload: ${selectedResult.payload}`,
    });
  }, [makeContextActions, selectedResult, active]);

  if (!active) return null;

  const threads = active.threads ?? 10;
  const delayMs = active.delayMs ?? 0;
  const http2 = active.http2 ?? false;
  const grepRegex = active.grepRegex ?? "";
  const makeBaseline = active.makeBaseline ?? true;

  const markedPositions = extractMarkedPositions(active.markedRequest);
  const positionCount = markedPositions.length;
  const normalizedSets = getNormalizedSets(
    active.attackType,
    positionCount,
    active.payloads,
    active.payloadSets,
  );
  const requestCount = estimateRequestCount(
    active.attackType,
    positionCount,
    normalizedSets,
    makeBaseline,
  );
  const isRunning = Boolean(attackState?.running);
  const progressPct =
    attackState && attackState.total > 0
      ? Math.min(100, Math.round((attackState.completed / attackState.total) * 100))
      : 0;
  const anyAutoPaused = tabResults.some((r) => r.autoPaused);
  const activeExtractColumns = React.useMemo(
    () =>
      (active.grepExtractEnabled ? active.grepExtractRules ?? [] : []).filter(
        (r) => r.enabled,
      ),
    [active.grepExtractEnabled, active.grepExtractRules],
  );

  const intruderGridCols = React.useMemo<readonly DataGridColumnDef<string>[]>(
    () => [
      { id: "index", defaultWidth: 64, minWidth: 48 },
      { id: "position", defaultWidth: 68, minWidth: 48 },
      { id: "payload", defaultWidth: 260, minWidth: 100 },
      { id: "statusCode", defaultWidth: 96, minWidth: 64 },
      { id: "length", defaultWidth: 96, minWidth: 60, align: "right" },
      { id: "elapsedMs", defaultWidth: 96, minWidth: 64, align: "right" },
      { id: "grepMatched", defaultWidth: 136, minWidth: 72 },
      ...(active.grepPayloads
        ? [{ id: "reflected", defaultWidth: 104, minWidth: 72 }]
        : []),
      ...activeExtractColumns.map((col) => ({
        id: `extract:${col.name}`,
        defaultWidth: 168,
        minWidth: 80,
      })),
      { id: "error", defaultWidth: 220, minWidth: 90 },
    ],
    [active.grepPayloads, activeExtractColumns],
  );
  const intruderGrid = useDataGridColumns(
    "intruder.results",
    intruderGridCols,
  );

  const setViewMode = (mode: "configure" | "results") => {
    setViewModeByTab((prev) => ({ ...prev, [active.id]: mode }));
  };

  const handleSort = (col: SortColumn) => {
    if (sortCol === col) {
      setSortAsc((prev) => !prev);
    } else {
      setSortCol(col);
      setSortAsc(col === "index" || col === "payload" || col === "position");
    }
  };

  const handleStartAttack = async () => {
    const tabId = active.id;
    const prevAttackId = attackStateByTab[tabId]?.attackId ?? 0;
    if (prevAttackId > 0) {
      ignoredAttackIdsRef.current.add(prevAttackId);
    }

    setResultsByTab((prev) => ({ ...prev, [tabId]: [] }));
    setSelectedResultIdxByTab((prev) => ({ ...prev, [tabId]: null }));
    setAttackStateByTab((prev) => ({
      ...prev,
      [tabId]: {
        attackId: 0,
        running: true,
        completed: 0,
        total: requestCount,
        stopped: false,
        error: undefined,
      },
    }));
    setViewModeByTab((prev) => ({ ...prev, [tabId]: "results" }));

    const throttleCodes: number[] = [];
    if (active.autoThrottleEnabled) {
      if (active.throttle429 ?? true) throttleCodes.push(429);
      if (active.throttle503) throttleCodes.push(503);
      for (const tok of (active.throttleOtherCsv ?? "").split(",")) {
        const code = Number.parseInt(tok.trim(), 10);
        if (Number.isFinite(code) && code >= 100 && code <= 599) throttleCodes.push(code);
      }
    }

    const rawGrepRules: GrepMatchRuleDto[] =
      active.grepMatchRules ??
      DEFAULT_GREP_EXPRESSIONS.map((pattern) => ({ enabled: true, pattern }));
    const grepMatchPayload: GrepMatchRuleDto[] | undefined = active.grepMatchEnabled
      ? rawGrepRules.map((r) => ({
          enabled: r.enabled,
          pattern: r.pattern,
          isRegex: active.grepMatchRegex ?? r.isRegex ?? false,
          caseSensitive: active.grepMatchCase ?? r.caseSensitive ?? false,
          excludeHeaders: active.grepMatchExcludeHeaders ?? r.excludeHeaders ?? true,
        }))
      : undefined;

    try {
      const started = await backend.intruderStartAttack({
        tabId,
        attackType: active.attackType,
        target: active.target,
        updateHostHeader: active.updateHostHeader,
        http2,
        markedRequest: active.markedRequest,
        payloads: normalizedSets[0] ?? active.payloads,
        payloadSets: normalizedSets,
        processingRules: active.processingRules,
        urlEncodeChars:
          (active.urlEncodeEnabled ?? true)
            ? (active.urlEncodeChars ?? DEFAULT_URL_ENCODE_CHARS)
            : "",
        threads,
        delayMs,
        delayRandomJitterMs:
          active.delayMode === "random" ? (active.delayRandomJitterMs ?? 0) : 0,
        delayIncrementMs:
          active.delayMode === "increment" ? (active.delayIncrementMs ?? 0) : 0,
        autoThrottleCodes: throttleCodes.length > 0 ? throttleCodes : undefined,
        retries: active.retries ?? 3,
        retryPauseMs: active.retryPauseMs ?? 2000,
        makeBaseline,
        updateContentLength: active.updateContentLength ?? true,
        setConnectionClose: active.setConnectionClose ?? true,
        grepRegex: grepRegex.trim() ? grepRegex.trim() : undefined,
        grepMatch: grepMatchPayload,
        grepExtract: active.grepExtractEnabled ? active.grepExtractRules : undefined,
        grepPayloads: active.grepPayloads ?? false,
        autoPause: active.autoPause?.enabled ? active.autoPause : undefined,
        followRedirects: active.followRedirects ?? "never",
      });

      setAttackStateByTab((prev) => {
        const cur = prev[tabId];
        if (cur && cur.attackId === started.attackId && !cur.running) {
          return {
            ...prev,
            [tabId]: { ...cur, total: started.totalRequests },
          };
        }
        return {
          ...prev,
          [tabId]: {
            attackId: started.attackId,
            running: true,
            completed: cur?.attackId === started.attackId ? cur.completed : 0,
            total: started.totalRequests,
            stopped: false,
          },
        };
      });
    } catch (err) {
      const message = err instanceof Error ? err.message : String(err);
      setAttackStateByTab((prev) => ({
        ...prev,
        [tabId]: {
          attackId: 0,
          running: false,
          completed: 0,
          total: 0,
          stopped: false,
          error: message,
        },
      }));
      setViewModeByTab((prev) => ({ ...prev, [tabId]: "configure" }));
    }
  };

  const handleStopAttack = async () => {
    if (!attackState || attackState.attackId <= 0) return;
    await backend.intruderStopAttack(attackState.attackId);
  };

  const handleAddPositionMarker = () => {
    const el = textareaRef.current;
    const req = active.markedRequest;
    if (el) {
      const start = el.selectionStart ?? 0;
      const end = el.selectionEnd ?? 0;
      if (start !== end) {
        const selected = req.slice(start, end);
        const next = `${req.slice(0, start)}§${selected}§${req.slice(end)}`;
        onUpdateTab(active.id, { markedRequest: next });
        window.requestAnimationFrame(() => {
          el.focus();
          el.setSelectionRange(start, end + 2);
        });
        return;
      }
    }
    onUpdateTab(active.id, { markedRequest: `${req}§payload§` });
  };

  const handleClearPositionMarkers = () => {
    onUpdateTab(active.id, { markedRequest: active.markedRequest.replace(/§/g, "") });
  };

  const handleAutoMark = () => {
    onUpdateTab(active.id, { markedRequest: autoMarkRequest(active.markedRequest) });
  };

  const handleExportCsv = () => {
    const extractNames = activeExtractColumns.map((c) => c.name);
    const header = [
      "#",
      "Pos",
      "Payload",
      "Status",
      "Length",
      "Time ms",
      "Grep",
      ...(active.grepPayloads ? ["Reflected"] : []),
      ...extractNames,
      "Error",
    ];
    const rows = filteredAndSortedResults.map((r) => [
      csvEscape(r.index),
      csvEscape(r.isBaseline ? "Base" : r.position > 0 ? r.position : "All"),
      csvEscape(r.payload),
      csvEscape(r.statusCode || ""),
      csvEscape(r.length),
      csvEscape(r.elapsedMs),
      csvEscape(r.grepHits && r.grepHits.length > 0 ? r.grepHits.join("; ") : r.grepMatched ? "Match" : ""),
      ...(active.grepPayloads ? [csvEscape(r.payloadReflected ? "Yes" : "")] : []),
      ...extractNames.map((name) => csvEscape(r.extracted?.[name] ?? "")),
      csvEscape(r.error ?? ""),
    ]);
    const csv = [header.join(","), ...rows.map((r) => r.join(","))].join("\r\n");
    const blob = new Blob([csv], { type: "text/csv;charset=utf-8;" });
    const url = URL.createObjectURL(blob);
    const a = document.createElement("a");
    a.href = url;
    a.download = `intruder-tab-${active.title}-results.csv`;
    a.click();
    URL.revokeObjectURL(url);
  };

  const renderSortIcon = (col: SortColumn) => {
    if (sortCol !== col) return null;
    return sortAsc ? (
      <ChevronUp className="h-3 w-3 shrink-0" aria-hidden="true" />
    ) : (
      <ChevronDown className="h-3 w-3 shrink-0" aria-hidden="true" />
    );
  };

  const getSortDirection = (colId: string): "ascending" | "descending" | "none" | undefined => {
    const sortable: Set<string> = new Set([
      "index",
      "position",
      "payload",
      "statusCode",
      "length",
      "elapsedMs",
      "grepMatched",
      "error",
    ]);
    if (!sortable.has(colId)) return undefined;
    if (sortCol !== colId) return "none";
    return sortAsc ? "ascending" : "descending";
  };

  const handleViewTabKeyDown = (e: React.KeyboardEvent<HTMLDivElement>) => {
    if (e.key === "ArrowLeft" || e.key === "ArrowRight") {
      e.preventDefault();
      const next = viewMode === "configure" ? "results" : "configure";
      setViewMode(next);
      (next === "configure" ? configTabRef.current : resultsTabRef.current)?.focus();
    } else if (e.key === "Home") {
      e.preventDefault();
      setViewMode("configure");
      configTabRef.current?.focus();
    } else if (e.key === "End") {
      e.preventDefault();
      setViewMode("results");
      resultsTabRef.current?.focus();
    }
  };

  return (
    <div className="flex h-full flex-col overflow-hidden">
      <DynamicTabStrip
        tabs={tabs.map((t) => ({ id: t.id, title: t.title }))}
        activeId={active.id}
        onSelect={onSelectTab}
        onAdd={onAddTab}
        onClose={onCloseTab}
        onRename={(id, title) => onUpdateTab(id, { title })}
      />

      <div className="flex flex-1 min-h-0 overflow-hidden">
        {/* Main Workspace: Attack Toolbar + Configure or Live Results */}
        <div className="flex flex-1 flex-col min-w-0">
          {/* Attack type bar + Start/Stop attack + View Switcher + Live Progress */}
          <div className="flex flex-wrap items-center gap-2 border-b border-border bg-[var(--chrome)]/50 px-3 py-1.5">
            <Button
              variant="ghost"
              size="icon-xs"
              onClick={() => setHelpDialogOpen(true)}
              aria-label={t("intruder.helpTitle")}
              title={t("intruder.helpTitle")}
            >
              <HelpCircle className="h-3.5 w-3.5" />
            </Button>

            <div className="w-36 sm:w-44">
              <Select
                value={active.attackType}
                onValueChange={(v) =>
                  onUpdateTab(active.id, { attackType: v as IntruderTabModel["attackType"] })
                }
                disabled={isRunning}
              >
                <SelectTrigger aria-label={t("intruder.attackType")}>
                  <SelectValue />
                </SelectTrigger>
                <SelectContent>
                  <SelectItem value="Sniper">Sniper</SelectItem>
                  <SelectItem value="Battering ram">Battering ram</SelectItem>
                  <SelectItem value="Pitchfork">Pitchfork</SelectItem>
                  <SelectItem value="Cluster bomb">Cluster bomb</SelectItem>
                </SelectContent>
              </Select>
            </div>

            {isRunning ? (
              <Button variant="destructive" size="sm" onClick={() => void handleStopAttack()}>
                <Square className="h-3.5 w-3.5" /> {t("intruder.stopAttack")}
              </Button>
            ) : (
              <Button
                variant="default"
                size="sm"
                onClick={() => void handleStartAttack()}
                className="font-semibold"
              >
                <Play className="h-3.5 w-3.5" /> {t("intruder.startAttack")}
              </Button>
            )}

            {/* Configure | Results segmented pill */}
            <div
              className="inline-flex items-center rounded-md border border-border/70 bg-secondary/80 p-0.5"
              role="tablist"
              aria-label={t("nav.intruder")}
              onKeyDown={handleViewTabKeyDown}
            >
              <button
                ref={configTabRef}
                type="button"
                role="tab"
                tabIndex={viewMode === "configure" ? 0 : -1}
                aria-selected={viewMode === "configure"}
                onClick={() => setViewMode("configure")}
                className={cn(
                  "inline-flex h-6 items-center rounded-sm px-2.5 text-xs transition-colors cursor-pointer focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring",
                  viewMode === "configure"
                    ? "bg-background font-semibold text-foreground shadow-2xs ring-1 ring-border/70"
                    : "font-medium text-muted-foreground hover:text-foreground",
                )}
              >
                {t("intruder.configure")}
              </button>
              <button
                ref={resultsTabRef}
                type="button"
                role="tab"
                tabIndex={viewMode === "results" ? 0 : -1}
                aria-selected={viewMode === "results"}
                onClick={() => setViewMode("results")}
                className={cn(
                  "inline-flex h-6 items-center rounded-sm px-2.5 text-xs tabular-nums transition-colors cursor-pointer focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring",
                  viewMode === "results"
                    ? "bg-background font-semibold text-foreground shadow-2xs ring-1 ring-border/70"
                    : "font-medium text-muted-foreground hover:text-foreground",
                )}
              >
                {t("intruder.results")} ({tabResults.length})
              </button>
            </div>

            {/* Live progress bar & counter */}
            {attackState && attackState.total > 0 && (
              <div className="ml-auto flex items-center gap-2 text-xs text-muted-foreground tabular-nums">
                {anyAutoPaused && (
                  <Badge variant="warning">
                    {t("intruder.autoPause")}
                  </Badge>
                )}
                <span>
                  {attackState.running
                    ? `${attackState.completed} / ${attackState.total}`
                    : attackState.stopped
                      ? `${t("common.stopped")} (${attackState.completed} / ${attackState.total})`
                      : `${attackState.completed} / ${attackState.total}`}
                </span>
                <div
                  role="progressbar"
                  aria-label="Attack progress"
                  aria-valuenow={attackState.completed}
                  aria-valuemin={0}
                  aria-valuemax={attackState.total}
                  className="h-1.5 w-28 overflow-hidden rounded-full bg-secondary"
                >
                  <div
                    className={cn(
                      "h-full transition-[width] duration-150",
                      attackState.stopped
                        ? "bg-[var(--warn-fg)]"
                        : attackState.running
                          ? "bg-primary"
                          : "bg-[var(--ok-fg)]",
                    )}
                    style={{ width: `${progressPct}%` }}
                  />
                </div>
              </div>
            )}
          </div>

          {/* Inline attack error alert */}
          {attackState?.error && (
            <div
              role="alert"
              className="flex items-start justify-between gap-2 border-b border-[var(--err-border)] bg-[var(--err-bg)] px-3 py-1.5 text-xs text-[var(--err-fg)]"
            >
              <span className="inline-flex items-start gap-1.5 min-w-0" title={attackState.error}>
                <AlertCircle className="mt-0.5 h-3.5 w-3.5 shrink-0" />
                <span className="break-words">{attackState.error}</span>
              </span>
              <Button
                variant="ghost"
                size="icon-xs"
                aria-label={t("common.close")}
                onClick={() =>
                  setAttackStateByTab((prev) => {
                    const cur = prev[active.id];
                    if (!cur) return prev;
                    return { ...prev, [active.id]: { ...cur, error: undefined } };
                  })
                }
              >
                <X className="h-3.5 w-3.5" />
              </Button>
            </div>
          )}

          {viewMode === "configure" ? (
            <>
              {/* Target row */}
              <div className="flex flex-wrap items-center gap-3 border-b border-border bg-background/40 px-3 py-2 text-xs">
                <label
                  htmlFor="intruder-target"
                  className="font-medium text-muted-foreground shrink-0"
                >
                  {t("repeater.target")}
                </label>
                <Input
                  id="intruder-target"
                  value={active.target}
                  onChange={(e) => onUpdateTab(active.id, { target: e.target.value })}
                  placeholder="https://api.example.com:443"
                  className="min-w-[180px] flex-1 max-w-sm font-mono"
                />
                <label className="inline-flex items-center gap-2 text-xs cursor-pointer">
                  <Switch
                    checked={active.updateHostHeader}
                    aria-label={t("intruder.updateHostHeader")}
                    onCheckedChange={(v) => onUpdateTab(active.id, { updateHostHeader: v })}
                  />
                  {t("intruder.updateHostHeader")}
                </label>
              </div>

              {/* Positions toolbar */}
              <div className="flex flex-wrap items-center gap-2 border-b border-border bg-card px-3 py-1.5 text-xs">
                <span className="font-semibold text-foreground mr-1">
                  {t("intruder.positions")}
                </span>
                <Button
                  variant="outline"
                  size="xs"
                  onMouseDown={(e) => e.preventDefault()}
                  onClick={handleAddPositionMarker}
                  title={t("intruder.addMarker")}
                >
                  {t("intruder.addMarker")} (§)
                </Button>
                <Button
                  variant="outline"
                  size="xs"
                  onClick={handleClearPositionMarkers}
                  title={t("intruder.clearMarkers")}
                >
                  {t("intruder.clearMarkers")}
                </Button>
                <Button
                  variant="outline"
                  size="xs"
                  onClick={handleAutoMark}
                  title={t("intruder.autoMarkers")}
                >
                  {t("intruder.autoMarkers")}
                </Button>
                <span className="ml-auto text-xs text-muted-foreground tabular-nums">
                  {t("intruder.requestCount")}: {requestCount} (
                  {t("intruder.threadsCount", { count: threads })})
                </span>
              </div>

              {/* Highlighted marked positions preview bar */}
              {markedPositions.length > 0 && (
                <div className="flex flex-wrap items-center gap-2 border-b border-border bg-muted/30 px-3 py-1.5 text-xs">
                  <span className="text-muted-foreground">{t("intruder.marked")}</span>
                  {markedPositions.map((val, i) => (
                    <span
                      key={`${val}-${i}`}
                      className="inline-flex items-center gap-1 rounded-sm px-2 py-0.5 font-mono text-xs tabular-nums"
                      style={{
                        backgroundColor: "var(--syn-payload-bg)",
                        color: "var(--syn-payload-fg)",
                      }}
                    >
                      <span>#{i + 1}</span>
                      <span className="max-w-[140px] truncate">{val || "(empty)"}</span>
                    </span>
                  ))}
                </div>
              )}

              {/* Request template textarea with line gutter */}
              <div className="flex flex-1 min-h-0 overflow-auto bg-card focus-within:ring-2 focus-within:ring-inset focus-within:ring-ring">
                <div className="http-editor-text w-10 shrink-0 select-none border-r border-border/60 bg-background/40 py-2 pr-2 text-right text-muted-foreground tabular-nums">
                  {active.markedRequest.split("\n").map((_, i) => (
                    <div key={i}>{i + 1}</div>
                  ))}
                </div>
                <textarea
                  ref={textareaRef}
                  value={active.markedRequest}
                  onChange={(e) => onUpdateTab(active.id, { markedRequest: e.target.value })}
                  spellCheck={false}
                  aria-label="Intruder payload positions template"
                  className="http-editor-text min-h-full flex-1 resize-none bg-card p-2 text-foreground focus:outline-none"
                />
              </div>

              {/* Footer counters */}
              <div className="flex h-8 shrink-0 items-center justify-end gap-4 border-t border-border bg-background/60 px-3 text-xs text-muted-foreground tabular-nums">
                <span>
                  {t("intruder.positions")}: {positionCount}
                </span>
                <span>
                  {t("target.length")}: {active.markedRequest.length}
                </span>
              </div>
            </>
          ) : (
            /* ---- LIVE ATTACK RESULTS VIEW ---- */
            <div className="flex flex-1 flex-col min-h-0 overflow-hidden">
              {/* Filter + Grep matches switch + Export CSV bar */}
              <div className="flex flex-wrap items-center gap-2 border-b border-border bg-background/60 px-3 py-1.5 text-xs">
                <div className="relative w-64 shrink-0">
                  <Input
                    type="search"
                    value={resultSearch}
                    onChange={(e) => setResultSearch(e.target.value)}
                    placeholder={t("common.search")}
                    aria-label={t("common.search")}
                    className="pr-7"
                  />
                  <Search className="pointer-events-none absolute right-2 top-1.5 h-3.5 w-3.5 text-muted-foreground" />
                </div>

                <label className="inline-flex items-center gap-2 text-xs cursor-pointer">
                  <Switch
                    checked={grepMatchesOnly}
                    aria-label={t("intruder.grepMatch")}
                    onCheckedChange={setGrepMatchesOnly}
                  />
                  <span>{t("intruder.grepMatch")}</span>
                  <Badge variant="secondary" className="tabular-nums">
                    {grepMatchCount}
                  </Badge>
                </label>

                <div className="ml-auto flex items-center gap-2">
                  <span className="text-xs text-muted-foreground tabular-nums">
                    {filteredAndSortedResults.length} / {tabResults.length}
                  </span>
                  <Button
                    variant="outline"
                    size="xs"
                    disabled={filteredAndSortedResults.length === 0}
                    onClick={handleExportCsv}
                  >
                    <Download className="h-3 w-3" /> {t("common.export")} CSV
                  </Button>
                </div>
              </div>

              <ResizablePanelGroup direction="vertical" className="flex-1 min-h-0">
                <ResizablePanel defaultSize={46} minSize={20}>
                  <div className="h-full overflow-auto bg-card scroll-pt-8">
                    <DataGridTable grid={intruderGrid}>
                      <thead>
                        <tr>
                          {intruderGrid.visibleColumns.map((col, idx) => {
                            const isLast =
                              idx === intruderGrid.visibleColumns.length - 1;
                            const renderHeader = () => {
                              switch (col.id) {
                                case "index":
                                  return (
                                    <Button
                                      variant="ghost"
                                      size="xs"
                                      onClick={() => handleSort("index")}
                                      className="px-1 font-semibold text-inherit hover:text-foreground"
                                    >
                                      # {renderSortIcon("index")}
                                    </Button>
                                  );
                                case "position":
                                  return (
                                    <Button
                                      variant="ghost"
                                      size="xs"
                                      onClick={() => handleSort("position")}
                                      className="px-1 font-semibold text-inherit hover:text-foreground"
                                    >
                                      Pos {renderSortIcon("position")}
                                    </Button>
                                  );
                                case "payload":
                                  return (
                                    <Button
                                      variant="ghost"
                                      size="xs"
                                      onClick={() => handleSort("payload")}
                                      className="px-1 font-semibold text-inherit hover:text-foreground"
                                    >
                                      {t("intruder.payloads")}
                                      {renderSortIcon("payload")}
                                    </Button>
                                  );
                                case "statusCode":
                                  return (
                                    <Button
                                      variant="ghost"
                                      size="xs"
                                      onClick={() => handleSort("statusCode")}
                                      className="px-1 font-semibold text-inherit hover:text-foreground"
                                    >
                                      {t("common.status")}
                                      {renderSortIcon("statusCode")}
                                    </Button>
                                  );
                                case "length":
                                  return (
                                    <Button
                                      variant="ghost"
                                      size="xs"
                                      onClick={() => handleSort("length")}
                                      className="px-1 font-semibold text-inherit hover:text-foreground"
                                    >
                                      {t("target.length")}
                                      {renderSortIcon("length")}
                                    </Button>
                                  );
                                case "elapsedMs":
                                  return (
                                    <Button
                                      variant="ghost"
                                      size="xs"
                                      onClick={() => handleSort("elapsedMs")}
                                      className="px-1 font-semibold text-inherit hover:text-foreground"
                                    >
                                      Time ms {renderSortIcon("elapsedMs")}
                                    </Button>
                                  );
                                case "grepMatched":
                                  return (
                                    <Button
                                      variant="ghost"
                                      size="xs"
                                      onClick={() => handleSort("grepMatched")}
                                      className="px-1 font-semibold text-inherit hover:text-foreground"
                                    >
                                      Grep {renderSortIcon("grepMatched")}
                                    </Button>
                                  );
                                case "reflected":
                                  return "Reflected";
                                case "error":
                                  return (
                                    <Button
                                      variant="ghost"
                                      size="xs"
                                      onClick={() => handleSort("error")}
                                      className="px-1 font-semibold text-inherit hover:text-foreground"
                                    >
                                      {t("eventLog.error")}
                                      {renderSortIcon("error")}
                                    </Button>
                                  );
                                default:
                                  return col.id.startsWith("extract:")
                                    ? col.id.slice("extract:".length)
                                    : col.id;
                              }
                            };
                            return (
                              <DataGridTh
                                key={col.id}
                                grid={intruderGrid}
                                col={col}
                                isLast={isLast}
                                sortDirection={getSortDirection(col.id)}
                              >
                                {renderHeader()}
                              </DataGridTh>
                            );
                          })}
                        </tr>
                      </thead>
                      <tbody>
                        {filteredAndSortedResults.length === 0 ? (
                          <tr>
                            <td
                              colSpan={intruderGrid.visibleColumns.length}
                              className="px-4 py-10 text-center text-xs text-muted-foreground"
                            >
                              {isRunning ? (
                                t("common.running")
                              ) : tabResults.length > 0 ? (
                                <div className="flex flex-col items-center gap-2">
                                  <span>{t("intruder.noMatchingResults")}</span>
                                  <Button
                                    variant="outline"
                                    size="xs"
                                    onClick={() => {
                                      setResultSearch("");
                                      setGrepMatchesOnly(false);
                                    }}
                                  >
                                    {t("shell.clearFilter")}
                                  </Button>
                                </div>
                              ) : (
                                <div className="flex flex-col items-center gap-1">
                                  <span className="font-semibold text-foreground">
                                    {t("intruder.noResultsTitle")}
                                  </span>
                                  <span>{t("intruder.noResultsDesc")}</span>
                                </div>
                              )}
                            </td>
                          </tr>
                        ) : (
                          filteredAndSortedResults.map((row, rowPos) => {
                            const sel = selectedResult?.index === row.index;
                            const selectRow = () =>
                              setSelectedResultIdxByTab((prev) => ({
                                ...prev,
                                [active.id]: row.index,
                              }));
                            return (
                              <tr
                                key={`${row.attackId}-${row.index}`}
                                ref={(el) => {
                                  resultRowRefs.current[rowPos] = el;
                                }}
                                tabIndex={0}
                                aria-selected={sel}
                                onClick={selectRow}
                                onKeyDown={(e) => {
                                  if (e.key === "Enter" || e.key === " ") {
                                    e.preventDefault();
                                    selectRow();
                                  } else if (e.key === "ArrowDown") {
                                    e.preventDefault();
                                    const nextPos = Math.min(
                                      filteredAndSortedResults.length - 1,
                                      rowPos + 1,
                                    );
                                    const nextRow = filteredAndSortedResults[nextPos];
                                    if (nextRow) {
                                      setSelectedResultIdxByTab((prev) => ({
                                        ...prev,
                                        [active.id]: nextRow.index,
                                      }));
                                      resultRowRefs.current[nextPos]?.focus();
                                    }
                                  } else if (e.key === "ArrowUp") {
                                    e.preventDefault();
                                    const prevPos = Math.max(0, rowPos - 1);
                                    const prevRow = filteredAndSortedResults[prevPos];
                                    if (prevRow) {
                                      setSelectedResultIdxByTab((prev) => ({
                                        ...prev,
                                        [active.id]: prevRow.index,
                                      }));
                                      resultRowRefs.current[prevPos]?.focus();
                                    }
                                  }
                                }}
                                data-selected={sel ? "true" : undefined}
                                className={cn(
                                  "cursor-pointer focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-inset focus-visible:ring-ring",
                                  sel && "font-medium",
                                )}
                              >
                                {intruderGrid.visibleColumns.map((col) => {
                                  if (col.id.startsWith("extract:")) {
                                    const extractName = col.id.slice("extract:".length);
                                    const val = row.extracted?.[extractName] ?? "";
                                    return (
                                      <td
                                        key={col.id}
                                        className="px-2.5 py-1 font-mono truncate"
                                        title={val}
                                      >
                                        {val || "-"}
                                      </td>
                                    );
                                  }
                                  switch (col.id) {
                                    case "index":
                                      return (
                                        <td
                                          key={col.id}
                                          className="px-2.5 py-1 tabular-nums text-muted-foreground"
                                        >
                                          {row.isBaseline ? (
                                            <Badge variant="secondary">Base</Badge>
                                          ) : (
                                            row.index
                                          )}
                                        </td>
                                      );
                                    case "position":
                                      return (
                                        <td
                                          key={col.id}
                                          className="px-2.5 py-1 tabular-nums text-muted-foreground"
                                        >
                                          {row.isBaseline
                                            ? "-"
                                            : row.position > 0
                                              ? row.position
                                              : "All"}
                                        </td>
                                      );
                                    case "payload":
                                      return (
                                        <td
                                          key={col.id}
                                          className="px-2.5 py-1 font-mono truncate"
                                          title={row.payload}
                                        >
                                          {row.isBaseline ? "(unmodified)" : row.payload}
                                        </td>
                                      );
                                    case "statusCode":
                                      return (
                                        <td
                                          key={col.id}
                                          className="px-2.5 py-1 whitespace-nowrap"
                                        >
                                          {renderStatusPill(row.statusCode)}
                                        </td>
                                      );
                                    case "length":
                                      return (
                                        <td
                                          key={col.id}
                                          className="px-2.5 py-1 text-right tabular-nums"
                                        >
                                          {row.length}
                                        </td>
                                      );
                                    case "elapsedMs":
                                      return (
                                        <td
                                          key={col.id}
                                          className="px-2.5 py-1 text-right tabular-nums text-muted-foreground"
                                        >
                                          {row.elapsedMs}
                                        </td>
                                      );
                                    case "grepMatched":
                                      return (
                                        <td key={col.id} className="px-2.5 py-1">
                                          {row.grepHits && row.grepHits.length > 0 ? (
                                            <div className="flex flex-wrap gap-1">
                                              {row.grepHits.slice(0, 3).map((hit, i) => (
                                                <Badge key={`${hit}-${i}`} variant="success">
                                                  {hit}
                                                </Badge>
                                              ))}
                                            </div>
                                          ) : row.grepMatched ? (
                                            <Badge variant="success">Match</Badge>
                                          ) : (
                                            <span className="text-muted-foreground">-</span>
                                          )}
                                        </td>
                                      );
                                    case "reflected":
                                      return (
                                        <td key={col.id} className="px-2.5 py-1">
                                          {row.payloadReflected ? (
                                            <Badge variant="warning">Reflected</Badge>
                                          ) : (
                                            <span className="text-muted-foreground">-</span>
                                          )}
                                        </td>
                                      );
                                    case "error":
                                    default:
                                      return (
                                        <td
                                          key={col.id}
                                          className="px-2.5 py-1 text-[var(--err-fg)] truncate"
                                          title={row.error ?? ""}
                                        >
                                          {row.error ?? ""}
                                        </td>
                                      );
                                  }
                                })}
                              </tr>
                            );
                          })
                        )}
                      </tbody>
                    </DataGridTable>
                  </div>
                </ResizablePanel>

                <ResizableHandle />

                <ResizablePanel defaultSize={54} minSize={24}>
                  <MessagePair
                    requestRaw={selectedResult?.requestRaw ?? ""}
                    responseRaw={selectedResult?.responseRaw ?? ""}
                    contextActions={resultContextActions}
                  />
                </ResizablePanel>
              </ResizablePanelGroup>
            </div>
          )}
        </div>

        {/* Right Rail Dock: Payloads | Resource pool | Settings */}
        <RightRailDock
          widthClass="w-[300px] xl:w-[340px] max-w-[34vw]"
          onOpenSettings={() => onOpenSettings("ui.sidepanel")}
          tabs={[
            {
              id: "payloads",
              label: t("intruder.payloads"),
              icon: <Sliders />,
              content: (
                <IntruderPayloadsPanel
                  attackType={active.attackType}
                  positionCount={positionCount}
                  requestCount={requestCount}
                  payloads={active.payloads}
                  config={active}
                  presets={sqliPresets}
                  presetsLoading={sqliLoading}
                  onRequestLoadPresets={loadBuiltInPresets}
                  onUpdate={(patch) => onUpdateTab(active.id, patch)}
                />
              ),
            },
            {
              id: "pool",
              label: t("intruder.resourcePool"),
              icon: <Cpu />,
              content: (
                <IntruderResourcePoolPanel
                  threads={threads}
                  delayMs={delayMs}
                  config={active}
                  onUpdate={(patch) => onUpdateTab(active.id, patch)}
                />
              ),
            },
            {
              id: "settings",
              label: t("intruder.settings"),
              icon: <Settings />,
              content: (
                <IntruderSettingsPanel
                  http2={http2}
                  config={active}
                  onUpdate={(patch) => onUpdateTab(active.id, patch)}
                />
              ),
            },
          ]}
        />
      </div>

      {/* Intruder Help & Shortcuts Dialog */}
      <Dialog open={helpDialogOpen} onOpenChange={setHelpDialogOpen}>
        <DialogContent className="max-w-md p-5 gap-4">
          <div>
            <DialogTitle>{t("intruder.helpTitle")}</DialogTitle>
            <DialogDescription className="mt-1">
              {t("intruder.helpDesc")}
            </DialogDescription>
          </div>
          <div className="grid gap-2 text-xs">
            <div className="flex items-start justify-between gap-3">
              <span className="font-medium text-foreground shrink-0">Sniper</span>
              <span className="text-right text-muted-foreground">
                One payload set applied to each marked §position§ one at a time.
              </span>
            </div>
            <div className="flex items-start justify-between gap-3">
              <span className="font-medium text-foreground shrink-0">Battering ram</span>
              <span className="text-right text-muted-foreground">
                Places the same payload into every §position§ simultaneously.
              </span>
            </div>
            <div className="flex items-start justify-between gap-3">
              <span className="font-medium text-foreground shrink-0">Pitchfork</span>
              <span className="text-right text-muted-foreground">
                Iterates multiple payload sets in parallel across corresponding positions.
              </span>
            </div>
            <div className="flex items-start justify-between gap-3">
              <span className="font-medium text-foreground shrink-0">Cluster bomb</span>
              <span className="text-right text-muted-foreground">
                Tests every combination across all payload sets (Cartesian product).
              </span>
            </div>
            <div className="mt-1 border-t border-border pt-2 flex items-center justify-between gap-2">
              <span className="text-muted-foreground">Navigate results table</span>
              <span className="font-mono text-foreground">ArrowUp / ArrowDown / Enter</span>
            </div>
          </div>
          <div className="flex justify-end">
            <Button variant="default" size="sm" onClick={() => setHelpDialogOpen(false)}>
              {t("common.close")}
            </Button>
          </div>
        </DialogContent>
      </Dialog>
    </div>
  );
}
