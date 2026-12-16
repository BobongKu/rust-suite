import * as React from "react";
import {
  Activity,
  AlertTriangle,
  Check,
  CheckCircle2,
  ClipboardPaste,
  Copy,
  Loader2,
  Play,
  Radio,
  RefreshCw,
  ShieldAlert,
  ShieldCheck,
  SlidersHorizontal,
  Sparkles,
  Square,
  Trash2,
} from "lucide-react";
import { cn } from "@/lib/utils";
import { useI18n } from "@/lib/i18n";
import { splitHttp } from "@/lib/http";
import { ensureEntryDetail, entryHasResponse } from "@/lib/entryDetailCache";
import { Button } from "@/components/ui/button";
import { Badge } from "@/components/ui/badge";
import { Input } from "@/components/ui/input";
import {
  Select,
  SelectContent,
  SelectItem,
  SelectTrigger,
  SelectValue,
} from "@/components/ui/select";
import {
  Dialog,
  DialogContent,
  DialogDescription,
  DialogTitle,
} from "@/components/ui/dialog";
import {
  ResizableHandle,
  ResizablePanel,
  ResizablePanelGroup,
} from "@/components/ui/resizable";
import { SubTabStrip, ToolHeader } from "@/components/workbench/SubTabStrip";
import {
  DataGridTable,
  DataGridTh,
  useDataGridColumns,
  type DataGridColumnDef,
} from "@/components/workbench/DataGrid";
import { RuleListSection } from "@/components/workbench/RuleListSection";
import { MessagePair } from "@/components/workbench/MessagePair";
import { backend, listenEvent } from "@/bridge/client";
import type {
  OastInteractionDto,
  OastStatusDto,
  SequencerAnalysisDto,
} from "@/bridge/types";

export interface SequencerRequestItem {
  id: string;
  host: string;
  port: number;
  secure: boolean;
  method: string;
  url: string;
  rawRequest: string;
  responseRaw?: string;
}

interface SequencerViewProps {
  captureRequests?: SequencerRequestItem[];
  onRemoveRequest?: (id: string) => void;
  onClearRequests?: () => void;
  onOpenSettings: (page: string) => void;
}

interface ParsedTokenCandidate {
  name: string;
  sampleValue: string;
}

interface CustomLocationConfig {
  startMode: "after_expr" | "fixed_offset";
  startExpr: string;
  startOffset: number;
  endMode: "delimiter" | "fixed_length";
  endDelimiter: string;
  fixedLength: number;
}

const CUSTOM_SENTINEL = "__custom__";
const AUTO_COOKIE_SENTINEL = "__auto__";

function generateSampleTokens(count = 32): string[] {
  const out: string[] = [];
  for (let i = 0; i < count; i++) {
    const bytes = new Uint8Array(16);
    crypto.getRandomValues(bytes);
    const hex = Array.from(bytes)
      .map((b) => b.toString(16).padStart(2, "0"))
      .join("");
    out.push(hex);
  }
  return out;
}

function parseSetCookieCandidates(responseRaw: string): ParsedTokenCandidate[] {
  if (!responseRaw) return [];
  const { head } = splitHttp(responseRaw);
  const seen = new Set<string>();
  const out: ParsedTokenCandidate[] = [];
  for (const line of head.split("\n")) {
    const m = line.match(/^set-cookie\s*:\s*(.+)$/i);
    if (!m) continue;
    const firstPart = m[1].split(";")[0]?.trim() ?? "";
    const eq = firstPart.indexOf("=");
    if (eq <= 0) continue;
    const name = firstPart.slice(0, eq).trim();
    const val = firstPart.slice(eq + 1).trim();
    const key = name.toLowerCase();
    if (!name || seen.has(key)) continue;
    seen.add(key);
    out.push({ name, sampleValue: val });
  }
  return out;
}

function parseHtmlFormCandidates(responseRaw: string): ParsedTokenCandidate[] {
  if (!responseRaw) return [];
  const { body } = splitHttp(responseRaw);
  const hay = body || responseRaw;
  const seen = new Set<string>();
  const out: ParsedTokenCandidate[] = [];

  const tagRe = /<(?:input|select|textarea)\b[^>]*>/gi;
  let tagMatch: RegExpExecArray | null;
  while ((tagMatch = tagRe.exec(hay)) !== null) {
    const tag = tagMatch[0];
    const nameMatch = tag.match(/\bname\s*=\s*(?:"([^"]+)"|'([^']+)'|([^\s>"']+))/i);
    const name = (nameMatch?.[1] ?? nameMatch?.[2] ?? nameMatch?.[3] ?? "").trim();
    if (!name) continue;
    const key = name.toLowerCase();
    if (seen.has(key)) continue;
    seen.add(key);
    const valueMatch = tag.match(/\bvalue\s*=\s*(?:"([^"]*)"|'([^']*)'|([^\s>"']*))/i);
    const val = (valueMatch?.[1] ?? valueMatch?.[2] ?? valueMatch?.[3] ?? "").trim();
    out.push({ name, sampleValue: val });
  }
  return out;
}

function unescapeControlChars(raw: string): string {
  return raw
    .replace(/\\r/g, "\r")
    .replace(/\\n/g, "\n")
    .replace(/\\t/g, "\t");
}

function escapeRegexLiteral(str: string): string {
  return str.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
}

function buildCustomRegexPattern(cfg: CustomLocationConfig): string {
  const startPart =
    cfg.startMode === "fixed_offset"
      ? `^.{${Math.max(0, Math.floor(cfg.startOffset))}}`
      : cfg.startExpr
        ? escapeRegexLiteral(unescapeControlChars(cfg.startExpr))
        : "";

  if (cfg.startMode === "after_expr" && !startPart) {
    return "";
  }

  if (cfg.endMode === "fixed_length") {
    const len = Math.max(1, Math.floor(cfg.fixedLength));
    return `(?s)${startPart}(.{${len}})`;
  }

  const endDelim = unescapeControlChars(cfg.endDelimiter);
  if (!endDelim) {
    return `(?s)${startPart}([^\\r\\n]+)`;
  }
  return `(?s)${startPart}(.*?)${escapeRegexLiteral(endDelim)}`;
}

function previewCustomExtraction(
  sample: string,
  cfg: CustomLocationConfig,
): { start: number; end: number; value: string } | null {
  if (!sample) return null;
  let startIdx = -1;
  if (cfg.startMode === "fixed_offset") {
    const off = Math.max(0, Math.floor(cfg.startOffset));
    if (off >= sample.length) return null;
    startIdx = off;
  } else {
    const expr = unescapeControlChars(cfg.startExpr);
    if (!expr) return null;
    const found = sample.indexOf(expr);
    if (found < 0) return null;
    startIdx = found + expr.length;
  }

  if (startIdx < 0 || startIdx > sample.length) return null;

  if (cfg.endMode === "fixed_length") {
    const len = Math.max(1, Math.floor(cfg.fixedLength));
    const endIdx = Math.min(sample.length, startIdx + len);
    if (endIdx <= startIdx) return null;
    return { start: startIdx, end: endIdx, value: sample.slice(startIdx, endIdx) };
  }

  const endDelim = unescapeControlChars(cfg.endDelimiter);
  if (!endDelim) {
    const nl = sample.slice(startIdx).search(/\r|\n/);
    const endIdx = nl >= 0 ? startIdx + nl : sample.length;
    if (endIdx <= startIdx) return null;
    return { start: startIdx, end: endIdx, value: sample.slice(startIdx, endIdx) };
  }

  const endRel = sample.indexOf(endDelim, startIdx);
  if (endRel < 0 || endRel <= startIdx) return null;
  return { start: startIdx, end: endRel, value: sample.slice(startIdx, endRel) };
}

function describeCustomConfig(cfg: CustomLocationConfig, pattern: string): string {
  const startText =
    cfg.startMode === "fixed_offset"
      ? `offset ${cfg.startOffset}`
      : cfg.startExpr
        ? `after "${cfg.startExpr}"`
        : "unconfigured";
  const endText =
    cfg.endMode === "fixed_length"
      ? `length ${cfg.fixedLength}`
      : cfg.endDelimiter
        ? `until "${cfg.endDelimiter}"`
        : "end of line";
  if (!pattern) return "Not configured yet";
  return `Start ${startText}, end ${endText}`;
}

function VerdictBadge({ verdict }: { verdict: string }) {
  const lower = verdict.toLowerCase();
  if (lower.startsWith("excellent")) {
    return (
      <Badge variant="success" className="px-2 py-1 text-xs">
        <ShieldCheck className="h-3.5 w-3.5" /> {verdict}
      </Badge>
    );
  }
  if (lower.startsWith("good")) {
    return (
      <Badge variant="info" className="px-2 py-1 text-xs">
        <CheckCircle2 className="h-3.5 w-3.5" /> {verdict}
      </Badge>
    );
  }
  if (lower.startsWith("fair")) {
    return (
      <Badge variant="warning" className="px-2 py-1 text-xs">
        <AlertTriangle className="h-3.5 w-3.5" /> {verdict}
      </Badge>
    );
  }
  if (lower.startsWith("weak")) {
    return (
      <Badge variant="destructive" className="px-2 py-1 text-xs">
        <ShieldAlert className="h-3.5 w-3.5" /> {verdict}
      </Badge>
    );
  }
  return (
    <Badge variant="secondary" className="px-2 py-1 text-xs">
      {verdict}
    </Badge>
  );
}

export function EntropyReportCard({ analysis }: { analysis: SequencerAnalysisDto }) {
  const monobitDelta = Math.abs(analysis.monobitOnesRatio - 0.5);
  return (
    <div className="rounded-md border border-border bg-card overflow-hidden flex flex-col">
      <div className="flex flex-wrap items-start justify-between gap-2 border-b border-border px-4 py-3">
        <div>
          <h3 className="text-xs font-semibold text-foreground">
            Entropy and randomness report
          </h3>
          <p className="mt-0.5 text-xs text-muted-foreground">{analysis.summary}</p>
        </div>
        <VerdictBadge verdict={analysis.verdict} />
      </div>

      <div className="grid grid-cols-2 gap-px bg-border sm:grid-cols-3 lg:grid-cols-6 tabular-nums">
        <div className="bg-card p-3">
          <div className="text-xs text-muted-foreground">Effective entropy</div>
          <div className="mt-1 font-mono text-sm font-semibold text-foreground">
            {analysis.effectiveBits.toFixed(1)} bits
          </div>
        </div>
        <div className="bg-card p-3">
          <div className="text-xs text-muted-foreground">Shannon entropy</div>
          <div className="mt-1 font-mono text-sm font-semibold text-foreground">
            {analysis.shannonPerChar.toFixed(2)} b/ch
          </div>
        </div>
        <div className="bg-card p-3">
          <div className="text-xs text-muted-foreground">Unique / Duplicate</div>
          <div className="mt-1 font-mono text-sm font-semibold text-foreground">
            {analysis.uniqueCount} / {analysis.duplicateCount}
          </div>
          <div className="text-xs text-muted-foreground">{analysis.count} total</div>
        </div>
        <div className="bg-card p-3">
          <div className="text-xs text-muted-foreground">Length min/avg/max</div>
          <div className="mt-1 font-mono text-sm font-semibold text-foreground">
            {analysis.minLen} / {analysis.avgLen.toFixed(1)} / {analysis.maxLen}
          </div>
        </div>
        <div className="bg-card p-3">
          <div className="text-xs text-muted-foreground">FIPS Monobit 1-bit</div>
          <div
            className={cn(
              "mt-1 font-mono text-sm font-semibold",
              analysis.count > 0 && monobitDelta > 0.1
                ? "text-[var(--warn-fg)]"
                : "text-foreground",
            )}
          >
            {analysis.monobitOnesRatio.toFixed(3)}
          </div>
          <div className="text-xs text-muted-foreground">Ideal 0.500</div>
        </div>
        <div className="bg-card p-3">
          <div className="text-xs text-muted-foreground">Longest bit run</div>
          <div className="mt-1 font-mono text-sm font-semibold text-foreground">
            {analysis.longestBitRun} bits
          </div>
        </div>
      </div>

      {analysis.buckets.length > 0 && (
        <div className="flex flex-col gap-2 border-t border-border px-4 py-3">
          <div className="text-xs font-semibold uppercase tracking-wide text-muted-foreground">
            Character-set distribution
          </div>
          <div className="grid grid-cols-1 gap-x-6 gap-y-2 sm:grid-cols-2">
            {analysis.buckets.map((bucket) => (
              <div
                key={bucket.label}
                className="flex flex-col gap-1.5 border-b border-border/50 pb-2 last:border-b-0 tabular-nums"
              >
                <div className="flex items-center justify-between text-xs">
                  <span className="text-foreground font-medium">{bucket.label}</span>
                  <span className="font-mono text-xs text-muted-foreground">
                    {bucket.count} ({bucket.percent.toFixed(1)}%)
                  </span>
                </div>
                <div className="h-1.5 w-full overflow-hidden rounded-full bg-secondary">
                  <div
                    className="h-full rounded-full bg-primary transition-[width] duration-150"
                    style={{ width: `${Math.min(100, Math.max(0, bucket.percent))}%` }}
                  />
                </div>
              </div>
            ))}
          </div>
        </div>
      )}
    </div>
  );
}

/** Sequencer workspace with auto-parsed cookie/form dropdowns, Custom location modal, live capture, and entropy/FIPS analysis. */
export function SequencerView({
  captureRequests = [],
  onRemoveRequest,
  onClearRequests,
  onOpenSettings,
}: SequencerViewProps) {
  const { t } = useI18n();
  const [subTab, setSubTab] = React.useState<"live" | "manual">("live");
  const [selectedReqId, setSelectedReqId] = React.useState<string | null>(
    captureRequests[0]?.id ?? null,
  );
  const [tokenSource, setTokenSource] = React.useState<"cookie" | "form" | "custom">("cookie");
  const [cookieName, setCookieName] = React.useState("");
  const [cookieCustomInput, setCookieCustomInput] = React.useState(false);
  const [formFieldName, setFormFieldName] = React.useState("");
  const [formCustomInput, setFormCustomInput] = React.useState(false);
  const [customPattern, setCustomPattern] = React.useState("");
  const [customConfig, setCustomConfig] = React.useState<CustomLocationConfig>({
    startMode: "after_expr",
    startExpr: "",
    startOffset: 0,
    endMode: "delimiter",
    endDelimiter: "\"",
    fixedLength: 32,
  });
  const [customModalOpen, setCustomModalOpen] = React.useState(false);
  const [draftCustom, setDraftCustom] = React.useState<CustomLocationConfig>(customConfig);
  const [modalSampleOverride, setModalSampleOverride] = React.useState("");

  const [sampleCount, setSampleCount] = React.useState("25");
  const [resolvedResponses, setResolvedResponses] = React.useState<Record<string, string>>({});
  const [fetchingSample, setFetchingSample] = React.useState(false);

  const [capturing, setCapturing] = React.useState(false);
  const [captureError, setCaptureError] = React.useState<string | null>(null);
  const [captureSummary, setCaptureSummary] = React.useState<{
    attempted: number;
    captured: number;
    errors: number;
    samplePreview: string[];
  } | null>(null);
  const [liveAnalysis, setLiveAnalysis] = React.useState<SequencerAnalysisDto | null>(null);

  const [manualText, setManualText] = React.useState("");
  const [manualNotice, setManualNotice] = React.useState<string | null>(null);
  const [manualError, setManualError] = React.useState<string | null>(null);
  const [analyzingManual, setAnalyzingManual] = React.useState(false);
  const [manualAnalysis, setManualAnalysis] = React.useState<SequencerAnalysisDto | null>(null);
  const captureRowRefs = React.useRef<Record<number, HTMLTableRowElement | null>>({});

  React.useEffect(() => {
    if (captureRequests.length === 0) {
      if (selectedReqId !== null) setSelectedReqId(null);
      return;
    }
    if (!selectedReqId || !captureRequests.some((r) => r.id === selectedReqId)) {
      setSelectedReqId(captureRequests[0].id);
    }
  }, [captureRequests, selectedReqId]);

  const selectedRequest =
    captureRequests.find((r) => r.id === selectedReqId) ?? captureRequests[0] ?? null;

  // Automatically resolve a captured response from Proxy history when selectedRequest.responseRaw is absent.
  React.useEffect(() => {
    if (!selectedRequest) return;
    if (selectedRequest.responseRaw || resolvedResponses[selectedRequest.id]) return;
    let alive = true;
    void backend.listHistory().then((history) => {
      if (!alive) return;
      const reqHost = selectedRequest.host.toLowerCase();
      const matched = history.find((entry) => {
        if (!entryHasResponse(entry)) return false;
        const entryHost = entry.host.replace(/^https?:\/\//i, "").replace(/:\d+$/, "").toLowerCase();
        return (
          (entry.requestRaw && entry.requestRaw === selectedRequest.rawRequest) ||
          (entryHost === reqHost &&
            entry.method.toUpperCase() === selectedRequest.method.toUpperCase() &&
            entry.url === selectedRequest.url)
        );
      });
      if (matched) {
        void ensureEntryDetail(matched).then((full) => {
          if (alive && full.responseRaw) {
            setResolvedResponses((prev) => ({
              ...prev,
              [selectedRequest.id]: full.responseRaw,
            }));
          }
        });
      }
    });
    return () => {
      alive = false;
    };
  }, [selectedRequest, resolvedResponses]);

  const selectedResponseRaw =
    selectedRequest?.responseRaw ||
    (selectedRequest ? resolvedResponses[selectedRequest.id] : "") ||
    "";

  const parsedCookies = React.useMemo(
    () => parseSetCookieCandidates(selectedResponseRaw),
    [selectedResponseRaw],
  );
  const parsedFormFields = React.useMemo(
    () => parseHtmlFormCandidates(selectedResponseRaw),
    [selectedResponseRaw],
  );

  // Auto-select first parsed cookie or form field when switching requests if none chosen yet.
  React.useEffect(() => {
    if (parsedCookies.length > 0 && !cookieName && !cookieCustomInput) {
      setCookieName(parsedCookies[0].name);
    }
  }, [parsedCookies, cookieName, cookieCustomInput]);

  React.useEffect(() => {
    if (parsedFormFields.length > 0 && !formFieldName && !formCustomInput) {
      setFormFieldName(parsedFormFields[0].name);
    }
  }, [parsedFormFields, formFieldName, formCustomInput]);

  const fetchSampleResponse = async () => {
    if (!selectedRequest || fetchingSample) return;
    setFetchingSample(true);
    setCaptureError(null);
    try {
      const res = await backend.sendRepeater({
        host: selectedRequest.host,
        port: selectedRequest.port,
        secure: selectedRequest.secure,
        http2: false,
        rawRequest: selectedRequest.rawRequest,
      });
      if (res.rawResponse) {
        setResolvedResponses((prev) => ({
          ...prev,
          [selectedRequest.id]: res.rawResponse,
        }));
      } else if (res.error) {
        setCaptureError(res.error);
      }
    } catch (err) {
      setCaptureError(err instanceof Error ? err.message : String(err));
    } finally {
      setFetchingSample(false);
    }
  };

  const manualTokens = React.useMemo(
    () =>
      manualText
        .split(/\r?\n/)
        .map((s) => s.trim())
        .filter(Boolean),
    [manualText],
  );

  const effectivePattern =
    tokenSource === "cookie"
      ? cookieName
      : tokenSource === "form"
        ? formFieldName
        : customPattern;

  const runLiveCapture = async () => {
    if (!selectedRequest || capturing) return;
    const parsedCount = Number.parseInt(sampleCount, 10);
    const clampedCount = Number.isFinite(parsedCount)
      ? Math.min(200, Math.max(10, parsedCount))
      : 25;
    setSampleCount(String(clampedCount));
    setCapturing(true);
    setCaptureError(null);
    setCaptureSummary(null);
    try {
      const res = await backend.sequencerCapture({
        host: selectedRequest.host,
        port: selectedRequest.port,
        secure: selectedRequest.secure,
        rawRequest: selectedRequest.rawRequest,
        count: clampedCount,
        source: tokenSource,
        pattern: effectivePattern,
      });
      setCaptureSummary({
        attempted: res.attempted,
        captured: res.tokens.length,
        errors: res.errors,
        samplePreview: res.tokens.slice(0, 5),
      });
      const report = await backend.sequencerAnalyze(res.tokens);
      setLiveAnalysis(report);
    } catch (err) {
      setCaptureError(err instanceof Error ? err.message : String(err));
    } finally {
      setCapturing(false);
    }
  };

  const runManualAnalysis = async () => {
    if (manualTokens.length === 0 || analyzingManual) return;
    setAnalyzingManual(true);
    setManualNotice(null);
    setManualError(null);
    try {
      const report = await backend.sequencerAnalyze(manualTokens);
      setManualAnalysis(report);
    } catch (err) {
      setManualError(err instanceof Error ? err.message : String(err));
    } finally {
      setAnalyzingManual(false);
    }
  };

  const pasteManualTokens = async () => {
    setManualError(null);
    try {
      const txt = await navigator.clipboard.readText();
      if (!txt.trim()) {
        setManualNotice("Clipboard is empty.");
        return;
      }
      setManualText((prev) => (prev.trim() ? `${prev.trimEnd()}\n${txt.trim()}` : txt.trim()));
      setManualNotice(null);
    } catch {
      setManualNotice(null);
      setManualError(
        "Clipboard access unavailable. Paste directly into the text box or click Load sample tokens.",
      );
    }
  };

  const loadSamples = () => {
    const samples = generateSampleTokens(32);
    setManualText(samples.join("\n"));
    setManualError(null);
    setManualNotice("Loaded 32 random 128-bit hex sample tokens.");
    setManualAnalysis(null);
  };

  const openCustomConfigureModal = () => {
    setDraftCustom(customConfig);
    setModalSampleOverride("");
    setCustomModalOpen(true);
  };

  const modalSampleText = selectedResponseRaw || modalSampleOverride;
  const draftRegex = React.useMemo(() => buildCustomRegexPattern(draftCustom), [draftCustom]);
  const draftPreview = React.useMemo(
    () => previewCustomExtraction(modalSampleText, draftCustom),
    [modalSampleText, draftCustom],
  );

  const applyCustomModal = () => {
    setCustomConfig(draftCustom);
    setCustomPattern(draftRegex);
    setTokenSource("custom");
    setCustomModalOpen(false);
  };

  const cookieSelectValue = cookieCustomInput
    ? CUSTOM_SENTINEL
    : cookieName && parsedCookies.some((c) => c.name === cookieName)
      ? cookieName
      : !cookieName
        ? AUTO_COOKIE_SENTINEL
        : CUSTOM_SENTINEL;

  const formSelectValue = formCustomInput
    ? CUSTOM_SENTINEL
    : formFieldName && parsedFormFields.some((f) => f.name === formFieldName)
      ? formFieldName
      : CUSTOM_SENTINEL;

  return (
    <div className="flex h-full flex-col overflow-hidden">
      <SubTabStrip
        activeId={subTab}
        onSelect={(id) => {
          if (id === "settings") onOpenSettings("ui.editor");
          else setSubTab(id as "live" | "manual");
        }}
        tabs={[
          { id: "live", label: t("sequencer.liveCapture") },
          { id: "manual", label: t("sequencer.manualLoad") },
          { id: "settings", label: t("settings.title"), isSettingsLauncher: true },
        ]}
      />

      {subTab === "live" ? (
        <div className="flex-1 overflow-y-auto">
          <RuleListSection
            title={t("sequencer.liveCapture")}
            description="Send requests here from Proxy, Target, or Repeater, then configure extraction and start live capture."
            actions={[
              {
                label: t("common.remove"),
                variant: "outline",
                disabled: !selectedRequest || !onRemoveRequest,
                onClick: () => selectedRequest && onRemoveRequest?.(selectedRequest.id),
              },
              {
                label: t("common.clear"),
                variant: "outline",
                disabled: captureRequests.length === 0 || !onClearRequests,
                onClick: () => {
                  onClearRequests?.();
                  setCaptureSummary(null);
                  setLiveAnalysis(null);
                },
              },
            ]}
          >
            <div className="overflow-auto scroll-pt-8">
              <table className="rs-grid text-left text-xs">
                <thead>
                  <tr>
                    <th className="px-3 py-1.5 w-12">#</th>
                    <th className="px-3 py-1.5">{t("target.host")}</th>
                    <th className="px-3 py-1.5">{t("target.method")}</th>
                    <th className="px-3 py-1.5">{t("editor.request")}</th>
                  </tr>
                </thead>
                <tbody>
                  {captureRequests.length === 0 ? (
                    <tr>
                      <td colSpan={4} className="px-3 py-8 text-center text-muted-foreground">
                        {t("common.noItems")}
                      </td>
                    </tr>
                  ) : (
                    captureRequests.map((req, idx) => {
                      const active = selectedRequest?.id === req.id;
                      const scheme = req.secure ? "https" : "http";
                      return (
                        <tr
                          key={req.id}
                          ref={(el) => {
                            captureRowRefs.current[idx] = el;
                          }}
                          tabIndex={0}
                          aria-selected={active}
                          data-selected={active ? "true" : undefined}
                          onClick={() => setSelectedReqId(req.id)}
                          onKeyDown={(e) => {
                            if (e.key === "Enter" || e.key === " ") {
                              e.preventDefault();
                              setSelectedReqId(req.id);
                            } else if (e.key === "ArrowDown") {
                              e.preventDefault();
                              const nextIdx = Math.min(captureRequests.length - 1, idx + 1);
                              const nextReq = captureRequests[nextIdx];
                              if (nextReq) {
                                setSelectedReqId(nextReq.id);
                                captureRowRefs.current[nextIdx]?.focus();
                              }
                            } else if (e.key === "ArrowUp") {
                              e.preventDefault();
                              const prevIdx = Math.max(0, idx - 1);
                              const prevReq = captureRequests[prevIdx];
                              if (prevReq) {
                                setSelectedReqId(prevReq.id);
                                captureRowRefs.current[prevIdx]?.focus();
                              }
                            }
                          }}
                          className="cursor-pointer focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-inset focus-visible:ring-ring"
                        >
                          <td className="px-3 py-1.5 tabular-nums text-muted-foreground">
                            {idx + 1}
                          </td>
                          <td className="px-3 py-1.5 font-mono tabular-nums">
                            {scheme}://{req.host}:{req.port}
                          </td>
                          <td className="px-3 py-1.5 font-mono font-semibold">{req.method}</td>
                          <td className="px-3 py-1.5 font-mono truncate max-w-md">{req.url}</td>
                        </tr>
                      );
                    })
                  )}
                </tbody>
              </table>
            </div>
          </RuleListSection>

          <div className="px-5 py-4 flex flex-col gap-4 max-w-5xl">
            <div className="flex flex-col gap-3">
              <div className="flex flex-wrap items-center justify-between gap-2">
                <div>
                  <h3 className="text-xs font-semibold text-foreground">
                    {t("sequencer.tokenLocationTitle")}
                  </h3>
                  <p className="text-xs text-muted-foreground mt-0.5">
                    {t("sequencer.tokenLocationDesc")}
                  </p>
                </div>
                <div className="flex items-center gap-2">
                  {selectedResponseRaw ? (
                    <Badge variant="secondary" className="tabular-nums">
                      Parsed: {parsedCookies.length}{" "}
                      {parsedCookies.length === 1 ? "cookie" : "cookies"},{" "}
                      {parsedFormFields.length}{" "}
                      {parsedFormFields.length === 1 ? "form field" : "form fields"}
                    </Badge>
                  ) : (
                    <Badge variant="outline">{t("sequencer.noSampleCached")}</Badge>
                  )}
                  <Button
                    variant="outline"
                    size="xs"
                    disabled={!selectedRequest || fetchingSample}
                    onClick={() => void fetchSampleResponse()}
                    title="Send the selected request once to inspect its Set-Cookie and form fields"
                  >
                    {fetchingSample ? (
                      <Loader2 className="h-3.5 w-3.5 animate-spin" />
                    ) : (
                      <RefreshCw className="h-3.5 w-3.5" />
                    )}
                    {t("sequencer.fetchSample")}
                  </Button>
                </div>
              </div>

              {/* 3-option token location rows: Cookie / Form field / Custom location */}
              <div className="rounded-md border border-border bg-card divide-y divide-border/60 max-w-3xl">
                {/* 1. Cookie */}
                <div
                  onClick={() => setTokenSource("cookie")}
                  className={cn(
                    "flex flex-wrap items-center gap-3 px-3 py-2.5 cursor-pointer transition-colors",
                    tokenSource === "cookie" ? "bg-[var(--selection-bg)]" : "hover:bg-accent/40",
                  )}
                >
                  <div className="flex items-center gap-2 w-36 shrink-0">
                    <input
                      type="radio"
                      name="sequencer-token-source"
                      id="seq-src-cookie"
                      checked={tokenSource === "cookie"}
                      onChange={() => setTokenSource("cookie")}
                      className="accent-primary cursor-pointer"
                    />
                    <label
                      htmlFor="seq-src-cookie"
                      className="text-xs font-medium text-foreground cursor-pointer"
                    >
                      {t("sequencer.cookie")}:
                    </label>
                  </div>
                  <div
                    className="flex flex-1 min-w-[200px] items-center gap-2"
                    onClick={(e) => e.stopPropagation()}
                  >
                    <div className="w-64">
                      <Select
                        value={cookieSelectValue}
                        onValueChange={(v) => {
                          setTokenSource("cookie");
                          if (v === AUTO_COOKIE_SENTINEL) {
                            setCookieCustomInput(false);
                            setCookieName("");
                          } else if (v === CUSTOM_SENTINEL) {
                            setCookieCustomInput(true);
                          } else {
                            setCookieCustomInput(false);
                            setCookieName(v);
                          }
                        }}
                      >
                        <SelectTrigger aria-label="Select Set-Cookie name">
                          <SelectValue placeholder="Choose cookie..." />
                        </SelectTrigger>
                        <SelectContent>
                          <SelectItem value={AUTO_COOKIE_SENTINEL}>
                            First Set-Cookie (auto)
                          </SelectItem>
                          {parsedCookies.map((c) => (
                            <SelectItem key={c.name} value={c.name}>
                              {c.name}
                              {c.sampleValue
                                ? ` (${c.sampleValue.slice(0, 18)}${c.sampleValue.length > 18 ? "..." : ""})`
                                : ""}
                            </SelectItem>
                          ))}
                          <SelectItem value={CUSTOM_SENTINEL}>
                            Custom cookie name...
                          </SelectItem>
                        </SelectContent>
                      </Select>
                    </div>
                    {cookieSelectValue === CUSTOM_SENTINEL && (
                      <Input
                        value={cookieName}
                        onChange={(e) => {
                          setTokenSource("cookie");
                          setCookieName(e.target.value);
                        }}
                        placeholder="session"
                        aria-label="Custom cookie name"
                        className="font-mono max-w-[180px]"
                      />
                    )}
                  </div>
                </div>

                {/* 2. Form field */}
                <div
                  onClick={() => setTokenSource("form")}
                  className={cn(
                    "flex flex-wrap items-center gap-3 px-3 py-2.5 cursor-pointer transition-colors",
                    tokenSource === "form" ? "bg-[var(--selection-bg)]" : "hover:bg-accent/40",
                  )}
                >
                  <div className="flex items-center gap-2 w-36 shrink-0">
                    <input
                      type="radio"
                      name="sequencer-token-source"
                      id="seq-src-form"
                      checked={tokenSource === "form"}
                      onChange={() => setTokenSource("form")}
                      className="accent-primary cursor-pointer"
                    />
                    <label
                      htmlFor="seq-src-form"
                      className="text-xs font-medium text-foreground cursor-pointer"
                    >
                      {t("sequencer.formField")}:
                    </label>
                  </div>
                  <div
                    className="flex flex-1 min-w-[200px] items-center gap-2"
                    onClick={(e) => e.stopPropagation()}
                  >
                    <div className="w-64">
                      <Select
                        value={formSelectValue}
                        onValueChange={(v) => {
                          setTokenSource("form");
                          if (v === CUSTOM_SENTINEL) {
                            setFormCustomInput(true);
                          } else {
                            setFormCustomInput(false);
                            setFormFieldName(v);
                          }
                        }}
                      >
                        <SelectTrigger aria-label="Select HTML form field">
                          <SelectValue placeholder="Choose form field..." />
                        </SelectTrigger>
                        <SelectContent>
                          {parsedFormFields.map((f) => (
                            <SelectItem key={f.name} value={f.name}>
                              {f.name}
                              {f.sampleValue
                                ? ` (${f.sampleValue.slice(0, 18)}${f.sampleValue.length > 18 ? "..." : ""})`
                                : ""}
                            </SelectItem>
                          ))}
                          <SelectItem value={CUSTOM_SENTINEL}>
                            Custom form field...
                          </SelectItem>
                        </SelectContent>
                      </Select>
                    </div>
                    {formSelectValue === CUSTOM_SENTINEL && (
                      <Input
                        value={formFieldName}
                        onChange={(e) => {
                          setTokenSource("form");
                          setFormFieldName(e.target.value);
                        }}
                        placeholder="csrf_token"
                        aria-label="Custom form field name"
                        className="font-mono max-w-[180px]"
                      />
                    )}
                  </div>
                </div>

                {/* 3. Custom location */}
                <div
                  onClick={() => setTokenSource("custom")}
                  className={cn(
                    "flex flex-wrap items-center gap-3 px-3 py-2.5 cursor-pointer transition-colors",
                    tokenSource === "custom" ? "bg-[var(--selection-bg)]" : "hover:bg-accent/40",
                  )}
                >
                  <div className="flex items-center gap-2 w-36 shrink-0">
                    <input
                      type="radio"
                      name="sequencer-token-source"
                      id="seq-src-custom"
                      checked={tokenSource === "custom"}
                      onChange={() => setTokenSource("custom")}
                      className="accent-primary cursor-pointer"
                    />
                    <label
                      htmlFor="seq-src-custom"
                      className="text-xs font-medium text-foreground cursor-pointer"
                    >
                      {t("sequencer.customLocation")}:
                    </label>
                  </div>
                  <div
                    className="flex flex-1 min-w-[200px] flex-wrap items-center gap-2"
                    onClick={(e) => e.stopPropagation()}
                  >
                    <Button
                      variant="outline"
                      size="sm"
                      disabled={tokenSource !== "custom"}
                      onClick={openCustomConfigureModal}
                    >
                      <SlidersHorizontal className="h-3.5 w-3.5" /> {t("sequencer.configure")}
                    </Button>
                    <span className="text-xs text-muted-foreground truncate max-w-[320px]">
                      {describeCustomConfig(customConfig, customPattern)}
                    </span>
                  </div>
                </div>
              </div>

              <div className="flex flex-wrap items-end gap-3 pt-1">
                <div className="flex flex-col gap-1 w-40">
                  <label
                    htmlFor="seq-sample-count"
                    className="text-xs font-medium text-muted-foreground"
                  >
                    {t("sequencer.sampleCount")}
                  </label>
                  <Input
                    id="seq-sample-count"
                    type="number"
                    min={10}
                    max={200}
                    value={sampleCount}
                    onChange={(e) => setSampleCount(e.target.value)}
                    className="font-mono tabular-nums"
                  />
                </div>

                <Button
                  variant="default"
                  size="sm"
                  disabled={!selectedRequest || capturing}
                  onClick={runLiveCapture}
                >
                  {capturing ? (
                    <Loader2 className="h-3.5 w-3.5 animate-spin" />
                  ) : (
                    <Play className="h-3.5 w-3.5" />
                  )}
                  {capturing ? t("common.running") : t("sequencer.startCapture")}
                </Button>

                {capturing && selectedRequest && (
                  <span className="text-xs text-muted-foreground tabular-nums">
                    Issuing {sampleCount} requests to {selectedRequest.host}:{selectedRequest.port}...
                  </span>
                )}

                {captureSummary && !capturing && (
                  <div className="flex flex-wrap items-center gap-2 text-xs tabular-nums">
                    <Badge variant="secondary">
                      Captured: {captureSummary.captured} / {captureSummary.attempted}
                    </Badge>
                    {captureSummary.errors > 0 && (
                      <Badge variant="destructive">
                        Errors: {captureSummary.errors}
                      </Badge>
                    )}
                  </div>
                )}
              </div>

              {captureError && (
                <div
                  role="alert"
                  className="rounded-md border border-[var(--err-border)] bg-[var(--err-bg)] px-3 py-2 text-xs text-[var(--err-fg)] break-words"
                >
                  Capture failed: {captureError}
                </div>
              )}

              {captureSummary && captureSummary.samplePreview.length > 0 && (
                <div className="rounded-md border border-border bg-background/50 px-3 py-2 flex flex-col gap-1">
                  <span className="text-xs font-medium text-muted-foreground tabular-nums">
                    Sample extracted tokens (first {captureSummary.samplePreview.length})
                  </span>
                  <div className="flex flex-wrap gap-1.5">
                    {captureSummary.samplePreview.map((tok, idx) => (
                      <code
                        key={`${tok}-${idx}`}
                        className="rounded-sm border border-border bg-card px-1.5 py-0.5 font-mono text-xs text-foreground max-w-[240px] truncate"
                      >
                        {tok}
                      </code>
                    ))}
                  </div>
                </div>
              )}
            </div>

            {liveAnalysis && <EntropyReportCard analysis={liveAnalysis} />}
          </div>
        </div>
      ) : (
        <div className="flex-1 overflow-y-auto">
          <div className="flex flex-col gap-4 p-5 max-w-5xl">
            <div className="flex items-center justify-between gap-2">
              <div>
                <h3 className="text-xs font-semibold text-foreground">
                  {t("sequencer.manualLoad")}
                </h3>
                <p className="text-xs text-muted-foreground">
                  Paste one token per line to run Shannon entropy and FIPS 140-2 randomness analysis.
                </p>
              </div>
              <Badge variant="secondary" className="tabular-nums">
                {t("common.itemsCount", { count: manualTokens.length })}
              </Badge>
            </div>

            <textarea
              value={manualText}
              onChange={(e) => setManualText(e.target.value)}
              placeholder="Paste session tokens here, one per line..."
              spellCheck={false}
              aria-label={t("sequencer.manualLoad")}
              className="h-48 w-full rounded-md border border-input bg-card p-3 font-mono text-xs text-foreground placeholder:text-muted-foreground focus:outline-none focus:ring-2 focus:ring-ring"
            />

            <div className="flex flex-wrap items-center gap-2">
              <Button
                variant="default"
                size="sm"
                disabled={manualTokens.length === 0 || analyzingManual}
                onClick={runManualAnalysis}
              >
                {analyzingManual ? (
                  <Loader2 className="h-3.5 w-3.5 animate-spin" />
                ) : (
                  <Activity className="h-3.5 w-3.5" />
                )}
                {t("sequencer.analyzeNow")}
              </Button>
              <Button variant="outline" size="sm" onClick={pasteManualTokens}>
                <ClipboardPaste className="h-3.5 w-3.5" /> {t("common.paste")}
              </Button>
              <Button variant="outline" size="sm" onClick={loadSamples}>
                <Sparkles className="h-3.5 w-3.5" /> {t("common.load")}
              </Button>
              <Button
                variant="outline"
                size="sm"
                disabled={!manualText && !manualAnalysis}
                onClick={() => {
                  setManualText("");
                  setManualAnalysis(null);
                  setManualNotice(null);
                  setManualError(null);
                }}
              >
                <Trash2 className="h-3.5 w-3.5" /> {t("common.clear")}
              </Button>
              {manualError && (
                <span role="alert" className="text-xs text-[var(--err-fg)]">
                  {manualError}
                </span>
              )}
              {manualNotice && (
                <span role="status" className="text-xs text-muted-foreground">
                  {manualNotice}
                </span>
              )}
            </div>

            {manualAnalysis && <EntropyReportCard analysis={manualAnalysis} />}
          </div>
        </div>
      )}

      {/* Custom location: Configure modal */}
      <Dialog open={customModalOpen} onOpenChange={setCustomModalOpen}>
        <DialogContent className="max-w-3xl p-0 overflow-hidden">
          <div className="border-b border-border px-4 py-3">
            <DialogTitle>
              {t("sequencer.customLocation")}: {t("sequencer.configure")}
            </DialogTitle>
            <DialogDescription className="mt-1">
              Define start and end boundaries to extract a token from each captured response, with live match preview.
            </DialogDescription>
          </div>

          <div className="flex flex-col gap-4 p-4 max-h-[75vh] overflow-y-auto overscroll-contain">
            <div className="grid grid-cols-1 gap-4 sm:grid-cols-2 sm:divide-x sm:divide-border">
              {/* Start of token */}
              <div className="flex flex-col gap-2.5 sm:pr-4">
                <div className="text-xs font-semibold text-foreground">Start of token</div>
                <div className="flex flex-col gap-1">
                  <span className="text-xs text-muted-foreground">Start condition</span>
                  <Select
                    value={draftCustom.startMode}
                    onValueChange={(v) =>
                      setDraftCustom((prev) => ({
                        ...prev,
                        startMode: v as "after_expr" | "fixed_offset",
                      }))
                    }
                  >
                    <SelectTrigger aria-label="Token start condition">
                      <SelectValue />
                    </SelectTrigger>
                    <SelectContent>
                      <SelectItem value="after_expr">Start after expression</SelectItem>
                      <SelectItem value="fixed_offset">Start at fixed offset</SelectItem>
                    </SelectContent>
                  </Select>
                </div>

                {draftCustom.startMode === "after_expr" ? (
                  <div className="flex flex-col gap-1">
                    <label
                      htmlFor="seq-custom-start-expr"
                      className="text-xs text-muted-foreground"
                    >
                      Start expression
                    </label>
                    <Input
                      id="seq-custom-start-expr"
                      value={draftCustom.startExpr}
                      onChange={(e) =>
                        setDraftCustom((prev) => ({ ...prev, startExpr: e.target.value }))
                      }
                      placeholder='e.g. "token":" or session='
                      className="font-mono"
                    />
                  </div>
                ) : (
                  <div className="flex flex-col gap-1">
                    <label
                      htmlFor="seq-custom-start-offset"
                      className="text-xs text-muted-foreground"
                    >
                      Offset (characters from response start)
                    </label>
                    <Input
                      id="seq-custom-start-offset"
                      type="number"
                      min={0}
                      value={String(draftCustom.startOffset)}
                      onChange={(e) =>
                        setDraftCustom((prev) => ({
                          ...prev,
                          startOffset: Math.max(0, Number.parseInt(e.target.value, 10) || 0),
                        }))
                      }
                      className="font-mono tabular-nums"
                    />
                  </div>
                )}
              </div>

              {/* End of token */}
              <div className="flex flex-col gap-2.5 sm:pl-4">
                <div className="text-xs font-semibold text-foreground">End of token</div>
                <div className="flex flex-col gap-1">
                  <span className="text-xs text-muted-foreground">End condition</span>
                  <Select
                    value={draftCustom.endMode}
                    onValueChange={(v) =>
                      setDraftCustom((prev) => ({
                        ...prev,
                        endMode: v as "delimiter" | "fixed_length",
                      }))
                    }
                  >
                    <SelectTrigger aria-label="Token end condition">
                      <SelectValue />
                    </SelectTrigger>
                    <SelectContent>
                      <SelectItem value="delimiter">End at delimiter</SelectItem>
                      <SelectItem value="fixed_length">Fixed length</SelectItem>
                    </SelectContent>
                  </Select>
                </div>

                {draftCustom.endMode === "delimiter" ? (
                  <div className="flex flex-col gap-1">
                    <label
                      htmlFor="seq-custom-end-delim"
                      className="text-xs text-muted-foreground"
                    >
                      End delimiter
                    </label>
                    <Input
                      id="seq-custom-end-delim"
                      value={draftCustom.endDelimiter}
                      onChange={(e) =>
                        setDraftCustom((prev) => ({ ...prev, endDelimiter: e.target.value }))
                      }
                      placeholder='e.g. " or ; or \r\n'
                      className="font-mono"
                    />
                  </div>
                ) : (
                  <div className="flex flex-col gap-1">
                    <label
                      htmlFor="seq-custom-fixed-len"
                      className="text-xs text-muted-foreground"
                    >
                      Fixed length (characters)
                    </label>
                    <Input
                      id="seq-custom-fixed-len"
                      type="number"
                      min={1}
                      value={String(draftCustom.fixedLength)}
                      onChange={(e) =>
                        setDraftCustom((prev) => ({
                          ...prev,
                          fixedLength: Math.max(1, Number.parseInt(e.target.value, 10) || 1),
                        }))
                      }
                      className="font-mono tabular-nums"
                    />
                  </div>
                )}
              </div>
            </div>

            {/* Live extraction preview */}
            <div className="border-t border-border pt-3 flex flex-col gap-2">
              <div className="flex flex-wrap items-center justify-between gap-2">
                <span className="text-xs font-semibold text-foreground">
                  Live extraction preview
                </span>
                <div className="flex items-center gap-2">
                  {draftPreview ? (
                    <Badge variant="success" className="font-mono tabular-nums">
                      Matched ({draftPreview.value.length} chars)
                    </Badge>
                  ) : (
                    <Badge variant="warning">
                      No match
                    </Badge>
                  )}
                  {selectedRequest && (
                    <Button
                      variant="outline"
                      size="xs"
                      disabled={fetchingSample}
                      onClick={() => void fetchSampleResponse()}
                    >
                      {fetchingSample ? (
                        <Loader2 className="h-3 w-3 animate-spin" />
                      ) : (
                        <RefreshCw className="h-3 w-3" />
                      )}
                      Fetch response
                    </Button>
                  )}
                </div>
              </div>

              {draftPreview && (
                <div className="flex items-center gap-2 text-xs">
                  <span className="shrink-0 text-muted-foreground">Extracted token:</span>
                  <code className="rounded-sm border border-[var(--ok-border)] bg-[var(--ok-bg)] px-2 py-0.5 font-mono text-xs text-[var(--ok-fg)] break-all">
                    {draftPreview.value}
                  </code>
                </div>
              )}

              {selectedResponseRaw ? (
                <pre className="http-editor-text max-h-52 overflow-auto rounded-sm border border-border bg-background/60 p-3 whitespace-pre-wrap break-all text-foreground">
                  {draftPreview ? (
                    <>
                      {selectedResponseRaw.slice(0, draftPreview.start)}
                      <mark className="rounded-xs border border-[var(--ok-border)] bg-[var(--ok-bg)] text-[var(--ok-fg)] px-0.5">
                        {selectedResponseRaw.slice(draftPreview.start, draftPreview.end)}
                      </mark>
                      {selectedResponseRaw.slice(draftPreview.end)}
                    </>
                  ) : (
                    selectedResponseRaw
                  )}
                </pre>
              ) : (
                <div className="flex flex-col gap-2">
                  <p className="text-xs text-muted-foreground">
                    No captured response is cached for the selected request yet. Click Fetch response above or paste a sample HTTP response below to verify extraction.
                  </p>
                  <textarea
                    value={modalSampleOverride}
                    onChange={(e) => setModalSampleOverride(e.target.value)}
                    spellCheck={false}
                    placeholder='HTTP/1.1 200 OK&#10;Content-Type: application/json&#10;&#10;{"token":"a9f8c7d6e5b4"}'
                    aria-label="Sample response for custom location preview"
                    className="h-32 w-full rounded-sm border border-input bg-background p-2 font-mono text-xs text-foreground placeholder:text-muted-foreground focus:outline-none focus:ring-2 focus:ring-ring"
                  />
                </div>
              )}

              <div className="border-t border-border/60 pt-2 text-xs text-muted-foreground flex items-center justify-between gap-2">
                <span>Compiled capture regex:</span>
                <code className="font-mono text-foreground truncate max-w-[460px]">
                  {draftRegex || "(configure start condition)"}
                </code>
              </div>
            </div>

            <div className="flex items-center justify-end gap-2">
              <Button
                variant="outline"
                size="sm"
                onClick={() => setCustomModalOpen(false)}
              >
                {t("common.cancel")}
              </Button>
              <Button
                variant="default"
                size="sm"
                disabled={!draftRegex}
                onClick={applyCustomModal}
              >
                {t("common.apply")}
              </Button>
            </div>
          </div>
        </DialogContent>
      </Dialog>
    </div>
  );
}

interface CollaboratorViewProps {
  onOpenSettings?: (page: string) => void;
}

/** Rust Suite Collaborator (OAST out-of-band interactions backed by rustsuite_core::oast::Collaborator). */
export function CollaboratorView({ onOpenSettings }: CollaboratorViewProps) {
  const { t } = useI18n();
  const [statusDto, setStatusDto] = React.useState<OastStatusDto>({
    running: false,
    server: "https://oast.pro",
    status: "not started",
    correlationId: "",
    payloadHost: null,
  });
  const [currentPayload, setCurrentPayload] = React.useState("");
  const [interactions, setInteractions] = React.useState<OastInteractionDto[]>([]);
  const [selectedId, setSelectedId] = React.useState<number | null>(null);
  const [busy, setBusy] = React.useState(false);
  const [polling, setPolling] = React.useState(false);
  const [copied, setCopied] = React.useState(false);
  const [notice, setNotice] = React.useState<string | null>(null);
  const [errorMsg, setErrorMsg] = React.useState<string | null>(null);
  const collabRowRefs = React.useRef<Record<number, HTMLTableRowElement | null>>({});

  React.useEffect(() => {
    let alive = true;
    let stopInteraction = () => {};
    let stopStatus = () => {};

    void Promise.all([
      backend.collaboratorStatus(),
      backend.collaboratorInteractions(),
    ])
      .then(([st, list]) => {
        if (!alive) return;
        setStatusDto(st);
        if (st.payloadHost) setCurrentPayload(st.payloadHost);
        setInteractions(list);
        if (list.length > 0) setSelectedId(list[0].id);
      })
      .catch((err) => {
        if (alive) setErrorMsg(err instanceof Error ? err.message : String(err));
      });

    void listenEvent<OastInteractionDto>("oast-interaction", (item) => {
      if (!alive) return;
      setInteractions((prev) => {
        if (prev.some((existing) => existing.id === item.id)) return prev;
        return [item, ...prev];
      });
      setSelectedId((cur) => cur ?? item.id);
    }).then((fn) => {
      if (alive) stopInteraction = fn;
      else fn();
    });

    void listenEvent<OastStatusDto>("oast-status", (st) => {
      if (!alive) return;
      setStatusDto(st);
      if (st.payloadHost) setCurrentPayload(st.payloadHost);
    }).then((fn) => {
      if (alive) stopStatus = fn;
      else fn();
    });

    return () => {
      alive = false;
      stopInteraction();
      stopStatus();
    };
  }, []);

  const activeInteraction =
    interactions.find((it) => it.id === selectedId) ?? interactions[0] ?? null;

  const collabGridCols = React.useMemo<
    readonly DataGridColumnDef<
      "id" | "time" | "protocol" | "type" | "nonce" | "remoteIp" | "fullId"
    >[]
  >(
    () => [
      { id: "id", defaultWidth: 56, minWidth: 44 },
      { id: "time", defaultWidth: 112, minWidth: 72 },
      { id: "protocol", defaultWidth: 96, minWidth: 64 },
      { id: "type", defaultWidth: 96, minWidth: 64 },
      { id: "nonce", defaultWidth: 168, minWidth: 80 },
      { id: "remoteIp", defaultWidth: 156, minWidth: 90 },
      { id: "fullId", defaultWidth: 320, minWidth: 120 },
    ],
    [],
  );
  const collabGrid = useDataGridColumns(
    "collaborator.interactions",
    collabGridCols,
  );

  const handleStart = async () => {
    setBusy(true);
    setErrorMsg(null);
    setNotice(null);
    try {
      const next = await backend.collaboratorStart();
      setStatusDto(next);
      if (next.payloadHost) setCurrentPayload(next.payloadHost);
      const list = await backend.collaboratorInteractions();
      setInteractions(list);
      setNotice(t("collab.sessionStarted"));
    } catch (err) {
      setErrorMsg(err instanceof Error ? err.message : String(err));
    } finally {
      setBusy(false);
    }
  };

  const handleStop = async () => {
    setBusy(true);
    setErrorMsg(null);
    setNotice(null);
    try {
      const next = await backend.collaboratorStop();
      setStatusDto(next);
      setNotice(t("collab.sessionStopped"));
    } catch (err) {
      setErrorMsg(err instanceof Error ? err.message : String(err));
    } finally {
      setBusy(false);
    }
  };

  const handleCopyPayload = async () => {
    setErrorMsg(null);
    try {
      const host = await backend.collaboratorNewPayload();
      setCurrentPayload(host);
      void navigator.clipboard?.writeText(host);
      setCopied(true);
      setNotice(`Copied payload ${host}`);
      window.setTimeout(() => setCopied(false), 1500);
    } catch (err) {
      setErrorMsg(err instanceof Error ? err.message : String(err));
    }
  };

  const handlePoll = async () => {
    setPolling(true);
    setErrorMsg(null);
    try {
      await backend.collaboratorPoll();
      const list = await backend.collaboratorInteractions();
      setInteractions(list);
      if (list.length > 0 && selectedId == null) setSelectedId(list[0].id);
      setNotice(`Polled at ${new Date().toLocaleTimeString()} (${list.length} total)`);
    } catch (err) {
      setErrorMsg(err instanceof Error ? err.message : String(err));
    } finally {
      setPolling(false);
    }
  };

  const handleClear = async () => {
    setErrorMsg(null);
    try {
      await backend.collaboratorClear();
      setInteractions([]);
      setSelectedId(null);
      setNotice("Cleared interactions.");
    } catch (err) {
      setErrorMsg(err instanceof Error ? err.message : String(err));
    }
  };

  return (
    <div className="flex h-full flex-col overflow-hidden">
      {/* Unified 40px Collaborator ToolHeader matching all 10 workbench tools */}
      <ToolHeader
        title={t("nav.collaborator")}
        badge={
          <Badge
            variant="outline"
            className="gap-1.5 rounded-full bg-background font-mono text-xs tabular-nums"
          >
            <span
              className={cn(
                "h-1.5 w-1.5 rounded-full",
                statusDto.running ? "bg-[var(--ok-fg)]" : "bg-muted-foreground",
              )}
            />
            {statusDto.running ? t("common.running") : t("common.stopped")}
          </Badge>
        }
        leftSlot={
          <div className="flex items-center gap-2 text-xs min-w-0">
            <span className="font-mono text-xs text-muted-foreground truncate">
              {statusDto.server}
            </span>
            {currentPayload && (
              <button
                type="button"
                onClick={() => {
                  void navigator.clipboard?.writeText(currentPayload);
                  setCopied(true);
                  setNotice(`Copied ${currentPayload}`);
                  window.setTimeout(() => setCopied(false), 1500);
                }}
                title="Click to copy active OAST payload"
                className="inline-flex items-center gap-1 rounded-sm border border-border bg-background px-2 py-0.5 font-mono text-xs text-foreground hover:bg-accent cursor-pointer max-w-[240px] truncate focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring"
              >
                <span className="truncate">{currentPayload}</span>
              </button>
            )}
          </div>
        }
        rightSlot={
          <div className="flex items-center gap-1.5">
            {statusDto.running ? (
              <Button variant="outline" size="xs" disabled={busy} onClick={handleStop}>
                {busy ? (
                  <Loader2 className="h-3.5 w-3.5 animate-spin" />
                ) : (
                  <Square className="h-3.5 w-3.5" />
                )}
                {t("collaborator.stop")}
              </Button>
            ) : (
              <Button
                variant={interactions.length === 0 ? "outline" : "default"}
                size="xs"
                disabled={busy}
                onClick={handleStart}
              >
                {busy ? (
                  <Loader2 className="h-3.5 w-3.5 animate-spin" />
                ) : (
                  <Play className="h-3.5 w-3.5" />
                )}
                {t("collaborator.start")}
              </Button>
            )}

            <Button
              variant="outline"
              size="xs"
              disabled={!statusDto.running}
              onClick={handleCopyPayload}
            >
              {copied ? (
                <Check className="h-3.5 w-3.5 text-[var(--ok-fg)]" />
              ) : (
                <Copy className="h-3.5 w-3.5" />
              )}
              {t("collaborator.copyPayload")}
            </Button>

            <Button
              variant="outline"
              size="xs"
              disabled={!statusDto.running || polling}
              onClick={handlePoll}
            >
              <RefreshCw className={cn("h-3.5 w-3.5", polling && "animate-spin")} />
              {t("collaborator.pollNow")}
            </Button>

            <Button
              variant="ghost"
              size="xs"
              disabled={interactions.length === 0}
              onClick={handleClear}
            >
              <Trash2 className="h-3.5 w-3.5" /> {t("common.clear")}
            </Button>
          </div>
        }
        onOpenSettings={
          onOpenSettings ? () => onOpenSettings("project.collaborator") : undefined
        }
        settingsLabel={t("settings.title")}
      />

      {errorMsg ? (
        <div
          role="alert"
          title={errorMsg}
          className="flex shrink-0 items-center justify-between border-b border-[var(--err-border)] bg-[var(--err-bg)] px-3 py-1.5 text-xs text-[var(--err-fg)]"
        >
          <span className="break-words">{errorMsg}</span>
        </div>
      ) : notice ? (
        <div
          role="status"
          title={notice}
          className="flex shrink-0 items-center justify-between border-b border-border bg-muted/40 px-3 py-1.5 text-xs text-muted-foreground"
        >
          <span className="break-words">{notice}</span>
        </div>
      ) : null}

      {interactions.length > 0 ? (
        <ResizablePanelGroup direction="vertical" className="flex-1 min-h-0">
          <ResizablePanel defaultSize={42} minSize={18}>
            <div className="h-full overflow-auto scroll-pt-8">
              <DataGridTable grid={collabGrid}>
                <thead>
                  <tr>
                    {collabGrid.visibleColumns.map((col, idx) => (
                      <DataGridTh
                        key={col.id}
                        grid={collabGrid}
                        col={col}
                        isLast={idx === collabGrid.visibleColumns.length - 1}
                      >
                        {col.id === "id"
                          ? "#"
                          : col.id === "time"
                            ? t("eventLog.time")
                            : col.id === "protocol"
                              ? t("target.protocol")
                              : col.id === "type"
                                ? t("common.type")
                                : col.id === "nonce"
                                  ? "Nonce"
                                  : col.id === "remoteIp"
                                    ? "Remote IP"
                                    : "Full ID"}
                      </DataGridTh>
                    ))}
                  </tr>
                </thead>
                <tbody>
                  {interactions.map((it, rowIdx) => {
                    const isSelected = activeInteraction?.id === it.id;
                    return (
                      <tr
                        key={it.id}
                        ref={(el) => {
                          collabRowRefs.current[rowIdx] = el;
                        }}
                        tabIndex={0}
                        aria-selected={isSelected}
                        data-selected={isSelected ? "true" : undefined}
                        onClick={() => setSelectedId(it.id)}
                        onKeyDown={(e) => {
                          if (e.key === "Enter" || e.key === " ") {
                            e.preventDefault();
                            setSelectedId(it.id);
                          } else if (e.key === "ArrowDown") {
                            e.preventDefault();
                            const nextIdx = Math.min(interactions.length - 1, rowIdx + 1);
                            const nextItem = interactions[nextIdx];
                            if (nextItem) {
                              setSelectedId(nextItem.id);
                              collabRowRefs.current[nextIdx]?.focus();
                            }
                          } else if (e.key === "ArrowUp") {
                            e.preventDefault();
                            const prevIdx = Math.max(0, rowIdx - 1);
                            const prevItem = interactions[prevIdx];
                            if (prevItem) {
                              setSelectedId(prevItem.id);
                              collabRowRefs.current[prevIdx]?.focus();
                            }
                          }
                        }}
                        className="cursor-pointer focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-inset focus-visible:ring-ring"
                      >
                      {collabGrid.visibleColumns.map((col) => {
                        switch (col.id) {
                          case "id":
                            return (
                              <td
                                key={col.id}
                                className="px-2.5 py-1.5 tabular-nums text-muted-foreground"
                              >
                                {it.id}
                              </td>
                            );
                          case "time":
                            return (
                              <td
                                key={col.id}
                                className="px-2.5 py-1.5 tabular-nums text-muted-foreground whitespace-nowrap"
                              >
                                {it.timestamp}
                              </td>
                            );
                          case "protocol":
                            return (
                              <td key={col.id} className="px-2.5 py-1.5">
                                <Badge variant="secondary" className="uppercase">
                                  {it.protocol}
                                </Badge>
                              </td>
                            );
                          case "type":
                            return (
                              <td
                                key={col.id}
                                className="px-2.5 py-1.5 font-mono text-muted-foreground truncate"
                              >
                                {it.queryType || "-"}
                              </td>
                            );
                          case "nonce":
                            return (
                              <td
                                key={col.id}
                                className="px-2.5 py-1.5 font-mono truncate"
                                title={it.nonce || "-"}
                              >
                                {it.nonce || "-"}
                              </td>
                            );
                          case "remoteIp":
                            return (
                              <td
                                key={col.id}
                                className="px-2.5 py-1.5 font-mono tabular-nums truncate"
                                title={it.remoteAddress}
                              >
                                {it.remoteAddress}
                              </td>
                            );
                          case "fullId":
                            return (
                              <td
                                key={col.id}
                                className="px-2.5 py-1.5 font-mono text-muted-foreground truncate"
                                title={it.fullId}
                              >
                                {it.fullId}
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

          <ResizablePanel defaultSize={58} minSize={24}>
            <MessagePair
              requestTitle={t("editor.request")}
              responseTitle={t("editor.response")}
              requestRaw={activeInteraction?.rawRequest ?? ""}
              responseRaw={activeInteraction?.rawResponse ?? ""}
            />
          </ResizablePanel>
        </ResizablePanelGroup>
      ) : (
        <div className="flex flex-1 flex-col items-center justify-center p-8">
          <div className="w-full max-w-md rounded-lg border border-border bg-card p-6 text-center flex flex-col items-center gap-4">
            <div className="flex h-11 w-11 items-center justify-center rounded-lg border border-border bg-secondary text-foreground">
              <Radio className="h-5 w-5" />
            </div>
            <div>
              <h2 className="text-sm font-semibold text-foreground">
                {t("collaborator.title")}
              </h2>
              <p className="mt-1 text-xs text-muted-foreground">
                {t("collaborator.emptyDesc")}
              </p>
            </div>

            <div className="w-full border-y border-border py-2.5 text-left text-xs flex flex-col gap-1.5">
              <div className="flex justify-between gap-2">
                <span className="text-muted-foreground">{t("common.status")}</span>
                <span className="font-mono text-foreground truncate">
                  {statusDto.running ? t("common.running") : t("common.stopped")}
                </span>
              </div>
              <div className="flex justify-between gap-2">
                <span className="text-muted-foreground">{t("target.host")}</span>
                <span className="font-mono text-foreground truncate">{statusDto.server}</span>
              </div>
              {currentPayload && (
                <div className="flex justify-between gap-2">
                  <span className="text-muted-foreground">{t("collaborator.activePayload")}</span>
                  <span className="font-mono text-foreground truncate">{currentPayload}</span>
                </div>
              )}
            </div>

            <div className="flex flex-wrap items-center justify-center gap-2">
              {!statusDto.running ? (
                <Button variant="default" size="sm" disabled={busy} onClick={handleStart}>
                  {busy ? (
                    <Loader2 className="h-3.5 w-3.5 animate-spin" />
                  ) : (
                    <Play className="h-3.5 w-3.5" />
                  )}
                  {t("collaborator.start")}
                </Button>
              ) : (
                <Button variant="default" size="sm" onClick={handleCopyPayload}>
                  <Copy className="h-3.5 w-3.5" /> {t("collaborator.copyPayload")}
                </Button>
              )}
            </div>
          </div>
        </div>
      )}
    </div>
  );
}
