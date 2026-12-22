import * as React from "react";
import { useI18n } from "@/lib/i18n";
import {
  ArrowDown,
  ArrowUp,
  ClipboardPaste,
  Plus,
  Trash2,
  Upload,
  X,
} from "lucide-react";
import { Button } from "@/components/ui/button";
import { Badge } from "@/components/ui/badge";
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
  Dialog,
  DialogContent,
  DialogDescription,
  DialogTitle,
} from "@/components/ui/dialog";
import {
  DEFAULT_GREP_EXPRESSIONS,
  DEFAULT_URL_ENCODE_CHARS,
  generateBitFlipSequence,
  generateCaseVariants,
  generateCharacterBlocks,
  generateCustomIterator,
  generateDateSequence,
  generateNumberSequence,
  generateSubstitutions,
  type IntruderGeneratorType,
} from "@/lib/intruder-generators";
import type {
  AutoPauseConfigDto,
  GrepExtractRuleDto,
  GrepMatchRuleDto,
  PayloadPresetDto,
  PayloadProcessingRuleDto,
  PayloadProcessingRuleType,
} from "@/bridge/types";

export interface IntruderTabExtendedConfig {
  payloadSets?: string[][];
  processingRules?: PayloadProcessingRuleDto[];
  urlEncodeEnabled?: boolean;
  urlEncodeChars?: string;
  delayMode?: "fixed" | "random" | "increment";
  delayRandomJitterMs?: number;
  delayIncrementMs?: number;
  autoThrottleEnabled?: boolean;
  throttle429?: boolean;
  throttle503?: boolean;
  throttleOtherCsv?: string;
  retries?: number;
  retryPauseMs?: number;
  makeBaseline?: boolean;
  updateContentLength?: boolean;
  setConnectionClose?: boolean;
  grepMatchEnabled?: boolean;
  grepMatchRules?: GrepMatchRuleDto[];
  grepMatchRegex?: boolean;
  grepMatchCase?: boolean;
  grepMatchExcludeHeaders?: boolean;
  grepExtractEnabled?: boolean;
  grepExtractRules?: GrepExtractRuleDto[];
  grepExtractMaxLen?: number;
  grepPayloads?: boolean;
  autoPause?: AutoPauseConfigDto;
  followRedirects?: "never" | "on_site" | "in_scope" | "always";
}

const PROCESSING_RULE_LABELS: Record<PayloadProcessingRuleType, string> = {
  add_prefix: "Add prefix",
  add_suffix: "Add suffix",
  match_replace: "Match/replace",
  substring: "Substring",
  reverse_substring: "Reverse substring",
  modify_case: "Modify case",
  encode: "Encode",
  decode: "Decode",
  hash: "Hash",
  add_raw: "Add raw payload",
  skip_regex: "Skip if matches regex",
  replace_placeholder: "Replace placeholder with base value",
};

function describeProcessingRule(rule: PayloadProcessingRuleDto): string {
  const label = PROCESSING_RULE_LABELS[rule.ruleType] ?? rule.ruleType;
  if (rule.ruleType === "add_raw") return label;
  if (rule.param1 && rule.param2) return `${label}: ${rule.param1} -> ${rule.param2}`;
  if (rule.param1) return `${label}: ${rule.param1}`;
  return label;
}

export function getNormalizedSets(
  attackType: "Sniper" | "Battering ram" | "Pitchfork" | "Cluster bomb",
  positionCount: number,
  primaryPayloads: string[],
  storedSets?: string[][],
): string[][] {
  const multiSet = attackType === "Pitchfork" || attackType === "Cluster bomb";
  const needed = multiSet ? Math.max(1, positionCount) : 1;
  const out: string[][] = [];
  for (let i = 0; i < needed; i += 1) {
    if (storedSets && storedSets[i]) out.push(storedSets[i]);
    else if (i === 0) out.push(primaryPayloads);
    else out.push([]);
  }
  return out;
}

interface PayloadsPanelProps {
  attackType: "Sniper" | "Battering ram" | "Pitchfork" | "Cluster bomb";
  positionCount: number;
  requestCount: number;
  payloads: string[];
  config: IntruderTabExtendedConfig;
  presets: PayloadPresetDto[];
  presetsLoading: boolean;
  onRequestLoadPresets: () => void;
  onUpdate: (patch: { payloads?: string[] } & Partial<IntruderTabExtendedConfig>) => void;
}

export function IntruderPayloadsPanel({
  attackType,
  positionCount,
  requestCount,
  payloads,
  config,
  presets,
  presetsLoading,
  onRequestLoadPresets,
  onUpdate,
}: PayloadsPanelProps) {
  const { t } = useI18n();
  const multiSet = attackType === "Pitchfork" || attackType === "Cluster bomb";
  const sets = React.useMemo(
    () => getNormalizedSets(attackType, positionCount, payloads, config.payloadSets),
    [attackType, positionCount, payloads, config.payloadSets],
  );
  const [selectedSetIdx, setSelectedSetIdx] = React.useState(0);
  const safeSetIdx = multiSet ? Math.min(selectedSetIdx, sets.length - 1) : 0;
  const activeItems = sets[safeSetIdx] ?? [];

  const [genType, setGenType] = React.useState<IntruderGeneratorType>("Simple list");
  const [newItem, setNewItem] = React.useState("");
  const [feedback, setFeedback] = React.useState<string | null>(null);
  const fileRef = React.useRef<HTMLInputElement | null>(null);

  // Generator controls
  const [numFrom, setNumFrom] = React.useState("1");
  const [numTo, setNumTo] = React.useState("50");
  const [numStep, setNumStep] = React.useState("1");
  const [numBase, setNumBase] = React.useState<"decimal" | "hex">("decimal");
  const [numMinDigits, setNumMinDigits] = React.useState("0");
  const [numRandomCount, setNumRandomCount] = React.useState("");

  const [dateFrom, setDateFrom] = React.useState("2026-01-01");
  const [dateTo, setDateTo] = React.useState("2026-01-31");
  const [dateStep, setDateStep] = React.useState("1");
  const [dateFormat, setDateFormat] = React.useState<"YYYY-MM-DD" | "DD/MM/YYYY" | "YYYYMMDD">(
    "YYYY-MM-DD",
  );

  const [nullCount, setNullCount] = React.useState("10");
  const [blockBase, setBlockBase] = React.useState("A");
  const [blockMin, setBlockMin] = React.useState("1");
  const [blockMax, setBlockMax] = React.useState("16");
  const [blockStep, setBlockStep] = React.useState("1");

  const [caseWords, setCaseWords] = React.useState("admin\nuser\nstatus");
  const [subWords, setSubWords] = React.useState("admin\ntest");
  const [subMap, setSubMap] = React.useState("a->4, e->3, o->0, i->1");
  const [iter1, setIter1] = React.useState("v1\nv2");
  const [iter2, setIter2] = React.useState("users\norders");
  const [iter3, setIter3] = React.useState("");
  const [iterSep, setIterSep] = React.useState("/");
  const [bitBase, setBitBase] = React.useState("token123");
  const [selectedPreset, setSelectedPreset] = React.useState("");

  // Processing rule modal state
  const [ruleModalOpen, setRuleModalOpen] = React.useState(false);
  const [ruleType, setRuleType] = React.useState<PayloadProcessingRuleType>("add_prefix");
  const [ruleParam1, setRuleParam1] = React.useState("");
  const [ruleParam2, setRuleParam2] = React.useState("");
  const [ruleRegex, setRuleRegex] = React.useState(false);
  const [ruleCase, setRuleCase] = React.useState(false);

  const rules = config.processingRules ?? [];
  const urlEncodeEnabled = config.urlEncodeEnabled ?? true;
  const urlEncodeChars = config.urlEncodeChars ?? DEFAULT_URL_ENCODE_CHARS;

  const commitActiveSet = (nextItems: string[]) => {
    const nextSets = sets.map((s, idx) => (idx === safeSetIdx ? nextItems : s));
    onUpdate({
      payloads: safeSetIdx === 0 ? nextItems : payloads,
      payloadSets: nextSets,
    });
  };

  React.useEffect(() => {
    if (genType === "Preset list" && presets.length === 0 && !presetsLoading) {
      onRequestLoadPresets();
    }
  }, [genType, presets.length, presetsLoading, onRequestLoadPresets]);

  React.useEffect(() => {
    if (!selectedPreset && presets.length > 0) {
      setSelectedPreset(presets[0].name);
    }
  }, [presets, selectedPreset]);

  const handlePaste = async () => {
    try {
      const txt = await navigator.clipboard.readText();
      const lines = txt
        .split(/\r?\n/)
        .map((l) => l.trim())
        .filter(Boolean);
      if (lines.length === 0) {
        setFeedback("Clipboard is empty.");
        return;
      }
      commitActiveSet([...activeItems, ...lines]);
      setFeedback(`Added ${lines.length} items from clipboard.`);
    } catch {
      setFeedback("Clipboard access unavailable.");
    }
  };

  const handleFileLoad = (e: React.ChangeEvent<HTMLInputElement>) => {
    const file = e.target.files?.[0];
    if (!file) return;
    void file.text().then((txt) => {
      const lines = txt
        .split(/\r?\n/)
        .map((l) => l.trim())
        .filter(Boolean);
      commitActiveSet([...activeItems, ...lines]);
      setFeedback(`Loaded ${lines.length} items from ${file.name}.`);
    });
    e.target.value = "";
  };

  const handleAddRule = () => {
    const next: PayloadProcessingRuleDto = {
      enabled: true,
      ruleType,
      param1: ruleParam1 || undefined,
      param2: ruleParam2 || undefined,
      isRegex: ruleRegex || undefined,
      caseSensitive: ruleCase || undefined,
    };
    onUpdate({ processingRules: [...rules, next] });
    setRuleModalOpen(false);
    setRuleParam1("");
    setRuleParam2("");
  };

  const moveRule = (idx: number, delta: number) => {
    const target = idx + delta;
    if (target < 0 || target >= rules.length) return;
    const copy = [...rules];
    const [item] = copy.splice(idx, 1);
    copy.splice(target, 0, item);
    onUpdate({ processingRules: copy });
  };

  return (
    <div className="flex flex-col gap-3 p-3 text-xs">
      <input
        ref={fileRef}
        type="file"
        accept=".txt,.csv,.lst,text/plain"
        onChange={handleFileLoad}
        className="hidden"
        tabIndex={-1}
        aria-hidden="true"
      />

      {/* Payload set selector */}
      <div className="grid grid-cols-[100px_1fr] items-center gap-2">
        <span className="text-muted-foreground">{t("intruder.payloadSet")}</span>
        {multiSet ? (
          <Select
            value={String(safeSetIdx)}
            onValueChange={(v) => setSelectedSetIdx(Number.parseInt(v, 10))}
          >
            <SelectTrigger aria-label="Payload position set">
              <SelectValue />
            </SelectTrigger>
            <SelectContent>
              {sets.map((s, idx) => (
                <SelectItem key={idx} value={String(idx)} className="tabular-nums">
                  Position {idx + 1} ({s.length} items)
                </SelectItem>
              ))}
            </SelectContent>
          </Select>
        ) : (
          <div className="flex h-7 items-center rounded-sm border border-border bg-muted/50 px-2 text-xs text-muted-foreground">
            {t("intruder.allPositions", { count: Math.max(0, positionCount) })}
          </div>
        )}
      </div>

      {/* Payload type selector */}
      <div className="grid grid-cols-[100px_1fr] items-center gap-2">
        <span className="text-muted-foreground">{t("intruder.payloadType")}</span>
        <Select
          value={genType}
          onValueChange={(v) => {
            setGenType(v as IntruderGeneratorType);
            setFeedback(null);
          }}
        >
          <SelectTrigger aria-label="Payload type">
            <SelectValue />
          </SelectTrigger>
          <SelectContent>
            <SelectItem value="Simple list">Simple list</SelectItem>
            <SelectItem value="Runtime file">Runtime file</SelectItem>
            <SelectItem value="Numbers">Numbers</SelectItem>
            <SelectItem value="Dates">Dates</SelectItem>
            <SelectItem value="Custom iterator">Custom iterator</SelectItem>
            <SelectItem value="Character blocks">Character blocks</SelectItem>
            <SelectItem value="Case modification">Case modification</SelectItem>
            <SelectItem value="Character substitution">Character substitution</SelectItem>
            <SelectItem value="Bit flipper">Bit flipper</SelectItem>
            <SelectItem value="Null items">Null payloads</SelectItem>
            <SelectItem value="Preset list">Built-in probe list</SelectItem>
          </SelectContent>
        </Select>
      </div>

      {/* Counts summary */}
      <div className="grid grid-cols-2 gap-2 rounded-sm border border-border bg-muted/40 p-2 text-xs tabular-nums">
        <div>
          <span className="text-muted-foreground">{t("intruder.payloadCount")} </span>
          <strong>{activeItems.length.toLocaleString()}</strong>
        </div>
        <div>
          <span className="text-muted-foreground">{t("intruder.requestCount")} </span>
          <strong>{requestCount.toLocaleString()}</strong>
        </div>
      </div>

      {/* Generator controls */}
      {(genType === "Simple list" || genType === "Runtime file") && (
        <div className="flex flex-col gap-2">
          <div className="flex gap-2">
            <Input
              value={newItem}
              onChange={(e) => setNewItem(e.target.value)}
              onKeyDown={(e) => {
                if (e.key === "Enter" && newItem.trim()) {
                  commitActiveSet([...activeItems, newItem.trim()]);
                  setNewItem("");
                }
              }}
              aria-label={t("intruder.enterItem")}
              placeholder={t("intruder.enterItem")}
            />
            <Button
              variant="outline"
              size="sm"
              onClick={() => {
                if (!newItem.trim()) return;
                commitActiveSet([...activeItems, newItem.trim()]);
                setNewItem("");
              }}
            >
              {t("common.add")}
            </Button>
          </div>
          <div className="flex flex-wrap gap-2">
            <Button variant="outline" size="xs" onClick={() => void handlePaste()}>
              <ClipboardPaste className="h-3 w-3" /> {t("intruder.paste")}
            </Button>
            <Button variant="outline" size="xs" onClick={() => fileRef.current?.click()}>
              <Upload className="h-3 w-3" /> {t("intruder.loadFile")}
            </Button>
            <Button
              variant="outline"
              size="xs"
              onClick={() => {
                const unique = Array.from(new Set(activeItems));
                const removed = activeItems.length - unique.length;
                commitActiveSet(unique);
                setFeedback(`Removed ${removed} duplicate entries.`);
              }}
            >
              {t("intruder.deduplicate")}
            </Button>
            <Button variant="outline" size="xs" onClick={() => commitActiveSet([])}>
              {t("common.clear")}
            </Button>
          </div>
        </div>
      )}

      {genType === "Numbers" && (
        <div className="flex flex-col gap-2 border-t border-border pt-2.5">
          <div className="grid grid-cols-3 gap-2">
            <label className="grid gap-1">
              <span className="text-muted-foreground">From</span>
              <Input type="number" value={numFrom} onChange={(e) => setNumFrom(e.target.value)} className="font-mono tabular-nums" />
            </label>
            <label className="grid gap-1">
              <span className="text-muted-foreground">To</span>
              <Input type="number" value={numTo} onChange={(e) => setNumTo(e.target.value)} className="font-mono tabular-nums" />
            </label>
            <label className="grid gap-1">
              <span className="text-muted-foreground">Step</span>
              <Input type="number" value={numStep} onChange={(e) => setNumStep(e.target.value)} className="font-mono tabular-nums" />
            </label>
          </div>
          <div className="grid grid-cols-3 gap-2">
            <label className="grid gap-1">
              <span className="text-muted-foreground">Base</span>
              <Select value={numBase} onValueChange={(v) => setNumBase(v as "decimal" | "hex")}>
                <SelectTrigger aria-label="Number base"><SelectValue /></SelectTrigger>
                <SelectContent>
                  <SelectItem value="decimal">Decimal</SelectItem>
                  <SelectItem value="hex">Hex</SelectItem>
                </SelectContent>
              </Select>
            </label>
            <label className="grid gap-1">
              <span className="text-muted-foreground">Min digits</span>
              <Input type="number" min={0} max={16} value={numMinDigits} onChange={(e) => setNumMinDigits(e.target.value)} className="font-mono tabular-nums" />
            </label>
            <label className="grid gap-1">
              <span className="text-muted-foreground">Random N</span>
              <Input type="number" min={0} placeholder="Seq" value={numRandomCount} onChange={(e) => setNumRandomCount(e.target.value)} className="font-mono tabular-nums" />
            </label>
          </div>
          <Button
            variant="secondary"
            size="sm"
            onClick={() => {
              const items = generateNumberSequence({
                from: Number.parseFloat(numFrom),
                to: Number.parseFloat(numTo),
                step: Number.parseFloat(numStep),
                base: numBase,
                minDigits: Number.parseInt(numMinDigits, 10) || 0,
                randomCount: numRandomCount ? Number.parseInt(numRandomCount, 10) : undefined,
              });
              commitActiveSet(items);
              setFeedback(`Generated ${items.length} numeric values.`);
            }}
          >
            Generate numbers
          </Button>
        </div>
      )}

      {genType === "Dates" && (
        <div className="flex flex-col gap-2 border-t border-border pt-2.5">
          <div className="grid grid-cols-2 gap-2">
            <label className="grid gap-1">
              <span className="text-muted-foreground">From</span>
              <Input value={dateFrom} onChange={(e) => setDateFrom(e.target.value)} className="font-mono tabular-nums" />
            </label>
            <label className="grid gap-1">
              <span className="text-muted-foreground">To</span>
              <Input value={dateTo} onChange={(e) => setDateTo(e.target.value)} className="font-mono tabular-nums" />
            </label>
          </div>
          <div className="grid grid-cols-2 gap-2">
            <label className="grid gap-1">
              <span className="text-muted-foreground">Step (days)</span>
              <Input type="number" min={1} value={dateStep} onChange={(e) => setDateStep(e.target.value)} className="font-mono tabular-nums" />
            </label>
            <label className="grid gap-1">
              <span className="text-muted-foreground">Format</span>
              <Select value={dateFormat} onValueChange={(v) => setDateFormat(v as typeof dateFormat)}>
                <SelectTrigger aria-label="Date format"><SelectValue /></SelectTrigger>
                <SelectContent>
                  <SelectItem value="YYYY-MM-DD">YYYY-MM-DD</SelectItem>
                  <SelectItem value="DD/MM/YYYY">DD/MM/YYYY</SelectItem>
                  <SelectItem value="YYYYMMDD">YYYYMMDD</SelectItem>
                </SelectContent>
              </Select>
            </label>
          </div>
          <Button
            variant="secondary"
            size="sm"
            onClick={() => {
              const items = generateDateSequence({
                fromIso: dateFrom,
                toIso: dateTo,
                stepDays: Number.parseInt(dateStep, 10) || 1,
                format: dateFormat,
              });
              commitActiveSet(items);
              setFeedback(`Generated ${items.length} dates.`);
            }}
          >
            Generate dates
          </Button>
        </div>
      )}

      {genType === "Null items" && (
        <div className="flex flex-col gap-2 border-t border-border pt-2.5">
          <label className="grid gap-1">
            <span className="text-muted-foreground">Generate fixed count of empty items</span>
            <Input type="number" min={1} max={2000} value={nullCount} onChange={(e) => setNullCount(e.target.value)} className="font-mono tabular-nums" />
          </label>
          <Button
            variant="secondary"
            size="sm"
            onClick={() => {
              const n = Math.min(2000, Math.max(1, Number.parseInt(nullCount, 10) || 1));
              commitActiveSet(Array.from({ length: n }, () => ""));
              setFeedback(`Generated ${n} null payloads.`);
            }}
          >
            Generate null payloads
          </Button>
        </div>
      )}

      {genType === "Character blocks" && (
        <div className="flex flex-col gap-2 border-t border-border pt-2.5">
          <label className="grid gap-1">
            <span className="text-muted-foreground">Base string</span>
            <Input value={blockBase} onChange={(e) => setBlockBase(e.target.value)} className="font-mono" />
          </label>
          <div className="grid grid-cols-3 gap-2">
            <label className="grid gap-1">
              <span className="text-muted-foreground">Min len</span>
              <Input type="number" min={1} value={blockMin} onChange={(e) => setBlockMin(e.target.value)} className="font-mono tabular-nums" />
            </label>
            <label className="grid gap-1">
              <span className="text-muted-foreground">Max len</span>
              <Input type="number" min={1} value={blockMax} onChange={(e) => setBlockMax(e.target.value)} className="font-mono tabular-nums" />
            </label>
            <label className="grid gap-1">
              <span className="text-muted-foreground">Step</span>
              <Input type="number" min={1} value={blockStep} onChange={(e) => setBlockStep(e.target.value)} className="font-mono tabular-nums" />
            </label>
          </div>
          <Button
            variant="secondary"
            size="sm"
            onClick={() => {
              const items = generateCharacterBlocks({
                baseString: blockBase,
                minLen: Number.parseInt(blockMin, 10) || 1,
                maxLen: Number.parseInt(blockMax, 10) || 16,
                step: Number.parseInt(blockStep, 10) || 1,
              });
              commitActiveSet(items);
              setFeedback(`Generated ${items.length} character blocks.`);
            }}
          >
            Generate blocks
          </Button>
        </div>
      )}

      {genType === "Case modification" && (
        <div className="flex flex-col gap-2 border-t border-border pt-2.5">
          <label className="grid gap-1">
            <span className="text-muted-foreground">Base words (one per line)</span>
            <textarea
              rows={3}
              value={caseWords}
              onChange={(e) => setCaseWords(e.target.value)}
              className="w-full rounded-sm border border-input bg-card p-2 font-mono text-xs focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring"
            />
          </label>
          <Button
            variant="secondary"
            size="sm"
            onClick={() => {
              const items = generateCaseVariants(caseWords.split(/\r?\n/));
              commitActiveSet(items);
              setFeedback(`Generated ${items.length} case variants.`);
            }}
          >
            Generate variants
          </Button>
        </div>
      )}

      {genType === "Character substitution" && (
        <div className="flex flex-col gap-2 border-t border-border pt-2.5">
          <label className="grid gap-1">
            <span className="text-muted-foreground">Base words (one per line)</span>
            <textarea
              rows={2}
              value={subWords}
              onChange={(e) => setSubWords(e.target.value)}
              className="w-full rounded-sm border border-input bg-card p-2 font-mono text-xs focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring"
            />
          </label>
          <label className="grid gap-1">
            <span className="text-muted-foreground">Substitutions (from-&gt;to, comma separated)</span>
            <Input value={subMap} onChange={(e) => setSubMap(e.target.value)} className="font-mono" />
          </label>
          <Button
            variant="secondary"
            size="sm"
            onClick={() => {
              const items = generateSubstitutions(subWords.split(/\r?\n/), subMap);
              commitActiveSet(items);
              setFeedback(`Generated ${items.length} substituted items.`);
            }}
          >
            Generate substitutions
          </Button>
        </div>
      )}

      {genType === "Custom iterator" && (
        <div className="flex flex-col gap-2 border-t border-border pt-2.5">
          <div className="grid grid-cols-2 gap-2">
            <label className="grid gap-1">
              <span className="text-muted-foreground">Position 1</span>
              <textarea rows={3} value={iter1} onChange={(e) => setIter1(e.target.value)} className="w-full rounded-sm border border-input bg-card p-1.5 font-mono text-xs focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring" />
            </label>
            <label className="grid gap-1">
              <span className="text-muted-foreground">Position 2</span>
              <textarea rows={3} value={iter2} onChange={(e) => setIter2(e.target.value)} className="w-full rounded-sm border border-input bg-card p-1.5 font-mono text-xs focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring" />
            </label>
          </div>
          <div className="grid grid-cols-2 gap-2">
            <label className="grid gap-1">
              <span className="text-muted-foreground">Position 3 (optional)</span>
              <Input value={iter3} onChange={(e) => setIter3(e.target.value)} placeholder="Comma or empty" className="font-mono" />
            </label>
            <label className="grid gap-1">
              <span className="text-muted-foreground">Separator</span>
              <Input value={iterSep} onChange={(e) => setIterSep(e.target.value)} className="font-mono" />
            </label>
          </div>
          <Button
            variant="secondary"
            size="sm"
            onClick={() => {
              const p1 = iter1.split(/\r?\n/).map((s) => s.trim()).filter(Boolean);
              const p2 = iter2.split(/\r?\n/).map((s) => s.trim()).filter(Boolean);
              const p3 = iter3.split(/[,\r\n]/).map((s) => s.trim()).filter(Boolean);
              const items = generateCustomIterator(p1, p2, p3, iterSep, iterSep);
              commitActiveSet(items);
              setFeedback(`Generated ${items.length} combined items.`);
            }}
          >
            Generate combinations
          </Button>
        </div>
      )}

      {genType === "Bit flipper" && (
        <div className="flex flex-col gap-2 border-t border-border pt-2.5">
          <label className="grid gap-1">
            <span className="text-muted-foreground">Base token</span>
            <Input value={bitBase} onChange={(e) => setBitBase(e.target.value)} className="font-mono" />
          </label>
          <Button
            variant="secondary"
            size="sm"
            onClick={() => {
              const items = generateBitFlipSequence(bitBase);
              commitActiveSet(items);
              setFeedback(`Generated ${items.length} single-bit mutations.`);
            }}
          >
            Generate bit flips
          </Button>
        </div>
      )}

      {genType === "Preset list" && (
        <div className="flex flex-col gap-2 border-t border-border pt-2.5">
          <Select value={selectedPreset} onValueChange={setSelectedPreset} disabled={presetsLoading}>
            <SelectTrigger aria-label="Built-in probe list">
              <SelectValue placeholder={presetsLoading ? t("common.loading") : "Select list"} />
            </SelectTrigger>
            <SelectContent>
              {presets.map((p) => (
                <SelectItem key={p.name} value={p.name} className="tabular-nums">
                  {p.name} ({p.items.length})
                </SelectItem>
              ))}
            </SelectContent>
          </Select>
          <div className="flex gap-2">
            <Button
              variant="secondary"
              size="sm"
              disabled={presets.length === 0}
              onClick={() => {
                const p = presets.find((x) => x.name === selectedPreset) ?? presets[0];
                if (!p) return;
                commitActiveSet([...p.items]);
                setFeedback(`Loaded ${p.items.length} items from ${p.name}.`);
              }}
            >
              {t("common.load")}
            </Button>
            <Button
              variant="outline"
              size="sm"
              disabled={presets.length === 0}
              onClick={() => {
                const p = presets.find((x) => x.name === selectedPreset) ?? presets[0];
                if (!p) return;
                commitActiveSet([...activeItems, ...p.items]);
                setFeedback(`Appended ${p.items.length} items from ${p.name}.`);
              }}
            >
              Append
            </Button>
          </div>
        </div>
      )}

      {feedback && (
        <p role="status" className="text-xs text-muted-foreground">
          {feedback}
        </p>
      )}

      {/* Active payload items list */}
      <div className="max-h-44 overflow-y-auto rounded-sm border border-border bg-card divide-y divide-border/50 font-mono text-xs">
        {activeItems.length === 0 ? (
          <div className="p-3 text-center font-sans text-muted-foreground">{t("common.noItems")}</div>
        ) : (
          activeItems.slice(0, 200).map((item, idx) => (
            <div key={`${item}-${idx}`} className="flex items-center justify-between gap-2 px-2 py-0.5">
              <span className="truncate" title={item}>
                {item === "" ? "(empty)" : item}
              </span>
              <Button
                variant="ghost"
                size="icon-xs"
                aria-label={t("common.removeIndex", { number: idx + 1 })}
                onClick={() => commitActiveSet(activeItems.filter((_, i) => i !== idx))}
              >
                <X className="h-3 w-3" />
              </Button>
            </div>
          ))
        )}
        {activeItems.length > 200 && (
          <div className="px-2 py-1 text-center font-sans text-muted-foreground tabular-nums">
            Showing first 200 of {activeItems.length.toLocaleString()} items
          </div>
        )}
      </div>

      {/* Payload processing */}
      <div className="flex flex-col gap-2 border-t border-border pt-3">
        <div className="flex items-center justify-between">
          <span className="font-semibold text-foreground">{t("intruder.payloadProcessing")}</span>
          <Button variant="outline" size="xs" onClick={() => setRuleModalOpen(true)}>
            <Plus className="h-3 w-3" /> {t("intruder.addRule")}
          </Button>
        </div>
        <div className="rounded-sm border border-border bg-card divide-y divide-border/50">
          {rules.length === 0 ? (
            <div className="p-2 text-center text-muted-foreground">{t("intruder.noProcessingRules")}</div>
          ) : (
            rules.map((r, idx) => (
              <div key={idx} className="flex items-center gap-2 px-2 py-1">
                <Switch
                  checked={r.enabled}
                  aria-label={t("intruder.toggleRule", { name: describeProcessingRule(r) })}
                  onCheckedChange={(v) =>
                    onUpdate({
                      processingRules: rules.map((it, i) => (i === idx ? { ...it, enabled: v } : it)),
                    })
                  }
                />
                <span className="flex-1 truncate font-mono text-xs" title={describeProcessingRule(r)}>
                  {describeProcessingRule(r)}
                </span>
                <Button variant="ghost" size="icon-xs" aria-label="Move rule up" onClick={() => moveRule(idx, -1)}>
                  <ArrowUp className="h-3 w-3" />
                </Button>
                <Button variant="ghost" size="icon-xs" aria-label="Move rule down" onClick={() => moveRule(idx, 1)}>
                  <ArrowDown className="h-3 w-3" />
                </Button>
                <Button
                  variant="ghost"
                  size="icon-xs"
                  aria-label="Remove rule"
                  onClick={() =>
                    onUpdate({ processingRules: rules.filter((_, i) => i !== idx) })
                  }
                >
                  <Trash2 className="h-3 w-3" />
                </Button>
              </div>
            ))
          )}
        </div>
      </div>

      {/* Payload encoding */}
      <div className="flex flex-col gap-2 border-t border-border pt-3">
        <span className="font-semibold text-foreground">{t("intruder.payloadEncoding")}</span>
        <label className="flex items-center justify-between gap-2 cursor-pointer">
          <span>{t("intruder.urlEncodeChars")}</span>
          <Switch
            checked={urlEncodeEnabled}
            aria-label={t("intruder.urlEncodeChars")}
            onCheckedChange={(v) => onUpdate({ urlEncodeEnabled: v })}
          />
        </label>
        <Input
          value={urlEncodeChars}
          disabled={!urlEncodeEnabled}
          onChange={(e) => onUpdate({ urlEncodeChars: e.target.value })}
          aria-label={t("intruder.urlEncodeChars")}
          className="font-mono"
        />
      </div>

      {/* Add Processing Rule Modal */}
      <Dialog open={ruleModalOpen} onOpenChange={setRuleModalOpen}>
        <DialogContent className="max-w-md p-5 gap-4">
          <div className="border-b border-border pb-3">
            <DialogTitle>{t("intruder.addRule")}</DialogTitle>
            <DialogDescription className="mt-1">
              Transform each payload sequentially before it is inserted into the request.
            </DialogDescription>
          </div>
          <div className="flex flex-col gap-3 py-2 text-xs">
            <label className="grid gap-1">
              <span className="font-medium text-muted-foreground">Rule type</span>
              <Select
                value={ruleType}
                onValueChange={(v) => {
                  const next = v as PayloadProcessingRuleType;
                  setRuleType(next);
                  if (next === "modify_case") setRuleParam1("lower");
                  else if (next === "encode") setRuleParam1("url_key");
                  else if (next === "decode") setRuleParam1("url");
                  else if (next === "hash") setRuleParam1("sha256");
                  else setRuleParam1("");
                  setRuleParam2("");
                }}
              >
                <SelectTrigger aria-label="Processing rule type">
                  <SelectValue />
                </SelectTrigger>
                <SelectContent>
                  {(Object.keys(PROCESSING_RULE_LABELS) as PayloadProcessingRuleType[]).map((k) => (
                    <SelectItem key={k} value={k}>
                      {PROCESSING_RULE_LABELS[k]}
                    </SelectItem>
                  ))}
                </SelectContent>
              </Select>
            </label>

            {ruleType === "modify_case" && (
              <Select value={ruleParam1 || "lower"} onValueChange={setRuleParam1}>
                <SelectTrigger aria-label="Case mode"><SelectValue /></SelectTrigger>
                <SelectContent>
                  <SelectItem value="lower">To lower case</SelectItem>
                  <SelectItem value="upper">To upper case</SelectItem>
                  <SelectItem value="proper">To proper name</SelectItem>
                  <SelectItem value="proper_if_lower">Proper if lower</SelectItem>
                  <SelectItem value="proper_if_upper">Proper if upper</SelectItem>
                </SelectContent>
              </Select>
            )}

            {ruleType === "encode" && (
              <Select value={ruleParam1 || "url_key"} onValueChange={setRuleParam1}>
                <SelectTrigger aria-label="Encode format"><SelectValue /></SelectTrigger>
                <SelectContent>
                  <SelectItem value="url_key">URL-encode key characters</SelectItem>
                  <SelectItem value="url_all">URL-encode all characters</SelectItem>
                  <SelectItem value="html_key">HTML-encode key characters</SelectItem>
                  <SelectItem value="html_all">HTML-encode all characters</SelectItem>
                  <SelectItem value="base64">Base64-encode</SelectItem>
                  <SelectItem value="ascii_hex">ASCII hex</SelectItem>
                </SelectContent>
              </Select>
            )}

            {ruleType === "decode" && (
              <Select value={ruleParam1 || "url"} onValueChange={setRuleParam1}>
                <SelectTrigger aria-label="Decode format"><SelectValue /></SelectTrigger>
                <SelectContent>
                  <SelectItem value="url">URL-decode</SelectItem>
                  <SelectItem value="html">HTML-decode</SelectItem>
                  <SelectItem value="base64">Base64-decode</SelectItem>
                  <SelectItem value="ascii_hex">ASCII hex</SelectItem>
                </SelectContent>
              </Select>
            )}

            {ruleType === "hash" && (
              <Select value={ruleParam1 || "sha256"} onValueChange={setRuleParam1}>
                <SelectTrigger aria-label="Hash algorithm"><SelectValue /></SelectTrigger>
                <SelectContent>
                  <SelectItem value="md5">MD5</SelectItem>
                  <SelectItem value="sha1">SHA-1</SelectItem>
                  <SelectItem value="sha256">SHA-256</SelectItem>
                  <SelectItem value="sha512">SHA-512</SelectItem>
                </SelectContent>
              </Select>
            )}

            {(ruleType === "add_prefix" ||
              ruleType === "add_suffix" ||
              ruleType === "skip_regex" ||
              ruleType === "replace_placeholder") && (
              <label className="grid gap-1">
                <span className="text-muted-foreground">
                  {ruleType === "skip_regex"
                    ? "Regular expression"
                    : ruleType === "replace_placeholder"
                      ? "Placeholder token (e.g. {base})"
                      : "Value"}
                </span>
                <Input value={ruleParam1} onChange={(e) => setRuleParam1(e.target.value)} className="font-mono" />
              </label>
            )}

            {(ruleType === "match_replace" ||
              ruleType === "substring" ||
              ruleType === "reverse_substring") && (
              <div className="grid grid-cols-2 gap-2">
                <label className="grid gap-1">
                  <span className="text-muted-foreground">
                    {ruleType === "match_replace" ? "Match" : "From offset"}
                  </span>
                  <Input value={ruleParam1} onChange={(e) => setRuleParam1(e.target.value)} className="font-mono" />
                </label>
                <label className="grid gap-1">
                  <span className="text-muted-foreground">
                    {ruleType === "match_replace" ? "Replace" : "Length"}
                  </span>
                  <Input value={ruleParam2} onChange={(e) => setRuleParam2(e.target.value)} className="font-mono" />
                </label>
              </div>
            )}

            {(ruleType === "match_replace" || ruleType === "skip_regex") && (
              <div className="flex items-center gap-4">
                {ruleType === "match_replace" && (
                  <label className="inline-flex items-center gap-2 cursor-pointer">
                    <Switch
                      checked={ruleRegex}
                      aria-label={t("filter.regex")}
                      onCheckedChange={setRuleRegex}
                    />
                    <span>{t("filter.regex")}</span>
                  </label>
                )}
                <label className="inline-flex items-center gap-2 cursor-pointer">
                  <Switch
                    checked={ruleCase}
                    aria-label={t("filter.caseSensitive")}
                    onCheckedChange={setRuleCase}
                  />
                  <span>{t("filter.caseSensitive")}</span>
                </label>
              </div>
            )}
          </div>
          <div className="flex justify-end gap-2 border-t border-border pt-3">
            <Button variant="outline" size="sm" onClick={() => setRuleModalOpen(false)}>
              {t("common.cancel")}
            </Button>
            <Button variant="default" size="sm" onClick={handleAddRule}>
              {t("intruder.addRule")}
            </Button>
          </div>
        </DialogContent>
      </Dialog>
    </div>
  );
}

interface ResourcePoolPanelProps {
  threads: number;
  delayMs: number;
  config: IntruderTabExtendedConfig;
  onUpdate: (patch: { threads?: number; delayMs?: number } & Partial<IntruderTabExtendedConfig>) => void;
}

export function IntruderResourcePoolPanel({
  threads,
  delayMs,
  config,
  onUpdate,
}: ResourcePoolPanelProps) {
  const { t } = useI18n();
  const delayMode = config.delayMode ?? "fixed";
  const jitterMs = config.delayRandomJitterMs ?? 0;
  const incrementMs = config.delayIncrementMs ?? 50;
  const autoThrottle = config.autoThrottleEnabled ?? false;
  const throttle429 = config.throttle429 ?? true;
  const throttle503 = config.throttle503 ?? false;
  const throttleOther = config.throttleOtherCsv ?? "";

  return (
    <div className="flex flex-col gap-3 p-3 text-xs">
      <div className="border-b border-border pb-2.5">
        <div className="flex items-center justify-between gap-2">
          <span className="font-semibold text-foreground">{t("intruder.resourcePool")}</span>
          <Badge variant="secondary" className="tabular-nums">
            {t("intruder.threadsCount", { count: threads })}
          </Badge>
        </div>
        <p className="mt-1 text-xs text-muted-foreground">
          Controls request concurrency, pacing, and automatic backoff on rate-limit responses.
        </p>
      </div>

      <label className="grid gap-1">
        <span className="font-medium text-foreground">Maximum concurrent requests (1 to 32)</span>
        <Input
          type="number"
          min={1}
          max={32}
          value={threads}
          onChange={(e) => {
            const n = Number.parseInt(e.target.value, 10);
            if (Number.isFinite(n)) onUpdate({ threads: Math.min(32, Math.max(1, n)) });
          }}
          className="font-mono tabular-nums"
        />
      </label>

      <div className="flex flex-col gap-2 border-t border-border pt-3">
        <label className="grid gap-1">
          <span className="font-medium text-foreground">Delay between requests (ms)</span>
          <Input
            type="number"
            min={0}
            max={10000}
            step={50}
            value={delayMs}
            onChange={(e) => {
              const n = Number.parseInt(e.target.value, 10);
              if (Number.isFinite(n)) onUpdate({ delayMs: Math.min(10000, Math.max(0, n)) });
            }}
            className="font-mono tabular-nums"
          />
        </label>

        <label className="grid gap-1">
          <span className="text-muted-foreground">Delay strategy</span>
          <Select value={delayMode} onValueChange={(v) => onUpdate({ delayMode: v as typeof delayMode })}>
            <SelectTrigger aria-label="Delay strategy"><SelectValue /></SelectTrigger>
            <SelectContent>
              <SelectItem value="fixed">Fixed delay</SelectItem>
              <SelectItem value="random">With random variations</SelectItem>
              <SelectItem value="increment">Increase delay in increments</SelectItem>
            </SelectContent>
          </Select>
        </label>

        {delayMode === "random" && (
          <label className="grid gap-1">
            <span className="text-muted-foreground">Random jitter (ms)</span>
            <Input
              type="number"
              min={0}
              max={5000}
              value={jitterMs}
              onChange={(e) =>
                onUpdate({ delayRandomJitterMs: Math.max(0, Number.parseInt(e.target.value, 10) || 0) })
              }
              className="font-mono tabular-nums"
            />
          </label>
        )}

        {delayMode === "increment" && (
          <label className="grid gap-1">
            <span className="text-muted-foreground">Increment per request (ms)</span>
            <Input
              type="number"
              min={0}
              max={2000}
              value={incrementMs}
              onChange={(e) =>
                onUpdate({ delayIncrementMs: Math.max(0, Number.parseInt(e.target.value, 10) || 0) })
              }
              className="font-mono tabular-nums"
            />
          </label>
        )}
      </div>

      <div className="flex flex-col gap-2 border-t border-border pt-3">
        <label className="flex items-center justify-between gap-2 cursor-pointer">
          <span className="font-semibold text-foreground">{t("intruder.autoThrottle")}</span>
          <Switch
            checked={autoThrottle}
            aria-label={t("intruder.autoThrottle")}
            onCheckedChange={(v) => onUpdate({ autoThrottleEnabled: v })}
          />
        </label>
        <div className="flex flex-col gap-2 pl-2">
          <label
            className={`flex items-center justify-between ${!autoThrottle ? "opacity-50 cursor-not-allowed" : "cursor-pointer"}`}
          >
            <span>429 Too Many Requests</span>
            <Switch
              disabled={!autoThrottle}
              checked={throttle429}
              aria-label="429 Too Many Requests"
              onCheckedChange={(v) => onUpdate({ throttle429: v })}
            />
          </label>
          <label
            className={`flex items-center justify-between ${!autoThrottle ? "opacity-50 cursor-not-allowed" : "cursor-pointer"}`}
          >
            <span>503 Service Unavailable</span>
            <Switch
              disabled={!autoThrottle}
              checked={throttle503}
              aria-label="503 Service Unavailable"
              onCheckedChange={(v) => onUpdate({ throttle503: v })}
            />
          </label>
          <label className="grid gap-1">
            <span className="text-muted-foreground">Other status codes (CSV, e.g. 504,505)</span>
            <Input
              disabled={!autoThrottle}
              value={throttleOther}
              onChange={(e) => onUpdate({ throttleOtherCsv: e.target.value })}
              placeholder="504,505"
              className="font-mono tabular-nums"
            />
          </label>
        </div>
      </div>
    </div>
  );
}

interface SettingsPanelProps {
  http2: boolean;
  config: IntruderTabExtendedConfig;
  onUpdate: (patch: { http2?: boolean } & Partial<IntruderTabExtendedConfig>) => void;
}

export function IntruderSettingsPanel({ http2, config, onUpdate }: SettingsPanelProps) {
  const { t } = useI18n();
  const [newGrepExpr, setNewGrepExpr] = React.useState("");
  const [extractModalOpen, setExtractModalOpen] = React.useState(false);
  const [extName, setExtName] = React.useState("");
  const [extStart, setExtStart] = React.useState("");
  const [extEnd, setExtEnd] = React.useState("");
  const [extRegex, setExtRegex] = React.useState("");

  const grepMatchEnabled = config.grepMatchEnabled ?? false;
  const grepMatchRules: GrepMatchRuleDto[] =
    config.grepMatchRules ??
    DEFAULT_GREP_EXPRESSIONS.map((pattern) => ({
      enabled: true,
      pattern,
      isRegex: false,
      caseSensitive: false,
      excludeHeaders: true,
    }));
  const grepMatchRegex = config.grepMatchRegex ?? false;
  const grepMatchCase = config.grepMatchCase ?? false;
  const grepMatchExcludeHeaders = config.grepMatchExcludeHeaders ?? true;

  const grepExtractEnabled = config.grepExtractEnabled ?? false;
  const grepExtractRules = config.grepExtractRules ?? [];
  const grepExtractMaxLen = config.grepExtractMaxLen ?? 100;

  const autoPause: AutoPauseConfigDto = config.autoPause ?? {
    enabled: false,
    pattern: "",
    isRegex: false,
    caseSensitive: false,
    pauseWhenMissing: false,
  };

  const addGrepExpr = () => {
    const p = newGrepExpr.trim();
    if (!p) return;
    onUpdate({
      grepMatchRules: [
        ...grepMatchRules,
        {
          enabled: true,
          pattern: p,
          isRegex: grepMatchRegex,
          caseSensitive: grepMatchCase,
          excludeHeaders: grepMatchExcludeHeaders,
        },
      ],
    });
    setNewGrepExpr("");
  };

  const addExtractRule = () => {
    const name = extName.trim() || `Extract ${grepExtractRules.length + 1}`;
    onUpdate({
      grepExtractRules: [
        ...grepExtractRules,
        {
          enabled: true,
          name,
          startDelim: extStart || undefined,
          endDelim: extEnd || undefined,
          regex: extRegex.trim() || undefined,
          maxLen: grepExtractMaxLen,
        },
      ],
    });
    setExtractModalOpen(false);
    setExtName("");
    setExtStart("");
    setExtEnd("");
    setExtRegex("");
  };

  return (
    <div className="flex flex-col gap-4 p-3 text-xs">
      {/* Request headers */}
      <div className="flex flex-col gap-2">
        <span className="font-semibold text-foreground">{t("inspector.requestHeaders")}</span>
        <label className="flex items-center justify-between gap-2 cursor-pointer">
          <span>{t("repeater.updateContentLength")}</span>
          <Switch
            checked={config.updateContentLength ?? true}
            aria-label={t("repeater.updateContentLength")}
            onCheckedChange={(v) => onUpdate({ updateContentLength: v })}
          />
        </label>
        <label className="flex items-center justify-between gap-2 cursor-pointer">
          <span>Set Connection: close header</span>
          <Switch
            checked={config.setConnectionClose ?? true}
            aria-label="Set Connection: close header"
            onCheckedChange={(v) => onUpdate({ setConnectionClose: v })}
          />
        </label>
        <label className="flex items-center justify-between gap-2 cursor-pointer">
          <span>Use {t("repeater.http2")} when supported</span>
          <Switch
            checked={http2}
            aria-label={t("repeater.http2")}
            onCheckedChange={(v) => onUpdate({ http2: v })}
          />
        </label>
      </div>

      {/* Error handling */}
      <div className="flex flex-col gap-2 border-t border-border pt-3">
        <span className="font-semibold text-foreground">Error handling</span>
        <div className="grid grid-cols-2 gap-2">
          <label className="grid gap-1">
            <span className="text-muted-foreground">Retries on failure</span>
            <Input
              type="number"
              min={0}
              max={10}
              value={config.retries ?? 3}
              onChange={(e) => onUpdate({ retries: Math.max(0, Number.parseInt(e.target.value, 10) || 0) })}
              className="font-mono tabular-nums"
            />
          </label>
          <label className="grid gap-1">
            <span className="text-muted-foreground">Pause before retry (ms)</span>
            <Input
              type="number"
              min={0}
              max={30000}
              value={config.retryPauseMs ?? 2000}
              onChange={(e) =>
                onUpdate({ retryPauseMs: Math.max(0, Number.parseInt(e.target.value, 10) || 0) })
              }
              className="font-mono tabular-nums"
            />
          </label>
        </div>
      </div>

      {/* Results & Baseline */}
      <div className="flex flex-col gap-2 border-t border-border pt-3">
        <span className="font-semibold text-foreground">{t("intruder.results")}</span>
        <label className="flex items-center justify-between gap-2 cursor-pointer">
          <span>Make unmodified baseline request (#0)</span>
          <Switch
            checked={config.makeBaseline ?? true}
            aria-label="Make unmodified baseline request (#0)"
            onCheckedChange={(v) => onUpdate({ makeBaseline: v })}
          />
        </label>
      </div>

      {/* Auto-pause */}
      <div className="flex flex-col gap-2 border-t border-border pt-3">
        <label className="flex items-center justify-between gap-2 cursor-pointer">
          <span className="font-semibold text-foreground">{t("intruder.autoPause")}</span>
          <Switch
            checked={autoPause.enabled}
            aria-label={t("intruder.autoPause")}
            onCheckedChange={(v) => onUpdate({ autoPause: { ...autoPause, enabled: v } })}
          />
        </label>
        <Input
          disabled={!autoPause.enabled}
          value={autoPause.pattern}
          onChange={(e) => onUpdate({ autoPause: { ...autoPause, pattern: e.target.value } })}
          aria-label={t("intruder.autoPause")}
          placeholder="Expression to monitor in responses"
          className="font-mono"
        />
        <div className="flex flex-wrap gap-3">
          <label
            className={`inline-flex items-center gap-2 ${!autoPause.enabled ? "opacity-50 cursor-not-allowed" : "cursor-pointer"}`}
          >
            <Switch
              disabled={!autoPause.enabled}
              checked={Boolean(autoPause.pauseWhenMissing)}
              aria-label="Pause when missing"
              onCheckedChange={(v) =>
                onUpdate({ autoPause: { ...autoPause, pauseWhenMissing: v } })
              }
            />
            <span>Pause when missing</span>
          </label>
          <label
            className={`inline-flex items-center gap-2 ${!autoPause.enabled ? "opacity-50 cursor-not-allowed" : "cursor-pointer"}`}
          >
            <Switch
              disabled={!autoPause.enabled}
              checked={Boolean(autoPause.isRegex)}
              aria-label={t("filter.regex")}
              onCheckedChange={(v) => onUpdate({ autoPause: { ...autoPause, isRegex: v } })}
            />
            <span>{t("filter.regex")}</span>
          </label>
        </div>
      </div>

      {/* Grep - Match */}
      <div className="flex flex-col gap-2 border-t border-border pt-3">
        <label className="flex items-center justify-between gap-2 cursor-pointer">
          <span className="font-semibold text-foreground">{t("intruder.grepMatch")}</span>
          <Switch
            checked={grepMatchEnabled}
            aria-label={t("intruder.grepMatch")}
            onCheckedChange={(v) => onUpdate({ grepMatchEnabled: v })}
          />
        </label>
        <div className="flex gap-2">
          <Input
            value={newGrepExpr}
            onChange={(e) => setNewGrepExpr(e.target.value)}
            onKeyDown={(e) => {
              if (e.key === "Enter") addGrepExpr();
            }}
            aria-label={t("intruder.grepMatch")}
            placeholder="Add expression to flag"
            className="font-mono"
          />
          <Button variant="outline" size="sm" onClick={addGrepExpr}>
            {t("common.add")}
          </Button>
        </div>
        <div className="max-h-36 overflow-y-auto overscroll-contain rounded-sm border border-border bg-card divide-y divide-border/50 font-mono text-xs">
          {grepMatchRules.map((r, idx) => (
            <div key={`${r.pattern}-${idx}`} className="flex items-center justify-between gap-2 px-2 py-0.5">
              <span className="truncate">{r.pattern}</span>
              <Button
                variant="ghost"
                size="icon-xs"
                aria-label={`Remove expression ${r.pattern}`}
                onClick={() =>
                  onUpdate({ grepMatchRules: grepMatchRules.filter((_, i) => i !== idx) })
                }
              >
                <X className="h-3 w-3" />
              </Button>
            </div>
          ))}
        </div>
        <div className="flex flex-wrap gap-3">
          <label
            className={`inline-flex items-center gap-2 ${!grepMatchEnabled ? "opacity-50 cursor-not-allowed" : "cursor-pointer"}`}
          >
            <Switch
              disabled={!grepMatchEnabled}
              checked={grepMatchRegex}
              aria-label={t("filter.regex")}
              onCheckedChange={(v) => onUpdate({ grepMatchRegex: v })}
            />
            <span>{t("filter.regex")}</span>
          </label>
          <label
            className={`inline-flex items-center gap-2 ${!grepMatchEnabled ? "opacity-50 cursor-not-allowed" : "cursor-pointer"}`}
          >
            <Switch
              disabled={!grepMatchEnabled}
              checked={grepMatchCase}
              aria-label={t("filter.caseSensitive")}
              onCheckedChange={(v) => onUpdate({ grepMatchCase: v })}
            />
            <span>{t("filter.caseSensitive")}</span>
          </label>
          <label
            className={`inline-flex items-center gap-2 ${!grepMatchEnabled ? "opacity-50 cursor-not-allowed" : "cursor-pointer"}`}
          >
            <Switch
              disabled={!grepMatchEnabled}
              checked={grepMatchExcludeHeaders}
              aria-label="Exclude headers"
              onCheckedChange={(v) => onUpdate({ grepMatchExcludeHeaders: v })}
            />
            <span>Exclude headers</span>
          </label>
        </div>
      </div>

      {/* Grep - Extract */}
      <div className="flex flex-col gap-2 border-t border-border pt-3">
        <div className="flex items-center justify-between">
          <label className="inline-flex items-center gap-2 cursor-pointer">
            <Switch
              checked={grepExtractEnabled}
              aria-label={t("intruder.grepExtract")}
              onCheckedChange={(v) => onUpdate({ grepExtractEnabled: v })}
            />
            <span className="font-semibold text-foreground">{t("intruder.grepExtract")}</span>
          </label>
          <Button variant="outline" size="xs" onClick={() => setExtractModalOpen(true)}>
            <Plus className="h-3 w-3" /> {t("common.add")}
          </Button>
        </div>
        <div className="rounded-sm border border-border bg-card divide-y divide-border/50">
          {grepExtractRules.length === 0 ? (
            <div className="p-2 text-center text-muted-foreground">No extract columns configured.</div>
          ) : (
            grepExtractRules.map((r, idx) => (
              <div key={`${r.name}-${idx}`} className="flex items-center justify-between gap-2 px-2 py-1">
                <div className="min-w-0">
                  <div className="font-medium truncate">{r.name}</div>
                  <div className="font-mono text-muted-foreground truncate">
                    {r.regex ? `/${r.regex}/` : `${r.startDelim ?? ""} ... ${r.endDelim ?? ""}`}
                  </div>
                </div>
                <Button
                  variant="ghost"
                  size="icon-xs"
                  aria-label={`Remove extract ${r.name}`}
                  onClick={() =>
                    onUpdate({ grepExtractRules: grepExtractRules.filter((_, i) => i !== idx) })
                  }
                >
                  <Trash2 className="h-3 w-3" />
                </Button>
              </div>
            ))
          )}
        </div>
        <label className="flex items-center justify-between gap-2">
          <span className="text-muted-foreground">Maximum capture length</span>
          <Input
            type="number"
            min={10}
            max={2000}
            value={grepExtractMaxLen}
            onChange={(e) =>
              onUpdate({ grepExtractMaxLen: Math.max(10, Number.parseInt(e.target.value, 10) || 100) })
            }
            className="w-24 font-mono tabular-nums"
          />
        </label>
      </div>

      {/* Grep - Payloads */}
      <div className="flex flex-col gap-2 border-t border-border pt-3">
        <span className="font-semibold text-foreground">{t("intruder.grepPayloads")}</span>
        <label className="flex items-center justify-between gap-2 cursor-pointer">
          <span>Search responses for submitted payloads</span>
          <Switch
            checked={config.grepPayloads ?? false}
            aria-label={t("intruder.grepPayloads")}
            onCheckedChange={(v) => onUpdate({ grepPayloads: v })}
          />
        </label>
      </div>

      {/* Redirections */}
      <div className="flex flex-col gap-2 border-t border-border pt-3">
        <span className="font-semibold text-foreground">{t("intruder.redirections")}</span>
        <Select
          value={config.followRedirects ?? "never"}
          onValueChange={(v) =>
            onUpdate({ followRedirects: v as IntruderTabExtendedConfig["followRedirects"] })
          }
        >
          <SelectTrigger aria-label={t("intruder.redirections")}><SelectValue /></SelectTrigger>
          <SelectContent>
            <SelectItem value="never">Never</SelectItem>
            <SelectItem value="on_site">On-site only</SelectItem>
            <SelectItem value="in_scope">In-scope only</SelectItem>
            <SelectItem value="always">Always</SelectItem>
          </SelectContent>
        </Select>
      </div>

      {/* Add Grep-Extract modal */}
      <Dialog open={extractModalOpen} onOpenChange={setExtractModalOpen}>
        <DialogContent className="max-w-md p-5 gap-4">
          <div className="border-b border-border pb-3">
            <DialogTitle>{t("intruder.addExtractColumn")}</DialogTitle>
            <DialogDescription className="mt-1">
              Extract a value from each attack response into a custom results table column using delimiters or a capture group regex.
            </DialogDescription>
          </div>
          <div className="flex flex-col gap-3 text-xs">
            <label className="grid gap-1">
              <span className="text-muted-foreground">Column name</span>
              <Input value={extName} onChange={(e) => setExtName(e.target.value)} placeholder="e.g. Title or Token" />
            </label>
            <div className="grid grid-cols-2 gap-2">
              <label className="grid gap-1">
                <span className="text-muted-foreground">Start after expression</span>
                <Input value={extStart} onChange={(e) => setExtStart(e.target.value)} placeholder="<title>" className="font-mono" />
              </label>
              <label className="grid gap-1">
                <span className="text-muted-foreground">End at delimiter</span>
                <Input value={extEnd} onChange={(e) => setExtEnd(e.target.value)} placeholder="</title>" className="font-mono" />
              </label>
            </div>
            <label className="grid gap-1">
              <span className="text-muted-foreground">Or regex capture group (overrides delimiters)</span>
              <Input value={extRegex} onChange={(e) => setExtRegex(e.target.value)} placeholder="token=([a-zA-Z0-9_-]+)" className="font-mono" />
            </label>
          </div>
          <div className="flex justify-end gap-2 border-t border-border pt-3">
            <Button variant="outline" size="sm" onClick={() => setExtractModalOpen(false)}>
              {t("common.cancel")}
            </Button>
            <Button variant="default" size="sm" onClick={addExtractRule}>
              {t("intruder.addExtractColumn")}
            </Button>
          </div>
        </DialogContent>
      </Dialog>
    </div>
  );
}
