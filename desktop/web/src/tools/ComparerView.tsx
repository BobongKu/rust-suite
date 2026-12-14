import * as React from "react";
import { ArrowLeftRight, ClipboardPaste, Plus, Trash2, X } from "lucide-react";
import { cn } from "@/lib/utils";
import { useI18n } from "@/lib/i18n";
import { splitHttp } from "@/lib/http";
import { usePreferences } from "@/lib/preferences";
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
import { ToolHeader } from "@/components/workbench/SubTabStrip";
import { backend } from "@/bridge/client";
import type { DiffBlockDto } from "@/bridge/types";

export interface ComparerItemModel {
  id: number;
  label: string;
  data: string;
}

interface ComparerViewProps {
  items: ComparerItemModel[];
  onAddItem: (label: string, data: string) => void;
  onRemoveItem: (id: number) => void;
  onClearItems: () => void;
}

type CompareMode = "words" | "bytes" | "semantic";
type SemanticRowKind = "equal" | "modified" | "added" | "deleted";

interface SemanticDiffRow {
  key: string;
  left: string;
  right: string;
  kind: SemanticRowKind;
}

interface SemanticDiffSection {
  id: string;
  title: string;
  rows: SemanticDiffRow[];
}

interface ParsedSemanticHttp {
  kind: "request" | "response" | "plain";
  startLineFields: Array<[string, string]>;
  queryParams: Array<[string, string]>;
  headers: Array<[string, string]>;
  cookies: Array<[string, string]>;
  bodyMode: "json" | "form" | "raw";
  bodyFields: Array<[string, string]>;
}

function flattenJsonEntries(
  val: unknown,
  prefix: string,
  out: Array<[string, string]>,
  depth = 0,
) {
  if (depth > 8) {
    out.push([prefix || "$", JSON.stringify(val)]);
    return;
  }
  if (val === null || typeof val !== "object") {
    out.push([prefix || "$", typeof val === "string" ? val : JSON.stringify(val)]);
    return;
  }
  if (Array.isArray(val)) {
    if (val.length === 0) {
      out.push([prefix || "$", "[]"]);
      return;
    }
    val.forEach((item, idx) => {
      const nextKey = prefix ? `${prefix}[${idx}]` : `[${idx}]`;
      if (item !== null && typeof item === "object") {
        flattenJsonEntries(item, nextKey, out, depth + 1);
      } else {
        out.push([nextKey, typeof item === "string" ? item : JSON.stringify(item)]);
      }
    });
    return;
  }
  const entries = Object.entries(val as Record<string, unknown>);
  if (entries.length === 0) {
    out.push([prefix || "$", "{}"]);
    return;
  }
  for (const [k, v] of entries) {
    const nextKey = prefix ? `${prefix}.${k}` : k;
    if (v !== null && typeof v === "object") {
      flattenJsonEntries(v, nextKey, out, depth + 1);
    } else {
      out.push([nextKey, typeof v === "string" ? v : JSON.stringify(v)]);
    }
  }
}

function parseSemanticHttp(raw: string): ParsedSemanticHttp {
  const { head, body } = splitHttp(raw || "");
  const headLines = head.split("\n").filter((l) => l.length > 0);
  const firstLine = (headLines[0] ?? "").trim();

  const startLineFields: Array<[string, string]> = [];
  const queryParams: Array<[string, string]> = [];
  const headers: Array<[string, string]> = [];
  const cookies: Array<[string, string]> = [];

  const reqMatch = firstLine.match(
    /^(GET|POST|PUT|PATCH|DELETE|HEAD|OPTIONS|CONNECT|TRACE)\s+(\S+)(?:\s+(HTTP\/\S+))?$/i,
  );
  const respMatch = firstLine.match(/^(HTTP\/\S+)\s+(\d{3})(?:\s+(.*))?$/i);

  let kind: "request" | "response" | "plain" = "plain";
  let effectiveBody = body;

  if (reqMatch) {
    kind = "request";
    const method = reqMatch[1].toUpperCase();
    const target = reqMatch[2];
    const version = reqMatch[3] || "";
    const qIdx = target.indexOf("?");
    const path = qIdx >= 0 ? target.slice(0, qIdx) : target;
    startLineFields.push(["Method", method]);
    startLineFields.push(["Path", path]);
    if (version) startLineFields.push(["Version", version]);

    if (qIdx >= 0) {
      const qs = target.slice(qIdx + 1);
      for (const pair of qs.split("&")) {
        if (!pair) continue;
        const eq = pair.indexOf("=");
        if (eq >= 0) {
          queryParams.push([pair.slice(0, eq), pair.slice(eq + 1)]);
        } else {
          queryParams.push([pair, ""]);
        }
      }
    }
  } else if (respMatch) {
    kind = "response";
    startLineFields.push(["Version", respMatch[1]]);
    startLineFields.push(["Status Code", respMatch[2]]);
    startLineFields.push(["Reason", (respMatch[3] ?? "").trim()]);
  } else {
    effectiveBody = raw || "";
  }

  if (kind !== "plain") {
    for (let i = 1; i < headLines.length; i++) {
      const line = headLines[i];
      const sep = line.indexOf(":");
      if (sep <= 0) continue;
      const name = line.slice(0, sep).trim();
      const val = line.slice(sep + 1).trim();
      headers.push([name, val]);

      const lower = name.toLowerCase();
      if (lower === "cookie") {
        for (const chunk of val.split(";")) {
          const eq = chunk.indexOf("=");
          if (eq > 0) {
            cookies.push([chunk.slice(0, eq).trim(), chunk.slice(eq + 1).trim()]);
          }
        }
      } else if (lower === "set-cookie") {
        const firstPart = val.split(";")[0] ?? "";
        const eq = firstPart.indexOf("=");
        if (eq > 0) {
          cookies.push([firstPart.slice(0, eq).trim(), firstPart.slice(eq + 1).trim()]);
        }
      }
    }
  }

  const bodyFields: Array<[string, string]> = [];
  let bodyMode: "json" | "form" | "raw" = "raw";
  const bodyTrim = effectiveBody.trim();

  if (
    (bodyTrim.startsWith("{") && bodyTrim.endsWith("}")) ||
    (bodyTrim.startsWith("[") && bodyTrim.endsWith("]"))
  ) {
    try {
      const parsed = JSON.parse(bodyTrim);
      bodyMode = "json";
      flattenJsonEntries(parsed, "", bodyFields);
    } catch {
      /* invalid JSON, fall back */
    }
  }

  if (bodyMode === "raw" && bodyTrim.length > 0 && bodyTrim.includes("=") && !bodyTrim.includes("\n")) {
    const pairs = bodyTrim.split("&");
    const valid = pairs.every((p) => p.includes("="));
    if (valid) {
      bodyMode = "form";
      for (const pair of pairs) {
        const eq = pair.indexOf("=");
        if (eq > 0) {
          bodyFields.push([pair.slice(0, eq), pair.slice(eq + 1)]);
        }
      }
    }
  }

  if (bodyMode === "raw" && effectiveBody.length > 0) {
    const byteLen = new TextEncoder().encode(effectiveBody).length;
    const lineCount = effectiveBody.split(/\r?\n/).length;
    bodyFields.push(["Body length", `${byteLen} bytes (${lineCount} lines)`]);
    bodyFields.push([
      "Body content",
      effectiveBody.length > 500 ? `${effectiveBody.slice(0, 500)}...` : effectiveBody,
    ]);
  }

  return {
    kind,
    startLineFields,
    queryParams,
    headers,
    cookies,
    bodyMode,
    bodyFields,
  };
}

function diffKeyValueLists(
  leftList: Array<[string, string]>,
  rightList: Array<[string, string]>,
  caseInsensitive: boolean,
): SemanticDiffRow[] {
  const indexList = (list: Array<[string, string]>) => {
    const counts = new Map<string, number>();
    const map = new Map<string, { displayKey: string; value: string }>();
    const order: string[] = [];
    for (const [k, v] of list) {
      const base = caseInsensitive ? k.toLowerCase() : k;
      const n = counts.get(base) ?? 0;
      counts.set(base, n + 1);
      const id = n === 0 ? base : `${base}#${n + 1}`;
      const displayKey = n === 0 ? k : `${k} [${n + 1}]`;
      map.set(id, { displayKey, value: v });
      order.push(id);
    }
    return { map, order };
  };

  const l = indexList(leftList);
  const r = indexList(rightList);
  const allIds: string[] = [];
  const seen = new Set<string>();
  for (const id of [...l.order, ...r.order]) {
    if (!seen.has(id)) {
      seen.add(id);
      allIds.push(id);
    }
  }

  return allIds.map((id) => {
    const lv = l.map.get(id);
    const rv = r.map.get(id);
    const displayKey = lv?.displayKey ?? rv?.displayKey ?? id;
    if (lv && !rv) {
      return { key: displayKey, left: lv.value, right: "", kind: "deleted" };
    }
    if (!lv && rv) {
      return { key: displayKey, left: "", right: rv.value, kind: "added" };
    }
    const leftVal = lv?.value ?? "";
    const rightVal = rv?.value ?? "";
    return {
      key: displayKey,
      left: leftVal,
      right: rightVal,
      kind: leftVal === rightVal ? "equal" : "modified",
    };
  });
}

function computeSemanticDiff(leftRaw: string, rightRaw: string): SemanticDiffSection[] {
  const left = parseSemanticHttp(leftRaw);
  const right = parseSemanticHttp(rightRaw);

  const sections: SemanticDiffSection[] = [];

  const startRows = diffKeyValueLists(left.startLineFields, right.startLineFields, false);
  if (startRows.length > 0) {
    const title =
      left.kind === "response" && right.kind === "response"
        ? "Status Line"
        : left.kind === "request" && right.kind === "request"
          ? "Request Line"
          : "Request Line / Status Line";
    sections.push({ id: "start-line", title, rows: startRows });
  }

  const queryRows = diffKeyValueLists(left.queryParams, right.queryParams, false);
  if (queryRows.length > 0) {
    sections.push({ id: "query", title: "Query Parameters", rows: queryRows });
  }

  const headerRows = diffKeyValueLists(left.headers, right.headers, true);
  if (headerRows.length > 0) {
    sections.push({ id: "headers", title: "Headers", rows: headerRows });
  }

  const cookieRows = diffKeyValueLists(left.cookies, right.cookies, false);
  if (cookieRows.length > 0) {
    sections.push({ id: "cookies", title: "Cookies", rows: cookieRows });
  }

  const bodyRows = diffKeyValueLists(left.bodyFields, right.bodyFields, false);
  if (bodyRows.length > 0) {
    const bodyTitle =
      left.bodyMode === "json" || right.bodyMode === "json"
        ? "Body / JSON Keys"
        : left.bodyMode === "form" || right.bodyMode === "form"
          ? "Body / Form Parameters"
          : "Body Summary";
    sections.push({ id: "body", title: bodyTitle, rows: bodyRows });
  }

  return sections;
}

/** Comparer workspace with Words / Bytes / Semantic HTTP Diff. */
export function ComparerView({
  items,
  onAddItem,
  onRemoveItem,
  onClearItems,
}: ComparerViewProps) {
  const { prefs, updatePrefs } = usePreferences();
  const { t } = useI18n();
  const [leftId, setLeftId] = React.useState<number | null>(items[0]?.id ?? null);
  const [rightId, setRightId] = React.useState<number | null>(items[1]?.id ?? null);
  const [blocks, setBlocks] = React.useState<DiffBlockDto[] | null>(null);
  const [diffMode, setDiffMode] = React.useState<CompareMode>("words");
  const [hasCompared, setHasCompared] = React.useState(false);
  const [showOnlyDiffs, setShowOnlyDiffs] = React.useState(false);
  const [syncScroll, setSyncScroll] = React.useState<boolean>(prefs.comparerSyncScroll);

  const [composerOpen, setComposerOpen] = React.useState(false);
  const [draftLabel, setDraftLabel] = React.useState("");
  const [draftData, setDraftData] = React.useState("");

  const leftPaneRef = React.useRef<HTMLDivElement | null>(null);
  const rightPaneRef = React.useRef<HTMLDivElement | null>(null);
  const scrollLockRef = React.useRef<"left" | "right" | null>(null);
  const scrollUnlockRafRef = React.useRef<number | null>(null);

  React.useEffect(() => {
    setSyncScroll(prefs.comparerSyncScroll);
  }, [prefs.comparerSyncScroll]);

  React.useEffect(() => {
    return () => {
      if (scrollUnlockRafRef.current !== null) {
        cancelAnimationFrame(scrollUnlockRafRef.current);
      }
    };
  }, []);

  const scheduleScrollUnlock = React.useCallback(() => {
    if (scrollUnlockRafRef.current !== null) {
      cancelAnimationFrame(scrollUnlockRafRef.current);
    }
    scrollUnlockRafRef.current = requestAnimationFrame(() => {
      scrollUnlockRafRef.current = requestAnimationFrame(() => {
        scrollLockRef.current = null;
        scrollUnlockRafRef.current = null;
      });
    });
  }, []);

  const handlePaneScroll = React.useCallback(
    (source: "left" | "right") => {
      if (!syncScroll) return;
      if (scrollLockRef.current !== null && scrollLockRef.current !== source) {
        return;
      }
      const from = source === "left" ? leftPaneRef.current : rightPaneRef.current;
      const to = source === "left" ? rightPaneRef.current : leftPaneRef.current;
      if (!from || !to) return;

      scrollLockRef.current = source;
      if (to.scrollTop !== from.scrollTop) {
        to.scrollTop = from.scrollTop;
      }
      if (to.scrollLeft !== from.scrollLeft) {
        to.scrollLeft = from.scrollLeft;
      }
      scheduleScrollUnlock();
    },
    [syncScroll, scheduleScrollUnlock],
  );

  const handleSyncScrollChange = (checked: boolean) => {
    setSyncScroll(checked);
    updatePrefs({ comparerSyncScroll: checked });
    if (checked && leftPaneRef.current && rightPaneRef.current) {
      scrollLockRef.current = "left";
      rightPaneRef.current.scrollTop = leftPaneRef.current.scrollTop;
      rightPaneRef.current.scrollLeft = leftPaneRef.current.scrollLeft;
      scheduleScrollUnlock();
    }
  };

  React.useEffect(() => {
    if (items.length === 0) {
      if (leftId !== null) setLeftId(null);
      if (rightId !== null) setRightId(null);
      if (blocks !== null) setBlocks(null);
      if (hasCompared) setHasCompared(false);
      return;
    }
    if (leftId == null || !items.some((i) => i.id === leftId)) {
      setLeftId(items[0].id);
    }
    if (rightId == null || !items.some((i) => i.id === rightId)) {
      setRightId(items[1]?.id ?? null);
    }
  }, [items, leftId, rightId, blocks, hasCompared]);

  const leftItem = React.useMemo(
    () => items.find((i) => i.id === leftId) ?? null,
    [items, leftId],
  );
  const rightItem = React.useMemo(
    () => items.find((i) => i.id === rightId) ?? null,
    [items, rightId],
  );

  const pasteFromClipboard = async () => {
    try {
      const txt = await navigator.clipboard.readText();
      if (txt) {
        onAddItem(`Pasted (${txt.length} B)`, txt);
      } else {
        setComposerOpen(true);
      }
    } catch {
      setComposerOpen(true);
    }
  };

  const runCompareWithIds = React.useCallback(
    async (aId: number | null, bId: number | null, mode: CompareMode) => {
      const a = items.find((i) => i.id === aId);
      const b = items.find((i) => i.id === bId);
      if (!a || !b) return;
      setDiffMode(mode);
      setHasCompared(true);
      if (mode === "semantic") {
        return;
      }
      const res = await backend.comparerDiff(a.data, b.data, mode === "words");
      setBlocks(res);
    },
    [items],
  );

  const handleSwap = () => {
    const nextLeft = rightId;
    const nextRight = leftId;
    setLeftId(nextLeft);
    setRightId(nextRight);
    if (hasCompared && diffMode !== "semantic") {
      void runCompareWithIds(nextLeft, nextRight, diffMode);
    }
  };

  const submitNewItem = (e: React.FormEvent) => {
    e.preventDefault();
    if (!draftData) return;
    const label = draftLabel.trim() || `Item ${items.length + 1}`;
    onAddItem(label, draftData);
    setDraftLabel("");
    setDraftData("");
    setComposerOpen(false);
  };

  const semanticSections = React.useMemo(() => {
    if (!hasCompared || diffMode !== "semantic" || !leftItem || !rightItem) return [];
    return computeSemanticDiff(leftItem.data, rightItem.data);
  }, [hasCompared, diffMode, leftItem, rightItem]);

  const semanticStats = React.useMemo(() => {
    let modified = 0;
    let added = 0;
    let deleted = 0;
    for (const sec of semanticSections) {
      for (const row of sec.rows) {
        if (row.kind === "modified") modified += 1;
        else if (row.kind === "added") added += 1;
        else if (row.kind === "deleted") deleted += 1;
      }
    }
    return { modified, added, deleted, total: modified + added + deleted };
  }, [semanticSections]);

  const composerDialog = (
    <Dialog open={composerOpen} onOpenChange={setComposerOpen}>
      <DialogContent className="max-w-xl p-0 overflow-hidden">
        <div className="border-b border-border px-4 py-3">
          <DialogTitle>New comparer item</DialogTitle>
          <DialogDescription className="mt-1">
            Type or paste an HTTP message, JSON payload, or arbitrary text to compare.
          </DialogDescription>
        </div>
        <form onSubmit={submitNewItem} className="flex flex-col gap-3 p-4">
          <div className="flex flex-col gap-1">
            <label
              htmlFor="comparer-item-label"
              className="text-xs font-medium text-muted-foreground"
            >
              Label (optional)
            </label>
            <Input
              id="comparer-item-label"
              value={draftLabel}
              onChange={(e) => setDraftLabel(e.target.value)}
              placeholder={`Item ${items.length + 1}`}
            />
          </div>
          <div className="flex flex-col gap-1">
            <label
              htmlFor="comparer-item-content"
              className="text-xs font-medium text-muted-foreground"
            >
              Content
            </label>
            <textarea
              id="comparer-item-content"
              autoFocus
              value={draftData}
              onChange={(e) => setDraftData(e.target.value)}
              spellCheck={false}
              placeholder="Paste or type raw text, HTTP request/response, or JSON..."
              className="h-48 w-full rounded-md border border-input bg-background p-2.5 font-mono text-xs text-foreground placeholder:text-muted-foreground focus:outline-none focus:ring-2 focus:ring-ring"
            />
          </div>
          <div className="flex items-center justify-end gap-2 pt-1">
            <Button
              type="button"
              variant="outline"
              size="sm"
              onClick={() => setComposerOpen(false)}
            >
              {t("common.cancel")}
            </Button>
            <Button type="submit" variant="default" size="sm" disabled={!draftData}>
              {t("common.add")}
            </Button>
          </div>
        </form>
      </DialogContent>
    </Dialog>
  );

  if (items.length === 0) {
    return (
      <>
        <div className="flex h-full flex-col overflow-hidden">
          <ToolHeader
            title={t("nav.comparer")}
            badge={
              <Badge variant="outline" className="rounded-full bg-background font-mono text-xs tabular-nums">
                0
              </Badge>
            }
            rightSlot={
              <>
                <Button variant="outline" size="xs" onClick={() => setComposerOpen(true)}>
                  <Plus className="h-3.5 w-3.5" /> {t("common.add")}
                </Button>
                <Button variant="outline" size="xs" onClick={pasteFromClipboard}>
                  <ClipboardPaste className="h-3.5 w-3.5" /> {t("comparer.paste")}
                </Button>
              </>
            }
          />
          <div className="flex flex-1 flex-col items-center justify-center gap-3 p-8 text-center">
            <div className="flex h-12 w-12 items-center justify-center rounded-xl border border-border bg-secondary text-foreground">
              <ArrowLeftRight className="h-5 w-5" />
            </div>
            <h2 className="text-sm font-semibold text-foreground">
              {t("nav.comparer")} ({t("common.empty")})
            </h2>
            <p className="max-w-md text-xs text-muted-foreground">
              {t("comparer.emptyDesc")}
            </p>
            <div className="flex flex-wrap items-center justify-center gap-2 pt-1">
              <Button variant="default" size="sm" onClick={() => setComposerOpen(true)}>
                <Plus className="h-3.5 w-3.5" /> {t("common.add")}
              </Button>
              <Button variant="outline" size="sm" onClick={pasteFromClipboard}>
                <ClipboardPaste className="h-3.5 w-3.5" /> {t("comparer.paste")}
              </Button>
              <Button
                variant="outline"
                size="sm"
                onClick={() => {
                  onAddItem(
                    "Request 1 (user)",
                    "POST /api/v2/transfer?dryRun=true&v=1 HTTP/2\r\nHost: api.openbank.test\r\nContent-Type: application/json\r\nCookie: session=abc123; theme=light\r\nX-Role: analyst\r\n\r\n{\"from\":\"acct_102\",\"amount\":100,\"role\":\"user\"}",
                  );
                  onAddItem(
                    "Request 2 (admin)",
                    "POST /api/v2/transfer?dryRun=false&audit=1 HTTP/2\r\nHost: api.openbank.test\r\nContent-Type: application/json\r\nCookie: session=xyz999; theme=light; debug=1\r\nX-Forwarded-For: 127.0.0.1\r\n\r\n{\"from\":\"acct_102\",\"amount\":250,\"role\":\"admin\",\"override\":true}",
                  );
                }}
              >
                {t("comparer.load")}
              </Button>
            </div>
          </div>
        </div>
        {composerDialog}
      </>
    );
  }

  const canCompare = items.length >= 2 && leftId != null && rightId != null;

  const modifiedCount =
    diffMode === "semantic"
      ? semanticStats.modified
      : blocks
        ? blocks.filter((b) => b.kind === "modified").length
        : 0;
  const deletedCount =
    diffMode === "semantic"
      ? semanticStats.deleted
      : blocks
        ? blocks.filter((b) => b.kind === "deleted").length
        : 0;
  const addedCount =
    diffMode === "semantic"
      ? semanticStats.added
      : blocks
        ? blocks.filter((b) => b.kind === "inserted").length
        : 0;
  const diffCount = modifiedCount + deletedCount + addedCount;

  const visibleSemanticSections = semanticSections
    .map((sec) => ({
      ...sec,
      rows: showOnlyDiffs ? sec.rows.filter((r) => r.kind !== "equal") : sec.rows,
    }))
    .filter((sec) => sec.rows.length > 0);

  return (
    <>
      <div className="flex h-full flex-col overflow-hidden">
        <ToolHeader
          title={t("nav.comparer")}
          badge={
            <Badge variant="outline" className="rounded-full bg-background font-mono text-xs tabular-nums">
              {items.length}
            </Badge>
          }
          leftSlot={
            <div
              role="tablist"
              aria-label={t("nav.comparer")}
              className="inline-flex items-center rounded-md border border-border/70 bg-secondary/80 p-0.5"
            >
              {(
                [
                  { id: "words", label: t("comparer.words") },
                  { id: "bytes", label: t("comparer.bytes") },
                  { id: "semantic", label: t("comparer.semantic") },
                ] as const
              ).map((tab) => {
                const selected = hasCompared && diffMode === tab.id;
                return (
                  <button
                    key={tab.id}
                    type="button"
                    role="tab"
                    aria-selected={selected}
                    disabled={!canCompare}
                    onClick={() => void runCompareWithIds(leftId, rightId, tab.id)}
                    className={cn(
                      "inline-flex h-5 items-center rounded-sm px-2.5 text-xs transition-colors cursor-pointer disabled:pointer-events-none disabled:opacity-45 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring",
                      selected
                        ? "bg-background font-semibold text-foreground shadow-2xs ring-1 ring-border/70"
                        : "font-medium text-muted-foreground hover:text-foreground",
                    )}
                  >
                    {tab.label}
                  </button>
                );
              })}
            </div>
          }
          rightSlot={
            <>
              <Button variant="outline" size="xs" onClick={() => setComposerOpen(true)}>
                <Plus className="h-3.5 w-3.5" /> {t("common.add")}
              </Button>
              <Button variant="outline" size="xs" onClick={pasteFromClipboard}>
                <ClipboardPaste className="h-3.5 w-3.5" /> {t("comparer.paste")}
              </Button>
              <Button
                variant="outline"
                size="xs"
                disabled={!canCompare}
                onClick={handleSwap}
              >
                <ArrowLeftRight className="h-3.5 w-3.5" /> Swap 1 &lt;-&gt; 2
              </Button>
              <Button
                variant="ghost"
                size="xs"
                onClick={() => {
                  onClearItems();
                  setBlocks(null);
                  setHasCompared(false);
                }}
              >
                <Trash2 className="h-3.5 w-3.5" /> {t("common.clear")}
              </Button>
            </>
          }
        />

        <div className="flex flex-1 flex-col gap-3 overflow-hidden p-3">
        <div className="grid grid-cols-1 gap-3 md:grid-cols-2 shrink-0">
          {(
            [
              { label: "Select item 1", sel: leftId, setSel: setLeftId },
              { label: "Select item 2", sel: rightId, setSel: setRightId },
            ] as const
          ).map((box) => (
            <div
              key={box.label}
              className="rounded-lg border border-border bg-card overflow-hidden"
            >
              <div className="border-b border-border bg-[var(--chrome)] px-3 py-1.5 text-xs font-semibold text-muted-foreground">
                {box.label}
              </div>
              <div className="max-h-36 overflow-y-auto divide-y divide-border/50">
                {items.map((it) => (
                  <div
                    key={it.id}
                    onClick={() => {
                      box.setSel(it.id);
                      if (hasCompared && diffMode !== "semantic") {
                        const nextL = box.label === "Select item 1" ? it.id : leftId;
                        const nextR = box.label === "Select item 2" ? it.id : rightId;
                        void runCompareWithIds(nextL, nextR, diffMode);
                      }
                    }}
                    className={cn(
                      "flex items-center justify-between gap-2 px-3 py-1 text-xs cursor-pointer",
                      box.sel === it.id
                        ? "bg-[var(--selection-bg)] text-[var(--selection-fg)] font-semibold"
                        : "hover:bg-accent/50",
                    )}
                  >
                    <div className="min-w-0 flex-1 flex items-center gap-1.5">
                      <span className="shrink-0 font-mono text-muted-foreground tabular-nums">
                        #{it.id}
                      </span>
                      <span className="shrink-0 font-medium text-foreground max-w-[140px] truncate">
                        {it.label}
                      </span>
                      <span className="font-mono text-muted-foreground truncate">
                        {it.data.replace(/\s+/g, " ").slice(0, 64)}
                      </span>
                    </div>
                    <Button
                      variant="ghost"
                      size="icon-xs"
                      aria-label={`Remove item ${it.id}`}
                      title="Remove item"
                      onClick={(e) => {
                        e.stopPropagation();
                        onRemoveItem(it.id);
                      }}
                    >
                      <X className="h-3 w-3" />
                    </Button>
                  </div>
                ))}
              </div>
            </div>
          ))}
        </div>

        {hasCompared && diffMode === "semantic" && leftItem && rightItem && (
          <div className="flex flex-1 flex-col min-h-0 rounded-md border border-border bg-card overflow-hidden">
            <div className="flex flex-wrap items-center justify-between gap-2 border-b border-border bg-muted/60 px-3 py-1.5 text-xs">
              <div className="flex items-center gap-3">
                <span className="font-semibold text-foreground">
                  {t("nav.comparer")} ({t("comparer.semantic")})
                </span>
                <label
                  htmlFor="comparer-only-diffs"
                  className="inline-flex items-center gap-1.5 text-xs text-muted-foreground cursor-pointer select-none"
                >
                  <Switch
                    id="comparer-only-diffs"
                    checked={showOnlyDiffs}
                    onCheckedChange={setShowOnlyDiffs}
                  />
                  <span>{t("comparer.onlyDifferences")}</span>
                </label>
              </div>
              <div className="flex flex-wrap items-center gap-1.5 tabular-nums">
                <Badge className="border-[var(--diff-mod-border)] bg-[var(--hl-orange)] text-[var(--warn-fg)]">
                  {t("comparer.modified")}: {modifiedCount}
                </Badge>
                <Badge className="border-[var(--diff-add-border)] bg-[var(--hl-green)] text-[var(--ok-fg)]">
                  {t("comparer.added")}: {addedCount}
                </Badge>
                <Badge className="border-[var(--diff-del-border)] bg-[var(--hl-red)] text-[var(--err-fg)]">
                  {t("comparer.deleted")}: {deletedCount}
                </Badge>
                <Badge variant="secondary">
                  {diffCount} {diffCount === 1 ? "difference" : "differences"}
                </Badge>
              </div>
            </div>

            <div className="flex-1 min-h-0 overflow-auto">
              {visibleSemanticSections.length === 0 ? (
                <div className="flex h-full flex-col items-center justify-center gap-1 p-6 text-center text-xs text-muted-foreground">
                  <span className="font-medium text-foreground">
                    {showOnlyDiffs && semanticSections.length > 0
                      ? "No structural differences found between Item 1 and Item 2."
                      : "No HTTP fields or structured body keys detected."}
                  </span>
                  <span>
                    {showOnlyDiffs
                      ? "Turn off Show only differences to inspect matching fields."
                      : "Switch to Words or Bytes mode for raw diffing."}
                  </span>
                </div>
              ) : (
                <table className="rs-grid table-fixed text-left text-xs">
                  <thead>
                    <tr>
                      <th className="w-[96px] px-3 py-1.5">{t("common.status")}</th>
                      <th className="w-[220px] px-3 py-1.5">{t("common.name")}</th>
                      <th className="px-3 py-1.5">
                        Item 1 ({leftItem.label})
                      </th>
                      <th className="px-3 py-1.5">
                        Item 2 ({rightItem.label})
                      </th>
                    </tr>
                  </thead>
                  <tbody>
                    {visibleSemanticSections.map((section) => {
                      const secDiffs = section.rows.filter((r) => r.kind !== "equal").length;
                      return (
                        <React.Fragment key={section.id}>
                          <tr className="border-y border-border bg-secondary/70">
                            <td
                              colSpan={4}
                              className="px-3 py-1.5 text-xs font-semibold text-foreground"
                            >
                              <div className="flex items-center justify-between gap-2">
                                <span>{section.title}</span>
                                <span className="font-normal text-muted-foreground tabular-nums">
                                  {section.rows.length}{" "}
                                  {section.rows.length === 1 ? "item" : "items"}
                                  {secDiffs > 0 ? ` (${secDiffs} changed)` : ""}
                                </span>
                              </div>
                            </td>
                          </tr>
                          {section.rows.map((row, idx) => (
                            <tr
                              key={`${section.id}-${row.key}-${idx}`}
                              className={cn(
                                "border-b border-border/50 align-top",
                                row.kind === "modified" &&
                                  "bg-[var(--hl-orange)] border-l-2 border-l-[var(--diff-mod-border)]",
                                row.kind === "added" &&
                                  "bg-[var(--hl-green)] border-l-2 border-l-[var(--diff-add-border)]",
                                row.kind === "deleted" &&
                                  "bg-[var(--hl-red)] border-l-2 border-l-[var(--diff-del-border)]",
                              )}
                            >
                              <td className="px-3 py-1.5">
                                {row.kind === "modified" && (
                                  <Badge className="border-[var(--diff-mod-border)] bg-card text-[var(--warn-fg)]">
                                    {t("comparer.modified")}
                                  </Badge>
                                )}
                                {row.kind === "added" && (
                                  <Badge className="border-[var(--diff-add-border)] bg-card text-[var(--ok-fg)]">
                                    {t("comparer.added")}
                                  </Badge>
                                )}
                                {row.kind === "deleted" && (
                                  <Badge className="border-[var(--diff-del-border)] bg-card text-[var(--err-fg)]">
                                    {t("comparer.deleted")}
                                  </Badge>
                                )}
                                {row.kind === "equal" && (
                                  <Badge variant="secondary">Same</Badge>
                                )}
                              </td>
                              <td className="px-3 py-1.5 font-mono font-medium text-foreground break-all">
                                {row.key}
                              </td>
                              <td className="px-3 py-1.5 font-mono text-foreground break-all whitespace-pre-wrap">
                                {row.left || (
                                  <span className="text-muted-foreground">(absent)</span>
                                )}
                              </td>
                              <td className="px-3 py-1.5 font-mono text-foreground break-all whitespace-pre-wrap">
                                {row.right || (
                                  <span className="text-muted-foreground">(absent)</span>
                                )}
                              </td>
                            </tr>
                          ))}
                        </React.Fragment>
                      );
                    })}
                  </tbody>
                </table>
              )}
            </div>
          </div>
        )}

        {hasCompared && diffMode !== "semantic" && blocks && (
          <div className="flex flex-1 flex-col min-h-0 rounded-md border border-border bg-card overflow-hidden">
            <div className="flex flex-wrap items-center justify-between gap-2 border-b border-border bg-muted/60 px-3 py-1.5 text-xs">
              <div className="flex items-center gap-3">
                <span className="font-semibold">
                  {t("nav.comparer")} ({diffMode === "words" ? t("comparer.words") : t("comparer.bytes")})
                </span>
                <label
                  htmlFor="comparer-sync-scroll"
                  className="inline-flex items-center gap-1.5 text-xs text-muted-foreground cursor-pointer select-none"
                >
                  <Switch
                    id="comparer-sync-scroll"
                    checked={syncScroll}
                    onCheckedChange={handleSyncScrollChange}
                  />
                  <span>{t("comparer.syncScroll")}</span>
                </label>
              </div>
              <div className="flex flex-wrap items-center gap-1.5 tabular-nums">
                <Badge className="border-[var(--diff-mod-border)] bg-[var(--hl-orange)] text-[var(--warn-fg)]">
                  {t("comparer.modified")}: {modifiedCount}
                </Badge>
                <Badge className="border-[var(--diff-del-border)] bg-[var(--hl-red)] text-[var(--err-fg)]">
                  {t("comparer.deleted")}: {deletedCount}
                </Badge>
                <Badge className="border-[var(--diff-add-border)] bg-[var(--hl-green)] text-[var(--ok-fg)]">
                  {t("comparer.added")}: {addedCount}
                </Badge>
                <Badge variant="secondary">
                  {diffCount} {diffCount === 1 ? "difference" : "differences"}
                </Badge>
              </div>
            </div>
            <div className="grid flex-1 min-h-0 grid-cols-2 divide-x divide-border overflow-hidden">
              <div
                ref={leftPaneRef}
                onScroll={() => handlePaneScroll("left")}
                className={cn(
                  "h-full min-h-0 min-w-0 overflow-auto p-3 http-editor-text",
                  prefs.editorWordWrap ? "whitespace-pre-wrap break-all" : "whitespace-pre",
                )}
              >
                {blocks.map((b, i) => (
                  <span
                    key={i}
                    className={cn(
                      b.kind === "modified" &&
                        "bg-[var(--hl-orange)] border-b border-[var(--diff-mod-border)] rounded-xs",
                      b.kind === "deleted" &&
                        "bg-[var(--hl-red)] border-b border-[var(--diff-del-border)] rounded-xs",
                    )}
                  >
                    {b.left}
                  </span>
                ))}
              </div>
              <div
                ref={rightPaneRef}
                onScroll={() => handlePaneScroll("right")}
                className={cn(
                  "h-full min-h-0 min-w-0 overflow-auto p-3 http-editor-text",
                  prefs.editorWordWrap ? "whitespace-pre-wrap break-all" : "whitespace-pre",
                )}
              >
                {blocks.map((b, i) => (
                  <span
                    key={i}
                    className={cn(
                      b.kind === "modified" &&
                        "bg-[var(--hl-orange)] border-b border-[var(--diff-mod-border)] rounded-xs",
                      b.kind === "inserted" &&
                        "bg-[var(--hl-green)] border-b border-[var(--diff-add-border)] rounded-xs",
                    )}
                  >
                    {b.right}
                  </span>
                ))}
              </div>
            </div>
          </div>
        )}
        </div>
      </div>
      {composerDialog}
    </>
  );
}
