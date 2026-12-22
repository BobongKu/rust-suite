import * as React from "react";
import { Check, Copy, Download, Loader2, Network, Pause, Play, Radio, Repeat2, RotateCcw } from "lucide-react";
import type { TunStatusDto, UdpEvent } from "@/bridge/types";
import { Button } from "@/components/ui/button";
import { ConfirmDialog } from "@/components/ui/dialog";
import { DirectionBadge, PacketInspectionPane, ProtocolBadge, type InspectorMode, type PacketStreamItem } from "@/components/workbench/PacketInspectionPane";
import { HistoryInspectorModes, TransportHistoryEmpty, TransportHistorySplit, TransportHistoryToolbar, type DirectionFilter } from "@/components/workbench/TransportHistory";
import { useI18n } from "@/lib/i18n";
import { base64ToBytes, formatPlainHex } from "@/lib/packetDisplay";
import { isMobileUdpEvent } from "@/lib/mobileTraffic";
import { category, clock, DatagramTable, direction, processLabel, target } from "./DatagramTable";
import { inspectUdpPreview } from "./inspection";

type Filter = "all" | "drop" | "errors";

interface Props {
  status: TunStatusDto;
  tunBusy: boolean;
  onTunAction: () => void;
  rows: UdpEvent[];
  paused: boolean;
  onPause: (next: boolean) => void;
  onOpen: (tab: "repeater" | "listeners") => void;
  onTransfer: (row: UdpEvent) => void;
  onClear: () => Promise<void>;
  onDemo: () => Promise<void>;
  demoBusy: boolean;
  trackedPids?: ReadonlySet<number> | null;
  mobileOnly?: boolean;
}

function EmptyHistory({ status, tunBusy, onTunAction, onOpen, onDemo, demoBusy }: Props) {
  const { t } = useI18n();
  return (
    <TransportHistoryEmpty onOpen={onOpen} onDemo={onDemo} demoBusy={demoBusy} repeaterLabel={t("udp.openRepeater")}>
      {status.running ? (
        <div className="space-y-2">
          <div className="inline-flex items-center gap-2 rounded-full border border-[var(--ok-border)] bg-[var(--ok-bg)] px-2.5 py-1 text-xs font-medium text-[var(--ok-fg)]">
            <span className="h-1.5 w-1.5 rounded-full bg-[var(--ok-fg)]" aria-hidden="true" />
            <span>{t("tcp.tunActiveTitle", { iface: status.interfaceName ?? "TUN" })}</span>
          </div>
          <p className="break-keep text-xs leading-relaxed text-muted-foreground">{t("udp.empty")}</p>
        </div>
      ) : (
        <>
          <div className="space-y-2">
            <div className="inline-flex h-9 w-9 items-center justify-center rounded-md border border-border bg-[var(--chrome)] text-foreground">
              <Network className="h-4 w-4" aria-hidden="true" />
            </div>
            <h2 className="text-sm font-semibold tracking-tight text-foreground">
              {status.supported ? t("udp.off") : t("tun.unsupportedHint")}
            </h2>
            <p className="break-keep text-xs leading-relaxed text-muted-foreground">
              {status.supported ? t("udp.tunDescription") : t("udp.independentTools")}
            </p>
          </div>
          {status.supported && (
            <div className="flex flex-wrap items-center gap-2">
              <Button type="button" size="sm" disabled={tunBusy} onClick={onTunAction} className="gap-1.5">
                {tunBusy ? <Loader2 className="h-3.5 w-3.5 animate-spin" aria-hidden="true" />
                  : status.installed ? <Radio className="h-3.5 w-3.5" aria-hidden="true" />
                  : <Download className="h-3.5 w-3.5" aria-hidden="true" />}
                <span>{status.installed ? t(tunBusy ? "tcp.tunEnablingBtn" : "tcp.tunEnableBtn") : t("tcp.tunInstallBtn")}</span>
              </Button>
            </div>
          )}
        </>
      )}
    </TransportHistoryEmpty>
  );
}

function sameFlow(a: UdpEvent, b: UdpEvent) {
  if (a === b) return true;
  return a.localPort != null && a.remoteIp != null && a.remotePort != null &&
    a.localPort === b.localPort && a.remoteIp === b.remoteIp && a.remotePort === b.remotePort &&
    (!a.process || !b.process || a.process.pid === b.process.pid);
}

function DatagramDetails({ row, rows, onTransfer, showProcess }: {
  row: UdpEvent;
  rows: UdpEvent[];
  onTransfer: Props["onTransfer"];
  showProcess: boolean;
}) {
  const { t, formatNumber } = useI18n();
  const [mode, setMode] = React.useState<InspectorMode>("parsed");
  const [copied, setCopied] = React.useState<"hex" | "stream" | null>(null);
  const [copyError, setCopyError] = React.useState("");
  React.useEffect(() => {
    setCopied(null);
    setCopyError("");
  }, [row.id, row.timeMs]);
  React.useEffect(() => {
    if (copied == null) return;
    const timer = setTimeout(() => setCopied(null), 1800);
    return () => clearTimeout(timer);
  }, [copied]);

  async function copy(key: "hex" | "stream", text: string) {
    try {
      await navigator.clipboard.writeText(text);
      setCopied(key);
      setCopyError("");
    } catch (error) {
      setCopyError(String(error));
    }
  }

  const parsed = React.useMemo(() => inspectUdpPreview(row.payloadBase64 ?? "", [
    { label: "#", value: `UDP #${row.id}`, kind: "highlight" },
    { label: t("tcp.colTime"), value: clock.format(row.timeMs) },
    { label: t("udp.local"), value: String(row.localPort ?? "—") },
    { label: t("tcp.colTarget"), value: target(row) },
    ...(showProcess ? [{ label: t("tcp.colProcess"), value: processLabel(row, t("udp.unknownProcess")) }] : []),
    { label: t("udp.result"), value: t(`udp.${row.outcome}`), kind: "highlight" },
  ]), [row, showProcess, t]);
  const flow = React.useMemo(() => rows.filter(item => sameFlow(row, item)), [row, rows]);
  const streamPackets = React.useMemo(() => {
    if (mode !== "stream") return undefined;
    return flow.slice().reverse().map((item): PacketStreamItem => {
      const preview = inspectUdpPreview(item.payloadBase64 ?? "");
      const captureNote = item.payloadBase64 != null && item.bytes != null && preview.byteLen < item.bytes
        ? t("udp.previewNote", { total: formatNumber(item.bytes), shown: preview.byteLen })
        : undefined;
      return {
        id: item.id, time: clock.format(item.timeMs), direction: direction(item),
        protocol: "udp", length: item.bytes, summary: t(`udp.${item.outcome}`),
        rawBase64: item.payloadBase64 ?? "", parsed: preview,
        payloadUnavailable: item.payloadBase64 == null ? t("udp.noPreview") : undefined,
        captureNote,
      };
    });
  }, [mode, flow, t, formatNumber]);
  const truncation = row.bytes != null && row.payloadBase64 != null && parsed.byteLen < row.bytes
    ? t("udp.previewNote", { shown: parsed.byteLen, total: formatNumber(row.bytes) })
    : null;
  const missing = row.payloadBase64 == null;
  return (
    <section aria-label={t("udp.details")} className="flex h-full min-h-0 flex-col bg-background">
      <div className="rs-toolbar justify-between">
        <div className="flex min-w-0 items-center gap-2">
          <ProtocolBadge protocol="udp" />
          <DirectionBadge direction={direction(row)} />
          <span className="truncate font-mono text-xs font-medium text-foreground" title={target(row)}>{target(row)}</span>
          <span className="shrink-0 font-mono text-xs tabular-nums text-muted-foreground" title={t("udp.note")}>
            {row.bytes == null ? "—" : `${formatNumber(row.bytes)} B`}
          </span>
        </div>
        <div className="flex shrink-0 flex-wrap items-center gap-2">
          <Button type="button" size="xs" variant="outline" className="gap-1" onClick={() => onTransfer(row)}
            disabled={!!truncation || missing || !row.remoteIp || !row.remotePort}>
            <Repeat2 className="h-3 w-3" aria-hidden="true" />
            <span>{t("udp.sendToRepeater")}</span>
          </Button>
          <Button type="button" size="icon-xs" variant="ghost" aria-label={t("common.copy")} disabled={missing}
            onClick={() => void copy("hex", formatPlainHex(row.payloadBase64 ?? ""))}>
            {copied === "hex" ? <Check className="h-3 w-3 text-[var(--ok-fg)]" aria-hidden="true" />
              : <Copy className="h-3 w-3" aria-hidden="true" />}
          </Button>
          <HistoryInspectorModes value={mode} onChange={setMode} streamCount={flow.length} />
        </div>
      </div>
      {copyError && <p role="alert" className="px-3 py-1 text-[var(--err-fg)]">{copyError}</p>}
      {truncation && mode !== "stream" && (
        <p className="border-b border-[var(--warn-border)] bg-[var(--warn-bg)] px-3 py-1.5 text-[var(--warn-fg)]">
          {truncation}
        </p>
      )}
      <div className="min-h-0 flex-1 overflow-hidden">
        <PacketInspectionPane rawBase64={row.payloadBase64 ?? ""} parsed={parsed} mode={mode}
          payloadUnavailable={missing ? t("udp.noPreview") : undefined} streamPackets={streamPackets}
          streamLabel={t("udp.flowHeader", { local: row.localPort ?? "—", remote: target(row), count: flow.length })}
          onCopyStream={text => void copy("stream", text)} copiedStream={copied === "stream"} />
      </div>
    </section>
  );
}

const searchDecoder = new TextDecoder();

export function History(props: Props) {
  const { rows, status, paused, onPause, onTransfer, trackedPids, mobileOnly = false } = props;
  const { t, formatNumber } = useI18n();
  const showProcess = ["macos", "windows", "linux"].includes(status.platform);
  const [filter, setFilter] = React.useState<Filter>("all");
  const [dir, setDir] = React.useState<DirectionFilter>("all");
  const [search, setSearch] = React.useState("");
  const [confirmOpen, setConfirmOpen] = React.useState(false);
  const [clearing, setClearing] = React.useState(false);
  const [selection, setSelection] = React.useState<Pick<UdpEvent, "id" | "timeMs"> | null>(null);
  const { visible, counts } = React.useMemo(() => {
    const counts = { all: rows.length, drop: 0, errors: 0 };
    const query = search.trim().toLowerCase();
    const visible = rows.filter(row => {
      if (mobileOnly && !isMobileUdpEvent(row)) return false;
      if (trackedPids && (row.process?.pid == null || !trackedPids.has(row.process.pid))) return false;
      const result = category(row);
      if (result !== "ok") counts[result]++;
      if ((filter !== "all" && filter !== result) || (dir !== "all" && dir !== direction(row))) return false;
      if (!query) return true;
      const metadata = [row.id, "udp", target(row), row.localPort, direction(row), row.outcome, t(`udp.${row.outcome}`)];
      if (showProcess) metadata.push(processLabel(row, t("udp.unknownProcess")));
      if (metadata.join(" ").toLowerCase().includes(query)) return true;
      if (!row.payloadBase64) return false;
      return searchDecoder.decode(base64ToBytes(row.payloadBase64)).toLowerCase().includes(query) ||
        formatPlainHex(row.payloadBase64).includes(query);
    });
    return { visible, counts };
  }, [rows, search, filter, dir, showProcess, t, trackedPids, mobileOnly]);
  const selected = visible.find(row => selection?.id === row.id && selection.timeMs === row.timeMs) ?? visible[0];

  async function clear() {
    setClearing(true);
    try {
      await props.onClear();
      setSelection(null);
    } finally {
      setClearing(false);
    }
  }

  return (
    <div className="flex h-full min-h-0 flex-1 flex-col">
      {rows.length > 0 && (
        <TransportHistoryToolbar<Filter> search={search} onSearch={setSearch} placeholder={t("udp.searchPlaceholder")}
          filter={filter} onFilter={setFilter} filterLabel={t("udp.result")}
          filters={[
            ["all", `${t("common.all")} (${formatNumber(counts.all)})`],
            ["drop", `${t("udp.drop")} (${formatNumber(counts.drop)})`],
            ["errors", `${t("udp.errors")} (${formatNumber(counts.errors)})`],
          ]}
          direction={dir} onDirection={setDir} clearDisabled={clearing} onClear={() => setConfirmOpen(true)}
          actions={
            <Button type="button" size="xs" variant={paused ? "outline" : "ghost"} className="gap-1.5"
              aria-pressed={paused} disabled={!status.running} onClick={() => onPause(!paused)}>
              {paused ? <Play className="h-3 w-3" aria-hidden="true" /> : <Pause className="h-3 w-3" aria-hidden="true" />}
              {paused ? t("udp.resume") : t("udp.pause")}
            </Button>
          } />
      )}
      <div className="min-h-0 flex-1">
        {!rows.length ? <EmptyHistory {...props} /> : selected ? (
          <TransportHistorySplit table={
            <DatagramTable key={filter + dir + search} rows={visible} selected={selected}
              showProcess={showProcess} onSelect={setSelection} />
          }>
            <DatagramDetails row={selected} rows={rows} onTransfer={onTransfer} showProcess={showProcess} />
          </TransportHistorySplit>
        ) : (
          <div className="flex h-full flex-col items-center justify-center gap-3 px-6 text-center">
            <p className="text-xs text-muted-foreground">{t("udp.none")}</p>
            <Button type="button" size="xs" variant="outline" className="gap-1.5"
              onClick={() => { setFilter("all"); setDir("all"); setSearch(""); }}>
              <RotateCcw className="h-3 w-3" aria-hidden="true" />
              <span>{t("common.reset")}</span>
            </Button>
          </div>
        )}
      </div>
      <ConfirmDialog open={confirmOpen} onOpenChange={setConfirmOpen} busy={clearing}
        title={t("confirm.clearHistoryTitle", { count: rows.length })} description={t("confirm.clearHistoryDesc")}
        confirmLabel={t("tcp.clearHistory")} onConfirm={clear} />
    </div>
  );
}
