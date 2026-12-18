import * as React from "react";
import {
  ArrowUpRight,
  Download,
  Loader2,
  Network,
  Pause,
  Play,
  Repeat2,
  RotateCcw,
  Search,
} from "lucide-react";
import type { TunStatusDto, UdpEvent } from "@/bridge/types";
import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import { ResizableHandle, ResizablePanel, ResizablePanelGroup } from "@/components/ui/resizable";
import { useI18n } from "@/lib/i18n";
import { base64ToBytes } from "@/lib/packetDisplay";
import { type Format, Payload, ViewOptions } from "./Controls";
import { category, DatagramTable, Direction, Result, target } from "./DatagramTable";

const filters = ["all", "out", "in", "drop", "errors"] as const;
type Filter = (typeof filters)[number];

interface Props {
  status: TunStatusDto;
  tunBusy: boolean;
  onTunAction: () => void;
  rows: UdpEvent[];
  paused: boolean;
  onPause: (next: boolean) => void;
  onOpen: (tab: "repeater" | "listeners") => void;
  onTransfer: (row: UdpEvent) => void;
}

function EmptyHistory({
  status,
  tunBusy,
  onTunAction,
  onOpen,
}: Pick<Props, "status" | "tunBusy" | "onTunAction" | "onOpen">) {
  const { t } = useI18n();
  return (
    <div className="flex h-full overflow-auto p-5">
      <div className="m-auto w-full max-w-lg space-y-5 rounded-lg border border-border bg-card p-6">
        {status.running ? (
          <div className="space-y-2">
            <h2 className="inline-flex max-w-full items-center gap-2 rounded-full border border-[var(--ok-border)] bg-[var(--ok-bg)] px-2.5 py-1 font-medium text-[var(--ok-fg)]">
              <span className="size-1.5 shrink-0 rounded-full bg-current" aria-hidden="true" />
              <span className="break-all">
                {t("tcp.tunActiveTitle", { iface: status.interfaceName ?? "TUN" })}
              </span>
            </h2>
            <p className="leading-relaxed text-muted-foreground">{t("udp.empty")}</p>
          </div>
        ) : (
          <>
            <div className="space-y-2">
              <div className="inline-flex size-9 items-center justify-center rounded-md border border-border bg-[var(--chrome)]">
                <Network className="size-4" aria-hidden="true" />
              </div>
              <h2 className="text-sm font-semibold tracking-tight">
                {status.supported ? t("udp.off") : t("tun.unsupportedHint")}
              </h2>
              <p className="text-pretty leading-relaxed text-muted-foreground">
                {status.supported ? t("udp.tunDescription") : t("udp.independentTools")}
              </p>
            </div>
            {status.supported && (
              <Button type="button" variant="default" size="sm" disabled={tunBusy} onClick={onTunAction}>
                {tunBusy ? (
                  <Loader2 className="motion-safe:animate-spin" aria-hidden="true" />
                ) : status.installed ? (
                  <Play aria-hidden="true" />
                ) : (
                  <Download aria-hidden="true" />
                )}
                {status.installed
                  ? t(tunBusy ? "tcp.tunEnablingBtn" : "tcp.tunEnableBtn")
                  : t("tcp.tunInstallBtn")}
              </Button>
            )}
          </>
        )}
        <div className="flex flex-wrap items-center gap-1 border-t border-border pt-4">
          <Button type="button" size="sm" variant="ghost" onClick={() => onOpen("repeater")}>
            <Repeat2 aria-hidden="true" />
            {t("udp.openRepeater")}
          </Button>
          <Button type="button" size="sm" variant="ghost" onClick={() => onOpen("listeners")}>
            {t("tcp.goListeners")}
            <ArrowUpRight aria-hidden="true" />
          </Button>
        </div>
      </div>
    </div>
  );
}

function DatagramDetails({ row, onTransfer }: { row: UdpEvent; onTransfer: Props["onTransfer"] }) {
  const { t, formatNumber } = useI18n();
  const [format, setFormat] = React.useState<Format>("hex");
  const size = row.payloadBase64 == null ? null : base64ToBytes(row.payloadBase64).length;
  const total = row.bytes;
  const partial = size != null && total != null && size < total;
  return (
    <section aria-label={t("udp.details")} className="flex h-full min-h-0 flex-col overflow-auto">
      <div className="flex min-h-9 shrink-0 flex-wrap items-center justify-between gap-2 border-b border-border bg-[var(--chrome)] px-3 py-1">
        <div className="flex min-w-0 flex-wrap items-center gap-2 tabular-nums">
          <span className="rounded-sm border border-border bg-secondary/75 px-1.5 py-0.5 font-mono font-medium leading-none">
            UDP #{row.id}
          </span>
          <Direction row={row} />
          <span className="break-all font-mono font-medium" dir="ltr">
            {target(row)}
          </span>
          <span className="font-mono text-muted-foreground">
            {row.bytes == null ? "—" : `${formatNumber(row.bytes)} B`}
          </span>
          <Result row={row} />
        </div>
        <div className="flex flex-wrap items-center gap-2">
          <Button
            type="button"
            size="xs"
            variant="outline"
            onClick={() => onTransfer(row)}
            disabled={partial || size == null || !row.remoteIp || !row.remotePort}
          >
            <Repeat2 aria-hidden="true" />
            {t("udp.sendToRepeater")}
          </Button>
          <ViewOptions
            label={t("udp.payload")}
            value={format}
            onChange={setFormat}
            options={[
              ["hex", t("tcp.viewHex")],
              ["utf8", t("tcp.viewUtf8")],
            ]}
          />
        </div>
      </div>
      {partial && (
        <p className="border-b border-[var(--warn-border)] bg-[var(--warn-bg)] px-3 py-1.5 leading-relaxed text-[var(--warn-fg)]">
          {t("udp.previewNote", { shown: size, total: formatNumber(total) })}
        </p>
      )}
      <div className="min-h-16 flex-1">
        <Payload key={row.id} format={format} data={row.payloadBase64} />
      </div>
    </section>
  );
}

export function History(props: Props) {
  const { rows, status, paused, onPause, onTransfer } = props;
  const { t, formatNumber } = useI18n();
  const [filter, setFilter] = React.useState<Filter>("all");
  const [port, setPort] = React.useState("");
  const [selection, setSelection] = React.useState<Pick<UdpEvent, "id" | "timeMs"> | null>(null);

  const { visible, counts } = React.useMemo(() => {
    const counts = { all: 0, out: 0, in: 0, drop: 0, errors: 0 };
    const visible = rows.filter((row) => {
      if (port && row.localPort !== Number(port) && row.remotePort !== Number(port)) return false;
      const direction = row.inbound ? "in" : "out";
      const result = category(row);
      counts.all++;
      counts[direction]++;
      if (result !== "ok") counts[result]++;
      return filter === "all" || filter === direction || filter === result;
    });
    return { visible, counts };
  }, [rows, port, filter]);
  const selected =
    visible.find((row) => selection?.id === row.id && selection.timeMs === row.timeMs) ?? visible[0];

  return (
    <div className="@container flex h-full min-h-0 flex-col">
      {(rows.length > 0 || status.running || port || filter !== "all") && (
        <div className="flex min-h-10 shrink-0 flex-wrap items-center gap-2 border-b border-border bg-[var(--chrome)]/50 px-3 py-1.5">
          <label className="relative w-44 max-w-full @4xl:w-56">
            <Search
              aria-hidden="true"
              className="pointer-events-none absolute start-2.5 top-1/2 size-3.5 -translate-y-1/2 text-muted-foreground"
            />
            <Input
              type="search"
              inputMode="numeric"
              value={port}
              onChange={(e) => setPort(e.target.value.replace(/\D/g, "").slice(0, 5))}
              placeholder={t("udp.port")}
              aria-label={t("udp.port")}
              className="ps-8 tabular-nums"
            />
          </label>
          <ViewOptions
            label={t("udp.title")}
            value={filter}
            onChange={setFilter}
            options={filters.map((key) => [
              key,
              `${key === "all" ? t("common.all") : t(`udp.${key}`)} (${formatNumber(counts[key])})`,
            ])}
          />
          <Button
            type="button"
            size="xs"
            variant={paused ? "outline" : "ghost"}
            className="ms-auto"
            aria-pressed={paused}
            disabled={!status.running}
            onClick={() => onPause(!paused)}
          >
            {paused ? <Play aria-hidden="true" /> : <Pause aria-hidden="true" />}
            {paused ? t("udp.resume") : t("udp.pause")}
          </Button>
        </div>
      )}
      <div className="min-h-0 flex-1">
        {selected ? (
          <ResizablePanelGroup direction="vertical">
            <ResizablePanel defaultSize={52} minSize={24}>
              <DatagramTable
                key={filter + port}
                rows={visible}
                selected={selected}
                onSelect={setSelection}
              />
            </ResizablePanel>
            <ResizableHandle aria-label={t("udp.details")} />
            <ResizablePanel defaultSize={48} minSize={24}>
              <DatagramDetails row={selected} onTransfer={onTransfer} />
            </ResizablePanel>
          </ResizablePanelGroup>
        ) : port || filter !== "all" ? (
          <div className="flex h-full flex-col items-center justify-center gap-3 text-muted-foreground">
            <p>{t("udp.none")}</p>
            <Button
              size="xs"
              variant="outline"
              onClick={() => {
                setFilter("all");
                setPort("");
              }}
            >
              <RotateCcw aria-hidden="true" />
              {t("common.reset")}
            </Button>
          </div>
        ) : (
          <EmptyHistory {...props} />
        )}
      </div>
      {rows.length > 0 && (
        <p className="shrink-0 border-t border-border bg-[var(--chrome)]/50 px-3 py-1.5 text-muted-foreground">
          {t("udp.note")}
        </p>
      )}
    </div>
  );
}
