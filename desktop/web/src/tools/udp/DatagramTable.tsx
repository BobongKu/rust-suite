import * as React from "react";
import { useVirtualizer } from "@tanstack/react-virtual";
import { DirectionBadge, ProtocolBadge } from "@/components/workbench/PacketInspectionPane";
import type { UdpEvent } from "@/bridge/types";
import { DataGridTable, DataGridTh, useDataGridColumns } from "@/components/workbench/DataGrid";
import { useI18n } from "@/lib/i18n";
import { cn } from "@/lib/utils";

const columns = [
  { id: "id", defaultWidth: 50, minWidth: 44, align: "right" },
  { id: "time", defaultWidth: 84, minWidth: 64 },
  { id: "local", defaultWidth: 66, minWidth: 52, align: "right" },
  { id: "direction", defaultWidth: 78, minWidth: 64 },
  { id: "process", defaultWidth: 172, minWidth: 92 },
  { id: "remote", defaultWidth: 192, minWidth: 100 },
  { id: "protocol", defaultWidth: 148, minWidth: 96 },
  { id: "result", defaultWidth: 340, minWidth: 120 },
  { id: "bytes", defaultWidth: 84, minWidth: 60, align: "right" },
] as const;

export const clock = new Intl.DateTimeFormat("en-GB", {
  hour: "2-digit",
  minute: "2-digit",
  second: "2-digit",
  fractionalSecondDigits: 3,
});

export function category(row: UdpEvent) {
  switch (row.outcome) {
    case "sent":
    case "received":
      return "ok";
    case "fragment":
    case "policyDrop":
    case "invalid":
      return "drop";
    default:
      return "errors";
  }
}

export function target(row: UdpEvent) {
  return row.remoteIp ? `${row.remoteIp}:${row.remotePort ?? "—"}` : String(row.remotePort ?? "—");
}

export function processLabel(row: UdpEvent, unknown: string) {
  return row.process ? `${row.process.name} (${row.process.pid})` : unknown;
}

export function direction(row: UdpEvent) {
  return row.inbound ? "S->C" : "C->S";
}

export function Result({ row }: { row: UdpEvent }) {
  const { t } = useI18n();
  const result = category(row);
  return (
    <span
      className={cn(
        result === "errors" && "text-[var(--err-fg)]",
        result === "drop" && "text-[var(--warn-fg)]",
      )}
    >
      {t(`udp.${row.outcome}`)}
    </span>
  );
}

interface Props {
  rows: UdpEvent[];
  showProcess: boolean;
  selected: UdpEvent;
  onSelect: (row: UdpEvent) => void;
}

export function DatagramTable({ rows, selected, onSelect, showProcess }: Props) {
  const { t, formatNumber } = useI18n();
  const grid = useDataGridColumns("udp.history", columns, { process: showProcess });
  const scroll = React.useRef<HTMLDivElement>(null);
  const virtual = useVirtualizer({
    count: rows.length,
    getScrollElement: () => scroll.current,
    estimateSize: () => 30,
    getItemKey: React.useCallback((index: number) => rows[index].id, [rows]),
    overscan: 12,
  });
  const items = virtual.getVirtualItems();
  // Keep a single Tab stop, even when the selection has scrolled out of the DOM.
  const tabStop =
    items.find((item) => rows[item.index] === selected) ??
    items.find((item) => item.start >= (virtual.scrollOffset ?? 0)) ??
    items[0];
  const labels = {
    id: "#",
    time: t("tcp.colTime"),
    direction: t("tcp.colDirection"),
    local: t("udp.local"),
    remote: t("tcp.colTarget"),
    process: t("tcp.colProcess"),
    bytes: t("tcp.colLength"),
    result: t("udp.result"),
    protocol: t("tcp.colProtocol"),
  };

  function handleKey(event: React.KeyboardEvent<HTMLTableRowElement>, index: number) {
    if (event.key === "Enter" || event.key === " ") {
      event.preventDefault();
      onSelect(rows[index]);
    } else if (event.key === "ArrowDown" || event.key === "ArrowUp") {
      event.preventDefault();
      const next = index + (event.key === "ArrowDown" ? 1 : -1);
      if (!rows[next]) return;
      onSelect(rows[next]);
      // The virtualizer keeps the adjacent rows mounted in its overscan window.
      scroll.current?.querySelector<HTMLTableRowElement>(`tr[data-index="${next}"]`)?.focus();
    }
  }

  return (
    <div ref={scroll} className="rs-grid-scroll h-full overflow-auto scroll-pt-8 overscroll-contain">
      <DataGridTable grid={grid}>
        <thead>
          <tr>
            {grid.visibleColumns.map((col, i) => (
              <DataGridTh
                key={col.id}
                grid={grid}
                col={col}
                colLabel={labels[col.id]}
                isLast={i === grid.visibleColumns.length - 1}
              >
                {labels[col.id]}
              </DataGridTh>
            ))}
          </tr>
        </thead>
        <tbody>
          {items.length > 0 && <tr aria-hidden="true" style={{ height: items[0].start }} />}
          {items.map((item) => {
            const row = rows[item.index];
            const active = selected === row;
            const cells = {
              id: row.id,
              time: clock.format(row.timeMs),
              direction: <DirectionBadge direction={direction(row)} />,
              protocol: <ProtocolBadge protocol="udp" />,
              local: row.localPort ?? "—",
              remote: target(row),
              process: row.process ? (
                <span className="inline-flex max-w-full items-center gap-1 truncate">
                  <span className="truncate text-foreground/90">{row.process.name || "PID"}</span>
                  <span className="shrink-0 text-[11px] tabular-nums text-muted-foreground">{row.process.pid}</span>
                </span>
              ) : <span className="opacity-45" aria-label={t("udp.unknownProcess")}>—</span>,
              bytes: row.bytes == null ? "—" : `${formatNumber(row.bytes)} B`,
              result: <Result row={row} />,
            };
            return (
              <tr
                key={item.key}
                ref={virtual.measureElement}
                data-index={item.index}
                tabIndex={item === tabStop ? 0 : -1}
                aria-selected={active}
                data-selected={active || undefined}
                onClick={() => onSelect(row)}
                onKeyDown={(e) => handleKey(e, item.index)}
                className="cursor-pointer focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-inset focus-visible:ring-ring"
              >
                {grid.visibleColumns.map((col) => {
                  const cell = cells[col.id];
                  const titles = {
                    result: t(`udp.${row.outcome}`),
                    process: processLabel(row, t("udp.unknownProcess")),
                    protocol: "UDP",
                    direction: direction(row),
                  };
                  return (
                    <td
                      key={col.id}
                      title={col.id in titles ? titles[col.id as keyof typeof titles] : String(cell)}
                      className={cn(
                        "truncate px-2.5 tabular-nums",
                        col.align === "right" && "text-right",
                        col.id !== "direction" && "font-mono",
                        ["time", "id", "local", "bytes", "process"].includes(col.id) && "text-muted-foreground",
                      )}
                    >
                      {cell}
                    </td>
                  );
                })}
              </tr>
            );
          })}
          {items.length > 0 && (
            <tr
              aria-hidden="true"
              style={{ height: virtual.getTotalSize() - items[items.length - 1].end }}
            />
          )}
        </tbody>
      </DataGridTable>
    </div>
  );
}
