import * as React from "react";
import { Pause, Play, RefreshCw, Trash2, X } from "lucide-react";
import type { ActiveProbeDto, MobileDeviceDto, RuntimeProbeEventDto, ToolId } from "@/bridge/types";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { ConfirmDialog } from "@/components/ui/dialog";
import { Input } from "@/components/ui/input";
import {
  Select,
  SelectContent,
  SelectItem,
  SelectTrigger,
  SelectValue,
} from "@/components/ui/select";
import { useI18n } from "@/lib/i18n";

interface EventsTabProps {
  devices?: MobileDeviceDto[];
  probes?: ActiveProbeDto[];
  events: RuntimeProbeEventDto[];
  selectedDeviceId?: string;
  trackedMobilePids?: ReadonlySet<number> | null;
  trackedMobileLabel?: string | null;
  onClearMobileFilter?: () => void;
  onRefreshEvents?: (opts?: { deviceId?: string; limit?: number }) => Promise<void>;
  onClearAll: () => Promise<void>;
  onOpenProxyHistory?: (opts?: { entryId?: number; mobileOnly?: boolean }) => void;
  onOpenTcpHistory?: (opts?: { packetId?: number }) => void;
  onJumpToTool?: (tool: ToolId) => void;
}

export function EventsTab({
  devices = [],
  probes = [],
  events,
  trackedMobilePids = null,
  trackedMobileLabel = null,
  onClearMobileFilter,
  onRefreshEvents,
  onClearAll,
  onOpenProxyHistory,
  onOpenTcpHistory,
  onJumpToTool,
}: EventsTabProps) {
  const { t } = useI18n();
  const [search, setSearch] = React.useState("");
  const [backendFilter, setBackendFilter] = React.useState("all");
  const [deviceFilter, setDeviceFilter] = React.useState("all");
  const [probeFilter, setProbeFilter] = React.useState("all");
  const [selectedId, setSelectedId] = React.useState<number | null>(null);
  const [paused, setPaused] = React.useState(false);
  const [frozenEvents, setFrozenEvents] = React.useState<RuntimeProbeEventDto[]>([]);
  const [clearCutoffId, setClearCutoffId] = React.useState(0);
  const [confirmClearAllOpen, setConfirmClearAllOpen] = React.useState(false);
  const rowRefs = React.useRef<Array<HTMLTableRowElement | null>>([]);

  const sourceEvents = paused ? frozenEvents : events;

  const filtered = React.useMemo(() => {
    const q = search.trim().toLowerCase();
    return sourceEvents.filter((ev) => {
      if (ev.id <= clearCutoffId) return false;
      if (trackedMobilePids && (ev.pid == null || !trackedMobilePids.has(ev.pid))) return false;
      if (deviceFilter !== "all" && ev.deviceId !== deviceFilter) return false;
      if (probeFilter !== "all" && ev.probeId !== probeFilter) return false;
      if (backendFilter !== "all" && ev.backend !== backendFilter) return false;
      if (!q) return true;
      return `${ev.symbol} ${ev.summary} ${ev.appId ?? ""} ${ev.payloadUtf8 ?? ""}`
        .toLowerCase()
        .includes(q);
    });
  }, [sourceEvents, clearCutoffId, trackedMobilePids, deviceFilter, probeFilter, backendFilter, search]);

  const selected = React.useMemo(
    () => filtered.find((e) => e.id === selectedId) ?? filtered[0] ?? null,
    [filtered, selectedId],
  );

  const handleRowKeyDown = (e: React.KeyboardEvent<HTMLTableRowElement>, idx: number) => {
    if (e.key === "ArrowDown" && idx < filtered.length - 1) {
      e.preventDefault();
      setSelectedId(filtered[idx + 1].id);
      rowRefs.current[idx + 1]?.focus();
    } else if (e.key === "ArrowUp" && idx > 0) {
      e.preventDefault();
      setSelectedId(filtered[idx - 1].id);
      rowRefs.current[idx - 1]?.focus();
    }
  };

  const hasActiveFilter =
    Boolean(trackedMobilePids) ||
    deviceFilter !== "all" ||
    probeFilter !== "all" ||
    backendFilter !== "all" ||
    Boolean(search.trim());

  const handleClearView = () => {
    const maxId = sourceEvents.reduce((acc, ev) => Math.max(acc, ev.id), clearCutoffId);
    setClearCutoffId(maxId);
    setSelectedId(null);
  };

  const togglePause = () => {
    if (!paused) {
      setFrozenEvents(events);
      setPaused(true);
    } else {
      setPaused(false);
    }
  };

  return (
    <div className="flex min-h-0 flex-1 flex-col overflow-hidden">
      {/* Toolbar */}
      <div className="rs-toolbar">
        <Input
          type="search"
          value={search}
          onChange={(e) => setSearch(e.target.value)}
          placeholder={t("mobile.eventsSearchPlaceholder")}
          aria-label={t("mobile.eventsSearchPlaceholder")}
          className="h-7 min-w-40 max-w-sm flex-1 text-xs"
        />
        {devices.length > 1 && (
          <Select value={deviceFilter} onValueChange={setDeviceFilter}>
            <SelectTrigger aria-label={t("mobile.allDevices")} className="h-7 w-36 text-xs">
              <SelectValue />
            </SelectTrigger>
            <SelectContent>
              <SelectItem value="all" className="text-xs">{t("mobile.allDevices")}</SelectItem>
              {devices.map((d) => (
                <SelectItem key={d.id} value={d.id} className="text-xs">{d.name}</SelectItem>
              ))}
            </SelectContent>
          </Select>
        )}
        {probes.length > 0 && (
          <Select value={probeFilter} onValueChange={setProbeFilter}>
            <SelectTrigger aria-label={t("mobile.allProbes")} className="h-7 w-32 text-xs">
              <SelectValue />
            </SelectTrigger>
            <SelectContent>
              <SelectItem value="all" className="text-xs">{t("mobile.allProbes")}</SelectItem>
              {probes.map((p) => (
                <SelectItem key={p.id} value={p.id} className="font-mono text-xs">{p.id}</SelectItem>
              ))}
            </SelectContent>
          </Select>
        )}
        <Select value={backendFilter} onValueChange={setBackendFilter}>
          <SelectTrigger aria-label={t("mobile.allBackends")} className="h-7 w-36 text-xs">
            <SelectValue />
          </SelectTrigger>
          <SelectContent>
            <SelectItem value="all" className="text-xs">{t("mobile.allBackends")}</SelectItem>
            <SelectItem value="ebpf_uprobe" className="text-xs">{t("mobile.presetTls")}</SelectItem>
            <SelectItem value="jdwp_art" className="text-xs">{t("mobile.presetJdwp")}</SelectItem>
            <SelectItem value="lldb_native" className="text-xs">{t("mobile.presetLldb")}</SelectItem>
            <SelectItem value="android_trace" className="text-xs">{t("mobile.presetAtrace")}</SelectItem>
          </SelectContent>
        </Select>

        {trackedMobilePids && (
          <Badge variant="outline" className="h-7 max-w-full gap-1 border-[var(--capture-mobile)]/40 bg-[var(--capture-mobile)]/10 pr-0 text-xs text-foreground">
            <span className="truncate">{t("mobile.activeAppFilter", { label: trackedMobileLabel ?? `PID ${trackedMobilePids.size}` })}</span>
            {onClearMobileFilter && (
              <button
                type="button"
                aria-label={t("header.pidTrackClear")}
                onClick={onClearMobileFilter}
                className="grid size-6 shrink-0 cursor-pointer place-items-center rounded-sm hover:bg-accent"
              >
                <X className="h-3 w-3" />
              </button>
            )}
          </Badge>
        )}

        <div className="ml-auto flex items-center gap-1.5">
          <span className="font-mono text-xs text-muted-foreground tabular-nums">
            {filtered.length} / {sourceEvents.length}
          </span>
          <Button type="button" size="sm" variant="outline" onClick={togglePause} className="gap-1">
            {paused ? <Play className="h-3 w-3" /> : <Pause className="h-3 w-3" />}
            <span>{paused ? t("mobile.resume") : t("mobile.pause")}</span>
          </Button>
          {onRefreshEvents && (
            <Button
              type="button"
              size="xs"
              variant="outline"
              onClick={() => void onRefreshEvents({ deviceId: deviceFilter === "all" ? undefined : deviceFilter })}
              aria-label={t("common.refresh")}
            >
              <RefreshCw className="h-3 w-3" />
            </Button>
          )}
          <Button type="button" size="xs" variant="ghost" onClick={handleClearView}>
            {t("mobile.clearView")}
          </Button>
          <Button
            type="button"
            size="xs"
            variant="ghost"
            onClick={() => setConfirmClearAllOpen(true)}
            aria-label={t("mobile.clearEvents")}
            title={t("mobile.clearEvents")}
          >
            <Trash2 className="h-3 w-3 text-muted-foreground" />
          </Button>
        </div>
      </div>

      {/* Table + Inspector Split */}
      <div className="flex min-h-0 flex-1 flex-col overflow-hidden">
        <div className="rs-grid-scroll min-h-0 flex-1 overflow-auto overscroll-contain">
          {filtered.length === 0 ? (
            <div className="rs-empty h-full">
              <div className="text-xs font-medium text-foreground">
                {hasActiveFilter ? t("mobile.noMatchingEvents") : t("mobile.noEventsTitle")}
              </div>
              {!hasActiveFilter && (
                <div className="text-xs text-muted-foreground">{t("mobile.noEventsDesc")}</div>
              )}
              {hasActiveFilter && (
                <Button
                  type="button"
                  size="xs"
                  variant="outline"
                  onClick={() => {
                    setSearch("");
                    setBackendFilter("all");
                    setDeviceFilter("all");
                    setProbeFilter("all");
                    onClearMobileFilter?.();
                  }}
                >
                  {t("header.pidTrackClear")}
                </Button>
              )}
            </div>
          ) : (
            <table className="rs-grid w-full text-xs">
              <thead className="sticky top-0 z-10 border-b border-border bg-[var(--chrome)] text-xs text-muted-foreground">
                <tr>
                  <th className="w-16 px-3 py-1.5 text-left font-medium">{t("mobile.eventColId")}</th>
                  <th className="w-24 px-2 py-1.5 text-left font-medium">{t("mobile.eventColTime")}</th>
                  <th className="w-36 px-2 py-1.5 text-left font-medium">{t("mobile.eventColApp")}</th>
                  <th className="w-24 px-2 py-1.5 text-left font-medium">{t("mobile.eventColBackend")}</th>
                  <th className="px-2 py-1.5 text-left font-medium">{t("mobile.eventColSymbol")}</th>
                  <th className="w-16 px-2 py-1.5 text-right font-medium">{t("mobile.eventColBytes")}</th>
                  <th className="w-20 px-2 py-1.5 text-right font-medium">{t("mobile.eventColLinks")}</th>
                </tr>
              </thead>
              <tbody>
                {filtered.map((ev, idx) => {
                  const isSel = selected?.id === ev.id;
                  const linkCount = ev.correlatedHttpIds.length + ev.correlatedTcpIds.length;
                  return (
                    <tr
                      key={ev.id}
                      ref={(el) => {
                        rowRefs.current[idx] = el;
                      }}
                      tabIndex={0}
                      aria-selected={isSel}
                      data-selected={isSel}
                      onClick={() => setSelectedId(ev.id)}
                      onKeyDown={(e) => handleRowKeyDown(e, idx)}
                      className="cursor-pointer focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-inset focus-visible:ring-ring"
                    >
                      <td className="px-3 py-1 font-mono text-xs text-muted-foreground tabular-nums">
                        {ev.id}
                      </td>
                      <td className="px-2 py-1 font-mono text-xs text-muted-foreground tabular-nums">
                        {ev.time}
                      </td>
                      <td className="max-w-[144px] truncate px-2 py-1 font-mono text-xs">
                        {ev.appId ?? "–"} {ev.pid != null ? `(${ev.pid})` : ""}
                      </td>
                      <td className="px-2 py-1 font-mono text-[0.6875rem] text-muted-foreground">
                        {ev.backend}
                      </td>
                      <td className="max-w-[320px] truncate px-2 py-1 font-mono text-xs text-foreground">
                        {ev.symbol}
                      </td>
                      <td className="px-2 py-1 text-right font-mono text-xs text-muted-foreground tabular-nums">
                        {ev.payloadBytes}
                      </td>
                      <td className="px-2 py-1 text-right font-mono text-xs text-muted-foreground tabular-nums">
                        {linkCount > 0 ? linkCount : "–"}
                      </td>
                    </tr>
                  );
                })}
              </tbody>
            </table>
          )}
        </div>

        {/* Event Inspector */}
        <div className="h-[clamp(7rem,32%,18rem)] shrink-0 overflow-auto overscroll-contain border-t border-frame-line bg-chrome p-3 text-xs">
          {selected ? (
            <div className="space-y-2">
              <div className="flex flex-wrap items-center justify-between gap-2">
                <div className="font-mono text-xs font-medium text-foreground">
                  #{selected.id} · {selected.symbol}
                </div>
                <div className="flex items-center gap-1.5">
                  {selected.correlatedHttpIds.length > 0 && onOpenProxyHistory && (
                    <Button
                      type="button"
                      size="xs"
                      variant="outline"
                      onClick={() => onOpenProxyHistory({ entryId: selected.correlatedHttpIds[0] })}
                    >
                      {t("mobile.openInProxy")} #{selected.correlatedHttpIds[0]}
                    </Button>
                  )}
                  {selected.correlatedTcpIds.length > 0 && (onOpenTcpHistory || onJumpToTool) && (
                    <Button
                      type="button"
                      size="xs"
                      variant="outline"
                      onClick={() => {
                        if (onOpenTcpHistory) {
                          onOpenTcpHistory({ packetId: selected.correlatedTcpIds[0] });
                        } else {
                          onJumpToTool?.("tcp");
                        }
                      }}
                    >
                      {t("mobile.openInTcp")} #{selected.correlatedTcpIds[0]}
                    </Button>
                  )}
                </div>
              </div>
              <div className="text-xs text-muted-foreground">{selected.summary}</div>
              {selected.payloadUtf8 && (
                <pre className="max-h-28 overflow-auto rounded border border-border bg-[var(--chrome)] p-2 font-mono text-xs whitespace-pre-wrap break-all text-foreground">
                  {selected.payloadUtf8}
                </pre>
              )}
              {selected.payloadHex && !selected.payloadUtf8 && (
                <pre className="max-h-28 overflow-auto rounded border border-border bg-[var(--chrome)] p-2 font-mono text-xs break-all text-foreground">
                  {selected.payloadHex}
                </pre>
              )}
            </div>
          ) : (
            <div className="flex h-full items-center justify-center text-xs text-muted-foreground">
              {t("mobile.selectEventPrompt")}
            </div>
          )}
        </div>
      </div>

      <ConfirmDialog
        open={confirmClearAllOpen}
        onOpenChange={setConfirmClearAllOpen}
        title={t("mobile.clearEvents")}
        description={t("mobile.confirmClear")}
        confirmLabel={t("mobile.clearEvents")}
        cancelLabel={t("common.cancel")}
        destructive
        onConfirm={() => void onClearAll()}
      />
    </div>
  );
}
