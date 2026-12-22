import * as React from "react";
import { ChevronDown, LayoutGrid, Monitor, RefreshCw, Smartphone, X } from "lucide-react";
import { backend } from "@/bridge/client";
import type { RunningProcessDto, TunCaptureScope } from "@/bridge/types";
import { Button } from "@/components/ui/button";
import { Popover, PopoverContent, PopoverTrigger } from "@/components/ui/popover";
import { useI18n } from "@/lib/i18n";
import { cn } from "@/lib/utils";

export interface TrackedProcessState {
  scope: "host" | "mobile";
  deviceId?: string | null;
  rootPid: number;
  rootName: string;
  alive: boolean;
  includeChildren: boolean;
  /** Live descendant count from the latest process-tree poll. */
  liveChildCount: number;
  /** Sticky union of rootPid + all seen descendant PIDs during this tracking session. */
  trackedPids: number[];
}

export type HeaderTrafficFilter =
  | { mode: "mobile" }
  | ({ mode: "pid" } & TrackedProcessState);

export interface TrafficProcessHint {
  pid: number;
  name: string;
  count: number;
}

interface ProcessTrackerControlProps {
  filter: HeaderTrafficFilter | null;
  trafficProcesses: TrafficProcessHint[];
  tunTarget?: TunCaptureScope;
  visible?: boolean;
  mobileDeviceId?: string | null;
  mobileDeviceName?: string | null;
  mobileCaptureActive?: boolean;
  mobileTrafficCount?: number;
  onTrackMobileOnly?: () => void;
  onTrackPid: (
    rootPid: number,
    rootName: string | null,
    includeChildren: boolean,
    scope: "host" | "mobile",
    deviceId: string | null,
  ) => void;
  onToggleIncludeChildren: (includeChildren: boolean) => void;
  onClear: () => void;
}

export function ProcessTrackerControl({
  filter,
  trafficProcesses,
  tunTarget = "all",
  visible = true,
  mobileDeviceId = null,
  onTrackPid,
  onToggleIncludeChildren,
  onClear,
}: ProcessTrackerControlProps) {
  const { t } = useI18n();
  const trackedPid = filter?.mode === "pid" ? filter : null;
  const mobileModeActive = filter?.mode === "mobile";
  const canPickMobile = Boolean(mobileDeviceId);

  const showMobileTab = tunTarget !== "host" && (tunTarget === "mobile" || canPickMobile);
  const showHostTab = tunTarget !== "mobile";

  const [open, setOpen] = React.useState(false);
  const [pickerScope, setPickerScope] = React.useState<"host" | "mobile">(
    tunTarget === "mobile" ? "mobile" : "host",
  );
  const [search, setSearch] = React.useState("");
  const [includeChildren, setIncludeChildren] = React.useState(trackedPid?.includeChildren ?? true);
  const [processes, setProcesses] = React.useState<RunningProcessDto[]>([]);
  const [loading, setLoading] = React.useState(false);
  const [loadError, setLoadError] = React.useState<string | null>(null);

  const trackRef = React.useRef<HTMLDivElement | null>(null);
  const mobileTabRef = React.useRef<HTMLButtonElement | null>(null);
  const hostTabRef = React.useRef<HTMLButtonElement | null>(null);
  const pillRef = React.useRef<HTMLSpanElement | null>(null);

  // Auto-close popover when hidden (e.g., switching back to Proxy mode).
  React.useEffect(() => {
    if (!visible && open) {
      setOpen(false);
    }
  }, [visible, open]);

  // Clamp picker scope strictly to the active TUN target.
  React.useEffect(() => {
    if (tunTarget === "host") {
      setPickerScope("host");
    } else if (tunTarget === "mobile") {
      setPickerScope("mobile");
    } else if (!canPickMobile) {
      setPickerScope("host");
    }
  }, [tunTarget, canPickMobile]);

  React.useEffect(() => {
    if (trackedPid) setIncludeChildren(trackedPid.includeChildren);
  }, [trackedPid?.includeChildren]);

  const effectiveScope: "host" | "mobile" =
    tunTarget === "host"
      ? "host"
      : tunTarget === "mobile"
        ? "mobile"
        : pickerScope === "mobile" && canPickMobile
          ? "mobile"
          : "host";

  const syncScopePill = React.useCallback((instant: boolean) => {
    const track = trackRef.current;
    const pill = pillRef.current;
    const activeBtn = effectiveScope === "mobile" ? mobileTabRef.current : hostTabRef.current;
    if (!track || !pill || !activeBtn) return;
    if (instant) track.dataset.noAnim = "true";
    pill.style.setProperty("--pill-x", `${activeBtn.offsetLeft}px`);
    pill.style.setProperty("--pill-w", `${activeBtn.offsetWidth}px`);
    pill.dataset.tone = effectiveScope === "mobile" ? "mobile" : "host";
    pill.dataset.live = "true";
    if (instant) {
      requestAnimationFrame(() => {
        requestAnimationFrame(() => {
          delete track.dataset.noAnim;
        });
      });
    }
  }, [effectiveScope]);

  React.useLayoutEffect(() => {
    if (!open) return;
    const bothTabs = showMobileTab && showHostTab;
    syncScopePill(!bothTabs);
  }, [open, effectiveScope, showMobileTab, showHostTab, syncScopePill]);

  const loadGenRef = React.useRef(0);
  const loadProcesses = React.useCallback(async () => {
    const gen = ++loadGenRef.current;
    if (effectiveScope === "mobile" && !mobileDeviceId) {
      setProcesses([]);
      setLoadError(null);
      setLoading(false);
      return;
    }
    setLoading(true);
    setLoadError(null);
    try {
      const list =
        effectiveScope === "mobile" && mobileDeviceId
          ? await backend.mobileListProcesses(mobileDeviceId)
          : await backend.processListRunning();
      if (gen !== loadGenRef.current) return;
      setProcesses(list);
    } catch (err) {
      if (gen !== loadGenRef.current) return;
      setLoadError(err instanceof Error ? err.message : String(err));
      setProcesses([]);
    } finally {
      if (gen === loadGenRef.current) {
        setLoading(false);
      }
    }
  }, [effectiveScope, mobileDeviceId]);

  React.useEffect(() => {
    if (open) {
      void loadProcesses();
    }
  }, [open, loadProcesses]);

  const needle = search.trim().toLowerCase();
  const directPid = /^\d+$/.test(search.trim()) ? Number.parseInt(search.trim(), 10) : null;

  const scopedTraffic = React.useMemo(() => {
    if (effectiveScope === "mobile") {
      return trafficProcesses
        .filter((p) => p.name.toLowerCase().startsWith("android"))
        .map((p) => ({
          ...p,
          name: p.name.replace(/^Android\s*·\s*/i, "").trim() || p.name,
        }));
    }
    return trafficProcesses.filter((p) => !p.name.toLowerCase().startsWith("android"));
  }, [trafficProcesses, effectiveScope]);

  const filteredTraffic = React.useMemo(() => {
    if (!needle) return scopedTraffic;
    return scopedTraffic.filter(
      (p) => p.name.toLowerCase().includes(needle) || String(p.pid).includes(needle),
    );
  }, [scopedTraffic, needle]);

  const filteredOs = React.useMemo(() => {
    const base = needle
      ? processes.filter(
          (p) => p.name.toLowerCase().includes(needle) || String(p.pid).includes(needle),
        )
      : processes;
    return base.slice(0, 100);
  }, [processes, needle]);

  const handleSelectProcess = (pid: number, name: string | null) => {
    onTrackPid(
      pid,
      name,
      includeChildren,
      effectiveScope,
      effectiveScope === "mobile" ? mobileDeviceId : null,
    );
    setOpen(false);
    setSearch("");
  };

  const handleSwitchChildren = () => {
    const checked = !includeChildren;
    setIncludeChildren(checked);
    if (trackedPid) {
      onToggleIncludeChildren(checked);
    }
  };

  const descendantSuffix =
    trackedPid && trackedPid.includeChildren && trackedPid.trackedPids.length > 1
      ? ` (+${trackedPid.trackedPids.length - 1})`
      : "";

  const hasFilter = filter !== null;
  const triggerLabel = mobileModeActive
    ? t("header.filterMobileApps")
    : trackedPid
      ? `${trackedPid.rootName}${descendantSuffix}`
      : tunTarget === "mobile"
        ? t("header.filterMobileApps")
        : tunTarget === "host"
          ? t("header.filterAllPcApps")
          : t("header.filterAllApps");

  const bothTabs = showMobileTab && showHostTab;

  return (
    <div data-tone={tunTarget} className="rs-process inline-flex shrink-0 items-center">
      <Popover open={open} onOpenChange={setOpen}>
        <PopoverTrigger asChild>
          <button
            type="button"
            data-testid="pid-filter-trigger"
            aria-label={
              hasFilter
                ? t("header.pidTrackActiveAria", { label: triggerLabel })
                : triggerLabel
            }
            title={
              trackedPid
                ? `${triggerLabel} · ${t("header.pidTrackActiveTitle", { count: trackedPid.trackedPids.length })}`
                : triggerLabel
            }
            className={cn(
              "rs-press rs-hdr-pill max-w-[196px] focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring",
              hasFilter && "rounded-r-none pr-2 font-medium rs-filter-active",
              !hasFilter && tunTarget === "mobile" && "font-medium rs-hdr-pill-mobile",
            )}
          >
            {hasFilter ? (
              trackedPid?.scope === "mobile" || mobileModeActive ? (
                <Smartphone className="h-3 w-3 shrink-0" aria-hidden="true" />
              ) : (
                <span
                  aria-hidden="true"
                  className={cn(
                    "h-1.5 w-1.5 shrink-0 rounded-full",
                    trackedPid && !trackedPid.alive ? "bg-[var(--warn-fg)]" : "bg-[var(--capture-host)]",
                  )}
                />
              )
            ) : tunTarget === "mobile" ? (
              <Smartphone className="h-3 w-3 shrink-0" aria-hidden="true" />
            ) : tunTarget === "host" ? (
              <Monitor className="h-3 w-3 shrink-0 text-muted-foreground" aria-hidden="true" />
            ) : (
              <LayoutGrid className="h-3 w-3 shrink-0 text-muted-foreground" aria-hidden="true" />
            )}
            <span className={cn("truncate", trackedPid && "tabular-nums")}>{triggerLabel}</span>
            {!hasFilter && (
              <ChevronDown className="h-3 w-3 shrink-0 text-muted-foreground" aria-hidden="true" />
            )}
          </button>
        </PopoverTrigger>

        {hasFilter && (
          <button
            type="button"
            onClick={onClear}
            aria-label={t("header.pidTrackClear")}
            title={t("header.pidTrackClear")}
            className="rs-press rs-filter-active inline-flex h-7 w-7 cursor-pointer items-center justify-center rounded-r-full border border-l-0 hover:opacity-85 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring"
          >
            <X className="h-3 w-3" aria-hidden="true" />
          </button>
        )}

        <PopoverContent
          side="bottom"
          align="center"
          sideOffset={6}
          className="w-80 overflow-y-auto rounded-lg border-frame-line p-0 shadow-floating"
        >
          <div className="divide-y divide-border text-xs">
            {/* Header */}
            <div className="flex items-center justify-between gap-2 bg-sidebar px-3 py-2">
              <span className="font-semibold text-foreground">
                {t("header.pidPopoverShortTitle")}
              </span>
              <Button
                type="button"
                variant="ghost"
                size="icon-xs"
                disabled={loading}
                onClick={() => void loadProcesses()}
                aria-label={t("common.refresh")}
                title={t("common.refresh")}
              >
                <RefreshCw className={cn("h-3 w-3", loading && "animate-spin")} aria-hidden="true" />
              </Button>
            </div>

            {/* Context-scoped tabs: PC mode shows only PC tab; Mobile shows only Mobile tab; All shows both when device running */}
            <div className="bg-[var(--chrome)] px-2.5 py-2">
              <div
                ref={trackRef}
                role="group"
                aria-label={t("header.pidScopeAria")}
                className="rs-seg-track w-full"
              >
                <span ref={pillRef} className="rs-seg-pill" aria-hidden="true" />
                {showMobileTab && (
                  <button
                    ref={mobileTabRef}
                    type="button"
                    data-testid="pid-scope-mobile"
                    data-live="true"
                    data-tone="mobile"
                    aria-pressed={effectiveScope === "mobile"}
                    onClick={() => setPickerScope("mobile")}
                    className={cn(
                      "rs-seg-btn h-6 w-full rounded focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring",
                      !bothTabs && "cursor-default",
                    )}
                  >
                    <Smartphone className="h-3 w-3 shrink-0" aria-hidden="true" />
                    <span>{t("header.pidScopeMobileTab")}</span>
                  </button>
                )}
                {showHostTab && (
                  <button
                    ref={hostTabRef}
                    type="button"
                    data-testid="pid-scope-host"
                    data-live="true"
                    data-tone="host"
                    aria-pressed={effectiveScope === "host"}
                    onClick={() => setPickerScope("host")}
                    className={cn(
                      "rs-seg-btn h-6 w-full rounded focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring",
                      !bothTabs && "cursor-default",
                    )}
                  >
                    <Monitor className="h-3 w-3 shrink-0" aria-hidden="true" />
                    <span>{t("header.pidScopeHostTab")}</span>
                  </button>
                )}
              </div>
            </div>

            {/* Include child PIDs switch + search */}
            <div className="space-y-2 p-2.5">
              <button
                type="button"
                role="switch"
                aria-checked={includeChildren}
                onClick={handleSwitchChildren}
                className="rs-switch-trigger flex h-7 w-full cursor-pointer items-center justify-between gap-2 rounded px-1 text-left focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring"
              >
                <span className="font-medium text-foreground">
                  {t("header.pidIncludeChildrenShort")}
                </span>
                <span
                  className="rs-switch"
                  data-on={String(includeChildren)}
                  data-tone={effectiveScope === "mobile" ? "mobile" : "host"}
                  aria-hidden="true"
                >
                  <span className="rs-switch-thumb" />
                </span>
              </button>

              <input
                type="search"
                value={search}
                onChange={(e) => setSearch(e.target.value)}
                placeholder={t("header.pidSearchShort")}
                aria-label={t("header.pidSearchShort")}
                className="h-7 w-full rounded-sm border border-input bg-raised px-2.5 font-mono text-xs text-foreground placeholder:text-muted-foreground focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring"
              />

              {directPid != null && directPid > 0 && !(effectiveScope === "mobile" && !mobileDeviceId) && (
                <button
                  type="button"
                  onClick={() => handleSelectProcess(directPid, null)}
                  className="rs-press h-7 w-full cursor-pointer rounded-lg bg-primary px-2 font-mono text-xs font-medium text-primary-foreground tabular-nums hover:opacity-90 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring"
                >
                  {t("header.pidTrackDirect", { pid: directPid })}
                </button>
              )}
            </div>

            {/* Process lists */}
            <div className="max-h-64 divide-y divide-border overflow-y-auto overscroll-contain">
              {filteredTraffic.map((p) => {
                const isSel = trackedPid?.rootPid === p.pid && trackedPid?.scope === effectiveScope;
                return (
                  <button
                    key={`traffic-${p.pid}`}
                    type="button"
                    onClick={() => handleSelectProcess(p.pid, p.name)}
                    className={cn(
                      "flex h-9 w-full cursor-pointer items-center justify-between gap-2 px-3 text-left transition-colors hover:bg-accent focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-inset focus-visible:ring-ring",
                      isSel && "bg-accent/70 font-medium",
                    )}
                  >
                    <span className="inline-flex min-w-0 items-center gap-1.5">
                      <span
                        aria-hidden="true"
                        className="h-1.5 w-1.5 shrink-0 rounded-full"
                        style={{
                          backgroundColor:
                            effectiveScope === "mobile"
                              ? "var(--capture-mobile)"
                              : "var(--capture-host)",
                        }}
                      />
                      <span className="truncate font-medium text-foreground">{p.name}</span>
                    </span>
                    <span className="inline-flex shrink-0 items-center gap-1.5 font-mono text-muted-foreground tabular-nums">
                      <span>{p.pid}</span>
                      <span className="rounded-full border border-border bg-[var(--chrome)] px-1.5 text-[11px] text-foreground">
                        {p.count}
                      </span>
                    </span>
                  </button>
                );
              })}

              {loadError ? (
                <p role="alert" className="px-3 py-2 text-xs text-[var(--err-fg)]">
                  {loadError}
                </p>
              ) : loading && processes.length === 0 ? (
                <p role="status" className="px-3 py-4 text-center text-xs text-muted-foreground">
                  {t("common.loading")}
                </p>
              ) : filteredOs.length === 0 && filteredTraffic.length === 0 ? (
                <p className="px-3 py-4 text-center text-xs text-muted-foreground">
                  {t("header.pidNoMatch")}
                </p>
              ) : (
                filteredOs.map((p) => {
                  const isSel = trackedPid?.rootPid === p.pid && trackedPid?.scope === effectiveScope;
                  return (
                    <button
                      key={p.pid}
                      type="button"
                      onClick={() => handleSelectProcess(p.pid, p.name)}
                      className={cn(
                        "flex h-9 w-full cursor-pointer items-center justify-between gap-2 px-3 text-left transition-colors hover:bg-accent focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-inset focus-visible:ring-ring",
                        isSel && "bg-accent/70 font-medium",
                      )}
                    >
                      <span className="inline-flex min-w-0 items-center gap-1.5">
                        <span
                          aria-hidden="true"
                          className="h-1.5 w-1.5 shrink-0 rounded-full"
                          style={{
                            backgroundColor:
                              effectiveScope === "mobile"
                                ? "var(--capture-mobile)"
                                : "var(--capture-host)",
                          }}
                        />
                        <span className="truncate font-medium text-foreground">{p.name}</span>
                      </span>
                      <span className="inline-flex shrink-0 items-center gap-1.5 font-mono text-muted-foreground tabular-nums">
                        <span>{p.pid}</span>
                        {p.childCount > 0 && (
                          <span className="rounded-full border border-border bg-[var(--chrome)] px-1.5 text-[11px] text-foreground">
                            +{p.childCount}
                          </span>
                        )}
                      </span>
                    </button>
                  );
                })
              )}
            </div>
          </div>
        </PopoverContent>
      </Popover>
    </div>
  );
}
