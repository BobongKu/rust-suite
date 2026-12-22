import * as React from "react";
import { ChevronDown, Loader2, Monitor, ShieldAlert, Smartphone } from "lucide-react";
import { backend } from "@/bridge/client";
import type { ProxyStatusDto, ToolId, TunCaptureScope, TunStatusDto } from "@/bridge/types";
import { TunInstallFlowDialogs } from "@/components/workbench/CaptureControl";
import {
  ProcessTrackerControl,
  type HeaderTrafficFilter,
  type TrafficProcessHint,
} from "@/components/workbench/ProcessTrackerControl";
import { Popover, PopoverContent, PopoverTrigger } from "@/components/ui/popover";
import { useI18n } from "@/lib/i18n";
import { cn } from "@/lib/utils";

export interface MobileHeaderState {
  runningDeviceId: string | null;
  runningDeviceName: string | null;
  runningDeviceApiLevel?: number | null;
  runningDeviceSerial?: string | null;
  runningDeviceIsEmulator?: boolean;
  runningDeviceState?: string | null;
  firstStoppedAvdName?: string | null;
  proxyWired: boolean;
  caInstalled: boolean;
  caStatus?: string | null;
  ebpfRunning: boolean;
  ebpfStatus?: string | null;
  captureActive: boolean;
  captureSessionState?: string | null;
  quicFallback?: boolean;
  ipv6TcpBlock?: boolean;
  busy: boolean;
}

interface HeaderCaptureStripProps {
  proxyStatus: ProxyStatusDto;
  tunStatus?: TunStatusDto;
  onTunStatusChange?: (next: TunStatusDto) => void;
  onSelectTunTarget?: (target: TunCaptureScope) => Promise<void> | void;
  certificateTrusted?: boolean;
  onTrustOsCa?: () => Promise<void> | void;
  tcpRunning: boolean;
  udpRunning: boolean;
  mobileState?: MobileHeaderState;
  onToggleMobileCapture?: () => void;
  onReinstallMobileCa?: (deviceId: string) => void;
  onToggleMobilePower?: () => void;
  onToggleMobileQuicFallback?: (enabled: boolean) => void;
  trafficFilter?: HeaderTrafficFilter | null;
  trafficProcesses?: TrafficProcessHint[];
  mobileTrafficCount?: number;
  onTrackMobileOnly?: () => void;
  onTrackProcess?: (
    rootPid: number,
    rootName: string | null,
    includeChildren: boolean,
    scope: "host" | "mobile",
    deviceId: string | null,
  ) => void;
  onToggleTrackChildren?: (includeChildren: boolean) => void;
  onClearTrafficFilter?: () => void;
  onSelectTool: (tool: ToolId) => void;
  onNotifyError?: (message: string) => void;
}

/**
 * Dynamic Morphing Capture Island (v12) with strict contextual progressive disclosure:
 * - Proxy mode (TUN OFF): ONLY ( ● Proxy HTTP │ TUN [○─] ) visible; app filter & device pill collapsed (0fr, zero gap).
 * - TUN hover peek: target selector (전체 / PC / 모바일) + read-only HTTP/TCP/UDP pills spring open with 1-line hint.
 * - TUN · PC: green island + ONLY app filter pill ("모든 PC 앱").
 * - TUN · 모바일 / 전체: blue / teal island + app filter pill + quick mobile pill (API XX ● ▾).
 */
export function HeaderCaptureStrip({
  proxyStatus,
  tunStatus,
  onTunStatusChange,
  onSelectTunTarget,
  certificateTrusted,
  onTrustOsCa,
  mobileState,
  onToggleMobileCapture,
  onReinstallMobileCa,
  onToggleMobilePower,
  onToggleMobileQuicFallback,
  trafficFilter = null,
  trafficProcesses = [],
  mobileTrafficCount = 0,
  onTrackMobileOnly,
  onTrackProcess,
  onToggleTrackChildren,
  onClearTrafficFilter,
  onSelectTool,
  onNotifyError,
}: HeaderCaptureStripProps) {
  const { t } = useI18n();
  const [tunBusy, setTunBusy] = React.useState(false);
  const [trustBusy, setTrustBusy] = React.useState(false);
  const [installOpen, setInstallOpen] = React.useState(false);
  const [tunPeek, setTunPeek] = React.useState(false);
  const [previewTarget, setPreviewTarget] = React.useState<TunCaptureScope | null>(null);
  const [selectedTarget, setSelectedTarget] = React.useState<TunCaptureScope>(
    tunStatus?.captureScope ?? "all",
  );
  const [pulsing, setPulsing] = React.useState(false);
  const [deviceOpen, setDeviceOpen] = React.useState(false);

  const leaveTimerRef = React.useRef<number | null>(null);
  const pulseTimerRef = React.useRef<number | null>(null);
  const prevTunRunningRef = React.useRef<boolean>(Boolean(tunStatus?.running));
  const targetTrackRef = React.useRef<HTMLDivElement | null>(null);
  const targetPillRef = React.useRef<HTMLSpanElement | null>(null);
  const targetBtnRefs = React.useRef<Record<TunCaptureScope, HTMLButtonElement | null>>({
    all: null,
    host: null,
    mobile: null,
  });

  const tunRunning = Boolean(tunStatus?.running);
  const tunInstalled = Boolean(tunStatus?.installed);
  const tunSupported = tunStatus?.supported ?? false;
  const proxyActive = !tunRunning && proxyStatus.listening;
  const activeTarget: TunCaptureScope = tunRunning
    ? (tunStatus?.captureScope ?? selectedTarget)
    : selectedTarget;
  const displayTarget: TunCaptureScope =
    !tunRunning && previewTarget ? previewTarget : activeTarget;
  const bloomOpen = tunRunning || tunPeek;
  const showDevicePill = tunRunning && (activeTarget === "mobile" || activeTarget === "all");

  const mobileActive = Boolean(mobileState?.captureActive);
  const mobileEbpfRunning = Boolean(mobileState?.ebpfRunning);
  const mobileBusy = Boolean(mobileState?.busy);
  const mobileHasDevice = Boolean(mobileState?.runningDeviceId);
  const mobileIsEmulator = mobileState?.runningDeviceIsEmulator ?? true;
  const mobileQuicFallback = mobileState?.quicFallback ?? true;

  React.useEffect(() => {
    if (tunStatus?.captureScope) {
      setSelectedTarget(tunStatus.captureScope);
    }
  }, [tunStatus?.captureScope]);

  // One-shot pulse ring when TUN turns ON.
  React.useEffect(() => {
    if (!prevTunRunningRef.current && tunRunning) {
      setPulsing(false);
      const raf = window.requestAnimationFrame(() => setPulsing(true));
      if (pulseTimerRef.current != null) window.clearTimeout(pulseTimerRef.current);
      pulseTimerRef.current = window.setTimeout(() => setPulsing(false), 560);
      prevTunRunningRef.current = tunRunning;
      return () => window.cancelAnimationFrame(raf);
    }
    prevTunRunningRef.current = tunRunning;
  }, [tunRunning]);

  React.useEffect(() => {
    return () => {
      if (leaveTimerRef.current != null) window.clearTimeout(leaveTimerRef.current);
      if (pulseTimerRef.current != null) window.clearTimeout(pulseTimerRef.current);
    };
  }, []);

  // Auto-close mobile quick popover when hidden (Proxy or TUN · PC mode).
  React.useEffect(() => {
    if (!showDevicePill && deviceOpen) {
      setDeviceOpen(false);
    }
  }, [showDevicePill, deviceOpen]);

  const syncTargetPill = React.useCallback(
    (instant: boolean) => {
      const track = targetTrackRef.current;
      const pill = targetPillRef.current;
      const activeBtn = targetBtnRefs.current[displayTarget];
      if (!track || !pill || !activeBtn) return;
      if (instant) track.dataset.noAnim = "true";
      pill.style.setProperty("--pill-x", `${activeBtn.offsetLeft}px`);
      pill.style.setProperty("--pill-w", `${activeBtn.offsetWidth}px`);
      pill.dataset.tone = displayTarget;
      pill.dataset.live = String(tunRunning);
      if (instant) {
        requestAnimationFrame(() => {
          requestAnimationFrame(() => {
            delete track.dataset.noAnim;
          });
        });
      }
    },
    [displayTarget, tunRunning],
  );

  React.useLayoutEffect(() => {
    syncTargetPill(false);
  }, [displayTarget, tunRunning, bloomOpen, syncTargetPill]);

  React.useEffect(() => {
    const track = targetTrackRef.current;
    if (!track || typeof ResizeObserver === "undefined") return;
    const ro = new ResizeObserver(() => syncTargetPill(true));
    ro.observe(track);
    return () => ro.disconnect();
  }, [syncTargetPill]);

  const enterTunRegion = () => {
    if (leaveTimerRef.current != null) {
      window.clearTimeout(leaveTimerRef.current);
      leaveTimerRef.current = null;
    }
    if (!tunPeek) {
      setTunPeek(true);
      window.requestAnimationFrame(() => syncTargetPill(true));
    }
  };

  const leaveTunRegion = () => {
    if (leaveTimerRef.current != null) window.clearTimeout(leaveTimerRef.current);
    leaveTimerRef.current = window.setTimeout(() => {
      setTunPeek(false);
      setPreviewTarget(null);
    }, 180);
  };

  const handleTunFocusOut = (e: React.FocusEvent<HTMLDivElement>) => {
    if (!e.currentTarget.contains(e.relatedTarget as Node | null)) {
      leaveTunRegion();
    }
  };

  const startTun = React.useCallback(
    async (scope: TunCaptureScope) => {
      if (tunBusy) return;
      if (!tunStatus) {
        onSelectTool("udp");
        return;
      }
      if (!tunInstalled) {
        if (tunSupported) {
          setInstallOpen(true);
        } else {
          onSelectTool("udp");
        }
        return;
      }
      setTunBusy(true);
      try {
        const next = await backend.tunStart(scope);
        onTunStatusChange?.(next);
      } catch (err) {
        onNotifyError?.(err instanceof Error ? err.message : String(err));
      } finally {
        setTunBusy(false);
      }
    },
    [tunBusy, tunStatus, tunInstalled, tunSupported, onSelectTool, onTunStatusChange, onNotifyError],
  );

  const stopTun = React.useCallback(async () => {
    if (tunBusy || !tunRunning) return;
    setTunBusy(true);
    try {
      const next = await backend.tunStop();
      onTunStatusChange?.(next);
    } catch (err) {
      onNotifyError?.(err instanceof Error ? err.message : String(err));
    } finally {
      setTunBusy(false);
    }
  }, [tunBusy, tunRunning, onTunStatusChange, onNotifyError]);

  const handleProxyClick = () => {
    setTunPeek(false);
    setPreviewTarget(null);
    if (tunRunning) {
      void stopTun();
    } else {
      onSelectTool("proxy");
    }
  };

  const handleTunToggle = () => {
    if (tunRunning) {
      void stopTun();
    } else {
      void handleSelectTarget(selectedTarget);
    }
  };

  const handleSelectTarget = async (target: TunCaptureScope) => {
    setSelectedTarget(target);
    setPreviewTarget(null);
    if (!tunRunning) {
      if (onSelectTunTarget && tunInstalled) {
        setTunBusy(true);
        try {
          await onSelectTunTarget(target);
        } catch (err) {
          onNotifyError?.(err instanceof Error ? err.message : String(err));
        } finally {
          setTunBusy(false);
        }
      } else {
        await startTun(target);
      }
      return;
    }

    if (onSelectTunTarget) {
      setTunBusy(true);
      try {
        await onSelectTunTarget(target);
      } catch (err) {
        onNotifyError?.(err instanceof Error ? err.message : String(err));
      } finally {
        setTunBusy(false);
      }
      return;
    }

    setTunBusy(true);
    try {
      const next = await backend.tunSetCaptureScope(target);
      onTunStatusChange?.(next);
    } catch (err) {
      onNotifyError?.(err instanceof Error ? err.message : String(err));
    } finally {
      setTunBusy(false);
    }
  };

  const handleTrustOsCa = async () => {
    if (trustBusy || !onTrustOsCa) return;
    setTrustBusy(true);
    try {
      await onTrustOsCa();
    } catch (err) {
      onNotifyError?.(err instanceof Error ? err.message : String(err));
    } finally {
      setTrustBusy(false);
    }
  };

  const hintText =
    displayTarget === "all"
      ? t("header.hintAll")
      : displayTarget === "host"
        ? t("header.hintHost")
        : t("header.hintMobile");
  const showHint = !tunRunning && tunPeek;

  const toneColorVar =
    displayTarget === "all"
      ? "var(--capture-all)"
      : displayTarget === "host"
        ? "var(--capture-host)"
        : "var(--capture-mobile)";

  const devicePillLabel = mobileHasDevice
    ? mobileState?.runningDeviceApiLevel
      ? `API ${mobileState.runningDeviceApiLevel}`
      : (mobileState?.runningDeviceName ?? t("header.devicePillNoDevice"))
    : t("header.devicePillNoDevice");

  const deviceDotColor = !mobileHasDevice
    ? "var(--muted-foreground)"
    : mobileActive && showDevicePill
      ? "var(--capture-mobile)"
      : "var(--capture-host)";

  const proxyTitle = tunRunning
    ? t("header.modeProxyTitleSwitch")
    : t("header.modeProxyTitleActive");

  const tunTitle = tunRunning
    ? t("header.modeTunTitleActive", { iface: tunStatus?.interfaceName ?? "utun" })
    : tunInstalled
      ? t("header.modeTunTitleStart")
      : t("header.modeTunTitleInstall");

  return (
    <>
      <div
        role="group"
        aria-label={t("header.captureGroupAria")}
        className="rs-capture relative flex shrink-0 items-center"
      >
        {/* MORPHING CAPTURE ISLAND */}
        <div
          id="capture-island"
          data-live={String(tunRunning)}
          data-peek={String(!tunRunning && tunPeek)}
          data-tone={displayTarget}
          className={cn("rs-island shrink-0", pulsing && "is-pulsing")}
        >
          {/* Proxy side */}
          <button
            type="button"
            disabled={tunBusy}
            aria-pressed={proxyActive}
            title={proxyTitle}
            onClick={handleProxyClick}
            className={cn(
              "rs-press inline-flex h-6 shrink-0 cursor-pointer items-center gap-1.5 rounded-full px-2.5 text-xs focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring disabled:cursor-not-allowed disabled:opacity-60",
              proxyActive
                ? "font-semibold text-foreground"
                : "text-muted-foreground hover:bg-accent hover:text-foreground",
            )}
            style={
              proxyActive
                ? { backgroundColor: "color-mix(in srgb, var(--capture-host) 13%, transparent)" }
                : undefined
            }
          >
            <span
              aria-hidden="true"
              className="h-1.5 w-1.5 shrink-0 rounded-full"
              style={{
                backgroundColor: proxyActive ? "var(--capture-host)" : "var(--muted-foreground)",
                opacity: proxyActive ? 1 : 0.45,
              }}
            />
            <span>{t("header.modeProxy")}</span>
            <span className="rs-bloom" data-open={String(!tunRunning)} aria-hidden="true">
              <span className="rs-bloom-inner">
                <span
                  className="ml-1 font-mono text-[11px] font-semibold"
                  style={{ color: "var(--capture-host)" }}
                >
                  HTTP
                </span>
              </span>
            </span>
          </button>

          <span className="mx-1 h-4 w-px shrink-0 bg-border" aria-hidden="true" />

          {/* TUN hover-peek region */}
          <div
            className="inline-flex items-center"
            onMouseEnter={enterTunRegion}
            onMouseLeave={(event) => {
              if (!event.currentTarget.querySelector(":focus-visible")) leaveTunRegion();
            }}
            onFocus={enterTunRegion}
            onBlur={handleTunFocusOut}
          >
            <button
              type="button"
              role="switch"
              disabled={tunBusy}
              aria-checked={tunRunning}
              title={tunTitle}
              onClick={handleTunToggle}
              className="rs-switch-trigger rs-press inline-flex h-6 cursor-pointer items-center gap-1.5 rounded-full px-2 text-xs hover:bg-accent focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring disabled:cursor-not-allowed disabled:opacity-60"
            >
              <span
                className={cn(
                  tunRunning ? "font-semibold" : "font-medium text-muted-foreground",
                )}
                style={tunRunning ? { color: toneColorVar } : undefined}
              >
                {t("header.modeTun")}
              </span>
              {tunBusy ? (
                <Loader2 className="h-3 w-3 shrink-0 animate-spin text-muted-foreground" aria-hidden="true" />
              ) : (
                <span
                  className="rs-switch"
                  data-on={String(tunRunning)}
                  data-tone={displayTarget}
                  aria-hidden="true"
                >
                  <span className="rs-switch-thumb" />
                </span>
              )}
            </button>

            {/* Blooming targets + read-only HTTP/TCP/UDP status */}
            <div id="tun-bloom" inert={!bloomOpen} className="rs-bloom" data-open={String(bloomOpen)}>
              <div className="rs-bloom-inner">
                <div className="rs-bloom-content pl-1 pr-1.5">
                  <div
                    ref={targetTrackRef}
                    role="group"
                    aria-label={t("header.targetGroupAria")}
                    className="rs-seg-inner"
                  >
                    <span ref={targetPillRef} className="rs-seg-pill" aria-hidden="true" />

                    <button
                      ref={(el) => {
                        targetBtnRefs.current.all = el;
                      }}
                      type="button"
                      disabled={tunBusy}
                      data-testid="tun-target-all"
                      data-live={String(tunRunning)}
                      data-tone="all"
                      aria-pressed={displayTarget === "all"}
                      onClick={() => void handleSelectTarget("all")}
                      onMouseEnter={() => setPreviewTarget("all")}
                      onMouseLeave={() => setPreviewTarget(null)}
                      className="rs-seg-btn h-6 px-2 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring disabled:opacity-60"
                    >
                      <span className="inline-flex items-center gap-[2px]" aria-hidden="true">
                        <i
                          className="inline-block h-[5px] w-[5px] rounded-full"
                          style={{ backgroundColor: "var(--capture-host)" }}
                        />
                        <i
                          className="inline-block h-[5px] w-[5px] rounded-full"
                          style={{ backgroundColor: "var(--capture-mobile)" }}
                        />
                      </span>
                      <span>{t("header.targetAll")}</span>
                    </button>

                    <button
                      ref={(el) => {
                        targetBtnRefs.current.host = el;
                      }}
                      type="button"
                      disabled={tunBusy}
                      data-testid="tun-target-host"
                      data-live={String(tunRunning)}
                      data-tone="host"
                      aria-pressed={displayTarget === "host"}
                      onClick={() => void handleSelectTarget("host")}
                      onMouseEnter={() => setPreviewTarget("host")}
                      onMouseLeave={() => setPreviewTarget(null)}
                      className="rs-seg-btn h-6 px-2 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring disabled:opacity-60"
                    >
                      <Monitor className="h-3 w-3 shrink-0" aria-hidden="true" />
                      <span>{t("header.targetHost")}</span>
                    </button>

                    <button
                      ref={(el) => {
                        targetBtnRefs.current.mobile = el;
                      }}
                      type="button"
                      disabled={tunBusy}
                      data-testid="tun-target-mobile"
                      data-live={String(tunRunning)}
                      data-tone="mobile"
                      aria-pressed={displayTarget === "mobile"}
                      onClick={() => void handleSelectTarget("mobile")}
                      onMouseEnter={() => setPreviewTarget("mobile")}
                      onMouseLeave={() => setPreviewTarget(null)}
                      className="rs-seg-btn h-6 px-2 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring disabled:opacity-60"
                    >
                      <Smartphone className="h-3 w-3 shrink-0" aria-hidden="true" />
                      <span>{t("header.targetMobile")}</span>
                    </button>
                  </div>

                  <span className="mx-0.5 h-3.5 w-px shrink-0 bg-border" aria-hidden="true" />

                  <div
                    role="status"
                    aria-label={t("header.protoStatusAria")}
                    className="inline-flex items-center gap-1"
                  >
                    <span className="rs-proto-badge" data-tone={displayTarget} data-preview={String(!tunRunning)}>
                      HTTP
                    </span>
                    <span className="rs-proto-badge" data-tone={displayTarget} data-preview={String(!tunRunning)}>
                      TCP
                    </span>
                    <span className="rs-proto-badge" data-tone={displayTarget} data-preview={String(!tunRunning)}>
                      UDP
                    </span>
                  </div>
                </div>
              </div>
            </div>
          </div>
        </div>

        {/* CA untrusted warning pill — strictly hidden when trusted or unknown */}
        {certificateTrusted === false && (
          <button
            type="button"
            data-testid="btn-hdr-ca-untrusted"
            aria-label={trustBusy ? t("header.caTrusting") : t("header.caUntrustedLabel")}
            disabled={trustBusy || !onTrustOsCa}
            title={t("header.caUntrustedTitle")}
            onClick={() => void handleTrustOsCa()}
            className="rs-press ml-2 inline-flex h-7 shrink-0 cursor-pointer items-center gap-1.5 rounded-full border border-[var(--warn-fg)]/40 bg-[var(--warn-bg)] px-2.5 text-xs font-medium text-[var(--warn-fg)] hover:opacity-90 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring disabled:cursor-not-allowed disabled:opacity-60"
          >
            {trustBusy ? (
              <Loader2 className="h-3.5 w-3.5 shrink-0 animate-spin" aria-hidden="true" />
            ) : (
              <ShieldAlert className="h-3.5 w-3.5 shrink-0" aria-hidden="true" />
            )}
            <span>{trustBusy ? t("header.caTrusting") : t("header.caUntrustedLabel")}</span>
          </button>
        )}

        {/* App Filter Pill — blooms ONLY when TUN is ON (0fr / 0px gap in Proxy mode) */}
        <div
          id="app-filter-bloom"
          data-testid="app-filter-bloom"
          data-open={String(tunRunning)}
          inert={!tunRunning}
          className="rs-bloom shrink-0"
        >
          <div className="rs-bloom-inner py-0.5">
            <div className="rs-bloom-content pl-2">
              {onTrackProcess && onToggleTrackChildren && onClearTrafficFilter && (
                <ProcessTrackerControl
                  filter={trafficFilter}
                  trafficProcesses={trafficProcesses}
                  tunTarget={activeTarget}
                  visible={tunRunning}
                  mobileDeviceId={mobileState?.runningDeviceId ?? null}
                  mobileDeviceName={mobileState?.runningDeviceName ?? null}
                  mobileCaptureActive={mobileActive}
                  mobileTrafficCount={mobileTrafficCount}
                  onTrackMobileOnly={onTrackMobileOnly}
                  onTrackPid={onTrackProcess}
                  onToggleIncludeChildren={onToggleTrackChildren}
                  onClear={onClearTrafficFilter}
                />
              )}
            </div>
          </div>
        </div>

        {/* Quick Mobile Pill — blooms ONLY in TUN 모바일 / 전체 mode (0fr / 0px gap otherwise) */}
        <div
          id="device-bloom"
          data-testid="device-bloom"
          data-open={String(showDevicePill)}
          inert={!showDevicePill}
          className="rs-bloom shrink-0"
        >
          <div className="rs-bloom-inner py-0.5">
            <div className="rs-bloom-content pl-2">
              <Popover open={deviceOpen} onOpenChange={setDeviceOpen}>
                <PopoverTrigger asChild>
                  <button
                    type="button"
                    data-testid="btn-hdr-device"
                    aria-label={devicePillLabel}
                    title={devicePillLabel}
                    disabled={mobileBusy}
                    aria-expanded={deviceOpen}
                    className="rs-press rs-hdr-pill rs-hdr-pill-mobile font-medium focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring disabled:opacity-60"
                  >
                    <Smartphone className="h-3.5 w-3.5 shrink-0" aria-hidden="true" />
                    <span className="max-w-32 truncate font-mono tabular-nums">{devicePillLabel}</span>
                    {mobileBusy ? (
                      <Loader2 className="h-3 w-3 shrink-0 animate-spin" aria-hidden="true" />
                    ) : (
                      <span
                        aria-hidden="true"
                        className="h-1.5 w-1.5 shrink-0 rounded-full"
                        style={{
                          backgroundColor: deviceDotColor,
                          opacity: mobileHasDevice ? 1 : 0.45,
                        }}
                      />
                    )}
                    <ChevronDown className="h-3 w-3 shrink-0 text-muted-foreground" aria-hidden="true" />
                  </button>
                </PopoverTrigger>
                <PopoverContent
                  side="bottom"
                  align="end"
                  sideOffset={6}
                  className="w-[288px] overflow-hidden rounded-lg border-frame-line p-0 shadow-floating"
                >
                  <div className="divide-y divide-border text-xs">
                    <div className="flex items-center justify-between gap-2 bg-sidebar px-3 py-2.5">
                      <div className="min-w-0">
                        <div className="truncate font-semibold text-foreground">
                          {mobileState?.runningDeviceName ??
                            mobileState?.firstStoppedAvdName ??
                            t("header.devicePopoverTitle")}
                        </div>
                        <div className="truncate font-mono text-[11px] text-muted-foreground">
                          {mobileHasDevice
                            ? (mobileState?.runningDeviceSerial ?? mobileState?.runningDeviceId)
                            : t("header.deviceStopped")}
                        </div>
                      </div>
                      {((mobileHasDevice && mobileIsEmulator) || (!mobileHasDevice && mobileState?.firstStoppedAvdName)) && onToggleMobilePower && (
                        <button
                          type="button"
                          disabled={mobileBusy}
                          onClick={onToggleMobilePower}
                          className={cn(
                            "rs-press h-7 shrink-0 cursor-pointer rounded-full border px-2.5 text-xs font-medium disabled:opacity-60",
                            mobileHasDevice
                              ? "border-border bg-card text-foreground hover:bg-accent"
                              : "border-transparent bg-primary text-primary-foreground hover:opacity-90",
                          )}
                        >
                          {mobileHasDevice ? t("header.deviceStop") : t("header.deviceStart")}
                        </button>
                      )}
                    </div>

                    <div className="space-y-2.5 p-3">
                      <div className="flex items-center justify-between">
                        <span className="inline-flex items-center gap-1.5 text-muted-foreground">
                          <span
                            aria-hidden="true"
                            className="h-1.5 w-1.5 shrink-0 rounded-full"
                            style={{
                              backgroundColor: mobileState?.caInstalled
                                ? "var(--capture-host)"
                                : "var(--muted-foreground)",
                              opacity: mobileState?.caInstalled ? 1 : 0.45,
                            }}
                          />
                          <span>{t("header.deviceCaLabel")}</span>
                        </span>
                        <div className="inline-flex items-center gap-2">
                          <span className="font-medium text-foreground">
                            {mobileState?.caStatus === "partial"
                              ? t("mobile.statePartial")
                              : mobileState?.caInstalled
                                ? t("header.deviceCaInstalled")
                                : t("header.deviceCaOff")}
                          </span>
                          {mobileHasDevice && mobileState?.runningDeviceId && onReinstallMobileCa && (
                            <button
                              type="button"
                              disabled={mobileBusy}
                              onClick={() => onReinstallMobileCa(mobileState.runningDeviceId!)}
                              className="rs-press h-6 cursor-pointer rounded-full border border-border bg-[var(--chrome)] px-2 text-xs hover:bg-accent disabled:opacity-60"
                            >
                              {t("header.deviceCaReinstall")}
                            </button>
                          )}
                        </div>
                      </div>

                      <div className="flex items-center justify-between">
                        <span className="inline-flex items-center gap-1.5 text-muted-foreground">
                          <span
                            aria-hidden="true"
                            className="h-1.5 w-1.5 shrink-0 rounded-full"
                            style={{
                              backgroundColor: mobileEbpfRunning
                                ? "var(--capture-mobile)"
                                : "var(--muted-foreground)",
                              opacity: mobileEbpfRunning ? 1 : 0.45,
                            }}
                          />
                          <span>{t("header.deviceEbpfLabel")}</span>
                        </span>
                        <span className="font-medium text-foreground">
                          {mobileEbpfRunning
                            ? t("header.deviceEbpfActive")
                            : t("header.deviceEbpfIdle")}
                        </span>
                      </div>

                      <button
                        type="button"
                        role="switch"
                        disabled={!mobileHasDevice || !mobileIsEmulator || mobileBusy || !onToggleMobileQuicFallback}
                        aria-checked={mobileQuicFallback}
                        title={t("header.deviceQuicTitle")}
                        onClick={() => onToggleMobileQuicFallback?.(!mobileQuicFallback)}
                        className="rs-switch-trigger flex w-full cursor-pointer items-center justify-between gap-2 rounded border-t border-border pt-2 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring disabled:cursor-not-allowed disabled:opacity-55"
                      >
                        <span className="font-medium text-foreground">
                          {t("header.deviceQuicLabel")}
                        </span>
                        <span
                          className="rs-switch"
                          data-on={String(mobileQuicFallback)}
                          data-tone="warning"
                          aria-hidden="true"
                        >
                          <span className="rs-switch-thumb" />
                        </span>
                      </button>
                    </div>

                    <div className="flex items-center gap-1.5 bg-[var(--chrome)] p-2">
                      {onToggleMobileCapture && (
                        <button
                          type="button"
                          disabled={mobileBusy}
                          onClick={onToggleMobileCapture}
                          className={cn(
                            "rs-press h-7 flex-1 cursor-pointer rounded-full px-2.5 font-medium disabled:opacity-60",
                            mobileActive
                              ? "border border-[var(--err-fg)]/40 bg-[var(--err-bg)] text-[var(--err-fg)] hover:opacity-90"
                              : "bg-primary text-primary-foreground hover:opacity-90",
                          )}
                        >
                          {mobileActive
                            ? t("header.deviceCaptureStop")
                            : t("header.deviceCaptureStart")}
                        </button>
                      )}
                      <button
                        type="button"
                        onClick={() => {
                          setDeviceOpen(false);
                          onSelectTool("mobile");
                        }}
                        className="rs-press h-7 cursor-pointer rounded-full border border-border bg-card px-2.5 font-medium text-foreground hover:bg-accent"
                      >
                        {t("header.deviceOpenView")}
                      </button>
                    </div>
                  </div>
                </PopoverContent>
              </Popover>
            </div>
          </div>
        </div>

        {/* Hover-only 1-line peek hint below the island */}
        <div
          aria-live="polite"
          data-open={String(showHint)}
          className="rs-hover-hint absolute left-1/2 top-full z-40 mt-1.5 whitespace-nowrap rounded-full border border-border bg-card px-3 py-1 text-xs font-medium text-foreground shadow-md"
        >
          <span
            aria-hidden="true"
            className="mr-1.5 inline-block h-1.5 w-1.5 rounded-full align-middle"
            style={{ backgroundColor: toneColorVar }}
          />
          <span className="align-middle">{hintText}</span>
        </div>
      </div>

      {tunStatus && (
        <TunInstallFlowDialogs
          certificateTrusted={certificateTrusted}
          tunStatus={tunStatus}
          installOpen={installOpen}
          onInstallOpenChange={setInstallOpen}
          onTunStatusChange={onTunStatusChange}
          onNotifyError={onNotifyError}
        />
      )}
    </>
  );
}
