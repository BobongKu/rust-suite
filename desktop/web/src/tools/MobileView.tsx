import * as React from "react";
import { ChevronDown, Download, Plus, RefreshCw, Smartphone, Usb } from "lucide-react";
import { backend } from "@/bridge/client";
import type {
  ActiveProbeDto,
  MobileCaptureSessionDto,
  MobileDeviceDto,
  MobileFirewallStateDto,
  MobileStatusDto,
  RuntimeProbeEventDto,
  ToolId,
  TunCaptureScope,
} from "@/bridge/types";
import { SubTabStrip, type SubTabItem } from "@/components/workbench/SubTabStrip";
import { Button } from "@/components/ui/button";
import { Popover, PopoverContent, PopoverTrigger } from "@/components/ui/popover";
import { useI18n } from "@/lib/i18n";
import type { MobileHeaderState } from "@/components/workbench/HeaderCaptureStrip";
import { AddDeviceDialog } from "./mobile/AddDeviceDialog";
import { DevicesTab } from "./mobile/DevicesTab";
import { ProbesTab } from "./mobile/ProbesTab";
import { EventsTab } from "./mobile/EventsTab";
import { LogsTab } from "./mobile/LogsTab";

type MobileTabId = "devices" | "probes" | "events" | "logs";

interface MobileViewProps {
  proxyPort: number | null;
  mobileTrafficCount?: number;
  trackedMobilePids?: ReadonlySet<number> | null;
  trackedMobileLabel?: string | null;
  onClearMobileFilter?: () => void;
  selectedDeviceId?: string | null;
  onSelectDeviceId?: (id: string | null) => void;
  tunRunning?: boolean;
  tunInstalled?: boolean;
  tunCaptureScope?: TunCaptureScope;
  onStartTun?: () => void;
  onStartMobileCapture?: (deviceId: string) => Promise<string>;
  onStopMobileCapture?: (deviceId: string) => Promise<string>;
  onActivateMobileFilter?: () => void;
  refreshNonce?: number;
  onMobileStateSync?: (summary: Omit<MobileHeaderState, "busy">) => void;
  onOpenProxyHistory?: (opts?: { entryId?: number; mobileOnly?: boolean }) => void;
  onOpenTcpHistory?: (opts?: { packetId?: number }) => void;
  onJumpToTool?: (tool: ToolId) => void;
  onNotifyError?: (message: string) => void;
}

export function MobileView({
  proxyPort,
  trackedMobilePids = null,
  trackedMobileLabel = null,
  onClearMobileFilter,
  selectedDeviceId: controlledDeviceId = null,
  onSelectDeviceId,
  tunRunning = false,
  tunInstalled = true,
  tunCaptureScope,
  onStartTun,
  onStartMobileCapture,
  onStopMobileCapture,
  refreshNonce,
  onMobileStateSync,
  onOpenProxyHistory,
  onOpenTcpHistory,
  onJumpToTool,
  onNotifyError,
}: MobileViewProps) {
  const { t } = useI18n();
  const [tab, setTab] = React.useState<MobileTabId>("devices");
  const [status, setStatus] = React.useState<MobileStatusDto | null>(null);
  const [devices, setDevices] = React.useState<MobileDeviceDto[]>([]);
  const [probes, setProbes] = React.useState<ActiveProbeDto[]>([]);
  const [captureSession, setCaptureSession] = React.useState<MobileCaptureSessionDto | null>(null);
  const [firewall, setFirewall] = React.useState<MobileFirewallStateDto | null>(null);
  const [events, setEvents] = React.useState<RuntimeProbeEventDto[]>([]);
  const [localDeviceId, setLocalDeviceId] = React.useState<string>("");
  const [busy, setBusy] = React.useState(false);
  const [error, setError] = React.useState<string>("");
  const [addMenuOpen, setAddMenuOpen] = React.useState(false);
  const [addDialogMode, setAddDialogMode] = React.useState<"avd" | "connect" | "setup" | null>(null);

  const selectedDeviceId = controlledDeviceId ?? localDeviceId;
  const setSelectedDeviceId = React.useCallback(
    (next: string) => {
      setLocalDeviceId(next);
      onSelectDeviceId?.(next || null);
    },
    [onSelectDeviceId],
  );

  // Store parent callbacks in refs so `refreshAll` identity never churns (fixes P0-01 refresh loop).
  const onNotifyErrorRef = React.useRef(onNotifyError);
  onNotifyErrorRef.current = onNotifyError;
  const onMobileStateSyncRef = React.useRef(onMobileStateSync);
  onMobileStateSyncRef.current = onMobileStateSync;
  const selectedDeviceIdRef = React.useRef(selectedDeviceId);
  selectedDeviceIdRef.current = selectedDeviceId;

  const refreshingRef = React.useRef(false);
  const refreshGenRef = React.useRef(0);
  const eventsGenRef = React.useRef(0);

  const reportError = React.useCallback((err: unknown) => {
    const msg = err instanceof Error ? err.message : String(err);
    setError(msg);
    onNotifyErrorRef.current?.(msg);
  }, []);

  const syncHeader = React.useCallback(
    (
      nextDevices: MobileDeviceDto[],
      nextProbes: ActiveProbeDto[],
      session: MobileCaptureSessionDto | null,
      fw: MobileFirewallStateDto | null,
      preferredId: string,
    ) => {
      const syncFn = onMobileStateSyncRef.current;
      if (!syncFn) return;
      const preferredRunning = preferredId
        ? nextDevices.find((d) => d.id === preferredId && d.state === "running") ?? null
        : null;
      const sessionRunning = session
        ? nextDevices.find((d) => d.id === session.deviceId && d.state === "running") ?? null
        : null;
      const running = sessionRunning ?? preferredRunning ?? nextDevices.find((d) => d.state === "running") ?? null;
      const booting = nextDevices.find((d) => d.state === "booting") ?? null;
      const firstStoppedAvd = nextDevices.find((d) => d.state === "stopped" && d.avdName) ?? null;
      const ebpfRunning = Boolean(
        running &&
          nextProbes.some(
            (p) =>
              p.deviceId === running.id &&
              p.backend === "ebpf_uprobe" &&
              p.state === "running",
          ),
      );
      syncFn({
        runningDeviceId: running?.id ?? null,
        runningDeviceName: running?.name ?? booting?.name ?? null,
        runningDeviceApiLevel: running?.capabilities.apiLevel ?? null,
        runningDeviceSerial: running?.serial ?? null,
        runningDeviceIsEmulator: running?.isEmulator ?? true,
        runningDeviceState: running?.state ?? booting?.state ?? null,
        firstStoppedAvdName: firstStoppedAvd?.avdName ?? null,
        proxyWired: Boolean(running?.proxyWired),
        caInstalled: Boolean(running?.caInstalled),
        caStatus:
          session && running && session.deviceId === running.id
            ? session.caStatus
            : running?.caInstalled
              ? "verified"
              : null,
        ebpfRunning,
        ebpfStatus:
          session && running && session.deviceId === running.id
            ? session.ebpfStatus
            : ebpfRunning
              ? "running"
              : "idle",
        captureActive: Boolean(
          running && (session?.deviceId === running.id || running.captureActive || ebpfRunning),
        ),
        captureSessionState: session && running && session.deviceId === running.id ? session.state : null,
        quicFallback:
          fw?.quicFallback === "enabled"
            ? true
            : fw?.quicFallback === "disabled"
              ? false
              : (session?.quicFallback ?? true),
        ipv6TcpBlock:
          fw?.ipv6TcpBlock === "enabled"
            ? true
            : fw?.ipv6TcpBlock === "disabled"
              ? false
              : (session?.ipv6TcpBlock ?? true),
      });
    },
    [],
  );

  const refreshAll = React.useCallback(async () => {
    if (refreshingRef.current) return;
    refreshingRef.current = true;
    const gen = ++refreshGenRef.current;
    setBusy(true);
    try {
      const snap = await backend.mobileGetSnapshot();
      if (gen !== refreshGenRef.current) return;
      const nextDevices = snap.devices;
      const nextProbes = snap.probes;
      const nextSession = snap.captureSession ?? null;
      const nextFw = snap.firewall ?? null;
      setStatus(snap.status);
      setDevices(nextDevices);
      setProbes(nextProbes);
      setCaptureSession(nextSession);
      setFirewall(nextFw);

      const curSel = selectedDeviceIdRef.current;
      let resolvedSel = curSel;
      if (!curSel || !nextDevices.some((d) => d.id === curSel)) {
        const running =
          (nextSession && nextDevices.find((d) => d.id === nextSession.deviceId && d.state === "running")) ||
          nextDevices.find((d) => d.state === "running") ||
          nextDevices.find((d) => d.state === "booting") ||
          nextDevices[0];
        resolvedSel = running?.id ?? "";
        if (resolvedSel !== curSel) {
          setSelectedDeviceId(resolvedSel);
        }
      }
      syncHeader(nextDevices, nextProbes, nextSession, nextFw, resolvedSel);
      setError("");
    } catch (err) {
      if (gen === refreshGenRef.current) {
        reportError(err);
      }
    } finally {
      refreshingRef.current = false;
      if (gen === refreshGenRef.current) {
        setBusy(false);
      }
    }
  }, [reportError, setSelectedDeviceId, syncHeader]);

  React.useEffect(() => {
    void refreshAll();
  }, [refreshAll, refreshNonce]);

  // Lightweight probe + event polling while a probe is running.
  const hasRunningProbe = probes.some((p) => p.state === "running");
  React.useEffect(() => {
    if (!hasRunningProbe) return;
    const timer = window.setInterval(async () => {
      const eGen = eventsGenRef.current;
      try {
        const [nextProbes, nextEvents] = await Promise.all([
          backend.mobileListProbes(),
          backend.mobileQueryEvents({ limit: 300 }),
        ]);
        setProbes(nextProbes);
        if (eGen === eventsGenRef.current) {
          setEvents(nextEvents);
        }
      } catch {
        // Ignore transient poll errors.
      }
    }, 1500);
    return () => window.clearInterval(timer);
  }, [hasRunningProbe]);

  // Fetch events lazily when Events tab opens or refreshes.
  const refreshEvents = React.useCallback(async (opts?: { deviceId?: string; limit?: number }) => {
    const gen = ++eventsGenRef.current;
    try {
      const list = await backend.mobileQueryEvents({
        deviceId: opts?.deviceId || null,
        limit: opts?.limit ?? 300,
      });
      if (gen === eventsGenRef.current) {
        setEvents(list);
      }
    } catch (err) {
      reportError(err);
    }
  }, [reportError]);

  React.useEffect(() => {
    if (tab === "events") {
      void refreshEvents();
    }
  }, [tab, refreshEvents]);

  // Poll snapshot while an emulator is booting.
  const hasBootingDevice = devices.some((d) => d.state === "booting");
  React.useEffect(() => {
    if (!hasBootingDevice) return;
    const timer = window.setInterval(() => {
      void refreshAll();
    }, 3500);
    return () => window.clearInterval(timer);
  }, [hasBootingDevice, refreshAll]);

  const handleQuickCaptureStart = React.useCallback(
    async (dev: MobileDeviceDto): Promise<string> => {
      if (onStartMobileCapture) {
        const msg = await onStartMobileCapture(dev.id);
        await refreshAll();
        return msg;
      }
      if (!tunRunning && onStartTun) {
        onStartTun();
      }
      const session = await backend.mobileStartCapture(dev.id);
      await refreshAll();
      return session.state === "running"
        ? t("mobile.quickStartProxyCaOk")
        : `${t("mobile.quickStartProxyPartial")} (${session.warnings.join(" · ") || session.caStatus})`;
    },
    [onStartMobileCapture, tunRunning, onStartTun, refreshAll, t],
  );

  const handleQuickCaptureStop = React.useCallback(
    async (dev: MobileDeviceDto): Promise<string> => {
      if (onStopMobileCapture) {
        const msg = await onStopMobileCapture(dev.id);
        await refreshAll();
        return msg;
      }
      await backend.mobileStopCapture(dev.id);
      await refreshAll();
      return t("mobile.quickStopDone");
    },
    [onStopMobileCapture, refreshAll, t],
  );

  const activeProbeCount = probes.filter((p) => p.state === "running").length;
  const totalEventsCount = status?.bufferedEvents ?? events.length;
  const existingAvdNames = React.useMemo(
    () => devices.map((d) => d.avdName).filter((n): n is string => Boolean(n)),
    [devices],
  );
  const runningDevice = devices.find((d) => d.state === "running") ?? null;

  const tabs: SubTabItem[] = [
    {
      id: "devices",
      label: t("mobile.tabOverview"),
      dot: Boolean(runningDevice),
      dotTone: "ok",
    },
    {
      id: "probes",
      label: activeProbeCount > 0 ? `${t("mobile.tabProbes")} ${activeProbeCount}` : t("mobile.tabProbes"),
      dot: activeProbeCount > 0,
      dotTone: "ok",
    },
    {
      id: "events",
      label: totalEventsCount > 0 ? `${t("mobile.tabEvents")} ${totalEventsCount}` : t("mobile.tabEvents"),
    },
    {
      id: "logs",
      label: t("mobile.tabLogs"),
    },
  ];

  return (
    <div className="flex h-full min-h-0 flex-1 flex-col overflow-hidden bg-background">
      <SubTabStrip
        wrap
        tabs={tabs}
        activeId={tab}
        onSelect={(id) => setTab(id as MobileTabId)}
        ariaLabel={t("mobile.tabsLabel")}
        rightSlot={
          <div className="flex items-center gap-1.5">
            <Button
              type="button"
              size="icon"
              variant="ghost"
              disabled={busy}
              onClick={() => void refreshAll()}
              aria-label={t("common.refresh")}
              title={t("common.refresh")}
              className="gap-1"
            >
              <RefreshCw className={`h-3 w-3 ${busy ? "animate-spin" : ""}`} aria-hidden="true" />
            </Button>

            <Popover open={addMenuOpen} onOpenChange={setAddMenuOpen}>
              <PopoverTrigger asChild>
                <Button
                  type="button"
                  size="sm"
                  variant="default"
                  data-testid="btn-mobile-add-device"
                  className="gap-1"
                >
                  <Plus className="h-3 w-3" aria-hidden="true" />
                  <span>{t("mobile.addDevice")}</span>
                  <ChevronDown className="h-3 w-3 opacity-80" aria-hidden="true" />
                </Button>
              </PopoverTrigger>
              <PopoverContent align="end" sideOffset={6} className="w-60 p-1">
                <button
                  type="button"
                  data-testid="menu-create-avd"
                  onClick={() => {
                    setAddMenuOpen(false);
                    setAddDialogMode("avd");
                  }}
                  className="flex w-full cursor-pointer items-center gap-2 rounded-sm px-2.5 py-2 text-left text-xs text-foreground hover:bg-accent"
                >
                  <Smartphone className="h-3.5 w-3.5 text-primary" aria-hidden="true" />
                  <span>{t("mobile.createAvdMenu")}</span>
                </button>
                <button
                  type="button"
                  data-testid="menu-setup-env"
                  onClick={() => {
                    setAddMenuOpen(false);
                    setAddDialogMode("setup");
                  }}
                  className="flex w-full cursor-pointer items-center gap-2 rounded-sm px-2.5 py-2 text-left text-xs text-foreground hover:bg-accent"
                >
                  <Download className="h-3.5 w-3.5 text-muted-foreground" aria-hidden="true" />
                  <span>{t("mobile.envSetupMenu")}</span>
                </button>
                <button
                  type="button"
                  data-testid="menu-connect-device"
                  onClick={() => {
                    setAddMenuOpen(false);
                    setAddDialogMode("connect");
                  }}
                  className="flex w-full cursor-pointer items-center gap-2 rounded-sm px-2.5 py-2 text-left text-xs text-foreground hover:bg-accent"
                >
                  <Usb className="h-3.5 w-3.5 text-muted-foreground" aria-hidden="true" />
                  <span>{t("mobile.connectDeviceMenu")}</span>
                </button>
              </PopoverContent>
            </Popover>
          </div>
        }
      />

      {error && (
        <div
          role="alert"
          className="flex shrink-0 items-center justify-between gap-2 border-b border-border bg-[var(--err-bg)] px-3 py-1.5 text-xs text-[var(--err-fg)]"
        >
          <span className="break-all">{error}</span>
          <Button type="button" size="xs" variant="ghost" onClick={() => setError("")}>
            {t("common.close")}
          </Button>
        </div>
      )}

      <div className={tab === "devices" ? "flex min-h-0 flex-1 flex-col overflow-hidden" : "hidden"}>
        <DevicesTab
          status={status}
          devices={devices}
          probes={probes}
          captureSession={captureSession}
          firewall={firewall}
          tunRunning={tunRunning}
          tunInstalled={tunInstalled}
          tunCaptureScope={tunCaptureScope}
          selectedDeviceId={selectedDeviceId}
          onSelectDevice={setSelectedDeviceId}
          onAddDevice={() => setAddDialogMode("avd")}
          onSetupEnv={() => setAddDialogMode("setup")}
          proxyPort={proxyPort}
          onQuickCaptureStart={handleQuickCaptureStart}
          onQuickCaptureStop={handleQuickCaptureStop}
          onOpenProxyHistory={onOpenProxyHistory}
          onJumpToTool={onJumpToTool}
          onRefresh={refreshAll}
          onError={reportError}
        />
      </div>

      <div className={tab === "probes" ? "flex min-h-0 flex-1 flex-col overflow-hidden" : "hidden"}>
        <ProbesTab
          isActive={tab === "probes"}
          devices={devices}
          selectedDeviceId={selectedDeviceId}
          onSelectDevice={setSelectedDeviceId}
          probes={probes}
          onOpenEventsTab={() => setTab("events")}
          onRefresh={refreshAll}
          onError={reportError}
        />
      </div>

      <div className={tab === "events" ? "flex min-h-0 flex-1 flex-col overflow-hidden" : "hidden"}>
        <EventsTab
          devices={devices}
          probes={probes}
          events={events}
          selectedDeviceId={selectedDeviceId}
          trackedMobilePids={trackedMobilePids}
          trackedMobileLabel={trackedMobileLabel}
          onClearMobileFilter={onClearMobileFilter}
          onRefreshEvents={refreshEvents}
          onClearAll={async () => {
            try {
              eventsGenRef.current += 1;
              await backend.mobileClearEvents();
              setEvents([]);
              setStatus((prev) => (prev ? { ...prev, bufferedEvents: 0 } : prev));
            } catch (err) {
              reportError(err);
            }
          }}
          onOpenProxyHistory={onOpenProxyHistory}
          onOpenTcpHistory={onOpenTcpHistory}
          onJumpToTool={onJumpToTool}
        />
      </div>

      <div className={tab === "logs" ? "flex min-h-0 flex-1 flex-col overflow-hidden" : "hidden"}>
        <LogsTab
          isActive={tab === "logs"}
          devices={devices}
          selectedDeviceId={selectedDeviceId}
          trackedMobilePids={trackedMobilePids}
          trackedMobileLabel={trackedMobileLabel}
          onClearMobileFilter={onClearMobileFilter}
          onError={reportError}
        />
      </div>

      <AddDeviceDialog
        mode={addDialogMode}
        onOpenChange={(open) => {
          if (!open) setAddDialogMode(null);
        }}
        existingAvdNames={existingAvdNames}
        sdkStatus={status?.sdk}
        onCreated={async (avdName) => {
          setSelectedDeviceId(`avd:${avdName}`);
          await refreshAll();
        }}
        onRefreshDevices={refreshAll}
      />
    </div>
  );
}
