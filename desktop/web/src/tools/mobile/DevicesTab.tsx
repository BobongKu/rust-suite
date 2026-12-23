import * as React from "react";
import {
  Check,
  CircleAlert,
  Minus,
  ChevronDown,
  ChevronRight,
  History,
  Loader2,
  MoreHorizontal,
  Package,
  Play,
  Plus,
  RefreshCw,
  RotateCw,
  Settings2,
  ShieldCheck,
  Smartphone,
  Square,
  Trash2,
  Upload,
  X,
} from "lucide-react";
import { backend } from "@/bridge/client";
import type {
  ActiveProbeDto,
  MobileCaptureSessionDto,
  MobileDeviceDto,
  MobileFirewallStateDto,
  MobileScreenshotResultDto,
  MobileStatusDto,
  ToolId,
  TunCaptureScope,
} from "@/bridge/types";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { ConfirmDialog } from "@/components/ui/dialog";
import { Switch } from "@/components/ui/switch";
import { Input } from "@/components/ui/input";
import { Popover, PopoverContent, PopoverTrigger } from "@/components/ui/popover";
import { useI18n } from "@/lib/i18n";
import { cn } from "@/lib/utils";

interface DevicesTabProps {
  status: MobileStatusDto | null;
  devices: MobileDeviceDto[];
  probes: ActiveProbeDto[];
  captureSession?: MobileCaptureSessionDto | null;
  firewall?: MobileFirewallStateDto | null;
  tunRunning?: boolean;
  tunInstalled?: boolean;
  tunCaptureScope?: TunCaptureScope;
  selectedDeviceId: string;
  onSelectDevice: (id: string) => void;
  onAddDevice: () => void;
  onSetupEnv?: () => void;
  proxyPort: number | null;
  onQuickCaptureStart: (dev: MobileDeviceDto) => Promise<string>;
  onQuickCaptureStop: (dev: MobileDeviceDto) => Promise<string>;
  onOpenProxyHistory?: (opts?: { entryId?: number; mobileOnly?: boolean }) => void;
  onJumpToTool?: (tool: ToolId) => void;
  onRefresh: () => Promise<void>;
  onError: (err: unknown) => void;
}

function localizeDeviceState(state: string, t: (k: never) => string): string {
  switch (state) {
    case "running":
      return t("mobile.deviceRunning" as never);
    case "booting":
      return t("mobile.deviceBooting" as never);
    case "stopped":
      return t("mobile.deviceStopped" as never);
    case "offline":
      return t("mobile.deviceOffline" as never);
    case "no_permissions":
      return t("mobile.usbNoPermission" as never);
    case "unauthorized":
      return t("mobile.usbUnauthorized" as never);
    default:
      return state;
  }
}

function CapabilityIcon({ enabled, partial }: { enabled: boolean; partial?: boolean }) {
  const { t } = useI18n();
  const Icon = partial ? CircleAlert : enabled ? Check : Minus;
  return <Icon className="size-3" role="img" aria-label={t(partial ? "mobile.partial" : enabled ? "mobile.active" : "mobile.inactive")} />;
}

export function DevicesTab({
  status,
  devices,
  probes,
  captureSession = null,
  firewall = null,
  tunRunning = false,
  tunCaptureScope,
  selectedDeviceId,
  onSelectDevice,
  onAddDevice,
  onSetupEnv,
  onQuickCaptureStart,
  onQuickCaptureStop,
  onOpenProxyHistory,
  onJumpToTool,
  onRefresh,
  onError,
}: DevicesTabProps) {
  const { t } = useI18n();
  const [headless, setHeadless] = React.useState(false);
  const [softwareCpu, setSoftwareCpu] = React.useState(false);
  const [writableSystem, setWritableSystem] = React.useState(true);
  const [busyAction, setBusyAction] = React.useState<string | null>(null);
  const [actionNote, setActionNote] = React.useState<string>("");
  const [screenOpen, setScreenOpen] = React.useState(true);
  const [detailsOpen, setDetailsOpen] = React.useState(false);
  const [settingsOpen, setSettingsOpen] = React.useState(false);
  const [historyOpen, setHistoryOpen] = React.useState(false);
  const [appsOpen, setAppsOpen] = React.useState(false);
  const [apps, setApps] = React.useState<string[]>([]);
  const [appsSearch, setAppsSearch] = React.useState("");
  const [appsLoading, setAppsLoading] = React.useState(false);
  const [avdToDelete, setAvdToDelete] = React.useState<string | null>(null);
  const [rowMenuId, setRowMenuId] = React.useState<string | null>(null);

  const [screenshot, setScreenshot] = React.useState<MobileScreenshotResultDto | null>(null);
  const screenshotGenRef = React.useRef(0);
  const tapTimerRef = React.useRef<number | null>(null);
  const rowRefs = React.useRef<Array<HTMLTableRowElement | null>>([]);

  const selected = React.useMemo(
    () => devices.find((d) => d.id === selectedDeviceId) ?? devices[0] ?? null,
    [devices, selectedDeviceId],
  );

  // Clear screenshot & cancel any pending tap-refresh timer immediately when switching devices (fixes P0-03).
  React.useEffect(() => {
    screenshotGenRef.current += 1;
    setScreenshot(null);
    setApps([]);
    setActionNote("");
    if (tapTimerRef.current != null) {
      window.clearTimeout(tapTimerRef.current);
      tapTimerRef.current = null;
    }
  }, [selected?.id]);

  React.useEffect(() => {
    return () => {
      if (tapTimerRef.current != null) {
        window.clearTimeout(tapTimerRef.current);
      }
    };
  }, []);

  const isSelectedRunning = selected?.state === "running";
  const isSelectedBooting = selected?.state === "booting";
  const isSelectedEmulator = Boolean(selected?.isEmulator);
  const missingEmulator = Boolean(status && !status.sdk.emulatorPath);
  const envIncomplete = Boolean(status && (!status.sdk.adbPath || !status.sdk.emulatorPath));
  const canUseSoftwareCpu = (device: MobileDeviceDto) =>
    !missingEmulator && status?.sdk.linuxKvmMissing && device.state === "stopped" &&
    (device.capabilities.abi === "x86_64" || device.capabilities.abi === "x86");
  let sdkNotice: string | null = null;
  if (status && !status.sdk.adbPath) {
    sdkNotice = t("mobile.adbMissing");
  } else if (selected?.state === "no_permissions") {
    sdkNotice = t("mobile.usbPermissionHint");
  } else if (selected?.state === "unauthorized") {
    sdkNotice = t("mobile.usbUnauthorizedHint");
  } else if (missingEmulator && (!selected || (selected.state === "stopped" && selected.avdName))) {
    sdkNotice = t("mobile.emulatorMissing");
  }
  const isCaptureOnSelected = Boolean(
    selected &&
      isSelectedRunning &&
      (captureSession?.deviceId === selected.id || selected.captureActive),
  );
  const ebpfOnSelected = Boolean(
    selected &&
      probes.some(
        (p) =>
          p.deviceId === selected.id &&
          p.backend === "ebpf_uprobe" &&
          p.state === "running",
      ),
  );
  const quicOn =
    firewall?.quicFallback === "enabled"
      ? true
      : firewall?.quicFallback === "disabled"
        ? false
        : (captureSession?.quicFallback ?? true);
  const ipv6BlockOn =
    firewall?.ipv6TcpBlock === "enabled"
      ? true
      : firewall?.ipv6TcpBlock === "disabled"
        ? false
        : (captureSession?.ipv6TcpBlock ?? true);
  const caStatus =
    captureSession && selected && captureSession.deviceId === selected.id
      ? captureSession.caStatus
      : selected?.caInstalled
        ? "verified"
        : "missing";

  const tunCoversMobile = tunRunning && tunCaptureScope !== "host";

  const loadApps = React.useCallback(async () => {
    if (!selected || selected.state !== "running") return;
    const targetId = selected.id;
    setAppsLoading(true);
    try {
      const res = await backend.mobileAppControl({
        deviceId: targetId,
        action: "list_user_apps",
      });
      if (selected.id === targetId) {
        setApps(res.items);
      }
    } catch (err) {
      onError(err);
    } finally {
      setAppsLoading(false);
    }
  }, [selected, onError]);

  React.useEffect(() => {
    if (appsOpen && isSelectedRunning) {
      void loadApps();
    }
  }, [appsOpen, isSelectedRunning, loadApps]);

  const handleLaunch = async (dev: MobileDeviceDto, forceHeadless?: boolean) => {
    if (!dev.avdName) return;
    setBusyAction(`launch:${dev.id}`);
    setActionNote("");
    try {
      await backend.mobileLaunchEmulator({
        avdName: dev.avdName,
        proxyPort: null,
        headless: forceHeadless ?? headless,
        softwareCpu: Boolean(softwareCpu && canUseSoftwareCpu(dev)),
        writableSystem,
        waitBoot: false,
      });
      onSelectDevice(dev.id);
      setActionNote(`${dev.avdName} ${t("mobile.deviceBooting")}`);
      await onRefresh();
    } catch (err) {
      onError(err);
    } finally {
      setBusyAction(null);
    }
  };

  const handleStop = async (dev: MobileDeviceDto) => {
    setBusyAction(`stop:${dev.id}`);
    setActionNote("");
    try {
      await backend.mobileStopEmulator(dev.id);
      if (selected?.id === dev.id) setScreenshot(null);
      await onRefresh();
    } catch (err) {
      onError(err);
    } finally {
      setBusyAction(null);
    }
  };

  const handleDeleteAvd = async (avdName: string) => {
    setBusyAction(`delete:${avdName}`);
    try {
      await backend.mobileDeleteAvd(avdName);
      setAvdToDelete(null);
      await onRefresh();
    } catch (err) {
      onError(err);
    } finally {
      setBusyAction(null);
    }
  };

  const handleToggleCapture = async () => {
    if (!selected || !isSelectedRunning) return;
    setBusyAction(`capture:${selected.id}`);
    setActionNote("");
    try {
      const note = isCaptureOnSelected
        ? await onQuickCaptureStop(selected)
        : await onQuickCaptureStart(selected);
      setActionNote(note);
    } catch (err) {
      onError(err);
    } finally {
      setBusyAction(null);
    }
  };

  const handleReinstallCa = async () => {
    if (!selected || !isSelectedRunning) return;
    setBusyAction(`ca:${selected.id}`);
    setActionNote("");
    try {
      const rep = await backend.mobileConfigureNetwork(selected.id, null, true, false);
      const st = rep.caReport?.status ?? (rep.systemCaInstalled ? "verified" : "failed");
      setActionNote(`CA: ${st}`);
      await onRefresh();
    } catch (err) {
      onError(err);
    } finally {
      setBusyAction(null);
    }
  };

  const handleFirewallChange = async (nextQuic: boolean, nextV6: boolean) => {
    if (!selected || !isSelectedRunning || !isSelectedEmulator) return;
    setBusyAction(`fw:${selected.id}`);
    try {
      const fw = await backend.mobileSetFirewallPolicy(selected.id, nextQuic, nextV6);
      if (!fw.verified && fw.error) {
        onError(fw.error);
      }
      await onRefresh();
    } catch (err) {
      onError(err);
    } finally {
      setBusyAction(null);
    }
  };

  const handleEnableGlobalJdwp = async () => {
    if (!selected || !isSelectedRunning) return;
    setBusyAction(`jdwp:${selected.id}`);
    setActionNote("");
    try {
      const res = await backend.mobileAppControl({
        deviceId: selected.id,
        action: "enable_global_jdwp",
      });
      setActionNote(res.message);
      await onRefresh();
    } catch (err) {
      onError(err);
    } finally {
      setBusyAction(null);
    }
  };

  const handleInstallApk = async () => {
    if (!selected || !isSelectedRunning) return;
    setBusyAction(`apk:${selected.id}`);
    setAppsOpen(false);
    try {
      const apkPath = await backend.mobilePickApkFile();
      if (!apkPath) return;
      const res = await backend.mobileAppControl({
        deviceId: selected.id,
        action: "install",
        apkPath,
      });
      setActionNote(res.message || t("mobile.apkInstalled"));
      await loadApps();
    } catch (err) {
      onError(err);
    } finally {
      setBusyAction(null);
    }
  };

  const handleAppAction = async (pkg: string, action: "launch" | "restart" | "stop") => {
    if (!selected || !isSelectedRunning) return;
    setBusyAction(`app:${pkg}`);
    try {
      const res = await backend.mobileAppControl({
        deviceId: selected.id,
        action,
        appId: pkg,
      });
      setActionNote(res.message);
      if (action === "launch" || action === "restart") {
        setAppsOpen(false);
      }
    } catch (err) {
      onError(err);
    } finally {
      setBusyAction(null);
    }
  };

  const handleScreenshot = async (targetDev?: MobileDeviceDto) => {
    const dev = targetDev ?? selected;
    if (!dev || dev.state !== "running") return;
    const gen = ++screenshotGenRef.current;
    const targetId = dev.id;
    setBusyAction(`shot:${targetId}`);
    try {
      const res = await backend.mobileScreenshot(targetId);
      if (gen === screenshotGenRef.current && res.deviceId === targetId) {
        setScreenshot(res);
      }
    } catch (err) {
      if (gen === screenshotGenRef.current) onError(err);
    } finally {
      setBusyAction((cur) => (cur === `shot:${targetId}` ? null : cur));
    }
  };

  const handleScreenshotClick = async (e: React.MouseEvent<HTMLImageElement>) => {
    if (!selected || !screenshot || screenshot.deviceId !== selected.id) return;
    const rect = e.currentTarget.getBoundingClientRect();
    if (rect.width <= 0 || rect.height <= 0) return;
    const rx = (e.clientX - rect.left) / rect.width;
    const ry = (e.clientY - rect.top) / rect.height;
    const x = Math.round(rx * (screenshot.width ?? rect.width));
    const y = Math.round(ry * (screenshot.height ?? rect.height));
    const devSnapshot = selected;
    try {
      await backend.mobileUiInteract({
        deviceId: devSnapshot.id,
        action: "tap",
        x,
        y,
      });
      if (tapTimerRef.current != null) window.clearTimeout(tapTimerRef.current);
      tapTimerRef.current = window.setTimeout(() => {
        void handleScreenshot(devSnapshot);
      }, 450);
    } catch (err) {
      onError(err);
    }
  };

  const handleKeyEvent = async (keyevent: string) => {
    if (!selected || !isSelectedRunning) return;
    const devSnapshot = selected;
    try {
      await backend.mobileUiInteract({ deviceId: devSnapshot.id, action: "keyevent", keyevent });
      if (tapTimerRef.current != null) window.clearTimeout(tapTimerRef.current);
      tapTimerRef.current = window.setTimeout(() => {
        void handleScreenshot(devSnapshot);
      }, 450);
    } catch (err) {
      onError(err);
    }
  };

  const handleRowKeyDown = (e: React.KeyboardEvent<HTMLTableRowElement>, idx: number) => {
    if (e.key === "ArrowDown" && idx < devices.length - 1) {
      e.preventDefault();
      onSelectDevice(devices[idx + 1].id);
      rowRefs.current[idx + 1]?.focus();
    } else if (e.key === "ArrowUp" && idx > 0) {
      e.preventDefault();
      onSelectDevice(devices[idx - 1].id);
      rowRefs.current[idx - 1]?.focus();
    }
  };

  const filteredApps = React.useMemo(() => {
    const q = appsSearch.trim().toLowerCase();
    return q ? apps.filter((a) => a.toLowerCase().includes(q)) : apps;
  }, [apps, appsSearch]);

  if (devices.length === 0) {
    return (
      <div className="rs-empty">
        <span className="rs-empty-icon"><Smartphone aria-hidden="true" /></span>
        <div className="space-y-1">
          <div className="text-sm font-medium text-foreground">{t("mobile.noDevicesTitle")}</div>
          <div className="text-xs text-muted-foreground">{t("mobile.noDevicesDesc")}</div>
          {sdkNotice && <div role="status" className="text-xs text-[var(--warn-fg)]">{sdkNotice}</div>}
        </div>
        <div className="flex flex-wrap items-center justify-center gap-2">
          {envIncomplete && onSetupEnv && (
            <Button type="button" variant="outline" size="sm" onClick={onSetupEnv} className="gap-1.5">
              <span>{t("mobile.envSetupBtn")}</span>
            </Button>
          )}
          <Button type="button" variant="default" size="sm" onClick={onAddDevice} className="gap-1.5">
            <Plus className="h-3.5 w-3.5" aria-hidden="true" />
            <span>{t("mobile.addDevice")}</span>
          </Button>
        </div>
      </div>
    );
  }

  return (
    <div className="flex min-h-0 flex-1 flex-col overflow-hidden">
      {/* Compact Selected-Device Action Bar */}
      {selected && (
        <div className="max-h-[45%] shrink-0 overflow-y-auto border-b border-pane-line bg-chrome px-3 py-1.5">
          <div className="flex flex-wrap items-center justify-between gap-2">
            <div className="flex min-w-0 flex-wrap items-center gap-2">
              <span
                className={cn(
                  "h-2 w-2 shrink-0 rounded-full",
                  isSelectedRunning
                    ? "bg-[var(--ok-fg)]"
                    : isSelectedBooting
                      ? "animate-pulse bg-[var(--warn-fg)]"
                      : "bg-muted-foreground/40",
                )}
                aria-hidden="true"
              />
              <span className="max-w-60 truncate text-[0.8125rem] font-semibold text-foreground">
                {selected.name}
              </span>
              {selected.capabilities.apiLevel != null && (
                <Badge variant="outline" className="font-mono text-[0.6875rem]">
                  API {selected.capabilities.apiLevel}
                </Badge>
              )}
              {selected.serial && (
                <span className="font-mono text-xs text-muted-foreground">
                  {selected.serial}
                </span>
              )}
              {isSelectedRunning && (
                <div className="ml-1 flex flex-wrap items-center gap-1.5 text-xs">
                  <span
                    className={cn(
                      "inline-flex items-center gap-1 rounded-sm border px-1.5 py-0.5 font-medium",
                      tunCoversMobile
                        ? "border-[var(--ok-fg)]/35 bg-[var(--ok-bg)] text-[var(--ok-fg)]"
                        : "border-border text-muted-foreground",
                    )}
                  >
                    TUN <CapabilityIcon enabled={tunCoversMobile} />
                  </span>
                  <span
                    className={cn(
                      "inline-flex items-center gap-1 rounded-sm border px-1.5 py-0.5 font-medium",
                      caStatus === "verified"
                        ? "border-[var(--ok-fg)]/35 bg-[var(--ok-bg)] text-[var(--ok-fg)]"
                        : caStatus === "partial"
                          ? "border-[var(--warn-fg)]/35 bg-[var(--warn-bg)] text-[var(--warn-fg)]"
                          : "border-border text-muted-foreground",
                    )}
                  >
                    CA <CapabilityIcon enabled={caStatus === "verified"} partial={caStatus === "partial"} />
                  </span>
                  <span
                    className={cn(
                      "inline-flex items-center gap-1 rounded-sm border px-1.5 py-0.5 font-medium",
                      ebpfOnSelected
                        ? "border-[var(--ok-fg)]/35 bg-[var(--ok-bg)] text-[var(--ok-fg)]"
                        : "border-border text-muted-foreground",
                    )}
                  >
                    eBPF <CapabilityIcon enabled={ebpfOnSelected} />
                  </span>
                </div>
              )}
            </div>

            <div className="flex flex-wrap items-center gap-1.5">
              {/* App Launcher & APK Installer */}
              {isSelectedRunning && (
                <Popover open={appsOpen} onOpenChange={setAppsOpen}>
                  <PopoverTrigger asChild>
                    <Button type="button" size="sm" variant="outline" className="gap-1">
                      <Package className="h-3 w-3" aria-hidden="true" />
                      <span>{t("mobile.appsMenu")}</span>
                      <ChevronDown className="h-3 w-3 text-muted-foreground" aria-hidden="true" />
                    </Button>
                  </PopoverTrigger>
                  <PopoverContent align="end" sideOffset={6} className="w-80 p-0">
                    <div className="border-b border-border p-2">
                      <Input
                        value={appsSearch}
                        onChange={(e) => setAppsSearch(e.target.value)}
                        placeholder={t("mobile.appsSearch")}
                        className="h-7 text-xs"
                      />
                    </div>
                    <div className="max-h-56 overflow-y-auto py-1">
                      {appsLoading ? (
                        <div className="flex items-center justify-center py-4 text-xs text-muted-foreground">
                          <Loader2 className="h-3.5 w-3.5 animate-spin" aria-hidden="true" />
                        </div>
                      ) : filteredApps.length === 0 ? (
                        <div className="px-3 py-4 text-center text-xs text-muted-foreground">
                          No apps
                        </div>
                      ) : (
                        filteredApps.map((pkg) => (
                          <div
                            key={pkg}
                            className="flex items-center justify-between gap-1 px-2 py-1 hover:bg-accent"
                          >
                            <button
                              type="button"
                              onClick={() => void handleAppAction(pkg, "launch")}
                              className="min-w-0 flex-1 cursor-pointer truncate text-left font-mono text-xs text-foreground"
                            >
                              {pkg}
                            </button>
                            <div className="flex shrink-0 items-center gap-0.5">
                              <button
                                type="button"
                                title={t("mobile.appRestart")}
                                onClick={() => void handleAppAction(pkg, "restart")}
                                className="cursor-pointer rounded p-1 text-muted-foreground hover:bg-card hover:text-foreground"
                              >
                                <RotateCw className="h-3 w-3" aria-hidden="true" />
                              </button>
                              <button
                                type="button"
                                title={t("mobile.appForceStop")}
                                onClick={() => void handleAppAction(pkg, "stop")}
                                className="cursor-pointer rounded p-1 text-muted-foreground hover:bg-card hover:text-[var(--err-fg)]"
                              >
                                <Square className="h-3 w-3" aria-hidden="true" />
                              </button>
                            </div>
                          </div>
                        ))
                      )}
                    </div>
                    <div className="border-t border-border p-1.5">
                      <Button
                        type="button"
                        size="sm"
                        variant="ghost"
                        disabled={busyAction !== null}
                        onClick={() => void handleInstallApk()}
                        className="w-full justify-start gap-1.5 text-xs"
                      >
                        <Upload className="h-3 w-3" aria-hidden="true" />
                        <span>{t("mobile.installApk")}</span>
                      </Button>
                    </div>
                  </PopoverContent>
                </Popover>
              )}

              {/* History Jump Menu */}
              <Popover open={historyOpen} onOpenChange={setHistoryOpen}>
                <PopoverTrigger asChild>
                  <Button type="button" size="sm" variant="outline" className="gap-1">
                    <History className="h-3 w-3" aria-hidden="true" />
                    <span>{t("mobile.openFullHistory")}</span>
                    <ChevronDown className="h-3 w-3 text-muted-foreground" aria-hidden="true" />
                  </Button>
                </PopoverTrigger>
                <PopoverContent align="end" sideOffset={6} className="w-[176px] p-1">
                  <button
                    type="button"
                    onClick={() => {
                      setHistoryOpen(false);
                      onOpenProxyHistory?.({ mobileOnly: true });
                    }}
                    className="flex w-full cursor-pointer items-center rounded-md px-2.5 py-1.5 text-left text-xs hover:bg-accent"
                  >
                    HTTP ({t("header.captureMobile")})
                  </button>
                  <button
                    type="button"
                    onClick={() => {
                      setHistoryOpen(false);
                      onJumpToTool?.("tcp");
                    }}
                    className="flex w-full cursor-pointer items-center rounded-md px-2.5 py-1.5 text-left text-xs hover:bg-accent"
                  >
                    TCP
                  </button>
                  <button
                    type="button"
                    onClick={() => {
                      setHistoryOpen(false);
                      onJumpToTool?.("udp");
                    }}
                    className="flex w-full cursor-pointer items-center rounded-md px-2.5 py-1.5 text-left text-xs hover:bg-accent"
                  >
                    UDP
                  </button>
                </PopoverContent>
              </Popover>

              {/* Settings Popover (CA, QUIC, IPv6, Launch Options, Global JDWP) */}
              <Popover open={settingsOpen} onOpenChange={setSettingsOpen}>
                <PopoverTrigger asChild>
                  <Button
                    type="button"
                    size="sm"
                    variant="outline"
                    aria-label={t("mobile.settingsMenu")}
                    className="gap-1"
                  >
                    <Settings2 className="h-3 w-3" aria-hidden="true" />
                    <span>{t("mobile.settingsMenu")}</span>
                  </Button>
                </PopoverTrigger>
                <PopoverContent align="end" sideOffset={6} className="w-[268px] space-y-2.5 p-3 text-xs">
                  {isSelectedRunning && (
                    <>
                      <Button
                        type="button"
                        size="sm"
                        variant="outline"
                        disabled={busyAction !== null}
                        onClick={() => void handleReinstallCa()}
                        className="w-full justify-start gap-1.5"
                      >
                        <ShieldCheck className="h-3 w-3" aria-hidden="true" />
                        <span>{t("mobile.reinstallCa")}</span>
                      </Button>

                      {isSelectedEmulator && (
                        <div className="space-y-2 border-t border-border pt-2">
                          <label className="flex cursor-pointer items-center justify-between gap-2">
                            <span>{t("header.deviceQuicLabel")}</span>
                            <Switch
                              checked={quicOn}
                              disabled={busyAction !== null}
                              onCheckedChange={(v) => void handleFirewallChange(v, ipv6BlockOn)}
                            />
                          </label>
                          <label
                            className="flex cursor-pointer items-center justify-between gap-2"
                            title={t("mobile.ipv6BlockTitle")}
                          >
                            <span>{t("mobile.ipv6BlockLabel")}</span>
                            <Switch
                              checked={ipv6BlockOn}
                              disabled={busyAction !== null}
                              onCheckedChange={(v) => void handleFirewallChange(quicOn, v)}
                            />
                          </label>
                        </div>
                      )}

                      {selected.capabilities.rootCapable && !selected.capabilities.globalJdwpEnabled && (
                        <div className="border-t border-border pt-2">
                          <Button
                            type="button"
                            size="sm"
                            variant="outline"
                            disabled={busyAction !== null}
                            onClick={() => void handleEnableGlobalJdwp()}
                            className="w-full justify-start text-xs text-[var(--warn-fg)]"
                          >
                            {t("mobile.enableGlobalJdwp")}
                          </Button>
                        </div>
                      )}
                    </>
                  )}

                  {isSelectedEmulator && !isSelectedRunning && (
                    <div className="space-y-2">
                      <div className="text-xs font-medium text-muted-foreground">
                        {t("mobile.specsAndOptions")}
                      </div>
                      <label className="flex cursor-pointer items-center gap-2">
                        <input
                          type="checkbox"
                          checked={headless}
                          onChange={(e) => setHeadless(e.target.checked)}
                          className="h-3.5 w-3.5 accent-primary"
                        />
                        <span>{t("mobile.launchHeadless")}</span>
                      </label>
                      <label className="flex cursor-pointer items-center gap-2">
                        <input
                          type="checkbox"
                          checked={writableSystem}
                          onChange={(e) => setWritableSystem(e.target.checked)}
                          className="h-3.5 w-3.5 accent-primary"
                        />
                        <span>{t("mobile.installSystemCa")}</span>
                      </label>
                    </div>
                  )}
                </PopoverContent>
              </Popover>

              {/* Single Truthful Primary Action */}
              {isSelectedRunning ? (
                isSelectedEmulator ? (
                  <Button
                    type="button"
                    size="sm"
                    variant={isCaptureOnSelected ? "outline" : "default"}
                    disabled={busyAction !== null}
                    onClick={() => void handleToggleCapture()}
                    className={cn(
                      "gap-1.5",
                      isCaptureOnSelected &&
                        "border-[var(--err-fg)]/40 bg-[var(--err-bg)] text-[var(--err-fg)] hover:opacity-90",
                    )}
                  >
                    {busyAction === `capture:${selected.id}` ? (
                      <Loader2 className="h-3 w-3 animate-spin" aria-hidden="true" />
                    ) : isCaptureOnSelected ? (
                      <Square className="h-3 w-3" aria-hidden="true" />
                    ) : (
                      <Play className="h-3 w-3" aria-hidden="true" />
                    )}
                    <span>
                      {isCaptureOnSelected
                        ? t("mobile.quickStopCapture")
                        : t("mobile.quickStartCapture")}
                    </span>
                  </Button>
                ) : (
                  <Badge variant="outline" className="text-xs text-muted-foreground">
                    {t("mobile.physicalNoTunHint")}
                  </Badge>
                )
              ) : isSelectedBooting ? (
                <Button type="button" size="sm" variant="outline" disabled className="gap-1.5">
                  <Loader2 className="h-3 w-3 animate-spin" aria-hidden="true" />
                  <span>{t("mobile.deviceBooting")}</span>
                </Button>
              ) : selected.avdName ? (
                <Button
                  type="button"
                  size="sm"
                  variant="default"
                  data-testid="btn-hero-launch-selected"
                  disabled={busyAction !== null || missingEmulator}
                  onClick={() => void handleLaunch(selected)}
                  className="gap-1.5"
                >
                  {busyAction === `launch:${selected.id}` ? (
                    <Loader2 className="h-3 w-3 animate-spin" aria-hidden="true" />
                  ) : (
                    <Play className="h-3 w-3" aria-hidden="true" />
                  )}
                  <span>{t("mobile.launch")}</span>
                </Button>
              ) : null}

              {isSelectedRunning && !screenOpen && (
                <Button type="button" size="sm" variant="ghost" onClick={() => setScreenOpen(true)}>
                  {t("mobile.showScreen")}
                </Button>
              )}
            </div>
          </div>

          {actionNote && (
            <div className="mt-1.5 text-xs text-muted-foreground">{actionNote}</div>
          )}
          {sdkNotice && (
            <div role="status" className="flex flex-wrap items-center gap-2 pt-1 text-xs text-[var(--warn-fg)]">
              <span>{sdkNotice}</span>
              {envIncomplete && onSetupEnv && (
                <Button type="button" size="xs" variant="outline" onClick={onSetupEnv}>
                  {t("mobile.envSetupBtn")}
                </Button>
              )}
            </div>
          )}
          {canUseSoftwareCpu(selected) && (
            <label className="mt-1.5 flex cursor-pointer items-center gap-2 text-xs text-[var(--warn-fg)]">
              <input
                type="checkbox"
                checked={softwareCpu}
                onChange={(e) => setSoftwareCpu(e.target.checked)}
                className="h-3.5 w-3.5 accent-primary"
              />
              {t("mobile.kvmSoftwareCpu")}
            </label>
          )}
          {selected.lastError && (
            <div className="mt-1.5 rounded border border-[var(--err-fg)]/35 bg-[var(--err-bg)] px-2 py-1 text-xs text-[var(--err-fg)]">
              {selected.lastError}
            </div>
          )}
        </div>
      )}

      {/* Main Split: Device Table + Collapsible Screen Preview */}
      <div className="flex min-h-0 flex-1 overflow-hidden">
        <div className="flex min-h-0 min-w-0 flex-1 flex-col overflow-hidden">
          <div className="rs-grid-scroll min-h-0 flex-1 overflow-auto overscroll-contain">
            <table className="rs-grid w-full text-xs">
              <thead className="sticky top-0 z-10 border-b border-border bg-[var(--chrome)] text-xs text-muted-foreground">
                <tr>
                  <th className="px-3 py-1.5 text-left font-medium">{t("mobile.deviceColName")}</th>
                  <th className="w-24 px-2 py-1.5 text-left font-medium">{t("mobile.deviceColState")}</th>
                  <th className="w-16 px-2 py-1.5 text-left font-medium">{t("mobile.deviceColApi")}</th>
                  <th className="w-24 px-2 py-1.5 text-left font-medium">{t("mobile.deviceColAbi")}</th>
                  <th className="w-28 px-2 py-1.5 text-right font-medium">{t("mobile.deviceColActions")}</th>
                </tr>
              </thead>
              <tbody>
                {devices.map((dev, idx) => {
                  const isSel = selected?.id === dev.id;
                  const isRun = dev.state === "running";
                  const isBoot = dev.state === "booting";
                  return (
                    <tr
                      key={dev.id}
                      ref={(el) => {
                        rowRefs.current[idx] = el;
                      }}
                      tabIndex={0}
                      aria-selected={isSel}
                      data-selected={isSel}
                      onClick={() => onSelectDevice(dev.id)}
                      onKeyDown={(e) => handleRowKeyDown(e, idx)}
                      className="cursor-pointer focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-inset focus-visible:ring-ring"
                    >
                      <td className="px-3 py-2">
                        <div className="flex items-center gap-2">
                          <span
                            className={cn(
                              "h-1.5 w-1.5 shrink-0 rounded-full",
                              isRun
                                ? "bg-[var(--ok-fg)]"
                                : isBoot
                                  ? "animate-pulse bg-[var(--warn-fg)]"
                                  : "bg-muted-foreground/40",
                            )}
                            aria-hidden="true"
                          />
                          <div className="min-w-0">
                            <div className="truncate font-semibold text-foreground" title={dev.name}>{dev.name}</div>
                            <div className="truncate font-mono text-[0.6875rem] text-muted-foreground">
                              {dev.serial ?? (dev.avdName ? `AVD · ${dev.avdName}` : dev.id)}
                            </div>
                          </div>
                        </div>
                      </td>
                      <td className="px-2 py-2 text-xs">
                        <span
                          className={cn(
                            isRun
                              ? "text-[var(--ok-fg)]"
                              : isBoot
                                ? "text-[var(--warn-fg)]"
                                : "text-muted-foreground",
                          )}
                        >
                          {localizeDeviceState(dev.state, t as never)}
                        </span>
                      </td>
                      <td className="px-2 py-2 font-mono text-xs text-muted-foreground tabular-nums">
                        {dev.capabilities.apiLevel ?? "–"}
                      </td>
                      <td className="px-2 py-2 font-mono text-xs text-muted-foreground">
                        {dev.capabilities.abi ?? "–"}
                      </td>
                      <td
                        className="px-2 py-2 text-right"
                        onClick={(e) => e.stopPropagation()}
                      >
                        <div className="inline-flex items-center gap-1">
                          {!isRun && !isBoot && dev.avdName && (
                            <Button
                              type="button"
                              size="xs"
                              variant="outline"
                              disabled={busyAction !== null || missingEmulator}
                              onClick={() => void handleLaunch(dev)}
                            >
                              {t("mobile.launch")}
                            </Button>
                          )}
                          <Popover
                            open={rowMenuId === dev.id}
                            onOpenChange={(open) => setRowMenuId(open ? dev.id : null)}
                          >
                            <PopoverTrigger asChild>
                              <Button
                                type="button"
                                size="icon-xs"
                                variant="ghost"
                                aria-label={t("mobile.deviceActions")}
                              >
                                <MoreHorizontal className="h-3.5 w-3.5" aria-hidden="true" />
                              </Button>
                            </PopoverTrigger>
                            <PopoverContent align="end" sideOffset={4} className="w-[164px] p-1 text-xs">
                              {dev.avdName && !isRun && !isBoot && (
                                <>
                                  <button
                                    type="button"
                                    onClick={() => {
                                      setRowMenuId(null);
                                      void handleLaunch(dev, false);
                                    }}
                                    className="flex w-full cursor-pointer items-center gap-2 rounded px-2 py-1.5 text-left hover:bg-accent"
                                  >
                                    <Play className="h-3 w-3" aria-hidden="true" />
                                    <span>{t("mobile.launch")}</span>
                                  </button>
                                  <button
                                    type="button"
                                    onClick={() => {
                                      setRowMenuId(null);
                                      void handleLaunch(dev, true);
                                    }}
                                    className="flex w-full cursor-pointer items-center gap-2 rounded px-2 py-1.5 text-left hover:bg-accent"
                                  >
                                    <Smartphone className="h-3 w-3" aria-hidden="true" />
                                    <span>{t("mobile.launchHeadless")}</span>
                                  </button>
                                  <div className="my-1 border-t border-border" />
                                  <button
                                    type="button"
                                    onClick={() => {
                                      setRowMenuId(null);
                                      setAvdToDelete(dev.avdName!);
                                    }}
                                    className="flex w-full cursor-pointer items-center gap-2 rounded px-2 py-1.5 text-left text-[var(--err-fg)] hover:bg-[var(--err-bg)]"
                                  >
                                    <Trash2 className="h-3 w-3" aria-hidden="true" />
                                    <span>{t("mobile.avdDelete")}</span>
                                  </button>
                                </>
                              )}
                              {isRun && dev.isEmulator && (
                                <button
                                  type="button"
                                  onClick={() => {
                                    setRowMenuId(null);
                                    void handleStop(dev);
                                  }}
                                  className="flex w-full cursor-pointer items-center gap-2 rounded px-2 py-1.5 text-left text-[var(--err-fg)] hover:bg-[var(--err-bg)]"
                                >
                                  <Square className="h-3 w-3" aria-hidden="true" />
                                  <span>{t("mobile.stop")}</span>
                                </button>
                              )}
                            </PopoverContent>
                          </Popover>
                        </div>
                      </td>
                    </tr>
                  );
                })}
              </tbody>
            </table>
          </div>

          {/* Collapsible Technical Details Accordion */}
          {selected && (
            <div className="max-h-[45%] shrink-0 overflow-y-auto border-t border-pane-line bg-chrome">
              <button
                type="button"
                onClick={() => setDetailsOpen((v) => !v)}
                className="flex w-full cursor-pointer items-center gap-1.5 px-3 py-1.5 text-left text-xs font-medium text-muted-foreground hover:text-foreground"
              >
                {detailsOpen ? <ChevronDown className="h-3 w-3" /> : <ChevronRight className="h-3 w-3" />}
                <span>{t("mobile.capabilities")}</span>
              </button>
              {detailsOpen && (
                <div className="grid grid-cols-2 gap-x-4 gap-y-2 border-t border-border px-3 py-2.5 text-xs sm:grid-cols-3">
                  <div>
                    <span className="text-muted-foreground">{t("mobile.kernelLabel")}: </span>
                    <span className="font-mono text-foreground">{selected.capabilities.kernelVersion ?? "–"}</span>
                  </div>
                  <div>
                    <span className="text-muted-foreground">{t("mobile.btfLabel")}: </span>
                    <span className="text-foreground">{selected.capabilities.btfAvailable ? t("mobile.yes") : t("mobile.no")}</span>
                  </div>
                  <div>
                    <span className="text-muted-foreground">{t("mobile.rootLabel")}: </span>
                    <span className="text-foreground">{selected.capabilities.rootCapable ? t("mobile.yes") : t("mobile.no")}</span>
                  </div>
                  <div>
                    <span className="text-muted-foreground">{t("mobile.globalJdwpLabel")}: </span>
                    <span className="text-foreground">{selected.capabilities.globalJdwpEnabled ? t("mobile.stateOn") : t("mobile.stateOff")}</span>
                  </div>
                  <div>
                    <span className="text-muted-foreground">{t("mobile.caHashLabel")}: </span>
                    <span className="font-mono text-foreground">{status?.caSubjectHashOld ?? "–"}</span>
                  </div>
                  <div>
                    <span className="text-muted-foreground">{t("mobile.ebpfAgentsLabel")}: </span>
                    <span className="font-mono text-foreground">
                      {status?.sdk.availableEbpfAgents.length
                        ? status.sdk.availableEbpfAgents.join(", ")
                        : "–"}
                    </span>
                  </div>
                </div>
              )}
            </div>
          )}
        </div>

        {/* Collapsible Screen Preview Pane (only shown when selected device is running) */}
        {selected && isSelectedRunning && screenOpen && (
          <div className="flex w-[clamp(16rem,31%,25rem)] shrink-0 flex-col border-l border-frame-line bg-card">
            <div className="rs-pane-header">
              <span className="text-xs font-medium text-foreground">
                {t("mobile.screenPreview")}
              </span>
              <div className="flex items-center gap-0.5">
                <Button
                  type="button"
                  size="icon-xs"
                  variant="ghost"
                  disabled={busyAction === `shot:${selected.id}`}
                  aria-label={t("mobile.screenshot")}
                  title={t("mobile.screenshot")}
                  onClick={() => void handleScreenshot()}
                >
                  <RefreshCw
                    className={cn("h-3 w-3", busyAction === `shot:${selected.id}` && "animate-spin")}
                    aria-hidden="true"
                  />
                </Button>
                <Button
                  type="button"
                  size="icon-xs"
                  variant="ghost"
                  aria-label={t("mobile.hideScreen")}
                  onClick={() => setScreenOpen(false)}
                >
                  <X className="h-3 w-3" aria-hidden="true" />
                </Button>
              </div>
            </div>

            <div className="flex min-h-0 flex-1 flex-col items-center justify-center overflow-auto bg-sidebar p-4">
              {screenshot && screenshot.deviceId === selected.id ? (
                <img
                  src={`data:${screenshot.mimeType};base64,${screenshot.base64Data}`}
                  alt={t("mobile.screenPreview")}
                  title={t("mobile.tapHint")}
                  onClick={(e) => void handleScreenshotClick(e)}
                  className="max-h-full max-w-full w-auto cursor-crosshair rounded-lg shadow-floating ring-4 ring-frame-line"
                />
              ) : (
                <div className="flex flex-col items-center gap-2 p-4 text-center text-xs text-muted-foreground">
                  <span>{t("mobile.noScreenshot")}</span>
                  <Button type="button" size="xs" variant="outline" onClick={() => void handleScreenshot()}>
                    {t("mobile.screenshot")}
                  </Button>
                </div>
              )}
            </div>

            <div className="flex flex-wrap items-center justify-center gap-1.5 border-t border-pane-line bg-chrome p-1.5">
              <Button type="button" size="xs" variant="outline" onClick={() => void handleKeyEvent("BACK")}>
                {t("mobile.keyBack")}
              </Button>
              <Button type="button" size="xs" variant="outline" onClick={() => void handleKeyEvent("HOME")}>
                {t("mobile.keyHome")}
              </Button>
              <Button type="button" size="xs" variant="outline" onClick={() => void handleKeyEvent("APP_SWITCH")}>
                {t("mobile.keyRecents")}
              </Button>
            </div>
          </div>
        )}
      </div>

      <ConfirmDialog
        open={avdToDelete !== null}
        onOpenChange={(open) => {
          if (!open) setAvdToDelete(null);
        }}
        title={t("mobile.avdDeleteTitle", { name: avdToDelete ?? "" })}
        description={t("mobile.avdDeleteDesc")}
        confirmLabel={t("mobile.avdDelete")}
        cancelLabel={t("common.cancel")}
        destructive
        onConfirm={() => {
          if (avdToDelete) void handleDeleteAvd(avdToDelete);
        }}
      />
    </div>
  );
}
