import * as React from "react";
import { ChevronDown, ChevronRight, Loader2, Play, Search, Square, Trash2 } from "lucide-react";
import { backend } from "@/bridge/client";
import type {
  ActiveProbeDto,
  MobileDeviceDto,
  MobileSymbolItemDto,
  ProbeBackendKind,
  ProbeType,
} from "@/bridge/types";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import { Popover, PopoverContent, PopoverTrigger } from "@/components/ui/popover";
import {
  Select,
  SelectContent,
  SelectItem,
  SelectTrigger,
  SelectValue,
} from "@/components/ui/select";
import { useI18n } from "@/lib/i18n";
import { cn } from "@/lib/utils";

interface ProbesTabProps {
  isActive?: boolean;
  devices: MobileDeviceDto[];
  selectedDeviceId: string;
  onSelectDevice?: (id: string) => void;
  probes: ActiveProbeDto[];
  onOpenEventsTab: () => void;
  onRefresh: () => Promise<void>;
  onError: (err: unknown) => void;
}

type PresetId = "tls" | "jdwp" | "lldb" | "atrace";

const PRESETS: Record<PresetId, { backend: ProbeBackendKind; probeType: ProbeType; labelKey: string; needsApp: boolean }> = {
  tls: { backend: "ebpf_uprobe", probeType: "tls_plaintext", labelKey: "mobile.presetTls", needsApp: false },
  jdwp: { backend: "jdwp_art", probeType: "art_method_trace", labelKey: "mobile.presetJdwp", needsApp: true },
  lldb: { backend: "lldb_native", probeType: "native_breakpoint", labelKey: "mobile.presetLldb", needsApp: true },
  atrace: { backend: "android_trace", probeType: "system_trace", labelKey: "mobile.presetAtrace", needsApp: false },
};

function localizeProbeState(state: string, t: (k: never) => string): string {
  switch (state) {
    case "running":
      return t("mobile.deviceRunning" as never);
    case "stopped":
      return t("mobile.deviceStopped" as never);
    case "error":
      return t("mobile.probeError" as never);
    default:
      return state;
  }
}

export function ProbesTab({
  isActive = true,
  devices,
  selectedDeviceId,
  onSelectDevice,
  probes,
  onOpenEventsTab,
  onRefresh,
  onError,
}: ProbesTabProps) {
  const { t } = useI18n();
  const runningDevices = React.useMemo(() => devices.filter((d) => d.state === "running"), [devices]);
  const [deviceId, setDeviceId] = React.useState(selectedDeviceId);
  const [preset, setPreset] = React.useState<PresetId>("tls");
  const [appId, setAppId] = React.useState("");
  const [pidText, setPidText] = React.useState("");
  const [classFilter, setClassFilter] = React.useState("");
  const [moduleFilter, setModuleFilter] = React.useState("auto");
  const [captureMode, setCaptureMode] = React.useState<"auto" | "hook" | "pcapng">("hook");
  const [symbolsText, setSymbolsText] = React.useState("SSL_read, SSL_write");
  const [categoriesText, setCategoriesText] = React.useState("network, binder_driver, dalvik");
  const [rateLimit, setRateLimit] = React.useState("200");
  const [maxBytes, setMaxBytes] = React.useState("4096");
  const [correlate, setCorrelate] = React.useState(true);
  const [advOpen, setAdvOpen] = React.useState(false);

  const [installedApps, setInstalledApps] = React.useState<string[]>([]);
  const [appsLoading, setAppsLoading] = React.useState(false);
  const [busy, setBusy] = React.useState(false);
  const [attachedNotice, setAttachedNotice] = React.useState(false);
  const [localError, setLocalError] = React.useState<string | null>(null);

  // Symbol browser state (wires existing `mobile_list_symbols` backend command).
  const [symOpen, setSymOpen] = React.useState(false);
  const [symLoading, setSymLoading] = React.useState(false);
  const [symItems, setSymItems] = React.useState<MobileSymbolItemDto[]>([]);
  const [symFilter, setSymFilter] = React.useState("");
  const [symError, setSymError] = React.useState<string | null>(null);

  React.useEffect(() => {
    if (runningDevices.some((d) => d.id === selectedDeviceId)) {
      setDeviceId(selectedDeviceId);
    } else if (!runningDevices.some((d) => d.id === deviceId)) {
      setDeviceId(runningDevices[0]?.id ?? "");
    }
  }, [selectedDeviceId, runningDevices, deviceId]);

  const targetDevice = React.useMemo(
    () => runningDevices.find((d) => d.id === deviceId) ?? null,
    [runningDevices, deviceId],
  );

  const loadApps = React.useCallback(async () => {
    if (!targetDevice || !isActive) return;
    const tid = targetDevice.id;
    setAppsLoading(true);
    try {
      const res = await backend.mobileAppControl({ deviceId: tid, action: "list_user_apps" });
      setInstalledApps(res.items);
    } catch {
      setInstalledApps([]);
    } finally {
      setAppsLoading(false);
    }
  }, [targetDevice, isActive]);

  React.useEffect(() => {
    if (isActive && targetDevice) {
      void loadApps();
    }
  }, [isActive, targetDevice?.id, loadApps]);

  const presetMeta = PRESETS[preset];
  const supportedBackends = targetDevice?.capabilities.supportedBackends ?? [];
  const isPresetSupported =
    !targetDevice || supportedBackends.length === 0 || supportedBackends.includes(presetMeta.backend);

  const handlePresetChange = (next: PresetId) => {
    setPreset(next);
    setLocalError(null);
    if (next === "tls") {
      setModuleFilter("auto");
      setSymbolsText("SSL_read, SSL_write");
      setCaptureMode("hook");
    } else if (next === "jdwp") {
      setSymbolsText("");
    } else if (next === "lldb") {
      setModuleFilter("");
      setSymbolsText("");
    } else if (next === "atrace") {
      setCategoriesText("network, binder_driver, dalvik");
    }
  };

  const handleLoadSymbols = async () => {
    if (!targetDevice) return;
    const trimmedPid = pidText.trim();
    let parsedPid: number | undefined;
    if (trimmedPid) {
      if (!/^\d+$/.test(trimmedPid) || Number(trimmedPid) <= 0) {
        setSymError(t("mobile.invalidPid"));
        return;
      }
      parsedPid = Number(trimmedPid);
    }
    const cleanApp = appId.trim() || undefined;
    if (!cleanApp && !parsedPid) {
      setSymError(t("mobile.symbolTarget"));
      return;
    }
    setSymLoading(true);
    setSymError(null);
    try {
      const res = await backend.mobileListSymbols(targetDevice.id, {
        appId: cleanApp,
        pid: parsedPid,
        filter: symFilter.trim() || undefined,
        source: preset === "jdwp" ? "jdwp" : "proc_maps",
        limit: 120,
      });
      setSymItems(res.items);
    } catch (err) {
      setSymError(err instanceof Error ? err.message : String(err));
      setSymItems([]);
    } finally {
      setSymLoading(false);
    }
  };

  const handleAttach = async () => {
    if (!targetDevice) {
      setLocalError(t("mobile.waitForDeviceHint"));
      return;
    }
    const trimmedPid = pidText.trim();
    let parsedPid: number | null = null;
    if (trimmedPid) {
      if (!/^\d+$/.test(trimmedPid) || Number(trimmedPid) <= 0 || Number(trimmedPid) > 4_294_967_295) {
        setLocalError(t("mobile.invalidPid"));
        return;
      }
      parsedPid = Number(trimmedPid);
    }

    const cleanApp = appId.trim() || null;
    if (presetMeta.needsApp && !cleanApp && parsedPid == null) {
      setLocalError(t("mobile.requiredTarget"));
      return;
    }

    const parsedRate = Number.parseInt(rateLimit, 10);
    const parsedMax = Number.parseInt(maxBytes, 10);

    setBusy(true);
    setLocalError(null);
    setAttachedNotice(false);
    try {
      await backend.mobileAttachProbe({
        deviceId: targetDevice.id,
        appId: preset === "atrace" ? null : cleanApp,
        pid: parsedPid,
        backend: presetMeta.backend,
        probeType: presetMeta.probeType,
        classFilter: preset === "jdwp" ? (classFilter.trim() || null) : null,
        moduleFilter: preset === "tls" || preset === "lldb" ? (moduleFilter.trim() || null) : null,
        captureMode: preset === "tls" ? captureMode : null,
        symbols:
          preset === "atrace"
            ? []
            : symbolsText
                .split(",")
                .map((s) => s.trim())
                .filter(Boolean),
        categories:
          preset === "atrace"
            ? categoriesText
                .split(",")
                .map((s) => s.trim())
                .filter(Boolean)
            : [],
        maxBytesPerEvent: Number.isFinite(parsedMax) ? parsedMax : 4096,
        rateLimitPerSec: Number.isFinite(parsedRate) ? parsedRate : 200,
        captureBacktrace: false,
        correlateWithProxy: correlate,
      });
      setAttachedNotice(true);
      await onRefresh();
    } catch (err) {
      const msg = err instanceof Error ? err.message : String(err);
      setLocalError(msg);
      onError(msg);
    } finally {
      setBusy(false);
    }
  };

  const handleDetach = async (probeId: string) => {
    setBusy(true);
    try {
      await backend.mobileDetachProbe(probeId);
      await onRefresh();
    } catch (err) {
      onError(err);
    } finally {
      setBusy(false);
    }
  };

  const handleRemove = async (probeId: string) => {
    setBusy(true);
    try {
      await backend.mobileRemoveProbe(probeId);
      await onRefresh();
    } catch (err) {
      onError(err);
    } finally {
      setBusy(false);
    }
  };

  const handleEnableGlobalJdwp = async () => {
    if (!targetDevice) return;
    setBusy(true);
    setLocalError(null);
    try {
      await backend.mobileAppControl({ deviceId: targetDevice.id, action: "enable_global_jdwp" });
      await onRefresh();
    } catch (err) {
      onError(err);
    } finally {
      setBusy(false);
    }
  };

  const deviceNameById = React.useMemo(() => {
    const map = new Map<string, string>();
    for (const d of devices) map.set(d.id, d.name);
    return map;
  }, [devices]);

  const showJdwpBanner =
    preset === "jdwp" &&
    targetDevice &&
    targetDevice.capabilities.rootCapable &&
    !targetDevice.capabilities.globalJdwpEnabled;

  return (
    <div className="flex min-h-0 flex-1 flex-col overflow-hidden">
      {/* Compact Inline Probe Composer */}
      <div className="max-h-[62%] shrink-0 space-y-3 overflow-auto overscroll-contain border-b border-pane-line bg-chrome px-3 py-2.5 text-xs">
        <div className="flex flex-wrap items-end gap-3" role="group" aria-label={t("mobile.probeComposer")}>
          <div className="space-y-1">
            <label className="text-xs text-muted-foreground">{t("mobile.deviceLabel")}</label>
            <Select
              value={deviceId || "__none__"}
              onValueChange={(v) => {
                if (v !== "__none__") {
                  setDeviceId(v);
                  onSelectDevice?.(v);
                }
              }}
            >
              <SelectTrigger aria-label={t("mobile.deviceLabel")} className="h-7 w-44 text-xs">
                <SelectValue placeholder={t("mobile.waitForDeviceHint")} />
              </SelectTrigger>
              <SelectContent>
                {runningDevices.length === 0 ? (
                  <SelectItem value="__none__" disabled className="text-xs">
                    {t("mobile.waitForDeviceHint")}
                  </SelectItem>
                ) : (
                  runningDevices.map((d) => (
                    <SelectItem key={d.id} value={d.id} className="text-xs">
                      {d.name}
                    </SelectItem>
                  ))
                )}
              </SelectContent>
            </Select>
          </div>

          <div className="space-y-1">
            <label htmlFor="mobile-probeTypeLabel" className="text-xs text-muted-foreground">{t("mobile.probeTypeLabel")}</label>
            <Select value={preset} onValueChange={(v) => handlePresetChange(v as PresetId)}>
              <SelectTrigger id="mobile-probeTypeLabel" aria-label={t("mobile.probeTypeLabel")} className="h-7 w-44 text-xs">
                <SelectValue />
              </SelectTrigger>
              <SelectContent>
                {(Object.keys(PRESETS) as PresetId[]).map((key) => {
                  const ok =
                    !targetDevice ||
                    supportedBackends.length === 0 ||
                    supportedBackends.includes(PRESETS[key].backend);
                  return (
                    <SelectItem key={key} value={key} disabled={!ok} className="text-xs">
                      {t(PRESETS[key].labelKey as never)}
                      {!ok ? ` (${t("mobile.unsupported")})` : ""}
                    </SelectItem>
                  );
                })}
              </SelectContent>
            </Select>
          </div>

          {preset !== "atrace" && (
            <div className="space-y-1">
              <label className="text-xs text-muted-foreground">
                {presetMeta.needsApp ? t("mobile.targetAppRequired") : t("mobile.targetAppOptional")}
              </label>
              <div className="flex items-center gap-1">
                <Select
                  value={appId || "__all__"}
                  onValueChange={(v) => setAppId(v === "__all__" ? "" : v)}
                >
                  <SelectTrigger aria-label={t(presetMeta.needsApp ? "mobile.targetAppRequired" : "mobile.targetAppOptional")} className="h-7 w-56 font-mono text-xs">
                    <SelectValue />
                  </SelectTrigger>
                  <SelectContent>
                    {!presetMeta.needsApp && (
                      <SelectItem value="__all__" className="text-xs">
                        {t("mobile.allAppsOption")}
                      </SelectItem>
                    )}
                    {installedApps.map((pkg) => (
                      <SelectItem key={pkg} value={pkg} className="font-mono text-xs">
                        {pkg}
                      </SelectItem>
                    ))}
                    {appId && !installedApps.includes(appId) && (
                      <SelectItem value={appId} className="font-mono text-xs">
                        {appId}
                      </SelectItem>
                    )}
                  </SelectContent>
                </Select>
                {appsLoading && <Loader2 className="h-3 w-3 animate-spin text-muted-foreground" />}
              </div>
            </div>
          )}

          <div className="ml-auto flex items-center gap-1.5">
            <Button
              type="button"
              size="sm"
              aria-expanded={advOpen}
              variant={advOpen ? "secondary" : "ghost"}
              onClick={() => setAdvOpen((v) => !v)}
              className="gap-1 text-muted-foreground"
            >
              {advOpen ? <ChevronDown className="h-3 w-3" /> : <ChevronRight className="h-3 w-3" />}
              <span>{t("mobile.advancedSettings")}</span>
            </Button>
            <Button
              type="button"
              size="sm"
              variant="default"
              disabled={busy || !targetDevice || !isPresetSupported}
              onClick={() => void handleAttach()}
              className="gap-1.5"
            >
              {busy ? <Loader2 className="h-3 w-3 animate-spin" /> : <Play className="h-3 w-3" />}
              <span>{t("mobile.attachProbe")}</span>
            </Button>
          </div>
        </div>

        {showJdwpBanner && (
          <div className="flex items-center justify-between gap-2 rounded border border-[var(--warn-fg)]/40 bg-[var(--warn-bg)] px-2.5 py-1.5 text-xs text-[var(--warn-fg)]">
            <span>{t("mobile.jdwpDisabledBanner")}</span>
            <Button
              type="button"
              size="xs"
              variant="outline"
              disabled={busy}
              onClick={() => void handleEnableGlobalJdwp()}
            >
              {t("mobile.enableGlobalJdwpNow")}
            </Button>
          </div>
        )}

        {advOpen && (
          <div className="grid grid-cols-1 gap-3 rounded-md border border-pane-line bg-background p-3 sm:grid-cols-3">
            <div className="space-y-1">
              <label htmlFor="mobile-pidLabel" className="text-xs text-muted-foreground">{t("mobile.pidLabel")}</label>
              <Input id="mobile-pidLabel"
                value={pidText}
                onChange={(e) => setPidText(e.target.value)}
                placeholder="1234"
                inputMode="numeric"
                className="h-7 font-mono text-xs"
              />
            </div>

            {preset === "jdwp" && (
              <div className="space-y-1 sm:col-span-2">
                <label htmlFor="mobile-classFilterLabel" className="text-xs text-muted-foreground">{t("mobile.classFilterLabel")}</label>
                <div className="flex items-center gap-1">
                  <Input id="mobile-classFilterLabel"
                    value={classFilter}
                    onChange={(e) => setClassFilter(e.target.value)}
                    placeholder="com.example.*"
                    className="h-7 font-mono text-xs"
                  />
                  <Popover open={symOpen} onOpenChange={setSymOpen}>
                    <PopoverTrigger asChild>
                      <Button
                        type="button"
                        size="xs"
                        variant="outline"
                        disabled={!targetDevice}
                        onClick={() => void handleLoadSymbols()}
                      >
                        <Search className="h-3 w-3" />
                        <span>{t("mobile.browseSymbols")}</span>
                      </Button>
                    </PopoverTrigger>
                    <PopoverContent align="end" className="w-96 max-w-[90vw] space-y-2 p-2 text-xs">
                      <div className="flex gap-1">
                        <Input
                          value={symFilter}
                          onChange={(e) => setSymFilter(e.target.value)}
                          placeholder={t("mobile.symbolFilter")}
                          aria-label={t("mobile.symbolFilter")}
                          className="h-7 text-xs"
                        />
                        <Button type="button" size="xs" onClick={() => void handleLoadSymbols()}>
                          {t("common.refresh")}
                        </Button>
                      </div>
                      {symError && <div className="text-xs text-[var(--err-fg)]">{symError}</div>}
                      <div className="max-h-64 overflow-y-auto overscroll-contain divide-y divide-border">
                        {symLoading ? (
                          <div className="py-4 text-center text-muted-foreground">
                            <Loader2 className="mx-auto h-3.5 w-3.5 animate-spin" />
                          </div>
                        ) : symItems.length === 0 ? (
                          <div className="rs-empty" role="status">{t("common.noItems")}</div>
                        ) : (
                          symItems.map((it, i) => (
                            <button
                              key={`${it.owner}-${it.name}-${i}`}
                              type="button"
                              onClick={() => {
                                if (preset === "jdwp") {
                                  setClassFilter(it.owner);
                                } else {
                                  setModuleFilter(it.owner);
                                }
                                setSymOpen(false);
                              }}
                              title={it.owner}
                              className="block w-full cursor-pointer truncate rounded-sm px-2 py-1.5 text-left font-mono text-xs hover:bg-accent"
                            >
                              {it.name}
                              <span className="block truncate text-muted-foreground">{it.owner}</span>
                            </button>
                          ))
                        )}
                      </div>
                    </PopoverContent>
                  </Popover>
                </div>
              </div>
            )}

            {(preset === "tls" || preset === "lldb") && (
              <div className="space-y-1">
                <label htmlFor="mobile-moduleFilterLabel" className="text-xs text-muted-foreground">{t("mobile.moduleFilterLabel")}</label>
                <div className="flex items-center gap-1">
                  <Input id="mobile-moduleFilterLabel"
                    value={moduleFilter}
                    onChange={(e) => setModuleFilter(e.target.value)}
                    placeholder="auto / libssl.so"
                    className="h-7 font-mono text-xs"
                  />
                  {preset === "lldb" && (
                    <Button
                      type="button"
                      size="icon"
                      variant="outline"
                      aria-label={t("mobile.browseSymbols")}
                      onClick={() => {
                        setSymOpen(true);
                        void handleLoadSymbols();
                      }}
                    >
                      <Search className="h-3 w-3" />
                    </Button>
                  )}
                </div>
              </div>
            )}

            {preset === "tls" && (
              <div className="space-y-1">
                <label htmlFor="mobile-captureModeLabel" className="text-xs text-muted-foreground">{t("mobile.captureModeLabel")}</label>
                <Select value={captureMode} onValueChange={(v) => setCaptureMode(v as "auto" | "hook" | "pcapng")}>
                  <SelectTrigger id="mobile-captureModeLabel" className="h-7 text-xs">
                    <SelectValue />
                  </SelectTrigger>
                  <SelectContent>
                    <SelectItem value="hook" className="text-xs">{t("mobile.captureModeHook")}</SelectItem>
                    <SelectItem value="pcapng" className="text-xs">{t("mobile.captureModePcapng")}</SelectItem>
                    <SelectItem value="auto" className="text-xs">{t("mobile.captureModeAuto")}</SelectItem>
                  </SelectContent>
                </Select>
              </div>
            )}

            {preset !== "atrace" && (
              <div className="space-y-1">
                <label htmlFor="mobile-symbolsLabel" className="text-xs text-muted-foreground">{t("mobile.symbolsLabel")}</label>
                <Input id="mobile-symbolsLabel"
                  value={symbolsText}
                  onChange={(e) => setSymbolsText(e.target.value)}
                  className="h-7 font-mono text-xs"
                />
              </div>
            )}

            {preset === "atrace" && (
              <div className="space-y-1 sm:col-span-2">
                <label htmlFor="mobile-categoriesLabel" className="text-xs text-muted-foreground">{t("mobile.categoriesLabel")}</label>
                <Input id="mobile-categoriesLabel"
                  value={categoriesText}
                  onChange={(e) => setCategoriesText(e.target.value)}
                  className="h-7 font-mono text-xs"
                />
              </div>
            )}

            <div className="space-y-1">
              <label htmlFor="mobile-rateLimitLabel" className="text-xs text-muted-foreground">{t("mobile.rateLimitLabel")}</label>
              <Input id="mobile-rateLimitLabel"
                value={rateLimit}
                onChange={(e) => setRateLimit(e.target.value)}
                inputMode="numeric"
                className="h-7 font-mono text-xs"
              />
            </div>

            <div className="space-y-1">
              <label htmlFor="mobile-maxBytesLabel" className="text-xs text-muted-foreground">{t("mobile.maxBytesLabel")}</label>
              <Input id="mobile-maxBytesLabel"
                value={maxBytes}
                onChange={(e) => setMaxBytes(e.target.value)}
                inputMode="numeric"
                className="h-7 font-mono text-xs"
              />
            </div>

            <label className="flex cursor-pointer items-center gap-2 self-end pb-1 text-xs">
              <input
                type="checkbox"
                checked={correlate}
                onChange={(e) => setCorrelate(e.target.checked)}
                className="h-3.5 w-3.5 accent-primary"
              />
              <span>{t("mobile.correlateLabel")}</span>
            </label>
          </div>
        )}

        {localError && (
          <div className="rounded border border-[var(--err-fg)]/40 bg-[var(--err-bg)] px-2.5 py-1 text-xs text-[var(--err-fg)]">
            {localError}
          </div>
        )}

        {attachedNotice && (
          <div className="flex items-center justify-between gap-2 rounded border border-[var(--ok-fg)]/35 bg-[var(--ok-bg)] px-2.5 py-1 text-xs text-[var(--ok-fg)]">
            <span>{t("mobile.probeAttachedNotice")}</span>
            <Button type="button" size="xs" variant="ghost" onClick={onOpenEventsTab}>
              {t("mobile.viewInEventsTab")}
            </Button>
          </div>
        )}
      </div>

      {/* Probes Table */}
      <div className="rs-grid-scroll min-h-0 flex-1 overflow-auto overscroll-contain">
        {probes.length === 0 ? (
          <div className="rs-empty h-full">
            <div className="text-xs font-medium text-foreground">{t("mobile.noProbesTitle")}</div>
            <div className="text-xs text-muted-foreground">{t("mobile.noProbesDesc")}</div>
          </div>
        ) : (
          <table className="rs-grid w-full text-xs">
            <thead className="sticky top-0 z-10 border-b border-border bg-[var(--chrome)] text-xs text-muted-foreground">
              <tr>
                <th className="w-24 px-3 py-1.5 text-left font-medium">{t("mobile.probeColId")}</th>
                <th className="w-36 px-2 py-1.5 text-left font-medium">{t("mobile.probeColDevice")}</th>
                <th className="w-40 px-2 py-1.5 text-left font-medium">{t("mobile.probeColTarget")}</th>
                <th className="w-28 px-2 py-1.5 text-left font-medium">{t("mobile.probeColBackend")}</th>
                <th className="w-20 px-2 py-1.5 text-left font-medium">{t("mobile.probeColState")}</th>
                <th className="w-24 px-2 py-1.5 text-right font-medium">{t("mobile.probeColCount")}</th>
                <th className="px-2 py-1.5 text-left font-medium">{t("mobile.probeColSummary")}</th>
                <th className="w-24 px-2 py-1.5 text-right font-medium">{t("mobile.deviceColActions")}</th>
              </tr>
            </thead>
            <tbody>
              {probes.map((p) => {
                const isRunning = p.state === "running";
                const targetLabel = p.appId || (p.pid != null ? `PID ${p.pid}` : t("mobile.allAppsOption"));
                return (
                  <tr key={p.id} className="hover:bg-accent/40">
                    <td className="px-3 py-1.5 font-mono text-xs text-muted-foreground">{p.id}</td>
                    <td className="truncate px-2 py-1.5 text-xs">
                      {deviceNameById.get(p.deviceId) ?? p.deviceId}
                    </td>
                    <td className="truncate px-2 py-1.5 font-mono text-xs">{targetLabel}</td>
                    <td className="px-2 py-1.5 font-mono text-xs text-muted-foreground">{p.backend}</td>
                    <td className="px-2 py-1.5">
                      <Badge
                        variant="outline"
                        className={cn(
                          "text-[0.6875rem]",
                          isRunning
                            ? "border-[var(--ok-fg)]/40 text-[var(--ok-fg)]"
                            : p.state === "error"
                              ? "border-[var(--err-fg)]/40 text-[var(--err-fg)]"
                              : "text-muted-foreground",
                        )}
                      >
                        {localizeProbeState(p.state, t as never)}
                      </Badge>
                    </td>
                    <td className="px-2 py-1.5 text-right font-mono text-xs tabular-nums">
                      {p.eventCount} / {p.droppedCount}
                    </td>
                    <td className="max-w-[260px] truncate px-2 py-1.5 text-xs text-muted-foreground">
                      {p.lastError || p.summary}
                    </td>
                    <td className="px-2 py-1.5 text-right">
                      {isRunning ? (
                        <Button
                          type="button"
                          size="xs"
                          variant="outline"
                          disabled={busy}
                          onClick={() => void handleDetach(p.id)}
                          className="gap-1"
                        >
                          <Square className="h-2.5 w-2.5" />
                          <span>{t("mobile.detachProbe")}</span>
                        </Button>
                      ) : (
                        <Button
                          type="button"
                          size="xs"
                          variant="ghost"
                          disabled={busy}
                          onClick={() => void handleRemove(p.id)}
                          aria-label={t("mobile.removeProbe")}
                          title={t("mobile.removeProbe")}
                        >
                          <Trash2 className="h-3 w-3 text-muted-foreground" />
                        </Button>
                      )}
                    </td>
                  </tr>
                );
              })}
            </tbody>
          </table>
        )}
      </div>
    </div>
  );
}
