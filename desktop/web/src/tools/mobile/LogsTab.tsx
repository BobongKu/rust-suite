import * as React from "react";
import { Loader2, RefreshCw, Trash2, X } from "lucide-react";
import { backend } from "@/bridge/client";
import type { MobileDeviceDto, MobileLogEntryDto } from "@/bridge/types";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import {
  Select,
  SelectContent,
  SelectItem,
  SelectTrigger,
  SelectValue,
} from "@/components/ui/select";
import { useI18n } from "@/lib/i18n";
import { cn } from "@/lib/utils";

interface LogsTabProps {
  isActive?: boolean;
  devices: MobileDeviceDto[];
  selectedDeviceId: string;
  trackedMobilePids?: ReadonlySet<number> | null;
  trackedMobileLabel?: string | null;
  onClearMobileFilter?: () => void;
  onError: (err: unknown) => void;
}

export function LogsTab({
  isActive = true,
  devices,
  selectedDeviceId,
  trackedMobilePids = null,
  trackedMobileLabel = null,
  onClearMobileFilter,
  onError,
}: LogsTabProps) {
  const { t } = useI18n();
  const runningDevices = React.useMemo(() => devices.filter((d) => d.state === "running"), [devices]);
  const [tag, setTag] = React.useState("");
  const [messageQuery, setMessageQuery] = React.useState("");
  const [minLevel, setMinLevel] = React.useState("I");
  const [appId, setAppId] = React.useState("");
  const [apps, setApps] = React.useState<string[]>([]);
  const [entries, setEntries] = React.useState<MobileLogEntryDto[]>([]);
  const [clearCutoffTime, setClearCutoffTime] = React.useState<string>("");
  const [loading, setLoading] = React.useState(false);
  const [localError, setLocalError] = React.useState<string | null>(null);

  const fetchGenRef = React.useRef(0);
  const fetchedForRef = React.useRef<string>("");

  const activeDevice = React.useMemo(
    () => runningDevices.find((d) => d.id === selectedDeviceId) ?? runningDevices[0] ?? null,
    [runningDevices, selectedDeviceId],
  );

  // Immediately clear stale logs & invalidate in-flight requests when device changes (fixes P1-11).
  React.useEffect(() => {
    fetchGenRef.current += 1;
    setEntries([]);
    setClearCutoffTime("");
    setLocalError(null);
    setApps([]);
    setAppId("");
    fetchedForRef.current = "";
  }, [activeDevice?.id]);

  React.useEffect(() => {
    if (!isActive || !activeDevice) return;
    let cancelled = false;
    void backend
      .mobileAppControl({ deviceId: activeDevice.id, action: "list_user_apps" })
      .then((res) => {
        if (!cancelled) setApps(res.items);
      })
      .catch(() => {});
    return () => {
      cancelled = true;
    };
  }, [isActive, activeDevice?.id]);

  const fetchLogs = React.useCallback(async () => {
    if (!activeDevice) return;
    const gen = ++fetchGenRef.current;
    const targetId = activeDevice.id;
    setLoading(true);
    setLocalError(null);
    try {
      const list = await backend.mobileReadLogs(targetId, {
        appId: appId || undefined,
        tag: tag.trim() || undefined,
        minLevel,
        limit: 400,
      });
      if (gen !== fetchGenRef.current) return;
      setEntries(list);
      fetchedForRef.current = targetId;
    } catch (err) {
      if (gen !== fetchGenRef.current) return;
      const msg = err instanceof Error ? err.message : String(err);
      setLocalError(msg);
      fetchedForRef.current = "";
      onError(msg);
    } finally {
      if (gen === fetchGenRef.current) {
        setLoading(false);
      }
    }
  }, [activeDevice, appId, tag, minLevel, onError]);

  React.useEffect(() => {
    if (isActive && activeDevice && fetchedForRef.current !== activeDevice.id) {
      void fetchLogs();
    }
  }, [isActive, activeDevice, fetchLogs]);

  const handleClearView = () => {
    const lastTime = entries.length > 0 ? entries[entries.length - 1].time : "";
    if (lastTime) setClearCutoffTime(lastTime);
    setEntries([]);
  };

  const handleClearDeviceLogs = async () => {
    if (!activeDevice) return;
    try {
      await backend.mobileClearLogs(activeDevice.id);
      setEntries([]);
      setClearCutoffTime("");
    } catch (err) {
      setLocalError(err instanceof Error ? err.message : String(err));
      onError(err);
    }
  };

  const visibleEntries = React.useMemo(() => {
    const q = messageQuery.trim().toLowerCase();
    return entries.filter((e) => {
      if (clearCutoffTime && e.time && e.time <= clearCutoffTime) return false;
      if (trackedMobilePids && (e.pid == null || !trackedMobilePids.has(e.pid))) return false;
      if (q && !`${e.tag} ${e.message}`.toLowerCase().includes(q)) return false;
      return true;
    });
  }, [entries, clearCutoffTime, trackedMobilePids, messageQuery]);

  const filtered = Boolean(activeDevice && (messageQuery.trim() || tag.trim() || appId || trackedMobilePids || minLevel !== "I"));
  return (
    <div className="flex min-h-0 flex-1 flex-col overflow-hidden">
      <div className="rs-toolbar">
        <Select value={appId || "__all__"} onValueChange={(v) => setAppId(v === "__all__" ? "" : v)}>
          <SelectTrigger aria-label={t("mobile.allAppsOption")} className="h-7 w-44 font-mono text-xs">
            <SelectValue placeholder={t("mobile.allAppsOption")} />
          </SelectTrigger>
          <SelectContent>
            <SelectItem value="__all__" className="text-xs">{t("mobile.allAppsOption")}</SelectItem>
            {apps.map((pkg) => (
              <SelectItem key={pkg} value={pkg} className="font-mono text-xs">{pkg}</SelectItem>
            ))}
          </SelectContent>
        </Select>

        <Input
          value={tag}
          onChange={(e) => setTag(e.target.value)}
          placeholder={t("mobile.logsTagPlaceholder")}
          aria-label={t("mobile.logsTagPlaceholder")}
          className="h-7 w-[130px] text-xs"
        />

        <Input
          type="search"
          value={messageQuery}
          onChange={(e) => setMessageQuery(e.target.value)}
          placeholder={t("mobile.logsSearchPlaceholder")}
          aria-label={t("mobile.logsSearchPlaceholder")}
          className="h-7 min-w-40 max-w-sm flex-1 text-xs"
        />

        <Select value={minLevel} onValueChange={setMinLevel}>
          <SelectTrigger aria-label={t("mobile.logsMinLevel")} className="h-7 w-16 text-xs">
            <SelectValue />
          </SelectTrigger>
          <SelectContent>
            {["V", "D", "I", "W", "E", "F"].map((lvl) => (
              <SelectItem key={lvl} value={lvl} className="text-xs">{lvl}</SelectItem>
            ))}
          </SelectContent>
        </Select>

        {trackedMobilePids && (
          <Badge variant="outline" className="h-7 max-w-full gap-1 border-[var(--capture-mobile)]/40 bg-[var(--capture-mobile)]/10 pr-0 text-xs text-foreground">
            <span className="truncate">{t("mobile.activeAppFilter", { label: trackedMobileLabel ?? `PID ${trackedMobilePids.size}` })}</span>
            {onClearMobileFilter && (
              <button type="button" aria-label={t("header.pidTrackClear")} onClick={onClearMobileFilter} className="grid size-6 shrink-0 cursor-pointer place-items-center rounded-sm hover:bg-accent">
                <X className="h-3 w-3" />
              </button>
            )}
          </Badge>
        )}

        <div className="ml-auto flex items-center gap-1.5">
          <Button
            type="button"
            size="xs"
            disabled={!activeDevice || loading}
            onClick={() => void fetchLogs()}
            className="gap-1"
          >
            {loading ? <Loader2 className="h-3 w-3 animate-spin" /> : <RefreshCw className="h-3 w-3" />}
            <span>{t("mobile.logsFetch")}</span>
          </Button>
          <Button type="button" size="xs" variant="ghost" onClick={handleClearView}>
            {t("mobile.clearView")}
          </Button>
          <Button
            type="button"
            size="xs"
            variant="ghost"
            disabled={!activeDevice}
            onClick={() => void handleClearDeviceLogs()}
            title={t("mobile.logsClearDevice")}
            aria-label={t("mobile.logsClearDevice")}
          >
            <Trash2 className="h-3 w-3 text-muted-foreground" />
          </Button>
        </div>
      </div>

      {localError && (
        <div className="flex shrink-0 items-center justify-between gap-2 border-b border-border bg-[var(--err-bg)] px-3 py-1.5 text-xs text-[var(--err-fg)]">
          <span className="truncate">{localError}</span>
          <Button type="button" size="xs" variant="ghost" onClick={() => void fetchLogs()}>
            {t("mobile.logsFetch")}
          </Button>
        </div>
      )}

      <div className="rs-grid-scroll min-h-0 flex-1 overflow-auto overscroll-contain font-mono text-xs">
        {visibleEntries.length === 0 ? (
          <div className="rs-empty h-full font-sans">
            <div className="text-sm font-semibold text-foreground">
              {t(filtered ? "mobile.noMatchingLogs" : "mobile.noLogsTitle")}
            </div>
            {filtered ? (
              <Button onClick={() => {
                setMessageQuery("");
                setTag("");
                setAppId("");
                setMinLevel("I");
                if (trackedMobilePids) onClearMobileFilter?.();
              }}>{t("common.reset")}</Button>
            ) : activeDevice ? (
              <Button disabled={loading} onClick={() => void fetchLogs()}>
                <RefreshCw aria-hidden="true" /> {t("mobile.logsFetch")}
              </Button>
            ) : <p>{t("mobile.waitForDeviceHint")}</p>}
          </div>
        ) : (
          <table className="rs-grid w-full">
            <thead className="sticky top-0 z-10 border-b border-border bg-[var(--chrome)] font-sans text-xs text-muted-foreground">
              <tr>
                <th className="w-32 px-3 py-1 text-left font-medium">{t("mobile.eventColTime")}</th>
                <th className="w-16 px-2 py-1 text-right font-medium">PID</th>
                <th className="w-10 px-2 py-1 text-center font-medium">{t("mobile.logLevel")}</th>
                <th className="w-40 px-2 py-1 text-left font-medium">{t("mobile.logTag")}</th>
                <th className="px-2 py-1 text-left font-medium">{t("mobile.logMessage")}</th>
              </tr>
            </thead>
            <tbody>
              {visibleEntries.map((e, i) => (
                <tr key={`${e.time}-${e.pid ?? 0}-${e.tid ?? 0}-${i}`} className="hover:bg-accent/35">
                  <td className="px-3 py-0.5 text-muted-foreground tabular-nums">{e.time}</td>
                  <td className="px-2 py-0.5 text-right text-muted-foreground tabular-nums">{e.pid ?? "–"}</td>
                  <td
                    className={cn(
                      "px-2 py-0.5 text-center font-semibold",
                      e.level === "E" || e.level === "F"
                        ? "text-[var(--err-fg)]"
                        : e.level === "W"
                          ? "text-[var(--warn-fg)]"
                          : "text-muted-foreground",
                    )}
                  >
                    {e.level}
                  </td>
                  <td className="max-w-[160px] truncate px-2 py-0.5 text-foreground">{e.tag}</td>
                  <td className="break-all px-2 py-0.5 text-foreground">{e.message}</td>
                </tr>
              ))}
            </tbody>
          </table>
        )}
      </div>
    </div>
  );
}
