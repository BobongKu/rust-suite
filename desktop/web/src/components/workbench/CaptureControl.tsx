import * as React from "react";
import {
  Activity,
  AlertTriangle,
  ArrowUpRight,
  Check,
  ChevronDown,
  ChevronRight,
  ChevronUp,
  Globe,
  ShieldCheck,
  Terminal,
} from "lucide-react";
import { cn } from "@/lib/utils";
import { useI18n } from "@/lib/i18n";
import { backend } from "@/bridge/client";
import type {
  CaptureDiagnoseDto,
  CaptureMode,
  McpStatusDto,
} from "@/bridge/types";
import { Button } from "@/components/ui/button";
import { Popover, PopoverContent, PopoverTrigger } from "@/components/ui/popover";
import { Switch } from "@/components/ui/switch";

interface CaptureControlProps {
  status: McpStatusDto;
  onStatusChange: (next: McpStatusDto) => void;
  onLaunchBrowser: () => void;
  onOpenCaptureTab?: () => void;
  onNotifyError?: (message: string) => void;
  variant?: "topbar" | "statusBar";
}

export function CaptureControl({
  status,
  onStatusChange,
  onLaunchBrowser,
  onOpenCaptureTab,
  onNotifyError,
  variant = "statusBar",
}: CaptureControlProps) {
  const { t } = useI18n();
  const [open, setOpen] = React.useState(false);
  const [showOptions, setShowOptions] = React.useState(false);
  const [modeBusy, setModeBusy] = React.useState(false);
  const [tcpBusy, setTcpBusy] = React.useState(false);
  const [caBusy, setCaBusy] = React.useState(false);
  const [clearBusy, setClearBusy] = React.useState(false);
  const [diagBusy, setDiagBusy] = React.useState(false);
  const [diag, setDiag] = React.useState<CaptureDiagnoseDto | null>(null);
  const [terminalNote, setTerminalNote] = React.useState<string | null>(null);
  const [localError, setLocalError] = React.useState<string | null>(null);

  const mode: CaptureMode =
    status.captureMode ??
    (status.systemProxyEnabled
      ? "system"
      : status.config.agentProxyEnabled
        ? "cli"
        : "off");

  const isActive = mode !== "off";
  const needsAttention =
    status.autoBypassedHosts.length > 0 ||
    (mode === "system" && status.osCaTrustSupported && !status.caTrustedInOs);

  const reportError = React.useCallback(
    (err: unknown) => {
      const msg = err instanceof Error ? err.message : String(err);
      setLocalError(msg);
      onNotifyError?.(msg);
    },
    [onNotifyError],
  );

  const handleOpenChange = React.useCallback(
    (nextOpen: boolean) => {
      setOpen(nextOpen);
      if (nextOpen) {
        setLocalError(null);
        void backend.mcpStatus().then(onStatusChange).catch(() => {});
      }
    },
    [onStatusChange],
  );

  const handleSelectMode = React.useCallback(
    async (nextMode: CaptureMode) => {
      if (nextMode === mode || modeBusy) return;
      setModeBusy(true);
      setLocalError(null);
      setDiag(null);
      try {
        const next = await backend.proxyCaptureSetMode(nextMode);
        onStatusChange(next);
      } catch (err) {
        reportError(err);
      } finally {
        setModeBusy(false);
      }
    },
    [mode, modeBusy, onStatusChange, reportError],
  );

  const handleToggleTcp = React.useCallback(
    async (checked: boolean) => {
      if (tcpBusy) return;
      setTcpBusy(true);
      setLocalError(null);
      setDiag(null);
      try {
        const next = await backend.proxyCaptureSetTcp(checked);
        onStatusChange(next);
      } catch (err) {
        reportError(err);
      } finally {
        setTcpBusy(false);
      }
    },
    [tcpBusy, onStatusChange, reportError],
  );

  const handleToggleBypassLlm = React.useCallback(
    async (checked: boolean) => {
      setLocalError(null);
      try {
        const next = await backend.mcpSaveConfig({
          ...status.config,
          bypassLlmApis: checked,
        });
        onStatusChange(next);
      } catch (err) {
        reportError(err);
      }
    },
    [status.config, onStatusChange, reportError],
  );

  const handleToggleOsCaTrust = React.useCallback(
    async (trusted: boolean) => {
      setCaBusy(true);
      setLocalError(null);
      try {
        const next = await backend.mcpSetOsCaTrust(trusted);
        onStatusChange(next);
      } catch (err) {
        reportError(err);
      } finally {
        setCaBusy(false);
      }
    },
    [onStatusChange, reportError],
  );

  const handleClearAutoBypassed = React.useCallback(async () => {
    setClearBusy(true);
    setLocalError(null);
    try {
      const next = await backend.mcpClearAutoBypassedHosts();
      onStatusChange(next);
    } catch (err) {
      reportError(err);
    } finally {
      setClearBusy(false);
    }
  }, [onStatusChange, reportError]);

  const handleOpenTerminal = React.useCallback(async () => {
    setLocalError(null);
    try {
      const app = await backend.proxyLaunchTerminal();
      setTerminalNote(t("capture.terminalLaunched", { app }));
      window.setTimeout(() => setTerminalNote(null), 3000);
    } catch (err) {
      reportError(err);
    }
  }, [reportError, t]);

  const handleRunDiagnose = React.useCallback(async () => {
    setDiagBusy(true);
    setLocalError(null);
    try {
      const result = await backend.proxyCaptureDiagnose();
      setDiag(result);
    } catch (err) {
      reportError(err);
    } finally {
      setDiagBusy(false);
    }
  }, [reportError]);

  const pillLabel =
    mode === "system"
      ? t("capture.pillSystem")
      : mode === "cli"
        ? t("capture.pillCli")
        : t("capture.pillOff");

  const activeError = localError || status.systemProxyError;

  const modes: Array<{
    id: CaptureMode;
    title: string;
    desc: string;
    badge?: string;
    disabled?: boolean;
  }> = [
    {
      id: "off",
      title: t("capture.modeOff"),
      desc: t("capture.modeOffDesc"),
    },
    {
      id: "cli",
      title: t("capture.modeCli"),
      badge: t("capture.modeCliBadge"),
      desc: t("capture.modeCliDesc"),
    },
    {
      id: "system",
      title: t("capture.modeSystem"),
      desc: status.systemProxySupported
        ? t("capture.modeSystemDesc")
        : t("capture.modeSystemUnsupported"),
      disabled: !status.systemProxySupported,
    },
  ];

  const isStatusBar = variant === "statusBar";

  return (
    <Popover open={open} onOpenChange={handleOpenChange}>
      <PopoverTrigger asChild>
        <Button
          type="button"
          variant={isStatusBar ? "ghost" : "outline"}
          size="xs"
          aria-label={t("capture.ariaLabel")}
          title={`${t("capture.title")} — ${t("capture.subtitle")}`}
          className={cn(
            isStatusBar
              ? "h-6 gap-1.5 rounded-sm px-2 text-xs font-medium text-foreground/85 hover:bg-sidebar-accent/60 hover:text-foreground"
              : "h-7 gap-1.5 rounded-full border-border/80 bg-background/90 px-2.5 text-xs font-medium text-foreground shadow-2xs hover:bg-background",
            !isStatusBar && isActive && "border-foreground/25",
            isStatusBar && open && "bg-sidebar-accent text-foreground",
          )}
        >
          <span
            className={cn(
              "h-1.5 w-1.5 shrink-0 rounded-full",
              isActive
                ? needsAttention
                  ? "bg-[var(--warn-fg)]"
                  : "bg-[var(--ok-fg)]"
                : "bg-muted-foreground/60",
            )}
            aria-hidden="true"
          />
          <span className="max-w-[144px] truncate">{pillLabel}</span>
          {isStatusBar ? (
            <ChevronUp className="h-3 w-3 shrink-0 text-muted-foreground" aria-hidden="true" />
          ) : (
            <ChevronDown className="h-3 w-3 shrink-0 text-muted-foreground" aria-hidden="true" />
          )}
        </Button>
      </PopoverTrigger>

      <PopoverContent
        side={isStatusBar ? "top" : "bottom"}
        align={isStatusBar ? "center" : "end"}
        sideOffset={6}
        className="w-[332px] p-0"
      >
        <div className="divide-y divide-border">
          {/* 1. Compact Header with 1-line explanation */}
          <div className="bg-[var(--chrome)] px-3 py-2">
            <div className="flex items-center justify-between gap-2">
              <span className="text-xs font-semibold text-foreground">
                {t("capture.title")}
              </span>
              <div className="flex items-center gap-1.5">
                {status.watchdogActive && (
                  <span className="inline-flex items-center gap-1 text-[11px] text-muted-foreground">
                    <ShieldCheck className="h-3 w-3 text-[var(--ok-fg)]" aria-hidden="true" />
                    <span>{t("capture.watchdogOn")}</span>
                  </span>
                )}
                <span className="font-mono text-[11px] text-muted-foreground tabular-nums">
                  {status.proxyUrl ? status.proxyUrl.replace(/^http:\/\//, "") : t("shell.stopped")}
                </span>
              </div>
            </div>
            <p className="mt-0.5 text-[11px] leading-snug text-muted-foreground">
              {t("capture.subtitle")}
            </p>
          </div>

          {/* 2. Clean 3-Mode Selector */}
          <div
            role="radiogroup"
            aria-label={t("capture.modeGroupLabel")}
            className="space-y-0.5 p-1.5"
          >
            {modes.map((opt) => {
              const selected = mode === opt.id;
              return (
                <button
                  key={opt.id}
                  type="button"
                  role="radio"
                  aria-checked={selected}
                  disabled={modeBusy || opt.disabled}
                  onClick={() => void handleSelectMode(opt.id)}
                  className={cn(
                    "flex w-full items-start gap-2.5 rounded-md px-2.5 py-2 text-left transition-colors cursor-pointer focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring",
                    selected
                      ? "bg-secondary text-foreground"
                      : "text-foreground hover:bg-accent/70",
                    (modeBusy || opt.disabled) && "cursor-not-allowed opacity-55",
                  )}
                >
                  <span
                    className={cn(
                      "mt-0.5 flex h-3.5 w-3.5 shrink-0 items-center justify-center rounded-full border",
                      selected ? "border-foreground" : "border-muted-foreground/60",
                    )}
                    aria-hidden="true"
                  >
                    {selected && <span className="h-1.5 w-1.5 rounded-full bg-foreground" />}
                  </span>
                  <div className="min-w-0 flex-1">
                    <div className="flex items-center gap-1.5">
                      <span className="text-xs font-medium text-foreground">
                        {opt.title}
                      </span>
                      {opt.badge && (
                        <span className="rounded-sm border border-border bg-background px-1.5 text-[10px] font-medium text-muted-foreground">
                          {opt.badge}
                        </span>
                      )}
                    </div>
                    <p className="mt-0.5 text-[11px] leading-snug text-muted-foreground">
                      {opt.desc}
                    </p>
                  </div>
                </button>
              );
            })}
            {mode === "system" && (
              <p className="px-2.5 pt-1 pb-0.5 text-[11px] leading-snug text-muted-foreground">
                {t("capture.systemExistingTabsHint")}
              </p>
            )}
          </div>

          {/* 3. One-Click Isolated Launchers */}
          <div className="space-y-1.5 px-3 py-2.5">
            <div className="grid grid-cols-2 gap-2">
              <Button
                type="button"
                variant="outline"
                size="xs"
                disabled={!status.proxyUrl}
                onClick={() => void handleOpenTerminal()}
                className="h-7 justify-center gap-1.5 text-xs"
              >
                <Terminal className="h-3.5 w-3.5 text-muted-foreground" aria-hidden="true" />
                <span>{t("capture.openTerminal")}</span>
              </Button>
              <Button
                type="button"
                variant="outline"
                size="xs"
                disabled={!status.proxyUrl}
                onClick={() => {
                  setOpen(false);
                  onLaunchBrowser();
                }}
                className="h-7 justify-center gap-1.5 text-xs"
              >
                <Globe className="h-3.5 w-3.5 text-muted-foreground" aria-hidden="true" />
                <span>{t("capture.openBrowser")}</span>
              </Button>
            </div>
            {terminalNote && (
              <div
                role="status"
                aria-live="polite"
                className="flex items-center gap-1.5 text-[11px] text-[var(--ok-fg)]"
              >
                <Check className="h-3 w-3 shrink-0" aria-hidden="true" />
                <span>{terminalNote}</span>
              </div>
            )}
          </div>

          {/* 4. Quiet 1-Line Footer + Progressive Disclosure Options */}
          <div className="bg-[var(--chrome)]/40">
            <div className="flex items-center justify-between gap-2 px-3 py-2 text-xs">
              <div className="flex items-center gap-1.5 min-w-0">
                {status.osCaTrustSupported && (
                  <>
                    <span
                      className={cn(
                        "h-1.5 w-1.5 shrink-0 rounded-full",
                        status.caTrustedInOs ? "bg-[var(--ok-fg)]" : "bg-[var(--warn-fg)]",
                      )}
                      aria-hidden="true"
                    />
                    <span className="truncate text-[11px] text-muted-foreground">
                      {status.caTrustedInOs
                        ? t("capture.caReadyShort")
                        : t("capture.caMissingShort")}
                    </span>
                    {!status.caTrustedInOs && (
                      <Button
                        type="button"
                        variant="outline"
                        size="xs"
                        disabled={caBusy}
                        onClick={() => void handleToggleOsCaTrust(true)}
                        className="ml-1 h-5 px-1.5 text-[11px]"
                      >
                        {caBusy ? t("mcp.caTrustBusy") : t("mcp.caTrustBtn")}
                      </Button>
                    )}
                  </>
                )}
              </div>

              <button
                type="button"
                aria-expanded={showOptions}
                onClick={() => setShowOptions((v) => !v)}
                className="inline-flex shrink-0 items-center gap-1 rounded-sm px-1.5 py-0.5 text-[11px] font-medium text-muted-foreground hover:bg-accent hover:text-foreground cursor-pointer focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring"
              >
                <span>{t("capture.optionsToggle")}</span>
                {showOptions ? (
                  <ChevronDown className="h-3 w-3" aria-hidden="true" />
                ) : (
                  <ChevronRight className="h-3 w-3" aria-hidden="true" />
                )}
              </button>
            </div>

            {showOptions && (
              <div className="divide-y divide-border border-t border-border text-xs">
                <label className="flex cursor-pointer items-center justify-between gap-3 px-3 py-2">
                  <div className="min-w-0">
                    <div className="text-xs font-medium text-foreground">
                      {t("capture.tcpToggleLabel")}
                    </div>
                    <div className="truncate text-[11px] font-mono text-muted-foreground">
                      {status.socks5Port
                        ? `127.0.0.1:${status.socks5Port}`
                        : t("capture.tcpToggleShort")}
                    </div>
                  </div>
                  <Switch
                    checked={Boolean(status.socks5Url || status.tcpCaptureEnabled)}
                    disabled={tcpBusy}
                    onCheckedChange={(checked) => void handleToggleTcp(checked)}
                    aria-label={t("capture.tcpToggleLabel")}
                  />
                </label>

                <label className="flex cursor-pointer items-center justify-between gap-3 px-3 py-2">
                  <div className="min-w-0">
                    <div className="text-xs font-medium text-foreground">
                      {t("capture.bypassLlmLabel")}
                    </div>
                    <div className="truncate text-[11px] text-muted-foreground">
                      {t("capture.bypassLlmShort")}
                    </div>
                  </div>
                  <Switch
                    checked={status.config.bypassLlmApis}
                    onCheckedChange={(checked) => void handleToggleBypassLlm(checked)}
                    aria-label={t("capture.bypassLlmLabel")}
                  />
                </label>

                {status.osCaTrustSupported && status.caTrustedInOs && (
                  <div className="flex items-center justify-between gap-2 px-3 py-2">
                    <span className="text-xs text-muted-foreground">
                      {t("mcp.caTrustedBadge")}
                    </span>
                    <Button
                      type="button"
                      variant="ghost"
                      size="xs"
                      disabled={caBusy}
                      onClick={() => void handleToggleOsCaTrust(false)}
                      className="h-6 px-2 text-xs text-muted-foreground hover:text-foreground"
                    >
                      {caBusy ? t("mcp.caTrustBusy") : t("mcp.caUntrustBtn")}
                    </Button>
                  </div>
                )}

                <div className="space-y-2 px-3 py-2">
                  <div className="flex items-center justify-between gap-2">
                    <span className="inline-flex items-center gap-1.5 text-xs font-medium text-foreground">
                      <Activity className="h-3.5 w-3.5 text-muted-foreground" aria-hidden="true" />
                      <span>{t("capture.diagnoseLabel")}</span>
                    </span>
                    <Button
                      type="button"
                      variant="outline"
                      size="xs"
                      disabled={diagBusy}
                      onClick={() => void handleRunDiagnose()}
                      className="h-6 px-2 text-xs"
                    >
                      {diagBusy ? t("capture.diagnoseRunning") : t("capture.diagnoseBtn")}
                    </Button>
                  </div>
                  {diag && (
                    <div className="space-y-1.5 rounded-md border border-border bg-background p-2 text-[11px]">
                      <div className="flex items-center justify-between gap-2">
                        <span className="inline-flex items-center gap-1.5 font-semibold text-foreground">
                          <span
                            className={cn(
                              "h-1.5 w-1.5 rounded-full",
                              diag.ok && diag.hints.length === 0
                                ? "bg-[var(--ok-fg)]"
                                : "bg-[var(--warn-fg)]",
                            )}
                            aria-hidden="true"
                          />
                          <span>
                            {diag.ok && diag.hints.length === 0
                              ? t("capture.diagnoseOk")
                              : t("capture.diagnoseWarn")}
                          </span>
                        </span>
                        <span className="font-mono text-muted-foreground">
                          {diag.curlTlsBackend}
                        </span>
                      </div>
                      <div className="space-y-1 border-t border-border/60 pt-1">
                        <div className="flex items-center gap-1.5">
                          <span
                            className={cn(
                              "h-1.5 w-1.5 shrink-0 rounded-full",
                              diag.liveProbeOk ? "bg-[var(--ok-fg)]" : "bg-[var(--err-fg)]",
                            )}
                            aria-hidden="true"
                          />
                          <span className="font-medium text-foreground">
                            {t("capture.diagnoseHttpLabel")}:
                          </span>
                          <span className="truncate text-muted-foreground">
                            {diag.liveProbeOk
                              ? t("capture.diagnoseHttpOk", {
                                  addr: diag.proxyUrl?.replace(/^http:\/\//, "") ?? "127.0.0.1:8080",
                                })
                              : t("capture.diagnoseHttpFail")}
                          </span>
                        </div>
                        <div className="flex items-center gap-1.5">
                          <span
                            className={cn(
                              "h-1.5 w-1.5 shrink-0 rounded-full",
                              !diag.socks5Listening
                                ? "bg-muted-foreground/60"
                                : diag.socks5ProbeOk
                                  ? "bg-[var(--ok-fg)]"
                                  : "bg-[var(--err-fg)]",
                            )}
                            aria-hidden="true"
                          />
                          <span className="font-medium text-foreground">
                            {t("capture.diagnoseTcpLabel")}:
                          </span>
                          <span className="truncate text-muted-foreground">
                            {!diag.socks5Listening
                              ? t("capture.diagnoseTcpOff")
                              : diag.socks5ProbeOk
                                ? t("capture.diagnoseTcpOk", {
                                    addr:
                                      diag.socks5Url?.replace(/^socks5h?:\/\//, "") ??
                                      "127.0.0.1:8080",
                                  })
                                : t("capture.diagnoseTcpFail")}
                          </span>
                        </div>
                        <div className="flex items-center gap-1.5">
                          <span
                            className={cn(
                              "h-1.5 w-1.5 shrink-0 rounded-full",
                              diag.pluginsOutOfSyncCount > 0
                                ? "bg-[var(--warn-fg)]"
                                : diag.pluginsConnectedCount > 0
                                  ? "bg-[var(--ok-fg)]"
                                  : "bg-muted-foreground/60",
                            )}
                            aria-hidden="true"
                          />
                          <span className="font-medium text-foreground">
                            {t("capture.diagnosePluginsLabel")}:
                          </span>
                          <span className="truncate text-muted-foreground">
                            {diag.pluginsOutOfSyncCount > 0
                              ? t("capture.diagnosePluginsDrift", {
                                  count: diag.pluginsOutOfSyncCount,
                                  names: diag.pluginsOutOfSyncNames.join(", "),
                                })
                              : diag.pluginsConnectedCount > 0
                                ? t("capture.diagnosePluginsOk", {
                                    count: diag.pluginsConnectedCount,
                                  })
                                : t("capture.diagnosePluginsNone")}
                          </span>
                        </div>
                      </div>
                      {diag.hints.map((hint, idx) => (
                        <div key={idx} className="text-[var(--warn-fg)] leading-snug">
                          • {hint}
                        </div>
                      ))}
                    </div>
                  )}
                </div>
                {onOpenCaptureTab && (
                  <div className="px-3 py-1.5">
                    <button
                      type="button"
                      onClick={() => {
                        setOpen(false);
                        onOpenCaptureTab();
                      }}
                      className="inline-flex items-center gap-1 text-[11px] font-medium text-muted-foreground hover:text-foreground cursor-pointer"
                    >
                      <span>{t("capture.openCaptureTab")}</span>
                      <ArrowUpRight className="h-3 w-3" aria-hidden="true" />
                    </button>
                  </div>
                )}
              </div>
            )}
          </div>

          {/* Conditional Auto-Bypassed Warning */}
          {status.autoBypassedHosts.length > 0 && (
            <div className="flex items-center justify-between gap-2 bg-[var(--warn-bg)] px-3 py-2 text-xs text-[var(--warn-fg)]">
              <div className="flex min-w-0 items-start gap-1.5">
                <AlertTriangle className="mt-0.5 h-3.5 w-3.5 shrink-0" aria-hidden="true" />
                <div className="min-w-0">
                  <div className="font-semibold">
                    {t("mcp.autoBypassedTitle", { count: status.autoBypassedHosts.length })}
                  </div>
                  <div
                    className="truncate font-mono text-[11px]"
                    title={status.autoBypassedHosts.join(", ")}
                  >
                    {status.autoBypassedHosts.slice(0, 2).join(", ")}
                    {status.autoBypassedHosts.length > 2
                      ? ` +${status.autoBypassedHosts.length - 2}`
                      : ""}
                  </div>
                </div>
              </div>
              <Button
                type="button"
                variant="outline"
                size="xs"
                disabled={clearBusy}
                onClick={() => void handleClearAutoBypassed()}
                className="h-6 shrink-0 border-[var(--warn-border)] bg-background px-2 text-xs text-foreground"
              >
                {t("mcp.autoBypassedClear")}
              </Button>
            </div>
          )}

          {/* Conditional Error Strip */}
          {activeError && (
            <div
              role="alert"
              className="flex items-start gap-1.5 bg-[var(--err-bg)] px-3 py-2 text-xs text-[var(--err-fg)]"
            >
              <AlertTriangle className="mt-0.5 h-3.5 w-3.5 shrink-0" aria-hidden="true" />
              <span className="break-all font-mono text-[11px]">{activeError}</span>
            </div>
          )}
        </div>
      </PopoverContent>
    </Popover>
  );
}
