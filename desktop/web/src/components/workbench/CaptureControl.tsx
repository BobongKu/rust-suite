import * as React from "react";
import {
  Activity,
  AlertTriangle,
  Check,
  ChevronDown,
  ChevronRight,
  ChevronUp,
  Download,
  Globe,
  Loader2,
  Network,
  ShieldCheck,
  Terminal,
  Trash2,
} from "lucide-react";
import { cn } from "@/lib/utils";
import { useI18n } from "@/lib/i18n";
import { backend } from "@/bridge/client";
import type {
  CaptureDiagnoseDto,
  McpStatusDto,
  TunStatusDto,
} from "@/bridge/types";
import { Button } from "@/components/ui/button";
import {
  ConfirmDialog,
  Dialog,
  DialogContent,
  DialogDescription,
  DialogTitle,
} from "@/components/ui/dialog";
import { Popover, PopoverContent, PopoverTrigger } from "@/components/ui/popover";
import { Switch } from "@/components/ui/switch";

interface CaptureControlProps {
  status: McpStatusDto;
  onStatusChange: (next: McpStatusDto) => void;
  tunStatus?: TunStatusDto;
  onTunStatusChange?: (next: TunStatusDto) => void;
  onLaunchBrowser: () => void;
  onNotifyError?: (message: string) => void;
}

export interface TunInstallFlowDialogsProps {
  tunStatus?: TunStatusDto;
  installOpen: boolean;
  onInstallOpenChange: (open: boolean) => void;
  onTunStatusChange?: (next: TunStatusDto) => void;
  onNotifyError?: (message: string) => void;
}

/**
 * Reusable 2-step Opt-In Transparent TUN installation & immediate-run confirmation dialogs:
 * Step 1: "투명 캡처 (TUN) 기능을 설치할까요?"
 * Step 2: "설치가 완료되었습니다. 지금 바로 실행할까요?"
 */
export function TunInstallFlowDialogs({
  tunStatus,
  installOpen,
  onInstallOpenChange,
  onTunStatusChange,
  onNotifyError,
}: TunInstallFlowDialogsProps) {
  const { t } = useI18n();
  const [runOpen, setRunOpen] = React.useState(false);
  const [busy, setBusy] = React.useState(false);
  const [dialogError, setDialogError] = React.useState<string | null>(null);

  React.useEffect(() => {
    if (installOpen) {
      setDialogError(null);
    }
  }, [installOpen]);

  const handleConfirmInstall = React.useCallback(async () => {
    if (busy) return;
    setBusy(true);
    setDialogError(null);
    try {
      const next = await backend.tunInstall();
      onTunStatusChange?.(next);
      onInstallOpenChange(false);
      setRunOpen(true);
    } catch (err) {
      const msg = err instanceof Error ? err.message : String(err);
      setDialogError(msg);
      onNotifyError?.(msg);
    } finally {
      setBusy(false);
    }
  }, [busy, onTunStatusChange, onInstallOpenChange, onNotifyError]);

  const handleConfirmRun = React.useCallback(async () => {
    if (busy) return;
    setBusy(true);
    setDialogError(null);
    try {
      const next = await backend.tunStart();
      onTunStatusChange?.(next);
      setRunOpen(false);
    } catch (err) {
      const msg = err instanceof Error ? err.message : String(err);
      setDialogError(msg);
      onNotifyError?.(msg);
    } finally {
      setBusy(false);
    }
  }, [busy, onTunStatusChange, onNotifyError]);

  return (
    <>
      <Dialog
        open={installOpen}
        onOpenChange={(next) => {
          if (!busy) {
            onInstallOpenChange(next);
            if (!next) setDialogError(null);
          }
        }}
      >
        <DialogContent className="max-w-md p-0 overflow-hidden">
          <div className="border-b border-border bg-[var(--chrome)] px-5 py-3 pr-10">
            <DialogTitle>{t("tun.installDialogTitle")}</DialogTitle>
          </div>
          <div className="space-y-3 px-5 py-4 text-xs">
            <DialogDescription className="text-xs leading-relaxed text-muted-foreground">
              {t("tun.installDialogDesc")}
            </DialogDescription>
            {tunStatus && (
              <div className="rounded-md border border-border bg-secondary/40 p-3 space-y-1">
                <div className="text-[11px] font-semibold uppercase tracking-wide text-foreground">
                  {t("tun.installDialogPlatformLabel", {
                    platform: tunStatus.platform.toUpperCase(),
                  })}
                </div>
                <p className="text-xs leading-relaxed text-muted-foreground">
                  {tunStatus.platform === "macos"
                    ? t("tun.platformSummaryMacos")
                    : tunStatus.platform === "linux"
                      ? t("tun.platformSummaryLinux")
                      : tunStatus.platform === "windows"
                        ? t("tun.platformSummaryWindows")
                        : tunStatus.installSummary}
                </p>
              </div>
            )}
            <div className="flex items-start gap-2 rounded-md border border-border bg-background p-2.5 text-[11px] leading-relaxed text-muted-foreground">
              <ShieldCheck
                className="mt-0.5 h-3.5 w-3.5 shrink-0 text-[var(--ok-fg)]"
                aria-hidden="true"
              />
              <span>{t("tun.installDialogSafety")}</span>
            </div>
            {dialogError && (
              <div
                role="alert"
                className="flex items-start gap-1.5 rounded-md bg-[var(--err-bg)] p-2.5 text-xs text-[var(--err-fg)]"
              >
                <AlertTriangle className="mt-0.5 h-3.5 w-3.5 shrink-0" aria-hidden="true" />
                <span className="break-all font-mono text-[11px]">{dialogError}</span>
              </div>
            )}
          </div>
          <div className="flex items-center justify-end gap-2 border-t border-border bg-[var(--chrome)]/50 px-5 py-3">
            <Button
              type="button"
              variant="outline"
              size="sm"
              disabled={busy}
              onClick={() => onInstallOpenChange(false)}
            >
              {t("common.cancel")}
            </Button>
            <Button
              type="button"
              size="sm"
              disabled={busy}
              onClick={() => void handleConfirmInstall()}
              className="gap-1.5"
            >
              {busy && <Loader2 className="h-3.5 w-3.5 animate-spin" aria-hidden="true" />}
              <span>{busy ? t("tun.installingBtn") : t("tun.installConfirmBtn")}</span>
            </Button>
          </div>
        </DialogContent>
      </Dialog>

      <Dialog
        open={runOpen}
        onOpenChange={(next) => {
          if (!busy) {
            setRunOpen(next);
            if (!next) setDialogError(null);
          }
        }}
      >
        <DialogContent className="max-w-md p-0 overflow-hidden">
          <div className="border-b border-border bg-[var(--chrome)] px-5 py-3 pr-10">
            <DialogTitle>{t("tun.runDialogTitle")}</DialogTitle>
          </div>
          <div className="space-y-3 px-5 py-4 text-xs">
            <DialogDescription className="text-xs leading-relaxed text-muted-foreground">
              {t("tun.runDialogDesc")}
            </DialogDescription>
            {dialogError && (
              <div
                role="alert"
                className="flex items-start gap-1.5 rounded-md bg-[var(--err-bg)] p-2.5 text-xs text-[var(--err-fg)]"
              >
                <AlertTriangle className="mt-0.5 h-3.5 w-3.5 shrink-0" aria-hidden="true" />
                <span className="break-all font-mono text-[11px]">{dialogError}</span>
              </div>
            )}
          </div>
          <div className="flex items-center justify-end gap-2 border-t border-border bg-[var(--chrome)]/50 px-5 py-3">
            <Button
              type="button"
              variant="outline"
              size="sm"
              disabled={busy}
              onClick={() => setRunOpen(false)}
            >
              {t("tun.runLaterBtn")}
            </Button>
            <Button
              type="button"
              size="sm"
              disabled={busy}
              onClick={() => void handleConfirmRun()}
              className="gap-1.5"
            >
              {busy && <Loader2 className="h-3.5 w-3.5 animate-spin" aria-hidden="true" />}
              <span>{busy ? t("tun.startingBtn") : t("tun.runNowBtn")}</span>
            </Button>
          </div>
        </DialogContent>
      </Dialog>
    </>
  );
}

export function CaptureControl({
  status,
  onStatusChange,
  tunStatus,
  onTunStatusChange,
  onLaunchBrowser,
  onNotifyError,
}: CaptureControlProps) {
  const { t } = useI18n();
  const [open, setOpen] = React.useState(false);
  const [showOptions, setShowOptions] = React.useState(false);
  const [sysBusy, setSysBusy] = React.useState(false);
  const [caBusy, setCaBusy] = React.useState(false);
  const [clearBusy, setClearBusy] = React.useState(false);
  const [diagBusy, setDiagBusy] = React.useState(false);
  const [diag, setDiag] = React.useState<CaptureDiagnoseDto | null>(null);
  const [terminalNote, setTerminalNote] = React.useState<string | null>(null);
  const [localError, setLocalError] = React.useState<string | null>(null);

  // Opt-in 2-step Transparent TUN Install -> Run dialogs
  const [installDialogOpen, setInstallDialogOpen] = React.useState(false);
  const [tunBusy, setTunBusy] = React.useState(false);

  const systemProxyOn = Boolean(status.systemProxyEnabled || status.captureMode === "system");
  const cliModeOn = !systemProxyOn && status.captureMode === "cli";
  const isActive = systemProxyOn || cliModeOn || Boolean(tunStatus?.running);
  const needsAttention =
    status.autoBypassedHosts.length > 0 ||
    (isActive && status.osCaTrustSupported && !status.caTrustedInOs);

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
        if (onTunStatusChange) {
          void backend.tunStatus().then(onTunStatusChange).catch(() => {});
        }
      }
    },
    [onStatusChange, onTunStatusChange],
  );

  const handleToggleSystemProxy = React.useCallback(
    async (checked: boolean) => {
      if (sysBusy) return;
      setSysBusy(true);
      setLocalError(null);
      setDiag(null);
      try {
        const next = await backend.proxyCaptureSetMode(checked ? "system" : "off");
        onStatusChange(next);
      } catch (err) {
        reportError(err);
      } finally {
        setSysBusy(false);
      }
    },
    [sysBusy, onStatusChange, reportError],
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

  const handleToggleTunInline = React.useCallback(
    async (checked: boolean) => {
      if (tunBusy) return;
      setTunBusy(true);
      setLocalError(null);
      try {
        const next = checked ? await backend.tunStart() : await backend.tunStop();
        onTunStatusChange?.(next);
      } catch (err) {
        reportError(err);
      } finally {
        setTunBusy(false);
      }
    },
    [tunBusy, onTunStatusChange, reportError],
  );

  const pillLabel = systemProxyOn
    ? t("capture.pillSystem")
    : cliModeOn
      ? t("capture.pillCli")
      : t("capture.pillOff");
  const activeError = localError || status.systemProxyError;

  return (
    <>
      <Popover open={open} onOpenChange={handleOpenChange}>
        <PopoverTrigger asChild>
          <Button
            type="button"
            variant="ghost"
            size="xs"
            aria-label={t("capture.ariaLabel")}
            title={`${t("capture.title")} — ${t("capture.subtitle")}`}
            className={cn(
              "h-6 gap-1.5 rounded-sm px-2 text-xs font-medium text-foreground/85 hover:bg-sidebar-accent/60 hover:text-foreground",
              open && "bg-sidebar-accent text-foreground",
            )}
          >
            <span
              className={cn(
                "h-1.5 w-1.5 shrink-0 rounded-full",
                needsAttention
                  ? "bg-[var(--warn-fg)]"
                  : systemProxyOn || cliModeOn
                    ? "bg-[var(--ok-fg)]"
                    : "bg-muted-foreground/60",
              )}
              aria-hidden="true"
            />
            <span className="max-w-[144px] truncate">{pillLabel}</span>
            <ChevronUp className="h-3 w-3 shrink-0 text-muted-foreground" aria-hidden="true" />
          </Button>
        </PopoverTrigger>

        <PopoverContent
          side="top"
          align="center"
          sideOffset={6}
          className="w-[336px] p-0"
        >
          <div className="divide-y divide-border">
            {/* 1. Compact Header */}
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
                    {status.proxyUrl
                      ? status.proxyUrl.replace(/^http:\/\//, "")
                      : t("shell.stopped")}
                  </span>
                </div>
              </div>
              <p className="mt-0.5 text-[11px] leading-snug text-muted-foreground">
                {t("capture.cleanHomeHint")}
              </p>
            </div>

            {/* 2. Primary Zero-Sudo System Proxy Switch */}
            <div className="space-y-1.5 px-3 py-2.5">
              <label className="flex cursor-pointer items-start justify-between gap-3">
                <div className="min-w-0">
                  <div className="text-xs font-medium text-foreground">
                    {t("capture.systemProxyToggle")}
                  </div>
                  <div className="mt-0.5 text-[11px] leading-snug text-muted-foreground">
                    {status.systemProxySupported
                      ? t("capture.systemProxyToggleDesc")
                      : t("capture.modeSystemUnsupported")}
                  </div>
                </div>
                <Switch
                  checked={systemProxyOn}
                  disabled={sysBusy || !status.systemProxySupported}
                  onCheckedChange={(checked) => void handleToggleSystemProxy(checked)}
                  aria-label={t("capture.systemProxyToggle")}
                />
              </label>
              {systemProxyOn && (
                <p className="text-[11px] leading-snug text-muted-foreground">
                  {t("capture.systemExistingTabsHint")}
                </p>
              )}
              {cliModeOn && (
                <div className="flex items-center justify-between gap-2 rounded-md border border-border bg-secondary/40 px-2.5 py-1.5 text-[11px]">
                  <span className="min-w-0 leading-snug text-muted-foreground">
                    {t("capture.cliModeActive")}
                  </span>
                  <Button
                    type="button"
                    variant="outline"
                    size="xs"
                    disabled={sysBusy}
                    onClick={() => void handleToggleSystemProxy(false)}
                    className="h-5 shrink-0 px-2 text-[11px]"
                  >
                    {t("capture.cliModeDisable")}
                  </Button>
                </div>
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

            {/* 4. Opt-in Transparent TUN Section */}
            {tunStatus && (
              <div className="px-3 py-2.5">
                {!tunStatus.installed ? (
                  <button
                    type="button"
                    disabled={!tunStatus.supported}
                    onClick={() => {
                      setOpen(false);
                      setInstallDialogOpen(true);
                    }}
                    className={cn(
                      "flex w-full items-start gap-2.5 rounded-md border border-dashed border-border bg-background/60 px-2.5 py-2 text-left transition-colors cursor-pointer hover:border-foreground/30 hover:bg-accent/60 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring",
                      !tunStatus.supported && "cursor-not-allowed opacity-55",
                    )}
                  >
                    <Download
                      className="mt-0.5 h-3.5 w-3.5 shrink-0 text-muted-foreground"
                      aria-hidden="true"
                    />
                    <div className="min-w-0 flex-1">
                      <div className="text-xs font-medium text-foreground">
                        {t("tun.installPromptBtn")}
                      </div>
                      <p className="mt-0.5 text-[11px] leading-snug text-muted-foreground">
                        {tunStatus.supported
                          ? t("tun.installPromptDesc")
                          : t("tun.unsupportedHint")}
                      </p>
                    </div>
                  </button>
                ) : (
                  <label className="flex cursor-pointer items-center justify-between gap-3">
                    <div className="min-w-0">
                      <div className="flex items-center gap-1.5 text-xs font-medium text-foreground">
                        <Network className="h-3.5 w-3.5 text-muted-foreground" aria-hidden="true" />
                        <span>{t("tun.menuTitle")}</span>
                      </div>
                      <div className="mt-0.5 truncate font-mono text-[11px] text-muted-foreground">
                        {tunStatus.running
                          ? t("tun.statusRunning", {
                              iface: tunStatus.interfaceName ?? "utun",
                              outbound: tunStatus.outboundInterface ?? "default",
                            })
                          : t("tun.statusStopped")}
                      </div>
                    </div>
                    <Switch
                      checked={tunStatus.running}
                      disabled={tunBusy}
                      onCheckedChange={(checked) => void handleToggleTunInline(checked)}
                      aria-label={t("tun.toggleLabel")}
                    />
                  </label>
                )}
              </div>
            )}

            {/* 5. Quiet Footer + Progressive Disclosure Options */}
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
                                    addr:
                                      diag.proxyUrl?.replace(/^http:\/\//, "") ?? "127.0.0.1:8080",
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

      <TunInstallFlowDialogs
        tunStatus={tunStatus}
        installOpen={installDialogOpen}
        onInstallOpenChange={setInstallDialogOpen}
        onTunStatusChange={onTunStatusChange}
        onNotifyError={onNotifyError}
      />
    </>
  );
}

interface TunStatusPillProps {
  tunStatus: TunStatusDto;
  onTunStatusChange: (next: TunStatusDto) => void;
  caUntrusted?: boolean;
  onNotifyError?: (message: string) => void;
}

/**
 * Dynamic bottom-status-bar TUN menu pill.
 * Only mounted when `tunStatus.installed === true`!
 */
export function TunStatusPill({
  tunStatus,
  onTunStatusChange,
  caUntrusted = false,
  onNotifyError,
}: TunStatusPillProps) {
  const { t } = useI18n();
  const [open, setOpen] = React.useState(false);
  const [busy, setBusy] = React.useState(false);
  const [uninstallConfirmOpen, setUninstallConfirmOpen] = React.useState(false);
  const [localError, setLocalError] = React.useState<string | null>(null);

  const handleOpenChange = React.useCallback(
    (nextOpen: boolean) => {
      setOpen(nextOpen);
      if (nextOpen) {
        setLocalError(null);
        void backend.tunStatus().then(onTunStatusChange).catch(() => {});
      }
    },
    [onTunStatusChange],
  );

  const handleToggle = React.useCallback(
    async (checked: boolean) => {
      if (busy) return;
      setBusy(true);
      setLocalError(null);
      try {
        const next = checked ? await backend.tunStart() : await backend.tunStop();
        onTunStatusChange(next);
      } catch (err) {
        const msg = err instanceof Error ? err.message : String(err);
        setLocalError(msg);
        onNotifyError?.(msg);
      } finally {
        setBusy(false);
      }
    },
    [busy, onTunStatusChange, onNotifyError],
  );

  const handleConfirmUninstall = React.useCallback(async () => {
    if (busy) return;
    setBusy(true);
    setLocalError(null);
    try {
      const next = await backend.tunUninstall();
      onTunStatusChange(next);
      setUninstallConfirmOpen(false);
      setOpen(false);
    } catch (err) {
      const msg = err instanceof Error ? err.message : String(err);
      setLocalError(msg);
      onNotifyError?.(msg);
    } finally {
      setBusy(false);
    }
  }, [busy, onTunStatusChange, onNotifyError]);

  const activeError = localError || tunStatus.lastError;
  const pillLabel = tunStatus.running
    ? t("tun.pillRunning", { iface: tunStatus.interfaceName ?? "utun" })
    : t("tun.pillOff");

  return (
    <>
      <Popover open={open} onOpenChange={handleOpenChange}>
        <PopoverTrigger asChild>
          <Button
            type="button"
            variant="ghost"
            size="xs"
            aria-label={t("tun.pillAriaLabel")}
            title={t("tun.menuSubtitle")}
            className={cn(
              "h-6 gap-1.5 rounded-sm px-2 font-mono text-xs font-medium tabular-nums text-foreground/85 hover:bg-sidebar-accent/60 hover:text-foreground",
              open && "bg-sidebar-accent text-foreground",
            )}
          >
            <span
              className={cn(
                "h-1.5 w-1.5 shrink-0 rounded-full",
                tunStatus.running
                  ? caUntrusted
                    ? "bg-[var(--warn-fg)]"
                    : "bg-[var(--ok-fg)]"
                  : "bg-muted-foreground/60",
              )}
              aria-hidden="true"
            />
            <span>{pillLabel}</span>
            <ChevronUp className="h-3 w-3 shrink-0 text-muted-foreground" aria-hidden="true" />
          </Button>
        </PopoverTrigger>

        <PopoverContent side="top" align="center" sideOffset={6} className="w-[312px] p-0">
          <div className="divide-y divide-border">
            <div className="bg-[var(--chrome)] px-3 py-2">
              <div className="flex items-center justify-between gap-2">
                <span className="inline-flex items-center gap-1.5 text-xs font-semibold text-foreground">
                  <Network className="h-3.5 w-3.5 text-muted-foreground" aria-hidden="true" />
                  <span>{t("tun.menuTitle")}</span>
                </span>
                <span className="font-mono text-[11px] uppercase text-muted-foreground">
                  {tunStatus.platform}
                </span>
              </div>
              <p className="mt-0.5 text-[11px] leading-snug text-muted-foreground">
                {t("tun.menuSubtitle")}
              </p>
            </div>

            <div className="px-3 py-2.5">
              <label className="flex cursor-pointer items-center justify-between gap-3">
                <div className="min-w-0">
                  <div className="text-xs font-medium text-foreground">
                    {t("tun.toggleLabel")}
                  </div>
                  <div className="mt-0.5 truncate font-mono text-[11px] text-muted-foreground">
                    {tunStatus.running
                      ? t("tun.statusRunning", {
                          iface: tunStatus.interfaceName ?? "utun",
                          outbound: tunStatus.outboundInterface ?? "default",
                        })
                      : t("tun.statusStopped")}
                  </div>
                </div>
                <Switch
                  checked={tunStatus.running}
                  disabled={busy}
                  onCheckedChange={(checked) => void handleToggle(checked)}
                  aria-label={t("tun.toggleLabel")}
                />
              </label>
            </div>

            {tunStatus.running && (
              <div className="grid grid-cols-2 gap-1.5 px-3 py-2.5 text-[11px]">
                <div className="rounded-sm border border-border bg-secondary/40 px-2 py-1.5">
                  <div className="text-muted-foreground">{t("tun.statFlows")}</div>
                  <div className="font-mono text-xs font-semibold tabular-nums text-foreground">
                    {tunStatus.activeFlows} / {tunStatus.totalTcpFlows}
                  </div>
                </div>
                <div className="rounded-sm border border-border bg-secondary/40 px-2 py-1.5">
                  <div className="text-muted-foreground">{t("tun.statQuic")}</div>
                  <div className="font-mono text-xs font-semibold tabular-nums text-foreground">
                    {tunStatus.droppedQuicPackets}
                  </div>
                </div>
                <div className="rounded-sm border border-border bg-secondary/40 px-2 py-1.5">
                  <div className="text-muted-foreground">{t("tun.statDns")}</div>
                  <div className="font-mono text-xs font-semibold tabular-nums text-foreground">
                    {tunStatus.dnsCachedHosts}
                  </div>
                </div>
                <div className="rounded-sm border border-border bg-secondary/40 px-2 py-1.5">
                  <div className="text-muted-foreground">{t("tun.statLlm")}</div>
                  <div className="font-mono text-xs font-semibold tabular-nums text-foreground">
                    {tunStatus.bypassedLlmFlows}
                  </div>
                </div>
              </div>
            )}

            {tunStatus.running && caUntrusted && (
              <div
                role="status"
                className="flex items-start gap-1.5 bg-[var(--warn-bg)] px-3 py-2 text-[11px] text-[var(--warn-fg)]"
              >
                <AlertTriangle className="mt-0.5 h-3.5 w-3.5 shrink-0" aria-hidden="true" />
                <span>{t("capture.caMissingShort")}</span>
              </div>
            )}

            {activeError && (
              <div
                role="alert"
                className="flex items-start gap-1.5 bg-[var(--err-bg)] px-3 py-2 text-xs text-[var(--err-fg)]"
              >
                <AlertTriangle className="mt-0.5 h-3.5 w-3.5 shrink-0" aria-hidden="true" />
                <span className="break-all font-mono text-[11px]">{activeError}</span>
              </div>
            )}

            <div className="flex items-center justify-between bg-[var(--chrome)]/40 px-3 py-1.5">
              <span className="inline-flex items-center gap-1 text-[11px] text-muted-foreground">
                <ShieldCheck className="h-3 w-3 text-[var(--ok-fg)]" aria-hidden="true" />
                <span>{t("tun.splitRouteBadge")}</span>
              </span>
              <Button
                type="button"
                variant="ghost"
                size="xs"
                disabled={busy}
                onClick={() => setUninstallConfirmOpen(true)}
                className="h-6 gap-1 px-2 text-[11px] text-muted-foreground hover:text-[var(--err-fg)]"
              >
                <Trash2 className="h-3 w-3" aria-hidden="true" />
                <span>{t("tun.uninstallBtn")}</span>
              </Button>
            </div>
          </div>
        </PopoverContent>
      </Popover>

      <ConfirmDialog
        open={uninstallConfirmOpen}
        onOpenChange={setUninstallConfirmOpen}
        title={t("tun.uninstallConfirmTitle")}
        description={t("tun.uninstallConfirmDesc")}
        confirmLabel={t("tun.uninstallConfirmBtn")}
        destructive
        busy={busy}
        onConfirm={handleConfirmUninstall}
      />
    </>
  );
}
