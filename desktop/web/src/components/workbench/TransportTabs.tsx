import type { ReactNode } from "react";
import { AlertTriangle, Loader2, Network, X } from "lucide-react";
import type { TunStatusDto } from "@/bridge/types";
import { Button } from "@/components/ui/button";
import { SubTabStrip } from "@/components/workbench/SubTabStrip";
import { useI18n } from "@/lib/i18n";
import { cn } from "@/lib/utils";

export type TransportTab = "history" | "repeater" | "listeners";

interface Props {
  protocol: "tcp" | "udp";
  active: TransportTab;
  onSelect: (tab: TransportTab) => void;
  count: number;
  running: number;
  total: number;
  tunStatus?: TunStatusDto;
  tunBusy: boolean;
  onTunAction: () => void;
}

export function TransportTabs({
  protocol,
  active,
  onSelect,
  count,
  running,
  total,
  tunStatus,
  tunBusy,
  onTunAction,
}: Props) {
  const { t, formatNumber } = useI18n();
  const history = t(`${protocol}.tabHistory`);
  const tunLabel = tunStatus?.running
    ? t("tcp.tunHeaderRunning", { iface: tunStatus.interfaceName ?? "TUN" })
    : !tunStatus?.installed
      ? t("tcp.tunHeaderInstall")
      : tunBusy
        ? t("tcp.tunEnablingBtn")
        : t("tcp.tunHeaderEnable");

  return (
    <SubTabStrip
      wrap
      ariaLabel={t(`nav.${protocol}`)}
      tabs={[
        { id: "history", label: count ? `${history} (${formatNumber(count)})` : history },
        { id: "repeater", label: t(`${protocol}.tabRepeater`) },
        { id: "listeners", label: `${t(`${protocol}.tabListeners`)} (${running}/${total})` },
      ]}
      activeId={active}
      onSelect={(id) => onSelect(id as TransportTab)}
      rightSlot={
        <>
          {tunStatus && (tunStatus.supported || tunStatus.installed) && (
            <Button
              type="button"
              size="sm"
              variant={tunStatus.running || active !== "history" || !count ? "outline" : "default"}
              disabled={tunBusy}
              onClick={onTunAction}
              title={tunStatus.running ? `${tunLabel} · ${t("tun.stopAction")}` : tunLabel}
              aria-label={tunStatus.running ? `${tunLabel} · ${t("tun.stopAction")}` : tunLabel}
              className="max-w-48 gap-1.5 tabular-nums"
            >
              {tunBusy ? (
                <Loader2 className="motion-safe:animate-spin" aria-hidden="true" />
              ) : (
                <span
                  className={cn(
                    "size-1.5 shrink-0 rounded-full",
                    tunStatus.running ? "bg-[var(--ok-fg)]" : "bg-current opacity-70",
                  )}
                  aria-hidden="true"
                />
              )}
              <span className="truncate">{tunLabel}</span>
            </Button>
          )}
          {tunStatus?.lastError && !tunStatus.running && (
            <span role="alert" className="text-xs text-[var(--err-fg)]">
              {tunStatus.lastError}
            </span>
          )}
          {total > 0 && (
            <span
              className={cn(
                "inline-flex h-7 items-center gap-1.5 rounded-sm border border-pane-line px-2 text-xs font-medium leading-none tabular-nums",
                running > 0 ? "bg-background text-foreground" : "bg-secondary text-muted-foreground",
              )}
            >
              <span
                className={cn(
                  "size-1.5 rounded-full",
                  running > 0 ? "bg-[var(--ok-fg)]" : "bg-muted-foreground",
                )}
                aria-hidden="true"
              />
              {t("tcp.listenersRunning", { running, total })}
            </span>
          )}
        </>
      }
    />
  );
}


export function TransportErrorNotice({ message, onDismissError }: { message: string; onDismissError: () => void }) {
  const { t } = useI18n();
  return (
    <div
      role="alert"
      className="flex shrink-0 items-center gap-2 border-b border-[var(--err-border)] bg-[var(--err-bg)] px-3 py-1.5 text-xs text-[var(--err-fg)]"
    >
      <AlertTriangle className="h-3.5 w-3.5 shrink-0" aria-hidden="true" />
      <span className="min-w-0 flex-1 font-mono break-all">{message}</span>
      <Button
        type="button"
        size="icon-xs"
        variant="ghost"
        aria-label={t("common.close")}
        onClick={onDismissError}
        className="shrink-0 text-[var(--err-fg)] hover:bg-[var(--err-bg)] hover:text-[var(--err-fg)]"
      >
        <X className="h-3.5 w-3.5" aria-hidden="true" />
      </Button>
    </div>
  );
}

export function TransportWorkbench({
  children, error, onDismissError, ...tabs
}: Props & { children: ReactNode; error?: string | null; onDismissError: () => void }) {
  const { t } = useI18n();
  const { protocol, tunStatus, tunBusy, onTunAction, running, count } = tabs;
  return (
    <section aria-label={t(`nav.${protocol}`)} className="flex h-full min-h-0 min-w-0 flex-col bg-background">
      <TransportTabs {...tabs} />
      {error && <TransportErrorNotice message={error} onDismissError={onDismissError} />}
      {/* Compact TUN activation notice when TUN is supported, off, no listeners are running, and viewing captured history */}
      {tabs.active === "history" && tunStatus?.supported && !tunStatus.running && running === 0 && count > 0 && (
        <div className="flex shrink-0 flex-wrap items-center justify-between gap-2 border-b border-[var(--warn-border)] bg-[var(--warn-bg)] px-3 py-1.5 text-xs text-[var(--warn-fg)]">
          <div className="flex min-w-0 items-center gap-2">
            <Network className="h-3.5 w-3.5 shrink-0" aria-hidden="true" />
            <span className="truncate">{t(`${protocol}.tunBannerText`)}</span>
          </div>
          <Button
            type="button"
            size="xs"
            variant="outline"
            disabled={tunBusy}
            onClick={onTunAction}
            className="h-6 shrink-0 gap-1.5 border-[var(--warn-border)] bg-background px-2.5 text-xs text-foreground"
          >
            {tunBusy && <Loader2 className="h-3 w-3 animate-spin" aria-hidden="true" />}
            <span>
              {tunStatus.installed
                ? tunBusy
                  ? t("tcp.tunEnablingBtn")
                  : t("tcp.tunEnableBtn")
                : t("tcp.tunInstallBtn")}
            </span>
          </Button>
        </div>
      )}

      {children}
    </section>
  );
}
