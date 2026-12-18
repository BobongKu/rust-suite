import { Loader2 } from "lucide-react";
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
              size="xs"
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
                "inline-flex items-center gap-1.5 rounded-sm border border-border px-2 py-1 text-xs font-medium leading-none tabular-nums",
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
