import * as React from "react";
import { backend } from "@/bridge/client";
import type { TunStatusDto, UdpEvent, UdpListenerDto } from "@/bridge/types";
import { Button } from "@/components/ui/button";
import { TunInstallFlowDialogs } from "@/components/workbench/CaptureControl";
import { TransportTabs, type TransportTab } from "@/components/workbench/TransportTabs";
import { useI18n } from "@/lib/i18n";
import { ErrorNotice } from "./udp/Controls";
import { History } from "./udp/History";
import { Listeners } from "./udp/Listeners";
import { Repeater } from "./udp/Repeater";

interface Props {
  status: TunStatusDto;
  onStatusChange: (next: TunStatusDto) => void;
}

export function UdpView({ status, onStatusChange }: Props) {
  const { t } = useI18n();
  const [tab, setTab] = React.useState<TransportTab>("history");
  const [install, setInstall] = React.useState(false);
  const [tunBusy, setTunBusy] = React.useState(false);
  const [tunError, setTunError] = React.useState("");
  const [paused, setPaused] = React.useState(false);
  const [rows, setRows] = React.useState<UdpEvent[] | null>(null);
  const [historyError, setHistoryError] = React.useState("");
  const [listeners, setListeners] = React.useState<UdpListenerDto[]>([]);
  const [listenerError, setListenerError] = React.useState("");
  const [loadingListeners, setLoadingListeners] = React.useState(true);
  const [draft, setDraft] = React.useState<{ key: number; source?: UdpEvent }>({ key: 0 });

  async function toggleTun() {
    if (!status.installed) return setInstall(true);
    setTunBusy(true);
    setTunError("");
    try {
      onStatusChange(status.running ? await backend.tunStop() : await backend.tunStart());
    } catch (err) {
      setTunError(String(err));
    } finally {
      setTunBusy(false);
    }
  }

  const loadListeners = React.useCallback(async () => {
    setLoadingListeners(true);
    setListenerError("");
    try {
      setListeners(await backend.udpListenersList());
    } catch (err) {
      setListenerError(String(err));
    } finally {
      setLoadingListeners(false);
    }
  }, []);

  React.useEffect(() => {
    void loadListeners();
  }, [loadListeners]);

  // Pausing only freezes the view. Fetch the final snapshot when TUN stops.
  React.useEffect(() => {
    if (!status.running) setPaused(false);
  }, [status.running]);

  const [refresh, setRefresh] = React.useState(0);
  const requestHistory = React.useRef<(() => void) | null>(null);
  React.useEffect(() => {
    if (paused) return;
    let disposed = false;
    let active = false;
    let pending = false;
    let snapshot: UdpEvent[] = [];
    async function read() {
      pending = true;
      if (active) return;
      active = true;
      while (pending && !disposed) {
        pending = false;
        try {
          const cursor = snapshot[0];
          const history = await backend.tunUdpHistory(cursor);
          if (disposed) break;
          const last = history.at(-1);
          if (last && cursor && last.id === cursor.id && last.timeMs === cursor.timeMs) {
            if (history.length > 1) snapshot = history.slice(0, -1).concat(snapshot).slice(0, 2000);
          } else {
            snapshot = history;
          }
          setRows(snapshot);
          setHistoryError("");
        } catch (err) {
          if (!disposed) setHistoryError(String(err));
        }
      }
      active = false;
    }
    requestHistory.current = read;
    return () => {
      disposed = true;
      requestHistory.current = null;
    };
  }, [paused, status.running]);
  React.useEffect(() => {
    requestHistory.current?.();
  }, [status.udpLatest, status.running, paused, refresh]);

  function transfer(row: UdpEvent) {
    setDraft((prev) => ({ key: prev.key + 1, source: row }));
    setTab("repeater");
  }

  return (
    <section
      aria-label={t("nav.udp")}
      className="flex h-full min-h-0 min-w-0 flex-col overflow-auto bg-background text-xs"
    >
      <TransportTabs
        protocol="udp"
        active={tab}
        onSelect={setTab}
        count={rows?.length ?? 0}
        running={listeners.length}
        total={listeners.length}
        tunStatus={status}
        tunBusy={tunBusy}
        onTunAction={toggleTun}
      />
      <ErrorNotice message={tunError} onClose={() => setTunError("")} />

      {/* Keep drafts, filters and pane sizes when switching UDP tabs. */}
      {tab === "history" && historyError && (
        <div
          role="alert"
          className="flex items-center justify-between gap-2 bg-[var(--err-bg)] px-3 py-1.5 text-[var(--err-fg)]"
        >
          <span className="break-all">{historyError}</span>
          <Button
            size="xs"
            onClick={() => {
              setPaused(false);
              setRefresh((n) => n + 1);
            }}
          >
            {t("common.refresh")}
          </Button>
        </div>
      )}
      <div hidden={tab !== "history"} className="min-h-52 flex-1">
        {rows ? (
          <History
            status={status}
            tunBusy={tunBusy}
            onTunAction={toggleTun}
            rows={rows}
            paused={paused}
            onPause={setPaused}
            onOpen={setTab}
            onTransfer={transfer}
          />
        ) : (
          !historyError && (
            <p role="status" className="p-4 text-muted-foreground">
              {t("common.loading")}
            </p>
          )
        )}
      </div>
      <div hidden={tab !== "repeater"} className="min-h-64 flex-1">
        <Repeater key={draft.key} source={draft.source} />
      </div>
      <div hidden={tab !== "listeners"} className="min-h-40 flex-1">
        {loadingListeners ? (
          <p role="status" className="p-4 text-muted-foreground">
            {t("common.loading")}
          </p>
        ) : listenerError ? (
          <div role="alert" className="flex items-center gap-2 p-4 text-[var(--err-fg)]">
            <span className="break-all">{listenerError}</span>
            <Button size="xs" onClick={loadListeners}>
              {t("common.refresh")}
            </Button>
          </div>
        ) : (
          <Listeners listeners={listeners} onChange={setListeners} />
        )}
      </div>
      <TunInstallFlowDialogs
        tunStatus={status}
        installOpen={install}
        onInstallOpenChange={setInstall}
        onTunStatusChange={onStatusChange}
      />
    </section>
  );
}
