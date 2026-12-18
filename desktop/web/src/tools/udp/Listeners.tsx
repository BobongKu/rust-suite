import * as React from "react";
import { Loader2, Plus, Radio, Square, X } from "lucide-react";
import { backend } from "@/bridge/client";
import type { UdpListenerDto } from "@/bridge/types";
import { Button } from "@/components/ui/button";
import { ConfirmDialog } from "@/components/ui/dialog";
import { Input } from "@/components/ui/input";
import { useI18n } from "@/lib/i18n";
import { cn } from "@/lib/utils";
import { ErrorNotice } from "./Controls";

interface Props {
  listeners: UdpListenerDto[];
  onChange: React.Dispatch<React.SetStateAction<UdpListenerDto[]>>;
}

export function Listeners({ listeners, onChange }: Props) {
  const { t } = useI18n();
  const [expanded, setExpanded] = React.useState(listeners.length === 0);
  const [stopping, setStopping] = React.useState<UdpListenerDto | null>(null);
  const [busy, setBusy] = React.useState(false);
  const [error, setError] = React.useState("");

  React.useEffect(() => {
    if (!listeners.length) return;
    let disposed = false;
    let timer: ReturnType<typeof setTimeout>;
    async function poll() {
      try {
        const snapshot = await backend.udpListenersList();
        if (!disposed) {
          onChange(old => old.map(item => snapshot.find(next => next.id === item.id) ?? item));
        }
      } catch (err) {
        if (!disposed) setError(String(err));
      } finally {
        if (!disposed) timer = setTimeout(poll, 1500);
      }
    }
    timer = setTimeout(poll, 1500);
    return () => { disposed = true; clearTimeout(timer); };
  }, [listeners.length, onChange]);

  async function addListener(event: React.FormEvent<HTMLFormElement>) {
    event.preventDefault();
    const data = new FormData(event.currentTarget);
    setBusy(true);
    setError("");
    try {
      const next = await backend.udpListenerAdd(
        String(data.get("bindHost")).trim(),
        Number(data.get("listenPort")),
        String(data.get("targetHost")).trim(),
        Number(data.get("targetPort")),
      );
      onChange((old) => [...old, next]);
      setExpanded(false);
    } catch (err) {
      setError(String(err));
    } finally {
      setBusy(false);
    }
  }

  async function stopListener() {
    if (!stopping) return;
    setBusy(true);
    setError("");
    try {
      await backend.udpListenerRemove(stopping.id);
      onChange((old) => old.filter((item) => item.id !== stopping.id));
    } catch (err) {
      setError(String(err));
    } finally {
      setBusy(false);
    }
  }

  return (
    <div className="@container h-full overflow-auto overscroll-contain p-4">
      <div className="mx-auto flex w-full max-w-[1320px] flex-col gap-4">
        <ErrorNotice message={error} onClose={() => setError("")} />
        <section className="rounded-lg border border-border bg-card">
          <div
            className={cn(
              "flex flex-wrap items-center justify-between gap-2 px-4 py-2.5",
              expanded && "border-b border-border",
            )}
          >
            <h2 className="inline-flex items-center gap-2 font-semibold">
              <Radio className="size-3.5" aria-hidden="true" />
              {t("tcp.modeForward")}
            </h2>
            <Button
              type="button"
              size="xs"
              variant={expanded ? "ghost" : "default"}
              aria-expanded={expanded}
              aria-controls="udp-add"
              onClick={() => setExpanded(!expanded)}
            >
              {expanded ? <X aria-hidden="true" /> : <Plus aria-hidden="true" />}
              {expanded ? t("common.cancel") : t("tcp.newListener")}
            </Button>
          </div>
          <form id="udp-add" hidden={!expanded} onSubmit={addListener} className="space-y-3 p-4">
            <div className="grid grid-cols-1 gap-2.5 @md:grid-cols-[minmax(0,1fr)_7rem] @3xl:grid-cols-[minmax(0,1fr)_7rem_minmax(0,1fr)_7rem]">
              {(["bindHost", "listenPort", "targetHost", "targetPort"] as const).map((name) => {
                const port = name.endsWith("Port");
                return (
                  <label key={name} className="space-y-1 text-muted-foreground">
                    <span className="block">{t(`tcp.${name}`)}</span>
                    <Input
                      required
                      name={name}
                      type={port ? "number" : "text"}
                      inputMode={port ? "numeric" : undefined}
                      min={port ? 1 : undefined}
                      max={port ? 65535 : undefined}
                      pattern={port ? undefined : ".*\\S.*"}
                      defaultValue={name === "bindHost" ? "127.0.0.1" : ""}
                      className="h-8 min-w-0 font-mono tabular-nums"
                    />
                  </label>
                );
              })}
            </div>
            <div className="flex flex-wrap items-center justify-between gap-3">
              <p className="leading-relaxed text-muted-foreground">{t("udp.listenerHint")}</p>
              <Button type="submit" variant="default" disabled={busy}>
                {busy ? (
                  <Loader2 className="motion-safe:animate-spin" aria-hidden="true" />
                ) : (
                  <Plus aria-hidden="true" />
                )}
                {t("tcp.addListener")}
              </Button>
            </div>
          </form>
        </section>
        <section className="overflow-hidden rounded-lg border border-border bg-card">
          {listeners.length === 0 ? (
            <p className="px-4 py-8 text-center text-muted-foreground">{t("udp.noListeners")}</p>
          ) : (
            <div className="overflow-x-auto">
              <table className="rs-grid w-full text-start text-xs">
                <thead>
                  <tr>
                    <th className="px-3 py-1.5 text-start">{t("common.status")}</th>
                    <th className="px-3 py-1.5 text-start">{t("tcp.colListen")}</th>
                    <th className="px-3 py-1.5 text-start">{t("tcp.colTarget")}</th>
                    <th className="px-3 py-1.5 text-end">{t("common.actions")}</th>
                  </tr>
                </thead>
                <tbody>
                  {listeners.map((listener) => (
                    <tr key={listener.id}>
                      <td className="px-3 whitespace-nowrap">
                        <span
                          aria-hidden="true"
                          className="me-1.5 inline-block size-1.5 rounded-full bg-[var(--ok-fg)]"
                        />
                        {t("common.running")}
                        {!!listener.relayErrors && (
                          <div className="whitespace-normal text-[var(--warn-fg)]">
                            {t("udp.relayErrors", { count: listener.relayErrors })} · {listener.lastError}
                          </div>
                        )}
                      </td>
                      <td className="px-3 font-mono whitespace-nowrap tabular-nums">
                        {listener.bindAddr}
                      </td>
                      <td className="px-3 font-mono whitespace-nowrap tabular-nums">
                        {listener.targetAddr}
                      </td>
                      <td className="px-3 text-end">
                        <Button
                          size="xs"
                          variant="ghost"
                          disabled={busy}
                          onClick={() => setStopping(listener)}
                          aria-label={t("udp.stopTitle", { addr: listener.bindAddr })}
                        >
                          <Square aria-hidden="true" />
                          {t("udp.removeListener")}
                        </Button>
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}
        </section>
        {stopping && (
          <ConfirmDialog
            open
            onOpenChange={(open) => {
              if (!open) setStopping(null);
            }}
            title={t("udp.stopTitle", { addr: stopping.bindAddr })}
            description={t("udp.stopDescription", { from: stopping.bindAddr, to: stopping.targetAddr })}
            confirmLabel={t("udp.removeListener")}
            busy={busy}
            onConfirm={stopListener}
          />
        )}
      </div>
    </div>
  );
}
