import * as React from "react";
import { Trash2 } from "lucide-react";
import { backend } from "@/bridge/client";
import type { UdpListenerDto } from "@/bridge/types";
import { Button } from "@/components/ui/button";
import { TransportListenerWorkspace } from "@/components/workbench/TransportListenerWorkspace";
import { ConfirmDialog } from "@/components/ui/dialog";
import { Input } from "@/components/ui/input";
import { Switch } from "@/components/ui/switch";
import { useI18n } from "@/lib/i18n";
import { TransportErrorNotice } from "@/components/workbench/TransportTabs";

interface Props {
  listeners: UdpListenerDto[];
  onChange: React.Dispatch<React.SetStateAction<UdpListenerDto[]>>;
}

const presets = [
  ["10053", "DNS", "53"],
  ["10123", "NTP", "123"],
  ["10443", "QUIC", "443"],
] as const;

export function Listeners({ listeners, onChange }: Props) {
  const { t } = useI18n();
  const [expanded, setExpanded] = React.useState(listeners.length === 0);
  const [fields, setFields] = React.useState({
    name: "", bindHost: "127.0.0.1", listenPort: "", targetHost: "", targetPort: "",
  });
  const [stopping, setStopping] = React.useState<UdpListenerDto | null>(null);
  const [busy, setBusy] = React.useState(false);
  const [error, setError] = React.useState("");

  React.useEffect(() => {
    if (busy || !listeners.length) return;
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
  }, [busy, listeners.length, onChange]);

  function applyPreset(id: string) {
    const preset = presets.find(([port]) => port === id);
    if (!preset) return;
    const [listenPort, name, targetPort] = preset;
    setFields({ name, bindHost: "127.0.0.1", listenPort, targetHost: "127.0.0.1", targetPort });
    setExpanded(true);
  }

  async function addListener() {
    setBusy(true);
    setError("");
    try {
      const next = await backend.udpListenerAdd(
        fields.bindHost.trim(),
        Number(fields.listenPort),
        fields.targetHost.trim(),
        Number(fields.targetPort),
        fields.name.trim(),
      );
      onChange((old) => [...old, next]);
      setExpanded(false);
    } catch (err) {
      setError(String(err));
    } finally {
      setBusy(false);
    }
  }

  async function toggleListener(id: number, active: boolean) {
    setBusy(true);
    setError("");
    try {
      const updated = await backend.udpListenerSetActive(id, active);
      onChange((old) => old.map((listener) => listener.id === id ? updated : listener));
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
    <>
      <TransportListenerWorkspace
        presets={presets.map(([listenPort, name]) => [listenPort, `${name} :${listenPort}`])}
        onPreset={applyPreset}
        open={expanded}
        onOpenChange={setExpanded}
        adding={busy}
        onAdd={addListener}
        error={error ? <TransportErrorNotice message={error} onDismissError={() => setError("")} /> : null}
        fields={
          <>
            <div className="md:col-span-2 space-y-1">
              <label htmlFor="udp-l-name" className="block text-xs text-muted-foreground">{t("tcp.listenerName")}</label>
              <Input
                id="udp-l-name"
                name="name"
                value={fields.name}
                onChange={(e) => setFields({ ...fields, name: e.target.value })}
                className="h-7 text-xs"
              />
            </div>
            <div className="md:col-span-2 space-y-1">
              <label htmlFor="udp-l-mode" className="block text-xs text-muted-foreground">{t("tcp.listenerMode")}</label>
              <Input id="udp-l-mode" readOnly value={t("tcp.modeForward")} className="h-7 text-xs" />
            </div>
            {(["bindHost", "listenPort", "targetHost", "targetPort"] as const).map((name) => {
              const isPort = name.endsWith("Port");
              return (
                <div key={name} className="md:col-span-2 space-y-1">
                  <label htmlFor={`udp-l-${name}`} className="block text-xs text-muted-foreground">
                    {t(`tcp.${name}`)}
                  </label>
                  <Input
                    id={`udp-l-${name}`}
                    name={name}
                    required
                    type={isPort ? "number" : "text"}
                    inputMode={isPort ? "numeric" : undefined}
                    min={isPort ? 1 : undefined}
                    max={isPort ? 65535 : undefined}
                    pattern={isPort ? undefined : ".*\\S.*"}
                    value={fields[name]}
                    onChange={(e) => setFields({ ...fields, [name]: e.target.value })}
                    className="h-7 font-mono text-xs tabular-nums"
                  />
                </div>
              );
            })}
          </>
        }
        options={<span className="text-xs text-muted-foreground">{t("udp.listenerHint")}</span>}
        emptyMessage={t("udp.noListeners")}
      >
        {listeners.length > 0 && (
          <>
            <thead>
              <tr>
                <th className="w-12 px-2 py-1.5 text-center">{t("tcp.colActive")}</th>
                <th className="min-w-[120px] whitespace-nowrap px-2 py-1.5">{t("tcp.listenerName")}</th>
                <th className="w-20 px-2 py-1.5">{t("tcp.colMode")}</th>
                <th className="w-32 px-2 py-1.5">{t("tcp.colListen")}</th>
                <th className="w-36 px-2 py-1.5">{t("tcp.colTarget")}</th>
                <th className="w-24 whitespace-nowrap px-2 py-1.5 text-right">{t("udp.errors")}</th>
                <th className="w-16 whitespace-nowrap px-2 py-1.5 text-right">{t("common.actions")}</th>
              </tr>
            </thead>
            <tbody>
              {listeners.map((listener) => (
                <tr key={listener.id}>
                  <td className="px-2 text-center">
                    <div className="inline-flex h-6 items-center justify-center">
                      <Switch
                        checked={listener.active !== false}
                        disabled={busy}
                        onCheckedChange={(active) => void toggleListener(listener.id, active)}
                        aria-label={`${t("tcp.colActive")} · ${listener.name || listener.bindAddr}`}
                      />
                    </div>
                  </td>
                  <td className="max-w-[180px] truncate whitespace-nowrap px-2 font-medium text-foreground" title={listener.name || listener.bindAddr}>
                    {listener.name || listener.bindAddr}
                  </td>
                  <td className="whitespace-nowrap px-2 font-mono text-muted-foreground">{t("tcp.modeForward")}</td>
                  <td className="max-w-[140px] truncate whitespace-nowrap px-2 font-mono text-foreground tabular-nums" title={listener.bindAddr}>
                    {listener.bindAddr}
                  </td>
                  <td className="max-w-[160px] truncate whitespace-nowrap px-2 font-mono text-muted-foreground tabular-nums" title={listener.targetAddr}>
                    {listener.targetAddr}
                  </td>
                  <td className="px-2 text-right font-mono tabular-nums" title={listener.lastError ?? undefined}>
                    {listener.relayErrors ? (
                      <span className="text-[var(--warn-fg)]">
                        {t("udp.relayErrors", { count: listener.relayErrors })} {listener.lastError}
                      </span>
                    ) : 0}
                  </td>
                  <td className="whitespace-nowrap px-2 text-right">
                    <Button
                      type="button"
                      size="icon-xs"
                      variant="ghost"
                      disabled={busy}
                      onClick={() => setStopping(listener)}
                      aria-label={t("udp.stopTitle", { addr: listener.bindAddr })}
                    >
                      <Trash2 className="h-3.5 w-3.5" aria-hidden="true" />
                    </Button>
                  </td>
                </tr>
              ))}
            </tbody>
          </>
        )}
      </TransportListenerWorkspace>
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
    </>
  );
}
