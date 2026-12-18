import * as React from "react";
import { Loader2, Send } from "lucide-react";
import { backend } from "@/bridge/client";
import type { UdpEvent, UdpSendResult } from "@/bridge/types";
import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import { ResizableHandle, ResizablePanel, ResizablePanelGroup } from "@/components/ui/resizable";
import { useI18n } from "@/lib/i18n";
import { bytesToBase64, formatPlainHex } from "@/lib/packetDisplay";
import { ErrorNotice, type Format, Payload, ViewOptions } from "./Controls";

export function Repeater({ source }: { source?: UdpEvent }) {
  const { t, formatNumber } = useI18n();
  const [host, setHost] = React.useState(source?.remoteIp ?? "");
  const [targetPort, setTargetPort] = React.useState(String(source?.remotePort ?? ""));
  const [mode, setMode] = React.useState<Format>(source ? "hex" : "utf8");
  const [drafts, setDrafts] = React.useState(() => ({
    utf8: "",
    hex: formatPlainHex(source?.payloadBase64 ?? ""),
  }));
  const [responseFormat, setResponseFormat] = React.useState<Format>("hex");
  const [response, setResponse] = React.useState<UdpSendResult | null>(null);
  const [busy, setBusy] = React.useState(false);
  const [error, setError] = React.useState("");
  const [invalidHex, setInvalidHex] = React.useState(false);
  const editor = React.useRef<HTMLTextAreaElement>(null);
  const container = React.useRef<HTMLDivElement>(null);
  const [stacked, setStacked] = React.useState(false);

  React.useLayoutEffect(() => {
    const observer = new ResizeObserver(([entry]) => {
      if (entry.contentRect.width > 0) setStacked(entry.contentRect.width < 620);
    });
    observer.observe(container.current!);
    return () => observer.disconnect();
  }, []);

  async function send(event: React.FormEvent<HTMLFormElement>) {
    event.preventDefault();
    if (busy) return;
    const payload = drafts[mode];
    const clean = payload.replace(/\s+/g, "");
    if (mode === "hex" && (clean.length % 2 !== 0 || !/^[\da-f]*$/i.test(clean))) {
      setInvalidHex(true);
      editor.current?.focus();
      return;
    }
    const data =
      mode === "utf8"
        ? new TextEncoder().encode(payload)
        : Uint8Array.from(clean.match(/.{2}/g) ?? [], (x) => Number.parseInt(x, 16));
    setBusy(true);
    setError("");
    setResponse(null);
    try {
      setResponse(await backend.udpSend(host.trim(), Number(targetPort), bytesToBase64(data)));
    } catch (err) {
      setError(String(err));
    } finally {
      setBusy(false);
    }
  }

  return (
    <form className="flex h-full min-h-0 flex-col" onSubmit={send}>
      <ErrorNotice message={error} onClose={() => setError("")} />
      <div className="flex min-h-10 shrink-0 flex-wrap items-center justify-between gap-2 border-b border-border bg-[var(--chrome)]/50 px-3 py-1.5">
        <div className="flex min-w-0 flex-wrap items-center gap-2">
          <Button type="submit" size="xs" variant="default" disabled={busy}>
            {busy ? (
              <Loader2 className="motion-safe:animate-spin" aria-hidden="true" />
            ) : (
              <Send aria-hidden="true" />
            )}
            {busy ? t("tcp.repeaterSending") : t("tcp.repeaterSend")}
          </Button>
          <Input
            required
            pattern=".*\S.*"
            value={host}
            onChange={(e) => setHost(e.target.value)}
            aria-label={t("tcp.repeaterHost")}
            placeholder={t("tcp.repeaterHost")}
            className="w-44 min-w-24 flex-1 font-mono"
          />
          <Input
            required
            type="number"
            inputMode="numeric"
            min={1}
            max={65535}
            value={targetPort}
            onChange={(e) => setTargetPort(e.target.value)}
            aria-label={t("tcp.repeaterPort")}
            placeholder={t("tcp.repeaterPort")}
            className="w-24 font-mono tabular-nums"
          />
        </div>
        <ViewOptions
          label={t("udp.payload")}
          value={mode}
          onChange={(next) => {
            setMode(next);
            setInvalidHex(false);
          }}
          options={[
            ["utf8", t("tcp.builderRawUtf8")],
            ["hex", t("tcp.builderRawHex")],
          ]}
        />
      </div>

      <div ref={container} className="min-h-0 flex-1">
        <ResizablePanelGroup direction={stacked ? "vertical" : "horizontal"}>
          <ResizablePanel defaultSize={50} minSize={30}>
            <div className="flex h-full min-h-0 flex-col gap-1.5 overflow-auto p-4">
              <label htmlFor="udp-editor" className="font-medium text-muted-foreground">
                {mode === "hex" ? t("tcp.builderRawHex") : t("tcp.builderRawUtf8")}
              </label>
              <textarea
                id="udp-editor"
                ref={editor}
                spellCheck={false}
                dir="ltr"
                value={drafts[mode]}
                onChange={(e) => {
                  setDrafts({ ...drafts, [mode]: e.target.value });
                  setInvalidHex(false);
                }}
                aria-invalid={invalidHex}
                aria-describedby={invalidHex ? "udp-hex-error" : undefined}
                className="http-editor-text min-h-16 w-full flex-1 resize-none rounded-md border border-input bg-background p-3 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring aria-invalid:border-[var(--err-fg)]"
              />
              {invalidHex && (
                <p id="udp-hex-error" role="alert" className="text-[var(--err-fg)]">
                  {t("tcp.invalidHexError")}
                </p>
              )}
            </div>
          </ResizablePanel>
          <ResizableHandle aria-label={t("tcp.repeaterResponse")} />
          <ResizablePanel defaultSize={50} minSize={30}>
            <div className="flex h-full min-h-0 flex-col overflow-auto">
              <div className="flex min-h-9 shrink-0 flex-wrap items-center justify-between gap-2 border-b border-border bg-[var(--chrome)] px-3 py-1">
                <div className="flex flex-wrap items-center gap-2">
                  <h2 className="font-semibold">{t("tcp.repeaterResponse")}</h2>
                  {response?.responseFrom && (
                    <span className="break-all font-mono text-muted-foreground tabular-nums">
                      {response.responseFrom} · {formatNumber(response.responseBytes)} B
                    </span>
                  )}
                </div>
                <ViewOptions
                  label={t("tcp.repeaterResponse")}
                  value={responseFormat}
                  onChange={setResponseFormat}
                  options={[
                    ["hex", t("tcp.viewHex")],
                    ["utf8", t("tcp.viewUtf8")],
                  ]}
                />
              </div>
              <div
                role="status"
                className="grid min-h-14 flex-1 place-items-center px-5 text-center leading-relaxed text-muted-foreground empty:hidden"
              >
                {busy
                  ? t("tcp.repeaterSending")
                  : !response
                    ? t("udp.repeaterEmpty")
                    : response.responseBase64 == null
                      ? t("udp.noResponse")
                      : null}
              </div>
              {response?.responseBase64 != null && (
                <div className="min-h-14 flex-1">
                  <Payload data={response.responseBase64} format={responseFormat} />
                </div>
              )}
              {response && (
                <p className="shrink-0 border-t border-border px-3 py-1.5 text-muted-foreground tabular-nums">
                  {t("udp.sentBytes", { count: formatNumber(response.sentBytes) })}
                </p>
              )}
            </div>
          </ResizablePanel>
        </ResizablePanelGroup>
      </div>
    </form>
  );
}
