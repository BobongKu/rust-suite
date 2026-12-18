import * as React from "react";
import { backend } from "@/bridge/client";
import type { ProtobufFieldEditDto, UdpEvent, UdpSendResult } from "@/bridge/types";
import { Input } from "@/components/ui/input";
import { PacketInspectionPane } from "@/components/workbench/PacketInspectionPane";
import {
  hexStringToBytes, RepeaterDestination, RepeaterModes, RepeaterProtobufEditor, RepeaterRawEditor, TransportRepeater,
} from "@/components/workbench/TransportRepeater";
import { useI18n } from "@/lib/i18n";
import { bytesToBase64, formatPlainHex } from "@/lib/packetDisplay";
import { inspectUdpPreview } from "./inspection";

type BuilderMode = "utf8" | "hex" | "protobuf";
type ResponseMode = "parsed" | "hex" | "utf8" | "euckr";

export function Repeater({ source }: { source?: UdpEvent }) {
  const { t, formatNumber } = useI18n();
  const [host, setHost] = React.useState(source?.remoteIp ?? "127.0.0.1");
  const [port, setPort] = React.useState(String(source?.remotePort ?? ""));
  const [timeoutMs, setTimeoutMs] = React.useState("1000");
  const [mode, setMode] = React.useState<BuilderMode>(source ? "hex" : "utf8");
  const [drafts, setDrafts] = React.useState(() => ({
    utf8: "",
    hex: formatPlainHex(source?.payloadBase64 ?? ""),
  }));
  const [fields, setFields] = React.useState<ProtobufFieldEditDto[]>([
    { fieldNumber: 1, wireType: "length_delimited", value: "", valueEncoding: "utf8" },
  ]);
  const [responseMode, setResponseMode] = React.useState<ResponseMode>("parsed");
  const [response, setResponse] = React.useState<(UdpSendResult & { elapsedMs: number }) | null>(null);
  const [sending, setSending] = React.useState(false);
  const [error, setError] = React.useState("");
  const [invalidHex, setInvalidHex] = React.useState(false);
  const editor = React.useRef<HTMLTextAreaElement>(null);
  const responseBase64 = response?.responseBase64;
  const parsed = React.useMemo(() => {
    if (!response || response.responseBase64 == null) return null;
    const fields = [{ label: t("target.length"), value: t("common.bytes", { count: formatNumber(response.responseBytes) }) }];
    if (response.responseFrom) fields.unshift({ label: t("eventLog.source"), value: response.responseFrom });
    return inspectUdpPreview(response.responseBase64, fields);
  }, [response, t, formatNumber]);

  async function send(event: React.FormEvent<HTMLFormElement>) {
    event.preventDefault();
    if (sending) return;
    const hexBytes = mode === "hex" ? hexStringToBytes(drafts.hex) : null;
    if (mode === "hex" && !hexBytes) {
      setInvalidHex(true);
      editor.current?.focus();
      return;
    }
    setSending(true);
    setResponse(null);
    setError("");
    try {
      const payload = mode === "protobuf"
        ? await backend.protocolEncodeProtobuf(fields, false, false)
        : bytesToBase64(hexBytes ?? new TextEncoder().encode(drafts.utf8));
      const start = performance.now();
      const reply = await backend.udpSend(host.trim(), Number(port), payload, Number(timeoutMs));
      setResponse({ ...reply, elapsedMs: Math.round(performance.now() - start) });
    } catch (err) {
      setError(String(err));
    } finally {
      setSending(false);
    }
  }

  const responseSummary = response && [
    t("udp.sentBytes", { count: formatNumber(response.sentBytes) }),
    responseBase64 != null && `${formatNumber(response.responseBytes)} B`,
    `(${formatNumber(response.elapsedMs)} ms)`,
  ].filter(Boolean).join(" · ");

  return (
    <form className="flex h-full min-h-0 flex-col" onSubmit={send}>
      <TransportRepeater
        stackOnNarrow
        target={
          <>
            <RepeaterDestination host={host} port={port} onHostChange={setHost} onPortChange={setPort} sending={sending} />
            <label className="inline-flex h-7 items-center gap-1.5 text-xs text-muted-foreground">
              <span>{t("udp.timeoutMs")}</span>
              <Input
                type="number" required min={100} max={10000} value={timeoutMs}
                onChange={(event) => setTimeoutMs(event.target.value)}
                className="h-7 w-20 font-mono text-xs tabular-nums"
              />
            </label>
          </>
        }
        builders={
          <RepeaterModes<BuilderMode>
            builder label={t("udp.payload")} value={mode}
            onChange={(next) => { setMode(next); setInvalidHex(false); }}
            options={[
              ["utf8", t("tcp.builderRawUtf8")], ["hex", t("tcp.builderRawHex")],
              ["protobuf", t("udp.builderProtobuf")],
            ]}
          />
        }
        editor={mode === "protobuf" ? (
          <RepeaterProtobufEditor fields={fields} setFields={setFields} />
        ) : (
          <RepeaterRawEditor
            id="udp-editor" editorRef={editor}
            label={t(mode === "hex" ? "tcp.builderRawHex" : "tcp.builderRawUtf8")}
            value={drafts[mode]}
            onChange={(value) => {
              setDrafts((previous) => ({ ...previous, [mode]: value }));
              setInvalidHex(false);
            }}
            error={invalidHex ? t("tcp.invalidHexError") : undefined}
          />
        )}
        responseSummary={responseSummary}
        responseModes={
          <RepeaterModes<ResponseMode>
            label={t("tcp.repeaterResponse")} value={responseMode} onChange={setResponseMode}
            options={[
              ["parsed", t("tcp.viewParsed")], ["hex", t("tcp.viewHex")],
              ["utf8", t("tcp.viewUtf8")], ["euckr", t("tcp.viewEuckr")],
            ]}
          />
        }
        emptyMessage={
          sending ? t("tcp.repeaterSending") : !response ? t("udp.repeaterEmpty")
            : responseBase64 == null ? t("udp.noResponse") : undefined
        }
        error={error}
      >
        {responseBase64 != null && parsed && (
          <PacketInspectionPane
            rawBase64={responseBase64} parsed={parsed} mode={responseMode} hexMaxBytes={response?.responseBytes}
          />
        )}
      </TransportRepeater>
    </form>
  );
}
