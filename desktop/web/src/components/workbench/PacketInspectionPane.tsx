import * as React from "react";
import { ArrowDownLeft, ArrowUpRight, Check, Copy } from "lucide-react";
import type { MqttPacketDto, ProtobufFieldDto, ProtocolInspectionDto, TcpPacketDto } from "@/bridge/types";
import { Button } from "@/components/ui/button";
import { useI18n } from "@/lib/i18n";
import { formatHexDump } from "@/lib/packetDisplay";
import { cn } from "@/lib/utils";

export type PacketStreamItem = Pick<TcpPacketDto,
  "id" | "time" | "direction" | "protocol" | "summary" | "rawBase64" | "parsed" | "decryptedParsed"
> & { length: number | null; payloadUnavailable?: string; captureNote?: string };

export type InspectorMode = "decrypted" | "parsed" | "stream" | "hex" | "utf8" | "euckr";

const PROTOCOL_DISPLAY_LABELS: Record<string, string> = {
  tls: "TLS",
  tls_passthrough: "TlsPassThrough",
  http: "HTTP",
  http2: "HTTP/2",
  websocket: "WS",
  grpc: "gRPC",
  protobuf: "Protobuf",
  jsonrpc: "JSON-RPC",
  json: "JSON",
  msgpack: "MsgPack",
  redis: "Redis",
  mysql: "MySQL",
  postgres: "PostgreSQL",
  mongodb: "MongoDB",
  memcached: "Memcached",
  mqtt: "MQTT",
  amqp: "AMQP",
  stomp: "STOMP",
  ssh: "SSH",
  dns: "DNS",
  smtp: "SMTP",
  ftp: "FTP",
  imap: "IMAP",
  pop3: "POP3",
  smb: "SMB",
  ldap: "LDAP",
  socks: "SOCKS",
  text: "Text",
  binary: "Binary",
};

export function formatProtocolLabel(protocol: string): string {
  const key = protocol.trim().toLowerCase();
  return PROTOCOL_DISPLAY_LABELS[key] ?? (key ? key.toUpperCase() : "Binary");
}

export function ProtocolBadge({ protocol }: { protocol: string }) {
  const label = formatProtocolLabel(protocol);
  const isPassThrough = protocol.trim().toLowerCase() === "tls_passthrough";
  return (
    <span
      className={cn(
        "inline-flex items-center rounded-sm border px-1.5 py-0.5 font-mono text-xs font-medium leading-none whitespace-nowrap",
        isPassThrough
          ? "border-[var(--warn-border)] bg-[var(--warn-bg)] text-[var(--warn-fg)]"
          : "border-border bg-secondary/75 text-foreground",
      )}
    >
      {label}
    </span>
  );
}

export function DirectionBadge({ direction }: { direction: "C->S" | "S->C" }) {
  const isOut = direction === "C->S";
  return (
    <span
      className={cn(
        "inline-flex items-center gap-1 font-mono text-xs whitespace-nowrap",
        isOut ? "font-semibold text-foreground" : "font-medium text-muted-foreground",
      )}
    >
      {isOut ? (
        <ArrowUpRight className="h-3.5 w-3.5 shrink-0" />
      ) : (
        <ArrowDownLeft className="h-3.5 w-3.5 shrink-0" />
      )}
      <span>{direction}</span>
    </span>
  );
}

function ProtobufTree({
  fields,
  depth = 0,
}: {
  fields: ProtobufFieldDto[];
  depth?: number;
}) {
  return (
    <div
      className={cn(
        depth === 0
          ? "divide-y divide-border rounded-md border border-border bg-card"
          : "ml-3 space-y-1 border-l border-border pl-3",
      )}
    >
      {fields.map((field, idx) => (
        <div
          key={`${depth}-${field.fieldNumber}-${idx}`}
          className={cn(
            "text-xs",
            depth === 0 ? "px-3 py-1.5" : "py-1",
          )}
        >
          <div className="flex flex-wrap items-center justify-between gap-2">
            <div className="flex items-center gap-2">
              <span className="font-mono font-semibold text-foreground tabular-nums">
                #{field.fieldNumber}
              </span>
              <span className="rounded-sm border border-border bg-secondary px-1.5 py-0.5 font-mono text-xs text-secondary-foreground">
                {field.wireType}
              </span>
              {field.byteLen != null && (
                <span className="font-mono text-xs text-muted-foreground tabular-nums">
                  {field.byteLen} B
                </span>
              )}
            </div>
            <div className="font-mono text-xs text-foreground break-all">
              {field.nested ? (
                <span className="text-muted-foreground tabular-nums">
                  nested message ({field.nested.length} fields)
                </span>
              ) : field.stringValue != null ? (
                <span>&quot;{field.stringValue}&quot;</span>
              ) : field.intValue != null ? (
                <span className="tabular-nums">
                  {field.intValue}
                  {field.signedValue && field.signedValue !== field.intValue
                    ? ` (zigzag: ${field.signedValue})`
                    : ""}
                  {field.floatValue != null ? ` / float: ${field.floatValue}` : ""}
                </span>
              ) : (
                <span className="text-muted-foreground">{field.hexValue ?? ""}</span>
              )}
            </div>
          </div>
          {field.nested && field.nested.length > 0 && (
            <div className="mt-1.5">
              <ProtobufTree fields={field.nested} depth={depth + 1} />
            </div>
          )}
        </div>
      ))}
    </div>
  );
}

function MqttDetailView({ mqtt }: { mqtt: MqttPacketDto }) {
  const { t } = useI18n();
  const prettyPayload = React.useMemo(() => {
    if (!mqtt.payloadUtf8) return null;
    if (mqtt.payloadIsJson) {
      try {
        return JSON.stringify(JSON.parse(mqtt.payloadUtf8), null, 2);
      } catch {
        return mqtt.payloadUtf8;
      }
    }
    return mqtt.payloadUtf8;
  }, [mqtt.payloadUtf8, mqtt.payloadIsJson]);

  const metaRows: Array<[string, string]> = [
    ["Packet Type", `${mqtt.packetType} (${mqtt.packetTypeCode})`],
    [
      "Flags",
      `${t("tcp.mqttQos")}=${mqtt.qos}  DUP=${mqtt.dup ? "1" : "0"}  ${t("tcp.mqttRetain")}=${mqtt.retain ? "1" : "0"}`,
    ],
    [t("tcp.colLength"), `${mqtt.totalLength} B (remaining ${mqtt.remainingLength} B)`],
  ];
  if (mqtt.protocolName) {
    metaRows.push([t("tcp.colProtocol"), `${mqtt.protocolName} level=${mqtt.protocolLevel ?? 4}`]);
  }
  if (mqtt.clientId != null) metaRows.push([t("tcp.mqttClientId"), mqtt.clientId]);
  if (mqtt.username != null) metaRows.push([t("tcp.mqttUsername"), mqtt.username]);
  if (mqtt.password != null) metaRows.push([t("tcp.mqttPassword"), mqtt.password]);
  if (mqtt.keepAlive != null) metaRows.push(["Keep Alive", `${mqtt.keepAlive} s`]);
  if (mqtt.cleanSession != null) {
    metaRows.push(["Clean Session", mqtt.cleanSession ? "true" : "false"]);
  }
  if (mqtt.topic != null) metaRows.push([t("tcp.mqttTopic"), mqtt.topic]);
  if (mqtt.packetId != null) metaRows.push(["Packet ID", String(mqtt.packetId)]);
  if (mqtt.returnCode != null) {
    metaRows.push([
      "Return Code",
      `${mqtt.returnCode}${mqtt.returnCodeLabel ? ` (${mqtt.returnCodeLabel})` : ""}`,
    ]);
  }

  return (
    <div className="grid grid-cols-1 gap-3 lg:grid-cols-2">
      <div className="divide-y divide-border rounded-md border border-border bg-card">
        {metaRows.map(([k, v]) => (
          <div key={k} className="grid grid-cols-[120px_minmax(0,1fr)] gap-2 px-3 py-1.5 text-xs">
            <span className="font-mono text-muted-foreground">{k}</span>
            <span className="break-all font-mono font-medium text-foreground tabular-nums">{v}</span>
          </div>
        ))}
        {mqtt.topics.length > 0 && (
          <div className="grid grid-cols-[120px_minmax(0,1fr)] gap-2 px-3 py-1.5 text-xs">
            <span className="font-mono text-muted-foreground">{t("tcp.mqttTopic")}</span>
            <div className="space-y-1">
              {mqtt.topics.map((tf, i) => (
                <div key={`${tf.topic}-${i}`} className="font-mono text-foreground tabular-nums">
                  {tf.topic} ({t("tcp.mqttQos")} {tf.qos})
                </div>
              ))}
            </div>
          </div>
        )}
      </div>

      <div className="flex flex-col overflow-hidden rounded-md border border-border bg-card">
        <div className="flex h-7 items-center justify-between border-b border-border bg-[var(--chrome)] px-2.5 text-xs font-medium text-muted-foreground">
          <span className="tabular-nums">
            {t("tcp.mqttPayload")} ({mqtt.payloadLen} B)
          </span>
          {mqtt.payloadIsJson && <span className="font-mono text-foreground">JSON</span>}
        </div>
        <pre
          tabIndex={0}
          aria-label={t("tcp.mqttPayload")}
          className="http-editor-text min-h-[120px] flex-1 overflow-auto bg-background p-2.5 text-foreground focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-inset focus-visible:ring-ring"
        >
          {prettyPayload || mqtt.payloadHex || "(empty payload)"}
        </pre>
      </div>
    </div>
  );
}

function formatMaybeJson(text: string): string {
  const trimmed = text.trim();
  if (
    (trimmed.startsWith("{") && trimmed.endsWith("}")) ||
    (trimmed.startsWith("[") && trimmed.endsWith("]"))
  ) {
    try {
      return JSON.stringify(JSON.parse(trimmed), null, 2);
    } catch {
      return text;
    }
  }
  return text;
}

export function PacketInspectionPane({
  rawBase64,
  parsed,
  mode,
  decryptedBase64,
  decryptedParsed,
  decryptedAlgorithm,
  decryptError,
  streamPackets,
  connectionId,
  streamLabel,
  payloadUnavailable,
  hexMaxBytes,
  onCopyStream,
  copiedStream,
}: {
  rawBase64: string;
  parsed: ProtocolInspectionDto;
  mode: InspectorMode;
  decryptedBase64?: string | null;
  decryptedParsed?: ProtocolInspectionDto | null;
  decryptedAlgorithm?: string | null;
  decryptError?: string | null;
  streamPackets?: PacketStreamItem[];
  connectionId?: number;
  streamLabel?: string;
  payloadUnavailable?: string;
  hexMaxBytes?: number;
  onCopyStream?: (text: string) => void;
  copiedStream?: boolean;
}) {
  const { t } = useI18n();
  const [streamAsHex, setStreamAsHex] = React.useState(false);

  if (mode === "stream") {
    const items = streamPackets ?? [];
    function streamPayload(packet: PacketStreamItem) {
      if (packet.payloadUnavailable) return packet.payloadUnavailable;
      if (streamAsHex) return formatHexDump(packet.rawBase64);
      return packet.decryptedParsed?.textUtf8 || packet.parsed.textUtf8 || formatHexDump(packet.rawBase64);
    }
    function copyStream() {
      const text = items.map(packet => {
        const header = `[${packet.time} ${packet.direction} ${packet.length ?? "—"}B ${formatProtocolLabel(packet.protocol)}]`;
        return [header, packet.captureNote, streamPayload(packet)].filter(line => line != null).join("\n");
      }).join("\n\n");
      onCopyStream?.(text);
    }
    return (
      <div className="flex h-full min-h-0 flex-col">
        <div className="flex h-8 shrink-0 items-center justify-between gap-2 border-b border-border bg-[var(--chrome)]/50 px-3 text-xs">
          <span className="font-mono font-medium text-foreground tabular-nums">
            {streamLabel ?? t("tcp.streamHeader", { id: connectionId ?? 0, count: items.length })}
          </span>
          <div className="flex items-center gap-1.5">
            <div className="inline-flex items-center rounded-md border border-border bg-muted p-0.5">
              <button
                type="button"
                aria-pressed={!streamAsHex}
                onClick={() => setStreamAsHex(false)}
                className={cn(
                  "h-5 rounded-sm px-2 text-[11px] font-medium cursor-pointer",
                  !streamAsHex
                    ? "bg-background text-foreground shadow-2xs"
                    : "text-muted-foreground hover:text-foreground",
                )}
              >
                UTF-8
              </button>
              <button
                type="button"
                aria-pressed={streamAsHex}
                onClick={() => setStreamAsHex(true)}
                className={cn(
                  "h-5 rounded-sm px-2 text-[11px] font-medium cursor-pointer",
                  streamAsHex
                    ? "bg-background text-foreground shadow-2xs"
                    : "text-muted-foreground hover:text-foreground",
                )}
              >
                Hex
              </button>
            </div>
            {onCopyStream && (
              <Button
                type="button"
                size="xs"
                variant="ghost"
                onClick={copyStream}
                className="h-6 gap-1 px-2 text-[11px]"
              >
                {copiedStream ? (
                  <Check className="h-3 w-3 text-[var(--ok-fg)]" aria-hidden="true" />
                ) : (
                  <Copy className="h-3 w-3" aria-hidden="true" />
                )}
                <span>{t("tcp.streamCopy")}</span>
              </Button>
            )}
          </div>
        </div>
        <div
          tabIndex={0}
          aria-label={t("tcp.viewStream")}
          className="min-h-0 flex-1 space-y-2.5 overflow-auto p-3 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-inset focus-visible:ring-ring"
        >
          {items.map((p) => {
            const isOut = p.direction === "C->S";
            return (
              <div
                key={p.id}
                className={cn(
                  "overflow-hidden rounded-md border",
                  isOut
                    ? "border-border bg-card"
                    : "border-border/80 bg-[var(--chrome)]/35",
                )}
              >
                <div className="flex items-center justify-between gap-2 border-b border-border/70 bg-[var(--chrome)]/60 px-2.5 py-1 text-[11px]">
                  <div className="flex items-center gap-2">
                    <DirectionBadge direction={p.direction} />
                    <ProtocolBadge protocol={p.protocol} />
                    <span className="font-mono text-muted-foreground tabular-nums">
                      #{p.id} · {p.time} · {p.length ?? "—"} B
                    </span>
                  </div>
                  <span className="truncate font-mono text-muted-foreground">{p.summary}</span>
                </div>
                {p.captureNote && <p className="px-2.5 py-1 text-xs text-[var(--warn-fg)]">{p.captureNote}</p>}
                <pre className="http-editor-text overflow-x-auto p-2.5 text-foreground whitespace-pre-wrap break-all">
                  {streamPayload(p)}
                </pre>
              </div>
            );
          })}
        </div>
      </div>
    );
  }

  if (mode === "decrypted") {
    if (decryptedBase64 && decryptedParsed) {
      return (
        <div
          tabIndex={0}
          aria-label="Decrypted payload"
          className="flex h-full flex-col gap-3 overflow-auto p-3.5 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-inset focus-visible:ring-ring"
        >
          <div className="flex flex-wrap items-center gap-2 text-xs">
            <span className="rounded-sm border border-border bg-secondary px-2 py-0.5 font-mono font-medium text-foreground">
              {(decryptedAlgorithm || "decrypted").toUpperCase()}
            </span>
            <span className="font-mono text-muted-foreground tabular-nums">
              {decryptedParsed.byteLen} B
            </span>
            <span className="rounded-sm border border-border bg-[var(--chrome)] px-2 py-0.5 font-mono text-foreground">
              {decryptedParsed.detectedProtocol}
            </span>
          </div>

          {decryptedParsed.mqtt ? (
            <MqttDetailView mqtt={decryptedParsed.mqtt} />
          ) : decryptedParsed.grpc && decryptedParsed.grpc.fields.length > 0 ? (
            <ProtobufTree fields={decryptedParsed.grpc.fields} />
          ) : decryptedParsed.protobuf && decryptedParsed.protobuf.length > 0 ? (
            <ProtobufTree fields={decryptedParsed.protobuf} />
          ) : (
            <div className="grid grid-cols-1 gap-3 lg:grid-cols-2">
              <div className="flex flex-col overflow-hidden rounded-md border border-border bg-card">
                <div className="flex h-7 items-center border-b border-border bg-[var(--chrome)] px-2.5 text-xs font-medium text-muted-foreground">
                  UTF-8 / JSON
                </div>
                <pre
                  tabIndex={0}
                  aria-label="Decrypted UTF-8 or JSON payload"
                  className="http-editor-text min-h-[120px] flex-1 overflow-auto bg-background p-2.5 text-foreground focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-inset focus-visible:ring-ring"
                >
                  {formatMaybeJson(decryptedParsed.textUtf8 || "(empty)")}
                </pre>
              </div>
              <div className="flex flex-col overflow-hidden rounded-md border border-border bg-card">
                <div className="flex h-7 items-center border-b border-border bg-[var(--chrome)] px-2.5 text-xs font-medium text-muted-foreground">
                  Hex
                </div>
                <pre
                  tabIndex={0}
                  aria-label="Decrypted Hex dump"
                  className="http-editor-text min-h-[120px] flex-1 overflow-auto bg-background p-2.5 text-foreground focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-inset focus-visible:ring-ring"
                >
                  {formatHexDump(decryptedBase64)}
                </pre>
              </div>
            </div>
          )}
        </div>
      );
    }
    return (
      <div className="flex h-full items-center justify-center p-4 text-xs text-muted-foreground">
        {decryptError ? (
          <div
            role="alert"
            className="rounded-md border border-[var(--warn-border)] bg-[var(--warn-bg)] px-3 py-2 font-mono text-[var(--warn-fg)]"
          >
            {decryptError}
          </div>
        ) : (
          <span>No decrypted payload for this packet.</span>
        )}
      </div>
    );
  }
  if (mode === "hex") {
    return (
      <pre
        tabIndex={0}
        aria-label="Hex dump"
        className="http-editor-text h-full overflow-auto p-3 text-foreground focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-inset focus-visible:ring-ring"
      >
        {payloadUnavailable ?? formatHexDump(rawBase64, hexMaxBytes)}
      </pre>
    );
  }
  if (mode === "utf8") {
    return (
      <pre
        tabIndex={0}
        aria-label="UTF-8 payload"
        className="http-editor-text h-full overflow-auto p-3 text-foreground focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-inset focus-visible:ring-ring"
      >
        {payloadUnavailable ?? (parsed.textUtf8 || "(empty)")}
      </pre>
    );
  }
  if (mode === "euckr") {
    return (
      <pre
        tabIndex={0}
        aria-label="EUC-KR payload"
        className="http-editor-text h-full overflow-auto p-3 text-foreground focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-inset focus-visible:ring-ring"
      >
        {payloadUnavailable ?? (parsed.textEuckr || "(empty)")}
      </pre>
    );
  }

  const meta = parsed.meta;
  return (
    <div
      tabIndex={0}
      aria-label="Structured protocol view"
      className="h-full space-y-3 overflow-auto p-3.5 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-inset focus-visible:ring-ring"
    >
      {meta && (
        <div className="flex flex-wrap items-center justify-between gap-2 rounded-md border border-border bg-[var(--chrome)]/55 px-3 py-1.5 text-xs">
          <div className="flex flex-wrap items-center gap-2 min-w-0">
            <span className="font-semibold text-foreground">{meta.displayName}</span>
            {meta.signature && (
              <>
                <span className="text-muted-foreground">·</span>
                <span className="font-mono text-[11px] text-muted-foreground">
                  {t("tcp.signatureLabel")}:{" "}
                  <span className="text-foreground">{meta.signature}</span>
                </span>
              </>
            )}
          </div>
          <span className="shrink-0 rounded-sm border border-border bg-background px-1.5 py-0.5 font-mono text-[10px] uppercase text-muted-foreground">
            {meta.category}
          </span>
        </div>
      )}

      {parsed.mqtt ? (
        <MqttDetailView mqtt={parsed.mqtt} />
      ) : parsed.grpc ? (
        <div className="space-y-3">
          <div className="flex flex-wrap items-center gap-2">
            <span className="rounded-sm border border-border bg-[var(--chrome)] px-2 py-0.5 font-mono text-xs">
              gRPC 5-byte frame
            </span>
            <span className="rounded-sm border border-border bg-[var(--chrome)] px-2 py-0.5 font-mono text-xs">
              compressed={parsed.grpc.compressed ? "true" : "false"}
            </span>
            <span className="rounded-sm border border-border bg-[var(--chrome)] px-2 py-0.5 font-mono text-xs tabular-nums">
              payload={parsed.grpc.frameLength} B
            </span>
          </div>
          {parsed.grpc.fields.length > 0 ? (
            <ProtobufTree fields={parsed.grpc.fields} />
          ) : (
            <pre className="http-editor-text rounded-md border border-border bg-[var(--chrome)] p-2.5">
              {parsed.grpc.rawPayloadHex}
            </pre>
          )}
        </div>
      ) : parsed.protobuf && parsed.protobuf.length > 0 ? (
        <div className="space-y-2.5">
          <div className="text-xs font-medium text-muted-foreground tabular-nums">
            Protobuf Wire-Format ({parsed.protobuf.length} fields)
          </div>
          <ProtobufTree fields={parsed.protobuf} />
        </div>
      ) : meta && meta.fields.length > 0 ? (
        <div className="grid grid-cols-1 gap-3 lg:grid-cols-2">
          <div className="divide-y divide-border rounded-md border border-border bg-card">
            {meta.fields.map((f, idx) => (
              <div
                key={`${f.label}-${idx}`}
                className="grid grid-cols-[128px_minmax(0,1fr)] gap-2 px-3 py-1.5 text-xs"
              >
                <span className="font-mono text-muted-foreground">{f.label}</span>
                <span
                  className={cn(
                    "break-all font-mono whitespace-pre-wrap",
                    f.kind === "secret"
                      ? "font-semibold text-[var(--warn-fg)]"
                      : f.kind === "highlight"
                        ? "font-semibold text-foreground"
                        : "text-foreground",
                  )}
                >
                  {f.value}
                </span>
              </div>
            ))}
          </div>

          <div className="flex flex-col overflow-hidden rounded-md border border-border bg-card">
            <div className="flex h-7 items-center justify-between border-b border-border bg-[var(--chrome)] px-2.5 text-xs font-medium text-muted-foreground">
              <span>
                {parsed.detectedProtocol === "binary" ||
                parsed.detectedProtocol === "tls_passthrough"
                  ? "Hex"
                  : "Payload"}
              </span>
              <span className="font-mono tabular-nums">{payloadUnavailable ? "—" : `${parsed.byteLen} B`}</span>
            </div>
            <pre
              tabIndex={0}
              aria-label="Packet payload preview"
              className="http-editor-text min-h-[120px] flex-1 overflow-auto bg-background p-2.5 text-foreground focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-inset focus-visible:ring-ring"
            >
              {payloadUnavailable ?? (parsed.detectedProtocol === "binary" ||
              parsed.detectedProtocol === "tls" ||
              parsed.detectedProtocol === "tls_passthrough" ||
              parsed.detectedProtocol === "dns" ||
              parsed.detectedProtocol === "smb" ||
              parsed.detectedProtocol === "ldap" ||
              parsed.detectedProtocol === "mongodb"
                ? formatHexDump(rawBase64, hexMaxBytes)
                : formatMaybeJson(parsed.textUtf8 || formatHexDump(rawBase64, hexMaxBytes)))}
            </pre>
          </div>
        </div>
      ) : (
        <pre
          tabIndex={0}
          aria-label="Raw hex dump"
          className="http-editor-text overflow-auto rounded-md border border-border bg-[var(--chrome)] p-3 text-foreground focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-inset focus-visible:ring-ring"
        >
          {payloadUnavailable ?? formatHexDump(rawBase64, hexMaxBytes)}
        </pre>
      )}
    </div>
  );
}
