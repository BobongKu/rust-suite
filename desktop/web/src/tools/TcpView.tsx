import * as React from "react";
import {
  AlertTriangle,
  ArrowDownLeft,
  ArrowUpRight,
  Check,
  Copy,
  KeyRound,
  Lock,
  Plus,
  Radio,
  Repeat2,
  RotateCcw,
  Search,
  Send,
  Shield,
  Terminal,
  Trash2,
  X,
} from "lucide-react";
import { cn } from "@/lib/utils";
import { useI18n } from "@/lib/i18n";
import { backend } from "@/bridge/client";
import type {
  MqttPacketDto,
  ProtobufFieldDto,
  ProtobufFieldEditDto,
  ProtocolInspectionDto,
  TcpCodecConfigDto,
  TcpCodecProfileDto,
  TcpInterceptItemDto,
  TcpListenerConfigDto,
  TcpListenerDto,
  TcpPacketDto,
  TcpRepeaterResponseDto,
  TcpStatusDto,
} from "@/bridge/types";
import { createDefaultTcpCodec, summarizeTcpCodec } from "@/lib/tcpCodecHelpers";
import { TcpCodecModal } from "@/tools/TcpCodecModal";
import { SubTabStrip } from "@/components/workbench/SubTabStrip";
import { Button } from "@/components/ui/button";
import { ConfirmDialog } from "@/components/ui/dialog";
import { Input } from "@/components/ui/input";
import { Switch } from "@/components/ui/switch";
import {
  Select,
  SelectContent,
  SelectItem,
  SelectTrigger,
  SelectValue,
} from "@/components/ui/select";
import {
  ResizableHandle,
  ResizablePanel,
  ResizablePanelGroup,
} from "@/components/ui/resizable";
import {
  DataGridTable,
  DataGridTh,
  useDataGridColumns,
  type DataGridColumnDef,
} from "@/components/workbench/DataGrid";

interface TcpViewProps {
  status: TcpStatusDto;
  listeners: TcpListenerDto[];
  packets: TcpPacketDto[];
  interceptQueue: TcpInterceptItemDto[];
  codec: TcpCodecConfigDto;
  profiles: TcpCodecProfileDto[];
  onStatusChange: (next: TcpStatusDto) => void;
  onListenersChange: (next: TcpListenerDto[]) => void;
  onPacketsChange: (next: TcpPacketDto[]) => void;
  onPacketsCleared: () => void;
  onInterceptQueueChange: (next: TcpInterceptItemDto[]) => void;
  onCodecChange: (next: TcpCodecConfigDto) => void;
  onProfilesChange: (next: TcpCodecProfileDto[]) => void;
  socks5Port?: number | null;
  tcpCaptureEnabled?: boolean;
  onToggleTcpCapture?: (enabled: boolean) => Promise<void>;
  onLaunchProxyTerminal?: () => Promise<void>;
  onNotifyError?: (message: string) => void;
}

type TcpSubTab = "history" | "intercept" | "repeater" | "listeners";
type ProtocolFilter = string;
type DirFilter = "all" | "C->S" | "S->C";
type InspectorMode = "decrypted" | "parsed" | "stream" | "hex" | "utf8" | "euckr";
type BuilderMode = "utf8" | "hex" | "mqtt" | "protobuf";
type MqttTemplateKind = "publish" | "connect" | "subscribe";

const PROTOCOL_DISPLAY_LABELS: Record<string, string> = {
  tls: "TLS",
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

function formatProtocolLabel(protocol: string): string {
  const key = protocol.trim().toLowerCase();
  return PROTOCOL_DISPLAY_LABELS[key] ?? (key ? key.toUpperCase() : "Binary");
}

function base64ToBytes(b64: string): Uint8Array {
  try {
    const bin = atob(b64.trim());
    const out = new Uint8Array(bin.length);
    for (let i = 0; i < bin.length; i += 1) {
      out[i] = bin.charCodeAt(i);
    }
    return out;
  } catch {
    return new Uint8Array();
  }
}

function bytesToBase64(bytes: Uint8Array): string {
  let bin = "";
  for (let i = 0; i < bytes.length; i += 1) {
    bin += String.fromCharCode(bytes[i]);
  }
  return btoa(bin);
}

function hexStringToBytes(hex: string): Uint8Array | null {
  const cleaned = hex.replace(/[\s:-]+/g, "");
  if (!cleaned) return new Uint8Array();
  if (cleaned.length % 2 !== 0 || !/^[0-9a-fA-F]+$/.test(cleaned)) {
    return null;
  }
  const out = new Uint8Array(cleaned.length / 2);
  for (let i = 0; i < out.length; i += 1) {
    out[i] = Number.parseInt(cleaned.slice(i * 2, i * 2 + 2), 16);
  }
  return out;
}

function formatHexDump(b64: string): string {
  const bytes = base64ToBytes(b64);
  if (bytes.length === 0) return "(0 bytes)";
  const lines: string[] = [];
  const limit = Math.min(bytes.length, 4096);
  for (let off = 0; off < limit; off += 16) {
    const chunk = bytes.slice(off, Math.min(off + 16, limit));
    const addr = off.toString(16).padStart(8, "0");
    const hexParts: string[] = [];
    for (let i = 0; i < 16; i += 1) {
      if (i < chunk.length) {
        hexParts.push(chunk[i].toString(16).padStart(2, "0"));
      } else {
        hexParts.push("  ");
      }
    }
    const leftHex = hexParts.slice(0, 8).join(" ");
    const rightHex = hexParts.slice(8).join(" ");
    let ascii = "";
    for (let i = 0; i < chunk.length; i += 1) {
      const c = chunk[i];
      ascii += c >= 32 && c <= 126 ? String.fromCharCode(c) : ".";
    }
    lines.push(`${addr}  ${leftHex}  ${rightHex}  |${ascii}|`);
  }
  if (bytes.length > limit) {
    lines.push(`... (+${bytes.length - limit} more bytes)`);
  }
  return lines.join("\n");
}

function formatPlainHex(b64: string): string {
  const bytes = base64ToBytes(b64);
  const parts: string[] = [];
  for (let i = 0; i < bytes.length; i += 1) {
    parts.push(bytes[i].toString(16).padStart(2, "0"));
  }
  return parts.join(" ");
}

function fieldsToEdits(fields: ProtobufFieldDto[]): ProtobufFieldEditDto[] {
  return fields.map((f) => ({
    fieldNumber: f.fieldNumber,
    wireType: f.wireType,
    value:
      f.wireType === "length_delimited"
        ? (f.stringValue ?? f.hexValue ?? "")
        : (f.intValue ?? "0"),
    valueEncoding:
      f.wireType === "length_delimited" && !f.stringValue && f.hexValue ? "hex" : "utf8",
    nested: f.nested ? fieldsToEdits(f.nested) : undefined,
  }));
}

function ProtocolBadge({ protocol }: { protocol: string }) {
  const label = formatProtocolLabel(protocol);
  return (
    <span className="inline-flex items-center rounded-sm border border-border bg-secondary/75 px-1.5 py-0.5 font-mono text-xs font-medium leading-none text-foreground whitespace-nowrap">
      {label}
    </span>
  );
}

function DirectionBadge({ direction }: { direction: "C->S" | "S->C" }) {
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

function PacketInspectionPane({
  rawBase64,
  parsed,
  mode,
  decryptedBase64,
  decryptedParsed,
  decryptedAlgorithm,
  decryptError,
  streamPackets,
  connectionId,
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
  streamPackets?: TcpPacketDto[];
  connectionId?: number;
  onCopyStream?: (text: string) => void;
  copiedStream?: boolean;
}) {
  const { t } = useI18n();
  const [streamAsHex, setStreamAsHex] = React.useState(false);

  if (mode === "stream") {
    const items = streamPackets ?? [];
    const fullText = items
      .map(
        (p) =>
          `[${p.time} ${p.direction} ${p.length}B ${formatProtocolLabel(p.protocol)}]\n${
            streamAsHex ? formatHexDump(p.rawBase64) : p.parsed.textUtf8 || formatHexDump(p.rawBase64)
          }`,
      )
      .join("\n\n");
    return (
      <div className="flex h-full min-h-0 flex-col">
        <div className="flex h-8 shrink-0 items-center justify-between gap-2 border-b border-border bg-[var(--chrome)]/50 px-3 text-xs">
          <span className="font-mono font-medium text-foreground tabular-nums">
            {t("tcp.streamHeader", { id: connectionId ?? 0, count: items.length })}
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
                onClick={() => onCopyStream(fullText)}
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
                      #{p.id} · {p.time} · {p.length} B
                    </span>
                  </div>
                  <span className="truncate font-mono text-muted-foreground">{p.summary}</span>
                </div>
                <pre className="http-editor-text overflow-x-auto p-2.5 text-foreground whitespace-pre-wrap break-all">
                  {streamAsHex
                    ? formatHexDump(p.rawBase64)
                    : p.decryptedParsed?.textUtf8 || p.parsed.textUtf8 || formatHexDump(p.rawBase64)}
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
        {formatHexDump(rawBase64)}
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
        {parsed.textUtf8 || "(empty)"}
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
        {parsed.textEuckr || "(empty)"}
      </pre>
    );
  }

  // Auto-parsed DPI view (works across all 22+ signature-detected protocols + universal fallback)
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
            <span className="text-muted-foreground">·</span>
            <span className="font-mono text-[11px] text-muted-foreground">
              {t("tcp.signatureLabel")}:{" "}
              <span className="text-foreground">{meta.signature}</span>
            </span>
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
              <span>{parsed.detectedProtocol === "binary" ? "Hex" : "Payload"}</span>
              <span className="font-mono tabular-nums">{parsed.byteLen} B</span>
            </div>
            <pre
              tabIndex={0}
              aria-label="Packet payload preview"
              className="http-editor-text min-h-[120px] flex-1 overflow-auto bg-background p-2.5 text-foreground focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-inset focus-visible:ring-ring"
            >
              {parsed.detectedProtocol === "binary" ||
              parsed.detectedProtocol === "tls" ||
              parsed.detectedProtocol === "dns" ||
              parsed.detectedProtocol === "smb" ||
              parsed.detectedProtocol === "ldap" ||
              parsed.detectedProtocol === "mongodb"
                ? formatHexDump(rawBase64)
                : formatMaybeJson(parsed.textUtf8 || formatHexDump(rawBase64))}
            </pre>
          </div>
        </div>
      ) : (
        <pre
          tabIndex={0}
          aria-label="Raw hex dump"
          className="http-editor-text overflow-auto rounded-md border border-border bg-[var(--chrome)] p-3 text-foreground focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-inset focus-visible:ring-ring"
        >
          {formatHexDump(rawBase64)}
        </pre>
      )}
    </div>
  );
}

export function TcpView({
  status,
  listeners,
  packets,
  interceptQueue,
  codec,
  profiles,
  onStatusChange,
  onListenersChange,
  onPacketsChange,
  onPacketsCleared,
  onInterceptQueueChange,
  onCodecChange,
  onProfilesChange,
  socks5Port,
  tcpCaptureEnabled,
  onToggleTcpCapture,
  onLaunchProxyTerminal,
  onNotifyError,
}: TcpViewProps) {
  const { t } = useI18n();
  const [socksBusy, setSocksBusy] = React.useState(false);
  const [demoBusy, setDemoBusy] = React.useState(false);
  const [quickForwardTarget, setQuickForwardTarget] = React.useState("");
  const [quickForwardTls, setQuickForwardTls] = React.useState(false);
  const [quickForwardBusy, setQuickForwardBusy] = React.useState(false);
  const [quickForwardError, setQuickForwardError] = React.useState<string | null>(null);
  const [quickForwardReady, setQuickForwardReady] = React.useState<{
    localPort: number;
    target: string;
  } | null>(null);
  const [subTab, setSubTab] = React.useState<TcpSubTab>("history");
  const [localError, setLocalError] = React.useState<string | null>(null);
  const [clearHistoryConfirmOpen, setClearHistoryConfirmOpen] = React.useState(false);
  const [listenerToDelete, setListenerToDelete] = React.useState<TcpListenerDto | null>(null);
  const [codecModal, setCodecModal] = React.useState<{
    mode: "listener" | "newListener" | "default";
    listenerId: number | null;
    titleContext: string;
    initialCodec: TcpCodecConfigDto;
    samplePacketId?: number | null;
    connectionId?: number | null;
  } | null>(null);

  // Copy feedback
  const [copiedKey, setCopiedKey] = React.useState<string | null>(null);
  const copyText = React.useCallback((key: string, text: string) => {
    if (navigator.clipboard?.writeText) {
      void navigator.clipboard.writeText(text);
    }
    setCopiedKey(key);
    window.setTimeout(() => {
      setCopiedKey((prev) => (prev === key ? null : prev));
    }, 1500);
  }, []);

  const activeSocksPort = React.useMemo(() => {
    if (socks5Port) return socks5Port;
    const runningSocks = listeners.find((l) => l.running && l.mode === "socks5");
    return runningSocks?.listenPort ?? null;
  }, [socks5Port, listeners]);

  const handleQuickForward = React.useCallback(async () => {
    const raw = quickForwardTarget.trim();
    const lastColon = raw.lastIndexOf(":");
    const host = lastColon > 0 ? raw.slice(0, lastColon).trim().replace(/^\[|\]$/g, "") : "";
    const port = lastColon > 0 ? Number.parseInt(raw.slice(lastColon + 1).trim(), 10) : NaN;
    if (!host || !Number.isFinite(port) || port < 1 || port > 65535) {
      setQuickForwardError(t("tcp.quickForwardInvalid"));
      return;
    }
    setQuickForwardBusy(true);
    setQuickForwardError(null);
    setLocalError(null);
    try {
      const created = await backend.tcpListenerAdd(
        {
          name: `${host}:${port}`,
          mode: "forward",
          bindHost: "127.0.0.1",
          listenPort: 0,
          targetHost: host,
          targetPort: port,
          clientTls: quickForwardTls,
          upstreamTls: quickForwardTls,
          protocol: "auto",
          framing: "auto",
          codec: createDefaultTcpCodec(),
        },
        true,
      );
      const [nextListeners, nextStatus] = await Promise.all([
        backend.tcpListenersList(),
        backend.tcpStatus(),
      ]);
      onListenersChange(nextListeners);
      onStatusChange(nextStatus);
      setQuickForwardReady({
        localPort: created.listenPort,
        target: `${host}:${port}`,
      });
      setQuickForwardTarget("");
    } catch (err) {
      const msg = err instanceof Error ? err.message : String(err);
      setQuickForwardError(msg);
      setLocalError(msg);
      onNotifyError?.(msg);
    } finally {
      setQuickForwardBusy(false);
    }
  }, [
    quickForwardTarget,
    quickForwardTls,
    t,
    onListenersChange,
    onStatusChange,
    onNotifyError,
  ]);

  const handleSendDemoPacket = React.useCallback(async () => {
    if (demoBusy) return;
    setDemoBusy(true);
    setLocalError(null);
    try {
      const nextPackets = await backend.tcpSendDemoPacket();
      const [nextListeners, nextStatus] = await Promise.all([
        backend.tcpListenersList(),
        backend.tcpStatus(),
      ]);
      onPacketsChange(nextPackets);
      onListenersChange(nextListeners);
      onStatusChange(nextStatus);
      if (nextPackets.length > 0) {
        setSelectedPacketId(nextPackets[nextPackets.length - 1].id);
      }
    } catch (err) {
      const msg = err instanceof Error ? err.message : String(err);
      setLocalError(msg);
      onNotifyError?.(msg);
    } finally {
      setDemoBusy(false);
    }
  }, [demoBusy, onPacketsChange, onListenersChange, onStatusChange, onNotifyError]);

  // History filters & inspector
  const [search, setSearch] = React.useState("");
  const [protoFilter, setProtoFilter] = React.useState<ProtocolFilter>("all");
  const [dirFilter, setDirFilter] = React.useState<DirFilter>("all");
  const [selectedPacketId, setSelectedPacketId] = React.useState<number | null>(null);
  const [inspectorMode, setInspectorMode] = React.useState<InspectorMode>("parsed");

  // Intercept editor state
  const currentHeld = interceptQueue[0] ?? null;
  const [interceptEditMode, setInterceptEditMode] = React.useState<
    "decrypted" | "mqtt" | "protobuf" | "hex" | "utf8"
  >("hex");
  const [interceptDecryptedText, setInterceptDecryptedText] = React.useState("");
  const [interceptHex, setInterceptHex] = React.useState("");
  const [interceptUtf8, setInterceptUtf8] = React.useState("");
  const [interceptMqttTopic, setInterceptMqttTopic] = React.useState("");
  const [interceptMqttQos, setInterceptMqttQos] = React.useState("0");
  const [interceptMqttRetain, setInterceptMqttRetain] = React.useState(false);
  const [interceptMqttPayload, setInterceptMqttPayload] = React.useState("");
  const [interceptPbFields, setInterceptPbFields] = React.useState<ProtobufFieldEditDto[]>([]);

  React.useEffect(() => {
    if (!currentHeld) return;
    setInterceptHex(formatPlainHex(currentHeld.rawBase64));
    setInterceptUtf8(currentHeld.parsed.textUtf8);
    setInterceptDecryptedText(currentHeld.decryptedParsed?.textUtf8 ?? "");
    if (currentHeld.decryptedBase64 && currentHeld.decryptedParsed) {
      setInterceptEditMode("decrypted");
    } else if (currentHeld.parsed.mqtt && currentHeld.parsed.mqtt.packetType === "PUBLISH") {
      setInterceptEditMode("mqtt");
      setInterceptMqttTopic(currentHeld.parsed.mqtt.topic ?? "");
      setInterceptMqttQos(String(currentHeld.parsed.mqtt.qos));
      setInterceptMqttRetain(currentHeld.parsed.mqtt.retain);
      setInterceptMqttPayload(currentHeld.parsed.mqtt.payloadUtf8 ?? "");
    } else if (currentHeld.parsed.grpc && currentHeld.parsed.grpc.fields.length > 0) {
      setInterceptEditMode("protobuf");
      setInterceptPbFields(fieldsToEdits(currentHeld.parsed.grpc.fields));
    } else if (currentHeld.parsed.protobuf && currentHeld.parsed.protobuf.length > 0) {
      setInterceptEditMode("protobuf");
      setInterceptPbFields(fieldsToEdits(currentHeld.parsed.protobuf));
    } else {
      setInterceptEditMode("hex");
    }
  }, [currentHeld?.id]);

  // TCP Repeater state
  const tcpHistoryGridCols = React.useMemo<
    readonly DataGridColumnDef<
      | "id"
      | "time"
      | "conn"
      | "direction"
      | "process"
      | "target"
      | "protocol"
      | "summary"
      | "length"
    >[]
  >(
    () => [
      { id: "id", defaultWidth: 50, minWidth: 44, align: "right" },
      { id: "time", defaultWidth: 84, minWidth: 64 },
      { id: "conn", defaultWidth: 66, minWidth: 52, align: "right" },
      { id: "direction", defaultWidth: 78, minWidth: 64 },
      { id: "process", defaultWidth: 172, minWidth: 92 },
      { id: "target", defaultWidth: 192, minWidth: 100 },
      { id: "protocol", defaultWidth: 148, minWidth: 96 },
      { id: "summary", defaultWidth: 340, minWidth: 120 },
      { id: "length", defaultWidth: 84, minWidth: 60, align: "right" },
    ],
    [],
  );
  const tcpHistoryGrid = useDataGridColumns(
    "tcp.streamHistory",
    tcpHistoryGridCols,
  );

  const [repHost, setRepHost] = React.useState("127.0.0.1");
  const [repPort, setRepPort] = React.useState("6379");
  const [repTls, setRepTls] = React.useState(false);
  const [repAutoEncrypt, setRepAutoEncrypt] = React.useState(false);
  const [repCodecSource, setRepCodecSource] = React.useState<string>("default");
  const [repProtocol, setRepProtocol] = React.useState<
    "auto" | "raw" | "mqtt" | "grpc" | "protobuf"
  >("auto");
  const [builderMode, setBuilderMode] = React.useState<BuilderMode>("utf8");
  const [mqttTemplate, setMqttTemplate] = React.useState<MqttTemplateKind>("publish");
  const [repMqttTopic, setRepMqttTopic] = React.useState("devices/smartlock-04/cmd");
  const [repMqttQos, setRepMqttQos] = React.useState("1");
  const [repMqttRetain, setRepMqttRetain] = React.useState(false);
  const [repMqttPayload, setRepMqttPayload] = React.useState(
    '{"action":"unlock","user":"admin"}',
  );
  const [repMqttClientId, setRepMqttClientId] = React.useState("rustsuite-client");
  const [repMqttUser, setRepMqttUser] = React.useState("");
  const [repMqttPass, setRepMqttPass] = React.useState("");

  const [repPbGrpcWrap, setRepPbGrpcWrap] = React.useState(true);
  const [repPbFields, setRepPbFields] = React.useState<ProtobufFieldEditDto[]>([
    { fieldNumber: 1, wireType: "length_delimited", value: "acct_102", valueEncoding: "utf8" },
    { fieldNumber: 2, wireType: "varint", value: "50000" },
  ]);
  const [repRawHex, setRepRawHex] = React.useState(
    "00 16 48 54 53 31 30 30 32 7c 4f 52 44 45 52 7c 30 30 35 39 33 30 7c 31",
  );
  const [repRawUtf8, setRepRawUtf8] = React.useState("PING\r\n");
  const [repSending, setRepSending] = React.useState(false);
  const [repResponse, setRepResponse] = React.useState<TcpRepeaterResponseDto | null>(null);
  const [repRespView, setRepRespView] = React.useState<InspectorMode>("parsed");

  // Listeners form state
  const [lName, setLName] = React.useState("TCP Port Forward");
  const [lMode, setLMode] = React.useState<"forward" | "socks5">("forward");
  const [lBindHost, setLBindHost] = React.useState("127.0.0.1");
  const [lListenPort, setLListenPort] = React.useState("9000");
  const [lTargetHost, setLTargetHost] = React.useState("127.0.0.1");
  const [lTargetPort, setLTargetPort] = React.useState("6379");
  const [lClientTls, setLClientTls] = React.useState(false);
  const [lUpstreamTls, setLUpstreamTls] = React.useState(false);
  const [lProtocol, setLProtocol] = React.useState<TcpListenerConfigDto["protocol"]>("auto");
  const [lFraming, setLFraming] = React.useState<TcpListenerConfigDto["framing"]>("auto");
  const [lCodec, setLCodec] = React.useState<TcpCodecConfigDto>(() => createDefaultTcpCodec());
  const [addingListener, setAddingListener] = React.useState(false);
  const [listenerFormOpen, setListenerFormOpen] = React.useState(listeners.length === 0);

  const reportError = React.useCallback(
    (err: unknown) => {
      const msg = err instanceof Error ? err.message : String(err);
      setLocalError(msg);
      onNotifyError?.(msg);
    },
    [onNotifyError],
  );

  const detectedProtocolFilters = React.useMemo(() => {
    const counts = new Map<string, number>();
    for (const p of packets) {
      counts.set(p.protocol, (counts.get(p.protocol) ?? 0) + 1);
    }
    return [...counts.entries()].sort((a, b) => b[1] - a[1] || a[0].localeCompare(b[0]));
  }, [packets]);

  React.useEffect(() => {
    if (protoFilter !== "all" && !detectedProtocolFilters.some(([id]) => id === protoFilter)) {
      setProtoFilter("all");
    }
  }, [protoFilter, detectedProtocolFilters]);

  const filteredPackets = React.useMemo(() => {
    const q = search.trim().toLowerCase();
    return [...packets].reverse().filter((p) => {
      if (protoFilter !== "all" && p.protocol !== protoFilter) return false;
      if (dirFilter !== "all" && p.direction !== dirFilter) return false;
      if (!q) return true;
      return `${p.clientProcess ?? ""} ${p.clientPid ?? ""} ${p.target} ${p.listenerName} ${p.protocol} ${p.parsed.meta?.displayName ?? ""} ${p.parsed.meta?.signature ?? ""} ${p.summary} ${p.textPreview} ${p.decryptedParsed?.textUtf8 ?? ""} ${p.notes}`
        .toLowerCase()
        .includes(q);
    });
  }, [packets, search, protoFilter, dirFilter]);

  const selectedPacket = React.useMemo(() => {
    if (selectedPacketId != null) {
      const found = filteredPackets.find((p) => p.id === selectedPacketId);
      if (found) return found;
    }
    return filteredPackets[0] ?? null;
  }, [filteredPackets, selectedPacketId]);

  const selectedStreamPackets = React.useMemo(() => {
    if (!selectedPacket) return [];
    return packets
      .filter((p) => p.connectionId === selectedPacket.connectionId)
      .sort((a, b) => a.packetSeq - b.packetSeq || a.id - b.id);
  }, [packets, selectedPacket]);

  React.useEffect(() => {
    if (!selectedPacket) return;
    if (selectedPacket.decryptedBase64) {
      setInspectorMode("decrypted");
    } else if (inspectorMode === "decrypted") {
      setInspectorMode("parsed");
    }
  }, [selectedPacket?.id, selectedPacket?.decryptedBase64]);

  const openListenerCodecModal = React.useCallback(
    (listener: TcpListenerDto, samplePacketId?: number | null, connectionId?: number | null) => {
      setCodecModal({
        mode: "listener",
        listenerId: listener.id,
        titleContext: `${listener.name} :${listener.listenPort}`,
        initialCodec: listener.codec ?? createDefaultTcpCodec(),
        samplePacketId: samplePacketId ?? null,
        connectionId: connectionId ?? null,
      });
    },
    [],
  );

  const openPacketCodecModal = React.useCallback(
    (pkt: TcpPacketDto) => {
      const listener = listeners.find((l) => l.id === pkt.listenerId);
      if (listener) {
        openListenerCodecModal(listener, pkt.id, pkt.connectionId);
      } else {
        setCodecModal({
          mode: "default",
          listenerId: null,
          titleContext: pkt.listenerName || pkt.target,
          initialCodec: codec,
          samplePacketId: pkt.id,
          connectionId: pkt.connectionId,
        });
      }
    },
    [listeners, codec, openListenerCodecModal],
  );

  const handleModalSaveCodec = React.useCallback(
    async (nextCodec: TcpCodecConfigDto, listenerId: number | null, redecryptHistory: boolean) => {
      setLocalError(null);
      if (codecModal?.mode === "newListener") {
        setLCodec(nextCodec);
        return;
      }
      try {
        const res = await backend.tcpCodecSave(nextCodec, listenerId, redecryptHistory);
        if (res.listener) {
          onListenersChange(
            listeners.map((l) => (l.id === res.listener!.id ? res.listener! : l)),
          );
        } else {
          onCodecChange(res.config);
        }
        onPacketsChange(res.packets);
      } catch (err) {
        reportError(err);
      }
    },
    [codecModal?.mode, listeners, onListenersChange, onCodecChange, onPacketsChange, reportError],
  );

  const handleToggleIntercept = React.useCallback(
    async (enabled: boolean, c2s?: boolean, s2c?: boolean) => {
      setLocalError(null);
      try {
        const next = await backend.tcpSetIntercept(enabled, c2s, s2c);
        onStatusChange(next);
      } catch (err) {
        reportError(err);
      }
    },
    [onStatusChange, reportError],
  );

  const handleResolveIntercept = React.useCallback(
    async (action: "forward" | "drop") => {
      if (!currentHeld) return;
      setLocalError(null);
      try {
        let editedBase64: string | null = null;
        if (action === "forward") {
          if (interceptEditMode === "decrypted") {
            const ptB64 = bytesToBase64(new TextEncoder().encode(interceptDecryptedText));
            const heldListener = listeners.find((l) => l.id === currentHeld.listenerId);
            const effectiveCodec = heldListener?.codec.enabled ? heldListener.codec : codec;
            editedBase64 = await backend.tcpCodecEncryptPayload(
              ptB64,
              currentHeld.rawBase64,
              effectiveCodec,
              currentHeld.listenerId,
              currentHeld.direction,
              currentHeld.connectionId,
            );
          } else if (interceptEditMode === "mqtt") {
            editedBase64 = await backend.protocolBuildMqttPublish({
              topic: interceptMqttTopic,
              payload: interceptMqttPayload,
              qos: Number.parseInt(interceptMqttQos, 10) || 0,
              retain: interceptMqttRetain,
              packetId: currentHeld.parsed.mqtt?.packetId ?? 1,
            });
          } else if (interceptEditMode === "protobuf") {
            editedBase64 = await backend.protocolEncodeProtobuf(
              interceptPbFields,
              Boolean(currentHeld.parsed.grpc),
              Boolean(currentHeld.parsed.grpc?.compressed),
            );
          } else if (interceptEditMode === "utf8") {
            editedBase64 = bytesToBase64(new TextEncoder().encode(interceptUtf8));
          } else {
            const parsedHex = hexStringToBytes(interceptHex);
            if (!parsedHex) {
              setLocalError(t("tcp.invalidHexError"));
              return;
            }
            editedBase64 = bytesToBase64(parsedHex);
          }
        }
        await backend.tcpInterceptResolve(currentHeld.id, action, editedBase64);
        onInterceptQueueChange(interceptQueue.filter((item) => item.id !== currentHeld.id));
      } catch (err) {
        reportError(err);
      }
    },
    [
      currentHeld,
      interceptEditMode,
      interceptDecryptedText,
      codec,
      listeners,
      interceptMqttTopic,
      interceptMqttPayload,
      interceptMqttQos,
      interceptMqttRetain,
      interceptPbFields,
      interceptUtf8,
      interceptHex,
      interceptQueue,
      onInterceptQueueChange,
      reportError,
      t,
    ],
  );

  const handleSendToRepeater = React.useCallback(
    (pkt: TcpPacketDto) => {
      const [hostPart, portPart] = pkt.target.split(":");
      if (hostPart) setRepHost(hostPart);
      if (portPart) setRepPort(portPart);
      setRepTls(pkt.tls);
      const matchedListener = listeners.find((l) => l.id === pkt.listenerId);
      if (matchedListener) {
        setRepCodecSource(`listener:${matchedListener.id}`);
        setRepAutoEncrypt(Boolean(matchedListener.codec.enabled));
      }
      if (pkt.decryptedBase64 && pkt.decryptedParsed && matchedListener?.codec.enabled) {
        setRepProtocol("raw");
        setBuilderMode("utf8");
        setRepRawUtf8(pkt.decryptedParsed.textUtf8);
      } else if (pkt.parsed.mqtt && pkt.parsed.mqtt.packetType === "PUBLISH") {
        setRepProtocol("mqtt");
        setBuilderMode("mqtt");
        setMqttTemplate("publish");
        setRepMqttTopic(pkt.parsed.mqtt.topic ?? "");
        setRepMqttQos(String(pkt.parsed.mqtt.qos));
        setRepMqttRetain(pkt.parsed.mqtt.retain);
        setRepMqttPayload(pkt.parsed.mqtt.payloadUtf8 ?? "");
      } else if (pkt.parsed.grpc && pkt.parsed.grpc.fields.length > 0) {
        setRepProtocol("grpc");
        setBuilderMode("protobuf");
        setRepPbGrpcWrap(true);
        setRepPbFields(fieldsToEdits(pkt.parsed.grpc.fields));
      } else if (pkt.parsed.protobuf && pkt.parsed.protobuf.length > 0) {
        setRepProtocol("protobuf");
        setBuilderMode("protobuf");
        setRepPbGrpcWrap(false);
        setRepPbFields(fieldsToEdits(pkt.parsed.protobuf));
      } else if (
        pkt.protocol === "text" ||
        pkt.protocol === "redis" ||
        pkt.protocol === "http" ||
        pkt.protocol === "smtp" ||
        pkt.protocol === "ftp" ||
        pkt.protocol === "imap" ||
        pkt.protocol === "pop3" ||
        pkt.protocol === "ssh" ||
        pkt.protocol === "stomp" ||
        pkt.protocol === "json" ||
        pkt.protocol === "jsonrpc"
      ) {
        setRepProtocol("auto");
        setBuilderMode("utf8");
        setRepRawUtf8(pkt.parsed.textUtf8);
      } else {
        setRepProtocol("auto");
        setBuilderMode("hex");
        setRepRawHex(formatPlainHex(pkt.rawBase64));
      }
      setSubTab("repeater");
    },
    [listeners],
  );

  const handleRepeaterSend = React.useCallback(async () => {
    setLocalError(null);
    setRepSending(true);
    try {
      let payloadBase64 = "";
      if (builderMode === "mqtt") {
        if (mqttTemplate === "connect") {
          payloadBase64 = await backend.protocolBuildMqttConnect({
            clientId: repMqttClientId,
            username: repMqttUser || undefined,
            password: repMqttPass || undefined,
          });
        } else if (mqttTemplate === "subscribe") {
          payloadBase64 = await backend.protocolBuildMqttSubscribe(
            1,
            repMqttTopic,
            Number.parseInt(repMqttQos, 10) || 0,
          );
        } else {
          payloadBase64 = await backend.protocolBuildMqttPublish({
            topic: repMqttTopic,
            payload: repMqttPayload,
            qos: Number.parseInt(repMqttQos, 10) || 0,
            retain: repMqttRetain,
            packetId: 1,
          });
        }
      } else if (builderMode === "protobuf") {
        payloadBase64 = await backend.protocolEncodeProtobuf(repPbFields, repPbGrpcWrap, false);
      } else if (builderMode === "utf8") {
        payloadBase64 = bytesToBase64(new TextEncoder().encode(repRawUtf8));
      } else {
        const bytes = hexStringToBytes(repRawHex);
        if (!bytes) {
          setLocalError(t("tcp.invalidHexError"));
          setRepSending(false);
          return;
        }
        payloadBase64 = bytesToBase64(bytes);
      }

      const codecListenerId = repCodecSource.startsWith("listener:")
        ? Number.parseInt(repCodecSource.slice(9), 10) || null
        : null;
      const res = await backend.tcpRepeaterSend({
        host: repHost.trim(),
        port: Number.parseInt(repPort, 10) || 1883,
        tls: repTls,
        protocolHint: repProtocol,
        payloadBase64,
        autoEncrypt: repAutoEncrypt,
        codecListenerId,
        readTimeoutMs: 1800,
      });
      setRepResponse(res);
      if (res.decryptedBase64) {
        setRepRespView("decrypted");
      }
    } catch (err) {
      reportError(err);
    } finally {
      setRepSending(false);
    }
  }, [
    builderMode,
    mqttTemplate,
    repMqttClientId,
    repMqttUser,
    repMqttPass,
    repMqttTopic,
    repMqttQos,
    repMqttPayload,
    repMqttRetain,
    repPbFields,
    repPbGrpcWrap,
    repRawUtf8,
    repRawHex,
    repHost,
    repPort,
    repTls,
    repAutoEncrypt,
    repCodecSource,
    repProtocol,
    reportError,
    t,
  ]);

  const applyListenerPreset = React.useCallback((preset: string) => {
    setListenerFormOpen(true);
    if (preset === "mqtt") {
      setLName("MQTT Broker Forward");
      setLMode("forward");
      setLBindHost("127.0.0.1");
      setLListenPort("18830");
      setLTargetHost("127.0.0.1");
      setLTargetPort("1883");
      setLClientTls(false);
      setLUpstreamTls(false);
      setLProtocol("mqtt");
      setLFraming("mqtt");
    } else if (preset === "mqtts") {
      setLName("MQTTS TLS MITM");
      setLMode("forward");
      setLBindHost("127.0.0.1");
      setLListenPort("18883");
      setLTargetHost("broker.example.com");
      setLTargetPort("8883");
      setLClientTls(true);
      setLUpstreamTls(true);
      setLProtocol("mqtt");
      setLFraming("mqtt");
    } else if (preset === "grpc") {
      setLName("gRPC TLS MITM");
      setLMode("forward");
      setLBindHost("127.0.0.1");
      setLListenPort("50051");
      setLTargetHost("grpc.example.com");
      setLTargetPort("443");
      setLClientTls(true);
      setLUpstreamTls(true);
      setLProtocol("grpc");
      setLFraming("grpc");
    } else if (preset === "socks5") {
      setLName("SOCKS5 Auto-TLS");
      setLMode("socks5");
      setLBindHost("127.0.0.1");
      setLListenPort("10808");
      setLTargetHost("");
      setLTargetPort("0");
      setLClientTls(true);
      setLUpstreamTls(true);
      setLProtocol("auto");
      setLFraming("auto");
    } else {
      setLName("Custom TCP Binary");
      setLMode("forward");
      setLBindHost("127.0.0.1");
      setLListenPort("9100");
      setLTargetHost("127.0.0.1");
      setLTargetPort("9000");
      setLClientTls(false);
      setLUpstreamTls(false);
      setLProtocol("raw");
      setLFraming("len2_be");
    }
  }, []);

  const handleAddListener = React.useCallback(async () => {
    setLocalError(null);
    setAddingListener(true);
    try {
      const created = await backend.tcpListenerAdd(
        {
          name: lName.trim(),
          mode: lMode,
          bindHost: lBindHost.trim() || "127.0.0.1",
          listenPort: Number.parseInt(lListenPort, 10) || 18830,
          targetHost: lTargetHost.trim(),
          targetPort: Number.parseInt(lTargetPort, 10) || 0,
          clientTls: lClientTls,
          upstreamTls: lUpstreamTls,
          protocol: lProtocol,
          framing: lFraming,
          codec: lCodec,
        },
        true,
      );
      onListenersChange([...listeners, created]);
      const st = await backend.tcpStatus();
      onStatusChange(st);
      setLCodec(createDefaultTcpCodec());
      setListenerFormOpen(false);
    } catch (err) {
      reportError(err);
    } finally {
      setAddingListener(false);
    }
  }, [
    lName,
    lMode,
    lBindHost,
    lListenPort,
    lTargetHost,
    lTargetPort,
    lClientTls,
    lUpstreamTls,
    lProtocol,
    lFraming,
    lCodec,
    listeners,
    onListenersChange,
    onStatusChange,
    reportError,
  ]);

  const handleToggleListener = React.useCallback(
    async (id: number, running: boolean) => {
      setLocalError(null);
      try {
        const updated = await backend.tcpListenerToggle(id, running);
        onListenersChange(listeners.map((l) => (l.id === id ? updated : l)));
        const st = await backend.tcpStatus();
        onStatusChange(st);
      } catch (err) {
        reportError(err);
      }
    },
    [listeners, onListenersChange, onStatusChange, reportError],
  );

  const handleDeleteListener = React.useCallback(
    async (id: number) => {
      setLocalError(null);
      try {
        const remaining = await backend.tcpListenerDelete(id);
        onListenersChange(remaining);
        const st = await backend.tcpStatus();
        onStatusChange(st);
      } catch (err) {
        reportError(err);
      }
    },
    [onListenersChange, onStatusChange, reportError],
  );

  const subTabs = React.useMemo(
    () => [
      {
        id: "history",
        label:
          packets.length > 0 ? `${t("tcp.tabHistory")} (${packets.length})` : t("tcp.tabHistory"),
      },
      {
        id: "intercept",
        label:
          interceptQueue.length > 0
            ? `${t("tcp.tabIntercept")} (${interceptQueue.length})`
            : t("tcp.tabIntercept"),
        dot: status.interceptEnabled || interceptQueue.length > 0,
      },
      { id: "repeater", label: t("tcp.tabRepeater") },
      {
        id: "listeners",
        label: `${t("tcp.tabListeners")} (${status.runningListeners}/${listeners.length})`,
      },
    ],
    [t, packets.length, interceptQueue.length, status.interceptEnabled, status.runningListeners, listeners.length],
  );

  return (
    <div className="flex h-full min-h-0 flex-col bg-background">
      <SubTabStrip
        tabs={subTabs}
        activeId={subTab}
        onSelect={(id) => setSubTab(id as TcpSubTab)}
        rightSlot={
          <div className="flex items-center gap-2">
            {onToggleTcpCapture && (
              <Button
                type="button"
                size="xs"
                variant={socks5Port || tcpCaptureEnabled ? "outline" : "default"}
                disabled={socksBusy}
                onClick={async () => {
                  setSocksBusy(true);
                  try {
                    await onToggleTcpCapture(!(socks5Port || tcpCaptureEnabled));
                  } finally {
                    setSocksBusy(false);
                  }
                }}
                className="gap-1.5 tabular-nums"
              >
                <span
                  className={cn(
                    "h-1.5 w-1.5 rounded-full",
                    socks5Port ? "bg-[var(--ok-fg)]" : "bg-current opacity-65",
                  )}
                  aria-hidden="true"
                />
                <span>
                  {socks5Port
                    ? `SOCKS5 :${socks5Port}`
                    : t("capture.tcpStartBtn")}
                </span>
              </Button>
            )}

            {socks5Port && onLaunchProxyTerminal && (
              <Button
                type="button"
                size="xs"
                variant="outline"
                onClick={() => void onLaunchProxyTerminal()}
                className="gap-1.5"
              >
                <Terminal className="h-3 w-3 text-muted-foreground" aria-hidden="true" />
                <span>{t("capture.openTerminal")}</span>
              </Button>
            )}

            {listeners.length > 0 && (
              <span
                className={cn(
                  "inline-flex items-center gap-1.5 rounded-sm border px-2 py-0.5 text-xs font-medium leading-none tabular-nums",
                  status.runningListeners > 0
                    ? "border-border bg-background text-foreground"
                    : "border-border bg-secondary text-muted-foreground",
                )}
              >
                <span
                  className={cn(
                    "h-1.5 w-1.5 rounded-full",
                    status.runningListeners > 0 ? "bg-[var(--ok-fg)]" : "bg-muted-foreground",
                  )}
                  aria-hidden="true"
                />
                <span>
                  {t("tcp.listenersRunning", {
                    running: status.runningListeners,
                    total: listeners.length,
                  })}
                </span>
              </span>
            )}

            <Button
              type="button"
              size="xs"
              variant={status.interceptEnabled ? "default" : "outline"}
              aria-pressed={status.interceptEnabled}
              onClick={() => void handleToggleIntercept(!status.interceptEnabled)}
              className="gap-1.5"
            >
              <Shield className="h-3 w-3" aria-hidden="true" />
              <span>{status.interceptEnabled ? t("tcp.interceptOn") : t("tcp.interceptOff")}</span>
            </Button>
          </div>
        }
      />

      {localError && (
        <div
          role="alert"
          className="flex shrink-0 items-center gap-2 border-b border-[var(--err-border)] bg-[var(--err-bg)] px-3 py-1.5 text-xs text-[var(--err-fg)]"
        >
          <AlertTriangle className="h-3.5 w-3.5 shrink-0" aria-hidden="true" />
          <span className="min-w-0 flex-1 font-mono break-all">{localError}</span>
          <Button
            type="button"
            size="icon-xs"
            variant="ghost"
            aria-label={t("common.close")}
            onClick={() => setLocalError(null)}
            className="shrink-0 text-[var(--err-fg)] hover:bg-[var(--err-bg)] hover:text-[var(--err-fg)]"
          >
            <X className="h-3.5 w-3.5" aria-hidden="true" />
          </Button>
        </div>
      )}

      {/* 1. STREAM HISTORY */}
      {subTab === "history" && (
        <div className="flex min-h-0 flex-1 flex-col">
          {packets.length > 0 && (
          <div className="flex min-h-10 flex-wrap items-center justify-between gap-2 border-b border-border bg-[var(--chrome)]/50 px-3 py-1.5">
            <div className="flex flex-wrap items-center gap-2">
              <div className="relative w-64">
                <Search className="pointer-events-none absolute left-2.5 top-1/2 h-3.5 w-3.5 -translate-y-1/2 text-muted-foreground" />
                <Input
                  type="search"
                  value={search}
                  onChange={(e) => setSearch(e.target.value)}
                  placeholder={t("tcp.searchPlaceholder")}
                  aria-label={t("common.search")}
                  className="h-7 pl-8 text-xs"
                />
              </div>

              <div className="inline-flex flex-wrap items-center rounded-md border border-border bg-[var(--chrome)] p-0.5">
                <button
                  type="button"
                  aria-pressed={protoFilter === "all"}
                  onClick={() => setProtoFilter("all")}
                  className={cn(
                    "h-6 rounded-sm px-2 text-xs font-medium tabular-nums transition-colors cursor-pointer focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring",
                    protoFilter === "all"
                      ? "bg-background text-foreground shadow-xs"
                      : "text-muted-foreground hover:text-foreground",
                  )}
                >
                  {t("common.all")} ({packets.length})
                </button>
                {detectedProtocolFilters.map(([id, count]) => (
                  <button
                    key={id}
                    type="button"
                    aria-pressed={protoFilter === id}
                    onClick={() => setProtoFilter(id)}
                    className={cn(
                      "h-6 rounded-sm px-2 text-xs font-medium tabular-nums transition-colors cursor-pointer focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring",
                      protoFilter === id
                        ? "bg-background text-foreground shadow-xs"
                        : "text-muted-foreground hover:text-foreground",
                    )}
                  >
                    {formatProtocolLabel(id)} ({count})
                  </button>
                ))}
              </div>

              <div className="inline-flex items-center rounded-md border border-border bg-[var(--chrome)] p-0.5">
                {(
                  [
                    ["all", t("common.all")],
                    ["C->S", "C->S"],
                    ["S->C", "S->C"],
                  ] as [DirFilter, string][]
                ).map(([id, label]) => (
                  <button
                    key={id}
                    type="button"
                    aria-pressed={dirFilter === id}
                    onClick={() => setDirFilter(id)}
                    className={cn(
                      "h-6 rounded-sm px-2 font-mono text-xs font-medium transition-colors cursor-pointer focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring",
                      dirFilter === id
                        ? "bg-background text-foreground shadow-xs"
                        : "text-muted-foreground hover:text-foreground",
                    )}
                  >
                    {label}
                  </button>
                ))}
              </div>
            </div>

            <Button
              type="button"
              size="xs"
              variant="ghost"
              disabled={packets.length === 0}
              onClick={() => setClearHistoryConfirmOpen(true)}
              className="gap-1.5"
            >
              <Trash2 className="h-3 w-3" aria-hidden="true" />
              <span>{t("tcp.clearHistory")}</span>
            </Button>
          </div>
          )}

          <div className="min-h-0 flex-1">
            {packets.length === 0 ? (
              <div className="h-full overflow-y-auto px-6 py-7">
                <div className="mx-auto flex max-w-3xl flex-col gap-5">
                  <div>
                    <h2 className="text-base font-semibold tracking-tight text-foreground">
                      {t("tcp.quickStartTitle")}
                    </h2>
                    <p className="mt-1 text-xs leading-relaxed text-muted-foreground">
                      {t("tcp.quickStartSubtitle")}
                    </p>
                  </div>

                  <div className="grid grid-cols-1 gap-4 md:grid-cols-2">
                    {/* Method 1: Automatic SOCKS5 Capture */}
                    <section className="flex flex-col justify-between gap-4 rounded-lg border border-border bg-card p-4">
                      <div className="space-y-3">
                        <div className="flex items-center justify-between gap-2">
                          <h3 className="text-xs font-semibold text-foreground">
                            {t("tcp.quickSocksTitle")}
                          </h3>
                          <span className="rounded-sm border border-border bg-[var(--chrome)] px-1.5 py-0.5 text-[10px] font-medium text-muted-foreground">
                            {t("tcp.quickSocksBadge")}
                          </span>
                        </div>
                        <p className="break-keep text-xs leading-relaxed text-muted-foreground">
                          {t("tcp.quickSocksDesc")}
                        </p>

                        <div className="flex flex-wrap items-center gap-2">
                          {activeSocksPort ? (
                            <>
                              <span className="inline-flex items-center gap-1.5 rounded-sm border border-[var(--ok-border)] bg-[var(--ok-bg)] px-2 py-1 font-mono text-xs text-[var(--ok-fg)] tabular-nums">
                                <span
                                  className="h-1.5 w-1.5 rounded-full bg-[var(--ok-fg)]"
                                  aria-hidden="true"
                                />
                                <span>
                                  {t("tcp.quickSocksRunning", { port: activeSocksPort })}
                                </span>
                              </span>
                              {onLaunchProxyTerminal && (
                                <Button
                                  type="button"
                                  size="xs"
                                  variant="outline"
                                  onClick={() => void onLaunchProxyTerminal()}
                                  className="h-7 gap-1.5 px-2.5 text-xs"
                                >
                                  <Terminal className="h-3.5 w-3.5 text-muted-foreground" aria-hidden="true" />
                                  <span>{t("capture.openTerminal")}</span>
                                </Button>
                              )}
                            </>
                          ) : (
                            onToggleTcpCapture && (
                              <Button
                                type="button"
                                size="xs"
                                variant="default"
                                disabled={socksBusy}
                                onClick={async () => {
                                  setSocksBusy(true);
                                  try {
                                    await onToggleTcpCapture(true);
                                  } finally {
                                    setSocksBusy(false);
                                  }
                                }}
                                className="h-7 gap-1.5 px-3 text-xs"
                              >
                                <Radio className="h-3.5 w-3.5" aria-hidden="true" />
                                <span>{t("capture.tcpStartBtn")}</span>
                              </Button>
                            )
                          )}
                        </div>
                      </div>

                      <div className="space-y-2 border-t border-border pt-3">
                        {(
                          [
                            {
                              key: "nc",
                              label: t("tcp.quickSocksExampleNc"),
                              cmd: `nc -X 5 -x 127.0.0.1:${activeSocksPort ?? 8080} 127.0.0.1 6379`,
                            },
                            {
                              key: "wrap",
                              label: t("tcp.quickSocksExampleWrap"),
                              cmd: "rustsuite-tcp redis-cli -h 127.0.0.1 -p 6379",
                            },
                          ] as const
                        ).map((item) => (
                          <div key={item.key} className="space-y-1">
                            <div className="text-[11px] text-muted-foreground">{item.label}</div>
                            <div className="flex items-center justify-between gap-2 rounded-md border border-border bg-[var(--chrome)]/60 px-2.5 py-1.5">
                              <code className="truncate font-mono text-[11px] text-foreground">
                                {item.cmd}
                              </code>
                              <Button
                                type="button"
                                size="icon-xs"
                                variant="ghost"
                                aria-label={t("common.copy")}
                                onClick={() => copyText(`tcp-ex-${item.key}`, item.cmd)}
                                className="h-5 w-5 shrink-0"
                              >
                                {copiedKey === `tcp-ex-${item.key}` ? (
                                  <Check className="h-3 w-3 text-[var(--ok-fg)]" aria-hidden="true" />
                                ) : (
                                  <Copy className="h-3 w-3 text-muted-foreground" aria-hidden="true" />
                                )}
                              </Button>
                            </div>
                          </div>
                        ))}
                      </div>
                    </section>

                    {/* Method 2: 1-Line Port Forward */}
                    <section className="flex flex-col justify-between gap-4 rounded-lg border border-border bg-card p-4">
                      <div className="space-y-3">
                        <h3 className="text-xs font-semibold text-foreground">
                          {t("tcp.quickForwardTitle")}
                        </h3>
                        <p className="break-keep text-xs leading-relaxed text-muted-foreground">
                          {t("tcp.quickForwardDesc")}
                        </p>

                        <form
                          className="space-y-2.5"
                          onSubmit={(e) => {
                            e.preventDefault();
                            void handleQuickForward();
                          }}
                        >
                          <div className="flex items-center gap-2">
                            <Input
                              value={quickForwardTarget}
                              onChange={(e) => {
                                setQuickForwardTarget(e.target.value);
                                if (quickForwardError) setQuickForwardError(null);
                              }}
                              aria-invalid={Boolean(quickForwardError)}
                              placeholder={t("tcp.quickForwardPlaceholder")}
                              aria-label={t("tcp.quickForwardPlaceholder")}
                              className={cn(
                                "h-8 flex-1 font-mono text-xs",
                                quickForwardError && "border-[var(--err-border)] focus-visible:ring-[var(--err-fg)]",
                              )}
                            />
                            <Button
                              type="submit"
                              size="xs"
                              variant="outline"
                              disabled={quickForwardBusy || !quickForwardTarget.trim()}
                              className="h-8 shrink-0 px-3 text-xs"
                            >
                              {t("tcp.quickForwardBtn")}
                            </Button>
                          </div>
                          {quickForwardError && (
                            <div
                              role="alert"
                              className="flex items-center gap-1.5 text-[11px] text-[var(--err-fg)]"
                            >
                              <AlertTriangle className="h-3 w-3 shrink-0" aria-hidden="true" />
                              <span>{quickForwardError}</span>
                            </div>
                          )}
                          <label className="inline-flex cursor-pointer items-center gap-2 text-xs text-muted-foreground">
                            <Switch
                              checked={quickForwardTls}
                              onCheckedChange={setQuickForwardTls}
                              aria-label={t("tcp.quickForwardTls")}
                            />
                            <span>{t("tcp.quickForwardTls")}</span>
                          </label>
                        </form>

                        {(() => {
                          const activeFwd =
                            quickForwardReady ??
                            (() => {
                              const found = [...listeners]
                                .reverse()
                                .find((l) => l.running && l.mode === "forward");
                              return found
                                ? {
                                    localPort: found.listenPort,
                                    target: `${found.targetHost}:${found.targetPort}`,
                                  }
                                : null;
                            })();
                          if (!activeFwd) return null;
                          return (
                            <div className="flex items-center justify-between gap-2 rounded-md border border-[var(--ok-border)] bg-[var(--ok-bg)] px-2.5 py-2 text-xs text-[var(--ok-fg)]">
                              <span
                                className="truncate font-mono text-[11px]"
                                title={`127.0.0.1:${activeFwd.localPort} -> ${activeFwd.target}`}
                              >
                                {t("tcp.quickForwardReady", {
                                  local: activeFwd.localPort,
                                  target: activeFwd.target,
                                })}
                              </span>
                              <Button
                                type="button"
                                size="icon-xs"
                                variant="ghost"
                                aria-label={t("common.copy")}
                                onClick={() =>
                                  copyText(
                                    "tcp-fwd-addr",
                                    `127.0.0.1:${activeFwd.localPort}`,
                                  )
                                }
                                className="h-5 w-5 shrink-0 text-[var(--ok-fg)]"
                              >
                                {copiedKey === "tcp-fwd-addr" ? (
                                  <Check className="h-3 w-3" aria-hidden="true" />
                                ) : (
                                  <Copy className="h-3 w-3" aria-hidden="true" />
                                )}
                              </Button>
                            </div>
                          );
                        })()}
                      </div>

                      <div className="flex items-center justify-end border-t border-border pt-3">
                        <Button
                          type="button"
                          size="xs"
                          variant="ghost"
                          onClick={() => setSubTab("listeners")}
                          className="h-7 gap-1 px-2 text-xs text-muted-foreground hover:text-foreground"
                        >
                          <span>{t("tcp.goListeners")}</span>
                          <ArrowUpRight className="h-3 w-3" aria-hidden="true" />
                        </Button>
                      </div>
                    </section>
                  </div>

                  {/* 1-Click Live Demo Packet Strip */}
                  <div className="flex flex-wrap items-center justify-between gap-3 rounded-lg border border-border bg-[var(--chrome)]/45 px-4 py-3 text-xs">
                    <span className="text-muted-foreground">{t("tcp.quickDemoPrompt")}</span>
                    <Button
                      type="button"
                      size="xs"
                      variant="outline"
                      disabled={demoBusy}
                      onClick={() => void handleSendDemoPacket()}
                      className="h-7 gap-1.5 px-3 text-xs"
                    >
                      <Send className="h-3 w-3 text-muted-foreground" aria-hidden="true" />
                      <span>
                        {demoBusy ? t("tcp.quickDemoSending") : t("tcp.quickDemoBtn")}
                      </span>
                    </Button>
                  </div>
                </div>
              </div>
            ) : filteredPackets.length === 0 ? (
              <div className="flex h-full flex-col items-center justify-center gap-3 px-6 text-center">
                <p className="text-xs text-muted-foreground">
                  {t("tcp.noMatchingPackets")}
                </p>
                <Button
                  type="button"
                  size="xs"
                  variant="outline"
                  onClick={() => {
                    setSearch("");
                    setProtoFilter("all");
                    setDirFilter("all");
                  }}
                  className="gap-1.5"
                >
                  <RotateCcw className="h-3 w-3" aria-hidden="true" />
                  <span>{t("common.reset")}</span>
                </Button>
              </div>
            ) : (
              <ResizablePanelGroup direction="vertical" className="h-full min-h-0">
                <ResizablePanel defaultSize={52} minSize={24}>
                  <div className="h-full overflow-auto scroll-pt-8">
                    <DataGridTable grid={tcpHistoryGrid}>
                      <thead>
                        <tr>
                          {tcpHistoryGrid.visibleColumns.map((col, idx) => {
                            const colLabel =
                              col.id === "id"
                                ? "#"
                                : col.id === "time"
                                  ? t("tcp.colTime")
                                  : col.id === "conn"
                                    ? t("tcp.colConn")
                                    : col.id === "direction"
                                      ? t("tcp.colDirection")
                                      : col.id === "process"
                                        ? t("tcp.colProcess")
                                        : col.id === "target"
                                          ? t("tcp.colTarget")
                                          : col.id === "protocol"
                                            ? t("tcp.colProtocol")
                                            : col.id === "summary"
                                              ? t("tcp.colSummary")
                                              : t("tcp.colLength");
                            return (
                              <DataGridTh
                                key={col.id}
                                grid={tcpHistoryGrid}
                                col={col}
                                colLabel={colLabel}
                                isLast={
                                  idx === tcpHistoryGrid.visibleColumns.length - 1
                                }
                              >
                                {colLabel}
                              </DataGridTh>
                            );
                          })}
                        </tr>
                      </thead>
                      <tbody>
                        {filteredPackets.map((pkt, rowIdx) => {
                          const selected = selectedPacket?.id === pkt.id;
                          const summaryText =
                            pkt.decryptedParsed?.summary || pkt.summary;
                          return (
                            <tr
                              key={pkt.id}
                              tabIndex={0}
                              aria-selected={selected}
                              data-selected={selected ? "true" : undefined}
                              onClick={() => setSelectedPacketId(pkt.id)}
                              onKeyDown={(e) => {
                                if (e.key === "Enter" || e.key === " ") {
                                  e.preventDefault();
                                  setSelectedPacketId(pkt.id);
                                } else if (e.key === "ArrowDown" || e.key === "ArrowUp") {
                                  e.preventDefault();
                                  const delta = e.key === "ArrowDown" ? 1 : -1;
                                  const nextPkt = filteredPackets[rowIdx + delta];
                                  if (!nextPkt) return;
                                  const tbody = e.currentTarget.parentElement;
                                  const rows = tbody
                                    ? Array.from(
                                        tbody.querySelectorAll<HTMLTableRowElement>(
                                          'tr[tabindex="0"]',
                                        ),
                                      )
                                    : [];
                                  const curIdx = rows.indexOf(e.currentTarget);
                                  rows[curIdx + delta]?.focus();
                                  setSelectedPacketId(nextPkt.id);
                                }
                              }}
                              className="cursor-pointer focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-inset focus-visible:ring-ring"
                            >
                              {tcpHistoryGrid.visibleColumns.map((col) => {
                                switch (col.id) {
                                  case "id":
                                    return (
                                      <td
                                        key={col.id}
                                        className="px-2.5 text-right font-mono tabular-nums text-muted-foreground"
                                      >
                                        {pkt.id}
                                      </td>
                                    );
                                  case "time":
                                    return (
                                      <td
                                        key={col.id}
                                        className="px-2.5 font-mono tabular-nums text-muted-foreground whitespace-nowrap"
                                      >
                                        {pkt.time}
                                      </td>
                                    );
                                  case "conn":
                                    return (
                                      <td
                                        key={col.id}
                                        className="px-2.5 text-right font-mono tabular-nums text-muted-foreground"
                                      >
                                        #{pkt.connectionId}
                                      </td>
                                    );
                                  case "direction":
                                    return (
                                      <td key={col.id} className="px-2.5">
                                        <DirectionBadge
                                          direction={pkt.direction}
                                        />
                                      </td>
                                    );
                                  case "process": {
                                    const procLabel = pkt.clientProcess
                                      ? pkt.clientPid
                                        ? `${pkt.clientProcess} (${pkt.clientPid})`
                                        : pkt.clientProcess
                                      : pkt.clientPid
                                        ? `PID ${pkt.clientPid}`
                                        : "";
                                    return (
                                      <td
                                        key={col.id}
                                        className="px-2.5 font-mono text-xs truncate text-muted-foreground"
                                        title={procLabel || undefined}
                                      >
                                        {procLabel ? (
                                          <span className="inline-flex items-center gap-1 max-w-full truncate">
                                            <span className="truncate text-foreground/90">
                                              {pkt.clientProcess || `PID ${pkt.clientPid}`}
                                            </span>
                                            {pkt.clientProcess && pkt.clientPid ? (
                                              <span className="shrink-0 tabular-nums text-[11px] text-muted-foreground">
                                                {pkt.clientPid}
                                              </span>
                                            ) : null}
                                          </span>
                                        ) : (
                                          <span className="opacity-45">—</span>
                                        )}
                                      </td>
                                    );
                                  }
                                  case "target":
                                    return (
                                      <td
                                        key={col.id}
                                        className="px-2.5 font-mono text-foreground"
                                        title={pkt.target}
                                      >
                                        <span className="flex items-center gap-1.5 min-w-0">
                                          {pkt.tls && (
                                            <Lock
                                              className="h-3 w-3 shrink-0 text-muted-foreground"
                                              aria-label="TLS"
                                            />
                                          )}
                                          <span className="truncate">
                                            {pkt.target}
                                          </span>
                                        </span>
                                      </td>
                                    );
                                  case "protocol":
                                    return (
                                      <td
                                        key={col.id}
                                        className="whitespace-nowrap px-2.5"
                                      >
                                        <div className="inline-flex items-center gap-1.5 whitespace-nowrap">
                                          <ProtocolBadge
                                            protocol={pkt.protocol}
                                          />
                                          {pkt.decryptedBase64 && (
                                            <span className="whitespace-nowrap rounded-sm border border-border bg-secondary px-1.5 py-0.5 text-xs font-medium leading-none text-foreground">
                                              {t("tcp.decryptedBadge")}
                                            </span>
                                          )}
                                        </div>
                                      </td>
                                    );
                                  case "summary":
                                    return (
                                      <td
                                        key={col.id}
                                        className="truncate px-2.5 font-mono text-foreground"
                                        title={summaryText}
                                      >
                                        <span>{summaryText}</span>
                                        {pkt.edited && (
                                          <span className="ml-2 rounded-sm border border-[var(--warn-border)] bg-[var(--warn-bg)] px-1.5 py-0.5 text-xs text-[var(--warn-fg)]">
                                            {t("tcp.editedBadge")}
                                          </span>
                                        )}
                                      </td>
                                    );
                                  case "length":
                                    return (
                                      <td
                                        key={col.id}
                                        className="px-2.5 text-right font-mono tabular-nums text-muted-foreground"
                                      >
                                        {pkt.length} B
                                      </td>
                                    );
                                }
                              })}
                            </tr>
                          );
                        })}
                      </tbody>
                    </DataGridTable>
                  </div>
                </ResizablePanel>

                <ResizableHandle />

                <ResizablePanel defaultSize={48} minSize={24}>
                  {selectedPacket ? (
                    <div className="flex h-full min-h-0 flex-col bg-background">
                      <div className="flex min-h-9 shrink-0 flex-wrap items-center justify-between gap-2 border-b border-border bg-[var(--chrome)] px-3 py-1">
                        <div className="flex min-w-0 items-center gap-2">
                          <ProtocolBadge protocol={selectedPacket.protocol} />
                          <DirectionBadge direction={selectedPacket.direction} />
                          <span
                            className="truncate font-mono text-xs font-medium text-foreground"
                            title={selectedPacket.target}
                          >
                            {selectedPacket.target}
                          </span>
                          <span className="shrink-0 font-mono text-xs text-muted-foreground tabular-nums">
                            {selectedPacket.length} B
                          </span>
                        </div>

                        <div className="flex shrink-0 flex-wrap items-center gap-2">
                          {(() => {
                            const codecLabel = selectedPacket.decryptedAlgorithm
                              ? t("tcp.autoDecryptActive", {
                                  algo: selectedPacket.decryptedAlgorithm,
                                })
                              : t("tcp.codecConfigure");
                            return (
                              <Button
                                type="button"
                                size="xs"
                                variant="outline"
                                title={codecLabel}
                                onClick={() => openPacketCodecModal(selectedPacket)}
                                className={cn(
                                  "max-w-[180px] gap-1",
                                  selectedPacket.decryptedBase64 &&
                                    "border-foreground/35 bg-secondary text-foreground",
                                )}
                              >
                                <KeyRound className="h-3 w-3 shrink-0" aria-hidden="true" />
                                <span className="truncate">{codecLabel}</span>
                              </Button>
                            );
                          })()}

                          <Button
                            type="button"
                            size="xs"
                            variant="outline"
                            onClick={() => handleSendToRepeater(selectedPacket)}
                            className="gap-1"
                          >
                            <Repeat2 className="h-3 w-3" aria-hidden="true" />
                            <span>{t("tcp.sendToRepeater")}</span>
                          </Button>

                          <Button
                            type="button"
                            size="icon-xs"
                            variant="ghost"
                            aria-label={t("common.copy")}
                            onClick={() =>
                              copyText("pkt-hex", formatPlainHex(selectedPacket.rawBase64))
                            }
                          >
                            {copiedKey === "pkt-hex" ? (
                              <Check className="h-3 w-3 text-[var(--ok-fg)]" aria-hidden="true" />
                            ) : (
                              <Copy className="h-3 w-3" aria-hidden="true" />
                            )}
                          </Button>

                          <div className="inline-flex items-center rounded-md border border-border bg-muted p-0.5">
                            {(
                              [
                                ...(selectedPacket.decryptedBase64 || selectedPacket.decryptError
                                  ? ([["decrypted", t("tcp.viewDecrypted")]] as [
                                      InspectorMode,
                                      string,
                                    ][])
                                  : []),
                                ["parsed", t("tcp.viewParsed")],
                                ["stream", `${t("tcp.viewStream")} (${selectedStreamPackets.length})`],
                                ["hex", t("tcp.viewHex")],
                                ["utf8", t("tcp.viewUtf8")],
                                ["euckr", t("tcp.viewEuckr")],
                              ] as [InspectorMode, string][]
                            ).map(([m, label]) => (
                              <button
                                key={m}
                                type="button"
                                aria-pressed={inspectorMode === m}
                                onClick={() => setInspectorMode(m)}
                                className={cn(
                                  "h-6 rounded-sm px-2 text-xs font-medium transition-colors cursor-pointer focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring",
                                  inspectorMode === m
                                    ? "bg-background text-foreground shadow-xs"
                                    : "text-muted-foreground hover:text-foreground",
                                )}
                              >
                                {label}
                              </button>
                            ))}
                          </div>
                        </div>
                      </div>

                      <div className="min-h-0 flex-1 overflow-hidden">
                        <PacketInspectionPane
                          rawBase64={selectedPacket.rawBase64}
                          parsed={selectedPacket.parsed}
                          mode={inspectorMode}
                          decryptedBase64={selectedPacket.decryptedBase64}
                          decryptedParsed={selectedPacket.decryptedParsed}
                          decryptedAlgorithm={selectedPacket.decryptedAlgorithm}
                          decryptError={selectedPacket.decryptError}
                          streamPackets={selectedStreamPackets}
                          connectionId={selectedPacket.connectionId}
                          onCopyStream={(text) => copyText("tcp-stream", text)}
                          copiedStream={copiedKey === "tcp-stream"}
                        />
                      </div>
                    </div>
                  ) : (
                    <div className="flex h-full items-center justify-center px-6 text-xs text-muted-foreground">
                      {t("tcp.selectPrompt")}
                    </div>
                  )}
                </ResizablePanel>
              </ResizablePanelGroup>
            )}
          </div>
        </div>
      )}

      {/* 2. LIVE TCP INTERCEPT */}
      {subTab === "intercept" && (
        <div className="flex min-h-0 flex-1 flex-col">
          <div className="flex min-h-10 flex-wrap items-center justify-between gap-2 border-b border-border bg-[var(--chrome)]/50 px-3 py-1.5">
            <div className="flex flex-wrap items-center gap-2">
              <Button
                type="button"
                size="xs"
                variant="default"
                disabled={!currentHeld}
                onClick={() => void handleResolveIntercept("forward")}
              >
                {t("tcp.forward")}
              </Button>
              <Button
                type="button"
                size="xs"
                variant="outline"
                disabled={!currentHeld}
                onClick={() => void handleResolveIntercept("drop")}
              >
                {t("tcp.drop")}
              </Button>
              <Button
                type="button"
                size="xs"
                variant="ghost"
                disabled={interceptQueue.length === 0}
                onClick={() => {
                  void backend.tcpInterceptResolveAll("forward");
                  onInterceptQueueChange([]);
                }}
              >
                {t("tcp.forwardAll")}
              </Button>
            </div>

            <div className="flex items-center gap-4">
              <label className="inline-flex h-6 cursor-pointer items-center gap-2 text-xs text-foreground">
                <Switch
                  checked={status.interceptC2s}
                  onCheckedChange={(v) =>
                    void handleToggleIntercept(status.interceptEnabled, v, status.interceptS2c)
                  }
                  aria-label={t("tcp.interceptC2s")}
                />
                <span>{t("tcp.interceptC2s")}</span>
              </label>
              <label className="inline-flex h-6 cursor-pointer items-center gap-2 text-xs text-foreground">
                <Switch
                  checked={status.interceptS2c}
                  onCheckedChange={(v) =>
                    void handleToggleIntercept(status.interceptEnabled, status.interceptC2s, v)
                  }
                  aria-label={t("tcp.interceptS2c")}
                />
                <span>{t("tcp.interceptS2c")}</span>
              </label>
            </div>
          </div>

          {!currentHeld ? (
            <div className="flex flex-1 flex-col items-center justify-center gap-3 px-6 text-center">
              <div className="flex h-10 w-10 items-center justify-center rounded-lg border border-border bg-[var(--chrome)] text-muted-foreground">
                <Shield className="h-5 w-5" aria-hidden="true" />
              </div>
              <div className="max-w-md space-y-1">
                <h2 className="text-sm font-semibold text-foreground">
                  {status.interceptEnabled ? t("tcp.interceptOn") : t("tcp.interceptOff")}
                </h2>
                <p className="text-xs leading-relaxed text-muted-foreground">
                  {t("tcp.interceptEmpty")}
                </p>
              </div>
              <div className="flex flex-wrap items-center justify-center gap-2 pt-1">
                {!status.interceptEnabled && (
                  <Button
                    type="button"
                    size="sm"
                    variant="default"
                    onClick={() => void handleToggleIntercept(true)}
                  >
                    {t("proxy.enableIntercept")}
                  </Button>
                )}
                <Button
                  type="button"
                  size="sm"
                  variant="outline"
                  onClick={() => setSubTab("listeners")}
                >
                  {t("tcp.goListeners")}
                </Button>
                <Button
                  type="button"
                  size="sm"
                  variant="outline"
                  onClick={() => setSubTab("repeater")}
                >
                  {t("tcp.tabRepeater")}
                </Button>
              </div>
            </div>
          ) : (
            <div className="flex min-h-0 flex-1 flex-col p-4 gap-3 overflow-auto">
              <div className="flex flex-wrap items-center justify-between gap-2 rounded-md border border-border bg-[var(--chrome)] px-3 py-2 text-xs">
                <div className="flex items-center gap-2">
                  <ProtocolBadge protocol={currentHeld.protocol} />
                  <DirectionBadge direction={currentHeld.direction} />
                  <span className="font-mono font-medium text-foreground">
                    {currentHeld.target}
                  </span>
                  <span className="font-mono text-muted-foreground">
                    {currentHeld.summary}
                  </span>
                </div>

                <div className="inline-flex items-center rounded-md border border-border bg-muted p-0.5">
                  {(
                    [
                      ...(currentHeld.decryptedBase64
                        ? ([["decrypted", t("tcp.editModeDecrypted")]] as [
                            "decrypted" | "mqtt" | "protobuf" | "hex" | "utf8",
                            string,
                          ][])
                        : []),
                      ["mqtt", t("tcp.editModeMqtt")],
                      ["protobuf", t("tcp.editModeProtobuf")],
                      ["hex", t("tcp.editModeHex")],
                      ["utf8", t("tcp.editModeUtf8")],
                    ] as ["decrypted" | "mqtt" | "protobuf" | "hex" | "utf8", string][]
                  ).map(([m, label]) => (
                    <button
                      key={m}
                      type="button"
                      aria-pressed={interceptEditMode === m}
                      onClick={() => setInterceptEditMode(m)}
                      className={cn(
                        "h-6 rounded-sm px-2 text-xs font-medium transition-colors cursor-pointer focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring",
                        interceptEditMode === m
                          ? "bg-background text-foreground shadow-xs"
                          : "text-muted-foreground hover:text-foreground",
                      )}
                    >
                      {label}
                    </button>
                  ))}
                </div>
              </div>

              {interceptEditMode === "decrypted" && (
                <textarea
                  aria-label={t("tcp.editModeDecrypted")}
                  value={interceptDecryptedText}
                  onChange={(e) => setInterceptDecryptedText(e.target.value)}
                  rows={10}
                  spellCheck={false}
                  className="w-full flex-1 rounded-md border border-input bg-background p-3 font-mono text-xs text-foreground focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring"
                />
              )}

              {interceptEditMode === "mqtt" && (
                <div className="space-y-3 rounded-lg border border-border bg-card p-4">
                  <div className="grid grid-cols-12 gap-3">
                    <div className="col-span-6 space-y-1">
                      <label htmlFor="int-mqtt-topic" className="block text-xs text-muted-foreground">
                        {t("tcp.mqttTopic")}
                      </label>
                      <Input
                        id="int-mqtt-topic"
                        value={interceptMqttTopic}
                        onChange={(e) => setInterceptMqttTopic(e.target.value)}
                        className="h-8 font-mono text-xs"
                      />
                    </div>
                    <div className="col-span-3 space-y-1">
                      <span className="block text-xs text-muted-foreground">{t("tcp.mqttQos")}</span>
                      <Select value={interceptMqttQos} onValueChange={setInterceptMqttQos}>
                        <SelectTrigger aria-label={t("tcp.mqttQos")} className="h-8 text-xs">
                          <SelectValue />
                        </SelectTrigger>
                        <SelectContent>
                          <SelectItem value="0">QoS 0</SelectItem>
                          <SelectItem value="1">QoS 1</SelectItem>
                          <SelectItem value="2">QoS 2</SelectItem>
                        </SelectContent>
                      </Select>
                    </div>
                    <div className="col-span-3 flex items-end pb-1">
                      <label className="inline-flex h-6 cursor-pointer items-center gap-2 text-xs text-foreground">
                        <Switch
                          checked={interceptMqttRetain}
                          onCheckedChange={setInterceptMqttRetain}
                          aria-label={t("tcp.mqttRetain")}
                        />
                        <span>{t("tcp.mqttRetain")}</span>
                      </label>
                    </div>
                  </div>
                  <div className="space-y-1">
                    <label htmlFor="int-mqtt-payload" className="block text-xs text-muted-foreground">
                      {t("tcp.mqttPayload")}
                    </label>
                    <textarea
                      id="int-mqtt-payload"
                      value={interceptMqttPayload}
                      onChange={(e) => setInterceptMqttPayload(e.target.value)}
                      rows={8}
                      spellCheck={false}
                      className="w-full rounded-md border border-input bg-background p-2.5 font-mono text-xs text-foreground focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring"
                    />
                  </div>
                </div>
              )}

              {interceptEditMode === "protobuf" && (
                <div className="space-y-2 rounded-lg border border-border bg-card p-4">
                  {interceptPbFields.map((f, idx) => (
                    <div key={idx} className="grid grid-cols-12 items-center gap-2">
                      <Input
                        type="number"
                        value={f.fieldNumber}
                        aria-label={`${t("tcp.pbFieldNum")} ${idx + 1}`}
                        onChange={(e) => {
                          const n = Number.parseInt(e.target.value, 10) || 1;
                          setInterceptPbFields((prev) =>
                            prev.map((item, i) => (i === idx ? { ...item, fieldNumber: n } : item)),
                          );
                        }}
                        className="col-span-2 h-8 font-mono text-xs tabular-nums"
                      />
                      <div className="col-span-3">
                        <Select
                          value={f.wireType}
                          onValueChange={(v) =>
                            setInterceptPbFields((prev) =>
                              prev.map((item, i) =>
                                i === idx
                                  ? { ...item, wireType: v as ProtobufFieldEditDto["wireType"] }
                                  : item,
                              ),
                            )
                          }
                        >
                          <SelectTrigger aria-label={t("tcp.pbWireType")} className="h-8 text-xs">
                            <SelectValue />
                          </SelectTrigger>
                          <SelectContent>
                            <SelectItem value="length_delimited">length_delimited</SelectItem>
                            <SelectItem value="varint">varint</SelectItem>
                            <SelectItem value="fixed32">fixed32</SelectItem>
                            <SelectItem value="fixed64">fixed64</SelectItem>
                          </SelectContent>
                        </Select>
                      </div>
                      <Input
                        value={f.value}
                        aria-label={`${t("tcp.pbValue")} ${idx + 1}`}
                        onChange={(e) =>
                          setInterceptPbFields((prev) =>
                            prev.map((item, i) =>
                              i === idx ? { ...item, value: e.target.value } : item,
                            ),
                          )
                        }
                        className="col-span-7 h-8 font-mono text-xs"
                      />
                    </div>
                  ))}
                </div>
              )}

              {interceptEditMode === "hex" && (
                <textarea
                  aria-label={t("tcp.editModeHex")}
                  value={interceptHex}
                  onChange={(e) => setInterceptHex(e.target.value)}
                  rows={10}
                  spellCheck={false}
                  className="w-full flex-1 rounded-md border border-input bg-background p-3 font-mono text-xs text-foreground focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring"
                />
              )}

              {interceptEditMode === "utf8" && (
                <textarea
                  aria-label={t("tcp.editModeUtf8")}
                  value={interceptUtf8}
                  onChange={(e) => setInterceptUtf8(e.target.value)}
                  rows={10}
                  spellCheck={false}
                  className="w-full flex-1 rounded-md border border-input bg-background p-3 font-mono text-xs text-foreground focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring"
                />
              )}
            </div>
          )}
        </div>
      )}

      {/* 3. TCP / MQTT / gRPC REPEATER */}
      {subTab === "repeater" && (
        <div className="flex min-h-0 flex-1 flex-col">
          <div className="flex min-h-10 flex-wrap items-center justify-between gap-2 border-b border-border bg-[var(--chrome)]/50 px-3 py-1.5">
            <div className="flex flex-wrap items-center gap-2">
              <Button
                type="button"
                size="xs"
                variant="default"
                disabled={repSending}
                onClick={() => void handleRepeaterSend()}
                className="gap-1.5"
              >
                <Send className="h-3 w-3" aria-hidden="true" />
                <span>{repSending ? t("tcp.repeaterSending") : t("tcp.repeaterSend")}</span>
              </Button>

              <Input
                value={repHost}
                onChange={(e) => setRepHost(e.target.value)}
                aria-label={t("tcp.repeaterHost")}
                placeholder="127.0.0.1"
                className="h-7 w-44 font-mono text-xs"
              />
              <Input
                type="number"
                value={repPort}
                onChange={(e) => setRepPort(e.target.value)}
                aria-label={t("tcp.repeaterPort")}
                className="h-7 w-20 font-mono text-xs tabular-nums"
              />
              <label className="inline-flex h-7 cursor-pointer items-center gap-1.5 rounded-sm border border-border bg-[var(--chrome)] px-2 text-xs text-foreground">
                <Switch
                  checked={repTls}
                  onCheckedChange={setRepTls}
                  aria-label={t("tcp.repeaterTls")}
                />
                <span>{t("tcp.repeaterTls")}</span>
              </label>

              <div className="flex items-center gap-1">
                <Select value={repCodecSource} onValueChange={setRepCodecSource}>
                  <SelectTrigger
                    aria-label={t("tcp.codecRepeaterSource")}
                    className="h-7 min-w-[180px] max-w-[240px] text-xs"
                  >
                    <SelectValue />
                  </SelectTrigger>
                  <SelectContent>
                    <SelectItem value="default">
                      {t("tcp.codecRepeaterSource")}: Default
                    </SelectItem>
                    {listeners.map((l) => (
                      <SelectItem key={l.id} value={`listener:${l.id}`}>
                        {l.name} (:{l.listenPort} ·{" "}
                        {l.codec?.enabled && l.codecSummary
                          ? l.codecSummary
                          : t("tcp.codecNoneShort")}
                        )
                      </SelectItem>
                    ))}
                  </SelectContent>
                </Select>
                <label className="inline-flex h-7 cursor-pointer items-center gap-1.5 rounded-sm border border-border bg-[var(--chrome)] px-2 text-xs text-foreground">
                  <Switch
                    checked={repAutoEncrypt}
                    onCheckedChange={setRepAutoEncrypt}
                    aria-label={t("tcp.repeaterAutoEncrypt")}
                  />
                  <span>{t("tcp.repeaterAutoEncrypt")}</span>
                </label>
              </div>

              <Select
                value={repProtocol}
                onValueChange={(v) =>
                  setRepProtocol(v as "auto" | "raw" | "mqtt" | "grpc" | "protobuf")
                }
              >
                <SelectTrigger aria-label={t("tcp.protocolHint")} className="h-7 w-28 text-xs">
                  <SelectValue />
                </SelectTrigger>
                <SelectContent>
                  <SelectItem value="auto">Auto</SelectItem>
                  <SelectItem value="mqtt">MQTT</SelectItem>
                  <SelectItem value="grpc">gRPC</SelectItem>
                  <SelectItem value="protobuf">Protobuf</SelectItem>
                  <SelectItem value="raw">Raw TCP</SelectItem>
                </SelectContent>
              </Select>
            </div>

            <div className="inline-flex items-center rounded-md border border-border bg-[var(--chrome)] p-0.5">
              {(
                [
                  ["utf8", t("tcp.builderRawUtf8")],
                  ["hex", t("tcp.builderRawHex")],
                  ["mqtt", t("tcp.builderMqtt")],
                  ["protobuf", t("tcp.builderProtobuf")],
                ] as [BuilderMode, string][]
              ).map(([m, label]) => (
                <button
                  key={m}
                  type="button"
                  aria-pressed={builderMode === m}
                  onClick={() => setBuilderMode(m)}
                  className={cn(
                    "h-6 rounded-sm px-2 text-xs font-medium transition-colors cursor-pointer focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring",
                    builderMode === m
                      ? "bg-background text-foreground shadow-xs"
                      : "text-muted-foreground hover:text-foreground",
                  )}
                >
                  {label}
                </button>
              ))}
            </div>
          </div>

          <div className="min-h-0 flex-1">
            <ResizablePanelGroup direction="horizontal" className="h-full min-h-0">
              <ResizablePanel defaultSize={50} minSize={30}>
                <div className="h-full overflow-auto p-4">
                  {builderMode === "mqtt" && (
                    <div className="space-y-3">
                      <div className="inline-flex items-center rounded-md border border-border bg-[var(--chrome)] p-0.5">
                        {(["publish", "connect", "subscribe"] as MqttTemplateKind[]).map((k) => (
                          <button
                            key={k}
                            type="button"
                            aria-pressed={mqttTemplate === k}
                            onClick={() => setMqttTemplate(k)}
                            className={cn(
                              "h-6 rounded-sm px-2.5 font-mono text-xs font-medium uppercase transition-colors cursor-pointer focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring",
                              mqttTemplate === k
                                ? "bg-background text-foreground shadow-xs"
                                : "text-muted-foreground hover:text-foreground",
                            )}
                          >
                            {k}
                          </button>
                        ))}
                      </div>

                      {mqttTemplate === "connect" ? (
                        <div className="grid grid-cols-1 gap-3 sm:grid-cols-3">
                          <div className="space-y-1">
                            <label htmlFor="rep-mqtt-cid" className="block text-xs text-muted-foreground">
                              {t("tcp.mqttClientId")}
                            </label>
                            <Input
                              id="rep-mqtt-cid"
                              value={repMqttClientId}
                              onChange={(e) => setRepMqttClientId(e.target.value)}
                              className="h-8 font-mono text-xs"
                            />
                          </div>
                          <div className="space-y-1">
                            <label htmlFor="rep-mqtt-user" className="block text-xs text-muted-foreground">
                              {t("tcp.mqttUsername")}
                            </label>
                            <Input
                              id="rep-mqtt-user"
                              value={repMqttUser}
                              onChange={(e) => setRepMqttUser(e.target.value)}
                              className="h-8 font-mono text-xs"
                            />
                          </div>
                          <div className="space-y-1">
                            <label htmlFor="rep-mqtt-pass" className="block text-xs text-muted-foreground">
                              {t("tcp.mqttPassword")}
                            </label>
                            <Input
                              id="rep-mqtt-pass"
                              value={repMqttPass}
                              onChange={(e) => setRepMqttPass(e.target.value)}
                              className="h-8 font-mono text-xs"
                            />
                          </div>
                        </div>
                      ) : (
                        <>
                          <div className="grid grid-cols-12 gap-2.5">
                            <div
                              className={cn(
                                "space-y-1",
                                mqttTemplate === "publish" ? "col-span-6" : "col-span-9",
                              )}
                            >
                              <label htmlFor="rep-mqtt-topic" className="block text-xs text-muted-foreground">
                                {t("tcp.mqttTopic")}
                              </label>
                              <Input
                                id="rep-mqtt-topic"
                                value={repMqttTopic}
                                onChange={(e) => setRepMqttTopic(e.target.value)}
                                className="h-8 font-mono text-xs"
                              />
                            </div>
                            <div className="col-span-3 space-y-1">
                              <span className="block text-xs text-muted-foreground">
                                {t("tcp.mqttQos")}
                              </span>
                              <Select value={repMqttQos} onValueChange={setRepMqttQos}>
                                <SelectTrigger aria-label={t("tcp.mqttQos")} className="h-8 text-xs">
                                  <SelectValue />
                                </SelectTrigger>
                                <SelectContent>
                                  <SelectItem value="0">QoS 0</SelectItem>
                                  <SelectItem value="1">QoS 1</SelectItem>
                                  <SelectItem value="2">QoS 2</SelectItem>
                                </SelectContent>
                              </Select>
                            </div>
                            {mqttTemplate === "publish" && (
                              <div className="col-span-3 flex items-end pb-1">
                                <label className="inline-flex h-6 cursor-pointer items-center gap-1.5 text-xs text-foreground whitespace-nowrap">
                                  <Switch
                                    checked={repMqttRetain}
                                    onCheckedChange={setRepMqttRetain}
                                    aria-label={t("tcp.mqttRetain")}
                                  />
                                  <span>{t("tcp.mqttRetain")}</span>
                                </label>
                              </div>
                            )}
                          </div>

                          {mqttTemplate === "publish" && (
                            <div className="space-y-1">
                              <label htmlFor="rep-mqtt-payload" className="block text-xs text-muted-foreground">
                                {t("tcp.mqttPayload")}
                              </label>
                              <textarea
                                id="rep-mqtt-payload"
                                value={repMqttPayload}
                                onChange={(e) => setRepMqttPayload(e.target.value)}
                                rows={10}
                                spellCheck={false}
                                className="w-full rounded-md border border-input bg-background p-2.5 font-mono text-xs text-foreground focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring"
                              />
                            </div>
                          )}
                        </>
                      )}
                    </div>
                  )}

                  {builderMode === "protobuf" && (
                    <div className="space-y-3">
                      <div className="flex items-center justify-between gap-2">
                        <label className="inline-flex h-6 cursor-pointer items-center gap-2 text-xs text-foreground">
                          <Switch
                            checked={repPbGrpcWrap}
                            onCheckedChange={setRepPbGrpcWrap}
                            aria-label={t("tcp.pbGrpcWrap")}
                          />
                          <span>{t("tcp.pbGrpcWrap")}</span>
                        </label>
                        <Button
                          type="button"
                          size="xs"
                          variant="outline"
                          onClick={() =>
                            setRepPbFields((prev) => [
                              ...prev,
                              {
                                fieldNumber: prev.length + 1,
                                wireType: "length_delimited",
                                value: "",
                                valueEncoding: "utf8",
                              },
                            ])
                          }
                          className="gap-1"
                        >
                          <Plus className="h-3 w-3" />
                          <span>{t("tcp.pbAddField")}</span>
                        </Button>
                      </div>

                      <div className="space-y-2">
                        {repPbFields.map((f, idx) => (
                          <div key={idx} className="grid grid-cols-12 items-center gap-2">
                            <Input
                              type="number"
                              min={1}
                              value={f.fieldNumber}
                              aria-label={`${t("tcp.pbFieldNum")} ${idx + 1}`}
                              onChange={(e) => {
                                const n = Number.parseInt(e.target.value, 10) || 1;
                                setRepPbFields((prev) =>
                                  prev.map((item, i) =>
                                    i === idx ? { ...item, fieldNumber: n } : item,
                                  ),
                                );
                              }}
                              className="col-span-2 h-8 font-mono text-xs tabular-nums"
                            />
                            <div className="col-span-3">
                              <Select
                                value={f.wireType}
                                onValueChange={(v) =>
                                  setRepPbFields((prev) =>
                                    prev.map((item, i) =>
                                      i === idx
                                        ? {
                                            ...item,
                                            wireType: v as ProtobufFieldEditDto["wireType"],
                                          }
                                        : item,
                                    ),
                                  )
                                }
                              >
                                <SelectTrigger aria-label={t("tcp.pbWireType")} className="h-8 text-xs">
                                  <SelectValue />
                                </SelectTrigger>
                                <SelectContent>
                                  <SelectItem value="length_delimited">length_delimited</SelectItem>
                                  <SelectItem value="varint">varint</SelectItem>
                                  <SelectItem value="fixed32">fixed32</SelectItem>
                                  <SelectItem value="fixed64">fixed64</SelectItem>
                                </SelectContent>
                              </Select>
                            </div>
                            <Input
                              value={f.value}
                              aria-label={`${t("tcp.pbValue")} ${idx + 1}`}
                              onChange={(e) =>
                                setRepPbFields((prev) =>
                                  prev.map((item, i) =>
                                    i === idx ? { ...item, value: e.target.value } : item,
                                  ),
                                )
                              }
                              className="col-span-6 h-8 font-mono text-xs"
                            />
                            <Button
                              type="button"
                              size="icon-xs"
                              variant="ghost"
                              aria-label={t("common.remove")}
                              onClick={() =>
                                setRepPbFields((prev) => prev.filter((_, i) => i !== idx))
                              }
                            >
                              <Trash2 className="h-3.5 w-3.5" />
                            </Button>
                          </div>
                        ))}
                      </div>
                    </div>
                  )}

                  {builderMode === "hex" && (
                    <div className="flex h-full flex-col gap-1.5">
                      <label htmlFor="rep-raw-hex" className="text-xs font-medium text-muted-foreground">
                        {t("tcp.builderRawHex")}
                      </label>
                      <textarea
                        id="rep-raw-hex"
                        value={repRawHex}
                        onChange={(e) => setRepRawHex(e.target.value)}
                        rows={12}
                        spellCheck={false}
                        className="w-full flex-1 rounded-md border border-input bg-background p-3 font-mono text-xs text-foreground focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring"
                      />
                    </div>
                  )}

                  {builderMode === "utf8" && (
                    <div className="flex h-full flex-col gap-1.5">
                      <label htmlFor="rep-raw-utf8" className="text-xs font-medium text-muted-foreground">
                        {t("tcp.builderRawUtf8")}
                      </label>
                      <textarea
                        id="rep-raw-utf8"
                        value={repRawUtf8}
                        onChange={(e) => setRepRawUtf8(e.target.value)}
                        rows={12}
                        spellCheck={false}
                        className="w-full flex-1 rounded-md border border-input bg-background p-3 font-mono text-xs text-foreground focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring"
                      />
                    </div>
                  )}
                </div>
              </ResizablePanel>

              <ResizableHandle />

              <ResizablePanel defaultSize={50} minSize={30}>
                <div className="flex h-full min-h-0 flex-col bg-background">
                  <div className="flex h-9 shrink-0 items-center justify-between border-b border-border bg-[var(--chrome)] px-3">
                    <div className="flex items-center gap-2 text-xs">
                      <span className="font-semibold text-foreground">
                        {t("tcp.repeaterResponse")}
                      </span>
                      {repResponse && (
                        <span className="font-mono text-muted-foreground tabular-nums">
                          {repResponse.receivedBytes} B ({repResponse.elapsedMs} ms)
                        </span>
                      )}
                    </div>
                    <div className="inline-flex items-center rounded-md border border-border bg-muted p-0.5">
                      {(
                        [
                          ...(repResponse?.decryptedBase64
                            ? ([["decrypted", t("tcp.viewDecrypted")]] as [
                                InspectorMode,
                                string,
                              ][])
                            : []),
                          ["parsed", t("tcp.viewParsed")],
                          ["hex", t("tcp.viewHex")],
                          ["utf8", t("tcp.viewUtf8")],
                          ["euckr", t("tcp.viewEuckr")],
                        ] as [InspectorMode, string][]
                      ).map(([m, label]) => (
                        <button
                          key={m}
                          type="button"
                          aria-pressed={repRespView === m}
                          onClick={() => setRepRespView(m)}
                          className={cn(
                            "h-6 rounded-sm px-2 text-xs font-medium transition-colors cursor-pointer focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring",
                            repRespView === m
                              ? "bg-background text-foreground shadow-xs"
                              : "text-muted-foreground hover:text-foreground",
                          )}
                        >
                          {label}
                        </button>
                      ))}
                    </div>
                  </div>

                  <div className="min-h-0 flex-1 overflow-hidden">
                    {!repResponse ? (
                      <div className="flex h-full items-center justify-center px-6 text-center text-xs text-muted-foreground">
                        {t("tcp.repeaterEmpty")}
                      </div>
                    ) : repResponse.error ? (
                      <div className="p-4">
                        <div
                          role="alert"
                          className="rounded-md border border-[var(--err-border)] bg-[var(--err-bg)] px-3 py-2 font-mono text-xs text-[var(--err-fg)]"
                        >
                          {repResponse.error}
                        </div>
                      </div>
                    ) : (
                      <PacketInspectionPane
                        rawBase64={repResponse.responseBase64}
                        parsed={repResponse.parsed}
                        mode={repRespView}
                        decryptedBase64={repResponse.decryptedBase64}
                        decryptedParsed={repResponse.decryptedParsed}
                        decryptedAlgorithm={summarizeTcpCodec(codec) || "decrypted"}
                        decryptError={repResponse.decryptError}
                      />
                    )}
                  </div>
                </div>
              </ResizablePanel>
            </ResizablePanelGroup>
          </div>
        </div>
      )}

      {/* 4. LISTENERS */}
      {subTab === "listeners" && (
        <div className="flex min-h-0 flex-1 flex-col overflow-auto p-4">
          <div className="mx-auto flex w-full max-w-[1320px] flex-col gap-4">
            <section className="rounded-lg border border-border bg-card">
              <div
                className={cn(
                  "flex flex-wrap items-center justify-between gap-2 px-4 py-2.5",
                  listenerFormOpen && "border-b border-border",
                )}
              >
                <div className="flex flex-wrap items-center gap-1.5">
                  <span className="text-xs font-semibold text-foreground">{t("tcp.presets")}:</span>
                  {(
                    [
                      ["mqtt", "MQTT :18830"],
                      ["mqtts", "MQTTS TLS :18883"],
                      ["grpc", "gRPC TLS :50051"],
                      ["socks5", "SOCKS5 Auto-TLS :10808"],
                      ["custom", "Custom Length-Prefix"],
                    ] as [string, string][]
                  ).map(([id, label]) => (
                    <Button
                      key={id}
                      type="button"
                      size="xs"
                      variant="outline"
                      onClick={() => applyListenerPreset(id)}
                    >
                      {label}
                    </Button>
                  ))}
                </div>
                <Button
                  type="button"
                  size="xs"
                  variant={listenerFormOpen ? "ghost" : "default"}
                  onClick={() => setListenerFormOpen((v) => !v)}
                  className="gap-1"
                >
                  {listenerFormOpen ? (
                    <X className="h-3 w-3" aria-hidden="true" />
                  ) : (
                    <Plus className="h-3 w-3" aria-hidden="true" />
                  )}
                  <span>{listenerFormOpen ? t("common.cancel") : t("tcp.newListener")}</span>
                </Button>
              </div>

              {listenerFormOpen && (
                <div className="space-y-3 p-4">
                <div className="grid grid-cols-1 gap-2.5 md:grid-cols-12">
                  <div
                    className={cn(
                      "space-y-1",
                      lMode === "forward" ? "md:col-span-2" : "md:col-span-4",
                    )}
                  >
                    <label htmlFor="tcp-l-name" className="block text-xs text-muted-foreground">
                      {t("tcp.listenerName")}
                    </label>
                    <Input
                      id="tcp-l-name"
                      value={lName}
                      onChange={(e) => setLName(e.target.value)}
                      className="h-8 text-xs"
                    />
                  </div>
                  <div className="md:col-span-2 space-y-1">
                    <span className="block text-xs text-muted-foreground">
                      {t("tcp.listenerMode")}
                    </span>
                    <Select
                      value={lMode}
                      onValueChange={(v) => setLMode(v as "forward" | "socks5")}
                    >
                      <SelectTrigger aria-label={t("tcp.listenerMode")} className="h-8 text-xs">
                        <SelectValue />
                      </SelectTrigger>
                      <SelectContent>
                        <SelectItem value="forward">{t("tcp.modeForward")}</SelectItem>
                        <SelectItem value="socks5">{t("tcp.modeSocks5")}</SelectItem>
                      </SelectContent>
                    </Select>
                  </div>
                  <div className="md:col-span-2 space-y-1">
                    <label htmlFor="tcp-l-bind" className="block text-xs text-muted-foreground">
                      {t("tcp.bindHost")}
                    </label>
                    <Input
                      id="tcp-l-bind"
                      value={lBindHost}
                      onChange={(e) => setLBindHost(e.target.value)}
                      className="h-8 font-mono text-xs"
                    />
                  </div>
                  <div className="md:col-span-2 space-y-1">
                    <label htmlFor="tcp-l-port" className="block text-xs text-muted-foreground">
                      {t("tcp.listenPort")}
                    </label>
                    <Input
                      id="tcp-l-port"
                      type="number"
                      value={lListenPort}
                      onChange={(e) => setLListenPort(e.target.value)}
                      className="h-8 font-mono text-xs tabular-nums"
                    />
                  </div>
                  {lMode === "forward" && (
                    <>
                      <div className="md:col-span-2 space-y-1">
                        <label htmlFor="tcp-l-thost" className="block text-xs text-muted-foreground">
                          {t("tcp.targetHost")}
                        </label>
                        <Input
                          id="tcp-l-thost"
                          value={lTargetHost}
                          onChange={(e) => setLTargetHost(e.target.value)}
                          className="h-8 font-mono text-xs"
                        />
                      </div>
                      <div className="md:col-span-2 space-y-1">
                        <label htmlFor="tcp-l-tport" className="block text-xs text-muted-foreground">
                          {t("tcp.targetPort")}
                        </label>
                        <Input
                          id="tcp-l-tport"
                          type="number"
                          value={lTargetPort}
                          onChange={(e) => setLTargetPort(e.target.value)}
                          className="h-8 font-mono text-xs tabular-nums"
                        />
                      </div>
                    </>
                  )}
                </div>

                <div className="flex flex-wrap items-center justify-between gap-3 pt-1">
                  <div className="flex flex-wrap items-center gap-3">
                    <div className="w-32">
                      <Select
                        value={lProtocol}
                        onValueChange={(v) =>
                          setLProtocol(v as TcpListenerConfigDto["protocol"])
                        }
                      >
                        <SelectTrigger aria-label={t("tcp.protocolHint")} className="h-8 text-xs">
                          <SelectValue />
                        </SelectTrigger>
                        <SelectContent>
                          <SelectItem value="auto">Auto detect</SelectItem>
                          <SelectItem value="mqtt">MQTT</SelectItem>
                          <SelectItem value="grpc">gRPC</SelectItem>
                          <SelectItem value="protobuf">Protobuf</SelectItem>
                          <SelectItem value="raw">Raw TCP</SelectItem>
                        </SelectContent>
                      </Select>
                    </div>

                    <div className="w-36">
                      <Select
                        value={lFraming}
                        onValueChange={(v) => setLFraming(v as TcpListenerConfigDto["framing"])}
                      >
                        <SelectTrigger aria-label={t("tcp.framingMode")} className="h-8 text-xs">
                          <SelectValue />
                        </SelectTrigger>
                        <SelectContent>
                          <SelectItem value="auto">Framing: Auto</SelectItem>
                          <SelectItem value="chunk">Chunk (Raw)</SelectItem>
                          <SelectItem value="mqtt">MQTT VLQ</SelectItem>
                          <SelectItem value="grpc">gRPC 5-byte</SelectItem>
                          <SelectItem value="line">Line (LF/CRLF)</SelectItem>
                          <SelectItem value="len2_be">2B Length (BE)</SelectItem>
                          <SelectItem value="len4_be">4B Length (BE)</SelectItem>
                          <SelectItem value="len2_le">2B Length (LE)</SelectItem>
                          <SelectItem value="len4_le">4B Length (LE)</SelectItem>
                        </SelectContent>
                      </Select>
                    </div>

                    <label className="inline-flex h-6 cursor-pointer items-center gap-2 text-xs text-foreground">
                      <Switch
                        checked={lClientTls}
                        onCheckedChange={setLClientTls}
                        aria-label={t("tcp.clientTls")}
                      />
                      <span>{t("tcp.clientTls")}</span>
                    </label>

                    <label className="inline-flex h-6 cursor-pointer items-center gap-2 text-xs text-foreground">
                      <Switch
                        checked={lUpstreamTls}
                        onCheckedChange={setLUpstreamTls}
                        aria-label={t("tcp.upstreamTls")}
                      />
                      <span>{t("tcp.upstreamTls")}</span>
                    </label>

                    <Button
                      type="button"
                      size="xs"
                      variant="outline"
                      onClick={() =>
                        setCodecModal({
                          mode: "newListener",
                          listenerId: null,
                          titleContext: `${lName || "New listener"} :${lListenPort}`,
                          initialCodec: lCodec,
                        })
                      }
                      className={cn(
                        "gap-1.5",
                        lCodec.enabled &&
                          "border-foreground/35 bg-secondary text-foreground",
                      )}
                    >
                      <KeyRound className="h-3 w-3" />
                      <span>
                        {lCodec.enabled
                          ? summarizeTcpCodec(lCodec) || t("tcp.codecConfigure")
                          : `${t("tcp.codecConfigure")} (${t("tcp.codecPlain")})`}
                      </span>
                    </Button>
                  </div>

                  <Button
                    type="button"
                    size="sm"
                    variant="default"
                    disabled={addingListener}
                    onClick={() => void handleAddListener()}
                    className="gap-1.5"
                  >
                    <Plus className="h-3.5 w-3.5" />
                    <span>{t("tcp.addListener")}</span>
                  </Button>
                </div>
              </div>
              )}
            </section>

            <section className="overflow-hidden rounded-lg border border-border bg-card">
              {listeners.length === 0 ? (
                <div className="px-4 py-8 text-center text-xs text-muted-foreground">
                  {t("tcp.noListeners")}
                </div>
              ) : (
                <div className="overflow-x-auto">
                  <table className="rs-grid w-full text-left text-xs">
                    <thead>
                      <tr>
                        <th className="w-12 px-2 py-1.5 text-center">{t("tcp.colActive")}</th>
                        <th className="min-w-[120px] whitespace-nowrap px-2 py-1.5">{t("tcp.listenerName")}</th>
                        <th className="w-20 px-2 py-1.5">{t("tcp.colMode")}</th>
                        <th className="w-32 px-2 py-1.5">{t("tcp.colListen")}</th>
                        <th className="w-36 px-2 py-1.5">{t("tcp.colTarget")}</th>
                        <th className="w-20 px-2 py-1.5">{t("tcp.colTls")}</th>
                        <th className="w-28 px-2 py-1.5">{t("tcp.colFraming")}</th>
                        <th className="w-36 px-2 py-1.5">{t("tcp.codecCol")}</th>
                        <th className="w-24 whitespace-nowrap px-2 py-1.5 text-right">{t("tcp.colStats")}</th>
                        <th className="w-16 whitespace-nowrap px-2 py-1.5 text-right">{t("common.actions")}</th>
                      </tr>
                    </thead>
                    <tbody>
                      {listeners.map((l) => {
                        const codecLabel =
                          l.codec?.enabled && l.codecSummary
                            ? l.codecSummary
                            : t("tcp.codecConfigure");
                        const listenAddr = `${l.bindHost}:${l.listenPort}`;
                        const targetAddr =
                          l.mode === "socks5"
                            ? "(dynamic)"
                            : `${l.targetHost}:${l.targetPort}`;
                        const framingText = `${l.protocol} / ${l.framing}`;
                        return (
                          <tr key={l.id}>
                            <td className="px-2 text-center">
                              <div className="inline-flex h-6 items-center justify-center">
                                <Switch
                                  checked={l.running}
                                  onCheckedChange={(v) => void handleToggleListener(l.id, v)}
                                  aria-label={`Toggle ${l.name}`}
                                />
                              </div>
                            </td>
                            <td
                              className="max-w-[180px] truncate whitespace-nowrap px-2 font-medium text-foreground"
                              title={l.name}
                            >
                              {l.name}
                            </td>
                            <td className="whitespace-nowrap px-2 font-mono text-muted-foreground">
                              {l.mode === "socks5" ? "SOCKS5" : "Forward"}
                            </td>
                            <td
                              className="max-w-[140px] truncate whitespace-nowrap px-2 font-mono text-foreground tabular-nums"
                              title={listenAddr}
                            >
                              {listenAddr}
                            </td>
                            <td
                              className="max-w-[160px] truncate whitespace-nowrap px-2 font-mono text-muted-foreground tabular-nums"
                              title={targetAddr}
                            >
                              {targetAddr}
                            </td>
                            <td className="whitespace-nowrap px-2 font-mono text-xs">
                              {l.clientTls || l.upstreamTls ? (
                                <span className="inline-flex items-center gap-1 text-foreground">
                                  <Lock className="h-3 w-3 shrink-0 text-muted-foreground" aria-hidden="true" />
                                  <span>
                                    {l.clientTls && l.upstreamTls
                                      ? "MITM"
                                      : l.clientTls
                                        ? "Client"
                                        : "Upstream"}
                                  </span>
                                </span>
                              ) : (
                                <span className="text-muted-foreground">Plain</span>
                              )}
                            </td>
                            <td
                              className="max-w-[120px] truncate whitespace-nowrap px-2 font-mono text-muted-foreground"
                              title={framingText}
                            >
                              {framingText}
                            </td>
                            <td className="px-2">
                              <Button
                                type="button"
                                size="xs"
                                variant="outline"
                                title={codecLabel}
                                onClick={() => openListenerCodecModal(l)}
                                className={cn(
                                  "h-6 max-w-[148px] gap-1.5 px-2 font-mono text-xs",
                                  l.codec?.enabled &&
                                    "border-foreground/35 bg-secondary text-foreground",
                                )}
                              >
                                <KeyRound className="h-3 w-3 shrink-0" aria-hidden="true" />
                                <span className="truncate" title={codecLabel}>
                                  {codecLabel}
                                </span>
                              </Button>
                            </td>
                            <td className="whitespace-nowrap px-2 text-right font-mono tabular-nums text-foreground">
                              {l.activeConnections} / {l.totalPackets}
                            </td>
                            <td className="whitespace-nowrap px-2 text-right">
                              <Button
                                type="button"
                                size="icon-xs"
                                variant="ghost"
                                aria-label={`Delete ${l.name}`}
                                onClick={() => setListenerToDelete(l)}
                              >
                                <Trash2 className="h-3.5 w-3.5" aria-hidden="true" />
                              </Button>
                            </td>
                          </tr>
                        );
                      })}
                    </tbody>
                  </table>
                </div>
              )}
            </section>
          </div>
        </div>
      )}

      {codecModal && (
        <TcpCodecModal
          open={Boolean(codecModal)}
          onOpenChange={(nextOpen) => {
            if (!nextOpen) setCodecModal(null);
          }}
          titleContext={codecModal.titleContext}
          listenerId={codecModal.listenerId}
          initialCodec={codecModal.initialCodec}
          initialSamplePacketId={codecModal.samplePacketId}
          initialConnectionId={codecModal.connectionId}
          packets={packets}
          profiles={profiles}
          onProfilesChange={onProfilesChange}
          onSaved={handleModalSaveCodec}
          onPacketsUpdated={onPacketsChange}
        />
      )}

      <ConfirmDialog
        open={clearHistoryConfirmOpen}
        onOpenChange={setClearHistoryConfirmOpen}
        title={t("confirm.clearHistoryTitle", { count: packets.length })}
        description={t("confirm.clearHistoryDesc")}
        confirmLabel={t("tcp.clearHistory")}
        onConfirm={() => {
          void backend.tcpHistoryClear();
          setSelectedPacketId(null);
          onPacketsCleared();
        }}
      />

      <ConfirmDialog
        open={listenerToDelete !== null}
        onOpenChange={(open) => {
          if (!open) setListenerToDelete(null);
        }}
        title={t("confirm.deleteListenerTitle", {
          name: listenerToDelete?.name ?? "",
        })}
        description={t("confirm.deleteListenerDesc")}
        confirmLabel={t("common.delete")}
        onConfirm={async () => {
          if (!listenerToDelete) return;
          await handleDeleteListener(listenerToDelete.id);
        }}
      />
    </div>
  );
}
