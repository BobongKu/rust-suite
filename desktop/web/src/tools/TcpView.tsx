import * as React from "react";
import {
  Check,
  Copy,
  Download,
  KeyRound,
  Loader2,
  Lock,
  Network,
  Plus,
  Radio,
  Repeat2,
  RotateCcw,
  Trash2,
} from "lucide-react";
import { DirectionBadge, formatProtocolLabel, PacketInspectionPane, ProtocolBadge, type InspectorMode } from "@/components/workbench/PacketInspectionPane";
import { cn } from "@/lib/utils";
import { useI18n } from "@/lib/i18n";
import { backend } from "@/bridge/client";
import type {
  ProtobufFieldDto,
  ProtobufFieldEditDto,
  TcpCodecConfigDto,
  TcpCodecProfileDto,
  TcpListenerConfigDto,
  TcpListenerDto,
  TcpPacketDto,
  TcpRepeaterResponseDto,
  TcpStatusDto,
  TunStatusDto,
} from "@/bridge/types";
import { createDefaultTcpCodec, summarizeTcpCodec } from "@/lib/tcpCodecHelpers";
import { TcpCodecModal } from "@/tools/TcpCodecModal";
import { TunInstallFlowDialogs } from "@/components/workbench/CaptureControl";
import { TransportListenerWorkspace } from "@/components/workbench/TransportListenerWorkspace";
import { hexStringToBytes, RepeaterDestination, RepeaterModes, RepeaterProtobufEditor, RepeaterRawEditor, TransportRepeater } from "@/components/workbench/TransportRepeater";
import { TransportWorkbench, type TransportTab } from "@/components/workbench/TransportTabs";
import { bytesToBase64, formatPlainHex } from "@/lib/packetDisplay";
import { isMobileTcpPacket } from "@/lib/mobileTraffic";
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
import { HistoryInspectorModes, TransportHistoryEmpty, TransportHistorySplit, TransportHistoryToolbar, type DirectionFilter } from "@/components/workbench/TransportHistory";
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
  codec: TcpCodecConfigDto;
  profiles: TcpCodecProfileDto[];
  onStatusChange: (next: TcpStatusDto) => void;
  onListenersChange: React.Dispatch<React.SetStateAction<TcpListenerDto[]>>;
  onPacketsChange: (next: TcpPacketDto[]) => void;
  onPacketsCleared: () => void;
  onCodecChange: (next: TcpCodecConfigDto) => void;
  onProfilesChange: (next: TcpCodecProfileDto[]) => void;
  certificateTrusted?: boolean;
  tunStatus?: TunStatusDto;
  onTunStatusChange?: (next: TunStatusDto) => void;
  onNotifyError?: (message: string) => void;
  trackedPids?: ReadonlySet<number> | null;
  mobileOnly?: boolean;
  hostOnly?: boolean;
  jumpRequest?: { packetId?: number; nonce: number } | null;
}

type ProtocolFilter = string;
type DirFilter = DirectionFilter;
type BuilderMode = "utf8" | "hex" | "mqtt" | "protobuf";
type MqttTemplateKind = "publish" | "connect" | "subscribe";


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

export function TcpView({
  status,
  listeners,
  packets,
  codec,
  profiles,
  onStatusChange,
  onListenersChange,
  onPacketsChange,
  onPacketsCleared,
  onCodecChange,
  onProfilesChange,
  certificateTrusted,
  tunStatus,
  onTunStatusChange,
  onNotifyError,
  trackedPids,
  mobileOnly = false,
  hostOnly = false,
  jumpRequest = null,
}: TcpViewProps) {
  const { t } = useI18n();
  const [tunBusy, setTunBusy] = React.useState(false);
  const [tunInstallOpen, setTunInstallOpen] = React.useState(false);
  const [demoBusy, setDemoBusy] = React.useState(false);
  const [subTab, setSubTab] = React.useState<TransportTab>("history");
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

  const tunRunning = Boolean(tunStatus?.running);
  const tunInstalled = Boolean(tunStatus?.installed);

  const handleTunPrimaryAction = React.useCallback(async () => {
    if (!tunStatus) return;
    if (!tunStatus.installed) {
      setTunInstallOpen(true);
      return;
    }
    if (tunBusy) return;
    setTunBusy(true);
    setLocalError(null);
    try {
      const next = tunStatus.running ? await backend.tunStop() : await backend.tunStart();
      onTunStatusChange?.(next);
    } catch (err) {
      const msg = err instanceof Error ? err.message : String(err);
      setLocalError(msg);
      onNotifyError?.(msg);
    } finally {
      setTunBusy(false);
    }
  }, [tunStatus, tunBusy, onTunStatusChange, onNotifyError]);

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
  React.useEffect(() => {
    if (!jumpRequest) return;
    setSubTab("history");
    if (jumpRequest.packetId != null) {
      setSelectedPacketId(jumpRequest.packetId);
    }
  }, [jumpRequest?.nonce]);
  const [inspectorMode, setInspectorMode] = React.useState<InspectorMode>("parsed");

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
      if (mobileOnly && !isMobileTcpPacket(p)) return false;
      if (trackedPids) {
        if (p.clientPid == null || !trackedPids.has(p.clientPid)) return false;
        if (hostOnly && isMobileTcpPacket(p)) return false;
        if (mobileOnly && !isMobileTcpPacket(p)) return false;
      }
      if (protoFilter !== "all" && p.protocol !== protoFilter) return false;
      if (dirFilter !== "all" && p.direction !== dirFilter) return false;
      if (!q) return true;
      return `${p.clientProcess ?? ""} ${p.clientPid ?? ""} ${p.target} ${p.listenerName} ${p.protocol} ${p.parsed.meta?.displayName ?? ""} ${p.parsed.meta?.signature ?? ""} ${p.summary} ${p.textPreview} ${p.decryptedParsed?.textUtf8 ?? ""} ${p.notes}`
        .toLowerCase()
        .includes(q);
    });
  }, [packets, search, protoFilter, dirFilter, trackedPids, mobileOnly, hostOnly]);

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
      const res = await backend.tcpCodecSave(nextCodec, listenerId, redecryptHistory);
      if (res.listener) {
        const updatedListener = res.listener;
        onListenersChange((prev) =>
          prev.map((l) => (l.id === updatedListener.id ? updatedListener : l)),
        );
      } else {
        onCodecChange(res.config);
      }
      onPacketsChange(res.packets);
    },
    [codecModal?.mode, onListenersChange, onCodecChange, onPacketsChange],
  );

  const handleSendToRepeater = React.useCallback(
    (pkt: TcpPacketDto) => {
      const rawTarget = pkt.target.trim();
      const lastColon = rawTarget.lastIndexOf(":");
      let hostPart = rawTarget;
      let portPart = "";
      if (lastColon > 0 && /^\d+$/.test(rawTarget.slice(lastColon + 1))) {
        hostPart = rawTarget.slice(0, lastColon);
        portPart = rawTarget.slice(lastColon + 1);
      }
      if (hostPart.startsWith("[") && hostPart.endsWith("]")) {
        hostPart = hostPart.slice(1, -1);
      }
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
      } else {
        setRepRespView((prev) => (prev === "decrypted" ? "parsed" : prev));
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
      onListenersChange((prev) =>
        prev.some((l) => l.id === created.id)
          ? prev.map((l) => (l.id === created.id ? created : l))
          : [...prev, created],
      );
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
    onListenersChange,
    onStatusChange,
    reportError,
  ]);

  const handleToggleListener = React.useCallback(
    async (id: number, running: boolean) => {
      setLocalError(null);
      try {
        const updated = await backend.tcpListenerToggle(id, running);
        onListenersChange((prev) => prev.map((l) => (l.id === id ? updated : l)));
        const st = await backend.tcpStatus();
        onStatusChange(st);
      } catch (err) {
        reportError(err);
      }
    },
    [onListenersChange, onStatusChange, reportError],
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

  const repActiveCodec = React.useMemo(() => {
    if (repCodecSource.startsWith("listener:")) {
      const listenerId = Number.parseInt(repCodecSource.slice(9), 10);
      const matched = listeners.find((l) => l.id === listenerId);
      if (matched?.codec.enabled) return matched.codec;
    }
    return codec;
  }, [repCodecSource, listeners, codec]);

  return (
    <TransportWorkbench
      protocol="tcp"
      active={subTab}
      onSelect={setSubTab}
      count={packets.length}
      running={status.runningListeners}
      total={listeners.length}
      tunStatus={tunStatus}
      tunBusy={tunBusy}
      onTunAction={handleTunPrimaryAction}
      error={localError}
      onDismissError={() => setLocalError(null)}
    >
      {/* 1. STREAM HISTORY */}
      {subTab === "history" && (
        <div className="flex min-h-0 flex-1 flex-col">
          {packets.length > 0 && (
            <TransportHistoryToolbar
              search={search} onSearch={setSearch} placeholder={t("tcp.searchPlaceholder")}
              filter={protoFilter} onFilter={setProtoFilter} filterLabel={t("tcp.colProtocol")}
              filters={[
                ["all", `${t("common.all")} (${packets.length})`],
                ...detectedProtocolFilters.map(([id, count]): [string, string] => [id, `${formatProtocolLabel(id)} (${count})`]),
              ]}
              direction={dirFilter} onDirection={setDirFilter} clearDisabled={!packets.length}
              onClear={() => setClearHistoryConfirmOpen(true)}
            />
          )}

          <div className="min-h-0 flex-1">
            {packets.length === 0 ? (
              <TransportHistoryEmpty onOpen={setSubTab} onDemo={handleSendDemoPacket} demoBusy={demoBusy}>
                  {!tunRunning ? (
                    tunStatus && !tunStatus.supported ? (
                      <>
                        <div className="space-y-2">
                          <div className="inline-flex h-9 w-9 items-center justify-center rounded-md border border-border bg-[var(--chrome)] text-foreground">
                            <Network className="h-4 w-4" aria-hidden="true" />
                          </div>
                          <h2 className="text-sm font-semibold tracking-tight text-foreground">
                            {t("tun.unsupportedHint")}
                          </h2>
                          <p className="break-keep text-xs leading-relaxed text-muted-foreground">
                            {status.runningListeners > 0
                              ? t("tcp.listenersRunning", {
                                  running: status.runningListeners,
                                  total: listeners.length,
                                })
                              : t("tcp.noListeners")}
                          </p>
                        </div>

                        <div className="flex flex-wrap items-center gap-2">
                          <Button
                            type="button"
                            size="sm"
                            onClick={() => {
                              setLMode("forward");
                              setListenerFormOpen(true);
                              setSubTab("listeners");
                            }}
                            className="gap-1.5"
                          >
                            <Plus className="h-3.5 w-3.5" aria-hidden="true" />
                            <span>{t("tcp.modeForward")}</span>
                          </Button>
                          <Button
                            type="button"
                            size="sm"
                            variant="outline"
                            onClick={() => {
                              setLMode("socks5");
                              setListenerFormOpen(true);
                              setSubTab("listeners");
                            }}
                            className="gap-1.5"
                          >
                            <Network className="h-3.5 w-3.5" aria-hidden="true" />
                            <span>{t("tcp.modeSocks5")}</span>
                          </Button>
                        </div>
                      </>
                    ) : (
                      <>
                        <div className="space-y-2">
                          <div className="inline-flex h-9 w-9 items-center justify-center rounded-md border border-border bg-[var(--chrome)] text-foreground">
                            <Network className="h-4 w-4" aria-hidden="true" />
                          </div>
                          <h2 className="text-sm font-semibold tracking-tight text-foreground">
                            {tunInstalled ? t("tcp.tunRequiredTitle") : t("tcp.tunInstallTitle")}
                          </h2>
                          <p className="break-keep text-xs leading-relaxed text-muted-foreground">
                            {t("tcp.tunRequiredDesc")}
                          </p>
                        </div>

                        <div className="flex flex-wrap items-center gap-2">
                          <Button
                            type="button"
                            size="sm"
                            disabled={tunBusy}
                            onClick={() => void handleTunPrimaryAction()}
                            className="gap-1.5"
                          >
                            {tunBusy ? (
                              <Loader2 className="h-3.5 w-3.5 animate-spin" aria-hidden="true" />
                            ) : tunInstalled ? (
                              <Radio className="h-3.5 w-3.5" aria-hidden="true" />
                            ) : (
                              <Download className="h-3.5 w-3.5" aria-hidden="true" />
                            )}
                            <span>
                              {tunInstalled
                                ? tunBusy
                                  ? t("tcp.tunEnablingBtn")
                                  : t("tcp.tunEnableBtn")
                                : t("tcp.tunInstallBtn")}
                            </span>
                          </Button>
                        </div>
                      </>
                    )
                  ) : (
                    <div className="space-y-2">
                      <div className="inline-flex items-center gap-2 rounded-full border border-[var(--ok-border)] bg-[var(--ok-bg)] px-2.5 py-1 text-xs font-medium text-[var(--ok-fg)]">
                        <span className="h-1.5 w-1.5 rounded-full bg-[var(--ok-fg)]" aria-hidden="true" />
                        <span>
                          {t("tcp.tunActiveTitle", {
                            iface: tunStatus?.interfaceName ?? "utun",
                          })}
                        </span>
                      </div>
                      <p className="break-keep text-xs leading-relaxed text-muted-foreground">
                        {t("tcp.tunActiveDesc")}
                      </p>
                    </div>
                  )}

              </TransportHistoryEmpty>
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
              <TransportHistorySplit table={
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
              }>
                  {selectedPacket ? (
                    <div className="flex h-full min-h-0 flex-col bg-background">
                      <div className="rs-toolbar justify-between">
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

                          <HistoryInspectorModes
                            value={inspectorMode} onChange={setInspectorMode}
                            streamCount={selectedStreamPackets.length}
                            decrypted={Boolean(selectedPacket.decryptedBase64 || selectedPacket.decryptError)}
                          />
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
              </TransportHistorySplit>
            )}
          </div>
        </div>
      )}

      {/* 2. TCP / MQTT / gRPC REPEATER */}
      {subTab === "repeater" && (
        <TransportRepeater
          target={
            <>
              <RepeaterDestination
                host={repHost} port={repPort} onHostChange={setRepHost} onPortChange={setRepPort}
                sending={repSending} onSend={() => void handleRepeaterSend()}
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
                <label className="inline-flex h-7 shrink-0 cursor-pointer items-center gap-1.5 whitespace-nowrap rounded-sm border border-border bg-[var(--chrome)] px-2 text-xs text-foreground">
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
            </>
          }
          builders={
            <RepeaterModes<BuilderMode> builder label={t("tcp.tabRepeater")} value={builderMode} onChange={setBuilderMode}
              options={[
                ["utf8", t("tcp.builderRawUtf8")], ["hex", t("tcp.builderRawHex")],
                ["mqtt", t("tcp.builderMqtt")], ["protobuf", t("tcp.builderProtobuf")],
              ]}
            />
          }
          editor={
            <>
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
                          className="h-7 font-mono text-xs"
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
                          className="h-7 font-mono text-xs"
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
                          className="h-7 font-mono text-xs"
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
                            className="h-7 font-mono text-xs"
                          />
                        </div>
                        <div className="col-span-3 space-y-1">
                          <span className="block text-xs text-muted-foreground">
                            {t("tcp.mqttQos")}
                          </span>
                          <Select value={repMqttQos} onValueChange={setRepMqttQos}>
                            <SelectTrigger aria-label={t("tcp.mqttQos")} className="h-7 text-xs">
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
                <RepeaterProtobufEditor fields={repPbFields} setFields={setRepPbFields} framing={
                  <label className="inline-flex h-6 cursor-pointer items-center gap-2 text-xs text-foreground">
                    <Switch checked={repPbGrpcWrap} onCheckedChange={setRepPbGrpcWrap} aria-label={t("tcp.pbGrpcWrap")} />
                    <span>{t("tcp.pbGrpcWrap")}</span>
                  </label>
                } />
              )}
              {(builderMode === "hex" || builderMode === "utf8") && (
                <RepeaterRawEditor
                  id={`rep-raw-${builderMode}`}
                  label={t(builderMode === "hex" ? "tcp.builderRawHex" : "tcp.builderRawUtf8")}
                  value={builderMode === "hex" ? repRawHex : repRawUtf8}
                  onChange={builderMode === "hex" ? setRepRawHex : setRepRawUtf8}
                />
              )}
            </>
          }
          responseSummary={repResponse && `${repResponse.receivedBytes} B (${repResponse.elapsedMs} ms)`}
          responseModes={
            <RepeaterModes<InspectorMode> label={t("tcp.repeaterResponse")} value={repRespView} onChange={setRepRespView}
              options={[
                ...(repResponse?.decryptedBase64 ? [["decrypted", t("tcp.viewDecrypted")] as const] : []),
                ["parsed", t("tcp.viewParsed")], ["hex", t("tcp.viewHex")],
                ["utf8", t("tcp.viewUtf8")], ["euckr", t("tcp.viewEuckr")],
              ]}
            />
          }
          emptyMessage={!repResponse ? t("tcp.repeaterEmpty") : undefined}
          error={repResponse?.error}
        >
          {repResponse && (
            <PacketInspectionPane
              rawBase64={repResponse.responseBase64}
              parsed={repResponse.parsed}
              mode={repRespView}
              decryptedBase64={repResponse.decryptedBase64}
              decryptedParsed={repResponse.decryptedParsed}
              decryptedAlgorithm={summarizeTcpCodec(repActiveCodec) || "decrypted"}
              decryptError={repResponse.decryptError}
            />
          )}
        </TransportRepeater>
      )}

      {/* 3. LISTENERS */}
      {subTab === "listeners" && (
        <TransportListenerWorkspace
          presets={[
            ["mqtt", "MQTT :18830"],
            ["mqtts", "MQTTS TLS :18883"],
            ["grpc", "gRPC TLS :50051"],
            ["socks5", "SOCKS5 Auto-TLS :10808"],
            ["custom", "Custom Length-Prefix"],
          ]}
          onPreset={applyListenerPreset}
          open={listenerFormOpen}
          onOpenChange={setListenerFormOpen}
          fields={
            <>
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
                  className="h-7 text-xs"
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
                  <SelectTrigger aria-label={t("tcp.listenerMode")} className="h-7 text-xs">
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
                  className="h-7 font-mono text-xs"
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
                  className="h-7 font-mono text-xs tabular-nums"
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
                      className="h-7 font-mono text-xs"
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
                      className="h-7 font-mono text-xs tabular-nums"
                    />
                  </div>
                </>
              )}
            </>
          }
          options={
            <>
              <div className="w-32">
                <Select
                  value={lProtocol}
                  onValueChange={(v) =>
                    setLProtocol(v as TcpListenerConfigDto["protocol"])
                  }
                >
                  <SelectTrigger aria-label={t("tcp.protocolHint")} className="h-7 text-xs">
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
                  <SelectTrigger aria-label={t("tcp.framingMode")} className="h-7 text-xs">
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
            </>
          }
          adding={addingListener}
          onAdd={handleAddListener}
          emptyMessage={t("tcp.noListeners")}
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
            </>
          )}
        </TransportListenerWorkspace>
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
      <TunInstallFlowDialogs
        certificateTrusted={certificateTrusted}
        tunStatus={tunStatus}
        installOpen={tunInstallOpen}
        onInstallOpenChange={setTunInstallOpen}
        onTunStatusChange={onTunStatusChange}
        onNotifyError={onNotifyError}
      />
    </TransportWorkbench>
  );
}
