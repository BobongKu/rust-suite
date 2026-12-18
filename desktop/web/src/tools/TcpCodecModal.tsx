import * as React from "react";
import {
  AlertTriangle,
  ArrowDown,
  ArrowUp,
  Bookmark,
  Check,
  Code2,
  Copy,
  KeyRound,
  Layers,
  Plus,
  RefreshCw,
  ShieldCheck,
  Sliders,
  Trash2,
} from "lucide-react";
import { backend } from "@/bridge/client";
import type {
  TcpByteSpanDto,
  TcpCodecConfigDto,
  TcpCodecDecryptResultDto,
  TcpCodecDirectionPipelineDto,
  TcpCodecProfileDto,
  TcpCodecStageDto,
  TcpCodecStageKind,
  TcpConnectionKeysDto,
  TcpDynamicKeyRuleDto,
  TcpKeyValueDto,
  TcpPacketDto,
} from "@/bridge/types";
import { Button } from "@/components/ui/button";
import { Dialog, DialogContent, DialogDescription, DialogTitle } from "@/components/ui/dialog";
import { Input } from "@/components/ui/input";
import {
  Select,
  SelectContent,
  SelectItem,
  SelectTrigger,
  SelectValue,
} from "@/components/ui/select";
import { Switch } from "@/components/ui/switch";
import { useI18n } from "@/lib/i18n";
import {
  computeKeyByteLength,
  createDefaultDynamicKeyRule,
  createDefaultStage,
  createDefaultTcpCodec,
  stageSupportsStreamScope,
  stageUsesIv,
  stageUsesKey,
  stageUsesPadding,
  TCP_CODEC_PRESETS,
} from "@/lib/tcpCodecHelpers";
import { cn } from "@/lib/utils";

type ModalTab = "pipeline" | "framing" | "scope" | "script";
type DirFocus = "c2s" | "s2c";

export interface TcpCodecModalProps {
  open: boolean;
  onOpenChange: (open: boolean) => void;
  titleContext: string;
  listenerId: number | null;
  initialCodec: TcpCodecConfigDto;
  initialSamplePacketId?: number | null;
  initialConnectionId?: number | null;
  packets: TcpPacketDto[];
  profiles: TcpCodecProfileDto[];
  onProfilesChange: (profiles: TcpCodecProfileDto[]) => void;
  onSaved: (
    codec: TcpCodecConfigDto,
    listenerId: number | null,
    redecryptHistory: boolean,
  ) => Promise<void> | void;
  onPacketsUpdated?: (packets: TcpPacketDto[]) => void;
}

function base64ToBytes(b64: string): Uint8Array {
  try {
    const bin = atob(b64.trim());
    const out = new Uint8Array(bin.length);
    for (let i = 0; i < bin.length; i += 1) out[i] = bin.charCodeAt(i);
    return out;
  } catch {
    return new Uint8Array(0);
  }
}

function bytesToBase64(bytes: Uint8Array): string {
  let bin = "";
  for (let i = 0; i < bytes.length; i += 1) bin += String.fromCharCode(bytes[i]);
  return btoa(bin);
}

function hexToBytes(hex: string): Uint8Array | null {
  const cleaned = hex.replace(/[^0-9a-fA-F]/g, "");
  if (!cleaned || cleaned.length % 2 !== 0) return null;
  const out = new Uint8Array(cleaned.length / 2);
  for (let i = 0; i < out.length; i += 1) {
    out[i] = Number.parseInt(cleaned.slice(i * 2, i * 2 + 2), 16);
  }
  return out;
}

function formatHexDump(b64: string): string {
  const bytes = base64ToBytes(b64);
  if (bytes.length === 0) return "(empty)";
  const lines: string[] = [];
  for (let off = 0; off < bytes.length; off += 16) {
    const slice = bytes.slice(off, off + 16);
    const hexLeft: string[] = [];
    const hexRight: string[] = [];
    let ascii = "";
    for (let i = 0; i < 16; i += 1) {
      if (i < slice.length) {
        const b = slice[i];
        const h = b.toString(16).padStart(2, "0");
        if (i < 8) hexLeft.push(h);
        else hexRight.push(h);
        ascii += b >= 0x20 && b <= 0x7e ? String.fromCharCode(b) : ".";
      } else {
        if (i < 8) hexLeft.push("  ");
        else hexRight.push("  ");
      }
    }
    lines.push(
      `${off.toString(16).padStart(8, "0")}  ${hexLeft.join(" ")}  ${hexRight.join(" ")}  |${ascii}|`,
    );
  }
  return lines.join("\n");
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

function spanStyleClass(kind: TcpByteSpanDto["kind"]): string {
  switch (kind) {
    case "length":
      return "border-[var(--ok-border)] bg-[var(--ok-bg)] text-[var(--ok-fg)]";
    case "iv":
      return "border-[var(--info-border)] bg-[var(--info-bg)] text-[var(--info-fg)]";
    case "tag":
    case "checksum":
      return "border-[var(--warn-border)] bg-[var(--warn-bg)] text-[var(--warn-fg)]";
    case "ciphertext":
      return "border-[var(--selection-border)] bg-[var(--selection-bg)] text-[var(--selection-fg)]";
    default:
      return "border-border bg-secondary text-secondary-foreground";
  }
}

function ByteMapPreview({
  rawBase64,
  spans,
}: {
  rawBase64: string;
  spans: TcpByteSpanDto[];
}) {
  const { t } = useI18n();
  const bytes = React.useMemo(() => base64ToBytes(rawBase64), [rawBase64]);
  const maxShow = Math.min(bytes.length, 96);

  const kindAt = React.useCallback(
    (idx: number): TcpByteSpanDto["kind"] => {
      for (const s of spans) {
        if (idx >= s.start && idx < s.end) return s.kind;
      }
      return "header";
    },
    [spans],
  );

  if (bytes.length === 0) {
    return (
      <div className="rounded-md border border-border bg-background px-2.5 py-2 text-xs text-muted-foreground">
        ({t("common.empty")})
      </div>
    );
  }

  return (
    <div className="space-y-2">
      {spans.length > 0 && (
        <div className="flex flex-wrap gap-1.5">
          {spans.map((s, idx) => (
            <span
              key={`${s.kind}-${s.start}-${idx}`}
              className={cn(
                "inline-flex items-center gap-1 rounded-sm border px-1.5 py-0.5 font-mono text-xs leading-none",
                spanStyleClass(s.kind),
              )}
            >
              <span>{s.label}</span>
              <span className="tabular-nums">
                [{s.start}..{s.end}]
              </span>
            </span>
          ))}
        </div>
      )}
      <div
        tabIndex={0}
        aria-label={t("tcp.codecByteMap")}
        className="max-h-32 overflow-auto overscroll-contain rounded-md border border-border bg-background px-2 pt-2 pb-2.5 font-mono text-xs leading-5 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-inset focus-visible:ring-ring"
      >
        <div className="flex flex-wrap gap-1">
          {Array.from({ length: maxShow }, (_, i) => {
            const k = kindAt(i);
            return (
              <span
                key={i}
                title={`offset ${i} (0x${i.toString(16)}) - ${k}`}
                className={cn(
                  "inline-block rounded-sm border px-1 py-0.5 leading-none tabular-nums",
                  spanStyleClass(k),
                )}
              >
                {bytes[i].toString(16).padStart(2, "0")}
              </span>
            );
          })}
          {bytes.length > maxShow && (
            <span className="px-1 text-muted-foreground tabular-nums">
              +{bytes.length - maxShow} B
            </span>
          )}
        </div>
      </div>
    </div>
  );
}

const STAGE_KINDS: Array<{ value: TcpCodecStageKind; label: string }> = [
  { value: "aes-gcm", label: "AES-GCM (AEAD)" },
  { value: "aes-cbc", label: "AES-CBC" },
  { value: "aes-ecb", label: "AES-ECB" },
  { value: "aes-ctr", label: "AES-CTR" },
  { value: "aes-cfb", label: "AES-CFB" },
  { value: "xor", label: "XOR" },
  { value: "rc4", label: "RC4" },
  { value: "base64", label: "Base64" },
  { value: "base64url", label: "Base64URL" },
  { value: "hex", label: "Hex ASCII" },
  { value: "zlib", label: "Zlib (78 9c)" },
  { value: "gzip", label: "Gzip" },
  { value: "deflate", label: "Raw Deflate" },
  { value: "brotli", label: "Brotli" },
  { value: "reverse", label: "Reverse Bytes" },
];

export function TcpCodecModal({
  open,
  onOpenChange,
  titleContext,
  listenerId,
  initialCodec,
  initialSamplePacketId,
  initialConnectionId,
  packets,
  profiles,
  onProfilesChange,
  onSaved,
  onPacketsUpdated,
}: TcpCodecModalProps) {
  const { t, locale } = useI18n();
  const [draft, setDraft] = React.useState<TcpCodecConfigDto>(() =>
    structuredClone(initialCodec),
  );
  const [tab, setTab] = React.useState<ModalTab>("pipeline");
  const [dirFocus, setDirFocus] = React.useState<DirFocus>("c2s");
  const [scopeMode, setScopeMode] = React.useState<"listener" | "connection">("listener");
  const [redecryptHistory, setRedecryptHistory] = React.useState(true);
  const [saving, setSaving] = React.useState(false);
  const [saveError, setSaveError] = React.useState("");

  // Profile save inline bar
  const [profileNameOpen, setProfileNameOpen] = React.useState(false);
  const [profileNameInput, setProfileNameInput] = React.useState("");
  const [profileSavedToast, setProfileSavedToast] = React.useState(false);

  // Per-connection key overrides
  const [connKeys, setConnKeys] = React.useState<TcpConnectionKeysDto | null>(null);
  const [connOverrideRows, setConnOverrideRows] = React.useState<
    Array<{ name: string; value: string; encoding: TcpKeyValueDto["encoding"] }>
  >([]);
  const [savingConnKeys, setSavingConnKeys] = React.useState(false);
  const [copiedExtractedKey, setCopiedExtractedKey] = React.useState<string | null>(null);
  const tabRefs = React.useRef<Record<ModalTab, HTMLButtonElement | null>>({
    pipeline: null,
    framing: null,
    scope: null,
    script: null,
  });

  const selectModalTab = React.useCallback((id: ModalTab) => {
    setTab(id);
    // Framing and scope are settings, not a choice of codec engine.
    if (id === "script" || id === "pipeline") {
      setDraft((prev) => prev.mode === id ? prev : { ...prev, mode: id });
    }
  }, []);

  // Live preview state
  const listenerPackets = React.useMemo(() => {
    if (!listenerId || listenerId <= 0) return packets;
    const filtered = packets.filter((p) => p.listenerId === listenerId);
    return filtered.length > 0 ? filtered : packets;
  }, [packets, listenerId]);

  const [sampleSource, setSampleSource] = React.useState<string>("auto");
  const [customHexOrB64, setCustomHexOrB64] = React.useState("");
  const [customInputFormat, setCustomInputFormat] = React.useState<"hex" | "base64">("hex");
  const [previewDirection, setPreviewDirection] = React.useState<"C->S" | "S->C">("C->S");
  const [previewView, setPreviewView] = React.useState<"text" | "hex">("text");
  const [previewResult, setPreviewResult] = React.useState<TcpCodecDecryptResultDto | null>(null);
  const [previewLoading, setPreviewLoading] = React.useState(false);

  // Sync when modal opens
  React.useEffect(() => {
    if (!open) return;
    const cloned = structuredClone(initialCodec ?? createDefaultTcpCodec());
    setDraft(cloned);
    setSaveError("");
    setTab(cloned.mode === "script" ? "script" : "pipeline");
    setScopeMode("listener");
    setRedecryptHistory(true);
    setProfileNameOpen(false);
    setProfileSavedToast(false);

    if (initialSamplePacketId != null) {
      setSampleSource(`pkt:${initialSamplePacketId}`);
      const pkt = packets.find((p) => p.id === initialSamplePacketId);
      if (pkt) setPreviewDirection(pkt.direction);
    } else if (listenerPackets.length > 0) {
      const latest = listenerPackets[listenerPackets.length - 1];
      setSampleSource(`pkt:${latest.id}`);
      setPreviewDirection(latest.direction);
    } else {
      setSampleSource("custom");
    }

    if (initialConnectionId && initialConnectionId > 0) {
      void backend.tcpConnectionKeysGet(initialConnectionId).then((res) => {
        setConnKeys(res);
        const rows = Object.entries(res.overrides).map(([name, kv]) => ({
          name,
          value: kv.value,
          encoding: kv.encoding,
        }));
        setConnOverrideRows(
          rows.length > 0 ? rows : [{ name: "session_key", value: "", encoding: "hex" }],
        );
      });
    } else {
      setConnKeys(null);
      setConnOverrideRows([{ name: "session_key", value: "", encoding: "hex" }]);
    }
  }, [open, initialCodec, initialSamplePacketId, initialConnectionId]);

  const activeSample = React.useMemo(() => {
    if (sampleSource.startsWith("pkt:")) {
      const id = Number.parseInt(sampleSource.slice(4), 10);
      const pkt = packets.find((p) => p.id === id);
      if (pkt) {
        return {
          rawBase64: pkt.rawBase64,
          direction: pkt.direction,
          target: pkt.target,
          connectionId: pkt.connectionId,
          packetSeq: pkt.packetSeq,
        };
      }
    }
    const rawText = customHexOrB64.trim();
    if (!rawText) {
      return {
        rawBase64: "",
        direction: previewDirection,
        target: "",
        connectionId: initialConnectionId ?? 0,
        packetSeq: 1,
      };
    }
    if (customInputFormat === "hex") {
      const b = hexToBytes(rawText);
      return {
        rawBase64: b ? bytesToBase64(b) : "",
        direction: previewDirection,
        target: "",
        connectionId: initialConnectionId ?? 0,
        packetSeq: 1,
      };
    }
    return {
      rawBase64: rawText,
      direction: previewDirection,
      target: "",
      connectionId: initialConnectionId ?? 0,
      packetSeq: 1,
    };
  }, [sampleSource, packets, customHexOrB64, customInputFormat, previewDirection, initialConnectionId]);

  // Debounced live decrypt preview whenever draft or sample changes
  React.useEffect(() => {
    if (!open) return;
    if (!activeSample.rawBase64) {
      setPreviewResult(null);
      return;
    }
    let cancelled = false;
    const timer = window.setTimeout(() => {
      setPreviewLoading(true);
      void backend
        .tcpCodecDecryptPreview({
          rawBase64: activeSample.rawBase64,
          config: { ...draft, enabled: true },
          direction: activeSample.direction,
          target: activeSample.target,
          connectionId: activeSample.connectionId,
          packetSeq: activeSample.packetSeq,
          verifyRoundTrip: true,
        })
        .then((res) => {
          if (!cancelled) setPreviewResult(res);
        })
        .catch((err) => {
          if (!cancelled) {
            setPreviewResult({
              ok: false,
              skipped: false,
              algorithm: "",
              plaintextBase64: "",
              parsed: {
                detectedProtocol: "binary",
                summary: "",
                byteLen: 0,
                hexPreview: "",
                textUtf8: "",
                textEuckr: "",
              },
              byteSpans: [],
              stageTraces: [],
              error: err instanceof Error ? err.message : String(err),
            });
          }
        })
        .finally(() => {
          if (!cancelled) setPreviewLoading(false);
        });
    }, 140);
    return () => {
      cancelled = true;
      window.clearTimeout(timer);
    };
  }, [open, draft, activeSample]);

  const activePipeKey: "both" | "c2s" | "s2c" = draft.splitDirections ? dirFocus : "both";
  const activePipe: TcpCodecDirectionPipelineDto = draft[activePipeKey];

  const updateActivePipe = React.useCallback(
    (updater: (prev: TcpCodecDirectionPipelineDto) => TcpCodecDirectionPipelineDto) => {
      setDraft((prev) => {
        const key: "both" | "c2s" | "s2c" = prev.splitDirections ? dirFocus : "both";
        return {
          ...prev,
          [key]: updater(prev[key]),
        };
      });
    },
    [dirFocus],
  );

  const updateStage = React.useCallback(
    (idx: number, patch: Partial<TcpCodecStageDto>) => {
      updateActivePipe((pipe) => ({
        ...pipe,
        stages: pipe.stages.map((s, i) => (i === idx ? { ...s, ...patch } : s)),
      }));
    },
    [updateActivePipe],
  );

  const moveStage = React.useCallback(
    (idx: number, delta: -1 | 1) => {
      updateActivePipe((pipe) => {
        const next = idx + delta;
        if (next < 0 || next >= pipe.stages.length) return pipe;
        const arr = [...pipe.stages];
        const tmp = arr[idx];
        arr[idx] = arr[next];
        arr[next] = tmp;
        return { ...pipe, stages: arr };
      });
    },
    [updateActivePipe],
  );

  const removeStage = React.useCallback(
    (idx: number) => {
      updateActivePipe((pipe) => ({
        ...pipe,
        stages: pipe.stages.filter((_, i) => i !== idx),
      }));
    },
    [updateActivePipe],
  );

  const addStage = React.useCallback(() => {
    updateActivePipe((pipe) => ({
      ...pipe,
      stages: [...pipe.stages, createDefaultStage("zlib")],
    }));
  }, [updateActivePipe]);

  const handleSaveProfile = React.useCallback(async () => {
    const name = profileNameInput.trim();
    if (!name) return;
    const nextList = await backend.tcpCodecProfileSave({
      id: "",
      name,
      description: titleContext,
      codec: structuredClone(draft),
    });
    onProfilesChange(nextList);
    setProfileNameInput("");
    setProfileNameOpen(false);
    setProfileSavedToast(true);
    window.setTimeout(() => setProfileSavedToast(false), 1800);
  }, [profileNameInput, titleContext, draft, onProfilesChange]);

  const handleSaveConnKeys = React.useCallback(async () => {
    if (!initialConnectionId || initialConnectionId <= 0) return;
    setSavingConnKeys(true);
    try {
      const map: Record<string, TcpKeyValueDto> = {};
      for (const row of connOverrideRows) {
        if (row.name.trim() && row.value.trim()) {
          map[row.name.trim()] = { value: row.value.trim(), encoding: row.encoding };
        }
      }
      const res = await backend.tcpConnectionKeysSet(initialConnectionId, map, true);
      setConnKeys(res.keys);
      onPacketsUpdated?.(res.packets);
    } finally {
      setSavingConnKeys(false);
    }
  }, [initialConnectionId, connOverrideRows, onPacketsUpdated]);

  const handleApplyAndClose = React.useCallback(async () => {
    setSaveError("");
    setSaving(true);
    try {
      await onSaved(draft, listenerId, redecryptHistory);
      onOpenChange(false);
    } catch (err) {
      setSaveError(err instanceof Error ? err.message : String(err));
    } finally {
      setSaving(false);
    }
  }, [draft, listenerId, redecryptHistory, onSaved, onOpenChange]);

  const matchingPacketCount = React.useMemo(() => {
    if (!listenerId || listenerId <= 0) return packets.length;
    return packets.filter((p) => p.listenerId === listenerId).length;
  }, [packets, listenerId]);

  return (
    <Dialog open={open} onOpenChange={onOpenChange}>
      <DialogContent className="flex h-[88vh] max-h-[840px] w-[96vw] max-w-6xl flex-col gap-0 overflow-hidden p-0">
        {/* Modal Header */}
        <div className="flex shrink-0 flex-wrap items-center justify-between gap-2 border-b border-border bg-[var(--chrome)] px-4 py-2.5 pr-10">
          <div className="min-w-0">
            <DialogTitle className="flex items-center gap-2 text-sm font-semibold text-foreground">
              <KeyRound className="h-4 w-4 shrink-0 text-primary" />
              <span className="truncate">{t("tcp.codecModalTitle")}</span>
              <span className="rounded-sm border border-border bg-background px-1.5 py-0.5 font-mono text-xs font-normal text-muted-foreground">
                {titleContext}
              </span>
            </DialogTitle>
            <DialogDescription className="sr-only">
              Configure per-listener TCP decryption pipeline, framing integrity, dynamic keys, or custom Rhai scripts.
            </DialogDescription>
          </div>

          <div className="flex flex-wrap items-center gap-2">
            {initialConnectionId != null && initialConnectionId > 0 && (
              <div className="inline-flex items-center rounded-md border border-border bg-muted p-0.5">
                <button
                  type="button"
                  aria-pressed={scopeMode === "listener"}
                  onClick={() => setScopeMode("listener")}
                  className={cn(
                    "h-6 rounded-sm px-2 text-xs font-medium transition-colors cursor-pointer focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring",
                    scopeMode === "listener"
                      ? "bg-background text-foreground shadow-xs"
                      : "text-muted-foreground hover:text-foreground",
                  )}
                >
                  {t("tcp.codecListenerDefault")}
                </button>
                <button
                  type="button"
                  aria-pressed={scopeMode === "connection"}
                  onClick={() => setScopeMode("connection")}
                  className={cn(
                    "h-6 rounded-sm px-2 text-xs font-medium transition-colors cursor-pointer focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring",
                    scopeMode === "connection"
                      ? "bg-background text-foreground shadow-xs"
                      : "text-muted-foreground hover:text-foreground",
                  )}
                >
                  {t("tcp.codecConnOverride", { id: initialConnectionId })}
                </button>
              </div>
            )}

            {profiles.length > 0 && (
              <div className="w-44">
                <Select
                  value=""
                  onValueChange={(pid) => {
                    const found = profiles.find((p) => p.id === pid);
                    if (found) {
                      const next = structuredClone(found.codec);
                      setDraft(next);
                      setTab(next.mode === "script" ? "script" : "pipeline");
                    }
                  }}
                >
                  <SelectTrigger aria-label={t("tcp.codecProfiles")} className="h-7 bg-background text-xs">
                    <SelectValue placeholder={t("tcp.codecProfiles")} />
                  </SelectTrigger>
                  <SelectContent>
                    {profiles.map((p) => (
                      <SelectItem key={p.id} value={p.id}>
                        {p.name}
                      </SelectItem>
                    ))}
                  </SelectContent>
                </Select>
              </div>
            )}

            {profileNameOpen ? (
              <div className="flex items-center gap-1">
                <Input
                  value={profileNameInput}
                  onChange={(e) => setProfileNameInput(e.target.value)}
                  placeholder={t("common.name")}
                  aria-label={t("common.name")}
                  className="h-7 w-36 bg-background text-xs"
                  onKeyDown={(e) => {
                    if (e.key === "Enter") void handleSaveProfile();
                  }}
                />
                <Button type="button" size="xs" onClick={() => void handleSaveProfile()}>
                  {t("common.save")}
                </Button>
              </div>
            ) : (
              <Button
                type="button"
                size="xs"
                variant="outline"
                onClick={() => setProfileNameOpen(true)}
                className="gap-1.5"
              >
                {profileSavedToast ? (
                  <Check className="h-3 w-3 text-[var(--ok-fg)]" aria-hidden="true" />
                ) : (
                  <Bookmark className="h-3 w-3" aria-hidden="true" />
                )}
                <span>{t("tcp.codecSaveProfile")}</span>
              </Button>
            )}
          </div>
        </div>

        {/* Main 2-Column Body */}
        <div className="grid min-h-0 flex-1 grid-cols-1 divide-y divide-border overflow-hidden lg:grid-cols-[minmax(0,1.22fr)_minmax(0,1fr)] lg:divide-x lg:divide-y-0">
          {/* LEFT COLUMN: Configuration */}
          <div className="flex min-h-0 flex-col overflow-hidden bg-background">
            {scopeMode === "connection" && initialConnectionId ? (
              <div
                tabIndex={0}
                aria-label={t("tcp.codecConnOverride", { id: initialConnectionId })}
                className="flex-1 space-y-4 overflow-auto overscroll-contain p-4 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-inset focus-visible:ring-ring"
              >
                <div className="overflow-hidden rounded-md border border-border bg-card">
                  <div className="space-y-1.5 p-3">
                    <div className="text-xs font-semibold text-foreground">
                      {t("tcp.codecConnOverride", { id: initialConnectionId })}
                    </div>
                    <p className="text-xs text-muted-foreground">
                      {locale === "ko"
                        ? "이 TCP 연결(#" +
                          initialConnectionId +
                          ")에만 적용할 세션 키/IV 변수를 직접 주입합니다. 파이프라인 단계의 동적 변수명(예: session_key)과 일치하면 정적 키보다 우선 적용됩니다."
                        : `Inject session key/IV variables scoped only to TCP connection #${initialConnectionId}. Matches any stage keyVar/ivVar (e.g. session_key).`}
                    </p>
                  </div>
                  {connKeys && Object.keys(connKeys.extractedHex).length > 0 && (
                    <div className="border-t border-border bg-[var(--chrome)]/35">
                      <div className="border-b border-border px-3 py-1.5 text-xs font-medium text-muted-foreground">
                        Extracted from handshake
                      </div>
                      <div className="divide-y divide-border">
                        {Object.entries(connKeys.extractedHex).map(([k, hex]) => (
                          <div
                            key={k}
                            className="flex items-center justify-between gap-2 px-3 py-1.5 font-mono text-xs"
                          >
                            <span className="shrink-0 font-semibold text-foreground">{k}</span>
                            <span
                              className="min-w-0 flex-1 truncate text-right text-muted-foreground"
                              title={hex}
                            >
                              {hex}
                            </span>
                            <Button
                              type="button"
                              size="icon-xs"
                              variant="ghost"
                              aria-label={`${t("common.copy")} ${k}`}
                              title={t("common.copy")}
                              onClick={() => {
                                void navigator.clipboard?.writeText(hex);
                                setCopiedExtractedKey(k);
                                window.setTimeout(() => {
                                  setCopiedExtractedKey((cur) => (cur === k ? null : cur));
                                }, 1500);
                              }}
                            >
                              {copiedExtractedKey === k ? (
                                <Check className="h-3 w-3 text-[var(--ok-fg)]" aria-hidden="true" />
                              ) : (
                                <Copy className="h-3 w-3" aria-hidden="true" />
                              )}
                            </Button>
                          </div>
                        ))}
                      </div>
                    </div>
                  )}
                </div>

                <div className="space-y-2">
                  {connOverrideRows.map((row, idx) => (
                    <div
                      key={idx}
                      className="grid grid-cols-[120px_minmax(0,1fr)_96px_28px] items-center gap-1.5"
                    >
                      <Input
                        value={row.name}
                        onChange={(e) =>
                          setConnOverrideRows((prev) =>
                            prev.map((r, i) => (i === idx ? { ...r, name: e.target.value } : r)),
                          )
                        }
                        placeholder="session_key"
                        aria-label={`${t("common.name")} ${idx + 1}`}
                        className="h-7 font-mono text-xs"
                      />
                      <Input
                        value={row.value}
                        onChange={(e) =>
                          setConnOverrideRows((prev) =>
                            prev.map((r, i) => (i === idx ? { ...r, value: e.target.value } : r)),
                          )
                        }
                        placeholder={t("tcp.codecKey")}
                        aria-label={`${t("common.value")} ${idx + 1}`}
                        className="h-7 font-mono text-xs"
                      />
                      <Select
                        value={row.encoding}
                        onValueChange={(v) =>
                          setConnOverrideRows((prev) =>
                            prev.map((r, i) =>
                              i === idx ? { ...r, encoding: v as TcpKeyValueDto["encoding"] } : r,
                            ),
                          )
                        }
                      >
                        <SelectTrigger aria-label={t("common.type")} className="h-7 min-w-[96px] text-xs">
                          <SelectValue />
                        </SelectTrigger>
                        <SelectContent>
                          <SelectItem value="hex">Hex</SelectItem>
                          <SelectItem value="utf8">UTF-8</SelectItem>
                          <SelectItem value="base64">Base64</SelectItem>
                        </SelectContent>
                      </Select>
                      <Button
                        type="button"
                        size="icon-xs"
                        variant="ghost"
                        aria-label={t("common.remove")}
                        onClick={() =>
                          setConnOverrideRows((prev) => prev.filter((_, i) => i !== idx))
                        }
                      >
                        <Trash2 className="h-3 w-3" aria-hidden="true" />
                      </Button>
                    </div>
                  ))}
                  <div className="flex items-center justify-between pt-1">
                    <Button
                      type="button"
                      size="xs"
                      variant="outline"
                      onClick={() =>
                        setConnOverrideRows((prev) => [
                          ...prev,
                          { name: "", value: "", encoding: "hex" },
                        ])
                      }
                      className="gap-1"
                    >
                      <Plus className="h-3 w-3" aria-hidden="true" />
                      <span>{t("common.add")}</span>
                    </Button>
                    <Button
                      type="button"
                      size="xs"
                      disabled={savingConnKeys}
                      onClick={() => void handleSaveConnKeys()}
                    >
                      {t("tcp.codecApply")}
                    </Button>
                  </div>
                </div>
              </div>
            ) : (
              <>
                {/* Top Enable + Quick Presets */}
                <div className="shrink-0 space-y-2 border-b border-border bg-[var(--chrome)]/50 px-4 py-2.5">
                  <div className="flex flex-wrap items-center justify-between gap-2">
                    <label className="inline-flex cursor-pointer items-center gap-2 text-xs font-semibold text-foreground">
                      <Switch
                        checked={draft.enabled}
                        onCheckedChange={(v) => setDraft((prev) => ({ ...prev, enabled: v }))}
                        aria-label={t("tcp.codecEnable")}
                      />
                      <span>{t("tcp.codecEnable")}</span>
                    </label>

                    <div className="flex flex-wrap items-center gap-1">
                      {TCP_CODEC_PRESETS.map((preset) => (
                        <Button
                          key={preset.id}
                          type="button"
                          size="xs"
                          variant="outline"
                          onClick={() => {
                            const next = preset.build();
                            setDraft(next);
                            setTab(next.mode === "script" ? "script" : "pipeline");
                          }}
                          className="h-6 px-2 text-xs"
                        >
                          {locale === "ko" ? preset.labelKo : preset.labelEn}
                        </Button>
                      ))}
                    </div>
                  </div>

                  <p className="text-xs text-muted-foreground" role="status">
                    {t("tcp.codecSelectedMode", {
                      mode: t(draft.mode === "script" ? "tcp.codecTabScript" : "tcp.codecTabPipeline"),
                    })}
                  </p>
                  {/* Move focus with arrows. Activate explicitly to avoid changing the draft. */}
                  <div
                    role="tablist"
                    aria-label={t("tcp.codecModalTitle")}
                    className="flex flex-wrap items-center gap-1 pt-0.5"
                  >
                    {(
                      [
                        ["pipeline", t("tcp.codecTabPipeline"), Layers],
                        ["framing", t("tcp.codecTabFraming"), Sliders],
                        ["scope", t("tcp.codecTabScope"), ShieldCheck],
                        ["script", t("tcp.codecTabScript"), Code2],
                      ] as const
                    ).map(([id, label, Icon], tabIdx, tabList) => {
                      const active = tab === id;
                      return (
                        <button
                          key={id}
                          ref={(el) => {
                            tabRefs.current[id] = el;
                          }}
                          role="tab"
                          type="button"
                          tabIndex={active ? 0 : -1}
                          aria-selected={active}
                          onClick={() => selectModalTab(id)}
                          onKeyDown={(e) => {
                            let nextIdx: number | null = null;
                            if (e.key === "ArrowRight") {
                              nextIdx = (tabIdx + 1) % tabList.length;
                            } else if (e.key === "ArrowLeft") {
                              nextIdx = (tabIdx - 1 + tabList.length) % tabList.length;
                            } else if (e.key === "Home") {
                              nextIdx = 0;
                            } else if (e.key === "End") {
                              nextIdx = tabList.length - 1;
                            }
                            if (nextIdx !== null) {
                              e.preventDefault();
                              const nextId = tabList[nextIdx][0];
                              tabRefs.current[nextId]?.focus();
                            }
                          }}
                          className={cn(
                            "inline-flex h-7 items-center gap-1.5 rounded-md border px-2.5 text-xs font-medium transition-colors cursor-pointer focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring",
                            active
                              ? "border-primary/40 bg-background text-foreground shadow-xs"
                              : "border-transparent text-muted-foreground hover:bg-background/60 hover:text-foreground",
                          )}
                        >
                          <Icon className="h-3.5 w-3.5" aria-hidden="true" />
                          <span>{label}</span>
                        </button>
                      );
                    })}
                  </div>
                </div>

                {/* Tab Content */}
                <div
                  tabIndex={0}
                  aria-label={t("tcp.codecConfigure")}
                  className="min-h-0 flex-1 space-y-3 overflow-auto overscroll-contain p-4 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-inset focus-visible:ring-ring"
                >
                  {/* Direction bar for tabs 1-3 */}
                  {tab !== "script" && (
                    <div className="flex flex-wrap items-center justify-between gap-2 rounded-md border border-border bg-[var(--chrome)]/50 px-3 py-2">
                      <div className="inline-flex items-center rounded-md border border-border bg-muted p-0.5">
                        <button
                          type="button"
                          aria-pressed={!draft.splitDirections}
                          onClick={() =>
                            setDraft((prev) => ({ ...prev, splitDirections: false }))
                          }
                          className={cn(
                            "h-6 rounded-sm px-2.5 text-xs font-medium transition-colors cursor-pointer focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring",
                            !draft.splitDirections
                              ? "bg-background text-foreground shadow-xs"
                              : "text-muted-foreground hover:text-foreground",
                          )}
                        >
                          {t("tcp.codecDirectionSame")}
                        </button>
                        <button
                          type="button"
                          aria-pressed={draft.splitDirections}
                          onClick={() =>
                            setDraft((prev) => ({ ...prev, splitDirections: true }))
                          }
                          className={cn(
                            "h-6 rounded-sm px-2.5 text-xs font-medium transition-colors cursor-pointer focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring",
                            draft.splitDirections
                              ? "bg-background text-foreground shadow-xs"
                              : "text-muted-foreground hover:text-foreground",
                          )}
                        >
                          {t("tcp.codecDirectionSplit")}
                        </button>
                      </div>

                      {draft.splitDirections && (
                        <div className="flex items-center gap-2">
                          <div className="inline-flex items-center rounded-md border border-border bg-muted p-0.5">
                            {(["c2s", "s2c"] as const).map((d) => (
                              <button
                                key={d}
                                type="button"
                                aria-pressed={dirFocus === d}
                                onClick={() => {
                                  setDirFocus(d);
                                  setPreviewDirection(d === "s2c" ? "S->C" : "C->S");
                                }}
                                className={cn(
                                  "h-6 rounded-sm px-2.5 font-mono text-xs font-medium transition-colors cursor-pointer focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring",
                                  dirFocus === d
                                    ? "bg-background text-foreground shadow-xs"
                                    : "text-muted-foreground hover:text-foreground",
                                )}
                              >
                                {d === "c2s" ? "C->S" : "S->C"}
                              </button>
                            ))}
                          </div>
                          <label className="inline-flex cursor-pointer items-center gap-1.5 text-xs text-foreground">
                            <Switch
                              checked={activePipe.enabled}
                              onCheckedChange={(v) =>
                                updateActivePipe((p) => ({ ...p, enabled: v }))
                              }
                              aria-label={t("tcp.codecEnable")}
                            />
                            <span>{dirFocus === "c2s" ? "C->S" : "S->C"}</span>
                          </label>
                        </div>
                      )}
                    </div>
                  )}

                  {/* TAB 1: ORDERED PIPELINE STAGES */}
                  {tab === "pipeline" && (
                    <div className="space-y-2.5">
                      {activePipe.stages.map((stage, idx) => {
                        const keyInfo = computeKeyByteLength(
                          stage.key,
                          stage.keyEncoding,
                          stage.kdfKeyLen,
                        );
                        const isAes = stage.kind.startsWith("aes-");
                        const aesLenValid =
                          !isAes ||
                          Boolean(stage.keyVar.trim()) ||
                          keyInfo.bytes === 16 ||
                          keyInfo.bytes === 24 ||
                          keyInfo.bytes === 32;

                        return (
                          <div
                            key={stage.id || idx}
                            className="space-y-2.5 rounded-md border border-border bg-card p-3"
                          >
                            <div className="flex flex-wrap items-center justify-between gap-2">
                              <div className="flex items-center gap-2">
                                <span className="rounded-sm bg-[var(--chrome)] px-1.5 py-0.5 font-mono text-xs font-semibold text-muted-foreground">
                                  #{idx + 1}
                                </span>
                                <Switch
                                  checked={stage.enabled}
                                  onCheckedChange={(v) => updateStage(idx, { enabled: v })}
                                  aria-label={`${t("common.enable")} #${idx + 1}`}
                                />
                                <div className="w-44">
                                  <Select
                                    value={stage.kind}
                                    onValueChange={(v) => {
                                      const nextKind = v as TcpCodecStageKind;
                                      updateStage(idx, {
                                        kind: nextKind,
                                        ivLen: nextKind === "aes-gcm" ? 12 : 16,
                                        ivMode:
                                          nextKind === "aes-gcm" && stage.ivMode === "fixed"
                                            ? "prepend"
                                            : stage.ivMode,
                                      });
                                    }}
                                  >
                                    <SelectTrigger
                                      aria-label={`${t("tcp.codecAlgo")} #${idx + 1}`}
                                      className="h-7 bg-background text-xs"
                                    >
                                      <SelectValue />
                                    </SelectTrigger>
                                    <SelectContent>
                                      {STAGE_KINDS.map((opt) => (
                                        <SelectItem key={opt.value} value={opt.value}>
                                          {opt.label}
                                        </SelectItem>
                                      ))}
                                    </SelectContent>
                                  </Select>
                                </div>
                              </div>

                              <div className="flex items-center gap-1">
                                <Button
                                  type="button"
                                  size="icon-xs"
                                  variant="ghost"
                                  disabled={idx === 0}
                                  aria-label={t("common.up")}
                                  onClick={() => moveStage(idx, -1)}
                                >
                                  <ArrowUp className="h-3 w-3" aria-hidden="true" />
                                </Button>
                                <Button
                                  type="button"
                                  size="icon-xs"
                                  variant="ghost"
                                  disabled={idx === activePipe.stages.length - 1}
                                  aria-label={t("common.down")}
                                  onClick={() => moveStage(idx, 1)}
                                >
                                  <ArrowDown className="h-3 w-3" aria-hidden="true" />
                                </Button>
                                <Button
                                  type="button"
                                  size="icon-xs"
                                  variant="ghost"
                                  disabled={activePipe.stages.length <= 1}
                                  aria-label={t("common.remove")}
                                  onClick={() => removeStage(idx)}
                                >
                                  <Trash2 className="h-3 w-3" aria-hidden="true" />
                                </Button>
                              </div>
                            </div>

                            {/* Key configuration */}
                            {stageUsesKey(stage.kind) && (
                              <div className="space-y-1.5">
                                <div className="grid grid-cols-[minmax(0,1fr)_105px_145px] items-center gap-1.5">
                                  <Input
                                    value={stage.key}
                                    onChange={(e) => updateStage(idx, { key: e.target.value })}
                                    aria-label={`${t("tcp.codecKey")} #${idx + 1}`}
                                    placeholder={
                                      isAes
                                        ? `${t("tcp.codecKey")} (16 / 24 / 32 B)`
                                        : t("tcp.codecKey")
                                    }
                                    className="h-7 bg-background font-mono text-xs"
                                  />
                                  <Select
                                    value={stage.keyEncoding}
                                    onValueChange={(v) =>
                                      updateStage(idx, {
                                        keyEncoding: v as TcpCodecStageDto["keyEncoding"],
                                      })
                                    }
                                  >
                                    <SelectTrigger
                                      aria-label={`Stage ${idx + 1} key encoding`}
                                      className="h-7 bg-background text-xs"
                                    >
                                      <SelectValue />
                                    </SelectTrigger>
                                    <SelectContent>
                                      <SelectItem value="utf8">UTF-8</SelectItem>
                                      <SelectItem value="hex">Hex</SelectItem>
                                      <SelectItem value="base64">Base64</SelectItem>
                                      <SelectItem value="sha256">SHA-256</SelectItem>
                                      <SelectItem value="pbkdf2">PBKDF2</SelectItem>
                                    </SelectContent>
                                  </Select>
                                  <Input
                                    value={stage.keyVar}
                                    onChange={(e) => updateStage(idx, { keyVar: e.target.value })}
                                    aria-label={`Stage ${idx + 1} dynamic key var`}
                                    placeholder="var: session_key"
                                    className="h-7 bg-background font-mono text-xs"
                                  />
                                </div>

                                <div className="flex flex-wrap items-center gap-2 text-xs">
                                  <span
                                    className={cn(
                                      "rounded-sm border px-1.5 py-0.5 font-mono tabular-nums",
                                      keyInfo.error || !aesLenValid
                                        ? "border-[var(--warn-border)] bg-[var(--warn-bg)] text-[var(--warn-fg)]"
                                        : "border-border bg-[var(--chrome)] text-muted-foreground",
                                    )}
                                  >
                                    {keyInfo.error
                                      ? keyInfo.error
                                      : isAes
                                        ? `${keyInfo.bytes} B ${
                                            keyInfo.bytes === 16
                                              ? "(AES-128)"
                                              : keyInfo.bytes === 24
                                                ? "(AES-192)"
                                                : keyInfo.bytes === 32
                                                  ? "(AES-256)"
                                                  : "(need 16/24/32 B)"
                                          }`
                                        : `${keyInfo.bytes} B`}
                                  </span>

                                  {(stage.keyEncoding === "sha256" ||
                                    stage.keyEncoding === "pbkdf2") && (
                                    <div className="flex items-center gap-1.5">
                                      <span className="text-muted-foreground">Len:</span>
                                      <Select
                                        value={String(stage.kdfKeyLen)}
                                        onValueChange={(v) =>
                                          updateStage(idx, { kdfKeyLen: Number.parseInt(v, 10) })
                                        }
                                      >
                                        <SelectTrigger
                                          aria-label="KDF key length"
                                          className="h-6 w-20 bg-background text-xs"
                                        >
                                          <SelectValue />
                                        </SelectTrigger>
                                        <SelectContent>
                                          <SelectItem value="16">16 B</SelectItem>
                                          <SelectItem value="24">24 B</SelectItem>
                                          <SelectItem value="32">32 B</SelectItem>
                                        </SelectContent>
                                      </Select>
                                      {stage.keyEncoding === "pbkdf2" && (
                                        <>
                                          <Input
                                            value={stage.kdfSalt}
                                            onChange={(e) =>
                                              updateStage(idx, { kdfSalt: e.target.value })
                                            }
                                            placeholder="Salt"
                                            aria-label="PBKDF2 salt"
                                            className="h-6 w-24 bg-background font-mono text-xs"
                                          />
                                          <Input
                                            type="number"
                                            min={1}
                                            value={stage.kdfIterations}
                                            onChange={(e) =>
                                              updateStage(idx, {
                                                kdfIterations:
                                                  Number.parseInt(e.target.value, 10) || 10000,
                                              })
                                            }
                                            aria-label="PBKDF2 iterations"
                                            className="h-6 w-20 bg-background font-mono text-xs tabular-nums"
                                          />
                                        </>
                                      )}
                                    </div>
                                  )}
                                </div>
                              </div>
                            )}

                            {/* IV / Nonce configuration */}
                            {stageUsesIv(stage.kind) && (
                              <div className="flex flex-wrap items-center gap-1.5">
                                <div className="w-28">
                                  <Select
                                    value={stage.ivMode}
                                    onValueChange={(v) =>
                                      updateStage(idx, {
                                        ivMode: v as TcpCodecStageDto["ivMode"],
                                      })
                                    }
                                  >
                                    <SelectTrigger
                                      aria-label={`Stage ${idx + 1} IV mode`}
                                      className="h-7 bg-background text-xs"
                                    >
                                      <SelectValue />
                                    </SelectTrigger>
                                    <SelectContent>
                                      <SelectItem value="fixed">{t("tcp.codecIvFixed")}</SelectItem>
                                      <SelectItem value="prepend">
                                        {t("tcp.codecIvPrepend")}
                                      </SelectItem>
                                      <SelectItem value="append">{t("tcp.codecIvAppend")}</SelectItem>
                                      <SelectItem value="offset">{t("tcp.codecIvOffset")}</SelectItem>
                                    </SelectContent>
                                  </Select>
                                </div>

                                {stage.ivMode === "fixed" ? (
                                  <>
                                    <Input
                                      value={stage.iv}
                                      onChange={(e) => updateStage(idx, { iv: e.target.value })}
                                      aria-label={`${t("tcp.codecIv")} #${idx + 1}`}
                                      placeholder={`${t("tcp.codecIv")} (${stage.kind === "aes-gcm" ? "12 B" : "16 B"})`}
                                      className="h-7 min-w-[140px] flex-1 bg-background font-mono text-xs"
                                    />
                                    <div className="min-w-[96px]">
                                      <Select
                                        value={stage.ivEncoding}
                                        onValueChange={(v) =>
                                          updateStage(idx, {
                                            ivEncoding: v as TcpCodecStageDto["ivEncoding"],
                                          })
                                        }
                                      >
                                        <SelectTrigger
                                          aria-label={`${t("tcp.codecIv")} ${t("common.type")}`}
                                          className="h-7 min-w-[96px] bg-background text-xs"
                                        >
                                          <SelectValue />
                                        </SelectTrigger>
                                        <SelectContent>
                                          <SelectItem value="utf8">UTF-8</SelectItem>
                                          <SelectItem value="hex">Hex</SelectItem>
                                          <SelectItem value="base64">Base64</SelectItem>
                                        </SelectContent>
                                      </Select>
                                    </div>
                                    <Input
                                      value={stage.ivVar}
                                      onChange={(e) => updateStage(idx, { ivVar: e.target.value })}
                                      placeholder="var: iv"
                                      aria-label={`Stage ${idx + 1} dynamic IV var`}
                                      className="h-7 w-24 bg-background font-mono text-xs"
                                    />
                                  </>
                                ) : (
                                  <>
                                    {stage.ivMode === "offset" && (
                                      <div className="flex items-center gap-1">
                                        <span className="text-xs text-muted-foreground">off:</span>
                                        <Input
                                          type="number"
                                          min={0}
                                          value={stage.ivOffset}
                                          onChange={(e) =>
                                            updateStage(idx, {
                                              ivOffset: Math.max(
                                                0,
                                                Number.parseInt(e.target.value, 10) || 0,
                                              ),
                                            })
                                          }
                                          aria-label="IV byte offset"
                                          className="h-7 w-16 bg-background font-mono text-xs tabular-nums"
                                        />
                                      </div>
                                    )}
                                    <div className="flex items-center gap-1">
                                      <span className="text-xs text-muted-foreground">len:</span>
                                      <Input
                                        type="number"
                                        min={1}
                                        max={32}
                                        value={stage.ivLen}
                                        onChange={(e) =>
                                          updateStage(idx, {
                                            ivLen: Math.max(
                                              1,
                                              Number.parseInt(e.target.value, 10) || 16,
                                            ),
                                          })
                                        }
                                        aria-label="IV byte length"
                                        className="h-7 w-16 bg-background font-mono text-xs tabular-nums"
                                      />
                                    </div>
                                  </>
                                )}
                              </div>
                            )}

                            {/* Padding, GCM Tag/AAD, or Stateful Stream Scope */}
                            {(stageUsesPadding(stage.kind) ||
                              stage.kind === "aes-gcm" ||
                              stageSupportsStreamScope(stage.kind)) && (
                              <div className="flex flex-wrap items-center gap-2 pt-0.5 text-xs">
                                {stageUsesPadding(stage.kind) && (
                                  <div className="flex items-center gap-1.5">
                                    <span className="text-muted-foreground">Padding:</span>
                                    <Select
                                      value={stage.padding}
                                      onValueChange={(v) =>
                                        updateStage(idx, {
                                          padding: v as TcpCodecStageDto["padding"],
                                        })
                                      }
                                    >
                                      <SelectTrigger
                                        aria-label="Block padding"
                                        className="h-6 w-24 bg-background text-xs"
                                      >
                                        <SelectValue />
                                      </SelectTrigger>
                                      <SelectContent>
                                        <SelectItem value="pkcs7">PKCS#7</SelectItem>
                                        <SelectItem value="zero">Zero</SelectItem>
                                        <SelectItem value="none">None</SelectItem>
                                      </SelectContent>
                                    </Select>
                                  </div>
                                )}

                                {stage.kind === "aes-gcm" && (
                                  <>
                                    <div className="flex items-center gap-1.5">
                                      <span className="text-muted-foreground">Tag (16B):</span>
                                      <Select
                                        value={stage.gcmTagMode}
                                        onValueChange={(v) =>
                                          updateStage(idx, {
                                            gcmTagMode: v as "append" | "prepend",
                                          })
                                        }
                                      >
                                        <SelectTrigger
                                          aria-label="GCM tag position"
                                          className="h-6 w-24 bg-background text-xs"
                                        >
                                          <SelectValue />
                                        </SelectTrigger>
                                        <SelectContent>
                                          <SelectItem value="append">Append</SelectItem>
                                          <SelectItem value="prepend">Prepend</SelectItem>
                                        </SelectContent>
                                      </Select>
                                    </div>
                                    <Input
                                      value={stage.gcmAad}
                                      onChange={(e) => updateStage(idx, { gcmAad: e.target.value })}
                                      placeholder="Optional AAD"
                                      aria-label="GCM AAD"
                                      className="h-6 w-32 bg-background font-mono text-xs"
                                    />
                                  </>
                                )}

                                {stageSupportsStreamScope(stage.kind) && (
                                  <div className="flex items-center gap-1.5">
                                    <span className="text-muted-foreground">Keystream:</span>
                                    <Select
                                      value={stage.streamScope}
                                      onValueChange={(v) =>
                                        updateStage(idx, {
                                          streamScope: v as "packet" | "connection",
                                        })
                                      }
                                    >
                                      <SelectTrigger
                                        aria-label="Stream cipher scope"
                                        className="h-6 w-40 bg-background text-xs"
                                      >
                                        <SelectValue />
                                      </SelectTrigger>
                                      <SelectContent>
                                        <SelectItem value="packet">
                                          {locale === "ko" ? "패킷별 초기화" : "Reset per packet"}
                                        </SelectItem>
                                        <SelectItem value="connection">
                                          {locale === "ko"
                                            ? "연결 단위 상태 유지"
                                            : "Stateful per connection"}
                                        </SelectItem>
                                      </SelectContent>
                                    </Select>
                                  </div>
                                )}
                              </div>
                            )}
                          </div>
                        );
                      })}

                      <Button
                        type="button"
                        size="xs"
                        variant="outline"
                        onClick={addStage}
                        className="gap-1.5"
                      >
                        <Plus className="h-3 w-3" />
                        <span>{t("tcp.codecAddStage")}</span>
                      </Button>
                    </div>
                  )}

                  {/* TAB 2: FRAMING & INTEGRITY */}
                  {tab === "framing" && (
                    <div className="space-y-3">
                      <div className="space-y-2.5 rounded-md border border-border bg-card p-3">
                        <div className="text-xs font-semibold text-foreground">
                          {locale === "ko" ? "암호화 영역 선택 (Target Scope)" : "Encrypted Region (Target Scope)"}
                        </div>
                        <div className="grid grid-cols-1 gap-2 sm:grid-cols-2">
                          <Select
                            value={activePipe.framing.targetScope}
                            onValueChange={(v) =>
                              updateActivePipe((p) => ({
                                ...p,
                                framing: {
                                  ...p.framing,
                                  targetScope: v as TcpCodecDirectionPipelineDto["framing"]["targetScope"],
                                },
                              }))
                            }
                          >
                            <SelectTrigger aria-label="Target scope" className="h-7 bg-background text-xs">
                              <SelectValue />
                            </SelectTrigger>
                            <SelectContent>
                              <SelectItem value="whole">
                                {locale === "ko" ? "패킷 전체" : "Whole packet"}
                              </SelectItem>
                              <SelectItem value="offset">
                                {locale === "ko"
                                  ? "헤더/트레일러 제외 구간 (Offset)"
                                  : "Offset (skip header/trailer)"}
                              </SelectItem>
                              <SelectItem value="delimiter">
                                {locale === "ko" ? "구분자 사이 (Delimiter)" : "Between delimiters"}
                              </SelectItem>
                              <SelectItem value="mqtt_payload">MQTT PUBLISH Payload</SelectItem>
                              <SelectItem value="json_field">
                                {locale === "ko" ? "JSON 내부 필드" : "JSON nested field"}
                              </SelectItem>
                              <SelectItem value="protobuf_field">
                                {locale === "ko" ? "Protobuf / gRPC 필드 번호" : "Protobuf / gRPC field #"}
                              </SelectItem>
                            </SelectContent>
                          </Select>

                          {activePipe.framing.targetScope === "json_field" && (
                            <Input
                              value={activePipe.framing.jsonFieldPath}
                              onChange={(e) =>
                                updateActivePipe((p) => ({
                                  ...p,
                                  framing: { ...p.framing, jsonFieldPath: e.target.value },
                                }))
                              }
                              placeholder="e.g. data or body.enc"
                              aria-label="JSON field path"
                              className="h-7 bg-background font-mono text-xs"
                            />
                          )}

                          {activePipe.framing.targetScope === "protobuf_field" && (
                            <Input
                              type="number"
                              min={1}
                              value={activePipe.framing.protobufFieldNumber}
                              onChange={(e) =>
                                updateActivePipe((p) => ({
                                  ...p,
                                  framing: {
                                    ...p.framing,
                                    protobufFieldNumber: Math.max(
                                      1,
                                      Number.parseInt(e.target.value, 10) || 1,
                                    ),
                                  },
                                }))
                              }
                              aria-label="Protobuf field number"
                              className="h-7 bg-background font-mono text-xs tabular-nums"
                            />
                          )}
                        </div>

                        {activePipe.framing.targetScope === "delimiter" && (
                          <div className="grid grid-cols-2 gap-2">
                            <Input
                              value={activePipe.framing.delimiterStart}
                              onChange={(e) =>
                                updateActivePipe((p) => ({
                                  ...p,
                                  framing: { ...p.framing, delimiterStart: e.target.value },
                                }))
                              }
                              placeholder="Start delimiter (e.g. |)"
                              aria-label="Start delimiter"
                              className="h-7 bg-background font-mono text-xs"
                            />
                            <Input
                              value={activePipe.framing.delimiterEnd}
                              onChange={(e) =>
                                updateActivePipe((p) => ({
                                  ...p,
                                  framing: { ...p.framing, delimiterEnd: e.target.value },
                                }))
                              }
                              placeholder="End delimiter (optional)"
                              aria-label="End delimiter"
                              className="h-7 bg-background font-mono text-xs"
                            />
                          </div>
                        )}

                        {activePipe.framing.targetScope === "offset" && (
                          <div className="grid grid-cols-2 gap-2">
                            <div className="space-y-1">
                              <label
                                htmlFor="codec-skip-prefix"
                                className="text-xs text-muted-foreground"
                              >
                                {t("tcp.codecSkipBytes")}
                              </label>
                              <Input
                                id="codec-skip-prefix"
                                type="number"
                                min={0}
                                max={512}
                                value={activePipe.framing.skipPrefixBytes}
                                onChange={(e) =>
                                  updateActivePipe((p) => ({
                                    ...p,
                                    framing: {
                                      ...p.framing,
                                      skipPrefixBytes: Math.max(
                                        0,
                                        Number.parseInt(e.target.value, 10) || 0,
                                      ),
                                    },
                                  }))
                                }
                                className="h-7 bg-background font-mono text-xs tabular-nums"
                              />
                            </div>
                            <div className="space-y-1">
                              <label
                                htmlFor="codec-skip-suffix"
                                className="text-xs text-muted-foreground"
                              >
                                {t("tcp.codecSkipSuffix")}
                              </label>
                              <Input
                                id="codec-skip-suffix"
                                type="number"
                                min={0}
                                max={512}
                                value={activePipe.framing.skipSuffixBytes}
                                onChange={(e) =>
                                  updateActivePipe((p) => ({
                                    ...p,
                                    framing: {
                                      ...p.framing,
                                      skipSuffixBytes: Math.max(
                                        0,
                                        Number.parseInt(e.target.value, 10) || 0,
                                      ),
                                    },
                                  }))
                                }
                                className="h-7 bg-background font-mono text-xs tabular-nums"
                              />
                            </div>
                          </div>
                        )}
                      </div>

                      {/* Length Header Auto-Recalc */}
                      <div className="space-y-2 rounded-md border border-border bg-card p-3">
                        <div className="text-xs font-semibold text-foreground">
                          {locale === "ko"
                            ? "재암호화 시 길이 헤더 자동 재계산"
                            : "Length Header Recalculation on Re-Encrypt"}
                        </div>
                        <div className="flex flex-wrap items-center gap-2">
                          <div className="w-36">
                            <Select
                              value={activePipe.framing.lengthFieldKind}
                              onValueChange={(v) =>
                                updateActivePipe((p) => ({
                                  ...p,
                                  framing: {
                                    ...p.framing,
                                    lengthFieldKind:
                                      v as TcpCodecDirectionPipelineDto["framing"]["lengthFieldKind"],
                                  },
                                }))
                              }
                            >
                              <SelectTrigger aria-label="Length field format" className="h-7 bg-background text-xs">
                                <SelectValue />
                              </SelectTrigger>
                              <SelectContent>
                                <SelectItem value="none">None</SelectItem>
                                <SelectItem value="u16_be">2B Big-Endian (u16)</SelectItem>
                                <SelectItem value="u16_le">2B Little-Endian (u16)</SelectItem>
                                <SelectItem value="u32_be">4B Big-Endian (u32)</SelectItem>
                                <SelectItem value="u32_le">4B Little-Endian (u32)</SelectItem>
                              </SelectContent>
                            </Select>
                          </div>
                          {activePipe.framing.lengthFieldKind !== "none" && (
                            <>
                              <div className="flex items-center gap-1">
                                <span className="text-xs text-muted-foreground">Offset:</span>
                                <Input
                                  type="number"
                                  min={0}
                                  value={activePipe.framing.lengthFieldOffset}
                                  onChange={(e) =>
                                    updateActivePipe((p) => ({
                                      ...p,
                                      framing: {
                                        ...p.framing,
                                        lengthFieldOffset: Math.max(
                                          0,
                                          Number.parseInt(e.target.value, 10) || 0,
                                        ),
                                      },
                                    }))
                                  }
                                  aria-label="Length field byte offset"
                                  className="h-7 w-16 bg-background font-mono text-xs tabular-nums"
                                />
                              </div>
                              <label className="inline-flex cursor-pointer items-center gap-1.5 text-xs text-foreground">
                                <Switch
                                  checked={activePipe.framing.lengthIncludesHeader}
                                  onCheckedChange={(v) =>
                                    updateActivePipe((p) => ({
                                      ...p,
                                      framing: { ...p.framing, lengthIncludesHeader: v },
                                    }))
                                  }
                                  aria-label="Length includes header"
                                />
                                <span>{locale === "ko" ? "헤더 포함 길이" : "Includes header"}</span>
                              </label>
                            </>
                          )}
                        </div>
                      </div>

                      {/* Trailer Checksum / MAC Auto-Recalc */}
                      <div className="space-y-2 rounded-md border border-border bg-card p-3">
                        <div className="text-xs font-semibold text-foreground">
                          {locale === "ko"
                            ? "재암호화 시 트레일러 체크섬 / MAC 자동 재계산"
                            : "Trailer Checksum / MAC Recalculation on Re-Encrypt"}
                        </div>
                        <div className="flex flex-wrap items-center gap-2">
                          <div className="w-36">
                            <Select
                              value={activePipe.framing.checksumKind}
                              onValueChange={(v) =>
                                updateActivePipe((p) => ({
                                  ...p,
                                  framing: {
                                    ...p.framing,
                                    checksumKind:
                                      v as TcpCodecDirectionPipelineDto["framing"]["checksumKind"],
                                  },
                                }))
                              }
                            >
                              <SelectTrigger aria-label="Checksum algorithm" className="h-7 bg-background text-xs">
                                <SelectValue />
                              </SelectTrigger>
                              <SelectContent>
                                <SelectItem value="none">None</SelectItem>
                                <SelectItem value="crc32_be">CRC32 BE (4B)</SelectItem>
                                <SelectItem value="crc32_le">CRC32 LE (4B)</SelectItem>
                                <SelectItem value="md5">MD5 (16B)</SelectItem>
                                <SelectItem value="sha1">SHA-1 (20B)</SelectItem>
                                <SelectItem value="sha256">SHA-256 (32B)</SelectItem>
                                <SelectItem value="hmac_sha256">HMAC-SHA256 (32B)</SelectItem>
                              </SelectContent>
                            </Select>
                          </div>
                          {activePipe.framing.checksumKind !== "none" && (
                            <div className="w-40">
                              <Select
                                value={activePipe.framing.checksumScope}
                                onValueChange={(v) =>
                                  updateActivePipe((p) => ({
                                    ...p,
                                    framing: {
                                      ...p.framing,
                                      checksumScope: v as "body" | "header_and_body",
                                    },
                                  }))
                                }
                              >
                                <SelectTrigger aria-label="Checksum scope" className="h-7 bg-background text-xs">
                                  <SelectValue />
                                </SelectTrigger>
                                <SelectContent>
                                  <SelectItem value="header_and_body">Header + Body</SelectItem>
                                  <SelectItem value="body">Encrypted Body Only</SelectItem>
                                </SelectContent>
                              </Select>
                            </div>
                          )}
                          {activePipe.framing.checksumKind === "hmac_sha256" && (
                            <Input
                              value={activePipe.framing.checksumKey}
                              onChange={(e) =>
                                updateActivePipe((p) => ({
                                  ...p,
                                  framing: { ...p.framing, checksumKey: e.target.value },
                                }))
                              }
                              placeholder="HMAC key"
                              aria-label="HMAC checksum key"
                              className="h-7 w-40 bg-background font-mono text-xs"
                            />
                          )}
                        </div>
                      </div>
                    </div>
                  )}

                  {/* TAB 3: MATCH RULES & DYNAMIC HANDSHAKE KEYS */}
                  {tab === "scope" && (
                    <div className="space-y-3">
                      <div className="space-y-2.5 rounded-md border border-border bg-card p-3">
                        <div className="text-xs font-semibold text-foreground">
                          {locale === "ko"
                            ? "평문·하트비트 제외 조건 (Match Rules)"
                            : "Packet Match & Plaintext Skip Rules"}
                        </div>
                        <div className="grid grid-cols-2 gap-2">
                          <div className="space-y-1">
                            <label htmlFor="codec-min-bytes" className="text-xs text-muted-foreground">
                              {locale === "ko" ? "최소 패킷 길이 (B)" : "Min packet bytes"}
                            </label>
                            <Input
                              id="codec-min-bytes"
                              type="number"
                              min={0}
                              value={activePipe.matchRule.minBytes}
                              onChange={(e) =>
                                updateActivePipe((p) => ({
                                  ...p,
                                  matchRule: {
                                    ...p.matchRule,
                                    minBytes: Math.max(0, Number.parseInt(e.target.value, 10) || 0),
                                  },
                                }))
                              }
                              className="h-7 bg-background font-mono text-xs tabular-nums"
                            />
                          </div>
                          <div className="space-y-1">
                            <label htmlFor="codec-start-after" className="text-xs text-muted-foreground">
                              {locale === "ko" ? "N번 패킷 이후부터 적용" : "Start after packet #"}
                            </label>
                            <Input
                              id="codec-start-after"
                              type="number"
                              min={0}
                              value={activePipe.matchRule.startAfterPacket}
                              onChange={(e) =>
                                updateActivePipe((p) => ({
                                  ...p,
                                  matchRule: {
                                    ...p.matchRule,
                                    startAfterPacket: Math.max(
                                      0,
                                      Number.parseInt(e.target.value, 10) || 0,
                                    ),
                                  },
                                }))
                              }
                              className="h-7 bg-background font-mono text-xs tabular-nums"
                            />
                          </div>
                          <div className="space-y-1">
                            <label htmlFor="codec-magic-hex" className="text-xs text-muted-foreground">
                              {locale === "ko" ? "시작 Magic 바이트 (Hex)" : "Magic prefix (Hex)"}
                            </label>
                            <Input
                              id="codec-magic-hex"
                              value={activePipe.matchRule.magicPrefixHex}
                              onChange={(e) =>
                                updateActivePipe((p) => ({
                                  ...p,
                                  matchRule: { ...p.matchRule, magicPrefixHex: e.target.value },
                                }))
                              }
                              placeholder="e.g. aa 55"
                              className="h-7 bg-background font-mono text-xs"
                            />
                          </div>
                          <div className="space-y-1">
                            <label htmlFor="codec-target-filter" className="text-xs text-muted-foreground">
                              {t("tcp.codecTargetFilter")}
                            </label>
                            <Input
                              id="codec-target-filter"
                              value={activePipe.matchRule.targetFilter}
                              onChange={(e) =>
                                updateActivePipe((p) => ({
                                  ...p,
                                  matchRule: { ...p.matchRule, targetFilter: e.target.value },
                                }))
                              }
                              placeholder="e.g. :9100"
                              className="h-7 bg-background font-mono text-xs"
                            />
                          </div>
                        </div>

                        <label className="inline-flex cursor-pointer items-center gap-2 pt-1 text-xs text-foreground">
                          <Switch
                            checked={activePipe.matchRule.skipIfPlaintext}
                            onCheckedChange={(v) =>
                              updateActivePipe((p) => ({
                                ...p,
                                matchRule: { ...p.matchRule, skipIfPlaintext: v },
                              }))
                            }
                            aria-label="Skip already plaintext packets"
                          />
                          <span>
                            {locale === "ko"
                              ? "이미 평문(JSON / MQTT 제어 프레임 / PING)이면 건너뛰기"
                              : "Skip packets already readable as plaintext (JSON / MQTT control / PING)"}
                          </span>
                        </label>
                      </div>

                      {/* Dynamic Handshake Key Extractors */}
                      <div className="overflow-hidden rounded-md border border-border bg-card">
                        <div className="flex items-center justify-between gap-2 p-3">
                          <div className="text-xs font-semibold text-foreground">
                            {locale === "ko"
                              ? "핸드셰이크 동적 세션 키 자동 추출"
                              : "Dynamic Handshake Session Key Extraction"}
                          </div>
                          <Button
                            type="button"
                            size="xs"
                            variant="outline"
                            onClick={() =>
                              setDraft((prev) => ({
                                ...prev,
                                dynamicKeyRules: [
                                  ...prev.dynamicKeyRules,
                                  createDefaultDynamicKeyRule(),
                                ],
                              }))
                            }
                            className="gap-1"
                          >
                            <Plus className="h-3 w-3" aria-hidden="true" />
                            <span>{t("tcp.codecAddDynRule")}</span>
                          </Button>
                        </div>

                        {draft.dynamicKeyRules.length === 0 ? (
                          <p className="border-t border-border px-3 py-2.5 text-xs text-muted-foreground">
                            {locale === "ko"
                              ? "로그인/첫 패킷에서 서버가 내려주는 세션 키(JSON 필드, 정규식, 바이트 오프셋)를 추출해 해당 연결의 파이프라인 변수(예: session_key)에 자동 바인딩합니다."
                              : "Extract per-session keys from handshake packets (JSON field, regex, or byte offset) and bind them to stage keyVar/ivVar for that TCP connection."}
                          </p>
                        ) : (
                          <div className="divide-y divide-border border-t border-border">
                            {draft.dynamicKeyRules.map((rule, rIdx) => (
                              <div
                                key={rule.id || rIdx}
                                className="space-y-2 p-3"
                              >
                                <div className="flex flex-wrap items-center gap-1.5">
                                  <Switch
                                    checked={rule.enabled}
                                    onCheckedChange={(v) =>
                                      setDraft((prev) => ({
                                        ...prev,
                                        dynamicKeyRules: prev.dynamicKeyRules.map((r, i) =>
                                          i === rIdx ? { ...r, enabled: v } : r,
                                        ),
                                      }))
                                    }
                                    aria-label={`${t("common.enable")} #${rIdx + 1}`}
                                  />
                                  <Input
                                    value={rule.varName}
                                    onChange={(e) =>
                                      setDraft((prev) => ({
                                        ...prev,
                                        dynamicKeyRules: prev.dynamicKeyRules.map((r, i) =>
                                          i === rIdx ? { ...r, varName: e.target.value } : r,
                                        ),
                                      }))
                                    }
                                    placeholder="session_key"
                                    aria-label={t("common.name")}
                                    className="h-7 w-28 font-mono text-xs"
                                  />
                                  <Select
                                    value={rule.direction}
                                    onValueChange={(v) =>
                                      setDraft((prev) => ({
                                        ...prev,
                                        dynamicKeyRules: prev.dynamicKeyRules.map((r, i) =>
                                          i === rIdx
                                            ? { ...r, direction: v as TcpDynamicKeyRuleDto["direction"] }
                                            : r,
                                        ),
                                      }))
                                    }
                                  >
                                    <SelectTrigger aria-label={t("tcp.colDirection")} className="h-7 min-w-[96px] text-xs">
                                      <SelectValue />
                                    </SelectTrigger>
                                    <SelectContent>
                                      <SelectItem value="S->C">S-&gt;C</SelectItem>
                                      <SelectItem value="C->S">C-&gt;S</SelectItem>
                                      <SelectItem value="any">Any</SelectItem>
                                    </SelectContent>
                                  </Select>
                                  <Input
                                    type="number"
                                    min={0}
                                    value={rule.packetSeq}
                                    onChange={(e) =>
                                      setDraft((prev) => ({
                                        ...prev,
                                        dynamicKeyRules: prev.dynamicKeyRules.map((r, i) =>
                                          i === rIdx
                                            ? {
                                                ...r,
                                                packetSeq: Math.max(
                                                  0,
                                                  Number.parseInt(e.target.value, 10) || 0,
                                                ),
                                              }
                                            : r,
                                        ),
                                      }))
                                    }
                                    aria-label="Packet sequence number"
                                    placeholder="seq #"
                                    className="h-7 w-16 font-mono text-xs tabular-nums"
                                  />
                                  <Select
                                    value={rule.extractMode}
                                    onValueChange={(v) =>
                                      setDraft((prev) => ({
                                        ...prev,
                                        dynamicKeyRules: prev.dynamicKeyRules.map((r, i) =>
                                          i === rIdx
                                            ? {
                                                ...r,
                                                extractMode:
                                                  v as TcpDynamicKeyRuleDto["extractMode"],
                                              }
                                            : r,
                                        ),
                                      }))
                                    }
                                  >
                                    <SelectTrigger aria-label={t("common.type")} className="h-7 min-w-[136px] text-xs">
                                      <SelectValue />
                                    </SelectTrigger>
                                    <SelectContent>
                                      <SelectItem value="json_field">JSON field</SelectItem>
                                      <SelectItem value="offset">Byte offset</SelectItem>
                                      <SelectItem value="regex">Regex group 1</SelectItem>
                                    </SelectContent>
                                  </Select>
                                  <Button
                                    type="button"
                                    size="icon-xs"
                                    variant="ghost"
                                    aria-label={t("common.delete")}
                                    onClick={() =>
                                      setDraft((prev) => ({
                                        ...prev,
                                        dynamicKeyRules: prev.dynamicKeyRules.filter(
                                          (_, i) => i !== rIdx,
                                        ),
                                      }))
                                    }
                                  >
                                    <Trash2 className="h-3 w-3" aria-hidden="true" />
                                  </Button>
                                </div>

                                <div className="flex flex-wrap items-center gap-1.5">
                                  {rule.extractMode === "json_field" && (
                                    <Input
                                      value={rule.jsonPath}
                                      onChange={(e) =>
                                        setDraft((prev) => ({
                                          ...prev,
                                          dynamicKeyRules: prev.dynamicKeyRules.map((r, i) =>
                                            i === rIdx ? { ...r, jsonPath: e.target.value } : r,
                                          ),
                                        }))
                                      }
                                      placeholder="sessionKey or auth.key"
                                      aria-label="JSON extraction path"
                                      className="h-7 flex-1 font-mono text-xs"
                                    />
                                  )}
                                  {rule.extractMode === "regex" && (
                                    <Input
                                      value={rule.regexPattern}
                                      onChange={(e) =>
                                        setDraft((prev) => ({
                                          ...prev,
                                          dynamicKeyRules: prev.dynamicKeyRules.map((r, i) =>
                                            i === rIdx ? { ...r, regexPattern: e.target.value } : r,
                                          ),
                                        }))
                                      }
                                      placeholder="key=([0-9a-fA-F]{32})"
                                      aria-label={t("filter.regex")}
                                      className="h-7 flex-1 font-mono text-xs"
                                    />
                                  )}
                                  {rule.extractMode === "offset" && (
                                    <>
                                      <Input
                                        type="number"
                                        min={0}
                                        value={rule.offset}
                                        onChange={(e) =>
                                          setDraft((prev) => ({
                                            ...prev,
                                            dynamicKeyRules: prev.dynamicKeyRules.map((r, i) =>
                                              i === rIdx
                                                ? {
                                                    ...r,
                                                    offset: Math.max(
                                                      0,
                                                      Number.parseInt(e.target.value, 10) || 0,
                                                    ),
                                                  }
                                                : r,
                                            ),
                                          }))
                                        }
                                        aria-label={t("hex.offset")}
                                        className="h-7 w-20 font-mono text-xs tabular-nums"
                                      />
                                      <Input
                                        type="number"
                                        min={1}
                                        value={rule.length}
                                        onChange={(e) =>
                                          setDraft((prev) => ({
                                            ...prev,
                                            dynamicKeyRules: prev.dynamicKeyRules.map((r, i) =>
                                              i === rIdx
                                                ? {
                                                    ...r,
                                                    length: Math.max(
                                                      1,
                                                      Number.parseInt(e.target.value, 10) || 16,
                                                    ),
                                                  }
                                                : r,
                                            ),
                                          }))
                                        }
                                        aria-label={t("tcp.colLength")}
                                        className="h-7 w-20 font-mono text-xs tabular-nums"
                                      />
                                    </>
                                  )}
                                  <Select
                                    value={rule.valueEncoding}
                                    onValueChange={(v) =>
                                      setDraft((prev) => ({
                                        ...prev,
                                        dynamicKeyRules: prev.dynamicKeyRules.map((r, i) =>
                                          i === rIdx
                                            ? {
                                                ...r,
                                                valueEncoding:
                                                  v as TcpDynamicKeyRuleDto["valueEncoding"],
                                              }
                                            : r,
                                        ),
                                      }))
                                    }
                                  >
                                    <SelectTrigger aria-label={t("common.type")} className="h-7 min-w-[116px] text-xs">
                                      <SelectValue />
                                    </SelectTrigger>
                                    <SelectContent>
                                      <SelectItem value="hex">Hex</SelectItem>
                                      <SelectItem value="base64">Base64</SelectItem>
                                      <SelectItem value="utf8">UTF-8</SelectItem>
                                      <SelectItem value="raw">Raw bytes</SelectItem>
                                    </SelectContent>
                                  </Select>
                                </div>
                              </div>
                            ))}
                          </div>
                        )}
                      </div>
                    </div>
                  )}

                  {/* TAB 4: RHAI CUSTOM SCRIPT ESCAPE HATCH */}
                  {tab === "script" && (
                    <div className="flex h-full flex-col gap-2">
                      <div className="flex flex-wrap items-center justify-between gap-2 text-xs">
                        <span className="text-muted-foreground">
                          {locale === "ko"
                            ? "표준 파이프라인으로 풀리지 않는 국산/자체 암호화(SEED, ARIA, XXTEA, 커스텀 비트연산 등)를 Rhai로 직접 작성합니다."
                            : "Write custom decrypt(bytes, ctx) / encrypt(plaintext, ctx) logic in Rhai for proprietary ciphers or custom binary frames."}
                        </span>
                        <span className="rounded-sm border border-[var(--info-border)] bg-[var(--info-bg)] px-1.5 py-0.5 font-mono text-xs text-[var(--info-fg)]">
                          mode = script
                        </span>
                      </div>
                      <textarea
                        value={draft.rhaiScript}
                        onChange={(e) =>
                          setDraft((prev) => ({
                            ...prev,
                            mode: "script",
                            rhaiScript: e.target.value,
                          }))
                        }
                        aria-label={t("tcp.codecTabScript")}
                        spellCheck={false}
                        autoCapitalize="off"
                        autoCorrect="off"
                        className="min-h-[300px] flex-1 resize-none rounded-md border border-border bg-card p-3 font-mono text-xs leading-relaxed text-foreground focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring"
                      />
                    </div>
                  )}
                </div>
              </>
            )}
          </div>

          {/* RIGHT COLUMN: Sticky Live Decrypt Test & Byte Map */}
          <div className="flex min-h-0 flex-col overflow-hidden bg-[var(--chrome)]/35">
            <div className="shrink-0 space-y-2 border-b border-border bg-[var(--chrome)] px-4 py-2.5">
              <div className="flex items-center justify-between gap-2">
                <span className="text-xs font-semibold text-foreground">
                  {t("tcp.codecLiveTest")}
                </span>
                <span className="sr-only" role="status" aria-live="polite">
                  {previewLoading ? t("common.loading") : ""}
                </span>
                {previewLoading && (
                  <RefreshCw
                    className="h-3.5 w-3.5 motion-safe:animate-spin text-muted-foreground"
                    aria-hidden="true"
                  />
                )}
              </div>

              <div className="flex flex-wrap items-center gap-1.5">
                <div className="min-w-[180px] flex-1">
                  <Select value={sampleSource} onValueChange={setSampleSource}>
                    <SelectTrigger aria-label={t("tcp.codecSamplePacket")} className="h-7 bg-background text-xs">
                      <SelectValue placeholder={t("tcp.codecSamplePacket")} />
                    </SelectTrigger>
                    <SelectContent>
                      {listenerPackets.map((p) => (
                        <SelectItem key={p.id} value={`pkt:${p.id}`}>
                          #{p.id} [{p.direction}] {p.target} ({p.length} B)
                        </SelectItem>
                      ))}
                      <SelectItem value="custom">{t("tcp.codecCustomInput")}</SelectItem>
                    </SelectContent>
                  </Select>
                </div>

                {sampleSource === "custom" && (
                  <>
                    <div className="min-w-[96px]">
                      <Select
                        value={customInputFormat}
                        onValueChange={(v) => setCustomInputFormat(v as "hex" | "base64")}
                      >
                        <SelectTrigger aria-label={t("common.type")} className="h-7 min-w-[96px] bg-background text-xs">
                          <SelectValue />
                        </SelectTrigger>
                        <SelectContent>
                          <SelectItem value="hex">Hex</SelectItem>
                          <SelectItem value="base64">Base64</SelectItem>
                        </SelectContent>
                      </Select>
                    </div>
                    <div className="min-w-[96px]">
                      <Select
                        value={previewDirection}
                        onValueChange={(v) => setPreviewDirection(v as "C->S" | "S->C")}
                      >
                        <SelectTrigger aria-label={t("tcp.colDirection")} className="h-7 min-w-[96px] bg-background text-xs">
                          <SelectValue />
                        </SelectTrigger>
                        <SelectContent>
                          <SelectItem value="C->S">C-&gt;S</SelectItem>
                          <SelectItem value="S->C">S-&gt;C</SelectItem>
                        </SelectContent>
                      </Select>
                    </div>
                  </>
                )}
              </div>

              {sampleSource === "custom" && (
                <Input
                  value={customHexOrB64}
                  onChange={(e) => setCustomHexOrB64(e.target.value)}
                  placeholder={
                    customInputFormat === "hex"
                      ? "00 48 13 56 41 2a ..."
                      : "Base64 ciphertext..."
                  }
                  aria-label={t("tcp.codecCustomInput")}
                  className="h-7 bg-background font-mono text-xs"
                />
              )}
            </div>

            {/* Live Preview Results */}
            <div
              tabIndex={0}
              aria-label={t("tcp.codecLiveTest")}
              className="min-h-0 flex-1 space-y-3 overflow-auto overscroll-contain p-4 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-inset focus-visible:ring-ring"
            >
              {/* Byte Map */}
              <div className="space-y-1.5">
                <div className="text-xs font-medium text-muted-foreground">
                  {t("tcp.codecByteMap")}
                </div>
                <ByteMapPreview
                  rawBase64={activeSample.rawBase64}
                  spans={previewResult?.byteSpans ?? []}
                />
              </div>

              {/* Stage Traces */}
              {previewResult && previewResult.stageTraces.length > 0 && (
                <div className="space-y-1.5">
                  <div className="text-xs font-medium text-muted-foreground">
                    {t("tcp.codecStageTrace")}
                  </div>
                  <div className="flex flex-wrap gap-1.5">
                    {previewResult.stageTraces.map((tr) => (
                      <span
                        key={tr.index}
                        className={cn(
                          "inline-flex items-center gap-1 rounded-sm border px-2 py-0.5 font-mono text-xs",
                          tr.ok
                            ? "border-[var(--ok-border)] bg-[var(--ok-bg)] text-[var(--ok-fg)]"
                            : "border-[var(--err-border)] bg-[var(--err-bg)] text-[var(--err-fg)]",
                        )}
                      >
                        <span>
                          #{tr.index + 1} {tr.kind.toUpperCase()}
                        </span>
                        <span className="tabular-nums">
                          ({tr.inputLen}B -&gt; {tr.outputLen}B)
                        </span>
                      </span>
                    ))}
                  </div>
                </div>
              )}

              {/* Decrypted Output or Error */}
              {!activeSample.rawBase64 ? (
                <div className="rounded-md border border-border bg-card p-3 text-xs text-muted-foreground">
                  {locale === "ko"
                    ? "위에서 샘플 패킷을 선택하거나 Hex/Base64를 입력하면 실시간 복호화 결과가 표시됩니다."
                    : "Select a captured packet or paste Hex/Base64 above to test decryption live."}
                </div>
              ) : previewResult?.skipped ? (
                <div className="rounded-md border border-border bg-card p-3 text-xs text-muted-foreground">
                  Skipped: {previewResult.skipReason}
                </div>
              ) : previewResult && !previewResult.ok ? (
                <div
                  role="alert"
                  className="flex items-start gap-2 rounded-md border border-[var(--err-border)] bg-[var(--err-bg)] p-3 text-xs text-[var(--err-fg)]"
                >
                  <AlertTriangle className="mt-0.5 h-3.5 w-3.5 shrink-0" />
                  <span className="font-mono break-all">
                    {previewResult.error || "Decryption failed"}
                  </span>
                </div>
              ) : previewResult?.ok ? (
                <div className="flex flex-col overflow-hidden rounded-md border border-border bg-card">
                  <div className="flex flex-wrap items-center justify-between gap-2 border-b border-border bg-[var(--chrome)] px-2.5 py-1.5 text-xs">
                    <div className="flex flex-wrap items-center gap-1.5">
                      <span className="rounded-sm border border-[var(--ok-border)] bg-[var(--ok-bg)] px-1.5 py-0.5 font-mono font-medium tabular-nums text-[var(--ok-fg)]">
                        OK ({previewResult.parsed.byteLen} B)
                      </span>
                      {previewResult.roundTripOk === true && (
                        <span
                          title={previewResult.roundTripNote ?? undefined}
                          className="inline-flex items-center gap-1 rounded-sm border border-[var(--ok-border)] bg-[var(--ok-bg)] px-1.5 py-0.5 text-xs text-[var(--ok-fg)]"
                        >
                          <Check className="h-3 w-3" aria-hidden="true" />
                          <span>{t("tcp.codecRoundTripOk")}</span>
                        </span>
                      )}
                      {previewResult.roundTripOk === false && (
                        <span
                          title={previewResult.roundTripNote ?? undefined}
                          className="rounded-sm border border-[var(--warn-border)] bg-[var(--warn-bg)] px-1.5 py-0.5 text-xs text-[var(--warn-fg)]"
                        >
                          {t("tcp.codecRoundTripFail")}
                        </span>
                      )}
                    </div>

                    <div className="inline-flex items-center rounded-sm border border-border bg-muted p-0.5">
                      <button
                        type="button"
                        aria-pressed={previewView === "text"}
                        onClick={() => setPreviewView("text")}
                        className={cn(
                          "h-5 rounded-xs px-1.5 text-xs font-medium transition-colors cursor-pointer focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring",
                          previewView === "text"
                            ? "bg-background text-foreground shadow-xs"
                            : "text-muted-foreground hover:text-foreground",
                        )}
                      >
                        UTF-8 / JSON
                      </button>
                      <button
                        type="button"
                        aria-pressed={previewView === "hex"}
                        onClick={() => setPreviewView("hex")}
                        className={cn(
                          "h-5 rounded-xs px-1.5 text-xs font-medium transition-colors cursor-pointer focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring",
                          previewView === "hex"
                            ? "bg-background text-foreground shadow-xs"
                            : "text-muted-foreground hover:text-foreground",
                        )}
                      >
                        Hex
                      </button>
                    </div>
                  </div>
                  <pre
                    tabIndex={0}
                    aria-label={t("tcp.viewDecrypted")}
                    className="http-editor-text max-h-64 overflow-auto overscroll-contain bg-background p-3 text-foreground focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-inset focus-visible:ring-ring"
                  >
                    {previewView === "text"
                      ? formatMaybeJson(previewResult.parsed.textUtf8 || "(empty)")
                      : formatHexDump(previewResult.plaintextBase64)}
                  </pre>
                  {previewResult.roundTripNote && (
                    <div className="border-t border-border bg-[var(--chrome)]/50 px-2.5 py-1 font-mono text-xs text-muted-foreground">
                      {previewResult.roundTripNote}
                    </div>
                  )}
                </div>
              ) : null}
            </div>
          </div>
        </div>

        {saveError && (
          <div role="alert" className="max-h-24 shrink-0 overflow-auto break-words border-t border-[var(--err-border)] bg-[var(--err-bg)] px-4 py-2 text-xs text-[var(--err-fg)]">
            <p className="font-semibold">{t("tcp.codecSaveFailed")}</p>
            <p className="whitespace-pre-wrap font-mono">{saveError}</p>
          </div>
        )}
        {/* Footer */}
        <div className="flex shrink-0 flex-wrap items-center justify-between gap-2 border-t border-border bg-[var(--chrome)] px-4 py-2.5">
          <label className="inline-flex cursor-pointer items-center gap-2 text-xs text-foreground">
            <Switch
              checked={redecryptHistory}
              onCheckedChange={setRedecryptHistory}
              aria-label={t("tcp.codecRetroactive", { count: matchingPacketCount })}
            />
            <span className="tabular-nums">
              {t("tcp.codecRetroactive", { count: matchingPacketCount })}
            </span>
          </label>

          <div className="flex items-center gap-2">
            <Button
              type="button"
              size="sm"
              variant="outline"
              onClick={() => onOpenChange(false)}
            >
              {t("common.cancel")}
            </Button>
            <Button
              type="button"
              size="sm"
              variant="default"
              disabled={saving}
              onClick={() => void handleApplyAndClose()}
              className="gap-1.5"
            >
              <KeyRound className="h-3.5 w-3.5" />
              <span>{t("tcp.codecApply")}</span>
            </Button>
          </div>
        </div>
      </DialogContent>
    </Dialog>
  );
}
