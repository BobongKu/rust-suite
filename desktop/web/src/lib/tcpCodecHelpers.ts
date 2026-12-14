import type {
  TcpCodecConfigDto,
  TcpCodecDirectionPipelineDto,
  TcpCodecStageDto,
  TcpCodecStageKind,
  TcpDynamicKeyRuleDto,
  TcpFramingRuleDto,
  TcpMatchRuleDto,
} from "@/bridge/types";

export const DEFAULT_RHAI_SCRIPT = `// Custom TCP Codec Script (Rhai)
// Return decrypted Blob from decrypt(bytes, ctx) and re-encrypted Blob from encrypt(plaintext, ctx).
// Helpers: to_utf8, from_utf8, to_hex, from_hex, base64_encode, base64_decode,
//   xor_bytes, rc4, aes_cbc_decrypt, aes_cbc_encrypt, aes_ecb_decrypt, aes_ecb_encrypt,
//   aes_ctr, aes_gcm_decrypt, aes_gcm_encrypt, zlib_decompress, zlib_compress,
//   gzip_decompress, gzip_compress, crc32_be, sha256, hmac_sha256,
//   slice_bytes, concat_bytes, u16_be, u32_be, read_u16_be, read_u32_be
// ctx fields: direction ("C->S"|"S->C"), connection_id, packet_seq, target, session (Map)

fn decrypt(bytes, ctx) {
    let key = from_utf8("secret-key");
    if bytes.len() <= 2 {
        return bytes;
    }
    let body = slice_bytes(bytes, 2, bytes.len());
    xor_bytes(body, key)
}

fn encrypt(plaintext, ctx) {
    let key = from_utf8("secret-key");
    let body = xor_bytes(plaintext, key);
    concat_bytes(u16_be(body.len()), body)
}
`;

export function createDefaultStage(
  kind: TcpCodecStageKind = "aes-cbc",
  overrides: Partial<TcpCodecStageDto> = {},
): TcpCodecStageDto {
  return {
    id: `stage-${Date.now()}-${Math.random().toString(36).slice(2, 6)}`,
    enabled: true,
    kind,
    key: "",
    keyEncoding: "utf8",
    kdfSalt: "",
    kdfIterations: 10000,
    kdfKeyLen: 16,
    keyVar: "",
    ivMode: kind === "aes-gcm" ? "prepend" : "fixed",
    iv: "",
    ivEncoding: "utf8",
    ivOffset: 0,
    ivLen: kind === "aes-gcm" ? 12 : 16,
    ivVar: "",
    padding: "pkcs7",
    gcmTagMode: "append",
    gcmAad: "",
    gcmAadEncoding: "utf8",
    streamScope: "packet",
    ...overrides,
  };
}

export function createDefaultFraming(
  overrides: Partial<TcpFramingRuleDto> = {},
): TcpFramingRuleDto {
  return {
    targetScope: "whole",
    skipPrefixBytes: 0,
    skipSuffixBytes: 0,
    delimiterStart: "",
    delimiterEnd: "",
    jsonFieldPath: "",
    protobufFieldNumber: 1,
    lengthFieldKind: "none",
    lengthFieldOffset: 0,
    lengthIncludesHeader: false,
    checksumKind: "none",
    checksumScope: "header_and_body",
    checksumKey: "",
    checksumKeyEncoding: "utf8",
    ...overrides,
  };
}

export function createDefaultMatchRule(
  overrides: Partial<TcpMatchRuleDto> = {},
): TcpMatchRuleDto {
  return {
    targetFilter: "",
    minBytes: 0,
    magicPrefixHex: "",
    startAfterPacket: 0,
    skipIfPlaintext: false,
    ...overrides,
  };
}

export function createDefaultDirectionPipeline(
  overrides: Partial<TcpCodecDirectionPipelineDto> = {},
): TcpCodecDirectionPipelineDto {
  return {
    enabled: true,
    stages: [createDefaultStage("aes-cbc")],
    framing: createDefaultFraming(),
    matchRule: createDefaultMatchRule(),
    ...overrides,
  };
}

export function createDefaultTcpCodec(
  overrides: Partial<TcpCodecConfigDto> = {},
): TcpCodecConfigDto {
  return {
    enabled: false,
    mode: "pipeline",
    splitDirections: false,
    both: createDefaultDirectionPipeline(),
    c2s: createDefaultDirectionPipeline(),
    s2c: createDefaultDirectionPipeline(),
    dynamicKeyRules: [],
    rhaiScript: DEFAULT_RHAI_SCRIPT,
    ...overrides,
  };
}

export function createDefaultDynamicKeyRule(
  overrides: Partial<TcpDynamicKeyRuleDto> = {},
): TcpDynamicKeyRuleDto {
  return {
    id: `dk-${Date.now()}-${Math.random().toString(36).slice(2, 6)}`,
    enabled: true,
    varName: "session_key",
    direction: "S->C",
    packetSeq: 1,
    extractMode: "json_field",
    offset: 0,
    length: 16,
    jsonPath: "sessionKey",
    regexPattern: "",
    valueEncoding: "hex",
    ...overrides,
  };
}

export function summarizeDirectionPipeline(p: TcpCodecDirectionPipelineDto): string {
  if (!p.enabled) return "";
  const active = p.stages.filter((s) => s.enabled && s.kind);
  if (active.length === 0) return "";
  const chain = active.map((s) => s.kind.toUpperCase()).join(" -> ");
  if (p.framing.targetScope === "mqtt_payload") return `MQTT ${chain}`;
  if (p.framing.targetScope === "json_field" && p.framing.jsonFieldPath) {
    return `JSON(${p.framing.jsonFieldPath}) ${chain}`;
  }
  if (p.framing.targetScope === "offset" && p.framing.skipPrefixBytes > 0) {
    return `${chain} (+${p.framing.skipPrefixBytes}B)`;
  }
  return chain;
}

export function summarizeTcpCodec(cfg?: TcpCodecConfigDto | null): string {
  if (!cfg || !cfg.enabled) return "";
  if (cfg.mode === "script") return "Rhai Script";
  if (cfg.splitDirections) {
    const c = summarizeDirectionPipeline(cfg.c2s);
    const s = summarizeDirectionPipeline(cfg.s2c);
    if (c && s) return `C->S ${c} / S->C ${s}`;
    if (c) return `C->S ${c}`;
    if (s) return `S->C ${s}`;
    return "";
  }
  return summarizeDirectionPipeline(cfg.both);
}

export function computeKeyByteLength(
  key: string,
  encoding: TcpCodecStageDto["keyEncoding"],
  kdfKeyLen: number,
): { bytes: number; error?: string } {
  if (encoding === "sha256" || encoding === "pbkdf2") {
    return { bytes: Math.max(1, Math.min(64, kdfKeyLen || 16)) };
  }
  if (encoding === "hex") {
    const cleaned = key.replace(/\s+/g, "");
    if (!cleaned) return { bytes: 0 };
    if (cleaned.length % 2 !== 0 || !/^[0-9a-fA-F]+$/.test(cleaned)) {
      return { bytes: Math.floor(cleaned.length / 2), error: "Invalid hex" };
    }
    return { bytes: cleaned.length / 2 };
  }
  if (encoding === "base64") {
    const cleaned = key.replace(/\s+/g, "");
    if (!cleaned) return { bytes: 0 };
    try {
      const bin = atob(cleaned);
      return { bytes: bin.length };
    } catch {
      return { bytes: 0, error: "Invalid Base64" };
    }
  }
  return { bytes: new TextEncoder().encode(key).length };
}

export function stageUsesKey(kind: TcpCodecStageKind): boolean {
  return (
    kind === "aes-gcm" ||
    kind === "aes-cbc" ||
    kind === "aes-ecb" ||
    kind === "aes-ctr" ||
    kind === "aes-cfb" ||
    kind === "xor" ||
    kind === "rc4"
  );
}

export function stageUsesIv(kind: TcpCodecStageKind): boolean {
  return kind === "aes-gcm" || kind === "aes-cbc" || kind === "aes-ctr" || kind === "aes-cfb";
}

export function stageUsesPadding(kind: TcpCodecStageKind): boolean {
  return kind === "aes-cbc" || kind === "aes-ecb";
}

export function stageSupportsStreamScope(kind: TcpCodecStageKind): boolean {
  return kind === "rc4" || kind === "aes-ctr" || kind === "aes-cfb";
}

export interface TcpCodecPreset {
  id: string;
  labelKo: string;
  labelEn: string;
  build: () => TcpCodecConfigDto;
}

export const TCP_CODEC_PRESETS: TcpCodecPreset[] = [
  {
    id: "hts-xor",
    labelKo: "HTS (2B 길이 + XOR)",
    labelEn: "HTS (2B Len + XOR)",
    build: () =>
      createDefaultTcpCodec({
        enabled: true,
        mode: "pipeline",
        splitDirections: false,
        both: createDefaultDirectionPipeline({
          stages: [createDefaultStage("xor", { key: "hts-key-2026", keyEncoding: "utf8" })],
          framing: createDefaultFraming({
            targetScope: "offset",
            skipPrefixBytes: 2,
            lengthFieldKind: "u16_be",
            lengthFieldOffset: 0,
            lengthIncludesHeader: false,
          }),
        }),
      }),
  },
  {
    id: "aes-gcm-zlib",
    labelKo: "모바일/게임 (AES-GCM + Zlib)",
    labelEn: "Mobile/Game (AES-GCM + Zlib)",
    build: () =>
      createDefaultTcpCodec({
        enabled: true,
        mode: "pipeline",
        splitDirections: false,
        both: createDefaultDirectionPipeline({
          stages: [
            createDefaultStage("aes-gcm", {
              key: "0123456789abcdef",
              ivMode: "prepend",
              ivLen: 12,
              gcmTagMode: "append",
            }),
            createDefaultStage("zlib"),
          ],
          framing: createDefaultFraming({
            targetScope: "offset",
            skipPrefixBytes: 4,
            skipSuffixBytes: 4,
            lengthFieldKind: "u16_be",
            lengthFieldOffset: 2,
            checksumKind: "crc32_be",
            checksumScope: "header_and_body",
          }),
        }),
      }),
  },
  {
    id: "mqtt-aes-b64",
    labelKo: "MQTT (Base64 + AES-CBC)",
    labelEn: "MQTT (Base64 + AES-CBC)",
    build: () =>
      createDefaultTcpCodec({
        enabled: true,
        mode: "pipeline",
        splitDirections: false,
        both: createDefaultDirectionPipeline({
          stages: [
            createDefaultStage("base64"),
            createDefaultStage("aes-cbc", {
              key: "supersecretkey16",
              ivMode: "fixed",
              iv: "1234567890abcdef",
              padding: "pkcs7",
            }),
          ],
          framing: createDefaultFraming({ targetScope: "mqtt_payload" }),
          matchRule: createDefaultMatchRule({ skipIfPlaintext: true }),
        }),
      }),
  },
  {
    id: "json-field-aes",
    labelKo: "JSON 필드 (Base64 + AES)",
    labelEn: "JSON Field (Base64 + AES)",
    build: () =>
      createDefaultTcpCodec({
        enabled: true,
        mode: "pipeline",
        splitDirections: false,
        both: createDefaultDirectionPipeline({
          stages: [
            createDefaultStage("base64"),
            createDefaultStage("aes-cbc", {
              key: "0123456789abcdef",
              ivMode: "prepend",
              ivLen: 16,
            }),
          ],
          framing: createDefaultFraming({
            targetScope: "json_field",
            jsonFieldPath: "data",
          }),
        }),
      }),
  },
  {
    id: "split-dir-stream",
    labelKo: "양방향 비대칭 (C->S / S->C)",
    labelEn: "Split C->S / S->C",
    build: () =>
      createDefaultTcpCodec({
        enabled: true,
        mode: "pipeline",
        splitDirections: true,
        c2s: createDefaultDirectionPipeline({
          stages: [createDefaultStage("rc4", { key: "client-key", streamScope: "connection" })],
        }),
        s2c: createDefaultDirectionPipeline({
          stages: [createDefaultStage("gzip")],
        }),
      }),
  },
  {
    id: "rhai-custom",
    labelKo: "커스텀 Rhai 스크립트",
    labelEn: "Custom Rhai Script",
    build: () =>
      createDefaultTcpCodec({
        enabled: true,
        mode: "script",
        rhaiScript: DEFAULT_RHAI_SCRIPT,
      }),
  },
];
