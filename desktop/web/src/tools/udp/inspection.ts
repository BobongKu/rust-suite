import type { ProtocolFieldDto, ProtocolInspectionDto } from "@/bridge/types";
import { base64ToBytes, formatPlainHex } from "@/lib/packetDisplay";

const utf8 = new TextDecoder();
const euckr = new TextDecoder("euc-kr");

export function inspectUdpPreview(rawBase64: string, fields: ProtocolFieldDto[] = []): ProtocolInspectionDto {
  const bytes = base64ToBytes(rawBase64);
  const textUtf8 = utf8.decode(bytes);
  const binary = /[\u0000-\u0008\u000b\u000c\u000e-\u001f\ufffd]/u.test(textUtf8);
  return {
    detectedProtocol: binary ? "binary" : "text",
    summary: "UDP",
    byteLen: bytes.length,
    hexPreview: formatPlainHex(rawBase64),
    textUtf8,
    textEuckr: euckr.decode(bytes),
    meta: { protocolId: "udp", displayName: "UDP", category: binary ? "binary" : "text", signature: "", confidence: "", fields },
  };
}
