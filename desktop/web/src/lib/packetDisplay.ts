export function base64ToBytes(b64: string): Uint8Array {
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

export function bytesToBase64(bytes: Uint8Array): string {
  let bin = "";
  for (let i = 0; i < bytes.length; i += 1) {
    bin += String.fromCharCode(bytes[i]);
  }
  return btoa(bin);
}

export function formatHexDump(b64: string, maxBytes = 4096): string {
  const bytes = base64ToBytes(b64);
  if (bytes.length === 0) return "(0 bytes)";
  const lines: string[] = [];
  const limit = Math.min(bytes.length, maxBytes);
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

export function formatPlainHex(b64: string): string {
  const bytes = base64ToBytes(b64);
  const parts: string[] = [];
  for (let i = 0; i < bytes.length; i += 1) {
    parts.push(bytes[i].toString(16).padStart(2, "0"));
  }
  return parts.join(" ");
}
