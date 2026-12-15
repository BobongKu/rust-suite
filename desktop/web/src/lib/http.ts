export interface ParsedHttpInspector {
  attributes: [string, string][];
  queryParams: [string, string][];
  bodyParams: [string, string][];
  cookies: [string, string][];
  requestHeaders: [string, string][];
  responseHeaders: [string, string][];
}

export type InspectorCodec = "url" | "html" | "base64" | "base64url";

export type MutationAction = "set" | "add" | "delete" | "move";

export type SelectionConvertOp =
  | "url-encode-key"
  | "url-encode-all"
  | "url-encode-unicode"
  | "url-decode"
  | "html-encode-key"
  | "html-encode-all"
  | "html-encode-numeric"
  | "html-encode-hex"
  | "html-decode"
  | "base64-encode"
  | "base64-decode"
  | "string-js"
  | "string-python"
  | "string-sql";

interface SplitPreserve {
  eol: "\r\n" | "\n";
  headLines: string[];
  body: string;
  hasBodySep: boolean;
}

function splitHttpPreserveEol(raw: string): SplitPreserve {
  const eol: "\r\n" | "\n" = raw.includes("\r\n") ? "\r\n" : "\n";
  const sep = eol + eol;
  const idx = raw.indexOf(sep);
  if (idx >= 0) {
    const head = raw.slice(0, idx);
    const body = raw.slice(idx + sep.length);
    return {
      eol,
      headLines: head.length > 0 ? head.split(eol) : [],
      body,
      hasBodySep: true,
    };
  }
  const altEol = eol === "\r\n" ? "\n" : "\r\n";
  const altIdx = raw.indexOf(altEol + altEol);
  if (altIdx >= 0) {
    const head = raw.slice(0, altIdx).replace(/\r\n/g, "\n");
    const body = raw.slice(altIdx + (altEol + altEol).length);
    return {
      eol,
      headLines: head.length > 0 ? head.split("\n") : [],
      body,
      hasBodySep: true,
    };
  }
  const normHead = raw.replace(/\r\n/g, "\n");
  return {
    eol,
    headLines: normHead.length > 0 ? normHead.split("\n") : [],
    body: "",
    hasBodySep: false,
  };
}

function joinHttpPreserveEol(parts: SplitPreserve): string {
  const head = parts.headLines.join(parts.eol);
  if (parts.hasBodySep || parts.body.length > 0) {
    return `${head}${parts.eol}${parts.eol}${parts.body}`;
  }
  return head;
}

const INSPECTOR_HEAD_SCAN_LIMIT = 64 * 1024;
const INSPECTOR_BODY_PARSE_LIMIT = 256 * 1024;

export function extractHttpHead(raw: string): { head: string; bodyStart: number } {
  if (!raw) return { head: "", bodyStart: -1 };
  const sample = raw.length > INSPECTOR_HEAD_SCAN_LIMIT ? raw.slice(0, INSPECTOR_HEAD_SCAN_LIMIT) : raw;
  const crlfIdx = sample.indexOf("\r\n\r\n");
  const lfIdx = sample.indexOf("\n\n");
  if (crlfIdx >= 0 && (lfIdx < 0 || crlfIdx < lfIdx)) {
    return {
      head: sample.slice(0, crlfIdx).replace(/\r\n/g, "\n"),
      bodyStart: crlfIdx + 4,
    };
  }
  if (lfIdx >= 0) {
    return {
      head: sample.slice(0, lfIdx).replace(/\r\n/g, "\n"),
      bodyStart: lfIdx + 2,
    };
  }
  return {
    head: sample.replace(/\r\n/g, "\n"),
    bodyStart: -1,
  };
}

export function splitHttp(raw: string): { head: string; body: string; lines: string[] } {
  const norm = raw.replace(/\r\n/g, "\n");
  const idx = norm.indexOf("\n\n");
  const head = idx >= 0 ? norm.slice(0, idx) : norm;
  const body = idx >= 0 ? norm.slice(idx + 2) : "";
  return { head, body, lines: norm.split("\n") };
}

export function recalcContentLength(raw: string): string {
  if (!raw) return raw;
  const parts = splitHttpPreserveEol(raw);
  if (parts.headLines.length === 0) return raw;

  const byteLen = new TextEncoder().encode(parts.body).length;
  let hasTransferEncodingChunked = false;
  let contentLengthIdx = -1;
  let contentLengthKey = "Content-Length";

  for (let i = 1; i < parts.headLines.length; i++) {
    const line = parts.headLines[i];
    const sep = line.indexOf(":");
    if (sep <= 0) continue;
    const key = line.slice(0, sep).trim();
    const lower = key.toLowerCase();
    if (lower === "content-length" && contentLengthIdx < 0) {
      contentLengthIdx = i;
      contentLengthKey = key;
    } else if (lower === "transfer-encoding" && line.slice(sep + 1).toLowerCase().includes("chunked")) {
      hasTransferEncodingChunked = true;
    }
  }

  if (hasTransferEncodingChunked) {
    return joinHttpPreserveEol(parts);
  }

  if (contentLengthIdx >= 0) {
    parts.headLines[contentLengthIdx] = `${contentLengthKey}: ${byteLen}`;
  } else if (byteLen > 0) {
    parts.headLines.push(`Content-Length: ${byteLen}`);
  }

  return joinHttpPreserveEol(parts);
}

export function parseInspector(requestRaw: string, responseRaw: string): ParsedHttpInspector {
  const reqHeadInfo = extractHttpHead(requestRaw || "");
  const respHeadInfo = extractHttpHead(responseRaw || "");

  const reqLines = reqHeadInfo.head.split("\n").filter((l) => l.length > 0);
  const startParts = (reqLines[0] ?? "").split(" ");
  const method = startParts[0] ?? "";
  const target = startParts[1] ?? "";
  const proto = startParts[2] ?? "";

  const attributes: [string, string][] = [];
  if (method) attributes.push(["Method", method]);
  if (target) attributes.push(["Path", target.split("?")[0]]);
  if (proto) attributes.push(["Protocol", proto]);

  const queryParams: [string, string][] = [];
  const qIdx = target.indexOf("?");
  if (qIdx >= 0) {
    const qs = target.slice(qIdx + 1);
    for (const pair of qs.split("&")) {
      if (!pair) continue;
      const eq = pair.indexOf("=");
      if (eq >= 0) queryParams.push([pair.slice(0, eq), pair.slice(eq + 1)]);
      else queryParams.push([pair, ""]);
    }
  }

  const requestHeaders: [string, string][] = [];
  const cookies: [string, string][] = [];
  for (let i = 1; i < reqLines.length; i++) {
    const sep = reqLines[i].indexOf(":");
    if (sep <= 0) continue;
    const k = reqLines[i].slice(0, sep).trim();
    const v = reqLines[i].slice(sep + 1).trim();
    requestHeaders.push([k, v]);
    if (k.toLowerCase() === "cookie") {
      for (const c of v.split(";")) {
        const eq = c.indexOf("=");
        if (eq > 0) cookies.push([c.slice(0, eq).trim(), c.slice(eq + 1).trim()]);
      }
    }
  }

  const bodyParams: [string, string][] = [];
  const rawBodyLen =
    reqHeadInfo.bodyStart >= 0 ? (requestRaw || "").length - reqHeadInfo.bodyStart : 0;
  if (reqHeadInfo.bodyStart >= 0 && rawBodyLen > 0 && rawBodyLen <= INSPECTOR_BODY_PARSE_LIMIT) {
    const bodyTrim = (requestRaw || "").slice(reqHeadInfo.bodyStart).trim();
    if (bodyTrim.startsWith("{") && bodyTrim.endsWith("}")) {
      try {
        const obj = JSON.parse(bodyTrim) as Record<string, unknown>;
        for (const [k, v] of Object.entries(obj)) {
          bodyParams.push([k, typeof v === "string" ? v : JSON.stringify(v)]);
        }
      } catch {
        /* non-JSON body */
      }
    } else if (bodyTrim.includes("=") && !bodyTrim.includes("\n")) {
      for (const pair of bodyTrim.split("&")) {
        const eq = pair.indexOf("=");
        if (eq > 0) bodyParams.push([pair.slice(0, eq), pair.slice(eq + 1)]);
      }
    }
  }

  const responseHeaders: [string, string][] = [];
  const respLines = respHeadInfo.head.split("\n").filter((l) => l.length > 0);
  for (let i = 1; i < respLines.length; i++) {
    const sep = respLines[i].indexOf(":");
    if (sep <= 0) continue;
    responseHeaders.push([respLines[i].slice(0, sep).trim(), respLines[i].slice(sep + 1).trim()]);
  }

  return { attributes, queryParams, bodyParams, cookies, requestHeaders, responseHeaders };
}

function mutateTupleList(
  list: [string, string][],
  action: MutationAction,
  idx: number,
  name?: string,
  value?: string,
  delta?: number,
): [string, string][] {
  const next = list.map(([k, v]): [string, string] => [k, v]);
  if (action === "set") {
    if (idx >= 0 && idx < next.length) {
      next[idx] = [name ?? next[idx][0], value ?? next[idx][1]];
    }
  } else if (action === "add") {
    const entry: [string, string] = [name ?? "", value ?? ""];
    if (idx >= 0 && idx < next.length) {
      next.splice(idx, 0, entry);
    } else {
      next.push(entry);
    }
  } else if (action === "delete") {
    if (idx >= 0 && idx < next.length) {
      next.splice(idx, 1);
    }
  } else if (action === "move") {
    const targetIdx = idx + (delta ?? 0);
    if (idx >= 0 && idx < next.length && targetIdx >= 0 && targetIdx < next.length && idx !== targetIdx) {
      const [item] = next.splice(idx, 1);
      next.splice(targetIdx, 0, item);
    }
  }
  return next;
}

export function mutateRequestAttribute(
  raw: string,
  attr: "method" | "path" | "version",
  nextVal: string,
): string {
  const parts = splitHttpPreserveEol(raw || "");
  if (parts.headLines.length === 0) return raw;
  const startLine = parts.headLines[0] ?? "";
  const tokens = startLine.split(" ");
  let method = tokens[0] ?? "GET";
  let target = tokens[1] ?? "/";
  let version = tokens[2] ?? "HTTP/1.1";

  const cleanVal = nextVal.replace(/[\r\n]/g, "").trim();
  if (attr === "method") {
    method = cleanVal || method;
  } else if (attr === "path") {
    const qIdx = target.indexOf("?");
    const existingQs = qIdx >= 0 ? target.slice(qIdx) : "";
    if (cleanVal.includes("?")) {
      target = cleanVal;
    } else {
      const nextPath = cleanVal || "/";
      target = `${nextPath}${existingQs}`;
    }
  } else if (attr === "version") {
    version = cleanVal || version;
  }

  parts.headLines[0] = `${method} ${target} ${version}`;
  return recalcContentLength(joinHttpPreserveEol(parts));
}

export function mutateRequestQueryParam(
  raw: string,
  action: MutationAction,
  idx: number,
  name?: string,
  value?: string,
  delta?: number,
): string {
  const parts = splitHttpPreserveEol(raw || "");
  if (parts.headLines.length === 0) return raw;
  const tokens = (parts.headLines[0] ?? "").split(" ");
  const method = tokens[0] ?? "GET";
  const target = tokens[1] ?? "/";
  const version = tokens[2] ?? "HTTP/1.1";

  const qIdx = target.indexOf("?");
  const basePath = qIdx >= 0 ? target.slice(0, qIdx) : target;
  const qs = qIdx >= 0 ? target.slice(qIdx + 1) : "";

  const pairs: [string, string][] = [];
  if (qs) {
    for (const pair of qs.split("&")) {
      if (!pair) continue;
      const eq = pair.indexOf("=");
      if (eq >= 0) pairs.push([pair.slice(0, eq), pair.slice(eq + 1)]);
      else pairs.push([pair, ""]);
    }
  }

  const nextPairs = mutateTupleList(pairs, action, idx, name, value, delta).filter(
    ([k, v]) => k.length > 0 || v.length > 0,
  );
  const nextQs = nextPairs.map(([k, v]) => `${k}=${v}`).join("&");
  const nextTarget = nextQs ? `${basePath}?${nextQs}` : basePath;

  parts.headLines[0] = `${method} ${nextTarget} ${version}`;
  return recalcContentLength(joinHttpPreserveEol(parts));
}

export function mutateRequestBodyParam(
  raw: string,
  action: MutationAction,
  idx: number,
  name?: string,
  value?: string,
  delta?: number,
): string {
  const parts = splitHttpPreserveEol(raw || "");
  if (parts.headLines.length === 0) return raw;

  const bodyTrim = parts.body.trim();
  const isJsonObject = bodyTrim.startsWith("{") && bodyTrim.endsWith("}");

  if (isJsonObject) {
    try {
      const parsed = JSON.parse(bodyTrim) as Record<string, unknown>;
      if (parsed && typeof parsed === "object" && !Array.isArray(parsed)) {
        const entries: [string, unknown][] = Object.entries(parsed);
        if (action === "set" && idx >= 0 && idx < entries.length) {
          const [oldKey, oldVal] = entries[idx];
          const nextKey = name ?? oldKey;
          let nextVal: unknown = value ?? (typeof oldVal === "string" ? oldVal : JSON.stringify(oldVal));
          if (typeof oldVal !== "string" && typeof nextVal === "string") {
            try {
              nextVal = JSON.parse(nextVal);
            } catch {
              /* keep as string if user entered plain text */
            }
          }
          entries[idx] = [nextKey, nextVal];
        } else if (action === "add") {
          const nextKey = name ?? "key";
          const nextVal: unknown = value ?? "";
          if (idx >= 0 && idx < entries.length) {
            entries.splice(idx, 0, [nextKey, nextVal]);
          } else {
            entries.push([nextKey, nextVal]);
          }
        } else if (action === "delete" && idx >= 0 && idx < entries.length) {
          entries.splice(idx, 1);
        } else if (action === "move") {
          const targetIdx = idx + (delta ?? 0);
          if (
            idx >= 0 &&
            idx < entries.length &&
            targetIdx >= 0 &&
            targetIdx < entries.length &&
            idx !== targetIdx
          ) {
            const [item] = entries.splice(idx, 1);
            entries.splice(targetIdx, 0, item);
          }
        }

        const nextObj: Record<string, unknown> = {};
        for (const [k, v] of entries) {
          nextObj[k] = v;
        }
        const pretty = parts.body.includes("\n");
        parts.body = pretty ? JSON.stringify(nextObj, null, 2) : JSON.stringify(nextObj);
        parts.hasBodySep = true;
        return recalcContentLength(joinHttpPreserveEol(parts));
      }
    } catch {
      /* fall through to form-urlencoded handling */
    }
  }

  const pairs: [string, string][] = [];
  if (bodyTrim.includes("=") && !bodyTrim.includes("\n")) {
    for (const pair of bodyTrim.split("&")) {
      const eq = pair.indexOf("=");
      if (eq > 0) pairs.push([pair.slice(0, eq), pair.slice(eq + 1)]);
    }
  }

  const nextPairs = mutateTupleList(pairs, action, idx, name, value, delta).filter(
    ([k, v]) => k.length > 0 || v.length > 0,
  );
  parts.body = nextPairs.map(([k, v]) => `${k}=${v}`).join("&");
  parts.hasBodySep = true;
  return recalcContentLength(joinHttpPreserveEol(parts));
}

export function mutateRequestCookie(
  raw: string,
  action: MutationAction,
  idx: number,
  name?: string,
  value?: string,
  delta?: number,
): string {
  const parts = splitHttpPreserveEol(raw || "");
  if (parts.headLines.length === 0) return raw;

  const cookies: [string, string][] = [];
  const cookieHeaderIndices: number[] = [];

  for (let i = 1; i < parts.headLines.length; i++) {
    const line = parts.headLines[i];
    const sep = line.indexOf(":");
    if (sep <= 0) continue;
    const key = line.slice(0, sep).trim();
    if (key.toLowerCase() === "cookie") {
      cookieHeaderIndices.push(i);
      const val = line.slice(sep + 1).trim();
      for (const c of val.split(";")) {
        const eq = c.indexOf("=");
        if (eq > 0) cookies.push([c.slice(0, eq).trim(), c.slice(eq + 1).trim()]);
      }
    }
  }

  const nextCookies = mutateTupleList(cookies, action, idx, name, value, delta).filter(
    ([k]) => k.trim().length > 0,
  );

  if (nextCookies.length === 0) {
    for (let i = cookieHeaderIndices.length - 1; i >= 0; i--) {
      parts.headLines.splice(cookieHeaderIndices[i], 1);
    }
  } else {
    const cookieLine = `Cookie: ${nextCookies.map(([k, v]) => `${k}=${v}`).join("; ")}`;
    if (cookieHeaderIndices.length > 0) {
      parts.headLines[cookieHeaderIndices[0]] = cookieLine;
      for (let i = cookieHeaderIndices.length - 1; i >= 1; i--) {
        parts.headLines.splice(cookieHeaderIndices[i], 1);
      }
    } else {
      parts.headLines.push(cookieLine);
    }
  }

  return recalcContentLength(joinHttpPreserveEol(parts));
}

export function mutateRequestHeader(
  raw: string,
  action: MutationAction,
  idx: number,
  name?: string,
  value?: string,
  delta?: number,
): string {
  const parts = splitHttpPreserveEol(raw || "");
  if (parts.headLines.length === 0) return raw;

  const headerLineIndices: number[] = [];
  const headers: [string, string][] = [];
  for (let i = 1; i < parts.headLines.length; i++) {
    const line = parts.headLines[i];
    if (!line) continue;
    const sep = line.indexOf(":");
    if (sep <= 0) continue;
    headerLineIndices.push(i);
    headers.push([line.slice(0, sep).trim(), line.slice(sep + 1).trim()]);
  }

  const isManualContentLengthEdit =
    action === "set" &&
    idx >= 0 &&
    idx < headers.length &&
    (name ?? headers[idx][0]).toLowerCase() === "content-length";

  const nextHeaders = mutateTupleList(headers, action, idx, name, value, delta).filter(
    ([k]) => k.trim().length > 0,
  );

  const nonHeaderTail: string[] = [];
  const headerIndexSet = new Set(headerLineIndices);
  for (let i = 1; i < parts.headLines.length; i++) {
    if (!headerIndexSet.has(i) && parts.headLines[i].length > 0) {
      nonHeaderTail.push(parts.headLines[i]);
    }
  }

  parts.headLines = [
    parts.headLines[0],
    ...nextHeaders.map(([k, v]) => `${k.replace(/[\r\n:]/g, "").trim()}: ${v.replace(/[\r\n]/g, "")}`),
    ...nonHeaderTail,
  ];

  const rebuilt = joinHttpPreserveEol(parts);
  return isManualContentLengthEdit ? rebuilt : recalcContentLength(rebuilt);
}

export function changeRequestMethod(raw: string): string {
  if (!raw.trim()) return raw;
  const parts = splitHttpPreserveEol(raw);
  if (parts.headLines.length === 0) return raw;

  const tokens = parts.headLines[0].split(" ");
  const method = (tokens[0] ?? "GET").toUpperCase();
  const target = tokens[1] ?? "/";
  const version = tokens[2] ?? "HTTP/1.1";

  const qIdx = target.indexOf("?");
  const basePath = qIdx >= 0 ? target.slice(0, qIdx) : target;
  const qs = qIdx >= 0 ? target.slice(qIdx + 1) : "";

  if (method === "GET" || method === "HEAD") {
    parts.headLines[0] = `POST ${basePath} ${version}`;
    const hasCt = parts.headLines.slice(1).some((l) => /^content-type\s*:/i.test(l));
    if (!hasCt) {
      parts.headLines.push("Content-Type: application/x-www-form-urlencoded");
    }
    if (qs && !parts.body) {
      parts.body = qs;
    }
    parts.hasBodySep = true;
    return recalcContentLength(joinHttpPreserveEol(parts));
  }

  const bodyTrim = parts.body.trim();
  let nextTarget = target;
  if (bodyTrim && bodyTrim.includes("=") && !bodyTrim.includes("\n") && !bodyTrim.startsWith("{")) {
    nextTarget = qs ? `${basePath}?${qs}&${bodyTrim}` : `${basePath}?${bodyTrim}`;
  }
  parts.headLines[0] = `GET ${nextTarget} ${version}`;
  parts.headLines = [
    parts.headLines[0],
    ...parts.headLines
      .slice(1)
      .filter((l) => !/^content-type\s*:/i.test(l) && !/^content-length\s*:/i.test(l)),
  ];
  parts.body = "";
  parts.hasBodySep = true;
  return joinHttpPreserveEol(parts);
}

export function changeBodyEncoding(raw: string): string {
  if (!raw.trim()) return raw;
  const parts = splitHttpPreserveEol(raw);
  if (parts.headLines.length === 0) return raw;

  let ctIdx = -1;
  let ctVal = "";
  for (let i = 1; i < parts.headLines.length; i++) {
    const m = parts.headLines[i].match(/^content-type\s*:\s*(.*)$/i);
    if (m) {
      ctIdx = i;
      ctVal = m[1].trim();
      break;
    }
  }

  const ctLower = ctVal.toLowerCase();
  const boundaryMatch = ctVal.match(/boundary=([^\s;]+)/i);

  if (ctLower.includes("multipart/form-data") && boundaryMatch) {
    const boundary = boundaryMatch[1].replace(/^"|"$/g, "");
    const chunks = parts.body.split(`--${boundary}`);
    const pairs: [string, string][] = [];
    for (const chunk of chunks) {
      const nameMatch = chunk.match(/name="([^"]+)"/i);
      if (!nameMatch) continue;
      const bodySep = chunk.includes("\r\n\r\n") ? "\r\n\r\n" : "\n\n";
      const bIdx = chunk.indexOf(bodySep);
      if (bIdx < 0) continue;
      const val = chunk.slice(bIdx + bodySep.length).replace(/\r?\n$/, "");
      pairs.push([encodeURIComponent(nameMatch[1]), encodeURIComponent(val)]);
    }
    const nextCt = "Content-Type: application/x-www-form-urlencoded";
    if (ctIdx >= 0) parts.headLines[ctIdx] = nextCt;
    else parts.headLines.push(nextCt);
    parts.body = pairs.map(([k, v]) => `${k}=${v}`).join("&");
    parts.hasBodySep = true;
    return recalcContentLength(joinHttpPreserveEol(parts));
  }

  const pairs: [string, string][] = [];
  const bodyTrim = parts.body.trim();
  if (bodyTrim.startsWith("{") && bodyTrim.endsWith("}")) {
    try {
      const obj = JSON.parse(bodyTrim) as Record<string, unknown>;
      for (const [k, v] of Object.entries(obj)) {
        pairs.push([k, typeof v === "string" ? v : JSON.stringify(v)]);
      }
    } catch {
      /* ignore */
    }
  } else if (bodyTrim.includes("=")) {
    for (const pair of bodyTrim.split("&")) {
      const eq = pair.indexOf("=");
      if (eq > 0) {
        const k = safeUrlDecode(pair.slice(0, eq));
        const v = safeUrlDecode(pair.slice(eq + 1));
        pairs.push([k, v]);
      }
    }
  }

  const boundary = "----RustSuiteFormBoundary7MA4YWxkTrZu0gW";
  const nextCt = `Content-Type: multipart/form-data; boundary=${boundary}`;
  if (ctIdx >= 0) parts.headLines[ctIdx] = nextCt;
  else parts.headLines.push(nextCt);

  const eol = parts.eol;
  const formParts = pairs.map(
    ([k, v]) =>
      `--${boundary}${eol}Content-Disposition: form-data; name="${k.replace(/"/g, '\\"')}"${eol}${eol}${v}${eol}`,
  );
  parts.body = `${formParts.join("")}--${boundary}--${eol}`;
  parts.hasBodySep = true;
  return recalcContentLength(joinHttpPreserveEol(parts));
}

const HTML_NAMED_DECODE: Record<string, string> = {
  amp: "&",
  lt: "<",
  gt: ">",
  quot: '"',
  apos: "'",
  nbsp: "\u00A0",
  copy: "\u00A9",
  reg: "\u00AE",
  trade: "\u2122",
  hellip: "...",
  laquo: "\u00AB",
  raquo: "\u00BB",
};

function decodeHtmlSafe(input: string): string {
  return input.replace(/&(#x[0-9a-fA-F]+|#\d+|[a-zA-Z][a-zA-Z0-9]+);/g, (full, ent: string) => {
    if (ent.startsWith("#x") || ent.startsWith("#X")) {
      const cp = parseInt(ent.slice(2), 16);
      if (!Number.isNaN(cp) && cp >= 0 && cp <= 0x10ffff) return String.fromCodePoint(cp);
      return full;
    }
    if (ent.startsWith("#")) {
      const cp = parseInt(ent.slice(1), 10);
      if (!Number.isNaN(cp) && cp >= 0 && cp <= 0x10ffff) return String.fromCodePoint(cp);
      return full;
    }
    const named = HTML_NAMED_DECODE[ent.toLowerCase()];
    return named !== undefined ? named : full;
  });
}

function encodeHtmlKey(input: string): string {
  return input
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;")
    .replace(/'/g, "&#39;");
}

function encodeBase64Std(input: string): string {
  const bytes = new TextEncoder().encode(input);
  let bin = "";
  for (let i = 0; i < bytes.length; i++) {
    bin += String.fromCharCode(bytes[i]);
  }
  return btoa(bin);
}

function encodeBase64Url(input: string): string {
  return encodeBase64Std(input).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
}

function decodeBase64Flexible(input: string, urlSafe: boolean): { text: string; error?: string } {
  const stripped = input.replace(/\s+/g, "");
  if (!stripped) return { text: "" };
  const normalized = urlSafe ? stripped.replace(/-/g, "+").replace(/_/g, "/") : stripped;
  if (normalized.length % 4 === 1 || !/^[A-Za-z0-9+/]+={0,2}$/.test(normalized)) {
    return { text: input, error: urlSafe ? "Invalid Base64 URL input" : "Invalid Base64 input" };
  }
  const pad = normalized.length % 4 === 0 ? "" : "=".repeat(4 - (normalized.length % 4));
  try {
    const bin = atob(normalized + pad);
    const bytes = new Uint8Array(bin.length);
    for (let i = 0; i < bin.length; i++) {
      bytes[i] = bin.charCodeAt(i);
    }
    return { text: new TextDecoder("utf-8", { fatal: false }).decode(bytes) };
  } catch {
    return { text: input, error: urlSafe ? "Invalid Base64 URL input" : "Invalid Base64 input" };
  }
}

function safeUrlDecode(input: string): string {
  const withUnicode = input.replace(/%u([0-9a-fA-F]{4})/gi, (_, hex: string) =>
    String.fromCharCode(parseInt(hex, 16)),
  );
  const plusAsSpace = withUnicode.replace(/\+/g, " ");
  try {
    return decodeURIComponent(plusAsSpace);
  } catch {
    return plusAsSpace.replace(/(?:%[0-9a-fA-F]{2})+/g, (seq) => {
      try {
        return decodeURIComponent(seq);
      } catch {
        const bytes: number[] = [];
        for (let i = 0; i < seq.length; i += 3) {
          bytes.push(parseInt(seq.slice(i + 1, i + 3), 16));
        }
        return new TextDecoder("utf-8", { fatal: false }).decode(new Uint8Array(bytes));
      }
    });
  }
}

export function applyDecodeChain(
  raw: string,
  chain: InspectorCodec[],
): { text: string; error?: string } {
  let current = raw;
  for (const codec of chain) {
    if (codec === "url") {
      try {
        const withUnicode = current.replace(/%u([0-9a-fA-F]{4})/gi, (_, hex: string) =>
          String.fromCharCode(parseInt(hex, 16)),
        );
        current = decodeURIComponent(withUnicode.replace(/\+/g, " "));
      } catch {
        return { text: current, error: "Invalid URL percent-encoding" };
      }
    } else if (codec === "html") {
      current = decodeHtmlSafe(current);
    } else if (codec === "base64") {
      const res = decodeBase64Flexible(current, false);
      if (res.error) return { text: current, error: res.error };
      current = res.text;
    } else if (codec === "base64url") {
      const res = decodeBase64Flexible(current, true);
      if (res.error) return { text: current, error: res.error };
      current = res.text;
    }
  }
  return { text: current };
}

export function applyEncodeChain(plain: string, chain: InspectorCodec[]): string {
  let current = plain;
  for (let i = chain.length - 1; i >= 0; i--) {
    const codec = chain[i];
    if (codec === "url") {
      current = encodeURIComponent(current);
    } else if (codec === "html") {
      current = encodeHtmlKey(current);
    } else if (codec === "base64") {
      current = encodeBase64Std(current);
    } else if (codec === "base64url") {
      current = encodeBase64Url(current);
    }
  }
  return current;
}

export function buildRequestFromUrl(urlStr: string): { raw: string; target: string } | null {
  const trimmed = urlStr.trim();
  if (!trimmed) return null;

  let candidate = trimmed;
  if (!/^https?:\/\//i.test(candidate)) {
    if (/^[a-zA-Z][a-zA-Z0-9+.-]*:\/\//.test(candidate)) {
      return null;
    }
    const useHttp =
      /^localhost(?:[:/]|$)/i.test(candidate) ||
      /^127\.0\.0\.1(?:[:/]|$)/.test(candidate) ||
      /:80(?:\/|$)/.test(candidate);
    candidate = `${useHttp ? "http" : "https"}://${candidate}`;
  }

  let parsed: URL;
  try {
    parsed = new URL(candidate);
  } catch {
    return null;
  }

  if (parsed.protocol !== "http:" && parsed.protocol !== "https:") {
    return null;
  }
  if (!parsed.hostname) return null;

  const pathAndQuery = `${parsed.pathname || "/"}${parsed.search || ""}`;
  const target = `${parsed.protocol}//${parsed.host}`;
  const raw = [
    `GET ${pathAndQuery} HTTP/1.1`,
    `Host: ${parsed.host}`,
    "User-Agent: RustSuite/0.1",
    "Accept: */*",
    "Connection: close",
    "",
    "",
  ].join("\r\n");

  return { raw, target };
}

export function extractLinksFromResponse(raw: string): string[] {
  if (!raw) return [];
  const { head, body } = splitHttp(raw);
  const found: string[] = [];
  const seen = new Set<string>();

  const pushLink = (candidate: string) => {
    let cleaned = candidate.trim().replace(/[.,;:)\]]+$/, "");
    if (!cleaned || cleaned === "/" || cleaned.startsWith("#")) return;
    if (/^(?:javascript|mailto|tel|data|about):/i.test(cleaned)) return;
    if (cleaned.startsWith("/*") || cleaned.startsWith("// ")) return;
    if (cleaned.length > 2048) return;
    if (!seen.has(cleaned)) {
      seen.add(cleaned);
      found.push(cleaned);
    }
  };

  for (const line of head.split("\n")) {
    const loc = line.match(/^location\s*:\s*(.+)$/i);
    if (loc) pushLink(loc[1]);
  }

  const attrRe = /(?:href|src|action|formaction|data-url|data-href)\s*=\s*(?:"([^"]+)"|'([^']+)'|([^\s>"']+))/gi;
  let m: RegExpExecArray | null;
  while ((m = attrRe.exec(body)) !== null) {
    pushLink(m[1] ?? m[2] ?? m[3] ?? "");
  }

  const urlRe = /https?:\/\/[^\s"'<>`\\()[\]{}]+/gi;
  while ((m = urlRe.exec(body)) !== null) {
    pushLink(m[0]);
  }

  const apiPathRe = /["'](\/(?:api|v\d+|graphql|auth|oauth|admin|user|users|account|rest|rpc|internal|public|static|assets|uploads|files)[A-Za-z0-9._~:/?#[\]@!$&()*+,;=%-]*)["']/gi;
  while ((m = apiPathRe.exec(body)) !== null) {
    pushLink(m[1]);
  }

  return found;
}

const URL_KEY_CHAR_SET = new Set([
  " ",
  "&",
  "=",
  "+",
  "#",
  "%",
  "?",
  ";",
  '"',
  "'",
  "<",
  ">",
  "\r",
  "\n",
  "\t",
]);

export function convertSelectionText(text: string, op: SelectionConvertOp): string {
  switch (op) {
    case "url-encode-key": {
      const encoder = new TextEncoder();
      let out = "";
      for (const ch of text) {
        const cp = ch.codePointAt(0) ?? 0;
        if (URL_KEY_CHAR_SET.has(ch) || cp < 0x20 || cp >= 0x7f) {
          for (const b of encoder.encode(ch)) {
            out += `%${b.toString(16).toUpperCase().padStart(2, "0")}`;
          }
        } else {
          out += ch;
        }
      }
      return out;
    }
    case "url-encode-all": {
      const bytes = new TextEncoder().encode(text);
      let out = "";
      for (let i = 0; i < bytes.length; i++) {
        out += `%${bytes[i].toString(16).toUpperCase().padStart(2, "0")}`;
      }
      return out;
    }
    case "url-encode-unicode": {
      let out = "";
      for (let i = 0; i < text.length; i++) {
        out += `%u${text.charCodeAt(i).toString(16).toUpperCase().padStart(4, "0")}`;
      }
      return out;
    }
    case "url-decode":
      return safeUrlDecode(text);
    case "html-encode-key":
      return encodeHtmlKey(text);
    case "html-encode-all": {
      let out = "";
      for (const ch of text) {
        if (ch === "&") out += "&amp;";
        else if (ch === "<") out += "&lt;";
        else if (ch === ">") out += "&gt;";
        else if (ch === '"') out += "&quot;";
        else if (ch === "'") out += "&#39;";
        else {
          const cp = ch.codePointAt(0) ?? 0;
          out += `&#x${cp.toString(16)};`;
        }
      }
      return out;
    }
    case "html-encode-numeric": {
      let out = "";
      for (const ch of text) {
        const cp = ch.codePointAt(0) ?? 0;
        out += `&#${cp};`;
      }
      return out;
    }
    case "html-encode-hex": {
      let out = "";
      for (const ch of text) {
        const cp = ch.codePointAt(0) ?? 0;
        out += `&#x${cp.toString(16)};`;
      }
      return out;
    }
    case "html-decode":
      return decodeHtmlSafe(text);
    case "base64-encode":
      return encodeBase64Std(text);
    case "base64-decode": {
      const res = decodeBase64Flexible(text, true);
      return res.error ? text : res.text;
    }
    case "string-js":
      return JSON.stringify(text);
    case "string-python": {
      let inner = "";
      for (let i = 0; i < text.length; i++) {
        const ch = text[i];
        const code = text.charCodeAt(i);
        if (ch === "\\") inner += "\\\\";
        else if (ch === "'") inner += "\\'";
        else if (ch === "\n") inner += "\\n";
        else if (ch === "\r") inner += "\\r";
        else if (ch === "\t") inner += "\\t";
        else if (code < 0x20 || code === 0x7f) {
          inner += `\\x${code.toString(16).padStart(2, "0")}`;
        } else {
          inner += ch;
        }
      }
      return `'${inner}'`;
    }
    case "string-sql":
      return `'${text.replace(/'/g, "''")}'`;
  }
}

function matchesHiddenHeaderPattern(headerNameLower: string, patternLower: string): boolean {
  const clean = patternLower.replace(/:$/, "");
  if (!clean) return false;
  if (clean.endsWith("*")) {
    return headerNameLower.startsWith(clean.slice(0, -1));
  }
  return headerNameLower === clean;
}

export function filterHiddenHeaders(
  raw: string,
  hiddenNames: string[],
): {
  visible: string;
  hiddenCount: number;
  hiddenNamesFound: string[];
  hiddenLines: string[];
  eol: "\r\n" | "\n";
} {
  if (!raw || hiddenNames.length === 0) {
    return {
      visible: raw,
      hiddenCount: 0,
      hiddenNamesFound: [],
      hiddenLines: [],
      eol: raw.includes("\r\n") ? "\r\n" : "\n",
    };
  }
  const patterns = hiddenNames.map((h) => h.trim().toLowerCase()).filter(Boolean);
  if (patterns.length === 0) {
    return {
      visible: raw,
      hiddenCount: 0,
      hiddenNamesFound: [],
      hiddenLines: [],
      eol: raw.includes("\r\n") ? "\r\n" : "\n",
    };
  }

  const parts = splitHttpPreserveEol(raw);
  if (parts.headLines.length <= 1) {
    return {
      visible: raw,
      hiddenCount: 0,
      hiddenNamesFound: [],
      hiddenLines: [],
      eol: parts.eol,
    };
  }

  const keptHead: string[] = [parts.headLines[0]];
  const hiddenLines: string[] = [];
  let hiddenCount = 0;
  const foundSet = new Set<string>();
  const hiddenNamesFound: string[] = [];

  for (let i = 1; i < parts.headLines.length; i++) {
    const line = parts.headLines[i];
    const sep = line.indexOf(":");
    if (sep > 0) {
      const name = line.slice(0, sep).trim();
      const lower = name.toLowerCase();
      if (patterns.some((p) => matchesHiddenHeaderPattern(lower, p))) {
        hiddenCount += 1;
        hiddenLines.push(line);
        if (!foundSet.has(name)) {
          foundSet.add(name);
          hiddenNamesFound.push(name);
        }
        continue;
      }
    }
    keptHead.push(line);
  }

  if (hiddenCount === 0) {
    return {
      visible: raw,
      hiddenCount: 0,
      hiddenNamesFound: [],
      hiddenLines: [],
      eol: parts.eol,
    };
  }

  return {
    visible: joinHttpPreserveEol({ ...parts, headLines: keptHead }),
    hiddenCount,
    hiddenNamesFound,
    hiddenLines,
    eol: parts.eol,
  };
}

export function restoreHiddenHeaders(
  editedVisible: string,
  hiddenLines: string[],
  preferredEol?: "\r\n" | "\n",
): string {
  const normalized = editedVisible.replace(/\r\n/g, "\n");
  const eol = preferredEol ?? (editedVisible.includes("\r\n") ? "\r\n" : "\n");
  if (hiddenLines.length === 0) {
    return eol === "\r\n" ? normalized.replace(/\n/g, "\r\n") : normalized;
  }

  const parts = splitHttpPreserveEol(normalized);
  parts.eol = eol;
  if (parts.headLines.length === 0) {
    return eol === "\r\n" ? normalized.replace(/\n/g, "\r\n") : normalized;
  }

  const existingNames = new Set<string>();
  for (let i = 1; i < parts.headLines.length; i++) {
    const sep = parts.headLines[i].indexOf(":");
    if (sep > 0) {
      existingNames.add(parts.headLines[i].slice(0, sep).trim().toLowerCase());
    }
  }

  for (const hiddenLine of hiddenLines) {
    const sep = hiddenLine.indexOf(":");
    const lower = sep > 0 ? hiddenLine.slice(0, sep).trim().toLowerCase() : "";
    if (!lower || !existingNames.has(lower)) {
      parts.headLines.push(hiddenLine);
    }
  }

  return joinHttpPreserveEol(parts);
}

export function formatHexDump(raw: string): string {
  const bytes = new TextEncoder().encode(raw);
  const out: string[] = [];
  for (let i = 0; i < bytes.length; i += 16) {
    const slice = bytes.slice(i, i + 16);
    const hex = Array.from(slice)
      .map((b) => b.toString(16).padStart(2, "0"))
      .join(" ")
      .padEnd(47, " ");
    const asc = Array.from(slice)
      .map((b) => (b >= 32 && b < 127 ? String.fromCharCode(b) : "."))
      .join("");
    out.push(`${i.toString(16).padStart(8, "0")}  ${hex}  ${asc}`);
  }
  return out.join("\n");
}

function escHtml(s: string): string {
  return s.replace(/&/g, "&amp;").replace(/</g, "&lt;").replace(/>/g, "&gt;");
}

function highlightRequestStartLine(line: string): string {
  const m = line.match(/^([A-Z]+)(\s+)(\S+)(\s+HTTP\/\S+)?(.*)$/);
  if (!m) return `<span class="syn-m">${escHtml(line)}</span>`;

  const [, method, sp1, target, proto = "", rest = ""] = m;
  const qIdx = target.indexOf("?");
  if (qIdx < 0) {
    return `<span class="syn-m">${escHtml(line)}</span>`;
  }

  const basePath = target.slice(0, qIdx);
  const qs = target.slice(qIdx + 1);
  const queryHtml = qs
    .split("&")
    .map((pair) => {
      if (!pair) return "";
      const eq = pair.indexOf("=");
      if (eq >= 0) {
        const k = pair.slice(0, eq);
        const v = pair.slice(eq + 1);
        return `<span style="color:var(--syn-query-key)">${escHtml(k)}</span><span class="syn-d">=</span><span style="color:var(--syn-query-val)">${escHtml(v)}</span>`;
      }
      return `<span style="color:var(--syn-query-key)">${escHtml(pair)}</span>`;
    })
    .join(`<span class="syn-d">&amp;</span>`);

  return (
    `<span class="syn-m">${escHtml(method)}${escHtml(sp1)}${escHtml(basePath)}</span>` +
    `<span class="syn-d">?</span>${queryHtml}` +
    `<span class="syn-m">${escHtml(proto)}${escHtml(rest)}</span>`
  );
}

function highlightCookieHeaderValue(rawVal: string, isSetCookie: boolean): string {
  const parts = rawVal.split(";");
  return parts
    .map((segment, idx) => {
      const leadSpace = segment.match(/^\s*/)?.[0] ?? "";
      const body = segment.slice(leadSpace.length);
      const eq = body.indexOf("=");
      if (!isSetCookie || idx === 0) {
        if (eq > 0) {
          const k = body.slice(0, eq);
          const v = body.slice(eq + 1);
          return `${escHtml(leadSpace)}<span style="color:var(--syn-cookie-key)">${escHtml(k)}</span><span class="syn-d">=</span><span style="color:var(--syn-cookie-val)">${escHtml(v)}</span>`;
        }
        return `${escHtml(leadSpace)}<span style="color:var(--syn-cookie-key)">${escHtml(body)}</span>`;
      }
      if (eq > 0) {
        const k = body.slice(0, eq);
        const v = body.slice(eq + 1);
        return `${escHtml(leadSpace)}<span class="syn-k">${escHtml(k)}</span><span class="syn-d">=</span><span class="syn-s">${escHtml(v)}</span>`;
      }
      return `${escHtml(leadSpace)}<span class="syn-k">${escHtml(body)}</span>`;
    })
    .join(`<span class="syn-d">;</span>`);
}

export function highlightHttpLine(line: string, lineIdx: number, inBody: boolean): string {
  if (lineIdx === 0) {
    return highlightRequestStartLine(line);
  }
  if (!inBody) {
    const sep = line.indexOf(":");
    if (sep > 0) {
      const headerName = line.slice(0, sep);
      const lower = headerName.trim().toLowerCase();
      const rest = line.slice(sep + 1);
      if (lower === "cookie") {
        return `<span class="syn-h">${escHtml(headerName)}:</span>${highlightCookieHeaderValue(rest, false)}`;
      }
      if (lower === "set-cookie") {
        return `<span class="syn-h">${escHtml(headerName)}:</span>${highlightCookieHeaderValue(rest, true)}`;
      }
      return `<span class="syn-h">${escHtml(line.slice(0, sep + 1))}</span>${escHtml(rest)}`;
    }
    return escHtml(line);
  }
  return escHtml(line).replace(
    /("([^"\\]|\\.)*")(\s*:)?|\b(true|false|null)\b|(-?\b\d+(?:\.\d+)?\b)/g,
    (match, str, _inner, colon, boolVal, numVal) => {
      if (str && colon) return `<span class="syn-k">${str}</span>${colon}`;
      if (str) return `<span class="syn-s">${str}</span>`;
      if (boolVal) return `<span class="syn-h">${boolVal}</span>`;
      if (numVal) return `<span class="syn-n">${numVal}</span>`;
      return match;
    },
  );
}

function isPrintableHoverText(text: string): boolean {
  if (!text) return false;
  for (let i = 0; i < text.length; i++) {
    const code = text.charCodeAt(i);
    const allowed = code === 9 || code === 10 || code === 13;
    if ((code < 32 && !allowed) || code === 127) return false;
  }
  return true;
}

export function tryAutoDecodeToken(token: string): { label: string; decoded: string } | null {
  const trimmed = token.trim();
  if (trimmed.length < 3 || trimmed.length > 4096) return null;

  if (/%[0-9a-fA-F]{2}|%u[0-9a-fA-F]{4}/i.test(trimmed)) {
    const decoded = safeUrlDecode(trimmed);
    if (decoded !== trimmed && isPrintableHoverText(decoded)) {
      return { label: "URL decoded", decoded };
    }
  }

  if (/\\u[0-9a-fA-F]{4}|\\u\{[0-9a-fA-F]{1,6}\}/.test(trimmed)) {
    const decoded = trimmed
      .replace(/\\u\{([0-9a-fA-F]{1,6})\}/g, (m, hex: string) => {
        const cp = parseInt(hex, 16);
        return !Number.isNaN(cp) && cp <= 0x10ffff ? String.fromCodePoint(cp) : m;
      })
      .replace(/\\u([0-9a-fA-F]{4})/g, (_, hex: string) =>
        String.fromCharCode(parseInt(hex, 16)),
      );
    if (decoded !== trimmed) {
      return { label: "Unicode decoded", decoded };
    }
  }

  if (/&(?:#x[0-9a-fA-F]+|#\d+|[a-zA-Z]{2,8});/.test(trimmed)) {
    const decoded = decodeHtmlSafe(trimmed);
    if (decoded !== trimmed) {
      return { label: "HTML decoded", decoded };
    }
  }

  const jwtMatch = trimmed.match(/^eyJ[A-Za-z0-9_-]+\.eyJ[A-Za-z0-9_-]+(?:\.[A-Za-z0-9_-]*)?$/);
  if (jwtMatch) {
    const parts = trimmed.split(".");
    const payloadRes = decodeBase64Flexible(parts[1], true);
    if (!payloadRes.error && payloadRes.text) {
      try {
        const parsed = JSON.parse(payloadRes.text);
        return { label: "JWT payload", decoded: JSON.stringify(parsed, null, 2) };
      } catch {
        /* not JSON */
      }
    }
  }

  if (trimmed.length >= 8 && /^[A-Za-z0-9+/=_-]+$/.test(trimmed)) {
    const isUrlSafe = trimmed.includes("-") || trimmed.includes("_");
    const res = decodeBase64Flexible(trimmed, isUrlSafe);
    if (!res.error && res.text && res.text !== trimmed && isPrintableHoverText(res.text)) {
      const reEncoded = isUrlSafe ? encodeBase64Url(res.text) : encodeBase64Std(res.text);
      const normIn = trimmed.replace(/=+$/, "");
      const normOut = reEncoded.replace(/=+$/, "");
      if (normIn === normOut) {
        return {
          label: isUrlSafe ? "Base64 URL decoded" : "Base64 decoded",
          decoded: res.text,
        };
      }
    }
  }

  return null;
}

export function toCurlCommand(host: string, requestRaw: string): string {
  const { head, body } = splitHttp(requestRaw);
  const lines = head.split("\n").filter(Boolean);
  const [method = "GET", path = "/"] = (lines[0] ?? "").split(" ");
  const headers: string[] = [];
  for (let i = 1; i < lines.length; i++) {
    const line = lines[i];
    if (/^content-length:/i.test(line) || /^host:/i.test(line)) continue;
    headers.push(`-H '${line.replace(/'/g, "'\\''")}'`);
  }
  const base = host.replace(/\/$/, "");
  const url = `${base}${path.startsWith("/") ? path : `/${path}`}`;
  const dataFlag = body.trim() ? ` --data-raw '${body.replace(/'/g, "'\\''")}'` : "";
  return `curl -i -s -k -X ${method} ${headers.join(" ")}${dataFlag} '${url}'`;
}
