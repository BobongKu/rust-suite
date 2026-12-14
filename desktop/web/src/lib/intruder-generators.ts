/** Pure TypeScript sequence generators for Intruder parameter sets. */

export type IntruderGeneratorType =
  | "Simple list"
  | "Numbers"
  | "Dates"
  | "Null items"
  | "Character blocks"
  | "Case modification"
  | "Character substitution"
  | "Custom iterator"
  | "Bit flipper"
  | "Runtime file"
  | "Preset list";

export const DEFAULT_URL_ENCODE_CHARS = " !\"#$%&'()*+,/:;<=>?@[\\]^`{|}~";

export const DEFAULT_GREP_EXPRESSIONS = [
  "error",
  "exception",
  "illegal",
  "invalid",
  "fail",
  "stack",
  "access",
  "directory",
];

export function generateNumberSequence(opts: {
  from: number;
  to: number;
  step: number;
  base: "decimal" | "hex";
  minDigits: number;
  randomCount?: number;
  maxItems?: number;
}): string[] {
  const maxItems = opts.maxItems ?? 5000;
  const minDigits = Math.max(0, Math.min(16, opts.minDigits || 0));
  const formatNum = (val: number, decimals: number): string => {
    if (opts.base === "hex") {
      const hex = Math.max(0, Math.round(val)).toString(16);
      return minDigits > 0 ? hex.padStart(minDigits, "0") : hex;
    }
    const raw = decimals > 0 ? val.toFixed(decimals) : String(Math.round(val));
    if (minDigits > 0 && decimals === 0 && !raw.startsWith("-")) {
      return raw.padStart(minDigits, "0");
    }
    return raw;
  };

  if (opts.randomCount && opts.randomCount > 0) {
    const count = Math.min(maxItems, opts.randomCount);
    const lo = Math.min(opts.from, opts.to);
    const hi = Math.max(opts.from, opts.to);
    const out: string[] = [];
    for (let i = 0; i < count; i += 1) {
      const n = lo + Math.floor(Math.random() * (hi - lo + 1));
      out.push(formatNum(n, 0));
    }
    return out;
  }

  const stepMag = Math.abs(opts.step);
  if (!Number.isFinite(stepMag) || stepMag <= 0) return [];
  const step = opts.from <= opts.to ? stepMag : -stepMag;
  const decimals = Math.max(
    (String(opts.from).split(".")[1] ?? "").length,
    (String(opts.to).split(".")[1] ?? "").length,
    (String(stepMag).split(".")[1] ?? "").length,
  );
  const out: string[] = [];
  for (
    let cur = opts.from, n = 0;
    n < maxItems && (step > 0 ? cur <= opts.to + 1e-9 : cur >= opts.to - 1e-9);
    cur += step, n += 1
  ) {
    out.push(formatNum(cur, decimals));
  }
  return out;
}

export function generateDateSequence(opts: {
  fromIso: string;
  toIso: string;
  stepDays: number;
  format: "YYYY-MM-DD" | "DD/MM/YYYY" | "YYYYMMDD";
  maxItems?: number;
}): string[] {
  const start = new Date(`${opts.fromIso}T00:00:00Z`);
  const end = new Date(`${opts.toIso}T00:00:00Z`);
  if (Number.isNaN(start.getTime()) || Number.isNaN(end.getTime())) return [];
  const stepDays = Math.max(1, Math.round(opts.stepDays || 1));
  const maxItems = opts.maxItems ?? 5000;
  const dir = start <= end ? 1 : -1;
  const out: string[] = [];
  const cur = new Date(start.getTime());
  for (let i = 0; i < maxItems && (dir > 0 ? cur <= end : cur >= end); i += 1) {
    const yyyy = String(cur.getUTCFullYear());
    const mm = String(cur.getUTCMonth() + 1).padStart(2, "0");
    const dd = String(cur.getUTCDate()).padStart(2, "0");
    if (opts.format === "DD/MM/YYYY") out.push(`${dd}/${mm}/${yyyy}`);
    else if (opts.format === "YYYYMMDD") out.push(`${yyyy}${mm}${dd}`);
    else out.push(`${yyyy}-${mm}-${dd}`);
    cur.setUTCDate(cur.getUTCDate() + dir * stepDays);
  }
  return out;
}

export function generateCharacterBlocks(opts: {
  baseString: string;
  minLen: number;
  maxLen: number;
  step: number;
}): string[] {
  const unit = opts.baseString || "A";
  const min = Math.max(1, opts.minLen);
  const max = Math.max(min, Math.min(20000, opts.maxLen));
  const step = Math.max(1, opts.step);
  const out: string[] = [];
  for (let n = min; n <= max && out.length < 1000; n += step) {
    out.push(unit.repeat(n));
  }
  return out;
}

export function generateCaseVariants(words: string[]): string[] {
  const out = new Set<string>();
  for (const raw of words) {
    const w = raw.trim();
    if (!w) continue;
    out.add(w.toLowerCase());
    out.add(w.toUpperCase());
    out.add(w[0].toUpperCase() + w.slice(1).toLowerCase());
    let alt = "";
    for (let i = 0; i < w.length; i += 1) {
      alt += i % 2 === 0 ? w[i].toUpperCase() : w[i].toLowerCase();
    }
    out.add(alt);
  }
  return Array.from(out);
}

export function generateSubstitutions(words: string[], mappingText: string): string[] {
  const pairs: Array<[string, string]> = mappingText
    .split(/[,\n]/)
    .map((s) => s.trim())
    .filter(Boolean)
    .map((entry) => {
      const [from, to] = entry.split(/->|=/);
      return [from?.trim() ?? "", to?.trim() ?? ""] as [string, string];
    })
    .filter(([from, to]) => from.length > 0 && to.length > 0);

  const out = new Set<string>();
  for (const raw of words) {
    const w = raw.trim();
    if (!w) continue;
    out.add(w);
    let allReplaced = w;
    for (const [from, to] of pairs) {
      const re = new RegExp(from.replace(/[.*+?^${}()|[\]\\]/g, "\\$&"), "gi");
      const single = w.replace(re, to);
      if (single !== w) out.add(single);
      allReplaced = allReplaced.replace(re, to);
    }
    out.add(allReplaced);
  }
  return Array.from(out);
}

export function generateCustomIterator(
  pos1: string[],
  pos2: string[],
  pos3: string[],
  sep12: string,
  sep23: string,
): string[] {
  const p1 = pos1.length > 0 ? pos1 : [""];
  const p2 = pos2.length > 0 ? pos2 : [""];
  const p3 = pos3.length > 0 ? pos3 : [""];
  const out: string[] = [];
  for (const a of p1) {
    for (const b of p2) {
      for (const c of p3) {
        if (out.length >= 5000) return out;
        out.push(`${a}${pos2.length > 0 ? sep12 + b : ""}${pos3.length > 0 ? sep23 + c : ""}`);
      }
    }
  }
  return out;
}

export function generateBitFlipSequence(baseText: string): string[] {
  const enc = new TextEncoder();
  const dec = new TextDecoder("utf-8", { fatal: false });
  const bytes = enc.encode(baseText);
  const out: string[] = [];
  for (let i = 0; i < bytes.length && out.length < 1024; i += 1) {
    for (let bit = 0; bit < 8; bit += 1) {
      const copy = new Uint8Array(bytes);
      copy[i] ^= 1 << bit;
      out.push(dec.decode(copy));
    }
  }
  return out;
}

export function extractMarkedPositions(markedRequest: string): string[] {
  const parts = markedRequest.split("§");
  const out: string[] = [];
  for (let i = 1; i + 1 < parts.length; i += 2) {
    out.push(parts[i]);
  }
  return out;
}
