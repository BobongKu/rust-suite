import * as React from "react";

import { backend, isTauri } from "@/bridge/client";
import type { HttpEntry, HttpEntryDetailDto } from "@/bridge/types";

const MAX_CACHED_DETAILS = 64;
const detailCache = new Map<number, HttpEntryDetailDto>();
const inflight = new Map<number, Promise<HttpEntryDetailDto | null>>();
const entryRevisions = new Map<number, number>();
let cacheGeneration = 0;

function getCached(id: number): HttpEntryDetailDto | undefined {
  const hit = detailCache.get(id);
  if (!hit) return undefined;
  // Refresh LRU recency
  detailCache.delete(id);
  detailCache.set(id, hit);
  return hit;
}

function setCached(detail: HttpEntryDetailDto): void {
  detailCache.delete(detail.id);
  detailCache.set(detail.id, detail);
  while (detailCache.size > MAX_CACHED_DETAILS) {
    const oldest = detailCache.keys().next().value;
    if (oldest === undefined) break;
    detailCache.delete(oldest);
  }
}

export function clearEntryDetailCache(): void {
  cacheGeneration += 1;
  detailCache.clear();
  inflight.clear();
  entryRevisions.clear();
}

export function invalidateEntryDetail(id: number): void {
  detailCache.delete(id);
  inflight.delete(id);
  entryRevisions.set(id, (entryRevisions.get(id) ?? 0) + 1);
}

export function getEntryDetailRevision(id: number | null): number {
  if (id === null) return 0;
  return entryRevisions.get(id) ?? 0;
}

export function entryHasResponse(entry: HttpEntry | null | undefined): boolean {
  if (!entry) return false;
  return (
    entry.responseRaw.length > 0 ||
    entry.statusCode > 0 ||
    entry.length > 0 ||
    (entry.responseTotalBytes ?? 0) > 0
  );
}

export function entryNeedsDetailLoad(entry: HttpEntry | null | undefined): boolean {
  if (!entry) return false;
  if (entry.requestRaw.length > 0 || entry.responseRaw.length > 0) return false;
  if (!isTauri()) return false;
  return (
    (entry.requestTotalBytes ?? 0) > 0 ||
    (entry.responseTotalBytes ?? 0) > 0 ||
    entry.length > 0
  );
}

function mergeEntryDetail(entry: HttpEntry, detail: HttpEntryDetailDto): HttpEntry {
  return {
    ...entry,
    detectedCharset: detail.detectedCharset || entry.detectedCharset,
    protocol: detail.protocol || entry.protocol,
    originalRequestRaw: detail.originalRequestRaw,
    requestRaw: detail.requestRaw,
    responseRaw: detail.responseRaw,
    requestTruncated: detail.requestTruncated,
    responseTruncated: detail.responseTruncated,
    requestTotalBytes: detail.requestTotalBytes,
    responseTotalBytes: detail.responseTotalBytes,
  };
}

export async function fetchEntryDetail(id: number): Promise<HttpEntryDetailDto | null> {
  const cached = getCached(id);
  if (cached) return cached;
  const existing = inflight.get(id);
  if (existing) return existing;
  const gen = cacheGeneration;
  const rev = entryRevisions.get(id) ?? 0;
  let promise!: Promise<HttpEntryDetailDto | null>;
  promise = backend
    .proxyEntryDetail(id)
    .then((detail) => {
      if (gen === cacheGeneration && (entryRevisions.get(id) ?? 0) === rev) {
        setCached(detail);
        return detail;
      }
      return null;
    })
    .catch(() => null)
    .finally(() => {
      if (inflight.get(id) === promise) {
        inflight.delete(id);
      }
    });
  inflight.set(id, promise);
  return promise;
}

/**
 * Ensures an `HttpEntry` has its raw request/response strings populated (from the 64-entry
 * LRU cache or lazily on demand from Rust's `redb` + LZ4 store in <0.3ms).
 */
export async function ensureEntryDetail(entry: HttpEntry): Promise<HttpEntry> {
  if (!entryNeedsDetailLoad(entry)) return entry;
  const detail = await fetchEntryDetail(entry.id);
  return detail ? mergeEntryDetail(entry, detail) : entry;
}

/**
 * React hook returning a hydrated `HttpEntry` for detail viewers (`MessagePair`, `InspectorPanel`).
 * Synchronously serves hits from the 64-entry LRU cache (0-frame flash) and fetches misses lazily.
 */
export function useHydratedEntry(entry: HttpEntry | null): HttpEntry | null {
  const [loaded, setLoaded] = React.useState<{
    gen: number;
    rev: number;
    detail: HttpEntryDetailDto;
  } | null>(null);

  const gen = cacheGeneration;
  const entryId = entry?.id ?? null;
  const entryRev = getEntryDetailRevision(entryId);
  const summaryKey = entry
    ? `${entry.statusCode}:${entry.length}:${entry.responseTotalBytes ?? 0}:${entry.requestTotalBytes ?? 0}`
    : "";
  const needsLoad = entryNeedsDetailLoad(entry);
  const syncCached = entryId !== null && needsLoad ? getCached(entryId) : undefined;

  React.useEffect(() => {
    if (entryId === null || !needsLoad) {
      setLoaded(null);
      return;
    }
    const hit = getCached(entryId);
    if (hit) {
      setLoaded({ gen, rev: entryRev, detail: hit });
      return;
    }
    setLoaded(null);
    let cancelled = false;
    void fetchEntryDetail(entryId).then((detail) => {
      if (!cancelled && detail && gen === cacheGeneration && getEntryDetailRevision(entryId) === entryRev) {
        setLoaded({ gen, rev: entryRev, detail });
      }
    });
    return () => {
      cancelled = true;
    };
  }, [entryId, needsLoad, gen, entryRev, summaryKey]);

  if (!entry) return null;
  if (!needsLoad) return entry;
  const detail =
    syncCached ??
    (loaded && loaded.gen === gen && loaded.rev === entryRev && loaded.detail.id === entry.id
      ? loaded.detail
      : null);
  return detail ? mergeEntryDetail(entry, detail) : entry;
}

/**
 * Debounced Rust-side body search backed by `redb`'s 64-byte trigram Bloom filters.
 * Returns `null` when no query is active, or the Set of matching entry IDs when active.
 */
export function useRustBodySearch(
  query: string,
  regex: boolean,
  caseSensitive: boolean,
  revisionKey: string,
): Set<number> | null {
  const [matchedIds, setMatchedIds] = React.useState<Set<number> | null>(null);
  const trimmed = query.trim();

  React.useEffect(() => {
    if (!trimmed || !isTauri()) {
      setMatchedIds(null);
      return;
    }
    let cancelled = false;
    const timer = window.setTimeout(() => {
      void backend
        .proxySearchEntryIds(trimmed, regex, caseSensitive)
        .then((ids) => {
          if (!cancelled) {
            setMatchedIds(new Set(ids));
          }
        })
        .catch(() => {
          if (!cancelled) {
            setMatchedIds(new Set());
          }
        });
    }, 120);
    return () => {
      cancelled = true;
      window.clearTimeout(timer);
    };
  }, [trimmed, regex, caseSensitive, revisionKey]);

  return trimmed && isTauri() ? matchedIds : null;
}
