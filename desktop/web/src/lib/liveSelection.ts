import * as React from "react";

/* --------------------------------------------------------------------------
 * Lightweight workbench sync store bridging sibling MessageViewer/MessagePair
 * and InspectorPanel without causing whole-app re-renders.
 * -------------------------------------------------------------------------- */

export interface LiveByteSelectionSnapshot {
  sourceId: string | null;
  bytes: Uint8Array | null;
  offset: number;
}

export interface LiveEditableRequestEntry {
  id: string;
  raw: string;
  seenRaws: Set<string>;
  onChange: (nextRaw: string) => void;
}

let byteSelectionSnapshot: LiveByteSelectionSnapshot = {
  sourceId: null,
  bytes: null,
  offset: 0,
};
const byteSelectionListeners = new Set<() => void>();

export function publishLiveByteSelection(
  sourceId: string,
  bytes: Uint8Array | null,
  offset: number,
): void {
  if (!bytes && byteSelectionSnapshot.sourceId !== sourceId) {
    return;
  }
  byteSelectionSnapshot = {
    sourceId: bytes ? sourceId : null,
    bytes,
    offset: bytes ? offset : 0,
  };
  byteSelectionListeners.forEach((fn) => fn());
}

export function useLiveByteSelection(): LiveByteSelectionSnapshot {
  return React.useSyncExternalStore(
    (cb) => {
      byteSelectionListeners.add(cb);
      return () => {
        byteSelectionListeners.delete(cb);
      };
    },
    () => byteSelectionSnapshot,
  );
}

const editableRequestsMap = new Map<string, LiveEditableRequestEntry>();
let editableRequestsSnapshot: LiveEditableRequestEntry[] = [];
const editableRequestListeners = new Set<() => void>();

function emitEditableRequests(): void {
  editableRequestsSnapshot = Array.from(editableRequestsMap.values());
  editableRequestListeners.forEach((fn) => fn());
}

export function registerLiveEditableRequest(
  id: string,
  raw: string,
  onChange: (nextRaw: string) => void,
): void {
  const existing = editableRequestsMap.get(id);
  const seenRaws = existing ? existing.seenRaws : new Set<string>();
  seenRaws.add(raw);
  if (seenRaws.size > 12) {
    const first = seenRaws.values().next().value;
    if (first !== undefined && first !== raw) seenRaws.delete(first);
  }
  editableRequestsMap.set(id, { id, raw, seenRaws, onChange });
  emitEditableRequests();
}

export function unregisterLiveEditableRequest(id: string): void {
  if (editableRequestsMap.delete(id)) {
    emitEditableRequests();
  }
}

export function useLiveEditableRequest(requestRaw: string): LiveEditableRequestEntry | null {
  const list = React.useSyncExternalStore(
    (cb) => {
      editableRequestListeners.add(cb);
      return () => {
        editableRequestListeners.delete(cb);
      };
    },
    () => editableRequestsSnapshot,
  );
  if (!requestRaw) return null;
  for (let i = list.length - 1; i >= 0; i--) {
    const entry = list[i];
    if (entry.raw === requestRaw || entry.seenRaws.has(requestRaw)) {
      return entry;
    }
  }
  return null;
}
