import { afterEach, expect, it, vi } from "vitest";
import {
  matchingLegacyNoteColors, mergeNoteColors, readLegacyNoteColors,
} from "@/features/projects/legacyNoteColors";
import type { NoteHighlights } from "@/features/projects/localDocuments";

afterEach(() => { vi.unstubAllGlobals(); });

function storage(raw: string | null) {
  const store = {
    getItem: vi.fn(() => raw),
    setItem: vi.fn(),
    removeItem: vi.fn(),
    clear: vi.fn(),
  };
  vi.stubGlobal("window", { localStorage: store });
  return store;
}

it("reads only canonical IDs and known colors without modifying legacy storage", () => {
  const store = storage(JSON.stringify({
    0: "cyan", 1: "blue", 2: "unknown", 3: null, "01": "red", "-1": "pink",
    "1.2": "yellow", "9007199254740992": "orange", "4e1": "gray",
  }));
  expect(readLegacyNoteColors()).toEqual({ 0: "cyan", 1: "blue" });
  expect(store.getItem).toHaveBeenCalledExactlyOnceWith("rustsuite.organizer.highlights.v1");
  expect(store.setItem).not.toHaveBeenCalled();
  expect(store.removeItem).not.toHaveBeenCalled();
  expect(store.clear).not.toHaveBeenCalled();
});

it.each([null, "{", "null", '["green"]', '"blue"'])("ignores missing or invalid storage %j", raw => {
  storage(raw);
  expect(readLegacyNoteColors()).toEqual({});
});

it("keeps the project usable when storage is unavailable", () => {
  storage(null).getItem.mockImplementation(() => { throw new Error("unavailable"); });
  expect(readLegacyNoteColors()).toEqual({});
});

it("offers only existing uncolored notes and applies nothing during matching", () => {
  const legacy: NoteHighlights = { 1: "blue", 2: "red", 3: "green" };
  const current: NoteHighlights = { 1: "pink", 4: "yellow" };
  expect(matchingLegacyNoteColors(legacy, [1, 2, 2, 5], current)).toEqual({ 2: "red" });
  expect(matchingLegacyNoteColors(legacy, [], current)).toEqual({});
  expect(current).toEqual({ 1: "pink", 4: "yellow" });
  expect(legacy).toEqual({ 1: "blue", 2: "red", 3: "green" });
});

it("preserves edits made after selection, ignores invalid data and skips redundant updates", () => {
  const selected = { 1: "red", 2: "cyan", 3: "invalid", "-1": "gray" } as unknown as NoteHighlights;
  const current: NoteHighlights = { 1: "orange" };
  const merged = mergeNoteColors(current, selected);
  expect(merged).toEqual({ 1: "orange", 2: "cyan" });
  expect(current).toEqual({ 1: "orange" });
  expect(mergeNoteColors(merged, selected)).toBe(merged);
  expect(mergeNoteColors(current, {})).toBe(current);
});
