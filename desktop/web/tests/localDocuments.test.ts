import { expect, it } from "vitest";
import type { OrganizerItemDto } from "@/bridge/types";
import {
  afterCollectionRemoval, restoreLocalDocuments, withNoteHighlight,
} from "@/features/projects/localDocuments";

it("keeps highlights for the same note ID separate across workspaces", () => {
  const first = { organizerHighlights: withNoteHighlight({}, 1, "green") };
  const second = { organizerHighlights: withNoteHighlight({}, 1, "pink") };
  expect(restoreLocalDocuments(first).organizerHighlights).toEqual({ 1: "green" });
  expect(restoreLocalDocuments(second).organizerHighlights).toEqual({ 1: "pink" });
  expect(restoreLocalDocuments(null).organizerHighlights).toEqual({});
  expect(restoreLocalDocuments({}).organizerHighlights).toEqual({});
});

it("ignores invalid color and ID values from a saved workspace", () => {
  const workspace = { organizerHighlights: { 2: "cyan", 5: "invalid", "7a": "orange", "-1": "blue", "02": "red" } };
  expect(restoreLocalDocuments(workspace).organizerHighlights).toEqual({ 2: "cyan" });
  expect(restoreLocalDocuments({ organizerHighlights: ["red"] }).organizerHighlights).toEqual({});
});

it("removes a deleted note's color without changing a prior save", () => {
  const saved = withNoteHighlight({}, 7, "blue");
  const next = withNoteHighlight(saved, 7, null);
  expect(next).toEqual({});
  expect(saved).toEqual({ 7: "blue" });
  expect(withNoteHighlight(next, 7, null)).toBe(next);
});

it("resets comparison documents and skips malformed entries during restore", () => {
  const document = { id: 8, label: "일기", data: "🌷" };
  const restored = restoreLocalDocuments({
    comparerItems: [null, 1, document, { ...document, data: "duplicate" }, { id: 9, data: [] }],
  });
  expect(restored.comparerItems).toEqual([document]);
  expect(restored.lastId).toBe(8);
  expect(restoreLocalDocuments({}).comparerItems).toEqual([]);
  expect(restoreLocalDocuments(null).lastId).toBe(0);
});

it("only moves notes from the removed collection and preserves their content", () => {
  const items = [{ id: 1, collection: "Drafts", notes: "초안" }, { id: 2, collection: "Reading" }] as OrganizerItemDto[];
  const moved = afterCollectionRemoval(items, "drafts");
  expect(moved[0]).toEqual({ ...items[0], collection: "Inbox" });
  expect(moved[1]).toBe(items[1]);
  expect(items[0].collection).toBe("Drafts");
});
