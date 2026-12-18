import type { HighlightColor, OrganizerItemDto } from "@/bridge/types";
import type { ComparerItemModel } from "@/tools/ComparerView";

export type NoteHighlights = Record<number, HighlightColor>;

export const HIGHLIGHT_OPTIONS: Array<{
  id: HighlightColor;
  labelEn: string;
  labelKo: string;
  cssVar: string;
}> = [
  { id: "red", labelEn: "Red", labelKo: "빨강", cssVar: "var(--hl-red)" },
  { id: "orange", labelEn: "Orange", labelKo: "주황", cssVar: "var(--hl-orange)" },
  { id: "yellow", labelEn: "Yellow", labelKo: "노랑", cssVar: "var(--hl-yellow)" },
  { id: "green", labelEn: "Green", labelKo: "초록", cssVar: "var(--hl-green)" },
  { id: "cyan", labelEn: "Cyan", labelKo: "청록", cssVar: "var(--hl-cyan)" },
  { id: "blue", labelEn: "Blue", labelKo: "파랑", cssVar: "var(--hl-blue)" },
  { id: "pink", labelEn: "Pink", labelKo: "분홍", cssVar: "var(--hl-pink)" },
  { id: "magenta", labelEn: "Magenta", labelKo: "자주", cssVar: "var(--hl-magenta)" },
  { id: "gray", labelEn: "Gray", labelKo: "회색", cssVar: "var(--hl-gray)" },
];

const colors = new Set<string>(HIGHLIGHT_OPTIONS.map(option => option.id));

export function readNoteHighlights(raw: unknown): NoteHighlights {
  const organizerHighlights: NoteHighlights = {};
  if (raw && typeof raw === "object" && !Array.isArray(raw)) {
    for (const [key, value] of Object.entries(raw)) {
      const id = Number(key);
      if (Number.isSafeInteger(id) && id >= 0 && String(id) === key &&
          typeof value === "string" && colors.has(value)) {
        organizerHighlights[id] = value as HighlightColor;
      }
    }
  }
  return organizerHighlights;
}

export function restoreLocalDocuments(workspace: Record<string, unknown> | null) {
  // Legacy colors have no project identity and must be imported explicitly.
  const organizerHighlights = readNoteHighlights(workspace?.organizerHighlights);
  const comparerItems: ComparerItemModel[] = [];
  const ids = new Set<number>();
  let lastId = 0;
  if (Array.isArray(workspace?.comparerItems)) {
    for (const item of workspace.comparerItems) {
      if (!item || !Number.isSafeInteger(item.id) || item.id < 0 || ids.has(item.id) ||
          typeof item.label !== "string" || typeof item.data !== "string") continue;
      ids.add(item.id);
      lastId = Math.max(item.id, lastId);
      comparerItems.push({ id: item.id, data: item.data, label: item.label });
    }
  }
  return { organizerHighlights, comparerItems, lastId };
}

export function withNoteHighlight(prev: NoteHighlights, id: number, color: HighlightColor | null) {
  if ((prev[id] ?? null) === color) return prev;
  const next = { ...prev };
  if (color) next[id] = color;
  else delete next[id];
  return next;
}

export function afterCollectionRemoval(items: OrganizerItemDto[], name: string) {
  return items.map(item =>
    item.collection?.trim().toLowerCase() === name.toLowerCase()
      ? { ...item, collection: "Inbox" } : item,
  );
}
