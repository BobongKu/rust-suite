import { readNoteHighlights, type NoteHighlights } from "./localDocuments";

const legacyKey = "rustsuite.organizer.highlights.v1";

// Legacy IDs have no project identity. Reading them must never apply or remove them.
export function readLegacyNoteColors(): NoteHighlights {
  try {
    const raw = window.localStorage.getItem(legacyKey);
    return raw ? readNoteHighlights(JSON.parse(raw)) : {};
  } catch {
    return {};
  }
}

export function matchingLegacyNoteColors(
  legacy: NoteHighlights,
  ids: readonly number[],
  current: NoteHighlights,
): NoteHighlights {
  const colors = readNoteHighlights(legacy);
  const matches: NoteHighlights = {};
  for (const id of ids) {
    if (Number.isSafeInteger(id) && colors[id] && !Object.hasOwn(current, id)) matches[id] = colors[id];
  }
  return matches;
}

export function mergeNoteColors(current: NoteHighlights, selected: NoteHighlights): NoteHighlights {
  let merged = current;
  for (const [key, color] of Object.entries(readNoteHighlights(selected))) {
    // A color might have been set while the selection dialog was open.
    if (Object.hasOwn(current, key)) continue;
    if (merged === current) merged = { ...current };
    merged[Number(key)] = color;
  }
  return merged;
}
