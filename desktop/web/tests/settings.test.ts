import { expect, it } from "vitest";
import { filterHotkeys } from "@/features/settings/hotkeys";
import { normalizePage, TREE } from "@/features/settings/navigation";
import { ko } from "@/lib/i18n/ko";
import { DEFAULT_PREFERENCES, DEFAULT_REQUEST_VIEWS, mergePreferences } from "@/lib/preferences/model";

it("uses the settings tree as the unique source of canonical page IDs", () => {
  const ids = TREE.flatMap(group => group.children.map(child => child.id));
  expect(new Set(ids).size).toBe(ids.length);
  for (const id of ids) expect(normalizePage(id)).toBe(id);
  expect(normalizePage("ui.editor.font")).toBe("ui.editor");
  expect(normalizePage("ui.charset")).toBe("ui.editor");
  expect(normalizePage("suite.perf")).toBe("ui.display");
  expect(normalizePage("unknown")).toBe(normalizePage());
});

it("finds shortcuts by the active translation or their English label", () => {
  for (const query of ["설정", "Settings"]) {
    expect(filterHotkeys(query, key => ko[key]).some(row => row.action === "hotkeys.settings")).toBe(true);
  }
});

it("appends newly available views without losing a saved order or user choices", () => {
  const saved = [{ ...DEFAULT_REQUEST_VIEWS[1], enabled: false }, DEFAULT_REQUEST_VIEWS[0]];
  const merged = mergePreferences(DEFAULT_PREFERENCES, { requestViews: saved });
  expect(merged.requestViews.slice(0, 2)).toEqual(saved);
  expect(merged.requestViews.slice(2)).toEqual(DEFAULT_REQUEST_VIEWS.slice(2));
  expect(mergePreferences(merged, {}).requestViews).toEqual(merged.requestViews);
  expect(saved).toHaveLength(2);
});

it("keeps an independent preset for each theme mode", () => {
  const light = mergePreferences(DEFAULT_PREFERENCES, { colorTheme: "github-light" });
  const dark = mergePreferences(light, { colorTheme: "nord" });
  expect(mergePreferences(dark, { theme: "light" }).colorTheme).toBe("github-light");
  expect(dark.lastDarkTheme).toBe("nord");
});

it("assigns Save As its own shortcut", () => {
  const rows = filterHotkeys("", key => ko[key]);
  const saveAs = rows.find(row => row.action === "project.saveAs");
  expect(saveAs).toBeDefined();
  expect(rows.filter(row => row.shortcut === saveAs!.shortcut)).toHaveLength(1);
});
