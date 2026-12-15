import * as React from "react";
import { backend } from "@/bridge/client";
import { syncNativeWindowTheme } from "@/components/workbench/WindowControls";
import {
  DEFAULT_LOCALE,
  getLocaleDirection,
  isLocaleId,
  type LocaleId,
} from "@/lib/i18n/types";
import {
  DEFAULT_DARK_THEME,
  DEFAULT_LIGHT_THEME,
  getThemePreset,
  isThemePresetId,
  type ThemePresetId,
} from "@/lib/themes";

export type CharsetMode = "auto" | "utf8" | "raw" | "specific";
export type SidebarMode = "text-icon" | "icon" | "text";
export type ToolTabsMode = "vertical" | "text-icon" | "text" | "icon";
export type TableDensity = "compact" | "standard" | "comfortable";
export type SidePanelDisplayMode = "auto-expanded" | "always-collapsed";

export interface EditorViewConfig {
  id: string;
  label: string;
  enabled: boolean;
  wrap: boolean;
}

export interface InspectorWidgetConfig {
  id: string;
  label: string;
  visible: boolean;
  autoExpand: boolean;
  showWhenEmpty: boolean;
}

export interface UiPreferences {
  language: LocaleId;
  theme: "light" | "dark";
  colorTheme: ThemePresetId;
  lastLightTheme: ThemePresetId;
  lastDarkTheme: ThemePresetId;
  uiFontFamily: string;
  uiFontSize: number;
  scaleFactor: number;
  sidebarMode: SidebarMode;
  toolTabsMode: ToolTabsMode;
  expandSidebarOnHover: boolean;
  sidePanelDisplayMode: SidePanelDisplayMode;
  zebraStripe: boolean;
  tableDensity: TableDensity;

  editorFontFamily: string;
  editorFontSize: number;
  editorLineHeight: number;
  editorTabSize: 2 | 4 | 8;
  editorShowLineNumbers: boolean;
  editorWordWrap: boolean;
  editorHighlightRequest: boolean;
  editorHighlightResponse: boolean;
  editorPrettyByDefault: boolean;
  editorPrettyJsonXml: boolean;
  editorShowInvisibles: boolean;
  hideDecodedOnHover: boolean;

  requestViews: EditorViewConfig[];
  responseViews: EditorViewConfig[];
  inspectorWidgets: InspectorWidgetConfig[];
  clipboardHistory: string[];

  charsetMode: CharsetMode;
  charsetSpecific: string;

  searchCaseSensitiveDefault: boolean;
  searchRegexDefault: boolean;
  searchAutoScroll: boolean;

  hideRequestHeadersEnabled: boolean;
  hiddenRequestHeaders: string[];
  hideResponseHeadersEnabled: boolean;
  hiddenResponseHeaders: string[];

  comparerSyncScroll: boolean;
}

export const DEFAULT_HIDDEN_REQUEST_HEADERS: string[] = [
  "Sec-Ch-Ua",
  "Sec-Ch-Ua-Mobile",
  "Sec-Ch-Ua-Platform",
  "Sec-Fetch-Site",
  "Sec-Fetch-Mode",
  "Sec-Fetch-Dest",
  "Sec-Fetch-User",
  "Priority",
  "Upgrade-Insecure-Requests",
  "Accept-Encoding",
  "Accept-Language",
];

export const DEFAULT_REQUEST_VIEWS: EditorViewConfig[] = [
  { id: "pretty", label: "Pretty", enabled: true, wrap: true },
  { id: "raw", label: "Raw", enabled: true, wrap: true },
  { id: "hex", label: "Hex", enabled: true, wrap: false },
  { id: "headers", label: "Headers", enabled: false, wrap: true },
  { id: "query", label: "Query params", enabled: false, wrap: true },
  { id: "body", label: "Body params", enabled: false, wrap: true },
  { id: "cookies", label: "Cookies", enabled: false, wrap: true },
  { id: "attributes", label: "Attributes", enabled: false, wrap: true },
];

export const DEFAULT_RESPONSE_VIEWS: EditorViewConfig[] = [
  { id: "pretty", label: "Pretty", enabled: true, wrap: true },
  { id: "raw", label: "Raw", enabled: true, wrap: true },
  { id: "hex", label: "Hex", enabled: true, wrap: false },
  { id: "render", label: "Render", enabled: true, wrap: true },
  { id: "headers", label: "Headers", enabled: false, wrap: true },
  { id: "body", label: "Body params", enabled: false, wrap: true },
  { id: "cookies", label: "Cookies", enabled: false, wrap: true },
  { id: "attributes", label: "Attributes", enabled: false, wrap: true },
];

export const DEFAULT_INSPECTOR_WIDGETS: InspectorWidgetConfig[] = [
  { id: "selection", label: "Selection", visible: true, autoExpand: true, showWhenEmpty: false },
  { id: "attributes", label: "Request attributes", visible: true, autoExpand: true, showWhenEmpty: true },
  { id: "query", label: "Request query parameters", visible: true, autoExpand: true, showWhenEmpty: true },
  { id: "body", label: "Request body parameters", visible: true, autoExpand: true, showWhenEmpty: true },
  { id: "cookies", label: "Request cookies", visible: true, autoExpand: true, showWhenEmpty: true },
  { id: "requestHeaders", label: "Request headers", visible: true, autoExpand: false, showWhenEmpty: true },
  { id: "responseBody", label: "Response body parameters", visible: true, autoExpand: true, showWhenEmpty: true },
  { id: "responseCookies", label: "Response cookies", visible: true, autoExpand: true, showWhenEmpty: false },
  { id: "responseHeaders", label: "Response headers", visible: true, autoExpand: false, showWhenEmpty: true },
];

export const SUPPORTED_CHARSETS: { value: string; label: string }[] = [
  { value: "UTF-8", label: "UTF-8 (Unicode)" },
  { value: "EUC-KR", label: "EUC-KR / CP949 (Korean)" },
  { value: "ISO-8859-1", label: "ISO-8859-1 (Latin-1)" },
  { value: "Windows-1252", label: "Windows-1252 (Western)" },
  { value: "Shift_JIS", label: "Shift_JIS (Japanese)" },
  { value: "EUC-JP", label: "EUC-JP (Japanese)" },
  { value: "GBK", label: "GBK (Chinese Simplified)" },
  { value: "GB18030", label: "GB18030 (Chinese)" },
  { value: "Big5", label: "Big5 (Chinese Traditional)" },
  { value: "UTF-16LE", label: "UTF-16LE" },
  { value: "UTF-16BE", label: "UTF-16BE" },
];

const IS_WINDOWS_CLIENT =
  typeof navigator !== "undefined" && /Windows/i.test(navigator.userAgent);

export const DEFAULT_PREFERENCES: UiPreferences = {
  language: DEFAULT_LOCALE,
  theme: "light",
  colorTheme: DEFAULT_LIGHT_THEME,
  lastLightTheme: DEFAULT_LIGHT_THEME,
  lastDarkTheme: DEFAULT_DARK_THEME,
  uiFontFamily: "System UI",
  uiFontSize: 13,
  scaleFactor: 1.0,
  sidebarMode: "text-icon",
  toolTabsMode: "vertical",
  expandSidebarOnHover: false,
  sidePanelDisplayMode: "auto-expanded",
  zebraStripe: false,
  tableDensity: "compact",

  editorFontFamily: IS_WINDOWS_CLIENT ? "Cascadia Mono" : "SF Mono",
  editorFontSize: 12,
  editorLineHeight: 1.55,
  editorTabSize: 2,
  editorShowLineNumbers: true,
  editorWordWrap: true,
  editorHighlightRequest: true,
  editorHighlightResponse: true,
  editorPrettyByDefault: true,
  editorPrettyJsonXml: true,
  editorShowInvisibles: false,
  hideDecodedOnHover: false,

  requestViews: DEFAULT_REQUEST_VIEWS,
  responseViews: DEFAULT_RESPONSE_VIEWS,
  inspectorWidgets: DEFAULT_INSPECTOR_WIDGETS,
  clipboardHistory: [],

  charsetMode: "auto",
  charsetSpecific: "EUC-KR",

  searchCaseSensitiveDefault: false,
  searchRegexDefault: false,
  searchAutoScroll: true,

  hideRequestHeadersEnabled: false,
  hiddenRequestHeaders: DEFAULT_HIDDEN_REQUEST_HEADERS,
  hideResponseHeadersEnabled: false,
  hiddenResponseHeaders: [],

  comparerSyncScroll: true,
};

const STORAGE_KEY = "rustsuite.ui.preferences.v1";

function reconcileEditorViews(
  saved: EditorViewConfig[] | undefined,
  defaults: EditorViewConfig[],
): EditorViewConfig[] {
  if (!Array.isArray(saved) || saved.length === 0) {
    return defaults.map((v) => ({ ...v }));
  }
  const seen = new Set(saved.map((v) => v.id));
  const missing = defaults.filter((d) => !seen.has(d.id)).map((d) => ({ ...d }));
  return missing.length > 0 ? [...saved, ...missing] : saved;
}

function reconcileInspectorWidgets(
  saved: InspectorWidgetConfig[] | undefined,
  defaults: InspectorWidgetConfig[],
): InspectorWidgetConfig[] {
  if (!Array.isArray(saved) || saved.length === 0) {
    return defaults.map((w) => ({ ...w }));
  }
  const seen = new Set(saved.map((w) => w.id));
  const missing = defaults.filter((d) => !seen.has(d.id)).map((d) => ({ ...d }));
  if (missing.length === 0) return saved;

  const next = [...saved];
  const respHeadersIdx = next.findIndex((w) => w.id === "responseHeaders");
  if (respHeadersIdx >= 0) {
    next.splice(respHeadersIdx, 0, ...missing);
  } else {
    next.push(...missing);
  }
  return next;
}

function mergePreferences(base: UiPreferences, patch: Partial<UiPreferences>): UiPreferences {
  const merged = { ...base, ...patch };
  if (!isLocaleId(merged.language)) {
    merged.language = DEFAULT_LOCALE;
  }
  if (!isThemePresetId(merged.lastLightTheme) || getThemePreset(merged.lastLightTheme).mode !== "light") {
    merged.lastLightTheme = DEFAULT_LIGHT_THEME;
  }
  if (!isThemePresetId(merged.lastDarkTheme) || getThemePreset(merged.lastDarkTheme).mode !== "dark") {
    merged.lastDarkTheme = DEFAULT_DARK_THEME;
  }
  if (patch.colorTheme && isThemePresetId(patch.colorTheme)) {
    const preset = getThemePreset(patch.colorTheme);
    merged.colorTheme = preset.id;
    merged.theme = preset.mode;
    if (preset.mode === "light") merged.lastLightTheme = preset.id;
    else merged.lastDarkTheme = preset.id;
  } else if (patch.theme && !patch.colorTheme) {
    merged.colorTheme =
      patch.theme === "dark" ? merged.lastDarkTheme : merged.lastLightTheme;
    merged.theme = patch.theme;
  } else if (!isThemePresetId(merged.colorTheme)) {
    merged.colorTheme =
      merged.theme === "dark" ? merged.lastDarkTheme : merged.lastLightTheme;
  } else {
    merged.theme = getThemePreset(merged.colorTheme).mode;
  }
  if (!Array.isArray(merged.hiddenRequestHeaders)) {
    merged.hiddenRequestHeaders = DEFAULT_HIDDEN_REQUEST_HEADERS;
  }
  if (!Array.isArray(merged.hiddenResponseHeaders)) {
    merged.hiddenResponseHeaders = [];
  }
  merged.requestViews = reconcileEditorViews(merged.requestViews, DEFAULT_REQUEST_VIEWS);
  merged.responseViews = reconcileEditorViews(merged.responseViews, DEFAULT_RESPONSE_VIEWS);
  merged.inspectorWidgets = reconcileInspectorWidgets(
    merged.inspectorWidgets,
    DEFAULT_INSPECTOR_WIDGETS,
  );
  if (!Array.isArray(merged.clipboardHistory)) {
    merged.clipboardHistory = [];
  }
  if (
    merged.toolTabsMode !== "vertical" &&
    merged.toolTabsMode !== "text-icon" &&
    merged.toolTabsMode !== "text" &&
    merged.toolTabsMode !== "icon"
  ) {
    merged.toolTabsMode = "vertical";
  }
  if (
    merged.sidePanelDisplayMode !== "auto-expanded" &&
    merged.sidePanelDisplayMode !== "always-collapsed"
  ) {
    merged.sidePanelDisplayMode = "auto-expanded";
  }
  if (typeof merged.hideDecodedOnHover !== "boolean") {
    merged.hideDecodedOnHover = false;
  }
  return merged;
}

export function fontStackForUi(name: string): string {
  const n = name.trim();
  if (!n || n === "System UI") {
    return `"Inter", -apple-system, BlinkMacSystemFont, "SF Pro Text", "Segoe UI Variable Text", "Segoe UI", "Apple SD Gothic Neo", "Malgun Gothic", "Noto Sans KR", sans-serif`;
  }
  return `"${n.replace(/"/g, "")}", "Segoe UI Variable Text", "Segoe UI", "Apple SD Gothic Neo", "Malgun Gothic", "Noto Sans KR", -apple-system, BlinkMacSystemFont, sans-serif`;
}

export function fontStackForMono(name: string): string {
  const n = name.trim();
  if (!n || n === "System Mono") {
    return `"SF Mono", "Cascadia Mono", "Cascadia Code", "JetBrains Mono", "D2Coding", Menlo, Consolas, "Apple SD Gothic Neo", "Malgun Gothic", ui-monospace, monospace`;
  }
  return `"${n.replace(/"/g, "")}", "D2Coding", "SF Mono", "Cascadia Mono", "Cascadia Code", Menlo, Consolas, "Apple SD Gothic Neo", "Malgun Gothic", ui-monospace, monospace`;
}

function applyPreferencesToDom(p: UiPreferences) {
  if (typeof document === "undefined") return;
  const root = document.documentElement;
  const dark = p.theme === "dark";
  const prevTheme = root.getAttribute("data-theme");
  const prevColorTheme = root.getAttribute("data-color-theme");
  const themeChanged =
    prevTheme !== null &&
    (prevTheme !== (dark ? "dark" : "light") || prevColorTheme !== p.colorTheme);

  if (themeChanged) {
    root.setAttribute("data-theme-switching", "true");
  }

  root.lang = p.language;
  root.dir = getLocaleDirection(p.language);
  root.setAttribute("data-lang", p.language);
  root.setAttribute("data-theme", dark ? "dark" : "light");
  root.setAttribute("data-color-theme", p.colorTheme);
  root.classList.toggle("dark", dark);
  syncNativeWindowTheme(dark);
  root.setAttribute("data-zebra", p.zebraStripe ? "true" : "false");
  root.setAttribute("data-density", p.tableDensity);

  const clampedUiSize = Math.max(10, Math.min(20, p.uiFontSize));
  root.style.setProperty("--ui-font-family", fontStackForUi(p.uiFontFamily));
  root.style.setProperty("--ui-font-size", `${clampedUiSize}px`);
  root.style.setProperty("--ui-font-ratio", String(clampedUiSize / 13));
  root.style.setProperty("--ui-scale", String(p.scaleFactor));
  root.style.setProperty("--editor-font-family", fontStackForMono(p.editorFontFamily));
  root.style.setProperty("--editor-font-size", `${Math.max(9, Math.min(28, p.editorFontSize))}px`);
  root.style.setProperty("--editor-line-height", String(p.editorLineHeight));
  const rowPy =
    p.tableDensity === "comfortable"
      ? "7px"
      : p.tableDensity === "standard"
        ? "5px"
        : "3px";
  root.style.setProperty("--table-row-py", rowPy);

  if (themeChanged) {
    // Force style flush while transitions are disabled, then restore on next frame
    void root.offsetHeight;
    window.requestAnimationFrame(() => {
      root.removeAttribute("data-theme-switching");
    });
  }
}

interface PreferencesContextValue {
  prefs: UiPreferences;
  updatePrefs: (patch: Partial<UiPreferences>) => void;
  resetPrefs: () => void;
  pushClipboardHistory: (text: string) => void;
}

const PreferencesProvidedContext = React.createContext<boolean>(false);

const PreferencesContext = React.createContext<PreferencesContextValue>({
  prefs: DEFAULT_PREFERENCES,
  updatePrefs: () => {},
  resetPrefs: () => {},
  pushClipboardHistory: () => {},
});

export function PreferencesProvider({ children }: { children: React.ReactNode }) {
  const [prefs, setPrefs] = React.useState<UiPreferences>(() => {
    try {
      const raw = localStorage.getItem(STORAGE_KEY);
      const legacySidePanel = localStorage.getItem("rustsuite.ui.sidepanel.displayMode");
      const parsed: Partial<UiPreferences> = raw
        ? (JSON.parse(raw) as Partial<UiPreferences>)
        : {};
      if (
        !parsed.sidePanelDisplayMode &&
        (legacySidePanel === "auto-expanded" || legacySidePanel === "always-collapsed")
      ) {
        parsed.sidePanelDisplayMode = legacySidePanel;
      }
      if (Object.keys(parsed).length > 0) {
        return mergePreferences(DEFAULT_PREFERENCES, parsed);
      }
    } catch {
      /* ignore corrupt storage */
    }
    return DEFAULT_PREFERENCES;
  });

  // Hydrate persisted charset/preferences from Rust Settings store on boot
  React.useEffect(() => {
    void backend.getSettings().then((s) => {
      const patch: Partial<UiPreferences> = {};
      if (s["ui.prefs.json"]) {
        try {
          Object.assign(patch, JSON.parse(s["ui.prefs.json"]) as Partial<UiPreferences>);
        } catch {
          /* ignore */
        }
      }
      if (isLocaleId(s["ui.language"])) {
        patch.language = s["ui.language"];
      }
      if (isThemePresetId(s["ui.colorTheme"])) {
        patch.colorTheme = s["ui.colorTheme"];
      }
      if (
        s["ui.charset.mode"] === "auto" ||
        s["ui.charset.mode"] === "utf8" ||
        s["ui.charset.mode"] === "raw" ||
        s["ui.charset.mode"] === "specific"
      ) {
        patch.charsetMode = s["ui.charset.mode"];
      }
      if (s["ui.charset.specific"]) {
        patch.charsetSpecific = s["ui.charset.specific"];
      }
      if (Object.keys(patch).length > 0) {
        setPrefs((prev) => mergePreferences(prev, patch));
      }
    });
  }, []);

  React.useEffect(() => {
    applyPreferencesToDom(prefs);
    try {
      localStorage.setItem(STORAGE_KEY, JSON.stringify(prefs));
      localStorage.setItem("rustsuite.ui.sidepanel.displayMode", prefs.sidePanelDisplayMode);
    } catch {
      /* ignore */
    }
  }, [prefs]);

  const updatePrefs = React.useCallback((patch: Partial<UiPreferences>) => {
    setPrefs((prev) => {
      const next = mergePreferences(prev, patch);
      if (patch.language !== undefined) {
        void backend.setSetting("ui.language", next.language);
      }
      if (patch.colorTheme !== undefined || patch.theme !== undefined) {
        void backend.setSetting("ui.colorTheme", next.colorTheme);
      }
      if (patch.charsetMode !== undefined) {
        void backend.setSetting("ui.charset.mode", next.charsetMode);
      }
      if (patch.charsetSpecific !== undefined) {
        void backend.setSetting("ui.charset.specific", next.charsetSpecific);
      }
      void backend.setSetting("ui.prefs.json", JSON.stringify(next));
      return next;
    });
  }, []);

  const pushClipboardHistory = React.useCallback((text: string) => {
    if (!text) return;
    setPrefs((prev) => {
      const deduped = [text, ...prev.clipboardHistory.filter((item) => item !== text)].slice(0, 20);
      if (
        deduped.length === prev.clipboardHistory.length &&
        deduped.every((v, i) => v === prev.clipboardHistory[i])
      ) {
        return prev;
      }
      const next = { ...prev, clipboardHistory: deduped };
      void backend.setSetting("ui.prefs.json", JSON.stringify(next));
      return next;
    });
  }, []);

  const resetPrefs = React.useCallback(() => {
    setPrefs(DEFAULT_PREFERENCES);
    void backend.setSetting("ui.language", DEFAULT_PREFERENCES.language);
    void backend.setSetting("ui.charset.mode", DEFAULT_PREFERENCES.charsetMode);
    void backend.setSetting("ui.charset.specific", DEFAULT_PREFERENCES.charsetSpecific);
    void backend.setSetting("ui.prefs.json", JSON.stringify(DEFAULT_PREFERENCES));
  }, []);

  return (
    <PreferencesProvidedContext.Provider value={true}>
      <PreferencesContext.Provider value={{ prefs, updatePrefs, resetPrefs, pushClipboardHistory }}>
        {children}
      </PreferencesContext.Provider>
    </PreferencesProvidedContext.Provider>
  );
}

export function usePreferences(): PreferencesContextValue {
  return React.useContext(PreferencesContext);
}

export function useHasPreferencesProvider(): boolean {
  return React.useContext(PreferencesProvidedContext);
}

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
