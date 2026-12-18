import { DEFAULT_LOCALE, isLocaleId, type LocaleId } from "@/lib/i18n/types";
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

export function mergePreferences(base: UiPreferences, patch: Partial<UiPreferences>): UiPreferences {
  const merged = { ...base, ...patch };
  // Persisted JSON can contain stale sizes or invalid family names.
  for (const key of ["uiFontFamily", "editorFontFamily"] as const) {
    merged[key] = typeof merged[key] === "string" && merged[key].trim()
      ? merged[key].trim() : base[key];
  }
  for (const key of ["uiFontSize", "editorFontSize"] as const) {
    const [min, max] = key === "uiFontSize" ? [11, 20] : [9, 28];
    merged[key] = Number.isFinite(merged[key])
      ? Math.max(min, Math.min(max, Math.round(merged[key]))) : base[key];
  }
  if (!Number.isFinite(merged.scaleFactor) || merged.scaleFactor < 0.85 || merged.scaleFactor > 1.5) {
    merged.scaleFactor = base.scaleFactor;
  }
  if (!Number.isFinite(merged.editorLineHeight) || merged.editorLineHeight < 1.15 || merged.editorLineHeight > 2) {
    merged.editorLineHeight = base.editorLineHeight;
  }
  if (merged.theme !== "dark" && merged.theme !== "light") merged.theme = base.theme;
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
  } else if ((patch.theme === "light" || patch.theme === "dark") && !patch.colorTheme) {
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
