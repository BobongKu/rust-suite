import * as React from "react";
import { backend } from "@/bridge/client";
import { isLocaleId } from "@/lib/i18n/types";
import { isThemePresetId } from "@/lib/themes";
import { mergePreferences, DEFAULT_PREFERENCES, type UiPreferences } from "./model";
import { applyPreferencesToDom } from "./dom";

export { fontStackForUi, fontStackForMono } from "./dom";
export {
  type CharsetMode,
  type SidebarMode,
  type ToolTabsMode,
  type TableDensity,
  type SidePanelDisplayMode,
  type EditorViewConfig,
  type InspectorWidgetConfig,
  type UiPreferences,
  DEFAULT_HIDDEN_REQUEST_HEADERS,
  DEFAULT_REQUEST_VIEWS,
  DEFAULT_RESPONSE_VIEWS,
  DEFAULT_INSPECTOR_WIDGETS,
  SUPPORTED_CHARSETS,
  DEFAULT_PREFERENCES,
} from "./model";

const STORAGE_KEY = "rustsuite.ui.preferences.v1";

interface PreferencesContextValue {
  prefs: UiPreferences;
  writeError: boolean;
  updatePrefs: (patch: Partial<UiPreferences>) => void;
  resetPrefs: () => void;
  pushClipboardHistory: (text: string) => void;
}

const PreferencesProvidedContext = React.createContext<boolean>(false);

const PreferencesContext = React.createContext<PreferencesContextValue>({
  prefs: DEFAULT_PREFERENCES,
  writeError: false,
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

  const [writeError, setWriteError] = React.useState(false);
  const current = React.useRef(prefs);
  const edited = React.useRef(false);
  const writes = React.useRef(Promise.resolve());

  // Hydrate persisted charset/preferences from Rust Settings store on boot
  React.useEffect(() => {
    let alive = true;
    void backend.getSettings().then((s) => {
      if (!alive || edited.current) return;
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
        current.current = mergePreferences(current.current, patch);
        setPrefs(current.current);
      }
    }).catch(() => { if (alive) setWriteError(true); });
    return () => { alive = false; };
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

  const commit = React.useCallback((next: UiPreferences) => {
    edited.current = true;
    current.current = next;
    setPrefs(next);
    // The native store commits the preference JSON and its indexed keys together.
    writes.current = writes.current.then(async () => {
      if (current.current !== next) return;
      try {
        await backend.setSetting("ui.prefs.json", JSON.stringify(next));
        setWriteError(false);
      } catch {
        setWriteError(true);
      }
    });
  }, []);

  const updatePrefs = React.useCallback((patch: Partial<UiPreferences>) => {
    commit(mergePreferences(current.current, patch));
  }, [commit]);

  const pushClipboardHistory = React.useCallback((text: string) => {
    const prev = current.current;
    if (!text || prev.clipboardHistory[0] === text) return;
    const clipboardHistory = [text, ...prev.clipboardHistory.filter(item => item !== text)].slice(0, 20);
    commit({ ...prev, clipboardHistory });
  }, [commit]);

  const resetPrefs = React.useCallback(() => commit(DEFAULT_PREFERENCES), [commit]);

  return (
    <PreferencesProvidedContext.Provider value={true}>
      <PreferencesContext.Provider value={{ prefs, writeError, updatePrefs, resetPrefs, pushClipboardHistory }}>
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
