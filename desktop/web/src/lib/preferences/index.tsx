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
  readError: boolean;
  retrySync: () => Promise<void>;
  updatePrefs: (patch: Partial<UiPreferences>) => void;
  resetPrefs: () => void;
  pushClipboardHistory: (text: string) => void;
}

const PreferencesProvidedContext = React.createContext<boolean>(false);

const PreferencesContext = React.createContext<PreferencesContextValue>({
  prefs: DEFAULT_PREFERENCES,
  writeError: false,
  readError: false,
  retrySync: async () => {},
  updatePrefs: () => {},
  resetPrefs: () => {},
  pushClipboardHistory: () => {},
});

type PreferenceKey = keyof UiPreferences;
interface Snapshot {
  prefs: UiPreferences;
  pendingKeys: PreferenceKey[];
}

function readCache(): Snapshot {
  try {
    const raw = localStorage.getItem(STORAGE_KEY);
    const { _pendingKeys, ...parsed } = JSON.parse(raw ?? "{}") as Partial<UiPreferences> & {
      _pendingKeys?: PreferenceKey[];
    };
    const legacySidePanel = localStorage.getItem("rustsuite.ui.sidepanel.displayMode");
    if (!parsed.sidePanelDisplayMode &&
        (legacySidePanel === "auto-expanded" || legacySidePanel === "always-collapsed")) {
      parsed.sidePanelDisplayMode = legacySidePanel;
    }
    const prefs = mergePreferences(DEFAULT_PREFERENCES, parsed);
    const pendingKeys = Array.isArray(_pendingKeys)
      ? _pendingKeys.filter(key => Object.hasOwn(DEFAULT_PREFERENCES, key) && Object.hasOwn(parsed, key))
      : [];
    return { prefs, pendingKeys };
  } catch {
    return { prefs: DEFAULT_PREFERENCES, pendingKeys: [] };
  }
}

function storedPreferences(s: Record<string, string>) {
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
  return patch;
}

export function PreferencesProvider({ children }: { children: React.ReactNode }) {
  const [snapshot, setSnapshot] = React.useState(readCache);
  const { prefs, pendingKeys } = snapshot;
  const [syncError, setSyncError] = React.useState<"read" | "write" | null>(null);
  const current = React.useRef(snapshot);
  const mounted = React.useRef(false);
  const hydrated = React.useRef(false);
  const writes = React.useRef(Promise.resolve());

  const sync = React.useCallback(() => {
    const requested = current.current;
    writes.current = writes.current.then(async () => {
      if (!mounted.current || current.current !== requested) return;
      if (!hydrated.current) {
        // Never replace unread settings with defaults. Replay only unsaved edits,
        // including any made while the native read was in flight.
        const saved = storedPreferences(await backend.getSettings());
        if (!mounted.current) return;
        const { prefs, pendingKeys } = current.current;
        const pending = Object.fromEntries(pendingKeys.map(key => [key, prefs[key]]));
        const restored = mergePreferences(mergePreferences(prefs, saved), pending);
        current.current = { prefs: restored, pendingKeys };
        hydrated.current = true;
        setSnapshot(current.current);
      }
      const next = current.current;
      if (next.pendingKeys.length) {
        await backend.setSetting("ui.prefs.json", JSON.stringify(next.prefs));
        if (!mounted.current || current.current !== next) return;
        current.current = { prefs: next.prefs, pendingKeys: [] };
        setSnapshot(current.current);
      }
      setSyncError(null);
    }).catch(() => {
      if (mounted.current) setSyncError(hydrated.current ? "write" : "read");
    });
    return writes.current;
  }, []);

  React.useEffect(() => {
    mounted.current = true;
    sync();
    return () => { mounted.current = false; };
  }, [sync]);
  React.useEffect(() => applyPreferencesToDom(prefs), [prefs]);

  React.useEffect(() => {
    try {
      // Keep the retry marker and its values in the same local storage write.
      const cache = pendingKeys.length ? { ...prefs, _pendingKeys: pendingKeys } : prefs;
      localStorage.setItem(STORAGE_KEY, JSON.stringify(cache));
      localStorage.setItem("rustsuite.ui.sidepanel.displayMode", prefs.sidePanelDisplayMode);
    } catch {
      // The native store can still persist settings when the cache is unavailable.
    }
  }, [prefs, pendingKeys]);

  const updatePrefs = React.useCallback((patch: Partial<UiPreferences>) => {
    const prev = current.current;
    const prefs = mergePreferences(prev.prefs, patch);
    const pending = new Set(prev.pendingKeys);
    // Track explicit choices, not values derived during normalization.
    for (const key of Object.keys(patch) as PreferenceKey[]) {
      if (Object.hasOwn(DEFAULT_PREFERENCES, key)) pending.add(key);
    }
    if (patch.colorTheme) {
      pending.add(prefs.theme === "dark" ? "lastDarkTheme" : "lastLightTheme");
    } else if (patch.theme) {
      // A mode switch should use the saved preset once loading completes.
      pending.delete("colorTheme");
    }
    current.current = { prefs, pendingKeys: [...pending] };
    setSnapshot(current.current);
    sync();
  }, [sync]);

  const pushClipboardHistory = React.useCallback((text: string) => {
    const prev = current.current.prefs;
    if (!text || prev.clipboardHistory[0] === text) return;
    const clipboardHistory = [text, ...prev.clipboardHistory.filter(item => item !== text)].slice(0, 20);
    updatePrefs({ clipboardHistory });
  }, [updatePrefs]);

  const resetPrefs = React.useCallback(() => updatePrefs(DEFAULT_PREFERENCES), [updatePrefs]);

  return (
    <PreferencesProvidedContext.Provider value={true}>
      <PreferencesContext.Provider value={{
        prefs, writeError: syncError !== null, readError: syncError === "read", retrySync: sync,
        updatePrefs, resetPrefs, pushClipboardHistory,
      }}>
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
