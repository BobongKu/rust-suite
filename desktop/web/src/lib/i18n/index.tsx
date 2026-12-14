import * as React from "react";
import { useHasPreferencesProvider, usePreferences } from "@/lib/preferences";
import { en } from "./en";
import { ko } from "./ko";
import {
  DEFAULT_LOCALE,
  FALLBACK_LOCALE,
  SUPPORTED_LOCALE_IDS,
  getLocaleDirection,
  isLocaleId,
  type I18nContextValue,
  type LocaleDefinition,
  type LocaleDirection,
  type LocaleId,
  type PartialTranslationDictionary,
  type TranslateFn,
  type TranslationDictionary,
  type TranslationKey,
  type TranslationVars,
} from "./types";

export {
  DEFAULT_LOCALE,
  FALLBACK_LOCALE,
  SUPPORTED_LOCALE_IDS,
  en,
  getLocaleDirection,
  isLocaleId,
  ko,
};

export type {
  I18nContextValue,
  LocaleDefinition,
  LocaleDirection,
  LocaleId,
  PartialTranslationDictionary,
  TranslateFn,
  TranslationDictionary,
  TranslationKey,
  TranslationVars,
};

// Compile-time guard ensuring both canonical dictionaries strictly satisfy Record<TranslationKey, string>.
const EN_DICTIONARY: Record<TranslationKey, string> = en;
const KO_DICTIONARY: Record<TranslationKey, string> = ko;

/**
 * Central locale registry.
 * Adding another language requires creating one dictionary file and registering
 * an entry in `LOCALES` (plus adding its code to `LocaleId` / `SUPPORTED_LOCALE_IDS`).
 */
export const LOCALES: Record<LocaleId, LocaleDefinition> = {
  ko: {
    id: "ko",
    nativeName: "한국어",
    englishName: "Korean",
    dir: "ltr",
    dictionary: KO_DICTIONARY,
  },
  en: {
    id: "en",
    nativeName: "English",
    englishName: "English",
    dir: "ltr",
    dictionary: EN_DICTIONARY,
  },
};

export const AVAILABLE_LOCALES: readonly LocaleDefinition[] =
  SUPPORTED_LOCALE_IDS.map((id) => LOCALES[id]);

export function getLocaleDefinition(locale: LocaleId): LocaleDefinition {
  return LOCALES[locale] ?? LOCALES[FALLBACK_LOCALE];
}

function interpolate(template: string, vars?: TranslationVars): string {
  if (!vars) return template;
  return template.replace(/\{([a-zA-Z0-9_]+)\}/g, (match, name: string) => {
    const value = vars[name];
    return value === undefined ? match : String(value);
  });
}

/**
 * Standalone translation lookup with safe fallback to `en` if a future locale omits a key.
 */
export function translate(
  locale: LocaleId,
  key: TranslationKey,
  vars?: TranslationVars,
): string {
  const activeDict = LOCALES[locale]?.dictionary;
  const template = activeDict?.[key] ?? EN_DICTIONARY[key] ?? String(key);
  return interpolate(template, vars);
}

const defaultNumberFormatters = new Map<LocaleId, Intl.NumberFormat>();

export function formatLocaleNumber(
  locale: LocaleId,
  value: number,
  options?: Intl.NumberFormatOptions,
): string {
  try {
    if (!options) {
      let formatter = defaultNumberFormatters.get(locale);
      if (!formatter) {
        formatter = new Intl.NumberFormat(locale);
        defaultNumberFormatters.set(locale, formatter);
      }
      return formatter.format(value);
    }
    return new Intl.NumberFormat(locale, options).format(value);
  } catch {
    return String(value);
  }
}

function createI18nContextValue(
  locale: LocaleId,
  setLocale: (next: LocaleId) => void,
): I18nContextValue {
  return {
    locale,
    setLocale,
    t: (key, vars) => translate(locale, key, vars),
    availableLocales: AVAILABLE_LOCALES,
    formatNumber: (value, options) => formatLocaleNumber(locale, value, options),
  };
}

const DEFAULT_I18N_CONTEXT_VALUE: I18nContextValue = createI18nContextValue(
  DEFAULT_LOCALE,
  () => {},
);

export const I18nContext = React.createContext<I18nContextValue>(DEFAULT_I18N_CONTEXT_VALUE);

export interface I18nProviderProps {
  children: React.ReactNode;
  locale?: LocaleId;
  initialLocale?: LocaleId;
  onLocaleChange?: (locale: LocaleId) => void;
}

export function I18nProvider({
  children,
  locale: controlledLocale,
  initialLocale,
  onLocaleChange,
}: I18nProviderProps) {
  const hasPrefsProvider = useHasPreferencesProvider();
  const { prefs, updatePrefs } = usePreferences();
  const [localLocale, setLocalLocale] = React.useState<LocaleId>(() =>
    isLocaleId(initialLocale) ? initialLocale : DEFAULT_LOCALE,
  );

  const activeLocale: LocaleId = isLocaleId(controlledLocale)
    ? controlledLocale
    : hasPrefsProvider
      ? isLocaleId(prefs.language)
        ? prefs.language
        : DEFAULT_LOCALE
      : localLocale;

  const setLocale = React.useCallback(
    (next: LocaleId) => {
      if (!isLocaleId(next)) return;
      if (hasPrefsProvider) {
        updatePrefs({ language: next });
      } else {
        setLocalLocale(next);
      }
      onLocaleChange?.(next);
    },
    [hasPrefsProvider, onLocaleChange, updatePrefs],
  );

  React.useEffect(() => {
    if (typeof document === "undefined") return;
    const def = getLocaleDefinition(activeLocale);
    document.documentElement.lang = def.id;
    document.documentElement.dir = def.dir;
    document.documentElement.setAttribute("data-lang", def.id);
  }, [activeLocale]);

  const value = React.useMemo<I18nContextValue>(
    () => createI18nContextValue(activeLocale, setLocale),
    [activeLocale, setLocale],
  );

  return <I18nContext.Provider value={value}>{children}</I18nContext.Provider>;
}

/**
 * Access the active locale, live switcher, translator, available locales, and number formatter.
 * Works safely even if called outside `I18nProvider` (e.g. isolated Fragments frames or unit tests).
 */
export function useI18n(): I18nContextValue {
  const ctx = React.useContext(I18nContext);
  const hasPrefsProvider = useHasPreferencesProvider();
  const { prefs, updatePrefs } = usePreferences();

  const fallbackLocale: LocaleId =
    hasPrefsProvider && isLocaleId(prefs.language) ? prefs.language : DEFAULT_LOCALE;

  const fallbackSetLocale = React.useCallback(
    (next: LocaleId) => {
      if (!isLocaleId(next)) return;
      if (hasPrefsProvider) {
        updatePrefs({ language: next });
      }
    },
    [hasPrefsProvider, updatePrefs],
  );

  const fallbackValue = React.useMemo<I18nContextValue>(
    () =>
      hasPrefsProvider
        ? createI18nContextValue(fallbackLocale, fallbackSetLocale)
        : DEFAULT_I18N_CONTEXT_VALUE,
    [hasPrefsProvider, fallbackLocale, fallbackSetLocale],
  );

  return ctx !== DEFAULT_I18N_CONTEXT_VALUE ? ctx : fallbackValue;
}
