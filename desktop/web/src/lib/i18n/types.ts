import type { en } from "./en";

/**
 * Supported locale identifiers.
 *
 * Adding a new language (for example "ja", "zh-CN", or "es"):
 * 1. Add the locale code to `LocaleId` and `SUPPORTED_LOCALE_IDS` below.
 * 2. Create `src/lib/i18n/<locale>.ts` exporting a dictionary satisfying
 *    `TranslationDictionary` (or `PartialTranslationDictionary` while in progress;
 *    any missing keys safely fall back to `en` at runtime).
 * 3. Register its `LocaleDefinition` in `LOCALES` inside `src/lib/i18n/index.tsx`.
 */
export type LocaleId = "ko" | "en";

export const SUPPORTED_LOCALE_IDS: readonly LocaleId[] = ["ko", "en"] as const;

export const DEFAULT_LOCALE: LocaleId = "ko";
export const FALLBACK_LOCALE: LocaleId = "en";

export type LocaleDirection = "ltr" | "rtl";

export type TranslationKey = keyof typeof en;

export type TranslationDictionary = Record<TranslationKey, string>;

export type PartialTranslationDictionary = Partial<TranslationDictionary>;

export type TranslationVars = Record<string, string | number>;

export type TranslateFn = (key: TranslationKey, vars?: TranslationVars) => string;

export interface LocaleDefinition {
  id: LocaleId;
  nativeName: string;
  englishName: string;
  dir: LocaleDirection;
  dictionary: PartialTranslationDictionary;
}

export interface I18nContextValue {
  locale: LocaleId;
  setLocale: (locale: LocaleId) => void;
  t: TranslateFn;
  availableLocales: readonly LocaleDefinition[];
  formatNumber: (value: number, options?: Intl.NumberFormatOptions) => string;
}

const RTL_LOCALE_PREFIXES: readonly string[] = ["ar", "he", "fa", "ur"];

export function isLocaleId(value: unknown): value is LocaleId {
  return (
    typeof value === "string" &&
    (SUPPORTED_LOCALE_IDS as readonly string[]).includes(value)
  );
}

export function getLocaleDirection(locale: LocaleId): LocaleDirection {
  const base = locale.split("-")[0]?.toLowerCase() ?? "";
  return RTL_LOCALE_PREFIXES.includes(base) ? "rtl" : "ltr";
}
