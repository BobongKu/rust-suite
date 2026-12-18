import * as React from "react";
import {
  Check,
  Languages,
  LayoutPanelLeft,
  Minus,
  Monitor,
  Moon,
  Plus,
  RotateCcw,
  Sun,
} from "lucide-react";
import { useI18n, type LocaleId, type TranslationKey } from "@/lib/i18n";
import { DEFAULT_PREFERENCES, usePreferences, type TableDensity, type ToolTabsMode } from "@/lib/preferences";
import { THEME_PRESETS } from "@/lib/themes";
import { Button } from "@/components/ui/button";
import { Badge } from "@/components/ui/badge";
import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from "@/components/ui/select";
import { SwitchRow } from "./controls";
import { UI_FONT_SIZES } from "./fonts";
import { ThemePresetCard } from "./ThemePresetCard";

const SCALE_FACTORS = [0.85, 1.0, 1.1, 1.25, 1.5] as const;

interface DisplaySettingsProps {
  onChooseFont: () => void;
}

export function DisplaySettings({ onChooseFont }: DisplaySettingsProps) {
  const { prefs, updatePrefs, writeError } = usePreferences();
  const { locale, setLocale, availableLocales, t } = useI18n();
  const [restored, setRestored] = React.useState(false);

  React.useEffect(() => {
    if (!restored) return;
    const timer = window.setTimeout(() => setRestored(false), 2200);
    return () => window.clearTimeout(timer);
  }, [restored]);

  const handleResetUiDefaults = () => {
    const defaults = DEFAULT_PREFERENCES;
    updatePrefs({
      colorTheme: defaults.colorTheme,
      lastLightTheme: defaults.lastLightTheme,
      lastDarkTheme: defaults.lastDarkTheme,
      uiFontFamily: defaults.uiFontFamily,
      uiFontSize: defaults.uiFontSize,
      scaleFactor: defaults.scaleFactor,
    });
    setRestored(true);
  };

  return (
    <div className="flex flex-col">
      {/* Language */}
      <section className="flex flex-col gap-3 border-b border-border px-5 py-4">
        <div className="flex items-center gap-1.5">
          <Languages className="h-3.5 w-3.5 text-muted-foreground shrink-0" />
          <h2 className="text-xs font-semibold text-foreground">
            {t("settings.languageSection")}
          </h2>
        </div>
        <p className="text-xs text-muted-foreground max-w-[78ch]">
          {t("settings.languageDesc")}
        </p>
        <div className="flex flex-col gap-3 rounded-md border border-border bg-background/50 p-4">
          <div className="flex flex-wrap items-center justify-between gap-3">
            <div className="flex flex-col gap-0.5">
              <label
                htmlFor="ui-display-language-select"
                className="text-xs font-medium text-foreground"
              >
                {t("settings.languageLabel")}
              </label>
              <span className="text-xs text-muted-foreground">
                {t("settings.languageFutureHint")}
              </span>
            </div>
            <div className="w-60">
              <Select
                value={locale}
                onValueChange={(next) => setLocale(next as LocaleId)}
              >
                <SelectTrigger
                  id="ui-display-language-select"
                  aria-label={t("settings.languageLabel")}
                >
                  <SelectValue />
                </SelectTrigger>
                <SelectContent>
                  {availableLocales.map((loc) => (
                    <SelectItem key={loc.id} value={loc.id}>
                      {loc.nativeName} ({loc.englishName})
                    </SelectItem>
                  ))}
                </SelectContent>
              </Select>
            </div>
          </div>
        </div>
      </section>

      {/* Appearance */}
      <section className="flex flex-col gap-3 border-b border-border px-5 py-4">
        <div className="flex items-center justify-between gap-2">
          <div className="flex items-center gap-1.5">
            <Monitor className="h-3.5 w-3.5 text-muted-foreground shrink-0" />
            <h2 className="text-xs font-semibold text-foreground">
              {t("settings.appearance")}
            </h2>
          </div>
          <Button
            type="button"
            variant="outline"
            size="sm"
            onClick={handleResetUiDefaults}
          >
            <RotateCcw className="h-3.5 w-3.5" /> {t("common.restoreDefaults")}
          </Button>
        </div>
        <p className="text-xs text-muted-foreground max-w-[78ch]">
          {t("settings.appearanceDescription")}
        </p>

        <div
          role="status"
          aria-live="polite"
          className={restored ? undefined : "sr-only"}
        >
          {!writeError && restored && (
            <div className="inline-flex items-center gap-1.5 rounded-sm border border-[var(--ok-border)] bg-[var(--ok-bg)] px-3 py-1.5 text-xs font-medium text-[var(--ok-fg)]">
              <Check className="h-3.5 w-3.5 shrink-0" />
              <span>{t("settings.appearanceRestored")}</span>
            </div>
          )}
        </div>

        <div className="flex flex-col gap-4 rounded-md border border-border bg-background/50 p-4">
          {/* VS Code-style Color Theme Gallery */}
          <div className="flex flex-col gap-3">
            <div className="flex flex-col gap-0.5">
              <span className="text-xs font-medium text-foreground">
                {t("settings.theme")}
              </span>
              <p className="text-xs text-muted-foreground max-w-[78ch]">
                {t("settings.themePaletteHint")}
              </p>
            </div>

            {/* Light themes subsection */}
            <div className="flex flex-col gap-2">
              <div className="flex items-center gap-1.5 text-xs font-medium text-muted-foreground">
                <Sun className="h-3.5 w-3.5 shrink-0" />
                <span>{t("shell.lightThemes")}</span>
              </div>
              <div
                role="group"
                aria-label={t("shell.lightThemes")}
                className="grid grid-cols-1 gap-2.5 sm:grid-cols-3"
              >
                {THEME_PRESETS.filter((preset) => preset.mode === "light").map(
                  (preset) => (
                    <ThemePresetCard
                      key={preset.id}
                      preset={preset}
                      active={prefs.colorTheme === preset.id}
                      locale={locale}
                      enabledLabel={t("common.enabled")}
                      onSelect={() => updatePrefs({ colorTheme: preset.id })}
                    />
                  ),
                )}
              </div>
            </div>

            {/* Dark themes subsection */}
            <div className="flex flex-col gap-2">
              <div className="flex items-center gap-1.5 text-xs font-medium text-muted-foreground">
                <Moon className="h-3.5 w-3.5 shrink-0" />
                <span>{t("shell.darkThemes")}</span>
              </div>
              <div
                role="group"
                aria-label={t("shell.darkThemes")}
                className="grid grid-cols-1 gap-2.5 sm:grid-cols-3"
              >
                {THEME_PRESETS.filter((preset) => preset.mode === "dark").map(
                  (preset) => (
                    <ThemePresetCard
                      key={preset.id}
                      preset={preset}
                      active={prefs.colorTheme === preset.id}
                      locale={locale}
                      enabledLabel={t("common.enabled")}
                      onSelect={() => updatePrefs({ colorTheme: preset.id })}
                    />
                  ),
                )}
              </div>
            </div>
          </div>

          {/* UI Font + Change font ... + Font size */}
          <div className="grid grid-cols-1 gap-4 border-t border-border pt-3 sm:grid-cols-12 sm:items-end">
            <div className="flex flex-col gap-1.5 sm:col-span-7">
              <span className="text-xs font-medium text-foreground">UI Font</span>
              <div className="flex items-center gap-2">
                <div
                  className="flex-1 truncate rounded-sm border border-input bg-card px-2.5 py-1.5 text-xs tabular-nums text-foreground"
                  aria-label={t("settings.fontFamily")}
                >
                  {prefs.uiFontFamily} {prefs.uiFontSize}px
                </div>
                <Button
                  type="button"
                  variant="outline"
                  size="sm"
                  onClick={onChooseFont}
                >
                  {t("settings.changeFont")}
                </Button>
              </div>
            </div>

            <div className="flex flex-col gap-1.5 sm:col-span-5">
              <label
                htmlFor="ui-font-size-select"
                className="text-xs font-medium text-foreground"
              >
                {t("settings.fontSize")}
              </label>
              <div className="flex items-center gap-1.5">
                <Button
                  type="button"
                  variant="outline"
                  size="icon-xs"
                  disabled={prefs.uiFontSize <= 11}
                  onClick={() =>
                    updatePrefs({
                      uiFontSize: Math.max(11, prefs.uiFontSize - 1),
                    })
                  }
                  aria-label={t("settings.decreaseFont")}
                >
                  <Minus className="h-3 w-3" />
                </Button>
                <div className="flex-1">
                  <Select
                    value={String(prefs.uiFontSize)}
                    onValueChange={(v) =>
                      updatePrefs({ uiFontSize: Number.parseInt(v, 10) })
                    }
                  >
                    <SelectTrigger id="ui-font-size-select" className="tabular-nums">
                      <SelectValue />
                    </SelectTrigger>
                    <SelectContent>
                      {UI_FONT_SIZES.map((sz) => (
                        <SelectItem key={sz} value={String(sz)} className="tabular-nums">
                          {sz}px
                        </SelectItem>
                      ))}
                    </SelectContent>
                  </Select>
                </div>
                <Button
                  type="button"
                  variant="outline"
                  size="icon-xs"
                  disabled={prefs.uiFontSize >= 20}
                  onClick={() =>
                    updatePrefs({
                      uiFontSize: Math.min(20, prefs.uiFontSize + 1),
                    })
                  }
                  aria-label={t("settings.increaseFont")}
                >
                  <Plus className="h-3 w-3" />
                </Button>
              </div>
            </div>
          </div>
        </div>
      </section>

      {/* Scaling */}
      <section className="flex flex-col gap-3 border-b border-border px-5 py-4">
        <div>
          <h2 className="text-xs font-semibold text-foreground">
            {t("settings.scaling")}
          </h2>
          <p className="mt-0.5 text-xs text-muted-foreground">
            {t("settings.scaleDescription")}
          </p>
        </div>
        <div className="flex flex-wrap items-center justify-between gap-3 rounded-md border border-border bg-background/50 p-4">
          <span className="text-xs font-medium text-foreground">
            {t("settings.scaling")}
          </span>
          <div className="grid grid-cols-5 gap-1 rounded-sm border border-border bg-secondary p-0.5">
            {SCALE_FACTORS.map((sf) => {
              const active = Math.abs(prefs.scaleFactor - sf) < 0.001;
              return (
                <Button
                  key={sf}
                  type="button"
                  variant={active ? "default" : "ghost"}
                  size="xs"
                  aria-pressed={active}
                  onClick={() => updatePrefs({ scaleFactor: sf })}
                  className="h-6 rounded-xs px-2.5 font-mono text-xs tabular-nums"
                >
                  {sf.toFixed(sf === 1 || sf === 1.1 || sf === 1.5 ? 1 : 2)}x
                </Button>
              );
            })}
          </div>
        </div>
      </section>

      {/* Tool tabs (4 modes + Expand collapsed sidebar on hover) */}
      <section className="flex flex-col gap-3 border-b border-border px-5 py-4">
        <div className="flex items-center gap-1.5">
          <LayoutPanelLeft className="h-3.5 w-3.5 text-muted-foreground shrink-0" />
          <h2 className="text-xs font-semibold text-foreground">
            {t("settings.toolTabs")}
          </h2>
        </div>
        <p className="text-xs text-muted-foreground">
          Choose how top-level tool tabs are positioned and displayed in the main
          workbench window.
        </p>
        <div className="flex flex-col gap-4 rounded-md border border-border bg-background/50 p-4">
          <div
            role="radiogroup"
            aria-label={t("settings.toolTabs")}
            className="grid grid-cols-2 gap-1.5 sm:grid-cols-4"
          >
            {(
              [
                { id: "vertical", key: "settings.verticalTabs" },
                { id: "text-icon", key: "settings.textIconTabs" },
                { id: "text", key: "settings.textTabs" },
                { id: "icon", key: "settings.iconTabs" },
              ] as { id: ToolTabsMode; key: TranslationKey }[]
            ).map((mode) => {
              const active = prefs.toolTabsMode === mode.id;
              return (
                <Button
                  key={mode.id}
                  type="button"
                  role="radio"
                  aria-checked={active}
                  variant={active ? "default" : "outline"}
                  size="sm"
                  onClick={() => updatePrefs({ toolTabsMode: mode.id })}
                  className="text-xs"
                >
                  {t(mode.key)}
                </Button>
              );
            })}
          </div>

          <SwitchRow
            label={t("settings.expandOnHover")}
            description="Temporarily reveals tool names when hovering over the collapsed vertical sidebar."
            checked={prefs.expandSidebarOnHover}
            disabled={prefs.toolTabsMode !== "vertical"}
            onCheckedChange={(checked) =>
              updatePrefs({ expandSidebarOnHover: checked })
            }
          />
        </div>
      </section>

      {/* Table appearance */}
      <section className="flex flex-col gap-3 border-b border-border px-5 py-4">
        <div>
          <h2 className="text-xs font-semibold text-foreground">
            {t("settings.tableAppearance")}
          </h2>
          <p className="mt-0.5 text-xs text-muted-foreground">
            Adjust zebra striping, row density, and Comparer synchronized scrolling.
          </p>
        </div>
        <div className="flex flex-col gap-4 rounded-md border border-border bg-background/50 p-4">
          <div className="flex flex-wrap items-center justify-between gap-3">
            <span className="text-xs font-medium text-foreground">
              {t("settings.tableAppearance")}
            </span>
            <div className="inline-flex rounded-sm border border-border bg-secondary p-0.5">
              <Button
                type="button"
                variant={prefs.zebraStripe ? "default" : "ghost"}
                size="xs"
                aria-pressed={prefs.zebraStripe}
                onClick={() => updatePrefs({ zebraStripe: true })}
                className="h-6 rounded-xs px-3 text-xs"
              >
                {t("settings.zebraStripe")}
              </Button>
              <Button
                type="button"
                variant={!prefs.zebraStripe ? "default" : "ghost"}
                size="xs"
                aria-pressed={!prefs.zebraStripe}
                onClick={() => updatePrefs({ zebraStripe: false })}
                className="h-6 rounded-xs px-3 text-xs"
              >
                {t("settings.noZebraStripe")}
              </Button>
            </div>
          </div>

          <div className="flex flex-wrap items-center justify-between gap-3 border-t border-border pt-3">
            <span className="text-xs font-medium text-foreground">Row density</span>
            <div className="inline-flex rounded-sm border border-border bg-secondary p-0.5">
              {(
                [
                  { id: "compact", label: "Compact" },
                  { id: "standard", label: "Standard" },
                  { id: "comfortable", label: "Comfortable" },
                ] as { id: TableDensity; label: string }[]
              ).map((density) => (
                <Button
                  key={density.id}
                  type="button"
                  variant={prefs.tableDensity === density.id ? "default" : "ghost"}
                  size="xs"
                  aria-pressed={prefs.tableDensity === density.id}
                  onClick={() => updatePrefs({ tableDensity: density.id })}
                  className="h-6 rounded-xs px-2.5 text-xs"
                >
                  {density.label}
                </Button>
              ))}
            </div>
          </div>

          <div className="border-t border-border pt-3">
            <SwitchRow
              label={t("comparer.syncScroll")}
              description="Scrolls left and right diff panes together in Comparer."
              checked={prefs.comparerSyncScroll}
              onCheckedChange={(checked) =>
                updatePrefs({ comparerSyncScroll: checked })
              }
            />
          </div>
        </div>
      </section>

      {/* Live UI Preview */}
      <section className="flex flex-col gap-2.5 px-5 py-4">
        <div className="flex items-center justify-between gap-2">
          <h2 className="text-xs font-semibold text-foreground">Live UI Preview</h2>
          <span className="font-mono text-xs tabular-nums text-muted-foreground">
            {prefs.uiFontFamily} / {prefs.uiFontSize}px ({prefs.scaleFactor}x)
          </span>
        </div>
        <div
          className="overflow-hidden rounded-md border border-border bg-card"
          style={{
            fontFamily: "var(--ui-font-family)",
            fontSize: `${Math.round(prefs.uiFontSize * prefs.scaleFactor)}px`,
          }}
        >
          <div className="flex items-center justify-between border-b border-border bg-muted/40 px-3 py-2">
            <span className="font-medium text-foreground">
              POST /api/v2/로그인 -&gt; 200 OK
            </span>
            <Badge variant="secondary" className="text-xs">
              UTF-8 / Korean
            </Badge>
          </div>
          <table className="w-full text-left">
            <thead className="border-b border-border bg-muted/50 text-xs text-muted-foreground">
              <tr>
                <th className="px-3 py-1.5 font-medium">#</th>
                <th className="px-3 py-1.5 font-medium">Method</th>
                <th className="px-3 py-1.5 font-medium">Path</th>
                <th className="px-3 py-1.5 font-medium">Status</th>
              </tr>
            </thead>
            <tbody>
              <tr className="border-b border-border/60">
                <td className="px-3 tabular-nums text-muted-foreground">221</td>
                <td className="px-3 font-medium text-foreground">POST</td>
                <td className="px-3 text-foreground">/api/v2/로그인</td>
                <td className="px-3 font-mono text-[var(--ok-fg)]">200 OK</td>
              </tr>
              <tr className="border-b border-border/60">
                <td className="px-3 tabular-nums text-muted-foreground">220</td>
                <td className="px-3 font-medium text-foreground">GET</td>
                <td className="px-3 text-foreground">
                  /api/v2/계좌조회?tab=쇼핑블록
                </td>
                <td className="px-3 font-mono text-[var(--ok-fg)]">200 OK</td>
              </tr>
              <tr>
                <td className="px-3 tabular-nums text-muted-foreground">219</td>
                <td className="px-3 font-medium text-foreground">DELETE</td>
                <td className="px-3 text-foreground">/api/v2/세션/old_88</td>
                <td className="px-3 font-mono text-[var(--err-fg)]">
                  403 Forbidden
                </td>
              </tr>
            </tbody>
          </table>
        </div>
      </section>
    </div>
  );
}
