import { Check, Moon, Palette, Sun, X } from "lucide-react";
import { useI18n } from "@/lib/i18n";
import { usePreferences } from "@/lib/preferences";
import { THEME_PRESETS } from "@/lib/themes";
import { BrandMark } from "@/components/workbench/BrandMark";
import { Button } from "@/components/ui/button";
import { Badge } from "@/components/ui/badge";
import {
  DropdownMenu,
  DropdownMenuContent,
  DropdownMenuItem,
  DropdownMenuLabel,
  DropdownMenuSeparator,
  DropdownMenuTrigger,
} from "@/components/ui/dropdown-menu";

interface ProjectLauncherHeaderProps {
  dark: boolean;
  onToggleTheme: () => void;
  isSwitcher: boolean;
  onCancel?: () => void;
}

export function ProjectLauncherHeader({ isSwitcher, dark, onToggleTheme, onCancel }: ProjectLauncherHeaderProps) {
  const { locale, setLocale, t } = useI18n();
  const { prefs, updatePrefs } = usePreferences();

  return (
    <div className="flex h-14 shrink-0 items-center justify-between gap-4 border-b border-border bg-[var(--chrome)] px-5">
      <div className="flex min-w-0 items-center gap-3">
        <BrandMark className="h-9 w-9 rounded-lg shadow-2xs" />
        <div className="min-w-0">
          <div className="flex items-center gap-2">
            <h1 className="text-sm font-semibold tracking-tight text-foreground">
              Rust Suite
            </h1>
            <Badge variant="outline" className="font-mono text-xs bg-background">
              v0.3.0
            </Badge>
          </div>
          <p className="truncate text-xs text-muted-foreground">
            {isSwitcher ? t("project.switcherSubtitle") : t("project.welcome")}
          </p>
        </div>
      </div>

      {/* Language, Theme Palette, Light/Dark controls */}
      <div className="flex shrink-0 items-center gap-1">
        <Button
          type="button"
          variant="ghost"
          size="xs"
          onClick={() => setLocale(locale === "ko" ? "en" : "ko")}
          aria-label={
            locale === "ko"
              ? `KO - ${t("palette.switchLanguageEn")}`
              : `EN - ${t("palette.switchLanguageKo")}`
          }
          className="h-7 px-2 font-mono text-xs font-semibold text-foreground"
        >
          {locale === "ko" ? "KO" : "EN"}
        </Button>

        <DropdownMenu>
          <DropdownMenuTrigger asChild>
            <Button
              type="button"
              variant="ghost"
              size="icon"
              aria-label={t("shell.colorTheme")}
              title={t("shell.colorTheme")}
            >
              <Palette className="h-4 w-4" />
            </Button>
          </DropdownMenuTrigger>
          <DropdownMenuContent align="end" className="w-56">
            <DropdownMenuLabel className="text-xs text-muted-foreground">
              {t("shell.lightThemes")}
            </DropdownMenuLabel>
            {THEME_PRESETS.filter((p) => p.mode === "light").map((preset) => (
              <DropdownMenuItem
                key={preset.id}
                onClick={() => updatePrefs({ colorTheme: preset.id })}
                className="flex items-center justify-between gap-2 text-xs"
              >
                <span className="flex items-center gap-2 min-w-0">
                  <span
                    className="inline-flex h-3.5 w-3.5 shrink-0 items-center justify-center rounded-xs border"
                    style={{
                      backgroundColor: preset.preview.canvas,
                      borderColor: preset.preview.border,
                    }}
                  >
                    <span
                      className="h-1.5 w-1.5 rounded-full"
                      style={{ backgroundColor: preset.preview.accent }}
                    />
                  </span>
                  <span className="truncate">
                    {locale === "ko" ? preset.koName : preset.name}
                  </span>
                </span>
                {prefs.colorTheme === preset.id && (
                  <Check className="h-3.5 w-3.5 shrink-0 text-[var(--selection-solid)]" />
                )}
              </DropdownMenuItem>
            ))}
            <DropdownMenuSeparator />
            <DropdownMenuLabel className="text-xs text-muted-foreground">
              {t("shell.darkThemes")}
            </DropdownMenuLabel>
            {THEME_PRESETS.filter((p) => p.mode === "dark").map((preset) => (
              <DropdownMenuItem
                key={preset.id}
                onClick={() => updatePrefs({ colorTheme: preset.id })}
                className="flex items-center justify-between gap-2 text-xs"
              >
                <span className="flex items-center gap-2 min-w-0">
                  <span
                    className="inline-flex h-3.5 w-3.5 shrink-0 items-center justify-center rounded-xs border"
                    style={{
                      backgroundColor: preset.preview.canvas,
                      borderColor: preset.preview.border,
                    }}
                  >
                    <span
                      className="h-1.5 w-1.5 rounded-full"
                      style={{ backgroundColor: preset.preview.accent }}
                    />
                  </span>
                  <span className="truncate">
                    {locale === "ko" ? preset.koName : preset.name}
                  </span>
                </span>
                {prefs.colorTheme === preset.id && (
                  <Check className="h-3.5 w-3.5 shrink-0 text-[var(--selection-solid)]" />
                )}
              </DropdownMenuItem>
            ))}
          </DropdownMenuContent>
        </DropdownMenu>

        <Button
          type="button"
          variant="ghost"
          size="icon"
          onClick={onToggleTheme}
          aria-label={t("shell.toggleTheme")}
          title={dark ? t("shell.switchToLight") : t("shell.switchToDark")}
        >
          {dark ? <Sun className="h-4 w-4" aria-hidden="true" /> : <Moon className="h-4 w-4" aria-hidden="true" />}
        </Button>

        {isSwitcher && onCancel && (
          <Button
            type="button"
            variant="ghost"
            size="icon"
            onClick={onCancel}
            aria-label={t("common.close")}
            title={t("common.close")}
          >
            <X className="h-4 w-4" aria-hidden="true" />
          </Button>
        )}
      </div>
    </div>
  );
}
