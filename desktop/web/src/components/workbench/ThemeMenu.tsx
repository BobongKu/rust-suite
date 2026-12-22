import { Check, Moon, Palette, Sun } from "lucide-react";
import { Button } from "@/components/ui/button";
import {
  DropdownMenu,
  DropdownMenuContent,
  DropdownMenuItem,
  DropdownMenuLabel,
  DropdownMenuSeparator,
  DropdownMenuTrigger,
} from "@/components/ui/dropdown-menu";
import { useI18n } from "@/lib/i18n";
import { usePreferences } from "@/lib/preferences";
import { THEME_PRESETS } from "@/lib/themes";

export function ThemeMenu({ modal = true }: { modal?: boolean }) {
  const { locale, t } = useI18n();
  const { prefs, updatePrefs } = usePreferences();

  return (
    <DropdownMenu modal={modal}>
      <DropdownMenuTrigger asChild>
        <Button
          type="button"
          variant="ghost"
          size="icon"
          aria-label={t("shell.colorTheme")}
          title={t("shell.colorTheme")}
        >
          <Palette className="h-4 w-4" aria-hidden="true" />
        </Button>
      </DropdownMenuTrigger>
      <DropdownMenuContent align="end" className="w-60 max-w-[calc(100vw-1rem)]">
        {(["light", "dark"] as const).map((mode) => {
          const Icon = mode === "light" ? Sun : Moon;
          const label = t(mode === "light" ? "shell.lightThemes" : "shell.darkThemes");
          return (
            <div key={mode} role="group" aria-label={label}>
              {mode === "dark" && <DropdownMenuSeparator />}
              <DropdownMenuLabel className="flex items-center gap-2">
                <Icon className="size-3.5" aria-hidden="true" />
                {label}
              </DropdownMenuLabel>
              {THEME_PRESETS.filter((preset) => preset.mode === mode).map((preset) => {
                const { sidebar, selection, accent, border } = preset.preview;
                const selected = prefs.colorTheme === preset.id;
                return (
                  <DropdownMenuItem
                    key={preset.id}
                    aria-current={selected || undefined}
                    onSelect={() => updatePrefs({ colorTheme: preset.id })}
                    className="gap-2.5 aria-[current=true]:bg-accent aria-[current=true]:font-semibold aria-[current=true]:text-accent-foreground"
                  >
                    <span
                      aria-hidden="true"
                      className="flex h-4 w-9 shrink-0 overflow-hidden rounded border shadow-2xs"
                      style={{ borderColor: border }}
                    >
                      <span className="flex-1" style={{ background: sidebar }} />
                      <span className="flex-1" style={{ background: selection }} />
                      <span className="flex-1" style={{ background: accent }} />
                    </span>
                    <span className="truncate">{locale === "ko" ? preset.koName : preset.name}</span>
                    {selected && <Check aria-hidden="true" className="ms-auto shrink-0 text-primary" />}
                  </DropdownMenuItem>
                );
              })}
            </div>
          );
        })}
      </DropdownMenuContent>
    </DropdownMenu>
  );
}
