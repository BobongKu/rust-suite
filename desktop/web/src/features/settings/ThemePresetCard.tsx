import { Check } from "lucide-react";
import { cn } from "@/lib/utils";
import { type LocaleId } from "@/lib/i18n";
import { type ThemePresetMeta } from "@/lib/themes";

export function ThemePresetCard({
  preset,
  active,
  locale,
  enabledLabel,
  onSelect,
}: {
  preset: ThemePresetMeta;
  active: boolean;
  locale: LocaleId;
  enabledLabel: string;
  onSelect: () => void;
}) {
  const displayName = locale === "ko" ? preset.koName : preset.name;
  const displayDescription = locale === "ko" ? preset.koDescription : preset.description;

  return (
    <button
      type="button"
      title={displayDescription}
      aria-pressed={active}
      onClick={onSelect}
      className={cn(
        "rs-theme-card flex min-w-0 flex-col items-stretch gap-1.5 rounded-md border p-1.5 text-left transition-[border-color,box-shadow,background-color] cursor-pointer focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring focus-visible:ring-offset-1 focus-visible:ring-offset-background",
        active
          ? "border-primary ring-1 ring-primary bg-selection-bg shadow-panel"
          : "border-pane-line bg-card hover:border-input hover:shadow-control",
      )}
    >
      {/* Mini workbench preview illustration */}
      <span
        aria-hidden="true"
        className="flex h-14 w-full flex-col overflow-hidden rounded-sm border"
        style={{
          backgroundColor: preset.preview.canvas,
          borderColor: preset.preview.border,
        }}
      >
        {/* Top mini chrome bar with brand dot */}
        <span
          className="flex h-3.5 shrink-0 items-center justify-between border-b px-1.5"
          style={{
            backgroundColor: preset.preview.chrome,
            borderColor: preset.preview.border,
          }}
        >
          <span className="flex items-center gap-1">
            <span
              className="h-2 w-2 rounded-xs"
              style={{ backgroundColor: preset.preview.accent }}
            />
            <span
              className="h-1 w-7 rounded-full opacity-55"
              style={{ backgroundColor: preset.preview.text }}
            />
          </span>
          <span
            className="h-1 w-3 rounded-full opacity-35"
            style={{ backgroundColor: preset.preview.text }}
          />
        </span>

        {/* Split sidebar + grid/code canvas */}
        <span className="flex flex-1 min-h-0">
          {/* Left mini sidebar with active item tint */}
          <span
            className="flex w-9 shrink-0 flex-col gap-1 border-r p-1"
            style={{
              backgroundColor: preset.preview.sidebar,
              borderColor: preset.preview.border,
            }}
          >
            <span
              className="flex items-center gap-1 rounded-xs px-1 py-0.5"
              style={{ backgroundColor: preset.preview.selection }}
            >
              <span
                className="h-1 w-1 shrink-0 rounded-full"
                style={{ backgroundColor: preset.preview.accent }}
              />
              <span
                className="h-1 flex-1 rounded-full"
                style={{ backgroundColor: preset.preview.text }}
              />
            </span>
            <span
              className="h-1 w-4/5 rounded-full opacity-30"
              style={{ backgroundColor: preset.preview.text }}
            />
            <span
              className="h-1 w-3/5 rounded-full opacity-25"
              style={{ backgroundColor: preset.preview.text }}
            />
          </span>

          {/* Right mini grid + code area */}
          <span
            className="flex flex-1 min-w-0 flex-col"
            style={{ backgroundColor: preset.preview.canvas }}
          >
            {/* Tiny grid header strip */}
            <span
              className="flex h-2.5 shrink-0 items-center gap-1.5 border-b px-1.5"
              style={{
                backgroundColor: preset.preview.chrome,
                borderColor: preset.preview.border,
              }}
            >
              <span
                className="h-1 w-5 rounded-full opacity-45"
                style={{ backgroundColor: preset.preview.text }}
              />
              <span
                className="h-1 w-7 rounded-full opacity-35"
                style={{ backgroundColor: preset.preview.text }}
              />
            </span>

            {/* Highlighted selected row + syntax bars */}
            <span className="flex flex-1 flex-col justify-center gap-1 px-1.5 py-1">
              <span
                className="flex items-center gap-1.5 rounded-xs px-1 py-0.5"
                style={{ backgroundColor: preset.preview.selection }}
              >
                <span
                  className="h-1 w-2.5 shrink-0 rounded-full"
                  style={{ backgroundColor: preset.preview.accent }}
                />
                <span
                  className="h-1 flex-1 rounded-full"
                  style={{ backgroundColor: preset.preview.text }}
                />
              </span>
              <span className="flex items-center gap-1 px-1">
                <span
                  className="h-1 w-2/5 rounded-full"
                  style={{ backgroundColor: preset.preview.syntaxA }}
                />
                <span
                  className="h-1 w-1/3 rounded-full opacity-40"
                  style={{ backgroundColor: preset.preview.text }}
                />
              </span>
              <span className="flex items-center gap-1 px-1">
                <span
                  className="h-1 w-1/2 rounded-full"
                  style={{ backgroundColor: preset.preview.syntaxB }}
                />
                <span
                  className="h-1 w-1/4 rounded-full opacity-75"
                  style={{ backgroundColor: preset.preview.syntaxA }}
                />
              </span>
            </span>
          </span>
        </span>
      </span>

      {/* Preset title + active badge */}
      <span className="flex items-center justify-between gap-1.5">
        <span className="truncate font-semibold text-xs text-foreground">
          {displayName}
        </span>
        {active && (
          <span className="grid size-4 shrink-0 place-items-center rounded-full bg-primary text-primary-foreground">
            <Check className="size-3" aria-hidden="true" />
            <span className="sr-only">{enabledLabel}</span>
          </span>
        )}
      </span>

      <span className="sr-only">
        {displayDescription}
      </span>
    </button>
  );
}
