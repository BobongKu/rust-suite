import * as React from "react";
import { Check, Globe, Languages } from "lucide-react";
import { useI18n } from "@/lib/i18n";
import { usePreferences, type CharsetMode } from "@/lib/preferences";
import { Badge } from "@/components/ui/badge";
import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from "@/components/ui/select";
import { RadioOptionButton } from "../controls";

const FULL_CHARSET_OPTIONS: { value: string; label: string }[] = [
  { value: "UTF-8", label: "UTF-8 (Unicode)" },
  { value: "EUC-KR", label: "EUC-KR (Korean)" },
  { value: "CP949", label: "CP949 / x-windows-949 (Korean)" },
  { value: "Shift_JIS", label: "Shift_JIS (Japanese)" },
  { value: "EUC-JP", label: "EUC-JP (Japanese)" },
  { value: "GBK", label: "GBK (Chinese Simplified)" },
  { value: "GB18030", label: "GB18030 (Chinese)" },
  { value: "Big5", label: "Big5 (Chinese Traditional)" },
  { value: "ISO-8859-1", label: "ISO-8859-1 (Latin-1)" },
  { value: "Windows-1252", label: "Windows-1252 (Western)" },
  { value: "UTF-16LE", label: "UTF-16LE" },
  { value: "UTF-16BE", label: "UTF-16BE" },
  { value: "KOI8-R", label: "KOI8-R (Cyrillic)" },
  { value: "Windows-1251", label: "Windows-1251 (Cyrillic)" },
];

const CHARSET_MODES: {
  id: CharsetMode;
  title: string;
  description: string;
}[] = [
  {
    id: "auto",
    title: "Recognize automatically based on message headers",
    description:
      "Inspects Content-Type charset parameters and HTML meta declarations, falling back to UTF-8 and EUC-KR/CP949 heuristics when headers omit an encoding.",
  },
  {
    id: "utf8",
    title: "Use the platform default (UTF-8)",
    description:
      "Decodes all HTTP requests and responses strictly as UTF-8. Invalid multibyte sequences render with Unicode replacement characters.",
  },
  {
    id: "raw",
    title: "Display as raw bytes",
    description:
      "Maps bytes 0x00 to 0xFF 1:1 to Latin-1 code points with no multibyte decoding, preserving exact wire byte offsets.",
  },
  {
    id: "specific",
    title: "Use a specific character set:",
    description:
      "Overrides header declarations and decodes every HTTP request and response using the specific encoding selected below.",
  },
];

export function CharsetSettings({ onCharsetChanged }: { onCharsetChanged?: () => void }) {
  const { t } = useI18n();
  const { prefs, updatePrefs } = usePreferences();
  const [charsetStatusMsg, setCharsetStatusMsg] = React.useState<string | null>(null);

  const handleCharsetModeChange = (mode: CharsetMode) => {
    updatePrefs({ charsetMode: mode });
    onCharsetChanged?.();
    setCharsetStatusMsg("Character set mode updated. Reloading HTTP history.");
    window.setTimeout(() => setCharsetStatusMsg(null), 2200);
  };

  const handleSpecificCharsetChange = (charset: string) => {
    updatePrefs({ charsetMode: "specific", charsetSpecific: charset });
    onCharsetChanged?.();
    setCharsetStatusMsg(`Forced character set set to ${charset}. Reloading HTTP history.`);
    window.setTimeout(() => setCharsetStatusMsg(null), 2200);
  };

  const charsetOptions = React.useMemo(() => {
    if (
      prefs.charsetSpecific &&
      !FULL_CHARSET_OPTIONS.some((c) => c.value === prefs.charsetSpecific)
    ) {
      return [
        { value: prefs.charsetSpecific, label: prefs.charsetSpecific },
        ...FULL_CHARSET_OPTIONS,
      ];
    }
    return FULL_CHARSET_OPTIONS;
  }, [prefs.charsetSpecific]);

  const koreanVerificationSummary = React.useMemo(() => {
    if (prefs.charsetMode === "auto") {
      return {
        declaredOutput: "가나",
        declaredNote: "Detected EUC-KR from Content-Type: text/html; charset=euc-kr",
        rawCp949Output: "가나",
        rawCp949Note: "Auto mode validates UTF-8 first and decodes legacy CP949/EUC-KR fallback",
      };
    }
    if (prefs.charsetMode === "utf8") {
      return {
        declaredOutput: "\uFFFD\uFFFD\uFFFD\uFFFD",
        declaredNote: "Forced UTF-8 ignores charset=euc-kr header (invalid UTF-8 bytes become U+FFFD)",
        rawCp949Output: "\uFFFD\uFFFD\uFFFD\uFFFD",
        rawCp949Note: "Raw CP949 bytes B0 A1 B3 AA are not valid UTF-8 sequences",
      };
    }
    if (prefs.charsetMode === "raw") {
      return {
        declaredOutput: "\u00B0\u00A1\u00B3\u00AA",
        declaredNote: "ISO-8859-1 maps raw bytes B0 A1 B3 AA 1:1 without Korean multibyte decoding",
        rawCp949Output: "\u00B0\u00A1\u00B3\u00AA",
        rawCp949Note: "Exact raw byte view (useful for binary payloads or exact Content-Length inspection)",
      };
    }
    const spec = prefs.charsetSpecific.toUpperCase();
    if (spec === "EUC-KR" || spec === "CP949") {
      return {
        declaredOutput: "가나",
        declaredNote: `Forced ${prefs.charsetSpecific} decodes EUC-KR header responses cleanly`,
        rawCp949Output: "가나",
        rawCp949Note: `Forced ${prefs.charsetSpecific} decodes undecorated CP949 Korean bytes cleanly`,
      };
    }
    if (spec === "ISO-8859-1" || spec === "WINDOWS-1252") {
      return {
        declaredOutput: "\u00B0\u00A1\u00B3\u00AA",
        declaredNote: `Forced ${prefs.charsetSpecific} interprets bytes B0 A1 B3 AA as single-byte Western chars`,
        rawCp949Output: "\u00B0\u00A1\u00B3\u00AA",
        rawCp949Note: "Switch specific charset to EUC-KR or CP949 to render 가나",
      };
    }
    return {
      declaredOutput: `[Decoded as ${prefs.charsetSpecific}]`,
      declaredNote: `Forced ${prefs.charsetSpecific} overrides Content-Type charset=euc-kr`,
      rawCp949Output: `[Decoded as ${prefs.charsetSpecific}]`,
      rawCp949Note: `All raw body bytes are decoded using ${prefs.charsetSpecific}`,
    };
  }, [prefs.charsetMode, prefs.charsetSpecific]);

  return (
    <section
      id="settings-character-sets"
      className="flex flex-col gap-3 border-b border-border px-5 py-4"
    >
      <div className="flex items-center gap-1.5">
        <Languages className="h-3.5 w-3.5 text-muted-foreground shrink-0" />
        <h2 className="text-xs font-semibold text-foreground">
          {t("settings.characterSets")}
        </h2>
      </div>
      <p className="text-xs text-muted-foreground max-w-[78ch]">
        Select how Rust Suite decodes HTTP request and response byte payloads for
        display. Changing these options immediately re-decodes Proxy history.
      </p>

      <div
        role="status"
        aria-live="polite"
        className={charsetStatusMsg ? undefined : "sr-only"}
      >
        {charsetStatusMsg && (
          <div className="inline-flex items-center gap-1.5 rounded-sm border border-[var(--ok-border)] bg-[var(--ok-bg)] px-3 py-1.5 text-xs font-medium text-[var(--ok-fg)]">
            <Check className="h-3.5 w-3.5 shrink-0" />
            <span>{charsetStatusMsg}</span>
          </div>
        )}
      </div>

      <div
        role="radiogroup"
        aria-label="Character set display mode"
        className="flex flex-col gap-2"
      >
        {CHARSET_MODES.map((mode) => {
          const active = prefs.charsetMode === mode.id;
          return (
            <RadioOptionButton
              key={mode.id}
              selected={active}
              title={mode.title}
              description={mode.description}
              onSelect={() => handleCharsetModeChange(mode.id)}
            >
              {mode.id === "specific" ? (
                <div className="flex flex-wrap items-center gap-3">
                  <label
                    htmlFor="charset-specific-select"
                    className="text-xs font-medium text-foreground"
                  >
                    Character set
                  </label>
                  <div className="w-72">
                    <Select
                      value={prefs.charsetSpecific}
                      onValueChange={handleSpecificCharsetChange}
                    >
                      <SelectTrigger id="charset-specific-select">
                        <SelectValue />
                      </SelectTrigger>
                      <SelectContent>
                        {charsetOptions.map((cs) => (
                          <SelectItem key={cs.value} value={cs.value}>
                            {cs.label}
                          </SelectItem>
                        ))}
                      </SelectContent>
                    </Select>
                  </div>
                </div>
              ) : undefined}
            </RadioOptionButton>
          );
        })}
      </div>

      {/* Korean EUC-KR / CP949 Verification Box */}
      <div className="flex flex-col divide-y divide-border overflow-hidden rounded-md border border-border bg-background/50">
        <div className="flex flex-wrap items-center justify-between gap-2 px-3.5 py-2.5">
          <div className="flex items-center gap-1.5">
            <Globe className="h-3.5 w-3.5 text-muted-foreground shrink-0" />
            <h3 className="text-xs font-semibold text-foreground">
              Korean EUC-KR / CP949 Decoding Preview
            </h3>
          </div>
          <Badge variant="secondary" className="text-xs">
            Active:{" "}
            {prefs.charsetMode === "specific"
              ? `specific (${prefs.charsetSpecific})`
              : prefs.charsetMode}
          </Badge>
        </div>

        <div className="grid grid-cols-1 divide-y divide-border bg-card sm:grid-cols-2 sm:divide-x sm:divide-y-0">
          <div className="flex flex-col gap-1 p-3">
            <span className="text-xs font-medium text-muted-foreground">
              Header-declared EUC-KR response
            </span>
            <code className="font-mono text-xs text-foreground">
              Content-Type: text/html; charset=euc-kr
            </code>
            <div className="flex items-center gap-2 font-mono text-xs">
              <span className="text-muted-foreground">%B0%A1%B3%AA -&gt;</span>
              <span className="rounded-xs bg-secondary px-1.5 py-0.5 font-semibold text-foreground">
                {koreanVerificationSummary.declaredOutput}
              </span>
            </div>
            <p className="text-xs text-muted-foreground">
              {koreanVerificationSummary.declaredNote}
            </p>
          </div>

          <div className="flex flex-col gap-1 p-3">
            <span className="text-xs font-medium text-muted-foreground">
              Raw CP949 Korean bytes (no charset header)
            </span>
            <code className="font-mono text-xs text-foreground">
              Raw bytes: 0xB0 0xA1 0xB3 0xAA (%B0%A1%B3%AA)
            </code>
            <div className="flex items-center gap-2 font-mono text-xs">
              <span className="text-muted-foreground">%B0%A1%B3%AA -&gt;</span>
              <span className="rounded-xs bg-secondary px-1.5 py-0.5 font-semibold text-foreground">
                {koreanVerificationSummary.rawCp949Output}
              </span>
            </div>
            <p className="text-xs text-muted-foreground">
              {koreanVerificationSummary.rawCp949Note}
            </p>
          </div>
        </div>
      </div>
    </section>
  );
}
