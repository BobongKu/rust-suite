import * as React from "react";
import { Check, Minus, Plus, Search } from "lucide-react";
import { cn } from "@/lib/utils";
import { useI18n } from "@/lib/i18n";
import type { SystemFontsDto } from "@/bridge/types";
import { fontStackForMono, fontStackForUi } from "@/lib/preferences";
import { Dialog, DialogContent, DialogDescription, DialogTitle } from "@/components/ui/dialog";
import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import { Badge } from "@/components/ui/badge";
import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from "@/components/ui/select";
import { UI_FONT_SIZES, CURATED_MONO_FONTS, CURATED_UI_FONTS } from "./fonts";

const FONT_CHOOSER_SIZES = Array.from({ length: 20 }, (_, i) => i + 9); // 9..28
const EDITOR_LINE_HEIGHTS = [1.15, 1.2, 1.3, 1.35, 1.45, 1.55, 1.7, 1.85, 2.0] as const;

function isMonospaceFontName(name: string, knownMonoLower: Set<string>): boolean {
  const lower = name.toLowerCase();
  if (knownMonoLower.has(lower)) return true;
  return (
    lower.includes("mono") ||
    lower.includes("code") ||
    lower.includes("coding") ||
    lower.includes("menlo") ||
    lower.includes("monaco") ||
    lower.includes("courier") ||
    lower.includes("consolas") ||
    lower.includes("nerd font") ||
    lower.includes("meslo") ||
    lower.includes("hack") ||
    lower.includes("iosevka") ||
    lower.includes("cascadia") ||
    lower.includes("inconsolata")
  );
}

interface FontChooserDialogProps {
  open: boolean;
  mode: "editor" | "ui";
  systemFonts: SystemFontsDto;
  initialFamily: string;
  initialSize: number;
  initialLineHeight: number;
  onClose: () => void;
  onApply: (choice: { family: string; size: number; lineHeight: number }) => void;
}

export function FontChooserDialog({
  open,
  mode,
  systemFonts,
  initialFamily,
  initialSize,
  initialLineHeight,
  onClose,
  onApply,
}: FontChooserDialogProps) {
  const { t } = useI18n();
  const [search, setSearch] = React.useState("");
  const [monoOnly, setMonoOnly] = React.useState(mode === "editor");
  const [family, setFamily] = React.useState(initialFamily);
  const [size, setSize] = React.useState(initialSize);
  const [lineHeight, setLineHeight] = React.useState(initialLineHeight);

  React.useEffect(() => {
    if (!open) return;
    const minSz = mode === "editor" ? 9 : 11;
    const maxSz = mode === "editor" ? 28 : 20;
    setSearch("");
    setMonoOnly(mode === "editor");
    setFamily(initialFamily);
    setSize(Math.max(minSz, Math.min(maxSz, initialSize)));
    setLineHeight(initialLineHeight);
  }, [open, mode, initialFamily, initialSize, initialLineHeight]);

  const knownMonoLower = React.useMemo(() => {
    const s = new Set<string>();
    for (const f of CURATED_MONO_FONTS) s.add(f.toLowerCase());
    for (const f of systemFonts.mono) s.add(f.toLowerCase());
    return s;
  }, [systemFonts.mono]);

  const allFonts = React.useMemo(() => {
    const seen = new Set<string>();
    const out: string[] = [];
    const push = (raw: string) => {
      const clean = raw.trim();
      if (!clean) return;
      const key = clean.toLowerCase();
      if (seen.has(key)) return;
      seen.add(key);
      out.push(clean);
    };
    if (mode === "editor") {
      push(initialFamily);
      for (const f of CURATED_MONO_FONTS) push(f);
      for (const f of systemFonts.mono) push(f);
      for (const f of CURATED_UI_FONTS) push(f);
      for (const f of systemFonts.ui) push(f);
      for (const f of systemFonts.all) push(f);
    } else {
      push(initialFamily);
      for (const f of CURATED_UI_FONTS) push(f);
      for (const f of systemFonts.ui) push(f);
      for (const f of CURATED_MONO_FONTS) push(f);
      for (const f of systemFonts.mono) push(f);
      for (const f of systemFonts.all) push(f);
    }
    return out;
  }, [mode, initialFamily, systemFonts]);

  const filteredFonts = React.useMemo(() => {
    const q = search.trim().toLowerCase();
    return allFonts.filter((f) => {
      if (monoOnly && !isMonospaceFontName(f, knownMonoLower)) return false;
      if (q && !f.toLowerCase().includes(q)) return false;
      return true;
    });
  }, [allFonts, monoOnly, knownMonoLower, search]);

  const hasExactMatch = React.useMemo(() => {
    const q = search.trim().toLowerCase();
    if (!q) return true;
    return allFonts.some((f) => f.toLowerCase() === q);
  }, [allFonts, search]);

  const previewFontCss =
    mode === "editor" ? fontStackForMono(family) : fontStackForUi(family);

  const sizeOptions = mode === "editor" ? FONT_CHOOSER_SIZES : [...UI_FONT_SIZES];

  return (
    <Dialog open={open} onOpenChange={(next) => !next && onClose()}>
      <DialogContent className="max-w-2xl p-0 overflow-hidden flex flex-col">
        <div className="flex shrink-0 items-center justify-between border-b border-border bg-[var(--chrome)] px-5 py-3">
          <DialogTitle className="text-sm font-semibold">
            {mode === "editor" ? "Choose HTTP message editor font" : "Choose user interface font"}
          </DialogTitle>
          <DialogDescription className="sr-only">
            Search installed system fonts across macOS and Windows, choose font size and line
            height, and preview syntax-highlighted HTTP and Korean text.
          </DialogDescription>
        </div>

        <div className="flex flex-col gap-4 p-4">
          {/* Search + Monospace filter + Size + Line Height */}
          <div className="grid grid-cols-1 gap-3 sm:grid-cols-12 sm:items-end">
            <div className="flex flex-col gap-1.5 sm:col-span-5">
              <label
                htmlFor="font-chooser-search"
                className="text-xs font-medium text-foreground"
              >
                Font family
              </label>
              <div className="relative">
                <Search className="pointer-events-none absolute left-2 top-1.5 h-3.5 w-3.5 text-muted-foreground" />
                <Input
                  id="font-chooser-search"
                  autoFocus
                  type="search"
                  value={search}
                  onChange={(e) => setSearch(e.target.value)}
                  placeholder="Search fonts (e.g. JetBrainsMonoNL, D2Coding)..."
                  className="pl-7 text-xs"
                />
              </div>
            </div>

            <div className="flex flex-col gap-1.5 sm:col-span-3">
              <label htmlFor="font-chooser-size" className="text-xs font-medium text-foreground">
                Size ({mode === "editor" ? "9 to 28pt" : "11 to 20pt"})
              </label>
              <div className="flex items-center gap-1">
                <Button
                  type="button"
                  variant="outline"
                  size="icon-xs"
                  disabled={size <= sizeOptions[0]}
                  onClick={() => setSize((s) => Math.max(sizeOptions[0], s - 1))}
                  aria-label="Decrease font size"
                >
                  <Minus className="h-3 w-3" />
                </Button>
                <div className="flex-1">
                  <Select
                    value={String(size)}
                    onValueChange={(v) => setSize(Number.parseInt(v, 10))}
                  >
                    <SelectTrigger id="font-chooser-size" className="tabular-nums">
                      <SelectValue />
                    </SelectTrigger>
                    <SelectContent>
                      {sizeOptions.map((sz) => (
                        <SelectItem key={sz} value={String(sz)} className="tabular-nums">
                          {sz}pt
                        </SelectItem>
                      ))}
                    </SelectContent>
                  </Select>
                </div>
                <Button
                  type="button"
                  variant="outline"
                  size="icon-xs"
                  disabled={size >= sizeOptions[sizeOptions.length - 1]}
                  onClick={() =>
                    setSize((s) => Math.min(sizeOptions[sizeOptions.length - 1], s + 1))
                  }
                  aria-label="Increase font size"
                >
                  <Plus className="h-3 w-3" />
                </Button>
              </div>
            </div>

            {mode === "editor" ? (
              <div className="flex flex-col gap-1.5 sm:col-span-4">
                <label htmlFor="font-chooser-lh" className="text-xs font-medium text-foreground">
                  Line height
                </label>
                <div className="flex items-center gap-1.5">
                  <div className="flex-1">
                    <Select
                      value={String(lineHeight)}
                      onValueChange={(v) => setLineHeight(Number.parseFloat(v))}
                    >
                      <SelectTrigger id="font-chooser-lh" className="tabular-nums">
                        <SelectValue />
                      </SelectTrigger>
                      <SelectContent>
                        {EDITOR_LINE_HEIGHTS.map((lh) => (
                          <SelectItem key={lh} value={String(lh)} className="tabular-nums">
                            {lh.toFixed(2)}
                          </SelectItem>
                        ))}
                      </SelectContent>
                    </Select>
                  </div>
                  <Button
                    type="button"
                    variant={monoOnly ? "default" : "outline"}
                    size="sm"
                    aria-pressed={monoOnly}
                    onClick={() => setMonoOnly((v) => !v)}
                  >
                    Mono
                  </Button>
                </div>
              </div>
            ) : (
              <div className="flex items-end sm:col-span-4">
                <Button
                  type="button"
                  variant={monoOnly ? "default" : "outline"}
                  size="sm"
                  aria-pressed={monoOnly}
                  onClick={() => setMonoOnly((v) => !v)}
                  className="w-full"
                >
                  Monospace only
                </Button>
              </div>
            )}
          </div>

          {/* Font family scrollable list */}
          <div className="flex flex-col gap-1.5">
            <div className="flex items-center justify-between text-xs tabular-nums text-muted-foreground">
              <span>Installed fonts ({filteredFonts.length})</span>
              <span className="font-mono text-xs tabular-nums text-foreground">
                Selected: {family} {size}pt
              </span>
            </div>
            <div
              role="listbox"
              aria-label="Font families"
              className="h-44 overflow-y-auto overscroll-contain rounded-md border border-border bg-background/50 p-1 flex flex-col gap-0.5"
            >
              {!hasExactMatch && search.trim() && (
                <Button
                  type="button"
                  variant="outline"
                  size="sm"
                  onClick={() => setFamily(search.trim())}
                  className="justify-between px-2.5 text-left font-normal"
                >
                  <span>Use custom font: {search.trim()}</span>
                  <Badge variant="secondary" className="text-xs">
                    Custom
                  </Badge>
                </Button>
              )}
              {filteredFonts.length === 0 ? (
                <div className="py-8 text-center text-xs text-muted-foreground">
                  No matching installed fonts. Use the custom font button above to apply any
                  family name.
                </div>
              ) : (
                filteredFonts.map((f) => {
                  const active = f.toLowerCase() === family.toLowerCase();
                  return (
                    <Button
                      key={f}
                      type="button"
                      role="option"
                      aria-selected={active}
                      variant="ghost"
                      size="sm"
                      onClick={() => setFamily(f)}
                      className={cn(
                        "w-full shrink-0 h-7 justify-between px-2.5 text-left font-normal text-foreground",
                        active && "bg-accent font-medium text-accent-foreground",
                      )}
                    >
                      <span
                        className="truncate"
                        style={{
                          fontFamily:
                            f === "System UI"
                              ? "var(--ui-font-family)"
                              : mode === "editor"
                                ? fontStackForMono(f)
                                : fontStackForUi(f),
                        }}
                      >
                        {f}
                      </span>
                      {active && <Check className="h-3.5 w-3.5 shrink-0 text-foreground" />}
                    </Button>
                  );
                })
              )}
            </div>
          </div>

          {/* Live Syntax-Highlighted HTTP + Korean (쇼핑블록) Preview */}
          <div className="flex flex-col gap-1.5">
            <div className="flex items-center justify-between text-xs">
              <span className="font-medium text-foreground">Live preview</span>
              <span className="font-mono text-xs tabular-nums text-muted-foreground">
                {family} {size}pt{mode === "editor" ? ` / lh ${lineHeight}` : ""}
              </span>
            </div>
            <div
              className="overflow-auto overscroll-contain rounded-md border border-border bg-card p-3"
              style={{
                fontFamily: previewFontCss,
                fontSize: `${size}px`,
                lineHeight: mode === "editor" ? lineHeight : 1.45,
              }}
            >
              {mode === "editor" ? (
                <div className="whitespace-pre">
                  <div>
                    <span className="syn-m">GET</span> /shopping/block?tab=쇼핑블록&amp;page=1
                    {" "}HTTP/2
                  </div>
                  <div>
                    <span className="syn-h">Host</span>: shopping.naver.com
                  </div>
                  <div>
                    <span className="syn-h">Cookie</span>:{" "}
                    <span style={{ color: "var(--syn-cookie-key)" }}>NID_SES</span>=
                    <span style={{ color: "var(--syn-cookie-val)" }}>eyJzdWIiOiJ1c2VyXzQyIn0</span>
                  </div>
                  <div>&nbsp;</div>
                  <div>
                    <span className="syn-m">HTTP/2 200 OK</span>
                  </div>
                  <div>
                    <span className="syn-h">content-type</span>: application/json; charset=utf-8
                  </div>
                  <div>&nbsp;</div>
                  <div>
                    <span className="syn-p">{"{"}</span>
                  </div>
                  <div>
                    {"  "}
                    <span className="syn-k">"title"</span>
                    <span className="syn-p">:</span>{" "}
                    <span className="syn-s">"쇼핑블록"</span>
                    <span className="syn-p">,</span>
                  </div>
                  <div>
                    {"  "}
                    <span className="syn-k">"items"</span>
                    <span className="syn-p">:</span> <span className="syn-n">42</span>
                    <span className="syn-p">,</span>
                  </div>
                  <div>
                    {"  "}
                    <span className="syn-k">"active"</span>
                    <span className="syn-p">:</span> <span className="syn-b">true</span>
                    <span className="syn-p">,</span>
                  </div>
                  <div>
                    {"  "}
                    <span className="syn-k">"error"</span>
                    <span className="syn-p">:</span> <span className="syn-z">null</span>
                  </div>
                  <div>
                    <span className="syn-p">{"}"}</span>
                  </div>
                </div>
              ) : (
                <div className="flex flex-col gap-1.5">
                  <div className="font-semibold text-foreground">
                    Proxy HTTP history : shopping.naver.com (쇼핑블록)
                  </div>
                  <div className="text-muted-foreground">
                    GET /api/v2/계좌조회?tab=쇼핑블록 -&gt; 200 OK (1,284 bytes, 28 ms)
                  </div>
                </div>
              )}
            </div>
          </div>
        </div>

        <div className="flex items-center justify-end gap-2 border-t border-border bg-[var(--chrome)] px-5 py-3">
          <Button type="button" variant="outline" size="sm" onClick={onClose}>
            {t("common.cancel")}
          </Button>
          <Button
            type="button"
            variant="default"
            size="sm"
            onClick={() => onApply({ family: family.trim() || initialFamily, size, lineHeight })}
          >
            {t("common.applyFont")}
          </Button>
        </div>
      </DialogContent>
    </Dialog>
  );
}
