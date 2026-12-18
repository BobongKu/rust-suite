# Rust Suite Desktop — Design System & UI/UX Contract

> **Surface Mode**: `Operate` (precision desktop security & attack-surface workbench).
> Scanability, zero-flicker responsiveness, earned familiarity, keyboard velocity, and factual clarity outrank ornamental decoration.

## 1. 3-Step Tonal Architecture & Hairline Surfaces

Rust Suite uses a quiet three-step layered tonal surface model across all 8 built-in palettes (3 light + 5 dark):

1. **Outer Shell (`--sidebar`)**: Top 40px integrated OS titlebar with project save status (macOS native `Overlay` traffic lights with fullscreen-aware left clearance; Windows/Linux frameless `WindowControls` flush top-right; `data-tauri-drag-region` drag strip; OS theme sync), left collapsible tool rail, bottom 28px status bar.
2. **Inset Workspace Canvas (`--background` / `--card`)**: Elevated rounded-xl inset container hosting the active tool.
3. **Structured Chrome (`--chrome`)**: 40px top tool headers (`ToolHeader`, `SubTabStrip`, `DynamicTabStrip`), 36px pane headers, modal headers/footers, and `RightRailDock`.

**Surface discipline:**
- Hairline `1px` borders (`--border`) separate panes and sections; interactive form control boundaries (`--input`) maintain >=3.0:1 contrast (WCAG 1.4.11) without adding heavy wireframe grid cages.
- Avoid nested "box-inside-box" card stacking. Use a single outer container divided by `divide-y divide-border` hairlines or place sibling cards directly on the workspace canvas.
- Theme swaps (`Light` ↔ `Dark` and palette switching) suppress transitions for one frame via `html[data-theme-switching="true"]` so color changes are crisp and flash-free.

## 2. 8-Theme WCAG 2.2 AA Token Contract

Authoritative tokens live in `desktop/web/src/index.css` and synchronize with `desktop/web/src/lib/themes.ts`:
- **Light**: `rust-light` (default), `github-light`, `solarized-light`
- **Dark**: `rust-dark`, `vscode-dark-plus`, `catppuccin-mocha`, `tokyo-night`, `nord`

**Strict token rules:**
- Every body/control text pair meets >=4.5:1 AA contrast; every icon/control boundary meets >=3.0:1.
- Never hardcode hex colors or raw Tailwind palette utilities (`bg-green-500`, `text-red-400`, `#...`) in components.
- Never use `text-destructive` as body/error text ink — always use `text-[var(--err-fg)]`.
- Never borrow `--hl-*` row-highlight tints or `--diff-*-border` for status badges — always use semantic triads (`--ok-*`, `--warn-*`, `--err-*`, `--info-*`) or `<Badge variant="success|warning|info|destructive">`.
- **Monochrome-first restraint across all 8 palettes**: Both default themes (`rust-light`, `rust-dark`) and all 6 optional palettes (`github-light`, `solarized-light`, `vscode-dark-plus`, `catppuccin-mocha`, `tokyo-night`, `nord`) keep their signature surface atmosphere while desaturating selection rows, tabs, HTTP methods, semantic inks, and syntax tokens so every preset feels calm and cohesive.
- **Semantic ink discipline**: Reserve muted desaturated semantic tints (`--ok-*`, `--warn-*`, `--err-*`) strictly for live connection dots, warnings, 4xx/5xx HTTP errors, and destructive actions; keep routine protocol labels, HTTP methods, switches, active tabs, KPI tick strips, and table selections monochrome neutral.
- Standardize HTTP status rendering across all tables on `.rs-status-pill` (crisp neutral code + muted semantic 6px dot for 2xx/3xx; desaturated ochre/crimson for 4xx/5xx).

## 3. Unified Chrome & Primary CTA Hierarchy

- **Top bars**: Every tool opens with a 40px (`h-10`) `bg-[var(--chrome)] border-b border-border` chrome strip (`SubTabStrip`, `DynamicTabStrip`, `ToolHeader`, or Attack Surface's aligned 2-tier header).
- **Secondary filter toolbars**: `min-h-9` / `min-h-10`, `bg-[var(--chrome)]/50`, `flex-wrap`, zero horizontal clipping at 1120px and 1440px in both EN and KO.
- **One primary action per view**: Reserve `Button variant="default"` (high-contrast monochrome `bg-primary text-primary-foreground`) for the single primary action per view (e.g., `Forward`, `Send`, `Start attack`, `Smart decode`, `Open sitemap board`). Side-panel actions and secondary generators use `variant="secondary"` or `variant="outline"`.
- **Standardized modals**: `bg-[var(--chrome)] border-b/border-t border-border px-5 py-3` headers/footers, `<DialogTitle className="text-sm font-semibold">`, `<DialogDescription>`, `overscroll-contain` scrollable body, and `--overlay-scrim` backdrop.

## 4. Typography & Numeric Precision

- Body text derives from `rem` (`0.8125rem`) and scales with `--ui-scale` and `--ui-font-ratio`; editor/method/status typography scales with `calc(var(--editor-font-size) * var(--ui-scale))` (WCAG 1.4.4).
- Apply `tabular-nums` to all counters, badge numbers, ports, byte offsets, durations, status codes, and numeric inputs.
- Never clip placeholders or `<SelectTrigger>` labels at 1120px or in Korean; pair truncated table cells with `title` tooltips or full inspection panes.

## 5. Keyboard-First WCAG 2.2 AA Interaction Contract

- **Tablists**: Every `role="tablist"` has a localized `aria-label`, roving `tabIndex={active ? 0 : -1}`, and `ArrowLeft`/`ArrowRight`/`Home`/`End` navigation. Closable tabs render `<button role="tab">` and close `<button>` as siblings (never nested).
- **Selectable table rows**: Interactive `<tr>` rows support `tabIndex={0}`, `aria-selected`, `focus-visible:ring-2 focus-visible:ring-inset focus-visible:ring-ring`, and `Enter`/`Space`/`ArrowUp`/`ArrowDown` navigation (ignoring nested interactive buttons/switches). Sticky-`<thead>` scroll wrappers include `scroll-pt-8` / `.rs-grid-scroll`.
- **Visible focus & hit areas**: Never strip outlines without an explicit `focus-visible:ring-2` or parent `focus-within:ring-2`. Compact `Switch` controls maintain a 24px vertical hit target via pseudo-element insets (WCAG 2.5.8).
- **Single-pointer & keyboard alternatives**: Every drag resize handle or column reorder provides keyboard (`Arrow` keys) or context-menu alternatives (WCAG 2.5.7).
- **Color + second cue**: Pair status dots with visible text or `<span className="sr-only">` labels; never place `aria-label` on role-less `<span>` elements.

## 6. Overlays, Motion & Validation

- All scrollable dialogs, drawers, side panels, dropdowns, selects, and context menus use `overscroll-contain` and Radix `--radix-*-content-available-height` bounds.
- Never use `transition-all` — name explicit properties (`transition-colors`, `transition-[width]`). Honor `@media (prefers-reduced-motion: reduce)`.
- Validate forms on submit (disable submit buttons only while `busy`/`saving`), mark invalid inputs with `aria-invalid` + `aria-describedby` pointing to `role="alert"`, and announce copy/save feedback via stable mounted `role="status" aria-live="polite"` regions.

## 7. Two-Tier Destructive Safety & Pure-Factual Principle

- **Bulk / session-breaking irreversible actions** (Clear Proxy/Logger/TCP/MCP/Comparer history, Delete TCP listener, Delete Organizer collection, Rotate MCP Bearer token) require the shared `<ConfirmDialog>` naming the exact object and count with verb-object CTAs.
- **Single-item deletions** stay fast with `<ContextMenuSeparator />` + `text-[var(--err-fg)]` and non-blocking inline Undo where in-memory.
- **Zero speculative risk heuristics**: Never attach fabricated vulnerability/risk labels or fake severity scores to untested endpoints; show pure observed structure, parameters, stack, auth responses, and explicit human/AI annotations.

## 8. Bilingual EN/KO Copy & Platform Shortcuts

- All visible copy, empty states, error messages, and accessible names live in `desktop/web/src/lib/i18n/en.ts` and `ko.ts` in strict 1:1 key parity.
- Canonical KO glossary: `타겟`, `드롭` (Drop) vs `차단` (Block), `히스토리 비우기`, `~로 전송`, `쿠키`, `메모`.
- Render keyboard shortcuts through `formatShortcut("Mod+S")` in `desktop/web/src/lib/platform.ts` (`Cmd`/`Opt` on macOS, `Ctrl`/`Alt` on Windows/Linux).
