import { readFileSync } from "node:fs";
import { expect, it } from "vitest";
import { en, ko, translate } from "@/lib/i18n";
import { THEME_PRESETS } from "@/lib/themes";
import { DEFAULT_PROXY_FILTER, summarizeHttpFilter } from "@/components/workbench/HttpFilterDialog";

it("keeps English and Korean keys and interpolation variables in sync", () => {
  expect(Object.keys(ko).sort()).toEqual(Object.keys(en).sort());
  const variables = (phrase: string) => [...new Set(phrase.match(/\{\w+\}/g))].sort();
  for (const key of Object.keys(en) as (keyof typeof en)[]) {
    expect(variables(ko[key]), key).toEqual(variables(en[key]));
  }
});

it("shows the active history filters in the current language", () => {
  const summary = (locale: "en" | "ko") =>
    summarizeHttpFilter(DEFAULT_PROXY_FILTER, "proxy", (key, vars) => translate(locale, key, vars));
  expect(summary("ko")).toBe("이미지, CSS 숨김");
  expect(summary("en")).toBe("Hide Images, CSS");
});

const css = readFileSync("src/index.css", "utf8");
function luminance(hex: string) {
  const [r, g, b] = [1, 3, 5].map(start => {
    const channel = parseInt(hex.slice(start, start + 2), 16) / 255;
    return channel <= 0.04045 ? channel / 12.92 : ((channel + 0.055) / 1.055) ** 2.4;
  });
  return r * 0.2126 + g * 0.7152 + b * 0.0722;
}

// These are solid base colors. Translucent overlays and interaction states need a rendered review.
it.each(THEME_PRESETS)("matches the gallery and maintains base color contrast for $id", ({ id, preview }) => {
  const block = css.split(`:root[data-color-theme="${id}"] {`)[1]?.split("}")[0];
  expect(block).toBeTruthy();
  const colors = Object.fromEntries(
    [...block.matchAll(/--([a-z-]+):\s*(#[0-9a-f]{6});/gi)].map(([, token, hex]) => [token, hex]),
  );
  expect(colors).toMatchObject({
    background: preview.canvas, chrome: preview.chrome, sidebar: preview.sidebar,
    border: preview.border, "selection-bg": preview.selection, foreground: preview.text,
  });
  function check(foreground: string, background: string, minimum = 4.5) {
    const a = luminance(colors[foreground]);
    const b = luminance(colors[background]);
    const contrast = (Math.max(a, b) + 0.05) / (Math.min(a, b) + 0.05);
    expect(contrast, `${foreground} on ${background}`).toBeGreaterThanOrEqual(minimum);
  }
  for (const surface of ["sidebar", "chrome", "background"]) {
    check("foreground", surface);
    check("muted-foreground", surface);
    check("input", surface, 3);
  }
  check("primary-foreground", "primary");
  check("selection-fg", "selection-bg");
  for (const ink of ["ok-fg", "err-fg", "warn-fg"]) check(ink, "background");
});
