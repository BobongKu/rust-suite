import { syncNativeWindowTheme } from "@/bridge/window";
import { getLocaleDirection } from "@/lib/i18n/types";
import type { UiPreferences } from "./model";

export function fontStackForUi(name: string): string {
  const n = name.trim();
  if (!n || n === "System UI") {
    return `"Inter", -apple-system, BlinkMacSystemFont, "SF Pro Text", "Segoe UI Variable Text", "Segoe UI", "Apple SD Gothic Neo", "Malgun Gothic", "Noto Sans KR", sans-serif`;
  }
  return `"${n.replace(/"/g, "")}", "Segoe UI Variable Text", "Segoe UI", "Apple SD Gothic Neo", "Malgun Gothic", "Noto Sans KR", -apple-system, BlinkMacSystemFont, sans-serif`;
}

export function fontStackForMono(name: string): string {
  const n = name.trim();
  if (!n || n === "System Mono") {
    return `"SF Mono", "Cascadia Mono", "Cascadia Code", "JetBrains Mono", "D2Coding", Menlo, Consolas, "Apple SD Gothic Neo", "Malgun Gothic", ui-monospace, monospace`;
  }
  return `"${n.replace(/"/g, "")}", "D2Coding", "SF Mono", "Cascadia Mono", "Cascadia Code", Menlo, Consolas, "Apple SD Gothic Neo", "Malgun Gothic", ui-monospace, monospace`;
}

export function applyPreferencesToDom(p: UiPreferences) {
  if (typeof document === "undefined") return;
  const root = document.documentElement;
  const dark = p.theme === "dark";
  const prevTheme = root.getAttribute("data-theme");
  const prevColorTheme = root.getAttribute("data-color-theme");
  const themeChanged =
    prevTheme !== null &&
    (prevTheme !== (dark ? "dark" : "light") || prevColorTheme !== p.colorTheme);

  if (themeChanged) {
    root.setAttribute("data-theme-switching", "true");
  }

  root.lang = p.language;
  root.dir = getLocaleDirection(p.language);
  root.setAttribute("data-lang", p.language);
  root.setAttribute("data-theme", dark ? "dark" : "light");
  root.setAttribute("data-color-theme", p.colorTheme);
  root.classList.toggle("dark", dark);
  syncNativeWindowTheme(dark);
  root.setAttribute("data-zebra", p.zebraStripe ? "true" : "false");
  root.setAttribute("data-density", p.tableDensity);

  const clampedUiSize = Math.max(11, Math.min(20, p.uiFontSize));
  root.style.setProperty("--ui-font-family", fontStackForUi(p.uiFontFamily));
  root.style.setProperty("--ui-font-size", `${clampedUiSize}px`);
  root.style.setProperty("--ui-font-ratio", String(clampedUiSize / 13));
  root.style.setProperty("--ui-scale", String(p.scaleFactor));
  root.style.setProperty("--editor-font-family", fontStackForMono(p.editorFontFamily));
  root.style.setProperty("--editor-font-size", `${Math.max(9, Math.min(28, p.editorFontSize))}px`);
  root.style.setProperty("--editor-line-height", String(p.editorLineHeight));
  const rowPy =
    p.tableDensity === "comfortable"
      ? "7px"
      : p.tableDensity === "standard"
        ? "5px"
        : "3px";
  root.style.setProperty("--table-row-py", rowPy);

  if (themeChanged) {
    // Force style flush while transitions are disabled, then restore on next frame
    void root.offsetHeight;
    window.requestAnimationFrame(() => {
      root.removeAttribute("data-theme-switching");
    });
  }
}
