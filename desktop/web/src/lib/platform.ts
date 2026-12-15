/**
 * Platform-aware keyboard shortcut formatter.
 * Renders macOS-native modifiers (`Cmd`, `Opt`) on Apple platforms and
 * standard desktop modifiers (`Ctrl`, `Alt`) on Windows and Linux.
 */
export const IS_MAC: boolean =
  typeof navigator !== "undefined" &&
  /Mac|iPod|iPhone|iPad/i.test(navigator.platform || navigator.userAgent || "");

export const MOD_KEY: string = IS_MAC ? "Cmd" : "Ctrl";
export const ALT_KEY: string = IS_MAC ? "Opt" : "Alt";

/**
 * Formats a canonical shortcut specification such as `"Mod+K"`, `"Mod+Shift+S"`,
 * or `"Mod+Alt+C"` for the active operating system.
 */
export function formatShortcut(keys: string): string {
  return keys.replace(/\bMod\b/g, MOD_KEY).replace(/\bAlt\b/g, ALT_KEY);
}
