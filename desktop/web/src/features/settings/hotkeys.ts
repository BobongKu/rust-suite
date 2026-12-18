import { formatShortcut } from "@/lib/platform";
import { en, type TranslationKey, type TranslateFn } from "@/lib/i18n";

interface HotkeyEntry {
  category: TranslationKey;
  shortcut: string;
  context: TranslationKey;
  action: TranslationKey;
}

export const HOTKEYS: HotkeyEntry[] = [
  { category: "hotkeys.encoding", shortcut: formatShortcut("Ctrl+U"), context: "hotkeys.editor", action: "hotkeys.urlEncode" },
  { category: "hotkeys.encoding", shortcut: formatShortcut("Ctrl+Shift+U"), context: "hotkeys.editor", action: "hotkeys.urlDecode" },
  { category: "hotkeys.encoding", shortcut: formatShortcut("Ctrl+B"), context: "hotkeys.editor", action: "hotkeys.b64Encode" },
  { category: "hotkeys.encoding", shortcut: formatShortcut("Ctrl+Shift+B"), context: "hotkeys.editor", action: "hotkeys.b64Decode" },
  { category: "hotkeys.encoding", shortcut: formatShortcut("Ctrl+H"), context: "hotkeys.editor", action: "hotkeys.htmlEncode" },
  { category: "hotkeys.encoding", shortcut: formatShortcut("Ctrl+Shift+H"), context: "hotkeys.editor", action: "hotkeys.htmlDecode" },
  { category: "hotkeys.search", shortcut: formatShortcut("Mod+F"), context: "hotkeys.editor", action: "hotkeys.focus" },
  { category: "hotkeys.search", shortcut: formatShortcut("Ctrl+."), context: "hotkeys.editor", action: "hotkeys.next" },
  { category: "hotkeys.search", shortcut: formatShortcut("Ctrl+,"), context: "hotkeys.editor", action: "hotkeys.previous" },
  { category: "hotkeys.search", shortcut: formatShortcut("Enter"), context: "hotkeys.input", action: "hotkeys.nextMatch" },
  { category: "hotkeys.search", shortcut: formatShortcut("Shift+Enter"), context: "hotkeys.input", action: "hotkeys.previousMatch" },
  { category: "hotkeys.nav", shortcut: formatShortcut("Mod+,"), context: "hotkeys.global", action: "hotkeys.settings" },
  { category: "hotkeys.nav", shortcut: formatShortcut("Ctrl+Shift+T"), context: "hotkeys.global", action: "hotkeys.target" },
  { category: "hotkeys.nav", shortcut: formatShortcut("Ctrl+Shift+P"), context: "hotkeys.global", action: "hotkeys.proxyTab" },
  { category: "hotkeys.nav", shortcut: formatShortcut("Ctrl+Shift+I"), context: "hotkeys.global", action: "hotkeys.intruder" },
  { category: "hotkeys.nav", shortcut: formatShortcut("Ctrl+Shift+R"), context: "hotkeys.global", action: "hotkeys.repeaterTab" },
  { category: "hotkeys.nav", shortcut: formatShortcut("Ctrl+Shift+L"), context: "hotkeys.global", action: "hotkeys.logger" },
  { category: "hotkeys.nav", shortcut: formatShortcut("Ctrl+Shift+O"), context: "hotkeys.global", action: "hotkeys.organizer" },
  { category: "hotkeys.nav", shortcut: formatShortcut("Esc"), context: "hotkeys.dialogs", action: "hotkeys.close" },
  { category: "hotkeys.tools", shortcut: formatShortcut("Ctrl+T"), context: "hotkeys.proxy", action: "hotkeys.toggle" },
  { category: "hotkeys.tools", shortcut: formatShortcut("Ctrl+F"), context: "hotkeys.intercept", action: "hotkeys.forward" },
  { category: "hotkeys.tools", shortcut: formatShortcut("Ctrl+Space"), context: "hotkeys.repeater", action: "hotkeys.send" },
  { category: "hotkeys.tools", shortcut: formatShortcut("Mod+Enter"), context: "hotkeys.repeater", action: "hotkeys.send" },
  { category: "hotkeys.tools", shortcut: formatShortcut("Mod+Shift+D"), context: "hotkeys.decoder", action: "hotkeys.smart" },
  { category: "hotkeys.nav", shortcut: formatShortcut("Mod+Shift+S"), context: "hotkeys.global", action: "project.saveAs" },
  { category: "hotkeys.nav", shortcut: formatShortcut("Mod+S"), context: "hotkeys.global", action: "project.save" },
];

export const HOTKEY_CATEGORIES = [...new Set(HOTKEYS.map(h => h.category))];

export function filterHotkeys(query: string, t: TranslateFn) {
  const q = query.trim().toLowerCase();
  return HOTKEYS.filter(h => !q || h.shortcut.toLowerCase().includes(q) ||
    [h.category, h.context, h.action].some(key =>
      t(key).toLowerCase().includes(q) || en[key].toLowerCase().includes(q),
    ));
}
