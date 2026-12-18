import type { TranslationKey } from "@/lib/i18n/types";
import { THEME_PRESETS } from "@/lib/themes";

interface TreeChild<Page> {
  id: Page;
  label: string;
  labelKey?: TranslationKey;
  scope: "User" | "Project";
  keywords: string[];
}

interface TreeGroup<Page> {
  id: string;
  label: string;
  labelKey?: TranslationKey;
  scope: "User" | "Project" | "Both";
  children: TreeChild<Page>[];
}

function defineTree<Page extends string>(groups: TreeGroup<Page>[]) {
  return groups;
}

export const TREE = defineTree([
  {
    id: "tools",
    label: "Tools",
    labelKey: "settings.tools",
    scope: "Both",
    children: [
      {
        id: "tools.proxy",
        label: "Proxy",
        labelKey: "nav.proxy",
        scope: "Project",
        keywords: [
          "listener",
          "binding",
          "invisible",
          "redirect",
          "ca",
          "certificate",
          "regenerate",
          "spki",
          "tls",
          "passthrough",
          "pass-through",
          "intercept",
          "request",
          "response",
          "modification",
          "unhide",
          "gzip",
          "http/1.0",
          "http/2",
          "websocket",
          "miscellaneous",
        ],
      },
      {
        id: "tools.browser",
        label: "Browser",
        labelKey: "settings.browser",
        scope: "User",
        keywords: ["chromium", "sandbox", "cors", "profile", "tls"],
      },
    ],
  },
  {
    id: "project",
    label: "Project",
    labelKey: "settings.project",
    scope: "Project",
    children: [
      {
        id: "project.collaborator",
        label: "Collaborator OAST",
        labelKey: "nav.collaborator",
        scope: "Project",
        keywords: ["oast", "interactsh", "callback", "dns", "token"],
      },
    ],
  },
  {
    id: "network",
    label: "Network",
    labelKey: "settings.network",
    scope: "Project",
    children: [
      {
        id: "network.connections",
        label: "Connections",
        labelKey: "settings.connections",
        scope: "Project",
        keywords: ["timeout", "keep-alive", "upstream", "socks", "proxy", "http/1"],
      },
    ],
  },
  {
    id: "ui",
    label: "User interface",
    labelKey: "settings.userInterface",
    scope: "User",
    children: [
      {
        id: "ui.sidepanel",
        label: "Side panel",
        labelKey: "settings.sidePanel",
        scope: "User",
        keywords: [
          "side",
          "panel",
          "inspector",
          "widgets",
          "dock",
          "auto-expand",
          "collapse",
        ],
      },
      {
        id: "ui.editor",
        label: "Message editor",
        labelKey: "settings.messageEditor",
        scope: "User",
        keywords: [
          "editor",
          "views",
          "request",
          "response",
          "mono",
          "편집기 글꼴",
          "줄 높이",
          "font",
          "nerd",
          "jetbrains",
          "d2coding",
          "charset",
          "character",
          "encoding",
          "utf-8",
          "euc-kr",
          "cp949",
          "korean",
          "raw",
          "line",
          "wrap",
          "crlf",
          "syntax",
          "pretty",
          "hover",
          "decoded",
          "search",
          "auto-scroll",
          "hide",
          "headers",
        ],
      },
      {
        id: "ui.hotkeys",
        label: "Hotkeys",
        labelKey: "settings.hotkeys",
        scope: "User",
        keywords: ["shortcut", "keyboard", "keybinding", "ctrl", "cmd"],
      },
      {
        id: "ui.display",
        label: "Display",
        labelKey: "settings.display",
        scope: "User",
        keywords: [
          "language",
          "locale",
          "korean",
          "english",
          "언어",
          "한국어",
          "theme",
          "color",
          "palette",
          "dark",
          "light",
          ...THEME_PRESETS.flatMap((preset) => [preset.id, preset.name, preset.koName]),
          "색상",
          "테마",
          "색상 테마",
          "표시 언어",
          "글꼴 크기",
          "폰트",
          "화면 배율",
          "인터페이스 배율",
          "도구 탭",
          "테이블 표시",
          "font size",
          "font",
          "scale",
          "tool",
          "tabs",
          "vertical",
          "sidebar",
          "hover",
          "zebra",
          "density",
          "table",
          "comparer",
        ],
      },
    ],
  },
]);

export type SettingsPageId = (typeof TREE)[number]["children"][number]["id"];
export type InterfacePageId = Extract<SettingsPageId, `ui.${string}`>;

export function isInterfacePage(page: SettingsPageId): page is InterfacePageId {
  return page.startsWith("ui.");
}

const pages = new Map<string, SettingsPageId>(
  TREE.flatMap(group => group.children.map(child => [child.id, child.id] as const)),
);

export function normalizePage(page?: string): SettingsPageId {
  if (!page) return "tools.proxy";
  if (
    page === "ui.charset" ||
    page === "ui.editor.font" ||
    page === "tools.repeater" ||
    page === "tools.intruder" ||
    page === "tools.sequencer"
  ) {
    return "ui.editor";
  }
  if (page === "suite.perf") return "ui.display";
  if (page === "tools.proxy.listeners") return "tools.proxy";
  return pages.get(page) ?? "tools.proxy";
}
