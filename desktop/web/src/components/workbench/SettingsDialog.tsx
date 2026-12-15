import * as React from "react";
import {
  AlertCircle,
  ArrowDown,
  ArrowUp,
  Check,
  ChevronDown,
  ChevronRight,
  Copy,
  Download,
  Eye,
  EyeOff,
  Globe,
  Keyboard,
  Languages,
  LayoutPanelLeft,
  Minus,
  Monitor,
  Moon,
  Network,
  Pencil,
  Plus,
  RefreshCw,
  RotateCcw,
  Search,
  ShieldCheck,
  SlidersHorizontal,
  Sun,
  Trash2,
  Type,
  X,
} from "lucide-react";
import { cn } from "@/lib/utils";
import { formatShortcut } from "@/lib/platform";
import { useI18n, type LocaleId, type TranslationKey } from "@/lib/i18n";
import { backend } from "@/bridge/client";
import type {
  BrowserEngineInfoDto,
  BrowserNoiseConfigDto,
  NetworkOptionsDto,
  ProxyCertMode,
  ProxyListenerDto,
  ProxyListenerUpdateDto,
  ProxyOptionsDto,
  ProxyRuleDto,
  ProxyStatusDto,
  SystemFontsDto,
  TlsPassthroughConfigDto,
  TlsPassthroughRuleDto,
  UpstreamProxyRuleDto,
} from "@/bridge/types";
import {
  DEFAULT_HIDDEN_REQUEST_HEADERS,
  DEFAULT_INSPECTOR_WIDGETS,
  DEFAULT_REQUEST_VIEWS,
  DEFAULT_RESPONSE_VIEWS,
  fontStackForMono,
  fontStackForUi,
  usePreferences,
  type CharsetMode,
  type EditorViewConfig,
  type InspectorWidgetConfig,
  type TableDensity,
  type ToolTabsMode,
} from "@/lib/preferences";
import { THEME_PRESETS, type ThemePresetMeta } from "@/lib/themes";
import {
  Dialog,
  DialogContent,
  DialogDescription,
  DialogTitle,
} from "@/components/ui/dialog";
import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import { Switch } from "@/components/ui/switch";
import { Badge } from "@/components/ui/badge";
import {
  Select,
  SelectContent,
  SelectItem,
  SelectTrigger,
  SelectValue,
} from "@/components/ui/select";
import { RuleListSection } from "./RuleListSection";

interface SettingsDialogProps {
  open: boolean;
  onOpenChange: (open: boolean) => void;
  initialPage?: string;
  proxyStatus: ProxyStatusDto;
  dark: boolean;
  onToggleTheme: () => void;
  onLaunchBrowser: () => void;
  onProxyStatusChange?: (st: ProxyStatusDto) => void;
  onAlert?: (source: string, message: string) => void;
  onCharsetChanged?: () => void;
}

type SettingsPageId =
  | "tools.proxy"
  | "tools.browser"
  | "project.collaborator"
  | "network.connections"
  | "ui.sidepanel"
  | "ui.editor"
  | "ui.hotkeys"
  | "ui.display";

interface TreeChild {
  id: SettingsPageId;
  label: string;
  labelKey?: TranslationKey;
  scope: "User" | "Project";
  keywords: string[];
}

interface TreeGroup {
  id: string;
  label: string;
  labelKey?: TranslationKey;
  scope: "User" | "Project" | "Both";
  children: TreeChild[];
}

const TREE: TreeGroup[] = [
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
          "github",
          "solarized",
          "vscode",
          "catppuccin",
          "tokyo",
          "nord",
          "색상",
          "테마",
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
];

const VALID_PAGES = new Set<string>([
  "tools.proxy",
  "tools.browser",
  "project.collaborator",
  "network.connections",
  "ui.sidepanel",
  "ui.editor",
  "ui.hotkeys",
  "ui.display",
]);

function normalizePage(page?: string): SettingsPageId {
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
  if (VALID_PAGES.has(page)) return page as SettingsPageId;
  return "tools.proxy";
}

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

const CURATED_MONO_FONTS = [
  "Cascadia Mono",
  "Cascadia Code",
  "Consolas",
  "JetBrainsMonoNL Nerd Font Mono",
  "JetBrainsMono Nerd Font Mono",
  "JetBrains Mono",
  "D2Coding",
  "SF Mono",
  "Menlo",
  "Monaco",
  "Fira Code",
  "Hack Nerd Font Mono",
  "MesloLGS NF",
  "NanumGothicCoding",
  "Geist Mono",
] as const;

const CURATED_UI_FONTS = [
  "System UI",
  "Segoe UI",
  "Malgun Gothic",
  "Apple SD Gothic Neo",
  "Pretendard",
  "Inter",
  "Geist",
  "Noto Sans KR",
] as const;

const FONT_CHOOSER_SIZES = Array.from({ length: 20 }, (_, i) => i + 9); // 9..28
const UI_FONT_SIZES = [11, 12, 13, 14, 15, 16, 17, 18, 19, 20] as const;
const EDITOR_LINE_HEIGHTS = [1.15, 1.2, 1.3, 1.35, 1.45, 1.55, 1.7, 1.85, 2.0] as const;
const SCALE_FACTORS = [0.85, 1.0, 1.1, 1.25, 1.5] as const;

const REQUEST_MATCH_ITEMS = [
  "domain name",
  "ip address",
  "protocol",
  "HTTP method",
  "URL",
  "file extension",
  "request",
  "cookie",
  "any header",
  "body",
  "param name",
  "param value",
] as const;

const RESPONSE_MATCH_ITEMS = [
  "domain name",
  "ip address",
  "protocol",
  "HTTP method",
  "URL",
  "file extension",
  "request",
  "cookie",
  "any header",
  "body",
  "param name",
  "param value",
  "response code",
  "content type",
  "page title",
] as const;

function relationshipsForRequestItem(item: string): string[] {
  switch (item) {
    case "ip address":
      return ["is in range", "is not in range"];
    case "protocol":
      return ["is http", "is https"];
    case "URL":
      return ["matches", "does not match", "is in target scope"];
    case "request":
      return ["contains parameters", "does not contain parameters"];
    default:
      return ["matches", "does not match"];
  }
}

function relationshipsForResponseItem(item: string): string[] {
  switch (item) {
    case "ip address":
      return ["is in range", "is not in range"];
    case "protocol":
      return ["is http", "is https"];
    case "URL":
      return ["matches", "does not match", "is in target scope"];
    case "request":
      return [
        "contains parameters",
        "does not contain parameters",
        "was intercepted",
        "was not intercepted",
        "was modified",
        "was not modified",
      ];
    case "cookie":
    case "any header":
      return [
        "in request matches",
        "in request does not match",
        "in response matches",
        "in response does not match",
      ];
    case "body":
      return [
        "of request matches",
        "of request does not match",
        "of response matches",
        "of response does not match",
      ];
    default:
      return ["matches", "does not match"];
  }
}

function ruleTakesCondition(item: string, relationship: string): boolean {
  if (item === "protocol" || item === "request") return false;
  if (item === "URL" && relationship === "is in target scope") return false;
  return true;
}

const DEFAULT_PROXY_OPTIONS: ProxyOptionsDto = {
  interceptRequests: true,
  interceptResponses: false,
  fixRequestNewlines: true,
  updateContentLengthRequests: true,
  updateContentLengthResponses: true,
  unpackGzip: true,
  unpackRequests: false,
  unhideHiddenFields: false,
  highlightUnhidden: false,
  enableDisabledFields: false,
  removeLengthLimits: false,
  removeJsValidation: false,
  removeAllJavaScript: false,
  removeObjectTags: false,
  httpsLinksToHttp: false,
  removeSecureFlag: false,
  stripSecurityHeaders: false,
  http10: false,
  http10Responses: false,
  closeRequests: false,
  closeResponses: false,
  stripProxyHeaders: true,
  removeUnsupportedEncodings: true,
  stripWsExtensions: true,
  disableWebInterface: false,
  suppressErrors: false,
  dontLog: false,
  logOutOfScope: true,
  matchReplaceInScopeOnly: false,
  wsMatchReplaceInScopeOnly: false,
};

const DEFAULT_NETWORK_OPTIONS: NetworkOptionsDto = {
  connectTimeoutSec: 15,
  readTimeoutSec: 30,
  keepAlive: false,
  upstreamProxies: [],
};

const DEFAULT_SYSTEM_FONTS: SystemFontsDto = {
  ui: [...CURATED_UI_FONTS],
  mono: [...CURATED_MONO_FONTS],
  all: [...CURATED_MONO_FONTS, ...CURATED_UI_FONTS],
};

const OAST_PRESETS = [
  "https://oast.pro",
  "https://oast.live",
  "https://oast.fun",
] as const;

const RESPONSE_MOD_RULES: {
  key: keyof ProxyOptionsDto;
  label: string;
  description: string;
}[] = [
  {
    key: "unhideHiddenFields",
    label: "Unhide hidden form fields",
    description: "Rewrites input type=\"hidden\" attributes to visible text fields.",
  },
  {
    key: "highlightUnhidden",
    label: "Prominently highlight unhidden fields",
    description: "Marks unhidden form inputs with a visible border and label.",
  },
  {
    key: "enableDisabledFields",
    label: "Enable disabled form fields",
    description: "Removes disabled attributes from HTML inputs, selects, and buttons.",
  },
  {
    key: "removeLengthLimits",
    label: "Remove input field length limits",
    description: "Strips maxlength restrictions from form input elements.",
  },
  {
    key: "removeJsValidation",
    label: "Remove JavaScript form validation",
    description: "Strips inline onsubmit and client-side form validation handlers.",
  },
  {
    key: "removeAllJavaScript",
    label: "Remove all JavaScript",
    description: "Removes script tags and inline event attributes from HTML responses.",
  },
  {
    key: "removeObjectTags",
    label: "Remove <object> tags",
    description: "Strips embedded HTML object elements from responses.",
  },
  {
    key: "httpsLinksToHttp",
    label: "Convert HTTPS links to HTTP",
    description: "Downgrades https:// references inside HTML responses to http://.",
  },
  {
    key: "removeSecureFlag",
    label: "Remove secure flag from cookies",
    description: "Strips the Secure attribute from Set-Cookie response headers.",
  },
  {
    key: "stripSecurityHeaders",
    label: "Strip security response headers (CSP, XFO, HSTS)",
    description: "Removes Content-Security-Policy, X-Frame-Options, and HSTS headers.",
  },
];

const MISC_PROXY_FLAGS: {
  key: keyof ProxyOptionsDto;
  label: string;
  description: string;
  invert?: boolean;
}[] = [
  {
    key: "unpackGzip",
    label: "Unpack compressed responses (gzip, deflate, brotli)",
    description: "Decompresses encoded response bodies for inspection and modification.",
  },
  {
    key: "unpackRequests",
    label: "Unpack gzip and deflate in requests",
    description: "Decompresses encoded client request bodies before interception.",
  },
  {
    key: "http10",
    label: "Use HTTP/1.0 in requests to server",
    description: "Downgrades outbound proxy request lines from HTTP/1.1 to HTTP/1.0.",
  },
  {
    key: "http10Responses",
    label: "Use HTTP/1.0 in responses to client",
    description: "Rewrites response status lines returned to the client to HTTP/1.0.",
  },
  {
    key: "closeRequests",
    label: "Set \"Connection: close\" on incoming requests",
    description: "Disables persistent upstream connections when forwarding client requests.",
  },
  {
    key: "closeResponses",
    label: "Set response header \"Connection: close\"",
    description: "Closes client-facing connections after each proxied HTTP response.",
  },
  {
    key: "stripProxyHeaders",
    label: "Strip Proxy-* headers in incoming requests",
    description: "Removes Proxy-Connection and Proxy-Authorization headers before forwarding.",
  },
  {
    key: "removeUnsupportedEncodings",
    label: "Remove unsupported encodings from Accept-Encoding",
    description: "Filters out compression formats that cannot be transparently unpacked.",
  },
  {
    key: "stripWsExtensions",
    label: "Strip Sec-WebSocket-Extensions headers",
    description: "Disables WebSocket permessage-deflate negotiation for clear frame inspection.",
  },
  {
    key: "disableWebInterface",
    label: "Enable proxy local CA web interface",
    description: "Serves the built-in proxy CA download endpoint on the listener host.",
    invert: true,
  },
  {
    key: "suppressErrors",
    label: "Suppress Rust Suite error messages in browser",
    description: "Avoids rendering proxy diagnostic error pages when upstream calls fail.",
  },
  {
    key: "dontLog",
    label: "Record items in Proxy history and live tasks",
    description: "Sends proxied traffic to Proxy history and live tasks while proxying is active.",
    invert: true,
  },
  {
    key: "logOutOfScope",
    label: "Log out-of-scope requests in Proxy history",
    description: "Records traffic outside Target scope rules in HTTP history.",
  },
];

interface HotkeyEntry {
  category:
    | "Editor encoding"
    | "Editor search"
    | "Navigation"
    | "Intercept, Repeater, and Decoder";
  shortcut: string;
  context: string;
  action: string;
}

const HOTKEY_CATEGORIES: HotkeyEntry["category"][] = [
  "Editor encoding",
  "Editor search",
  "Navigation",
  "Intercept, Repeater, and Decoder",
];

const HOTKEYS: HotkeyEntry[] = [
  {
    category: "Editor encoding",
    shortcut: formatShortcut("Ctrl+U"),
    context: "Message editor",
    action: "URL-encode key characters in selection",
  },
  {
    category: "Editor encoding",
    shortcut: formatShortcut("Ctrl+Shift+U"),
    context: "Message editor",
    action: "URL-decode selection",
  },
  {
    category: "Editor encoding",
    shortcut: formatShortcut("Ctrl+B"),
    context: "Message editor",
    action: "Base64-encode selection",
  },
  {
    category: "Editor encoding",
    shortcut: formatShortcut("Ctrl+Shift+B"),
    context: "Message editor",
    action: "Base64-decode selection",
  },
  {
    category: "Editor encoding",
    shortcut: formatShortcut("Ctrl+H"),
    context: "Message editor",
    action: "HTML-encode key characters in selection",
  },
  {
    category: "Editor encoding",
    shortcut: formatShortcut("Ctrl+Shift+H"),
    context: "Message editor",
    action: "HTML-decode selection",
  },
  {
    category: "Editor search",
    shortcut: formatShortcut("Mod+F"),
    context: "Message editor",
    action: "Focus message search bar",
  },
  {
    category: "Editor search",
    shortcut: formatShortcut("Ctrl+."),
    context: "Message editor",
    action: "Jump to next search match",
  },
  {
    category: "Editor search",
    shortcut: formatShortcut("Ctrl+,"),
    context: "Message editor",
    action: "Jump to previous search match",
  },
  {
    category: "Editor search",
    shortcut: formatShortcut("Enter"),
    context: "Message search input",
    action: "Jump to next match",
  },
  {
    category: "Editor search",
    shortcut: formatShortcut("Shift+Enter"),
    context: "Message search input",
    action: "Jump to previous match",
  },
  {
    category: "Navigation",
    shortcut: formatShortcut("Mod+K"),
    context: "Global",
    action: "Open command palette",
  },
  {
    category: "Navigation",
    shortcut: formatShortcut("Mod+,"),
    context: "Global",
    action: "Open Settings dialog",
  },
  {
    category: "Navigation",
    shortcut: formatShortcut("Ctrl+Shift+T"),
    context: "Global",
    action: "Switch to Target tool",
  },
  {
    category: "Navigation",
    shortcut: formatShortcut("Ctrl+Shift+P"),
    context: "Global",
    action: "Switch to Proxy tool",
  },
  {
    category: "Navigation",
    shortcut: formatShortcut("Ctrl+Shift+I"),
    context: "Global",
    action: "Switch to Intruder tool",
  },
  {
    category: "Navigation",
    shortcut: formatShortcut("Ctrl+Shift+R"),
    context: "Global",
    action: "Switch to Repeater tool",
  },
  {
    category: "Navigation",
    shortcut: formatShortcut("Ctrl+Shift+L"),
    context: "Global",
    action: "Switch to Logger tool",
  },
  {
    category: "Navigation",
    shortcut: formatShortcut("Ctrl+Shift+O"),
    context: "Global",
    action: "Switch to Organizer tool",
  },
  {
    category: "Navigation",
    shortcut: formatShortcut("Esc"),
    context: "Dialogs",
    action: "Close open dialog or menu",
  },
  {
    category: "Intercept, Repeater, and Decoder",
    shortcut: formatShortcut("Ctrl+T"),
    context: "Proxy",
    action: "Toggle Intercept on or off",
  },
  {
    category: "Intercept, Repeater, and Decoder",
    shortcut: formatShortcut("Ctrl+F"),
    context: "Proxy Intercept",
    action: "Forward active intercepted message",
  },
  {
    category: "Intercept, Repeater, and Decoder",
    shortcut: formatShortcut("Ctrl+Space"),
    context: "Repeater",
    action: "Send active Repeater request",
  },
  {
    category: "Intercept, Repeater, and Decoder",
    shortcut: formatShortcut("Mod+Enter"),
    context: "Repeater",
    action: "Send active Repeater request",
  },
  {
    category: "Intercept, Repeater, and Decoder",
    shortcut: formatShortcut("Mod+Shift+S"),
    context: "Decoder",
    action: "Run Smart decode on active input",
  },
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

function formatListenerRedirect(l: ProxyListenerDto): string {
  if (l.redirectLabel && l.redirectLabel.trim()) {
    return l.forceTls ? `${l.redirectLabel} (TLS)` : l.redirectLabel;
  }
  if (l.redirectHost && l.redirectHost.trim()) {
    const base =
      l.redirectPort && l.redirectPort > 0
        ? `${l.redirectHost}:${l.redirectPort}`
        : l.redirectHost;
    return l.forceTls ? `${base} (TLS)` : base;
  }
  return l.forceTls ? "Force TLS" : "None";
}

function formatListenerCert(l: ProxyListenerDto): string {
  if (l.certLabel && l.certLabel.trim()) return l.certLabel;
  switch (l.certMode) {
    case "self_signed":
      return "Self-signed";
    case "specific_host":
      return l.certHostname?.trim() || "Specific hostname";
    case "custom_p12":
      return "Custom (PKCS#12)";
    default:
      return "Per-host";
  }
}

function formatListenerTls(l: ProxyListenerDto): string {
  if (l.tlsLabel && l.tlsLabel.trim()) return l.tlsLabel;
  if (l.tlsProtocols && l.tlsProtocols.length > 0) {
    return l.tlsProtocols.join(", ");
  }
  return "Default";
}

function handleTableRowKeyDown(
  e: React.KeyboardEvent<HTMLTableRowElement>,
  index: number,
  total: number,
  onSelectIndex: (nextIndex: number) => void,
) {
  if (e.target !== e.currentTarget) return;
  if (e.key === "Enter" || e.key === " ") {
    e.preventDefault();
    onSelectIndex(index);
  } else if (e.key === "ArrowDown") {
    e.preventDefault();
    if (index < total - 1) {
      onSelectIndex(index + 1);
      const next = e.currentTarget.nextElementSibling;
      if (next instanceof HTMLElement) next.focus();
    }
  } else if (e.key === "ArrowUp") {
    e.preventDefault();
    if (index > 0) {
      onSelectIndex(index - 1);
      const prev = e.currentTarget.previousElementSibling;
      if (prev instanceof HTMLElement) prev.focus();
    }
  }
}

function SwitchRow({
  label,
  description,
  checked,
  disabled,
  onCheckedChange,
}: {
  label: string;
  description?: string;
  checked: boolean;
  disabled?: boolean;
  onCheckedChange: (checked: boolean) => void;
}) {
  return (
    <label className="flex items-start justify-between gap-4 text-xs text-foreground cursor-pointer">
      <span className="flex flex-col gap-0.5">
        <span className="font-medium text-foreground">{label}</span>
        {description && (
          <span className="text-xs font-normal text-muted-foreground">{description}</span>
        )}
      </span>
      <Switch
        checked={checked}
        disabled={disabled}
        aria-label={label}
        onCheckedChange={onCheckedChange}
        className="mt-0.5"
      />
    </label>
  );
}

function RadioOptionButton({
  selected,
  title,
  description,
  onSelect,
  children,
}: {
  selected: boolean;
  title: string;
  description?: string;
  onSelect: () => void;
  children?: React.ReactNode;
}) {
  return (
    <div
      className={cn(
        "rounded-md border transition-colors",
        selected
          ? "border-primary bg-accent/45"
          : "border-border bg-background/50 hover:bg-accent/25",
      )}
    >
      <Button
        type="button"
        variant="ghost"
        role="radio"
        aria-checked={selected}
        onClick={onSelect}
        className="h-auto w-full justify-start gap-3 rounded-md p-3 text-left font-normal whitespace-normal hover:bg-transparent"
      >
        <span
          aria-hidden="true"
          className={cn(
            "mt-0.5 flex h-4 w-4 shrink-0 items-center justify-center rounded-full border",
            selected ? "border-primary bg-primary" : "border-input bg-card",
          )}
        >
          {selected && <span className="h-1.5 w-1.5 rounded-full bg-primary-foreground" />}
        </span>
        <span className="flex flex-col gap-0.5">
          <span className="text-xs font-medium text-foreground">{title}</span>
          {description && <span className="text-xs text-muted-foreground">{description}</span>}
        </span>
      </Button>
      {children && (
        <div className="border-t border-border/70 px-3 py-2.5 pl-10">{children}</div>
      )}
    </div>
  );
}

function HeaderHideCard({
  idPrefix,
  title,
  toggleLabel,
  enabled,
  headers,
  defaultHeaders,
  placeholder,
  onToggle,
  onChangeHeaders,
}: {
  idPrefix: string;
  title: string;
  toggleLabel: string;
  enabled: boolean;
  headers: string[];
  defaultHeaders?: string[];
  placeholder: string;
  onToggle: (enabled: boolean) => void;
  onChangeHeaders: (next: string[]) => void;
}) {
  const [draft, setDraft] = React.useState("");
  const [selectedName, setSelectedName] = React.useState<string | null>(null);

  const handleAdd = (e: React.FormEvent) => {
    e.preventDefault();
    const cleaned = draft.trim().replace(/:$/, "");
    if (!cleaned) return;
    if (headers.some((h) => h.toLowerCase() === cleaned.toLowerCase())) {
      setDraft("");
      return;
    }
    onChangeHeaders([...headers, cleaned]);
    setSelectedName(cleaned);
    setDraft("");
  };

  const handleRemove = (target: string) => {
    const next = headers.filter((h) => h !== target);
    onChangeHeaders(next);
    if (selectedName === target) {
      setSelectedName(next[0] ?? null);
    }
  };

  return (
    <div className="flex flex-col gap-3 rounded-md border border-border bg-background/50 p-4">
      <div className="flex flex-col gap-3">
        <div className="flex items-center justify-between gap-2">
          <span className="text-xs font-semibold text-foreground">{title}</span>
          {defaultHeaders && (
            <Button
              type="button"
              variant="outline"
              size="xs"
              onClick={() => onChangeHeaders([...defaultHeaders])}
            >
              <RotateCcw className="h-3 w-3" /> Restore defaults
            </Button>
          )}
        </div>
        <SwitchRow label={toggleLabel} checked={enabled} onCheckedChange={onToggle} />
      </div>

      <div className="overflow-hidden rounded-md border border-border bg-card">
        <div className="max-h-44 overflow-y-auto overscroll-contain">
          {headers.length === 0 ? (
            <div className="px-3 py-4 text-center text-xs text-muted-foreground">
              No headers in hide list. Add header names below.
            </div>
          ) : (
            <table className="w-full text-left text-xs">
              <tbody>
                {headers.map((name, idx) => {
                  const isSelected = selectedName === name;
                  return (
                    <tr
                      key={name}
                      tabIndex={0}
                      aria-selected={isSelected}
                      onClick={() => setSelectedName(name)}
                      onKeyDown={(e) =>
                        handleTableRowKeyDown(e, idx, headers.length, (nextIdx) =>
                          setSelectedName(headers[nextIdx] ?? null),
                        )
                      }
                      className={cn(
                        "border-b border-border/60 last:border-b-0 cursor-pointer transition-colors focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-inset focus-visible:ring-ring",
                        isSelected ? "bg-[var(--selection-bg)]" : "hover:bg-accent/30",
                      )}
                    >
                      <td className="px-3 py-1.5 font-mono text-xs text-foreground">{name}</td>
                      <td
                        className="w-10 px-2 py-1 text-right"
                        onClick={(e) => e.stopPropagation()}
                      >
                        <Button
                          type="button"
                          variant="ghost"
                          size="icon-xs"
                          onClick={() => handleRemove(name)}
                          aria-label={`Remove ${name} from ${title}`}
                          title={`Remove ${name}`}
                        >
                          <Trash2 className="h-3.5 w-3.5" />
                        </Button>
                      </td>
                    </tr>
                  );
                })}
              </tbody>
            </table>
          )}
        </div>
      </div>

      <form onSubmit={handleAdd} className="flex flex-wrap items-center gap-2">
        <Input
          id={`${idPrefix}-header-input`}
          value={draft}
          onChange={(e) => setDraft(e.target.value)}
          placeholder={placeholder}
          aria-label={`Header name to add to ${title}`}
          className="min-w-[200px] flex-1 font-mono text-xs"
        />
        <Button type="submit" variant="default" size="sm" disabled={!draft.trim()}>
          <Plus className="h-3.5 w-3.5" /> Add
        </Button>
        <Button
          type="button"
          variant="outline"
          size="sm"
          disabled={!selectedName || !headers.includes(selectedName)}
          onClick={() => {
            if (selectedName) handleRemove(selectedName);
          }}
        >
          Remove
        </Button>
      </form>
    </div>
  );
}

function EditorViewsTable({
  title,
  description,
  views,
  defaults,
  onChange,
}: {
  title: string;
  description: string;
  views: EditorViewConfig[];
  defaults: EditorViewConfig[];
  onChange: (next: EditorViewConfig[]) => void;
}) {
  const [selectedId, setSelectedId] = React.useState<string | null>(views[0]?.id ?? null);
  const selectedIndex = views.findIndex((v) => v.id === selectedId);

  const handleMove = (delta: -1 | 1) => {
    if (selectedIndex < 0) return;
    const target = selectedIndex + delta;
    if (target < 0 || target >= views.length) return;
    const next = [...views];
    const [item] = next.splice(selectedIndex, 1);
    next.splice(target, 0, item);
    onChange(next);
  };

  const handleToggleEnabled = (id: string, enabled: boolean) => {
    if (id === "raw" && !enabled) return;
    const next = views.map((v) => (v.id === id ? { ...v, enabled } : v));
    onChange(next);
  };

  const handleToggleWrap = (id: string, wrap: boolean) => {
    const next = views.map((v) => (v.id === id ? { ...v, wrap } : v));
    onChange(next);
  };

  return (
    <section className="flex flex-col gap-2.5 border-b border-border px-5 py-4">
      <div className="flex flex-wrap items-center justify-between gap-2">
        <div>
          <h2 className="text-xs font-semibold text-foreground">{title}</h2>
          <p className="mt-0.5 text-xs text-muted-foreground">{description}</p>
        </div>
        <Button
          type="button"
          variant="outline"
          size="xs"
          onClick={() => {
            onChange(defaults.map((d) => ({ ...d })));
            setSelectedId(defaults[0]?.id ?? null);
          }}
        >
          <RotateCcw className="h-3 w-3" /> Restore defaults
        </Button>
      </div>

      <div className="flex items-start gap-3">
        <div
          tabIndex={0}
          role="region"
          aria-label={title}
          className="min-w-0 flex-1 overflow-auto overscroll-contain rounded-md border border-border bg-card focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring"
        >
          <table className="w-full text-left text-xs">
            <thead className="border-b border-border bg-muted/50 text-xs text-muted-foreground">
              <tr>
                <th className="px-3 py-1.5 font-medium">Type</th>
                <th className="w-28 px-3 py-1.5 font-medium">Show</th>
                <th className="w-28 px-3 py-1.5 font-medium">Wrap text</th>
              </tr>
            </thead>
            <tbody>
              {views.map((view, idx) => {
                const isSelected = selectedId === view.id;
                const isRaw = view.id === "raw";
                const isHex = view.id === "hex";
                return (
                  <tr
                    key={view.id}
                    tabIndex={0}
                    aria-selected={isSelected}
                    onClick={() => setSelectedId(view.id)}
                    onKeyDown={(e) =>
                      handleTableRowKeyDown(e, idx, views.length, (nextIdx) =>
                        setSelectedId(views[nextIdx]?.id ?? null),
                      )
                    }
                    className={cn(
                      "border-b border-border/60 last:border-b-0 cursor-pointer transition-colors focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-inset focus-visible:ring-ring",
                      isSelected ? "bg-[var(--selection-bg)]" : "hover:bg-accent/30",
                    )}
                  >
                    <td className="px-3 py-2 font-medium text-foreground">{view.label}</td>
                    <td className="px-3 py-2" onClick={(e) => e.stopPropagation()}>
                      <Switch
                        checked={isRaw ? true : view.enabled}
                        disabled={isRaw}
                        aria-label={`Show ${view.label} in ${title}`}
                        onCheckedChange={(checked) => handleToggleEnabled(view.id, checked)}
                      />
                    </td>
                    <td className="px-3 py-2" onClick={(e) => e.stopPropagation()}>
                      {isHex ? (
                        <span className="text-xs text-muted-foreground">Fixed</span>
                      ) : (
                        <Switch
                          checked={view.wrap}
                          aria-label={`Wrap text for ${view.label} in ${title}`}
                          onCheckedChange={(checked) => handleToggleWrap(view.id, checked)}
                        />
                      )}
                    </td>
                  </tr>
                );
              })}
            </tbody>
          </table>
        </div>

        <div className="flex w-20 shrink-0 flex-col gap-1.5">
          <Button
            type="button"
            variant="outline"
            size="sm"
            disabled={selectedIndex <= 0}
            onClick={() => handleMove(-1)}
            className="w-full"
          >
            <ArrowUp className="h-3.5 w-3.5" /> Up
          </Button>
          <Button
            type="button"
            variant="outline"
            size="sm"
            disabled={selectedIndex < 0 || selectedIndex >= views.length - 1}
            onClick={() => handleMove(1)}
            className="w-full"
          >
            <ArrowDown className="h-3.5 w-3.5" /> Down
          </Button>
        </div>
      </div>
    </section>
  );
}

/* --------------------------------------------------------------------------
 * 5-Tab Proxy Listener Edit / Add Modal (Binding, Request handling,
 * Certificate, TLS Protocols, HTTP)
 * -------------------------------------------------------------------------- */
type ListenerModalTab = "binding" | "request" | "certificate" | "tls" | "http";

interface ProxyListenerModalProps {
  open: boolean;
  mode: "add" | "edit";
  initialListener: ProxyListenerDto | null;
  defaultPort: number;
  networkInterfaces: string[];
  busy: boolean;
  onClose: () => void;
  onSave: (cfg: {
    port: number;
    bindMode: "loopback" | "all" | "specific";
    bindAddress: string;
    redirectHost: string;
    redirectPort: number;
    forceTls: boolean;
    invisible: boolean;
    certMode: ProxyCertMode;
    certHostname: string;
    certFile: string;
    certPassword: string;
    tlsProtocols: string[];
    http2: boolean;
  }) => Promise<void>;
}

function ProxyListenerModal({
  open,
  mode,
  initialListener,
  defaultPort,
  networkInterfaces,
  busy,
  onClose,
  onSave,
}: ProxyListenerModalProps) {
  const { t } = useI18n();
  const [tab, setTab] = React.useState<ListenerModalTab>("binding");
  const tabRefs = React.useRef<Array<HTMLButtonElement | null>>([]);
  const [port, setPort] = React.useState(String(defaultPort));
  const [bindMode, setBindMode] = React.useState<"loopback" | "all" | "specific">("loopback");
  const [bindAddress, setBindAddress] = React.useState("127.0.0.1");
  const [redirectHost, setRedirectHost] = React.useState("");
  const [redirectPort, setRedirectPort] = React.useState("");
  const [forceTls, setForceTls] = React.useState(false);
  const [invisible, setInvisible] = React.useState(false);
  const [certMode, setCertMode] = React.useState<ProxyCertMode>("per_host");
  const [certHostname, setCertHostname] = React.useState("");
  const [certFile, setCertFile] = React.useState("");
  const [certPassword, setCertPassword] = React.useState("");
  const [tlsMode, setTlsMode] = React.useState<"default" | "custom">("default");
  const [tls12, setTls12] = React.useState(true);
  const [tls13, setTls13] = React.useState(true);
  const [http2, setHttp2] = React.useState(true);
  const [validationError, setValidationError] = React.useState<string | null>(null);

  React.useEffect(() => {
    if (!open) return;
    setTab("binding");
    setValidationError(null);
    if (mode === "edit" && initialListener) {
      setPort(String(initialListener.port));
      setBindMode(initialListener.bindMode ?? initialListener.bind ?? "loopback");
      setBindAddress(initialListener.bindAddress || "127.0.0.1");
      setRedirectHost(initialListener.redirectHost ?? "");
      setRedirectPort(
        initialListener.redirectPort && initialListener.redirectPort > 0
          ? String(initialListener.redirectPort)
          : "",
      );
      setForceTls(Boolean(initialListener.forceTls));
      setInvisible(Boolean(initialListener.invisible));
      setCertMode(initialListener.certMode ?? "per_host");
      setCertHostname(initialListener.certHostname ?? "");
      setCertFile(initialListener.certFile ?? "");
      setCertPassword("");
      const protos = initialListener.tlsProtocols ?? [];
      if (protos.length > 0) {
        setTlsMode("custom");
        setTls12(protos.some((p) => p.includes("1.2")));
        setTls13(protos.some((p) => p.includes("1.3")));
      } else {
        setTlsMode("default");
        setTls12(true);
        setTls13(true);
      }
      setHttp2(initialListener.http2);
    } else {
      setPort(String(defaultPort));
      setBindMode("loopback");
      setBindAddress(networkInterfaces[0] || "127.0.0.1");
      setRedirectHost("");
      setRedirectPort("");
      setForceTls(false);
      setInvisible(false);
      setCertMode("per_host");
      setCertHostname("");
      setCertFile("");
      setCertPassword("");
      setTlsMode("default");
      setTls12(true);
      setTls13(true);
      setHttp2(true);
    }
  }, [open, mode, initialListener, defaultPort, networkInterfaces]);

  const interfaceOptions = React.useMemo(() => {
    const set = new Set<string>(["127.0.0.1"]);
    for (const iface of networkInterfaces) {
      if (iface.trim()) set.add(iface.trim());
    }
    if (bindAddress.trim()) set.add(bindAddress.trim());
    return Array.from(set);
  }, [networkInterfaces, bindAddress]);

  const handleSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    const portNum = Number.parseInt(port.trim(), 10);
    if (!Number.isFinite(portNum) || portNum < 1 || portNum > 65535) {
      setTab("binding");
      setValidationError("Bind port must be between 1 and 65535.");
      return;
    }
    const rPortNum = redirectPort.trim() ? Number.parseInt(redirectPort.trim(), 10) : 0;
    if (redirectPort.trim() && (!Number.isFinite(rPortNum) || rPortNum < 1 || rPortNum > 65535)) {
      setTab("request");
      setValidationError("Redirect port must be between 1 and 65535.");
      return;
    }
    if (certMode === "specific_host" && !certHostname.trim()) {
      setTab("certificate");
      setValidationError("Hostname is required for specific-hostname certificate generation.");
      return;
    }
    if (certMode === "custom_p12" && !certFile.trim()) {
      setTab("certificate");
      setValidationError("PKCS#12 certificate file path is required.");
      return;
    }
    const tlsProtocols: string[] = [];
    if (tlsMode === "custom") {
      if (tls12) tlsProtocols.push("TLS 1.2");
      if (tls13) tlsProtocols.push("TLS 1.3");
      if (tlsProtocols.length === 0) {
        setTab("tls");
        setValidationError("Select at least one TLS protocol when using custom protocols.");
        return;
      }
    }
    setValidationError(null);
    const resolvedAddr =
      bindMode === "all"
        ? "0.0.0.0"
        : bindMode === "specific"
          ? bindAddress.trim() || "127.0.0.1"
          : "127.0.0.1";
    await onSave({
      port: portNum,
      bindMode,
      bindAddress: resolvedAddr,
      redirectHost: redirectHost.trim(),
      redirectPort: rPortNum,
      forceTls,
      invisible,
      certMode,
      certHostname: certHostname.trim(),
      certFile: certFile.trim(),
      certPassword,
      tlsProtocols,
      http2,
    });
  };

  const tabs: { id: ListenerModalTab; label: string }[] = [
    { id: "binding", label: "Binding" },
    { id: "request", label: "Request handling" },
    { id: "certificate", label: "Certificate" },
    { id: "tls", label: "TLS Protocols" },
    { id: "http", label: "HTTP" },
  ];

  return (
    <Dialog open={open} onOpenChange={(next) => !next && onClose()}>
      <DialogContent className="max-w-xl p-0 overflow-hidden flex flex-col">
        <div className="flex shrink-0 items-center justify-between border-b border-border bg-[var(--chrome)] px-5 py-3">
          <DialogTitle className="text-sm font-semibold">
            {mode === "add" ? "Add a new proxy listener" : "Edit proxy listener"}
          </DialogTitle>
          <DialogDescription className="sr-only">
            Configure listener port, bind interface, request redirection, invisible proxying,
            TLS certificate mode, TLS protocols, and HTTP/2 support.
          </DialogDescription>
        </div>

        {/* 5-Tab Bar */}
        <div
          role="tablist"
          aria-label="Proxy listener configuration tabs"
          className="flex items-center gap-1 border-b border-border bg-background/60 px-3 pt-2"
        >
          {tabs.map((tabItem, index) => {
            const active = tab === tabItem.id;
            return (
              <Button
                key={tabItem.id}
                ref={(el) => {
                  tabRefs.current[index] = el;
                }}
                id={`listener-tab-${tabItem.id}`}
                type="button"
                role="tab"
                variant="ghost"
                size="sm"
                tabIndex={active ? 0 : -1}
                aria-selected={active}
                aria-controls={active ? `listener-panel-${tabItem.id}` : undefined}
                onClick={() => setTab(tabItem.id)}
                onKeyDown={(e) => {
                  let nextIndex: number | null = null;
                  if (e.key === "ArrowRight") {
                    nextIndex = (index + 1) % tabs.length;
                  } else if (e.key === "ArrowLeft") {
                    nextIndex = (index - 1 + tabs.length) % tabs.length;
                  } else if (e.key === "Home") {
                    nextIndex = 0;
                  } else if (e.key === "End") {
                    nextIndex = tabs.length - 1;
                  }
                  if (nextIndex !== null) {
                    e.preventDefault();
                    setTab(tabs[nextIndex].id);
                    tabRefs.current[nextIndex]?.focus();
                  }
                }}
                className={cn(
                  "relative rounded-none px-3 pb-2 pt-1.5 text-xs",
                  active
                    ? "bg-card font-semibold text-foreground"
                    : "text-muted-foreground hover:text-foreground",
                )}
              >
                <span>{tabItem.label}</span>
                {active && (
                  <span
                    aria-hidden="true"
                    className="absolute inset-x-1.5 bottom-0 h-0.5 rounded-full bg-[var(--tab-indicator)]"
                  />
                )}
              </Button>
            );
          })}
        </div>

        <form onSubmit={(e) => void handleSubmit(e)} className="flex flex-col">
          <div
            role="tabpanel"
            id={`listener-panel-${tab}`}
            aria-labelledby={`listener-tab-${tab}`}
            className="flex min-h-[290px] flex-col gap-4 p-5"
          >
            {validationError && (
              <div
                role="alert"
                className="flex items-center gap-1.5 rounded-sm border border-[var(--err-border)] bg-[var(--err-bg)] px-3 py-2 text-xs text-[var(--err-fg)]"
              >
                <AlertCircle className="h-3.5 w-3.5 shrink-0" />
                <span>{validationError}</span>
              </div>
            )}

            {/* Tab 1: Binding */}
            {tab === "binding" && (
              <div className="flex flex-col gap-4">
                <div className="flex items-center gap-3">
                  <label
                    htmlFor="listener-modal-port"
                    className="w-28 shrink-0 text-xs font-medium text-foreground"
                  >
                    Bind to port:
                  </label>
                  <Input
                    id="listener-modal-port"
                    type="number"
                    min={1}
                    max={65535}
                    value={port}
                    onChange={(e) => setPort(e.target.value)}
                    className="w-32 font-mono tabular-nums"
                    required
                  />
                </div>

                <div className="flex flex-col gap-2">
                  <span className="text-xs font-medium text-foreground">Bind to address:</span>
                  <div
                    role="radiogroup"
                    aria-label="Bind to address"
                    className="flex flex-col gap-2"
                  >
                    <RadioOptionButton
                      selected={bindMode === "loopback"}
                      title="Loopback only"
                      description="Accepts connections exclusively on 127.0.0.1."
                      onSelect={() => setBindMode("loopback")}
                    />
                    <RadioOptionButton
                      selected={bindMode === "all"}
                      title="All interfaces"
                      description="Binds to 0.0.0.0 so external devices and emulators can connect."
                      onSelect={() => setBindMode("all")}
                    />
                    <RadioOptionButton
                      selected={bindMode === "specific"}
                      title="Specific address"
                      description="Bind only to a single local network interface address."
                      onSelect={() => setBindMode("specific")}
                    >
                      <div className="flex flex-wrap items-center gap-2">
                        <div className="w-52">
                          <Select
                            value={bindAddress}
                            disabled={bindMode !== "specific"}
                            onValueChange={setBindAddress}
                          >
                            <SelectTrigger aria-label="Specific network interface">
                              <SelectValue />
                            </SelectTrigger>
                            <SelectContent>
                              {interfaceOptions.map((iface) => (
                                <SelectItem key={iface} value={iface}>
                                  {iface}
                                </SelectItem>
                              ))}
                            </SelectContent>
                          </Select>
                        </div>
                        <Input
                          value={bindAddress}
                          disabled={bindMode !== "specific"}
                          onChange={(e) => setBindAddress(e.target.value)}
                          placeholder="Custom IP address"
                          aria-label="Custom bind IP address"
                          className="w-40 font-mono text-xs"
                        />
                      </div>
                    </RadioOptionButton>
                  </div>
                </div>
              </div>
            )}

            {/* Tab 2: Request handling */}
            {tab === "request" && (
              <div className="flex flex-col gap-4">
                <p className="text-xs text-muted-foreground">
                  Optionally redirect all traffic received on this listener to a fixed upstream
                  host and port, or enable invisible proxying for non-proxy-aware clients.
                </p>

                <div className="grid grid-cols-1 gap-3 sm:grid-cols-2">
                  <div className="flex flex-col gap-1.5">
                    <label
                      htmlFor="listener-redirect-host"
                      className="text-xs font-medium text-foreground"
                    >
                      Redirect to host
                    </label>
                    <Input
                      id="listener-redirect-host"
                      value={redirectHost}
                      onChange={(e) => setRedirectHost(e.target.value)}
                      placeholder="Leave empty to use request Host"
                      className="font-mono"
                    />
                  </div>
                  <div className="flex flex-col gap-1.5">
                    <label
                      htmlFor="listener-redirect-port"
                      className="text-xs font-medium text-foreground"
                    >
                      Redirect to port
                    </label>
                    <Input
                      id="listener-redirect-port"
                      type="number"
                      min={1}
                      max={65535}
                      value={redirectPort}
                      onChange={(e) => setRedirectPort(e.target.value)}
                      placeholder="Unchanged"
                      className="font-mono tabular-nums"
                    />
                  </div>
                </div>

                <div className="flex flex-col gap-3 rounded-md border border-border bg-background/50 p-3.5">
                  <SwitchRow
                    label="Force use of TLS"
                    description="Always connect to the destination server over HTTPS even if the client sent plain HTTP."
                    checked={forceTls}
                    onCheckedChange={setForceTls}
                  />
                  <SwitchRow
                    label="Support invisible proxying"
                    description="Accept direct non-proxy-style HTTP requests and route using the Host header or TLS SNI."
                    checked={invisible}
                    onCheckedChange={setInvisible}
                  />
                </div>
              </div>
            )}

            {/* Tab 3: Certificate */}
            {tab === "certificate" && (
              <div className="flex flex-col gap-2.5">
                <span className="text-xs text-muted-foreground">
                  Choose which TLS server certificate Rust Suite presents to clients connecting to
                  this listener.
                </span>
                <div
                  role="radiogroup"
                  aria-label="Server TLS certificate mode"
                  className="flex flex-col gap-2"
                >
                  <RadioOptionButton
                    selected={certMode === "self_signed"}
                    title="Use a self-signed certificate"
                    onSelect={() => setCertMode("self_signed")}
                  />
                  <RadioOptionButton
                    selected={certMode === "per_host"}
                    title="Generate CA-signed per-host certificates"
                    description="Dynamically mints a certificate for each requested hostname using the Rust Suite root CA."
                    onSelect={() => setCertMode("per_host")}
                  />
                  <RadioOptionButton
                    selected={certMode === "specific_host"}
                    title="Generate CA-signed certificate with specific hostname"
                    onSelect={() => setCertMode("specific_host")}
                  >
                    <Input
                      value={certHostname}
                      disabled={certMode !== "specific_host"}
                      onChange={(e) => setCertHostname(e.target.value)}
                      placeholder="e.g. api.target.local"
                      aria-label="Specific certificate hostname"
                      className="font-mono text-xs"
                    />
                  </RadioOptionButton>
                  <RadioOptionButton
                    selected={certMode === "custom_p12"}
                    title="Use a custom certificate (PKCS#12)"
                    onSelect={() => setCertMode("custom_p12")}
                  >
                    <div className="grid grid-cols-1 gap-2 sm:grid-cols-2">
                      <Input
                        value={certFile}
                        disabled={certMode !== "custom_p12"}
                        onChange={(e) => setCertFile(e.target.value)}
                        placeholder="/path/to/certificate.p12"
                        aria-label="PKCS#12 certificate file path"
                        className="font-mono text-xs"
                      />
                      <Input
                        type="password"
                        value={certPassword}
                        disabled={certMode !== "custom_p12"}
                        onChange={(e) => setCertPassword(e.target.value)}
                        placeholder="PKCS#12 password"
                        aria-label="PKCS#12 certificate password"
                        className="font-mono text-xs"
                      />
                    </div>
                  </RadioOptionButton>
                </div>
              </div>
            )}

            {/* Tab 4: TLS Protocols */}
            {tab === "tls" && (
              <div className="flex flex-col gap-3">
                <span className="text-xs text-muted-foreground">
                  Select which TLS protocol versions this listener negotiates with clients.
                </span>
                <div
                  role="radiogroup"
                  aria-label="TLS protocol selection"
                  className="flex flex-col gap-2"
                >
                  <RadioOptionButton
                    selected={tlsMode === "default"}
                    title="Use default protocols"
                    description="Negotiates TLS 1.2 and TLS 1.3 using the platform TLS stack defaults."
                    onSelect={() => setTlsMode("default")}
                  />
                  <RadioOptionButton
                    selected={tlsMode === "custom"}
                    title="Use custom protocols"
                    description="Restricts client TLS handshakes to the selected versions."
                    onSelect={() => setTlsMode("custom")}
                  >
                    <div className="flex flex-col gap-3">
                      <SwitchRow
                        label="TLS 1.2"
                        checked={tls12}
                        disabled={tlsMode !== "custom"}
                        onCheckedChange={setTls12}
                      />
                      <SwitchRow
                        label="TLS 1.3"
                        checked={tls13}
                        disabled={tlsMode !== "custom"}
                        onCheckedChange={setTls13}
                      />
                    </div>
                  </RadioOptionButton>
                </div>
              </div>
            )}

            {/* Tab 5: HTTP */}
            {tab === "http" && (
              <div className="flex flex-col gap-3">
                <span className="text-xs text-muted-foreground">
                  Configure HTTP protocol negotiation for clients connecting to this listener.
                </span>
                <div className="rounded-md border border-border bg-background/50 p-4">
                  <SwitchRow
                    label="Support HTTP/2"
                    description="Advertises h2 over ALPN and preserves HTTP/2 framing where supported by the client and upstream server."
                    checked={http2}
                    onCheckedChange={setHttp2}
                  />
                </div>
              </div>
            )}
          </div>

          <div className="flex items-center justify-end gap-2 border-t border-border bg-[var(--chrome)] px-5 py-3">
            <Button type="button" variant="outline" size="sm" onClick={onClose}>
              {t("common.cancel")}
            </Button>
            <Button type="submit" variant="default" size="sm" disabled={busy}>
              {t("common.saveListener")}
            </Button>
          </div>
        </form>
      </DialogContent>
    </Dialog>
  );
}

/* --------------------------------------------------------------------------
 * Searchable Font Chooser Dialog (Editor Monospace + UI Font)
 * -------------------------------------------------------------------------- */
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

function FontChooserDialog({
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

/* --------------------------------------------------------------------------
 * Import / Export CA Certificate Dialog
 * -------------------------------------------------------------------------- */
function CaCertificateDialog({
  open,
  fingerprint,
  pem,
  loading,
  copied,
  downloaded,
  regenerating,
  error,
  onClose,
  onCopyPem,
  onDownloadCert,
  onRegenerateCa,
}: {
  open: boolean;
  fingerprint: string;
  pem: string;
  loading: boolean;
  copied: boolean;
  downloaded: boolean;
  regenerating: boolean;
  error: string | null;
  onClose: () => void;
  onCopyPem: () => void;
  onDownloadCert: () => void;
  onRegenerateCa: () => void;
}) {
  return (
    <Dialog open={open} onOpenChange={(next) => !next && onClose()}>
      <DialogContent className="max-w-lg p-0 overflow-hidden flex flex-col">
        <div className="flex shrink-0 items-center justify-between border-b border-border bg-[var(--chrome)] px-5 py-3">
          <DialogTitle className="text-sm font-semibold">
            Import / export CA certificate
          </DialogTitle>
          <DialogDescription className="sr-only">
            Inspect the Rust Suite root CA SPKI fingerprint, copy or download the CA certificate
            PEM file, or regenerate the root CA key pair.
          </DialogDescription>
        </div>

        <div className="flex flex-col gap-3 p-4">
          <div className="flex flex-col gap-1">
            <span className="text-xs font-medium text-muted-foreground">CA SPKI Fingerprint</span>
            <code className="break-all rounded-sm border border-border bg-background/60 px-2.5 py-1.5 font-mono text-xs text-foreground">
              {fingerprint || "Unavailable"}
            </code>
          </div>

          <div className="flex flex-col gap-1">
            <span className="text-xs font-medium text-muted-foreground">Certificate (PEM)</span>
            <pre className="max-h-40 overflow-auto overscroll-contain rounded-sm border border-border bg-background/60 p-2.5 font-mono text-xs text-foreground">
              {loading ? "Loading CA certificate..." : pem || "Unavailable"}
            </pre>
          </div>

          {error && (
            <div
              role="alert"
              className="flex items-center gap-1.5 text-xs text-[var(--err-fg)]"
            >
              <AlertCircle className="h-3.5 w-3.5 shrink-0" />
              <span>{error}</span>
            </div>
          )}

          <div className="flex flex-wrap items-center gap-2">
            <Button type="button" variant="outline" size="sm" onClick={onCopyPem}>
              {copied ? (
                <>
                  <Check className="h-3.5 w-3.5 text-[var(--ok-fg)]" /> Copied PEM
                </>
              ) : (
                <>
                  <Copy className="h-3.5 w-3.5" /> Copy CA PEM
                </>
              )}
            </Button>
            <Button type="button" variant="default" size="sm" onClick={onDownloadCert}>
              {downloaded ? (
                <>
                  <Check className="h-3.5 w-3.5" /> Downloaded
                </>
              ) : (
                <>
                  <Download className="h-3.5 w-3.5" /> Export certificate (PEM / .crt)
                </>
              )}
            </Button>
            <Button
              type="button"
              variant="outline"
              size="sm"
              disabled={regenerating}
              onClick={onRegenerateCa}
            >
              <RefreshCw className={cn("h-3.5 w-3.5", regenerating && "animate-spin")} />
              {regenerating ? "Regenerating..." : "Regenerate CA"}
            </Button>
          </div>
        </div>

        <div className="flex items-center justify-end border-t border-border bg-[var(--chrome)] px-5 py-3">
          <Button type="button" variant="outline" size="sm" onClick={onClose}>
            Close
          </Button>
        </div>
      </DialogContent>
    </Dialog>
  );
}

function ThemePresetCard({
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
      aria-pressed={active}
      onClick={onSelect}
      className={cn(
        "flex flex-col items-stretch gap-2 rounded-md border p-2.5 text-left transition-colors cursor-pointer focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring focus-visible:ring-offset-1 focus-visible:ring-offset-background",
        active
          ? "border-[var(--selection-border)] ring-1 ring-[var(--selection-border)] bg-[var(--selection-bg)]/30"
          : "border-border bg-card hover:border-ring",
      )}
    >
      {/* Mini workbench preview illustration */}
      <span
        aria-hidden="true"
        className="flex h-16 w-full flex-col overflow-hidden rounded-sm border"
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
          <span className="inline-flex shrink-0 items-center rounded-sm bg-[var(--selection-solid)] px-1.5 py-0.5 text-xs font-medium leading-none text-[var(--selection-solid-fg)] whitespace-nowrap">
            {enabledLabel}
          </span>
        )}
      </span>

      {/* Concise 2-line description */}
      <span className="text-xs text-muted-foreground line-clamp-2">
        {displayDescription}
      </span>
    </button>
  );
}

export function SettingsDialog({
  open,
  onOpenChange,
  initialPage = "tools.proxy",
  proxyStatus,
  dark,
  onToggleTheme,
  onLaunchBrowser,
  onProxyStatusChange,
  onAlert,
  onCharsetChanged,
}: SettingsDialogProps) {
  const { prefs, updatePrefs, resetPrefs } = usePreferences();
  const { locale, setLocale, availableLocales, t } = useI18n();

  const [selected, setSelected] = React.useState<SettingsPageId>(() =>
    normalizePage(initialPage),
  );
  const [filterScope, setFilterScope] = React.useState<"All" | "User" | "Project">("All");
  const [query, setQuery] = React.useState("");
  const [expanded, setExpanded] = React.useState<Record<string, boolean>>({
    tools: true,
    project: true,
    network: true,
    ui: true,
  });

  // Live Proxy listeners state + 5-tab edit/add modal
  const [listeners, setListeners] = React.useState<ProxyListenerDto[]>([]);
  const [selectedListenerIdx, setSelectedListenerIdx] = React.useState<number | null>(null);
  const [listenerBusy, setListenerBusy] = React.useState(false);
  const [listenerError, setListenerError] = React.useState<string | null>(null);
  const [listenerModalOpen, setListenerModalOpen] = React.useState(false);
  const [listenerModalMode, setListenerModalMode] = React.useState<"add" | "edit">("add");
  const [editingListener, setEditingListener] = React.useState<ProxyListenerDto | null>(null);
  const [networkInterfaces, setNetworkInterfaces] = React.useState<string[]>(["127.0.0.1"]);

  // TLS Pass-through state
  const [tlsPassthrough, setTlsPassthrough] = React.useState<TlsPassthroughConfigDto>({
    rules: [],
    autoAdd: false,
  });
  const [selectedTlsPtId, setSelectedTlsPtId] = React.useState<string | null>(null);
  const [addingTlsPt, setAddingTlsPt] = React.useState(false);
  const [tlsPtHost, setTlsPtHost] = React.useState("");
  const [tlsPtPort, setTlsPtPort] = React.useState("443");
  const [tlsPtComment, setTlsPtComment] = React.useState("");
  const [tlsPtBusy, setTlsPtBusy] = React.useState(false);

  // CA export / regenerate state
  const [caModalOpen, setCaModalOpen] = React.useState(false);
  const [caPemPreview, setCaPemPreview] = React.useState("");
  const [caPemLoading, setCaPemLoading] = React.useState(false);
  const [caCopied, setCaCopied] = React.useState(false);
  const [caDownloaded, setCaDownloaded] = React.useState(false);
  const [caRegenerating, setCaRegenerating] = React.useState(false);
  const [caStatusMsg, setCaStatusMsg] = React.useState<string | null>(null);
  const [caError, setCaError] = React.useState<string | null>(null);

  // Proxy options & Request interception rules
  const [proxyOptions, setProxyOptions] = React.useState<ProxyOptionsDto>(DEFAULT_PROXY_OPTIONS);
  const [proxyRules, setProxyRules] = React.useState<ProxyRuleDto[]>([]);
  const [selectedRuleId, setSelectedRuleId] = React.useState<string | null>(null);
  const [addingRule, setAddingRule] = React.useState(false);
  const [ruleOp, setRuleOp] = React.useState<"and" | "or">("and");
  const [ruleItem, setRuleItem] = React.useState<string>("URL");
  const [ruleRel, setRuleRel] = React.useState<string>("matches");
  const [ruleCond, setRuleCond] = React.useState("");

  // Response interception rules
  const [responseRules, setResponseRules] = React.useState<ProxyRuleDto[]>([]);
  const [selectedRespRuleId, setSelectedRespRuleId] = React.useState<string | null>(null);
  const [addingRespRule, setAddingRespRule] = React.useState(false);
  const [respRuleOp, setRespRuleOp] = React.useState<"and" | "or">("and");
  const [respRuleItem, setRespRuleItem] = React.useState<string>("content type");
  const [respRuleRel, setRespRuleRel] = React.useState<string>("matches");
  const [respRuleCond, setRespRuleCond] = React.useState("");

  // Browser settings
  const [browserStoreData, setBrowserStoreData] = React.useState(false);
  const [browserNoSandbox, setBrowserNoSandbox] = React.useState(false);
  const [browserRelaxSecurity, setBrowserRelaxSecurity] = React.useState(false);
  const [browserStealthMode, setBrowserStealthMode] = React.useState(true);
  const [browserGuestMode, setBrowserGuestMode] = React.useState(false);
  const [browserCdpEnabled, setBrowserCdpEnabled] = React.useState(true);
  const [browserEngineInfo, setBrowserEngineInfo] = React.useState<BrowserEngineInfoDto | null>(null);
  const [browserBinaryPathDraft, setBrowserBinaryPathDraft] = React.useState("");
  const [browserEngineMsg, setBrowserEngineMsg] = React.useState<string | null>(null);
  const [browserNoise, setBrowserNoise] = React.useState<BrowserNoiseConfigDto>({
    enabled: true,
    startUrl: "rustsuite:start",
    hosts: [],
    defaultHosts: [],
    suppressedCount: 0,
  });
  const [browserStartUrlDraft, setBrowserStartUrlDraft] = React.useState("rustsuite:start");
  const [newNoiseHostInput, setNewNoiseHostInput] = React.useState("");
  const [noiseFilterQuery, setNoiseFilterQuery] = React.useState("");
  const [browserNoiseStatusMsg, setBrowserNoiseStatusMsg] = React.useState<string | null>(null);

  // Collaborator OAST settings
  const [oastServer, setOastServer] = React.useState("https://oast.pro");
  const [oastToken, setOastToken] = React.useState("");
  const [showToken, setShowToken] = React.useState(false);
  const [oastSavedMsg, setOastSavedMsg] = React.useState<string | null>(null);

  // Network > Connections state
  const [networkOptions, setNetworkOptions] =
    React.useState<NetworkOptionsDto>(DEFAULT_NETWORK_OPTIONS);
  const [connectTimeoutInput, setConnectTimeoutInput] = React.useState("15");
  const [readTimeoutInput, setReadTimeoutInput] = React.useState("30");
  const [networkBusy, setNetworkBusy] = React.useState(false);
  const [networkSavedMsg, setNetworkSavedMsg] = React.useState<string | null>(null);
  const [networkError, setNetworkError] = React.useState<string | null>(null);
  const [selectedUpstreamIdx, setSelectedUpstreamIdx] = React.useState<number | null>(null);
  const [addingUpstream, setAddingUpstream] = React.useState(false);
  const [upType, setUpType] = React.useState<"HTTP" | "SOCKS">("HTTP");
  const [upHostPattern, setUpHostPattern] = React.useState("*");
  const [upProxyHost, setUpProxyHost] = React.useState("127.0.0.1");
  const [upProxyPort, setUpProxyPort] = React.useState("8080");
  const [upUsername, setUpUsername] = React.useState("");
  const [upPassword, setUpPassword] = React.useState("");

  // System fonts & Font Chooser Dialog
  const [systemFonts, setSystemFonts] = React.useState<SystemFontsDto>(DEFAULT_SYSTEM_FONTS);
  const [fontChooserOpen, setFontChooserOpen] = React.useState(false);
  const [fontChooserMode, setFontChooserMode] = React.useState<"editor" | "ui">("editor");
  const [displaySavedMsg, setDisplaySavedMsg] = React.useState<string | null>(null);
  const [charsetStatusMsg, setCharsetStatusMsg] = React.useState<string | null>(null);

  // Inspector widget selection
  const [selectedWidgetId, setSelectedWidgetId] = React.useState<string | null>(
    prefs.inspectorWidgets[0]?.id ?? null,
  );

  // Hotkeys search
  const [hotkeyQuery, setHotkeyQuery] = React.useState("");

  const contentScrollRef = React.useRef<HTMLDivElement | null>(null);

  React.useEffect(() => {
    if (!open) {
      setFontChooserOpen(false);
      setListenerModalOpen(false);
      setCaModalOpen(false);
      return;
    }
    setSelected(normalizePage(initialPage));
    if (initialPage === "ui.editor.font") {
      setFontChooserMode("editor");
      setFontChooserOpen(true);
    } else if (initialPage === "ui.charset") {
      window.setTimeout(() => {
        const el = document.getElementById("settings-character-sets");
        el?.scrollIntoView({ behavior: "smooth", block: "start" });
      }, 60);
    }
  }, [open, initialPage]);

  React.useEffect(() => {
    if (!open) return;
    let active = true;
    setListenerError(null);
    setCaError(null);
    setNetworkError(null);
    void Promise.all([
      backend.listListeners(),
      backend.listNetworkInterfaces(),
      backend.listTlsPassthrough(),
      backend.getProxyOptions(),
      backend.listProxyRules(),
      backend.listResponseRules(),
      backend.getSettings(),
      backend.getNetworkOptions(),
      backend.listSystemFonts(),
      backend.getBrowserNoiseConfig(),
      backend.getBrowserEngineInfo(),
    ])
      .then(
        ([
          list,
          ifaces,
          tlsPt,
          opts,
          rules,
          respRules,
          settings,
          netOpts,
          fonts,
          noiseCfg,
          engineInfo,
        ]) => {
          if (!active) return;
          setBrowserNoise(noiseCfg);
          setBrowserStartUrlDraft(noiseCfg.startUrl || "rustsuite:start");
          setBrowserEngineInfo(engineInfo);
          setBrowserBinaryPathDraft(engineInfo.configuredPath || "");
          setListeners(list);
          setSelectedListenerIdx((prev) =>
            prev !== null && list.some((l) => l.index === prev)
              ? prev
              : (list[0]?.index ?? null),
          );
          setNetworkInterfaces(ifaces.length > 0 ? ifaces : ["127.0.0.1"]);
          setTlsPassthrough(tlsPt);
          setSelectedTlsPtId((prev) =>
            prev !== null && tlsPt.rules.some((r) => r.id === prev)
              ? prev
              : (tlsPt.rules[0]?.id ?? null),
          );
          setProxyOptions({ ...DEFAULT_PROXY_OPTIONS, ...opts });
          setProxyRules(rules);
          setSelectedRuleId((prev) =>
            prev !== null && rules.some((r) => r.id === prev) ? prev : (rules[0]?.id ?? null),
          );
          setResponseRules(respRules);
          setSelectedRespRuleId((prev) =>
            prev !== null && respRules.some((r) => r.id === prev)
              ? prev
              : (respRules[0]?.id ?? null),
          );
          setBrowserStoreData(settings["browser.storeData"] === "true");
          setBrowserNoSandbox(settings["browser.noSandbox"] === "true");
          setBrowserRelaxSecurity(settings["browser.relaxSecurity"] === "true");
          setBrowserStealthMode(settings["browser.stealthMode"] !== "false");
          setBrowserGuestMode(settings["browser.guestMode"] === "true");
          setBrowserCdpEnabled(settings["browser.cdpEnabled"] !== "false");
          setOastServer(settings["oast.server"] || "https://oast.pro");
          setOastToken(settings["oast.token"] || "");
          setNetworkOptions(netOpts);
          setConnectTimeoutInput(String(netOpts.connectTimeoutSec));
          setReadTimeoutInput(String(netOpts.readTimeoutSec));
          setSelectedUpstreamIdx((prev) =>
            prev !== null && prev < netOpts.upstreamProxies.length
              ? prev
              : netOpts.upstreamProxies.length > 0
                ? 0
                : null,
          );
          setSystemFonts({
            ui: fonts.ui.length > 0 ? fonts.ui : DEFAULT_SYSTEM_FONTS.ui,
            mono: fonts.mono.length > 0 ? fonts.mono : DEFAULT_SYSTEM_FONTS.mono,
            all: fonts.all,
          });
        },
      )
      .catch((err) => {
        if (!active) return;
        setListenerError(err instanceof Error ? err.message : String(err));
      });
    return () => {
      active = false;
    };
  }, [open]);

  const notifyProxyStatus = React.useCallback(async () => {
    try {
      const st = await backend.proxyStatus();
      onProxyStatusChange?.(st);
    } catch {
      /* keep current status if poll fails */
    }
  }, [onProxyStatusChange]);

  const selectedListener = React.useMemo(
    () => listeners.find((l) => l.index === selectedListenerIdx) ?? null,
    [listeners, selectedListenerIdx],
  );

  const nextDefaultPort = React.useMemo(() => {
    const maxPort = listeners.reduce((m, l) => Math.max(m, l.port), 8080);
    return Math.min(65535, maxPort + 1);
  }, [listeners]);

  const handleToggleListener = async (index: number, running: boolean) => {
    setListenerBusy(true);
    setListenerError(null);
    try {
      const next = await backend.toggleListener(index, running);
      setListeners(next);
      await notifyProxyStatus();
    } catch (err) {
      const msg = err instanceof Error ? err.message : String(err);
      setListenerError(msg);
      onAlert?.("proxy", msg);
      const refreshed = await backend.listListeners().catch(() => null);
      if (refreshed) setListeners(refreshed);
      await notifyProxyStatus();
    } finally {
      setListenerBusy(false);
    }
  };

  const handleOpenAddListener = () => {
    setListenerError(null);
    setEditingListener(null);
    setListenerModalMode("add");
    setListenerModalOpen(true);
  };

  const handleOpenEditListener = (target?: ProxyListenerDto | null) => {
    const chosen = target ?? selectedListener;
    if (!chosen) return;
    setListenerError(null);
    setEditingListener(chosen);
    setListenerModalMode("edit");
    setListenerModalOpen(true);
  };

  const handleSaveListenerModal = async (cfg: {
    port: number;
    bindMode: "loopback" | "all" | "specific";
    bindAddress: string;
    redirectHost: string;
    redirectPort: number;
    forceTls: boolean;
    invisible: boolean;
    certMode: ProxyCertMode;
    certHostname: string;
    certFile: string;
    certPassword: string;
    tlsProtocols: string[];
    http2: boolean;
  }) => {
    setListenerBusy(true);
    setListenerError(null);
    try {
      const updateDto: ProxyListenerUpdateDto = {
        port: cfg.port,
        bindMode: cfg.bindMode,
        bindAddress: cfg.bindAddress,
        redirectHost: cfg.redirectHost,
        redirectPort: cfg.redirectPort,
        forceTls: cfg.forceTls,
        invisible: cfg.invisible,
        certMode: cfg.certMode,
        certHostname: cfg.certHostname,
        certFile: cfg.certFile,
        certPassword: cfg.certPassword || undefined,
        tlsProtocols: cfg.tlsProtocols,
        http2: cfg.http2,
      };
      let next: ProxyListenerDto[];
      if (listenerModalMode === "edit" && editingListener) {
        const targetId = editingListener.id ?? editingListener.index;
        next = await backend.updateListener(targetId, {
          ...updateDto,
          running: editingListener.running,
        });
        onAlert?.("proxy", `Updated listener on ${cfg.bindAddress}:${cfg.port}`);
      } else {
        const addedList = await backend.addListener(
          cfg.bindMode,
          cfg.bindAddress,
          cfg.port,
          cfg.http2,
        );
        const created = addedList[addedList.length - 1];
        if (created) {
          const createdId = created.id ?? created.index;
          next = await backend.updateListener(createdId, {
            ...updateDto,
            running: created.running,
          });
          setSelectedListenerIdx(created.index);
        } else {
          next = addedList;
        }
        onAlert?.("proxy", `Listener added on ${cfg.bindAddress}:${cfg.port}`);
      }
      setListeners(next);
      setListenerModalOpen(false);
      await notifyProxyStatus();
    } catch (err) {
      const msg = err instanceof Error ? err.message : String(err);
      setListenerError(msg);
      onAlert?.("proxy", msg);
      const refreshed = await backend.listListeners().catch(() => null);
      if (refreshed) setListeners(refreshed);
      await notifyProxyStatus();
    } finally {
      setListenerBusy(false);
    }
  };

  const handleRemoveListener = async (index: number) => {
    setListenerBusy(true);
    setListenerError(null);
    try {
      const next = await backend.removeListener(index);
      setListeners(next);
      setSelectedListenerIdx(next[0]?.index ?? null);
      await notifyProxyStatus();
    } catch (err) {
      const msg = err instanceof Error ? err.message : String(err);
      setListenerError(msg);
      onAlert?.("proxy", msg);
    } finally {
      setListenerBusy(false);
    }
  };

  // TLS Pass-through handlers
  const persistTlsPassthrough = async (
    nextRules: TlsPassthroughRuleDto[],
    nextAutoAdd: boolean,
  ) => {
    setTlsPtBusy(true);
    setTlsPassthrough({ rules: nextRules, autoAdd: nextAutoAdd });
    try {
      const saved = await backend.saveTlsPassthrough(nextRules, nextAutoAdd);
      setTlsPassthrough(saved);
    } catch (err) {
      onAlert?.("proxy", err instanceof Error ? err.message : String(err));
    } finally {
      setTlsPtBusy(false);
    }
  };

  const handleAddTlsPassthrough = async (e: React.FormEvent) => {
    e.preventDefault();
    const host = tlsPtHost.trim();
    if (!host) return;
    const created: TlsPassthroughRuleDto = {
      id: `tls-pt-${Date.now()}`,
      enabled: true,
      host,
      port: tlsPtPort.trim(),
      comment: tlsPtComment.trim(),
    };
    const nextRules = [...tlsPassthrough.rules, created];
    setSelectedTlsPtId(created.id);
    setAddingTlsPt(false);
    setTlsPtHost("");
    setTlsPtPort("443");
    setTlsPtComment("");
    await persistTlsPassthrough(nextRules, tlsPassthrough.autoAdd);
  };

  const handleRemoveTlsPassthrough = async (id: string) => {
    const nextRules = tlsPassthrough.rules.filter((r) => r.id !== id);
    if (selectedTlsPtId === id) {
      setSelectedTlsPtId(nextRules[0]?.id ?? null);
    }
    await persistTlsPassthrough(nextRules, tlsPassthrough.autoAdd);
  };

  const handleToggleTlsPassthroughRule = async (id: string, enabled: boolean) => {
    const nextRules = tlsPassthrough.rules.map((r) =>
      r.id === id ? { ...r, enabled } : r,
    );
    await persistTlsPassthrough(nextRules, tlsPassthrough.autoAdd);
  };

  // CA Certificate handlers
  const handleOpenCaModal = async () => {
    setCaError(null);
    setCaModalOpen(true);
    setCaPemLoading(true);
    try {
      const pem = await backend.exportCaPem();
      setCaPemPreview(pem);
    } catch (err) {
      setCaError(err instanceof Error ? err.message : String(err));
    } finally {
      setCaPemLoading(false);
    }
  };

  const handleCopyCaPem = async () => {
    setCaError(null);
    try {
      const pem = await backend.exportCaPem();
      await navigator.clipboard?.writeText(pem);
      setCaCopied(true);
      window.setTimeout(() => setCaCopied(false), 1800);
    } catch (err) {
      setCaError(err instanceof Error ? err.message : String(err));
    }
  };

  const handleDownloadCaCert = async () => {
    setCaError(null);
    try {
      const pem = await backend.exportCaPem();
      const blob = new Blob([pem], { type: "application/x-x509-ca-cert" });
      const url = URL.createObjectURL(blob);
      const anchor = document.createElement("a");
      anchor.href = url;
      anchor.download = "rust-suite-ca.crt";
      document.body.appendChild(anchor);
      anchor.click();
      anchor.remove();
      URL.revokeObjectURL(url);
      setCaDownloaded(true);
      window.setTimeout(() => setCaDownloaded(false), 1800);
    } catch (err) {
      setCaError(err instanceof Error ? err.message : String(err));
    }
  };

  const handleRegenerateCa = async () => {
    setCaRegenerating(true);
    setCaError(null);
    setCaStatusMsg(null);
    try {
      const fp = await backend.regenerateCa();
      await notifyProxyStatus();
      if (caModalOpen) {
        const pem = await backend.exportCaPem().catch(() => "");
        setCaPemPreview(pem);
      }
      setCaStatusMsg(`Regenerated CA certificate (SPKI: ${fp.slice(0, 20)}...)`);
      onAlert?.("proxy", "Regenerated Rust Suite root CA certificate");
      window.setTimeout(() => setCaStatusMsg(null), 3500);
    } catch (err) {
      const msg = err instanceof Error ? err.message : String(err);
      setCaError(msg);
      onAlert?.("proxy", msg);
    } finally {
      setCaRegenerating(false);
    }
  };

  const updateProxyOption = async <K extends keyof ProxyOptionsDto>(
    key: K,
    value: ProxyOptionsDto[K],
  ) => {
    const next: ProxyOptionsDto = { ...proxyOptions, [key]: value };
    setProxyOptions(next);
    try {
      const saved = await backend.setProxyOptions(next);
      setProxyOptions({ ...DEFAULT_PROXY_OPTIONS, ...saved });
    } catch (err) {
      onAlert?.("proxy", err instanceof Error ? err.message : String(err));
    }
  };

  // Request interception rule handlers
  const persistProxyRules = async (next: ProxyRuleDto[]) => {
    setProxyRules(next);
    try {
      await backend.saveProxyRules(next);
    } catch (err) {
      onAlert?.("proxy", err instanceof Error ? err.message : String(err));
    }
  };

  const handleAddRule = async (e: React.FormEvent) => {
    e.preventDefault();
    const needsCondition = ruleTakesCondition(ruleItem, ruleRel);
    const created: ProxyRuleDto = {
      id: `pr-${Date.now()}`,
      enabled: true,
      booleanOp: ruleOp,
      matchItem: ruleItem,
      relationship: ruleRel,
      condition: needsCondition ? ruleCond.trim() : "",
    };
    const next = [...proxyRules, created];
    setSelectedRuleId(created.id);
    setAddingRule(false);
    setRuleCond("");
    await persistProxyRules(next);
  };

  const selectedRuleIndex = proxyRules.findIndex((r) => r.id === selectedRuleId);

  const handleRemoveRule = async () => {
    if (selectedRuleIndex < 0) return;
    const next = proxyRules.filter((_, idx) => idx !== selectedRuleIndex);
    setSelectedRuleId(next[Math.max(0, selectedRuleIndex - 1)]?.id ?? null);
    await persistProxyRules(next);
  };

  const handleMoveRule = async (delta: -1 | 1) => {
    if (selectedRuleIndex < 0) return;
    const target = selectedRuleIndex + delta;
    if (target < 0 || target >= proxyRules.length) return;
    const next = [...proxyRules];
    const [item] = next.splice(selectedRuleIndex, 1);
    next.splice(target, 0, item);
    await persistProxyRules(next);
  };

  const handleToggleRule = async (id: string, enabled: boolean) => {
    const next = proxyRules.map((r) => (r.id === id ? { ...r, enabled } : r));
    await persistProxyRules(next);
  };

  // Response interception rule handlers
  const persistResponseRules = async (next: ProxyRuleDto[]) => {
    setResponseRules(next);
    try {
      await backend.saveResponseRules(next);
    } catch (err) {
      onAlert?.("proxy", err instanceof Error ? err.message : String(err));
    }
  };

  const handleAddRespRule = async (e: React.FormEvent) => {
    e.preventDefault();
    const needsCondition = ruleTakesCondition(respRuleItem, respRuleRel);
    const created: ProxyRuleDto = {
      id: `prr-${Date.now()}`,
      enabled: true,
      booleanOp: respRuleOp,
      matchItem: respRuleItem,
      relationship: respRuleRel,
      condition: needsCondition ? respRuleCond.trim() : "",
    };
    const next = [...responseRules, created];
    setSelectedRespRuleId(created.id);
    setAddingRespRule(false);
    setRespRuleCond("");
    await persistResponseRules(next);
  };

  const selectedRespRuleIndex = responseRules.findIndex((r) => r.id === selectedRespRuleId);

  const handleRemoveRespRule = async () => {
    if (selectedRespRuleIndex < 0) return;
    const next = responseRules.filter((_, idx) => idx !== selectedRespRuleIndex);
    setSelectedRespRuleId(next[Math.max(0, selectedRespRuleIndex - 1)]?.id ?? null);
    await persistResponseRules(next);
  };

  const handleMoveRespRule = async (delta: -1 | 1) => {
    if (selectedRespRuleIndex < 0) return;
    const target = selectedRespRuleIndex + delta;
    if (target < 0 || target >= responseRules.length) return;
    const next = [...responseRules];
    const [item] = next.splice(selectedRespRuleIndex, 1);
    next.splice(target, 0, item);
    await persistResponseRules(next);
  };

  const handleToggleRespRule = async (id: string, enabled: boolean) => {
    const next = responseRules.map((r) => (r.id === id ? { ...r, enabled } : r));
    await persistResponseRules(next);
  };

  // Browser & OAST handlers
  const saveBrowserSetting = async (
    key:
      | "browser.storeData"
      | "browser.noSandbox"
      | "browser.relaxSecurity"
      | "browser.stealthMode"
      | "browser.guestMode"
      | "browser.cdpEnabled",
    checked: boolean,
  ) => {
    if (key === "browser.storeData") setBrowserStoreData(checked);
    if (key === "browser.noSandbox") setBrowserNoSandbox(checked);
    if (key === "browser.relaxSecurity") setBrowserRelaxSecurity(checked);
    if (key === "browser.stealthMode") setBrowserStealthMode(checked);
    if (key === "browser.guestMode") setBrowserGuestMode(checked);
    if (key === "browser.cdpEnabled") setBrowserCdpEnabled(checked);
    try {
      await backend.setSetting(key, checked ? "true" : "false");
    } catch (err) {
      onAlert?.("browser", err instanceof Error ? err.message : String(err));
    }
  };

  const saveBrowserBinaryPath = async (nextPath: string) => {
    const trimmed = nextPath.trim();
    setBrowserBinaryPathDraft(trimmed);
    try {
      await backend.setSetting("browser.binaryPath", trimmed);
      const updated = await backend.getBrowserEngineInfo();
      setBrowserEngineInfo(updated);
      setBrowserEngineMsg(t("settings.browserEngineSaved"));
      window.setTimeout(() => setBrowserEngineMsg(null), 2200);
    } catch (err) {
      onAlert?.("browser", err instanceof Error ? err.message : String(err));
    }
  };

  const refreshBrowserEngineInfo = async () => {
    try {
      const updated = await backend.getBrowserEngineInfo();
      setBrowserEngineInfo(updated);
    } catch (err) {
      onAlert?.("browser", err instanceof Error ? err.message : String(err));
    }
  };

  const persistBrowserNoise = async (
    enabled: boolean,
    startUrl: string,
    hosts: string[],
    feedback?: string,
  ) => {
    try {
      const next = await backend.saveBrowserNoiseConfig(enabled, startUrl, hosts);
      setBrowserNoise(next);
      setBrowserStartUrlDraft(next.startUrl || "rustsuite:start");
      if (feedback) {
        setBrowserNoiseStatusMsg(feedback);
        window.setTimeout(() => setBrowserNoiseStatusMsg(null), 2200);
      }
    } catch (err) {
      onAlert?.("browser", err instanceof Error ? err.message : String(err));
    }
  };

  const handleAddNoiseHost = async () => {
    const raw = newNoiseHostInput.trim();
    if (!raw) return;
    const cleaned = raw
      .toLowerCase()
      .replace(/^https?:\/\//, "")
      .split("/")[0]
      ?.trim();
    if (!cleaned) return;
    const nextHosts = browserNoise.hosts.includes(cleaned)
      ? browserNoise.hosts
      : [cleaned, ...browserNoise.hosts];
    setNewNoiseHostInput("");
    await persistBrowserNoise(
      browserNoise.enabled,
      browserStartUrlDraft,
      nextHosts,
      t("settings.browserNoiseSaved"),
    );
  };

  const handleRemoveNoiseHost = async (host: string) => {
    const nextHosts = browserNoise.hosts.filter((h) => h !== host);
    await persistBrowserNoise(
      browserNoise.enabled,
      browserStartUrlDraft,
      nextHosts,
      t("settings.browserNoiseSaved"),
    );
  };

  const handleResetBrowserNoise = async () => {
    try {
      const next = await backend.resetBrowserNoiseConfig();
      setBrowserNoise(next);
      setBrowserStartUrlDraft(next.startUrl || "rustsuite:start");
      setBrowserNoiseStatusMsg(t("settings.browserNoiseReset"));
      window.setTimeout(() => setBrowserNoiseStatusMsg(null), 2200);
    } catch (err) {
      onAlert?.("browser", err instanceof Error ? err.message : String(err));
    }
  };

  const saveOastSetting = async (key: "oast.server" | "oast.token", value: string) => {
    const trimmed = value.trim();
    if (key === "oast.server") setOastServer(trimmed);
    if (key === "oast.token") setOastToken(trimmed);
    try {
      await backend.setSetting(key, trimmed);
      setOastSavedMsg("Saved Collaborator OAST settings.");
      window.setTimeout(() => setOastSavedMsg(null), 2000);
    } catch (err) {
      onAlert?.("collaborator", err instanceof Error ? err.message : String(err));
    }
  };

  const selectedWidgetIndex = prefs.inspectorWidgets.findIndex(
    (w) => w.id === selectedWidgetId,
  );

  const handleMoveInspectorWidget = (delta: -1 | 1) => {
    if (selectedWidgetIndex < 0) return;
    const target = selectedWidgetIndex + delta;
    if (target < 0 || target >= prefs.inspectorWidgets.length) return;
    const next = [...prefs.inspectorWidgets];
    const [item] = next.splice(selectedWidgetIndex, 1);
    next.splice(target, 0, item);
    updatePrefs({ inspectorWidgets: next });
  };

  const handleUpdateInspectorWidget = (
    id: string,
    patch: Partial<InspectorWidgetConfig>,
  ) => {
    const next = prefs.inspectorWidgets.map((w) => (w.id === id ? { ...w, ...patch } : w));
    updatePrefs({ inspectorWidgets: next });
  };

  // Network > Connections handlers
  const persistNetworkOptions = async (next: NetworkOptionsDto, feedbackMessage?: string) => {
    setNetworkBusy(true);
    setNetworkError(null);
    setNetworkOptions(next);
    try {
      const saved = await backend.setNetworkOptions(next);
      setNetworkOptions(saved);
      setConnectTimeoutInput(String(saved.connectTimeoutSec));
      setReadTimeoutInput(String(saved.readTimeoutSec));
      if (feedbackMessage) {
        setNetworkSavedMsg(feedbackMessage);
        window.setTimeout(() => setNetworkSavedMsg(null), 2200);
      }
    } catch (err) {
      const msg = err instanceof Error ? err.message : String(err);
      setNetworkError(msg);
      onAlert?.("network", msg);
    } finally {
      setNetworkBusy(false);
    }
  };

  const handleSaveNetworkTimeouts = async (e: React.FormEvent) => {
    e.preventDefault();
    const conn = Number.parseInt(connectTimeoutInput.trim(), 10);
    const read = Number.parseInt(readTimeoutInput.trim(), 10);
    if (!Number.isFinite(conn) || conn < 0 || conn > 600) {
      setNetworkError("Connect timeout must be between 0 and 600 seconds.");
      return;
    }
    if (!Number.isFinite(read) || read < 0 || read > 600) {
      setNetworkError("Read timeout must be between 0 and 600 seconds.");
      return;
    }
    await persistNetworkOptions(
      {
        ...networkOptions,
        connectTimeoutSec: conn,
        readTimeoutSec: read,
      },
      "Saved network timeout and HTTP/1 settings.",
    );
  };

  const handleAddUpstreamProxy = async (e: React.FormEvent) => {
    e.preventDefault();
    const host = upProxyHost.trim();
    const port = Number.parseInt(upProxyPort.trim(), 10);
    if (!host) {
      setNetworkError("Proxy host is required.");
      return;
    }
    if (!Number.isFinite(port) || port < 1 || port > 65535) {
      setNetworkError("Proxy port must be between 1 and 65535.");
      return;
    }
    const created: UpstreamProxyRuleDto = {
      enabled: true,
      proxyType: upType,
      hostPattern: upHostPattern.trim() || "*",
      proxyHost: host,
      proxyPort: port,
      username: upUsername.trim(),
      password: upPassword,
    };
    const nextList = [...networkOptions.upstreamProxies, created];
    setSelectedUpstreamIdx(nextList.length - 1);
    setAddingUpstream(false);
    setUpHostPattern("*");
    setUpProxyHost("127.0.0.1");
    setUpProxyPort(upType === "SOCKS" ? "1080" : "8080");
    setUpUsername("");
    setUpPassword("");
    await persistNetworkOptions(
      { ...networkOptions, upstreamProxies: nextList },
      `Added ${created.proxyType} upstream proxy ${created.proxyHost}:${created.proxyPort}.`,
    );
  };

  const handleToggleUpstreamProxy = async (index: number, enabled: boolean) => {
    const nextList = networkOptions.upstreamProxies.map((row, i) =>
      i === index ? { ...row, enabled } : row,
    );
    await persistNetworkOptions({ ...networkOptions, upstreamProxies: nextList });
  };

  const handleRemoveUpstreamProxy = async (index: number) => {
    const nextList = networkOptions.upstreamProxies.filter((_, i) => i !== index);
    setSelectedUpstreamIdx(
      nextList.length === 0 ? null : Math.min(index, nextList.length - 1),
    );
    await persistNetworkOptions(
      { ...networkOptions, upstreamProxies: nextList },
      "Removed upstream proxy rule.",
    );
  };

  const handleMoveUpstreamProxy = async (delta: -1 | 1) => {
    if (selectedUpstreamIdx === null) return;
    const target = selectedUpstreamIdx + delta;
    if (target < 0 || target >= networkOptions.upstreamProxies.length) return;
    const nextList = [...networkOptions.upstreamProxies];
    const [moved] = nextList.splice(selectedUpstreamIdx, 1);
    nextList.splice(target, 0, moved);
    setSelectedUpstreamIdx(target);
    await persistNetworkOptions({ ...networkOptions, upstreamProxies: nextList });
  };

  // Display / Theme / Charset handlers
  const handleResetUiDefaults = () => {
    if (dark) {
      onToggleTheme();
    }
    resetPrefs();
    onCharsetChanged?.();
    setDisplaySavedMsg("Restored default user interface preferences.");
    window.setTimeout(() => setDisplaySavedMsg(null), 2200);
  };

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

  const breadcrumb = React.useMemo(() => {
    for (const g of TREE) {
      const child = g.children.find((c) => c.id === selected);
      if (child) {
        const gLabel = g.labelKey ? t(g.labelKey) : g.label;
        const cLabel = child.labelKey ? t(child.labelKey) : child.label;
        return `${gLabel} > ${cLabel}`;
      }
    }
    return `${t("settings.tools")} > ${t("nav.proxy")}`;
  }, [selected, t]);

  const ruleRelationships = React.useMemo(
    () => relationshipsForRequestItem(ruleItem),
    [ruleItem],
  );

  React.useEffect(() => {
    if (!ruleRelationships.includes(ruleRel)) {
      setRuleRel(ruleRelationships[0] ?? "matches");
    }
  }, [ruleRelationships, ruleRel]);

  const respRuleRelationships = React.useMemo(
    () => relationshipsForResponseItem(respRuleItem),
    [respRuleItem],
  );

  React.useEffect(() => {
    if (!respRuleRelationships.includes(respRuleRel)) {
      setRespRuleRel(respRuleRelationships[0] ?? "matches");
    }
  }, [respRuleRelationships, respRuleRel]);

  const ruleNeedsCondition = ruleTakesCondition(ruleItem, ruleRel);
  const respRuleNeedsCondition = ruleTakesCondition(respRuleItem, respRuleRel);

  const filteredHotkeys = React.useMemo(() => {
    const q = hotkeyQuery.trim().toLowerCase();
    if (!q) return HOTKEYS;
    return HOTKEYS.filter(
      (hk) =>
        hk.shortcut.toLowerCase().includes(q) ||
        hk.category.toLowerCase().includes(q) ||
        hk.context.toLowerCase().includes(q) ||
        hk.action.toLowerCase().includes(q),
    );
  }, [hotkeyQuery]);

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

  const editorPreviewRows = React.useMemo(() => {
    const crlf = prefs.editorShowInvisibles ? "\\r\\n" : "";
    const indent = " ".repeat(prefs.editorTabSize);
    const reqRows: { key: string; node: React.ReactNode }[] = [
      {
        key: "req-1",
        node: prefs.editorHighlightRequest ? (
          <>
            <span className="syn-m">GET</span> /shopping/block?tab=쇼핑블록 HTTP/2
            <span className="syn-d">{crlf}</span>
          </>
        ) : (
          `GET /shopping/block?tab=쇼핑블록 HTTP/2${crlf}`
        ),
      },
      {
        key: "req-2",
        node: prefs.editorHighlightRequest ? (
          <>
            <span className="syn-h">Host</span>: shopping.naver.com
            <span className="syn-d">{crlf}</span>
          </>
        ) : (
          `Host: shopping.naver.com${crlf}`
        ),
      },
      {
        key: "req-3",
        node: prefs.editorHighlightRequest ? (
          <>
            <span className="syn-h">Content-Type</span>: application/json; charset=utf-8
            <span className="syn-d">{crlf}</span>
          </>
        ) : (
          `Content-Type: application/json; charset=utf-8${crlf}`
        ),
      },
      {
        key: "sep-1",
        node: <span className="syn-d">{crlf || " "}</span>,
      },
      {
        key: "resp-1",
        node: prefs.editorHighlightResponse ? (
          <>
            <span className="syn-m">HTTP/2 200 OK</span>
            <span className="syn-d">{crlf}</span>
          </>
        ) : (
          `HTTP/2 200 OK${crlf}`
        ),
      },
      {
        key: "resp-2",
        node: prefs.editorHighlightResponse ? (
          <>
            <span className="syn-h">content-type</span>: application/json; charset=utf-8
            <span className="syn-d">{crlf}</span>
          </>
        ) : (
          `content-type: application/json; charset=utf-8${crlf}`
        ),
      },
      {
        key: "sep-2",
        node: <span className="syn-d">{crlf || " "}</span>,
      },
    ];

    const bodyRows: { key: string; node: React.ReactNode }[] = prefs.editorPrettyJsonXml
      ? [
          {
            key: "json-open",
            node: prefs.editorHighlightResponse ? <span className="syn-p">{"{"}</span> : "{",
          },
          {
            key: "json-title",
            node: prefs.editorHighlightResponse ? (
              <>
                {indent}
                <span className="syn-k">"title"</span>
                <span className="syn-p">:</span> <span className="syn-s">"쇼핑블록"</span>
                <span className="syn-p">,</span>
              </>
            ) : (
              `${indent}"title": "쇼핑블록",`
            ),
          },
          {
            key: "json-items",
            node: prefs.editorHighlightResponse ? (
              <>
                {indent}
                <span className="syn-k">"count"</span>
                <span className="syn-p">:</span> <span className="syn-n">42</span>
                <span className="syn-p">,</span>
              </>
            ) : (
              `${indent}"count": 42,`
            ),
          },
          {
            key: "json-active",
            node: prefs.editorHighlightResponse ? (
              <>
                {indent}
                <span className="syn-k">"active"</span>
                <span className="syn-p">:</span> <span className="syn-b">true</span>
                <span className="syn-p">,</span>
              </>
            ) : (
              `${indent}"active": true,`
            ),
          },
          {
            key: "json-error",
            node: prefs.editorHighlightResponse ? (
              <>
                {indent}
                <span className="syn-k">"error"</span>
                <span className="syn-p">:</span> <span className="syn-z">null</span>
              </>
            ) : (
              `${indent}"error": null`
            ),
          },
          {
            key: "json-close",
            node: prefs.editorHighlightResponse ? <span className="syn-p">{"}"}</span> : "}",
          },
        ]
      : [
          {
            key: "json-min",
            node: prefs.editorHighlightResponse ? (
              <>
                <span className="syn-p">{"{"}</span>
                <span className="syn-k">"title"</span>
                <span className="syn-p">:</span>
                <span className="syn-s">"쇼핑블록"</span>
                <span className="syn-p">,</span>
                <span className="syn-k">"count"</span>
                <span className="syn-p">:</span>
                <span className="syn-n">42</span>
                <span className="syn-p">,</span>
                <span className="syn-k">"active"</span>
                <span className="syn-p">:</span>
                <span className="syn-b">true</span>
                <span className="syn-p">,</span>
                <span className="syn-k">"error"</span>
                <span className="syn-p">:</span>
                <span className="syn-z">null</span>
                <span className="syn-p">{"}"}</span>
              </>
            ) : (
              '{"title":"쇼핑블록","count":42,"active":true,"error":null}'
            ),
          },
        ];

    return [...reqRows, ...bodyRows].map((row, index) => ({
      ...row,
      num: index + 1,
    }));
  }, [
    prefs.editorShowInvisibles,
    prefs.editorPrettyJsonXml,
    prefs.editorTabSize,
    prefs.editorHighlightRequest,
    prefs.editorHighlightResponse,
  ]);

  return (
    <>
      <Dialog open={open} onOpenChange={onOpenChange}>
        <DialogContent className="h-[86vh] max-w-5xl p-0 overflow-hidden flex flex-col">
          <div className="flex shrink-0 items-center justify-center border-b border-border bg-[var(--chrome)] px-5 py-3">
            <DialogTitle className="text-sm font-semibold">{t("settings.title")}</DialogTitle>
            <DialogDescription className="sr-only">
              Configure proxy listeners, TLS pass-through, CA certificate, request and response
              interception rules, response modification rules, browser flags, Collaborator OAST,
              network connections, side panel widgets, message editor, character sets, display
              appearance, and keyboard shortcuts.
            </DialogDescription>
          </div>

          <div className="flex flex-1 min-h-0">
            {/* Left Settings Tree */}
            <div className="flex w-64 shrink-0 flex-col border-r border-border bg-sidebar">
              <div className="flex flex-col gap-2 border-b border-border p-3">
                <div className="relative">
                  <Input
                    type="search"
                    value={query}
                    onChange={(e) => setQuery(e.target.value)}
                    placeholder={t("settings.searchPlaceholder")}
                    aria-label={t("settings.searchPlaceholder")}
                    className="pr-7 text-xs"
                  />
                  <Search className="pointer-events-none absolute right-2 top-1.5 h-3.5 w-3.5 text-muted-foreground" />
                </div>

                <div className="grid grid-cols-3 gap-1 rounded-sm bg-secondary p-0.5">
                  {(
                    [
                      { id: "All", key: "settings.all" },
                      { id: "User", key: "settings.user" },
                      { id: "Project", key: "settings.project" },
                    ] as const
                  ).map((pill) => (
                    <Button
                      key={pill.id}
                      type="button"
                      variant={filterScope === pill.id ? "default" : "ghost"}
                      size="xs"
                      onClick={() => setFilterScope(pill.id)}
                      aria-pressed={filterScope === pill.id}
                      className="h-6 rounded-xs px-1 text-xs"
                    >
                      {t(pill.key)}
                    </Button>
                  ))}
                </div>
              </div>

              <nav
                tabIndex={0}
                aria-label={t("settings.title")}
                className="flex-1 overflow-y-auto overscroll-contain p-2 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-inset focus-visible:ring-ring"
              >
                {TREE.map((g) => {
                  const qLower = query.trim().toLowerCase();
                  const gLabel = g.labelKey ? t(g.labelKey) : g.label;
                  const kids = g.children.filter((c) => {
                    const cLabel = c.labelKey ? t(c.labelKey) : c.label;
                    const scopeOk = filterScope === "All" || c.scope === filterScope;
                    const qOk =
                      !qLower ||
                      c.label.toLowerCase().includes(qLower) ||
                      cLabel.toLowerCase().includes(qLower) ||
                      g.label.toLowerCase().includes(qLower) ||
                      gLabel.toLowerCase().includes(qLower) ||
                      c.keywords.some((kw) => kw.includes(qLower));
                    return scopeOk && qOk;
                  });
                  if (kids.length === 0) return null;
                  const openGroup = expanded[g.id] ?? true;

                  return (
                    <div key={g.id} className="mb-1">
                      <Button
                        type="button"
                        variant="ghost"
                        size="sm"
                        onClick={() =>
                          setExpanded((prev) => ({ ...prev, [g.id]: !openGroup }))
                        }
                        aria-expanded={openGroup}
                        className="h-7 w-full justify-start gap-1.5 px-2 text-xs font-medium text-sidebar-foreground hover:bg-sidebar-accent/60"
                      >
                        {openGroup ? (
                          <ChevronDown className="h-3.5 w-3.5 text-muted-foreground" />
                        ) : (
                          <ChevronRight className="h-3.5 w-3.5 text-muted-foreground" />
                        )}
                        <span>{gLabel}</span>
                      </Button>

                      {openGroup && (
                        <div className="ml-4 mt-0.5 grid gap-0.5">
                          {kids.map((c) => {
                            const cLabel = c.labelKey ? t(c.labelKey) : c.label;
                            return (
                              <Button
                                key={c.id}
                                type="button"
                                variant="ghost"
                                size="sm"
                                onClick={() => setSelected(c.id)}
                                aria-current={selected === c.id ? "page" : undefined}
                                className={cn(
                                  "h-7 w-full justify-start px-2.5 text-xs",
                                  selected === c.id
                                    ? "bg-[var(--selection-bg)] text-[var(--selection-fg)] font-semibold hover:bg-[var(--selection-bg)] hover:text-[var(--selection-fg)]"
                                    : "font-normal text-muted-foreground hover:bg-sidebar-accent/60 hover:text-foreground",
                                )}
                              >
                                <span>{cLabel}</span>
                              </Button>
                            );
                          })}
                        </div>
                      )}
                    </div>
                  );
                })}
              </nav>
            </div>

            {/* Right Settings Content */}
            <div className="flex flex-1 flex-col min-w-0 bg-card">
              <div className="flex h-10 shrink-0 items-center justify-between border-b border-border px-5">
                <span className="text-xs font-medium text-foreground">{breadcrumb}</span>
                <span className="text-xs text-muted-foreground">
                  Live workspace configuration
                </span>
              </div>

              <div
                ref={contentScrollRef}
                tabIndex={0}
                role="region"
                aria-label={breadcrumb}
                className="flex-1 overflow-y-auto overscroll-contain focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-inset focus-visible:ring-ring"
              >
                {/* ==================== 1. TOOLS > PROXY ==================== */}
                {selected === "tools.proxy" && (
                  <div className="flex flex-col">
                    {/* Proxy Listeners */}
                    <RuleListSection
                      title={t("settings.proxyListeners")}
                      description={t("settings.proxyListenersDesc")}
                      topControl={
                        listenerError ? (
                          <div
                            role="alert"
                            className="flex w-full items-center justify-between gap-2 rounded-sm border border-[var(--err-border)] bg-[var(--err-bg)] px-3 py-1.5 text-xs text-[var(--err-fg)]"
                          >
                            <span className="inline-flex items-center gap-1.5">
                              <AlertCircle className="h-3.5 w-3.5 shrink-0" />
                              {listenerError}
                            </span>
                            <Button
                              variant="ghost"
                              size="icon-xs"
                              onClick={() => setListenerError(null)}
                              aria-label="Dismiss listener error"
                            >
                              <X className="h-3.5 w-3.5" />
                            </Button>
                          </div>
                        ) : undefined
                      }
                      actions={[
                        {
                          label: t("common.add"),
                          variant: "default",
                          disabled: listenerBusy,
                          onClick: handleOpenAddListener,
                        },
                        {
                          label: t("common.edit"),
                          variant: "outline",
                          disabled: listenerBusy || !selectedListener,
                          onClick: () => handleOpenEditListener(),
                        },
                        {
                          label: t("common.remove"),
                          variant: "outline",
                          disabled: listenerBusy || !selectedListener,
                          onClick: () => {
                            if (selectedListener) {
                              void handleRemoveListener(selectedListener.index);
                            }
                          },
                        },
                      ]}
                    >
                      <table className="w-full text-left text-xs">
                        <thead className="border-b border-border bg-muted/50 text-xs text-muted-foreground">
                          <tr>
                            <th className="px-2.5 py-1.5 font-medium">Running</th>
                            <th className="px-2.5 py-1.5 font-medium">Interface</th>
                            <th className="px-2.5 py-1.5 font-medium">Invisible</th>
                            <th className="px-2.5 py-1.5 font-medium">Redirect</th>
                            <th className="px-2.5 py-1.5 font-medium">Certificate</th>
                            <th className="px-2.5 py-1.5 font-medium">TLS Protocols</th>
                            <th className="px-2.5 py-1.5 font-medium">HTTP/2</th>
                          </tr>
                        </thead>
                        <tbody>
                          {listeners.length === 0 ? (
                            <tr>
                              <td
                                colSpan={7}
                                className="px-3 py-4 text-center text-xs text-muted-foreground"
                              >
                                No proxy listeners configured. Click Add to create one.
                              </td>
                            </tr>
                          ) : (
                            listeners.map((l, idx) => {
                              const isSelected = selectedListenerIdx === l.index;
                              return (
                                <tr
                                  key={l.id ?? l.index}
                                  tabIndex={0}
                                  aria-selected={isSelected}
                                  onClick={() => setSelectedListenerIdx(l.index)}
                                  onDoubleClick={() => handleOpenEditListener(l)}
                                  onKeyDown={(e) =>
                                    handleTableRowKeyDown(e, idx, listeners.length, (nextIdx) => {
                                      const nextListener = listeners[nextIdx];
                                      if (nextListener) setSelectedListenerIdx(nextListener.index);
                                    })
                                  }
                                  className={cn(
                                    "border-b border-border/60 last:border-b-0 cursor-pointer transition-colors focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-inset focus-visible:ring-ring",
                                    isSelected ? "bg-[var(--selection-bg)]" : "hover:bg-accent/30",
                                  )}
                                >
                                  <td
                                    className="px-2.5 py-2 whitespace-nowrap"
                                    onClick={(e) => e.stopPropagation()}
                                  >
                                    <Switch
                                      checked={l.running}
                                      disabled={listenerBusy}
                                      aria-label={`Toggle listener ${l.interfaceLabel}`}
                                      onCheckedChange={(checked) =>
                                        void handleToggleListener(l.index, checked)
                                      }
                                    />
                                  </td>
                                  <td className="px-2.5 py-2 font-mono tabular-nums text-foreground whitespace-nowrap">
                                    {l.interfaceLabel}
                                  </td>
                                  <td className="px-2.5 py-2 whitespace-nowrap">
                                    {l.invisible ? (
                                      <Badge variant="secondary" className="text-xs">
                                        Yes
                                      </Badge>
                                    ) : (
                                      <span className="text-muted-foreground">No</span>
                                    )}
                                  </td>
                                  <td className="px-2.5 py-2 font-mono text-xs text-muted-foreground whitespace-nowrap">
                                    {formatListenerRedirect(l)}
                                  </td>
                                  <td className="px-2.5 py-2 text-foreground whitespace-nowrap">
                                    {formatListenerCert(l)}
                                  </td>
                                  <td className="px-2.5 py-2 text-muted-foreground whitespace-nowrap">
                                    {formatListenerTls(l)}
                                  </td>
                                  <td className="px-2.5 py-2 whitespace-nowrap">
                                    <div className="inline-flex items-center gap-1.5">
                                      <Badge
                                        variant={l.http2 ? "secondary" : "outline"}
                                        className="text-xs"
                                      >
                                        {l.http2 ? "HTTP/2" : "HTTP/1.1"}
                                      </Badge>
                                      <Button
                                        type="button"
                                        variant="ghost"
                                        size="icon-xs"
                                        disabled={listenerBusy}
                                        onClick={(e) => {
                                          e.stopPropagation();
                                          handleOpenEditListener(l);
                                        }}
                                        aria-label={`Edit listener ${l.interfaceLabel}`}
                                        title="Edit listener"
                                      >
                                        <Pencil className="h-3 w-3" />
                                      </Button>
                                    </div>
                                  </td>
                                </tr>
                              );
                            })
                          )}
                        </tbody>
                      </table>
                    </RuleListSection>

                    {/* CA Certificate Actions Bar & Card */}
                    <section className="flex flex-col gap-2.5 border-b border-border px-5 py-4">
                      <div className="flex items-center gap-1.5">
                        <ShieldCheck className="h-3.5 w-3.5 text-muted-foreground shrink-0" />
                        <h2 className="text-xs font-semibold text-foreground">
                          {t("settings.caCertTitle")}
                        </h2>
                      </div>
                      <p className="text-xs text-muted-foreground max-w-[78ch]">
                        {t("settings.caCertDesc")}
                      </p>
                      <div className="flex flex-col divide-y divide-border rounded-md border border-border bg-background/50">
                        <div className="flex flex-col gap-1 px-3.5 py-3">
                          <span className="text-xs font-medium text-muted-foreground">
                            CA SPKI Fingerprint
                          </span>
                          <code className="break-all font-mono text-xs text-foreground">
                            {proxyStatus.caFingerprint || "Unavailable"}
                          </code>
                        </div>
                        <div className="flex flex-col gap-2.5 px-3.5 py-3">
                          <div
                            role="status"
                            aria-live="polite"
                            className={caStatusMsg ? undefined : "sr-only"}
                          >
                            {caStatusMsg && (
                              <div className="inline-flex items-center gap-1.5 rounded-sm border border-[var(--ok-border)] bg-[var(--ok-bg)] px-3 py-1.5 text-xs font-medium text-[var(--ok-fg)]">
                                <Check className="h-3.5 w-3.5 shrink-0" />
                                <span>{caStatusMsg}</span>
                              </div>
                            )}
                          </div>
                          {caError && (
                            <div
                              role="alert"
                              className="flex items-center gap-1.5 text-xs text-[var(--err-fg)]"
                            >
                              <AlertCircle className="h-3.5 w-3.5 shrink-0" />
                              <span>{caError}</span>
                            </div>
                          )}
                          <div className="flex flex-wrap items-center gap-2">
                            <Button
                              type="button"
                              variant="default"
                              size="sm"
                              onClick={() => void handleOpenCaModal()}
                            >
                              <Download className="h-3.5 w-3.5" /> {t("settings.caImportExport")}
                            </Button>
                            <Button
                              type="button"
                              variant="outline"
                              size="sm"
                              disabled={caRegenerating}
                              onClick={() => void handleRegenerateCa()}
                            >
                              <RefreshCw
                                className={cn("h-3.5 w-3.5", caRegenerating && "animate-spin")}
                              />
                              {caRegenerating
                                ? t("settings.caRegenerating")
                                : t("settings.caRegenerate")}
                            </Button>
                            <Button
                              type="button"
                              variant="outline"
                              size="sm"
                              onClick={() => void handleCopyCaPem()}
                            >
                              {caCopied ? (
                                <>
                                  <Check className="h-3.5 w-3.5 text-[var(--ok-fg)]" /> {t("settings.caCopiedPem")}
                                </>
                              ) : (
                                <>
                                  <Copy className="h-3.5 w-3.5" /> {t("settings.caCopyPem")}
                                </>
                              )}
                            </Button>
                          </div>
                        </div>
                      </div>
                    </section>

                    {/* TLS Pass-through */}
                    <RuleListSection
                      title={t("settings.tlsPassthrough")}
                      description={t("settings.tlsPtDesc")}
                      topControl={
                        <div className="w-full divide-y divide-border border-y border-border/60 py-2.5">
                          <SwitchRow
                            label={t("settings.tlsPtAutoAdd")}
                            description={t("settings.tlsPtAutoAddDesc")}
                            checked={tlsPassthrough.autoAdd}
                            disabled={tlsPtBusy}
                            onCheckedChange={(checked) =>
                              void persistTlsPassthrough(tlsPassthrough.rules, checked)
                            }
                          />
                        </div>
                      }
                      actions={[
                        {
                          label: addingTlsPt ? t("common.cancel") : t("common.add"),
                          variant: addingTlsPt ? "outline" : "default",
                          disabled: tlsPtBusy,
                          onClick: () => setAddingTlsPt((v) => !v),
                        },
                        {
                          label: t("common.remove"),
                          variant: "outline",
                          disabled:
                            tlsPtBusy ||
                            !selectedTlsPtId ||
                            !tlsPassthrough.rules.some((r) => r.id === selectedTlsPtId),
                          onClick: () => {
                            if (selectedTlsPtId) {
                              void handleRemoveTlsPassthrough(selectedTlsPtId);
                            }
                          },
                        },
                      ]}
                    >
                      <table className="w-full text-left text-xs">
                        <thead className="border-b border-border bg-muted/50 text-xs text-muted-foreground">
                          <tr>
                            <th className="w-24 px-3 py-1.5 font-medium">Enabled</th>
                            <th className="px-3 py-1.5 font-medium">Host / IP range</th>
                            <th className="w-28 px-3 py-1.5 font-medium">Port</th>
                            <th className="w-12 px-3 py-1.5 text-right font-medium">Actions</th>
                          </tr>
                        </thead>
                        <tbody>
                          {tlsPassthrough.rules.length === 0 ? (
                            <tr>
                              <td
                                colSpan={4}
                                className="px-3 py-4 text-center text-xs text-muted-foreground"
                              >
                                No TLS pass-through hosts configured. Click Add to bypass MITM
                                for a host or IP range.
                              </td>
                            </tr>
                          ) : (
                            tlsPassthrough.rules.map((rule, idx) => {
                              const isSelected = selectedTlsPtId === rule.id;
                              return (
                                <tr
                                  key={rule.id}
                                  tabIndex={0}
                                  aria-selected={isSelected}
                                  onClick={() => setSelectedTlsPtId(rule.id)}
                                  onKeyDown={(e) =>
                                    handleTableRowKeyDown(
                                      e,
                                      idx,
                                      tlsPassthrough.rules.length,
                                      (nextIdx) =>
                                        setSelectedTlsPtId(tlsPassthrough.rules[nextIdx]?.id ?? null),
                                    )
                                  }
                                  className={cn(
                                    "border-b border-border/60 last:border-b-0 cursor-pointer transition-colors focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-inset focus-visible:ring-ring",
                                    isSelected ? "bg-[var(--selection-bg)]" : "hover:bg-accent/30",
                                  )}
                                >
                                  <td
                                    className="px-3 py-2"
                                    onClick={(e) => e.stopPropagation()}
                                  >
                                    <Switch
                                      checked={rule.enabled}
                                      disabled={tlsPtBusy}
                                      aria-label={`Enable TLS pass-through for ${rule.host}`}
                                      onCheckedChange={(checked) =>
                                        void handleToggleTlsPassthroughRule(rule.id, checked)
                                      }
                                    />
                                  </td>
                                  <td className="px-3 py-2 font-mono text-xs text-foreground">
                                    {rule.host}
                                  </td>
                                  <td className="px-3 py-2 font-mono text-xs tabular-nums text-muted-foreground">
                                    {rule.port || "Any"}
                                  </td>
                                  <td
                                    className="px-3 py-2 text-right"
                                    onClick={(e) => e.stopPropagation()}
                                  >
                                    <Button
                                      type="button"
                                      variant="ghost"
                                      size="icon-xs"
                                      disabled={tlsPtBusy}
                                      onClick={() => void handleRemoveTlsPassthrough(rule.id)}
                                      aria-label={`Remove TLS pass-through ${rule.host}`}
                                      title="Remove"
                                    >
                                      <Trash2 className="h-3.5 w-3.5" />
                                    </Button>
                                  </td>
                                </tr>
                              );
                            })
                          )}
                        </tbody>
                      </table>

                      {addingTlsPt && (
                        <form
                          onSubmit={(e) => void handleAddTlsPassthrough(e)}
                          className="grid grid-cols-1 gap-2.5 border-t border-border bg-secondary/40 p-3 sm:grid-cols-12 sm:items-end"
                        >
                          <div className="flex flex-col gap-1 sm:col-span-5">
                            <label
                              htmlFor="tls-pt-host"
                              className="text-xs font-medium text-muted-foreground"
                            >
                              Host / IP range
                            </label>
                            <Input
                              id="tls-pt-host"
                              value={tlsPtHost}
                              onChange={(e) => setTlsPtHost(e.target.value)}
                              placeholder="e.g. *.apple.com or 10.0.0.1"
                              className="font-mono text-xs"
                              required
                            />
                          </div>
                          <div className="flex flex-col gap-1 sm:col-span-2">
                            <label
                              htmlFor="tls-pt-port"
                              className="text-xs font-medium text-muted-foreground"
                            >
                              Port
                            </label>
                            <Input
                              id="tls-pt-port"
                              value={tlsPtPort}
                              onChange={(e) => setTlsPtPort(e.target.value)}
                              placeholder="443"
                              className="font-mono tabular-nums text-xs"
                            />
                          </div>
                          <div className="flex flex-col gap-1 sm:col-span-5">
                            <label
                              htmlFor="tls-pt-comment"
                              className="text-xs font-medium text-muted-foreground"
                            >
                              Comment (optional)
                            </label>
                            <Input
                              id="tls-pt-comment"
                              value={tlsPtComment}
                              onChange={(e) => setTlsPtComment(e.target.value)}
                              placeholder="Pinned client endpoint"
                              className="text-xs"
                            />
                          </div>
                          <div className="flex items-center justify-end gap-1.5 sm:col-span-12">
                            <Button
                              type="button"
                              variant="outline"
                              size="sm"
                              onClick={() => setAddingTlsPt(false)}
                            >
                              Cancel
                            </Button>
                            <Button
                              type="submit"
                              variant="default"
                              size="sm"
                              disabled={tlsPtBusy || !tlsPtHost.trim()}
                            >
                              <Plus className="h-3.5 w-3.5" /> Add entry
                            </Button>
                          </div>
                        </form>
                      )}
                    </RuleListSection>

                    {/* Request interception rules */}
                    <RuleListSection
                      title="Request interception rules"
                      description="Control which requests pause in the Intercept tab for manual editing before forwarding."
                      topControl={
                        <div className="flex w-full flex-col gap-4 rounded-md border border-border bg-background/50 p-3.5">
                          <SwitchRow
                            label="Intercept requests based on rules"
                            checked={proxyOptions.interceptRequests}
                            onCheckedChange={(checked) =>
                              void updateProxyOption("interceptRequests", checked)
                            }
                          />
                          <SwitchRow
                            label="Automatically update Content-Length on edited requests"
                            checked={proxyOptions.updateContentLengthRequests}
                            onCheckedChange={(checked) =>
                              void updateProxyOption("updateContentLengthRequests", checked)
                            }
                          />
                          <SwitchRow
                            label="Automatically fix missing or superfluous new lines at end of request"
                            checked={proxyOptions.fixRequestNewlines}
                            onCheckedChange={(checked) =>
                              void updateProxyOption("fixRequestNewlines", checked)
                            }
                          />
                        </div>
                      }
                      actions={[
                        {
                          label: addingRule ? "Cancel" : "Add",
                          variant: addingRule ? "outline" : "default",
                          onClick: () => setAddingRule((v) => !v),
                        },
                        {
                          label: "Remove",
                          variant: "outline",
                          disabled: selectedRuleIndex < 0,
                          onClick: () => void handleRemoveRule(),
                        },
                        {
                          label: "Up",
                          variant: "outline",
                          disabled: selectedRuleIndex <= 0,
                          onClick: () => void handleMoveRule(-1),
                        },
                        {
                          label: "Down",
                          variant: "outline",
                          disabled:
                            selectedRuleIndex < 0 || selectedRuleIndex >= proxyRules.length - 1,
                          onClick: () => void handleMoveRule(1),
                        },
                      ]}
                    >
                      <table className="w-full text-left text-xs">
                        <thead className="border-b border-border bg-muted/50 text-xs text-muted-foreground">
                          <tr>
                            <th className="px-3 py-1.5 font-medium">Enabled</th>
                            <th className="px-3 py-1.5 font-medium">Operator</th>
                            <th className="px-3 py-1.5 font-medium">Match item</th>
                            <th className="px-3 py-1.5 font-medium">Relationship</th>
                            <th className="px-3 py-1.5 font-medium">Condition</th>
                          </tr>
                        </thead>
                        <tbody>
                          {proxyRules.length === 0 ? (
                            <tr>
                              <td
                                colSpan={5}
                                className="px-3 py-4 text-center text-xs text-muted-foreground"
                              >
                                No request interception rules configured. Click Add to create a
                                rule.
                              </td>
                            </tr>
                          ) : (
                            proxyRules.map((rule, idx) => {
                              const isSelected = selectedRuleId === rule.id;
                              return (
                                <tr
                                  key={rule.id}
                                  tabIndex={0}
                                  aria-selected={isSelected}
                                  onClick={() => setSelectedRuleId(rule.id)}
                                  onKeyDown={(e) =>
                                    handleTableRowKeyDown(e, idx, proxyRules.length, (nextIdx) =>
                                      setSelectedRuleId(proxyRules[nextIdx]?.id ?? null),
                                    )
                                  }
                                  className={cn(
                                    "border-b border-border/60 last:border-b-0 cursor-pointer transition-colors focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-inset focus-visible:ring-ring",
                                    isSelected ? "bg-[var(--selection-bg)]" : "hover:bg-accent/30",
                                  )}
                                >
                                  <td
                                    className="px-3 py-2"
                                    onClick={(e) => e.stopPropagation()}
                                  >
                                    <Switch
                                      checked={rule.enabled}
                                      aria-label={`Enable request rule ${rule.matchItem} ${rule.relationship}`}
                                      onCheckedChange={(checked) =>
                                        void handleToggleRule(rule.id, checked)
                                      }
                                    />
                                  </td>
                                  <td className="px-3 py-2 font-mono text-xs text-muted-foreground">
                                    {idx === 0 ? "first" : rule.booleanOp}
                                  </td>
                                  <td className="px-3 py-2 text-foreground">{rule.matchItem}</td>
                                  <td className="px-3 py-2 text-foreground">
                                    {rule.relationship}
                                  </td>
                                  <td className="px-3 py-2 font-mono text-xs text-foreground break-all">
                                    {rule.condition || "(none)"}
                                  </td>
                                </tr>
                              );
                            })
                          )}
                        </tbody>
                      </table>

                      {addingRule && (
                        <form
                          onSubmit={(e) => void handleAddRule(e)}
                          className="grid grid-cols-1 gap-2.5 border-t border-border bg-secondary/40 p-3 sm:grid-cols-12 sm:items-end"
                        >
                          <div className="flex flex-col gap-1 sm:col-span-2">
                            <label
                              htmlFor="rule-op"
                              className="text-xs font-medium text-muted-foreground"
                            >
                              Operator
                            </label>
                            <Select
                              value={ruleOp}
                              onValueChange={(v) => setRuleOp(v as "and" | "or")}
                            >
                              <SelectTrigger id="rule-op">
                                <SelectValue />
                              </SelectTrigger>
                              <SelectContent>
                                <SelectItem value="and">and</SelectItem>
                                <SelectItem value="or">or</SelectItem>
                              </SelectContent>
                            </Select>
                          </div>

                          <div className="flex flex-col gap-1 sm:col-span-3">
                            <label
                              htmlFor="rule-item"
                              className="text-xs font-medium text-muted-foreground"
                            >
                              Match item
                            </label>
                            <Select value={ruleItem} onValueChange={setRuleItem}>
                              <SelectTrigger id="rule-item">
                                <SelectValue />
                              </SelectTrigger>
                              <SelectContent>
                                {REQUEST_MATCH_ITEMS.map((item) => (
                                  <SelectItem key={item} value={item}>
                                    {item}
                                  </SelectItem>
                                ))}
                              </SelectContent>
                            </Select>
                          </div>

                          <div className="flex flex-col gap-1 sm:col-span-3">
                            <label
                              htmlFor="rule-rel"
                              className="text-xs font-medium text-muted-foreground"
                            >
                              Relationship
                            </label>
                            <Select value={ruleRel} onValueChange={setRuleRel}>
                              <SelectTrigger id="rule-rel">
                                <SelectValue />
                              </SelectTrigger>
                              <SelectContent>
                                {ruleRelationships.map((rel) => (
                                  <SelectItem key={rel} value={rel}>
                                    {rel}
                                  </SelectItem>
                                ))}
                              </SelectContent>
                            </Select>
                          </div>

                          <div className="flex flex-col gap-1 sm:col-span-4">
                            <label
                              htmlFor="rule-cond"
                              className="text-xs font-medium text-muted-foreground"
                            >
                              Condition
                            </label>
                            <Input
                              id="rule-cond"
                              value={ruleCond}
                              disabled={!ruleNeedsCondition}
                              onChange={(e) => setRuleCond(e.target.value)}
                              placeholder={
                                ruleNeedsCondition ? "Regex or pattern" : "(not required)"
                              }
                              className="font-mono text-xs"
                            />
                          </div>

                          <div className="flex items-center justify-end gap-1.5 sm:col-span-12">
                            <Button
                              type="button"
                              variant="outline"
                              size="sm"
                              onClick={() => setAddingRule(false)}
                            >
                              Cancel
                            </Button>
                            <Button type="submit" variant="default" size="sm">
                              <Plus className="h-3.5 w-3.5" /> Add rule
                            </Button>
                          </div>
                        </form>
                      )}
                    </RuleListSection>

                    {/* Response interception rules */}
                    <RuleListSection
                      title="Response interception rules"
                      description="Control which HTTP responses pause in the Intercept tab before being delivered to the browser."
                      topControl={
                        <div className="flex w-full flex-col gap-4 rounded-md border border-border bg-background/50 p-3.5">
                          <SwitchRow
                            label="Intercept responses based on rules"
                            checked={proxyOptions.interceptResponses}
                            onCheckedChange={(checked) =>
                              void updateProxyOption("interceptResponses", checked)
                            }
                          />
                          <SwitchRow
                            label="Automatically update Content-Length when response is edited"
                            checked={proxyOptions.updateContentLengthResponses}
                            onCheckedChange={(checked) =>
                              void updateProxyOption("updateContentLengthResponses", checked)
                            }
                          />
                        </div>
                      }
                      actions={[
                        {
                          label: addingRespRule ? "Cancel" : "Add",
                          variant: addingRespRule ? "outline" : "default",
                          onClick: () => setAddingRespRule((v) => !v),
                        },
                        {
                          label: "Remove",
                          variant: "outline",
                          disabled: selectedRespRuleIndex < 0,
                          onClick: () => void handleRemoveRespRule(),
                        },
                        {
                          label: "Up",
                          variant: "outline",
                          disabled: selectedRespRuleIndex <= 0,
                          onClick: () => void handleMoveRespRule(-1),
                        },
                        {
                          label: "Down",
                          variant: "outline",
                          disabled:
                            selectedRespRuleIndex < 0 ||
                            selectedRespRuleIndex >= responseRules.length - 1,
                          onClick: () => void handleMoveRespRule(1),
                        },
                      ]}
                    >
                      <table className="w-full text-left text-xs">
                        <thead className="border-b border-border bg-muted/50 text-xs text-muted-foreground">
                          <tr>
                            <th className="px-3 py-1.5 font-medium">Enabled</th>
                            <th className="px-3 py-1.5 font-medium">Operator</th>
                            <th className="px-3 py-1.5 font-medium">Match item</th>
                            <th className="px-3 py-1.5 font-medium">Relationship</th>
                            <th className="px-3 py-1.5 font-medium">Condition</th>
                          </tr>
                        </thead>
                        <tbody>
                          {responseRules.length === 0 ? (
                            <tr>
                              <td
                                colSpan={5}
                                className="px-3 py-4 text-center text-xs text-muted-foreground"
                              >
                                No response interception rules configured. Click Add to create a
                                rule.
                              </td>
                            </tr>
                          ) : (
                            responseRules.map((rule, idx) => {
                              const isSelected = selectedRespRuleId === rule.id;
                              return (
                                <tr
                                  key={rule.id}
                                  tabIndex={0}
                                  aria-selected={isSelected}
                                  onClick={() => setSelectedRespRuleId(rule.id)}
                                  onKeyDown={(e) =>
                                    handleTableRowKeyDown(e, idx, responseRules.length, (nextIdx) =>
                                      setSelectedRespRuleId(responseRules[nextIdx]?.id ?? null),
                                    )
                                  }
                                  className={cn(
                                    "border-b border-border/60 last:border-b-0 cursor-pointer transition-colors focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-inset focus-visible:ring-ring",
                                    isSelected ? "bg-[var(--selection-bg)]" : "hover:bg-accent/30",
                                  )}
                                >
                                  <td
                                    className="px-3 py-2"
                                    onClick={(e) => e.stopPropagation()}
                                  >
                                    <Switch
                                      checked={rule.enabled}
                                      aria-label={`Enable response rule ${rule.matchItem} ${rule.relationship}`}
                                      onCheckedChange={(checked) =>
                                        void handleToggleRespRule(rule.id, checked)
                                      }
                                    />
                                  </td>
                                  <td className="px-3 py-2 font-mono text-xs text-muted-foreground">
                                    {idx === 0 ? "first" : rule.booleanOp}
                                  </td>
                                  <td className="px-3 py-2 text-foreground">{rule.matchItem}</td>
                                  <td className="px-3 py-2 text-foreground">
                                    {rule.relationship}
                                  </td>
                                  <td className="px-3 py-2 font-mono text-xs text-foreground break-all">
                                    {rule.condition || "(none)"}
                                  </td>
                                </tr>
                              );
                            })
                          )}
                        </tbody>
                      </table>

                      {addingRespRule && (
                        <form
                          onSubmit={(e) => void handleAddRespRule(e)}
                          className="grid grid-cols-1 gap-2.5 border-t border-border bg-secondary/40 p-3 sm:grid-cols-12 sm:items-end"
                        >
                          <div className="flex flex-col gap-1 sm:col-span-2">
                            <label
                              htmlFor="resp-rule-op"
                              className="text-xs font-medium text-muted-foreground"
                            >
                              Operator
                            </label>
                            <Select
                              value={respRuleOp}
                              onValueChange={(v) => setRespRuleOp(v as "and" | "or")}
                            >
                              <SelectTrigger id="resp-rule-op">
                                <SelectValue />
                              </SelectTrigger>
                              <SelectContent>
                                <SelectItem value="and">and</SelectItem>
                                <SelectItem value="or">or</SelectItem>
                              </SelectContent>
                            </Select>
                          </div>

                          <div className="flex flex-col gap-1 sm:col-span-3">
                            <label
                              htmlFor="resp-rule-item"
                              className="text-xs font-medium text-muted-foreground"
                            >
                              Match item
                            </label>
                            <Select value={respRuleItem} onValueChange={setRespRuleItem}>
                              <SelectTrigger id="resp-rule-item">
                                <SelectValue />
                              </SelectTrigger>
                              <SelectContent>
                                {RESPONSE_MATCH_ITEMS.map((item) => (
                                  <SelectItem key={item} value={item}>
                                    {item}
                                  </SelectItem>
                                ))}
                              </SelectContent>
                            </Select>
                          </div>

                          <div className="flex flex-col gap-1 sm:col-span-3">
                            <label
                              htmlFor="resp-rule-rel"
                              className="text-xs font-medium text-muted-foreground"
                            >
                              Relationship
                            </label>
                            <Select value={respRuleRel} onValueChange={setRespRuleRel}>
                              <SelectTrigger id="resp-rule-rel">
                                <SelectValue />
                              </SelectTrigger>
                              <SelectContent>
                                {respRuleRelationships.map((rel) => (
                                  <SelectItem key={rel} value={rel}>
                                    {rel}
                                  </SelectItem>
                                ))}
                              </SelectContent>
                            </Select>
                          </div>

                          <div className="flex flex-col gap-1 sm:col-span-4">
                            <label
                              htmlFor="resp-rule-cond"
                              className="text-xs font-medium text-muted-foreground"
                            >
                              Condition
                            </label>
                            <Input
                              id="resp-rule-cond"
                              value={respRuleCond}
                              disabled={!respRuleNeedsCondition}
                              onChange={(e) => setRespRuleCond(e.target.value)}
                              placeholder={
                                respRuleNeedsCondition
                                  ? "e.g. text/html|application/json"
                                  : "(not required)"
                              }
                              className="font-mono text-xs"
                            />
                          </div>

                          <div className="flex items-center justify-end gap-1.5 sm:col-span-12">
                            <Button
                              type="button"
                              variant="outline"
                              size="sm"
                              onClick={() => setAddingRespRule(false)}
                            >
                              Cancel
                            </Button>
                            <Button type="submit" variant="default" size="sm">
                              <Plus className="h-3.5 w-3.5" /> Add rule
                            </Button>
                          </div>
                        </form>
                      )}
                    </RuleListSection>

                    {/* Response modification rules */}
                    <section className="flex flex-col gap-3 border-b border-border px-5 py-4">
                      <div>
                        <h2 className="text-xs font-semibold text-foreground">
                          Response modification rules
                        </h2>
                        <p className="mt-0.5 text-xs text-muted-foreground">
                          Automatically rewrite proxied HTML responses, client-side controls, and
                          security headers to aid manual testing.
                        </p>
                      </div>
                      <div className="flex flex-col gap-4 rounded-md border border-border bg-background/50 p-4">
                        {RESPONSE_MOD_RULES.map((item) => (
                          <SwitchRow
                            key={item.key}
                            label={item.label}
                            description={item.description}
                            checked={Boolean(proxyOptions[item.key])}
                            onCheckedChange={(checked) =>
                              void updateProxyOption(item.key, checked)
                            }
                          />
                        ))}
                      </div>
                    </section>

                    {/* Miscellaneous */}
                    <section className="flex flex-col gap-3 px-5 py-4">
                      <div>
                        <h2 className="text-xs font-semibold text-foreground">Miscellaneous</h2>
                        <p className="mt-0.5 text-xs text-muted-foreground">
                          Low-level protocol, compression, header stripping, and Proxy history
                          logging controls applied by the proxy server.
                        </p>
                      </div>
                      <div className="flex flex-col gap-4 rounded-md border border-border bg-background/50 p-4">
                        {MISC_PROXY_FLAGS.map((item) => {
                          const rawValue = Boolean(proxyOptions[item.key]);
                          const displayChecked = item.invert ? !rawValue : rawValue;
                          return (
                            <SwitchRow
                              key={item.key}
                              label={item.label}
                              description={item.description}
                              checked={displayChecked}
                              onCheckedChange={(checked) =>
                                void updateProxyOption(
                                  item.key,
                                  item.invert ? !checked : checked,
                                )
                              }
                            />
                          );
                        })}
                      </div>
                    </section>
                  </div>
                )}

                {/* ==================== 2. TOOLS > BROWSER ==================== */}
                {selected === "tools.browser" && (
                  <div className="flex flex-col gap-5 p-5">
                    <div className="flex flex-col gap-3">
                      <div>
                        <h2 className="text-xs font-semibold text-foreground">
                          {t("settings.browserTitle")}
                        </h2>
                        <p className="mt-1 text-xs text-muted-foreground">
                          {t("settings.browserDesc", { address: proxyStatus.address })}
                        </p>
                      </div>
                      <div className="flex flex-col gap-4 rounded-md border border-border bg-background/50 p-4">
                        <SwitchRow
                          label={t("settings.browserStealthMode")}
                          description={t("settings.browserStealthModeDesc")}
                          checked={browserStealthMode}
                          onCheckedChange={(checked) =>
                            void saveBrowserSetting("browser.stealthMode", checked)
                          }
                        />
                        <SwitchRow
                          label={t("settings.browserGuestMode")}
                          description={t("settings.browserGuestModeDesc")}
                          checked={browserGuestMode}
                          onCheckedChange={(checked) =>
                            void saveBrowserSetting("browser.guestMode", checked)
                          }
                        />
                        <SwitchRow
                          label={t("settings.browserCdpEnabled")}
                          description={t("settings.browserCdpEnabledDesc")}
                          checked={browserCdpEnabled}
                          onCheckedChange={(checked) =>
                            void saveBrowserSetting("browser.cdpEnabled", checked)
                          }
                        />
                        <SwitchRow
                          label={t("settings.browserStoreData")}
                          description={
                            browserGuestMode
                              ? t("settings.browserStoreDataGuestNote")
                              : undefined
                          }
                          checked={browserGuestMode ? false : browserStoreData}
                          disabled={browserGuestMode}
                          onCheckedChange={(checked) =>
                            void saveBrowserSetting("browser.storeData", checked)
                          }
                        />
                        <SwitchRow
                          label={t("settings.browserRelaxSecurity")}
                          description={t("settings.browserRelaxSecurityDesc")}
                          checked={browserRelaxSecurity}
                          onCheckedChange={(checked) =>
                            void saveBrowserSetting("browser.relaxSecurity", checked)
                          }
                        />
                        <SwitchRow
                          label={t("settings.browserNoSandbox")}
                          checked={browserNoSandbox}
                          onCheckedChange={(checked) =>
                            void saveBrowserSetting("browser.noSandbox", checked)
                          }
                        />
                        <div className="flex flex-wrap items-center justify-between gap-2 border-t border-border pt-3">
                          <span className="font-mono text-xs text-muted-foreground">
                            CA SPKI: {proxyStatus.caFingerprint.slice(0, 36)}
                          </span>
                          <Button variant="default" size="sm" onClick={onLaunchBrowser}>
                            {t("shell.openBrowser")}
                          </Button>
                        </div>
                      </div>
                    </div>

                    {/* Browser Engine & ungoogled-chromium selector */}
                    <section className="flex flex-col gap-3 border-t border-border pt-5">
                      <div className="flex flex-wrap items-start justify-between gap-2">
                        <div className="flex flex-col gap-1">
                          <div className="flex flex-wrap items-center gap-2">
                            <Globe className="h-3.5 w-3.5 text-muted-foreground shrink-0" />
                            <h2 className="text-xs font-semibold text-foreground">
                              {t("settings.browserEngineTitle")}
                            </h2>
                            {browserEngineInfo && (
                              <Badge
                                variant={browserEngineInfo.activeDegoogled ? "success" : "secondary"}
                              >
                                {browserEngineInfo.activeDegoogled
                                  ? t("settings.browserEngineDegoogledBadge")
                                  : t("settings.browserEngineStandardBadge")}
                              </Badge>
                            )}
                          </div>
                          <p className="text-xs text-muted-foreground max-w-[78ch]">
                            {t("settings.browserEngineDesc")}
                          </p>
                        </div>
                        <Button
                          type="button"
                          variant="outline"
                          size="xs"
                          onClick={() => void refreshBrowserEngineInfo()}
                        >
                          <RefreshCw className="h-3 w-3" />
                          <span>{t("common.refresh")}</span>
                        </Button>
                      </div>

                      <div
                        role="status"
                        aria-live="polite"
                        className={browserEngineMsg ? undefined : "sr-only"}
                      >
                        {browserEngineMsg && (
                          <div className="inline-flex items-center gap-1.5 rounded-sm border border-[var(--ok-border)] bg-[var(--ok-bg)] px-3 py-1.5 text-xs font-medium text-[var(--ok-fg)]">
                            <Check className="h-3.5 w-3.5 shrink-0" />
                            <span>{browserEngineMsg}</span>
                          </div>
                        )}
                      </div>

                      <div className="flex flex-col gap-3 rounded-md border border-border bg-background/50 p-4">
                        {browserEngineInfo && (
                          <div className="flex flex-col gap-1">
                            <span className="text-xs font-medium text-foreground">
                              {t("settings.browserEngineActive")}: {browserEngineInfo.activeLabel}
                            </span>
                            <span className="break-all font-mono text-xs text-muted-foreground">
                              {browserEngineInfo.activePath ?? "Not detected"}
                            </span>
                            {browserEngineInfo.configuredPath &&
                              !browserEngineInfo.configuredValid && (
                                <span role="alert" className="text-xs text-[var(--warn-fg)]">
                                  {t("settings.browserEngineInvalidPath")}
                                </span>
                              )}
                          </div>
                        )}

                        {browserEngineInfo && browserEngineInfo.detected.length > 0 && (
                          <div className="flex flex-wrap gap-1.5">
                            <Button
                              type="button"
                              size="xs"
                              variant={!browserEngineInfo.configuredPath ? "default" : "outline"}
                              onClick={() => void saveBrowserBinaryPath("")}
                            >
                              {t("settings.browserEngineAuto")}
                            </Button>
                            {browserEngineInfo.detected.map((b) => (
                              <Button
                                key={b.path}
                                type="button"
                                size="xs"
                                variant={
                                  browserEngineInfo.configuredPath === b.path
                                    ? "default"
                                    : "outline"
                                }
                                onClick={() => void saveBrowserBinaryPath(b.path)}
                                title={b.path}
                              >
                                <span>{b.label}</span>
                                {b.degoogled && (
                                  <span className="ml-1 opacity-80">
                                    ({t("settings.browserEngineDegoogledBadge")})
                                  </span>
                                )}
                              </Button>
                            ))}
                          </div>
                        )}

                        <div className="flex items-center gap-2 border-t border-border pt-3">
                          <Input
                            id="browser-binary-path"
                            type="text"
                            value={browserBinaryPathDraft}
                            onChange={(e) => setBrowserBinaryPathDraft(e.target.value)}
                            onKeyDown={(e) => {
                              if (e.key === "Enter") {
                                void saveBrowserBinaryPath(browserBinaryPathDraft);
                              }
                            }}
                            placeholder={t("settings.browserEngineCustomPlaceholder")}
                            aria-label={t("settings.browserEngineTitle")}
                            className="h-7 flex-1 font-mono text-xs"
                          />
                          <Button
                            type="button"
                            variant="outline"
                            size="sm"
                            onClick={() => void saveBrowserBinaryPath(browserBinaryPathDraft)}
                          >
                            {t("common.save")}
                          </Button>
                        </div>

                        {browserEngineInfo && !browserEngineInfo.activeDegoogled && (
                          <div className="flex flex-wrap items-center justify-between gap-2 rounded-sm border border-border bg-card px-3 py-2 text-xs">
                            <div className="flex flex-wrap items-center gap-2 min-w-0">
                              <span className="text-muted-foreground">
                                {t("settings.browserEngineInstallHint")}
                              </span>
                              <code className="break-all font-mono text-foreground">
                                {browserEngineInfo.ungoogledInstallHint}
                              </code>
                            </div>
                            <Button
                              type="button"
                              variant="ghost"
                              size="xs"
                              onClick={() => {
                                void navigator.clipboard
                                  ?.writeText(browserEngineInfo.ungoogledInstallHint)
                                  .then(() => {
                                    setBrowserEngineMsg(t("common.copied"));
                                    window.setTimeout(() => setBrowserEngineMsg(null), 1800);
                                  });
                              }}
                            >
                              <Copy className="h-3 w-3" />
                              <span>{t("common.copy")}</span>
                            </Button>
                          </div>
                        )}
                      </div>
                    </section>

                    {/* Chromium & External Browser Background Noise Suppression */}
                    <section className="flex flex-col gap-3 border-t border-border pt-5">
                      <div className="flex flex-wrap items-start justify-between gap-2">
                        <div className="flex flex-col gap-1">
                          <div className="flex flex-wrap items-center gap-2">
                            <ShieldCheck className="h-3.5 w-3.5 text-muted-foreground shrink-0" />
                            <h2 className="text-xs font-semibold text-foreground">
                              {t("settings.browserNoiseTitle")}
                            </h2>
                            <Badge variant="secondary" className="tabular-nums">
                              {t("settings.browserNoisePatternsCount", {
                                count: browserNoise.hosts.length,
                              })}
                            </Badge>
                            <Badge variant="outline" className="tabular-nums">
                              {t("settings.browserNoiseSuppressed", {
                                count: browserNoise.suppressedCount,
                              })}
                            </Badge>
                          </div>
                          <p className="text-xs text-muted-foreground max-w-[78ch]">
                            {t("settings.browserNoiseDesc")}
                          </p>
                        </div>
                        <Button
                          type="button"
                          variant="outline"
                          size="xs"
                          onClick={() => void handleResetBrowserNoise()}
                        >
                          <RotateCcw className="h-3 w-3" />
                          <span>{t("common.restoreDefaults")}</span>
                        </Button>
                      </div>

                      <div
                        role="status"
                        aria-live="polite"
                        className={browserNoiseStatusMsg ? undefined : "sr-only"}
                      >
                        {browserNoiseStatusMsg && (
                          <div className="inline-flex items-center gap-1.5 rounded-sm border border-[var(--ok-border)] bg-[var(--ok-bg)] px-3 py-1.5 text-xs font-medium text-[var(--ok-fg)]">
                            <Check className="h-3.5 w-3.5 shrink-0" />
                            <span>{browserNoiseStatusMsg}</span>
                          </div>
                        )}
                      </div>

                      <div className="flex flex-col divide-y divide-border">
                        <div className="pb-3.5">
                          <SwitchRow
                            label={t("settings.browserNoiseToggle")}
                            description={t("settings.browserNoiseToggleDesc")}
                            checked={browserNoise.enabled}
                            onCheckedChange={(checked) =>
                              void persistBrowserNoise(
                                checked,
                                browserStartUrlDraft,
                                browserNoise.hosts,
                                t("settings.browserNoiseSaved"),
                              )
                            }
                          />
                        </div>

                        <div className="flex flex-col gap-1.5 py-3.5">
                          <label
                            htmlFor="browser-start-url"
                            className="text-xs font-medium text-foreground"
                          >
                            {t("settings.browserStartUrl")}
                          </label>
                          <div className="flex items-center gap-2">
                            <Input
                              id="browser-start-url"
                              type="text"
                              value={browserStartUrlDraft}
                              onChange={(e) => setBrowserStartUrlDraft(e.target.value)}
                              onKeyDown={(e) => {
                                if (e.key === "Enter") {
                                  void persistBrowserNoise(
                                    browserNoise.enabled,
                                    browserStartUrlDraft,
                                    browserNoise.hosts,
                                    t("settings.browserNoiseSaved"),
                                  );
                                }
                              }}
                              placeholder="rustsuite:start"
                              className="h-7 flex-1 font-mono text-xs"
                            />
                            <Button
                              type="button"
                              variant="outline"
                              size="sm"
                              onClick={() =>
                                void persistBrowserNoise(
                                  browserNoise.enabled,
                                  browserStartUrlDraft,
                                  browserNoise.hosts,
                                  t("settings.browserNoiseSaved"),
                                )
                              }
                            >
                              {t("common.save")}
                            </Button>
                          </div>
                          <span className="text-xs text-muted-foreground">
                            {t("settings.browserStartUrlHint")}
                          </span>
                        </div>

                        <div className="flex flex-col gap-2 pt-3.5">
                          <div className="flex flex-wrap items-center justify-between gap-2">
                            <label
                              htmlFor="browser-noise-add"
                              className="text-xs font-medium text-foreground"
                            >
                              {t("settings.browserNoiseHosts")}
                            </label>
                            <div className="relative w-48">
                              <Search className="pointer-events-none absolute left-2 top-1.5 h-3.5 w-3.5 text-muted-foreground" />
                              <Input
                                type="text"
                                value={noiseFilterQuery}
                                onChange={(e) => setNoiseFilterQuery(e.target.value)}
                                placeholder={t("common.search")}
                                aria-label={t("common.search")}
                                className="h-6 pl-7 text-xs"
                              />
                            </div>
                          </div>

                          <div className="flex items-center gap-2">
                            <Input
                              id="browser-noise-add"
                              type="text"
                              value={newNoiseHostInput}
                              onChange={(e) => setNewNoiseHostInput(e.target.value)}
                              onKeyDown={(e) => {
                                if (e.key === "Enter") {
                                  e.preventDefault();
                                  void handleAddNoiseHost();
                                }
                              }}
                              placeholder="e.g. *.telemetry.example.com"
                              className="h-7 flex-1 font-mono text-xs"
                            />
                            <Button
                              type="button"
                              variant="outline"
                              size="sm"
                              onClick={() => void handleAddNoiseHost()}
                            >
                              <Plus className="h-3.5 w-3.5" />
                              <span>{t("common.add")}</span>
                            </Button>
                          </div>

                          <div
                            tabIndex={0}
                            role="region"
                            aria-label={t("settings.browserNoiseHosts")}
                            className="grid max-h-48 grid-cols-1 gap-1.5 overflow-y-auto overscroll-contain rounded-md border border-border bg-card p-2 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring sm:grid-cols-2"
                          >
                            {browserNoise.hosts
                              .filter((h) =>
                                !noiseFilterQuery.trim()
                                  ? true
                                  : h.toLowerCase().includes(noiseFilterQuery.trim().toLowerCase()),
                              )
                              .map((hostPattern) => (
                                <div
                                  key={hostPattern}
                                  className="flex items-center justify-between gap-1.5 rounded-sm bg-muted/40 px-2 py-1"
                                >
                                  <span className="truncate font-mono text-xs text-foreground">
                                    {hostPattern}
                                  </span>
                                  <Button
                                    type="button"
                                    variant="ghost"
                                    size="icon-xs"
                                    aria-label={`${t("common.remove")} ${hostPattern}`}
                                    onClick={() => void handleRemoveNoiseHost(hostPattern)}
                                    className="h-5 w-5 shrink-0 text-muted-foreground hover:text-foreground"
                                  >
                                    <X className="h-3 w-3" />
                                  </Button>
                                </div>
                              ))}
                          </div>
                        </div>
                      </div>
                    </section>
                  </div>
                )}

                {/* ==================== 3. PROJECT > COLLABORATOR OAST ==================== */}
                {selected === "project.collaborator" && (
                  <div className="flex flex-col gap-4 p-5">
                    <div>
                      <h2 className="text-xs font-semibold text-foreground">
                        Collaborator OAST Server
                      </h2>
                      <p className="mt-1 text-xs text-muted-foreground">
                        Configure the Interactsh-compatible OAST server and optional
                        authentication token used by Collaborator for out-of-band DNS and HTTP
                        callbacks.
                      </p>
                    </div>

                    <div className="flex flex-col gap-4 rounded-md border border-border bg-background/50 p-4">
                      <div className="flex flex-col gap-2">
                        <span className="text-xs font-medium text-foreground">
                          Quick select server
                        </span>
                        <div className="flex flex-wrap items-center gap-1.5">
                          {OAST_PRESETS.map((preset) => {
                            const isActive = oastServer.trim() === preset;
                            return (
                              <Button
                                key={preset}
                                type="button"
                                variant={isActive ? "default" : "outline"}
                                size="sm"
                                onClick={() => void saveOastSetting("oast.server", preset)}
                              >
                                {preset}
                              </Button>
                            );
                          })}
                        </div>
                      </div>

                      <div className="flex flex-col gap-1.5">
                        <label
                          htmlFor="oast-server-url"
                          className="text-xs font-medium text-foreground"
                        >
                          Custom OAST server URL
                        </label>
                        <div className="flex items-center gap-2">
                          <Input
                            id="oast-server-url"
                            type="url"
                            value={oastServer}
                            onChange={(e) => setOastServer(e.target.value)}
                            onKeyDown={(e) => {
                              if (e.key === "Enter") {
                                void saveOastSetting("oast.server", oastServer);
                              }
                            }}
                            placeholder="https://oast.pro"
                            className="font-mono"
                          />
                          <Button
                            type="button"
                            variant="default"
                            size="sm"
                            onClick={() => void saveOastSetting("oast.server", oastServer)}
                          >
                            Save
                          </Button>
                        </div>
                      </div>

                      <div className="flex flex-col gap-1.5">
                        <label
                          htmlFor="oast-auth-token"
                          className="text-xs font-medium text-foreground"
                        >
                          Server token (optional)
                        </label>
                        <div className="flex items-center gap-2">
                          <div className="relative flex-1">
                            <Input
                              id="oast-auth-token"
                              type={showToken ? "text" : "password"}
                              value={oastToken}
                              onChange={(e) => setOastToken(e.target.value)}
                              onKeyDown={(e) => {
                                if (e.key === "Enter") {
                                  void saveOastSetting("oast.token", oastToken);
                                }
                              }}
                              placeholder="Bearer token for private Interactsh server"
                              className="pr-8 font-mono"
                            />
                            <Button
                              type="button"
                              variant="ghost"
                              size="icon-xs"
                              onClick={() => setShowToken((v) => !v)}
                              aria-label={showToken ? "Hide token" : "Show token"}
                              className="absolute right-0.5 top-0.5"
                            >
                              {showToken ? (
                                <EyeOff className="h-3.5 w-3.5" />
                              ) : (
                                <Eye className="h-3.5 w-3.5" />
                              )}
                            </Button>
                          </div>
                          <Button
                            type="button"
                            variant="outline"
                            size="sm"
                            onClick={() => void saveOastSetting("oast.token", oastToken)}
                          >
                            Save token
                          </Button>
                        </div>
                      </div>

                      <div
                        role="status"
                        aria-live="polite"
                        className={oastSavedMsg ? undefined : "sr-only"}
                      >
                        {oastSavedMsg && (
                          <div className="inline-flex items-center gap-1.5 rounded-sm border border-[var(--ok-border)] bg-[var(--ok-bg)] px-3 py-1.5 text-xs font-medium text-[var(--ok-fg)]">
                            <Check className="h-3.5 w-3.5 shrink-0" />
                            <span>{oastSavedMsg}</span>
                          </div>
                        )}
                      </div>
                    </div>
                  </div>
                )}

                {/* ==================== 4. NETWORK > CONNECTIONS ==================== */}
                {selected === "network.connections" && (
                  <div className="flex flex-col">
                    <section className="flex flex-col gap-3 border-b border-border px-5 py-4">
                      <div className="flex items-center gap-1.5">
                        <Network className="h-3.5 w-3.5 text-muted-foreground shrink-0" />
                        <h2 className="text-xs font-semibold text-foreground">
                          Timeouts and HTTP/1
                        </h2>
                      </div>
                      <p className="text-xs text-muted-foreground max-w-[78ch]">
                        Configure default socket connection and read timeouts along with HTTP/1
                        keep-alive reuse for outbound Proxy, Repeater, and Intruder requests.
                      </p>

                      {networkError && (
                        <div
                          role="alert"
                          className="flex items-center justify-between gap-2 rounded-sm border border-[var(--err-border)] bg-[var(--err-bg)] px-3 py-1.5 text-xs text-[var(--err-fg)]"
                        >
                          <span className="inline-flex items-center gap-1.5">
                            <AlertCircle className="h-3.5 w-3.5 shrink-0" />
                            {networkError}
                          </span>
                          <Button
                            variant="ghost"
                            size="icon-xs"
                            onClick={() => setNetworkError(null)}
                            aria-label="Dismiss network error"
                          >
                            <X className="h-3.5 w-3.5" />
                          </Button>
                        </div>
                      )}

                      <form
                        onSubmit={(e) => void handleSaveNetworkTimeouts(e)}
                        className="flex flex-col gap-4 rounded-md border border-border bg-background/50 p-4"
                      >
                        <div className="grid grid-cols-1 gap-4 sm:grid-cols-2">
                          <div className="flex flex-col gap-1.5">
                            <label
                              htmlFor="net-connect-timeout"
                              className="text-xs font-medium text-foreground"
                            >
                              Connect timeout (seconds)
                            </label>
                            <Input
                              id="net-connect-timeout"
                              type="number"
                              min={0}
                              max={600}
                              value={connectTimeoutInput}
                              onChange={(e) => setConnectTimeoutInput(e.target.value)}
                              className="font-mono tabular-nums"
                            />
                            <span className="text-xs text-muted-foreground">
                              0 uses system default; maximum 600 seconds.
                            </span>
                          </div>

                          <div className="flex flex-col gap-1.5">
                            <label
                              htmlFor="net-read-timeout"
                              className="text-xs font-medium text-foreground"
                            >
                              Normal read timeout (seconds)
                            </label>
                            <Input
                              id="net-read-timeout"
                              type="number"
                              min={0}
                              max={600}
                              value={readTimeoutInput}
                              onChange={(e) => setReadTimeoutInput(e.target.value)}
                              className="font-mono tabular-nums"
                            />
                            <span className="text-xs text-muted-foreground">
                              Applied to standard HTTP/1.1 and HTTP/2 upstream responses.
                            </span>
                          </div>
                        </div>

                        <SwitchRow
                          label="Use keep-alive for HTTP/1 if the server supports it"
                          description="Reuses idle TCP sockets to reduce TLS handshakes during scanning and Repeater bursts."
                          checked={networkOptions.keepAlive}
                          disabled={networkBusy}
                          onCheckedChange={(checked) =>
                            void persistNetworkOptions(
                              { ...networkOptions, keepAlive: checked },
                              "Updated HTTP/1 keep-alive preference.",
                            )
                          }
                        />

                        <div className="flex flex-wrap items-center justify-between gap-2 border-t border-border pt-3">
                          <div role="status" aria-live="polite">
                            {networkSavedMsg && (
                              <div className="inline-flex items-center gap-1.5 rounded-sm border border-[var(--ok-border)] bg-[var(--ok-bg)] px-3 py-1.5 text-xs font-medium text-[var(--ok-fg)]">
                                <Check className="h-3.5 w-3.5 shrink-0" />
                                <span>{networkSavedMsg}</span>
                              </div>
                            )}
                          </div>
                          <Button type="submit" variant="default" size="sm" disabled={networkBusy}>
                            Save timeouts
                          </Button>
                        </div>
                      </form>
                    </section>

                    <RuleListSection
                      title="Upstream proxy servers and SOCKS proxy"
                      description="Chain outbound traffic through HTTP or SOCKS upstream proxies matched in order by destination host pattern (for example * or *.internal.corp)."
                      actions={[
                        {
                          label: addingUpstream ? "Cancel" : "Add",
                          variant: addingUpstream ? "outline" : "default",
                          disabled: networkBusy,
                          onClick: () => {
                            setNetworkError(null);
                            setAddingUpstream((v) => !v);
                          },
                        },
                        {
                          label: "Remove",
                          variant: "outline",
                          disabled: networkBusy || selectedUpstreamIdx === null,
                          onClick: () => {
                            if (selectedUpstreamIdx !== null) {
                              void handleRemoveUpstreamProxy(selectedUpstreamIdx);
                            }
                          },
                        },
                        {
                          label: "Up",
                          variant: "outline",
                          disabled:
                            networkBusy ||
                            selectedUpstreamIdx === null ||
                            selectedUpstreamIdx <= 0,
                          onClick: () => void handleMoveUpstreamProxy(-1),
                        },
                        {
                          label: "Down",
                          variant: "outline",
                          disabled:
                            networkBusy ||
                            selectedUpstreamIdx === null ||
                            selectedUpstreamIdx >= networkOptions.upstreamProxies.length - 1,
                          onClick: () => void handleMoveUpstreamProxy(1),
                        },
                      ]}
                    >
                      <table className="w-full text-left text-xs">
                        <thead className="border-b border-border bg-muted/50 text-xs text-muted-foreground">
                          <tr>
                            <th className="px-3 py-1.5 font-medium">Enabled</th>
                            <th className="px-3 py-1.5 font-medium">Type</th>
                            <th className="px-3 py-1.5 font-medium">Destination host</th>
                            <th className="px-3 py-1.5 font-medium">Proxy host</th>
                            <th className="px-3 py-1.5 font-medium">Port</th>
                            <th className="px-3 py-1.5 font-medium">Username</th>
                            <th className="px-3 py-1.5 text-right font-medium">Actions</th>
                          </tr>
                        </thead>
                        <tbody>
                          {networkOptions.upstreamProxies.length === 0 ? (
                            <tr>
                              <td
                                colSpan={7}
                                className="px-3 py-4 text-center text-xs text-muted-foreground"
                              >
                                No upstream HTTP or SOCKS proxies configured. Click Add to chain a
                                proxy server.
                              </td>
                            </tr>
                          ) : (
                            networkOptions.upstreamProxies.map((proxy, idx) => {
                              const isSelected = selectedUpstreamIdx === idx;
                              return (
                                <tr
                                  key={`${proxy.proxyType}-${proxy.proxyHost}-${proxy.proxyPort}-${idx}`}
                                  tabIndex={0}
                                  aria-selected={isSelected}
                                  onClick={() => setSelectedUpstreamIdx(idx)}
                                  onKeyDown={(e) =>
                                    handleTableRowKeyDown(
                                      e,
                                      idx,
                                      networkOptions.upstreamProxies.length,
                                      (nextIdx) => setSelectedUpstreamIdx(nextIdx),
                                    )
                                  }
                                  className={cn(
                                    "border-b border-border/60 last:border-b-0 cursor-pointer transition-colors focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-inset focus-visible:ring-ring",
                                    isSelected ? "bg-[var(--selection-bg)]" : "hover:bg-accent/30",
                                  )}
                                >
                                  <td
                                    className="px-3 py-2"
                                    onClick={(e) => e.stopPropagation()}
                                  >
                                    <Switch
                                      checked={proxy.enabled}
                                      disabled={networkBusy}
                                      aria-label={`Enable upstream proxy ${proxy.proxyHost}:${proxy.proxyPort}`}
                                      onCheckedChange={(checked) =>
                                        void handleToggleUpstreamProxy(idx, checked)
                                      }
                                    />
                                  </td>
                                  <td className="px-3 py-2">
                                    <Badge
                                      variant={
                                        proxy.proxyType === "SOCKS" ? "secondary" : "outline"
                                      }
                                      className="text-xs"
                                    >
                                      {proxy.proxyType}
                                    </Badge>
                                  </td>
                                  <td className="px-3 py-2 font-mono text-xs text-foreground">
                                    {proxy.hostPattern || "*"}
                                  </td>
                                  <td className="px-3 py-2 font-mono text-xs text-foreground">
                                    {proxy.proxyHost}
                                  </td>
                                  <td className="px-3 py-2 font-mono tabular-nums text-foreground">
                                    {proxy.proxyPort}
                                  </td>
                                  <td className="px-3 py-2 font-mono text-xs text-muted-foreground">
                                    {proxy.username || "(none)"}
                                  </td>
                                  <td
                                    className="px-3 py-2 text-right"
                                    onClick={(e) => e.stopPropagation()}
                                  >
                                    <Button
                                      variant="ghost"
                                      size="icon-xs"
                                      disabled={networkBusy}
                                      onClick={() => void handleRemoveUpstreamProxy(idx)}
                                      aria-label={`Remove upstream proxy ${proxy.proxyHost}:${proxy.proxyPort}`}
                                      title="Remove upstream proxy"
                                    >
                                      <Trash2 className="h-3.5 w-3.5" />
                                    </Button>
                                  </td>
                                </tr>
                              );
                            })
                          )}
                        </tbody>
                      </table>

                      {addingUpstream && (
                        <form
                          onSubmit={(e) => void handleAddUpstreamProxy(e)}
                          className="grid grid-cols-1 gap-2.5 border-t border-border bg-secondary/40 p-3 sm:grid-cols-12 sm:items-end"
                        >
                          <div className="flex flex-col gap-1 sm:col-span-2">
                            <label
                              htmlFor="up-type"
                              className="text-xs font-medium text-muted-foreground"
                            >
                              Type
                            </label>
                            <Select
                              value={upType}
                              onValueChange={(v) => {
                                const nextType = v as "HTTP" | "SOCKS";
                                setUpType(nextType);
                                if (nextType === "SOCKS" && upProxyPort === "8080") {
                                  setUpProxyPort("1080");
                                } else if (nextType === "HTTP" && upProxyPort === "1080") {
                                  setUpProxyPort("8080");
                                }
                              }}
                            >
                              <SelectTrigger id="up-type">
                                <SelectValue />
                              </SelectTrigger>
                              <SelectContent>
                                <SelectItem value="HTTP">HTTP</SelectItem>
                                <SelectItem value="SOCKS">SOCKS</SelectItem>
                              </SelectContent>
                            </Select>
                          </div>

                          <div className="flex flex-col gap-1 sm:col-span-4">
                            <label
                              htmlFor="up-host-pattern"
                              className="text-xs font-medium text-muted-foreground"
                            >
                              Destination host pattern
                            </label>
                            <Input
                              id="up-host-pattern"
                              value={upHostPattern}
                              onChange={(e) => setUpHostPattern(e.target.value)}
                              placeholder="* or *.internal.corp"
                              className="font-mono text-xs"
                            />
                          </div>

                          <div className="flex flex-col gap-1 sm:col-span-4">
                            <label
                              htmlFor="up-proxy-host"
                              className="text-xs font-medium text-muted-foreground"
                            >
                              Proxy host
                            </label>
                            <Input
                              id="up-proxy-host"
                              value={upProxyHost}
                              onChange={(e) => setUpProxyHost(e.target.value)}
                              placeholder="127.0.0.1"
                              className="font-mono text-xs"
                              required
                            />
                          </div>

                          <div className="flex flex-col gap-1 sm:col-span-2">
                            <label
                              htmlFor="up-proxy-port"
                              className="text-xs font-medium text-muted-foreground"
                            >
                              Port
                            </label>
                            <Input
                              id="up-proxy-port"
                              type="number"
                              min={1}
                              max={65535}
                              value={upProxyPort}
                              onChange={(e) => setUpProxyPort(e.target.value)}
                              className="font-mono tabular-nums text-xs"
                              required
                            />
                          </div>

                          <div className="flex flex-col gap-1 sm:col-span-6">
                            <label
                              htmlFor="up-username"
                              className="text-xs font-medium text-muted-foreground"
                            >
                              Username (optional)
                            </label>
                            <Input
                              id="up-username"
                              value={upUsername}
                              onChange={(e) => setUpUsername(e.target.value)}
                              placeholder="Optional proxy username"
                              className="font-mono text-xs"
                            />
                          </div>

                          <div className="flex flex-col gap-1 sm:col-span-6">
                            <label
                              htmlFor="up-password"
                              className="text-xs font-medium text-muted-foreground"
                            >
                              Password (optional)
                            </label>
                            <Input
                              id="up-password"
                              type="password"
                              value={upPassword}
                              onChange={(e) => setUpPassword(e.target.value)}
                              placeholder="Optional proxy password"
                              className="font-mono text-xs"
                            />
                          </div>

                          <div className="flex items-center justify-end gap-1.5 sm:col-span-12">
                            <Button
                              type="button"
                              variant="outline"
                              size="sm"
                              onClick={() => setAddingUpstream(false)}
                            >
                              Cancel
                            </Button>
                            <Button
                              type="submit"
                              variant="default"
                              size="sm"
                              disabled={networkBusy}
                            >
                              <Plus className="h-3.5 w-3.5" /> Add upstream proxy
                            </Button>
                          </div>
                        </form>
                      )}
                    </RuleListSection>
                  </div>
                )}

                {/* ==================== 5. USER INTERFACE > SIDE PANEL ==================== */}
                {selected === "ui.sidepanel" && (
                  <div className="flex flex-col">
                    {/* Default side panel layout */}
                    <section className="flex flex-col gap-3 border-b border-border px-5 py-4">
                      <div className="flex items-center gap-1.5">
                        <SlidersHorizontal className="h-3.5 w-3.5 text-muted-foreground shrink-0" />
                        <h2 className="text-xs font-semibold text-foreground">
                          Default side panel layout
                        </h2>
                      </div>
                      <p className="text-xs text-muted-foreground max-w-[78ch]">
                        Choose the default initial expansion behavior for Inspector and Notes side
                        panels across workbench tools.
                      </p>

                      <div className="flex flex-col gap-4 rounded-md border border-border bg-background/50 p-4">
                        <div className="flex flex-wrap items-center justify-between gap-3">
                          <div>
                            <div className="text-xs font-medium text-foreground">
                              Display mode
                            </div>
                            <div className="text-xs text-muted-foreground">
                              Control whether side panels expand automatically when opening a tool
                            </div>
                          </div>
                          <div className="inline-flex rounded-sm border border-border bg-secondary p-0.5">
                            {(
                              [
                                { id: "auto-expanded", label: "Auto-expanded" },
                                { id: "always-collapsed", label: "Always collapsed" },
                              ] as const
                            ).map((mode) => (
                              <Button
                                key={mode.id}
                                type="button"
                                variant={
                                  prefs.sidePanelDisplayMode === mode.id ? "default" : "ghost"
                                }
                                size="xs"
                                aria-pressed={prefs.sidePanelDisplayMode === mode.id}
                                onClick={() => updatePrefs({ sidePanelDisplayMode: mode.id })}
                                className="h-6 rounded-xs px-3 text-xs"
                              >
                                {mode.label}
                              </Button>
                            ))}
                          </div>
                        </div>
                      </div>
                    </section>

                    {/* Inspector widgets */}
                    <section className="flex flex-col gap-3 px-5 py-4">
                      <div className="flex flex-wrap items-center justify-between gap-2">
                        <div>
                          <h2 className="text-xs font-semibold text-foreground">
                            {t("settings.inspectorWidgets")}
                          </h2>
                          <p className="mt-0.5 text-xs text-muted-foreground">
                            Configure which Inspector widgets appear, their vertical order,
                            whether they auto-expand, and whether empty sections stay visible.
                          </p>
                        </div>
                        <Button
                          type="button"
                          variant="outline"
                          size="xs"
                          onClick={() => {
                            updatePrefs({
                              inspectorWidgets: DEFAULT_INSPECTOR_WIDGETS.map((w) => ({ ...w })),
                            });
                            setSelectedWidgetId(DEFAULT_INSPECTOR_WIDGETS[0]?.id ?? null);
                          }}
                        >
                          <RotateCcw className="h-3 w-3" /> {t("common.restoreDefaults")}
                        </Button>
                      </div>

                      <div className="flex items-start gap-3">
                        <div
                          tabIndex={0}
                          role="region"
                          aria-label="Inspector widgets table"
                          className="min-w-0 flex-1 overflow-auto overscroll-contain rounded-md border border-border bg-card focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring"
                        >
                          <table className="w-full text-left text-xs">
                            <thead className="border-b border-border bg-muted/50 text-xs text-muted-foreground">
                              <tr>
                                <th className="px-3 py-1.5 font-medium">Widget</th>
                                <th className="w-24 px-3 py-1.5 font-medium">Show</th>
                                <th className="w-28 px-3 py-1.5 font-medium">Auto-expand</th>
                                <th className="w-36 px-3 py-1.5 font-medium">Show when empty</th>
                              </tr>
                            </thead>
                            <tbody>
                              {prefs.inspectorWidgets.map((widget, idx) => {
                                const isSelected = selectedWidgetId === widget.id;
                                return (
                                  <tr
                                    key={widget.id}
                                    tabIndex={0}
                                    aria-selected={isSelected}
                                    onClick={() => setSelectedWidgetId(widget.id)}
                                    onKeyDown={(e) =>
                                      handleTableRowKeyDown(
                                        e,
                                        idx,
                                        prefs.inspectorWidgets.length,
                                        (nextIdx) =>
                                          setSelectedWidgetId(
                                            prefs.inspectorWidgets[nextIdx]?.id ?? null,
                                          ),
                                      )
                                    }
                                    className={cn(
                                      "border-b border-border/60 last:border-b-0 cursor-pointer transition-colors focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-inset focus-visible:ring-ring",
                                      isSelected ? "bg-[var(--selection-bg)]" : "hover:bg-accent/30",
                                    )}
                                  >
                                    <td className="px-3 py-2 font-medium text-foreground">
                                      {widget.label}
                                    </td>
                                    <td
                                      className="px-3 py-2"
                                      onClick={(e) => e.stopPropagation()}
                                    >
                                      <Switch
                                        checked={widget.visible}
                                        aria-label={`Show ${widget.label} widget`}
                                        onCheckedChange={(checked) =>
                                          handleUpdateInspectorWidget(widget.id, {
                                            visible: checked,
                                          })
                                        }
                                      />
                                    </td>
                                    <td
                                      className="px-3 py-2"
                                      onClick={(e) => e.stopPropagation()}
                                    >
                                      <Switch
                                        checked={widget.autoExpand}
                                        disabled={!widget.visible}
                                        aria-label={`Auto-expand ${widget.label} widget`}
                                        onCheckedChange={(checked) =>
                                          handleUpdateInspectorWidget(widget.id, {
                                            autoExpand: checked,
                                          })
                                        }
                                      />
                                    </td>
                                    <td
                                      className="px-3 py-2"
                                      onClick={(e) => e.stopPropagation()}
                                    >
                                      <Switch
                                        checked={widget.showWhenEmpty}
                                        disabled={!widget.visible}
                                        aria-label={`Show ${widget.label} when empty`}
                                        onCheckedChange={(checked) =>
                                          handleUpdateInspectorWidget(widget.id, {
                                            showWhenEmpty: checked,
                                          })
                                        }
                                      />
                                    </td>
                                  </tr>
                                );
                              })}
                            </tbody>
                          </table>
                        </div>

                        <div className="flex w-20 shrink-0 flex-col gap-1.5">
                          <Button
                            type="button"
                            variant="outline"
                            size="sm"
                            disabled={selectedWidgetIndex <= 0}
                            onClick={() => handleMoveInspectorWidget(-1)}
                            className="w-full"
                          >
                            <ArrowUp className="h-3.5 w-3.5" /> {t("common.up")}
                          </Button>
                          <Button
                            type="button"
                            variant="outline"
                            size="sm"
                            disabled={
                              selectedWidgetIndex < 0 ||
                              selectedWidgetIndex >= prefs.inspectorWidgets.length - 1
                            }
                            onClick={() => handleMoveInspectorWidget(1)}
                            className="w-full"
                          >
                            <ArrowDown className="h-3.5 w-3.5" /> {t("common.down")}
                          </Button>
                        </div>
                      </div>
                    </section>
                  </div>
                )}

                {/* ==================== 6. USER INTERFACE > MESSAGE EDITOR ==================== */}
                {selected === "ui.editor" && (
                  <div className="flex flex-col">
                    {/* Message editor request views */}
                    <EditorViewsTable
                      title="Message editor request views"
                      description="Adjust which views are available from the toolbar above each request and in which order they appear."
                      views={prefs.requestViews}
                      defaults={DEFAULT_REQUEST_VIEWS}
                      onChange={(next) => updatePrefs({ requestViews: next })}
                    />

                    {/* Message editor response views */}
                    <EditorViewsTable
                      title="Message editor response views"
                      description="Adjust which views are available from the toolbar above each response and in which order they appear."
                      views={prefs.responseViews}
                      defaults={DEFAULT_RESPONSE_VIEWS}
                      onChange={(next) => updatePrefs({ responseViews: next })}
                    />

                    {/* HTTP message display */}
                    <section className="flex flex-col gap-3 border-b border-border px-5 py-4">
                      <div className="flex items-center gap-1.5">
                        <Type className="h-3.5 w-3.5 text-muted-foreground shrink-0" />
                        <h2 className="text-xs font-semibold text-foreground">
                          HTTP message display
                        </h2>
                      </div>
                      <p className="text-xs text-muted-foreground max-w-[78ch]">
                        Use these settings to control how HTTP messages are displayed across
                        Proxy, Repeater, Intruder, and Logger editors.
                      </p>

                      <div className="flex flex-col gap-4 rounded-md border border-border bg-background/50 p-4">
                        {/* Font summary + Change font ... button */}
                        <div className="flex flex-wrap items-center gap-2.5">
                          <span className="text-xs font-medium text-foreground">Font:</span>
                          <div
                            className="min-w-[260px] flex-1 rounded-sm border border-input bg-card px-2.5 py-1.5 font-mono text-xs tabular-nums text-foreground"
                            aria-label="Current HTTP message editor font"
                          >
                            {prefs.editorFontFamily} {prefs.editorFontSize}pt
                          </div>
                          <Button
                            type="button"
                            variant="outline"
                            size="sm"
                            onClick={() => {
                              setFontChooserMode("editor");
                              setFontChooserOpen(true);
                            }}
                          >
                            {t("settings.changeFont")}
                          </Button>
                        </div>

                        {/* Core HTTP message display switches */}
                        <div className="flex flex-col gap-3.5 border-t border-border pt-3">
                          <SwitchRow
                            label="Highlight request syntax"
                            checked={prefs.editorHighlightRequest}
                            onCheckedChange={(checked) =>
                              updatePrefs({ editorHighlightRequest: checked })
                            }
                          />
                          <SwitchRow
                            label="Highlight response syntax"
                            checked={prefs.editorHighlightResponse}
                            onCheckedChange={(checked) =>
                              updatePrefs({ editorHighlightResponse: checked })
                            }
                          />
                          <SwitchRow
                            label="Pretty print by default"
                            checked={prefs.editorPrettyByDefault}
                            onCheckedChange={(checked) =>
                              updatePrefs({ editorPrettyByDefault: checked })
                            }
                          />
                          <SwitchRow
                            label="Show decoded text on hover"
                            description="Displays an automatic URL, Base64, or HTML decoded tooltip when hovering over encoded values."
                            checked={!prefs.hideDecodedOnHover}
                            onCheckedChange={(checked) =>
                              updatePrefs({ hideDecodedOnHover: !checked })
                            }
                          />
                        </div>

                        {/* Additional editor formatting preferences */}
                        <div className="flex flex-col gap-3.5 border-t border-border pt-3">
                          <SwitchRow
                            label="Auto-beautify JSON and XML in Pretty view"
                            checked={prefs.editorPrettyJsonXml}
                            onCheckedChange={(checked) =>
                              updatePrefs({ editorPrettyJsonXml: checked })
                            }
                          />
                          <SwitchRow
                            label="Show line numbers"
                            checked={prefs.editorShowLineNumbers}
                            onCheckedChange={(checked) =>
                              updatePrefs({ editorShowLineNumbers: checked })
                            }
                          />
                          <SwitchRow
                            label="Word wrap by default"
                            checked={prefs.editorWordWrap}
                            onCheckedChange={(checked) =>
                              updatePrefs({
                                editorWordWrap: checked,
                                requestViews: prefs.requestViews.map((v) =>
                                  v.id === "hex" ? v : { ...v, wrap: checked },
                                ),
                                responseViews: prefs.responseViews.map((v) =>
                                  v.id === "hex" ? v : { ...v, wrap: checked },
                                ),
                              })
                            }
                          />
                          <SwitchRow
                            label="Show non-printable CRLF markers by default"
                            checked={prefs.editorShowInvisibles}
                            onCheckedChange={(checked) =>
                              updatePrefs({ editorShowInvisibles: checked })
                            }
                          />
                          <div className="flex flex-wrap items-center justify-between gap-2">
                            <span className="text-xs font-medium text-foreground">
                              Tab width
                            </span>
                            <div className="inline-flex gap-1 rounded-sm border border-border bg-secondary p-0.5">
                              {([2, 4, 8] as const).map((tw) => (
                                <Button
                                  key={tw}
                                  type="button"
                                  variant={prefs.editorTabSize === tw ? "default" : "ghost"}
                                  size="xs"
                                  aria-pressed={prefs.editorTabSize === tw}
                                  onClick={() => updatePrefs({ editorTabSize: tw })}
                                  className="h-6 rounded-xs px-2.5 font-mono text-xs"
                                >
                                  {tw} spaces
                                </Button>
                              ))}
                            </div>
                          </div>
                        </div>
                      </div>

                      {/* Live HTTP + Korean Editor Preview */}
                      <div className="flex flex-col gap-1.5 pt-1">
                        <div className="flex items-center justify-between gap-2">
                          <span className="text-xs font-medium text-foreground">
                            Live HTTP + Korean preview
                          </span>
                          <span className="font-mono text-xs tabular-nums text-muted-foreground">
                            {prefs.editorFontFamily} {prefs.editorFontSize}pt / lh{" "}
                            {prefs.editorLineHeight}
                          </span>
                        </div>
                        <div
                          tabIndex={0}
                          role="region"
                          aria-label="Live HTTP and Korean editor preview"
                          className="overflow-auto overscroll-contain rounded-md border border-border bg-card p-3 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring"
                          style={{ tabSize: prefs.editorTabSize }}
                        >
                          <div
                            className={cn(
                              "http-editor-text",
                              prefs.editorWordWrap
                                ? "whitespace-pre-wrap break-all"
                                : "whitespace-pre",
                            )}
                          >
                            {editorPreviewRows.map((row) => (
                              <div key={row.key} className="flex gap-3">
                                {prefs.editorShowLineNumbers && (
                                  <span className="w-6 shrink-0 select-none text-right tabular-nums text-muted-foreground">
                                    {row.num}
                                  </span>
                                )}
                                <span className="min-w-0 flex-1 text-foreground">
                                  {row.node}
                                </span>
                              </div>
                            ))}
                          </div>
                        </div>
                      </div>
                    </section>

                    {/* Character sets (directly inside Message editor) */}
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

                    {/* HTTP message search */}
                    <section className="flex flex-col gap-3 border-b border-border px-5 py-4">
                      <div>
                        <h2 className="text-xs font-semibold text-foreground">
                          HTTP message search
                        </h2>
                        <p className="mt-0.5 text-xs text-muted-foreground">
                          Default search options used when opening the inline message viewer
                          search bar.
                        </p>
                      </div>
                      <div className="flex flex-col gap-4 rounded-md border border-border bg-background/50 p-4">
                        <SwitchRow
                          label={t("filter.caseSensitive")}
                          checked={prefs.searchCaseSensitiveDefault}
                          onCheckedChange={(checked) =>
                            updatePrefs({ searchCaseSensitiveDefault: checked })
                          }
                        />
                        <SwitchRow
                          label={t("filter.regex")}
                          checked={prefs.searchRegexDefault}
                          onCheckedChange={(checked) =>
                            updatePrefs({ searchRegexDefault: checked })
                          }
                        />
                        <SwitchRow
                          label={t("editor.autoScroll")}
                          checked={prefs.searchAutoScroll}
                          onCheckedChange={(checked) =>
                            updatePrefs({ searchAutoScroll: checked })
                          }
                        />
                      </div>
                    </section>

                    {/* Hide request headers & Hide response headers */}
                    <section className="flex flex-col gap-3 px-5 py-4">
                      <div>
                        <h2 className="text-xs font-semibold text-foreground">
                          {t("settings.hideRequestHeaders")}
                        </h2>
                        <p className="mt-0.5 text-xs text-muted-foreground">
                          Configure noisy headers collapsed by the Message Editor eye-slash
                          button. Raw bytes transmitted over the wire are never modified.
                        </p>
                      </div>

                      <div className="flex flex-col gap-3">
                        <HeaderHideCard
                          idPrefix="req"
                          title={t("settings.hideRequestHeaders")}
                          toggleLabel="Hide listed headers by default in request viewer"
                          enabled={prefs.hideRequestHeadersEnabled}
                          headers={prefs.hiddenRequestHeaders}
                          defaultHeaders={DEFAULT_HIDDEN_REQUEST_HEADERS}
                          placeholder="Header name (e.g. Sec-Fetch-Site)"
                          onToggle={(enabled) =>
                            updatePrefs({ hideRequestHeadersEnabled: enabled })
                          }
                          onChangeHeaders={(next) =>
                            updatePrefs({ hiddenRequestHeaders: next })
                          }
                        />

                        <HeaderHideCard
                          idPrefix="resp"
                          title="Hide response headers"
                          toggleLabel="Hide listed headers by default in response viewer"
                          enabled={prefs.hideResponseHeadersEnabled}
                          headers={prefs.hiddenResponseHeaders}
                          placeholder="Header name (e.g. Report-To, X-Powered-By)"
                          onToggle={(enabled) =>
                            updatePrefs({ hideResponseHeadersEnabled: enabled })
                          }
                          onChangeHeaders={(next) =>
                            updatePrefs({ hiddenResponseHeaders: next })
                          }
                        />
                      </div>
                    </section>
                  </div>
                )}

                {/* ==================== 7. USER INTERFACE > HOTKEYS ==================== */}
                {selected === "ui.hotkeys" && (
                  <div className="flex flex-col gap-4 p-5">
                    <div className="flex flex-wrap items-center justify-between gap-2">
                      <div className="flex items-center gap-1.5">
                        <Keyboard className="h-3.5 w-3.5 text-muted-foreground shrink-0" />
                        <h2 className="text-xs font-semibold text-foreground">
                          Keyboard shortcuts
                        </h2>
                      </div>
                      <Badge variant="outline" className="text-xs tabular-nums">
                        {filteredHotkeys.length} of {HOTKEYS.length} shortcuts
                      </Badge>
                    </div>

                    <p className="text-xs text-muted-foreground">
                      Built-in keyboard shortcuts active across the message editor, navigation
                      rail, Intercept, Repeater, and Decoder.
                    </p>

                    <div className="relative max-w-sm">
                      <Input
                        type="search"
                        value={hotkeyQuery}
                        onChange={(e) => setHotkeyQuery(e.target.value)}
                        placeholder="Filter hotkeys by key, category, or action..."
                        aria-label="Filter keyboard shortcuts"
                        className="pr-8"
                      />
                      <Search className="pointer-events-none absolute right-2.5 top-2 h-3.5 w-3.5 text-muted-foreground" />
                    </div>

                    {filteredHotkeys.length === 0 ? (
                      <div className="flex flex-col items-center gap-2.5 rounded-md border border-border bg-background/50 p-6 text-center text-xs text-muted-foreground">
                        <span>No keyboard shortcuts match "{hotkeyQuery}".</span>
                        <Button
                          type="button"
                          variant="outline"
                          size="xs"
                          onClick={() => setHotkeyQuery("")}
                        >
                          {t("shell.clearFilter")}
                        </Button>
                      </div>
                    ) : (
                      <div className="flex flex-col gap-4">
                        {HOTKEY_CATEGORIES.map((category) => {
                          const rows = filteredHotkeys.filter((h) => h.category === category);
                          if (rows.length === 0) return null;
                          return (
                            <div key={category} className="flex flex-col gap-1.5">
                              <h3 className="text-xs font-semibold uppercase tracking-wide text-muted-foreground">
                                {category}
                              </h3>
                              <div
                                tabIndex={0}
                                role="region"
                                aria-label={`${category} shortcuts table`}
                                className="overflow-auto overscroll-contain rounded-md border border-border bg-card focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring"
                              >
                                <table className="w-full text-left text-xs">
                                  <thead className="border-b border-border bg-muted/50 text-xs text-muted-foreground">
                                    <tr>
                                      <th className="w-36 px-3 py-1.5 font-medium">Shortcut</th>
                                      <th className="w-44 px-3 py-1.5 font-medium">Scope</th>
                                      <th className="px-3 py-1.5 font-medium">Action</th>
                                    </tr>
                                  </thead>
                                  <tbody>
                                    {rows.map((hk) => (
                                      <tr
                                        key={`${hk.category}-${hk.shortcut}-${hk.action}`}
                                        className="border-b border-border/60 last:border-b-0"
                                      >
                                        <td className="px-3 py-2">
                                          <Badge
                                            variant="secondary"
                                            className="font-mono text-xs font-medium text-foreground"
                                          >
                                            {hk.shortcut}
                                          </Badge>
                                        </td>
                                        <td className="px-3 py-2 text-muted-foreground">
                                          {hk.context}
                                        </td>
                                        <td className="px-3 py-2 text-foreground">{hk.action}</td>
                                      </tr>
                                    ))}
                                  </tbody>
                                </table>
                              </div>
                            </div>
                          );
                        })}
                      </div>
                    )}
                  </div>
                )}

                {/* ==================== 8. USER INTERFACE > DISPLAY ==================== */}
                {selected === "ui.display" && (
                  <div className="flex flex-col">
                    {/* Language */}
                    <section className="flex flex-col gap-3 border-b border-border px-5 py-4">
                      <div className="flex items-center gap-1.5">
                        <Languages className="h-3.5 w-3.5 text-muted-foreground shrink-0" />
                        <h2 className="text-xs font-semibold text-foreground">
                          {t("settings.languageSection")}
                        </h2>
                      </div>
                      <p className="text-xs text-muted-foreground max-w-[78ch]">
                        {t("settings.languageDesc")}
                      </p>
                      <div className="flex flex-col gap-3 rounded-md border border-border bg-background/50 p-4">
                        <div className="flex flex-wrap items-center justify-between gap-3">
                          <div className="flex flex-col gap-0.5">
                            <label
                              htmlFor="ui-display-language-select"
                              className="text-xs font-medium text-foreground"
                            >
                              {t("settings.languageLabel")}
                            </label>
                            <span className="text-xs text-muted-foreground">
                              {t("settings.languageFutureHint")}
                            </span>
                          </div>
                          <div className="w-60">
                            <Select
                              value={locale}
                              onValueChange={(next) => setLocale(next as LocaleId)}
                            >
                              <SelectTrigger
                                id="ui-display-language-select"
                                aria-label={t("settings.languageLabel")}
                              >
                                <SelectValue />
                              </SelectTrigger>
                              <SelectContent>
                                {availableLocales.map((loc) => (
                                  <SelectItem key={loc.id} value={loc.id}>
                                    {loc.nativeName} ({loc.englishName})
                                  </SelectItem>
                                ))}
                              </SelectContent>
                            </Select>
                          </div>
                        </div>
                      </div>
                    </section>

                    {/* Appearance */}
                    <section className="flex flex-col gap-3 border-b border-border px-5 py-4">
                      <div className="flex items-center justify-between gap-2">
                        <div className="flex items-center gap-1.5">
                          <Monitor className="h-3.5 w-3.5 text-muted-foreground shrink-0" />
                          <h2 className="text-xs font-semibold text-foreground">
                            {t("settings.appearance")}
                          </h2>
                        </div>
                        <Button
                          type="button"
                          variant="outline"
                          size="sm"
                          onClick={handleResetUiDefaults}
                        >
                          <RotateCcw className="h-3.5 w-3.5" /> {t("common.restoreDefaults")}
                        </Button>
                      </div>
                      <p className="text-xs text-muted-foreground max-w-[78ch]">
                        Configure the shared theme, UI font stack, font size, and global scaling
                        factor across all workbench tools and tables.
                      </p>

                      <div
                        role="status"
                        aria-live="polite"
                        className={displaySavedMsg ? undefined : "sr-only"}
                      >
                        {displaySavedMsg && (
                          <div className="inline-flex items-center gap-1.5 rounded-sm border border-[var(--ok-border)] bg-[var(--ok-bg)] px-3 py-1.5 text-xs font-medium text-[var(--ok-fg)]">
                            <Check className="h-3.5 w-3.5 shrink-0" />
                            <span>{displaySavedMsg}</span>
                          </div>
                        )}
                      </div>

                      <div className="flex flex-col gap-4 rounded-md border border-border bg-background/50 p-4">
                        {/* VS Code-style Color Theme Gallery */}
                        <div className="flex flex-col gap-3">
                          <div className="flex flex-col gap-0.5">
                            <span className="text-xs font-medium text-foreground">
                              {t("settings.theme")}
                            </span>
                            <p className="text-xs text-muted-foreground max-w-[78ch]">
                              {t("settings.themePaletteHint")}
                            </p>
                          </div>

                          {/* Light themes subsection */}
                          <div className="flex flex-col gap-2">
                            <div className="flex items-center gap-1.5 text-xs font-medium text-muted-foreground">
                              <Sun className="h-3.5 w-3.5 shrink-0" />
                              <span>{t("shell.lightThemes")}</span>
                            </div>
                            <div
                              role="group"
                              aria-label={t("shell.lightThemes")}
                              className="grid grid-cols-1 gap-2.5 sm:grid-cols-3"
                            >
                              {THEME_PRESETS.filter((preset) => preset.mode === "light").map(
                                (preset) => (
                                  <ThemePresetCard
                                    key={preset.id}
                                    preset={preset}
                                    active={prefs.colorTheme === preset.id}
                                    locale={locale}
                                    enabledLabel={t("common.enabled")}
                                    onSelect={() => updatePrefs({ colorTheme: preset.id })}
                                  />
                                ),
                              )}
                            </div>
                          </div>

                          {/* Dark themes subsection */}
                          <div className="flex flex-col gap-2">
                            <div className="flex items-center gap-1.5 text-xs font-medium text-muted-foreground">
                              <Moon className="h-3.5 w-3.5 shrink-0" />
                              <span>{t("shell.darkThemes")}</span>
                            </div>
                            <div
                              role="group"
                              aria-label={t("shell.darkThemes")}
                              className="grid grid-cols-1 gap-2.5 sm:grid-cols-3"
                            >
                              {THEME_PRESETS.filter((preset) => preset.mode === "dark").map(
                                (preset) => (
                                  <ThemePresetCard
                                    key={preset.id}
                                    preset={preset}
                                    active={prefs.colorTheme === preset.id}
                                    locale={locale}
                                    enabledLabel={t("common.enabled")}
                                    onSelect={() => updatePrefs({ colorTheme: preset.id })}
                                  />
                                ),
                              )}
                            </div>
                          </div>
                        </div>

                        {/* UI Font + Change font ... + Font size */}
                        <div className="grid grid-cols-1 gap-4 border-t border-border pt-3 sm:grid-cols-12 sm:items-end">
                          <div className="flex flex-col gap-1.5 sm:col-span-7">
                            <span className="text-xs font-medium text-foreground">UI Font</span>
                            <div className="flex items-center gap-2">
                              <div
                                className="flex-1 truncate rounded-sm border border-input bg-card px-2.5 py-1.5 text-xs tabular-nums text-foreground"
                                aria-label="Current UI font"
                              >
                                {prefs.uiFontFamily} {prefs.uiFontSize}px
                              </div>
                              <Button
                                type="button"
                                variant="outline"
                                size="sm"
                                onClick={() => {
                                  setFontChooserMode("ui");
                                  setFontChooserOpen(true);
                                }}
                              >
                                {t("settings.changeFont")}
                              </Button>
                            </div>
                          </div>

                          <div className="flex flex-col gap-1.5 sm:col-span-5">
                            <label
                              htmlFor="ui-font-size-select"
                              className="text-xs font-medium text-foreground"
                            >
                              {t("settings.fontSize")}
                            </label>
                            <div className="flex items-center gap-1.5">
                              <Button
                                type="button"
                                variant="outline"
                                size="icon-xs"
                                disabled={prefs.uiFontSize <= 11}
                                onClick={() =>
                                  updatePrefs({
                                    uiFontSize: Math.max(11, prefs.uiFontSize - 1),
                                  })
                                }
                                aria-label="Decrease UI font size"
                              >
                                <Minus className="h-3 w-3" />
                              </Button>
                              <div className="flex-1">
                                <Select
                                  value={String(prefs.uiFontSize)}
                                  onValueChange={(v) =>
                                    updatePrefs({ uiFontSize: Number.parseInt(v, 10) })
                                  }
                                >
                                  <SelectTrigger id="ui-font-size-select" className="tabular-nums">
                                    <SelectValue />
                                  </SelectTrigger>
                                  <SelectContent>
                                    {UI_FONT_SIZES.map((sz) => (
                                      <SelectItem key={sz} value={String(sz)} className="tabular-nums">
                                        {sz}px
                                      </SelectItem>
                                    ))}
                                  </SelectContent>
                                </Select>
                              </div>
                              <Button
                                type="button"
                                variant="outline"
                                size="icon-xs"
                                disabled={prefs.uiFontSize >= 20}
                                onClick={() =>
                                  updatePrefs({
                                    uiFontSize: Math.min(20, prefs.uiFontSize + 1),
                                  })
                                }
                                aria-label="Increase UI font size"
                              >
                                <Plus className="h-3 w-3" />
                              </Button>
                            </div>
                          </div>
                        </div>
                      </div>
                    </section>

                    {/* Scaling */}
                    <section className="flex flex-col gap-3 border-b border-border px-5 py-4">
                      <div>
                        <h2 className="text-xs font-semibold text-foreground">
                          {t("settings.scaling")}
                        </h2>
                        <p className="mt-0.5 text-xs text-muted-foreground">
                          Scale typography and spacing across high-DPI displays.
                        </p>
                      </div>
                      <div className="flex flex-wrap items-center justify-between gap-3 rounded-md border border-border bg-background/50 p-4">
                        <span className="text-xs font-medium text-foreground">
                          {t("settings.scaling")}
                        </span>
                        <div className="grid grid-cols-5 gap-1 rounded-sm border border-border bg-secondary p-0.5">
                          {SCALE_FACTORS.map((sf) => {
                            const active = Math.abs(prefs.scaleFactor - sf) < 0.001;
                            return (
                              <Button
                                key={sf}
                                type="button"
                                variant={active ? "default" : "ghost"}
                                size="xs"
                                aria-pressed={active}
                                onClick={() => updatePrefs({ scaleFactor: sf })}
                                className="h-6 rounded-xs px-2.5 font-mono text-xs tabular-nums"
                              >
                                {sf.toFixed(sf === 1 || sf === 1.1 || sf === 1.5 ? 1 : 2)}x
                              </Button>
                            );
                          })}
                        </div>
                      </div>
                    </section>

                    {/* Tool tabs (4 modes + Expand collapsed sidebar on hover) */}
                    <section className="flex flex-col gap-3 border-b border-border px-5 py-4">
                      <div className="flex items-center gap-1.5">
                        <LayoutPanelLeft className="h-3.5 w-3.5 text-muted-foreground shrink-0" />
                        <h2 className="text-xs font-semibold text-foreground">
                          {t("settings.toolTabs")}
                        </h2>
                      </div>
                      <p className="text-xs text-muted-foreground">
                        Choose how top-level tool tabs are positioned and displayed in the main
                        workbench window.
                      </p>
                      <div className="flex flex-col gap-4 rounded-md border border-border bg-background/50 p-4">
                        <div
                          role="radiogroup"
                          aria-label={t("settings.toolTabs")}
                          className="grid grid-cols-2 gap-1.5 sm:grid-cols-4"
                        >
                          {(
                            [
                              { id: "vertical", key: "settings.verticalTabs" },
                              { id: "text-icon", key: "settings.textIconTabs" },
                              { id: "text", key: "settings.textTabs" },
                              { id: "icon", key: "settings.iconTabs" },
                            ] as { id: ToolTabsMode; key: TranslationKey }[]
                          ).map((mode) => {
                            const active = prefs.toolTabsMode === mode.id;
                            return (
                              <Button
                                key={mode.id}
                                type="button"
                                role="radio"
                                aria-checked={active}
                                variant={active ? "default" : "outline"}
                                size="sm"
                                onClick={() => updatePrefs({ toolTabsMode: mode.id })}
                                className="text-xs"
                              >
                                {t(mode.key)}
                              </Button>
                            );
                          })}
                        </div>

                        <SwitchRow
                          label={t("settings.expandOnHover")}
                          description="Temporarily reveals tool names when hovering over the collapsed vertical sidebar."
                          checked={prefs.expandSidebarOnHover}
                          disabled={prefs.toolTabsMode !== "vertical"}
                          onCheckedChange={(checked) =>
                            updatePrefs({ expandSidebarOnHover: checked })
                          }
                        />
                      </div>
                    </section>

                    {/* Table appearance */}
                    <section className="flex flex-col gap-3 border-b border-border px-5 py-4">
                      <div>
                        <h2 className="text-xs font-semibold text-foreground">
                          {t("settings.tableAppearance")}
                        </h2>
                        <p className="mt-0.5 text-xs text-muted-foreground">
                          Adjust zebra striping, row density, and Comparer synchronized scrolling.
                        </p>
                      </div>
                      <div className="flex flex-col gap-4 rounded-md border border-border bg-background/50 p-4">
                        <div className="flex flex-wrap items-center justify-between gap-3">
                          <span className="text-xs font-medium text-foreground">
                            {t("settings.tableAppearance")}
                          </span>
                          <div className="inline-flex rounded-sm border border-border bg-secondary p-0.5">
                            <Button
                              type="button"
                              variant={prefs.zebraStripe ? "default" : "ghost"}
                              size="xs"
                              aria-pressed={prefs.zebraStripe}
                              onClick={() => updatePrefs({ zebraStripe: true })}
                              className="h-6 rounded-xs px-3 text-xs"
                            >
                              {t("settings.zebraStripe")}
                            </Button>
                            <Button
                              type="button"
                              variant={!prefs.zebraStripe ? "default" : "ghost"}
                              size="xs"
                              aria-pressed={!prefs.zebraStripe}
                              onClick={() => updatePrefs({ zebraStripe: false })}
                              className="h-6 rounded-xs px-3 text-xs"
                            >
                              {t("settings.noZebraStripe")}
                            </Button>
                          </div>
                        </div>

                        <div className="flex flex-wrap items-center justify-between gap-3 border-t border-border pt-3">
                          <span className="text-xs font-medium text-foreground">Row density</span>
                          <div className="inline-flex rounded-sm border border-border bg-secondary p-0.5">
                            {(
                              [
                                { id: "compact", label: "Compact" },
                                { id: "standard", label: "Standard" },
                                { id: "comfortable", label: "Comfortable" },
                              ] as { id: TableDensity; label: string }[]
                            ).map((density) => (
                              <Button
                                key={density.id}
                                type="button"
                                variant={prefs.tableDensity === density.id ? "default" : "ghost"}
                                size="xs"
                                aria-pressed={prefs.tableDensity === density.id}
                                onClick={() => updatePrefs({ tableDensity: density.id })}
                                className="h-6 rounded-xs px-2.5 text-xs"
                              >
                                {density.label}
                              </Button>
                            ))}
                          </div>
                        </div>

                        <div className="border-t border-border pt-3">
                          <SwitchRow
                            label={t("comparer.syncScroll")}
                            description="Scrolls left and right diff panes together in Comparer."
                            checked={prefs.comparerSyncScroll}
                            onCheckedChange={(checked) =>
                              updatePrefs({ comparerSyncScroll: checked })
                            }
                          />
                        </div>
                      </div>
                    </section>

                    {/* Live UI Preview */}
                    <section className="flex flex-col gap-2.5 px-5 py-4">
                      <div className="flex items-center justify-between gap-2">
                        <h2 className="text-xs font-semibold text-foreground">Live UI Preview</h2>
                        <span className="font-mono text-xs tabular-nums text-muted-foreground">
                          {prefs.uiFontFamily} / {prefs.uiFontSize}px ({prefs.scaleFactor}x)
                        </span>
                      </div>
                      <div
                        className="overflow-hidden rounded-md border border-border bg-card"
                        style={{
                          fontFamily: "var(--ui-font-family)",
                          fontSize: `${Math.round(prefs.uiFontSize * prefs.scaleFactor)}px`,
                        }}
                      >
                        <div className="flex items-center justify-between border-b border-border bg-muted/40 px-3 py-2">
                          <span className="font-medium text-foreground">
                            POST /api/v2/로그인 -&gt; 200 OK
                          </span>
                          <Badge variant="secondary" className="text-xs">
                            UTF-8 / Korean
                          </Badge>
                        </div>
                        <table className="w-full text-left">
                          <thead className="border-b border-border bg-muted/50 text-xs text-muted-foreground">
                            <tr>
                              <th className="px-3 py-1.5 font-medium">#</th>
                              <th className="px-3 py-1.5 font-medium">Method</th>
                              <th className="px-3 py-1.5 font-medium">Path</th>
                              <th className="px-3 py-1.5 font-medium">Status</th>
                            </tr>
                          </thead>
                          <tbody>
                            <tr className="border-b border-border/60">
                              <td className="px-3 tabular-nums text-muted-foreground">221</td>
                              <td className="px-3 font-medium text-foreground">POST</td>
                              <td className="px-3 text-foreground">/api/v2/로그인</td>
                              <td className="px-3 font-mono text-[var(--ok-fg)]">200 OK</td>
                            </tr>
                            <tr className="border-b border-border/60">
                              <td className="px-3 tabular-nums text-muted-foreground">220</td>
                              <td className="px-3 font-medium text-foreground">GET</td>
                              <td className="px-3 text-foreground">
                                /api/v2/계좌조회?tab=쇼핑블록
                              </td>
                              <td className="px-3 font-mono text-[var(--ok-fg)]">200 OK</td>
                            </tr>
                            <tr>
                              <td className="px-3 tabular-nums text-muted-foreground">219</td>
                              <td className="px-3 font-medium text-foreground">DELETE</td>
                              <td className="px-3 text-foreground">/api/v2/세션/old_88</td>
                              <td className="px-3 font-mono text-[var(--err-fg)]">
                                403 Forbidden
                              </td>
                            </tr>
                          </tbody>
                        </table>
                      </div>
                    </section>
                  </div>
                )}
              </div>
            </div>
          </div>
        </DialogContent>
      </Dialog>

      {/* Nested Modals */}
      <ProxyListenerModal
        open={listenerModalOpen}
        mode={listenerModalMode}
        initialListener={editingListener}
        defaultPort={nextDefaultPort}
        networkInterfaces={networkInterfaces}
        busy={listenerBusy}
        onClose={() => setListenerModalOpen(false)}
        onSave={handleSaveListenerModal}
      />

      <FontChooserDialog
        open={fontChooserOpen}
        mode={fontChooserMode}
        systemFonts={systemFonts}
        initialFamily={
          fontChooserMode === "editor" ? prefs.editorFontFamily : prefs.uiFontFamily
        }
        initialSize={fontChooserMode === "editor" ? prefs.editorFontSize : prefs.uiFontSize}
        initialLineHeight={prefs.editorLineHeight}
        onClose={() => setFontChooserOpen(false)}
        onApply={({ family, size, lineHeight }) => {
          if (fontChooserMode === "editor") {
            updatePrefs({
              editorFontFamily: family,
              editorFontSize: size,
              editorLineHeight: lineHeight,
            });
          } else {
            updatePrefs({
              uiFontFamily: family,
              uiFontSize: size,
            });
          }
          setFontChooserOpen(false);
        }}
      />

      <CaCertificateDialog
        open={caModalOpen}
        fingerprint={proxyStatus.caFingerprint}
        pem={caPemPreview}
        loading={caPemLoading}
        copied={caCopied}
        downloaded={caDownloaded}
        regenerating={caRegenerating}
        error={caError}
        onClose={() => setCaModalOpen(false)}
        onCopyPem={() => void handleCopyCaPem()}
        onDownloadCert={() => void handleDownloadCaCert()}
        onRegenerateCa={() => void handleRegenerateCa()}
      />
    </>
  );
}
