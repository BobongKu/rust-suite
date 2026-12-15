export type ThemePresetId =
  | "rust-light"
  | "github-light"
  | "solarized-light"
  | "rust-dark"
  | "vscode-dark-plus"
  | "catppuccin-mocha"
  | "tokyo-night"
  | "nord";

export interface ThemePresetMeta {
  id: ThemePresetId;
  name: string;
  koName: string;
  mode: "light" | "dark";
  description: string;
  koDescription: string;
  /** Preview swatch hexes used strictly inside the Settings Theme Gallery mini-card. */
  preview: {
    canvas: string;
    chrome: string;
    sidebar: string;
    border: string;
    accent: string;
    selection: string;
    text: string;
    syntaxA: string;
    syntaxB: string;
  };
}

export const THEME_PRESETS: readonly ThemePresetMeta[] = [
  {
    id: "rust-light",
    name: "Rust Suite Light",
    koName: "Rust Suite 라이트",
    mode: "light",
    description: "Monochrome cool slate shell framing crisp white grids, clean hairlines, and muted semantic indicators.",
    koDescription: "차분한 무채색 슬레이트 셸과 선명한 화이트 캔버스, 절제된 시맨틱 지표.",
    preview: {
      canvas: "#ffffff",
      chrome: "#f9fafb",
      sidebar: "#f3f4f6",
      border: "#e4e6eb",
      accent: "#18181b",
      selection: "#eef0f4",
      text: "#111318",
      syntaxA: "#3b4a62",
      syntaxB: "#2b634b",
    },
  },
  {
    id: "github-light",
    name: "GitHub Light",
    koName: "GitHub 라이트",
    mode: "light",
    description: "Clean Primer light surfaces with crisp cobalt accents and neutral chrome.",
    koDescription: "깔끔한 Primer 화이트 표면과 선명한 코발트 블루 액센트.",
    preview: {
      canvas: "#ffffff",
      chrome: "#f6f8fa",
      sidebar: "#f3f6f9",
      border: "#dce2e8",
      accent: "#0969da",
      selection: "#eaf5ff",
      text: "#1f2328",
      syntaxA: "#0550ae",
      syntaxB: "#116329",
    },
  },
  {
    id: "solarized-light",
    name: "Solarized Light",
    koName: "Solarized 라이트",
    mode: "light",
    description: "Warm low-glare parchment canvas with high-clarity burnt orange and cyan.",
    koDescription: "눈의 피로를 줄이는 따뜻한 파치먼트 캔버스와 오렌지·시안 포인트.",
    preview: {
      canvas: "#fdf6e3",
      chrome: "#f7f0db",
      sidebar: "#efe8d3",
      border: "#dfd8c2",
      accent: "#a6380a",
      selection: "#f1e6cc",
      text: "#073642",
      syntaxA: "#0f6292",
      syntaxB: "#1a7a72",
    },
  },
  {
    id: "rust-dark",
    name: "Rust Suite Dark",
    koName: "Rust Suite 다크",
    mode: "dark",
    description: "Monochrome obsidian shell (#090a0d), elevated slate workspace, and calm low-saturation indicators.",
    koDescription: "깊은 무채색 옵시디언 셸(#090a0d), 절제된 다크 워크스페이스와 차분한 저채도 지표.",
    preview: {
      canvas: "#101217",
      chrome: "#14171e",
      sidebar: "#090a0d",
      border: "#222733",
      accent: "#eceef2",
      selection: "#1c202a",
      text: "#eceef2",
      syntaxA: "#9aa7bd",
      syntaxB: "#8ab89f",
    },
  },
  {
    id: "vscode-dark-plus",
    name: "VS Code Dark+",
    koName: "VS Code Dark+",
    mode: "dark",
    description: "Modern VS Code #181818 outer frame, #1f1f1f workspace, and high-contrast electric blue focus.",
    koDescription: "모던 VS Code #181818 외부 프레임, #1f1f1f 워크스페이스 및 고대비 일렉트릭 블루 포커스.",
    preview: {
      canvas: "#1f1f1f",
      chrome: "#232325",
      sidebar: "#181818",
      border: "#303034",
      accent: "#4da3ff",
      selection: "#094771",
      text: "#e4e4e7",
      syntaxA: "#569cd6",
      syntaxB: "#ce9178",
    },
  },
  {
    id: "catppuccin-mocha",
    name: "Catppuccin Mocha",
    koName: "Catppuccin Mocha",
    mode: "dark",
    description: "Soothing pastel mocha surfaces with crisp mauve and sapphire highlights.",
    koDescription: "부드러운 모카 다크 표면과 선명한 모브·사파이어 하이라이트.",
    preview: {
      canvas: "#1e1e2e",
      chrome: "#232336",
      sidebar: "#181825",
      border: "#34364b",
      accent: "#cba6f7",
      selection: "#2f2a45",
      text: "#cdd6f4",
      syntaxA: "#89b4fa",
      syntaxB: "#a6e3a1",
    },
  },
  {
    id: "tokyo-night",
    name: "Tokyo Night",
    koName: "Tokyo Night",
    mode: "dark",
    description: "Rich midnight indigo workspace with luminous sapphire blue and warm amber.",
    koDescription: "깊은 미드나잇 인디고 워크스페이스와 사파이어 블루·앰버 포인트.",
    preview: {
      canvas: "#1a1b26",
      chrome: "#1f2230",
      sidebar: "#14151e",
      border: "#2c314a",
      accent: "#7aa2f7",
      selection: "#263150",
      text: "#c0caf5",
      syntaxA: "#7dcfff",
      syntaxB: "#9ece6a",
    },
  },
  {
    id: "nord",
    name: "Nord",
    koName: "Nord",
    mode: "dark",
    description: "Arctic Polar Night surfaces paired with crisp Frost cyan and Aurora syntax.",
    koDescription: "차분한 북극 폴라 나이트 표면과 선명한 프로스트 시안 구문 강조.",
    preview: {
      canvas: "#2e3440",
      chrome: "#333a47",
      sidebar: "#262b35",
      border: "#434c5e",
      accent: "#88c0d0",
      selection: "#394a61",
      text: "#eceff4",
      syntaxA: "#81a1c1",
      syntaxB: "#b5cf9f",
    },
  },
] as const;

export const DEFAULT_LIGHT_THEME: ThemePresetId = "rust-light";
export const DEFAULT_DARK_THEME: ThemePresetId = "rust-dark";

export function isThemePresetId(value: unknown): value is ThemePresetId {
  return (
    typeof value === "string" &&
    THEME_PRESETS.some((preset) => preset.id === value)
  );
}

export function getThemePreset(id: ThemePresetId): ThemePresetMeta {
  return THEME_PRESETS.find((p) => p.id === id) ?? THEME_PRESETS[0];
}
