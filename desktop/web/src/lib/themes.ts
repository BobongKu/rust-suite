export type ThemePresetId =
  | "rust-light"
  | "github-light"
  | "solarized-light"
  | "rust-dark"
  | "github-dark"
  | "solarized-dark"
  | "monokai"
  | "vscode-dark-plus"
  | "catppuccin-mocha"
  | "tokyo-night"
  | "nord"
  | "carbon-lime"
  | "klein-blue"
  | "dark-roast"
  | "matcha"
  | "black-cherry"
  | "papaya";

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
      sidebar: "#edeff3",
      border: "#dfe2e8",
      accent: "#18181b",
      selection: "#e4ebf6",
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
    description: "Clean Primer light surfaces with muted steel-blue tones and quiet neutral chrome.",
    koDescription: "깔끔한 Primer 화이트 표면에 차분한 스틸 블루와 저채도 크롬을 조합했습니다.",
    preview: {
      canvas: "#ffffff",
      chrome: "#f6f8fa",
      sidebar: "#f3f6f9",
      border: "#dce2e8",
      accent: "#3d5d80",
      selection: "#edf1f6",
      text: "#1f2328",
      syntaxA: "#345270",
      syntaxB: "#2b634b",
    },
  },
  {
    id: "solarized-light",
    name: "Solarized Light",
    koName: "Solarized 라이트",
    mode: "light",
    description: "Warm low-glare parchment canvas with restrained deep slate and sage tones.",
    koDescription: "눈부심을 줄이는 따뜻한 파치먼트 캔버스와 절제된 슬레이트·세이지 톤.",
    preview: {
      canvas: "#fdf6e3",
      chrome: "#f7f0db",
      sidebar: "#efe8d3",
      border: "#dfd8c2",
      accent: "#6c5340",
      selection: "#eee6d0",
      text: "#073642",
      syntaxA: "#345866",
      syntaxB: "#2f5e47",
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
      border: "#292f3c",
      accent: "#eceef2",
      selection: "#222d40",
      text: "#eceef2",
      syntaxA: "#9aa7bd",
      syntaxB: "#8ab89f",
    },
  },
  {
    id: "github-dark",
    name: "GitHub Dark",
    koName: "GitHub 다크",
    mode: "dark",
    description: "Cool graphite with blue syntax",
    koDescription: "흑연색 바탕과 파란 구문 강조",
    preview: {
      canvas: "#0d1117",
      chrome: "#161b22",
      sidebar: "#010409",
      border: "#303941",
      accent: "#91caff",
      selection: "#17304e",
      text: "#e6edf3",
      syntaxA: "#91caff",
      syntaxB: "#ff9398",
    },
  },
  {
    id: "solarized-dark",
    name: "Solarized Dark",
    koName: "Solarized 다크",
    mode: "dark",
    description: "Deep cyan with warm highlights",
    koDescription: "짙은 청록색과 따뜻한 강조색",
    preview: {
      canvas: "#002b36",
      chrome: "#073642",
      sidebar: "#00212b",
      border: "#28505a",
      accent: "#87d6c7",
      selection: "#134852",
      text: "#f0eddd",
      syntaxA: "#87d6c7",
      syntaxB: "#ff9991",
    },
  },
  {
    id: "monokai",
    name: "Monokai",
    koName: "Monokai",
    mode: "dark",
    description: "Charcoal with lime and rose syntax",
    koDescription: "차콜 바탕과 라임·장밋빛 구문 강조",
    preview: {
      canvas: "#272822",
      chrome: "#2d2e27",
      sidebar: "#191a16",
      border: "#484b40",
      accent: "#c5e883",
      selection: "#434635",
      text: "#f8f8f2",
      syntaxA: "#c5e883",
      syntaxB: "#ff91ae",
    },
  },
  {
    id: "vscode-dark-plus",
    name: "VS Code Dark+",
    koName: "VS Code Dark+",
    mode: "dark",
    description: "Neutral carbon #181818 frame, #1f1f1f workspace, and muted cool steel syntax.",
    koDescription: "중립 카본 #181818 프레임, #1f1f1f 워크스페이스와 차분한 스틸 구문 강조.",
    preview: {
      canvas: "#1f1f1f",
      chrome: "#232325",
      sidebar: "#181818",
      border: "#303034",
      accent: "#8ca4bd",
      selection: "#2a2d33",
      text: "#e4e4e7",
      syntaxA: "#94a8bd",
      syntaxB: "#b89f8e",
    },
  },
  {
    id: "catppuccin-mocha",
    name: "Catppuccin Mocha",
    koName: "Catppuccin Mocha",
    mode: "dark",
    description: "Soft warm mocha surfaces with desaturated dusty mauve and sage syntax.",
    koDescription: "부드러운 모카 다크 표면에 저채도 더스티 모브와 세이지 구문 강조.",
    preview: {
      canvas: "#1e1e2e",
      chrome: "#232336",
      sidebar: "#181825",
      border: "#34364b",
      accent: "#aba2bf",
      selection: "#292a3c",
      text: "#cdd6f4",
      syntaxA: "#9fb0c9",
      syntaxB: "#92b89b",
    },
  },
  {
    id: "tokyo-night",
    name: "Tokyo Night",
    koName: "Tokyo Night",
    mode: "dark",
    description: "Deep midnight indigo workspace with muted slate-sapphire and soft sage tokens.",
    koDescription: "깊은 미드나잇 인디고 워크스페이스에 차분한 슬레이트 블루와 세이지 톤.",
    preview: {
      canvas: "#1a1b26",
      chrome: "#1f2230",
      sidebar: "#14151e",
      border: "#2c314a",
      accent: "#8c9ec4",
      selection: "#242738",
      text: "#c0caf5",
      syntaxA: "#93a3c7",
      syntaxB: "#92b38c",
    },
  },
  {
    id: "nord",
    name: "Nord",
    koName: "Nord",
    mode: "dark",
    description: "Arctic Polar Night surfaces paired with quiet muted frost and desaturated sage.",
    koDescription: "차분한 북극 폴라 나이트 표면에 저채도 프로스트와 세이지 구문 강조.",
    preview: {
      canvas: "#2e3440",
      chrome: "#333a47",
      sidebar: "#262b35",
      border: "#434c5e",
      accent: "#95aeb8",
      selection: "#39404f",
      text: "#eceff4",
      syntaxA: "#9eb3c2",
      syntaxB: "#a3be9d",
    },
  },
  {
    id: "carbon-lime",
    name: "Carbon Lime",
    koName: "카본 라임",
    mode: "dark",
    description: "Charcoal with lime highlights on active tabs and controls.",
    koDescription: "차콜 바탕에 라임색으로 선택한 메뉴를 강조합니다.",
    preview: {
      canvas: "#171b19",
      chrome: "#1d231f",
      sidebar: "#0d100f",
      border: "#3b463c",
      accent: "#c1fa5b",
      selection: "#304224",
      text: "#eff5ed",
      syntaxA: "#c1fa5b",
      syntaxB: "#87e0bd",
    },
  },
  {
    id: "klein-blue",
    name: "Klein Blue",
    koName: "클라인 블루",
    mode: "light",
    description: "A cool white workspace with bold cobalt accents.",
    koDescription: "푸른빛이 도는 흰색에 선명한 코발트색을 더했습니다.",
    preview: {
      canvas: "#fcfdff",
      chrome: "#f3f6ff",
      sidebar: "#e5ebf9",
      border: "#cbd6ee",
      accent: "#234bdd",
      selection: "#dbe6ff",
      text: "#131e3a",
      syntaxA: "#234bdd",
      syntaxB: "#156440",
    },
  },
  {
    id: "dark-roast",
    name: "Dark Roast",
    koName: "다크 로스트",
    mode: "dark",
    description: "Deep espresso with warm apricot highlights.",
    koDescription: "에스프레소색 배경에 따뜻한 살구색이 어우러집니다.",
    preview: {
      canvas: "#271e1a",
      chrome: "#302420",
      sidebar: "#1b1310",
      border: "#514038",
      accent: "#ffa96a",
      selection: "#533322",
      text: "#f9ebe2",
      syntaxA: "#ffa96a",
      syntaxB: "#9edbb1",
    },
  },
  {
    id: "matcha",
    name: "Matcha",
    koName: "말차",
    mode: "light",
    description: "Pale sage surfaces with deep green controls.",
    koDescription: "연한 세이지색 바탕에 짙은 녹색으로 선택 위치를 표시합니다.",
    preview: {
      canvas: "#f9fcf5",
      chrome: "#eff5e9",
      sidebar: "#dce8da",
      border: "#c6d5c4",
      accent: "#196347",
      selection: "#d2e9cf",
      text: "#162c20",
      syntaxA: "#196347",
      syntaxB: "#125c3c",
    },
  },
  {
    id: "black-cherry",
    name: "Black Cherry",
    koName: "블랙 체리",
    mode: "dark",
    description: "Deep plum with bright orchid pink accents.",
    koDescription: "짙은 자주색에 오키드 핑크로 탭과 선택 행을 강조합니다.",
    preview: {
      canvas: "#251827",
      chrome: "#2e1e32",
      sidebar: "#190f1c",
      border: "#503855",
      accent: "#f499dd",
      selection: "#4e2849",
      text: "#f9edf9",
      syntaxA: "#f499dd",
      syntaxB: "#8fdfca",
    },
  },
  {
    id: "papaya",
    name: "Papaya",
    koName: "파파야",
    mode: "light",
    description: "Warm porcelain with a red-orange accent.",
    koDescription: "따뜻한 백색 바탕에 붉은 오렌지색을 더했습니다.",
    preview: {
      canvas: "#fffcf8",
      chrome: "#fff4ed",
      sidebar: "#f6e4db",
      border: "#e6cfc4",
      accent: "#ba3918",
      selection: "#ffdfcd",
      text: "#36201c",
      syntaxA: "#ba3918",
      syntaxB: "#1c6241",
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
