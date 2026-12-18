import type { SystemFontsDto } from "@/bridge/types";

export const CURATED_MONO_FONTS = [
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

export const CURATED_UI_FONTS = [
  "System UI",
  "Segoe UI",
  "Malgun Gothic",
  "Apple SD Gothic Neo",
  "Pretendard",
  "Inter",
  "Geist",
  "Noto Sans KR",
] as const;

export const UI_FONT_SIZES = [11, 12, 13, 14, 15, 16, 17, 18, 19, 20] as const;

export const DEFAULT_SYSTEM_FONTS: SystemFontsDto = {
  ui: [...CURATED_UI_FONTS],
  mono: [...CURATED_MONO_FONTS],
  all: [...CURATED_MONO_FONTS, ...CURATED_UI_FONTS],
};
