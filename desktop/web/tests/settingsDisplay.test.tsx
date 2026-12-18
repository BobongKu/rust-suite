// @vitest-environment jsdom
import * as React from "react";
import { act } from "react";
import { createRoot, type Root } from "react-dom/client";
import { afterEach, beforeEach, expect, it, vi } from "vitest";
import { DisplaySettings } from "@/features/settings/DisplaySettings";
import { FontChooserDialog } from "@/features/settings/FontChooserDialog";
import { DEFAULT_SYSTEM_FONTS } from "@/features/settings/fonts";
import { SettingsFrame } from "@/features/settings/SettingsFrame";
import type { SettingsPageId } from "@/features/settings/navigation";
import { DEFAULT_PREFERENCES, PreferencesProvider } from "@/lib/preferences";
import { en, ko } from "@/lib/i18n";

vi.mock("@/bridge/window", () => ({ syncNativeWindowTheme: vi.fn() }));
vi.mock("@/bridge/client", () => ({
  backend: { getSettings: async () => ({}), setSetting: async () => {} },
}));

let root: Root;
const storageKey = "rustsuite.ui.preferences.v1";
const saved = () => JSON.parse(localStorage.getItem(storageKey)!);
const render = async (child: React.ReactNode) => act(async () => {
  root.render(<PreferencesProvider>{child}</PreferencesProvider>);
});
const button = (text: string) =>
  [...document.querySelectorAll("button")].find(b => b.textContent?.trim() === text)!;
const search = async (query: string) => act(async () => {
  const input = document.querySelector('input[type="search"]')!;
  Object.getOwnPropertyDescriptor(HTMLInputElement.prototype, "value")!.set!.call(input, query);
  input.dispatchEvent(new Event("input", { bubbles: true }));
});

beforeEach(() => {
  vi.stubGlobal("IS_REACT_ACT_ENVIRONMENT", true);
  vi.stubGlobal("ResizeObserver", class { observe() {} unobserve() {} disconnect() {} });
  localStorage.clear();
  const mount = document.createElement("div");
  document.body.appendChild(mount);
  root = createRoot(mount);
});
afterEach(async () => {
  await act(async () => root.unmount());
  document.body.replaceChildren();
  vi.unstubAllGlobals();
});

it("restores appearance without clearing language, editor settings or clipboard history", async () => {
  const unrelated = { language: "en", editorFontSize: 18, clipboardHistory: ["local sample"] };
  localStorage.setItem(storageKey, JSON.stringify({
    ...unrelated, uiFontSize: 17, colorTheme: "nord", scaleFactor: 1.5,
  }));
  await render(<DisplaySettings onChooseFont={vi.fn()} />);
  expect(document.documentElement.dataset.theme).toBe("dark");
  await act(async () => button(en["common.restoreDefaults"]).click());
  expect(saved()).toMatchObject({
    ...unrelated, uiFontSize: DEFAULT_PREFERENCES.uiFontSize, scaleFactor: 1,
    colorTheme: DEFAULT_PREFERENCES.colorTheme,
  });
  expect(document.documentElement.lang).toBe("en");
  expect(document.documentElement.dataset.theme).toBe("light");
});

it("remembers the new light and dark palettes separately", async () => {
  await render(<DisplaySettings onChooseFont={vi.fn()} />);
  const choose = async (name: string) => {
    const card = [...document.querySelectorAll("button[aria-pressed]")]
      .find(el => el.textContent?.startsWith(name)) as HTMLButtonElement;
    await act(async () => card.click());
    expect(card.getAttribute("aria-pressed")).toBe("true");
  };
  await choose("클라인 블루");
  await choose("카본 라임");
  expect(saved()).toMatchObject({
    lastLightTheme: "klein-blue", lastDarkTheme: "carbon-lime",
  });
  expect(document.documentElement.dataset).toMatchObject({
    theme: "dark", colorTheme: "carbon-lime",
  });
});

it("recovers invalid stored fonts before applying CSS and keeps valid settings", async () => {
  localStorage.setItem(storageKey, JSON.stringify({
    uiFontFamily: null, editorFontFamily: 42, uiFontSize: 10, editorFontSize: 33,
    scaleFactor: 0, editorLineHeight: "bad", colorTheme: "nord",
  }));
  await render(<div />);
  expect(saved()).toMatchObject({
    uiFontFamily: DEFAULT_PREFERENCES.uiFontFamily, editorFontFamily: DEFAULT_PREFERENCES.editorFontFamily,
    uiFontSize: 11, editorFontSize: 28, scaleFactor: 1,
    editorLineHeight: DEFAULT_PREFERENCES.editorLineHeight, colorTheme: "nord",
  });
  expect(document.documentElement.style.getPropertyValue("--ui-font-size")).toBe("11px");
});

it("finds display settings by a Korean control label", async () => {
  function Page() {
    const [page, select] = React.useState<SettingsPageId>("ui.hotkeys");
    return <SettingsFrame open onOpenChange={vi.fn()} selected={page} onSelect={select}>
      <output>{page}</output>
    </SettingsFrame>;
  }
  await render(<Page />);
  await search(ko["settings.fontSize"]);
  expect(document.querySelector("output")?.textContent).toBe("ui.display");
});

it("chooses a filtered font and applies the bounded size in Korean", async () => {
  const apply = vi.fn();
  await render(<FontChooserDialog open mode="ui" systemFonts={DEFAULT_SYSTEM_FONTS}
    initialFamily="System UI" initialSize={19} initialLineHeight={1.55}
    onApply={apply} onClose={vi.fn()} />);
  const first = button("System UI");
  expect(document.querySelectorAll('[role="option"][tabindex="0"]')).toHaveLength(1);
  await act(async () => {
    first.dispatchEvent(new KeyboardEvent("keydown", { key: "ArrowDown", bubbles: true }));
  });
  expect(document.activeElement).toBe(button("Segoe UI"));
  expect(button("Segoe UI").getAttribute("aria-selected")).toBe("true");
  await search("pretendard");
  await act(async () => button("Pretendard").click());
  const plus = document.querySelector<HTMLButtonElement>(`button[aria-label="${ko["settings.increaseFont"]}"]`)!;
  await act(async () => plus.click());
  expect(plus.disabled).toBe(true);
  await act(async () => button(ko["common.applyFont"]).click());
  expect(apply).toHaveBeenCalledWith({ family: "Pretendard", size: 20, lineHeight: 1.55 });
});
