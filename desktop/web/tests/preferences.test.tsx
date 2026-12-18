// @vitest-environment jsdom
import * as React from "react";
import { act } from "react";
import { createRoot, type Root } from "react-dom/client";
import { afterEach, beforeEach, expect, it, vi } from "vitest";
import { PreferencesProvider, usePreferences } from "@/lib/preferences";

const store = vi.hoisted(() => ({
  getSettings: vi.fn<() => Promise<Record<string, string>>>(),
  setSetting: vi.fn<(key: string, value: string) => Promise<void>>(),
}));
vi.mock("@/bridge/client", () => ({ backend: store }));
vi.mock("@/bridge/window", () => ({ syncNativeWindowTheme: vi.fn() }));

let root: Root;
let ui: ReturnType<typeof usePreferences>;
function Probe() {
  ui = usePreferences();
  return null;
}
const mount = async () => act(async () => {
  root.render(<React.StrictMode><PreferencesProvider><Probe /></PreferencesProvider></React.StrictMode>);
});
const restart = async () => {
  await act(async () => root.render(null));
  await mount();
};
const lastWrite = () => JSON.parse(store.setSetting.mock.calls.at(-1)![1]);

beforeEach(() => {
  vi.stubGlobal("IS_REACT_ACT_ENVIRONMENT", true);
  localStorage.clear();
  store.getSettings.mockReset().mockResolvedValue({});
  store.setSetting.mockReset().mockResolvedValue(undefined);
  root = createRoot(document.body.appendChild(document.createElement("div")));
});
afterEach(async () => {
  await act(async () => root.unmount());
  document.body.replaceChildren();
  vi.unstubAllGlobals();
});

it("merges quick edits with untouched fields from a slow startup read", async () => {
  let finish!: (settings: Record<string, string>) => void;
  store.getSettings.mockReturnValue(new Promise(resolve => { finish = resolve; }));
  await mount();
  await act(async () => {
    ui.updatePrefs({ uiFontSize: 14 });
    ui.updatePrefs({ uiFontSize: 17 });
    ui.updatePrefs({ language: "en" });
  });
  expect(ui.prefs.uiFontSize).toBe(17);
  expect(store.setSetting).not.toHaveBeenCalled();
  await act(async () => finish({ "ui.language": "ko", "ui.colorTheme": "nord" }));
  expect(ui.prefs).toMatchObject({ colorTheme: "nord", language: "en", uiFontSize: 17 });
  expect(lastWrite()).toEqual(ui.prefs);
  expect(store.setSetting).toHaveBeenCalledTimes(1);
});

it("retries failed edits after restart without replaying unrelated cached values", async () => {
  store.getSettings.mockResolvedValue({ "ui.language": "ko", "ui.colorTheme": "nord" });
  await mount();
  store.setSetting.mockRejectedValueOnce(new Error("disk full"));
  await act(async () => ui.updatePrefs({ language: "en" }));
  expect(ui.writeError).toBe(true);
  store.getSettings.mockResolvedValue({ "ui.language": "ko", "ui.colorTheme": "github-light" });
  await restart();
  expect(ui.prefs).toMatchObject({ language: "en", colorTheme: "github-light" });
  expect(ui.writeError).toBe(false);
  expect(lastWrite()).toEqual(ui.prefs);
  expect(store.setSetting).toHaveBeenCalledTimes(2);
  await restart();
  expect(ui.prefs.language).toBe("ko");
  expect(store.setSetting).toHaveBeenCalledTimes(2);
});

it("never overwrites unread preferences when the store is unavailable", async () => {
  store.getSettings.mockRejectedValue(new Error("busy"));
  await mount();
  await act(async () => ui.updatePrefs({ uiFontSize: 15 }));
  expect(store.setSetting).not.toHaveBeenCalled();
  expect(ui.writeError).toBe(true);
  store.getSettings.mockResolvedValue({ "ui.language": "en" });
  await act(async () => ui.updatePrefs({ colorTheme: "nord" }));
  expect(ui.writeError).toBe(false);
  expect(lastWrite()).toMatchObject({ uiFontSize: 15, language: "en", colorTheme: "nord" });
});

it("keeps only the newest queued snapshot when a slow write fails", async () => {
  await mount();
  let fail!: (error: Error) => void;
  store.setSetting.mockReturnValueOnce(new Promise((_, reject) => { fail = reject; }));
  await act(async () => ui.updatePrefs({ language: "en" }));
  await act(async () => {
    ui.updatePrefs({ uiFontSize: 15 });
    ui.updatePrefs({ uiFontSize: 19 });
  });
  expect(store.setSetting).toHaveBeenCalledTimes(1);
  await act(async () => fail(new Error("busy")));
  expect(store.setSetting).toHaveBeenCalledTimes(2);
  expect(lastWrite()).toMatchObject({ uiFontSize: 19, language: "en" });
  expect(ui.writeError).toBe(false);
});

it("ignores a delayed startup response after remount and keeps the newer changes", async () => {
  let finish!: (settings: Record<string, string>) => void;
  store.getSettings.mockReturnValue(new Promise(resolve => { finish = resolve; }));
  await mount();
  await act(async () => ui.updatePrefs({ language: "en" }));
  store.getSettings.mockResolvedValue({ "ui.colorTheme": "nord" });
  await restart();
  await act(async () => ui.updatePrefs({ uiFontSize: 18 }));
  await act(async () => finish({ "ui.colorTheme": "rust-light" }));
  expect(lastWrite()).toMatchObject({ language: "en", colorTheme: "nord", uiFontSize: 18 });
});

it("keeps untouched arrays out of pending keys when only a font was edited", async () => {
  let finish!: (settings: Record<string, string>) => void;
  store.getSettings.mockReturnValue(new Promise(resolve => { finish = resolve; }));
  const key = "rustsuite.ui.preferences.v1";
  localStorage.setItem(key, JSON.stringify({ clipboardHistory: ["cached"], inspectorWidgets: [] }));
  await mount();
  await act(async () => ui.updatePrefs({ uiFontSize: 16 }));
  expect(JSON.parse(localStorage.getItem(key)!)._pendingKeys).toEqual(["uiFontSize"]);
  const saved = {
    clipboardHistory: ["saved"],
    inspectorWidgets: ui.prefs.inspectorWidgets.map(widget => ({ ...widget, visible: false })),
  };
  await act(async () => finish({ "ui.prefs.json": JSON.stringify(saved) }));
  expect(lastWrite()).toMatchObject({ ...saved, uiFontSize: 16 });
});

it("applies an early theme mode change using the saved preset for that mode", async () => {
  let finish!: (settings: Record<string, string>) => void;
  store.getSettings.mockReturnValue(new Promise(resolve => { finish = resolve; }));
  await mount();
  await act(async () => ui.updatePrefs({ theme: "dark" }));
  const saved = { colorTheme: "github-light", lastDarkTheme: "nord" };
  await act(async () => finish({ "ui.prefs.json": JSON.stringify(saved) }));
  expect(lastWrite()).toMatchObject({ theme: "dark", colorTheme: "nord", lastLightTheme: "github-light" });
});

it("retains an explicit preset across a second mode change made before loading", async () => {
  let finish!: (settings: Record<string, string>) => void;
  store.getSettings.mockReturnValue(new Promise(resolve => { finish = resolve; }));
  await mount();
  await act(async () => {
    ui.updatePrefs({ colorTheme: "nord" });
    ui.updatePrefs({ theme: "light" });
  });
  await act(async () => finish({ "ui.colorTheme": "github-light" }));
  expect(lastWrite()).toMatchObject({ theme: "light", colorTheme: "github-light", lastDarkTheme: "nord" });
});
