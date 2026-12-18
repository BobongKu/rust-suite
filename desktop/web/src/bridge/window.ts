import { isTauri } from "./runtime";

export async function loadCurrentWindow() {
  const { getCurrentWindow } = await import("@tauri-apps/api/window");
  return getCurrentWindow();
}

/**
 * Syncs native OS window theme (macOS traffic-light frame / Windows DWM border)
 * with the active Light/Dark palette.
 */
export function syncNativeWindowTheme(dark: boolean): void {
  if (!isTauri()) return;
  void loadCurrentWindow()
    .then((win) => win.setTheme(dark ? "dark" : "light"))
    .catch(() => {});
}
