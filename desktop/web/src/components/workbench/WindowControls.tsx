import * as React from "react";
import { isTauri } from "@/bridge/client";
import { IS_MAC } from "@/lib/platform";
import { useI18n } from "@/lib/i18n";
import { cn } from "@/lib/utils";

async function loadCurrentWindow() {
  const { getCurrentWindow } = await import("@tauri-apps/api/window");
  return getCurrentWindow();
}

/** True when running inside the native macOS Tauri desktop window (Overlay traffic lights). */
export function isMacDesktopWindow(): boolean {
  return isTauri() && IS_MAC;
}

/** True when running inside a frameless Windows/Linux Tauri desktop window. */
export function isFramelessDesktopWindow(): boolean {
  return isTauri() && !IS_MAC;
}

/**
 * Tracks whether the native macOS window currently needs left-side traffic-light
 * clearance (true on macOS desktop unless the window is in native fullscreen).
 */
export function useMacTrafficLightInset(): boolean {
  const isMacApp = isMacDesktopWindow();
  const [inset, setInset] = React.useState(isMacApp);

  React.useEffect(() => {
    if (!isMacApp) return;
    let active = true;
    let unlisten: (() => void) | undefined;

    void loadCurrentWindow()
      .then((win) => {
        if (!active) return;
        const sync = () => {
          void win
            .isFullscreen()
            .then((fs) => {
              if (active) setInset(!fs);
            })
            .catch(() => {});
        };
        sync();
        return win.onResized(() => {
          sync();
        });
      })
      .then((fn) => {
        if (!fn) return;
        if (!active) fn();
        else unlisten = fn;
      })
      .catch(() => {});

    return () => {
      active = false;
      unlisten?.();
    };
  }, [isMacApp]);

  return inset;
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

interface WindowControlsProps {
  className?: string;
}

/**
 * Frameless Windows / Linux caption controls (Minimize, Maximize/Restore, Close)
 * integrated seamlessly into Rust Suite's 40px outer shell header.
 */
export function WindowControls({ className }: WindowControlsProps) {
  const { t } = useI18n();
  const frameless = isFramelessDesktopWindow();
  const [maximized, setMaximized] = React.useState(false);

  React.useEffect(() => {
    if (!frameless) return;
    let active = true;
    let unlisten: (() => void) | undefined;

    void loadCurrentWindow()
      .then((win) => {
        if (!active) return;
        const sync = () => {
          void win
            .isMaximized()
            .then((next) => {
              if (active) setMaximized(next);
            })
            .catch(() => {});
        };
        sync();
        return win.onResized(() => {
          sync();
        });
      })
      .then((fn) => {
        if (!fn) return;
        if (!active) fn();
        else unlisten = fn;
      })
      .catch(() => {});

    return () => {
      active = false;
      unlisten?.();
    };
  }, [frameless]);

  if (!frameless) return null;

  const handleMinimize = () => {
    void loadCurrentWindow()
      .then((win) => win.minimize())
      .catch(() => {});
  };

  const handleToggleMaximize = () => {
    void loadCurrentWindow()
      .then(async (win) => {
        await win.toggleMaximize();
        return win.isMaximized();
      })
      .then((next) => setMaximized(next))
      .catch(() => {});
  };

  const handleClose = () => {
    void loadCurrentWindow()
      .then((win) => win.close())
      .catch(() => {});
  };

  const maximizeLabel = maximized ? t("window.restore") : t("window.maximize");

  return (
    <div className={cn("flex h-10 shrink-0 items-center", className)}>
      <button
        type="button"
        onClick={handleMinimize}
        aria-label={t("window.minimize")}
        title={t("window.minimize")}
        className="inline-flex h-10 w-11 items-center justify-center text-muted-foreground transition-colors hover:bg-sidebar-accent hover:text-foreground active:bg-sidebar-accent/80 cursor-pointer focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-inset focus-visible:ring-ring"
      >
        <svg width="10" height="10" viewBox="0 0 10 10" fill="none" aria-hidden="true">
          <line
            x1="1"
            y1="5.5"
            x2="9"
            y2="5.5"
            stroke="currentColor"
            strokeWidth="1.1"
            shapeRendering="crispEdges"
          />
        </svg>
      </button>
      <button
        type="button"
        onClick={handleToggleMaximize}
        aria-label={maximizeLabel}
        title={maximizeLabel}
        className="inline-flex h-10 w-11 items-center justify-center text-muted-foreground transition-colors hover:bg-sidebar-accent hover:text-foreground active:bg-sidebar-accent/80 cursor-pointer focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-inset focus-visible:ring-ring"
      >
        {maximized ? (
          <svg width="10" height="10" viewBox="0 0 10 10" fill="none" aria-hidden="true">
            <path
              d="M3 2.5V1.5H8.5V7H7.5"
              stroke="currentColor"
              strokeWidth="1.1"
              shapeRendering="crispEdges"
            />
            <rect
              x="1.5"
              y="3"
              width="5.5"
              height="5.5"
              stroke="currentColor"
              strokeWidth="1.1"
              shapeRendering="crispEdges"
            />
          </svg>
        ) : (
          <svg width="10" height="10" viewBox="0 0 10 10" fill="none" aria-hidden="true">
            <rect
              x="1.5"
              y="1.5"
              width="7"
              height="7"
              stroke="currentColor"
              strokeWidth="1.1"
              shapeRendering="crispEdges"
            />
          </svg>
        )}
      </button>
      <button
        type="button"
        onClick={handleClose}
        aria-label={t("window.close")}
        title={t("window.close")}
        className="inline-flex h-10 w-11 items-center justify-center text-muted-foreground transition-colors hover:bg-destructive hover:text-destructive-foreground active:bg-destructive/90 cursor-pointer focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-inset focus-visible:ring-ring"
      >
        <svg width="10" height="10" viewBox="0 0 10 10" fill="none" aria-hidden="true">
          <path
            d="M1.75 1.75L8.25 8.25M8.25 1.75L1.75 8.25"
            stroke="currentColor"
            strokeWidth="1.15"
            strokeLinecap="round"
          />
        </svg>
      </button>
    </div>
  );
}
