import * as React from "react";
import { isTauri } from "@/bridge/runtime";
import { loadCurrentWindow } from "@/bridge/window";

// Keep a single native subscription while the current save policy changes.
export function useWindowClose(
  ready: boolean,
  leave: (proceed: () => Promise<void>) => Promise<boolean>,
  showError: (error: unknown) => void,
) {
  const latest = React.useRef({ leave, showError });
  React.useLayoutEffect(() => { latest.current = { leave, showError }; }, [leave, showError]);

  // The frameless X can be clicked before the native listener is registered.
  const requestClose = React.useCallback(async () => {
    await latest.current.leave(async () => {
      const win = await loadCurrentWindow();
      await win.destroy();
    }).catch(latest.current.showError);
  }, []);

  React.useEffect(() => {
    if (!ready || !isTauri()) return;
    let disposed = false;
    let stop: (() => void) | undefined;
    void loadCurrentWindow().then(async win => {
      if (disposed) return;
      const unlisten = await win.onCloseRequested(async event => {
        event.preventDefault();
        if (!disposed) await requestClose();
      });
      if (disposed) unlisten();
      else stop = unlisten;
    }).catch(error => { if (!disposed) latest.current.showError(error); });
    return () => { disposed = true; stop?.(); };
  }, [ready, requestClose]);

  return requestClose;
}
