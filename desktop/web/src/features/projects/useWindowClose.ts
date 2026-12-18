import * as React from "react";
import { isTauri } from "@/bridge/runtime";
import { loadCurrentWindow } from "@/bridge/window";

// Keep a single native subscription while the current save policy changes.
export function useWindowClose(
  ready: boolean,
  leave: (proceed: () => Promise<void>) => Promise<boolean>,
  showError: (error: unknown) => void,
) {
  const closeGate = React.useRef(leave);
  React.useLayoutEffect(() => { closeGate.current = leave; }, [leave]);
  React.useEffect(() => {
    if (!ready || !isTauri()) return;
    let disposed = false;
    let stop: (() => void) | undefined;
    void loadCurrentWindow().then(async win => {
      if (disposed) return;
      const unlisten = await win.onCloseRequested(async event => {
        event.preventDefault();
        if (!disposed) await closeGate.current(() => win.destroy()).catch(showError);
      });
      if (disposed) unlisten();
      else stop = unlisten;
    }).catch(showError);
    return () => { disposed = true; stop?.(); };
  }, [ready, showError]);
}
