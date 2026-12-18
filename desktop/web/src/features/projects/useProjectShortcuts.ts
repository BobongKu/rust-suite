import * as React from "react";

export function useProjectShortcuts(
  ready: boolean,
  save: () => void,
  changeSaveAs: (open: boolean) => void,
) {
  React.useEffect(() => {
    if (!ready) return;
    const onKey = (event: KeyboardEvent) => {
      if (event.defaultPrevented || event.isComposing || event.keyCode === 229) return;
      if (!(event.metaKey || event.ctrlKey) || event.key.toLowerCase() !== "s") return;
      event.preventDefault();
      if (document.querySelector('[role="dialog"], [role="alertdialog"]')) return;
      if (event.shiftKey) changeSaveAs(true);
      else save();
    };
    window.addEventListener("keydown", onKey);
    return () => window.removeEventListener("keydown", onKey);
  }, [ready, save, changeSaveAs]);
}
