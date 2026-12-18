import * as React from "react";
import { backend } from "@/bridge/client";
import type { SystemFontsDto } from "@/bridge/types";
import { DEFAULT_SYSTEM_FONTS } from "./fonts";

// Font discovery is independent of the other pages. Keep the curated list on failure.
export function useSystemFonts(enabled: boolean) {
  const [systemFonts, setSystemFonts] = React.useState<SystemFontsDto>(DEFAULT_SYSTEM_FONTS);
  React.useEffect(() => {
    if (!enabled) return;
    let active = true;
    void backend.listSystemFonts().then(fonts => {
      if (!active) return;
      setSystemFonts({
        ui: fonts.ui.length > 0 ? fonts.ui : DEFAULT_SYSTEM_FONTS.ui,
        mono: fonts.mono.length > 0 ? fonts.mono : DEFAULT_SYSTEM_FONTS.mono,
        all: fonts.all,
      });
    }).catch(() => {
      if (active) setSystemFonts(DEFAULT_SYSTEM_FONTS);
    });
    return () => { active = false; };
  }, [enabled]);
  return systemFonts;
}
