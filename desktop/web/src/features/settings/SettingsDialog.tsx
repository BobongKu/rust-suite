import * as React from "react";
import { usePreferences } from "@/lib/preferences";
import { isInterfacePage, normalizePage, type InterfacePageId, type SettingsPageId } from "./navigation";
import { SettingsFrame } from "./SettingsFrame";
import { FontChooserDialog } from "./FontChooserDialog";
import { HotkeySettings } from "./HotkeySettings";
import { SidePanelSettings } from "./SidePanelSettings";
import { DisplaySettings } from "./DisplaySettings";
import { EditorSettings } from "./editor/EditorSettings";
import { WorkbenchSettings, type WorkbenchSettingsProps } from "./WorkbenchSettings";
import { useSystemFonts } from "./useSystemFonts";

interface SettingsDialogProps extends WorkbenchSettingsProps {
  open: boolean;
  onOpenChange: (open: boolean) => void;
  initialPage?: string;
  onCharsetChanged?: () => void;
}

export function SettingsDialog({
  open,
  onOpenChange,
  initialPage = "tools.proxy",
  onCharsetChanged,
  ...workbench
}: SettingsDialogProps) {
  const { prefs, updatePrefs } = usePreferences();
  const [selected, setSelected] = React.useState<SettingsPageId>(() =>
    normalizePage(initialPage),
  );

  const [fontChooserOpen, setFontChooserOpen] = React.useState(false);
  const [fontChooserMode, setFontChooserMode] = React.useState<"editor" | "ui">("editor");
  const systemFonts = useSystemFonts(open);

  const chooseFont = (mode: "editor" | "ui") => {
    setFontChooserMode(mode);
    setFontChooserOpen(true);
  };

  // Inspector widget selection
  const [selectedWidgetId, setSelectedWidgetId] = React.useState<string | null>(
    prefs.inspectorWidgets[0]?.id ?? null,
  );

  // Hotkeys search
  const [hotkeyQuery, setHotkeyQuery] = React.useState("");

  React.useEffect(() => {
    if (!open) {
      setFontChooserOpen(false);
      setHotkeyQuery("");
      return;
    }
    setSelected(normalizePage(initialPage));
    if (initialPage === "ui.editor.font") {
      chooseFont("editor");
    } else if (initialPage === "ui.charset") {
      const timer = window.setTimeout(() => {
        const el = document.getElementById("settings-character-sets");
        const reduceMotion = window.matchMedia?.("(prefers-reduced-motion: reduce)").matches;
        el?.scrollIntoView({ behavior: reduceMotion ? "instant" : "smooth", block: "start" });
      }, 60);
      return () => window.clearTimeout(timer);
    }
  }, [open, initialPage]);

  // Adding a ui.* entry in the tree requires a matching page here.
  const interfacePages: Record<InterfacePageId, React.ReactElement> = {
    "ui.sidepanel": (
      <SidePanelSettings selectedWidgetId={selectedWidgetId} setSelectedWidgetId={setSelectedWidgetId} />
    ),
    "ui.editor": (
      <EditorSettings onChooseFont={() => chooseFont("editor")} onCharsetChanged={onCharsetChanged} />
    ),
    "ui.hotkeys": <HotkeySettings hotkeyQuery={hotkeyQuery} setHotkeyQuery={setHotkeyQuery} />,
    "ui.display": (
      <DisplaySettings onChooseFont={() => chooseFont("ui")} />
    ),
  };

  return (
    <>
      <SettingsFrame open={open} onOpenChange={onOpenChange} selected={selected} onSelect={setSelected}>
        <WorkbenchSettings {...workbench} selected={selected} />
        {isInterfacePage(selected) && interfacePages[selected]}
      </SettingsFrame>

      <FontChooserDialog
        open={fontChooserOpen}
        mode={fontChooserMode}
        systemFonts={systemFonts}
        initialFamily={
          fontChooserMode === "editor" ? prefs.editorFontFamily : prefs.uiFontFamily
        }
        initialSize={fontChooserMode === "editor" ? prefs.editorFontSize : prefs.uiFontSize}
        initialLineHeight={prefs.editorLineHeight}
        onClose={() => setFontChooserOpen(false)}
        onApply={({ family, size, lineHeight }) => {
          if (fontChooserMode === "editor") {
            updatePrefs({
              editorFontFamily: family,
              editorFontSize: size,
              editorLineHeight: lineHeight,
            });
          } else {
            updatePrefs({
              uiFontFamily: family,
              uiFontSize: size,
            });
          }
          setFontChooserOpen(false);
        }}
      />
    </>
  );
}
