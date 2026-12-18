import { ArrowDown, ArrowUp, RotateCcw, SlidersHorizontal } from "lucide-react";
import { cn } from "@/lib/utils";
import { useI18n } from "@/lib/i18n";
import { DEFAULT_INSPECTOR_WIDGETS, usePreferences, type InspectorWidgetConfig } from "@/lib/preferences";
import { Button } from "@/components/ui/button";
import { Switch } from "@/components/ui/switch";
import { handleTableRowKeyDown } from "./controls";

interface SidePanelSettingsProps {
  selectedWidgetId: string | null;
  setSelectedWidgetId: (id: string | null) => void;
}

export function SidePanelSettings({ selectedWidgetId, setSelectedWidgetId }: SidePanelSettingsProps) {
  const { t } = useI18n();
  const { prefs, updatePrefs } = usePreferences();
  const selectedWidgetIndex = prefs.inspectorWidgets.findIndex(
    (w) => w.id === selectedWidgetId,
  );

  const handleMoveInspectorWidget = (delta: -1 | 1) => {
    if (selectedWidgetIndex < 0) return;
    const target = selectedWidgetIndex + delta;
    if (target < 0 || target >= prefs.inspectorWidgets.length) return;
    const next = [...prefs.inspectorWidgets];
    const [item] = next.splice(selectedWidgetIndex, 1);
    next.splice(target, 0, item);
    updatePrefs({ inspectorWidgets: next });
  };

  const handleUpdateInspectorWidget = (
    id: string,
    patch: Partial<InspectorWidgetConfig>,
  ) => {
    const next = prefs.inspectorWidgets.map((w) => (w.id === id ? { ...w, ...patch } : w));
    updatePrefs({ inspectorWidgets: next });
  };

  return (
    <div className="flex flex-col">
      {/* Default side panel layout */}
      <section className="flex flex-col gap-3 border-b border-border px-5 py-4">
        <div className="flex items-center gap-1.5">
          <SlidersHorizontal className="h-3.5 w-3.5 text-muted-foreground shrink-0" />
          <h2 className="text-xs font-semibold text-foreground">
            Default side panel layout
          </h2>
        </div>
        <p className="text-xs text-muted-foreground max-w-[78ch]">
          Choose the default initial expansion behavior for Inspector and Notes side
          panels across workbench tools.
        </p>

        <div className="flex flex-col gap-4 rounded-md border border-border bg-background/50 p-4">
          <div className="flex flex-wrap items-center justify-between gap-3">
            <div>
              <div className="text-xs font-medium text-foreground">
                Display mode
              </div>
              <div className="text-xs text-muted-foreground">
                Control whether side panels expand automatically when opening a tool
              </div>
            </div>
            <div className="inline-flex rounded-sm border border-border bg-secondary p-0.5">
              {(
                [
                  { id: "auto-expanded", label: "Auto-expanded" },
                  { id: "always-collapsed", label: "Always collapsed" },
                ] as const
              ).map((mode) => (
                <Button
                  key={mode.id}
                  type="button"
                  variant={
                    prefs.sidePanelDisplayMode === mode.id ? "default" : "ghost"
                  }
                  size="xs"
                  aria-pressed={prefs.sidePanelDisplayMode === mode.id}
                  onClick={() => updatePrefs({ sidePanelDisplayMode: mode.id })}
                  className="h-6 rounded-xs px-3 text-xs"
                >
                  {mode.label}
                </Button>
              ))}
            </div>
          </div>
        </div>
      </section>

      {/* Inspector widgets */}
      <section className="flex flex-col gap-3 px-5 py-4">
        <div className="flex flex-wrap items-center justify-between gap-2">
          <div>
            <h2 className="text-xs font-semibold text-foreground">
              {t("settings.inspectorWidgets")}
            </h2>
            <p className="mt-0.5 text-xs text-muted-foreground">
              Configure which Inspector widgets appear, their vertical order,
              whether they auto-expand, and whether empty sections stay visible.
            </p>
          </div>
          <Button
            type="button"
            variant="outline"
            size="xs"
            onClick={() => {
              updatePrefs({
                inspectorWidgets: DEFAULT_INSPECTOR_WIDGETS.map((w) => ({ ...w })),
              });
              setSelectedWidgetId(DEFAULT_INSPECTOR_WIDGETS[0]?.id ?? null);
            }}
          >
            <RotateCcw className="h-3 w-3" /> {t("common.restoreDefaults")}
          </Button>
        </div>

        <div className="flex items-start gap-3">
          <div
            tabIndex={0}
            role="region"
            aria-label="Inspector widgets table"
            className="min-w-0 flex-1 overflow-auto overscroll-contain rounded-md border border-border bg-card focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring"
          >
            <table className="w-full text-left text-xs">
              <thead className="border-b border-border bg-muted/50 text-xs text-muted-foreground">
                <tr>
                  <th className="px-3 py-1.5 font-medium">Widget</th>
                  <th className="w-24 px-3 py-1.5 font-medium">Show</th>
                  <th className="w-28 px-3 py-1.5 font-medium">Auto-expand</th>
                  <th className="w-36 px-3 py-1.5 font-medium">Show when empty</th>
                </tr>
              </thead>
              <tbody>
                {prefs.inspectorWidgets.map((widget, idx) => {
                  const isSelected = selectedWidgetId === widget.id;
                  return (
                    <tr
                      key={widget.id}
                      tabIndex={0}
                      aria-selected={isSelected}
                      onClick={() => setSelectedWidgetId(widget.id)}
                      onKeyDown={(e) =>
                        handleTableRowKeyDown(
                          e,
                          idx,
                          prefs.inspectorWidgets.length,
                          (nextIdx) =>
                            setSelectedWidgetId(
                              prefs.inspectorWidgets[nextIdx]?.id ?? null,
                            ),
                        )
                      }
                      className={cn(
                        "border-b border-border/60 last:border-b-0 cursor-pointer transition-colors focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-inset focus-visible:ring-ring",
                        isSelected ? "bg-[var(--selection-bg)]" : "hover:bg-accent/30",
                      )}
                    >
                      <td className="px-3 py-2 font-medium text-foreground">
                        {widget.label}
                      </td>
                      <td
                        className="px-3 py-2"
                        onClick={(e) => e.stopPropagation()}
                      >
                        <Switch
                          checked={widget.visible}
                          aria-label={`Show ${widget.label} widget`}
                          onCheckedChange={(checked) =>
                            handleUpdateInspectorWidget(widget.id, {
                              visible: checked,
                            })
                          }
                        />
                      </td>
                      <td
                        className="px-3 py-2"
                        onClick={(e) => e.stopPropagation()}
                      >
                        <Switch
                          checked={widget.autoExpand}
                          disabled={!widget.visible}
                          aria-label={`Auto-expand ${widget.label} widget`}
                          onCheckedChange={(checked) =>
                            handleUpdateInspectorWidget(widget.id, {
                              autoExpand: checked,
                            })
                          }
                        />
                      </td>
                      <td
                        className="px-3 py-2"
                        onClick={(e) => e.stopPropagation()}
                      >
                        <Switch
                          checked={widget.showWhenEmpty}
                          disabled={!widget.visible}
                          aria-label={`Show ${widget.label} when empty`}
                          onCheckedChange={(checked) =>
                            handleUpdateInspectorWidget(widget.id, {
                              showWhenEmpty: checked,
                            })
                          }
                        />
                      </td>
                    </tr>
                  );
                })}
              </tbody>
            </table>
          </div>

          <div className="flex w-20 shrink-0 flex-col gap-1.5">
            <Button
              type="button"
              variant="outline"
              size="sm"
              disabled={selectedWidgetIndex <= 0}
              onClick={() => handleMoveInspectorWidget(-1)}
              className="w-full"
            >
              <ArrowUp className="h-3.5 w-3.5" /> {t("common.up")}
            </Button>
            <Button
              type="button"
              variant="outline"
              size="sm"
              disabled={
                selectedWidgetIndex < 0 ||
                selectedWidgetIndex >= prefs.inspectorWidgets.length - 1
              }
              onClick={() => handleMoveInspectorWidget(1)}
              className="w-full"
            >
              <ArrowDown className="h-3.5 w-3.5" /> {t("common.down")}
            </Button>
          </div>
        </div>
      </section>
    </div>
  );
}
