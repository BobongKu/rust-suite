import * as React from "react";
import { ArrowDown, ArrowUp, RotateCcw } from "lucide-react";
import { cn } from "@/lib/utils";
import { type EditorViewConfig } from "@/lib/preferences";
import { Button } from "@/components/ui/button";
import { Switch } from "@/components/ui/switch";
import { handleTableRowKeyDown } from "../controls";

export function EditorViewsTable({
  title,
  description,
  views,
  defaults,
  onChange,
}: {
  title: string;
  description: string;
  views: EditorViewConfig[];
  defaults: EditorViewConfig[];
  onChange: (next: EditorViewConfig[]) => void;
}) {
  const [selectedId, setSelectedId] = React.useState<string | null>(views[0]?.id ?? null);
  const selectedIndex = views.findIndex((v) => v.id === selectedId);

  const handleMove = (delta: -1 | 1) => {
    if (selectedIndex < 0) return;
    const target = selectedIndex + delta;
    if (target < 0 || target >= views.length) return;
    const next = [...views];
    const [item] = next.splice(selectedIndex, 1);
    next.splice(target, 0, item);
    onChange(next);
  };

  const handleToggleEnabled = (id: string, enabled: boolean) => {
    if (id === "raw" && !enabled) return;
    const next = views.map((v) => (v.id === id ? { ...v, enabled } : v));
    onChange(next);
  };

  const handleToggleWrap = (id: string, wrap: boolean) => {
    const next = views.map((v) => (v.id === id ? { ...v, wrap } : v));
    onChange(next);
  };

  return (
    <section className="flex flex-col gap-2.5 border-b border-border px-5 py-4">
      <div className="flex flex-wrap items-center justify-between gap-2">
        <div>
          <h2 className="text-xs font-semibold text-foreground">{title}</h2>
          <p className="mt-0.5 text-xs text-muted-foreground">{description}</p>
        </div>
        <Button
          type="button"
          variant="outline"
          size="xs"
          onClick={() => {
            onChange(defaults.map((d) => ({ ...d })));
            setSelectedId(defaults[0]?.id ?? null);
          }}
        >
          <RotateCcw className="h-3 w-3" /> Restore defaults
        </Button>
      </div>

      <div className="flex items-start gap-3">
        <div
          tabIndex={0}
          role="region"
          aria-label={title}
          className="min-w-0 flex-1 overflow-auto overscroll-contain rounded-md border border-border bg-card focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring"
        >
          <table className="w-full text-left text-xs">
            <thead className="border-b border-border bg-muted/50 text-xs text-muted-foreground">
              <tr>
                <th className="px-3 py-1.5 font-medium">Type</th>
                <th className="w-28 px-3 py-1.5 font-medium">Show</th>
                <th className="w-28 px-3 py-1.5 font-medium">Wrap text</th>
              </tr>
            </thead>
            <tbody>
              {views.map((view, idx) => {
                const isSelected = selectedId === view.id;
                const isRaw = view.id === "raw";
                const isHex = view.id === "hex";
                return (
                  <tr
                    key={view.id}
                    tabIndex={0}
                    aria-selected={isSelected}
                    onClick={() => setSelectedId(view.id)}
                    onKeyDown={(e) =>
                      handleTableRowKeyDown(e, idx, views.length, (nextIdx) =>
                        setSelectedId(views[nextIdx]?.id ?? null),
                      )
                    }
                    className={cn(
                      "border-b border-border/60 last:border-b-0 cursor-pointer transition-colors focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-inset focus-visible:ring-ring",
                      isSelected ? "bg-[var(--selection-bg)]" : "hover:bg-accent/30",
                    )}
                  >
                    <td className="px-3 py-2 font-medium text-foreground">{view.label}</td>
                    <td className="px-3 py-2" onClick={(e) => e.stopPropagation()}>
                      <Switch
                        checked={isRaw ? true : view.enabled}
                        disabled={isRaw}
                        aria-label={`Show ${view.label} in ${title}`}
                        onCheckedChange={(checked) => handleToggleEnabled(view.id, checked)}
                      />
                    </td>
                    <td className="px-3 py-2" onClick={(e) => e.stopPropagation()}>
                      {isHex ? (
                        <span className="text-xs text-muted-foreground">Fixed</span>
                      ) : (
                        <Switch
                          checked={view.wrap}
                          aria-label={`Wrap text for ${view.label} in ${title}`}
                          onCheckedChange={(checked) => handleToggleWrap(view.id, checked)}
                        />
                      )}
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
            disabled={selectedIndex <= 0}
            onClick={() => handleMove(-1)}
            className="w-full"
          >
            <ArrowUp className="h-3.5 w-3.5" /> Up
          </Button>
          <Button
            type="button"
            variant="outline"
            size="sm"
            disabled={selectedIndex < 0 || selectedIndex >= views.length - 1}
            onClick={() => handleMove(1)}
            className="w-full"
          >
            <ArrowDown className="h-3.5 w-3.5" /> Down
          </Button>
        </div>
      </div>
    </section>
  );
}
