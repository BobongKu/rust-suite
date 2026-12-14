import * as React from "react";
import {
  ChevronsDownUp,
  ChevronsUpDown,
  PanelLeft,
  PanelRight,
  Settings,
  X,
} from "lucide-react";
import { cn } from "@/lib/utils";
import { Button } from "@/components/ui/button";

export interface RailTab {
  id: string;
  label: string;
  icon: React.ReactNode;
  content: React.ReactNode;
}

interface RightRailDockProps {
  tabs: RailTab[];
  defaultOpenId?: string | null;
  widthClass?: string;
  onOpenSettings?: () => void;
  onExpandAll?: () => void;
  onCollapseAll?: () => void;
}

/**
 * Far-right 34px vertical rotated tab rail + collapsible side panel.
 * Reused across Proxy/Target (Inspector, Notes), Repeater (+ Custom actions),
 * Intruder (Payloads, Resource pool, Settings), and Decoder (Recipe, Library, Keys, Analysis).
 */
export function RightRailDock({
  tabs,
  defaultOpenId,
  widthClass = "w-[320px]",
  onOpenSettings,
  onExpandAll,
  onCollapseAll,
}: RightRailDockProps) {
  const [activeId, setActiveId] = React.useState<string | null>(
    defaultOpenId === undefined ? (tabs[0]?.id ?? null) : defaultOpenId,
  );
  const [dockSide, setDockSide] = React.useState<"right" | "left">("right");

  const activeTab = tabs.find((t) => t.id === activeId) ?? null;

  return (
    <div className="flex h-full shrink-0 bg-[var(--chrome)]">
      {activeTab && (
        <aside
          aria-label={activeTab.label}
          className={cn(
            "flex h-full flex-col border-l border-border bg-card min-w-0",
            widthClass,
          )}
        >
          {/* Dock panel header: 36px height aligned pixel-for-pixel with MessageViewer */}
          <div className="flex h-9 shrink-0 items-center justify-between border-b border-border bg-[var(--chrome)] px-3">
            <span className="text-xs font-semibold text-foreground">{activeTab.label}</span>
            <div className="flex items-center gap-0.5">
              <Button
                variant={dockSide === "left" ? "secondary" : "ghost"}
                size="icon-xs"
                onClick={() => setDockSide("left")}
                aria-label="Dock left"
                title="Dock left"
              >
                <PanelLeft className="h-3.5 w-3.5" />
              </Button>
              <Button
                variant={dockSide === "right" ? "secondary" : "ghost"}
                size="icon-xs"
                onClick={() => setDockSide("right")}
                aria-label="Dock right"
                title="Dock right"
              >
                <PanelRight className="h-3.5 w-3.5" />
              </Button>
              {onExpandAll && (
                <Button
                  variant="ghost"
                  size="icon-xs"
                  onClick={onExpandAll}
                  aria-label="Expand all sections"
                  title="Expand all"
                >
                  <ChevronsUpDown className="h-3.5 w-3.5" />
                </Button>
              )}
              {onCollapseAll && (
                <Button
                  variant="ghost"
                  size="icon-xs"
                  onClick={onCollapseAll}
                  aria-label="Collapse all sections"
                  title="Collapse all"
                >
                  <ChevronsDownUp className="h-3.5 w-3.5" />
                </Button>
              )}
              <Button
                variant="ghost"
                size="icon-xs"
                onClick={() => setActiveId(null)}
                aria-label={`Close ${activeTab.label}`}
                title="Close panel"
              >
                <X className="h-3.5 w-3.5" />
              </Button>
            </div>
          </div>

          <div className="flex-1 overflow-y-auto">{activeTab.content}</div>
        </aside>
      )}

      {/* Far-right vertical rotated rail */}
      <div className="flex w-8 shrink-0 flex-col items-center justify-between border-l border-border bg-[var(--chrome)] py-1.5">
        <div className="flex w-full flex-col items-center gap-1 px-0.5">
          {tabs.map((tab) => {
            const active = tab.id === activeId;
            return (
              <button
                key={tab.id}
                type="button"
                aria-pressed={active}
                onClick={() => setActiveId(active ? null : tab.id)}
                className={cn(
                  "flex w-full flex-col items-center gap-1.5 rounded-md py-2.5 text-xs font-medium transition-colors cursor-pointer focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring",
                  active
                    ? "bg-background text-foreground font-semibold shadow-2xs ring-1 ring-border/80"
                    : "text-muted-foreground hover:bg-accent hover:text-foreground",
                )}
              >
                <span className={cn("[&_svg]:size-3.5", active && "text-[var(--brand-accent)]")}>
                  {tab.icon}
                </span>
                <span className="vertical-rail-text select-none tracking-tight">
                  {tab.label}
                </span>
              </button>
            );
          })}
        </div>

        {onOpenSettings && (
          <Button
            variant="ghost"
            size="icon-xs"
            onClick={onOpenSettings}
            aria-label="Side panel settings"
            title="Side panel settings"
            className="mb-1"
          >
            <Settings className="h-3.5 w-3.5" />
          </Button>
        )}
      </div>
    </div>
  );
}
