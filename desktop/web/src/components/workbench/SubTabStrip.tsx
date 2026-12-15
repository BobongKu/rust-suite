import * as React from "react";
import { Plus, Search, Settings, X } from "lucide-react";
import { cn } from "@/lib/utils";
import { Button } from "@/components/ui/button";

export interface ToolHeaderProps {
  title: string;
  badge?: React.ReactNode;
  leftSlot?: React.ReactNode;
  rightSlot?: React.ReactNode;
  onOpenSettings?: () => void;
  settingsLabel?: string;
}

/**
 * Unified 40px workspace header used by single-surface tools (Logger, Organizer,
 * Comparer, Collaborator) so every one of the 10 tabs shares identical top chrome
 * height, surface tone, border rhythm, and control alignment.
 */
export function ToolHeader({
  title,
  badge,
  leftSlot,
  rightSlot,
  onOpenSettings,
  settingsLabel = "Settings",
}: ToolHeaderProps) {
  return (
    <div className="flex h-10 shrink-0 items-center justify-between gap-3 border-b border-border bg-[var(--chrome)] px-3">
      <div className="flex min-w-0 items-center gap-2">
        <h2 className="truncate text-xs font-semibold tracking-tight text-foreground">
          {title}
        </h2>
        {badge}
        {leftSlot && (
          <>
            <span className="h-3.5 w-px shrink-0 bg-border" aria-hidden="true" />
            <div className="flex min-w-0 items-center gap-1.5">{leftSlot}</div>
          </>
        )}
      </div>
      <div className="flex shrink-0 items-center gap-1.5">
        {rightSlot}
        {onOpenSettings && (
          <Button
            type="button"
            variant="ghost"
            size="icon-xs"
            onClick={onOpenSettings}
            aria-label={settingsLabel}
            title={settingsLabel}
          >
            <Settings className="h-3.5 w-3.5" />
          </Button>
        )}
      </div>
    </div>
  );
}

export interface SubTabItem {
  id: string;
  label: string;
  dot?: boolean;
  isSettingsLauncher?: boolean;
}

interface SubTabStripProps {
  tabs: SubTabItem[];
  activeId: string;
  onSelect: (id: string) => void;
  rightSlot?: React.ReactNode;
}

/**
 * Unified 40px workspace sub-tab bar (Target, Proxy, Sequencer, Intruder sub-tabs).
 * Renders inside the floating inset workspace card with a crisp hairline bottom rule
 * and subtle Linear-style active pill/indicator.
 */
export function SubTabStrip({ tabs, activeId, onSelect, rightSlot }: SubTabStripProps) {
  const mainTabs = tabs.filter((t) => !t.isSettingsLauncher);
  const settingsTabs = tabs.filter((t) => t.isSettingsLauncher);

  return (
    <div className="flex h-10 shrink-0 items-center justify-between gap-2 border-b border-border bg-[var(--chrome)] px-3">
      <div className="rs-scrollbar-slim flex h-full min-w-0 items-center gap-1 overflow-x-auto" role="tablist">
        {mainTabs.map((tab) => {
          const active = tab.id === activeId;
          return (
            <button
              key={tab.id}
              type="button"
              role="tab"
              aria-selected={active}
              onClick={() => onSelect(tab.id)}
              className={cn(
                "relative inline-flex h-full shrink-0 items-center gap-1.5 px-2.5 text-xs whitespace-nowrap transition-colors cursor-pointer focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-inset focus-visible:ring-ring",
                active
                  ? "font-semibold text-foreground"
                  : "font-medium text-muted-foreground hover:text-foreground",
              )}
            >
              <span>{tab.label}</span>
              {tab.dot && (
                <span
                  className="h-1.5 w-1.5 rounded-full bg-[var(--brand-accent)]"
                  aria-label="active"
                />
              )}
              {active && (
                <span className="absolute inset-x-1.5 bottom-0 h-0.5 rounded-full bg-[var(--tab-indicator)]" />
              )}
            </button>
          );
        })}
      </div>

      <div className="flex shrink-0 items-center gap-1.5">
        {rightSlot}
        {settingsTabs.map((tab) => (
          <Button
            key={tab.id}
            type="button"
            variant="ghost"
            size="xs"
            onClick={() => onSelect(tab.id)}
            className="gap-1 text-muted-foreground hover:text-foreground"
          >
            <Settings className="h-3.5 w-3.5" />
            <span>{tab.label}</span>
          </Button>
        ))}
      </div>
    </div>
  );
}

export interface DynamicTabItem {
  id: string;
  title: string;
  group?: string;
}

interface DynamicTabStripProps {
  tabs: DynamicTabItem[];
  activeId: string;
  onSelect: (id: string) => void;
  onAdd: () => void;
  onClose: (id: string) => void;
  onRename?: (id: string, nextTitle: string) => void;
  rightSlot?: React.ReactNode;
}

/**
 * Unified 40px closable workspace tab strip (Repeater, Intruder, Decoder).
 * Matches ToolHeader and SubTabStrip height, surface tone, and border rhythm.
 */
export function DynamicTabStrip({
  tabs,
  activeId,
  onSelect,
  onAdd,
  onClose,
  onRename,
  rightSlot,
}: DynamicTabStripProps) {
  const [filterOpen, setFilterOpen] = React.useState(false);
  const [query, setQuery] = React.useState("");
  const [editingId, setEditingId] = React.useState<string | null>(null);
  const [draft, setDraft] = React.useState("");
  const renameInputRef = React.useRef<HTMLInputElement | null>(null);
  const cancelledRef = React.useRef(false);

  React.useEffect(() => {
    if (editingId && renameInputRef.current) {
      renameInputRef.current.focus();
      renameInputRef.current.select();
    }
  }, [editingId]);

  React.useEffect(() => {
    if (editingId && !tabs.some((t) => t.id === editingId)) {
      setEditingId(null);
    }
  }, [editingId, tabs]);

  const startRename = (tab: DynamicTabItem) => {
    if (!onRename) return;
    cancelledRef.current = false;
    setEditingId(tab.id);
    setDraft(tab.title);
  };

  const commitRename = (id: string) => {
    if (cancelledRef.current) {
      cancelledRef.current = false;
      setEditingId(null);
      return;
    }
    const trimmed = draft.trim();
    setEditingId(null);
    if (trimmed && onRename) {
      onRename(id, trimmed);
    }
  };

  const cancelRename = () => {
    cancelledRef.current = true;
    setEditingId(null);
  };

  const visibleTabs = query.trim()
    ? tabs.filter((t) => t.title.toLowerCase().includes(query.toLowerCase()))
    : tabs;

  return (
    <div className="flex h-10 shrink-0 items-center justify-between gap-2 border-b border-border bg-[var(--chrome)] px-2.5">
      <div className="rs-scrollbar-slim flex min-w-0 items-center gap-1 overflow-x-auto">
        <div className="flex min-w-0 items-center gap-1" role="tablist">
          {visibleTabs.map((t) => {
            const active = t.id === activeId;
            const isEditing = editingId === t.id;
            return (
              <div
                key={t.id}
                role="tab"
                tabIndex={active ? 0 : -1}
                aria-selected={active}
                onClick={() => onSelect(t.id)}
                onKeyDown={(e) => {
                  if (isEditing) return;
                  if (e.key === "Enter" || e.key === " ") {
                    e.preventDefault();
                    onSelect(t.id);
                  }
                }}
                className={cn(
                  "group relative inline-flex h-7 items-center gap-1 rounded-md border pl-2.5 text-xs cursor-pointer select-none whitespace-nowrap transition-colors focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring",
                  tabs.length > 1 ? "pr-1" : "pr-2.5",
                  active
                    ? "border-border bg-background font-semibold text-foreground shadow-2xs"
                    : "border-transparent bg-transparent font-medium text-muted-foreground hover:bg-accent/70 hover:text-foreground",
                )}
              >
                {active && (
                  <span
                    className="h-1.5 w-1.5 shrink-0 rounded-full bg-[var(--brand-accent)]"
                    aria-hidden="true"
                  />
                )}
                {isEditing ? (
                  <input
                    ref={renameInputRef}
                    type="text"
                    value={draft}
                    aria-label={`Rename tab ${t.title}`}
                    onClick={(e) => e.stopPropagation()}
                    onDoubleClick={(e) => e.stopPropagation()}
                    onChange={(e) => setDraft(e.target.value)}
                    onBlur={() => commitRename(t.id)}
                    onKeyDown={(e) => {
                      e.stopPropagation();
                      if (e.key === "Enter") {
                        e.preventDefault();
                        commitRename(t.id);
                      } else if (e.key === "Escape") {
                        e.preventDefault();
                        cancelRename();
                      }
                    }}
                    className="h-5 w-24 rounded-xs border border-input bg-background px-1 text-xs font-medium text-foreground focus:outline-none focus:ring-1 focus:ring-ring"
                  />
                ) : (
                  <span
                    onDoubleClick={(e) => {
                      if (!onRename) return;
                      e.stopPropagation();
                      startRename(t);
                    }}
                    title={onRename ? "Double-click to rename tab" : t.title}
                  >
                    {t.title}
                  </span>
                )}
                {tabs.length > 1 && (
                  <button
                    type="button"
                    aria-label={`Close tab ${t.title}`}
                    onClick={(e) => {
                      e.stopPropagation();
                      onClose(t.id);
                    }}
                    className="inline-flex h-5 w-5 items-center justify-center rounded-xs text-muted-foreground hover:bg-accent hover:text-foreground cursor-pointer focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring"
                  >
                    <X className="h-3 w-3" />
                  </button>
                )}
              </div>
            );
          })}
        </div>
        <Button
          variant="ghost"
          size="icon-xs"
          onClick={onAdd}
          aria-label="New tab"
          title="New tab"
        >
          <Plus className="h-3.5 w-3.5" />
        </Button>
      </div>

      <div className="flex shrink-0 items-center gap-1">
        {rightSlot}
        {filterOpen && (
          <input
            type="search"
            value={query}
            onChange={(e) => setQuery(e.target.value)}
            placeholder="Filter tabs..."
            className="h-6 w-36 rounded-sm border border-input bg-background px-2 text-xs text-foreground placeholder:text-muted-foreground focus:outline-none focus:ring-1 focus:ring-ring"
          />
        )}
        <Button
          variant="ghost"
          size="icon-xs"
          onClick={() => setFilterOpen((v) => !v)}
          aria-label="Search tabs"
          title="Search tabs"
        >
          <Search className="h-3.5 w-3.5" />
        </Button>
      </div>
    </div>
  );
}
