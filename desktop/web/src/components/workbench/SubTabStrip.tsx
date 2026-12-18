import * as React from "react";
import { Plus, Search, Settings, X } from "lucide-react";
import { cn } from "@/lib/utils";
import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import { useI18n } from "@/lib/i18n";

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
 * Comparer, Collaborator) so every one of the 12 tabs shares identical top chrome
 * height, surface tone, border rhythm, and control alignment.
 */
export function ToolHeader({
  title,
  badge,
  leftSlot,
  rightSlot,
  onOpenSettings,
  settingsLabel,
}: ToolHeaderProps) {
  const { t } = useI18n();
  const resolvedSettingsLabel = settingsLabel ?? t("shell.openSettings");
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
            aria-label={resolvedSettingsLabel}
            title={resolvedSettingsLabel}
          >
            <Settings className="h-3.5 w-3.5" aria-hidden="true" />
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
  dotTone?: "warn" | "ok";
  isSettingsLauncher?: boolean;
}

interface SubTabStripProps {
  tabs: SubTabItem[];
  activeId: string;
  onSelect: (id: string) => void;
  rightSlot?: React.ReactNode;
  ariaLabel?: string;
  wrap?: boolean;
}

/**
 * Unified 40px workspace sub-tab bar (Target, Proxy, Sequencer, Intruder, TCP, MCP sub-tabs).
 * Renders inside the floating inset workspace card with a crisp hairline bottom rule
 * and subtle Linear-style active indicator + full APG arrow-key navigation.
 */
export function SubTabStrip({
  tabs,
  activeId,
  onSelect,
  rightSlot,
  ariaLabel,
  wrap = false,
}: SubTabStripProps) {
  const { t } = useI18n();
  const mainTabs = tabs.filter((tab) => !tab.isSettingsLauncher);
  const settingsTabs = tabs.filter((tab) => tab.isSettingsLauncher);

  const handleTabKeyDown = (e: React.KeyboardEvent<HTMLDivElement>) => {
    if (
      e.key !== "ArrowLeft" &&
      e.key !== "ArrowRight" &&
      e.key !== "Home" &&
      e.key !== "End"
    ) {
      return;
    }
    if (mainTabs.length === 0) return;
    e.preventDefault();
    const curIdx = Math.max(
      0,
      mainTabs.findIndex((tab) => tab.id === activeId),
    );
    let nextIdx = curIdx;
    if (e.key === "ArrowLeft") nextIdx = (curIdx - 1 + mainTabs.length) % mainTabs.length;
    else if (e.key === "ArrowRight") nextIdx = (curIdx + 1) % mainTabs.length;
    else if (e.key === "Home") nextIdx = 0;
    else if (e.key === "End") nextIdx = mainTabs.length - 1;
    const nextTab = mainTabs[nextIdx];
    if (nextTab) {
      onSelect(nextTab.id);
      const tabEls = e.currentTarget.querySelectorAll<HTMLElement>('[role="tab"]');
      tabEls[nextIdx]?.focus();
    }
  };

  return (
    <div className={cn(
      "flex shrink-0 items-center justify-between border-b border-border bg-[var(--chrome)] px-3",
      wrap ? "min-h-10 flex-wrap gap-x-2" : "h-10 gap-2",
    )}>
      <div
        className={cn(
          "rs-subtabs rs-scrollbar-slim flex min-w-0 items-center gap-x-1",
          wrap ? "flex-wrap" : "h-full overflow-x-auto",
        )}
        role="tablist"
        aria-label={ariaLabel ?? t("settings.toolTabs")}
        onKeyDown={handleTabKeyDown}
      >
        {mainTabs.map((tab) => {
          const active = tab.id === activeId;
          return (
            <button
              key={tab.id}
              type="button"
              role="tab"
              tabIndex={active ? 0 : -1}
              aria-selected={active}
              onClick={() => onSelect(tab.id)}
              className={cn(
                "relative inline-flex shrink-0 items-center gap-1.5 px-2.5 text-xs whitespace-nowrap transition-colors cursor-pointer focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-inset focus-visible:ring-ring",
                wrap ? "h-[calc(2.5rem-1px)]" : "h-full",
                active
                  ? "font-semibold text-foreground"
                  : "font-medium text-muted-foreground hover:text-foreground",
              )}
            >
              <span className="tabular-nums">{tab.label}</span>
              {tab.dot && (
                <>
                  <span
                    className={cn(
                      "h-1.5 w-1.5 rounded-full",
                      tab.dotTone === "ok" ? "bg-[var(--ok-fg)]" : "bg-[var(--warn-fg)]",
                    )}
                    aria-hidden="true"
                  />
                  <span className="sr-only">{t("tabs.activeIndicator")}</span>
                </>
              )}
              {active && (
                <span
                  aria-hidden="true"
                  className="absolute inset-x-1.5 bottom-0 h-0.5 rounded-full bg-[var(--tab-indicator)]"
                />
              )}
            </button>
          );
        })}
      </div>

      <div className={cn("flex items-center gap-1.5", wrap ? "flex-wrap py-1.5 empty:hidden" : "shrink-0")}>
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
            <Settings className="h-3.5 w-3.5" aria-hidden="true" />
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
  ariaLabel?: string;
}

/**
 * Unified 40px closable workspace tab strip (Repeater, Intruder, Decoder).
 * Uses sibling tab + close buttons (no nested interactive controls) and APG arrow-key navigation.
 */
export function DynamicTabStrip({
  tabs,
  activeId,
  onSelect,
  onAdd,
  onClose,
  onRename,
  rightSlot,
  ariaLabel,
}: DynamicTabStripProps) {
  const { t } = useI18n();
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
    if (editingId && !tabs.some((tab) => tab.id === editingId)) {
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
    ? tabs.filter((tab) => tab.title.toLowerCase().includes(query.toLowerCase()))
    : tabs;

  const handleTabListKeyDown = (e: React.KeyboardEvent<HTMLDivElement>) => {
    if (editingId) return;
    if (
      e.key !== "ArrowLeft" &&
      e.key !== "ArrowRight" &&
      e.key !== "Home" &&
      e.key !== "End"
    ) {
      return;
    }
    if (visibleTabs.length === 0) return;
    e.preventDefault();
    const curIdx = Math.max(
      0,
      visibleTabs.findIndex((tab) => tab.id === activeId),
    );
    let nextIdx = curIdx;
    if (e.key === "ArrowLeft") nextIdx = (curIdx - 1 + visibleTabs.length) % visibleTabs.length;
    else if (e.key === "ArrowRight") nextIdx = (curIdx + 1) % visibleTabs.length;
    else if (e.key === "Home") nextIdx = 0;
    else if (e.key === "End") nextIdx = visibleTabs.length - 1;
    const nextTab = visibleTabs[nextIdx];
    if (nextTab) {
      onSelect(nextTab.id);
      const tabEls = e.currentTarget.querySelectorAll<HTMLElement>('[role="tab"]');
      tabEls[nextIdx]?.focus();
    }
  };

  return (
    <div className="flex h-10 shrink-0 items-center justify-between gap-2 border-b border-border bg-[var(--chrome)] px-2.5">
      <div className="rs-scrollbar-slim flex min-w-0 items-center gap-1 overflow-x-auto">
        <div
          className="flex min-w-0 items-center gap-1"
          role="tablist"
          aria-label={ariaLabel ?? t("settings.toolTabs")}
          onKeyDown={handleTabListKeyDown}
        >
          {visibleTabs.map((tab) => {
            const active = tab.id === activeId;
            const isEditing = editingId === tab.id;
            return (
              <div
                key={tab.id}
                className={cn(
                  "group relative inline-flex h-7 items-center rounded-md border text-xs whitespace-nowrap transition-colors",
                  active
                    ? "border-border bg-background font-semibold text-foreground shadow-2xs"
                    : "border-transparent bg-transparent font-medium text-muted-foreground hover:bg-accent/70 hover:text-foreground",
                )}
              >
                {isEditing ? (
                  <div className="inline-flex items-center gap-1.5 px-2">
                    {active && (
                      <span
                        className="h-1.5 w-1.5 shrink-0 rounded-full bg-foreground/65"
                        aria-hidden="true"
                      />
                    )}
                    <input
                      ref={renameInputRef}
                      type="text"
                      value={draft}
                      aria-label={t("tabs.renameNamed", { name: tab.title })}
                      onChange={(e) => setDraft(e.target.value)}
                      onBlur={() => commitRename(tab.id)}
                      onKeyDown={(e) => {
                        e.stopPropagation();
                        if (e.key === "Enter") {
                          e.preventDefault();
                          commitRename(tab.id);
                        } else if (e.key === "Escape") {
                          e.preventDefault();
                          cancelRename();
                        }
                      }}
                      className="h-5 w-24 rounded-xs border border-input bg-background px-1 text-xs font-medium text-foreground focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring"
                    />
                  </div>
                ) : (
                  <button
                    type="button"
                    role="tab"
                    tabIndex={active ? 0 : -1}
                    aria-selected={active}
                    onClick={() => onSelect(tab.id)}
                    onDoubleClick={() => {
                      if (onRename) startRename(tab);
                    }}
                    onKeyDown={(e) => {
                      if (e.key === "F2" && onRename) {
                        e.preventDefault();
                        e.stopPropagation();
                        startRename(tab);
                      }
                    }}
                    title={onRename ? t("tabs.renameHint") : tab.title}
                    className={cn(
                      "inline-flex h-full items-center gap-1.5 rounded-md pl-2.5 text-xs cursor-pointer focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring",
                      tabs.length > 1 ? "pr-1" : "pr-2.5",
                    )}
                  >
                    {active && (
                      <span
                        className="h-1.5 w-1.5 shrink-0 rounded-full bg-foreground/65"
                        aria-hidden="true"
                      />
                    )}
                    <span className="tabular-nums">{tab.title}</span>
                  </button>
                )}
                {tabs.length > 1 && (
                  <button
                    type="button"
                    aria-label={t("tabs.closeNamed", { name: tab.title })}
                    title={t("tabs.closeNamed", { name: tab.title })}
                    onClick={(e) => {
                      e.stopPropagation();
                      onClose(tab.id);
                    }}
                    className="mr-0.5 inline-flex h-5 w-5 items-center justify-center rounded-xs text-muted-foreground hover:bg-accent hover:text-foreground cursor-pointer focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring"
                  >
                    <X className="h-3 w-3" aria-hidden="true" />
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
          aria-label={t("repeater.newTab")}
          title={t("repeater.newTab")}
        >
          <Plus className="h-3.5 w-3.5" aria-hidden="true" />
        </Button>
      </div>

      <div className="flex shrink-0 items-center gap-1">
        {rightSlot}
        {filterOpen && (
          <Input
            autoFocus
            type="search"
            value={query}
            onChange={(e) => setQuery(e.target.value)}
            placeholder={t("tabs.filterPlaceholder")}
            aria-label={t("tabs.searchTabs")}
            className="h-6 w-36 bg-background px-2 text-xs"
          />
        )}
        <Button
          variant="ghost"
          size="icon-xs"
          aria-pressed={filterOpen}
          onClick={() => setFilterOpen((v) => !v)}
          aria-label={t("tabs.searchTabs")}
          title={t("tabs.searchTabs")}
        >
          <Search className="h-3.5 w-3.5" aria-hidden="true" />
        </Button>
      </div>
    </div>
  );
}
