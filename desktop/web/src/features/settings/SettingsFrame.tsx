import * as React from "react";
import { ChevronDown, ChevronRight, Search } from "lucide-react";
import { cn } from "@/lib/utils";
import { useI18n } from "@/lib/i18n";
import { usePreferences } from "@/lib/preferences";
import { Dialog, DialogContent, DialogDescription, DialogTitle } from "@/components/ui/dialog";
import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import { TREE, type SettingsPageId } from "./navigation";

interface SettingsFrameProps {
  open: boolean;
  onOpenChange: (open: boolean) => void;
  selected: SettingsPageId;
  onSelect: (page: SettingsPageId) => void;
  children: React.ReactNode;
}

export function SettingsFrame({ open, onOpenChange, selected, onSelect, children }: SettingsFrameProps) {
  const { t } = useI18n();
  const { writeError, readError, retrySync } = usePreferences();
  const [retrying, setRetrying] = React.useState(false);
  const [filterScope, setFilterScope] = React.useState<"All" | "User" | "Project">("All");
  const [query, setQuery] = React.useState("");
  const [expanded, setExpanded] = React.useState<Record<string, boolean>>({});

  React.useEffect(() => {
    if (!open) {
      setQuery("");
      setFilterScope("All");
      setExpanded({});
    }
  }, [open]);

  const search = query.trim().toLowerCase();
  const matches = TREE.map(group => {
    const label = group.labelKey ? t(group.labelKey) : group.label;
    const kids = group.children.filter(child => {
      if (filterScope !== "All" && child.scope !== filterScope) return false;
      const localized = child.labelKey ? t(child.labelKey) : child.label;
      return !search || [group.label, label, child.label, localized, ...child.keywords]
        .some(value => value.toLowerCase().includes(search));
    });
    return { group, label, kids };
  }).filter(group => group.kids.length > 0);
  const current = matches.find(({ kids }) => kids.some(child => child.id === selected));
  const item = current?.kids.find(child => child.id === selected);
  const breadcrumb = current && item
    ? [current.label, item.labelKey ? t(item.labelKey) : item.label].join(" > ")
    : t("settings.title");
  const first = matches[0]?.kids[0]?.id;

  React.useEffect(() => {
    if (open && !item && first) onSelect(first);
  }, [open, item, first, onSelect]);

  return (
    <Dialog open={open} onOpenChange={onOpenChange}>
      <DialogContent className="h-[86vh] max-w-5xl p-0 overflow-hidden flex flex-col">
        <div className="flex shrink-0 items-center justify-center border-b border-border bg-[var(--chrome)] px-5 py-3">
          <DialogTitle className="text-sm font-semibold">{t("settings.title")}</DialogTitle>
          <DialogDescription className="sr-only">
            {t("settings.dialogDescription")}
          </DialogDescription>
        </div>

        {writeError && (
          <div role="alert" className="flex items-center justify-between gap-3 border-b border-destructive/40 px-4 py-2 text-xs text-destructive">
            <span>{t(readError ? "settings.readError" : "settings.writeError")}</span>
            <Button type="button" size="xs" disabled={retrying} onClick={() => {
              setRetrying(true);
              void retrySync().finally(() => setRetrying(false));
            }}>
              {t(retrying ? "common.loading" : "settings.retrySync")}
            </Button>
          </div>
        )}
        <div className="flex flex-1 min-h-0">
          {/* Left Settings Tree */}
          <div className="flex w-64 shrink-0 flex-col border-r border-border bg-sidebar">
            <div className="flex flex-col gap-2 border-b border-border p-3">
              <div className="relative">
                <Input
                  type="search"
                  value={query}
                  onChange={(e) => { setQuery(e.target.value); setExpanded({}); }}
                  placeholder={t("settings.searchPlaceholder")}
                  aria-label={t("settings.searchPlaceholder")}
                  className="pr-7 text-xs"
                />
                <Search className="pointer-events-none absolute right-2 top-1.5 h-3.5 w-3.5 text-muted-foreground" />
              </div>

              <div className="grid grid-cols-3 gap-1 rounded-sm bg-secondary p-0.5">
                {(
                  [
                    { id: "All", key: "settings.all" },
                    { id: "User", key: "settings.user" },
                    { id: "Project", key: "settings.project" },
                  ] as const
                ).map((pill) => (
                  <Button
                    key={pill.id}
                    type="button"
                    variant={filterScope === pill.id ? "default" : "ghost"}
                    size="xs"
                    onClick={() => { setFilterScope(pill.id); setExpanded({}); }}
                    aria-pressed={filterScope === pill.id}
                    className="h-6 rounded-xs px-1 text-xs"
                  >
                    {t(pill.key)}
                  </Button>
                ))}
              </div>
            </div>

            <nav
              tabIndex={0}
              aria-label={t("settings.title")}
              className="flex-1 overflow-y-auto overscroll-contain p-2 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-inset focus-visible:ring-ring"
            >
              {matches.map(({ group: g, label: gLabel, kids }) => {
                const openGroup = expanded[g.id] ?? true;

                return (
                  <div key={g.id} className="mb-1">
                    <Button
                      type="button"
                      variant="ghost"
                      size="sm"
                      onClick={() =>
                        setExpanded((prev) => ({ ...prev, [g.id]: !openGroup }))
                      }
                      aria-expanded={openGroup}
                      className="h-7 w-full justify-start gap-1.5 px-2 text-xs font-medium text-sidebar-foreground hover:bg-sidebar-accent/60"
                    >
                      {openGroup ? (
                        <ChevronDown className="h-3.5 w-3.5 text-muted-foreground" />
                      ) : (
                        <ChevronRight className="h-3.5 w-3.5 text-muted-foreground" />
                      )}
                      <span>{gLabel}</span>
                    </Button>

                    {openGroup && (
                      <div className="ml-4 mt-0.5 grid gap-0.5">
                        {kids.map((c) => {
                          const cLabel = c.labelKey ? t(c.labelKey) : c.label;
                          return (
                            <Button
                              key={c.id}
                              type="button"
                              variant="ghost"
                              size="sm"
                              onClick={() => onSelect(c.id)}
                              aria-current={selected === c.id ? "page" : undefined}
                              className={cn(
                                "h-7 w-full justify-start px-2.5 text-xs",
                                selected === c.id
                                  ? "bg-[var(--selection-bg)] text-[var(--selection-fg)] font-semibold hover:bg-[var(--selection-bg)] hover:text-[var(--selection-fg)]"
                                  : "font-normal text-muted-foreground hover:bg-sidebar-accent/60 hover:text-foreground",
                              )}
                            >
                              <span>{cLabel}</span>
                            </Button>
                          );
                        })}
                      </div>
                    )}
                  </div>
                );
              })}
            </nav>
          </div>

          {/* Right Settings Content */}
          <div className="flex flex-1 flex-col min-w-0 bg-card">
            <div className="flex h-10 shrink-0 items-center justify-between border-b border-border px-5">
              <span className="text-xs font-medium text-foreground">{breadcrumb}</span>

            </div>

            <div
              tabIndex={0}
              role="region"
              aria-label={breadcrumb}
              className="flex-1 overflow-y-auto overscroll-contain focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-inset focus-visible:ring-ring"
            >
              {item ? children : (
                <p role="status" className="p-5 text-sm text-muted-foreground">
                  {t("settings.emptySearch")}
                </p>
              )}
            </div>
          </div>
        </div>
      </DialogContent>
    </Dialog>
  );
}
