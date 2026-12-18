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
  const { writeError } = usePreferences();
  const [filterScope, setFilterScope] = React.useState<"All" | "User" | "Project">("All");
  const [query, setQuery] = React.useState("");
  const [expanded, setExpanded] = React.useState<Record<string, boolean>>({});

  const breadcrumb = React.useMemo(() => {
    for (const g of TREE) {
      const child = g.children.find((c) => c.id === selected);
      if (child) {
        const gLabel = g.labelKey ? t(g.labelKey) : g.label;
        const cLabel = child.labelKey ? t(child.labelKey) : child.label;
        return `${gLabel} > ${cLabel}`;
      }
    }
    return `${t("settings.tools")} > ${t("nav.proxy")}`;
  }, [selected, t]);

  return (
    <Dialog open={open} onOpenChange={onOpenChange}>
      <DialogContent className="h-[86vh] max-w-5xl p-0 overflow-hidden flex flex-col">
        <div className="flex shrink-0 items-center justify-center border-b border-border bg-[var(--chrome)] px-5 py-3">
          <DialogTitle className="text-sm font-semibold">{t("settings.title")}</DialogTitle>
          <DialogDescription className="sr-only">
            Configure proxy listeners, TLS pass-through, CA certificate, request and response
            interception rules, response modification rules, browser flags, Collaborator OAST,
            network connections, side panel widgets, message editor, character sets, display
            appearance, and keyboard shortcuts.
          </DialogDescription>
        </div>

        {writeError && (
          <div role="alert" className="border-b border-destructive/40 px-4 py-2 text-xs text-destructive">
            {t("settings.writeError")}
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
                  onChange={(e) => setQuery(e.target.value)}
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
                    onClick={() => setFilterScope(pill.id)}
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
              {TREE.map((g) => {
                const qLower = query.trim().toLowerCase();
                const gLabel = g.labelKey ? t(g.labelKey) : g.label;
                const kids = g.children.filter((c) => {
                  const cLabel = c.labelKey ? t(c.labelKey) : c.label;
                  const scopeOk = filterScope === "All" || c.scope === filterScope;
                  const qOk =
                    !qLower ||
                    c.label.toLowerCase().includes(qLower) ||
                    cLabel.toLowerCase().includes(qLower) ||
                    g.label.toLowerCase().includes(qLower) ||
                    gLabel.toLowerCase().includes(qLower) ||
                    c.keywords.some((kw) => kw.includes(qLower));
                  return scopeOk && qOk;
                });
                if (kids.length === 0) return null;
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
              <span className="text-xs text-muted-foreground">
                Live workspace configuration
              </span>
            </div>

            <div
              tabIndex={0}
              role="region"
              aria-label={breadcrumb}
              className="flex-1 overflow-y-auto overscroll-contain focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-inset focus-visible:ring-ring"
            >
              {children}
            </div>
          </div>
        </div>
      </DialogContent>
    </Dialog>
  );
}
