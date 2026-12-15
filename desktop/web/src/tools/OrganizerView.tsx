import * as React from "react";
import * as ContextMenuPrimitive from "@radix-ui/react-context-menu";
import {
  Check,
  ChevronRight,
  Copy,
  Folder,
  FolderInput,
  Inbox,
  Palette,
  PanelLeftClose,
  PanelLeftOpen,
  Plus,
  Search,
  Send,
  Shield,
  StickyNote,
  Trash2,
  X,
} from "lucide-react";
import { cn } from "@/lib/utils";
import { useI18n } from "@/lib/i18n";
import { toCurlCommand } from "@/lib/http";
import { Button } from "@/components/ui/button";
import { Badge } from "@/components/ui/badge";
import { ConfirmDialog } from "@/components/ui/dialog";
import { Input } from "@/components/ui/input";
import {
  Select,
  SelectContent,
  SelectItem,
  SelectTrigger,
  SelectValue,
} from "@/components/ui/select";
import {
  ContextMenu,
  ContextMenuContent,
  ContextMenuItem,
  ContextMenuSeparator,
  ContextMenuTrigger,
} from "@/components/ui/context-menu";
import {
  ResizableHandle,
  ResizablePanel,
  ResizablePanelGroup,
} from "@/components/ui/resizable";
import { MessagePair } from "@/components/workbench/MessagePair";
import {
  DataGridTable,
  DataGridTh,
  useDataGridColumns,
  type DataGridColumnDef,
} from "@/components/workbench/DataGrid";
import { RightRailDock } from "@/components/workbench/RightRailDock";
import { ToolHeader } from "@/components/workbench/SubTabStrip";
import { InspectorPanel, NotesPanel } from "@/components/workbench/InspectorPanel";
import type { MessageContextActions } from "@/components/workbench/MessageViewer";
import { backend } from "@/bridge/client";
import type { HighlightColor, OrganizerItemDto } from "@/bridge/types";

interface OrganizerViewProps {
  items: OrganizerItemDto[];
  onUpdateItem: (id: number, patch: Partial<OrganizerItemDto>) => void;
  onDeleteItem?: (id: number) => void;
  makeContextActions?: (item: OrganizerItemDto) => MessageContextActions;
  onOpenSettings: (page: string) => void;
}

const STATUS_OPTIONS: OrganizerItemDto["status"][] = [
  "New",
  "In progress",
  "Postponed",
  "Done",
  "Ignored",
];

const HIGHLIGHT_OPTIONS: Array<{
  id: HighlightColor;
  labelEn: string;
  labelKo: string;
  cssVar: string;
}> = [
  { id: "red", labelEn: "Red", labelKo: "빨강", cssVar: "var(--hl-red)" },
  { id: "orange", labelEn: "Orange", labelKo: "주황", cssVar: "var(--hl-orange)" },
  { id: "yellow", labelEn: "Yellow", labelKo: "노랑", cssVar: "var(--hl-yellow)" },
  { id: "green", labelEn: "Green", labelKo: "초록", cssVar: "var(--hl-green)" },
  { id: "cyan", labelEn: "Cyan", labelKo: "청록", cssVar: "var(--hl-cyan)" },
  { id: "blue", labelEn: "Blue", labelKo: "파랑", cssVar: "var(--hl-blue)" },
  { id: "pink", labelEn: "Pink", labelKo: "분홍", cssVar: "var(--hl-pink)" },
  { id: "magenta", labelEn: "Magenta", labelKo: "자주", cssVar: "var(--hl-magenta)" },
  { id: "gray", labelEn: "Gray", labelKo: "회색", cssVar: "var(--hl-gray)" },
];

const HIGHLIGHTS_STORAGE_KEY = "rustsuite.organizer.highlights.v1";

function loadOrganizerHighlights(): Record<number, HighlightColor> {
  try {
    const raw = window.localStorage.getItem(HIGHLIGHTS_STORAGE_KEY);
    if (!raw) return {};
    const parsed = JSON.parse(raw);
    if (!parsed || typeof parsed !== "object" || Array.isArray(parsed)) return {};
    return parsed as Record<number, HighlightColor>;
  } catch {
    return {};
  }
}

function saveOrganizerHighlights(map: Record<number, HighlightColor>) {
  try {
    window.localStorage.setItem(HIGHLIGHTS_STORAGE_KEY, JSON.stringify(map));
  } catch {
    /* localStorage unavailable */
  }
}

const SUB_TRIGGER_CLASS =
  "relative flex cursor-pointer select-none items-center justify-between gap-2 rounded-sm px-2 py-1.5 text-xs outline-none focus:bg-accent focus:text-accent-foreground data-[state=open]:bg-accent data-[state=open]:text-accent-foreground [&_svg]:size-3.5";
const SUB_CONTENT_CLASS =
  "z-50 min-w-[11rem] overflow-hidden rounded-md border border-border bg-popover p-1 text-popover-foreground shadow-md";

function methodPillClass(method: string): string {
  switch (method.toUpperCase()) {
    case "GET":
      return "rs-method-pill rs-method-get";
    case "POST":
      return "rs-method-pill rs-method-post";
    case "PUT":
      return "rs-method-pill rs-method-put";
    case "PATCH":
      return "rs-method-pill rs-method-patch";
    case "DELETE":
      return "rs-method-pill rs-method-delete";
    default:
      return "rs-method-pill rs-method-other";
  }
}

function renderStatusPill(statusCode: number) {
  if (!statusCode) {
    return <span className="text-muted-foreground">-</span>;
  }
  let tone = "bg-muted text-muted-foreground border-border";
  if (statusCode >= 500) tone = "rs-status-5xx";
  else if (statusCode >= 400) tone = "rs-status-4xx";
  else if (statusCode >= 300) tone = "rs-status-3xx";
  else if (statusCode >= 200) tone = "rs-status-2xx";
  return <span className={cn("rs-status-pill", tone)}>{statusCode}</span>;
}

/** Organizer workspace: Collapsible Left Collections sidebar + Right Contents table with status/highlight filters. */
export function OrganizerView({
  items,
  onUpdateItem,
  onDeleteItem,
  makeContextActions,
  onOpenSettings,
}: OrganizerViewProps) {
  const { locale, t } = useI18n();
  const isKo = locale === "ko";
  const [collections, setCollections] = React.useState<string[]>(["Inbox"]);
  const displayCollectionName = (name: string) =>
    name.toLowerCase() === "inbox" ? t("organizer.inbox") : name;
  const displayStatusLabel = (status: OrganizerItemDto["status"]): string => {
    switch (status) {
      case "New":
        return isKo ? "신규" : "New";
      case "In progress":
        return t("surface.statusInProgress");
      case "Postponed":
        return isKo ? "보류" : "Postponed";
      case "Done":
        return isKo ? "완료" : "Done";
      case "Ignored":
        return t("surface.statusIgnored");
      default:
        return status;
    }
  };
  const displayHighlightLabel = (hl: HighlightColor): string => {
    const opt = HIGHLIGHT_OPTIONS.find((o) => o.id === hl);
    if (!opt) return hl;
    return isKo ? opt.labelKo : opt.labelEn;
  };
  const [sidebarOpen, setSidebarOpen] = React.useState(true);
  const [activeCollection, setActiveCollection] = React.useState("Inbox");
  const [colSearch, setColSearch] = React.useState("");
  const [addingCol, setAddingCol] = React.useState(false);
  const [newColName, setNewColName] = React.useState("");
  const [pendingDeleteCollection, setPendingDeleteCollection] = React.useState<string | null>(null);
  const [pendingDeleteItem, setPendingDeleteItem] = React.useState<OrganizerItemDto | null>(null);
  const pendingDeleteTimerRef = React.useRef<number | null>(null);
  const pendingDeleteItemRef = React.useRef<OrganizerItemDto | null>(null);
  pendingDeleteItemRef.current = pendingDeleteItem;
  const onDeleteItemRef = React.useRef(onDeleteItem);
  onDeleteItemRef.current = onDeleteItem;
  const rowRefs = React.useRef<Map<number, HTMLTableRowElement>>(new Map());

  React.useEffect(() => {
    return () => {
      if (pendingDeleteTimerRef.current !== null) {
        window.clearTimeout(pendingDeleteTimerRef.current);
        pendingDeleteTimerRef.current = null;
      }
      if (pendingDeleteItemRef.current && onDeleteItemRef.current) {
        onDeleteItemRef.current(pendingDeleteItemRef.current.id);
      }
    };
  }, []);

  const scheduleDeleteItem = React.useCallback(
    (item: OrganizerItemDto) => {
      if (!onDeleteItem) return;
      if (pendingDeleteTimerRef.current !== null) {
        window.clearTimeout(pendingDeleteTimerRef.current);
        pendingDeleteTimerRef.current = null;
      }
      if (pendingDeleteItemRef.current && pendingDeleteItemRef.current.id !== item.id) {
        onDeleteItem(pendingDeleteItemRef.current.id);
      }
      setPendingDeleteItem(item);
      pendingDeleteTimerRef.current = window.setTimeout(() => {
        pendingDeleteTimerRef.current = null;
        setPendingDeleteItem(null);
        onDeleteItemRef.current?.(item.id);
      }, 5000);
    },
    [onDeleteItem],
  );

  const undoDeleteItem = React.useCallback(() => {
    if (pendingDeleteTimerRef.current !== null) {
      window.clearTimeout(pendingDeleteTimerRef.current);
      pendingDeleteTimerRef.current = null;
    }
    setPendingDeleteItem(null);
  }, []);

  const flushDeleteItemNow = React.useCallback(() => {
    if (pendingDeleteTimerRef.current !== null) {
      window.clearTimeout(pendingDeleteTimerRef.current);
      pendingDeleteTimerRef.current = null;
    }
    const target = pendingDeleteItemRef.current;
    setPendingDeleteItem(null);
    if (target) {
      onDeleteItemRef.current?.(target.id);
    }
  }, []);

  // Contents filters
  const [itemSearch, setItemSearch] = React.useState("");
  const [statusFilter, setStatusFilter] = React.useState<string>("all");
  const [highlightFilter, setHighlightFilter] = React.useState<string>("all");
  const [highlights, setHighlights] = React.useState<Record<number, HighlightColor>>(() =>
    loadOrganizerHighlights(),
  );

  const [selectedId, setSelectedId] = React.useState<number | null>(items[0]?.id ?? null);

  const organizerGridCols = React.useMemo<
    readonly DataGridColumnDef<
      | "highlight"
      | "status"
      | "collection"
      | "tool"
      | "host"
      | "method"
      | "url"
      | "statusCode"
      | "notes"
      | "actions"
    >[]
  >(
    () => [
      { id: "highlight", defaultWidth: 36, minWidth: 32, align: "center", resizable: false, reorderable: false },
      { id: "status", defaultWidth: 140, minWidth: 100 },
      { id: "collection", defaultWidth: 152, minWidth: 100 },
      { id: "tool", defaultWidth: 92, minWidth: 60 },
      { id: "host", defaultWidth: 196, minWidth: 80 },
      { id: "method", defaultWidth: 80, minWidth: 54 },
      { id: "url", defaultWidth: 270, minWidth: 100 },
      { id: "statusCode", defaultWidth: 100, minWidth: 64 },
      { id: "notes", defaultWidth: 200, minWidth: 80 },
      { id: "actions", defaultWidth: 44, minWidth: 40, align: "right", resizable: false, reorderable: false },
    ],
    [],
  );
  const organizerGrid = useDataGridColumns(
    "organizer.items",
    organizerGridCols,
  );

  React.useEffect(() => {
    let alive = true;
    void backend.listOrganizerCollections().then((cols) => {
      if (!alive || !Array.isArray(cols) || cols.length === 0) return;
      const merged = cols.includes("Inbox") ? cols : ["Inbox", ...cols];
      setCollections(merged);
    });
    return () => {
      alive = false;
    };
  }, []);

  const allCollections = React.useMemo(() => {
    const out: string[] = collections.includes("Inbox") ? [...collections] : ["Inbox", ...collections];
    for (const item of items) {
      const col = item.collection?.trim() || "Inbox";
      if (!out.some((c) => c.toLowerCase() === col.toLowerCase())) {
        out.push(col);
      }
    }
    return out;
  }, [collections, items]);

  const visibleCols = React.useMemo(() => {
    const q = colSearch.trim().toLowerCase();
    if (!q) return allCollections;
    return allCollections.filter((c) => c.toLowerCase().includes(q));
  }, [allCollections, colSearch]);

  const visibleItems = React.useMemo(
    () =>
      pendingDeleteItem
        ? items.filter((i) => i.id !== pendingDeleteItem.id)
        : items,
    [items, pendingDeleteItem],
  );

  const colItems = React.useMemo(
    () =>
      visibleItems.filter(
        (i) => (i.collection?.trim() || "Inbox").toLowerCase() === activeCollection.toLowerCase(),
      ),
    [visibleItems, activeCollection],
  );

  const filteredItems = React.useMemo(() => {
    const q = itemSearch.trim().toLowerCase();
    return colItems.filter((it) => {
      if (statusFilter !== "all" && it.status !== statusFilter) return false;
      const hl = highlights[it.id] ?? null;
      if (highlightFilter === "any" && !hl) return false;
      if (highlightFilter !== "all" && highlightFilter !== "any" && hl !== highlightFilter) {
        return false;
      }
      if (!q) return true;
      return (
        it.host.toLowerCase().includes(q) ||
        it.url.toLowerCase().includes(q) ||
        it.method.toLowerCase().includes(q) ||
        it.tool.toLowerCase().includes(q) ||
        it.notes.toLowerCase().includes(q) ||
        String(it.statusCode).includes(q)
      );
    });
  }, [colItems, itemSearch, statusFilter, highlightFilter, highlights]);

  const activeItem =
    filteredItems.find((i) => i.id === selectedId) ?? filteredItems[0] ?? null;

  const setItemHighlight = (id: number, color: HighlightColor | null) => {
    setHighlights((prev) => {
      const next = { ...prev };
      if (color) next[id] = color;
      else delete next[id];
      saveOrganizerHighlights(next);
      return next;
    });
  };

  const moveItemToCollection = async (id: number, targetCol: string) => {
    const clean = targetCol.trim() || "Inbox";
    onUpdateItem(id, { collection: clean });
    try {
      await backend.setOrganizerItemCollection(id, clean);
    } catch {
      /* backend update best-effort; onUpdateItem already triggers organizer_update */
    }
  };

  const submitNewCollection = async () => {
    const trimmed = newColName.trim();
    if (!trimmed) return;
    const existing = allCollections.find(
      (c) => c.toLowerCase() === trimmed.toLowerCase(),
    );
    if (existing) {
      setActiveCollection(existing);
    } else {
      try {
        const updated = await backend.createOrganizerCollection(trimmed);
        setCollections(updated.includes("Inbox") ? updated : ["Inbox", ...updated]);
      } catch {
        setCollections((prev) => [...prev, trimmed]);
      }
      setActiveCollection(trimmed);
    }
    setNewColName("");
    setAddingCol(false);
  };

  const deleteCollection = async (name: string) => {
    if (name.toLowerCase() === "inbox") return;
    const affected = items.filter(
      (i) => (i.collection?.trim() || "Inbox").toLowerCase() === name.toLowerCase(),
    );
    try {
      const updated = await backend.deleteOrganizerCollection(name);
      setCollections(updated.includes("Inbox") ? updated : ["Inbox", ...updated]);
    } catch {
      setCollections((prev) => prev.filter((c) => c.toLowerCase() !== name.toLowerCase()));
    }
    for (const item of affected) {
      onUpdateItem(item.id, { collection: "Inbox" });
    }
    if (activeCollection.toLowerCase() === name.toLowerCase()) {
      setActiveCollection("Inbox");
    }
  };

  const hasActiveFilters =
    itemSearch.trim().length > 0 || statusFilter !== "all" || highlightFilter !== "all";

  const collectionsSidebarBody = (
    <div className="flex h-full flex-col bg-[var(--chrome)]/45">
      <div className="flex h-9 shrink-0 items-center justify-between gap-1 border-b border-border bg-[var(--chrome)] px-3">
        <div className="flex items-center gap-1.5 min-w-0">
          <span className="truncate text-xs font-semibold text-foreground">
            {t("organizer.collections")}
          </span>
        </div>
        <div className="flex shrink-0 items-center gap-1">
          <Button
            variant="outline"
            size="xs"
            onClick={() => {
              setAddingCol(true);
              setNewColName("");
            }}
          >
            <Plus className="h-3 w-3" /> {t("common.add")}
          </Button>
        </div>
      </div>

      {addingCol && (
        <form
          className="flex items-center gap-1 px-3 pt-2"
          onSubmit={(e) => {
            e.preventDefault();
            void submitNewCollection();
          }}
        >
          <Input
            autoFocus
            value={newColName}
            onChange={(e) => setNewColName(e.target.value)}
            onKeyDown={(e) => {
              if (e.key === "Escape") {
                setAddingCol(false);
                setNewColName("");
              }
            }}
            placeholder={t("organizer.newCollection")}
            aria-label={t("organizer.newCollection")}
          />
          <Button
            type="submit"
            variant="default"
            size="icon-xs"
            disabled={!newColName.trim()}
            aria-label={t("organizer.newCollection")}
            title={t("organizer.newCollection")}
          >
            <Check className="h-3 w-3" />
          </Button>
          <Button
            type="button"
            variant="ghost"
            size="icon-xs"
            aria-label={t("common.cancel")}
            title={t("common.cancel")}
            onClick={() => {
              setAddingCol(false);
              setNewColName("");
            }}
          >
            <X className="h-3 w-3" />
          </Button>
        </form>
      )}

      <div className="px-3 py-2">
        <div className="relative">
          <Input
            type="search"
            value={colSearch}
            onChange={(e) => setColSearch(e.target.value)}
            placeholder={t("organizer.searchCollections")}
            aria-label={t("organizer.searchCollections")}
            className="pr-7"
          />
          <Search className="pointer-events-none absolute right-2 top-2 h-3.5 w-3.5 text-muted-foreground" />
        </div>
      </div>

      <div className="flex-1 overflow-y-auto overscroll-contain px-2 pb-2 grid content-start gap-0.5">
        {visibleCols.map((c) => {
          const count = visibleItems.filter(
            (i) => (i.collection?.trim() || "Inbox").toLowerCase() === c.toLowerCase(),
          ).length;
          const isInbox = c.toLowerCase() === "inbox";
          const isSelected = activeCollection.toLowerCase() === c.toLowerCase();

          const row = (
            <div
              className={cn(
                "group flex items-center gap-1 rounded-sm transition-colors",
                isSelected
                  ? "bg-[var(--selection-bg)] text-[var(--selection-fg)] font-semibold"
                  : "text-foreground hover:bg-accent/50",
              )}
            >
              <button
                type="button"
                onClick={() => setActiveCollection(c)}
                className={cn(
                  "flex min-w-0 flex-1 items-center gap-2 px-2.5 py-1.5 text-left text-xs cursor-pointer focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring rounded-sm",
                  isSelected && "font-semibold",
                )}
              >
                {isInbox ? (
                  <Inbox
                    className={cn(
                      "h-3.5 w-3.5 shrink-0",
                      isSelected ? "text-[var(--selection-fg)]" : "text-muted-foreground",
                    )}
                  />
                ) : (
                  <Folder
                    className={cn(
                      "h-3.5 w-3.5 shrink-0",
                      isSelected ? "text-[var(--selection-fg)]" : "text-muted-foreground",
                    )}
                  />
                )}
                <span className="truncate">{displayCollectionName(c)}</span>
                <Badge
                  variant="secondary"
                  className="ml-auto px-1.5 py-0 font-mono tabular-nums"
                >
                  {count}
                </Badge>
              </button>
              {!isInbox && (
                <Button
                  variant="ghost"
                  size="icon-xs"
                  aria-label={`${t("common.delete")} ${c}`}
                  title={t("confirm.deleteCollectionTitle", { name: c })}
                  onClick={() => setPendingDeleteCollection(c)}
                  className="mr-1 shrink-0 opacity-0 group-hover:opacity-100 focus-visible:opacity-100 text-muted-foreground hover:text-[var(--err-fg)] transition-opacity"
                >
                  <Trash2 className="h-3 w-3" />
                </Button>
              )}
            </div>
          );

          if (isInbox) {
            return <React.Fragment key={c}>{row}</React.Fragment>;
          }

          return (
            <ContextMenu key={c}>
              <ContextMenuTrigger asChild>{row}</ContextMenuTrigger>
              <ContextMenuContent>
                <ContextMenuItem onClick={() => setActiveCollection(c)}>
                  <Folder /> {c}
                </ContextMenuItem>
                <ContextMenuSeparator />
                <ContextMenuItem
                  onClick={() => setPendingDeleteCollection(c)}
                  className="text-[var(--err-fg)] focus:text-[var(--err-fg)]"
                >
                  <Trash2 /> {t("common.delete")} ({c})
                </ContextMenuItem>
              </ContextMenuContent>
            </ContextMenu>
          );
        })}
      </div>
    </div>
  );

  const rightContentsPanel = (
    <div className="flex h-full flex-col overflow-hidden bg-background">
      <div className="flex min-h-9 shrink-0 flex-wrap items-center justify-between gap-2 border-b border-border bg-[var(--chrome)]/50 px-3 py-1.5">
        <div className="flex items-center gap-2 text-xs font-semibold text-foreground min-w-0">
          {activeCollection.toLowerCase() === "inbox" ? (
            <Inbox className="h-3.5 w-3.5 shrink-0 text-muted-foreground" />
          ) : (
            <Folder className="h-3.5 w-3.5 shrink-0 text-muted-foreground" />
          )}
          <span className="truncate">{displayCollectionName(activeCollection)}</span>
          <Badge variant="secondary" className="font-mono tabular-nums">
            {filteredItems.length}
            {filteredItems.length !== colItems.length ? ` / ${colItems.length}` : ""}
          </Badge>
        </div>

        <div className="flex flex-wrap items-center gap-1.5">
          <div className="relative min-w-[140px] max-w-[200px] flex-1">
            <Input
              type="search"
              value={itemSearch}
              onChange={(e) => setItemSearch(e.target.value)}
              placeholder={t("common.search")}
              aria-label={t("common.search")}
              className="h-7 bg-background pr-7"
            />
            <Search className="pointer-events-none absolute right-2 top-1.5 h-3.5 w-3.5 text-muted-foreground" />
          </div>

          <div className="w-auto min-w-[132px]">
            <Select value={statusFilter} onValueChange={setStatusFilter}>
              <SelectTrigger aria-label={t("organizer.status")} className="h-7 bg-background">
                <SelectValue placeholder={`${t("organizer.status")}: ${t("common.all")}`} />
              </SelectTrigger>
              <SelectContent>
                <SelectItem value="all">
                  {t("organizer.status")}: {t("common.all")}
                </SelectItem>
                {STATUS_OPTIONS.map((st) => (
                  <SelectItem key={st} value={st}>
                    {displayStatusLabel(st)}
                  </SelectItem>
                ))}
              </SelectContent>
            </Select>
          </div>

          <div className="w-auto min-w-[132px]">
            <Select value={highlightFilter} onValueChange={setHighlightFilter}>
              <SelectTrigger aria-label={t("organizer.highlight")} className="h-7 bg-background">
                <SelectValue placeholder={`${t("organizer.highlight")}: ${t("common.all")}`} />
              </SelectTrigger>
              <SelectContent>
                <SelectItem value="all">
                  {t("organizer.highlight")}: {t("common.all")}
                </SelectItem>
                <SelectItem value="any">{t("filter.highlightedOnly")}</SelectItem>
                {HIGHLIGHT_OPTIONS.map((hl) => (
                  <SelectItem key={hl.id} value={hl.id}>
                    <span className="inline-flex items-center gap-1.5">
                      <span
                        aria-hidden="true"
                        className="inline-block h-2.5 w-2.5 rounded-full border border-border"
                        style={{ backgroundColor: hl.cssVar }}
                      />
                      {isKo ? hl.labelKo : hl.labelEn}
                    </span>
                  </SelectItem>
                ))}
              </SelectContent>
            </Select>
          </div>

          {hasActiveFilters && (
            <Button
              variant="ghost"
              size="xs"
              onClick={() => {
                setItemSearch("");
                setStatusFilter("all");
                setHighlightFilter("all");
              }}
            >
              <X className="h-3.5 w-3.5" /> {t("common.reset")}
            </Button>
          )}
        </div>
      </div>

      {pendingDeleteItem && (
        <div
          role="status"
          className="flex shrink-0 items-center justify-between gap-2 border-b border-border bg-secondary/70 px-3 py-1.5 text-xs"
        >
          <span className="truncate text-foreground">
            {isKo
              ? `항목 삭제됨: ${pendingDeleteItem.method} ${pendingDeleteItem.url}`
              : `Deleted item: ${pendingDeleteItem.method} ${pendingDeleteItem.url}`}
          </span>
          <div className="flex shrink-0 items-center gap-1">
            <Button variant="outline" size="xs" onClick={undoDeleteItem}>
              {t("common.undo")}
            </Button>
            <Button
              variant="ghost"
              size="icon-xs"
              aria-label={t("common.close")}
              onClick={flushDeleteItemNow}
            >
              <X className="h-3 w-3" />
            </Button>
          </div>
        </div>
      )}

      {colItems.length === 0 ? (
        <div className="flex flex-1 flex-col items-center justify-center gap-2.5 p-8 text-center">
          <div className="flex h-12 w-12 items-center justify-center rounded-xl border border-border bg-secondary text-foreground">
            <Inbox className="h-5 w-5" />
          </div>
          <h3 className="text-sm font-semibold text-foreground">
            {t("organizer.emptyTitle", { name: displayCollectionName(activeCollection) })}
          </h3>
          <p className="max-w-sm text-xs text-muted-foreground">
            {t("organizer.emptyDesc")}
          </p>
        </div>
      ) : filteredItems.length === 0 ? (
        <div className="flex flex-1 flex-col items-center justify-center gap-2 p-8 text-center">
          <h3 className="text-sm font-semibold text-foreground">{t("common.noItems")}</h3>
          <p className="text-xs text-muted-foreground">
            {t("common.itemsCount", { count: colItems.length })}
          </p>
          <Button
            variant="outline"
            size="sm"
            onClick={() => {
              setItemSearch("");
              setStatusFilter("all");
              setHighlightFilter("all");
            }}
          >
            {t("common.reset")}
          </Button>
        </div>
      ) : (
        <ResizablePanelGroup direction="vertical" className="flex-1 min-h-0">
          <ResizablePanel defaultSize={40} minSize={18}>
            <div className="h-full overflow-auto overscroll-contain scroll-pt-8">
              <DataGridTable grid={organizerGrid}>
                <thead>
                  <tr>
                    {organizerGrid.visibleColumns.map((col, idx) => (
                      <DataGridTh
                        key={col.id}
                        grid={organizerGrid}
                        col={col}
                        isLast={idx === organizerGrid.visibleColumns.length - 1}
                        className={col.id === "highlight" || col.id === "actions" ? "px-2" : "px-3"}
                      >
                        {col.id === "highlight" ? (
                          <span className="sr-only">{t("organizer.highlight")}</span>
                        ) : col.id === "status" ? (
                          t("organizer.status")
                        ) : col.id === "collection" ? (
                          t("organizer.collections")
                        ) : col.id === "tool" ? (
                          t("logger.tool")
                        ) : col.id === "host" ? (
                          t("target.host")
                        ) : col.id === "method" ? (
                          t("target.method")
                        ) : col.id === "url" ? (
                          t("target.url")
                        ) : col.id === "statusCode" ? (
                          t("target.statusCode")
                        ) : col.id === "notes" ? (
                          t("target.notes")
                        ) : (
                          <span className="sr-only">{t("common.actions")}</span>
                        )}
                      </DataGridTh>
                    ))}
                  </tr>
                </thead>
                <tbody>
                  {filteredItems.map((it, rowIdx) => {
                    const rowActions = makeContextActions ? makeContextActions(it) : undefined;
                    const fullUrl = `${it.host.replace(/\/$/, "")}${it.url}`;
                    const hl = highlights[it.id] ?? null;
                    const sel = activeItem?.id === it.id;

                    return (
                      <ContextMenu key={it.id}>
                        <ContextMenuTrigger asChild>
                          <tr
                            ref={(el) => {
                              if (el) rowRefs.current.set(it.id, el);
                              else rowRefs.current.delete(it.id);
                            }}
                            tabIndex={0}
                            aria-selected={sel}
                            onClick={() => setSelectedId(it.id)}
                            onContextMenu={() => setSelectedId(it.id)}
                            onKeyDown={(e) => {
                              if (e.target !== e.currentTarget) return;
                              if (e.key === "Enter" || e.key === " ") {
                                e.preventDefault();
                                setSelectedId(it.id);
                              } else if (e.key === "ArrowDown") {
                                e.preventDefault();
                                const next = filteredItems[rowIdx + 1];
                                if (next) {
                                  setSelectedId(next.id);
                                  rowRefs.current.get(next.id)?.focus();
                                }
                              } else if (e.key === "ArrowUp") {
                                e.preventDefault();
                                const prev = filteredItems[rowIdx - 1];
                                if (prev) {
                                  setSelectedId(prev.id);
                                  rowRefs.current.get(prev.id)?.focus();
                                }
                              }
                            }}
                            data-selected={sel ? "true" : undefined}
                            data-highlighted={hl ? "true" : undefined}
                            style={
                              hl && !sel
                                ? { backgroundColor: `var(--hl-${hl})` }
                                : undefined
                            }
                            className={cn(
                              "cursor-pointer focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-inset focus-visible:ring-ring",
                              sel && "font-medium",
                            )}
                          >
                            {organizerGrid.visibleColumns.map((col) => {
                              switch (col.id) {
                                case "highlight":
                                  return (
                                    <td key={col.id} className="px-2 py-1.5 text-center">
                                      {hl && (
                                        <span
                                          aria-label={`${t("organizer.highlight")}: ${displayHighlightLabel(hl)}`}
                                          title={`${t("organizer.highlight")}: ${displayHighlightLabel(hl)}`}
                                          className="inline-block h-2.5 w-2.5 rounded-full border border-border"
                                          style={{ backgroundColor: `var(--hl-${hl})` }}
                                        />
                                      )}
                                    </td>
                                  );
                                case "status":
                                  return (
                                    <td
                                      key={col.id}
                                      className="px-3 py-1"
                                      onClick={(e) => e.stopPropagation()}
                                    >
                                      <Select
                                        value={it.status}
                                        onValueChange={(v) =>
                                          onUpdateItem(it.id, {
                                            status: v as OrganizerItemDto["status"],
                                          })
                                        }
                                      >
                                        <SelectTrigger
                                          aria-label={`${t("organizer.status")} #${it.id}`}
                                          className="h-6 text-xs"
                                        >
                                          <SelectValue />
                                        </SelectTrigger>
                                        <SelectContent>
                                          {STATUS_OPTIONS.map((st) => (
                                            <SelectItem key={st} value={st}>
                                              {displayStatusLabel(st)}
                                            </SelectItem>
                                          ))}
                                        </SelectContent>
                                      </Select>
                                    </td>
                                  );
                                case "collection":
                                  return (
                                    <td
                                      key={col.id}
                                      className="px-3 py-1"
                                      onClick={(e) => e.stopPropagation()}
                                    >
                                      <Select
                                        value={it.collection || "Inbox"}
                                        onValueChange={(nextCol) =>
                                          void moveItemToCollection(it.id, nextCol)
                                        }
                                      >
                                        <SelectTrigger
                                          aria-label={`${t("organizer.moveToCollection")} #${it.id}`}
                                          className="h-6 text-xs"
                                        >
                                          <SelectValue />
                                        </SelectTrigger>
                                        <SelectContent>
                                          {allCollections.map((c) => (
                                            <SelectItem key={c} value={c}>
                                              {displayCollectionName(c)}
                                            </SelectItem>
                                          ))}
                                        </SelectContent>
                                      </Select>
                                    </td>
                                  );
                                case "tool":
                                  return (
                                    <td key={col.id} className="px-3 py-1.5 truncate">
                                      {it.tool}
                                    </td>
                                  );
                                case "host":
                                  return (
                                    <td
                                      key={col.id}
                                      className="px-3 py-1.5 font-mono truncate"
                                      title={it.host}
                                    >
                                      {it.host.replace(/^https?:\/\//, "")}
                                    </td>
                                  );
                                case "method":
                                  return (
                                    <td key={col.id} className="px-3 py-1.5 whitespace-nowrap">
                                      <span className={methodPillClass(it.method)}>{it.method}</span>
                                    </td>
                                  );
                                case "url":
                                  return (
                                    <td
                                      key={col.id}
                                      className="px-3 py-1.5 font-mono truncate"
                                      title={it.url}
                                    >
                                      {it.url}
                                    </td>
                                  );
                                case "statusCode":
                                  return (
                                    <td key={col.id} className="px-3 py-1.5 whitespace-nowrap">
                                      {renderStatusPill(it.statusCode)}
                                    </td>
                                  );
                                case "notes":
                                  return (
                                    <td
                                      key={col.id}
                                      className="px-3 py-1.5 text-muted-foreground truncate"
                                      title={it.notes}
                                    >
                                      {it.notes}
                                    </td>
                                  );
                                case "actions":
                                  return (
                                    <td
                                      key={col.id}
                                      className="px-2 py-1 text-right"
                                      onClick={(e) => e.stopPropagation()}
                                    >
                                      <Button
                                        variant="ghost"
                                        size="icon-xs"
                                        aria-label={`${t("proxy.deleteItem")} #${it.id}`}
                                        title={t("proxy.deleteItem")}
                                        disabled={!onDeleteItem}
                                        onClick={() => scheduleDeleteItem(it)}
                                      >
                                        <Trash2 className="h-3.5 w-3.5" />
                                      </Button>
                                    </td>
                                  );
                              }
                            })}
                          </tr>
                        </ContextMenuTrigger>

                        <ContextMenuContent>
                          {/* Move to Collection submenu */}
                          <ContextMenuPrimitive.Sub>
                            <ContextMenuPrimitive.SubTrigger className={SUB_TRIGGER_CLASS}>
                              <span className="inline-flex items-center gap-2">
                                <FolderInput /> {t("organizer.moveToCollection")}
                              </span>
                              <ChevronRight className="h-3.5 w-3.5 text-muted-foreground" />
                            </ContextMenuPrimitive.SubTrigger>
                            <ContextMenuPrimitive.Portal>
                              <ContextMenuPrimitive.SubContent className={SUB_CONTENT_CLASS}>
                                {allCollections.map((col) => {
                                  const isCurrent =
                                    (it.collection || "Inbox").toLowerCase() === col.toLowerCase();
                                  return (
                                    <ContextMenuItem
                                      key={col}
                                      onClick={() => void moveItemToCollection(it.id, col)}
                                    >
                                      {isCurrent ? (
                                        <Check className="h-3.5 w-3.5" />
                                      ) : (
                                        <Folder className="h-3.5 w-3.5 text-muted-foreground" />
                                      )}
                                      {displayCollectionName(col)}
                                    </ContextMenuItem>
                                  );
                                })}
                              </ContextMenuPrimitive.SubContent>
                            </ContextMenuPrimitive.Portal>
                          </ContextMenuPrimitive.Sub>

                          {/* Set Status submenu */}
                          <ContextMenuPrimitive.Sub>
                            <ContextMenuPrimitive.SubTrigger className={SUB_TRIGGER_CLASS}>
                              <span className="inline-flex items-center gap-2">
                                <Check /> {t("organizer.status")}
                              </span>
                              <ChevronRight className="h-3.5 w-3.5 text-muted-foreground" />
                            </ContextMenuPrimitive.SubTrigger>
                            <ContextMenuPrimitive.Portal>
                              <ContextMenuPrimitive.SubContent className={SUB_CONTENT_CLASS}>
                                {STATUS_OPTIONS.map((st) => (
                                  <ContextMenuItem
                                    key={st}
                                    onClick={() => onUpdateItem(it.id, { status: st })}
                                  >
                                    {it.status === st ? (
                                      <Check className="h-3.5 w-3.5" />
                                    ) : (
                                      <span className="inline-block w-3.5" />
                                    )}
                                    {displayStatusLabel(st)}
                                  </ContextMenuItem>
                                ))}
                              </ContextMenuPrimitive.SubContent>
                            </ContextMenuPrimitive.Portal>
                          </ContextMenuPrimitive.Sub>

                          {/* Highlight submenu */}
                          <ContextMenuPrimitive.Sub>
                            <ContextMenuPrimitive.SubTrigger className={SUB_TRIGGER_CLASS}>
                              <span className="inline-flex items-center gap-2">
                                <Palette /> {t("organizer.highlight")}
                              </span>
                              <ChevronRight className="h-3.5 w-3.5 text-muted-foreground" />
                            </ContextMenuPrimitive.SubTrigger>
                            <ContextMenuPrimitive.Portal>
                              <ContextMenuPrimitive.SubContent className={SUB_CONTENT_CLASS}>
                                {HIGHLIGHT_OPTIONS.map((opt) => (
                                  <ContextMenuItem
                                    key={opt.id}
                                    onClick={() => setItemHighlight(it.id, opt.id)}
                                  >
                                    <span
                                      aria-hidden="true"
                                      className="inline-block h-3 w-3 rounded-full border border-border"
                                      style={{ backgroundColor: opt.cssVar }}
                                    />
                                    <span>{isKo ? opt.labelKo : opt.labelEn}</span>
                                    {hl === opt.id && <Check className="ml-auto h-3.5 w-3.5" />}
                                  </ContextMenuItem>
                                ))}
                                <ContextMenuSeparator />
                                <ContextMenuItem onClick={() => setItemHighlight(it.id, null)}>
                                  <X className="h-3.5 w-3.5" /> {t("common.clear")}
                                </ContextMenuItem>
                              </ContextMenuPrimitive.SubContent>
                            </ContextMenuPrimitive.Portal>
                          </ContextMenuPrimitive.Sub>

                          <ContextMenuSeparator />

                          {rowActions?.onSendToRepeater && (
                            <ContextMenuItem onClick={rowActions.onSendToRepeater}>
                              <Send /> {t("common.sendToRepeater")}
                            </ContextMenuItem>
                          )}
                          {rowActions?.onSendToIntruder && (
                            <ContextMenuItem onClick={rowActions.onSendToIntruder}>
                              {t("common.sendToIntruder")}
                            </ContextMenuItem>
                          )}
                          {rowActions?.onSendToDecoder && (
                            <ContextMenuItem
                              onClick={() => rowActions.onSendToDecoder?.(it.requestRaw)}
                            >
                              {t("common.sendToDecoder")}
                            </ContextMenuItem>
                          )}
                          {rowActions?.onSendToComparer && (
                            <>
                              <ContextMenuItem
                                onClick={() => rowActions.onSendToComparer?.(it.requestRaw)}
                              >
                                {t("common.sendToComparer")} ({t("editor.request")})
                              </ContextMenuItem>
                              {it.responseRaw && (
                                <ContextMenuItem
                                  onClick={() => rowActions.onSendToComparer?.(it.responseRaw)}
                                >
                                  {t("common.sendToComparer")} ({t("editor.response")})
                                </ContextMenuItem>
                              )}
                            </>
                          )}
                          {rowActions && <ContextMenuSeparator />}
                          <ContextMenuItem
                            onClick={() => {
                              void navigator.clipboard?.writeText(fullUrl);
                            }}
                          >
                            <Copy /> {t("mindmap.copyUrl")}
                          </ContextMenuItem>
                          <ContextMenuItem
                            onClick={() => {
                              void navigator.clipboard?.writeText(it.requestRaw);
                            }}
                          >
                            <Copy /> {t("common.copy")} ({t("editor.request")})
                          </ContextMenuItem>
                          <ContextMenuItem
                            onClick={() => {
                              void navigator.clipboard?.writeText(
                                toCurlCommand(it.host, it.requestRaw),
                              );
                            }}
                          >
                            <Copy /> {t("proxy.copyCurlBash")}
                          </ContextMenuItem>
                          {rowActions?.onAddToScope && (
                            <ContextMenuItem onClick={rowActions.onAddToScope}>
                              {t("mindmap.addToScope")}
                            </ContextMenuItem>
                          )}
                          {onDeleteItem && (
                            <>
                              <ContextMenuSeparator />
                              <ContextMenuItem
                                onClick={() => scheduleDeleteItem(it)}
                                className="text-[var(--err-fg)] focus:text-[var(--err-fg)]"
                              >
                                <Trash2 /> {t("proxy.deleteItem")}
                              </ContextMenuItem>
                            </>
                          )}
                        </ContextMenuContent>
                      </ContextMenu>
                    );
                  })}
                </tbody>
              </DataGridTable>
            </div>
          </ResizablePanel>

          <ResizableHandle />

          <ResizablePanel defaultSize={60} minSize={24}>
            <div className="flex h-full min-h-0">
              <div className="flex-1 min-w-0">
                <MessagePair
                  requestRaw={activeItem?.requestRaw ?? ""}
                  responseRaw={activeItem?.responseRaw ?? ""}
                  contextActions={
                    activeItem && makeContextActions
                      ? makeContextActions(activeItem)
                      : undefined
                  }
                />
              </div>
              <RightRailDock
                onOpenSettings={() => onOpenSettings("ui.sidepanel")}
                tabs={[
                  {
                    id: "inspector",
                    label: t("inspector.title"),
                    icon: <Shield />,
                    content: (
                      <InspectorPanel
                        requestRaw={activeItem?.requestRaw ?? ""}
                        responseRaw={activeItem?.responseRaw ?? ""}
                      />
                    ),
                  },
                  {
                    id: "notes",
                    label: t("inspector.notes"),
                    icon: <StickyNote />,
                    content: (
                      <NotesPanel
                        notes={activeItem?.notes ?? ""}
                        onChange={(notes) =>
                          activeItem && onUpdateItem(activeItem.id, { notes })
                        }
                      />
                    ),
                  },
                ]}
              />
            </div>
          </ResizablePanel>
        </ResizablePanelGroup>
      )}
    </div>
  );

  return (
    <div className="flex h-full flex-col overflow-hidden">
      <ToolHeader
        title={t("nav.organizer")}
        badge={
          <Badge variant="outline" className="rounded-full bg-background font-mono text-xs tabular-nums">
            {visibleItems.length}
          </Badge>
        }
        rightSlot={
          <Button
            variant="ghost"
            size="xs"
            aria-label={t("organizer.toggleCollections")}
            aria-pressed={sidebarOpen}
            title={t("organizer.toggleCollections")}
            onClick={() => setSidebarOpen((v) => !v)}
          >
            {sidebarOpen ? (
              <PanelLeftClose className="h-3.5 w-3.5" />
            ) : (
              <PanelLeftOpen className="h-3.5 w-3.5" />
            )}
            <span>{t("organizer.collections")}</span>
          </Button>
        }
        onOpenSettings={() => onOpenSettings("ui.display")}
        settingsLabel={t("settings.title")}
      />

      {!sidebarOpen ? (
        <div className="flex flex-1 min-h-0 overflow-hidden">
          <div className="flex-1 min-w-0">{rightContentsPanel}</div>
        </div>
      ) : (
        <ResizablePanelGroup direction="horizontal" className="flex-1 min-h-0">
          <ResizablePanel defaultSize={19} minSize={14} maxSize={32}>
            {collectionsSidebarBody}
          </ResizablePanel>
          <ResizableHandle />
          <ResizablePanel defaultSize={81} minSize={45}>
            {rightContentsPanel}
          </ResizablePanel>
        </ResizablePanelGroup>
      )}
      <ConfirmDialog
        open={pendingDeleteCollection !== null}
        onOpenChange={(open) => {
          if (!open) setPendingDeleteCollection(null);
        }}
        title={t("confirm.deleteCollectionTitle", {
          name: pendingDeleteCollection ?? "",
        })}
        description={t("confirm.deleteCollectionDesc")}
        confirmLabel={t("common.delete")}
        destructive
        onConfirm={() => {
          if (pendingDeleteCollection) {
            return deleteCollection(pendingDeleteCollection);
          }
        }}
      />
    </div>
  );
}
