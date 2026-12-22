import * as React from "react";
import { createPortal } from "react-dom";
import { ArrowLeft, ArrowRight, RotateCcw } from "lucide-react";
import { cn } from "@/lib/utils";
import { useI18n } from "@/lib/i18n";
import {
  ContextMenu,
  ContextMenuContent,
  ContextMenuItem,
  ContextMenuSeparator,
  ContextMenuTrigger,
} from "@/components/ui/context-menu";

export interface DataGridColumnDef<K extends string = string> {
  id: K;
  defaultWidth: number;
  minWidth?: number;
  maxWidth?: number;
  align?: "left" | "center" | "right";
  resizable?: boolean;
  reorderable?: boolean;
}

interface PersistedGridState {
  order: string[];
  widths: Record<string, number>;
}

interface DragReorderState {
  sourceId: string;
  targetId: string | null;
  side: "left" | "right";
  x: number;
  y: number;
  label: string;
}

const STORAGE_PREFIX = "rustsuite.grid.v1.";
const DEFAULT_MIN_WIDTH = 44;
const DEFAULT_MAX_WIDTH = 1600;
const DRAG_ACTIVATION_PX = 6;

function clampWidth(
  value: number,
  col?: DataGridColumnDef<string>,
): number {
  const min = col?.minWidth ?? DEFAULT_MIN_WIDTH;
  const max = col?.maxWidth ?? DEFAULT_MAX_WIDTH;
  return Math.round(Math.max(min, Math.min(max, value)));
}

function loadPersistedState(tableId: string): PersistedGridState | null {
  try {
    const raw = localStorage.getItem(`${STORAGE_PREFIX}${tableId}`);
    if (!raw) return null;
    const parsed = JSON.parse(raw) as Partial<PersistedGridState>;
    const order = Array.isArray(parsed.order)
      ? parsed.order.filter((id): id is string => typeof id === "string")
      : [];
    const widths: Record<string, number> = {};
    if (parsed.widths && typeof parsed.widths === "object") {
      for (const [k, v] of Object.entries(parsed.widths)) {
        if (typeof v === "number" && Number.isFinite(v) && v > 0) {
          widths[k] = v;
        }
      }
    }
    return { order, widths };
  } catch {
    return null;
  }
}

function savePersistedState(tableId: string, state: PersistedGridState): void {
  try {
    localStorage.setItem(`${STORAGE_PREFIX}${tableId}`, JSON.stringify(state));
  } catch {
    /* ignore quota errors */
  }
}

function clearPersistedState(tableId: string): void {
  try {
    localStorage.removeItem(`${STORAGE_PREFIX}${tableId}`);
  } catch {
    /* ignore */
  }
}

function reconcileOrder<K extends string>(
  savedOrder: string[],
  columns: readonly DataGridColumnDef<K>[],
): K[] {
  const knownIds = new Set<string>(columns.map((c) => c.id));
  const seen = new Set<string>();
  const out: K[] = [];

  for (const id of savedOrder) {
    if (knownIds.has(id) && !seen.has(id)) {
      seen.add(id);
      out.push(id as K);
    }
  }
  for (const col of columns) {
    if (!seen.has(col.id)) {
      seen.add(col.id);
      out.push(col.id);
    }
  }
  return out;
}

function buildDefaultWidths<K extends string>(
  columns: readonly DataGridColumnDef<K>[],
  savedWidths?: Record<string, number>,
): Record<string, number> {
  const out: Record<string, number> = {};
  for (const col of columns) {
    const saved = savedWidths?.[col.id];
    out[col.id] =
      typeof saved === "number" && Number.isFinite(saved)
        ? clampWidth(saved, col)
        : clampWidth(col.defaultWidth, col);
  }
  return out;
}

export interface DataGridController<K extends string = string> {
  tableId: string;
  tableRef: React.RefObject<HTMLTableElement | null>;
  orderedColumns: DataGridColumnDef<K>[];
  visibleColumns: DataGridColumnDef<K>[];
  widths: Record<string, number>;
  totalWidth: number;
  tableClassName: string;
  tableStyle: React.CSSProperties;
  resizingColId: string | null;
  dragState: DragReorderState | null;
  suppressClickRef: React.MutableRefObject<boolean>;
  startResize: (colId: K, e: React.PointerEvent<HTMLElement>) => void;
  startReorder: (colId: K, e: React.PointerEvent<HTMLElement>) => void;
  moveColumn: (colId: K, delta: -1 | 1) => void;
  resizeColumnBy: (colId: K, deltaPx: number) => void;
  resetColumnWidth: (colId: K) => void;
  resetColumns: () => void;
  hasCustomLayout: boolean;
}

export function useDataGridColumns<K extends string>(
  tableId: string,
  columns: readonly DataGridColumnDef<K>[],
  visibleMap?: Partial<Record<K, boolean>>,
): DataGridController<K> {
  const tableRef = React.useRef<HTMLTableElement | null>(null);
  const suppressClickRef = React.useRef(false);

  const colMap = React.useMemo(() => {
    const m = new Map<K, DataGridColumnDef<K>>();
    for (const c of columns) {
      m.set(c.id, c);
    }
    return m;
  }, [columns]);

  const [order, setOrder] = React.useState<K[]>(() => {
    const persisted = loadPersistedState(tableId);
    return reconcileOrder(persisted?.order ?? [], columns);
  });

  const [widths, setWidths] = React.useState<Record<string, number>>(() => {
    const persisted = loadPersistedState(tableId);
    return buildDefaultWidths(columns, persisted?.widths);
  });

  const [resizingColId, setResizingColId] = React.useState<string | null>(null);
  const [dragState, setDragState] = React.useState<DragReorderState | null>(null);

  const widthsRef = React.useRef(widths);
  widthsRef.current = widths;
  const orderRef = React.useRef(order);
  orderRef.current = order;
  const visibleMapRef = React.useRef(visibleMap);
  visibleMapRef.current = visibleMap;

  // Keep order & widths synced if dynamic columns appear/disappear (e.g. Intruder grep extracts)
  const colIdsKey = React.useMemo(() => columns.map((c) => c.id).join("|"), [columns]);
  React.useEffect(() => {
    setOrder((prev) => {
      const next = reconcileOrder(prev, columns);
      if (next.length === prev.length && next.every((id, i) => id === prev[i])) {
        return prev;
      }
      return next;
    });
    setWidths((prev) => {
      let changed = false;
      const next = { ...prev };
      for (const col of columns) {
        if (next[col.id] === undefined) {
          next[col.id] = clampWidth(col.defaultWidth, col);
          changed = true;
        }
      }
      return changed ? next : prev;
    });
  }, [colIdsKey, columns]);

  // Reload persisted state if tableId changes
  const prevTableIdRef = React.useRef(tableId);
  React.useEffect(() => {
    if (prevTableIdRef.current !== tableId) {
      prevTableIdRef.current = tableId;
      const persisted = loadPersistedState(tableId);
      setOrder(reconcileOrder(persisted?.order ?? [], columns));
      setWidths(buildDefaultWidths(columns, persisted?.widths));
    }
  }, [tableId, columns]);

  const orderedColumns = React.useMemo(() => {
    const out: DataGridColumnDef<K>[] = [];
    for (const id of order) {
      const col = colMap.get(id);
      if (col) out.push(col);
    }
    return out;
  }, [order, colMap]);

  const visibleColumns = React.useMemo(() => {
    if (!visibleMap) return orderedColumns;
    return orderedColumns.filter((c) => visibleMap[c.id] !== false);
  }, [orderedColumns, visibleMap]);

  const totalWidth = React.useMemo(
    () =>
      visibleColumns.reduce(
        (sum, c) => sum + (widths[c.id] ?? c.defaultWidth),
        0,
      ),
    [visibleColumns, widths],
  );

  const hasCustomLayout = React.useMemo(() => {
    if (order.length === columns.length) {
      for (let i = 0; i < columns.length; i++) {
        if (order[i] !== columns[i].id) return true;
      }
    }
    for (const col of columns) {
      const cur = widths[col.id];
      if (cur !== undefined && Math.abs(cur - col.defaultWidth) > 1) {
        return true;
      }
    }
    return false;
  }, [order, widths, columns]);

  const startResize = React.useCallback(
    (colId: K, e: React.PointerEvent<HTMLElement>) => {
      if (e.button !== 0) return;
      const col = colMap.get(colId);
      if (!col || col.resizable === false) return;

      e.preventDefault();
      e.stopPropagation();

      const tableEl = tableRef.current;
      const startX = e.clientX;
      const baselineWidths: Record<string, number> = { ...widthsRef.current };

      // Snapshot current rendered widths if table is stretched wider than sum of col widths
      // so starting a drag never causes an abrupt jump in column width.
      let startWidth = baselineWidths[colId] ?? col.defaultWidth;
      if (tableEl) {
        const thNodes = tableEl.querySelectorAll<HTMLTableCellElement>(
          "thead th[data-col-id]",
        );
        const renderedMap: Record<string, number> = {};
        thNodes.forEach((th) => {
          const id = th.dataset.colId;
          if (!id) return;
          renderedMap[id] = Math.round(th.getBoundingClientRect().width);
        });
        if (renderedMap[colId] !== undefined && renderedMap[colId] > 0) {
          startWidth = renderedMap[colId];
          if (tableEl.clientWidth > totalWidth + 2) {
            for (const [id, w] of Object.entries(renderedMap)) {
              const def = colMap.get(id as K);
              baselineWidths[id] = clampWidth(w, def);
            }
          }
        }
      }

      setResizingColId(colId);
      const prevCursor = document.body.style.cursor;
      const prevSelect = document.body.style.userSelect;
      document.body.style.cursor = "col-resize";
      document.body.style.userSelect = "none";

      let latestWidths = { ...baselineWidths };

      const handleMove = (ev: PointerEvent) => {
        const delta = ev.clientX - startX;
        const nextWidth = clampWidth(startWidth + delta, col);
        latestWidths = { ...baselineWidths, [colId]: nextWidth };
        widthsRef.current = latestWidths;
        setWidths(latestWidths);
      };

      const cleanup = () => {
        window.removeEventListener("pointermove", handleMove);
        window.removeEventListener("pointerup", handleUp);
        window.removeEventListener("pointercancel", handleUp);
        document.body.style.cursor = prevCursor;
        document.body.style.userSelect = prevSelect;
        setResizingColId(null);
      };

      const handleUp = () => {
        cleanup();
        savePersistedState(tableId, {
          order: orderRef.current,
          widths: latestWidths,
        });
      };

      window.addEventListener("pointermove", handleMove);
      window.addEventListener("pointerup", handleUp);
      window.addEventListener("pointercancel", handleUp);
    },
    [colMap, tableId, totalWidth],
  );

  const startReorder = React.useCallback(
    (colId: K, e: React.PointerEvent<HTMLElement>) => {
      if (e.button !== 0) return;
      const targetEl = e.target as HTMLElement | null;
      if (targetEl?.closest("[data-grid-resizer='true']")) return;

      const col = colMap.get(colId);
      if (!col || col.reorderable === false) return;

      const startX = e.clientX;
      const thEl = e.currentTarget;
      const label = thEl.textContent?.replace(/[▲▼]/g, "").trim() || colId;

      let active = false;
      let latestTarget: { targetId: string | null; side: "left" | "right" } = {
        targetId: null,
        side: "left",
      };
      let prevCursor = "";
      let prevSelect = "";

      const resolveDropTarget = (
        clientX: number,
      ): { targetId: string | null; side: "left" | "right" } => {
        const tableEl = tableRef.current;
        if (!tableEl) return { targetId: null, side: "left" };

        const ths = Array.from(
          tableEl.querySelectorAll<HTMLTableCellElement>(
            'thead th[data-col-id][data-reorderable="true"]',
          ),
        );
        if (ths.length === 0) return { targetId: null, side: "left" };

        // Auto-scroll parent horizontal container near edges while dragging
        const scroller = tableEl.parentElement;
        if (scroller && scroller.scrollWidth > scroller.clientWidth) {
          const sRect = scroller.getBoundingClientRect();
          if (clientX < sRect.left + 32) {
            scroller.scrollLeft = Math.max(0, scroller.scrollLeft - 14);
          } else if (clientX > sRect.right - 32) {
            scroller.scrollLeft = Math.min(
              scroller.scrollWidth - scroller.clientWidth,
              scroller.scrollLeft + 14,
            );
          }
        }

        for (let i = 0; i < ths.length; i++) {
          const el = ths[i];
          const id = el.dataset.colId ?? null;
          if (!id) continue;
          const rect = el.getBoundingClientRect();
          if (clientX <= rect.right || i === ths.length - 1) {
            const side: "left" | "right" =
              clientX < rect.left + rect.width / 2 ? "left" : "right";
            return { targetId: id, side };
          }
        }
        return { targetId: null, side: "left" };
      };

      const handleMove = (ev: PointerEvent) => {
        const dx = ev.clientX - startX;
        if (!active) {
          if (Math.abs(dx) < DRAG_ACTIVATION_PX) return;
          active = true;
          suppressClickRef.current = true;
          prevCursor = document.body.style.cursor;
          prevSelect = document.body.style.userSelect;
          document.body.style.cursor = "grabbing";
          document.body.style.userSelect = "none";
        }
        latestTarget = resolveDropTarget(ev.clientX);
        setDragState({
          sourceId: colId,
          targetId: latestTarget.targetId,
          side: latestTarget.side,
          x: ev.clientX,
          y: ev.clientY,
          label,
        });
      };

      const finish = (commit: boolean) => {
        window.removeEventListener("pointermove", handleMove);
        window.removeEventListener("pointerup", handleUp);
        window.removeEventListener("pointercancel", handleCancel);

        if (active) {
          document.body.style.cursor = prevCursor;
          document.body.style.userSelect = prevSelect;
          setDragState(null);

          if (
            commit &&
            latestTarget.targetId &&
            latestTarget.targetId !== colId
          ) {
            const targetId = latestTarget.targetId as K;
            const side = latestTarget.side;
            setOrder((prev) => {
              const filtered = prev.filter((id) => id !== colId);
              const tIdx = filtered.indexOf(targetId);
              if (tIdx < 0) return prev;
              const insertAt = side === "left" ? tIdx : tIdx + 1;
              filtered.splice(insertAt, 0, colId);
              orderRef.current = filtered;
              savePersistedState(tableId, {
                order: filtered,
                widths: widthsRef.current,
              });
              return filtered;
            });
          }

          window.setTimeout(() => {
            suppressClickRef.current = false;
          }, 0);
        }
      };

      const handleUp = () => finish(true);
      const handleCancel = () => finish(false);

      window.addEventListener("pointermove", handleMove);
      window.addEventListener("pointerup", handleUp);
      window.addEventListener("pointercancel", handleCancel);
    },
    [colMap, tableId],
  );

  const moveColumn = React.useCallback(
    (colId: K, delta: -1 | 1) => {
      const col = colMap.get(colId);
      if (!col || col.reorderable === false) return;
      setOrder((prev) => {
        const idx = prev.indexOf(colId);
        if (idx < 0) return prev;
        let targetIdx = idx + delta;
        while (targetIdx >= 0 && targetIdx < prev.length) {
          const candidateId = prev[targetIdx];
          const candidateCol = colMap.get(candidateId);
          const isVisible =
            !visibleMapRef.current ||
            visibleMapRef.current[candidateId] !== false;
          if (isVisible && candidateCol?.reorderable !== false) {
            break;
          }
          targetIdx += delta;
        }
        if (targetIdx < 0 || targetIdx >= prev.length) return prev;
        const next = [...prev];
        next.splice(idx, 1);
        next.splice(targetIdx, 0, colId);
        orderRef.current = next;
        savePersistedState(tableId, {
          order: next,
          widths: widthsRef.current,
        });
        return next;
      });
    },
    [colMap, tableId],
  );

  const resizeColumnBy = React.useCallback(
    (colId: K, deltaPx: number) => {
      const col = colMap.get(colId);
      if (!col || col.resizable === false) return;
      setWidths((prev) => {
        const current = prev[colId] ?? col.defaultWidth;
        const nextWidth = clampWidth(current + deltaPx, col);
        if (nextWidth === current) return prev;
        const next = { ...prev, [colId]: nextWidth };
        widthsRef.current = next;
        savePersistedState(tableId, {
          order: orderRef.current,
          widths: next,
        });
        return next;
      });
    },
    [colMap, tableId],
  );

  const resetColumnWidth = React.useCallback(
    (colId: K) => {
      const col = colMap.get(colId);
      if (!col) return;
      setWidths((prev) => {
        const next = { ...prev, [colId]: clampWidth(col.defaultWidth, col) };
        widthsRef.current = next;
        savePersistedState(tableId, { order: orderRef.current, widths: next });
        return next;
      });
    },
    [colMap, tableId],
  );

  const resetColumns = React.useCallback(() => {
    const defaultOrder = columns.map((c) => c.id);
    const defaultWidths = buildDefaultWidths(columns);
    orderRef.current = defaultOrder;
    widthsRef.current = defaultWidths;
    setOrder(defaultOrder);
    setWidths(defaultWidths);
    clearPersistedState(tableId);
  }, [columns, tableId]);

  const tableStyle = React.useMemo<React.CSSProperties>(
    () => ({
      width: `${totalWidth}px`,
    }),
    [totalWidth],
  );

  return {
    tableId,
    tableRef,
    orderedColumns,
    visibleColumns,
    widths,
    totalWidth,
    tableClassName: "rs-grid rs-grid-managed text-left text-xs",
    tableStyle,
    resizingColId,
    dragState,
    suppressClickRef,
    startResize,
    startReorder,
    moveColumn,
    resizeColumnBy,
    resetColumnWidth,
    resetColumns,
    hasCustomLayout,
  };
}

export function DataGridTable<K extends string>({
  grid,
  className,
  children,
}: {
  grid: DataGridController<K>;
  className?: string;
  children: React.ReactNode;
}) {
  return (
    <>
      <table
        ref={grid.tableRef}
        className={cn(grid.tableClassName, className)}
        style={grid.tableStyle}
      >
        <colgroup>
          {grid.visibleColumns.map((col) => (
            <col
              key={col.id}
              style={{ width: `${grid.widths[col.id] ?? col.defaultWidth}px` }}
            />
          ))}
        </colgroup>
        {children}
      </table>
      {grid.dragState &&
        typeof document !== "undefined" &&
        createPortal(
          <div
            role="presentation"
            style={{
              left: `${grid.dragState.x + 12}px`,
              top: `${grid.dragState.y - 14}px`,
            }}
            className="pointer-events-none fixed z-[100] rounded-sm border border-primary/50 bg-popover px-2.5 py-1 text-xs font-medium text-popover-foreground shadow-floating"
          >
            {grid.dragState.label}
          </div>,
          document.body,
        )}
    </>
  );
}

export function DataGridTh<K extends string>({
  grid,
  col,
  isLast = false,
  sortDirection,
  colLabel,
  className,
  children,
}: {
  grid: DataGridController<K>;
  col: DataGridColumnDef<K>;
  isLast?: boolean;
  sortDirection?: "ascending" | "descending" | "none";
  colLabel?: string;
  className?: string;
  children: React.ReactNode;
}) {
  const { t } = useI18n();
  const resizable = col.resizable !== false;
  const reorderable = col.reorderable !== false;
  const isDragging = grid.dragState?.sourceId === col.id;
  const dropSide =
    grid.dragState &&
    grid.dragState.targetId === col.id &&
    grid.dragState.sourceId !== col.id
      ? grid.dragState.side
      : undefined;
  const isResizing = grid.resizingColId === col.id;
  const currentWidth = grid.widths[col.id] ?? col.defaultWidth;
  const minWidth = col.minWidth ?? DEFAULT_MIN_WIDTH;
  const maxWidth = col.maxWidth ?? DEFAULT_MAX_WIDTH;
  const visIdx = grid.visibleColumns.findIndex((c) => c.id === col.id);
  const canMoveLeft =
    reorderable &&
    visIdx > 0 &&
    grid.visibleColumns
      .slice(0, visIdx)
      .some((c) => c.reorderable !== false);
  const canMoveRight =
    reorderable &&
    visIdx >= 0 &&
    grid.visibleColumns
      .slice(visIdx + 1)
      .some((c) => c.reorderable !== false);

  const alignClass =
    col.align === "right"
      ? "justify-end text-right"
      : col.align === "center"
        ? "justify-center text-center"
        : "justify-start text-left";

  return (
    <ContextMenu>
      <ContextMenuTrigger asChild>
        <th
          scope="col"
          data-col-id={col.id}
          data-reorderable={reorderable ? "true" : undefined}
          data-dragging={isDragging ? "true" : undefined}
          data-drop-side={dropSide}
          aria-sort={sortDirection}
          draggable={false}
          title={reorderable ? t("grid.reorderHint") : undefined}
          style={{ WebkitUserSelect: "none", touchAction: "none" }}
          onDragStart={(e) => e.preventDefault()}
          onMouseDown={(e) => {
            if (
              e.button === 0 &&
              !(e.target as HTMLElement).closest("button,a,input,select")
            ) {
              e.preventDefault();
            }
          }}
          onPointerDown={(e) => grid.startReorder(col.id, e)}
          onClickCapture={(e) => {
            if (grid.suppressClickRef.current) {
              e.preventDefault();
              e.stopPropagation();
            }
          }}
          className={cn(
            "px-2.5 py-1 whitespace-nowrap transition-colors",
            col.align === "right" && "text-right",
            col.align === "center" && "text-center",
            className,
          )}
        >
          <div className={cn("rs-grid-th-inner", alignClass)}>{children}</div>
          {resizable && (
            <span
              role="separator"
              tabIndex={0}
              aria-orientation="vertical"
              aria-label={t("grid.resizeColumn", {
                column: colLabel ?? col.id,
              })}
              aria-valuenow={currentWidth}
              aria-valuemin={minWidth}
              aria-valuemax={maxWidth}
              data-grid-resizer="true"
              data-last={isLast ? "true" : undefined}
              data-resizing={isResizing ? "true" : undefined}
              title={t("grid.resizeHint")}
              onPointerDown={(e) => grid.startResize(col.id, e)}
              onDoubleClick={(e) => {
                e.preventDefault();
                e.stopPropagation();
                grid.resetColumnWidth(col.id);
              }}
              onKeyDown={(e) => {
                if (e.key === "ArrowLeft") {
                  e.preventDefault();
                  e.stopPropagation();
                  grid.resizeColumnBy(col.id, -16);
                } else if (e.key === "ArrowRight") {
                  e.preventDefault();
                  e.stopPropagation();
                  grid.resizeColumnBy(col.id, 16);
                } else if (e.key === "Home") {
                  e.preventDefault();
                  e.stopPropagation();
                  grid.resetColumnWidth(col.id);
                }
              }}
              onClick={(e) => e.stopPropagation()}
              className="rs-col-resizer focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring"
            />
          )}
        </th>
      </ContextMenuTrigger>
      <ContextMenuContent className="min-w-[13rem]">
        {reorderable && (
          <>
            <ContextMenuItem
              disabled={!canMoveLeft}
              onClick={() => grid.moveColumn(col.id, -1)}
            >
              <ArrowLeft className="h-3.5 w-3.5" aria-hidden="true" />
              <span>{t("grid.moveLeft")}</span>
            </ContextMenuItem>
            <ContextMenuItem
              disabled={!canMoveRight}
              onClick={() => grid.moveColumn(col.id, 1)}
            >
              <ArrowRight className="h-3.5 w-3.5" aria-hidden="true" />
              <span>{t("grid.moveRight")}</span>
            </ContextMenuItem>
            <ContextMenuSeparator />
          </>
        )}
        {resizable && (
          <ContextMenuItem onClick={() => grid.resetColumnWidth(col.id)}>
            <RotateCcw className="h-3.5 w-3.5" aria-hidden="true" />
            <span>{t("grid.resetColumnWidth")}</span>
          </ContextMenuItem>
        )}
        {resizable && <ContextMenuSeparator />}
        <ContextMenuItem onClick={grid.resetColumns}>
          <RotateCcw className="h-3.5 w-3.5" aria-hidden="true" />
          <span>{t("grid.resetColumns")}</span>
        </ContextMenuItem>
      </ContextMenuContent>
    </ContextMenu>
  );
}
