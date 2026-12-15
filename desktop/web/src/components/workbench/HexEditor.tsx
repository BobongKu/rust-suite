import * as React from "react";
import { useVirtualizer } from "@tanstack/react-virtual";
import { Check, Copy, Download, Plus, Trash2 } from "lucide-react";
import { cn } from "@/lib/utils";
import { useI18n } from "@/lib/i18n";
import { usePreferences } from "@/lib/preferences";
import { Button } from "@/components/ui/button";
import {
  ContextMenu,
  ContextMenuContent,
  ContextMenuItem,
  ContextMenuSeparator,
  ContextMenuTrigger,
} from "@/components/ui/context-menu";

export interface HexEditorProps {
  value: string;
  editable?: boolean;
  onChange?: (next: string) => void;
  onSelectBytes?: (bytes: Uint8Array | null, startOffset: number) => void;
  title?: string;
}

const BYTES_PER_ROW = 16;
const CHUNK_BYTES = 65536;
const VIRTUALIZE_ROW_THRESHOLD = 256;
const ROW_HEIGHT_PX = 24;

function formatHexByte(b: number): string {
  return b.toString(16).padStart(2, "0");
}

function formatOffset(offset: number): string {
  return offset.toString(16).padStart(8, "0");
}

function toAsciiChar(b: number): string {
  return b >= 32 && b < 127 ? String.fromCharCode(b) : ".";
}

function decodeUtf8Loose(bytes: Uint8Array): string {
  return new TextDecoder("utf-8", { fatal: false }).decode(bytes);
}

export function HexEditor({
  value,
  editable = false,
  onChange,
  onSelectBytes,
  title = "message",
}: HexEditorProps) {
  const { t } = useI18n();
  const { prefs, pushClipboardHistory } = usePreferences();
  const canEdit = Boolean(editable && onChange);
  const rowHeightPx = Math.max(
    ROW_HEIGHT_PX,
    Math.round(prefs.editorFontSize * prefs.editorLineHeight) + 4,
  );

  const bytes = React.useMemo(() => new TextEncoder().encode(value || ""), [value]);

  const [visibleLimit, setVisibleLimit] = React.useState(CHUNK_BYTES);
  const [anchor, setAnchor] = React.useState<number | null>(null);
  const [focusIdx, setFocusIdx] = React.useState<number | null>(null);
  const [dragging, setDragging] = React.useState(false);
  const [editingIdx, setEditingIdx] = React.useState<number | null>(null);
  const [editDraft, setEditDraft] = React.useState("");
  const [nibblePrefix, setNibblePrefix] = React.useState<string | null>(null);
  const [copiedNotice, setCopiedNotice] = React.useState<string | null>(null);

  const scrollerRef = React.useRef<HTMLDivElement | null>(null);
  const inlineInputRef = React.useRef<HTMLInputElement | null>(null);
  const noticeTimerRef = React.useRef<number | null>(null);
  const prevLenRef = React.useRef(bytes.length);

  React.useEffect(() => {
    if (Math.abs(bytes.length - prevLenRef.current) > CHUNK_BYTES) {
      setVisibleLimit(CHUNK_BYTES);
    }
    prevLenRef.current = bytes.length;
    setEditingIdx(null);
    setNibblePrefix(null);
    if (bytes.length === 0) {
      setAnchor(null);
      setFocusIdx(null);
    } else {
      setAnchor((prev) => (prev !== null ? Math.min(prev, bytes.length - 1) : null));
      setFocusIdx((prev) => (prev !== null ? Math.min(prev, bytes.length - 1) : null));
    }
  }, [bytes.length]);

  React.useEffect(() => {
    if (!dragging) return;
    const stopDrag = () => setDragging(false);
    window.addEventListener("mouseup", stopDrag);
    return () => window.removeEventListener("mouseup", stopDrag);
  }, [dragging]);

  React.useEffect(() => {
    return () => {
      if (noticeTimerRef.current !== null) {
        window.clearTimeout(noticeTimerRef.current);
      }
    };
  }, []);

  React.useEffect(() => {
    if (editingIdx !== null) {
      window.requestAnimationFrame(() => {
        inlineInputRef.current?.focus();
        inlineInputRef.current?.select();
      });
    }
  }, [editingIdx]);

  const selRange = React.useMemo<{ start: number; end: number } | null>(() => {
    if (anchor === null || focusIdx === null || bytes.length === 0) return null;
    const start = Math.max(0, Math.min(anchor, focusIdx, bytes.length - 1));
    const end = Math.max(0, Math.min(Math.max(anchor, focusIdx), bytes.length - 1));
    return { start, end };
  }, [anchor, focusIdx, bytes.length]);

  const selectedSlice = React.useMemo(() => {
    if (!selRange) return null;
    return bytes.slice(selRange.start, selRange.end + 1);
  }, [bytes, selRange]);

  React.useEffect(() => {
    if (selectedSlice && selRange) {
      onSelectBytes?.(selectedSlice, selRange.start);
    } else {
      onSelectBytes?.(null, 0);
    }
  }, [selectedSlice, selRange, onSelectBytes]);

  const flashNotice = React.useCallback((label: string) => {
    setCopiedNotice(label);
    if (noticeTimerRef.current !== null) {
      window.clearTimeout(noticeTimerRef.current);
    }
    noticeTimerRef.current = window.setTimeout(() => {
      setCopiedNotice(null);
      noticeTimerRef.current = null;
    }, 1500);
  }, []);

  const commitBytes = React.useCallback(
    (next: Uint8Array, nextAnchor: number | null, nextFocus: number | null) => {
      if (!onChange) return;
      onChange(decodeUtf8Loose(next));
      setAnchor(nextAnchor);
      setFocusIdx(nextFocus);
    },
    [onChange],
  );

  const updateSingleByte = React.useCallback(
    (idx: number, nextByte: number, advance = false) => {
      if (!canEdit || idx < 0 || idx >= bytes.length) return;
      const copy = new Uint8Array(bytes);
      copy[idx] = nextByte & 0xff;
      const target = advance ? Math.min(copy.length - 1, idx + 1) : idx;
      commitBytes(copy, target, target);
    },
    [bytes, canEdit, commitBytes],
  );

  const handleInsertByte = React.useCallback(() => {
    if (!canEdit) return;
    const insertAt = selRange ? selRange.start : bytes.length;
    const next = new Uint8Array(bytes.length + 1);
    next.set(bytes.slice(0, insertAt), 0);
    next[insertAt] = 0x00;
    next.set(bytes.slice(insertAt), insertAt + 1);
    commitBytes(next, insertAt, insertAt);
  }, [bytes, canEdit, selRange, commitBytes]);

  const handleDeleteSelected = React.useCallback(() => {
    if (!canEdit || !selRange || bytes.length === 0) return;
    const delCount = selRange.end - selRange.start + 1;
    const next = new Uint8Array(bytes.length - delCount);
    next.set(bytes.slice(0, selRange.start), 0);
    next.set(bytes.slice(selRange.end + 1), selRange.start);
    const nextPos = next.length > 0 ? Math.min(selRange.start, next.length - 1) : null;
    commitBytes(next, nextPos, nextPos);
  }, [bytes, canEdit, selRange, commitBytes]);

  const handleCopyHex = React.useCallback(() => {
    const target = selectedSlice ?? bytes;
    if (target.length === 0) return;
    const hex = Array.from(target).map(formatHexByte).join(" ");
    void navigator.clipboard?.writeText(hex);
    pushClipboardHistory(hex);
    flashNotice("Hex copied");
  }, [selectedSlice, bytes, pushClipboardHistory, flashNotice]);

  const handleCopyText = React.useCallback(() => {
    const target = selectedSlice ?? bytes;
    if (target.length === 0) return;
    const text = decodeUtf8Loose(target);
    void navigator.clipboard?.writeText(text);
    pushClipboardHistory(text);
    flashNotice("Text copied");
  }, [selectedSlice, bytes, pushClipboardHistory, flashNotice]);

  const handleSaveBytes = React.useCallback(() => {
    const target = selectedSlice ?? bytes;
    if (target.length === 0) return;
    const copy = new Uint8Array(target.length);
    copy.set(target);
    const blob = new Blob([copy.buffer], { type: "application/octet-stream" });
    const url = URL.createObjectURL(blob);
    const slug = title.toLowerCase().replace(/[^a-z0-9]+/g, "-").replace(/^-|-$/g, "") || "bytes";
    const a = document.createElement("a");
    a.href = url;
    a.download = `${slug}-${selRange ? `0x${formatOffset(selRange.start)}` : "all"}.bin`;
    document.body.appendChild(a);
    a.click();
    document.body.removeChild(a);
    window.setTimeout(() => URL.revokeObjectURL(url), 1000);
  }, [selectedSlice, bytes, selRange, title]);

  const handleByteMouseDown = React.useCallback(
    (idx: number, e: React.MouseEvent) => {
      if (e.button !== 0) return;
      setEditingIdx(null);
      setNibblePrefix(null);
      if (e.shiftKey && anchor !== null) {
        setFocusIdx(idx);
      } else {
        setAnchor(idx);
        setFocusIdx(idx);
        setDragging(true);
      }
      scrollerRef.current?.focus();
    },
    [anchor],
  );

  const handleByteMouseEnter = React.useCallback(
    (idx: number) => {
      if (dragging) {
        setFocusIdx(idx);
      }
    },
    [dragging],
  );

  const handleRowOffsetClick = React.useCallback(
    (rowStart: number, e: React.MouseEvent) => {
      setEditingIdx(null);
      setNibblePrefix(null);
      const rowEnd = Math.min(bytes.length - 1, rowStart + BYTES_PER_ROW - 1);
      if (e.shiftKey && anchor !== null) {
        setFocusIdx(rowEnd);
      } else {
        setAnchor(rowStart);
        setFocusIdx(rowEnd);
      }
      scrollerRef.current?.focus();
    },
    [anchor, bytes.length],
  );

  const openInlineEdit = React.useCallback(
    (idx: number) => {
      if (!canEdit || idx < 0 || idx >= bytes.length) return;
      setAnchor(idx);
      setFocusIdx(idx);
      setNibblePrefix(null);
      setEditingIdx(idx);
      setEditDraft(formatHexByte(bytes[idx]));
    },
    [bytes, canEdit],
  );

  const commitInlineEdit = React.useCallback(() => {
    if (editingIdx === null) return;
    const cleaned = editDraft.trim();
    if (/^[0-9a-fA-F]{1,2}$/.test(cleaned)) {
      const val = parseInt(cleaned, 16);
      if (!Number.isNaN(val)) {
        updateSingleByte(editingIdx, val, false);
      }
    }
    setEditingIdx(null);
  }, [editingIdx, editDraft, updateSingleByte]);

  const handleGridKeyDown = React.useCallback(
    (e: React.KeyboardEvent<HTMLDivElement>) => {
      if (editingIdx !== null) return;
      if (bytes.length === 0) return;

      const cur = focusIdx ?? 0;

      if (e.key === "ArrowRight") {
        e.preventDefault();
        const next = Math.min(bytes.length - 1, cur + 1);
        setNibblePrefix(null);
        if (!e.shiftKey) setAnchor(next);
        setFocusIdx(next);
        return;
      }
      if (e.key === "ArrowLeft") {
        e.preventDefault();
        const next = Math.max(0, cur - 1);
        setNibblePrefix(null);
        if (!e.shiftKey) setAnchor(next);
        setFocusIdx(next);
        return;
      }
      if (e.key === "ArrowDown") {
        e.preventDefault();
        const next = Math.min(bytes.length - 1, cur + BYTES_PER_ROW);
        setNibblePrefix(null);
        if (!e.shiftKey) setAnchor(next);
        setFocusIdx(next);
        return;
      }
      if (e.key === "ArrowUp") {
        e.preventDefault();
        const next = Math.max(0, cur - BYTES_PER_ROW);
        setNibblePrefix(null);
        if (!e.shiftKey) setAnchor(next);
        setFocusIdx(next);
        return;
      }
      if ((e.metaKey || e.ctrlKey) && e.key.toLowerCase() === "c") {
        e.preventDefault();
        handleCopyHex();
        return;
      }
      if (!canEdit || e.metaKey || e.ctrlKey || e.altKey) return;

      if (e.key === "Enter" && focusIdx !== null) {
        e.preventDefault();
        openInlineEdit(focusIdx);
        return;
      }
      if ((e.key === "Delete" || e.key === "Backspace") && selRange) {
        e.preventDefault();
        setNibblePrefix(null);
        handleDeleteSelected();
        return;
      }
      if (e.key === "Insert") {
        e.preventDefault();
        setNibblePrefix(null);
        handleInsertByte();
        return;
      }
      if (e.key === "Escape") {
        setNibblePrefix(null);
        return;
      }

      if (/^[0-9a-fA-F]$/.test(e.key) && focusIdx !== null) {
        e.preventDefault();
        const digit = e.key.toLowerCase();
        if (nibblePrefix === null) {
          const high = parseInt(digit, 16) << 4;
          const low = bytes[focusIdx] & 0x0f;
          updateSingleByte(focusIdx, high | low, false);
          setNibblePrefix(digit);
        } else {
          const full = parseInt(nibblePrefix + digit, 16);
          setNibblePrefix(null);
          updateSingleByte(focusIdx, full, true);
        }
      }
    },
    [
      editingIdx,
      bytes,
      focusIdx,
      canEdit,
      selRange,
      nibblePrefix,
      handleCopyHex,
      openInlineEdit,
      handleDeleteSelected,
      handleInsertByte,
      updateSingleByte,
    ],
  );

  const displayedLength = Math.min(bytes.length, visibleLimit);
  const rowCount = Math.ceil(displayedLength / BYTES_PER_ROW);
  const useVirtual = rowCount > VIRTUALIZE_ROW_THRESHOLD;

  const virtualizer = useVirtualizer({
    count: useVirtual ? rowCount : 0,
    getScrollElement: () => scrollerRef.current,
    estimateSize: () => rowHeightPx,
    overscan: 12,
    initialRect: { width: 640, height: 480 },
  });

  const renderRow = (rowIdx: number, style?: React.CSSProperties) => {
    const rowStart = rowIdx * BYTES_PER_ROW;
    const rowEnd = Math.min(displayedLength, rowStart + BYTES_PER_ROW);
    const rowSelected =
      selRange !== null && selRange.start <= rowStart && selRange.end >= rowEnd - 1;

    return (
      <div
        key={rowIdx}
        style={{ height: `${rowHeightPx}px`, ...style }}
        className="http-editor-text flex min-w-max items-center px-2 select-none hover:bg-accent/40"
      >
        <button
          type="button"
          onClick={(e) => handleRowOffsetClick(rowStart, e)}
          title={`Select row 0x${formatOffset(rowStart)}`}
          className={cn(
            "mr-3 w-[9ch] shrink-0 rounded-xs px-1 text-left tabular-nums cursor-pointer transition-colors focus-visible:outline-none focus-visible:ring-1 focus-visible:ring-ring",
            rowSelected
              ? "bg-primary/15 font-semibold text-foreground"
              : "text-muted-foreground hover:bg-accent hover:text-foreground",
          )}
        >
          {formatOffset(rowStart)}
        </button>

        {/* 16 hex bytes split 8 + gap + 8 */}
        <div className="flex items-center tabular-nums">
          {Array.from({ length: BYTES_PER_ROW }, (_, col) => {
            const byteIdx = rowStart + col;
            const gapClass = col === 7 ? "mr-3" : "mr-1";
            if (byteIdx >= displayedLength) {
              return (
                <span key={col} className={cn("inline-block w-[2.4ch] text-center", gapClass)}>
                  {"\u00A0"}
                </span>
              );
            }

            const b = bytes[byteIdx];
            const isSelected =
              selRange !== null && byteIdx >= selRange.start && byteIdx <= selRange.end;
            const isFocused = focusIdx === byteIdx;
            const isEditing = editingIdx === byteIdx;

            if (isEditing) {
              return (
                <input
                  key={col}
                  ref={inlineInputRef}
                  value={editDraft}
                  maxLength={2}
                  aria-label={`Edit byte at offset 0x${formatOffset(byteIdx)}`}
                  onChange={(e) => setEditDraft(e.target.value.replace(/[^0-9a-fA-F]/g, "").slice(0, 2))}
                  onBlur={commitInlineEdit}
                  onKeyDown={(e) => {
                    e.stopPropagation();
                    if (e.key === "Enter") {
                      e.preventDefault();
                      commitInlineEdit();
                    } else if (e.key === "Escape") {
                      e.preventDefault();
                      setEditingIdx(null);
                    }
                  }}
                  className={cn(
                    "w-[2.4ch] rounded-xs border border-ring bg-background text-center text-foreground focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring",
                    gapClass,
                  )}
                />
              );
            }

            return (
              <span
                key={col}
                data-selected={isSelected ? "true" : undefined}
                onMouseDown={(e) => handleByteMouseDown(byteIdx, e)}
                onMouseEnter={() => handleByteMouseEnter(byteIdx)}
                onDoubleClick={() => openInlineEdit(byteIdx)}
                className={cn(
                  "inline-block w-[2.4ch] rounded-xs text-center cursor-pointer transition-colors",
                  gapClass,
                  isSelected
                    ? "bg-primary text-primary-foreground"
                    : "text-foreground hover:bg-accent",
                  isFocused && "ring-1 ring-ring",
                )}
              >
                {formatHexByte(b)}
              </span>
            );
          })}
        </div>

        {/* ASCII column */}
        <div className="ml-3 flex items-center border-l border-border/70 pl-3">
          {Array.from({ length: BYTES_PER_ROW }, (_, col) => {
            const byteIdx = rowStart + col;
            if (byteIdx >= displayedLength) {
              return (
                <span key={col} className="inline-block w-[1.1ch]">
                  {"\u00A0"}
                </span>
              );
            }
            const b = bytes[byteIdx];
            const printable = b >= 32 && b < 127;
            const isSelected =
              selRange !== null && byteIdx >= selRange.start && byteIdx <= selRange.end;
            return (
              <span
                key={col}
                onMouseDown={(e) => handleByteMouseDown(byteIdx, e)}
                onMouseEnter={() => handleByteMouseEnter(byteIdx)}
                onDoubleClick={() => openInlineEdit(byteIdx)}
                className={cn(
                  "inline-block w-[1.1ch] text-center cursor-pointer",
                  isSelected
                    ? "bg-primary text-primary-foreground"
                    : printable
                      ? "text-foreground hover:bg-accent"
                      : "text-muted-foreground hover:bg-accent",
                )}
              >
                {toAsciiChar(b)}
              </span>
            );
          })}
        </div>
      </div>
    );
  };

  if (bytes.length === 0) {
    return (
      <div className="flex h-full flex-col items-center justify-center gap-2 p-4 text-xs text-muted-foreground">
        <span>
          {t("common.empty")} ({t("common.bytes", { count: 0 })})
        </span>
        {canEdit && (
          <Button variant="outline" size="xs" onClick={handleInsertByte}>
            <Plus className="h-3.5 w-3.5" /> Insert byte (0x00)
          </Button>
        )}
      </div>
    );
  }

  return (
    <ContextMenu>
      <ContextMenuTrigger asChild>
        <div className="flex h-full min-h-0 flex-col bg-card">
          {/* Hex toolbar */}
          <div className="flex shrink-0 flex-wrap items-center justify-between gap-2 border-b border-border bg-muted/40 px-2 py-1 text-xs">
            <div className="flex items-center gap-2 text-muted-foreground tabular-nums">
              <span>
                {t("common.bytes", { count: bytes.length.toLocaleString() })} (0x
                {bytes.length.toString(16)})
              </span>
              {selRange && selectedSlice && (
                <span className="rounded-sm border border-border bg-card px-2 py-0.5 text-foreground tabular-nums">
                  {t("hex.offset")} 0x{formatOffset(selRange.start)} | {selectedSlice.length} (0x
                  {selectedSlice.length.toString(16)})
                </span>
              )}
              {copiedNotice && (
                <span role="status" className="inline-flex items-center gap-1 text-[var(--ok-fg)]">
                  <Check className="h-3.5 w-3.5" /> {copiedNotice}
                </span>
              )}
            </div>

            <div className="flex items-center gap-1">
              <Button
                variant="outline"
                size="xs"
                onClick={handleCopyHex}
                disabled={bytes.length === 0}
                title="Copy selected hex codes"
              >
                <Copy className="h-3.5 w-3.5" /> Copy hex
              </Button>
              <Button
                variant="outline"
                size="xs"
                onClick={handleCopyText}
                disabled={bytes.length === 0}
                title="Copy selected text"
              >
                Copy text
              </Button>
              {canEdit && (
                <>
                  <Button
                    variant="outline"
                    size="xs"
                    onClick={handleInsertByte}
                    title="Insert byte (0x00)"
                  >
                    <Plus className="h-3.5 w-3.5" /> Insert 0x00
                  </Button>
                  <Button
                    variant="outline"
                    size="xs"
                    onClick={handleDeleteSelected}
                    disabled={!selRange}
                    className="text-[var(--err-fg)]"
                    title={t("hex.deleteBytes")}
                  >
                    <Trash2 className="h-3.5 w-3.5" /> {t("common.delete")}
                  </Button>
                </>
              )}
              <Button
                variant="outline"
                size="xs"
                onClick={handleSaveBytes}
                disabled={bytes.length === 0}
                title={t("hex.saveBytes")}
              >
                <Download className="h-3.5 w-3.5" /> {t("common.save")}
              </Button>
            </div>
          </div>

          {/* Interactive grid body with aligned sticky column header */}
          <div
            ref={scrollerRef}
            tabIndex={0}
            role="region"
            aria-label={`Hex editor for ${title}`}
            onKeyDown={handleGridKeyDown}
            className="flex-1 min-h-0 overflow-auto overscroll-contain pb-1 scroll-pt-7 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-inset focus-visible:ring-ring"
          >
            {/* Sticky column header inside scroller for horizontal scroll & font-size sync */}
            <div className="http-editor-text sticky top-0 z-10 flex min-w-max items-center border-b border-border bg-[var(--grid-header)] px-2 py-0.5 text-[var(--grid-header-fg)] tabular-nums select-none">
              <span className="mr-3 w-[9ch] shrink-0 px-1 text-left">{t("hex.offset")}</span>
              <div className="flex items-center">
                {Array.from({ length: BYTES_PER_ROW }, (_, col) => (
                  <span
                    key={col}
                    className={cn("inline-block w-[2.4ch] text-center", col === 7 ? "mr-3" : "mr-1")}
                  >
                    {formatHexByte(col)}
                  </span>
                ))}
              </div>
              <span className="ml-3 border-l border-border/70 pl-3">{t("hex.ascii")}</span>
            </div>

            {useVirtual ? (
              <div
                className="min-w-max pt-1"
                style={{
                  height: `${virtualizer.getTotalSize()}px`,
                  width: "100%",
                  position: "relative",
                }}
              >
                {virtualizer.getVirtualItems().map((vRow) =>
                  renderRow(vRow.index, {
                    position: "absolute",
                    top: 0,
                    left: 0,
                    width: "100%",
                    transform: `translateY(${vRow.start}px)`,
                  }),
                )}
              </div>
            ) : (
              <div className="min-w-max pt-1">
                {Array.from({ length: rowCount }, (_, rowIdx) => renderRow(rowIdx))}
              </div>
            )}

            {bytes.length > displayedLength && (
              <div className="mt-2 flex items-center justify-between gap-2 border-t border-border bg-muted/40 px-3 py-2 text-xs text-muted-foreground tabular-nums">
                <span>
                  Showing {displayedLength.toLocaleString()} of {bytes.length.toLocaleString()} bytes
                </span>
                <div className="flex items-center gap-2">
                  <Button
                    variant="outline"
                    size="xs"
                    onClick={() => setVisibleLimit((prev) => prev + CHUNK_BYTES)}
                  >
                    Load more bytes (+64 KB)
                  </Button>
                  <Button
                    variant="outline"
                    size="xs"
                    onClick={() => setVisibleLimit(bytes.length)}
                  >
                    {t("editor.showAll")}
                  </Button>
                </div>
              </div>
            )}
          </div>
        </div>
      </ContextMenuTrigger>

      <ContextMenuContent>
        <ContextMenuItem onClick={handleCopyHex} disabled={bytes.length === 0}>
          <Copy /> Copy selected hex codes
        </ContextMenuItem>
        <ContextMenuItem onClick={handleCopyText} disabled={bytes.length === 0}>
          Copy selected text
        </ContextMenuItem>
        {canEdit && (
          <>
            <ContextMenuSeparator />
            <ContextMenuItem onClick={handleInsertByte}>
              <Plus /> Insert byte (0x00)
            </ContextMenuItem>
            <ContextMenuItem onClick={handleDeleteSelected} disabled={!selRange}>
              <Trash2 /> {t("hex.deleteBytes")}
            </ContextMenuItem>
          </>
        )}
        <ContextMenuSeparator />
        <ContextMenuItem onClick={handleSaveBytes} disabled={bytes.length === 0}>
          <Download /> {t("hex.saveBytes")}
        </ContextMenuItem>
      </ContextMenuContent>
    </ContextMenu>
  );
}
