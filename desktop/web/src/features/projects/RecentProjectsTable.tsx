import { Trash2 } from "lucide-react";
import { useI18n } from "@/lib/i18n";
import type { RecentProjectDto } from "@/bridge/types";
import { Button } from "@/components/ui/button";
import { Badge } from "@/components/ui/badge";

function formatBytes(bytes: number): string {
  if (bytes <= 0) return "0 B";
  if (bytes < 1024) return `${bytes} B`;
  if (bytes < 1024 * 1024) return `${(bytes / 1024).toFixed(1)} KB`;
  return `${(bytes / (1024 * 1024)).toFixed(1)} MB`;
}

interface RecentProjectsTableProps {
  recents: RecentProjectDto[];
  openFile: string;
  onSelect: (filePath: string) => void;
  onOpen: (filePath: string) => void;
  onRemove: (filePath: string) => void;
}

export function RecentProjectsTable({ recents, openFile, onSelect, onOpen, onRemove }: RecentProjectsTableProps) {
  const { t } = useI18n();
  return (
    <>
      <div className="flex items-center justify-between">
        <span className="text-xs font-semibold text-foreground">
          {t("project.recentProjects")}
        </span>
        <Badge variant="secondary" className="font-mono text-xs tabular-nums">
          {recents.length}
        </Badge>
      </div>

      {recents.length > 0 && (
        <p className="text-xs text-muted-foreground">{t("project.enterHint")}</p>
      )}
      <div className="rs-grid-scroll flex-1 min-h-[180px] max-h-64 overflow-auto overscroll-contain rounded-xl border border-border bg-card">
        <table className="rs-grid text-left text-xs">
          <thead>
            <tr>
              <th className="px-3 py-1.5">{t("project.colName")}</th>
              <th className="px-3 py-1.5">{t("project.colFile")}</th>
              <th className="px-2.5 py-1.5 text-right">{t("project.colEntries")}</th>
              <th className="px-3 py-1.5">{t("project.colLastAccessed")}</th>
              <th className="w-8 px-1.5 py-1.5">
                <span className="sr-only">{t("project.removeRecent")}</span>
              </th>
            </tr>
          </thead>
          <tbody>
            {recents.length === 0 ? (
              <tr>
                <td
                  colSpan={5}
                  className="px-4 py-8 text-center text-xs text-muted-foreground"
                >
                  {t("project.browseEmpty")}
                </td>
              </tr>
            ) : (
              recents.map((item, rowIdx) => {
                const selected = openFile === item.filePath;
                return (
                  <tr
                    key={item.filePath}
                    tabIndex={0}
                    aria-selected={selected}
                    data-selected={selected ? "true" : undefined}
                    onClick={() => {
                      onSelect(item.filePath);
                    }}
                    onDoubleClick={() => {
                      if (item.exists) void onOpen(item.filePath);
                    }}
                    onKeyDown={(e) => {
                      if (e.nativeEvent.isComposing || e.keyCode === 229 || (e.target as HTMLElement).closest("button")) return;
                      if (e.key === "Enter") {
                        e.preventDefault();
                        e.stopPropagation();
                        if (e.repeat) return;
                        onSelect(item.filePath);
                        if (item.exists) void onOpen(item.filePath);
                      } else if (e.key === " ") {
                        e.preventDefault();
                        onSelect(item.filePath);
                      } else if (e.key === "ArrowDown" && rowIdx + 1 < recents.length) {
                        e.preventDefault();
                        (e.currentTarget.nextElementSibling as HTMLElement | null)?.focus();
                      } else if (e.key === "ArrowUp" && rowIdx > 0) {
                        e.preventDefault();
                        (e.currentTarget.previousElementSibling as HTMLElement | null)?.focus();
                      }
                    }}
                    className="cursor-pointer focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-inset focus-visible:ring-ring"
                  >
                    <td className="px-3 font-medium whitespace-nowrap">
                      <div className="flex items-center gap-1.5">
                        <span>{item.name}</span>
                        {!item.exists && (
                          <Badge variant="destructive" className="text-xs">
                            {t("project.missingFile")}
                          </Badge>
                        )}
                      </div>
                    </td>
                    <td
                      className="max-w-[168px] truncate px-3 font-mono text-muted-foreground"
                      title={item.filePath}
                    >
                      {item.filePath}
                    </td>
                    <td
                      className="px-2.5 text-right font-mono tabular-nums text-muted-foreground whitespace-nowrap"
                      title={
                        item.fileSizeBytes > 0
                          ? `${item.entryCount} (${formatBytes(item.fileSizeBytes)})`
                          : String(item.entryCount)
                      }
                    >
                      {item.entryCount}
                    </td>
                    <td className="px-3 font-mono tabular-nums text-muted-foreground whitespace-nowrap">
                      {item.lastAccessedLabel}
                    </td>
                    <td className="px-1.5 text-center">
                      <Button
                        type="button"
                        variant="ghost"
                        size="icon-xs"
                        aria-label={`${t("project.removeRecent")}: ${item.name}`}
                        title={t("project.removeRecent")}
                        onClick={(e) => {
                          e.stopPropagation();
                          void onRemove(item.filePath);
                        }}
                      >
                        <Trash2 className="h-3 w-3" />
                      </Button>
                    </td>
                  </tr>
                );
              })
            )}
          </tbody>
        </table>
      </div>
    </>
  );
}
