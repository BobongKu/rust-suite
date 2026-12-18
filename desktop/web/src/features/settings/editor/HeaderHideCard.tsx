import * as React from "react";
import { Plus, RotateCcw, Trash2 } from "lucide-react";
import { cn } from "@/lib/utils";
import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import { handleTableRowKeyDown, SwitchRow } from "../controls";

export function HeaderHideCard({
  idPrefix,
  title,
  toggleLabel,
  enabled,
  headers,
  defaultHeaders,
  placeholder,
  onToggle,
  onChangeHeaders,
}: {
  idPrefix: string;
  title: string;
  toggleLabel: string;
  enabled: boolean;
  headers: string[];
  defaultHeaders?: string[];
  placeholder: string;
  onToggle: (enabled: boolean) => void;
  onChangeHeaders: (next: string[]) => void;
}) {
  const [draft, setDraft] = React.useState("");
  const [selectedName, setSelectedName] = React.useState<string | null>(null);

  const handleAdd = (e: React.FormEvent) => {
    e.preventDefault();
    const cleaned = draft.trim().replace(/:$/, "");
    if (!cleaned) return;
    if (headers.some((h) => h.toLowerCase() === cleaned.toLowerCase())) {
      setDraft("");
      return;
    }
    onChangeHeaders([...headers, cleaned]);
    setSelectedName(cleaned);
    setDraft("");
  };

  const handleRemove = (target: string) => {
    const next = headers.filter((h) => h !== target);
    onChangeHeaders(next);
    if (selectedName === target) {
      setSelectedName(next[0] ?? null);
    }
  };

  return (
    <div className="flex flex-col gap-3 rounded-md border border-border bg-background/50 p-4">
      <div className="flex flex-col gap-3">
        <div className="flex items-center justify-between gap-2">
          <span className="text-xs font-semibold text-foreground">{title}</span>
          {defaultHeaders && (
            <Button
              type="button"
              variant="outline"
              size="xs"
              onClick={() => onChangeHeaders([...defaultHeaders])}
            >
              <RotateCcw className="h-3 w-3" /> Restore defaults
            </Button>
          )}
        </div>
        <SwitchRow label={toggleLabel} checked={enabled} onCheckedChange={onToggle} />
      </div>

      <div className="overflow-hidden rounded-md border border-border bg-card">
        <div className="max-h-44 overflow-y-auto overscroll-contain">
          {headers.length === 0 ? (
            <div className="px-3 py-4 text-center text-xs text-muted-foreground">
              No headers in hide list. Add header names below.
            </div>
          ) : (
            <table className="w-full text-left text-xs">
              <tbody>
                {headers.map((name, idx) => {
                  const isSelected = selectedName === name;
                  return (
                    <tr
                      key={name}
                      tabIndex={0}
                      aria-selected={isSelected}
                      onClick={() => setSelectedName(name)}
                      onKeyDown={(e) =>
                        handleTableRowKeyDown(e, idx, headers.length, (nextIdx) =>
                          setSelectedName(headers[nextIdx] ?? null),
                        )
                      }
                      className={cn(
                        "border-b border-border/60 last:border-b-0 cursor-pointer transition-colors focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-inset focus-visible:ring-ring",
                        isSelected ? "bg-[var(--selection-bg)]" : "hover:bg-accent/30",
                      )}
                    >
                      <td className="px-3 py-1.5 font-mono text-xs text-foreground">{name}</td>
                      <td
                        className="w-10 px-2 py-1 text-right"
                        onClick={(e) => e.stopPropagation()}
                      >
                        <Button
                          type="button"
                          variant="ghost"
                          size="icon-xs"
                          onClick={() => handleRemove(name)}
                          aria-label={`Remove ${name} from ${title}`}
                          title={`Remove ${name}`}
                        >
                          <Trash2 className="h-3.5 w-3.5" />
                        </Button>
                      </td>
                    </tr>
                  );
                })}
              </tbody>
            </table>
          )}
        </div>
      </div>

      <form onSubmit={handleAdd} className="flex flex-wrap items-center gap-2">
        <Input
          id={`${idPrefix}-header-input`}
          value={draft}
          onChange={(e) => setDraft(e.target.value)}
          placeholder={placeholder}
          aria-label={`Header name to add to ${title}`}
          className="min-w-[200px] flex-1 font-mono text-xs"
        />
        <Button type="submit" variant="default" size="sm" disabled={!draft.trim()}>
          <Plus className="h-3.5 w-3.5" /> Add
        </Button>
        <Button
          type="button"
          variant="outline"
          size="sm"
          disabled={!selectedName || !headers.includes(selectedName)}
          onClick={() => {
            if (selectedName) handleRemove(selectedName);
          }}
        >
          Remove
        </Button>
      </form>
    </div>
  );
}
