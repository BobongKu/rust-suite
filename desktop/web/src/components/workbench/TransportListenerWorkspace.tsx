import type { ReactNode } from "react";
import { Plus, X } from "lucide-react";
import { Button } from "@/components/ui/button";
import { useI18n } from "@/lib/i18n";
import { cn } from "@/lib/utils";

interface Props {
  presets: ReadonlyArray<readonly [id: string, label: string]>;
  onPreset: (id: string) => void;
  open: boolean;
  onOpenChange: (open: boolean) => void;
  fields: ReactNode;
  options: ReactNode;
  onAdd: () => void;
  adding: boolean;
  emptyMessage: string;
  error?: ReactNode;
  children: ReactNode;
}

/** Shared by TCP and UDP so both listener editors and tables use the same workbench layout. */
export function TransportListenerWorkspace({
  presets, onPreset, open, onOpenChange, fields, options, onAdd, adding, emptyMessage, error, children,
}: Props) {
  const { t } = useI18n();
  return (
    <div className="flex h-full min-h-0 flex-1 flex-col overflow-auto p-4">
      <div className="mx-auto flex w-full max-w-[1320px] flex-col gap-4">
        {error}
        <section className="rounded-lg border border-border bg-card">
          <div className={cn("flex flex-wrap items-center justify-between gap-2 px-4 py-2.5", open && "border-b border-border")}>
            <div className="flex flex-wrap items-center gap-1.5">
              <span className="text-xs font-semibold text-foreground">{t("tcp.presets")}:</span>
              {presets.map(([id, label]) => (
                <Button key={id} type="button" size="xs" variant="outline" onClick={() => onPreset(id)}>
                  {label}
                </Button>
              ))}
            </div>
            <Button
              type="button"
              size="xs"
              variant={open ? "ghost" : "default"}
              aria-expanded={open}
              onClick={() => onOpenChange(!open)}
              className="gap-1"
            >
              {open ? <X className="h-3 w-3" aria-hidden="true" /> : <Plus className="h-3 w-3" aria-hidden="true" />}
              <span>{open ? t("common.cancel") : t("tcp.newListener")}</span>
            </Button>
          </div>
          {open && (
            <form
              onSubmit={(event) => { event.preventDefault(); if (!adding) onAdd(); }}
              className="space-y-3 p-4"
            >
              <div className="grid grid-cols-1 gap-2.5 md:grid-cols-12">{fields}</div>
              <div className="flex flex-wrap items-center justify-between gap-3 pt-1">
                <div className="flex flex-wrap items-center gap-3">{options}</div>
                <Button type="submit" size="sm" variant="default" disabled={adding} className="gap-1.5">
                  <Plus className="h-3.5 w-3.5" aria-hidden="true" />
                  <span>{t("tcp.addListener")}</span>
                </Button>
              </div>
            </form>
          )}
        </section>
        <section className="overflow-hidden rounded-lg border border-border bg-card">
          {children ? (
            <div className="overflow-x-auto">
              <table className="rs-grid w-full text-left text-xs">{children}</table>
            </div>
          ) : (
            <div className="px-4 py-8 text-center text-xs text-muted-foreground">{emptyMessage}</div>
          )}
        </section>
      </div>
    </div>
  );
}
