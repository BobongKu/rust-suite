import type { ReactNode } from "react";
import { ArrowUpRight, Repeat2, Search, Send, Trash2 } from "lucide-react";
import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import { ResizableHandle, ResizablePanel, ResizablePanelGroup } from "@/components/ui/resizable";
import type { InspectorMode } from "./PacketInspectionPane";
import { useI18n } from "@/lib/i18n";
import { cn } from "@/lib/utils";

export type DirectionFilter = "all" | "C->S" | "S->C";

function Choices<T extends string>({ value, onChange, choices, mono, inspector, label }: {
  value: T;
  onChange: (next: T) => void;
  choices: readonly (readonly [T, string])[];
  mono?: boolean;
  inspector?: boolean;
  label: string;
}) {
  return (
    <div role="group" aria-label={label} className={cn(
      "inline-flex flex-wrap items-center rounded-md border border-border p-0.5",
      inspector ? "bg-muted" : "bg-[var(--chrome)]",
    )}>
      {choices.map(([id, name]) => (
        <button key={id} type="button" aria-pressed={value === id} onClick={() => onChange(id)}
          className={cn(
            "h-6 cursor-pointer rounded-sm px-2 text-xs font-medium transition-colors focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring",
            mono ? "font-mono" : "tabular-nums",
            value === id ? "bg-background text-foreground shadow-xs" : "text-muted-foreground hover:text-foreground",
          )}>
          {name}
        </button>
      ))}
    </div>
  );
}

export function TransportHistoryToolbar<T extends string>({ search, onSearch, placeholder, filter, onFilter,
  filters, filterLabel, direction, onDirection, onClear, clearDisabled, actions }: {
  search: string;
  onSearch: (search: string) => void;
  placeholder: string;
  filter: T;
  onFilter: (filter: T) => void;
  filters: readonly (readonly [T, string])[];
  filterLabel: string;
  direction: DirectionFilter;
  onDirection: (direction: DirectionFilter) => void;
  onClear: () => void;
  clearDisabled: boolean;
  actions?: ReactNode;
}) {
  const { t } = useI18n();
  return (
    <div className="flex min-h-10 shrink-0 flex-wrap items-center justify-between gap-2 border-b border-border bg-[var(--chrome)]/50 px-3 py-1.5">
      <div className="flex flex-wrap items-center gap-2">
        <div className="relative w-64 max-w-full">
          <Search aria-hidden="true" className="pointer-events-none absolute left-2.5 top-1/2 h-3.5 w-3.5 -translate-y-1/2 text-muted-foreground" />
          <Input type="search" value={search} onChange={e => onSearch(e.target.value)} placeholder={placeholder}
            aria-label={t("common.search")} className="h-7 pl-8 text-xs" />
        </div>
        <Choices value={filter} choices={filters} label={filterLabel} onChange={onFilter} />
        <Choices mono value={direction} onChange={onDirection} label={t("tcp.colDirection")}
          choices={[["all", t("common.all")], ["C->S", "C->S"], ["S->C", "S->C"]]} />
      </div>
      <div className="flex items-center gap-2">
        {actions}
        <Button type="button" size="xs" variant="ghost" disabled={clearDisabled} onClick={onClear} className="gap-1.5">
          <Trash2 className="h-3 w-3" aria-hidden="true" />
          <span>{t("tcp.clearHistory")}</span>
        </Button>
      </div>
    </div>
  );
}

export function TransportHistoryEmpty({ children, onOpen, onDemo, demoBusy, repeaterLabel }: {
  children: ReactNode;
  onOpen: (tab: "repeater" | "listeners") => void;
  onDemo: () => void;
  demoBusy: boolean;
  repeaterLabel?: string;
}) {
  const { t } = useI18n();
  return (
    <div className="flex h-full items-center justify-center overflow-y-auto px-6 py-8">
      <div className="w-full max-w-lg space-y-5 rounded-lg border border-border bg-card p-6">
        {children}
        <div className="flex flex-wrap items-center justify-between gap-2 border-t border-border pt-4 text-xs">
          <div className="flex flex-wrap items-center gap-1">
            <Button type="button" size="xs" variant="ghost" onClick={() => onOpen("repeater")}
              className="h-7 gap-1 px-2 text-xs text-muted-foreground hover:text-foreground">
              <Repeat2 className="h-3 w-3" aria-hidden="true" />
              <span>{repeaterLabel ?? t("tcp.openRepeaterLink")}</span>
            </Button>
            <Button type="button" size="xs" variant="ghost" onClick={() => onOpen("listeners")}
              className="h-7 gap-1 px-2 text-xs text-muted-foreground hover:text-foreground">
              <span>{t("tcp.goListeners")}</span>
              <ArrowUpRight className="h-3 w-3" aria-hidden="true" />
            </Button>
          </div>
          <Button type="button" size="xs" variant="outline" disabled={demoBusy} onClick={onDemo}
            className="h-7 gap-1.5 px-2.5 text-xs">
            <Send className="h-3 w-3 text-muted-foreground" aria-hidden="true" />
            <span>{demoBusy ? t("tcp.quickDemoSending") : t("tcp.quickDemoBtn")}</span>
          </Button>
        </div>
      </div>
    </div>
  );
}

export function TransportHistorySplit({ table, children }: { table: ReactNode; children: ReactNode }) {
  return (
    <ResizablePanelGroup direction="vertical" className="h-full min-h-0">
      <ResizablePanel defaultSize={52} minSize={24}>{table}</ResizablePanel>
      <ResizableHandle />
      <ResizablePanel defaultSize={48} minSize={24}>{children}</ResizablePanel>
    </ResizablePanelGroup>
  );
}

export function HistoryInspectorModes({ value, onChange, streamCount, decrypted }: {
  value: InspectorMode;
  onChange: (next: InspectorMode) => void;
  streamCount: number;
  decrypted?: boolean;
}) {
  const { t } = useI18n();
  const choices: [InspectorMode, string][] = [
    ["parsed", t("tcp.viewParsed")],
    ["stream", `${t("tcp.viewStream")} (${streamCount})`],
    ["hex", t("tcp.viewHex")],
    ["utf8", t("tcp.viewUtf8")],
    ["euckr", t("tcp.viewEuckr")],
  ];
  if (decrypted) choices.unshift(["decrypted", t("tcp.viewDecrypted")]);
  return <Choices inspector label={t("tcp.colProtocol")} value={value} onChange={onChange} choices={choices} />;
}
