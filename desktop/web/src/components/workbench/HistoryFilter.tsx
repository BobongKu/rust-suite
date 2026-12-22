import { Filter, Search } from "lucide-react";
import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import { useI18n } from "@/lib/i18n";

export function HistoryFilter({
  label, summary, onEdit, visible, total, search, onSearch,
}: {
  label: string;
  summary: string;
  onEdit: () => void;
  visible: number;
  total: number;
  search: string;
  onSearch: (value: string) => void;
}) {
  const { t, formatNumber } = useI18n();
  return (
    <>
      <Button
        type="button"
        variant="ghost"
        onClick={onEdit}
        title={`${label} · ${summary}`}
        className="min-w-0 flex-[2_1_14rem] justify-start gap-2 px-2 text-foreground"
      >
        <Filter aria-hidden="true" className="text-muted-foreground" />
        <span className="shrink-0">{label}</span>
        <span className="truncate border-l border-frame-line pl-2 font-normal text-muted-foreground">{summary}</span>
        <span className="rs-counter ml-auto shrink-0">{formatNumber(visible)} / {formatNumber(total)}</span>
      </Button>
      <div className="relative max-w-sm flex-[1_1_11rem]">
        <Search aria-hidden="true" className="pointer-events-none absolute left-2.5 top-1/2 size-3.5 -translate-y-1/2 text-muted-foreground" />
        <Input type="search" value={search} onChange={(event) => onSearch(event.target.value)}
          placeholder={t("common.search")} aria-label={t("common.search")} className="pl-8" />
      </div>
    </>
  );
}
