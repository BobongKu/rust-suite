import * as React from "react";
import { Palette } from "lucide-react";
import type { OrganizerItemDto } from "@/bridge/types";
import { Button } from "@/components/ui/button";
import { Dialog, DialogContent, DialogDescription, DialogTitle, DialogTrigger } from "@/components/ui/dialog";
import { useI18n } from "@/lib/i18n";
import { HIGHLIGHT_OPTIONS, type NoteHighlights } from "./localDocuments";
import { matchingLegacyNoteColors, readLegacyNoteColors } from "./legacyNoteColors";

interface Props {
  items: readonly Pick<OrganizerItemDto, "id" | "collection" | "notes">[];
  highlights: NoteHighlights;
  onImport: (selected: NoteHighlights) => void;
}

export function ImportNoteColors({ items, highlights, onImport }: Props) {
  const { locale, t } = useI18n();
  const [legacy] = React.useState(readLegacyNoteColors);
  const [open, setOpen] = React.useState(false);
  const [selected, setSelected] = React.useState<Set<number>>(() => new Set());
  const candidates = React.useMemo(() => {
    if (!Object.keys(legacy).length) return [];
    const matches = matchingLegacyNoteColors(legacy, items.map(item => item.id), highlights);
    return items.filter(item => matches[item.id]);
  }, [legacy, items, highlights]);
  if (!candidates.length) return null;

  const checked = open ? candidates.filter(item => selected.has(item.id)) : [];
  const all = checked.length === candidates.length;
  const toggle = (id: number) => setSelected(prev => {
    const next = new Set(prev);
    if (next.has(id)) next.delete(id);
    else next.add(id);
    return next;
  });

  return (
    <Dialog open={open} onOpenChange={next => {
      setSelected(new Set());
      setOpen(next);
    }}>
      <DialogTrigger asChild>
        <Button variant="outline" size="xs">
          <Palette aria-hidden /> {t("organizer.importColors", { count: candidates.length })}
        </Button>
      </DialogTrigger>
      <DialogContent className="flex max-h-[85vh] max-w-lg flex-col gap-3 p-5">
        <DialogTitle className="pr-6">{t("organizer.reviewColors")}</DialogTitle>
        <DialogDescription className="break-keep leading-relaxed">
          {t("organizer.legacyColorsNotice")}
        </DialogDescription>
        <Button variant="ghost" size="xs" className="self-start" onClick={() =>
          setSelected(new Set(all ? [] : candidates.map(item => item.id)))
        }>
          {t(all ? "organizer.unselectAll" : "organizer.selectAll")}
        </Button>
        <div className="min-h-0 divide-y overflow-y-auto rounded-md border">
          {open && candidates.map(item => {
            const color = HIGHLIGHT_OPTIONS.find(opt => opt.id === legacy[item.id])!;
            return (
              <label key={item.id} className="flex cursor-pointer items-center gap-3 p-2 text-xs hover:bg-accent">
                <input type="checkbox" checked={selected.has(item.id)} onChange={() => toggle(item.id)} />
                <span className="min-w-0 flex-1">
                  <span className="block truncate font-medium">
                    #{item.id} · {item.collection === "Inbox" ? t("organizer.inbox") : item.collection}
                  </span>
                  <span className="block truncate text-muted-foreground">{item.notes}</span>
                </span>
                <span className="inline-flex items-center gap-1">
                  <span className="size-3 rounded-full border" style={{ backgroundColor: color.cssVar }} />
                  {locale === "ko" ? color.labelKo : color.labelEn}
                </span>
              </label>
            );
          })}
        </div>
        <div className="flex flex-wrap justify-end gap-2">
          <Button onClick={() => setOpen(false)}>{t("common.cancel")}</Button>
          <Button variant="default" disabled={!checked.length} onClick={() => {
            onImport(Object.fromEntries(checked.map(({ id }) => [id, legacy[id]])));
            setOpen(false);
          }}>
            {t("organizer.applyColors", { count: checked.length })}
          </Button>
        </div>
      </DialogContent>
    </Dialog>
  );
}
