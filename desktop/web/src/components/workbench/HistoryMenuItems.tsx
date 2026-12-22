import * as Menu from "@radix-ui/react-context-menu";
import {
  ArrowLeftRight, Binary, Check, ChevronRight, Dices, ExternalLink, FolderKanban,
  Globe, Palette, Repeat2, StickyNote, Zap,
} from "lucide-react";
import type { HighlightColor, HttpEntry } from "@/bridge/types";
import { ContextMenuItem, ContextMenuSeparator } from "@/components/ui/context-menu";
import { ensureEntryDetail, entryHasResponse } from "@/lib/entryDetailCache";
import { useI18n } from "@/lib/i18n";
import type { MessageContextActions } from "./MessageViewer";

const colors: readonly HighlightColor[] = [
  "red", "orange", "yellow", "green", "cyan", "blue", "pink", "magenta", "gray",
];

interface HistoryMenuItemsProps {
  entry: HttpEntry;
  actions: MessageContextActions;
  onOpenResponse: (entry: HttpEntry) => void;
  onRequest: (entry: HttpEntry) => void;
  onEditNote: () => void;
  onHighlight: (id: number, color: HighlightColor | null) => void;
}

export function HistoryMenuItems({
  entry, actions, onOpenResponse, onRequest, onEditNote, onHighlight,
}: HistoryMenuItemsProps) {
  const { t } = useI18n();
  const hasResponse = entryHasResponse(entry);
  const sendRaw = (field: "requestRaw" | "responseRaw", send?: (raw: string) => void) => {
    if (send) void ensureEntryDetail(entry).then(full => send(full[field]));
  };

  return (
    <>
      <ContextMenuItem disabled={!actions.onSendToIntruder} onClick={() => actions.onSendToIntruder?.()}>
        <Zap /> {t("common.sendToIntruder")}
      </ContextMenuItem>
      <ContextMenuItem disabled={!actions.onSendToRepeater} onClick={() => actions.onSendToRepeater?.()}>
        <Repeat2 /> {t("common.sendToRepeater")}
      </ContextMenuItem>
      <ContextMenuItem disabled={!actions.onSendToSequencer} onClick={() => actions.onSendToSequencer?.()}>
        <Dices /> {t("common.sendToSequencer")}
      </ContextMenuItem>
      <ContextMenuItem
        disabled={!actions.onSendToComparer}
        onClick={() => sendRaw("requestRaw", actions.onSendToComparer)}
      >
        <ArrowLeftRight /> {t("common.sendToComparer")} ({t("editor.request")})
      </ContextMenuItem>
      <ContextMenuItem
        disabled={!actions.onSendToComparer || !hasResponse}
        onClick={() => sendRaw("responseRaw", actions.onSendToComparer)}
      >
        <ArrowLeftRight /> {t("common.sendToComparer")} ({t("editor.response")})
      </ContextMenuItem>
      <ContextMenuItem
        disabled={!actions.onSendToDecoder}
        onClick={() => sendRaw("requestRaw", actions.onSendToDecoder)}
      >
        <Binary /> {t("common.sendToDecoder")}
      </ContextMenuItem>
      <ContextMenuItem disabled={!actions.onSendToOrganizer} onClick={() => actions.onSendToOrganizer?.()}>
        <FolderKanban /> {t("common.sendToOrganizer")}
      </ContextMenuItem>
      <ContextMenuSeparator />
      <ContextMenuItem disabled={!hasResponse} onClick={() => onOpenResponse(entry)}>
        <ExternalLink /> {t("history.openResponse")}
      </ContextMenuItem>
      <ContextMenuItem onClick={() => onRequest(entry)}>
        <Globe /> {t("history.request")}
      </ContextMenuItem>
      <ContextMenuSeparator />
      <ContextMenuItem onClick={onEditNote}>
        <StickyNote /> {t("proxy.addNotes")}
      </ContextMenuItem>
      <Menu.Sub>
        <Menu.SubTrigger className="flex cursor-pointer select-none items-center gap-2 rounded-sm px-2 py-1.5 text-xs outline-none focus:bg-accent data-[state=open]:bg-accent [&_svg]:size-3.5">
          <Palette /> {t("proxy.highlight")}
          <ChevronRight className="ml-auto text-muted-foreground" />
        </Menu.SubTrigger>
        <Menu.Portal>
          <Menu.SubContent className="z-50 max-h-[var(--radix-context-menu-content-available-height)] min-w-40 overflow-y-auto rounded-md border border-frame-line bg-popover p-1 text-popover-foreground shadow-floating">
            {colors.map(color => (
              <ContextMenuItem key={color} onClick={() => onHighlight(entry.id, color)}>
                <span
                  className="size-3.5 shrink-0 rounded-xs border border-pane-line"
                  style={{ backgroundColor: `var(--hl-${color})` }}
                />
                {t(`highlight.${color}`)}
                {entry.highlight === color && <Check className="ml-auto" />}
              </ContextMenuItem>
            ))}
            <ContextMenuSeparator />
            <ContextMenuItem onClick={() => onHighlight(entry.id, null)}>
              {t("common.clear")}
            </ContextMenuItem>
          </Menu.SubContent>
        </Menu.Portal>
      </Menu.Sub>
    </>
  );
}
