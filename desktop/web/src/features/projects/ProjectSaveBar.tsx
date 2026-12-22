import { Check, Circle, FileClock, Loader2, Save } from "lucide-react";
import type { ProjectSessionDto } from "@/bridge/types";
import { Button } from "@/components/ui/button";
import { useI18n } from "@/lib/i18n";
import { formatShortcut } from "@/lib/platform";

interface ProjectSaveBarProps {
  session: ProjectSessionDto;
  saving: boolean;
  onSave: () => void;
}

export function ProjectSaveBar({ session, saving, onSave }: ProjectSaveBarProps) {
  const { t } = useI18n();
  const temporary = session.mode === "temporary";
  const action = t(temporary ? "project.saveToFile" : "project.save");
  const status = saving ? t("project.saving")
    : temporary ? t("project.noFile")
    : session.dirty ? t("project.unsavedChanges")
    : session.lastSavedAt ? t("project.savedAt", { time: session.lastSavedAt })
    : t(session.autoSave ? "project.autoEnabled" : "project.autoDisabled");
  const unsaved = !temporary && session.dirty && !saving;
  const Icon = saving ? Loader2 : unsaved ? Circle : temporary || !session.lastSavedAt ? FileClock : Check;

  return (
    <div data-tauri-drag-region className="rs-project-save ml-auto flex min-w-0 items-center gap-2 text-xs">
      <span
        role="status"
        className="pointer-events-none hidden min-w-0 items-center gap-1.5 text-muted-foreground tabular-nums xl:flex"
      >
        <Icon
          aria-hidden="true"
          className={saving ? "size-3.5 shrink-0 animate-spin" : unsaved
            ? "size-2 shrink-0 fill-current text-[var(--warn-fg)]"
            : "size-3.5 shrink-0"}
        />
        <span className="truncate">{status}</span>
      </span>
      <Button
        type="button"
        size="sm"
        variant={unsaved ? "default" : "outline"}
        disabled={saving}
        onClick={onSave}
        title={action + " (" + formatShortcut("Mod+S") + ")"}
        aria-label={action}
        className="shrink-0 gap-1.5"
      >
        <Save aria-hidden="true" />
        <span>{action}</span>
      </Button>
    </div>
  );
}
