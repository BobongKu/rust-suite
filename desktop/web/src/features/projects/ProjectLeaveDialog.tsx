import { Button } from "@/components/ui/button";
import { Dialog, DialogContent, DialogDescription, DialogTitle } from "@/components/ui/dialog";
import { useI18n } from "@/lib/i18n";
import type { Choice } from "./useProjectPersistence";

interface ProjectLeaveDialogProps {
  open: boolean;
  closing: boolean;
  error: string;
  onAnswer: (value: Choice) => void;
}

export function ProjectLeaveDialog({ open, closing, error, onAnswer }: ProjectLeaveDialogProps) {
  const { t } = useI18n();
  const title = closing ? t("project.saveBeforeClose") : t("project.saveChanges");
  return (
    <Dialog open={open} onOpenChange={next => { if (!next) onAnswer("cancel"); }}>
      <DialogContent className="max-w-md gap-4 p-5">
        <DialogTitle className="pr-6">{error ? t("project.operationFailed") : title}</DialogTitle>
        <DialogDescription className="break-words">
          {error || t(closing ? "project.closeWarning" : "project.unsavedWarning")}
        </DialogDescription>
        <div className="flex flex-wrap justify-end gap-2">
          <Button onClick={() => onAnswer("cancel")}>
            {t(error ? "common.close" : "common.cancel")}
          </Button>
          {!error && <>
            <Button variant="destructive" onClick={() => onAnswer("discard")}>
              {t(closing ? "project.discardAndClose" : "project.discard")}
            </Button>
            <Button variant="default" onClick={() => onAnswer("save")}>{t("project.save")}</Button>
          </>}
        </div>
      </DialogContent>
    </Dialog>
  );
}
