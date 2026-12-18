import { Button } from "@/components/ui/button";
import { Dialog, DialogContent, DialogDescription, DialogTitle } from "@/components/ui/dialog";
import { useI18n } from "@/lib/i18n";
import type { Choice } from "./useProjectPersistence";

interface ProjectLeaveDialogProps {
  open: boolean;
  error: string;
  onAnswer: (value: Choice) => void;
}

export function ProjectLeaveDialog({ open, error, onAnswer }: ProjectLeaveDialogProps) {
  const { t } = useI18n();
  return (
    <Dialog open={open} onOpenChange={next => { if (!next) onAnswer("cancel"); }}>
      <DialogContent className="max-w-md gap-4 p-5">
        <DialogTitle className="pr-6">{t(error ? "project.operationFailed" : "project.saveChanges")}</DialogTitle>
        <DialogDescription className="break-words">
          {error || t("project.unsavedWarning")}
        </DialogDescription>
        <div className="flex flex-wrap justify-end gap-2">
          <Button onClick={() => onAnswer("cancel")}>
            {t(error ? "common.close" : "common.cancel")}
          </Button>
          {!error && <>
            <Button variant="destructive" onClick={() => onAnswer("discard")}>{t("project.discard")}</Button>
            <Button variant="default" onClick={() => onAnswer("save")}>{t("project.save")}</Button>
          </>}
        </div>
      </DialogContent>
    </Dialog>
  );
}
