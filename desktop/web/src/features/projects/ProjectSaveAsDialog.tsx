import * as React from "react";
import { projectErrorMessage } from "./errors";
import { AlertCircle, Loader2, Save } from "lucide-react";
import { useI18n } from "@/lib/i18n";
import { Button } from "@/components/ui/button";
import { ConfirmDialog, Dialog, DialogContent, DialogDescription, DialogTitle } from "@/components/ui/dialog";
import { baseNameNoExt, dirOf } from "./paths";
import { ProjectAutoSave, ProjectFileFields, useProjectFile } from "./ProjectFileFields";

interface ProjectSaveAsDialogProps {
  open: boolean;
  onOpenChange: (open: boolean) => void;
  defaultDir: string;
  initialName: string;
  sourcePath?: string | null;
  initialAutoSave: boolean;
  onSave: (name: string, filePath: string, autoSave: boolean, overwrite: boolean) => Promise<void>;
}

export function ProjectSaveAsDialog({ open, ...props }: ProjectSaveAsDialogProps) {
  return open ? <SaveProjectForm {...props} /> : null;
}

function SaveProjectForm({
  onOpenChange,
  defaultDir,
  initialName,
  sourcePath,
  initialAutoSave,
  onSave,
}: Omit<ProjectSaveAsDialogProps, "open">) {
  const { t } = useI18n();
  const original = initialName || "rust-suite-session";
  const file = useProjectFile(
    sourcePath ? dirOf(sourcePath, defaultDir) : defaultDir,
    sourcePath ? t("project.copyName", { name: original }) : original,
  );
  const { name, filePath } = file;
  const [autoSave, setAutoSave] = React.useState(initialAutoSave);
  const [replacePath, setReplacePath] = React.useState<string | null>(null);
  const [saving, setSaving] = React.useState(false);
  const [errorMsg, setErrorMsg] = React.useState<string | null>(null);

  const submit = async (overwrite = false) => {
    if (saving || !filePath.trim()) return;
    setSaving(true);
    setErrorMsg(null);
    try {
      await onSave(name.trim() || baseNameNoExt(filePath), filePath.trim(), autoSave, overwrite);
      onOpenChange(false);
    } catch (err) {
      const message = err instanceof Error ? err.message : String(err);
      if (message === "PROJECT_FILE_EXISTS") setReplacePath(filePath.trim());
      else setErrorMsg(projectErrorMessage(message, t));
    } finally {
      setSaving(false);
    }
  };

  return (
    <Dialog open onOpenChange={next => { if (!saving) onOpenChange(next); }}>
      <DialogContent className="max-h-[90vh] max-w-lg overflow-y-auto p-0">
        <ConfirmDialog
          open={replacePath !== null}
          onOpenChange={next => { if (!next) setReplacePath(null); }}
          title={t("project.replaceTitle")}
          description={t("project.replaceDescription", { path: replacePath ?? "" })}
          confirmLabel={t("project.replace")}
          busy={saving}
          onConfirm={() => submit(replacePath === filePath.trim())}
        />
        <form onSubmit={e => { e.preventDefault(); void submit(); }}>
          <div className="border-b border-border bg-[var(--chrome)] px-5 py-3.5 pr-10">
            <DialogTitle className="text-sm font-semibold text-foreground">
              {t("project.saveAsTitle")}
            </DialogTitle>
            <DialogDescription className="mt-0.5 text-xs text-muted-foreground">
              {t("project.saveAsDesc")}
            </DialogDescription>
          </div>

          <fieldset disabled={saving} className="flex min-w-0 flex-col gap-3 p-5">
            {errorMsg && (
              <div
                role="alert"
                className="flex items-start gap-2 rounded-lg border border-[var(--err-border)] bg-[var(--err-bg)] px-3 py-2 text-xs text-[var(--err-fg)]"
              >
                <AlertCircle className="mt-0.5 h-3.5 w-3.5 shrink-0" />
                <span className="break-all">{errorMsg}</span>
              </div>
            )}

            <ProjectFileFields prefix="rs-saveas" file={file} onError={setErrorMsg} />
            <ProjectAutoSave checked={autoSave} onChange={setAutoSave} />
          </fieldset>

          <div className="flex items-center justify-end gap-2 border-t border-border bg-[var(--chrome)] px-5 py-3">
            <Button type="button" variant="outline" size="sm" disabled={saving} onClick={() => onOpenChange(false)}>
              {t("common.cancel")}
            </Button>
            <Button type="submit" variant="default" size="sm" disabled={saving || !filePath.trim()}>
              {saving ? (
                <Loader2 className="h-3.5 w-3.5 animate-spin" />
              ) : (
                <Save className="h-3.5 w-3.5" />
              )}
              <span>{t("project.saveNow")}</span>
            </Button>
          </div>
        </form>
      </DialogContent>
    </Dialog>
  );
}
