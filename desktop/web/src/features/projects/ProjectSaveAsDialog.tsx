import * as React from "react";
import { AlertCircle, FolderOpen, Loader2, Save } from "lucide-react";
import { useI18n } from "@/lib/i18n";
import { backend } from "@/bridge/client";
import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import { Switch } from "@/components/ui/switch";
import { ConfirmDialog, Dialog, DialogContent, DialogDescription, DialogTitle } from "@/components/ui/dialog";
import {
  joinDirAndFile,
  baseNameNoExt,
  dirOf,
  sanitizeFileSlug,
  withProjectExtension,
} from "./paths";

interface ProjectSaveAsDialogProps {
  open: boolean;
  onOpenChange: (open: boolean) => void;
  defaultDir: string;
  initialName: string;
  initialAutoSave: boolean;
  onSave: (name: string, filePath: string, autoSave: boolean, overwrite: boolean) => Promise<void>;
}

export function ProjectSaveAsDialog({
  open,
  onOpenChange,
  defaultDir,
  initialName,
  initialAutoSave,
  onSave,
}: ProjectSaveAsDialogProps) {
  const { t } = useI18n();
  const [name, setName] = React.useState(initialName);
  const [filePath, setFilePath] = React.useState(() =>
    joinDirAndFile(defaultDir, `${sanitizeFileSlug(initialName) || "rust-suite-session"}.rsuite`),
  );
  const [autoSave, setAutoSave] = React.useState(initialAutoSave);
  const [replacePath, setReplacePath] = React.useState<string | null>(null);
  const [saving, setSaving] = React.useState(false);
  const [errorMsg, setErrorMsg] = React.useState<string | null>(null);

  React.useEffect(() => {
    if (!open) return;
    const clean = initialName && initialName !== "Temporary project"
      ? initialName
      : "rust-suite-session";
    setName(clean);
    setFilePath(joinDirAndFile(defaultDir, `${sanitizeFileSlug(clean) || "rust-suite-session"}.rsuite`));
    setAutoSave(initialAutoSave);
    setErrorMsg(null);
  }, [open, initialName, defaultDir, initialAutoSave]);

  const handleNameChange = (nextName: string) => {
    setName(nextName);
    const parent = dirOf(filePath, defaultDir);
    const slug = sanitizeFileSlug(nextName) || "rust-suite-session";
    setFilePath(joinDirAndFile(parent, `${slug}.rsuite`));
  };

  const handleBrowse = async () => {
    try {
      const picked = await backend.projectPickFile(
        "save",
        sanitizeFileSlug(name) || "rust-suite-session",
        dirOf(filePath, defaultDir),
      );
      if (picked) {
        const normalized = withProjectExtension(picked);
        setFilePath(normalized);
        const stem = baseNameNoExt(normalized);
        if (stem) setName(stem);
      }
    } catch (err) {
      setErrorMsg(err instanceof Error ? err.message : String(err));
    }
  };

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
      else setErrorMsg(message);
    } finally {
      setSaving(false);
    }
  };

  return (
    <Dialog open={open} onOpenChange={next => { if (!saving) onOpenChange(next); }}>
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

          <div className="flex flex-col gap-3 p-5">
            {errorMsg && (
              <div
                role="alert"
                className="flex items-start gap-2 rounded-lg border border-[var(--err-border)] bg-[var(--err-bg)] px-3 py-2 text-xs text-[var(--err-fg)]"
              >
                <AlertCircle className="mt-0.5 h-3.5 w-3.5 shrink-0" />
                <span className="break-all">{errorMsg}</span>
              </div>
            )}

            <div className="flex flex-col gap-1.5">
              <label htmlFor="rs-saveas-name" className="text-xs font-semibold text-foreground">
                {t("project.nameLabel")}
              </label>
              <Input
                id="rs-saveas-name"
                value={name}
                onChange={(e) => handleNameChange(e.target.value)}
                placeholder={t("project.namePlaceholder")}
                className="h-8 bg-background"
              />
            </div>

            <div className="flex flex-col gap-1.5">
              <label htmlFor="rs-saveas-file" className="text-xs font-semibold text-foreground">
                {t("project.fileLabel")}
              </label>
              <div className="flex items-center gap-2">
                <Input
                  id="rs-saveas-file"
                  value={filePath}
                  onChange={(e) => {
                    setFilePath(e.target.value);
                    const stem = baseNameNoExt(e.target.value);
                    if (stem) setName(stem);
                  }}
                  placeholder={t("project.filePlaceholder")}
                  className="h-8 flex-1 bg-background font-mono text-xs"
                />
                <Button type="button" variant="outline" size="sm" onClick={() => void handleBrowse()}>
                  <FolderOpen className="h-3.5 w-3.5" />
                  <span>{t("project.browse")}</span>
                </Button>
              </div>
            </div>

            <label className="flex items-center justify-between gap-2 pt-1 text-xs text-foreground cursor-pointer select-none">
              <span>{t("project.autoSave")}</span>
              <Switch
                checked={autoSave}
                onCheckedChange={(v) => setAutoSave(Boolean(v))}
                aria-label={t("project.autoSave")}
              />
            </label>
          </div>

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
