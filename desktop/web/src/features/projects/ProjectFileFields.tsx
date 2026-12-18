import * as React from "react";
import { FolderOpen } from "lucide-react";
import { backend } from "@/bridge/client";
import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import { Switch } from "@/components/ui/switch";
import { useI18n } from "@/lib/i18n";
import { formatShortcut } from "@/lib/platform";
import { dirOf, joinDirAndFile, sanitizeFileSlug, withProjectExtension } from "./paths";

export function useProjectFile(defaultDir: string, defaultName: string) {
  const [editedName, setName] = React.useState<string>();
  const [editedPath, setFilePath] = React.useState<string>();
  const name = editedName ?? defaultName;
  // A suggestion follows the name only until the user types or picks a path.
  // An empty input is also an explicit edit.
  const suggested = sanitizeFileSlug(name) || sanitizeFileSlug(defaultName) || "rust-suite-session";
  const filePath = editedPath ?? joinDirAndFile(defaultDir, suggested + ".rsuite");
  return { name, filePath, defaultDir, suggested, setName, setFilePath };
}

interface ProjectFileFieldsProps {
  prefix: string;
  file: ReturnType<typeof useProjectFile>;
  onError: (message: string | null) => void;
}

export function ProjectFileFields({ prefix, file, onError }: ProjectFileFieldsProps) {
  const { t } = useI18n();
  const { name, filePath, defaultDir, suggested, setName, setFilePath } = file;
  const updatePath = (path: string) => {
    setFilePath(path);
    onError(null);
  };

  const browse = async () => {
    const leaf = filePath.trim().split(/[\\/]/).pop();
    try {
      const picked = await backend.projectPickFile(
        "save",
        leaf?.replace(/\.rsuite$/i, "") || suggested,
        dirOf(filePath, defaultDir),
      );
      if (picked) updatePath(withProjectExtension(picked));
    } catch (err) {
      onError(err instanceof Error ? err.message : String(err));
    }
  };

  return (
    <>
      <div className="flex flex-col gap-1.5">
        <label htmlFor={prefix + "-name"} className="text-xs font-semibold text-foreground">
          {t("project.nameLabel")}
        </label>
        <Input
          id={prefix + "-name"}
          value={name}
          onChange={(e) => {
            setName(e.target.value);
            onError(null);
          }}
          placeholder={t("project.namePlaceholder")}
          className="h-8 bg-background"
        />
      </div>
      <div className="flex flex-col gap-1.5">
        <label htmlFor={prefix + "-file"} className="text-xs font-semibold text-foreground">
          {t("project.fileLabel")}
        </label>
        <div className="flex items-center gap-2">
          <Input
            id={prefix + "-file"}
            value={filePath}
            title={filePath}
            onChange={(e) => updatePath(e.target.value)}
            placeholder={t("project.filePlaceholder")}
            className="h-8 min-w-0 flex-1 bg-background font-mono text-xs"
          />
          <Button type="button" variant="outline" size="sm" onClick={() => void browse()}>
            <FolderOpen className="h-3.5 w-3.5" aria-hidden="true" />
            {t("project.browse")}
          </Button>
        </div>
      </div>
    </>
  );
}

export function ProjectAutoSave({ checked, onChange }: {
  checked: boolean;
  onChange: (checked: boolean) => void;
}) {
  const { t } = useI18n();
  const hint = React.useId();
  return (
    <label className="flex cursor-pointer items-center gap-2.5 text-xs select-none">
      <Switch
        checked={checked}
        onCheckedChange={onChange}
        aria-label={t("project.autoSave")}
        aria-describedby={hint}
      />
      <span>
        <span className="font-medium">{t("project.autoSave")}</span>
        <span id={hint} className="ms-2 text-muted-foreground">
          {checked ? t("project.autoSaveOn") : t("project.manualSave", { shortcut: formatShortcut("Mod+S") })}
        </span>
      </span>
    </label>
  );
}
