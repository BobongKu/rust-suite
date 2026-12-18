import type { TranslateFn } from "@/lib/i18n";

export function projectErrorMessage(error: unknown, t: TranslateFn) {
  const detail = error instanceof Error ? error.message : String(error);
  if (detail === "PROJECT_FILE_EXISTS") return t("project.exists");
  if (detail.startsWith("Project file not found:")) return t("project.fileMissing");
  if (detail === "Choose a project file, not a folder.") return t("project.needsFilename");
  if (detail.startsWith("Invalid recent projects file ") || detail.startsWith("Cannot read recent projects ")) {
    return t("project.recentsUnavailable");
  }
  return detail;
}
