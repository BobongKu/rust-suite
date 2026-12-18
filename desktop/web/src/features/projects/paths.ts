export function joinDirAndFile(dir: string, fileName: string): string {
  const cleanDir = dir.replace(/\/+$/, "");
  const cleanFile = fileName.replace(/^\/+/, "");
  return cleanDir ? `${cleanDir}/${cleanFile}` : cleanFile;
}

export function baseNameNoExt(filePath: string): string {
  const normalized = filePath.replace(/\\/g, "/");
  const last = normalized.split("/").pop() ?? "";
  return last.replace(/\.[^.]+$/, "");
}

export function dirOf(filePath: string, fallbackDir: string): string {
  const normalized = filePath
    .replace(/^\\\\\?\\UNC\\/i, "\\\\")
    .replace(/^\\\\\?\\/, "")
    .replace(/\\/g, "/");
  const idx = normalized.lastIndexOf("/");
  if (idx <= 0) return fallbackDir;
  return normalized.slice(0, idx);
}

export function sanitizeFileSlug(name: string): string {
  return name
    .trim()
    .replace(/[\\/:*?"<>|]+/g, "-")
    .replace(/\s+/g, "-");
}

export function withProjectExtension(path: string): string {
  return path.endsWith(".rsuite") || path.endsWith(".json") ? path : path + ".rsuite";
}
