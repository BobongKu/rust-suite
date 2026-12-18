function normalizeSeparators(path: string): string {
  return path
    .replace(/^\\\\\?\\UNC\\/i, "\\\\")
    .replace(/^\\\\\?\\/, "")
    .replace(/\\/g, "/");
}

export function joinDirAndFile(directory: string, fileName: string): string {
  const dir = normalizeSeparators(directory);
  const cleanDir = dir.replace(/\/+$/, "");
  const cleanFile = fileName.replace(/^\/+/, "");
  if (!cleanDir && dir.startsWith("/")) return `/${cleanFile}`;
  return cleanDir ? `${cleanDir}/${cleanFile}` : cleanFile;
}

export function baseNameNoExt(filePath: string): string {
  const normalized = filePath.replace(/\\/g, "/");
  const last = normalized.split("/").pop() ?? "";
  return last.replace(/\.[^.]+$/, "");
}

export function dirOf(filePath: string, fallbackDir: string): string {
  const normalized = normalizeSeparators(filePath);
  const idx = normalized.lastIndexOf("/");
  if (idx < 0) return fallbackDir;
  if (idx === 0 || (idx === 2 && /^[a-z]:\//i.test(normalized))) {
    return normalized.slice(0, idx + 1);
  }
  return normalized.slice(0, idx);
}

export function sanitizeFileSlug(name: string): string {
  return name
    .trim()
    .replace(/[\\/:*?"<>|]+/g, "-")
    .replace(/\s+/g, "-");
}

export function withProjectExtension(path: string): string {
  return /\.(rsuite|json)$/i.test(path) ? path : path + ".rsuite";
}
