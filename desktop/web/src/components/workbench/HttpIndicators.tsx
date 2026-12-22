export function methodPillClass(method: string): string {
  switch (method.toUpperCase()) {
    case "GET":
      return "rs-method-pill rs-method-get";
    case "POST":
      return "rs-method-pill rs-method-post";
    case "PUT":
      return "rs-method-pill rs-method-put";
    case "PATCH":
      return "rs-method-pill rs-method-patch";
    case "DELETE":
      return "rs-method-pill rs-method-delete";
    default:
      return "rs-method-pill rs-method-other";
  }
}

export function statusPillClass(code?: number): string {
  if (!code || code < 0) return "text-muted-foreground";
  if (code >= 500) return "rs-status-pill rs-status-5xx";
  if (code >= 400) return "rs-status-pill rs-status-4xx";
  if (code >= 300) return "rs-status-pill rs-status-3xx";
  if (code >= 200) return "rs-status-pill rs-status-2xx";
  return "rs-status-pill text-muted-foreground";
}

export function renderStatusPill(code: number) {
  return <span className={statusPillClass(code)}>{code > 0 ? code : "–"}</span>;
}
