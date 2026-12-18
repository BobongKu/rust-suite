import { memo } from "react";
import { AlertTriangle, X } from "lucide-react";
import { Button } from "@/components/ui/button";
import { useI18n } from "@/lib/i18n";
import { base64ToBytes, formatHexDump } from "@/lib/packetDisplay";
import { cn } from "@/lib/utils";

export type Format = "utf8" | "hex";

export function ViewOptions<T extends string>({
  label,
  value,
  options,
  onChange,
}: {
  label: string;
  value: T;
  options: readonly (readonly [T, string])[];
  onChange: (next: T) => void;
}) {
  return (
    <div
      role="group"
      aria-label={label}
      className="rs-view-options inline-flex flex-wrap items-center rounded-md border border-border bg-muted p-0.5"
    >
      {options.map(([id, name]) => (
        <button
          key={id}
          type="button"
          aria-pressed={value === id}
          onClick={() => onChange(id)}
          className={cn(
            "h-6 cursor-pointer rounded-sm px-2 text-xs font-medium tabular-nums transition-colors focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring",
            value === id
              ? "bg-background text-foreground shadow-xs"
              : "text-muted-foreground hover:text-foreground",
          )}
        >
          {name}
        </button>
      ))}
    </div>
  );
}

export const Payload = memo(function Payload({
  data,
  format,
}: {
  data?: string | null;
  format: Format;
}) {
  const { t } = useI18n();
  if (!data) {
    return (
      <div className="grid h-full place-items-center p-3 text-center text-muted-foreground">
        {data == null ? t("udp.noPreview") : t("common.bytes", { count: 0 })}
      </div>
    );
  }
  return (
    <pre
      tabIndex={0}
      dir="ltr"
      aria-label={format === "hex" ? t("tcp.viewHex") : t("tcp.viewUtf8")}
      className={cn(
        "http-editor-text h-full overflow-auto overscroll-contain p-3 text-foreground focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-inset focus-visible:ring-ring",
        format === "utf8" && "whitespace-pre-wrap [overflow-wrap:anywhere]",
      )}
    >
      {format === "hex" ? formatHexDump(data, Infinity) : new TextDecoder().decode(base64ToBytes(data))}
    </pre>
  );
});

export function ErrorNotice({ message, onClose }: { message: string; onClose: () => void }) {
  const { t } = useI18n();
  if (!message) return null;
  return (
    <div
      role="alert"
      className="flex shrink-0 items-center gap-2 border-b border-[var(--err-border)] bg-[var(--err-bg)] px-3 py-1.5 text-[var(--err-fg)]"
    >
      <AlertTriangle className="size-3.5 shrink-0" aria-hidden="true" />
      <span className="min-w-0 flex-1 break-words">{message}</span>
      <Button
        type="button"
        size="icon-xs"
        variant="ghost"
        aria-label={t("common.close")}
        onClick={onClose}
      >
        <X aria-hidden="true" />
      </Button>
    </div>
  );
}
