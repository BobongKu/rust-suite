import * as React from "react";
import { Plus, Send, Trash2 } from "lucide-react";
import type { ProtobufFieldEditDto } from "@/bridge/types";
import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import { ResizableHandle, ResizablePanel, ResizablePanelGroup } from "@/components/ui/resizable";
import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from "@/components/ui/select";
import { useI18n } from "@/lib/i18n";
import { cn } from "@/lib/utils";

export function hexStringToBytes(hex: string): Uint8Array | null {
  const cleaned = hex.replace(/[\s:-]+/g, "");
  if (!cleaned) return new Uint8Array();
  if (cleaned.length % 2 !== 0 || !/^[0-9a-fA-F]+$/.test(cleaned)) {
    return null;
  }
  const out = new Uint8Array(cleaned.length / 2);
  for (let i = 0; i < out.length; i += 1) {
    out[i] = Number.parseInt(cleaned.slice(i * 2, i * 2 + 2), 16);
  }
  return out;
}

export function RepeaterDestination({
  host, port, onHostChange, onPortChange, sending, onSend,
}: {
  host: string;
  port: string;
  onHostChange: (host: string) => void;
  onPortChange: (port: string) => void;
  sending: boolean;
  onSend?: () => void;
}) {
  const { t } = useI18n();
  return (
    <>
      <Button type={onSend ? "button" : "submit"} size="xs" variant="default"
        disabled={sending} onClick={onSend} className="gap-1.5">
        <Send className="h-3 w-3" aria-hidden="true" />
        <span>{sending ? t("tcp.repeaterSending") : t("tcp.repeaterSend")}</span>
      </Button>
      <Input value={host} onChange={(e) => onHostChange(e.target.value)}
        required={!onSend} pattern={onSend ? undefined : ".*\\S.*"}
        aria-label={t("tcp.repeaterHost")} placeholder="127.0.0.1" className="h-7 w-44 font-mono text-xs" />
      <Input type="number" value={port} onChange={(e) => onPortChange(e.target.value)}
        required={!onSend} min={onSend ? undefined : 1} max={onSend ? undefined : 65535}
        aria-label={t("tcp.repeaterPort")} className="h-7 w-20 font-mono text-xs tabular-nums" />
    </>
  );
}

export function RepeaterModes<T extends string>({ label, value, onChange, options, builder }: {
  label: string;
  value: T;
  onChange: (value: T) => void;
  options: ReadonlyArray<readonly [T, string]>;
  builder?: boolean;
}) {
  return (
    <div role="group" aria-label={label} className={cn(
      "inline-flex items-center rounded-md border border-border p-0.5",
      builder ? "bg-[var(--chrome)]" : "bg-muted",
    )}>
      {options.map(([id, name]) => (
        <button key={id} type="button" aria-pressed={value === id} onClick={() => onChange(id)}
          className={cn(
            "h-6 rounded-sm px-2 text-xs font-medium transition-colors cursor-pointer focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring",
            value === id ? "bg-background text-foreground shadow-xs" : "text-muted-foreground hover:text-foreground",
          )}>
          {name}
        </button>
      ))}
    </div>
  );
}

export function RepeaterRawEditor({ id, label, value, onChange, error, editorRef }: {
  id: string;
  label: string;
  value: string;
  onChange: (value: string) => void;
  error?: string;
  editorRef?: React.Ref<HTMLTextAreaElement>;
}) {
  return (
    <div className="flex h-full flex-col gap-1.5">
      <label htmlFor={id} className="text-xs font-medium text-muted-foreground">{label}</label>
      <textarea id={id} ref={editorRef} value={value} onChange={(e) => onChange(e.target.value)}
        rows={12} spellCheck={false} aria-invalid={error ? true : undefined}
        aria-describedby={error ? `${id}-error` : undefined}
        className="w-full flex-1 rounded-md border border-input bg-background p-3 font-mono text-xs text-foreground focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring aria-invalid:border-[var(--err-fg)]" />
      {error && <p id={`${id}-error`} role="alert" className="text-[var(--err-fg)]">{error}</p>}
    </div>
  );
}

export function RepeaterProtobufEditor({ fields, setFields, framing }: {
  fields: ProtobufFieldEditDto[];
  setFields: React.Dispatch<React.SetStateAction<ProtobufFieldEditDto[]>>;
  framing?: React.ReactNode;
}) {
  const { t } = useI18n();
  return (
    <div className="space-y-3">
      <div className="flex items-center justify-between gap-2">
        {framing}
        <Button
          type="button"
          size="xs"
          variant="outline"
          onClick={() =>
            setFields((prev) => [
              ...prev,
              {
                fieldNumber: prev.length + 1,
                wireType: "length_delimited",
                value: "",
                valueEncoding: "utf8",
              },
            ])
          }
          className="gap-1"
        >
          <Plus className="h-3 w-3" />
          <span>{t("tcp.pbAddField")}</span>
        </Button>
      </div>

      <div className="space-y-2">
        {fields.map((f, idx) => (
          <div key={idx} className="grid grid-cols-12 items-center gap-2">
            <Input
              type="number"
              min={1}
              value={f.fieldNumber}
              aria-label={`${t("tcp.pbFieldNum")} ${idx + 1}`}
              onChange={(e) => {
                const n = Number.parseInt(e.target.value, 10) || 1;
                setFields((prev) =>
                  prev.map((item, i) =>
                    i === idx ? { ...item, fieldNumber: n } : item,
                  ),
                );
              }}
              className="col-span-2 h-8 font-mono text-xs tabular-nums"
            />
            <div className="col-span-3">
              <Select
                value={f.wireType}
                onValueChange={(v) =>
                  setFields((prev) =>
                    prev.map((item, i) =>
                      i === idx
                        ? {
                            ...item,
                            wireType: v as ProtobufFieldEditDto["wireType"],
                          }
                        : item,
                    ),
                  )
                }
              >
                <SelectTrigger aria-label={t("tcp.pbWireType")} className="h-8 text-xs">
                  <SelectValue />
                </SelectTrigger>
                <SelectContent>
                  <SelectItem value="length_delimited">length_delimited</SelectItem>
                  <SelectItem value="varint">varint</SelectItem>
                  <SelectItem value="fixed32">fixed32</SelectItem>
                  <SelectItem value="fixed64">fixed64</SelectItem>
                </SelectContent>
              </Select>
            </div>
            <Input
              value={f.value}
              aria-label={`${t("tcp.pbValue")} ${idx + 1}`}
              onChange={(e) =>
                setFields((prev) =>
                  prev.map((item, i) =>
                    i === idx ? { ...item, value: e.target.value } : item,
                  ),
                )
              }
              className="col-span-6 h-8 font-mono text-xs"
            />
            <Button
              type="button"
              size="icon-xs"
              variant="ghost"
              aria-label={t("common.remove")}
              onClick={() =>
                setFields((prev) => prev.filter((_, i) => i !== idx))
              }
            >
              <Trash2 className="h-3.5 w-3.5" />
            </Button>
          </div>
        ))}
      </div>
    </div>
  );
}

export function TransportRepeater({
  target, builders, editor, responseSummary, responseModes, emptyMessage, error, children, stackOnNarrow,
}: {
  stackOnNarrow?: boolean;
  target: React.ReactNode;
  builders: React.ReactNode;
  editor: React.ReactNode;
  responseSummary?: React.ReactNode;
  responseModes: React.ReactNode;
  emptyMessage?: string;
  error?: string | null;
  children?: React.ReactNode;
}) {
  const { t } = useI18n();
  const panelGroup = React.useRef<HTMLDivElement>(null);
  const [stacked, setStacked] = React.useState(false);
  React.useLayoutEffect(() => {
    if (!stackOnNarrow || !panelGroup.current) return;
    const observer = new ResizeObserver(([entry]) => {
      if (entry.contentRect.width > 0) setStacked(entry.contentRect.width < 620);
    });
    observer.observe(panelGroup.current);
    return () => observer.disconnect();
  }, [stackOnNarrow]);
  return (
    <div className="flex min-h-0 flex-1 flex-col">
      <div className="flex min-h-10 flex-wrap items-center justify-between gap-2 border-b border-border bg-[var(--chrome)]/50 px-3 py-1.5">
        <div className="flex flex-wrap items-center gap-2">{target}</div>
        {builders}
      </div>
      <div ref={panelGroup} className="min-h-0 flex-1">
        <ResizablePanelGroup direction={stacked ? "vertical" : "horizontal"} className="h-full min-h-0">
          <ResizablePanel defaultSize={50} minSize={30}>
            <div className="h-full overflow-auto p-4">{editor}</div>
          </ResizablePanel>
          <ResizableHandle aria-label={t("tcp.repeaterResponse")} />
          <ResizablePanel defaultSize={50} minSize={30}>
            <div className="flex h-full min-h-0 flex-col bg-background">
              <div className="flex h-9 shrink-0 items-center justify-between gap-2 overflow-x-auto border-b border-border bg-[var(--chrome)] px-3">
                <div className="flex shrink-0 items-center gap-2 text-xs">
                  <span className="font-semibold text-foreground">{t("tcp.repeaterResponse")}</span>
                  {responseSummary && <span className="font-mono text-muted-foreground tabular-nums">{responseSummary}</span>}
                </div>
                {responseModes}
              </div>
              <div className="min-h-0 flex-1 overflow-hidden">
                {error ? (
                  <div className="p-4">
                    <div role="alert" className="rounded-md border border-[var(--err-border)] bg-[var(--err-bg)] px-3 py-2 font-mono text-xs text-[var(--err-fg)]">
                      {error}
                    </div>
                  </div>
                ) : emptyMessage ? (
                  <div role="status" className="flex h-full items-center justify-center px-6 text-center text-xs text-muted-foreground">
                    {emptyMessage}
                  </div>
                ) : children}
              </div>
            </div>
          </ResizablePanel>
        </ResizablePanelGroup>
      </div>
    </div>
  );
}
