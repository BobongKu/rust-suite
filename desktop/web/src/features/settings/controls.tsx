import * as React from "react";
import { cn } from "@/lib/utils";
import { Button } from "@/components/ui/button";
import { Switch } from "@/components/ui/switch";

export function handleTableRowKeyDown(
  e: React.KeyboardEvent<HTMLTableRowElement>,
  index: number,
  total: number,
  onSelectIndex: (nextIndex: number) => void,
) {
  if (e.target !== e.currentTarget) return;
  if (e.key === "Enter" || e.key === " ") {
    e.preventDefault();
    onSelectIndex(index);
  } else if (e.key === "ArrowDown") {
    e.preventDefault();
    if (index < total - 1) {
      onSelectIndex(index + 1);
      const next = e.currentTarget.nextElementSibling;
      if (next instanceof HTMLElement) next.focus();
    }
  } else if (e.key === "ArrowUp") {
    e.preventDefault();
    if (index > 0) {
      onSelectIndex(index - 1);
      const prev = e.currentTarget.previousElementSibling;
      if (prev instanceof HTMLElement) prev.focus();
    }
  }
}

export function SwitchRow({
  label,
  description,
  checked,
  disabled,
  onCheckedChange,
}: {
  label: string;
  description?: string;
  checked: boolean;
  disabled?: boolean;
  onCheckedChange: (checked: boolean) => void;
}) {
  return (
    <label className="flex min-h-7 items-center justify-between gap-4 text-xs text-foreground cursor-pointer has-[:disabled]:cursor-not-allowed has-[:disabled]:opacity-60">
      <span className="flex flex-col gap-0.5">
        <span className="font-medium text-foreground">{label}</span>
        {description && (
          <span className="text-xs font-normal text-muted-foreground">{description}</span>
        )}
      </span>
      <Switch
        checked={checked}
        disabled={disabled}
        aria-label={label}
        onCheckedChange={onCheckedChange}
        className="my-1"
      />
    </label>
  );
}

export function RadioOptionButton({
  selected,
  title,
  description,
  onSelect,
  children,
}: {
  selected: boolean;
  title: string;
  description?: string;
  onSelect: () => void;
  children?: React.ReactNode;
}) {
  return (
    <div
      className={cn(
        "rounded-md border transition-colors",
        selected
          ? "border-ring bg-selection-bg/60 shadow-control"
          : "border-pane-line bg-raised hover:border-control hover:bg-accent/40",
      )}
    >
      <Button
        type="button"
        variant="ghost"
        role="radio"
        aria-checked={selected}
        onClick={onSelect}
        className="h-auto w-full justify-start gap-3 rounded-md p-3 text-left font-normal whitespace-normal hover:bg-transparent"
      >
        <span
          aria-hidden="true"
          className={cn(
            "mt-0.5 flex h-4 w-4 shrink-0 items-center justify-center rounded-full border",
            selected ? "border-primary bg-primary" : "border-input bg-card",
          )}
        >
          {selected && <span className="h-1.5 w-1.5 rounded-full bg-primary-foreground" />}
        </span>
        <span className="flex flex-col gap-0.5">
          <span className="text-xs font-medium text-foreground">{title}</span>
          {description && <span className="text-xs text-muted-foreground">{description}</span>}
        </span>
      </Button>
      {children && (
        <div className="border-t border-border/70 px-3 py-2.5 pl-10">{children}</div>
      )}
    </div>
  );
}
