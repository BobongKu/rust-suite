import * as React from "react";
import { Button } from "@/components/ui/button";

export interface RuleAction {
  label: string;
  onClick: () => void;
  variant?: "default" | "outline" | "destructive" | "secondary";
  disabled?: boolean;
}

interface RuleListSectionProps {
  title: string;
  description?: string;
  topControl?: React.ReactNode;
  actions: RuleAction[];
  children: React.ReactNode;
}

/**
 * Rust Suite RuleListSection:
 * Section title + description + optional checkbox, then left vertical button stack
 * (Add / Edit / Remove / Up / Down) beside a crisp bordered shadcn table.
 * Shared by Target > Scope, Proxy > Match and replace, Intruder > Payloads, Sequencer, and Settings.
 */
export function RuleListSection({
  title,
  description,
  topControl,
  actions,
  children,
}: RuleListSectionProps) {
  return (
    <section className="flex flex-col gap-2.5 border-b border-border px-5 py-4 last:border-b-0">
      <div className="flex flex-col gap-1">
        <h2 className="text-xs font-semibold text-foreground">{title}</h2>
        {description && (
          <p className="text-xs text-muted-foreground max-w-[78ch]">{description}</p>
        )}
      </div>

      {topControl && <div className="flex items-center gap-2">{topControl}</div>}

      <div className="flex items-start gap-3">
        <div className="flex min-w-24 w-auto max-w-36 shrink-0 flex-col gap-1.5">
          {actions.map((act) => (
            <Button
              key={act.label}
              variant={act.variant ?? "outline"}
              size="sm"
              disabled={act.disabled}
              onClick={act.onClick}
              className="w-full"
            >
              {act.label}
            </Button>
          ))}
        </div>
        <div
          tabIndex={0}
          role="region"
          aria-label={title}
          className="min-w-0 flex-1 overflow-auto overscroll-contain rounded-md border border-border bg-card focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring"
        >
          {children}
        </div>
      </div>
    </section>
  );
}
