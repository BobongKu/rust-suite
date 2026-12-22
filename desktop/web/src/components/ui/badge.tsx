import * as React from "react";
import { cva, type VariantProps } from "class-variance-authority";
import { cn } from "@/lib/utils";

const badgeVariants = cva(
  "inline-flex items-center gap-1 rounded-sm border px-1.5 py-0.5 text-[0.6875rem] tabular-nums font-semibold leading-tight transition-colors whitespace-nowrap",
  {
    variants: {
      variant: {
        default: "border-transparent bg-primary text-primary-foreground",
        secondary: "border-border bg-secondary text-secondary-foreground",
        outline: "border-border bg-card text-foreground",
        success:
          "border-[var(--ok-border)] bg-[var(--ok-bg)] text-[var(--ok-fg)]",
        warning:
          "border-[var(--warn-border)] bg-[var(--warn-bg)] text-[var(--warn-fg)]",
        info:
          "border-[var(--info-border)] bg-[var(--info-bg)] text-[var(--info-fg)]",
        destructive:
          "border-[var(--err-border)] bg-[var(--err-bg)] text-[var(--err-fg)]",
      },
    },
    defaultVariants: {
      variant: "secondary",
    },
  },
);

export interface BadgeProps
  extends React.HTMLAttributes<HTMLSpanElement>,
    VariantProps<typeof badgeVariants> {}

function Badge({ className, variant, ...props }: BadgeProps) {
  return <span className={cn(badgeVariants({ variant }), className)} {...props} />;
}

export { Badge, badgeVariants };
