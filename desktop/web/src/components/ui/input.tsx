import * as React from "react";
import { cn } from "@/lib/utils";

const Input = React.forwardRef<HTMLInputElement, React.ComponentProps<"input">>(
  ({ className, type, ...props }, ref) => {
    return (
      <input
        type={type}
        className={cn(
          "flex h-7 min-w-0 w-full rounded-sm border border-input bg-raised px-2.5 py-1 text-xs text-foreground shadow-2xs transition-[border-color,background-color,box-shadow] hover:border-ring aria-invalid:border-err-fg focus-visible:border-ring focus-visible:shadow-[0_0_0_3px_var(--focus-halo)] file:border-0 file:bg-transparent file:text-xs file:font-medium placeholder:text-muted-foreground focus-visible:outline-none focus-visible:ring-1 focus-visible:ring-ring disabled:cursor-not-allowed disabled:opacity-50",
          className,
        )}
        ref={ref}
        {...props}
      />
    );
  },
);
Input.displayName = "Input";

export { Input };
