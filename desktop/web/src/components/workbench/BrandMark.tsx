import * as React from "react";
import { cn } from "@/lib/utils";

interface BrandMarkProps {
  className?: string;
}

/**
 * Clean typographic RS brand mark matching the native macOS/Windows/Linux desktop icon:
 * obsidian squircle with a crisp inner rim, tight-kerned RS monogram, and a
 * theme-reactive accent bar underneath.
 */
export function BrandMark({ className }: BrandMarkProps) {
  const uid = React.useId().replace(/:/g, "");
  return (
    <svg
      viewBox="0 0 100 100"
      fill="none"
      aria-hidden="true"
      className={cn("shrink-0 select-none", className)}
    >
      <defs>
        <linearGradient
          id={`${uid}-bg`}
          x1="14"
          y1="6"
          x2="86"
          y2="94"
          gradientUnits="userSpaceOnUse"
        >
          <stop offset="0%" stopColor="#20232d" />
          <stop offset="52%" stopColor="#12141b" />
          <stop offset="100%" stopColor="#090a0e" />
        </linearGradient>
        <linearGradient
          id={`${uid}-rim`}
          x1="50"
          y1="0"
          x2="50"
          y2="100"
          gradientUnits="userSpaceOnUse"
        >
          <stop offset="0%" stopColor="#ffffff" stopOpacity="0.26" />
          <stop offset="50%" stopColor="#ffffff" stopOpacity="0.06" />
          <stop offset="100%" stopColor="#ffffff" stopOpacity="0.16" />
        </linearGradient>
      </defs>

      <rect width="100" height="100" rx="22" fill={`url(#${uid}-bg)`} />
      <rect
        x="1.5"
        y="1.5"
        width="97"
        height="97"
        rx="20.5"
        stroke={`url(#${uid}-rim)`}
        strokeWidth="2.5"
      />
      <text
        x="50"
        y="61"
        textAnchor="middle"
        fontFamily="'Inter', -apple-system, BlinkMacSystemFont, 'SF Pro Display', 'Segoe UI Variable Display', 'Segoe UI', sans-serif"
        fontSize="43"
        fontWeight="800"
        letterSpacing="-2.6"
        fill="#f8fafc"
      >
        RS
      </text>
      <rect x="26" y="74" width="48" height="5" rx="2.5" fill="#9ca3af" opacity="0.85" />
    </svg>
  );
}
