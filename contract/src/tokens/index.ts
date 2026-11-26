/** Shared design tokens — web and mobile consume the same values. */

export const color = {
  brand: "#059669",
  brandStrong: "#047857",
  ink: "#0f172a",
  inkMuted: "#475569",
  inkFaint: "#94a3b8",
  paper: "#f8fafc",
  paperRaised: "#ffffff",
  line: "rgba(15, 23, 42, 0.12)",
  success: "#059669",
  warning: "#d97706",
  danger: "#dc2626",
  gateBg: "#0f172a",
  gateFg: "#f8fafc",
} as const;

export const space = {
  1: 4,
  2: 8,
  3: 12,
  4: 16,
  5: 20,
  6: 24,
  8: 32,
  10: 40,
  12: 48,
} as const;

export const radius = {
  sm: 8,
  md: 12,
  lg: 16,
  xl: 24,
  full: 9999,
} as const;

export const type = {
  family: '"Plus Jakarta Sans", "Segoe UI", sans-serif',
  size: {
    xs: 12,
    sm: 14,
    md: 16,
    lg: 18,
    xl: 22,
    "2xl": 28,
    "3xl": 34,
  },
  weight: {
    regular: 400,
    medium: 500,
    semibold: 600,
    bold: 700,
  },
} as const;

export const motion = {
  fast: 150,
  base: 200,
  slow: 250,
} as const;

export const tap = {
  min: 44,
} as const;

export const tokens = { color, space, radius, type, motion, tap } as const;
export type Tokens = typeof tokens;
