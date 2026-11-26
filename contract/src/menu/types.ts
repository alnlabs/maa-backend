import type { LabelKey } from "../labels/keys";

/** Lucide icon names referenced by the menu. Clients map these to components. */
export const MENU_ICON_NAMES = [
  "home",
  "users",
  "clipboard-list",
  "bell",
  "indian-rupee",
  "settings-2",
  "building-2",
  "shield",
  "briefcase",
  "database",
  "type",
] as const;

export type MenuIconName = (typeof MENU_ICON_NAMES)[number];

export const FEATURE_KEYS = [
  "home",
  "visitors",
  "gate",
  "requests",
  "notices",
  "dues",
  "onboarding",
] as const;

export type FeatureKey = (typeof FEATURE_KEYS)[number];

export type AccessLevel = "view" | "manage";
export type MenuSection = "home" | "manage" | "desk";
export type MenuPlatform = "web" | "mobile";
export type ShellKind = "resident" | "gate" | "work" | "platform" | "none";

export type BadgeKey =
  | "pending_joins"
  | "open_requests"
  | "unread_notices"
  | "unpaid_dues"
  | "waiting_visitors";

export type MenuItem = {
  key: string;
  labelKey: LabelKey;
  icon: MenuIconName;
  route: string;
  /** Path prefix this item (and its children) covers for route guards. */
  match?: string;
  section: MenuSection;
  feature: FeatureKey;
  minLevel: AccessLevel;
  badge?: BadgeKey;
  platforms: MenuPlatform[];
  order: number;
  /**
   * Primary shell visibility.
   * - true / undefined: all platforms
   * - false: routable only (not in shell)
   * - "desktop": sidebar only (phones keep the Manage hub)
   * - "mobile": compact shell only (desktop lists Admin children instead)
   */
  showInShell?: boolean | "desktop" | "mobile";
};
