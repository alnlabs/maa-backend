import { canUseHint, type AppRole, type MyContext } from "../schemas/context";
import { MENU_REGISTRY } from "./registry";
import type {
  AccessLevel,
  FeatureKey,
  MenuItem,
  MenuPlatform,
  MenuSection,
  ShellKind,
} from "./types";

const RESIDENT_ROLES: AppRole[] = ["owner", "family", "tenant", "admin", "committee"];

export function heldRoles(context: Pick<MyContext, "memberships" | "active_tenant_id">): AppRole[] {
  const activeId = context.active_tenant_id;
  const memberships = activeId
    ? context.memberships.filter((m) => m.tenant_id === activeId)
    : context.memberships;
  const roles = new Set<AppRole>();
  for (const m of memberships) {
    for (const role of m.roles) roles.add(role);
  }
  // Manage follows held admin across memberships (section 6).
  for (const m of context.memberships) {
    if (m.roles.includes("admin")) roles.add("admin");
  }
  return [...roles];
}

/** Which shell this person should open. Desk roles alone never get the resident menu. */
export function resolveShell(
  context: Pick<MyContext, "memberships" | "active_tenant_id" | "is_platform_admin">,
): ShellKind {
  if (context.is_platform_admin && context.memberships.length === 0) return "platform";

  const roles = heldRoles(context);
  if (roles.length === 0) return "none";

  const hasResident = roles.some((r) => RESIDENT_ROLES.includes(r));
  const hasSecurity = roles.includes("security");
  const hasStaff = roles.includes("staff");

  if (hasResident) return "resident";
  if (hasSecurity) return "gate";
  if (hasStaff) return "work";
  return "none";
}

function itemVisible(
  context: Pick<MyContext, "features" | "permissions" | "is_platform_admin">,
  item: MenuItem,
  platform: MenuPlatform,
): boolean {
  if (!item.platforms.includes(platform)) return false;
  if (item.showInShell === false) return false;
  if (item.showInShell === "desktop" && platform === "mobile") return false;
  if (item.showInShell === "mobile" && platform === "web") return false;
  return canUseHint(context, item.feature, item.minLevel);
}

/**
 * Primary shell nav for a platform. Empty groups are omitted by the caller.
 */
export function visibleMenuItems(
  context: Pick<
    MyContext,
    "features" | "permissions" | "is_platform_admin" | "memberships" | "active_tenant_id"
  >,
  platform: MenuPlatform,
  shell: ShellKind = resolveShell(context),
): MenuItem[] {
  const items = MENU_REGISTRY.filter((item) => itemVisible(context, item, platform));

  if (shell === "gate") {
    return items.filter((item) => item.section === "desk" && item.key === "gate");
  }
  if (shell === "work") {
    return items.filter((item) => item.section === "desk" && item.key === "work");
  }
  if (shell === "resident") {
    return items
      .filter((item) => item.section === "home" || item.section === "manage")
      .sort((a, b) => a.order - b.order);
  }
  return [];
}

export type MenuGroup = {
  section: MenuSection;
  /** Display label key for the group heading (manage → Admin). */
  labelKey: string;
  items: MenuItem[];
};

/** Grouped shell nav — home first, then Admin (manage) when present. */
export function visibleMenuGroups(
  context: Parameters<typeof visibleMenuItems>[0],
  platform: MenuPlatform,
  shell?: ShellKind,
): MenuGroup[] {
  const items = visibleMenuItems(context, platform, shell);
  const home = items.filter((item) => item.section === "home");
  const manage = items.filter((item) => item.section === "manage");
  const groups: MenuGroup[] = [];
  if (home.length) groups.push({ section: "home", labelKey: "nav_home_section", items: home });
  if (manage.length) groups.push({ section: "manage", labelKey: "nav_admin", items: manage });
  return groups;
}

/** Snapshot helper for CI — ordered keys only. */
export function visibleMenuKeys(
  context: Parameters<typeof visibleMenuItems>[0],
  platform: MenuPlatform,
  shell?: ShellKind,
): string[] {
  return visibleMenuItems(context, platform, shell).map((item) => item.key);
}

function normalizePath(pathname: string): string {
  if (!pathname) return "/";
  const bare = pathname.split("?")[0].split("#")[0];
  if (bare.length > 1 && bare.endsWith("/")) return bare.slice(0, -1);
  return bare || "/";
}

/** Longest registry match for a pathname. */
export function menuItemForPath(pathname: string): MenuItem | null {
  const path = normalizePath(pathname);
  let best: MenuItem | null = null;
  let bestLen = -1;
  for (const item of MENU_REGISTRY) {
    const match = item.match || item.route;
    if (path === match || path.startsWith(`${match}/`)) {
      if (match.length > bestLen) {
        best = item;
        bestLen = match.length;
      }
    }
  }
  return best;
}

export function canAccessPath(
  context: Pick<MyContext, "features" | "permissions" | "is_platform_admin">,
  pathname: string,
): boolean {
  const item = menuItemForPath(pathname);
  if (!item) return true; // unregistered public/app routes are not blocked here
  return canUseHint(context, item.feature, item.minLevel);
}

export function requiredAccessForPath(
  pathname: string,
): { feature: FeatureKey; minLevel: AccessLevel } | null {
  const item = menuItemForPath(pathname);
  if (!item) return null;
  return { feature: item.feature, minLevel: item.minLevel };
}
