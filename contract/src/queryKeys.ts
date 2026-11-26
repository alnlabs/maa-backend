/** Query keys always start with tenant + user (plan §22). */

export function qk(
  tenantId: string | null | undefined,
  userId: string | null | undefined,
  resource: string,
  params?: Record<string, unknown> | string | number | null,
) {
  return [tenantId ?? "none", userId ?? "none", resource, params ?? null] as const;
}

export const QueryResources = {
  context: "context",
  flats: "flats",
  invites: "invites",
  visitors: "visitors",
  requests: "requests",
  notices: "notices",
  dues: "dues",
  checklist: "checklist",
} as const;
