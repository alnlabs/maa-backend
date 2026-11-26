import { z } from "zod";

export const AppRoleSchema = z.enum([
  "owner",
  "family",
  "tenant",
  "admin",
  "security",
  "staff",
  "committee",
]);

export const AccessLevelSchema = z.enum(["none", "view", "manage"]);

export const TenantStateSchema = z.enum([
  "draft",
  "trial",
  "active",
  "past_due",
  "suspended",
  "cancelled",
  "pending_deletion",
  "deleted",
]);

export const MembershipSchema = z.object({
  membership_id: z.string().uuid(),
  tenant_id: z.string().uuid(),
  tenant_name: z.string(),
  tenant_slug: z.string(),
  tenant_state: TenantStateSchema,
  flat_id: z.string().uuid().nullable(),
  flat_number: z.string().nullable(),
  status: z.string(),
  roles: z.array(AppRoleSchema),
});

export const SocietyProfileSchema = z.object({
  name: z.string().nullable().optional(),
  address: z.string().nullable().optional(),
  phone: z.string().nullable().optional(),
  email: z.string().nullable().optional(),
  preset: z.string().nullable().optional(),
});

export const MyContextSchema = z.object({
  user: z.object({
    id: z.string().uuid(),
    name: z.string().nullable().optional(),
    phone: z.string().nullable().optional(),
    avatar_url: z.string().nullable().optional(),
  }),
  memberships: z.array(MembershipSchema),
  active_tenant_id: z.string().uuid().nullable(),
  tenant: z
    .object({
      id: z.string().uuid(),
      name: z.string(),
      slug: z.string(),
      state: TenantStateSchema,
      plan_id: z.string().uuid().nullable().optional(),
      settings: z.record(z.unknown()).optional(),
      profile: SocietyProfileSchema.nullable().optional(),
    })
    .nullable(),
  features: z.record(z.boolean()),
  permissions: z.record(AccessLevelSchema.or(z.string())),
  labels: z.record(z.string()),
  labels_version: z.number(),
  is_platform_admin: z.boolean(),
  minimum_app_version: z.string(),
  support_access: z
    .object({
      id: z.string().uuid(),
      actor_id: z.string().uuid(),
      reason: z.string(),
      starts_at: z.string(),
      ends_at: z.string(),
    })
    .nullable()
    .optional(),
});

export type MyContext = z.infer<typeof MyContextSchema>;
export type AppRole = z.infer<typeof AppRoleSchema>;

/** UI hint only — server still enforces via can_use / RLS. */
export function canUseHint(
  context: Pick<MyContext, "features" | "permissions" | "is_platform_admin">,
  feature: string,
  action: "view" | "manage" = "view",
) {
  if (context.is_platform_admin) return true;
  if (!context.features[feature]) return false;
  const level = context.permissions[feature];
  if (!level || level === "none") return false;
  if (action === "manage") return level === "manage";
  return level === "view" || level === "manage";
}
