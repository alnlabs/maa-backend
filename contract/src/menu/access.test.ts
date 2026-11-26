import assert from "node:assert/strict";
import { describe, it } from "node:test";
import type { MyContext } from "../schemas/context";
import {
  canAccessPath,
  menuItemForPath,
  resolveShell,
  visibleMenuKeys,
} from "./access";

function ctx(
  partial: Partial<MyContext> & {
    roles?: MyContext["memberships"][number]["roles"];
    features?: Record<string, boolean>;
    permissions?: Record<string, string>;
  },
): MyContext {
  const tenantId = "11111111-1111-1111-1111-111111111111";
  const roles = partial.roles || ["owner"];
  return {
    user: { id: "22222222-2222-2222-2222-222222222222" },
    memberships: [
      {
        membership_id: "33333333-3333-3333-3333-333333333333",
        tenant_id: tenantId,
        tenant_name: "Demo",
        tenant_slug: "demo",
        tenant_state: "active",
        flat_id: null,
        flat_number: null,
        status: "active",
        roles,
      },
    ],
    active_tenant_id: tenantId,
    tenant: {
      id: tenantId,
      name: "Demo",
      slug: "demo",
      state: "active",
    },
    features: partial.features || {
      home: true,
      visitors: true,
      gate: true,
      requests: true,
      notices: true,
      dues: true,
      onboarding: true,
    },
    permissions: partial.permissions || {
      home: "view",
      visitors: "manage",
      requests: "manage",
      notices: "view",
      dues: "view",
    },
    labels: {},
    labels_version: 1,
    is_platform_admin: Boolean(partial.is_platform_admin),
    minimum_app_version: "1.0.0",
  };
}

describe("resolveShell", () => {
  it("opens resident shell for owners and admins", () => {
    assert.equal(resolveShell(ctx({ roles: ["owner"] })), "resident");
    assert.equal(resolveShell(ctx({ roles: ["admin", "owner"] })), "resident");
  });

  it("opens gate for security-only", () => {
    assert.equal(resolveShell(ctx({ roles: ["security"] })), "gate");
  });

  it("opens work for staff-only", () => {
    assert.equal(resolveShell(ctx({ roles: ["staff"] })), "work");
  });

  it("opens resident shell for committee-only", () => {
    assert.equal(resolveShell(ctx({ roles: ["committee"] })), "resident");
  });
});

describe("visibleMenuKeys", () => {
  it("owner web and mobile include dues", () => {
    assert.deepEqual(visibleMenuKeys(ctx({ roles: ["owner"] }), "web"), [
      "home",
      "visitors",
      "requests",
      "notices",
      "dues",
    ]);
    assert.deepEqual(visibleMenuKeys(ctx({ roles: ["owner"] }), "mobile"), [
      "home",
      "visitors",
      "requests",
      "notices",
      "dues",
    ]);
  });

  it("admin web lists Admin children without Manage hub", () => {
    assert.deepEqual(
      visibleMenuKeys(
        ctx({
          roles: ["admin"],
          permissions: {
            home: "manage",
            visitors: "manage",
            requests: "manage",
            notices: "manage",
            dues: "manage",
            onboarding: "manage",
            gate: "manage",
          },
        }),
        "web",
      ),
      [
        "home",
        "visitors",
        "requests",
        "notices",
        "dues",
        "manage_people",
        "manage_flats",
        "manage_dues",
        "manage_guards",
        "manage_settings",
        "manage_wordings",
        "manage_data",
      ],
    );
  });

  it("admin mobile keeps Manage hub only", () => {
    assert.deepEqual(
      visibleMenuKeys(
        ctx({
          roles: ["admin"],
          permissions: {
            home: "manage",
            visitors: "manage",
            requests: "manage",
            notices: "manage",
            dues: "manage",
            onboarding: "manage",
            gate: "manage",
          },
        }),
        "mobile",
      ),
      ["home", "visitors", "requests", "notices", "dues", "manage"],
    );
  });

  it("security sees only gate", () => {
    assert.deepEqual(
      visibleMenuKeys(
        ctx({
          roles: ["security"],
          permissions: { gate: "manage", visitors: "view" },
        }),
        "web",
      ),
      ["gate"],
    );
  });

  it("staff sees only work", () => {
    assert.deepEqual(
      visibleMenuKeys(
        ctx({
          roles: ["staff"],
          permissions: { requests: "manage" },
        }),
        "web",
      ),
      ["work"],
    );
  });

  it("hides visitors when feature is off", () => {
    assert.deepEqual(
      visibleMenuKeys(
        ctx({
          roles: ["owner"],
          features: {
            home: true,
            visitors: false,
            requests: true,
            notices: true,
            dues: true,
          },
        }),
        "web",
      ),
      ["home", "requests", "notices", "dues"],
    );
  });
});

describe("route guards", () => {
  it("matches longest path", () => {
    assert.equal(menuItemForPath("/admin/flats")?.key, "manage_flats");
    assert.equal(menuItemForPath("/admin/settings")?.key, "manage_settings");
    assert.equal(menuItemForPath("/admin/people")?.key, "manage_people");
    assert.equal(menuItemForPath("/admin")?.key, "manage");
  });

  it("blocks manage for residents", () => {
    assert.equal(canAccessPath(ctx({ roles: ["owner"] }), "/admin"), false);
    assert.equal(canAccessPath(ctx({ roles: ["owner"] }), "/admin/flats"), false);
    assert.equal(canAccessPath(ctx({ roles: ["owner"] }), "/admin/people"), false);
  });

  it("allows manage for admin", () => {
    const admin = ctx({
      roles: ["admin"],
      permissions: { onboarding: "manage", home: "manage" },
    });
    assert.equal(canAccessPath(admin, "/admin"), true);
    assert.equal(canAccessPath(admin, "/admin/flats"), true);
    assert.equal(canAccessPath(admin, "/admin/settings"), true);
    assert.equal(canAccessPath(admin, "/admin/people"), true);
  });

  it("blocks gate for owners", () => {
    assert.equal(canAccessPath(ctx({ roles: ["owner"] }), "/gate"), false);
  });
});
