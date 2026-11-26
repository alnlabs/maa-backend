# Environments: staging (demo) and live

We use **two separate Supabase projects / accounts**. Never share keys between them.

| Env | Purpose | Supabase project | Seed data |
|-----|---------|------------------|-----------|
| **staging** | Demo, QA, pilot rehearsals | Staging account (demo) | Yes — RV Uddiipta + Green Meadows |
| **live** | Real societies / production | Live account | No demo seed; real onboarding only |

Local Docker (`supabase start`) is a third sandbox for developers. It is not staging or live.

---

## Rules

1. **Migrations go to staging first**, then to live after isolation / smoke tests pass.
2. **Live never runs `seed/demo.sql`.** Staging may.
3. Web and mobile build with one env at a time (`STAGING` or `LIVE`). No mixing URLs and service keys.
4. Platform console requires **TOTP MFA** (Supabase Auth → Multi-Factor → Enable TOTP) on staging and live. Console RPCs reject sessions that are not `aal2`. Claim platform owner once, then enroll MFA before using tenants/lifecycle.
5. CI against staging (or ephemeral local). Production deploys are tagged and intentional.

---

## Linking the CLI

Create two remote projects in the Supabase dashboard (one under the staging account, one under live). Then:

```bash
# From platform-backend/

# Staging (demo)
supabase link --project-ref <STAGING_PROJECT_REF>
# store ref in .supabase-staging (see scripts)

# Live
supabase link --project-ref <LIVE_PROJECT_REF>
```

Use the helper scripts so you never push to the wrong project by accident:

```bash
npm run db:push:staging   # migrations → staging
npm run db:push:live      # migrations → live (requires CONFIRM=YES)
npm run db:seed:staging   # demo seed → staging only
```

---

## Client env vars

### Staging

```
NEXT_PUBLIC_APP_ENV=staging
NEXT_PUBLIC_SUPABASE_URL=https://<staging-ref>.supabase.co
NEXT_PUBLIC_SUPABASE_ANON_KEY=<staging-anon-key>
EXPO_PUBLIC_APP_ENV=staging
EXPO_PUBLIC_SUPABASE_URL=https://<staging-ref>.supabase.co
EXPO_PUBLIC_SUPABASE_ANON_KEY=<staging-anon-key>
```

### Live

```
NEXT_PUBLIC_APP_ENV=live
NEXT_PUBLIC_SUPABASE_URL=https://<live-ref>.supabase.co
NEXT_PUBLIC_SUPABASE_ANON_KEY=<live-anon-key>
EXPO_PUBLIC_APP_ENV=live
EXPO_PUBLIC_SUPABASE_URL=https://<live-ref>.supabase.co
EXPO_PUBLIC_SUPABASE_ANON_KEY=<live-anon-key>
```

Service role keys stay in CI / server only — never in mobile or public web bundles.

---

## Project refs file (local, gitignored)

Copy `env/projects.example` → `env/projects.local` and fill in:

```
STAGING_PROJECT_REF=xxxxxxxx
LIVE_PROJECT_REF=yyyyyyyy
```

Also keep full keys in gitignored files:

- `env/staging.local`
- `env/live.local`

Never commit secret keys. Prefer dashboard **Publishable** key for clients and **Secret** key for server-only.
