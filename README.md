# platform-backend

Tenant-first Supabase backend for the Society SaaS MVP.

- Migrations, RLS, RPCs (`can_use`, `get_my_context_v1`)
- Demo seed (staging only)
- Cross-tenant isolation tests
- Shared `@society/contract` (tokens, label keys, zod context schema)

## Environments

Two remote Supabase accounts/projects:

| Env | Use |
|-----|-----|
| **staging** (demo) | QA, demos, seed data OK |
| **live** | Production societies — migrations only, never demo seed |

Details: [docs/ENVIRONMENTS.md](docs/ENVIRONMENTS.md)

```bash
cp env/projects.example env/projects.local
# fill STAGING_PROJECT_REF and LIVE_PROJECT_REF

npm run db:push:staging
npm run db:seed:staging
CONFIRM=YES npm run db:push:live
```

## Local

```bash
npm run db:start
npm run db:reset          # migrations + seed/demo.sql
npm run db:test:isolation
```

Old single-society apps (`rv-uddipta-portal`, `rv-uddipta-mobile`) are legacy and not linked here.
