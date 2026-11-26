#!/usr/bin/env bash
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
cd "$ROOT"

if ! command -v supabase >/dev/null; then
  echo "supabase CLI required"
  exit 1
fi

# Prefer local supabase db URL
DB_URL="${DATABASE_URL:-}"
if [[ -z "$DB_URL" ]]; then
  DB_URL="$(supabase status -o env 2>/dev/null | sed -n 's/^DB_URL=//p' | tr -d '"' || true)"
fi

if [[ -z "$DB_URL" ]]; then
  echo "No DATABASE_URL. Start local stack with: npm run db:start && npm run db:reset"
  exit 1
fi

echo "Running seed (idempotent extras)…"
psql "$DB_URL" -v ON_ERROR_STOP=1 -f supabase/seed/demo.sql

echo "Running isolation tests…"
psql "$DB_URL" -v ON_ERROR_STOP=1 -f supabase/tests/isolation.sql

echo "OK: isolation tests passed"
