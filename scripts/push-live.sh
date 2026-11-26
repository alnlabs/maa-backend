#!/usr/bin/env bash
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
cd "$ROOT"

if [[ "${CONFIRM:-}" != "YES" ]]; then
  echo "Refuse to push to LIVE without CONFIRM=YES"
  echo "Example: CONFIRM=YES npm run db:push:live"
  exit 1
fi

if [[ -f env/projects.local ]]; then
  # shellcheck disable=SC1091
  source env/projects.local
fi

REF="${LIVE_PROJECT_REF:-}"
if [[ -z "$REF" ]]; then
  echo "Set LIVE_PROJECT_REF in env/projects.local (see env/projects.example)"
  exit 1
fi

echo "Linking + pushing migrations to LIVE ($REF)…"
supabase link --project-ref "$REF"
supabase db push
echo "OK: live updated (no demo seed applied)"
