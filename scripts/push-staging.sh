#!/usr/bin/env bash
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
cd "$ROOT"

if [[ -f env/projects.local ]]; then
  # shellcheck disable=SC1091
  source env/projects.local
fi

REF="${STAGING_PROJECT_REF:-}"
if [[ -z "$REF" ]]; then
  echo "Set STAGING_PROJECT_REF in env/projects.local (see env/projects.example)"
  exit 1
fi

echo "Linking + pushing migrations to STAGING ($REF)…"
supabase link --project-ref "$REF"
supabase db push --yes
echo "OK: staging updated"
