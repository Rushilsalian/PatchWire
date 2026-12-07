#!/usr/bin/env bash
set -euo pipefail

# Push Patchwire SQL migrations to a hosted Supabase dev/test database (Docker-free).
# Prerequisites: Node.js 24+/npx installed and SUPABASE_DB_URL or TEST_DATABASE_URL set.

if ! command -v npx >/dev/null 2>&1; then
  echo "Error: 'npx' not found in PATH. Install Node.js 24+ first." >&2
  exit 1
fi

DB_URL="${SUPABASE_DB_URL:-${TEST_DATABASE_URL:-}}"
if [ -z "$DB_URL" ]; then
  echo "Error: Set SUPABASE_DB_URL or TEST_DATABASE_URL to your hosted Supabase Postgres connection string." >&2
  exit 1
fi

echo "Pushing Supabase migrations to remote Postgres (Docker-free)..."
npx supabase db push --remote "$DB_URL" --yes

echo ""
echo "Migrations applied. To run live RLS/RPC tests: TEST_DATABASE_URL=... npm run test:db"
