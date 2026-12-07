#!/usr/bin/env bash
set -euo pipefail

# Apply pending Patchwire SQL migrations to a hosted Supabase project (Docker-free, shared-DB safe).
# Prerequisites: Node.js 24+/npx installed and SUPABASE_PROJECT_REF, SUPABASE_DB_URL, or TEST_DATABASE_URL set.

if ! command -v npx >/dev/null 2>&1; then
  echo "Error: 'npx' not found in PATH. Install Node.js 24+ first." >&2
  exit 1
fi

REMOTE_TARGET="${SUPABASE_DB_URL:-${TEST_DATABASE_URL:-${SUPABASE_PROJECT_REF:-}}}"
if [ -z "$REMOTE_TARGET" ]; then
  echo "Error: Set SUPABASE_PROJECT_REF (e.g. whegskwiqjcllpwkfiro), SUPABASE_DB_URL, or TEST_DATABASE_URL." >&2
  exit 1
fi

echo "Applying pending Patchwire migrations to $REMOTE_TARGET (Docker-free)..."
node scripts/apply-migrations.mjs "$REMOTE_TARGET"
