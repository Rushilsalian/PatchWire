#!/usr/bin/env bash
set -euo pipefail

# Start local Supabase stack for Patchwire development.
# Prerequisites: Docker daemon running and Node.js/npx installed.

if ! command -v docker >/dev/null 2>&1; then
  echo "Error: 'docker' CLI not found in PATH. Install Docker Desktop or Docker Engine first." >&2
  exit 1
fi

if ! docker info >/dev/null 2>&1; then
  echo "Error: Docker daemon is not running. Start Docker and re-run this script." >&2
  exit 1
fi

if ! command -v npx >/dev/null 2>&1; then
  echo "Error: 'npx' not found in PATH. Install Node.js 24+ first." >&2
  exit 1
fi

echo "Starting local Supabase services..."
npx supabase start

echo ""
echo "Checking local Supabase status..."
npx supabase status

echo ""
echo "Local Supabase is ready. Copy local URL/keys into .env if needed (run 'npx supabase stop' to shut down)."
