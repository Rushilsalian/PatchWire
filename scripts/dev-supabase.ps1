#Requires -Version 5.1
Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

# Push Patchwire SQL migrations to a hosted Supabase dev/test database on Windows (Docker-free).
# Prerequisites: Node.js 24+/npx installed and SUPABASE_DB_URL or TEST_DATABASE_URL set.

if (-not (Get-Command npx -ErrorAction SilentlyContinue)) {
    Write-Error "Error: 'npx' not found in PATH. Install Node.js 24+ first."
    exit 1
}

$dbUrl = if ($env:SUPABASE_DB_URL) { $env:SUPABASE_DB_URL } elseif ($env:TEST_DATABASE_URL) { $env:TEST_DATABASE_URL } else { '' }
if ([string]::IsNullOrWhiteSpace($dbUrl)) {
    Write-Error "Error: Set SUPABASE_DB_URL or TEST_DATABASE_URL to your hosted Supabase Postgres connection string."
    exit 1
}

Write-Host "Pushing Supabase migrations to remote Postgres (Docker-free)..."
& npx supabase db push --remote $dbUrl --yes
if ($LASTEXITCODE -ne 0) {
    Write-Error "Error: 'npx supabase db push' failed with exit code $LASTEXITCODE."
    exit $LASTEXITCODE
}

Write-Host ""
Write-Host "Migrations applied. Run live RLS/RPC tests with: npm run test:db"
