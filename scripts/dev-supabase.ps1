#Requires -Version 5.1
Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

# Apply pending Patchwire SQL migrations to a hosted Supabase project on Windows (Docker-free, shared-DB safe).
# Prerequisites: Node.js 24+/npx installed and SUPABASE_PROJECT_REF, SUPABASE_DB_URL, or TEST_DATABASE_URL set.

if (-not (Get-Command node -ErrorAction SilentlyContinue)) {
    Write-Error "Error: 'node' not found in PATH. Install Node.js 24+ first."
    exit 1
}

$remoteTarget = if ($env:SUPABASE_DB_URL) { $env:SUPABASE_DB_URL } elseif ($env:TEST_DATABASE_URL) { $env:TEST_DATABASE_URL } elseif ($env:SUPABASE_PROJECT_REF) { $env:SUPABASE_PROJECT_REF } else { '' }
if ([string]::IsNullOrWhiteSpace($remoteTarget)) {
    Write-Error "Error: Set SUPABASE_PROJECT_REF (e.g. whegskwiqjcllpwkfiro), SUPABASE_DB_URL, or TEST_DATABASE_URL."
    exit 1
}

Write-Host "Applying pending Patchwire migrations to remote target (Docker-free)..."
& node scripts/apply-migrations.mjs $remoteTarget
if ($LASTEXITCODE -ne 0) {
    Write-Error "Error: 'node scripts/apply-migrations.mjs' failed with exit code $LASTEXITCODE."
    exit $LASTEXITCODE
}
