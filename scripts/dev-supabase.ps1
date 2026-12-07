#Requires -Version 5.1
Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

# Start local Supabase stack for Patchwire development on Windows.
# Prerequisites: Docker Desktop running and Node.js/npx installed.

if (-not (Get-Command docker -ErrorAction SilentlyContinue)) {
    Write-Error "Error: 'docker' CLI not found in PATH. Install Docker Desktop first."
    exit 1
}

& docker info *> $null
if ($LASTEXITCODE -ne 0) {
    Write-Error "Error: Docker daemon is not running. Start Docker Desktop and re-run this script."
    exit 1
}

if (-not (Get-Command npx -ErrorAction SilentlyContinue)) {
    Write-Error "Error: 'npx' not found in PATH. Install Node.js 24+ first."
    exit 1
}

Write-Host "Starting local Supabase services..."
& npx supabase start
if ($LASTEXITCODE -ne 0) {
    Write-Error "Error: 'npx supabase start' failed with exit code $LASTEXITCODE."
    exit $LASTEXITCODE
}

Write-Host ""
Write-Host "Checking local Supabase status..."
& npx supabase status
if ($LASTEXITCODE -ne 0) {
    Write-Error "Error: 'npx supabase status' failed with exit code $LASTEXITCODE."
    exit $LASTEXITCODE
}

Write-Host ""
Write-Host "Local Supabase is ready. Copy local URL/keys into .env if needed (run 'npx supabase stop' to shut down)."
