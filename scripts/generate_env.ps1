#Requires -Version 5.1
<#
.SYNOPSIS
    Generate a local .env for MCPGuard with strong random secrets.

.DESCRIPTION
    Creates a git-ignored .env in the repository root. Existing files are not
    overwritten unless -Force is supplied. Generated credentials are printed once
    to the console; they are never committed by this project.

.EXAMPLE
    powershell -ExecutionPolicy Bypass -File scripts\generate_env.ps1
#>
param(
    [switch]$Force,
    [string]$AdminEmail = "admin@mcpguard.dev"
)

$ErrorActionPreference = "Stop"
$root = Split-Path -Parent $PSScriptRoot
$target = Join-Path $root ".env"

if ((Test-Path $target) -and -not $Force) {
    Write-Host "Refusing to overwrite existing .env. Use -Force to regenerate." -ForegroundColor Yellow
    exit 1
}

Add-Type -AssemblyName System.Security
function New-RandomSecret([int]$bytes) {
    $buffer = New-Object byte[] $bytes
    $rng = [System.Security.Cryptography.RandomNumberGenerator]::Create()
    try { $rng.GetBytes($buffer) } finally { $rng.Dispose() }
    return [Convert]::ToBase64String($buffer).TrimEnd('=').Replace('+', 'A').Replace('/', 'B')
}

$jwtSecret = New-RandomSecret 48
$adminPassword = "Mg-" + (New-RandomSecret 24)
$demoKey = "mcp_" + (New-RandomSecret 36)
$timestamp = Get-Date -Format "yyyy-MM-ddTHH:mm:ssK"

$content = @"
# Generated locally by scripts/generate_env.ps1 on $timestamp.
# This file is git-ignored. Rotate every credential before deployment.
ENVIRONMENT=development
DEBUG=false

DATABASE_URL=sqlite+aiosqlite:///./mcpguard.db
AUTO_BOOTSTRAP=true

JWT_SECRET=$jwtSecret
ACCESS_TOKEN_MINUTES=480
WS_TICKET_SECONDS=60

ADMIN_EMAIL=$AdminEmail
ADMIN_PASSWORD=$adminPassword

DEMO_CLIENT_KEY=$demoKey
DEMO_CLIENT_NAME=Local Demo Client

ALLOWED_SERVER_ROOT=./mcp_servers
ALLOWED_HTTP_SERVER_HOSTS=

UPSTREAM_TIMEOUT_SECONDS=20
MAX_TOOL_ARGUMENTS_BYTES=64000
MAX_INSPECTED_RESPONSE_BYTES=256000

CORS_ORIGINS=http://localhost:3000,http://127.0.0.1:3000
LOG_LEVEL=INFO
LOG_RETENTION_DAYS=30
RATE_LIMIT_PER_MINUTE=30
BLOCKED_BURST_THRESHOLD=5
FAILED_AUTH_THRESHOLD=10
"@

[System.IO.File]::WriteAllText($target, $content, (New-Object System.Text.UTF8Encoding($false)))

Write-Host ""
Write-Host "Created $target" -ForegroundColor Green
Write-Host ""
Write-Host "Administrator : $AdminEmail"
Write-Host "Password      : $adminPassword"
Write-Host "MCP API key   : $demoKey"
Write-Host ""
Write-Host "Store these in a password manager. They are shown only once." -ForegroundColor Yellow
