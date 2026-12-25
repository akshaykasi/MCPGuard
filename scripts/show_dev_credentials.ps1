#Requires -Version 5.1
<#
.SYNOPSIS
    Print the local development login and MCP client credentials from .env.

.DESCRIPTION
    Convenience helper for the local developer only. It reads .env and never
    writes credentials to disk or logs. Do not use in production.
#>
$ErrorActionPreference = "Stop"
$root = Split-Path -Parent $PSScriptRoot
$envFile = Join-Path $root ".env"
if (-not (Test-Path $envFile)) {
    Write-Error ".env not found. Run scripts/generate_env.ps1 first."
}
$values = @{}
Get-Content $envFile | ForEach-Object {
    if ($_ -match '^\s*([A-Za-z_][A-Za-z0-9_]*)\s*=\s*(.*)\s*$') {
        $values[$matches[1]] = $matches[2].Trim('"').Trim("'")
    }
}
Write-Host "Dashboard : http://localhost:3000/login" -ForegroundColor Cyan
Write-Host "API docs  : http://127.0.0.1:8000/docs" -ForegroundColor Cyan
Write-Host "MCP URL   : http://127.0.0.1:8000/mcp/gateway" -ForegroundColor Cyan
Write-Host "Email     : $($values['ADMIN_EMAIL'])"
Write-Host "Password  : $($values['ADMIN_PASSWORD'])"
Write-Host "MCP key   : $($values['DEMO_CLIENT_KEY'])"
