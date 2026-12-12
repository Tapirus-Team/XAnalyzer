<#
.SYNOPSIS
  Merge the XAnalyzer MCP server into the omp mcp.json.

.DESCRIPTION
  Reads $HOME\.omp\agent\mcp.json (creating {"mcpServers":{}} if missing),
  backs it up as mcp.json.bak-<timestamp>, then sets mcpServers.xanalyzer.
  Other servers are preserved. -DryRun prints the resulting entry without writing.

.EXAMPLE
  powershell -ExecutionPolicy Bypass -File scripts/install_mcp.ps1 -DryRun
#>
[CmdletBinding()]
param(
    [switch]$DryRun,
    [string]$McpJson = (Join-Path $HOME ".omp\agent\mcp.json")
)

$ErrorActionPreference = "Stop"
$Repo = Split-Path -Parent $PSScriptRoot
$Python = Join-Path $Repo ".venv\Scripts\python.exe"
if (-not (Test-Path $Python)) {
    Write-Error ".venv python not found: $Python (run scripts\bootstrap.ps1 first)"
    exit 1
}

$entry = [pscustomobject][ordered]@{
    type    = "stdio"
    command = $Python
    args    = @("-m", "xanalyzer.mcp_server")
    env     = [pscustomobject][ordered]@{ XA_HOME = $Repo }
    timeout = 600000
}

if (Test-Path $McpJson) {
    $config = Get-Content -Raw $McpJson | ConvertFrom-Json
} else {
    $config = [pscustomobject][ordered]@{ mcpServers = [pscustomobject][ordered]@{} }
}
if (-not $config.PSObject.Properties["mcpServers"]) {
    $config | Add-Member -NotePropertyName mcpServers -NotePropertyValue ([pscustomobject][ordered]@{})
}

$others = @($config.mcpServers.PSObject.Properties | ForEach-Object { $_.Name })
$config.mcpServers | Add-Member -NotePropertyName xanalyzer -NotePropertyValue $entry -Force

Write-Output "repo   : $Repo"
Write-Output "mcp    : $McpJson"
Write-Output "entry  :"
Write-Output ($entry | ConvertTo-Json -Depth 6)
if ($others.Count -gt 0) {
    Write-Output "other servers kept: $($others -join ', ')"
    if ($others -contains "fast-decomp" -or $others -contains "rust_ASC") {
        Write-Output "note   : standalone fast-decomp/rust_ASC servers are redundant; xanalyzer proxies them"
    }
}

$merged = $config | ConvertTo-Json -Depth 10
if ($DryRun) {
    Write-Output "dry-run: would write"
    Write-Output $merged
    exit 0
}

$dir = Split-Path -Parent $McpJson
if (-not (Test-Path $dir)) { New-Item -ItemType Directory -Path $dir -Force | Out-Null }
if (Test-Path $McpJson) {
    $stamp = Get-Date -Format "yyyyMMdd-HHmmss"
    $backup = "$McpJson.bak-$stamp"
    Copy-Item $McpJson $backup
    Write-Output "backup : $backup"
}
# Set-Content -Encoding UTF8 writes a BOM on Windows PowerShell 5.1, which breaks
# utf-8 JSON readers; write plain UTF-8 instead.
[System.IO.File]::WriteAllText($McpJson, $merged, (New-Object System.Text.UTF8Encoding($false)))
Write-Output "written: $McpJson"
