# Run `xa doctor --json` and fail (exit 1) unless every required tool is ok.
[CmdletBinding()]
param()

$ErrorActionPreference = 'Stop'
$root = Split-Path -Parent $PSScriptRoot
Push-Location $root
try {
    $raw = & uv run xa doctor --json
    $code = $LASTEXITCODE
    $text = ($raw | Out-String).Trim()
    $report = $null
    try { $report = $text | ConvertFrom-Json } catch { $report = $null }
    if ($null -eq $report) {
        Write-Host 'xa doctor did not return JSON:' -ForegroundColor Red
        Write-Host $text
        exit 1
    }
    foreach ($tool in $report.tools) {
        $flag = if ($tool.status -eq 'ok') { 'ok  ' } else { 'FAIL' }
        $color = if ($tool.status -eq 'ok') { 'Green' } else { if ($tool.required) { 'Red' } else { 'Yellow' } }
        Write-Host ("{0} {1,-14} {2,-8} {3}" -f $flag, $tool.name, $tool.status, ($tool.version | Out-String).Trim()) -ForegroundColor $color
    }
    Write-Host ''
    foreach ($feature in $report.features.PSObject.Properties) {
        $state = if ($feature.Value) { 'on ' } else { 'off' }
        Write-Host ("feature {0,-19} {1}" -f $feature.Name, $state)
    }
    if (-not $report.ok) {
        Write-Host ''
        Write-Host 'required tools missing; see `xa doctor` for paths' -ForegroundColor Red
        exit 1
    }
    Write-Host ''
    Write-Host 'toolchain ok' -ForegroundColor Green
    exit $code
} finally {
    Pop-Location
}
