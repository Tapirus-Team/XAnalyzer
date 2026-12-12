# One-shot setup: venv, editable install, 3rdparty builds, doctor check.
[CmdletBinding()]
param(
    [switch]$SkipTools,
    [switch]$Strict
)

$ErrorActionPreference = 'Stop'
$root = Split-Path -Parent $PSScriptRoot
Push-Location $root
try {
    $py = Join-Path $root '.venv/Scripts/python.exe'
    if (-not (Test-Path $py)) {
        Write-Host '==> creating .venv (python 3.12)' -ForegroundColor Cyan
        & uv venv --python 3.12 .venv
        if ($LASTEXITCODE -ne 0) { throw 'uv venv failed' }
    }
    Write-Host '==> installing package (editable, dev extras)' -ForegroundColor Cyan
    & uv pip install --python $py -e '.[dev]'
    if ($LASTEXITCODE -ne 0) { throw 'uv pip install -e . failed' }

    if (-not $SkipTools) {
        $args = @()
        if ($Strict) { $args += '-Strict' }
        & (Join-Path $PSScriptRoot 'build_tools.ps1') @args
        if ($LASTEXITCODE -ne 0) { throw 'build_tools.ps1 failed' }
    } else {
        Write-Host '==> skipping tool builds (-SkipTools)' -ForegroundColor DarkGray
    }

    Write-Host '==> xa doctor' -ForegroundColor Cyan
    & (Join-Path $PSScriptRoot 'check_env.ps1')
    if ($LASTEXITCODE -ne 0) { throw 'check_env.ps1 failed' }

    Write-Host ''
    Write-Host 'bootstrap complete' -ForegroundColor Green
    exit 0
} catch {
    Write-Error "bootstrap failed: $($_.Exception.Message)"
    exit 1
} finally {
    Pop-Location
}
