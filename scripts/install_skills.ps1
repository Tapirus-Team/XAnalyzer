<#
.SYNOPSIS
  Install the xanalyzer-* skills into the omp skills directory.

.DESCRIPTION
  Copies only skills/xanalyzer* (the single entry skill, references included).
  Existing directories are an error unless -Force is given. -Check lists what is
  installed and parses frontmatter, plus legacy top-level xanalyzer-* skills that
  an install removes.

.PARAMETER Target
  Skills directory. Default: $HOME\.omp\agent\skills

.EXAMPLE
  powershell -ExecutionPolicy Bypass -File scripts/install_skills.ps1 -Check
#>
[CmdletBinding()]
param(
    [switch]$Check,
    [switch]$Force,
    [string]$Target = (Join-Path $HOME ".omp\agent\skills")
)

$ErrorActionPreference = "Stop"
$Repo = Split-Path -Parent $PSScriptRoot
$Source = Join-Path $Repo "skills"
$Skills = @(Get-ChildItem -Directory $Source | Where-Object { $_.Name -like "xanalyzer*" } | Sort-Object Name)

if ($Skills.Count -eq 0) {
    Write-Error "no xanalyzer-* skill directories under $Source"
    exit 1
}

function Get-SkillName([string]$Dir) {
    $file = Join-Path $Dir "SKILL.md"
    if (-not (Test-Path $file)) { return $null }
    $text = Get-Content -Raw $file
    if ($text -match '(?m)^name:\s*(\S+)\s*$') { return $Matches[1] }
    return $null
}

$missing = 0
$legacy = @()
if (Test-Path $Target) {
    $legacy = @(Get-ChildItem -Directory $Target | Where-Object { $_.Name -like "xanalyzer-*" } | Sort-Object Name)
}
if ($Check) {
    Write-Output "repo   : $Repo"
    Write-Output "target : $Target"
    foreach ($skill in $Skills) {
        $name = Get-SkillName $skill.FullName
        $dest = Join-Path $Target $skill.Name
        $installed = if (Test-Path (Join-Path $dest "SKILL.md")) { "installed" } else { "not-installed" }
        $flag = if ($name -eq $skill.Name) { "ok" } else { "BAD-FRONTMATTER"; $missing++ }
        Write-Output ("{0,-32} name={1,-32} {2,-14} {3}" -f $skill.Name, $name, $installed, $flag)
    }
    foreach ($stale in $legacy) {
        Write-Output ("{0,-32} legacy-installed (removed on install)" -f $stale.Name)
        $missing++
    }
    if ($missing -gt 0) { exit 1 }
    exit 0
}

if (-not (Test-Path $Target)) {
    New-Item -ItemType Directory -Path $Target -Force | Out-Null
}

# The old layout shipped 9 top-level xanalyzer-* skills. Their trigger words would
# keep firing next to the single entry skill, so an install removes them.
foreach ($stale in @(Get-ChildItem -Directory $Target | Where-Object { $_.Name -like "xanalyzer-*" })) {
    Remove-Item -Recurse -Force $stale.FullName
    Write-Output "removed legacy $($stale.Name)"
}

foreach ($skill in $Skills) {
    $name = Get-SkillName $skill.FullName
    if ($name -ne $skill.Name) {
        Write-Error "$($skill.Name): frontmatter name is '$name' (expected '$($skill.Name)')"
        exit 1
    }
    $dest = Join-Path $Target $skill.Name
    if ((Test-Path $dest) -and -not $Force) {
        Write-Error "$dest already exists; rerun with -Force to overwrite"
        exit 1
    }
    # Copy-Item -Recurse into an existing directory nests the skill inside itself,
    # so -Force has to clear the destination first.
    if (Test-Path $dest) { Remove-Item -Recurse -Force $dest }
    Copy-Item -Recurse -Force $skill.FullName $dest
    Write-Output "installed $($skill.Name) -> $dest"
}

Write-Output "done: $($Skills.Count) skill(s) in $Target"
