# Build the 3rdparty tools and copy them into bin/.
# Required: fast-decomp, xa-emu (+ yara-x in the venv). Optional tools warn and continue.
[CmdletBinding()]
param(
    [switch]$Strict,
    [switch]$Check,
    [switch]$Rebuild,
    [string[]]$Only = @()
)

$ErrorActionPreference = 'Stop'
$root = Split-Path -Parent $PSScriptRoot
$bin = Join-Path $root 'bin'
$optionalFailures = New-Object System.Collections.Generic.List[string]

function Write-Step([string]$text) { Write-Host "==> $text" -ForegroundColor Cyan }
function Write-Ok([string]$text) { Write-Host "    ok: $text" -ForegroundColor Green }
function Write-Skip([string]$text) { Write-Host "    skip: $text" -ForegroundColor DarkGray }

function Test-Selected([string]$name) {
    if ($Only.Count -eq 0) { return $true }
    return ($Only -contains $name)
}

function Invoke-Native([string]$exe, [string[]]$argv, [string]$workDir) {
    Push-Location $workDir
    try {
        & $exe @argv
        $code = $LASTEXITCODE
    } finally {
        Pop-Location
    }
    if ($code -ne 0) { throw "$exe $($argv -join ' ') exited $code" }
}

function Invoke-Step {
    param([string]$Name, [bool]$Required, [scriptblock]$Body)
    if (-not (Test-Selected $Name)) { Write-Skip "$Name (not selected)"; return }
    Write-Step $Name
    try {
        & $Body
        Write-Ok $Name
    } catch {
        Write-Warning "$Name failed: $($_.Exception.Message)"
        if ($Required) { throw }
        $script:optionalFailures += $Name
    }
}

function New-BinDir {
    if (-not (Test-Path $bin)) { New-Item -ItemType Directory -Path $bin | Out-Null }
}

function Build-FastDecomp {
    $dir = Join-Path $root '3rdparty/fast-decomp'
    Invoke-Native 'cargo' @('build', '--release', '-p', 'fd-cli') $dir
    Copy-Item (Join-Path $dir 'target/release/fast-decomp.exe') (Join-Path $bin 'fast-decomp.exe') -Force
    Write-Ok 'bin/fast-decomp.exe'
}

function Build-RustAsc {
    $dir = Join-Path $root '3rdparty/rust_ASC'
    Invoke-Native 'git' @('submodule', 'update', '--init', '--recursive') $dir
    Invoke-Native 'cargo' @('build', '--release') $dir
    Copy-Item (Join-Path $dir 'target/release/rust_ASC.exe') (Join-Path $bin 'rust_ASC.exe') -Force
    Write-Ok 'bin/rust_ASC.exe'
}

function Build-VmpUnpack {
    $dir = Join-Path $root '3rdparty/vmp-lazy-unpack'
    Invoke-Native 'cargo' @('build', '--release') $dir
    # .cargo/config.toml redirects the target dir to artifacts/
    $exe = Join-Path $dir 'artifacts/release/vmp-unpack.exe'
    if (-not (Test-Path $exe)) { $exe = Join-Path $dir 'target/release/vmp-unpack.exe' }
    if (-not (Test-Path $exe)) { throw "vmp-unpack.exe not found after build" }
    Copy-Item $exe (Join-Path $bin 'vmp-unpack.exe') -Force
    Write-Ok 'bin/vmp-unpack.exe'
}

function Build-XaEmu {
    $dir = Join-Path $root 'tools/xa-emu'
    $target = Join-Path $dir 'target/release/xa-emu.exe'
    Push-Location $dir
    try {
        & cargo build --release
        $code = $LASTEXITCODE
    } finally {
        Pop-Location
    }
    if ($code -ne 0) {
        Write-Warning 'xa-emu PE build failed; retrying --no-default-features (code-only)'
        Push-Location $dir
        try {
            & cargo build --release --no-default-features
            $code = $LASTEXITCODE
        } finally {
            Pop-Location
        }
        if ($code -ne 0) { throw 'xa-emu code-only build failed' }
        Write-Warning 'xa-emu is code-only: features.emu_pe will be false'
    }
    $tree = & cargo tree --manifest-path (Join-Path $dir 'Cargo.toml')
    $sources = @($tree | Select-String -SimpleMatch 'x86rc-emu v' | ForEach-Object {
            if ($_.Line -match 'x86rc-emu v[0-9][^ ]* \(([^)]+)\)') { $Matches[1] } else { 'crates.io/git' }
        } | Sort-Object -Unique)
    if ($sources.Count -gt 1) { throw "x86rc-emu resolved from multiple sources: $($sources -join ', ')" }
    if ($sources.Count -eq 1) { Write-Ok "x86rc-emu source: $($sources[0])" }
    Copy-Item $target (Join-Path $bin 'xa-emu.exe') -Force
    Write-Ok 'bin/xa-emu.exe'
}

function Build-Unthemidator {
    $dir = Join-Path $root '3rdparty/unthemidator'
    $build = Join-Path $dir 'build'
    $exe = Get-ChildItem -Path $build -Recurse -Filter 'unthemidator.exe' -ErrorAction SilentlyContinue |
        Select-Object -First 1
    if ($null -eq $exe -or $Rebuild) {
        Invoke-Native 'cmake' @('-S', $dir, '-B', $build, '-DCMAKE_BUILD_TYPE=Release') $root
        Invoke-Native 'cmake' @('--build', $build, '--config', 'Release', '--parallel') $root
        $exe = Get-ChildItem -Path $build -Recurse -Filter 'unthemidator.exe' | Select-Object -First 1
    } else {
        Write-Skip "reusing $($exe.FullName) (pass -Rebuild to force)"
    }
    if ($null -eq $exe) { throw 'unthemidator.exe not found after build' }
    Copy-Item $exe.FullName (Join-Path $bin 'unthemidator.exe') -Force
    # catalog*.json are opened relative to the working directory (bin/)
    Copy-Item (Join-Path $dir 'static/*.json') $bin -Force
    Write-Ok 'bin/unthemidator.exe + catalog*.json'
}

function Install-YaraX {
    $py = Join-Path $root '.venv/Scripts/python.exe'
    if (-not (Test-Path $py)) { throw "venv python missing: $py (run bootstrap.ps1)" }
    Push-Location $root
    try {
        & uv pip install --python $py 'yara-x==1.23.0'
        if ($LASTEXITCODE -ne 0) {
            Write-Warning 'wheel install failed; building yara-x from 3rdparty/yara-x/py'
            & uv pip install --python $py (Join-Path $root '3rdparty/yara-x/py')
            if ($LASTEXITCODE -ne 0) { throw 'yara-x install failed' }
        }
    } finally {
        Pop-Location
    }
    Write-Ok 'yara-x in .venv'
}

function Install-TvmVenv {
    $venv = Join-Path $root '.venvs/tvm'
    $py = Join-Path $venv 'Scripts/python.exe'
    if (-not (Test-Path $py)) {
        Push-Location $root
        try {
            & uv venv --python 3.13 $venv
            if ($LASTEXITCODE -ne 0) { throw 'uv venv --python 3.13 failed' }
        } finally {
            Pop-Location
        }
    }
    $req = Join-Path $root '3rdparty/tvm-recover/requirements.txt'
    Push-Location $root
    try {
        & uv pip install --python $py -r $req 'llvmlite==0.50.0' 'z3-solver'
        if ($LASTEXITCODE -ne 0) { throw 'tvm venv pip install failed' }
    } finally {
        Pop-Location
    }
    $msvc = Resolve-MsvcBin
    if ($msvc) {
        Write-Ok "MSVC bin: $msvc (export TVM_MSVC_BIN to use it)"
    } else {
        Write-Warning 'MSVC bin not found: devirt verify will report NOT_RUN'
    }
    Write-Ok '.venvs/tvm'
}

function Resolve-MsvcBin {
    $vswhereCandidates = @()
    if (${env:ProgramFiles(x86)}) {
        $vswhereCandidates += Join-Path ${env:ProgramFiles(x86)} 'Microsoft Visual Studio/Installer/vswhere.exe'
    }
    if ($env:ProgramFiles) {
        $vswhereCandidates += Join-Path $env:ProgramFiles 'Microsoft Visual Studio/Installer/vswhere.exe'
    }
    $vswhere = $vswhereCandidates | Where-Object { Test-Path $_ } | Select-Object -First 1
    if (-not $vswhere) { return $null }
    $vsRoot = (& $vswhere -latest -products '*' -property installationPath) | Select-Object -First 1
    if (-not $vsRoot) { return $null }
    $msvcRoot = Join-Path $vsRoot 'VC/Tools/MSVC'
    if (-not (Test-Path $msvcRoot)) { return $null }
    $version = Get-ChildItem $msvcRoot -Directory | Sort-Object Name -Descending | Select-Object -First 1
    if (-not $version) { return $null }
    $host64 = Join-Path $version.FullName 'bin/Hostx64/x64'
    if (Test-Path $host64) { return $host64 }
    return $null
}

function Invoke-Check {
    $entries = @(
        @{ Name = 'fast-decomp'; Required = $true; Args = @('--version') },
        @{ Name = 'xa-emu'; Required = $true; Args = @('--version') },
        @{ Name = 'rust_ASC'; Required = $false; Args = @('--help') },
        @{ Name = 'vmp-unpack'; Required = $false; Args = $null },
        @{ Name = 'unthemidator'; Required = $false; Args = @('--help') }
    )
    $missingRequired = 0
    foreach ($entry in $entries) {
        $path = Join-Path $bin "$($entry.Name).exe"
        if (-not (Test-Path $path)) {
            $label = if ($entry.Required) { 'MISSING (required)' } else { 'missing (optional)' }
            $color = if ($entry.Required) { 'Red' } else { 'Yellow' }
            Write-Host ("{0,-14} {1}" -f $entry.Name, $label) -ForegroundColor $color
            if ($entry.Required) { $missingRequired++ }
            continue
        }
        $version = 'unknown'
        if ($entry.Args) {
            Push-Location $root
            $previous = $ErrorActionPreference
            try {
                $ErrorActionPreference = 'Continue'
                $out = & $path @($entry.Args) 2>$null
                $first = $out | Where-Object { "$_".Trim() } | Select-Object -First 1
                if ($first) { $version = "$first" }
            } finally {
                $ErrorActionPreference = $previous
                Pop-Location
            }
        }
        Write-Host ("{0,-14} ok    {1}" -f $entry.Name, $version) -ForegroundColor Green
    }
    if ($missingRequired -gt 0) { return 1 }
    return 0
}

try {
    New-BinDir
    if ($Check) {
        exit (Invoke-Check)
    }

    Invoke-Step -Name 'fast-decomp' -Required $true -Body { Build-FastDecomp }
    Invoke-Step -Name 'xa-emu' -Required $true -Body { Build-XaEmu }
    Invoke-Step -Name 'yara-x' -Required $true -Body { Install-YaraX }
    Invoke-Step -Name 'rust_ASC' -Required $false -Body { Build-RustAsc }
    Invoke-Step -Name 'vmp-unpack' -Required $false -Body { Build-VmpUnpack }
    Invoke-Step -Name 'unthemidator' -Required $false -Body { Build-Unthemidator }
    Invoke-Step -Name 'tvm-venv' -Required $false -Body { Install-TvmVenv }

    Write-Host ''
    Write-Host "bin: $bin"
    if ($optionalFailures.Count -gt 0) {
        Write-Warning ("optional tools unavailable: " + ($optionalFailures -join ', '))
        Write-Warning 'xa doctor will report the matching features as false; those stages must be NOT_RUN.'
        if ($Strict) { exit 1 }
    }
    exit 0
} catch {
    Write-Host ''
    Write-Error "build_tools failed: $($_.Exception.Message)"
    exit 1
}
