# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Riza Karlsen
<#
  Ellis release build (native, since 1.7.0):
      engine bundle -> Ellis.exe (one self-contained file) -> dist\Ellis-Setup-<version>.exe -> SHA256.txt

  Run from any folder:
      powershell -NoProfile -ExecutionPolicy Bypass -File native\release.ps1 [-Py <python 3.13>]

  Ellis.exe is also its own Setup and uninstaller (see EllisNative\Setup\SetupMain.cs), so the installer handed out is
  the same file under the name Ellis-Setup-<version>.exe. Outputs in native\dist\:
      Ellis-Setup-<version>.exe   the installer (and the program it installs)
      aegis_model.json            the Aegis model, for updating the model without a new version
      SHA256.txt                  SHA-256 of both: Ellis's updater refuses any download not listed here
  Needs the .NET 10 SDK and Python 3.13 with yara-python and Pillow (the same as the engine build).
#>
param([string]$Py = '')
$ErrorActionPreference = 'Stop'
$Here = $PSScriptRoot
$Root = Split-Path -Parent $Here
function Step($t) { Write-Host ''; Write-Host "== $t" -ForegroundColor DarkYellow }
function Fail($t) { Write-Host ''; Write-Host "BUILD FAILED: $t" -ForegroundColor Red; exit 1 }

# the version: Ellis.csproj must say what app.py says (tests\test_version.py checks the same)
$Version = [regex]::Match((Get-Content -Raw -LiteralPath (Join-Path $Root 'app.py')), "(?m)^VERSION = '(\d+\.\d+\.\d+)'").Groups[1].Value
$Proj = Join-Path $Here 'EllisNative\Ellis.csproj'
$projVer = [regex]::Match((Get-Content -Raw -LiteralPath $Proj), '<Version>(\d+\.\d+\.\d+)</Version>').Groups[1].Value
if (-not $Version -or $Version -ne $projVer) { Fail "app.py says $Version but Ellis.csproj says $projVer." }

if (-not $Py) { $Py = $env:ELLIS_PYTHON }
if (-not $Py) { try { $Py = (& py -3.13 -c 'import sys; print(sys.executable)' 2>$null | Select-Object -First 1) } catch { } }
if (-not $Py -or -not (Test-Path -LiteralPath $Py)) { Fail 'Python 3.13 was not found. Pass -Py or set ELLIS_PYTHON.' }
$Dotnet = (Get-Command dotnet -ErrorAction SilentlyContinue).Source
if (-not $Dotnet) { $Dotnet = Join-Path $env:USERPROFILE '.dotnet\dotnet.exe' }
if (-not (Test-Path -LiteralPath $Dotnet)) { Fail 'The .NET 10 SDK was not found (dotnet).' }

Step "1/4  Checks: what may be published, version numbers, changelog"
Push-Location $Root
try {
    & $Py -m unittest tests.test_repo_hygiene tests.test_version tests.test_changelog
    if ($LASTEXITCODE -ne 0) { Fail 'the release checks failed.' }
} finally { Pop-Location }

Step "2/4  Engine bundle, Setup's rules and Akari's frames"
& (Join-Path $Here 'build-engine.ps1') -Py $Py -Guardian $Root
if ($LASTEXITCODE) { Fail 'build-engine.ps1 failed.' }

Step "3/4  Ellis.exe (self-contained, one file), and the Setup test"
$pub = Join-Path $Here 'build\publish'
if (Test-Path -LiteralPath $pub) { Remove-Item -LiteralPath $pub -Recurse -Force }
& $Dotnet publish $Proj -c Release -r win-x64 --self-contained -p:PublishSingleFile=true -o $pub --nologo
if ($LASTEXITCODE -ne 0) { Fail 'dotnet publish failed.' }
$exe = Join-Path $pub 'Ellis.exe'
if (-not (Test-Path -LiteralPath $exe)) { Fail 'Ellis.exe was not produced.' }
$vi = (Get-Item -LiteralPath $exe).VersionInfo
if ($vi.ProductVersion -ne $Version -or $vi.ProductName -ne 'Ellis') { Fail "Ellis.exe says $($vi.ProductName) $($vi.ProductVersion)." }
# Setup, update and uninstall, end to end in a sandbox (its own registry key and folders; the real install is untouched)
& powershell -NoProfile -ExecutionPolicy Bypass -File (Join-Path $Here 'tests\setup-e2e.ps1') -Exe $exe
if ($LASTEXITCODE -ne 0) { Fail "the Setup test failed ($LASTEXITCODE checks)." }

Step "4/4  dist\ and SHA-256"
$Dist = Join-Path $Here 'dist'
if (Test-Path -LiteralPath $Dist) { Remove-Item -LiteralPath $Dist -Recurse -Force }
New-Item -ItemType Directory $Dist | Out-Null
$SetupName = "Ellis-Setup-$Version.exe"
Copy-Item -LiteralPath $exe -Destination (Join-Path $Dist $SetupName)
Copy-Item -LiteralPath (Join-Path $Root 'aegis_model.json') -Destination $Dist
$lines = foreach ($n in $SetupName, 'aegis_model.json') {
    '{0}  {1}' -f (Get-FileHash -LiteralPath (Join-Path $Dist $n) -Algorithm SHA256).Hash.ToLowerInvariant(), $n
}
$lines | Out-File -LiteralPath (Join-Path $Dist 'SHA256.txt') -Encoding ascii
Write-Host ''
Get-ChildItem -LiteralPath $Dist | ForEach-Object { '{0,-28} {1,8:N1} MB' -f $_.Name, ($_.Length / 1MB) }
Write-Host ''
$lines | ForEach-Object { Write-Host $_ }
Write-Host ''
Write-Host 'Done.' -ForegroundColor Green
