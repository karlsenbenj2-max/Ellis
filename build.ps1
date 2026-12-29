# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Riza Karlsen
<#
  Ellis build: app (onedir) -> uninstall.exe -> payload.zip -> Ellis-Setup-1.8.13.exe -> SHA-256.

  Since 1.7.0 the release is the native (WPF) Ellis, built by native\release.ps1. This script still builds the
  pywebview version, the same engine with the HTML interface, for testing and for anyone who prefers it.

  Run from any folder:
      powershell -NoProfile -ExecutionPolicy Bypass -File .\build.ps1

  Options (for testing the pipeline before the app is finished):
      -Entry  <path to app.py>      default: .\app.py
      -UiDir  <path to ui folder>   default: .\ui   (must contain index.html)

  Everything runs at below-normal priority. Outputs:
      dist\Ellis\                  the app folder (Ellis.exe, _internal\, uninstall.exe)
      dist\Ellis-Setup-1.8.13.exe   the installer to hand out
      dist\SHA256.txt                   its SHA-256
  Intermediate files live in build\ (work, spec, payload.zip).
#>
param(
    [string]$Entry = '',
    [string]$UiDir = ''
)

$ErrorActionPreference = 'Stop'
Set-StrictMode -Version 2.0

$Version = '1.8.13'
$Root    = $PSScriptRoot
# Python 3.13: ELLIS_PYTHON if set, otherwise the one the Python launcher (py -3.13) finds.
$Py      = $env:ELLIS_PYTHON
if (-not $Py) {
    try { $Py = (& py -3.13 -c 'import sys; print(sys.executable)' 2>$null | Select-Object -First 1) } catch { $Py = '' }
}
if (-not $Py) { $Py = 'python-3.13-not-found' }
if (-not $Entry) { $Entry = Join-Path $Root 'app.py' }
if (-not $UiDir) { $UiDir = Join-Path $Root 'ui' }
$Entry = [IO.Path]::GetFullPath($Entry)
$UiDir = [IO.Path]::GetFullPath($UiDir)

$Dist      = Join-Path $Root 'dist'
$Build     = Join-Path $Root 'build'
$Work      = Join-Path $Build 'work'
$Spec      = Join-Path $Build 'spec'
$UnDist    = Join-Path $Build 'uninstall-dist'
$Payload   = Join-Path $Build 'payload.zip'
$Ico       = Join-Path $Root 'assets\ellis.ico'
$Png       = Join-Path $Root 'assets\ellis-256.png'
$Buddy     = Join-Path $Root 'assets\buddy.png'
$Yara      = Join-Path $Root 'yara_rules\ellis.yar'
$Aegis     = Join-Path $Root 'aegis_model.json'
$Licenses  = Join-Path $Root 'LICENSES.txt'
$LicDir    = Join-Path $Root 'licenses'
$Terms     = Join-Path $Root 'TERMS.md'
$Wizard    = Join-Path $Root 'installer\wizard'
$Hooks     = Join-Path $Root 'installer\hooks'
$SetupName = "Ellis-Setup-$Version"

function Step($text) { Write-Host ''; Write-Host "== $text" -ForegroundColor DarkYellow }
function Fail($text) { Write-Host ''; Write-Host "BUILD FAILED: $text" -ForegroundColor Red; exit 1 }
# Native tools write progress to stderr; Windows PowerShell 5.1 would treat that as an error under 'Stop'.
function Invoke-Py([string[]]$argList) {
    $old = $ErrorActionPreference
    $ErrorActionPreference = 'Continue'
    try { & $Py @argList 2>&1 | ForEach-Object { Write-Host "$_" } } finally { $ErrorActionPreference = $old }
    return $LASTEXITCODE
}
function Run-PyInstaller([string[]]$argList, [string]$what) {
    $code = Invoke-Py (@('-m', 'PyInstaller') + $argList)
    if ($code -ne 0) { Fail "PyInstaller could not build $what (exit code $code). See the output above." }
}

# Gentle on the PC: this process and everything it starts runs below normal priority.
try { (Get-Process -Id $PID).PriorityClass = 'BelowNormal' } catch { }

# ------------------------------------------------------------------ preflight
Step 'Checking inputs'
if (-not (Test-Path -LiteralPath $Py))                         { Fail "Python not found at $Py (set ELLIS_PYTHON to override)." }
if (-not (Test-Path -LiteralPath $Entry))                      { Fail "The app entry point is missing: $Entry. The backend (app.py) has to exist before the app can be built." }
if (-not (Test-Path -LiteralPath (Join-Path $UiDir 'index.html'))) { Fail "The app UI is missing: $(Join-Path $UiDir 'index.html'). The ui\ folder has to exist before the app can be built." }
foreach ($f in @($Ico, $Png, $Buddy, $Licenses, $Terms, (Join-Path $LicDir 'GPL-3.0.txt'), (Join-Path $Root 'assets\version-app.txt'), (Join-Path $Root 'assets\version-setup.txt'),
                 (Join-Path $Root 'assets\version-uninstall.txt'), (Join-Path $Root 'installer\setup.py'),
                 (Join-Path $Root 'installer\uninstall.py'), (Join-Path $Wizard 'setup.html'))) {
    if (-not (Test-Path -LiteralPath $f)) { Fail "Missing build input: $f" }
}
$code = Invoke-Py @('-c', "import PyInstaller, webview, pystray, PIL, clr; print('PyInstaller', PyInstaller.__version__)")
if ($code -ne 0) { Fail 'Python is missing PyInstaller, pywebview, pystray, Pillow or pythonnet.' }
Write-Host "entry: $Entry"
Write-Host "ui:    $UiDir"

# ------------------------------------------------------------------ clean
Step 'Cleaning previous output'
foreach ($p in @((Join-Path $Dist 'Ellis'), (Join-Path $Dist "$SetupName.exe"), (Join-Path $Dist 'SHA256.txt'),
                 $Work, $Spec, $UnDist, $Payload)) {
    if (Test-Path -LiteralPath $p) { Remove-Item -LiteralPath $p -Recurse -Force }
}
New-Item -ItemType Directory -Force -Path $Dist, $Work, $Spec | Out-Null

# Reproducibility: fixed hash seed and timestamps where the tools honour them.
$env:PYTHONHASHSEED = '0'
$env:SOURCE_DATE_EPOCH = '1767225600'
$env:PYTHONDONTWRITEBYTECODE = '1'

$common = @('--noconfirm', '--clean', '--log-level', 'WARN', '--windowed', '--noupx',
            '--workpath', $Work, '--specpath', $Spec, '--additional-hooks-dir', $Hooks,
            '--hidden-import', 'webview.platforms.winforms', '--hidden-import', 'webview.platforms.edgechromium',
            '--hidden-import', 'clr',
            # pywebview imports these only for its optional HTTPS server, which Ellis never uses. Without this, any
            # copy installed in the build Python (another project's) gets bundled and adds ~11 MB.
            '--exclude-module', 'cryptography', '--exclude-module', 'bcrypt', '--exclude-module', 'paramiko')
# The installer and uninstaller never need these; leaving them out keeps the exes small.
$slim = @('--exclude-module', 'tkinter', '--exclude-module', '_tkinter', '--exclude-module', 'PIL',
          '--exclude-module', 'pystray', '--exclude-module', 'numpy', '--exclude-module', 'unittest',
          '--exclude-module', 'pydoc', '--exclude-module', 'webview.platforms.qt', '--exclude-module', 'webview.platforms.gtk',
          '--exclude-module', 'webview.platforms.cef', '--exclude-module', 'webview.platforms.cocoa',
          '--exclude-module', 'webview.platforms.android', '--exclude-module', 'webview.platforms.mshtml')

# ------------------------------------------------------------------ 1. app
Step '1/4  Building the app (dist\Ellis\)'
$appArgs = $common + @('--onedir', '--name', 'Ellis', '--icon', $Ico,
    '--version-file', (Join-Path $Root 'assets\version-app.txt'),
    '--distpath', $Dist, '--paths', (Split-Path -Parent $Entry), '--paths', $Root,
    '--add-data', "$UiDir;ui",
    '--add-data', "$Licenses;.",
    '--add-data', "$LicDir;licenses",
    '--add-data', "$Ico;assets",
    '--add-data', "$Png;assets",
    '--add-data', "$Buddy;assets",
    '--add-data', "$Aegis;.",
    '--hidden-import', 'aegis',
    '--hidden-import', 'updater',
    '--hidden-import', 'ransom',
    '--hidden-import', 'rewind',
    '--hidden-import', 'gatekeeper', '--hidden-import', 'gatelock',
    '--hidden-import', 'singularity',
    '--hidden-import', 'chains',
    '--hidden-import', 'spectre',
    '--hidden-import', 'pystray._win32',
    $Entry)
# YARA detection layer (optional): bundle the rules file and the yara extension,
# but only when yara-python is importable and the rules exist, so a build without
# yara-python still succeeds (Ellis then simply runs with the YARA layer disabled).
if ((Invoke-Py @('-c', 'import yara')) -eq 0 -and (Test-Path -LiteralPath $Yara)) {
    $appArgs += @('--add-data', "$Yara;yara_rules", '--collect-binaries', 'yara',
                  '--hidden-import', 'yara', '--hidden-import', 'yararules')
    Write-Host 'YARA layer: bundling yara_rules\ellis.yar + the yara extension'
} else {
    Write-Host 'YARA layer: skipped (yara-python or yara\ellis.yar not present)'
}
Run-PyInstaller $appArgs 'the app'
$AppDir = Join-Path $Dist 'Ellis'
# Licence files where people look for them: next to Ellis.exe, not only inside _internal\.
Copy-Item -LiteralPath $Licenses -Destination $AppDir -Force
Copy-Item -LiteralPath $LicDir -Destination $AppDir -Recurse -Force
Copy-Item -LiteralPath $Terms -Destination (Join-Path $AppDir 'TERMS.txt') -Force
# The policies TERMS.txt refers to, as plain text next to it.
foreach ($doc in 'PRIVACY', 'DETECTIONS', 'TRADEMARKS', 'SUPPORT') {
    Copy-Item -LiteralPath (Join-Path $Root "$doc.md") -Destination (Join-Path $AppDir "$doc.txt") -Force
}
# The scan-view design demo is for development only: every page in ui\ would get the Python API, so it is not shipped.
$demo = Join-Path $AppDir '_internal\ui\scanview-demo.html'
if (Test-Path -LiteralPath $demo) { Remove-Item -LiteralPath $demo -Force }
if (-not (Test-Path -LiteralPath (Join-Path $AppDir 'Ellis.exe'))) { Fail 'dist\Ellis\Ellis.exe was not produced.' }

# ------------------------------------------------------------------ 2. uninstaller
Step '2/4  Building uninstall.exe'
$unArgs = $common + $slim + @('--onefile', '--name', 'uninstall', '--icon', $Ico,
    '--version-file', (Join-Path $Root 'assets\version-uninstall.txt'),
    '--distpath', $UnDist, '--paths', (Join-Path $Root 'installer'), '--paths', $Root,
    '--add-data', "$Wizard;wizard",
    '--hidden-import', 'hardening', '--hidden-import', 'elevate', '--hidden-import', 'gatelock',
    (Join-Path $Root 'installer\uninstall.py'))
Run-PyInstaller $unArgs 'uninstall.exe'
Copy-Item -LiteralPath (Join-Path $UnDist 'uninstall.exe') -Destination (Join-Path $AppDir 'uninstall.exe') -Force

# ------------------------------------------------------------------ 3. payload + setup
Step '3/4  Packing the payload and building the installer'
$code = Invoke-Py @((Join-Path $Root 'installer\make_payload.py'), $AppDir, $Payload)
if ($code -ne 0) { Fail 'Could not create build\payload.zip.' }
$setupArgs = $common + $slim + @('--onefile', '--name', $SetupName, '--icon', $Ico,
    '--version-file', (Join-Path $Root 'assets\version-setup.txt'),
    '--distpath', $Dist, '--paths', (Join-Path $Root 'installer'), '--paths', $Root,
    '--hidden-import', 'agreement',
    '--add-data', "$Payload;.",
    '--add-data', "$Terms;.",
    '--add-data', "$Wizard;wizard",
    (Join-Path $Root 'installer\setup.py'))
Run-PyInstaller $setupArgs 'the installer'
$SetupExe = Join-Path $Dist "$SetupName.exe"
if (-not (Test-Path -LiteralPath $SetupExe)) { Fail "$SetupName.exe was not produced." }

# ------------------------------------------------------------------ 4. checksum
Step '4/4  SHA-256'
$hash = (Get-FileHash -LiteralPath $SetupExe -Algorithm SHA256).Hash.ToLowerInvariant()
"$hash  $SetupName.exe" | Out-File -LiteralPath (Join-Path $Dist 'SHA256.txt') -Encoding ascii
$appMB   = [math]::Round(((Get-ChildItem -LiteralPath $AppDir -Recurse -File | Measure-Object Length -Sum).Sum) / 1MB, 1)
$setupMB = [math]::Round((Get-Item -LiteralPath $SetupExe).Length / 1MB, 1)
$unMB    = [math]::Round((Get-Item -LiteralPath (Join-Path $AppDir 'uninstall.exe')).Length / 1MB, 1)
Write-Host ''
Write-Host "app folder      $appMB MB   $AppDir"
Write-Host "uninstall.exe   $unMB MB"
Write-Host "setup           $setupMB MB   $SetupExe"
Write-Host "SHA-256         $hash"
Write-Host ''
Write-Host 'Done.' -ForegroundColor Green
