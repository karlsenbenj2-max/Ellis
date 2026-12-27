# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Riza Karlsen
# Assembles the Ellis engine for the native (WPF) exe: the signed CPython 3.13 runtime from the build Python, the parts
# of its standard library Ellis uses, yara-python and Pillow, and the Ellis sources from ..\Guardian with
# engine\engine_host.py. The result is zipped to EllisNative\Resources\engine.zip, which the WPF exe carries (as Ellis.Pack.dll) and
# unpacks on first run. It also writes the other generated resources: engine-info.json (what is in the zip), setup-rules.json (Setup's rules and terms,
# from agreement.py and TERMS.md) and akari\ (Akari's animation frames as PNG, from ui\akari\*.webp).
#
# Why not PyInstaller: a PyInstaller-frozen copy of the engine is flagged by Malwarebytes as "Ransom.Filecoder.Python"
# (a heuristic for frozen Python programs). The plain, Python Software Foundation-signed python.exe running Ellis's
# own readable source is the honest alternative: nothing packed, nothing hidden.
param([string]$Py = '', [string]$Guardian = '')
$ErrorActionPreference = 'Stop'
$Here = $PSScriptRoot
# The Ellis sources: the folder above native\ (this script's home in the repository)
if (-not $Guardian) { $Guardian = Split-Path -Parent $Here }
if (-not (Test-Path -LiteralPath (Join-Path $Guardian 'app.py'))) { throw "Ellis's app.py was not found in $Guardian (pass -Guardian)" }
if (-not $Py) { $Py = $env:ELLIS_PYTHON }
if (-not $Py) { $Py = (& py -3.13 -c 'import sys; print(sys.executable)' | Select-Object -First 1) }
$PyHome = Split-Path -Parent $Py
$Out = Join-Path $Here 'build\engine\ellis-engine'
if (Test-Path -LiteralPath $Out) { Remove-Item -LiteralPath $Out -Recurse -Force }
New-Item -ItemType Directory -Force $Out | Out-Null

# 1. the runtime (python.exe keeps its PSF signature under the new name: the signature covers the content, not the name)
Copy-Item -LiteralPath (Join-Path $PyHome 'python.exe') -Destination (Join-Path $Out 'ellis-engine.exe')
foreach ($f in 'python3.dll', 'python313.dll', 'vcruntime140.dll', 'vcruntime140_1.dll', 'LICENSE.txt') {
    Copy-Item -LiteralPath (Join-Path $PyHome $f) -Destination $Out
}
Rename-Item -LiteralPath (Join-Path $Out 'LICENSE.txt') -NewName 'PYTHON-LICENSE.txt'
# The ._pth file fixes sys.path to these folders and puts Python in isolated mode (no PYTHONPATH, no user site).
Set-Content -LiteralPath (Join-Path $Out 'python313._pth') -Encoding ascii -Value @('Lib', 'DLLs', 'app', 'Lib\site-packages')

# 2. the standard library, without what Ellis never uses
$skipLib = @('site-packages', 'test', 'tkinter', 'idlelib', 'turtledemo', 'ensurepip', 'lib2to3', '__pycache__', 'venv', 'pydoc_data')
New-Item -ItemType Directory -Force (Join-Path $Out 'Lib\site-packages') | Out-Null
Get-ChildItem -LiteralPath (Join-Path $PyHome 'Lib') | Where-Object { $skipLib -notcontains $_.Name } | ForEach-Object {
    Copy-Item -LiteralPath $_.FullName -Destination (Join-Path $Out 'Lib') -Recurse -Force
}
Get-ChildItem -LiteralPath (Join-Path $Out 'Lib') -Recurse -Directory -Filter '__pycache__' | Remove-Item -Recurse -Force
New-Item -ItemType Directory -Force (Join-Path $Out 'DLLs') | Out-Null
Get-ChildItem -LiteralPath (Join-Path $PyHome 'DLLs') | Where-Object { $_.Name -notmatch '^(_tkinter|tcl|tk)' } | ForEach-Object {
    Copy-Item -LiteralPath $_.FullName -Destination (Join-Path $Out 'DLLs') -Force
}

# 3. yara-python and Pillow
$site = Join-Path $PyHome 'Lib\site-packages'
Get-ChildItem -LiteralPath $site -Filter 'yara*.pyd' | Copy-Item -Destination (Join-Path $Out 'Lib\site-packages')
Copy-Item -LiteralPath (Join-Path $site 'PIL') -Destination (Join-Path $Out 'Lib\site-packages') -Recurse
Get-ChildItem -LiteralPath (Join-Path $Out 'Lib\site-packages') -Recurse -Directory -Filter '__pycache__' | Remove-Item -Recurse -Force
foreach ($d in Get-ChildItem -LiteralPath $site -Directory | Where-Object { $_.Name -match '^(yara_python|pillow)-.*\.dist-info$' }) {
    Copy-Item -LiteralPath $d.FullName -Destination (Join-Path $Out 'Lib\site-packages') -Recurse   # their licence files
}

# 4. Ellis itself: the engine sources, data files and documents
$App = Join-Path $Out 'app'
New-Item -ItemType Directory -Force $App | Out-Null
# selftest.py stays out: it writes harmless files that look like malware, which other antivirus programs react to
Get-ChildItem -LiteralPath $Guardian -Filter '*.py' -File | Where-Object { $_.Name -ne 'selftest.py' } | Copy-Item -Destination $App
Copy-Item -LiteralPath (Join-Path $Here 'engine\engine_host.py') -Destination $App
Copy-Item -LiteralPath (Join-Path $Here 'engine\uninstall_host.py') -Destination $App
Copy-Item -LiteralPath (Join-Path $Guardian 'aegis_model.json') -Destination $App
Copy-Item -LiteralPath (Join-Path $Guardian 'yara_rules') -Destination $App -Recurse
New-Item -ItemType Directory -Force (Join-Path $App 'assets') | Out-Null
foreach ($f in 'ellis.ico', 'ellis-256.png') { Copy-Item -LiteralPath (Join-Path $Guardian "assets\$f") -Destination (Join-Path $App 'assets') }
Copy-Item -LiteralPath (Join-Path $Guardian 'LICENSES.txt') -Destination $App
Copy-Item -LiteralPath (Join-Path $Guardian 'licenses') -Destination $App -Recurse
Copy-Item -LiteralPath (Join-Path $Guardian 'TERMS.md') -Destination (Join-Path $App 'TERMS.txt')
foreach ($doc in 'PRIVACY', 'DETECTIONS', 'TRADEMARKS', 'SUPPORT') {
    Copy-Item -LiteralPath (Join-Path $Guardian "$doc.md") -Destination (Join-Path $App "$doc.txt")
}

# 5. byte-compile once here, so that no start has to. "checked-hash": Python then compares the source itself with the
#    compiled file. By default it compares dates, and those are never the same after unpacking on a PC in another time
#    zone (a zip holds local times), so every start of Ellis compiled everything again.
& (Join-Path $Out 'ellis-engine.exe') -m compileall -q -j 0 --invalidation-mode checked-hash (Join-Path $Out 'Lib') $App | Out-Null

# 6. zip it
$res = Join-Path $Here 'EllisNative\Resources'
New-Item -ItemType Directory -Force $res | Out-Null
# Setup's rules and Terms of Use, from agreement.py and TERMS.md (one source for the wording; Setup checks the digest)
$rulesPy = @'
import json, sys
sys.path.insert(0, sys.argv[1])
import agreement as A
terms = open(sys.argv[1] + '/TERMS.md', encoding='utf-8').read()
json.dump({'terms_version': A.TERMS_VERSION, 'title': A.TITLE, 'confirm': A.CONFIRM, 'rules': A.RULES, 'digest': A.digest(), 'terms': terms},
          open(sys.argv[2], 'w', encoding='utf-8'), ensure_ascii=False, indent=1)
'@
$rulesTmp = Join-Path $Here 'build\rules.py'
Set-Content -LiteralPath $rulesTmp -Encoding utf8 -Value $rulesPy
& (Join-Path $Out 'ellis-engine.exe') -I $rulesTmp $Guardian (Join-Path $res 'setup-rules.json')
if ($LASTEXITCODE -ne 0) { throw 'could not write setup-rules.json' }
# Akari's frames: WPF can't play animated WebP, so each clip in ui\akari becomes numbered 192-pixel PNG frames
$framesPy = @'
import os, sys
sys.path.insert(0, sys.argv[3])
from PIL import Image
src, out = sys.argv[1], sys.argv[2]
for clip in ('focus', 'scan', 'burst', 'review'):
    d = os.path.join(out, clip)
    os.makedirs(d, exist_ok=True)
    im = Image.open(os.path.join(src, clip + '.webp'))
    for i in range(im.n_frames):
        im.seek(i)
        im.convert('RGBA').resize((192, 192), Image.LANCZOS).save(os.path.join(d, '%03d.png' % i), optimize=True)
Image.open(os.path.join(src, 'still.png')).convert('RGBA').resize((192, 192), Image.LANCZOS).save(os.path.join(out, 'still.png'), optimize=True)
'@
$framesTmp = Join-Path $Here 'build\akari_frames.py'
Set-Content -LiteralPath $framesTmp -Encoding utf8 -Value $framesPy
$akari = Join-Path $res 'akari'
if (Test-Path -LiteralPath $akari) { Remove-Item -LiteralPath $akari -Recurse -Force }
& (Join-Path $Out 'ellis-engine.exe') -I $framesTmp (Join-Path $Guardian 'ui\akari') $akari (Join-Path $Out 'Lib\site-packages')
if ($LASTEXITCODE -ne 0) { throw 'could not write the Akari frames' }
$zip = Join-Path $res 'engine.zip'
if (Test-Path -LiteralPath $zip) { Remove-Item -LiteralPath $zip -Force }
Add-Type -AssemblyName System.IO.Compression.FileSystem
[IO.Compression.ZipFile]::CreateFromDirectory($Out, $zip, [IO.Compression.CompressionLevel]::Optimal, $false)
# what is in it: Ellis reads this list at every start and the zip only to unpack it (EllisNative\Engine\EngineInfo.cs)
$info = Join-Path $res 'engine-info.json'
if (Test-Path -LiteralPath $info) { Remove-Item -LiteralPath $info -Force }
& (Join-Path $Out 'ellis-engine.exe') -I (Join-Path $Here 'engine\pack_info.py') $zip $info
if ($LASTEXITCODE -ne 0) { throw 'could not write engine-info.json' }
Write-Host ("engine.zip: {0:N1} MB" -f ((Get-Item $zip).Length / 1MB))
