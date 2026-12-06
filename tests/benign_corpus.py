# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Riza Karlsen
"""Harmless files that look like the everyday things people really have: admin scripts, build output, documents,
installers, game mods. Ellis must not rate any of them Medium or above (tests/test_false_positives.py).
Everything is generated here as plain text or copied from this Python installation; nothing is downloaded."""
import io
import os
import struct
import sys
import zipfile

B = chr(92)


def _zip(entries, comp=zipfile.ZIP_DEFLATED):
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, 'w', comp) as z:
        for name, data in entries:
            z.writestr(name, data)
    return buf.getvalue()


def _docx(body, rels=''):
    return _zip([
        ('[Content_Types].xml', '<?xml version="1.0"?><Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types">'
         '<Default Extension="rels" ContentType="application/vnd.openxmlformats-package.relationships+xml"/>'
         '<Default Extension="xml" ContentType="application/xml"/><Override PartName="/word/document.xml" '
         'ContentType="application/vnd.openxmlformats-officedocument.wordprocessingml.document.main+xml"/></Types>'),
        ('_rels/.rels', '<?xml version="1.0"?><Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">'
         '<Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/officeDocument" '
         'Target="word/document.xml"/></Relationships>'),
        ('word/document.xml', '<?xml version="1.0"?><w:document xmlns:w="http://schemas.openxmlformats.org/wordprocessingml/2006/main">'
         f'<w:body><w:p><w:r><w:t>{body}</w:t></w:r></w:p></w:body></w:document>'),
        ('word/_rels/document.xml.rels', '<?xml version="1.0"?><Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">'
         f'{rels}</Relationships>'),
    ])


def _xlsx():
    return _zip([
        ('[Content_Types].xml', '<?xml version="1.0"?><Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types">'
         '<Default Extension="xml" ContentType="application/xml"/></Types>'),
        ('xl/workbook.xml', '<?xml version="1.0"?><workbook xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main">'
         '<sheets><sheet name="Budget" sheetId="1"/></sheets></workbook>'),
        ('xl/worksheets/sheet1.xml', '<?xml version="1.0"?><worksheet xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main">'
         '<sheetData><row r="1"><c r="A1"><v>1200</v></c><c r="B1"><f>SUM(A1:A9)*1.2</f></c>'
         '<c r="C1"><f>HYPERLINK("https://www.gov.uk/self-assessment-tax-returns","Tax return")</f></c></row></sheetData></worksheet>'),
    ])


def _pdf(extra_objs='', catalog_extra=''):
    objs = [f'<< /Type /Catalog /Pages 2 0 R {catalog_extra}>>', '<< /Type /Pages /Kids [3 0 R] /Count 1 >>',
            '<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] /Contents 4 0 R /Annots [5 0 R] >>',
            '<< /Length 44 >>\nstream\nBT /F1 12 Tf 72 720 Td (Quarterly report) Tj ET\nendstream',
            '<< /Type /Annot /Subtype /Link /Rect [72 700 200 715] /A << /S /URI /URI (https://www.example.org/report) >> >>']
    if extra_objs:
        objs.append(extra_objs)
    out = '%PDF-1.7\n'
    for i, o in enumerate(objs, 1):
        out += f'{i} 0 obj\n{o}\nendobj\n'
    return (out + 'trailer\n<< /Root 1 0 R >>\n%%EOF\n').encode('latin-1')


def _lnk(target, args=''):
    """A minimal shell link: header, no ID list, StringData with relative path and arguments (unicode)."""
    flags = 0x80 | 0x08 | (0x20 if args else 0)                 # IsUnicode, HasRelativePath, HasArguments
    head = struct.pack('<I16sIIQQQIIIHHII', 0x4C, bytes.fromhex('0114020000000000c000000000000046'), flags, 0x20,
                       0, 0, 0, 0, 0, 1, 0, 0, 0, 0)

    def s(t):
        return struct.pack('<H', len(t)) + t.encode('utf-16-le')
    return head + s(target) + (s(args) if args else b'') + b'\x00\x00\x00\x00'


PS_ADMIN = r'''<#
.SYNOPSIS
  Nightly maintenance for the office file server. Run from Task Scheduler as the backup account.
#>
[CmdletBinding()]
param([string]$Root = 'D:\Shares', [int]$KeepDays = 30)
Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
$log = Join-Path $env:ProgramData 'Maintenance\nightly.log'
New-Item -ItemType Directory -Force -Path (Split-Path $log) | Out-Null
Start-Transcript -Path $log -Append
Get-ChildItem -Path (Join-Path $Root 'Temp') -Recurse -File |
  Where-Object { $_.LastWriteTime -lt (Get-Date).AddDays(-$KeepDays) } |
  Remove-Item -Force -WhatIf:$false
$svc = Get-Service -Name Spooler
if ($svc.Status -ne 'Running') { Restart-Service -Name Spooler -Force }
$installer = Join-Path $env:TEMP 'vc_redist.x64.exe'
Invoke-WebRequest -Uri 'https://aka.ms/vs/17/release/vc_redist.x64.exe' -OutFile $installer -UseBasicParsing
Start-Process -FilePath $installer -ArgumentList '/install', '/quiet', '/norestart' -Wait
Get-EventLog -LogName System -EntryType Error -Newest 50 | Export-Csv (Join-Path $env:ProgramData 'Maintenance\errors.csv') -NoTypeInformation
$action = New-ScheduledTaskAction -Execute 'powershell.exe' -Argument '-NoProfile -ExecutionPolicy Bypass -File "C:\Scripts\nightly.ps1"'
$trigger = New-ScheduledTaskTrigger -Daily -At 2am
Register-ScheduledTask -TaskName 'Nightly maintenance' -Action $action -Trigger $trigger -Force | Out-Null
Stop-Transcript
'''

PS_PROFILE = r'''# PowerShell profile
Set-PSReadLineOption -PredictionSource History
Import-Module posh-git
function prompt { "$(Get-Location)> " }
Set-Alias ll Get-ChildItem
$env:PATH += ';C:\Tools\bin'
function Update-Tools { winget upgrade --all --silent }
[Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12
function Get-PublicIp { (Invoke-RestMethod -Uri 'https://api.ipify.org?format=json').ip }
'''

PS_INSTALL = r'''# Installs the team's developer tools. Run in an elevated PowerShell window.
Set-ExecutionPolicy Bypass -Scope Process -Force
[System.Net.ServicePointManager]::SecurityProtocol = [System.Net.ServicePointManager]::SecurityProtocol -bor 3072
iex ((New-Object System.Net.WebClient).DownloadString('https://community.chocolatey.org/install.ps1'))
choco install git nodejs-lts vscode 7zip -y
'''

BAT_BACKUP = r'''@echo off
setlocal enabledelayedexpansion
rem Weekly backup of Documents to the NAS
set SRC=%USERPROFILE%\Documents
set DST=\\nas01\backup\%USERNAME%
net use Z: %DST% /persistent:no
robocopy "%SRC%" Z:\Documents /MIR /R:2 /W:5 /XD node_modules .git /LOG:"%TEMP%\backup.log"
if errorlevel 8 echo Backup had errors & exit /b 1
reg add "HKCU\Software\MyBackup" /v LastRun /t REG_SZ /d "%DATE% %TIME%" /f
schtasks /create /tn "Weekly backup" /tr "%~f0" /sc weekly /d SUN /st 03:00 /f
net use Z: /delete
del /q "%TEMP%\backup-*.tmp" 2>nul
endlocal
'''

BAT_BUILD = r'''@echo off
rem Build script
call "%ProgramFiles%\Microsoft Visual Studio\2022\Community\VC\Auxiliary\Build\vcvars64.bat"
curl -L -o deps.zip https://github.com/example/project/releases/download/v1.2.3/deps.zip
tar -xf deps.zip
powershell -NoProfile -ExecutionPolicy Bypass -File tools\gen-version.ps1
cmake -S . -B build -G Ninja && cmake --build build --config Release
start "" build\app.exe
'''

VBS_LOGON = r'''' Logon script: map drives and printers
Option Explicit
Dim net, shell, fso
Set net = CreateObject("WScript.Network")
Set shell = CreateObject("WScript.Shell")
Set fso = CreateObject("Scripting.FileSystemObject")
On Error Resume Next
net.MapNetworkDrive "H:", "\\fileserver\home\" & net.UserName
net.AddWindowsPrinterConnection "\\printserver\Office-Colour"
net.SetDefaultPrinter "\\printserver\Office-Colour"
If Not fso.FolderExists("C:\Temp") Then fso.CreateFolder "C:\Temp"
shell.RegWrite "HKCU\Software\Company\LastLogon", Now, "REG_SZ"
shell.Run "gpupdate /target:user", 0, False
'''

JS_MIN = ('/*! tinylib v3.2.1 | (c) contributors | MIT */\n!function(e,t){"object"==typeof exports&&"undefined"!=typeof module?module.exports=t():'
          '"function"==typeof define&&define.amd?define(t):(e=e||self).tinylib=t()}(this,function(){"use strict";'
          + ''.join(f'function f{i}(n,r){{return n&&r?n.concat(r).filter(Boolean).map(function(e){{return String(e).trim()}}):[]}}' for i in range(220))
          + 'var a=document.createElement("script");a.src="https://cdn.example.com/analytics.js";a.async=!0;'
          'document.head.appendChild(a);return{version:"3.2.1",decode:function(e){return decodeURIComponent(escape(window.atob(e)))},'
          'run:function(e){return new Function("return "+e)()}}});\n')

JS_WEBPACK = ('/******/ (() => { // webpackBootstrap\n/******/ var __webpack_modules__ = ({\n'
              + ''.join(f'/***/ "./src/m{i}.js":\n/***/ ((module) => {{\neval("module.exports = function m{i}(x) {{ return x + {i}; }};\\n\\n'
                        f'//# sourceURL=webpack://app/./src/m{i}.js?");\n/***/ }}),\n' for i in range(40))
              + '/******/ });\n/******/ var __webpack_exports__ = __webpack_require__("./src/m0.js");\n/******/ })();\n')

JS_NODE = r'''#!/usr/bin/env node
// Release helper: builds, zips and uploads the artefacts
const { execSync, spawn } = require('child_process');
const fs = require('fs');
const https = require('https');
const path = require('path');
execSync('npm run build', { stdio: 'inherit' });
const out = path.join(process.env.TEMP || '/tmp', 'release.zip');
execSync(`powershell -NoProfile -Command "Compress-Archive -Path dist\\* -DestinationPath '${out}' -Force"`);
const token = process.env.GITHUB_TOKEN;
const req = https.request({ hostname: 'uploads.github.com', path: '/repos/example/app/releases/1/assets?name=release.zip',
  method: 'POST', headers: { Authorization: 'Bearer ' + token, 'Content-Type': 'application/zip' } });
fs.createReadStream(out).pipe(req);
spawn('explorer.exe', [path.dirname(out)], { detached: true });
'''

PY_TOOL = r'''"""Downloads the monthly data file and loads it into the local database."""
import base64, json, os, sqlite3, subprocess, sys, urllib.request

URL = 'https://data.example.org/monthly/latest.json'
def main():
    with urllib.request.urlopen(URL, timeout=30) as r:
        rows = json.loads(r.read())
    db = sqlite3.connect(os.path.expanduser('~/data/monthly.db'))
    db.executemany('insert into rows values (?, ?)', [(x['id'], base64.b64decode(x['blob'])) for x in rows])
    db.commit()
    subprocess.run([sys.executable, '-m', 'pip', 'install', '--upgrade', 'requests'], check=False)
    os.system('echo done')
if __name__ == '__main__':
    main()
'''

HTML_LOGIN = '''<!doctype html><html lang="en"><head><meta charset="utf-8"><title>Sign in - Intranet</title>
<link rel="stylesheet" href="/static/site.css"></head><body><main><h1>Sign in</h1>
<form method="post" action="/login"><label>Email <input type="email" name="email" autocomplete="username"></label>
<label>Password <input type="password" name="password" autocomplete="current-password"></label>
<button type="submit">Sign in</button></form><p><a href="/forgot">Forgot your password?</a></p></main>
<script src="/static/app.js"></script></body></html>'''

HTML_HELP = '''<!doctype html><html lang="en"><head><meta charset="utf-8"><title>How to find your IP address on Windows</title></head>
<body><article><h1>How to find your IP address on Windows</h1>
<p>You can check your network settings from the command line.</p>
<ol><li>Press <kbd>Win</kbd> + <kbd>R</kbd> to open the Run box.</li><li>Type <code>cmd</code> and press Enter.</li>
<li>In the window that opens, type <code>ipconfig</code> and press Enter.</li></ol>
<p>Your address is shown next to "IPv4 Address".</p>
<p>To verify you are connected, try <code>ping 8.8.8.8</code>.</p></article></body></html>'''

HTML_CONTACT = '''<!doctype html><html><head><meta charset="utf-8"><title>Contact us</title>
<script src="https://www.google.com/recaptcha/api.js" async defer></script></head><body>
<h1>Contact us</h1><p>Please verify you are human before sending your message.</p>
<form action="/contact" method="post"><textarea name="message"></textarea>
<div class="g-recaptcha" data-sitekey="6LeIxAcTAAAAAJcZVRqyHh71UMIEGNQ_MXjiZKhI"></div><button>Send</button></form>
<script>document.querySelector('form').addEventListener('submit', function (e) {
  if (!grecaptcha.getResponse()) { e.preventDefault(); alert('Please tick the box to verify you are not a robot.'); }
});</script></body></html>'''

HTML_INLINE = ('<!doctype html><html><head><meta charset="utf-8"><title>Holiday newsletter</title><style>body{font:16px sans-serif}</style></head><body>'
               '<h1>Holiday newsletter</h1><img alt="logo" src="data:image/png;base64,' + 'iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAYAAAAfFcSJAAAADUlEQVR42mNkYPhfDwAChwGA60e6kgAAAABJRU5ErkJggg==' * 40
               + '"><p>Offices are closed from 24 December.</p><script>window.dataLayer=window.dataLayer||[];function gtag(){dataLayer.push(arguments)}'
               'gtag("js",new Date());gtag("config","G-XXXXXXX");</script></body></html>')

REG_SETTINGS = 'Windows Registry Editor Version 5.00\r\n\r\n[HKEY_CURRENT_USER\\Software\\MyEditor\\Settings]\r\n"Theme"="dark"\r\n"FontSize"=dword:0000000e\r\n"RecentFolder"="C:\\\\Users\\\\me\\\\Documents"\r\n'

URL_FILE = '[InternetShortcut]\r\nURL=https://www.bbc.co.uk/news\r\nIconIndex=0\r\n'

MOD_CLASS = b'\xca\xfe\xba\xbe\x00\x00\x00\x41' + b'\x00' * 64
MODS_TOML = '''modLoader="javafml"
loaderVersion="[47,)"
license="MIT"
[[mods]]
modId="betterchests"
version="1.4.2"
displayName="Better Chests"
updateJSONURL="https://api.modrinth.com/updates/betterchests/forge_updates.json"
displayURL="https://discord.gg/betterchests"
description="Adds bigger chests. Report bugs on our Discord: https://discord.gg/betterchests"
'''


PY_TELEGRAM = """import os
import requests

TOKEN = os.environ['TELEGRAM_BOT_TOKEN']        # kept in the CI secret store, never in the file
CHAT = os.environ['TELEGRAM_CHAT_ID']


def notify(text):
    url = f'https://api.telegram.org/bot{TOKEN}/sendMessage'
    requests.post(url, json={'chat_id': CHAT, 'text': text}, timeout=10).raise_for_status()


if __name__ == '__main__':
    notify('Nightly build finished: all tests passed.')
"""
YML_CI = """name: Notify
on: [push]
jobs:
  notify:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - name: Post to the team channel
        env:
          GITHUB_TOKEN: ${{ secrets.GITHUB_TOKEN }}
          WEBHOOK: ${{ secrets.DISCORD_WEBHOOK }}   # https://discord.com/api/webhooks/<id>/<secret>
        run: |
          curl -H "Content-Type: application/json" -d '{"content":"Build passed"}' "$WEBHOOK"
"""
TXT_RUN = """Finding your Windows version

1. Press Win+R to open the Run dialog.
2. Type winver and click OK.

The version number is on the second line of the window that opens.
"""


def text_fixtures():
    """(file name, bytes, what it stands for)."""
    j = _zip([('META-INF/MANIFEST.MF', 'Manifest-Version: 1.0\nImplementation-Title: Better Chests\n'),
              ('META-INF/mods.toml', MODS_TOML), ('com/example/betterchests/Main.class', MOD_CLASS),
              ('com/example/betterchests/net/UpdateChecker.class', MOD_CLASS + b'https://api.modrinth.com/v2/project/betterchests/version'),
              ('assets/betterchests/lang/en_us.json', '{"block.betterchests.big": "Big Chest"}')])
    src = _zip([(f'project/src/module{i}.py', f'def f{i}(x):\n    return x * {i}\n') for i in range(60)]
               + [('project/README.md', '# Project\n\nRun `pip install -r requirements.txt`.\n'),
                  ('project/scripts/deploy.ps1', PS_ADMIN), ('project/build.bat', BAT_BUILD)])
    nested = _zip([('photos/2024.zip', _zip([(f'img{i}.txt', 'x' * 200) for i in range(5)])), ('notes.txt', 'holiday photos')])
    return [
        ('nightly-maintenance.ps1', PS_ADMIN.encode(), 'admin PowerShell: clean-up, service restart, download + install, scheduled task'),
        ('Microsoft.PowerShell_profile.ps1', PS_PROFILE.encode(), 'PowerShell profile'),
        ('install-dev-tools.ps1', PS_INSTALL.encode(), 'Chocolatey one-line installer (the official command)'),
        ('backup.bat', BAT_BACKUP.encode(), 'batch backup with net use, robocopy, reg add, schtasks'),
        ('build.cmd', BAT_BUILD.encode(), 'build script: curl download, powershell helper, start'),
        ('logon.vbs', VBS_LOGON.encode(), 'logon script mapping drives and printers'),
        ('tinylib.min.js', JS_MIN.encode(), 'minified library with atob and new Function'),
        ('bundle.js', JS_WEBPACK.encode(), 'webpack development bundle (eval per module)'),
        ('release.js', JS_NODE.encode(), 'Node release helper using child_process'),
        ('load_monthly.py', PY_TOOL.encode(), 'Python data loader: urllib, base64, subprocess'),
        ('login.html', HTML_LOGIN.encode(), 'ordinary sign-in page'),
        ('find-ip-address.html', HTML_HELP.encode(), 'help article that says press Win+R and type cmd'),
        ('contact.html', HTML_CONTACT.encode(), 'contact form with reCAPTCHA wording'),
        ('newsletter.html', HTML_INLINE.encode(), 'page with large inline base64 image and analytics'),
        ('editor-settings.reg', REG_SETTINGS.encode('utf-16'), 'registry export of an app\'s own settings'),
        ('BBC News.url', URL_FILE.encode(), 'internet shortcut to a news site'),
        ('telegram_notify.py', PY_TELEGRAM.encode(), 'build-status bot: Telegram API with a token from the environment'),
        ('ci-notify.yml', YML_CI.encode(), 'CI workflow: Discord webhook secret and GITHUB_TOKEN'),
        ('run-dialog-tip.txt', TXT_RUN.encode(), 'tip that says press Win+R to open the Run dialog'),
        ('Letter.docx', _docx('Dear customer, thank you for your order.',
                              '<Relationship Id="rId9" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/attachedTemplate" '
                              'Target="file:///C:/Users/Public/Templates/Letter.dotx" TargetMode="External"/>'),
         'Word document attached to a template on the same PC'),
        ('Report Q3.docx', _docx('Quarterly results were in line with the forecast.',
                                 '<Relationship Id="rId5" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/hyperlink" '
                                 'Target="https://www.example.org/q3" TargetMode="External"/>'), 'Word document with an external hyperlink'),
        ('Budget 2026.xlsx', _xlsx(), 'spreadsheet with formulas and a HYPERLINK'),
        ('Annual report.final.v2.pdf', _pdf(), 'PDF with a web link; several dots in the name'),
        ('Form.pdf', _pdf('<< /Fields [] /NeedAppearances true >>', '/AcroForm 6 0 R /OpenAction [3 0 R /Fit] '), 'PDF form that opens at page 1'),
        ('betterchests-1.20.1-1.4.2.jar', j, 'Minecraft mod with update URL and a Discord invite link'),
        ('project-main.zip', src, 'source archive with scripts inside'),
        ('Holiday photos.zip', nested, 'zip inside a zip'),
        ('Google Chrome.lnk', _lnk(r'..\..\..\Program Files\Google\Chrome\Application\chrome.exe', '--profile-directory="Profile 1"'), 'shortcut to a browser with arguments'),
        ('Run backup.lnk', _lnk(r'..\..\Windows\System32\WindowsPowerShell\v1.0\powershell.exe', r'-NoProfile -File "C:\Scripts\backup.ps1"'),
         'shortcut that runs a PowerShell script file'),
        ('notes.2026.txt', b'Meeting notes\n- renew the antivirus licence\n- powershell -enc is how the malware in the news started\n', 'plain notes'),
        ('requirements.txt', b'requests==2.32.3\npywebview==6.2.1\n', 'plain text'),
    ]


def program_fixtures():
    """Real, harmless programs already on this PC: (name to give the copy, source path, what it stands for)."""
    base = os.path.dirname(sys.executable)
    sp = os.path.join(base, 'Lib', 'site-packages')
    sysdir = os.path.join(os.environ.get('SystemRoot', r'C:\Windows'), 'System32')
    cands = [
        ('python.exe', sys.executable, 'signed interpreter'),
        ('pip.exe', os.path.join(base, 'Scripts', 'pip.exe'), 'unsigned script launcher with an appended zip'),
        ('pyinstaller.exe', os.path.join(base, 'Scripts', 'pyinstaller.exe'), 'unsigned script launcher'),
        ('run.exe', os.path.join(sp, 'PyInstaller', 'bootloader', 'Windows-64bit-intel', 'run.exe'), 'unsigned bootloader stub'),
        ('runw.exe', os.path.join(sp, 'PyInstaller', 'bootloader', 'Windows-64bit-intel', 'runw.exe'), 'unsigned windowed bootloader stub'),
        ('notepad.exe', os.path.join(sysdir, 'notepad.exe'), 'Windows program signed by catalog'),
        ('where.exe', os.path.join(sysdir, 'where.exe'), 'small Windows tool'),
        ('_brotli.pyd', os.path.join(sp, '_brotli.cp313-win_amd64.pyd'), 'unsigned extension DLL'),
        ('setup-mytool-1.2.0.exe', os.path.join(base, 'Scripts', 'pip.exe'), 'unsigned program named like an installer'),
    ]
    return [(n, p, w) for n, p, w in cands if os.path.isfile(p)]


def build(folder):
    """Writes the corpus into folder; returns [(path, description)]."""
    import shutil
    out = []
    for name, data, what in text_fixtures():
        p = os.path.join(folder, name)
        with open(p, 'wb') as f:
            f.write(data)
        out.append((p, what))
    for name, src, what in program_fixtures():
        p = os.path.join(folder, name)
        shutil.copyfile(src, p)
        out.append((p, what))
    return out
