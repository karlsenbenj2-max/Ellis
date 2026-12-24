# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Riza Karlsen
# End-to-end test of the native Setup and uninstaller, entirely inside a sandbox:
# ELLIS_SETUP_SANDBOX moves registry keys to HKCU\Software\EllisSetupSandbox and shortcuts/tripwires into a folder;
# ELLIS_DATA_DIR is a scratch data folder. The installed Ellis is never launched (no --launch).
#   powershell -NoProfile -ExecutionPolicy Bypass -File native\tests\setup-e2e.ps1 -Exe native\build\publish\Ellis.exe
# Exit code: the number of failed checks.
param([Parameter(Mandatory = $true)][string]$Exe)
$ErrorActionPreference = 'Continue'
$Exe = (Resolve-Path -LiteralPath $Exe).Path
$s = Join-Path $env:TEMP ('ellis-setup-e2e-' + [guid]::NewGuid().ToString('N').Substring(0, 8))
# %TEMP% can be a short 8.3 name (it is on GitHub's build machines). Setup writes full names to the registry
# and the shortcuts, so compare against the full name of the same folder.
New-Item -ItemType Directory $s -Force | Out-Null
Add-Type -Namespace EllisTest -Name Paths -MemberDefinition '[DllImport("kernel32.dll", CharSet = CharSet.Unicode)] public static extern uint GetLongPathName(string s, System.Text.StringBuilder b, uint n);'
$long = New-Object System.Text.StringBuilder 1024
if ([EllisTest.Paths]::GetLongPathName($s, $long, 1024) -gt 0) { $s = $long.ToString() }
$sb = "$s\sandbox"; $dd = "$s\data"
Remove-Item $sb, $dd -Recurse -Force -ErrorAction SilentlyContinue
Remove-Item 'HKCU:\Software\EllisSetupSandbox' -Recurse -Force -ErrorAction SilentlyContinue
New-Item -ItemType Directory $sb, $dd -Force | Out-Null
$env:ELLIS_SETUP_SANDBOX = $sb; $env:ELLIS_DATA_DIR = $dd
New-Item -ItemType Directory "$s\bin" -Force | Out-Null
$setup = "$s\bin\Ellis-Setup-test.exe"                # the name makes it run as Setup
Copy-Item -LiteralPath $Exe -Destination $setup
$fail = 0
function Check($what, $ok) { if ($ok) { "PASS  $what" } else { "FAIL  $what"; $script:fail++ } }
function RunExe($exe, $argList) { $p = Start-Process $exe -ArgumentList $argList -PassThru -Wait; return $p.ExitCode }
$root = 'HKCU:\Software\EllisSetupSandbox\Software\Microsoft\Windows\CurrentVersion'
$inst = "$sb\Programs\Ellis"

# 1. a silent install must be refused without --accept-terms
Check 'silent without --accept-terms exits 2' ((RunExe $setup @('--silent')) -eq 2)
Check '... and installs nothing' (-not (Test-Path $inst))
Check 'bad argument exits 2' ((RunExe $setup @('--bogus')) -eq 2)

# 2. silent install with desktop shortcut and start-up
Check 'silent install exits 0' ((RunExe $setup @('--silent', '--accept-terms', '--desktop-shortcut', '--autostart')) -eq 0)
Check 'Ellis.exe installed (same bytes as Setup)' ((Get-FileHash "$inst\Ellis.exe").Hash -eq (Get-FileHash $setup).Hash)
$ver = (Get-Item -LiteralPath $setup).VersionInfo.ProductVersion
Check "file list written for $ver" ((Get-Content "$inst\installed-files.txt" -First 1) -like "# Ellis $ver *")
Check 'no staging or old folders left' (-not (Test-Path "$inst\.setup-staging") -and -not (Test-Path "$inst\.setup-old"))
$u = Get-ItemProperty "$root\Uninstall\Ellis" -ErrorAction SilentlyContinue
Check "Apps entry: version $ver" ($u.DisplayVersion -eq $ver)
Check 'Apps entry: uninstall command' ($u.UninstallString -eq "`"$inst\Ellis.exe`" --uninstall")
Check 'Apps entry: install folder' ($u.InstallLocation -eq $inst)
Check 'Run value starts the tray' ((Get-ItemProperty "$root\Run").Ellis -eq "`"$inst\Ellis.exe`" --tray")
$sh = New-Object -ComObject WScript.Shell
Check 'Start menu shortcut points at Ellis.exe' ($sh.CreateShortcut("$sb\StartMenu\Ellis.lnk").TargetPath -eq "$inst\Ellis.exe")
Check 'desktop shortcut made' (Test-Path "$sb\Desktop\Ellis.lnk")
Check 'agreement recorded in the data folder' ((Get-Content "$dd\agreement.txt") -match "\|Ellis Setup $ver \(Setup --accept-terms\)\|terms version \d+\|")

# 3. --update: rules already agreed, so it installs silently and keeps the shortcuts and start-up entry
Check 'update exits 0' ((RunExe $setup @('--update')) -eq 0)
Check 'update kept the desktop shortcut' (Test-Path "$sb\Desktop\Ellis.lnk")
Check 'update kept the Run value' ([bool](Get-ItemProperty "$root\Run" -ErrorAction SilentlyContinue).Ellis)

# 3b. ... and does not put back a Start menu shortcut the user took away
Remove-Item -LiteralPath "$sb\StartMenu\Ellis.lnk"
Check 'a second update exits 0' ((RunExe $setup @('--update')) -eq 0)
Check 'update left the Start menu alone' (-not (Test-Path "$sb\StartMenu\Ellis.lnk"))

# 3c. another folder: Ellis moves there, and the copy in the first folder does not stay behind; then back again
$moved = "$sb\Moved\Ellis"
foreach ($to in $moved, $inst) {
    $from = if ($to -eq $moved) { $inst } else { $moved }
    Check "install into $to exits 0" ((RunExe $setup @('--silent', '--accept-terms', '--desktop-shortcut', '--autostart', '--dir', $to)) -eq 0)
    Check '... Ellis is there, and gone from the other folder' ((Test-Path "$to\Ellis.exe") -and -not (Test-Path $from))
    Check '... the Apps entry and the Run value name the new folder' (((Get-ItemProperty "$root\Uninstall\Ellis").InstallLocation -eq $to) -and ((Get-ItemProperty "$root\Run").Ellis -eq "`"$to\Ellis.exe`" --tray"))
    Check '... and so do the shortcuts' (($sh.CreateShortcut("$sb\StartMenu\Ellis.lnk").TargetPath -eq "$to\Ellis.exe") -and ($sh.CreateShortcut("$sb\Desktop\Ellis.lnk").TargetPath -eq "$to\Ellis.exe"))
    Check '... the data stays' (Test-Path "$dd\agreement.txt")
}

# 4. upgrade over a web-version (1.6.0) install: its _internal folder and uninstall.exe go, nothing else does
$old = "$sb\Old\Ellis"
New-Item -ItemType Directory "$old\_internal\sub" -Force | Out-Null
Set-Content "$old\Ellis.exe" 'stand-in for the 1.6.0 exe; never run'
Set-Content "$old\uninstall.exe" 'stand-in; never run'
Set-Content "$old\_internal\sub\x.dll" 'stand-in'
Set-Content "$old\installed-files.txt" "# Ellis 1.6.0 - files written by Setup. uninstall.exe removes exactly these.`nEllis.exe`n_internal\sub\x.dll`nuninstall.exe"
Set-Content "$old\my-notes.txt" 'not ours: must stay'
Check 'upgrade over 1.6.0 exits 0' ((RunExe $setup @('--silent', '--accept-terms', '--dir', $old, '--no-register')) -eq 0)
Check 'old _internal removed' (-not (Test-Path "$old\_internal"))
Check 'old uninstall.exe removed' (-not (Test-Path "$old\uninstall.exe"))
Check 'new Ellis.exe in place' ((Get-Item "$old\Ellis.exe").Length -eq (Get-Item $setup).Length)
Check 'a file that is not ours stays' (Test-Path "$old\my-notes.txt")

# 5. folder checks refuse system and personal folders
Check 'refuses the Windows folder' ((RunExe $setup @('--silent', '--accept-terms', '--no-register', '--dir', 'C:\Windows\Ellis')) -eq 1)
Check 'refuses the profile folder' ((RunExe $setup @('--silent', '--accept-terms', '--no-register', '--dir', $env:USERPROFILE)) -eq 1)

# 6. uninstall (quiet): runs from a temp copy, removes exactly what is ours
New-Item -ItemType Directory "$sb\Profile\Documents" -Force | Out-Null
Set-Content "$sb\Profile\Documents\!AAA Ellis tripwire - do not edit.docx" 'stand-in tripwire'
Check 'uninstall refuses a non-Ellis folder (exit 3)' ((RunExe "$inst\Ellis.exe" @('--uninstall', '--quiet', '--install-dir', $env:USERPROFILE)) -eq 3)
Check 'uninstall starts (exit 0)' ((RunExe "$inst\Ellis.exe" @('--uninstall', '--quiet')) -eq 0)
$gone = $false; for ($i = 0; $i -lt 60; $i++) { if (-not (Test-Path $inst)) { $gone = $true; break }; Start-Sleep -Milliseconds 500 }
Check 'install folder removed' $gone
Check 'Apps entry removed' (-not (Test-Path "$root\Uninstall\Ellis"))
Check 'Run value removed' (-not (Get-ItemProperty "$root\Run" -ErrorAction SilentlyContinue).Ellis)
Check 'shortcuts removed' (-not (Test-Path "$sb\StartMenu\Ellis.lnk") -and -not (Test-Path "$sb\Desktop\Ellis.lnk"))
Check 'tripwire removed' (-not (Test-Path "$sb\Profile\Documents\!AAA Ellis tripwire - do not edit.docx"))
Check 'data folder kept' (Test-Path "$dd\agreement.txt")
# the temp copy deletes itself once it has exited (an antivirus scan of the new file can hold it a little longer)
$clean = $false; for ($i = 0; $i -lt 90; $i++) { if (-not (Get-ChildItem $env:TEMP -Directory -Filter 'Ellis-uninstall-*' -ErrorAction SilentlyContinue)) { $clean = $true; break }; Start-Sleep 1 }
Check 'temp copy of the uninstaller cleaned up' $clean

# 7. uninstall with --files-only on the upgraded folder: the user's own file stays
Check 'files-only uninstall exits 0' ((RunExe $Exe @('--uninstall', '--quiet', '--files-only', '--install-dir', $old)) -eq 0)
Check 'files-only: program removed, my-notes.txt kept' (-not (Test-Path "$old\Ellis.exe") -and (Test-Path "$old\my-notes.txt"))

Remove-Item 'HKCU:\Software\EllisSetupSandbox' -Recurse -Force -ErrorAction SilentlyContinue
Remove-Item -LiteralPath $s -Recurse -Force -ErrorAction SilentlyContinue
"failures: $fail"
exit $fail
