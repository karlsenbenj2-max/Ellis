# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Riza Karlsen
"""Changes of Windows that PowerShell, VBScript, JScript and HTA make through .NET or script objects, and paths that are put together
first. Short lines that are only rated, never run; '~~' splits telling words so that no antivirus takes this file for what it describes."""
import time
import unittest

from tests import _env  # noqa: F401
from tests.test_start_up_ways import rate
import coderules as C

CV = r'Software\Micro~~soft\Win~~dows\Current~~Version'
UP = r'Microsoft\Windows\Start Menu\Programs\Start~~up'
FSO = 'Set fso = CreateObject("Scripting.FileSystem~~Object")\nSet sh = CreateObject("WScript.Sh~~ell")\n'
BAD = {
    'run key through .NET (ps1)': ('ps1', '[Micro~~soft.Win32.Registry]::Set~~Value("HKEY_CURRENT_USER\\' + CV + r'\Ru~~n", "Update", "$env:TEMP\svc.exe")'),
    'run key through .NET, opened first (ps1)': ('ps1', '$k = [Micro~~soft.Win32.Registry]::CurrentUser.OpenSub~~Key("' + CV + r'\Ru~~n", $true)' + '\n$k.Set~~Value("Update", "$env:TEMP\\svc.exe")\n$k.Close()'),
    'run key, path in a name (ps1)': ('ps1', '$p = "HKCU:\\' + CV + r'\Ru~~n"' + '\n$f = Join-Path $env:APPDATA "svc.exe"\nSet-Item~~Property -Path $p -Name "Update" -Value $f'),
    'run key, options in a table (ps1)': ('ps1', '$a = @{\n  Path = "HKCU:\\' + CV + r'\Ru~~n"' + '\n  Name = "Update"\n  Value = "$env:TEMP\\svc.exe"\n}\nNew-Item~~Property @a'),
    'copies itself to the start-up folder (ps1, .NET)': ('ps1', '[IO.File]::Co~~py($PSCommandPath, "$env:APPDATA\\' + UP + '\\svc.ps1", $true)'),
    'copies itself to the start-up folder, in names (ps1)': ('ps1', '$d = [Environment]::GetFolder~~Path("Start~~up")\n$t = Join-Path $d "svc.ps1"\nCopy-Item $PSCommandPath $t'),
    'written into the start-up folder (ps1, .NET)': ('ps1', '[System.IO.File]::WriteAll~~Bytes("$env:APPDATA\\' + UP + '\\svc.exe", $bytes)'),
    'copies itself to USB (ps1)': ('ps1', 'Get-CimInstance Win32_LogicalDisk -Filter "DriveType=2" | ForEach-Object {\n  Copy-Item $PSCommandPath ($_.DeviceID + "\\photos.ps1")\n}'),
    'copies itself to USB (ps1, .NET)': ('ps1', 'foreach ($d in [IO.DriveInfo]::GetDrives()) {\n  if ($d.DriveType -eq "Remo~~vable") {\n    [IO.File]::Co~~py($MyInvocation.MyCommand.Path, $d.Name + "photos.ps1")\n  }\n}'),
    'run key (vbs)': ('vbs', FSO + 'sh.RegWr~~ite "HKCU\\' + CV + r'\Ru~~n\Update", sh.ExpandEnvironmentStrings("%TEMP%") & "\svc.vbs"'),
    'run key, itself (vbs)': ('vbs', FSO + 't = sh.ExpandEnvironmentStrings("%APPDATA%") & "\\svc.vbs"\nfso.Copy~~File WScript.ScriptFull~~Name, t, True\nsh.RegWr~~ite "HKCU\\' + CV + r'\Ru~~n\Update", "wscript.exe """ & t & """"'),
    'copies itself to the start-up folder (vbs)': ('vbs', FSO + 'fso.Copy~~File WScript.ScriptFull~~Name, sh.SpecialFolders("Start~~up") & "\\svc.vbs", True'),
    'copies itself to the start-up folder, in names (vbs)': ('vbs', FSO + 'd = sh.SpecialFolders("Start~~up")\nme1 = WScript.ScriptFull~~Name\nfso.Copy~~File me1, d & "\\svc.vbs"'),
    'written into the start-up folder (vbs)': ('vbs', FSO + 'Set f = fso.CreateText~~File(sh.SpecialFolders("Start~~up") & "\\svc.vbs", True)\nf.Write code\nf.Close'),
    'copies itself to USB (vbs)': ('vbs', FSO + 'For Each d In fso.Drives\n  If d.DriveType = 1 And d.IsReady Then\n    fso.Copy~~File WScript.ScriptFull~~Name, d.DriveLetter & ":\\photos.vbs", True\n  End If\nNext'),
    'security sites out of reach (vbs)': ('vbs', FSO + 'Set f = fso.OpenText~~File("C:\\Windows\\System32\\drivers\\etc\\ho~~sts", 8)\nf.WriteLine "127.0.0.1 www.virus~~total.com"\nf.WriteLine "127.0.0.1 malware~~bytes.com"'),
    'copies itself to the start-up folder (jse)': ('js', 'var fso = new ActiveXObject("Scripting.FileSystem~~Object"), sh = new ActiveXObject("WScript.Sh~~ell");\nfso.Copy~~File(WScript.ScriptFull~~Name, sh.SpecialFolders("Start~~up") + "\\\\svc.js", true);'),
    'run key (hta)': ('hta', '<script language="VBScript">\nSet sh = CreateObject("WScript.Sh~~ell")\nsh.RegWr~~ite "HKCU\\' + CV + r'\Ru~~n\Update", "ms~~hta.exe " & sh.ExpandEnvironmentStrings("%APPDATA%") & "\svc.hta"' + '\n</script>'),
    'task manager (vbs)': ('vbs', FSO + 'sh.RegWr~~ite "HKCU\\' + CV + r'\Poli~~cies\System\DisableTask~~Mgr", 1, "REG_DWORD"'),
}
OK = {
    'own setting through .NET (ps1)': ('ps1', '[Microsoft.Win32.Registry]::SetValue("HKEY_CURRENT_USER\\Software\\MyApp", "Theme", "dark")'),
    'installed program starts with Windows (ps1)': ('ps1', '$k = [Microsoft.Win32.Registry]::CurrentUser.OpenSubKey("' + CV + r'\Run", $true)' + '\n$k.SetValue("MyApp", "C:\\Program Files\\MyApp\\MyApp.exe")'),
    'reads what starts (ps1)': ('ps1', '$p = "HKCU:\\' + CV + r'\Run"' + '\nGet-ItemProperty $p | Out-File "$env:TEMP\\list.txt"'),
    'backup to USB (ps1)': ('ps1', 'Get-CimInstance Win32_LogicalDisk -Filter "DriveType=2" | ForEach-Object {\n  Copy-Item "$HOME\\Documents\\a.docx" ($_.DeviceID + "\\a.docx")\n}'),
    'copies a tool to a stick (ps1)': ('ps1', 'foreach ($d in [IO.DriveInfo]::GetDrives()) {\n  if ($d.DriveType -eq "Removable") { [IO.File]::Copy("C:\\Program Files\\MyApp\\portable.exe", $d.Name + "portable.exe") }\n}'),
    'starts itself again (ps1)': ('ps1', 'Start-Process powershell.exe "-File `"$PSCommandPath`"" -Verb RunAs'),
    'installs itself (ps1)': ('ps1', 'Copy-Item $PSCommandPath "$env:ProgramFiles\\MyApp\\update.ps1"'),
    'shortcut in the start-up folder (vbs)': ('vbs', FSO + 'Set l = sh.CreateShortcut(sh.SpecialFolders("Startup") & "\\MyApp.lnk")\nl.TargetPath = "C:\\Program Files\\MyApp\\MyApp.exe"\nl.Save'),
    'own setting (vbs)': ('vbs', FSO + 'sh.RegWrite "HKCU\\Software\\MyApp\\Theme", "dark"'),
    'copies a file (vbs)': ('vbs', FSO + 'fso.CopyFile "a.txt", "D:\\backup\\a.txt"'),
    'installs a script (vbs)': ('vbs', FSO + 'fso.CopyFile WScript.ScriptFullName, "C:\\Program Files\\MyApp\\update.vbs", True'),
    'development hosts (vbs)': ('vbs', FSO + 'Set f = fso.OpenTextFile("C:\\Windows\\System32\\drivers\\etc\\hosts", 8)\nf.WriteLine "127.0.0.1 myapp.test"'),
}


class ThroughObjects(unittest.TestCase):
    def test_harmful_changes_are_found(self):
        for name, (ext, text) in BAD.items():
            with self.subTest(name):
                self.assertNotEqual(rate(ext, text)['level'], 'low')

    def test_everyday_changes_stay_low(self):
        for name, (ext, text) in OK.items():
            with self.subTest(name):
                r = rate(ext, text)
                self.assertEqual(r['level'], 'low', r['reasons'])

    def test_paths_written_as_one(self):
        for text, want in (('$a = join-path $env:temp "b.txt"', '$a = "$env:temp\\b.txt"'), ("join-path -path 'c:\\a\\' -childpath '\\b'", ' "c:\\a\\b"'),
                           ('[io.path]::combine($env:appdata, "a.txt")', ' "$env:appdata\\a.txt"'), ('[environment]::getfolderpath("applicationdata")', '"$env:appdata"'),
                           ('join-path (get-item .).fullname "a"', 'join-path (get-item .).fullname "a"'), ('join-path $a.b "c"', 'join-path $a.b "c"')):
            with self.subTest(text):
                self.assertEqual(C._joined(text), want)

    def test_hostile_texts_take_no_time(self):
        for text in ('join-path ' * 100000, 'join-path $a ' * 60000, "join-path '" + 'a' * 250 + "' " * 300, '[io.path]::combine(' * 60000, 'getfolderpath(' + '[environment]::getfolderpath("' * 40000,
                     '\n'.join(f'$a{i} = join-path $a{i + 1} "$a{i + 1}"' for i in range(4000))):
            with self.subTest(text[:30]):
                a = time.perf_counter()
                C._filled(C._joined(C._filled(C._joined(text))))
                self.assertLess(time.perf_counter() - a, 5)


if __name__ == '__main__':
    unittest.main()
