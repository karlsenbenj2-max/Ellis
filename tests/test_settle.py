# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Riza Karlsen
"""Programs that put a copy of themselves in a folder and let Windows start that copy (settle.py). The samples are fragments that could not work as they
stand, their telling words are split up here, and nothing is run."""
import time
import unittest

from tests import _env  # noqa: F401  (own data folder)
import engine as E
import settle as S


def P(s):
    return s.replace('~~', '')


RUN = 'Software\\\\Micro~~soft\\\\Windows\\\\Current~~Version\\\\Run'
UP = 'Micro~~soft/Windows/Start Menu/Programs/Start~~up'
J = "require('child_pro~~cess')"
PY = "import shutil,sys,os,winreg\nd=os.environ['APPDATA']+'/Upd/upd.exe'\nshutil.copyfile(sys.executable,d)\n"
KEY = "k=winreg.OpenKey(winreg.HKEY_CURRENT_USER,'" + RUN + "',0,winreg.KEY_SET_VALUE)\nwinreg.Set~~ValueEx(k,'Upd',0,winreg.REG_SZ,d)\n"
STAYS = {
 'py run key': ('x.py', PY + KEY),
 'py name first': ('x.py', "me=os.path.abspath(__file__)\nshutil.copy2(me,os.path.join(D,'upd.pyw'))\n" + KEY.replace(',d)', ",os.path.join(D,'upd.pyw'))")),
 'py startup': ('x.py', "import shutil,sys,os\nshutil.copy(__file__,os.environ['APPDATA']+'/" + UP + "/upd.pyw')"),
 'py startup name': ('x.py', "import shutil,sys,os\nt=os.path.join(os.environ['APPDATA'],'" + UP + "','upd.exe')\nshutil.copy(sys.argv[0],t)"),
 'py task': ('x.py', PY + "os.sys~~tem(f'schta~~sks /create /sc onlogon /tn Upd /tr {d}')"),
 'js reg': ('x.js', "const cp=" + J + ";const d=process.env.APPDATA+'/upd.exe';fs.copyFileSync(process.execPath,d);cp.ex~~ec('reg add HKCU\\\\" + RUN + " /v Upd /d '+d)"),
 'go': ('x.go', 'p,_:=os.Executable()\nd:=os.Getenv("APPDATA")+"\\\\upd.exe"\ns,_:=os.Open(p)\no,_:=os.Create(d)\nio.Copy(o,s)\nk,_:=registry.OpenKey(registry.CURRENT_USER,`' + RUN.replace('\\\\', '\\') + '`,registry.SET_VALUE)\nk.SetString~~Value("Upd",d)'),
 'cs': ('x.cs', 'var d=Path.Combine(A,"upd.exe");File.Copy(Application.ExecutablePath,d,true);var k=Registry.CurrentUser.OpenSubKey(@"' + RUN.replace('\\\\', '\\') + '",true);k.Set~~Value("Upd",d);'),
 'rust': ('x.rs', 'let me=std::env::current_exe().unwrap();\nlet d=dir.join("upd.exe");\nfs::copy(&me,&d);\nlet k=hkcu.open_subkey_with_flags("' + RUN + '",KEY_WRITE).unwrap();\nk.set_value("Upd",&d);')}
HIDDEN = {
 'py attrib': ('x.py', PY + "os.sys~~tem('att~~rib +h '+d)\n" + KEY),
 'py call': ('x.py', PY + "ctypes.windll.kernel32.SetFile~~AttributesW(d,2)\n" + KEY),
 'cs': ('x.cs', STAYS['cs'][1] + 'File.SetAttr~~ibutes(d,FileAttributes.Hidden);')}
OK = {
 'autostart of its own': ('x.py', "import winreg,sys\n" + KEY.replace(',d)', ',sys.executable)')),
 'copy for an update': ('x.py', "import shutil,sys\nshutil.copy(sys.executable,'old.exe')\nprint('saved')"),
 # (an older rule gives 25: a program in AppData and a Run key close together)
 'other file starts': ('x.py', PY + 'x=1\n' * 200 + KEY.replace(',d)', ",tray)")),
 'copies a template': ('x.py', "import shutil,os\nshutil.copy('tray.lnk',os.environ['APPDATA']+'/" + UP + "/tray.lnk')"),
 'takes it away': ('x.py', PY + "k=winreg.OpenKey(winreg.HKEY_CURRENT_USER,'" + RUN + "')\nwinreg.Delete~~Value(k,'Upd')"),
 'hides something else': ('x.py', PY + "os.sys~~tem('att~~rib +h cache.db')\n"),
 'electron': ('x.js', "app.setLoginItemSettings({openAtLogin:settings.autostart})")}

KEY1 = 'Software\\Micro~~soft\\Windows\\Current~~Version\\Run'
UP1 = 'Micro~~soft\\Windows\\Start Menu\\Programs\\Start~~up'
PS1 = '$d="$env:APPDATA\\u.ps1"\nCopy-Item $PSCommandPath $d\n'
SET1 = 'Set-Item~~Property "HKCU:\\' + KEY1 + '" U "power~~shell -File $d"'
VB1 = 'd=s.ExpandEnvironmentStrings("%APPDATA%")&"\\u.vbs"\nf.CopyFile WScript.ScriptFullName,d\n'
VB2 = 's.Reg~~Write "HKCU\\' + KEY1 + '\\U",d'
FAR = 'x=1\n' * 300
SCRIPTS = {
 'ps': ('x.ps1', PS1 + '(Get-Item $d).Attributes="Hidden"\n' + SET1),
 'ps far apart': ('x.ps1', '$me=$MyInvocation.MyCommand.Path\n$d="$env:APPDATA\\u.ps1"\nCopy-Item -Path $me -Destination $d\n' + '$' + FAR.replace('\nx', '\n$x')[:-1] + '\natt~~rib +h +s $d\n' + SET1),
 'ps task': ('x.ps1', PS1 + '(Get-Item $d -Force).Attributes += "Hidden"\n$a=New-Scheduled~~TaskAction -Execute power~~shell.exe -Argument "-File $d"\nRegister-Scheduled~~Task U -Action $a -Trigger $t'),
 'bat': ('x.bat', 'set d=%APPDATA%\\u.bat\ncopy "%~f0" "%d%"\natt~~rib +h "%d%"\nreg add HKCU\\' + KEY1 + ' /v U /d "%d%" /f'),
 'bat far apart': ('x.bat', 'copy "%~f0" "%APPDATA%\\u.bat"\n' + 'echo a\n' * 200 + 'att~~rib +h +s "%APPDATA%\\u.bat"\nreg add HKCU\\' + KEY1 + ' /v U /d "%APPDATA%\\u.bat" /f'),
 'bat startup': ('x.bat', 'copy "%~f0" "%APPDATA%\\' + UP1 + '\\u.bat"\natt~~rib +h "%APPDATA%\\' + UP1 + '\\u.bat"'),
 'vbs': ('x.vbs', VB1 + 'f.GetFile(d).Attributes=2\n' + VB2),
 'vbs far apart': ('x.vbs', VB1 + FAR + 'f.GetFile(d).Attributes=2\n' + VB2),
 'jscript': ('x.js', 'var s=new Active~~XObject("WScript.Shell"),f=new Active~~XObject("Scripting.FileSystemObject");var d=s.ExpandEnvironmentStrings("%APPDATA%")+"\\\\u.js";f.CopyFile(WScript.ScriptFullName,d);f.GetFile(d).Attributes=2;s.Reg~~Write("HKCU\\\\' + KEY1.replace('\\', '\\\\') + '\\\\U",d);'),
 'ahk': ('x.ahk', 'd := A_AppData "\\u.exe"\nFileCopy(A_ScriptFullPath, d)\nFileSetAttrib("+H", d)\nReg~~Write(d, "REG_SZ", "HKCU\\' + KEY1 + '", "U")'),
 'ahk old': ('x.ahk', 'FileCopy, %A_ScriptFullPath%, %A_Startup%\\u.exe\nFileSetAttrib, +H, %A_Startup%\\u.exe'),
 'au3': ('x.au3', '$d = @AppDataDir & "\\u.exe"\nFileCopy(@ScriptFullPath, $d)\nFileSetAttrib($d, "+H")\nReg~~Write("HKCU\\' + KEY1 + '", "U", "REG_SZ", $d)')}
FINE = {
 'ps installs a tool': ('x.ps1', 'Copy-Item "$PSScriptRoot\\tool.exe" "$env:LOCALAPPDATA\\Tool\\tool.exe"\nWrite-Host done'),
 'ps saves itself': ('x.ps1', 'Copy-Item $PSCommandPath "$env:TEMP\\old.ps1"\n(Get-Item "$env:TEMP\\old.ps1").Attributes="Hidden"'),
 'ps takes it away': ('x.ps1', PS1 + 'Remove-Item~~Property "HKCU:\\' + KEY1 + '" U'),
 'bat hides a folder': ('x.bat', 'copy "%~dp0tool.exe" "%ProgramFiles%\\Tool\\"\natt~~rib +h "%ProgramFiles%\\Tool\\cache"'),
 'ahk shortcut': ('x.ahk', 'FileCreateShortcut(A_ScriptFullPath, A_Startup "\\u.lnk")')}


def rate(name, text):
    r = E.new_result('')
    E.analyze_blob(r, name, P(text).encode(), E.new_ctx(), 0)
    E.finalize(r)
    return r['score'], [x[1] for x in r['reasons']]


class Settles(unittest.TestCase):
    def test_a_copy_of_its_own_that_starts_with_windows(self):
        for k, (name, text) in STAYS.items():
            with self.subTest(k):
                self.assertEqual(S.signs(E.ext_of(name), P(text)), [(25, S.STAYS)])
                score, why = rate(name, text)
                self.assertEqual(why.count(S.STAYS), 1)
                self.assertTrue(20 <= score < 45, score)

    def test_a_copy_that_is_hidden_as_well(self):
        for k, (name, text) in HIDDEN.items():
            with self.subTest(k):
                score, why = rate(name, text)
                self.assertIn(S.HIDES, why)
                self.assertGreaterEqual(score, 45)

    def test_scripts_that_hide_their_copy(self):
        for k, (name, text) in SCRIPTS.items():
            with self.subTest(k):
                score, why = rate(name, text)
                self.assertIn(S.HIDES, why)
                self.assertEqual(why.count(S.STAYS), 1)
                self.assertGreaterEqual(score, 45)

    def test_the_same_without_hiding_stays_medium(self):
        for k in ('ps', 'bat', 'vbs far apart', 'ahk', 'au3'):
            with self.subTest(k):
                name, text = SCRIPTS[k]
                score, why = rate(name, '\n'.join(x for x in text.split('\n') if 'ttrib' not in x and 'att~~rib' not in x))
                self.assertIn(S.STAYS, why)
                self.assertTrue(20 <= score < 45, score)

    def test_ordinary_scripts_get_nothing(self):
        for k, (name, text) in FINE.items():
            with self.subTest(k):
                self.assertFalse({S.STAYS, S.HIDES} & set(rate(name, text)[1]))

    def test_ordinary_programs_get_nothing(self):
        for k, (name, text) in OK.items():
            with self.subTest(k):
                self.assertEqual(S.signs(E.ext_of(name), P(text)), [])
                self.assertLess(rate(name, text)[0], 26 if k == 'other file starts' else 20)

    def test_a_folder_with_a_short_name_is_no_drive(self):
        """os.path.join(d, ...) was read as a drive of a loop, and so as a program that copies itself to USB sticks."""
        usb = lambda text: [x for x in rate('x.py', text)[1] if 'USB' in x]
        for x in ("shutil.copy2(__file__,os.path.join(d,'a.pyw'))", "shutil.copy(sys.argv[0],d+'\\\\a.pyw')"):
            with self.subTest(x):
                self.assertEqual(usb('import os,shutil,sys\n' + x), [])
                self.assertTrue(usb('import os,shutil,sys,string\nfor d in [x+":" for x in string.ascii_uppercase]:\n  if os.path.exists(d):\n    ' + x))

    def test_start_with_windows_is_no_weaker_security(self):
        text = "const cp=" + J + ";cp.ex~~ec('reg add HKCU\\\\" + RUN + " /v Tray /d '+process.execPath)"
        self.assertFalse([x for x in rate('x.js', text)[1] if x.startswith('weakens')])

    def test_hostile_files_do_not_take_long(self):
        for k in ('py run key', 'js reg', 'go', 'cs'):
            with self.subTest(k):
                name, text = STAYS[k]
                start = time.perf_counter()
                S.signs(E.ext_of(name), P(text.replace(',d)', ',e)').replace('+d)', '+e)')) * (1_000_000 // len(text)))
                self.assertLess(time.perf_counter() - start, 5)
        for k in ('ps', 'bat far apart', 'vbs', 'au3'):
            with self.subTest(k):
                name, text = SCRIPTS[k]
                start = time.perf_counter()
                S.signs(E.ext_of(name), P(text.replace('u.bat" /f', 'w.bat" /f').replace(',d', ',e').replace('$d)', '$e)')) * (1_000_000 // len(text)))
                self.assertLess(time.perf_counter() - start, 5)


if __name__ == '__main__':
    unittest.main()
