# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Riza Karlsen
"""Scripts that start programs, or themselves, without end until the PC stops responding, and the ones that look alike and do no harm:
watchdogs, menus and setups that start themselves once more as an administrator. The texts are rated in memory only. They are never
written to a file and never run; '~~' splits their telling words."""
import base64
import os
import sys
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from tests import _env                                                  # noqa: F401  (sets the data folder)
import coderules as C
import engine as E
import syscheck as S
from tests import test_code_rules as T
from tests.test_file_techniques import rate, why
from tests.test_running_code import plain

ACT = 'starts itself again and again until the PC stops responding'
HARMFUL = {
    'pipe.bat': '@echo off\n%0|%0',
    'pipe in one line.bat': '@echo off & %0|%0',
    'itself.bat': '@echo off\n:a\nst~~art "" "%~f0"\ngoto a',
    'itself in one line.bat': ':a & st~~art "" %0 & goto a',
    'itself, with text between.cmd': ':again\nst~~art cmd /c "%~dpnx0"\necho hello\ncls\ngoto :again',
    'itself twice.bat': '@echo off\nst~~art "" "%~f0"\nst~~art "" "%~f0"',
    'windows.bat': '@echo off\n:x\nst~~art cmd.exe\nst~~art calc.exe\ngoto x',
    'counts without end.bat': 'for /l %%i in (0,0,1) do st~~art cmd',
    'loop.ps1': 'while ($true) { Start-Pro~~cess notepad.exe }',
    'loop of two.ps1': 'while(1){\n  Start-Pro~~cess cmd\n  Start-Pro~~cess calc\n}',
    'for ever.ps1': 'for(;;){ saps powershell }',
    'do.ps1': 'do { Start-Pro~~cess mspaint } while ($true)',
    'itself twice.ps1': 'Start-Pro~~cess powershell -ArgumentList "-File $PSCommandPath"\nStart-Pro~~cess powershell -ArgumentList "-File $PSCommandPath"',
    'loop.vbs': 'Set sh = CreateOb~~ject("WScr~~ipt.Sh~~ell")\nDo\n  sh.Run "C:\\Windows\\notepad.exe"\nLoop',
    'itself.vbs': 'Set sh = CreateOb~~ject("WScr~~ipt.Sh~~ell")\nWhile True\n  sh.Run WScript.ScriptFullName\nWend',
    'one line.vbs': 'Do:CreateOb~~ject("WScr~~ipt.Sh~~ell").Run "calc":Loop',
    'loop.js': 'var s = new ActiveXOb~~ject("WScr~~ipt.Sh~~ell");\nwhile (true) { s.Run("calc"); }',
    'node.js': 'const {spawn} = require("child_pro~~cess");\nfor (;;) {\n  spawn(process.execPath, [__filename]);\n}',
    'fork.py': 'import os\nwhile True:\n    os.fork()',
    'one line.py': 'import os\nwhile 1: os.fork()',
    'itself.py': 'import subprocess, sys\ndef go():\n    while True:\n        subprocess.Popen([sys.executable, __file__])\n\ngo()',
    'start.py': 'import os\nwhile True:\n    os.system("start cmd")\n    os.system("start calc")\nprint(1)',
}
HARMLESS = {
    'as administrator.bat': '@echo off\nnet session >nul 2>&1\nif %errorlevel%==0 goto ok\nst~~art "" "%~f0" admin\ngoto :eof\n:ok\necho ok',
    'as administrator, end.bat': 'if exist x.txt goto ok\nst~~art "" "%~f0"\ngoto end\n:ok\necho ok\n:end',
    'one of two.bat': 'if exist a (\n  st~~art "" "%~f0" a\n) else (\n  st~~art "" "%~f0" b\n)\nexit',
    'watchdog.bat': ':loop\nst~~art /wait server.exe\ngoto loop',
    'every minute.bat': ':loop\nst~~art "" check.exe\ntimeout /t 60 /nobreak\ngoto loop',
    'server.bat': ':start\nnode server.js\ngoto start',
    'menu.bat': ':menu\ncls\necho 1 = open\nset /p x=Choose:\nif %x%==1 st~~art "" readme.txt\ngoto menu',
    'counts.bat': 'for /l %%i in (1,1,4) do st~~art worker.exe %%i',
    'watchdog.ps1': 'while ($true) { Start-Pro~~cess server.exe -Wait }',
    'every minute.ps1': 'while ($true) {\n  Start-Pro~~cess check.exe\n  Start-Sleep 60\n}',
    'keeps it running.ps1': 'while ($true) { if (-not (Get-Process a -ea 0)) { Start-Pro~~cess a.exe }; Start-Sleep 5 }',
    'as administrator.ps1': 'if (-not $admin) { Start-Pro~~cess powershell -Verb RunAs -ArgumentList "-File $PSCommandPath"; exit }\nWrite-Output ok',
    'one of two.ps1': 'if ($a) { Start-Pro~~cess pwsh "-File $PSCommandPath" } else { Start-Pro~~cess powershell "-File $PSCommandPath" }',
    'watchdog.vbs': 'Set sh = CreateOb~~ject("WScr~~ipt.Sh~~ell")\nDo\n  sh.Run "C:\\a\\server.exe", 0, True\nLoop',
    'every minute.vbs': 'Set sh = CreateOb~~ject("WScr~~ipt.Sh~~ell")\nDo\n  sh.Run "check.exe"\n  WScript.Sleep 60000\nLoop',
    'until.vbs': 'Do\n  sh.Run "a.exe"\n  n = n + 1\nLoop Until n = 3',
    'search.js': 'while (true) { m = re.exec(text); if (!m) break; }\nwhile (1) { queue.run(); }\nfor (;;) { re.exec(s); }',
    'server.py': 'import os\nwhile True:\n    pid = os.fork()\n    if pid == 0:\n        serve()\n    os.waitpid(pid, 0)',
    'watchdog.py': 'import subprocess\nwhile True:\n    subprocess.Popen(["server"]).wait()',
    'every minute.py': 'import subprocess, time\nwhile True:\n    subprocess.Popen(["check"])\n    time.sleep(60)',
}
COMMANDS = {
    'cmd': ('cmd.exe', 'cmd /c "for /l %i in (0,0,1) do st~~art cmd"'),
    'PowerShell': ('powershell.exe', 'powershell -c "while ($true) { Start-Pro~~cess notepad }"'),
    'Python': ('python.exe', 'python -c "import os;exec(\'while 1: os.fork()\')"'),
    'Node.js': ('node.exe', 'node -e "while(true){require(\'child_pro~~cess\').spawn(\'calc\');}"'),
}


def acts(r):
    return ACT in [t for _, t, _ in r['reasons']]


class EndlessStarts(unittest.TestCase):
    def test_it_is_found(self):
        for name, text in HARMFUL.items():
            with self.subTest(name):
                r = rate(name, text)
                self.assertTrue(acts(r), why(r))
                self.assertNotEqual(r['level'], 'low', why(r))

    def test_the_harmless_twins(self):
        for name, text in HARMLESS.items():
            with self.subTest(name):
                r = rate(name, text)
                self.assertFalse(acts(r), why(r))
                self.assertEqual(r['level'], 'low', why(r))

    def test_capital_letters_and_windows_line_ends(self):
        for name, text in HARMFUL.items():
            if name.endswith(('bat', 'cmd', 'ps1', 'vbs')):
                with self.subTest(name):
                    self.assertTrue(acts(rate(name, text.upper().replace('\n', '\r\n'))))

    def test_hidden_and_inside_other_files(self):
        def b64(t): return base64.b64encode(plain(t).encode()).decode()
        loop = HARMFUL['loop.ps1']
        for name, text in {
            'a.py': 'import base64\nex~~ec(base64.b64dec~~ode("' + b64(HARMFUL['itself.py']) + '"))',
            'b.py': 'import os\nos.system("""powershell -c "' + loop + '" """)',
            'c.ps1': 'i~~ex ([Text.Encoding]::UTF8.GetString([Convert]::FromBase~~64String("' + b64(loop) + '")))',
            'd.ps1': 'i~~ex (-join((' + ','.join(str(ord(c)) for c in plain(loop)) + ')|%{[char]$_}))',
            'e.vbs': 'Exe~~cute StrRev~~erse("' + plain(HARMFUL['one line.vbs'])[::-1].replace('"', '""') + '")',
            'f.js': 'ev~~al(at~~ob("' + b64(HARMFUL['loop.js']) + '"))',
            'package.json': '{"name": "a", "scripts": {"postinstall": "powershell -c \\"' + loop + '\\""}}',
        }.items():
            with self.subTest(name):
                r = rate(name, text)
                self.assertTrue(acts(r), why(r))

    def test_on_a_command_line(self):
        for kind, (name, cmd) in COMMANDS.items():
            with self.subTest(kind):
                r = E.new_result('cmd')
                S.rate_command(r, plain(cmd))
                self.assertTrue(acts(r), why(r))

    def test_no_text_can_hold_it_up(self):
        for piece in (':a\n', ':a&start b&', ':a\nstart b\n', 'start %0\n', 'start %0\ngoto a\n', 'goto a\n', 'while(1){', 'while(1){start a;', 'do{start a\n', 'do:a.run b:',
                      'do\na.run "b"\n', 'while true:\n os.fork()\n', 'while 1:popen(', 'start-process a $pscommandpath;', 'for(;;){a.run("', 'for /l %i in (0,0,1) do start ', ' ', '\n',
                      'spawn(process.', 'while(true)cp.spawn("a",', 'echo a&', ':a&echo a&echo b&echo c&echo d&start a&start b&'):
            for i, rx in enumerate(C.ENDLESS):
                with self.subTest(piece, rule=i):
                    text = T.filled(plain(piece))
                    self.assertLess(T.seconds(lambda: E.rule_hit(rx, text), 0.3), 0.3)


if __name__ == '__main__':
    unittest.main()
