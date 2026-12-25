# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Riza Karlsen
"""Script files that programs are started with: which file a command line means (syscheck.started_files), and what happens with
it (Monitor.take_script, scan_script). The files here only print a word; "harm" is a rule that exists in these tests alone."""
import os
import re
import shutil
import subprocess
import sys
import threading
import time
import unittest
from unittest import mock

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from tests import _env                                                  # noqa: F401  (sets the data folder)
import coderules as C
import engine as E
import protect as P
import singularity as SG
import syscheck as S

HIDDEN = {'creationflags': 0x08000000, 'stdout': subprocess.DEVNULL, 'stderr': subprocess.DEVNULL}
WORD = 'ellis-test'


class Folder(unittest.TestCase):
    def setUp(self):
        self.d = os.path.realpath(_env.work_dir('started scripts'))
        self.addCleanup(_env.remove_tree, self.d)

    def write(self, name, text='hello\r\n'):
        p = os.path.join(self.d, name)
        with open(p, 'w', encoding='utf-8', newline='') as f:
            f.write(text)
        return p


class WhichFile(Folder):
    def files(self, cmd, cwd=None, **env):
        tool = cmd.split()[0]
        found = S.started_files({'path': tool + '.exe', 'name': tool + '.exe', 'cmd': cmd, 'cwd': self.d if cwd is None else cwd,
                                 'vars': env})
        return [(os.path.basename(p), ending) for p, ending in found]

    def test_what_a_command_line_runs(self):
        for n in ('a.ps1', 'a b.ps1', 'a.psm1', 'a.bat', 'a.vbs', 'a.js', 'a.hta', 'a.py', 'a.dll', 'a.proj', 'a.exe', 'a.txt'):
            self.write(n)
        full = lambda n: os.path.join(self.d, n)
        for cmd, want in (
                (f'powershell -File "{full("a b.ps1")}" -Out C:\\x', [('a b.ps1', 'ps1')]),
                (r'powershell -File a.ps1', [('a.ps1', 'ps1')]),
                (r'powershell .\a', [('a.ps1', 'ps1')]),
                (r'''powershell -c ". '.\a b.ps1'; & .\a.ps1"''', [('a b.ps1', 'ps1'), ('a.ps1', 'ps1')]),
                (r'powershell -c "& $env:X_DIR\a.ps1"', [('a.ps1', 'ps1')]),
                (r'powershell -c "Import-Module .\a.psm1"', [('a.psm1', 'psm1')]),
                (r'powershell - < a.txt', [('a.txt', 'ps1')]),
                (r'powershell -c "gc a.txt"', []),                      # only read
                (r'powershell -c "Get-Date"', []),
                ('powershell -File \\\\?\\' + full('a.ps1'), [('a.ps1', 'ps1')]),
                ('powershell -File ' + full('a.ps1').replace('\\', '/'), [('a.ps1', 'ps1')]),
                ('powershell -File \\\\srv\\s\\a.ps1', []),             # never opened: it would send the Windows login
                ('powershell -File //srv/s/a.ps1', []),
                ('powershell -File C:\\Windows\\a.ps1', []),
                (f'cmd /c ""{full("a.bat")}" one"', [('a.bat', 'bat')]),
                ('cmd /c call a.bat', [('a.bat', 'bat')]),
                ('cmd /c a', [('a.bat', 'bat')]),
                (r'cmd /c %X_DIR%\a.bat', [('a.bat', 'bat')]),
                ('cmd /c type a.txt', []),
                ('wscript a.vbs', [('a.vbs', 'vbs')]),
                ('cscript //nologo //e:vbscript a.txt', [('a.txt', 'vbs')]),
                (f'mshta "{full("a.hta")}"', [('a.hta', 'hta')]),
                ('mshta file:///' + full('a.hta').replace('\\', '/'), [('a.hta', 'hta')]),
                ('rundll32 a.dll,Start', [('a.dll', 'js')]),
                ('msbuild a.proj /t:x', [('a.proj', 'ps1')]),
                ('python -B a.py a.js', [('a.py', 'py')]),              # the second is only named to it
                ('python -m http.server', []),
                ('node  a.js', [('a.js', 'js')])):
            with self.subTest(cmd.replace(self.d, '<folder>')):
                self.assertEqual(self.files(cmd, x_dir=self.d), want)

    def each(self, rows, **env):
        for cmd, *want in rows:
            cmd = cmd.replace('~~', '')
            with self.subTest(cmd[:120].replace(self.d, '<folder>')):
                self.assertEqual(sorted(self.files(cmd, x_dir=self.d, **env)), sorted(want))

    def test_a_folder_the_line_goes_to(self):
        os.mkdir(os.path.join(self.d, 'sub'))
        for n in ('sub\\s.bat', 'sub\\s.ps1', 'a.bat'):
            self.write(n)
        s, p = ('s.bat', 'bat'), ('s.ps1', 'ps1')
        self.each((
            (f'cmd /c cd /d "{self.d}\\sub" && s.bat', s),
            (r'cmd /c cd /d %X_DIR%\sub & s.bat', s),                   # (this folder has a blank in its name)
            ('cmd /c "cd sub && call s.bat"', s),
            ('cmd /c cd.\\sub & s', s),
            (r'cmd /c pushd %X_DIR%\sub & s.bat & popd & a.bat', s, ('a.bat', 'bat')),
            ('cmd /c cd /d \\\\srv\\share & x.bat',),                   # (a folder of the network is never opened)
            ('powershell -c "cd sub; .\\s.ps1"', p),
            ('powershell -c "Set-Location -LiteralPath $env:X_DIR\\sub; & .\\s.ps1"', p),
            ('powershell -c "& $pwd\\sub\\s.ps1"', p)))

    def test_a_file_that_is_only_read_does_not_run(self):
        for n in ('notes.txt', 'data.json', 'run.bat', 'b.bat', 'in.ps1', 'app.py', 'n.js'):
            self.write(n)
        bat, ps, txt = ('run.bat', 'bat'), ('in.ps1', 'ps1'), 'notes.txt'
        self.each((
            ("python -c \"print(open('notes.txt').read())\"",),
            ("python -c \"import re; s = open('in.ps1').read(); re.compile('x')\"",),
            ("python -c \"ex~~ec(open('notes.txt').read())\"", (txt, 'py')),
            ("python -c \"import run~~py; run~~py.run_path('app.py')\"", ('app.py', 'py')),
            ('python -m json.tool data.json',),
            ('python "C:\\Program Files\\x\\tool.py" app.py', ('app.py', 'py')),        # (there is no such tool here)
            (f'python "{os.environ["SystemRoot"]}\\win.ini" app.py',),                   # the script is there, in a protected place
            ("node -e \"console.log(require('fs').readFileSync('notes.txt','utf8').length)\"",),
            ("node -e \"require('./n.js')\"", ('n.js', 'js')),
            ("php -r \"echo file_get_contents('notes.txt');\"",),
            ("php -r \"include 'notes.txt';\"", (txt, 'py')),
            ('cmd /c type run.bat',), ('cmd /c del/q run.bat',), ('cmd /c "copy in.ps1 x.ps1"',), ('cmd /c findstr x run.bat',),
            ('cmd /c git add run.bat in.ps1',), ('cmd /c if exist run.bat b.bat', ('b.bat', 'bat')),
            ('cmd /c "type run.bat & run.bat"', bat),                   # read, and run as well
            ('cmd /c "for %i in (run.bat b.bat) do type %i"',),
            ('cmd /c "for %i in (run.bat b.bat) do @call %i"', bat, ('b.bat', 'bat')),
            ('powershell -c "gci | Where-Object { $_.Name -li~~ke \'*.ps1\' } | Select-Object Name"',),
            ('powershell -c "gci | ? Name -like in.ps1 | % { python -V }"',), ('powershell -c "gci -Filter *.ps1; Start-Sleep 1; cmd /c ver"',),
            ('powershell -c "foreach ($f in \'in.ps1\',\'app.py\') { \\"== $f\\"; gc $f }"',),
            ('powershell -c "\'in.ps1\',\'app.py\' | % { gc $_ }"',), ('powershell -c "Compare-Object (gc in.ps1) (gc app.py)"',),
            # a runtime elsewhere in the code says nothing about these names; what it is given itself is on its own line
            ('powershell -c "$c = \'foreach ($f in \'\'in.ps1\'\',\'\'app.py\'\') { gc $f }\'; powershell -NoProfile -Command $c"',),
            ('powershell -c "foreach ($f in \'in.ps1\',\'app.py\') { gc $f }; python -V; node -v; & git status; cmd /c ver"',),
            ('powershell -c "$py = \'python.exe\'; & $py -m json.tool data.json; Get-Tool in.ps1 app.py run.bat"',),
            ('powershell -c "foreach ($f in \'app.py\') { python -m py_compile $f }"',), ('powershell -c "ruffy check app.py in.ps1; Start-Sleep 1"',),
            ('powershell -c "\'in.ps1\'; & git log; . { 1 }"',), ('cmd /c "mytool --check run.bat app.py & python -V"',),
            ('powershell -c "gc app.py; python -"',), ('powershell -c "gc notes.txt | python -"', (txt, 'py')),
            ('powershell -c "foreach ($f in \'app.py\') { python $f }"', ('app.py', 'py')), ('powershell -c "$a = \'in.ps1\'; $b = $a; & $b"', ps),
            ('powershell -c "function r($p) { & $p }; r .\\in.ps1"', ps), ('powershell -c "\'in.ps1\' | % { . \\".\\$_\\" }"', ps),
            ('powershell -c "ipmo .\\in.ps1"', ps), ('powershell -c "& \'.\\in.ps1\' -x 1"', ps), ('powershell -c "if (1) { & \'.\\in.ps1\' }"', ps),
            ('powershell -c "1..2 | % { .\\in.ps1 $_ }; gc app.py"', ps), ('powershell -c "python app.py in.ps1"', ('app.py', 'py')),
            ('powershell -c "$l = \'in.ps1\', \'app.py\'; $l | % { (Get-Item $_).Length }"',), ('powershell -c "Copy-ToServer run.bat"',),
            ('powershell -c "foreach ($f in \'in.ps1\') { & .\\$f }"', ps), ('powershell -c "\'run.bat\' | % { Start-Process $_ }"', bat),
            (f'powershell -c "{self.d}\\in.ps1"' if ' ' not in self.d else 'powershell -c ".\\in.ps1"', ps), ('powershell -c ".\\in.ps1 -x 1"', ps),
            ('powershell -c "Set-Alias x .\\in.ps1; x"', ps), ('powershell -c "gc in.ps1 | Select-String hello"',), ('powershell -c "Test-Path in.ps1"',),
            ('powershell -c "$t = [IO.File]::ReadAllText(\'in.ps1\'); $t.Length"',),
            ('powershell -c "$f = \'in.ps1\'; gc $f"',), ('powershell -c "$f = \'in.ps1\'; & \\".\\$f\\""', ps),
            ('powershell -c "Start-Process run.bat"', bat),
            ('powershell -c "Start-Process powershell -ArgumentList \'-File in.ps1\'"', ps),
            ('powershell -c "gc notes.txt -raw | i~~ex"', (txt, 'ps1')),
            ('powershell -c "& ([script~~block]::Create((gc notes.txt -raw)))"', (txt, 'ps1'))))

    def test_cmd_without_its_own_name(self):
        self.write('x.bat')
        exe = r'C:\Windows\System32\cmd.exe'
        for cmd in ('/c x.bat', f'/C "{self.d}\\x.bat"', 'cmd.exe/c x.bat', exe + '/c x.bat', f'"{exe}" /c x.bat'):
            p = {'pid': 5, 'ppid': 4, 'name': 'cmd.exe', 'path': exe, 'cmd': cmd, 'cwd': self.d, 'vars': {}}
            self.assertEqual(S.started_files(p), [(os.path.join(self.d, 'x.bat'), 'bat')], cmd)

    def test_a_script_that_a_launcher_keeps_in_a_variable(self):
        """Claude Code starts every PowerShell command like this. Each file that such a script only read was told as started."""
        for n in ('in.ps1', 'app.py', 'run.bat', 'notes.txt'):
            self.write(n)
        run = 'Invoke-Exp~~ression'.replace('~~', '')
        inner = ('powershell -NoProfile -NonInteractive -ExecutionPolicy Bypass -Command "$__script = $env:X_SCRIPT; $env:X_SCRIPT = $null; try { if '
                 f'($PSVersionTable.PSVersion.Major -ge 7) {{ $ErrorView = 0 }} }} catch {{}}; {run} -Command $__script"')
        outer = f'cmd /d /s /c ""{os.environ["SystemRoot"]}\\System32\\chcp.com" 65001 >nul & {inner} > "C:\\t\\out.txt" 2>&1"'
        ps, py, bat, txt = ('in.ps1', 'ps1'), ('app.py', 'py'), ('run.bat', 'bat'), ('notes.txt', 'ps1')
        read = "foreach ($f in 'in.ps1','app.py') { Get-Content $f -TotalCount 1 }"
        for text, *want in (
                (read,), (read + '; python -V; git status',), ('Get-Content app.py',), ('gc in.ps1 | Select-String x\ngit diff app.py',),
                ("$c = 'gc app.py'\npowershell -NoProfile -Command $c\ncmd /c \"type run.bat | findstr x\"",),
                ("foreach ($f in 'app.py') { \"$f $((Get-Content $f | Measure-Object -Line).Lines)\" }\n& 'C:\\t\\python.exe' -V",),
                ("$x = 'app.py'; $n = (Get-Content $x).Count; Write-Host \"$x has $n\"; & $env:X_NO -V",),
                ('$n = (Get-Content app.py | Measure-Object -Line).Lines; "app.py has $n lines"; Select-String -Path in.ps1 -Pattern x',),
                ('"in.ps1 & run.bat are here"; Get-Tool "app.py is good" -Note \'run.bat; in.ps1\'; "done: .\\in.ps1 -x"',),
                ("$c = 'cmd /c run.bat'\npowershell -Command $c", bat), ("$c = '& .\\in.ps1'; iex $c".replace('iex', run), ps), ("$c = 'call run.bat & rem'; cmd /c $c", bat),
                (r'.\in.ps1 -a 1', ps), ('python app.py', py), (r'cmd /c run.bat', bat), (r"$f = 'in.ps1'; & .\$f", ps),
                (f'gc notes.txt -raw | {run}', txt), (f'{run} (gc notes.txt -raw)', txt)):
            for line in (inner, outer):
                with self.subTest(text, line=line[:7]):
                    self.assertEqual(sorted(self.files(line, x_dir=self.d, x_script=text)), sorted(want))

    def test_a_script_with_the_name_of_a_command(self):
        for n in ('type.bat', 'git.cmd', 'python.bat', 'cd.bat', 'copy.ps1'):
            self.write(n)
        for n in ('type.bat', 'git.cmd', 'python.bat', 'cd.bat'):
            self.assertEqual(self.files(f'cmd /c {n}'), [(n, n[-3:])])
        self.assertEqual(self.files('powershell -c "& .\\copy.ps1"'), [('copy.ps1', 'ps1')])

    def test_how_cmd_reads_a_line(self):
        for n in ('a.bat', 'a.b', 'dec', 'dec.bat', "it's.bat", 'p.py', 'long name.bat'):
            self.write(n)
        a = ('a.bat', 'bat')
        self.each((
            ('cmd /c a^.b^at', a), ('cmd /c ' + self.d.replace(' ', '^ ') + '\\^a.bat', a),
            (r'cmd /c "%X_DIR%"\a.bat', a), (r'cmd /c "%CD%\a.bat"', a), (r'cmd /v:on /c "!X_DIR!\a.bat"', a),
            ('cmd /v:on /c "set q=a.bat& !q!"', a), ('cmd /v:on /c "set q=call a.bat 1& !q!"', a),
            (r'cmd /c "%X_LONG:~0,-3%\a.bat"', a), (r'cmd /c "%X_LONG:xyz=%\a.bat"', a),
            ('cmd /c a.bat=1', a), ('cmd /c a.bat/x', a), ('cmd /ca.bat', a), ('cmd /d/s/c a.bat', a), ('cmd x/c a.bat', a),
            ("cmd /c it's.bat", ("it's.bat", 'bat')),
            ('cmd /c for %i in (a.b*) do @call %i', a),
            ('cmd /c dec', ('dec.bat', 'bat')),                         # the file without an ending is no batch file
            ('cmd /c start "long name.bat" /min a.bat', a),             # (the first is the title of the window)
            (r'python "%X_DIR%"\p.py'.replace('%X_DIR%', self.d), ('p.py', 'py'))), x_long=self.d + 'xyz')

    def test_many_names_do_not_hide_one(self):
        self.write('a.bat')
        words = ' '.join(f'w{i}' for i in range(70))
        self.assertEqual(self.files(f'cmd /c echo {words} & a.bat'), [('a.bat', 'bat')])
        self.assertEqual(self.files(rf'cmd /c rem.exe {words} & %X_DIR%\a.bat', x_dir=self.d), [('a.bat', 'bat')])
        for i in range(12):
            self.write(f'h{i}.bat')
        found = self.files('cmd /c ' + ' & '.join(f'h{i}.bat' for i in range(12)) + ' & a.bat')
        self.assertEqual((len(found), found[-1]), (8, ('a.bat', 'bat')))
        self.assertIn(('a.bat', 'bat'), self.files('cmd /c ' + ' & '.join(f'x{i}.bat' for i in range(1500)) + ' & a.bat'))

    def test_the_line_says_how_a_file_runs(self):
        for n in ('h.html', 'h.dat', 'b.txt', 'v.txt', 't.js', 't.lua', 'x.sln', 'l.dll', 'gen.js', 's.ps1'):
            self.write(n)
        self.each((
            ('mshta h.html', ('h.html', 'hta')), ('mshta h.dat {1E460BD7-F1C3-4B2E-88BF-4E770A288AF5}', ('h.dat', 'hta')),
            ('msbuild /nologo b.txt /l:X,l.dll', ('b.txt', 'ps1')), ('msbuild x.sln',),
            ('cscript /nologo /e:vbscript v.txt', ('v.txt', 'vbs')), ('wscript v.txt /b /e:jscript', ('v.txt', 'js')),
            ('cmd /c "type b.txt | cmd"', ('b.txt', 'bat')), ('cmd /c "more b.txt | cmd /q"', ('b.txt', 'bat')),
            ('cmd /c "type b.txt | powershell -NoProfile"', ('b.txt', 'ps1')), ('cmd /c "type b.txt | powershell -"', ('b.txt', 'ps1')),
            ('cmd /c "type b.txt | findstr x"',), ('cmd /c "type b.txt | cmd /c findstr x"',),
            # what its name says, and what the line makes of it
            ('cmd /c "cmd < t.lua"', ('t.lua', 'lua+bat')), ('powershell - < t.js', ('t.js', 'js+ps1')),
            ('powershell -c "gc t.js -raw | i~~ex"', ('t.js', 'js+ps1')),
            ('powershell -c "gc s.ps1 -raw | i~~ex"', ('s.ps1', 'ps1'))))

    def test_the_options_of_a_runtime(self):
        os.mkdir(os.path.join(self.d, 'pack'))
        for n in ('conf.env', 'n.js', 'n2.js', 'php.ini', 'x.php', 'lib.jar', 'app.jar', 'p.py', 'p(1).py', 'data.py', 'pack\\__main__.py'):
            self.write(n)
        n, n2, x, p = ('n.js', 'js'), ('n2.js', 'js'), ('x.php', 'php'), ('p.py', 'py')
        self.each((
            ('node --env-file conf.env n.js', n), ('node -r ./n2.js n.js', n, n2), ('node --import ./n2.js n', n, n2),
            ('node --require=./n2.js n.js', n, n2), ('node --inspect=127.0.0.1:1 n.js n2.js', n),
            ('php -c php.ini x.php', x), ('php -d a=b x.php 1', x),
            ('java -cp lib.jar -jar app.jar', ('app.jar', 'jar')), ('java -cp lib.jar;app.jar Main', ('lib.jar', 'jar'), ('app.jar', 'jar')),
            ('python -m p', p), ('python -m pack', ('__main__.py', 'py')), ('python pack', ('__main__.py', 'py')), ('python -m pdb p.py', p),
            ('python -X utf8 -W ignore p.py data.py', p), ('python p(1).py', ('p(1).py', 'py')), ('cmd /c "type p.py | python"', p)))

    def test_a_program_whose_folder_and_values_are_hidden(self):
        for n in ('a.bat', 'b.bat'):
            self.write(n)
        p = {'pid': 40, 'ppid': 41, 'name': 'cmd.exe', 'path': r'C:\Windows\System32\cmd.exe',
             'cmd': r'cmd /c "%TEMP%\a.bat & b.bat & %X_DIR%\b.bat"'}
        where = {40: ('', {}), 41: (self.d, {'x_dir': 'not of this program'})}
        with mock.patch.object(S, 'proc_where', side_effect=lambda pid, names=(): where[pid]), mock.patch.dict(os.environ, TEMP=self.d, X_DIR=self.d):
            q = S.proc_script(dict(p))
            self.assertEqual((q['cwd'], q['vars']), (self.d, {'temp': self.d}))         # (nobody knows its X_DIR)
            self.assertEqual([os.path.basename(x) for x, _ in S.started_files(q)], ['a.bat', 'b.bat'])
            where[40] = (self.d, {})                    # it could be read, and has no TEMP
            self.assertEqual(S.proc_script(dict(p))['vars'], {})
            self.assertEqual([os.path.basename(x) for x, _ in S.started_files(p)], ['a.bat'])       # only its line is known

    def test_a_runtime_with_another_name(self):
        """The file is a copy of cmd.exe that nobody starts."""
        shell, exe = os.path.join(os.environ['SystemRoot'], 'System32', 'cmd.exe'), os.path.join(self.d, 'updater.exe')
        other = self.write('other.exe')
        shutil.copyfile(shell, exe)
        self.write('a.bat')
        self.assertFalse(S.runs_files('updater.exe'))
        self.assertEqual((S.runtime_of(exe), S.runtime_of(other), S.runtime_of(shell), S.runtime_of('')), ('cmd', '', 'cmd', ''))
        with mock.patch.object(S, '_built_as') as read:
            self.assertEqual((S.runtime_of(exe), read.call_count), ('cmd', 0), 'read once for each version')
            os.utime(exe, (1, 1))
            for name, want in (('python.exe', 'python'), ('PowerShell.EXE.MUI', 'powershell'), ('notepad.exe', ''), ('', '')):
                read.return_value = name
                S._really.clear()
                self.assertEqual(S.runtime_of(exe), want)
        p = {'path': exe, 'name': 'updater.exe', 'cmd': f'"{exe}" /c a.bat', 'cwd': self.d, 'vars': {}}
        self.assertEqual([x for _, x in S.started_files(dict(p, runs='cmd'))], ['bat'])

    def test_a_program_that_runs_no_scripts(self):
        self.write('a.py')
        for exe in (r'C:\Windows\System32\notepad.exe', r'C:\Windows\explorer.exe', 'x', ''):
            for cmd in ('notepad a.py', 'notepad', '', '"'):
                p = {'pid': 5, 'ppid': 4, 'name': os.path.basename(exe), 'path': exe, 'cmd': cmd, 'cwd': self.d, 'vars': {}}
                self.assertEqual((S.started_files(p), S.missing_files(p)), ([], []), (exe, cmd))

    def test_a_file_that_is_not_there_yet(self):
        os.mkdir(os.path.join(self.d, 'sub'))
        for n in ('in.txt', 'there.bat', 'sub\\s.txt', 'a.py'):
            self.write(n)
        for cmd, *want in (
                ('cmd /c copy in.txt new.cmd & new.cmd', 'new.cmd'), ('cmd /c move in.txt new.bat & new', 'new.bat'),
                ('cmd /c "echo @echo hello> new.bat & new.bat"', 'new.bat'),
                ('cmd /c "ping -n 2 127.0.0.1 >nul & copy in.txt new.bat & new.bat"', 'new.bat'),
                ('cmd /c "curl -s -o %X_DIR%\\new.bat http://127.0.0.1/x && %X_DIR%\\new.bat"', 'new.bat'),
                ('cmd /c cd sub & copy s.txt s.bat & s.bat', 'sub\\s.bat'), ('cmd /c "md q & copy in.txt q\\n.bat & q\\n.bat"', 'q\\n.bat'),
                ('cmd /c "tar -xf p.tar & q\\t.bat"', 'q\\t.bat'), ('cmd /c "robocopy a q & cd q & v.bat"', 'q\\v.bat'),
                ('powershell -c "copy in.txt new.ps1; .\\new.ps1"', 'new.ps1'), ('powershell -File new.ps1', 'new.ps1'),
                # it is there, is only read or made, cannot be made by the line, or lies where Ellis does not look
                ('cmd /c there.bat',), ('cmd /c copy in.txt new.bat',), ('cmd /c del new.bat',), ('cmd /c npm run build',),
                ('cmd /c nodir\\new.bat',), ('python -m pip install x',), ('python a.py b.py',),
                ('cmd /c "python a.py x.json"',), ('cmd /c %X_NO%\\new.bat',),
                ('cmd /c \\\\srv\\share\\new.bat',), ('cmd /c C:\\Windows\\new.bat',)):
            with self.subTest(cmd.replace(self.d, '<folder>')):
                tool = cmd.split()[0] + '.exe'
                p = {'path': tool, 'name': tool, 'cmd': cmd, 'cwd': self.d, 'vars': {'x_dir': self.d}}
                self.assertEqual(S.missing_files(p), [os.path.join(self.d, x) for x in want])
                for x in want:                          # the same facts find it once it is there
                    os.makedirs(os.path.dirname(os.path.join(self.d, x)), exist_ok=True)
                    self.write(x)
                    self.assertEqual((S.missing_files(p), [y for y, _ in S.started_files(p)]), ([], [os.path.join(self.d, x)]))
                    os.remove(os.path.join(self.d, x))
                    if x[0] == 'q':
                        os.rmdir(os.path.join(self.d, 'q'))

    def test_without_the_folder_only_full_names_are_used(self):
        p = self.write('a.ps1')
        self.assertEqual(self.files('powershell -File a.ps1', cwd=''), [])
        self.assertEqual(self.files(f'powershell -File "{p}"', cwd=''), [('a.ps1', 'ps1')])

    def test_a_very_long_line_takes_no_time(self):
        t = time.perf_counter()
        self.files('powershell -c "' + 'word\\x ' * 4000 + '"')
        self.files('powershell -c "' + "'" * 30000 + '"')
        self.assertLess(time.perf_counter() - t, 2)

    def test_no_line_takes_long(self):
        """Every program that starts is looked at. (A usual line takes about 0.1 ms, these about 20: a busy PC can be ten times slower)"""
        for cmd in ('cmd /c ' + '&'.join(f'a{i}.bat' for i in range(3600)), 'cmd /c ' + '&'.join(f'cd d{i}&b{i}' for i in range(2700)),
                    'cmd /c ' + '%X_DIR%' * 4600, 'cmd /c ' + '"cmd /c ' * 3600, 'powershell -c "' + "'" * 32000,
                    'powershell -c "$a=' + "'a'+" * 8000, 'powershell ' + '-a ' * 10000, 'python -c "exec(' + 'a.txt ' * 5000,
                    'node ' + '--require=./a.js ' * 1900, 'cmd /c ' + '^' * 32000, 'cmd /c ' + '(' * 32000):
            t = time.perf_counter()
            self.files(cmd[:32767], x_dir='C:\\' + 'folder\\' * 30)
            self.assertLess(time.perf_counter() - t, 0.6, cmd[:40])

    def test_the_folder_and_variables_of_a_running_program(self):
        for home in ('System32', 'SysWOW64'):                           # 64-bit and 32-bit
            exe = os.path.join(os.environ['SystemRoot'], home, 'cmd.exe')
            if not os.path.exists(exe):
                continue
            with self.subTest(home):
                q = subprocess.Popen([exe, '/d', '/c', 'pause'], cwd=self.d, stdin=subprocess.PIPE,
                                     env=dict(os.environ, X_DIR='v1', X_SECRET='s'), **HIDDEN)
                try:
                    time.sleep(0.2)
                    cwd, got = S.proc_where(q.pid, ('X_DIR',))
                finally:
                    q.stdin.close()
                    q.wait()
                self.assertEqual((os.path.realpath(cwd).rstrip('\\'), got), (self.d, {'x_dir': 'v1'}))      # nothing else is kept

    def test_a_program_that_is_gone(self):
        self.assertEqual(S.proc_where(0x7ffffff0, ('PATH',)), ('', {}))


class Flow(Folder):
    def setUp(self):
        super().setUp()
        self.shown = []
        rules = E.SCRIPT_RULES + [(25, 'has the word of this test', re.compile(WORD)),
                                  (50, 'has the bad word of this test', re.compile('worse-test'))]
        for t in (mock.patch.object(E, 'SCRIPT_RULES', rules), mock.patch.object(P, 'log_event'), mock.patch.object(P, 'history_add'),
                  mock.patch.object(P, 'toast', return_value=True)):
            t.start()
            self.addCleanup(t.stop)
        self.m = P.Monitor(dict(P.DEFAULTS, notify=False, defender=False), self.shown.append)
        self.m.waiting = SG.Waiting()

    def run_script(self, path, ending='bat', host='cmd.exe', cmd=''):
        self.m.take_script(path, ending, host, cmd)
        self.rate_all()

    def rate_all(self):
        while self.m.script_q:
            x = self.m.script_text.pop(self.m.script_q.popleft(), None)
            if x:
                self.m.scan_script(x)

    def test_a_harmless_script_is_silent(self):
        self.run_script(self.write('a.bat', '@echo hello\r\n'))
        self.assertEqual(self.shown, [])

    def test_a_medium_script_is_told_once_whatever_its_name(self):
        for n in ('a.bat', 'b.bat'):
            self.run_script(self.write(n, f'rem {WORD}\r\n'), cmd='cmd /c ' + n)
        e, = self.shown
        self.assertEqual(e['level'], 'medium')
        self.assertTrue(e['title'].startswith('cmd.exe was started with a.bat'))
        self.assertIn('Command: cmd /c a.bat', e['detail'])

    def test_a_medium_script_of_a_trusted_launcher_is_only_listed(self):
        me, tool = {'pid': 1, 'ppid': 2, 'name': 'cmd.exe', 'path': '', 'cmd': '', 'born': 5}, 'C:\\Program Files\\t\\tool.exe'
        parents = {2: {'pid': 2, 'ppid': 0, 'name': 'tool.exe', 'path': tool, 'cmd': '', 'born': 4}}
        with mock.patch.object(S, 'TRUSTED_LAUNCH_SIGNERS', frozenset({'maker ltd'})), mock.patch.object(S, 'proc_parents', return_value=parents), \
                mock.patch.object(S, 'embedded_signer', return_value='Maker Ltd'):
            for n, text in (('a.bat', WORD), ('b.bat', 'worse-test')):
                self.m.take_script(self.write(n, f'rem {text}\r\n'), 'bat', 'cmd.exe', '', me)
                self.rate_all()
        self.assertEqual([e['level'] for e in self.shown], ['info', 'high'])

    def test_each_version_of_a_file_is_checked_once(self):
        p = self.write('a.bat', '@echo 1\r\n')
        with mock.patch.object(C, 'rate_file', wraps=C.rate_file) as rate:
            for _ in range(5):
                self.run_script(p)
            self.assertEqual(rate.call_count, 1)
            self.write('a.bat', '@echo another one\r\n')
            self.run_script(p)
            self.assertEqual(rate.call_count, 2)

    def test_another_version_of_a_script_that_was_told(self):
        p = self.write('a.bat', 'rem worse-test\r\n')
        self.run_script(p)
        self.run_script(p, host='other.exe')                            # the same
        self.assertEqual([e['level'] for e in self.shown], ['high'])
        self.write('a.bat', 'rem worse-test, and something else\r\n')
        self.run_script(p)
        self.assertEqual([e['level'] for e in self.shown], ['high', 'high'])

    def test_big_scripts_do_not_hold_up_a_small_one(self):
        """The thread that takes the scripts hands the big ones to another."""
        big, small = self.write('big.bat', 'rem x\r\n' * 300_000), self.write('small.bat', 'rem worse-test\r\n')
        real, order, wait = self.m.read_script, [], threading.Event()

        def read(path):
            if path == big:
                wait.wait(20)
            order.append(os.path.basename(path))
            return real(path)
        with mock.patch.object(self.m, 'read_script', read):
            def work():
                for path in (big, big, small):
                    self.m.take_script(path, 'bat', 'cmd.exe')
            t = threading.Thread(target=work, name='monitor-scripts')
            t.start()
            t.join(10)
            self.assertEqual(order, ['small.bat'])
            reader = self.m.big_reader
            wait.set()
            reader.join(20)
        self.assertEqual((order, self.m.big_reader), (['small.bat', 'big.bat'], None))
        self.rate_all()
        self.assertEqual([e['level'] for e in self.shown], ['high'])

    def test_a_script_that_deletes_itself(self):
        p = self.write('a.bat', 'rem worse-test\r\n')
        self.m.take_script(p, 'bat', 'cmd.exe')
        os.remove(p)
        self.rate_all()
        self.assertEqual(self.shown[0]['level'], 'high')
        self.assertIn('was deleted after it started', self.shown[0]['detail'])

    def test_a_script_that_changes_itself_after_the_start(self):
        p = self.write('a.bat', 'rem worse-test\r\n')
        self.m.take_script(p, 'bat', 'cmd.exe')
        self.write('a.bat', '@echo hello\r\n')
        self.rate_all()
        self.assertEqual(self.shown[0]['level'], 'high')
        self.assertIn('The file has changed since then', self.shown[0]['detail'])

    def test_the_ending_does_not_hide_a_script(self):
        self.run_script(self.write('a.txt', 'rem worse-test\r\n'))
        self.assertEqual([e['level'] for e in self.shown], ['high'])

    def test_the_rules_for_running_code_are_used(self):
        with mock.patch.object(C, 'RULES', [(45, 'has a word of running code', re.compile('running-test'))]):
            self.run_script(self.write('a.ps1', '# running-test\r\n'), 'ps1', 'powershell.exe')
            self.run_script(self.write('b.py', '# running-test\r\n'), 'py', 'python.exe')       # they are for shells
        self.assertEqual([os.path.basename(e['path']) for e in self.shown], ['a.ps1'])

    def test_a_file_the_user_allowed_is_silent(self):
        p = self.write('a.bat', 'rem worse-test\r\n')
        with mock.patch.object(E, 'apply_allow', side_effect=lambda r, *a: r.update(allowed=True)):
            self.run_script(p)
        self.assertEqual(self.shown, [])

    def test_a_script_is_never_quarantined_by_its_text_alone(self):
        p = self.write('a.bat', 'rem worse-test\r\n')
        self.m.settings['auto_quarantine'] = True
        with mock.patch.object(P, 'quarantine') as q:
            self.run_script(p)
        q.assert_not_called()
        self.assertTrue(os.path.exists(p))

    def test_as_a_new_file_and_as_a_started_script_both_are_checked(self):
        p = self.write('a.bat')
        self.m.queue_scan(p, 'New file')
        self.m.take_script(p, 'bat', 'cmd.exe')
        self.assertEqual(([why for _, why in self.m.scan_q], len(self.m.script_q)), (['New file'], 1))

    def test_the_file_and_the_code_in_it_are_told_once(self):
        p = self.write('a.ps1', f'# {WORD}\r\n')
        self.run_script(p, 'ps1', 'powershell.exe')
        f, why = ('file', p.lower()), {'has the word of this test'}
        self.assertTrue(self.m.said_lately(f, why, 'medium'))
        self.assertFalse(self.m.said_lately(f, why, 'high') or self.m.said_lately(f, why | {'something else'}, 'medium'))

    def test_a_flood_of_starts_and_of_big_files_stays_within_the_limits(self):
        for i in range(self.m.SCRIPTS_MAX + 50):
            self.m.start_script({'pid': i})
        self.assertEqual(len(self.m.script_starts), self.m.SCRIPTS_MAX)
        with mock.patch.object(self.m, 'TEXT_MAX', (3, 5000, 1000, 1 << 20)):
            for i in range(6):
                self.m.take_script(self.write(f'{i}.bat', str(i) * 3001), 'bat', 'cmd.exe')
        self.assertEqual((len(self.m.script_text), max(len(x.data) for x in self.m.script_text.values())), (2, 1999))      # (its start and its end)

    def test_real_short_batch_files_are_caught(self):
        """The whole way, with real programs: the watch notes the start, the script is read and rated."""
        with mock.patch.object(P, 'background_thread'):
            self.m.keep_watching_commands()
            self.addCleanup(self.m.stop)
            while not self.m.commands.known:                            # it has its first list
                time.sleep(0.05)
            for i in range(6):
                self.write(f'n{i}.bat', f'rem worse-test {i}\r\n@ping -n 1 -w 100 127.0.0.1 >nul\r\n')
                subprocess.run(['cmd.exe', '/d', '/c', f'.\\n{i}.bat'], cwd=self.d, **HIDDEN)
            end = time.time() + 10
            while len(self.m.script_q) < 6 and time.time() < end:
                time.sleep(0.05)
            self.rate_all()
        self.assertGreaterEqual(len({e['path'] for e in self.shown}), 4)        # (a busy PC can miss one)


class Threads(unittest.TestCase):
    def test_all_three_are_started_and_started_again(self):
        m = P.Monitor(dict(P.DEFAULTS), lambda e: None)
        with mock.patch.object(P, 'CommandWatch') as a, mock.patch.object(P, 'CodeWatch') as b, mock.patch.object(P, 'log_event') as log, \
                mock.patch.object(m, '_script_loop'):
            m.keep_watching_commands()
            a.return_value.is_alive.return_value, b.return_value.is_alive.return_value = True, False
            m.keep_watching_commands()
            self.assertEqual((a.call_count, b.call_count), (1, 2))
            self.assertIn('the thread that reads what PowerShell runs had stopped and was started again', [x[0][1] for x in log.call_args_list])
            m.stop_ev.set()
            m.keep_watching_commands()
            self.assertEqual(b.call_count, 2)


if __name__ == '__main__':
    unittest.main()
