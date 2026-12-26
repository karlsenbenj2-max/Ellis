# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Riza Karlsen
"""Commands that a file hands to Windows although it is no script of Windows itself: scheduled tasks, builds, the install scripts of
packages, the settings of editors, macros and programs in other languages. The texts here are rated in memory only. They are never
written to a file and never run, their addresses cannot exist, and '~~' splits their telling words."""
import ast
import base64
import html
import json
import os
import sys
import time
import unittest
from unittest import mock

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from tests import _env                                                  # noqa: F401  (sets the data folder)
import coderules as C
import engine as E
from tests import test_code_rules as T
from tests.test_file_techniques import rate, why
from tests.test_running_code import BAD, plain

PS = 'power~~shell -NoP -c '
OFF = 'Rem~~ove-Item -Path C:\\Us~~ers -Rec~~urse -Force'                   # stands for any harmful command below
BLIND = 'Set-MpPref~~erence -DisableRealtime~~Monitoring $true'
ENCODED = 'power~~shell -NoP -enc ' + base64.b64encode(plain(OFF).encode('utf-16-le')).decode()
RUN = 'CreateObj~~ect("WScr~~ipt.Sh~~ell").R~~un '


def one(t):
    return '; '.join(x.strip() for x in plain(t).splitlines() if x.strip())


def task(program, arguments):
    return ('<?xml version="1.0"?><Task xmlns="http://schemas.microsoft.com/windows/2004/02/mit/task"><Actions><Exec><Command>' + program +
            '</Command><Arguments>' + html.escape(arguments) + '</Arguments></Exec></Actions></Task>')


def build(inside):
    return '<Project xmlns="http://schemas.microsoft.com/developer/msbuild/2003"><Target Name="B">' + inside + '</Target></Project>'


# how each kind of file hands over a command
WAYS = {
    'a.xml': lambda c: task('powershell.exe', '-c "' + c + '"'),
    'a.csproj': lambda c: build('<Exec Command="' + html.escape(PS + c) + '"/>'),
    'b.csproj': lambda c: '<Project><PropertyGroup><PostBuildEvent>' + html.escape(PS + c) + '</PostBuildEvent></PropertyGroup></Project>',
    'a.vcxproj': lambda c: '<Project><PreBuildEvent>\n<Command>' + html.escape(PS + c) + '</Command></PreBuildEvent></Project>',
    'a.ps1xml': lambda c: '<Types><ScriptProperty><GetScriptBlock>' + html.escape(c) + '</GetScriptBlock></ScriptProperty></Types>',
    'a.msc': lambda c: '<MMC_ConsoleFile><Task Type="CommandLine" Command="cmd.exe"><CommandLine Directory="" Params="/c ' + html.escape(PS + c) + '"/></Task></MMC_ConsoleFile>',
    'a.xsl': lambda c: '<stylesheet xmlns:ms="urn:schemas-microsoft-com:xslt"><ms:script language="VBScript"><![CDATA[\n' + RUN + '"' + PS + c.replace('"', "'") + '", 0\n]]></ms:script></stylesheet>',
    'a.sct': lambda c: '<scriptlet><script language="VBScript"><![CDATA[\n' + RUN + '"' + PS + c.replace('"', "'") + '", 0\n]]></script></scriptlet>',
    'a.inf': lambda c: '[DefaultInstall]\nRunPreSetupCommands=A\n[A]\n' + PS + c,
    'a.psd1': lambda c: '@{ PrivateData = & {\n' + c + '\n} }',
    'a.py': lambda c: 'import subprocess\nsubprocess.run(["powershell", "-c", r"""' + c + '"""])',
    'b.py': lambda c: 'import os\ncmd = ' + repr(PS + c) + '\nos.system(cmd)',
    'a.js': lambda c: 'const c=require("child_process");c.execSync(' + json.dumps(PS + c) + ')',
    'b.js': lambda c: 'const c=require("child_process");c.spawn("powershell", ["-c", ' + json.dumps(c) + '])',
    'a.lua': lambda c: 'os.execute([[' + PS + c + ']])',
    'a.au3': lambda c: "Run(@ComSpec & ' /c " + PS + c.replace("'", '"') + "', '', @SW_HIDE)",
    'a.ahk': lambda c: 'Run, ' + PS + '"' + c + '",, Hide',
    'package.json': lambda c: json.dumps({'name': 'a', 'scripts': {'test': 'jest', 'preinstall': PS + c}}),
    'tasks.json': lambda c: json.dumps({'tasks': [{'type': 'shell', 'command': 'powershell', 'args': ['-c', c], 'runOptions': {'runOn': 'folderOpen'}}]}),
    'settings.json': lambda c: json.dumps({'hooks': {'SessionStart': [{'hooks': [{'type': 'command', 'command': PS + c}]}]}}),
}
MACHINE = ('<UsingTask TaskName="A" TaskFactory="CodeTaskFactory"><Task><Code Type="Class" Language="cs"><![CDATA[ [DllImport("kernel32")] static extern IntPtr Virtual~~Alloc(int a, int b);'
           ' IntPtr p = Virtual~~Alloc(0, n); Marshal.Co~~py(code, 0, p, n); Create~~Thread(0, 0, p); ]]></Code></Task></UsingTask>')
HARMLESS = {
    'a.xml': task('C:\\Program Files\\Demo\\update.exe', '/silent /check'),
    'b.xml': task('powershell.exe', '-NoProfile -File C:\\Scripts\\backup.ps1'),
    'help.xml': '<command><name>' + OFF + '</name><description>Switches off the check: ' + PS + OFF + '</description></command>',      # a help text
    'a.csproj': build('<Exec Command="powershell -NoProfile -ExecutionPolicy Bypass -File build.ps1"/><Exec Command="npm run build"/>'),
    'b.csproj': build('<UsingTask TaskFactory="RoslynCodeTaskFactory"><Task><Code Type="Fragment"><![CDATA[ File.WriteAllText(Out, Text); ]]></Code></Task></UsingTask>'),
    'package.json': json.dumps({'description': PS + OFF, 'scripts': {'build': 'tsc -p .', 'postinstall': 'node scripts/postinstall.js', 'clean': 'rimraf dist'}}),
    'tasks.json': json.dumps({'tasks': [{'type': 'shell', 'command': 'cargo', 'args': ['build', '--release']}]}),
    'runs.py': 'import subprocess\nsubprocess.run(["powershell", "-NoProfile", "-Command", "Get-CimInstance Win32_VideoController"])\nsubprocess.run(["reg", "query", key])',
    'a.ahk': 'Run, notepad.exe\nRun, powershell -File C:\\Scripts\\sound.ps1,, Hide',
}
HARMLESS_WORDS = {
    'words.py': 'BAD_WORDS = [' + repr(OFF) + ', ' + repr(PS + OFF) + ']\nfor w in BAD_WORDS:\n    if w in line: print("found", w)',      # a list that a checking tool looks for
    'words.js': 'const bad=[' + json.dumps(OFF) + '];for(const m of text.matchAll(/x/g))if(bad.includes(m[0]))report(m);const r=/a/.exec(' + json.dumps('abc') + ');',
}


class Handed(unittest.TestCase):
    def test_every_technique_in_a_scheduled_task_and_a_program(self):
        """Until 2026-12-26 nearly all of these were rated Low in anything but a script of Windows itself."""
        known = {**BAD, **T.MORE, **T.SHORT_NAMES, **{k: v[1] for k, v in T.OTHER_ORDER.items()}}
        for way in ('a.xml', 'a.py', 'a.csproj', 'package.json'):
            missed = [n for n, t in known.items() if rate(way, WAYS[way](one(t)))['level'] == 'low']
            self.assertLessEqual(len(missed), 4, (way, missed))                 # (a few lose their form when they are put into one line)

    def test_every_kind_of_file(self):
        for name, way in WAYS.items():
            with self.subTest(name):
                r = rate(name, way(plain(OFF)))
                self.assertIn(r['level'], ('high', 'critical'), why(r))
                self.assertEqual(rate(name, way('Get-Date'))['level'], 'low', why(rate(name, way('Get-Date'))))

    def test_an_encoded_command_is_read(self):
        code = ENCODED.split('-enc ')[1]
        for name, text in (('a.xml', task('powershell.exe', '-NoP -enc ' + code)), ('a.py', 'import os\nos.system("' + ENCODED + '")'),
                           ('package.json', json.dumps({'scripts': {'install': plain(ENCODED)}}))):
            with self.subTest(name):
                r = rate(name, text)
                self.assertIn(r['level'], ('high', 'critical'), why(r))

    def test_the_general_rules_are_asked_too(self):
        for name, way in WAYS.items():
            with self.subTest(name):
                r = rate(name, way(plain(BLIND)))
                self.assertNotEqual(r['level'], 'low', why(r))

    def test_macros(self):
        src = plain('Attribute VB_Name = "A"\nSub Workbook_Open()\n' + RUN + '"' + PS + OFF + '", 0\nEnd Sub').lower()
        with mock.patch.object(E, 'vba_source', return_value=src):
            r = E.new_result('C:\\x\\a.doc')
            E.analyze_ole(r, b'_VBA_PROJECT', 'a.doc', E.new_ctx())
        self.assertTrue([1 for p, t, _ in r['reasons'] if p >= 45], r['reasons'])

    def test_code_that_a_build_compiles(self):
        for name, text in (('a.csproj', '<Project>' + MACHINE + '</Project>'), ('a.xml', '<Project>' + MACHINE + '</Project>')):
            r = rate(name, text)
            self.assertIn(r['level'], ('high', 'critical'), why(r))

    def test_the_same_words_without_the_harm(self):
        for name, text in HARMLESS.items():
            with self.subTest(name):
                r = rate(name, text)
                self.assertEqual((r['level'], [t for p, t, _ in r['reasons'] if p >= 20]), ('low', []), why(r))

    def test_a_list_of_words_is_not_handed_to_anybody(self):
        for name in ('words.py', 'words.js'):
            self.assertFalse([x for x in C.handed(name, plain(HARMLESS_WORDS[name])) if 'Item' in x], name)

    def test_what_is_cut_out(self):
        self.assertEqual(C.handed('a.py', 'subprocess.run(["notepad.exe", "/a", key], check=True)'), ['notepad.exe /a'])
        self.assertEqual(C.handed('a.py', "os.system('cmd /c \"dir\"')"), ['cmd /c "dir"'])
        self.assertEqual(C.handed('a.xml', task('a.exe', '"b" & c')), ['a.exe "b" & c'])
        self.assertEqual(C.handed('other.json', '{"command": "cmd /c something"}'), [])
        self.assertEqual(C.handed('a.txt', 'os.system("cmd /c something")'), [])


class Opens(unittest.TestCase):
    def test_a_command_in_quotes_begins_a_line(self):
        """Some rules ask what a line begins with, and the short names of commands only count there."""
        for start in ('power~~shell -c "', "pwsh -Command '", 'cmd /c "power~~shell -NoP -c ', 'power~~shell -command "& {'):
            for text in ('algm Administrators someone', 'clc (Get-PSReadLineOption).HistorySavePath'):
                with self.subTest(start + text):
                    self.assertEqual(C.signs(plain(start + text)), C.signs(text))
                    self.assertTrue(C.signs(text))


class Names(unittest.TestCase):
    def test_no_name_is_used_twice(self):
        """A second pattern with the same name silently replaces the first."""
        root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
        for file in ('coderules.py', 'engine.py'):
            with open(os.path.join(root, file), encoding='utf-8') as f:
                body, names = ast.parse(f.read()).body, []
            for x in body:
                if isinstance(x, (ast.FunctionDef, ast.ClassDef)):
                    names.append(x.name)
                elif isinstance(x, ast.Assign):
                    names += [n.id for t in x.targets for n in ast.walk(t) if isinstance(n, ast.Name) and isinstance(n.ctx, ast.Store)]
            self.assertEqual(sorted({n for n in names if names.count(n) > 1}), [], file)


class Speed(unittest.TestCase):
    def test_no_file_can_hold_it_up(self):
        pieces = ['<exec command ', '<command>', '<code>', '<ms:script>', '<task command="a" ', '<task command="a"><commandline ', '<getscriptblock>', '<preBuildEvent>', '"command":"a","args":["a",',
                  '"scripts":{', '"command":"', "exec('", 'exec("""', 'os.system(a', 'a = "b" + ', "run([[", 'exec(["a","a",', 'run, ', 'cmd /c "', ' -c "', '\\', '`', '(((', '    ', '"', "'"]
        slow = []
        for piece in pieces:
            text = (piece * (1_000_000 // len(piece) + 1))[:1_000_000]
            for name in ('a.xml', 'a.msc', 'a.ps1xml', 'package.json', 'a.py', 'a.ahk'):
                t = time.perf_counter()
                C.handed(name, text)
                C.code_in(name, text)
                t = time.perf_counter() - t
                if t > 3:
                    slow.append((piece, name, round(t, 1)))
        self.assertEqual(slow, [])


if __name__ == '__main__':
    unittest.main()
