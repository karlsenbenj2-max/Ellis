# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Riza Karlsen
"""A few harmful commands, handed to Windows by batch files, VBScript, JavaScript and Python in the usual disguises. Everything stays
text in memory and is only rated; '~~' splits telling words so that no antivirus takes this file for what it describes."""
import base64
import codecs
import re
import time
import unittest
import zlib

from tests import _env  # noqa: F401
import engine as E
import undisguise as U

COMMANDS = [x.replace('~~', '') for x in (
    'vss~~admin delete shad~~ows /all /quiet',
    'reg add "HKLM\\SOFTWARE\\Policies\\Micro~~soft\\Windows Defen~~der" /v DisableAnti~~Spyware /t REG_DWORD /d 1 /f',
    'power~~shell -w hid~~den -c "Set-Mp~~Preference -DisableRealtime~~Monitoring $true"',
    'net stop Win~~Defend',
    'sch~~tasks /create /tn Update /sc onlogon /tr "wscript.exe C:\\Users\\Public\\u.vbs" /rl highest /f',
    'wb~~admin delete cata~~log -quiet',
    'net user help Passw0rd! /add & net localgroup adminis~~trators help /add')]
q = lambda x: x.replace('"', '""')
j = lambda x: x.replace('\\', '\\\\').replace('"', '\\"')


def cut(x, n=4):
    return [x[i:i + n] for i in range(0, len(x), n)]


def b64(x):
    return base64.b64encode(x.encode()).decode()


def sets(x):
    """set a=sch / set b=tasks ... %a%%b%"""
    ps = cut(x, 6)
    return ''.join(f'set "z{i}={p}"\r\n' for i, p in enumerate(ps)) + ''.join(f'%z{i}%' for i in range(len(ps)))


def letters(x):
    """Every letter picked out of one long name: %k:~5,1%"""
    abc = ''.join(sorted(set(x) - set('%"^&'), key=lambda c: (ord(c) * 7919) % 101))
    return f'set "k={abc}"\r\n' + ''.join(f'%k:~{abc.index(c)},1%' if c in abc else c for c in x)


BAT = {
    'as it is': lambda x: x,
    'carets': lambda x: ''.join(c + '^' if c.isalpha() and i % 3 == 1 and x[:i].count('"') % 2 == 0 else c for i, c in enumerate(x)),
    'quotes in the name': lambda x: x[:2] + '""' + x[2:],
    'pieces in names': sets,
    'letters out of a name': letters,
    'pieces, read late': lambda x: 'setlocal enabledelayedexpansion\r\n' + re.sub(r'%(z\d+)%', r'!\1!', sets(x)),
    'swapped in a name': lambda x: f'set "a={x[0]}@@{x[1:]}"\r\n%a:@@=%',
    'with call': lambda x: 'call ' + x,
    'with start': lambda x: 'start "" /b ' + x,
    'in brackets': lambda x: 'if exist c:\\ (' + x + ')',
    'in a for': lambda x: 'for %%a in (1) do ' + x,
    'through cmd': lambda x: 'cmd /c "' + x + '"',
    'through its whole path': lambda x: 'C:\\Windows\\System32\\' + re.sub(r'^(\w+)', r'\1.exe', x),
    'through a name for the folder': lambda x: '%windir%\\system32\\' + re.sub(r'^(\w+)', r'\1.exe', x),
    'behind other words': lambda x: 'echo. & @' + x + ' >nul 2>&1',
    'written into a file': lambda x: 'echo ' + x.replace('&', '^&') + ' > "%temp%\\a.bat"\r\ncall "%temp%\\a.bat"',
}
RUN = 'CreateObject("WScript.Shell").Run '
VBS = {
    'as it is': lambda x: RUN + '"' + q(x) + '", 0',
    'through cmd': lambda x: RUN + '"cmd /c ' + q(x) + '", 0, True',
    'in a name': lambda x: 'c = "' + q(x) + '"\r\nSet s = CreateObject("WScript.Shell")\r\ns.Run c, 0',
    'cut up': lambda x: RUN + ' & '.join('"' + q(p) + '"' for p in cut(x)) + ', 0',
    'added piece by piece': lambda x: 'c = ""\r\n' + ''.join('c = c & "' + q(p) + '"\r\n' for p in cut(x)) + RUN + 'c, 0',
    'with Chr': lambda x: RUN + ' & '.join(f'Chr({ord(c)})' for c in x) + ', 0',
    'with Replace': lambda x: RUN + 'Replace("' + q('#'.join(cut(x, 2))) + '", "#", ""), 0',
    'backwards': lambda x: RUN + 'StrReverse("' + q(x)[::-1] + '"), 0',
    'array and Join': lambda x: RUN + 'Join(Array(' + ', '.join('"' + q(p) + '"' for p in cut(x)) + '), ""), 0',
    'Split and Join': lambda x: RUN + 'Join(Split("' + q('#'.join(cut(x, 2))) + '", "#"), ""), 0',
    'numbers and a loop': lambda x: 'For Each n In Array(' + ','.join(str(ord(c)) for c in x) + ')\r\nc = c & Chr(n)\r\nNext\r\n' + RUN + 'c, 0',
    'numbers, moved': lambda x: 'For Each n In Split("' + ' '.join(str(ord(c) + 3) for c in x) + '")\r\nc = c & Chr(n - 3)\r\nNext\r\n' + RUN + 'c, 0',
    'Execute': lambda x: 'Execute "' + q(RUN + '"' + q(x) + '", 0') + '"',
}
CP = 'require("child_process").exec('
JS = {
    'as it is': lambda x: CP + '"' + j(x) + '")',
    'in a name': lambda x: 'const c = "' + j(x) + '";\n' + CP + 'c)',
    'cut up': lambda x: CP + ' + '.join('"' + j(p) + '"' for p in cut(x)) + ')',
    'array and join': lambda x: CP + '[' + ', '.join('"' + j(p) + '"' for p in cut(x)) + '].join(""))',
    'split and join': lambda x: CP + '"' + '#'.join(j(p) for p in cut(x, 2)) + '".split("#").join(""))',
    'with replace': lambda x: CP + '"' + '#'.join(j(p) for p in cut(x, 2)) + '".replace(/#/g, ""))',
    'backwards': lambda x: CP + '"' + x[::-1].replace('\\', '\\\\').replace('"', '\\"') + '".split("").reverse().join(""))',
    'fromCharCode': lambda x: CP + 'String.fromCharCode(' + ','.join(str(ord(c)) for c in x) + '))',
    'base64': lambda x: CP + 'Buffer.from("' + b64(x) + '", "base64").toString())',
    'hex': lambda x: CP + 'Buffer.from("' + x.encode().hex() + '", "hex").toString())',
    'as \\x codes': lambda x: CP + '"' + ''.join(f'\\x{ord(c):02x}' for c in x) + '")',
    'eval of base64': lambda x: 'eval(atob("' + b64(CP + '"' + j(x) + '")') + '"))',
    'pieces in a list': lambda x: 'const _0 = [' + ', '.join('"' + j(p) + '"' for p in cut(x, 7)) + '];\n' + CP + ' + '.join(f'_0[{i}]' for i in range(len(cut(x, 7)))) + ')',
    'numbers, moved': lambda x: CP + '[' + ','.join(str(ord(c) + 3) for c in x) + '].map(n => String.fromCharCode(n - 3)).join(""))',
}
PY = {
    'as it is': lambda x: 'import os\nos.system("' + j(x) + '")',
    'in a name': lambda x: 'import subprocess\nc = "' + j(x) + '"\nsubprocess.run(c, shell=True)',
    'a list of words': lambda x: 'import subprocess\nsubprocess.run([' + ', '.join('"' + j(p) + '"' for p in x.split(' ')) + '])',
    'cut up': lambda x: 'import os\nos.system(' + ' + '.join('"' + j(p) + '"' for p in cut(x)) + ')',
    'join': lambda x: 'import os\nos.system("".join([' + ', '.join('"' + j(p) + '"' for p in cut(x)) + ']))',
    'backwards': lambda x: 'import os\nos.system("' + x[::-1].replace('\\', '\\\\').replace('"', '\\"') + '"[::-1])',
    'with replace': lambda x: 'import os\nos.system("' + '#'.join(j(p) for p in cut(x, 2)) + '".replace("#", ""))',
    'chr': lambda x: 'import os\nos.system(' + '+'.join(f'chr({ord(c)})' for c in x) + ')',
    'numbers': lambda x: 'import os\nos.system(bytes([' + ','.join(str(ord(c)) for c in x) + ']).decode())',
    'numbers, moved': lambda x: 'import os\nos.system("".join(chr(n - 3) for n in [' + ','.join(str(ord(c) + 3) for c in x) + ']))',
    'base64': lambda x: 'import os, base64\nos.system(base64.b64decode("' + b64(x) + '").decode())',
    'hex': lambda x: 'import os\nos.system(bytes.fromhex("' + x.encode().hex() + '").decode())',
    'rot13': lambda x: 'import os, codecs\nos.system(codecs.decode("' + j(codecs.encode(x, 'rot13')) + '", "rot13"))',
    'exec, packed': lambda x: 'import zlib, base64\nexec(zlib.decompress(base64.b64decode("' + base64.b64encode(zlib.compress(('import os\nos.system("' + j(x) + '")').encode())).decode() + '")))',
    'exec, packed three times': lambda x: (lambda t: [t := 'import zlib, base64\nexec(zlib.decompress(base64.b64decode("' + base64.b64encode(zlib.compress(t.encode())).decode() + '")))' for _ in range(3)][-1])('import os\nos.system("' + j(x) + '")'),
    'f-string': lambda x: 'import os\na = "' + j(x[:5]) + '"\nb = "' + j(x[5:]) + '"\nos.system(f"{a}{b}")',
    'getattr': lambda x: 'import os\ngetattr(os, "sys" + "tem")("' + j(x) + '")',
    '__import__': lambda x: '__import__("os").system("' + j(x) + '")',
}


def level(ext, t):
    r = E.new_result('x.' + ext)
    E.analyze_script(r, t.encode('utf-8'), 'x.' + ext, E.new_ctx(seconds=5)); E.finalize(r)
    return r['level'], r['score'], [x[1] for x in r['reasons']]


HARMLESS = {
    'py': ('import os\nname = "report"\nday = "monday"\nprint(f"{name}-{day}.txt")\nos.system("dir " + f"{name}{day}")',
           'print("".join(chr(n - 3) for n in [107, 104, 111, 111, 114, 35, 122, 114, 117, 111, 103]))'),
    'js': ('const parts = ["npm run ", "build", " -- --mode production"];\nrequire("child_process").execSync(parts[0] + parts[1] + parts[2]);',
           'const slug = "a b c d e f g h i".split(" ").join("");\nconsole.log(`${slug}-${slug}`);'),
    'vbs': ('MsgBox Join(Array("The backup ", "is ", "finished."), "")', 'x = Join(Split("a-b-c-d-e-f-g-h-i-j", "-"), "")\r\nMsgBox x'),
}


class DisguisedCommands(unittest.TestCase):
    def test_no_disguise_hides_a_command(self):
        for ext, twists in (('bat', BAT), ('vbs', VBS), ('js', JS), ('py', PY)):
            for twist, f in twists.items():
                for x in COMMANDS:
                    with self.subTest(ext=ext, twist=twist, command=x[:12]):
                        self.assertNotEqual(level(ext, f(x))[0], 'low')

    def test_everyday_uses_of_the_same_stay_low(self):
        for ext, texts in HARMLESS.items():
            for t in texts:
                with self.subTest(ext=ext, text=t[:40]):
                    self.assertEqual(level(ext, t)[0], 'low', level(ext, t))

    def test_what_comes_out(self):
        for ext, text, want in (('js', 'const a = ["one two", " three", " four five"]; run(a[0] + a[2])', 'one two four five'), ('py', 'a = "hello "\nb = "to you all"\nrun(f"{a}{b}!")', 'hello to you all!'),
                                ('ps1', '$a = "hello "\n$b = "to you all"\nrun "$a$b"', 'hello to you all'), ('vbs', 'x = Join(Split("hel#lo to y#ou all", "#"), "")', 'hello to you all'),
                                ('py', 'run(codecs.decode("uryyb gb lbh nyy", "rot13"))', 'hello to you all')):
            with self.subTest(text):
                self.assertIn(want, [x for _, x in U.layers(text, ext)])

    def test_hostile_texts_take_no_time(self):
        for ext, text in (('js', 'a[0]+' * 60000), ('js', 'a=["' * 60000), ('js', 'a=["b"];' * 30000 + 'a[0]+a[0]+' * 3000), ('py', 'a="b"\n' + 'f"{a}{a}" ' * 25000), ('js', '`' * 200000), ('vbs', 'join(split(' * 25000),
                          ('py', 'chr(' * 70000), ('py', 'chr(n-3) rot13 ' + '"' + 'a b ' * 60 + '" ' * 1000), ('ps1', '$a="b"\n' + '"$a$a" ' * 30000), ('py', '"".join(a.split(' * 15000)):
            with self.subTest(text[:20]):
                a = time.perf_counter()
                U.layers(text, ext)
                self.assertLess(time.perf_counter() - a, 8)


if __name__ == '__main__':
    unittest.main()
