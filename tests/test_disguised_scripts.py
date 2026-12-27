# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Riza Karlsen
"""The commands of test_disguised_commands.py, handed to Windows by AutoIt, AutoHotkey, Lua, PHP, Ruby and Perl in the usual disguises.
Everything stays text in memory and is only rated."""
import time
import unittest

from tests import _env  # noqa: F401
import coderules as C
import engine as E
import undisguise as U
from tests.test_disguised_commands import COMMANDS, b64, cut, j, q

d = lambda x: '"' + q(x) + '"'                       # "" for a quote (AutoIt, AutoHotkey 1)
s = lambda x: "'" + x.replace('\\', '\\\\').replace("'", "\\'") + "'"
bt = lambda x: '"' + x.replace('`', '``').replace('"', '`"') + '"'       # AutoHotkey 2
o = lambda x: j(x).replace('$', '\\$')
AU3 = {
    'as it is': lambda x: 'Run(@ComSpec & " /c " & ' + d(x) + ', "", @SW_HIDE)',
    'in a name': lambda x: '$c = ' + d(x) + '\nRunWait($c, "", @SW_HIDE)',
    'cut up': lambda x: 'Run(' + ' & '.join(map(d, cut(x))) + ', "", @SW_HIDE)',
    'added piece by piece': lambda x: '$c = ""\n' + ''.join('$c &= ' + d(p) + '\n' for p in cut(x)) + 'Run($c)',
    'with Chr': lambda x: 'Run(' + ' & '.join(f'Chr({ord(c)})' for c in x) + ')',
    'with StringReplace': lambda x: 'Run(StringReplace(' + d('#'.join(cut(x, 2))) + ', "#", ""))',
    'backwards': lambda x: 'Run(_StringReverse(' + d(x[::-1]) + '))',
    'BinaryToString': lambda x: 'Run(BinaryToString("0x' + x.encode().hex() + '"))',
    'HexToString': lambda x: 'Run(_HexToString("' + x.encode().hex() + '"))',
    'Execute': lambda x: 'Execute(BinaryToString("0x' + ('Run(' + d(x) + ')').encode().hex() + '"))',
    'numbers and a loop': lambda x: '$a = StringSplit("' + ','.join(str(ord(c)) for c in x) + '", ",")\nFor $i = 1 To $a[0]\n$c &= Chr($a[$i])\nNext\nRun($c)',
    'numbers, moved': lambda x: '$a = StringSplit("' + ','.join(str(ord(c) + 3) for c in x) + '", ",")\nFor $i = 1 To $a[0]\n$c &= Chr($a[$i] - 3)\nNext\nRun($c)',
    'ShellExecute, two parts': lambda x: 'ShellExecute(' + d(x.partition(' ')[0]) + ', ' + d(x.partition(' ')[2]) + ', "", "", @SW_HIDE)',
}
AHK = {
    'as it is': lambda x: 'Run, ' + x + ',, Hide',
    'version 2': lambda x: 'Run(' + bt(x) + ',, "Hide")',
    'percent': lambda x: 'Run % ' + d(x),
    'in a name': lambda x: 'c := ' + d(x) + '\nRun, %c%,, Hide',
    'cut up': lambda x: 'c := ' + ' . '.join(map(d, cut(x))) + '\nRun, %c%,, Hide',
    'put side by side': lambda x: 'c := ' + ' '.join(map(d, cut(x))) + '\nRun, %c%,, Hide',
    'added piece by piece': lambda x: 'c := ""\n' + ''.join('c .= ' + d(p) + '\n' for p in cut(x)) + 'Run, %c%,, Hide',
    'pieces in names': lambda x: ''.join(f'z{i} := {d(p)}\n' for i, p in enumerate(cut(x, 6))) + 'Run, ' + ''.join(f'%z{i}%' for i in range(len(cut(x, 6)))) + ',, Hide',
    'with Chr': lambda x: 'c := ' + ' . '.join(f'Chr({ord(c)})' for c in x) + '\nRun, %c%',
    'StrReplace': lambda x: 'c := StrReplace(' + d('#'.join(cut(x, 2))) + ', "#")\nRun, %c%',
}
LUA = {
    'as it is': lambda x: 'os.execute("' + j(x) + '")',
    'io.popen': lambda x: 'io.popen("' + j(x) + '")',
    'in a name': lambda x: 'local c = "' + j(x) + '"\nos.execute(c)',
    'long brackets': lambda x: 'os.execute([[' + x + ']])',
    'cut up': lambda x: 'os.execute(' + ' .. '.join('"' + j(p) + '"' for p in cut(x)) + ')',
    'table.concat': lambda x: 'os.execute(table.concat({' + ', '.join('"' + j(p) + '"' for p in cut(x)) + '}))',
    'string.char': lambda x: 'os.execute(string.char(' + ','.join(str(ord(c)) for c in x) + '))',
    'numbers in text': lambda x: 'os.execute("' + ''.join(f'\\{ord(c):03d}' for c in x) + '")',
    'as \\x codes': lambda x: 'os.execute("' + ''.join(f'\\x{ord(c):02x}' for c in x) + '")',
    'backwards': lambda x: 'os.execute(("' + j(x[::-1]).replace('\\\\"', '\\"') + '"):reverse())',
    'gsub': lambda x: 'os.execute(("' + '#'.join(j(p) for p in cut(x, 2)) + '"):gsub("#", ""))',
    'loadstring': lambda x: 'loadstring("' + ''.join(f'\\{ord(c):03d}' for c in 'os.execute("' + j(x) + '")') + '")()',
    'os["execute"]': lambda x: 'os["exe" .. "cute"]("' + j(x) + '")',
}
PHP = {
    'as it is': lambda x: '<?php system(' + s(x) + ');',
    'in a name': lambda x: '<?php $c = ' + s(x) + '; shell_exec($c);',
    'backticks': lambda x: '<?php echo `' + x.replace('`', '') + '`;',
    'cut up': lambda x: '<?php exec(' + ' . '.join(map(s, cut(x))) + ');',
    'added piece by piece': lambda x: '<?php $c = "";\n' + ''.join('$c .= ' + s(p) + ';\n' for p in cut(x)) + 'exec($c);',
    'implode': lambda x: '<?php exec(implode("", [' + ', '.join(map(s, cut(x))) + ']));',
    'base64': lambda x: '<?php exec(base64_decode("' + b64(x) + '"));',
    'hex2bin': lambda x: '<?php exec(hex2bin("' + x.encode().hex() + '"));',
    'strrev': lambda x: '<?php exec(strrev(' + s(x[::-1]) + '));',
    'str_replace': lambda x: '<?php exec(str_replace("#", "", ' + s('#'.join(cut(x, 2))) + '));',
    'str_rot13': lambda x: '<?php exec(str_rot13(' + s(__import__('codecs').encode(x, 'rot13')) + '));',
    'chr': lambda x: '<?php exec(' + '.'.join(f'chr({ord(c)})' for c in x) + ');',
    'as \\x codes': lambda x: '<?php exec("' + ''.join(f'\\x{ord(c):02x}' for c in x) + '");',
    'eval of base64': lambda x: '<?php eval(base64_decode("' + b64('system(' + s(x) + ');') + '"));',
    'function by its name': lambda x: '<?php $f = "sys" . "tem"; $f(' + s(x) + ');',
}
RB = {
    'as it is': lambda x: 'system("' + j(x) + '")',
    'backticks': lambda x: '`' + x + '`',
    '%x': lambda x: '%x(' + x + ')',
    'cut up': lambda x: 'system(' + ' + '.join('"' + j(p) + '"' for p in cut(x)) + ')',
    'join': lambda x: 'system([' + ', '.join('"' + j(p) + '"' for p in cut(x)) + '].join)',
    'backwards': lambda x: 'system("' + j(x[::-1]) + '".reverse)',
    'gsub': lambda x: 'system("' + '#'.join(j(p) for p in cut(x, 2)) + '".gsub("#", ""))',
    'pack': lambda x: 'system(["' + x.encode().hex() + '"].pack("H*"))',
    'Base64': lambda x: 'require "base64"\nsystem(Base64.decode64("' + b64(x) + '"))',
}
PL = {
    'as it is': lambda x: 'system("' + o(x) + '");',
    'q()': lambda x: 'system(q{' + x + '});',
    'qx': lambda x: 'my $r = qx{' + x + '};',
    'cut up': lambda x: 'system(' + ' . '.join('"' + o(p) + '"' for p in cut(x)) + ');',
    'join': lambda x: 'system(join("", ' + ', '.join('"' + o(p) + '"' for p in cut(x)) + '));',
    'reverse': lambda x: 'system(scalar reverse("' + o(x[::-1]).replace('\\\\"', '\\"') + '"));',
    'pack': lambda x: 'system(pack("H*", "' + x.encode().hex() + '"));',
    'chr': lambda x: 'system(' + '.'.join(f'chr({ord(c)})' for c in x) + ');',
    'decode_base64': lambda x: 'use MIME::Base64;\nsystem(decode_base64("' + b64(x) + '"));',
}
ALL = (('au3', AU3), ('ahk', AHK), ('lua', LUA), ('php', PHP), ('rb', RB), ('pl', PL))


def level(ext, t):
    r = E.new_result('x.' + ext)
    E.analyze_blob(r, 'x.' + ext, t.encode(), E.new_ctx(seconds=5), 1)
    E.finalize(r)
    return r['level'], r['score'], [x[1] for x in r['reasons']]


HARMLESS = {
    'au3': ('Run("notepad" & ".exe")', '$c = "ipconfig "\n$c &= "/all"\nRunWait(@ComSpec & " /c " & $c)'),
    'ahk': ('c := "notepad" . ".exe"\nRun, %c%', 'url := "https://www.example.com/" "help"\nRun, %url%', 'Run(`"calc.exe`")'),
    'lua': ('os.execute("mkdir " .. "build")', 'local t = {"one ", "two ", "three "}\nprint(table.concat(t))', 'print(("a#b#c"):gsub("#", ""):reverse())'),
    'php': ('<?php echo str_rot13("Hello everybody out there"); system("git " . "status");', '<?php $f = "str" . "len"; echo $f("a text of some length"); echo base64_decode("SGVsbG8gZXZlcnlib2R5IG91dCB0aGVyZQ==");',
            '<?php $c = "SELECT *"; $c .= " FROM users"; $c .= " WHERE id = ?"; $db->exec($c);'),
    'rb': ('system("bundle " + "install")', 'puts %x(git rev-parse HEAD)', 'puts ["one ", "two ", "three "].join'),
    'pl': ('system("make " . "install");', 'my $r = qx{git rev-parse HEAD};', 'print join("", "one ", "two ", "three ");'),
}


class DisguisedScripts(unittest.TestCase):
    def test_no_disguise_hides_a_command(self):
        for ext, twists in ALL:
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
        for ext, text, want in (('lua', 'x = "\\104\\101\\108\\108\\111 to you all, friends"', 'hello to you all, friends'), ('php', "x('it\\'s ' . 'C:\\new folder\\x41');", "it's C:\\new folder\\x41"),
                                ('pl', 'x(join("", "hello ", "to you ", "all"))', 'hello to you all'), ('ahk', 'a := "hello to "\nb := "you all"\nx := a . b', 'hello to you all'),
                                ('rb', 'x(["hello ", "to you ", "all"].join)', 'hello to you all')):
            with self.subTest(text):
                self.assertIn(want, [x for x, _ in U.strings(U.plain_ahk(text) if ext == 'ahk' else text, ext)])

    def test_a_list_that_nothing_joins_stays_a_list(self):
        self.assertNotIn('onetwothree', [x for x, _ in U.strings('x = ["one", "two", "three"]\nx.each { }', 'rb')])

    def test_a_note_is_no_command(self):
        self.assertEqual(C.handed('a.rb', '# run `' + COMMANDS[0] + '` never\nputs 1\n'), [])

    def test_hostile_texts_take_no_time(self):
        for ext, text in (('php', '`a' * 100000), ('php', '$a(' * 100000), ('php', '"a".' * 60000), ('pl', 'qx{' * 50000), ('pl', 'system q(' * 30000), ('rb', '%x(' * 60000), ('ahk', '%a%' * 80000), ('ahk', '"a" ' * 60000),
                          ('lua', 'os[' * 80000), ('lua', '"\\104\\104\\104\\104" ' * 12000), ('pl', 'a.' * 120000), ('ahk', 'a := "b"\n' + '%a%%a% ' * 30000)):
            with self.subTest(ext=ext, text=text[:12]):
                a = time.perf_counter()
                U.layers(text, ext)
                C.handed('a.' + ext, text)
                self.assertLess(time.perf_counter() - a, 8)


if __name__ == '__main__':
    unittest.main()
