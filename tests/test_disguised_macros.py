# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Riza Karlsen
"""The disguises of test_disguised_commands.py in Office macros and in the command line of shortcuts, and three more of them: letters
written as sums, every second letter of a text, and pieces cut out of a long text. Everything is built in memory and only rated."""
import unittest

from tests import _env  # noqa: F401
from tests.test_deep_documents import document, module, rate
from tests.test_disguised_commands import COMMANDS, JS, PY, VBS, cut, level
from tests.test_disguised_lines import quoted
from tests.test_real_false_alarms import shortcut

SH = 'She' + 'll '
q = lambda x: x.replace('"', '""')                      # noqa: E731
j = lambda x: x.replace('\\', '\\\\').replace('"', '\\"')   # noqa: E731
MACROS = {
    'plain': lambda x: SH + '"' + q(x) + '", 0',
    'cut up': lambda x: SH + ' & '.join('"' + q(p) + '"' for p in cut(x)) + ', vbHide',
    'ChrW': lambda x: SH + ' & '.join(f'ChrW({ord(c)})' for c in x) + ', 0',
    'hexadecimal': lambda x: SH + ' & '.join(f'Chr(&H{ord(c):x})' for c in x) + ', 0',
    'sums': lambda x: SH + ' & '.join(f'Chr({ord(c) - 7} + 7)' for c in x) + ', 0',
    'products': lambda x: SH + ' & '.join(f'Chr({ord(c)} * 3 - {ord(c) * 2})' for c in x) + ', 0',
    'constants': lambda x: ''.join(f'Const k{i} = "{q(p)}"\r\n' for i, p in enumerate(cut(x, 8))) + SH + ' & '.join(f'k{i}' for i in range(len(cut(x, 8)))) + ', 0',
    'program and options apart': lambda x: 'CreateObject("Shell.Application").ShellExecute "' + q(x.split(' ')[0]) + '", "' + q(x.partition(' ')[2]) + '", "", "open", 0',
    'Mid': lambda x: 'a = "zz' + q(x) + 'zz"\r\n' + SH + f'Mid(a, 3, {len(x)}), 0',
    'many Mids': lambda x: 'a = "' + q(x[::-1]) + '"\r\n' + SH + ' & '.join(f'Mid(a, {len(x) - i}, 1)' for i in range(len(x))) + ', 0',
    'every second letter': lambda x: 'a = "' + ''.join(q(c) + 'z' for c in x) + '"\r\nFor i = 1 To Len(a) Step 2\r\nb = b & Mid(a, i, 1)\r\nNext\r\n' + SH + 'b, 0',
}
CP, OS = 'require("child_process").exec(', 'import os\nos.system('
OTHERS = {
    ('js', 'sums'): lambda x: CP + 'String.fromCharCode(' + ', '.join(f'{ord(c) + 5} - 5' for c in x) + '))',
    ('js', 'substring'): lambda x: 'const a = "xyz' + j(x) + 'xyz";\n' + CP + f'a.substring(3, {len(x) + 3}))',
    ('js', 'letters by their place'): lambda x: 'const a = "' + j(x[::-1]) + '";\n' + CP + ' + '.join(f'a[{len(x) - 1 - i}]' for i in range(len(x))) + ')',
    ('js', 'every third letter'): lambda x: 'const a = "' + ''.join(j(c) + 'qz' for c in x) + '"; let b = "";\nfor (let i = 0; i < a.length; i += 3) b += a[i];\n' + CP + 'b)',
    ('py', 'sums'): lambda x: OS + ' + '.join(f'chr({ord(c) ^ 9} ^ 9)' for c in x) + ')',
    ('py', 'a slice'): lambda x: 'a = "xyz' + j(x) + 'xyz"\n' + OS + f'a[3:{len(x) + 3}])',
    ('py', 'every second letter'): lambda x: 'a = "' + ''.join('z' + j(c) for c in x) + '"\n' + OS + 'a[1::2])',
    ('ps1', 'Substring'): lambda x: "$a = 'xyz" + x.replace("'", "''") + "xyz'\ncmd /c $a.Substring(3, " + str(len(x)) + ')',
}


def macro(source):
    return rate('a.doc', document(module('Sub Tidy()', *['    ' + x for x in source.split('\r\n')], 'End Sub'), main='WordDocument'))


def why(r):
    return [x[1] for x in r['reasons']]


class DisguisedMacros(unittest.TestCase):
    def test_no_disguise_hides_a_command_in_a_macro(self):
        for twist, f in [*MACROS.items(), *((k, f) for k, f in VBS.items() if k != 'Execute')]:
            for x in COMMANDS:
                with self.subTest(twist=twist, command=x[:12]):
                    self.assertNotEqual(macro(f(x))['level'], 'low')

    def test_nor_in_a_shortcut(self):
        """Code for Python and Node.js on the command line of a shortcut was not read at all when it was disguised."""
        for target, arg, twists, end in ((r'C:\Python313\python.exe', '-c', PY, '\n'), (r'C:\Program Files\nodejs\node.exe', '-e', JS, ';\n')):
            for twist, f in twists.items():
                for x in COMMANDS:
                    with self.subTest(target=target[-10:], twist=twist, command=x[:12]):
                        code = f(x).replace(end, '; ')
                        r = rate('a.lnk', shortcut(target, arg + ' "' + quoted(code) + '"'))
                        self.assertNotEqual(r['level'], 'low', why(r))

    def test_the_same_in_scripts(self):
        for (ext, twist), f in OTHERS.items():
            for x in COMMANDS:
                with self.subTest(ext=ext, twist=twist, command=x[:12]):
                    self.assertNotEqual(level(ext, f(x))[0], 'low')

    def test_everyday_macros_and_shortcuts(self):
        for source in ('a = "Report 2026 for the whole team"\r\nMsgBox Mid(a, 8, 4)\r\nFor i = 1 To 20 Step 2\r\nCells(i, 1) = Chr(64 + i)\r\nNext',
                       'For i = 1 To 9 Step 2\r\nc = c & Mid("abcdefghijklmnopqrstuvwxyz0123456789", i, 1)\r\nNext\r\nRange("A1") = c',
                       'b = ' + ' & '.join(f'Chr({n} + 1)' for n in b'HELLO, WORLD OF NUMBERS')):
            with self.subTest(source[:30]):
                self.assertEqual(macro(source)['level'], 'low')
        for target, args in ((r'C:\Python313\python.exe', '-c "print(\'hello\'[::-1])"'), (r'C:\Python313\python.exe', '-m idlelib'), (r'C:\Program Files\nodejs\node.exe', '-e "console.log(process.version)"')):
            with self.subTest(args):
                self.assertEqual(rate('a.lnk', shortcut(target, args))['level'], 'low')


if __name__ == '__main__':
    unittest.main()
