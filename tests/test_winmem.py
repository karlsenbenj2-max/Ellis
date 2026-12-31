# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Riza Karlsen
"""Scripts that call Windows' functions for the memory of programs (winmem.py). The texts only name the functions, without anything that would
work; they are rated, never run. '~~' splits telling words so that no antivirus takes this file for what it describes."""
import time
import unittest

from tests import _env  # noqa: F401
import engine as E
import winmem as W

P = lambda s: s.replace('~~', '')
INTO = ('Open~~Process', 'Virtual~~AllocEx', 'Write~~ProcessMemory', 'Create~~RemoteThread')
OWN = ('Virtual~~Alloc', 'RtlMove~~Memory', 'Create~~Thread')
DEEP = ('Nt~~AllocateVirtualMemory', 'Nt~~WriteVirtualMemory', 'Nt~~CreateThreadEx')
LIST = ('Open~~Process', 'Virtual~~AllocEx', 'Write~~ProcessMemory', 'Read~~ProcessMemory', 'Virtual~~FreeEx')       # how tools read the list of another window
DUMP = ('Open~~Process', 'MiniDump~~WriteDump')


def script(kind, names, about='explorer.exe', between=''):
    each = lambda form: '\n'.join(form % n + between for n in names)
    return {
        'ahk': 'name := "%s"\n' % about + each('DllCall("%s", "Ptr", a)'),
        'ahk old': 'name = "%s"\n' % about + each('DllCall("kernel32\\%s", UInt, a)'),
        'au3': '$name = "%s"\n' % about + each('DllCall("kernel32.dll", "ptr", "%s", "ptr", $a)'),
        'js': 'const k=require("ffi-napi").Library("kernel32",{%s});const name="%s";\n' % (','.join('"%s":["int",["int"]]' % n for n in names), about) + each('k.%s(a);'),
        'js koffi': 'const k=require("koffi").load("kernel32.dll");const name="%s";\n' % about + each('k.func("__stdcall","%s","int",["int"])(a);'),
        'lua': 'local ffi=require("ffi")\nlocal name="%s"\n' % about + each('ffi.C.%s(a)'),
        'py': 'from ctypes import *\nk=WinDLL("kernel32")\nname="%s"\n' % about + each('f=getattr(k,"%s")\nf(a)'),
    }[kind]


KINDS = ('ahk', 'ahk old', 'au3', 'js', 'js koffi', 'lua', 'py')
SAVES = 'import winreg\nk=winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE,"%s")\nwinreg.Save~~Key(k,"a")'


def rate(ext, text):
    r = E.new_result('')
    E.analyze_blob(r, 'x.' + ext, P(text).encode(), E.new_ctx(), 0)
    E.finalize(r)
    return r['score'], [x[1] for x in r['reasons']]


class WindowsMemory(unittest.TestCase):
    def test_code_put_into_memory_and_started(self):
        for kind in KINDS:
            for names in (INTO, OWN, DEEP):
                with self.subTest(kind, names=names[0]):
                    score, why = rate(kind.split()[0], script(kind, names))
                    self.assertEqual(why.count(W.INTO), 1)
                    self.assertGreaterEqual(score, 45)

    def test_filled_without_windows(self):
        for kind, fill in (('ahk', 'NumPut(1, p)'), ('au3', 'DllStructSetData($s, 1, $b)'), ('lua', 'ffi.copy(p, b)')):
            with self.subTest(kind):
                self.assertIn(W.INTO, rate(kind, script(kind, OWN[:1]) + '\n' + fill + '\n' + script(kind, OWN[2:]))[1])

    def test_memory_of_the_sign_in_process(self):
        for kind in KINDS:
            with self.subTest(kind):
                self.assertIn(W.TAKES, rate(kind.split()[0], script(kind, DUMP, 'ls~~ass.exe'))[1])
                self.assertEqual(W.signs(kind.split()[0], P(script(kind, DUMP, 'game.exe'))), [])

    def test_ordinary_use(self):
        for kind in KINDS:
            with self.subTest(kind):
                self.assertEqual(W.signs(kind.split()[0], P(script(kind, LIST))), [])
                if kind != 'js':                                        # (there the names also stand side by side in the declaration)
                    self.assertEqual(W.signs(kind.split()[0], P(script(kind, INTO, between='\n' + 'x' * 5000))), [])     # a library has them far apart
        self.assertEqual(W.signs('js', P('const names=' + str(list(INTO)))), [])                # a list of names, no way to call one
        self.assertEqual(W.signs('ahk', P('\n'.join('; DllCall("%s")' % n for n in INTO))), [])

    def test_the_password_store_copied_from_python(self):
        for key, found in (('S~~AM', True), ('SECUR~~ITY', True), ('Software\\\\MyApp', False)):
            with self.subTest(key):
                self.assertEqual(W.TAKES in rate('py', SAVES % key)[1], found)

    def test_a_large_file_does_not_take_long(self):
        for kind in ('ahk', 'js', 'py'):
            with self.subTest(kind):
                text = P(script(kind, LIST))
                start = time.perf_counter()
                W.signs(kind, text * (2_000_000 // len(text)))
                self.assertLess(time.perf_counter() - start, 5)


if __name__ == '__main__':
    unittest.main()
