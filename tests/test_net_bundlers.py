# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Riza Karlsen
"""How honest bundlers, protectors and plug-in hosts get at the .NET programs they carry, beside hidden programs that look nearly the same.
Only the order of the calls, put together in memory by _netprog.py: never written to a disk or started. '~~' splits telling words."""
import unittest

from tests import _env  # noqa: F401
from tests._netprog import program
from tests.test_net_code import rate
from tests.test_net_loaders import DEC, LOAD, RES, RUN, turn
import engine as E

V0, V1 = ('var', 0), ('var', 1)
TURN = [turn(b'\x0e\x00'), ('return', ('a', 0))]
UNZIP = ('m', 'MemoryStream.ToArray', ('n', 'MemoryStream', ('n', 'DeflateStream', RES, 0)))
ENTRY = ('m', 'MethodBase.Invoke', ('m', 'Assembly.get_EntryPoint', V1), 0, 0)
ASKED = ('m', 'AppDomain.add_AssemblyResolve!', ('c', 'AppDomain.get_CurrentDomain'), ('delegate', 'ResolveEventHandler', 'Resolve'))
GIVE = [LOAD, ('return', V1)]
FILE = ('let', 0, ('c', 'File.ReadAllBytes', 'plugin.bin'))

HONEST = {
    'library asked for, unpacked (Costura)': {'Main': [ASKED], 'Resolve': [('let', 0, UNZIP), *GIVE]},
    'library asked for, decrypted': {'Main': [ASKED], 'Resolve': [('let', 0, DEC), *GIVE]},
    'library asked for, a loop of its own': {'Turn': TURN, 'Main': [ASKED], 'Resolve': [('let', 0, ('o', 'Turn', RES)), *GIVE]},
    'the same in a program with plug-ins': {'Main': [ASKED, ('let', 1, ('c', 'Assembly.LoadFrom', 'p.dll')), RUN], 'Resolve': [('let', 0, DEC), *GIVE]},
    'plug-in from a file': {'Main': [FILE, LOAD, RUN]},
    'compiled in memory': {'Main': [('let', 0, ('m', 'MemoryStream.ToArray', ('n', 'MemoryStream'))), LOAD, RUN]},
}
# A plug-in from a file after a licence was decrypted is rated like these, on purpose: the calls are the same when what was decrypted is
# put into that file first, and there are too many ways to write a file to tell the two apart.
HIDDEN = {
    'whole program, cipher': {'Main': [RES, ('let', 0, DEC), LOAD, ENTRY]},
    'whole program, a loop of its own': {'Turn': TURN, 'Main': [('let', 0, ('o', 'Turn', RES)), LOAD, ENTRY]},
    'written to a file and read back': {'Main': [RES, ('c', 'File.WriteAllBytes!', 'plugin.bin', DEC), FILE, LOAD, RUN]},
    'written with a stream and read back': {'Main': [RES, ('m', 'Stream.Write!', ('n', 'FileStream', 'plugin.bin', 2), DEC, 0, 9), FILE, LOAD, RUN]},
}


ADD = ('let', 1, ('m', 'Assembly.Load~~Module', ('c', 'Assembly.GetExecutingAssembly'), 'x', ('var', 0)))
STARTS = ('m', 'MethodBase.In~~voke', ('m', 'Module.Resolve~~Method', ('var', 1), 7), 0, 0)


class Bundlers(unittest.TestCase):
    def test_a_hidden_module_that_is_added_and_started_is_medium(self):
        """Honest programs are packed like this too, so it is no warning by itself. Nothing at all would be too little."""
        for name, methods in {
            'cipher': {'Main': [RES, ('let', 0, DEC), ADD, STARTS]},
            'a loop of its own': {'Turn': TURN, 'Main': [('let', 0, ('o', 'Turn', RES)), ADD, STARTS]},
        }.items():
            with self.subTest(name):
                r = rate(methods)
                self.assertEqual(r['level'], 'medium', r['reasons'])
                self.assertTrue([x for x in r['reasons'] if 'into memory' in x[1]])

    def test_a_module_that_is_only_added_or_was_not_hidden_is_nothing(self):
        for name, methods in {
            'only added': {'Main': [RES, ('let', 0, DEC), ADD]},
            'not hidden': {'Main': [FILE, ADD, STARTS]},
            'unpacked': {'Main': [('let', 0, UNZIP), ADD, STARTS]},
        }.items():
            with self.subTest(name):
                self.assertEqual(rate(methods)['level'], 'low')

    def test_honest_ones_stay_low(self):
        for name, methods in HONEST.items():
            with self.subTest(name):
                r = rate(methods)
                self.assertEqual(r['level'], 'low', r['reasons'])

    def test_unpacked_and_started_is_no_warning(self):
        self.assertEqual(rate({'Main': [('let', 0, UNZIP), LOAD, ENTRY]})['level'], 'medium')

    def test_hidden_ones_are_high(self):
        for name, methods in HIDDEN.items():
            with self.subTest(name):
                self.assertIn(rate(methods)['level'], ('high', 'critical'))

    def test_a_valid_signature_takes_the_warning_away(self):
        for name, methods in HIDDEN.items():
            with self.subTest(name):
                r = E.new_result('C:\\x\\a.exe')
                r['name'] = 'a.exe'
                E.analyze_blob(r, 'a.exe', program(methods), E.new_ctx(), 0)
                E.apply_signature(r, 'Valid', 'Small Maker Ltd')
                self.assertLess(E.finalize(r)['score'], 45)


if __name__ == '__main__':
    unittest.main()
