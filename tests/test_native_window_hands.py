# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Riza Karlsen
"""The native window used with the keyboard alone, at its smallest size, with long texts and for a long time
(native/tests/unit/HandsWindow.cs). Nothing is shown on the screen. Each group is a process of its own."""
import os
import subprocess
import sys
import unittest

from tests import _env
from tests.test_native_window import UNIT, build_unit, dotnet


@unittest.skipUnless(dotnet(), 'needs Windows and the .NET 10 SDK')
class HandsWindow(unittest.TestCase):
    def run_parts(self, parts):
        d = _env.work_dir('native-hands-' + parts.split(',')[0])
        env = dict(os.environ, ELLIS_DATA_DIR=os.path.join(d, 'data'), DOTNET_CLI_TELEMETRY_OPTOUT='1', DOTNET_NOLOGO='1')
        os.makedirs(env['ELLIS_DATA_DIR'])
        dll = build_unit(self, env)
        p = subprocess.run([dotnet(), dll, sys.executable, os.path.join(UNIT, 'more_engine.py'), d, 'hands', parts],
                           capture_output=True, text=True, encoding='utf-8', errors='replace', env=env, timeout=300)
        bad = [x for x in p.stdout.splitlines() if x.startswith('FAIL')]
        self.assertEqual(bad, [], p.stdout + p.stderr[-3000:])
        self.assertIn('ALL PASSED', p.stdout, p.stdout + p.stderr[-3000:])

    def test_the_tab_key_goes_through_every_page_and_back(self):
        self.run_parts('walk,marked,names,small')

    def test_keys_and_where_the_keyboard_stays(self):
        self.run_parts('keys,sorting,kept,dialogs')

    def test_small_windows_movement_and_many_switches(self):
        self.run_parts('room,moving,long')


if __name__ == '__main__':
    unittest.main()
