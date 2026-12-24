# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Riza Karlsen
"""What the native window lets a screen reader hear, and its confirm sheet on a small screen
(native/tests/unit/SpokenWindow.cs). The word for an unknown risk is the same in the web window."""
import json
import os
import shutil
import subprocess
import sys
import unittest

from tests import _env
from tests.test_native_window import UNIT, dotnet


@unittest.skipUnless(dotnet(), 'needs Windows and the .NET 10 SDK')
class SpokenWindow(unittest.TestCase):
    def test_what_is_read_out_and_small_screens(self):
        d = _env.work_dir('native-spoken')
        env = dict(os.environ, ELLIS_DATA_DIR=os.path.join(d, 'data'), DOTNET_CLI_TELEMETRY_OPTOUT='1', DOTNET_NOLOGO='1')
        os.makedirs(env['ELLIS_DATA_DIR'])
        b = subprocess.run([dotnet(), 'build', os.path.join(UNIT, 'UnitTests.csproj'), '-c', 'Debug', '--nologo', '-v', 'q'],
                           capture_output=True, text=True, env=env, timeout=600)
        self.assertEqual(b.returncode, 0, b.stdout[-4000:] + b.stderr[-2000:])
        dll = os.path.join(UNIT, 'bin', 'Debug', 'net10.0-windows', 'UnitTests.dll')
        p = subprocess.run([dotnet(), dll, sys.executable, os.path.join(UNIT, 'more_engine.py'), d, 'spoken'],
                           capture_output=True, text=True, encoding='utf-8', errors='replace', env=env, timeout=300)
        bad = [x for x in p.stdout.splitlines() if x.startswith('FAIL')]
        self.assertEqual(bad, [], p.stdout + p.stderr[-3000:])
        self.assertIn('ALL PASSED', p.stdout, p.stdout + p.stderr[-3000:])


@unittest.skipUnless(shutil.which('node'), 'node is not installed')
class WebRiskWord(unittest.TestCase):
    def test_an_unknown_risk_is_called_unknown(self):
        with open(os.path.join(_env.ROOT, 'ui', 'app.js'), encoding='utf-8') as f:
            js = f.read()
        part = js[js.index('const LEVEL_RANK ='):]
        part = part[:part.index('\n}\n', part.index('function riskEl(')) + 3]
        out = subprocess.run(['node', '-e', 'const h = (t, a, ...k) => k[k.length - 1];' + part
                              + 'console.log(JSON.stringify([riskEl("unknown"), riskEl("high"), riskEl(""), riskEl("unknown", "Details lost")]))'],
                             capture_output=True, text=True, timeout=30)
        self.assertEqual(out.returncode, 0, out.stderr)
        self.assertEqual(json.loads(out.stdout), ['Unknown', 'High', 'Info', 'Details lost'])


if __name__ == '__main__':
    unittest.main()
