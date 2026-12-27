# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Riza Karlsen
"""The native window's own code, tested with a stand-in engine (native/tests/unit). Needs the .NET 10 SDK; without it
(Linux, macOS, or a PC that only has Python) these are skipped. GitHub's Windows build machine has it."""
import os
import shutil
import subprocess
import sys
import time
import unittest

from tests import _env

UNIT = os.path.join(_env.ROOT, 'native', 'tests', 'unit')
NATIVE = os.path.join(_env.ROOT, 'native', 'EllisNative')


def dotnet():
    """A dotnet that has the .NET 10 SDK (the one on PATH may only have the runtime, or an older SDK), or None."""
    if os.name != 'nt':
        return None
    for p in (shutil.which('dotnet'), os.path.join(os.environ.get('USERPROFILE', ''), '.dotnet', 'dotnet.exe')):
        if p and os.path.isfile(p):
            sdks = subprocess.run([p, '--list-sdks'], capture_output=True, text=True, timeout=60).stdout
            if any(x.startswith('10.0.') for x in sdks.splitlines()):
                return p
    return None


def build_unit(test, env):
    """Builds the program with these tests and returns its path. One build at a time: when the test files run in several processes at
    once, two builds in the same folder got in each other's way."""
    import msvcrt
    os.makedirs(os.path.join(UNIT, 'obj'), exist_ok=True)
    with open(os.path.join(UNIT, 'obj', 'one-build.lock'), 'a+b') as f:
        end = time.monotonic() + 600
        while True:
            try:
                f.seek(0)
                msvcrt.locking(f.fileno(), msvcrt.LK_NBLCK, 1)      # (Windows lets go of it when the process ends)
                break
            except OSError:
                if time.monotonic() > end:
                    raise
                time.sleep(0.2)
        try:
            b = subprocess.run([dotnet(), 'build', os.path.join(UNIT, 'UnitTests.csproj'), '-c', 'Debug', '--nologo', '-v', 'q'],
                               capture_output=True, text=True, env=env, timeout=600)
        finally:
            f.seek(0)
            msvcrt.locking(f.fileno(), msvcrt.LK_UNLCK, 1)
    test.assertEqual(b.returncode, 0, b.stdout[-4000:] + b.stderr[-2000:])
    return os.path.join(UNIT, 'bin', 'Debug', 'net10.0-windows', 'UnitTests.dll')


@unittest.skipUnless(dotnet(), 'needs Windows and the .NET 10 SDK')
class NativeWindow(unittest.TestCase):
    def test_the_window(self):
        d = _env.work_dir('native-window')
        env = dict(os.environ, ELLIS_DATA_DIR=os.path.join(d, 'data'), DOTNET_CLI_TELEMETRY_OPTOUT='1', DOTNET_NOLOGO='1')
        os.makedirs(env['ELLIS_DATA_DIR'])
        dll = build_unit(self, env)
        p = subprocess.run([dotnet(), dll, sys.executable, os.path.join(UNIT, 'fake_engine.py'), d],
                           capture_output=True, text=True, encoding='utf-8', errors='replace', env=env, timeout=300)
        bad = [x for x in p.stdout.splitlines() if x.startswith('FAIL')]
        self.assertEqual(bad, [], p.stdout + p.stderr[-3000:])
        self.assertIn('ALL PASSED', p.stdout, p.stdout + p.stderr[-3000:])


class NativeSource(unittest.TestCase):
    def test_only_a_unit_test_build_may_leave_out_the_engine(self):
        with open(os.path.join(NATIVE, 'Ellis.csproj'), encoding='utf-8') as f:
            proj = f.read()
        self.assertIn('''<ItemGroup Condition="'$(Configuration)' != 'UnitTest'">
    <EmbeddedResource Include="Resources\\engine.zip"''', proj)

    def test_windows_dlls_are_only_loaded_from_system32(self):
        with open(os.path.join(NATIVE, 'GlobalUsings.cs'), encoding='utf-8') as f:
            self.assertIn('DllImportSearchPath.System32)]', f.read())


if __name__ == '__main__':
    unittest.main()
