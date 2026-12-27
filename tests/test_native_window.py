# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Riza Karlsen
"""The native window's own code, tested with a stand-in engine (native/tests/unit). Needs the .NET 10 SDK; without it
(Linux, macOS, or a PC that only has Python) these are skipped. GitHub's Windows build machine has it."""
import hashlib
import importlib.util
import json
import os
import shutil
import subprocess
import sys
import time
import unittest
import zipfile

from tests import _env
import updater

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


    def test_a_window_that_is_not_drawn_any_more_is_noticed(self):
        """dwm.exe crashed on a real PC and the window of 1.8.4 stayed white: WPF stops drawing for good and says nothing."""
        d = _env.work_dir('native-drawing')
        env = dict(os.environ, ELLIS_DATA_DIR=os.path.join(d, 'data'), DOTNET_CLI_TELEMETRY_OPTOUT='1', DOTNET_NOLOGO='1')
        os.makedirs(env['ELLIS_DATA_DIR'])
        p = subprocess.run([dotnet(), build_unit(self, env), sys.executable, os.path.join(UNIT, 'fake_engine.py'), d, 'drawing'],
                           capture_output=True, text=True, encoding='utf-8', errors='replace', env=env, timeout=120)
        self.assertNotIn('FAIL ', p.stdout, p.stdout + p.stderr[-3000:])
        self.assertIn('ALL PASSED', p.stdout, p.stdout + p.stderr[-3000:])
        if 'SKIP' in p.stdout:
            self.skipTest('dwm.exe is not asked here, so drawing could not be ended')


class NativeSource(unittest.TestCase):
    def test_only_a_unit_test_build_may_leave_out_the_engine(self):
        with open(os.path.join(NATIVE, 'Ellis.csproj'), encoding='utf-8') as f:
            proj = f.read()
        self.assertIn('''<ItemGroup Condition="'$(Configuration)' != 'UnitTest'">
    <!-- PrivateAssets: otherwise the unit tests, which use this project, would build the package too, and it isn't there -->
    <ProjectReference Include="..\\EllisPack\\EllisPack.csproj" PrivateAssets="all" />
    <EmbeddedResource Include="Resources\\engine-info.json"''', proj)

    def test_the_packed_engine_is_not_in_the_window_s_own_library(self):
        """.NET keeps a loaded library in memory as a whole: 30 MB for something that is needed once after an update."""
        with open(os.path.join(NATIVE, 'Ellis.csproj'), encoding='utf-8') as f:
            self.assertNotIn('engine.zip', f.read())
        with open(os.path.join(NATIVE, '..', 'EllisPack', 'EllisPack.csproj'), encoding='utf-8') as f:
            self.assertIn('LogicalName="engine.zip"', f.read())
        with open(os.path.join(NATIVE, 'Engine', 'EngineClient.cs'), encoding='utf-8') as f:
            src = f.read()
        self.assertLess(src.index('Whole(info, dir)) return dir;'), src.index('using var s = open();'))

    def test_the_program_is_not_compressed(self):
        """.NET unpacks the libraries of a compressed program into memory and keeps them there, about 70 MB."""
        with open(os.path.join(NATIVE, 'Ellis.csproj'), encoding='utf-8') as f:
            self.assertIn('<EnableCompressionInSingleFile>false<', f.read())
        # ... and the updater of every version since 1.7.0 takes a setup of this size (about 180 MB)
        self.assertGreaterEqual(updater.MAX_SETUP, 300 * 2**20)

    def test_the_limit_for_new_objects_reaches_dotnet(self):
        """.NET ignores a setting that it does not know without a word. The test program has the same one, and looks
        whether .NET keeps to it (SmallReserve in native/tests/unit/Program.cs)."""
        for p in (os.path.join(NATIVE, 'Ellis.csproj'), os.path.join(UNIT, 'UnitTests.csproj')):
            with open(p, encoding='utf-8') as f:
                self.assertIn('<RuntimeHostConfigurationOption Include="System.GC.Gen0MaxBudget" Value="0x400000" />', f.read())

    def test_what_is_in_the_packed_engine(self):
        spec = importlib.util.spec_from_file_location('pack_info', os.path.join(_env.ROOT, 'native', 'engine', 'pack_info.py'))
        m = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(m)
        path = os.path.join(_env.work_dir('packinfo'), 'e.zip')
        with zipfile.ZipFile(path, 'w', zipfile.ZIP_DEFLATED) as z:
            z.writestr('app/', '')
            for n, t in (('ellis-engine.exe', b'12345'), ('app/engine.py', b'x = 1'), ('app/yara_rules/a.yar', b'rule'), ('app/m.json', b'{}'), ('Lib/os.py', b'')):
                z.writestr(n, t)
        with open(path, 'rb') as f:
            whole = hashlib.sha256(f.read()).hexdigest()
        self.assertEqual(m.info(path), {
            'sha256': whole,
            'files': {'ellis-engine.exe': 5, 'app/engine.py': 5, 'app/yara_rules/a.yar': 4, 'app/m.json': 2, 'Lib/os.py': 0},
            'own': {'engine.py': hashlib.sha256(b'x = 1').hexdigest(), 'yara_rules/a.yar': hashlib.sha256(b'rule').hexdigest()}})
        made = [os.path.join(NATIVE, 'Resources', n) for n in ('engine.zip', 'engine-info.json')]
        if all(map(os.path.exists, made)):              # on a PC that has built the engine: the two belong together
            with open(made[1], encoding='utf-8') as f:
                self.assertEqual(json.load(f), m.info(made[0]))

    def test_windows_dlls_are_only_loaded_from_system32(self):
        with open(os.path.join(NATIVE, 'GlobalUsings.cs'), encoding='utf-8') as f:
            self.assertIn('DllImportSearchPath.System32)]', f.read())


if __name__ == '__main__':
    unittest.main()
