# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Riza Karlsen
"""The Python side of the native (WPF) Ellis, in native/engine. The window itself is C#; its Setup and uninstaller are
tested end to end, in a sandbox, by native/tests/setup-e2e.ps1."""
import json
import os
import re
import subprocess
import sys
import tempfile
import unittest

from tests import _env

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
NATIVE = os.path.join(ROOT, 'native')


def read(*parts):
    with open(os.path.join(ROOT, *parts), encoding='utf-8') as f:
        return f.read()


def uninstall_host(*args):
    env = dict(os.environ, PYTHONPATH=ROOT, PYTHONDONTWRITEBYTECODE='1')
    p = subprocess.run([sys.executable, os.path.join(NATIVE, 'engine', 'uninstall_host.py'), *args], capture_output=True,
                       text=True, env=env, cwd=ROOT, timeout=120)
    return p.returncode, p.stdout


class UninstallHost(unittest.TestCase):
    """uninstall_host.py answers the native uninstaller in one JSON line, and never raises."""

    def test_wrong_use_is_refused(self):
        rc, out = uninstall_host('delete-everything', 'x')
        self.assertEqual(rc, 2)
        self.assertIn('usage', json.loads(out.strip().splitlines()[-1])['error'])

    def test_release_with_nothing_stopped_does_nothing(self):
        with tempfile.TemporaryDirectory() as d:
            rc, out = uninstall_host('release', d)
        self.assertEqual(rc, 0)
        self.assertEqual(json.loads(out.strip().splitlines()[-1]), {'freed': 0, 'stuck': [], 'unread': ''})

    def test_release_skips_paths_that_are_gone(self):
        with tempfile.TemporaryDirectory() as d:
            with open(os.path.join(d, 'gatekeeper.json'), 'w', encoding='utf-8') as f:
                json.dump({'locks': {'a': {'path': os.path.join(d, 'no-such-file.exe')}, 'b': 'not a dict'}}, f)
            rc, out = uninstall_host('release', d)
        self.assertEqual(rc, 0)
        self.assertEqual(json.loads(out.strip().splitlines()[-1]), {'freed': 0, 'stuck': [], 'unread': ''})

    def test_info_reports_hardening_as_null_or_a_folder_in_the_data_folder(self):
        with tempfile.TemporaryDirectory() as d:
            rc, out = uninstall_host('info', d)
            h = json.loads(out.strip().splitlines()[-1])['hardening']
            self.assertEqual(rc, 0)
            if h is not None:                        # this PC was hardened: the undo script lives in the data folder
                self.assertEqual(h['folder'], os.path.join(d, 'hardening'))


class EngineHost(unittest.TestCase):
    """Fixes in native/engine/engine_host.py (1.7.0)."""

    def setUp(self):
        self.src = read('native', 'engine', 'engine_host.py')

    def test_updates_install_through_setup_when_run_by_ellis_exe(self):
        # 1.6.0's native preview disabled update_install; since 1.7.0 Ellis.exe is its own Setup, so app.py's
        # update_install (download, SHA-256 check, start Setup) applies as it does to the web version.
        block = self.src.split('if UI_EXE:', 1)[1].split('else:', 1)[0]
        self.assertIn('A.FROZEN = True', block)
        self.assertNotIn('core.update_install =', block)

    def test_explorer_menu_uses_ellis_exe_not_the_engine(self):
        # app.py's sync_explorer_menu uses sys.executable, which in the native build is ellis-engine.exe: the menu
        # showed Python's icon, and turning the menu off at start-up never removed it.
        self.assertIn("f'{UI_EXE},0'", self.src)
        self.assertIn('core.sync_explorer_menu = sync_explorer_menu', self.src)
        self.assertIn('os.path.normcase(UI_EXE) in os.path.normcase(cur)', self.src)

    def test_found_from_the_repository_checkout(self):
        self.assertIn("os.path.join(os.path.dirname(os.path.abspath(__file__)), '..', '..')", self.src)


# The engine's own start with stand-ins for Core and Api: no protection, no single-instance lock, no real settings.
STAND_IN = r"""
import os, runpy, sys, threading, time
from unittest import mock
root, d = sys.argv[1:3]
sys.path.insert(0, root)
import app as A
core = mock.MagicMock(settings={}, scan_cancel=None)
api = mock.MagicMock()
def slow():
    while not os.path.exists(os.path.join(d, 'go')):
        time.sleep(0.02)
    return {'ok': True}
def close():
    for t in threading.enumerate():
        if t.name == 'call-slow':
            t.join(30)
    open(os.path.join(d, 'protection-ended'), 'w').close()
api.slow = slow
core.monitor.close = close
A.Core, A.Api = (lambda **k: core), (lambda c: api)
A.acquire_single_instance = lambda: True
A.bridge_names = lambda: {'slow'}
A.start_checks = A.listen_for_second_instance = lambda c: None
A.install_crash_logging()
sys.argv = ['engine_host.py']
runpy.run_path(os.path.join(root, 'native', 'engine', 'engine_host.py'), run_name='__main__')
"""


@unittest.skipUnless(os.name == 'nt', 'needs Windows')
class WindowGone(unittest.TestCase):
    """Setup ends the window during an update. Since 1.7.0 the engine then wrote a crash report each time, because it
    could not send its last answer."""

    def start(self):
        d = _env.work_dir('window-gone')
        p = subprocess.Popen([sys.executable, '-c', STAND_IN, _env.ROOT, d], stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                             stderr=subprocess.DEVNULL, creationflags=0x08000000,
                             env=dict(os.environ, LOCALAPPDATA=d, ELLIS_DATA_DIR=os.path.join(d, 'Ellis')))
        self.addCleanup(p.wait, 30)
        self.addCleanup(p.kill)
        self.assertEqual(json.loads(p.stdout.readline())['ui'], 'hello')
        return p, d

    def check_a_clean_end(self, p, d):
        code = p.wait(60)
        log = os.path.join(d, 'Ellis', 'crash.log')
        self.assertEqual(read(log) if os.path.exists(log) else '', '')
        self.assertTrue(os.path.exists(os.path.join(d, 'protection-ended')))
        self.assertEqual(code, 0)

    def test_the_engine_ends_without_a_crash_report(self):
        p, d = self.start()
        p.stdout.close()
        p.stdin.close()
        self.check_a_clean_end(p, d)

    def test_an_answer_that_was_on_its_way_is_not_a_crash(self):
        p, d = self.start()
        p.stdin.write(b'{"id": 1, "m": "slow", "a": []}\n')
        p.stdin.flush()
        p.stdout.close()
        open(os.path.join(d, 'go'), 'w').close()
        p.stdin.close()
        self.check_a_clean_end(p, d)

    def test_only_a_window_that_is_gone_is_passed_over(self):
        code = ("import sys, os\nsys.path[:0] = [os.path.join(sys.argv[1], 'native', 'engine'), sys.argv[1]]\n"
                "from unittest import mock\nimport engine_host as H\n"
                "def out(n): H._stdout = mock.Mock(); H._stdout.flush.side_effect = OSError(n, 'x')\n"
                "out(28)\n"
                "try: H.send({}); print('hidden', file=sys.stderr)\n"
                "except OSError as e: print('raised', e.errno, file=sys.stderr)\n"
                "out(32); print(H.send({}), H.NativeWindow().create_file_dialog(10), file=sys.stderr)\n")
        r = subprocess.run([sys.executable, '-c', code, _env.ROOT], capture_output=True, text=True, timeout=60,
                           env=dict(os.environ, ELLIS_DATA_DIR=_env.work_dir('window-gone')), creationflags=0x08000000)
        self.assertEqual(r.stderr.split('\n')[-3:], ['raised 28', 'False None', ''])


class SetupMatchesThePythonSetup(unittest.TestCase):
    """The native Setup is a port of installer/setup.py and uninstall.py: the names other programs and earlier versions
    depend on must stay the same."""

    def setUp(self):
        self.inst = read('native', 'EllisNative', 'Setup', 'Inst.cs')
        import installer.pcommon as C                   # noqa: E402  (the reference)
        self.C = C

    def test_registry_names_and_files_match(self):
        C = self.C
        for value in (C.UNINSTALL_KEY, C.RUN_KEY, C.OLD_UNINSTALL_KEY.rsplit('\\', 1)[0]):
            self.assertIn(value, self.inst)               # C# verbatim strings: the same characters
        for name in (C.RUN_VALUE, C.OLD_RUN_VALUE, C.LNK_NAME, C.TRIP_NAME, C.MANIFEST, C.STAGING, C.OLD_FILES, C.EXE_NAME):
            self.assertIn(f'"{name}"', self.inst, name)

    def test_manifest_header_is_one_the_python_uninstaller_reads(self):
        self.assertIn('"# Ellis ").Append(Version)', self.inst)
        self.assertTrue(re.match(r'# Ellis ([\d.]+)', '# Ellis 1.7.0 - files written by Setup.'))

    def test_update_command_line_is_the_one_app_py_starts(self):
        main = read('native', 'EllisNative', 'Setup', 'SetupMain.cs')
        app = read('app.py')
        self.assertIn("U.launch(path, info['sha256'], ['--update', '--launch'] if silent else [])", app)
        for flag in ('--update', '--launch', '--silent', '--accept-terms', '--dir', '--no-register'):
            self.assertIn(f'"{flag}"', main, flag)
        # the updater only accepts this name, and the native exe becomes Setup under it
        self.assertIn("f'Ellis-Setup-{v}.exe'", read('updater.py'))
        self.assertIn('name.StartsWith("Ellis-Setup"', main)


class Rules(unittest.TestCase):
    """Setup's copy of the rules is generated from agreement.py; the C# side checks its digest the same way."""

    def test_digest_is_sha256_of_the_numbered_text(self):
        import hashlib
        import agreement as A
        self.assertEqual(A.digest(), hashlib.sha256(A.text().encode('utf-8')).hexdigest())
        cs = read('native', 'EllisNative', 'Setup', 'Rules.cs')
        self.assertIn('string.Join("\\n", List.Select((r, i) => $"{i + 1}. {r}"))', cs)
        self.assertIn('|terms version {TermsVersion}|', cs)


if __name__ == '__main__':
    unittest.main()
