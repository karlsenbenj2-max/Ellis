# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Riza Karlsen
"""More of the native window (native/tests/unit/MoreWindow.cs), and the same things in the engine and the web window:
the Settings page, small screens, the end of a Windows session, the tray, unseen alerts, names for screen readers, what
Skip setup says, and the clock of a paused scan."""
import json
import os
import shutil
import subprocess
import sys
import unittest
from unittest import mock

from tests import _env
from tests.test_native_window import UNIT, dotnet

UI = os.path.join(_env.ROOT, 'ui')


def read(*parts):
    with open(os.path.join(_env.ROOT, *parts), encoding='utf-8') as f:
        return f.read()


@unittest.skipUnless(dotnet(), 'needs Windows and the .NET 10 SDK')
class NativeWindowMore(unittest.TestCase):
    def test_more_of_the_window(self):
        d = _env.work_dir('native-more')
        env = dict(os.environ, ELLIS_DATA_DIR=os.path.join(d, 'data'), DOTNET_CLI_TELEMETRY_OPTOUT='1', DOTNET_NOLOGO='1')
        os.makedirs(env['ELLIS_DATA_DIR'])
        b = subprocess.run([dotnet(), 'build', os.path.join(UNIT, 'UnitTests.csproj'), '-c', 'Debug', '--nologo', '-v', 'q'],
                           capture_output=True, text=True, env=env, timeout=600)
        self.assertEqual(b.returncode, 0, b.stdout[-4000:] + b.stderr[-2000:])
        dll = os.path.join(UNIT, 'bin', 'Debug', 'net10.0-windows', 'UnitTests.dll')
        p = subprocess.run([dotnet(), dll, sys.executable, os.path.join(UNIT, 'more_engine.py'), d, 'more'],
                           capture_output=True, text=True, encoding='utf-8', errors='replace', env=env, timeout=300)
        bad = [x for x in p.stdout.splitlines() if x.startswith('FAIL')]
        self.assertEqual(bad, [], p.stdout + p.stderr[-3000:])
        self.assertIn('ALL PASSED', p.stdout, p.stdout + p.stderr[-3000:])


@unittest.skipUnless(os.name == 'nt', 'the app itself is Windows-only')
class RulesFirst(unittest.TestCase):
    """"Until you confirm, Ellis does nothing": the tray icon is there before that, with Resume protection in its menu."""

    def core(self, agreed):
        import app
        c = mock.MagicMock()
        c.settings = {'realtime': False}
        c.rules_agreed.return_value = agreed
        c.realtime_on.return_value = agreed
        return app, c

    def test_no_watch_before_the_rules_are_agreed(self):
        app, c = self.core(False)
        r = app.Core.set_realtime(c, True)
        self.assertIs(r['ok'], False)
        self.assertIn('agree', r['error'])
        c.start_monitor.assert_not_called()
        c._save_settings.assert_not_called()
        self.assertIs(c.settings['realtime'], False)

    def test_it_can_always_be_switched_off(self):
        app, c = self.core(False)
        c.settings['realtime'] = True
        self.assertTrue(app.Core.set_realtime(c, False)['ok'])
        c.stop_monitor.assert_called_once()
        self.assertIs(c.settings['realtime'], False)

    def test_afterwards_it_starts(self):
        app, c = self.core(True)
        self.assertEqual(app.Core.set_realtime(c, True), {'ok': True, 'on': True})
        c.start_monitor.assert_called_once()

    def test_the_web_windows_tray_shows_the_rules_instead(self):
        app, c = self.core(False)
        c.set_realtime.side_effect = lambda on: app.Core.set_realtime(c, on)
        tray = mock.MagicMock()
        with mock.patch.dict(sys.modules, {'pystray': tray}), mock.patch.object(app, 'draw_mark'), \
                mock.patch.object(app.threading, 'Thread'):
            app.Core.start_tray(c)
        toggle = next(x.args[1] for x in tray.MenuItem.call_args_list if callable(x.args[0]))
        toggle(None, None)
        c.start_monitor.assert_not_called()
        c.show_window.assert_called_once()


class SkipSetup(unittest.TestCase):
    def test_the_web_pages_do_not_say_that_nothing_is_saved(self):
        html = read('ui', 'index.html')
        self.assertFalse('None of these choices is saved until' in html)
        first = html[html.index('Welcome to Ellis'):]
        self.assertIn('Skip setup', first[:first.index('</p>')])

    @unittest.skipUnless(shutil.which('node'), 'node is not installed')
    def test_the_web_notice_says_what_was_switched_on(self):
        js = read('ui', 'app.js')
        self.assertTrue('function wSkippedText(' in js, 'ui/app.js says what Skip setup did')
        fn = js[js.index('function listWords('):]
        fn = fn[:fn.index('\n}\n') + 3]
        sk = js[js.index('function wSkippedText('):]
        sk = sk[:sk.index('\n}\n') + 3]
        out = subprocess.run(['node', '-e', fn + sk + 'console.log(JSON.stringify([wSkippedText(true, true, false, true), '
                              'wSkippedText(false, false, false, true), wSkippedText(true, true, true, false), '
                              'wSkippedText(false, false, true, true), wSkippedText(true, false, true, true)]))'],
                             capture_output=True, text=True, timeout=30)
        self.assertEqual(out.returncode, 0, out.stderr)
        on, off, failed, alone, three = json.loads(out.stdout)
        self.assertIn('real-time protection and start with Windows', on)
        self.assertIn('Real-time protection is off', off)
        self.assertNotIn('witched on', failed)
        self.assertNotIn('witched on', alone)          # the tripwire runs only with real-time protection
        self.assertIn('tripwire is not running', alone)
        self.assertIn('Switched on: real-time protection and the ransomware tripwire.', three)


@unittest.skipUnless(shutil.which('node'), 'node is not installed')
class WebScanClock(unittest.TestCase):
    def test_the_clock_stands_still_while_paused(self):
        script = r'''
const vm = require('vm'), fs = require('fs');
let now = 1000000;
class D extends Date { static now() { return now; } }
const doc = { hidden: false, addEventListener() {}, createElement() { return {}; } };
const win = { matchMedia: () => ({ matches: false, addEventListener() {} }), addEventListener() {} };
vm.runInNewContext(fs.readFileSync(process.argv[1], 'utf8'), { window: win, document: doc, Date: D, console,
  setTimeout: () => 0, clearTimeout() {}, requestAnimationFrame: () => 0, cancelAnimationFrame() {} });
const V = win.ScanView, out = [], go = (s) => { now += s * 1000; }, say = () => out.push(V.getState().seconds);
V.onEvent({ type: 'scan_start', label: 'Threat scan' });
go(120); V.onEvent({ type: 'scan_paused', paused: true });
go(600); V.onEvent({ type: 'scan_paused', paused: true });
go(1200); say();                                               // 120
V.onEvent({ type: 'scan_paused', paused: false }); go(30); V.onEvent({ type: 'scan_paused', paused: false });
go(150); say();                                                // 300
V.onEvent({ type: 'scan_paused', paused: true }); go(500);
V.onEvent({ type: 'scan_done', files: 3, stopped: true }); say();     // 300
V.onEvent({ type: 'scan_start', label: 'Threat scan' }); go(5); say();   // 5
console.log(JSON.stringify(out));
'''
        d = _env.work_dir('scan-clock')
        path = os.path.join(d, 'clock.js')
        with open(path, 'w', encoding='utf-8') as f:
            f.write(script.replace('process.argv[1]', 'process.argv[2]'))
        r = subprocess.run(['node', path, os.path.join(UI, 'scanview.js')], capture_output=True, text=True, timeout=30)
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertEqual(json.loads(r.stdout), [120, 300, 300, 5])


if __name__ == '__main__':
    unittest.main()
