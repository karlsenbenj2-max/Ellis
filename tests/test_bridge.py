# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Riza Karlsen
"""What the app's page may call. pywebview looks a called name up on the Api object, following dots and with no
check for a leading underscore, so "_c.settings.get" reached the app's core and returned a saved API key in plain
text. Only Api's public methods (and pywebview's own five messages) may get through. The keys here are made up."""
import json
import threading
import time
import unittest
from unittest import mock

from tests import _env  # noqa: F401
import protect as P
import app as A

try:
    import webview.util as WU
except Exception:                                   # pywebview is only needed for the last test
    WU = None

FAKE = 'TEST-not-a-real-key-1234567890'


def core_with_keys():
    c = object.__new__(A.Core)
    c.lock = threading.RLock()
    c.settings = dict(P.DEFAULTS, vt_key=FAKE, mb_key=FAKE + '-mb')
    return c


class Bridge(unittest.TestCase):
    def test_only_public_api_methods_are_callable_names(self):
        names = A.bridge_names()
        self.assertIn('get_state', names)
        self.assertIn('set_setting', names)
        self.assertFalse([n for n in names if n.startswith('_') or '.' in n])

    def test_private_and_dotted_names_are_refused_and_logged(self):
        passed, logged = [], []
        guarded = A.guard_bridge(lambda *a: passed.append(a[1]))
        with mock.patch.object(P, 'log_event', lambda lvl, text: logged.append(text)):
            for name in ('_c.settings.get', '_c.settings.copy', '_guard', 'get_state.__self__._c.settings.copy',
                         '__init__', '__class__', 'get_state.__func__', '', None, 5, ['get_state']):
                guarded(None, name, [], 'x')
        self.assertEqual(passed, [])
        self.assertEqual(len(logged), 11)
        self.assertFalse(any(FAKE in t for t in logged))
        for name in ('get_state', 'set_setting', 'pywebviewMoveWindow', 'pywebviewEventHandler',
                     'pywebviewAsyncCallback', 'pywebviewStateUpdate', 'pywebviewStateDelete'):
            guarded(None, name, [], 'x')
        self.assertEqual(len(passed), 7)

    @unittest.skipIf(WU is None, 'pywebview is not installed')
    def test_the_page_cannot_read_a_key_through_pywebview(self):
        got = []

        class Window:
            _functions = {}
            _js_api = A.Api(core_with_keys())

            def evaluate_js(self, script, *a, **k):
                got.append(script)

        def ask(call, name, params):
            got.clear()
            call(Window(), name, params, 'v1')
            for _ in range(60):
                if got:
                    break
                time.sleep(0.01)
            return ' '.join(got)
        # as pywebview ships, the private route answers with the key: this is the hole
        self.assertIn(FAKE, ask(WU.js_bridge_call, '_c.settings.get', ['vt_key']))
        guarded = A.guard_bridge(WU.js_bridge_call)
        with mock.patch.object(P, 'log_event', lambda *a: None):
            for name, params in (('_c.settings.get', ['vt_key']), ('_c.settings.copy', []),
                                 ('_c.settings.get', ['mb_key']), ('get_state.__self__._c.settings.copy', [])):
                self.assertEqual(ask(guarded, name, params), '', name)
        # a public method still answers, and its answer has no key in it
        with mock.patch.object(A.Core, 'get_state', lambda self: {'settings': self.public_settings()}):
            out = ask(guarded, 'get_state', [])
        self.assertIn('has_vt_key', out)
        self.assertNotIn(FAKE, out)

    def test_the_window_lock_installs_the_guard(self):
        with open(A.__file__, encoding='utf-8') as f:
            src = f.read()
        self.assertIn('EC.js_bridge_call = guard_bridge(EC.js_bridge_call)', src)


if __name__ == '__main__':
    unittest.main()
