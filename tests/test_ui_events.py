# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Riza Karlsen
"""The events the app sends to its page each reach a handler of their own. Until 2026-12-12 the download progress of
an Ellis update and the progress of app updates (winget) shared the name "update_progress": the page's switch had
two cases with that name, the second could never run, and "Downloading... 40%" was never shown."""
import os
import re
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


def read(name):
    with open(os.path.join(ROOT, name), encoding='utf-8') as f:
        return f.read()


def handle_event_cases():
    js = read('ui/app.js')
    body = js[js.index('function handleEvent(ev) {'):]
    body = body[:body.index('\n}\n')]
    return re.findall(r"^    case '([a-z_]+)':", body, re.M)


class UiEvents(unittest.TestCase):
    def test_no_event_name_is_handled_twice(self):
        cases = handle_event_cases()
        self.assertGreater(len(cases), 15)
        twice = sorted({c for c in cases if cases.count(c) > 1})
        self.assertEqual(twice, [], 'only the first case with a name ever runs')

    def test_every_event_the_app_sends_has_a_case(self):
        cases = set(handle_event_cases())
        sent = set()
        for name in ('app.py', 'tools.py', 'protect.py'):
            sent.update(re.findall(r"\bemit\('([a-z_]+)'", read(name)))
        self.assertGreater(len(sent), 15)
        m = re.search(r"/\^scan_\(([a-z|]+)\)\$/\.test\(ev\.type\)", read('ui/app.js'))     # svRoute: the scan view
        cases.update('scan_' + part for part in m.group(1).split('|'))
        self.assertEqual(sorted(sent - cases), [])

    def test_the_two_kinds_of_update_progress_have_different_names(self):
        self.assertIn("self.emit('ellis_update_progress', done=done, total=total)", read('app.py'))
        self.assertNotIn("emit('update_progress', done=", read('app.py'))
        self.assertEqual(len(re.findall(r"emit\('update_progress', id=", read('tools.py'))), 2)


if __name__ == '__main__':
    unittest.main()
