# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Riza Karlsen
"""Home > Recent activity shows a short time for each event. Until 2026-12-13 it cut fmtTime() to 5 characters,
which is right for today ("03:20") but gave "12 De" for an event on another day ("12 Dec 03:20")."""
import json
import os
import re
import shutil
import subprocess
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


def app_js():
    with open(os.path.join(ROOT, 'ui', 'app.js'), encoding='utf-8') as f:
        return f.read()


def short_time_line():
    """The line in the activity list that turns fmtTime's text into the short label."""
    m = re.search(r"^\s*const when = fmtTime\(e\.time\), short = (.+);$", app_js(), re.M)
    return m and m.group(1)


class RecentActivityTime(unittest.TestCase):
    def test_not_cut_to_five_characters(self):
        self.assertNotIn('fmtTime(e.time).slice(0, 5)', app_js())
        self.assertIsNotNone(short_time_line(), 'the activity list should build its label from fmtTime(e.time)')

    @unittest.skipUnless(shutil.which('node'), 'node is not installed')
    def test_labels(self):
        expr = short_time_line()
        cases = {'03:20:11': '03:20', '3:05': '3:05', '12 Dec 03:20': '12 Dec', '1 Jan 23:59': '1 Jan'}
        script = 'const out = {}; for (const when of %s) out[when] = (%s); console.log(JSON.stringify(out));' % (
            json.dumps(list(cases)), expr)
        got = json.loads(subprocess.run(['node', '-e', script], capture_output=True, text=True, check=True).stdout)
        self.assertEqual(got, cases)


if __name__ == '__main__':
    unittest.main()
