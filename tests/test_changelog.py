# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Riza Karlsen
"""The changelog keeps a section for the version this code is. On 2026-12-11 an edit renamed "## 1.3.0" to
"## Unreleased", so 1.3.0's notes read as if they were not released yet."""
import os
import re
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


def read(name):
    with open(os.path.join(ROOT, name), encoding='utf-8') as f:
        return f.read()


class Changelog(unittest.TestCase):
    def test_current_version_has_its_own_section(self):
        version = re.search(r"^VERSION = '([\d.]+)'", read('app.py'), re.M).group(1)
        headings = re.findall(r'^## (.+?)\s*$', read('CHANGELOG.md'), re.M)
        self.assertIn(version, headings)

    def test_unreleased_comes_first_and_only_once(self):
        headings = re.findall(r'^## (.+?)\s*$', read('CHANGELOG.md'), re.M)
        self.assertLessEqual(headings.count('Unreleased'), 1)
        if 'Unreleased' in headings:
            self.assertEqual(headings[0], 'Unreleased')

    def test_versions_newest_first(self):
        vs = [tuple(map(int, h.split('.'))) for h in re.findall(r'^## (\d+\.\d+\.\d+)\s*$', read('CHANGELOG.md'), re.M)]
        self.assertEqual(vs, sorted(vs, reverse=True))


if __name__ == '__main__':
    unittest.main()
