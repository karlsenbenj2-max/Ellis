# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Riza Karlsen
"""The version number is written by hand in about twenty places. The release build only compares the tag with
app.py, so a place that was missed (the uninstaller's preview page still said 1.1.0 in 1.3.0) went unnoticed.
Every place must say what app.py says. When you add a place, add it here."""
import os
import re
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
V = r'(\d+\.\d+\.\d+)'
SETUP_EXE = rf'Ellis-Setup-{V}\.exe'
RESOURCE = [rf"u'ProductVersion', u'{V}'", rf"u'FileVersion', u'{V}\.0'"]
PLACES = {
    'ellis_scan.py': [rf"^VERSION = '{V}'"],
    'installer/pcommon.py': [rf"^VERSION = '{V}'"],
    'installer/setup.py': [SETUP_EXE],
    'installer/wizard/setup.html': [rf'data-v="version">{V}<'],
    'installer/wizard/uninstall.html': [rf'data-v="version">{V}<'],
    'installer/wizard/setup.js': [rf"info: async \(\) => \(\{{ version: '{V}'"],
    'installer/wizard/uninstall.js': [rf"info: async \(\) => \(\{{ version: '{V}'"],
    'assets/version-app.txt': RESOURCE,
    'assets/version-setup.txt': RESOURCE + [SETUP_EXE],
    'assets/version-uninstall.txt': RESOURCE,
    'build.ps1': [rf"^\$Version = '{V}'", SETUP_EXE],
    'LICENSES.txt': [rf'\AEllis {V} - licences and notices'],
    'ui/index.html': [rf'id="side-ver">{V}<'],
    'ui/app.js': [rf"st\.version \|\| '{V}'", rf"\bversion: '{V}', (?:settings|first_run|python):", rf"ok: true, current: '{V}'",
                  rf"'Ellis {V} started'", rf"licenses_text: 'Ellis {V}\\n"],
    '.github/ISSUE_TEMPLATE/bug.yml': [rf'placeholder: "Ellis {V},'],
    '.github/ISSUE_TEMPLATE/wrong-detection.yml': [rf'placeholder: "{V}"'],
}


def read(name):
    with open(os.path.join(ROOT, name), encoding='utf-8') as f:
        return f.read()


class Version(unittest.TestCase):
    def setUp(self):
        self.version = re.search(rf"^VERSION = '{V}'", read('app.py'), re.M).group(1)

    def test_every_place_says_the_version_in_app_py(self):
        wrong = []
        for name, patterns in PLACES.items():
            text = read(name)
            for rx in patterns:
                found = re.findall(rx, text, re.M)
                if not found:
                    wrong.append(f'{name}: nothing matches {rx}')
                wrong += [f'{name}: says {v}' for v in sorted(set(found)) if v != self.version]
        self.assertEqual(wrong, [], f'app.py says {self.version}')

    def test_version_resources_have_the_number_as_a_tuple_too(self):
        want = '({}, {}, {}, 0)'.format(*self.version.split('.'))
        for name in ('assets/version-app.txt', 'assets/version-setup.txt', 'assets/version-uninstall.txt'):
            text = read(name)
            for key in ('filevers', 'prodvers'):
                self.assertIn(f'{key}={want}', text, name)


if __name__ == '__main__':
    unittest.main()
