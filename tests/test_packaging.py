# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Riza Karlsen
"""Every build that ships the scanner also ships the Aegis model and the licence texts LICENSES.txt points to."""
import os
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


def read(name):
    with open(os.path.join(ROOT, name), encoding='utf-8') as f:
        return f.read()


class Packaging(unittest.TestCase):
    def test_app_bundles_aegis_model(self):
        s = read('build.ps1')
        self.assertIn("'aegis_model.json'", s)
        self.assertIn("'--hidden-import', 'aegis'", s)
        self.assertIn("'--hidden-import', 'updater'", s)
        self.assertIn("'--hidden-import', 'ransom'", s)

    def test_cli_bundles_aegis_model(self):
        s = read('build-scan.sh')
        self.assertIn('aegis_model.json:.', s)
        self.assertIn('--hidden-import aegis', s)
        self.assertIn('--hidden-import updater', s)

    def test_cli_ships_licence_texts(self):
        self.assertIn('cp -r licenses ', read('build-scan.sh'))
        for name in ('Apache-2.0.txt', 'GPL-3.0.txt'):
            self.assertTrue(os.path.isfile(os.path.join(ROOT, 'licenses', name)), name)


if __name__ == '__main__':
    unittest.main()
