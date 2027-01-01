# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2027 Riza Karlsen
"""From 5.0 on the generations of Ellis are called after gemstones. The number behind the name decides what is newer."""
import os
import re
import unittest

from tests import _env  # noqa: F401
import updater as U

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


class Names(unittest.TestCase):
    def test_what_a_version_is_called(self):
        for v, want in (('5.0.0', 'Topaz 5.0'), ('v5.1.0', 'Topaz 5.1'), ('5.1.2', 'Topaz 5.1.2'), ('6.0.0', 'Sapphire 6.0'), ('7.3.0', 'Diamond 7.3'),
                        ('1.8.14', '1.8.14'), ('8.0.0', '8.0.0'), ('5.0', '5.0'), ('', ''), ('5.0.0-x', '5.0.0-x')):
            self.assertEqual(U.called(v), want)

    def test_every_earlier_ellis_takes_it_for_newer(self):
        for v in ('1.1.0', '1.7.7', '1.8.9', '1.8.14', '1.8.15'):
            self.assertTrue(U.is_newer('5.0.0', v))
            self.assertFalse(U.is_newer(v, '5.0.0'))
        self.assertTrue(U.is_newer('6.0.0', '5.9.0'))

    def test_the_window_uses_the_same_names(self):
        with open(os.path.join(ROOT, 'native', 'EllisNative', 'Setup', 'Inst.cs'), encoding='utf-8') as f:
            line = re.search(r'Names = new\(\) \{(.*?)\};', f.read())[1]
        self.assertEqual({int(a): b for a, b in re.findall(r'\[(\d+)\] = "(\w+)"', line)}, U.NAMES)


if __name__ == '__main__':
    unittest.main()
