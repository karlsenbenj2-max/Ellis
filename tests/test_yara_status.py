# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Riza Karlsen
"""The named-rule (YARA) layer switches itself off quietly when yara-python or the rules file is missing. That is
right when Ellis runs from source, but a built Ellis without it used to pass the self-test like any other."""
import unittest
from unittest import mock

from tests import _env  # noqa: F401
import selftest
import yararules as Y


class YaraStatus(unittest.TestCase):
    def test_status_is_empty_when_the_rules_are_loaded(self):
        if not Y.available():
            self.skipTest('yara-python is not installed here')
        self.assertEqual(Y.status(), '')
        self.assertEqual(selftest.rules_check(True), (True, 'PASS  named rules (YARA) are loaded'))

    def test_status_says_why_the_layer_is_off(self):
        with mock.patch.object(Y, '_AVAILABLE', False), mock.patch.object(Y, '_refused', return_value=False):
            self.assertIn('yara-python is not part of this copy', Y.status())
        with mock.patch.object(Y, '_AVAILABLE', True), mock.patch.object(Y, '_bundled_rules', return_value='nowhere.yar'):
            self.assertIn('is missing', Y.status())

    def test_a_built_ellis_without_the_rules_fails_the_self_test(self):
        with mock.patch.object(Y, '_AVAILABLE', False):
            ok, line = selftest.rules_check(True)
            self.assertFalse(ok)
            self.assertTrue(line.startswith('FAIL  named rules (YARA) are not in use: '), line)
            ok, line = selftest.rules_check(False)              # from source it is optional: said, not failed
            self.assertTrue(ok)
            self.assertTrue(line.startswith('NOTE  '), line)


if __name__ == '__main__':
    unittest.main()
