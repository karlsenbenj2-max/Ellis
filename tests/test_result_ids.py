# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Riza Karlsen
"""The window starts a new engine when the old one ends by itself, and still shows what the old one found. A line from
before must never stand for another file in the new engine."""
import unittest

from tests import _env                      # noqa: F401  (a data folder of its own)
import app as A


class ResultIds(unittest.TestCase):
    def test_an_old_line_names_nothing_in_a_new_engine(self):
        old, new = A.Core(smoke=True), A.Core(smoke=True)
        was = [old.register('result', {'path': f'C:\\old\\{i}.exe'}, 'r') for i in range(3)]
        now = [new.register('result', {'path': f'C:\\new\\{i}.exe'}, 'r') for i in range(3)]
        self.assertFalse(set(was) & set(now))
        self.assertIsNone(new.get_item(was[0]))
        said = new.quarantine([was[0]])
        self.assertEqual([x['info'] for x in (said['results'] if isinstance(said, dict) else said)], ['unknown item'])


if __name__ == '__main__':
    unittest.main()
