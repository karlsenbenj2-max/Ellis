# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Riza Karlsen
"""Giving memory back after a file: also after the later checks, and while another thread still imports Aegis."""
import os
import sys
import tempfile
import types
import unittest
from unittest import mock

from tests import _env
import aegis
import engine as E


class LetGo(unittest.TestCase):
    def check_one(self):
        with tempfile.TemporaryDirectory() as d:
            p = os.path.join(d, 'note.txt')
            with open(p, 'wb') as f:
                f.write(b'plain words in a text file\n' * 400)
            return E.analyze_file(p)

    def test_nothing_stays_after_a_later_step_of_the_same_file(self):
        with mock.patch.object(E, 'stream_checks', lambda r, path, ctx: E.entropy(bytes(range(256)) * 64)):
            self.check_one()
        self.assertFalse(aegis._counted.__dict__)

    def test_a_module_that_is_only_half_imported_stops_nothing(self):
        # Python lists a module before it has run it: a first import on another thread looks like this
        with mock.patch.dict(sys.modules, {'aegis': types.ModuleType('aegis')}):
            r = self.check_one()
        self.assertFalse(r['error'])


if __name__ == '__main__':
    unittest.main()
