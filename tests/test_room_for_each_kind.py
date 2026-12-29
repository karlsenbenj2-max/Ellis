# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Riza Karlsen
"""A harmful script behind thousands of harmless ones of another kind, in every kind of archive: each kind has a limit of its own. And a
script of Windows' own kinds needs none of the words that start something to be rated. Files made here, in memory only."""
import time
import unittest
from unittest import mock

from tests import _env  # noqa: F401
import engine as E
from tests.test_attached_files import rate, zipped
from tests.test_build_files import HARM
from tests.test_same_in_every_place import tgz

NODE = b'const fs = req' + b'uire("child_pro' + b'cess"); // reads a list\n'          # what much harmless code has


class EachKind(unittest.TestCase):
    room_time = 1000                                                            # as if there never were time for more

    def full(self, make, name, files):
        with mock.patch.object(E, 'MB', 64 * 1024), mock.patch.object(E, 'ROOM_TIME', self.room_time):       # (8 "MB" are 512 KB here)
            return rate(name, make(files))

    def test_javascript_in_front_of_powershell(self):
        files = {f'p/{i:04}.js': NODE * 40 for i in range(900)}
        for make, name in ((tgz, 'a.tgz'), (zipped, 'a.zip')):
            r = self.full(make, name, {**files, 'z/run.ps1': HARM.encode()})
            self.assertGreaterEqual(r['score'], 60, (name, r['reasons']))
            self.assertTrue(r['incomplete'], name)                              # what was left out is still said
            self.assertLess(self.full(make, name, files)['score'], 20, name)

    def test_more_of_them_while_there_is_time(self):
        self.room_time = E.ROOM_TIME
        files = {f'p/{i:04}.js': NODE * 40 for i in range(900)}
        for make, name in ((tgz, 'a.tgz'), (zipped, 'a.zip')):
            self.assertFalse(self.full(make, name, files)['incomplete'], name)
        for left, want in ((85, 40), (E.ROOM_TIME - 5, 8), (-1, 8)):
            room = E._Room(1, {'deadline': time.time() + left})
            self.assertEqual(sum(room.take(E.MB, 'a.js') for _ in range(60)), want, left)
        room = E._Room(ctx=E.new_ctx())
        self.assertEqual(sum(room.take(1, 'a.js') for _ in range(20100)), 20000)

    def test_a_kind_has_its_own_limit(self):
        room = E._Room()
        for _ in range(5000):
            room.take(100, 'a.js')
        self.assertFalse(room.take(100, 'b.cjs'))
        for name in ('a.ps1', 'a.py', 'a.lua', 'a.exe', 'a.au3', 'a.jar', 'a.docx'):
            self.assertTrue(room.take(100, name), name)

    def test_what_is_looked_at_beyond_the_limit(self):
        room = E._Room()
        quiet = b'x = 1\n' * 9
        for name in ('a.ps1', 'a.bat', 'a.vbs', 'a.au3', 'a.ahk'):              # rare in archives, and harmful without any such word
            self.assertTrue(room.starts_something(name, quiet), name)
        for name in ('a.js', 'a.py', 'a.lua'):
            self.assertFalse(room.starts_something(name, quiet), name)
        self.assertTrue(room.starts_something('a.js', NODE))
        while room.may_look('b.bat', 100):                                      # and that has an end as well
            room.starts_something('b.bat', quiet)
        self.assertEqual(room.kinds['script'][2], 1000)


if __name__ == '__main__':
    unittest.main()
