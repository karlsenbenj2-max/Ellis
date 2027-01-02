# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Riza Karlsen
"""The database in which a scan keeps what it found about files (remembered.py): whatever happens to it, a file is read again
rather than called clean."""
import os
import sqlite3
import unittest
from unittest import mock

from tests import _env
import remembered
import seal


@unittest.skipUnless(os.name == 'nt', 'the seal uses Windows DPAPI')
class Database(unittest.TestCase):
    def setUp(self):
        self.d = _env.work_dir('remembered')
        self.p = os.path.join(self.d, 'scan-memory.db')
        self.open = []
        q = mock.patch.object(seal, 'ENABLED', True)
        q.start()
        self.addCleanup(q.stop)
        seal._key.clear()
        seal.take_events()
        self.addCleanup(seal._key.clear)
        self.addCleanup(seal.take_events)
        self.addCleanup(lambda: [m.close() for m in self.open])

    def memory(self):
        m = remembered.Memory(self.p)
        self.open.append(m)
        return m

    def filled(self, n=3):
        m = self.memory()
        for i in range(n):
            m.put(f'C:\\x\\{i}.exe', f'text {i}')
        self.assertTrue(m.save())
        m.close()

    def by_hand(self, sql, *args):
        db = sqlite3.connect(self.p)
        db.execute(sql, args)
        db.commit()
        db.close()

    def test_kept_over_a_restart_whatever_the_case_of_the_path(self):
        self.filled()
        m = self.memory()
        self.assertEqual(m.get('c:\\X\\1.EXE'), 'text 1')
        self.assertIsNone(m.get('c:\\x\\9.exe'))
        self.assertEqual((m.count(), seal.take_events()), (3, []))

    def test_a_record_someone_else_wrote_does_not_count(self):
        self.filled()
        self.by_hand('UPDATE files SET v=? WHERE k=?', 'planted', remembered.place('C:\\x\\0.exe'))
        self.by_hand('INSERT INTO files VALUES (?, 1, ?, ?)', remembered.place('C:\\x\\new.exe'), b'0' * 16, 'planted')
        m = self.memory()
        self.assertIsNone(m.get('C:\\x\\0.exe'))
        self.assertIsNone(m.get('C:\\x\\new.exe'))
        self.assertEqual(m.get('C:\\x\\1.exe'), 'text 1')
        self.assertEqual(seal.take_events(), [(self.p, 'cache')], 'said once')

    def test_a_good_record_under_the_name_of_another_file_does_not_count(self):
        self.filled()
        a, b = (remembered.place(f'C:\\x\\{i}.exe') for i in (0, 1))
        self.by_hand('DELETE FROM files WHERE k=?', b)
        self.by_hand('UPDATE files SET k=? WHERE k=?', b, a)
        self.assertIsNone(self.memory().get('C:\\x\\1.exe'))

    def test_damaged(self):
        self.filled(500)
        with open(self.p, 'r+b') as f:
            f.write(b'not a database at all' * 50)
        m = self.memory()
        self.assertIsNone(m.get('C:\\x\\1.exe'))
        m.put('C:\\x\\1.exe', 'new')
        self.assertTrue(m.save())
        m.close()
        self.assertEqual(self.memory().get('C:\\x\\1.exe'), 'new')

    def test_cut_off_in_the_middle(self):
        self.filled(2000)
        with open(self.p, 'r+b') as f:
            f.truncate(os.path.getsize(self.p) // 2)
        m = self.memory()
        for i in range(2000):
            self.assertIn(m.get(f'C:\\x\\{i}.exe'), (None, f'text {i}'))
        for _ in range(2):
            m.put('C:\\x\\1.exe', 'new')
            m.save()
        self.assertEqual(m.get('C:\\x\\1.exe'), 'new')

    def test_with_a_new_key_it_starts_again_and_nobody_is_told(self):
        self.filled()
        seal._key.clear()
        os.remove(os.path.join(self.d, seal.KEY_NAME))
        m = self.memory()
        self.assertIsNone(m.get('C:\\x\\1.exe'))
        self.assertEqual((m.count(), seal.take_events()), (0, []))

    def test_the_key_open_elsewhere_changes_nothing(self):
        self.filled()
        with mock.patch.object(seal, 'key_for_rows', return_value=None):
            m = self.memory()
            self.assertIsNone(m.get('C:\\x\\1.exe'))
            m.put('C:\\x\\1.exe', 'later')
            self.assertFalse(m.save())
        self.assertEqual(self.memory().get('C:\\x\\1.exe'), 'text 1')
        self.assertTrue(m.save(), 'written as soon as it can be')

    def test_written_by_two_at_once(self):
        a, b = self.memory(), self.memory()
        a.put('C:\\a', '1')
        b.put('C:\\b', '2')
        self.assertTrue(a.save() and b.save())
        self.assertEqual((a.get('C:\\b'), b.get('C:\\a')), ('2', '1'))

    def test_old_records_go(self):
        self.filled()
        day = remembered.today()
        with mock.patch.object(remembered, 'today', return_value=day + remembered.KEEP_DAYS + 1):
            m = self.memory()
            m.put('C:\\new', 'x')
            m.save()
            self.assertEqual(m.count(), 1)

    def test_what_cannot_be_written_does_not_grow_without_end(self):
        with mock.patch.object(remembered, 'WAITING', 10), mock.patch.object(seal, 'key_for_rows', return_value=None):
            m = self.memory()
            for i in range(50):
                m.put(f'C:\\{i}', 'x')
            self.assertEqual(len(m.new), 10)

    def test_no_path_is_in_the_file(self):
        self.filled()
        with open(self.p, 'rb') as f:
            self.assertNotIn(b'1.exe', f.read())


if __name__ == '__main__':
    unittest.main()
