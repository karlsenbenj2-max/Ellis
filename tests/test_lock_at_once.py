# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Riza Karlsen
"""Blocking a file while somebody else changes its permissions at the same moment. Only a file made here is touched."""
import os
import threading
import time
import unittest

from tests import _env
import gatelock as GL


class AtOnce(unittest.TestCase):
    def setUp(self):
        self.path = os.path.join(_env.work_dir('at-once'), 'tool.exe')
        with open(self.path, 'wb') as f:
            f.write(b'MZ harmless')
        self.addCleanup(GL.remove, self.path)

    def test_the_list_can_grow_while_it_is_read(self):
        stop, wrong = threading.Event(), []

        def change():
            while not stop.is_set():
                GL.add(self.path)
                GL.remove(self.path)
        t = threading.Thread(target=change, daemon=True)
        t.start()
        adv, _ = GL._api()
        end, n = time.monotonic() + 2, 0
        while time.monotonic() < end:
            n += 1
            try:
                GL._dacl(adv, self.path)
            except OSError as e:
                wrong.append(e.winerror)
        stop.set()
        t.join(10)
        self.assertGreater(n, 100)
        self.assertEqual(wrong, [])

    def test_many_block_the_same_file(self):
        got = []

        def block():
            for _ in range(40):
                got.append(GL.add(self.path))
        threads = [threading.Thread(target=block) for _ in range(6)]
        for t in threads:
            t.start()
        for t in threads:
            t.join(30)
        self.assertEqual(set(got), {(True, '')})
        self.assertTrue(GL.has(self.path))
        self.assertEqual(GL.remove(self.path), (True, ''))
        self.assertFalse(GL.has(self.path))

    def test_a_file_that_is_not_there(self):
        self.assertFalse(GL.add(self.path + 'x')[0])
        self.assertFalse(GL.has(self.path + 'x'))


if __name__ == '__main__':
    unittest.main()
