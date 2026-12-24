# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Riza Karlsen
"""A threat scan started while the threat lists are being downloaded. Nothing goes online: the download is a stand-in
that waits until the test lets it go on."""
import json
import os
import threading
import unittest

from tests import _env
import app as A
import engine as E
from tests.test_deep_scan_summaries import ScanBase

KEY = 'TEST-abusech-key-0123456789'
H1, H2 = 'a' * 64, 'b' * 64


class ScanDuringAnUpdate(ScanBase):
    def setUp(self):
        super().setUp()
        self.addCleanup(E.intel_reload)
        self.file = os.path.join(_env.work_dir('last-list_download'), 'threat-lists.json')
        self.patch(E, 'INTEL_FILE', self.file)
        self.save(H1)
        E.intel_reload()

    def save(self, sha):
        with open(self.file, 'w', encoding='utf-8') as f:
            json.dump({'meta': {}, 'sha256': {sha: '2099-01-01'}}, f)

    def test_the_scan_does_not_wait_for_the_download(self):
        started, go_on = threading.Event(), threading.Event()

        def stalled(url, limit=0):
            started.set()
            go_on.wait(20)
            return ('"2026-12-11 01:00:00", "' + H2 + '"\n').encode() if 'mb-api' in url else b''
        self.patch(E, '_fetch', stalled)
        self.patch(E, '_threatfox', lambda *a: ({}, set(), {}, {}))
        for name in ('running_program_paths', 'startup_target_paths', 'quick_targets'):
            self.patch(A, name, lambda *a: [])
        update = threading.Thread(target=E.intel_update, args=(KEY, True), daemon=True)
        update.start()
        self.addCleanup(update.join, 30)
        self.addCleanup(go_on.set)
        self.assertTrue(started.wait(10))
        c = self.core()
        done, said = self.finish(c, lambda: c.start_scan('threat'))
        self.assertFalse(go_on.is_set())
        self.assertTrue(update.is_alive(), 'the scan waited until the download was over')
        self.assertEqual((done['failed'], said), (False, []))
        self.assertEqual(E.INTEL_HASHES, {H1}, 'the lists already loaded stay in use')
        go_on.set()
        update.join(30)
        self.assertEqual(E.INTEL_HASHES, {H1, H2}, 'the update puts the new lists into use itself')

    def test_a_short_wait_still_reads_the_file_again(self):
        self.save(H2)
        E._intel_lock.acquire()
        t = threading.Timer(0.2, E._intel_lock.release)
        t.start()
        self.addCleanup(t.join)
        E.intel_reload()
        self.assertEqual(E.INTEL_HASHES, {H2})


if __name__ == '__main__':
    unittest.main()
