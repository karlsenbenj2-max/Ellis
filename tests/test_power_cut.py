# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Riza Karlsen
"""The PC crashes or loses power right after Ellis saved something. Windows then often keeps the new name and the size
of a file and loses what was in it: only zeros are left. So whatever replaces an earlier file has to be on the disk
before it does. Here every file that was swapped in without that is filled with zeros, as such a crash would."""
import hashlib
import json
import os
import time
import unittest
from unittest import mock

from tests import _env
from tests.test_ransom import make_files, simulate_encryptor
import aegis
import engine as E
import protect as P
import rewind as RW
import seal
import spectre


def read(p):
    with open(p, 'rb') as f:
        return f.read()


class PowerCut(unittest.TestCase):
    def setUp(self):
        self.d = _env.work_dir('power-cut')
        self.synced, self.lost = set(), []
        sync, swap = os.fsync, os.replace

        def fsync(fd):
            sync(fd)
            st = os.fstat(fd)
            self.synced.add((st.st_ino, st.st_size))

        def replace(a, b):
            st = os.stat(a)
            swap(a, b)
            if st.st_size and (st.st_ino, st.st_size) not in self.synced:
                self.lost.append(os.path.basename(b))
                with open(b, 'r+b') as f:
                    f.write(bytes(st.st_size))
        self.patch(os, 'fsync', fsync)
        self.patch(os, 'replace', replace)

    def patch(self, target, name, *new, **k):
        m = mock.patch.object(target, name, *new, **k)
        self.addCleanup(m.stop)
        return m.start()

    def path(self, name):
        return os.path.join(self.d, name)

    def test_the_crash_acted_out_here_does_empty_a_file(self):
        with open(self.path('a.tmp'), 'wb') as f:
            f.write(b'hello')
        os.replace(self.path('a.tmp'), self.path('a'))
        self.assertEqual(read(self.path('a')), bytes(5))
        self.assertEqual(self.lost, ['a'])

    def test_files_that_rewind_put_back(self):
        docs = self.path('Documents')
        os.makedirs(docs)
        files = make_files(docs, 4)
        before = {p: read(p) for p in files}
        now = time.time() - 3600
        vault = RW.Vault(self.path('vault'), 50 * 2 ** 20, clock=lambda: now)
        vault.snapshot([docs])
        start = time.time() - 1
        simulate_encryptor(files)
        result = vault.restore(vault.plan(start, time.time() + 1)['restore'])
        self.assertEqual(self.lost, [])
        self.assertEqual(sorted(result['ok']), sorted(files))
        self.assertEqual({p: read(p) for p in files}, before)

    def test_the_history_after_the_daily_clean_up(self):
        self.patch(P, 'HISTORY_FILE', self.path('history.jsonl'))
        P.history_add('high', 'first')
        P.history_add('high', 'odd\ud800name')
        P.history_prune()
        self.assertEqual(self.lost, [])
        self.assertEqual([e['title'] for e in P.history_read()][0], 'first')
        self.assertEqual(len(P.history_read()), 2)

    def test_the_first_entry_after_a_crash_is_not_lost(self):
        """What a crash leaves at the end of the history: half a line, or zeros. The next entry gets its own line."""
        for rest in (b'{"time": "2026-', bytes(300)):
            with self.subTest(rest=rest[:8]):
                p = self.path(f'history-{len(rest)}.jsonl')
                self.patch(P, 'HISTORY_FILE', p)
                P.history_add('high', 'before')
                with open(p, 'ab') as f:
                    f.write(rest)
                P.history_add('high', 'after')
                P.history_add('high', 'later')
                self.assertEqual([e['title'] for e in P.history_read()], ['before', 'after', 'later'])
                self.assertEqual(read(p).count(b'\n'), 4)           # one more line, and only once

    @unittest.skipUnless(os.name == 'nt', 'the seal uses Windows DPAPI')
    def test_the_scan_cache_does_not_look_changed_by_someone_else(self):
        self.patch(seal, 'ENABLED', True)
        seal.take_events()
        self.addCleanup(seal._key.clear)
        self.addCleanup(seal.take_events)
        self.patch(E, 'CACHE_FILE', self.path('scan-cache.json'))
        self.patch(E, '_fc', {'data': None})
        p = self.path('some.txt')
        with open(p, 'w', encoding='utf-8') as f:
            f.write('hello')
        E.cache_put(p, os.stat(p), 'sha256', 'ab' * 32)
        E.cache_save()
        E._fc.update(data=None)                                     # Ellis starts again
        self.addCleanup(lambda: E.cache_rest(after=0))
        self.assertEqual(E._fcache().count(), 1)
        self.assertEqual(seal.take_events(), [])
        self.assertEqual(self.lost, [])

    def test_which_programs_were_seen_before(self):
        p = self.path('prevalence.json')
        seen = spectre.Prevalence(p)
        seen.record('ab' * 32, self.path('x.exe'))
        seen.save(force=True)
        self.assertEqual(self.lost, [])
        self.assertEqual(list(spectre.Prevalence(p).seen), ['ab' * 32])

    def test_a_downloaded_model(self):
        blob = json.dumps({'made': 'up'}).encode()
        sha = hashlib.sha256(blob).hexdigest()
        self.patch(aegis, 'Model', lambda d: 'new')
        self.patch(aegis, 'active_model', return_value='old')
        self.patch(aegis, '_released', side_effect=lambda m: {'new': '2', 'old': '1'}[m])
        self.patch(aegis, 'use_downloaded', return_value=True)
        self.assertIsNone(aegis.install_model(blob, sha, self.path('models')))
        self.assertEqual(self.lost, [])
        self.assertEqual(read(self.path(os.path.join('models', 'aegis_model.json'))), blob)

    def test_the_engine_is_on_the_disk_before_its_folder_counts_as_complete(self):
        """The window unpacks the engine at its first start. (That it does so, whole, is tried in native/tests.)"""
        with open(os.path.join(_env.ROOT, 'native', 'EllisNative', 'Engine', 'EngineClient.cs'), encoding='utf-8') as f:
            code = f.read().partition('static string UnpackLocked(')[2]
        steps = [code.index(x) for x in ('ExtractToDirectory(tmp)', '.Flush(true)', '".complete"), hash)', 'Directory.Move(tmp, dir)')]
        self.assertEqual(steps, sorted(steps))


if __name__ == '__main__':
    unittest.main()
