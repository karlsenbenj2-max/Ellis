# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Riza Karlsen
"""Spectre: first-seen and prevalence on this PC. Fixtures are harmless header-only programs that are never run."""
import json
import os
from unittest.mock import patch
import time
import unittest

from tests import _env
from tests.test_fp_fixes import pe
import engine as E
import spectre as SP


class Judge(unittest.TestCase):
    def test_rules(self):
        now = 1e9
        self.assertEqual(SP.judge(now - 60, 1, now - 60, now)[0], SP.NEW_POINTS)
        self.assertIsNone(SP.judge(now - 60, 1, now - 400 * 86400, now))      # old file, first scan since install
        self.assertIsNone(SP.judge(now - 3 * 86400, 1, now - 60, now))       # known here for days
        self.assertIsNone(SP.judge(now - 60, 2, now - 60, now))              # more than one copy

    def test_store_survives_restart(self):
        p = os.path.join(_env.work_dir('prev'), 'prevalence.json')
        a = SP.Prevalence(p)
        self.assertEqual(a.record('ab' * 32, r'C:\x\one.exe')[1], 1)
        self.assertEqual(a.record('ab' * 32, r'C:\y\one.exe')[1], 2)
        self.assertEqual(a.record('ab' * 32, r'C:\y\one.exe')[1], 2)
        a.save(force=True)
        b = SP.Prevalence(p)
        self.assertEqual(b.record('ab' * 32, r'C:\x\one.exe')[1], 2)

    def test_damaged_store_starts_empty(self):
        p = os.path.join(_env.work_dir('prev2'), 'prevalence.json')
        with open(p, 'w') as f:
            f.write('{not json')
        self.assertEqual(SP.Prevalence(p).seen, {})

    def test_old_format_and_path_limit(self):
        p = os.path.join(_env.work_dir('prev-limit'), 'prevalence.json')
        paths = [os.path.normcase(os.path.abspath(f'place-{i}.exe')) for i in range(SP.MAX_PATHS + 1)]
        with open(p, 'w', encoding='utf-8') as f:
            json.dump({'a': {'first': 123, 'paths': paths[:-1]}, 'bad': {}}, f)
        store = SP.Prevalence(p)
        self.assertEqual(store.record('a', paths[0]), (123, SP.MAX_PATHS))
        self.assertEqual(store.dirty, 0)
        self.assertEqual(store.record('a', paths[-1]), (123, SP.MAX_PATHS))
        store.save(force=True)
        with open(p, encoding='utf-8') as f:
            self.assertEqual(json.load(f), {'a': {'first': 123, 'paths': paths[1:]}})

    def test_multiple_batches_and_oldest_eviction(self):
        p = os.path.join(_env.work_dir('prev-batches'), 'prevalence.json')
        store = SP.Prevalence(p, clock=iter(range(520)).__next__)
        for i in range(520):
            store.record(str(i), 'café.exe')
        with patch.object(SP, 'MAX_ENTRIES', 513):
            store.save()
        loaded = SP.Prevalence(p)
        self.assertEqual(set(loaded.seen), {str(i) for i in range(7, 520)})
        self.assertEqual(loaded.record('7', 'café.exe'), (7, 1))


class InScans(unittest.TestCase):
    def setUp(self):
        E._prevalence = SP.Prevalence(os.path.join(_env.work_dir('prevscan'), 'prevalence.json'))

    def tearDown(self):
        E._prevalence = None

    def scan(self, path, on=True):
        return next(iter(E.scan_files([path], {'defender': False, 'online': False, 'prevalence': on})))

    def test_new_program_gets_only_a_little(self):
        p = os.path.join(_env.work_dir('newprog'), 'tool.exe')
        with open(p, 'wb') as f:
            f.write(pe(['GetMessageW'], dll=False) + os.urandom(2000))
        r = self.scan(p)
        hit = [(pts, t) for pts, t, h in r['reasons'] if 'new to this PC' in t]
        self.assertEqual(len(hit), 1)
        self.assertLessEqual(hit[0][0], SP.NEW_POINTS)
        off = self.scan(p, on=False)
        self.assertLessEqual(r['score'] - off['score'], SP.NEW_POINTS)

    def test_copies_are_counted_and_not_new(self):
        d = _env.work_dir('copies')
        blob = pe(['GetMessageW'], dll=False) + os.urandom(2000)
        paths = []
        for n in ('a.exe', 'b.exe'):
            paths.append(os.path.join(d, n))
            with open(paths[-1], 'wb') as f:
                f.write(blob)
        self.scan(paths[0])
        r = self.scan(paths[1])
        self.assertEqual(r['details'].get('copies on this PC'), '2')
        self.assertFalse(any('new to this PC' in t for p, t, h in r['reasons']))

    def test_off_by_default_in_the_engine(self):
        p = os.path.join(_env.work_dir('offprog'), 'tool.exe')
        with open(p, 'wb') as f:
            f.write(pe(['GetMessageW'], dll=False))
        r = next(iter(E.scan_files([p], {'defender': False, 'online': False})))
        self.assertFalse(any('new to this PC' in t for p, t, h in r['reasons']))


if __name__ == '__main__':
    unittest.main()
