# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Riza Karlsen
"""The threat lists and the scan cache are held in a small form, because they stay in memory for as long as Ellis runs."""
import json
import os
import random
import threading
import tracemalloc
import unittest
from unittest import mock

from tests import _env
import engine as E


def many(n, seed=1):
    r = random.Random(seed)
    return [r.randbytes(32).hex() for _ in range(n)]


class ListsInMemory(unittest.TestCase):
    def test_finds_what_is_on_it_and_nothing_else(self):
        on, off = many(3000), many(3000, 2)
        held = E.Listed(on)
        self.assertEqual(len(held), 3000)
        self.assertTrue(all(x in held for x in on))
        self.assertFalse(any(x in held for x in off))
        self.assertEqual(held, set(on))
        self.assertNotEqual(held, set(off))
        self.assertNotIn(on[0][:-1], held)
        for odd in ('', 'http://\u0430.example/', '\ud800', 'a' * 5000):
            self.assertNotIn(odd, held)
            self.assertIn(odd, E.Listed([odd]))
        self.assertFalse(E.Listed())

    def test_two_entries_that_begin_alike(self):
        """Entries are told apart by all 16 bytes, also when the first eight are the same."""
        with mock.patch.object(E.Listed, '_key', staticmethod(lambda x: b'same-ish' + x.encode().ljust(8, b'.'))):
            held = E.Listed({'a': 'A', 'b': 'B', 'd': 'D'}, named=True)
            self.assertEqual([held.get(x) for x in 'abcd'], ['A', 'B', None, 'D'])

    def test_names(self):
        on = many(500)
        names = {x: f'Family{i % 7}' for i, x in enumerate(on)}
        held = E.Listed(names, named=True)
        self.assertEqual([held.get(x) for x in on], list(names.values()))
        self.assertEqual((held.get('nothing'), held.get('nothing', '')), (None, ''))
        self.assertEqual(held, names)

    def test_replacing_never_shows_a_list_that_is_half_there(self):
        first, second = ['keep'] + many(4000), ['keep'] + many(4000, 2)
        held, stop, bad = E.Listed(first), threading.Event(), []

        def look():
            while not stop.is_set():
                if 'keep' not in held or len(held) != 4001:
                    bad.append(1)
        t = threading.Thread(target=look)
        t.start()
        try:
            for _ in range(5):
                held.replace(second)
                held.replace(first)
        finally:
            stop.set()
            t.join()
        self.assertEqual(bad, [])

    def test_little_memory(self):
        """As texts in sets and dicts, 20,000 fingerprints with their names took about 5 MB."""
        d = {'meta': {}, 'sha256': dict.fromkeys(many(20000), '2099-01-01'), 'urls': {}, 'domains': {}, 'c2': {}}
        d['family'] = {x: f'Family{i % 50}' for i, x in enumerate(d['sha256'])}
        held = [mock.patch.object(E, n, E.Listed(named=n == 'INTEL_FAMILY')) for n in
                ('INTEL_HASHES', 'INTEL_URLS', 'INTEL_HOSTS', 'INTEL_DOMAINS', 'INTEL_C2', 'INTEL_FAMILY')]
        meta = E._intel['meta']
        self.addCleanup(lambda: E._intel.update(meta=meta))
        for p in held:
            p.start()
            self.addCleanup(p.stop)
        text = json.dumps(d)
        tracemalloc.start()
        try:
            E._intel_apply(json.loads(text))
            kept = tracemalloc.get_traced_memory()[0]
        finally:
            tracemalloc.stop()
        self.assertEqual(len(E.INTEL_HASHES), 20000)
        self.assertLess(kept, 1.5 * 1024 * 1024)


class ScanCacheInMemory(unittest.TestCase):
    def setUp(self):
        d = _env.work_dir('small-cache')
        for name, value in (('CACHE_FILE', os.path.join(d, 'scan-cache.json')), ('_fc', {'data': None, 'dirty': 0})):
            p = mock.patch.object(E, name, value)
            p.start()
            self.addCleanup(p.stop)
        self.f = os.path.join(d, "a \u00e4 'b'.bin")
        with open(self.f, 'wb') as f:
            f.write(b'made up')

    def test_kept_saved_and_read_again(self):
        st = os.stat(self.f)
        E.cache_put(self.f, st, 's', ['Valid', 'Some "Maker"', 'Authenticode', 1.5, None, 1])
        E.cache_put(self.f, st, 'h', ['1', '2', '3'])
        for _ in range(2):
            if not E.cache_get(self.f, st, 'h'):
                self.skipTest('this drive has no change numbers')
            self.assertEqual(E.cache_get(self.f, st, 'h'), ['1', '2', '3'])
            self.assertEqual(E.cache_get(self.f, st, 's'), ['Valid', 'Some "Maker"', 'Authenticode', 1.5, None, 1])
            self.assertIsNone(E.cache_get(self.f, st, 'v'))
            E.cache_save()
            with open(E.CACHE_FILE, encoding='utf-8') as f:
                d = json.load(f)
            self.assertEqual((d['v'], list(d['f']), sorted(d['f'][self.f.lower()])), (1, [self.f.lower()], ['h', 'k', 's']))
            E._fc['data'] = None                # as after a restart
        self.assertTrue(all(isinstance(e, str) for e in E._fcache().values()))

    def test_what_a_caller_changes_does_not_change_the_cache(self):
        st = os.stat(self.f)
        E.cache_put(self.f, st, 'h', ['1', '2', '3'])
        got = E.cache_get(self.f, st, 'h')
        if not got:
            self.skipTest('this drive has no change numbers')
        got.clear()
        self.assertEqual(E.cache_get(self.f, st, 'h'), ['1', '2', '3'])


if __name__ == '__main__':
    unittest.main()
