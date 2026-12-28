# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Riza Karlsen
"""The threat lists and the scan cache are held in a small form, because they stay in memory for as long as Ellis runs."""
import ctypes
import json
import os
import random
import sys
import threading
import tracemalloc
import unittest
from ctypes import wintypes
from unittest import mock

from tests import _env
import engine as E
import yararules as Y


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
            self.assertEqual((d['v'], list(d['f']), sorted(d['f'][self.f.lower()])), (2, [self.f.lower()], ['h', 'k', 's']))
            E._fc['data'] = None                # as after a restart
        self.assertTrue(all(isinstance(e, str) for e in E._fcache().values()))

    def test_let_go_when_nothing_asks(self):
        st = os.stat(self.f)
        E.cache_put(self.f, st, 'h', ['1', '2', '3'])
        if not E.cache_get(self.f, st, 'h'):
            self.skipTest('this drive has no change numbers')
        self.assertFalse(E.cache_rest(), 'just used')
        self.assertTrue(E.cache_rest(after=0))
        self.assertIsNone(E._fc['data'])
        self.assertFalse(E.cache_rest(after=0), 'nothing left to let go of')
        self.assertEqual(E.cache_get(self.f, st, 'h'), ['1', '2', '3'], 'saved first and read again')
        E.cache_put(self.f, st, 's', ['x'])
        self.assertFalse(E.cache_rest(after=0), 'not written to the disk again and again')
        self.assertEqual(E.cache_get(self.f, st, 's'), ['x'])
        self.assertTrue(E.cache_rest(after=0, save_every=0))
        self.assertEqual(E.cache_get(self.f, st, 's'), ['x'])

    def test_a_file_that_could_not_be_read_is_not_saved_over(self):
        st = os.stat(self.f)
        E.cache_put(self.f, st, 'h', ['1', '2', '3'])
        E.cache_save()
        with open(E.CACHE_FILE, 'rb') as f:
            before = f.read()
        E._fc['data'] = None
        with mock.patch.object(E.seal, 'check', return_value=E.seal.BUSY):
            self.assertIsNone(E.cache_get(self.f, st, 'h'))
        E.cache_put('C:\\other.bin', st, 'h', ['4', '5', '6'], key=[1, 2, 3, 4, 5])
        E.cache_save()
        with open(E.CACHE_FILE, 'rb') as f:
            self.assertEqual(f.read(), before)
        self.assertTrue(E.cache_rest(after=0))
        self.assertIn(self.f.lower(), E._fcache())

    def test_reading_entry_by_entry(self):
        want = {'c:\\a "b" \u00e4.exe': {'k': [1, 2], 'v': {'n': None, 't': 'x}},"y":{'}}, 'c:\\c.dll': {}}
        for f in ({}, want):
            for text in (json.dumps({'v': 2, 'f': f}, separators=(',', ':')), json.dumps({'v': 1, 'f': f}, indent=1)):
                got = E._read_entries(text)
                self.assertEqual({k: json.loads(e) for k, e in got.items()}, f)
                self.assertTrue(all(isinstance(e, str) and ': ' not in e for e in got.values()))
        text = json.dumps({'v': 2, 'f': want}, separators=(',', ':'))
        for cut in range(1, len(text)):
            with self.assertRaises(ValueError):
                E._read_entries(text[:cut])
        self.assertEqual(E._read_entries('{"v":9,"f":{"a":{}}}'), {})

    def test_reading_leaves_no_holes(self):
        entry = {'k': [1, 2, 3, 4, 5], 'h': ['a' * 64, 'b' * 40, 'c' * 32], 'v': {'g': 'x' * 12, 'why': [['some text', i] for i in range(12)]}}
        text = json.dumps({'v': 2, 'f': {f'c:\\users\\example\\folder\\file {i}.dll': entry for i in range(4000)}}, separators=(',', ':'))
        tracemalloc.start()
        try:
            got = E._read_entries(text)
            now, peak = tracemalloc.get_traced_memory()
        finally:
            tracemalloc.stop()
        self.assertEqual(len(got), 4000)
        self.assertLess(peak - now, 200_000, 'the objects of only one entry at a time')

    def test_what_a_caller_changes_does_not_change_the_cache(self):
        st = os.stat(self.f)
        E.cache_put(self.f, st, 'h', ['1', '2', '3'])
        got = E.cache_get(self.f, st, 'h')
        if not got:
            self.skipTest('this drive has no change numbers')
        got.clear()
        self.assertEqual(E.cache_get(self.f, st, 'h'), ['1', '2', '3'])


class CompiledRules(unittest.TestCase):
    """YARA sets aside more than 10 MB for each set of rules it compiles. Ellis keeps up to 16 word lists and its named rules."""

    @staticmethod
    def in_use():
        """What this process has taken from the heaps of Windows, where YARA has its memory, in MB."""
        class Summary(ctypes.Structure):
            _fields_ = [('cb', wintypes.DWORD)] + [(n, ctypes.c_size_t) for n in ('allocated', 'committed', 'reserved', 'most')]
        k, heaps = ctypes.WinDLL('kernel32'), (wintypes.HANDLE * 200)()
        total = 0
        for h in heaps[:k.GetProcessHeaps(200, heaps)]:
            s = Summary(cb=ctypes.sizeof(Summary))
            k.HeapSummary(wintypes.HANDLE(h), 0, ctypes.byref(s))
            total += s.allocated
        return total / 1e6

    @unittest.skipUnless(Y.available() and sys.platform == 'win32', 'needs YARA and Windows')
    def test_word_lists_take_little_memory(self):
        with mock.patch.dict(Y._finders, clear=True):
            before = self.in_use()
            for i in range(8):
                self.assertEqual(Y.words_in(b'. some7 .', frozenset(b'some%d' % n for n in range(i, i + 20))), {b'some7'})
            self.assertEqual(len(Y._finders), 8)
            self.assertLess(self.in_use() - before, 20)             # (85 before)

    @unittest.skipUnless(Y.available(), 'needs YARA')
    def test_the_answers_are_the_same_as_before(self):
        """With odd bytes in the words, in UTF-16, and with everything that belongs to a match of a named rule."""
        words = frozenset((b'plain', b'with "quote"', b'back\\slash', b'{brace}', b'line\nend', b'not there'))
        text = b' '.join(sorted(words - {b'not there'}))
        for data in (text, text.decode().encode('utf-16-le')):
            self.assertEqual(Y.words_in(data, words), words - {b'not there'})
        self.assertEqual(Y.words_in(text.decode().encode('utf-16-le'), words, wide=False), set())
        source = 'import "pe" rule a : tag { meta: severity = "high" n = 5 strings: $x = /ab+c/ nocase condition: $x or pe.is_pe }'
        first = Y.yara.compile(source=source)
        again = Y._small(first)
        self.assertIsNot(first, again)
        for data, hits in ((b'..ABBC..abc', 1), (b'nothing', 0)):
            one, two = ([(m.rule, m.tags, m.meta, [(s.identifier, [i.offset for i in s.instances]) for s in m.strings])
                         for m in x.match(data=data)] for x in (first, again))
            self.assertEqual((one, len(one)), (two, hits))

    def test_rules_that_cannot_be_loaded_again_are_used_as_they_are(self):
        rules = mock.Mock(save=mock.Mock(side_effect=OSError))
        self.assertIs(Y._small(rules), rules)


if __name__ == '__main__':
    unittest.main()
