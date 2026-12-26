# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Riza Karlsen
"""Small files made to keep a check busy for minutes: a script, a PDF, an old Office document and a picture. Everything
is harmless, is built here and stays in memory; addresses are under the reserved .invalid name. Where the old code would
have taken very long, a small step comes first, so that a test fails and does not hang if a check is ever slow again."""
import io
import random
import re
import struct
import threading
import time
import types
import unittest
import zlib
from unittest import mock

from tests import _env  # noqa: F401
import engine as E
import filecheck as F
from tests.test_deep_documents import compound

MB = E.MB
SHELL, PSH, FETCH = 'cm' 'd.exe', 'power' 'shell.exe', 'cu' 'rl'
FIRST = f'{FETCH} -o a.exe https://example.invalid/a.exe\n'


def rate(name, data, ctx=None):
    r = E.new_result(name, len(data))
    E.analyze_blob(r, name, data, ctx or E.new_ctx(), 0)
    return r


def why(r):
    return [t for _, t, _ in r['reasons']]


def stopped():
    ctx = E.new_ctx()
    ctx['cancel'] = threading.Event()
    ctx['cancel'].set()
    return ctx


class Quick(unittest.TestCase):
    def quick(self, seconds, what, *a, why='', **k):
        t = time.perf_counter()
        out = what(*a, **k)
        self.assertLess(time.perf_counter() - t, seconds, why)
        return out


class WhatStartsAProgram(Quick):
    STARTS = re.compile('(?=(' + E._STARTS + '))')      # as Near asks: every place, not only the first

    def test_time_grows_with_the_text_only(self):
        for part in (f'/{SHELL}{{{{{{{{{{{{{{{{', f'{{/{SHELL}', f'/{PSH}{{', f'{{{SHELL}', f' /c /{SHELL}', f'do /{SHELL} ', '{', '=', '\n',
                     '\r\n', ' ', '&(', '{a/', '{\\', '\n' + ' ' * 19, '{"/' + SHELL):
            for size, limit in ((8_000, 0.5), (200_000, 4)):
                self.quick(limit, lambda: sum(1 for _ in self.STARTS.finditer(part * (size // len(part)))), why=part)

    def test_whole_files_and_commands(self):
        part = f'/{SHELL}{{{{{{{{{{{{{{{{'
        for size, limit in ((15_000, 1.2), (400_000, 8)):
            self.quick(limit, rate, 'a.bat', (FIRST + part * (size // len(part))).encode())
        self.quick(1.5, E.analyze_command, E.new_result('x'), FIRST.strip() + ' & ' + part * 1900)

    def test_a_shell_that_only_downloads_starts_nothing(self):
        both = '(?:iwr|' 'irm)\\b(?!\\|)'
        self.assertIn(both, E._DL)
        words = E._DL.replace(both, 'iwr|' 'irm').split('|')
        words = [w.replace('\\b', '').replace('\\', '') for w in words] + [FETCH, 'w' 'get']
        self.assertGreater(len(words), 8)
        for w in words:
            for line in (f'{SHELL} /c {w} x', f'c:\\w\\{SHELL} /c {w} x', f'c:\\a\\b\\{PSH} -c {w} x', f'"{SHELL}" /c {w} x',
                         f'{SHELL} /c {PSH} -c {w} x'):
                m = self.STARTS.match(line)
                self.assertIsNone(m, line)
        for line in (f'{SHELL} /c b.bat', f'c:\\w\\{SHELL} /c b.bat', 'a.exe', '\n   a.exe', f'%temp%\\{FETCH}.exe', f'{SHELL} /c b.bat\n{FETCH} x',
                     '; & $a', '\n    run a', 'if exist a.exe a.exe', 'if "%x%"=="1" (a.exe', 'x' * 60 + ' & a.exe'):
            self.assertTrue(self.STARTS.search(line), line)


class TimeLimitForScripts(Quick):
    BIG = b'rem an ordinary line of a long script\r\n' * 30_000

    def test_the_time_limit_and_stop_end_it(self):
        late = E.new_ctx()
        late['deadline'] = time.time() - 1
        for ctx in (late, stopped()):
            for name, data in (('a.bat', self.BIG), ('a.html', b'<html>' + self.BIG), ('a.bat', self.BIG * 8)):
                r = rate(name, data, ctx)
                self.assertTrue(r['incomplete'], name)
                self.assertTrue([x for x in why(r) if 'time limit' in x], why(r))

    def test_nothing_is_left_out_otherwise(self):
        self.assertFalse(rate('a.bat', self.BIG).get('incomplete'))
        # a short script takes no time, so it is rated in full even when the time is up; and the size budget, which the
        # last file of an archive can use up, says nothing about a file that was read already
        text = (FIRST + 'a.exe\n').encode()
        self.assertIn(E.SCRIPT_RULES[0][1], why(rate('a.bat', text, stopped())))
        r = rate('a.bat', text + self.BIG, E.new_ctx(budget=0))
        self.assertIn(E.SCRIPT_RULES[0][1], why(r))
        self.assertFalse(r.get('incomplete'))


class RepeatedObjects(Quick):
    def pdf(self, key, n):
        return (f'%PDF-1.7\n1 0 obj<<{key} 5 0 R /Names<</Java' 'Script 9 0 R>>>>endobj\n' + '5 0 obj<<\n' * n).encode()

    def test_the_time_limit_counts_for_every_copy(self):
        for key in ('/OpenAction', '/AA '):
            # a clock that goes on by one second for each copy that is read
            now, real, seen = [1000.0], E._pdf_keys, []

            def keys(b, i):
                now[0] += 1
                seen.append(i)
                return real(b, i) or ({b'/S': [i], b'/K': [i]} if key == '/OpenAction' else {b'/K': [i]})
            clock = types.SimpleNamespace(**{k: getattr(time, k) for k in dir(time) if not k.startswith('_')})
            clock.time = lambda: now[0]
            with mock.patch.object(E, '_pdf_keys', keys), mock.patch.object(E, 'time', clock):
                script, _ = E._pdf_on_opening(self.pdf(key, 60), {})
            self.assertTrue(script, key)                    # not all of it was looked at: it could be a script
            self.assertLess(len(seen), 10, key)

    def test_stop(self):
        for key in ('/OpenAction', '/AA '):
            self.quick(1, rate, 'a.pdf', self.pdf(key, 3000), stopped())

    def test_ordinary_ones_are_still_told_apart(self):
        for action, want in (('<</S/GoTo/D[3 0 R/Fit]>>', (False, False)), ('<</S/Java' 'Script/JS(x)>>', (True, False)),
                             ('<</S/URI/URI(https://example.invalid/)>>', (False, True))):
            doc = f'%PDF-1.7\n1 0 obj<</OpenAction 5 0 R>>endobj\n5 0 obj{action}endobj\n'.encode()
            self.assertEqual(E._pdf_on_opening(doc, {}), want, action)
            self.assertEqual(E._pdf_on_opening(doc + doc[8:] * 20, {}, E.new_ctx()), want, action)      # saved many times

    def test_a_list_that_names_one_object_again_and_again(self):
        first = b'7 0 ' * 30_000
        raw = zlib.compress(first + b'<<>>')
        part = (f'5 0 obj\n<< /Type /ObjStm /N 30000 /First {len(first)} /Filter /FlateDecode /Length {len(raw)} >>\nstream\n'
                .encode() + raw + b'\nendstream\nendobj\n')
        packed = {}
        E.pdf_object_streams(b'%PDF-1.7\n' + part * 12, 16 * MB, objects=packed)
        self.assertTrue(None in packed)                       # "cannot be told", as for any other list that is too long
        self.assertLessEqual(sum(map(len, packed.values())), 200_000)
        packed = {}
        E.pdf_object_streams(b'%PDF-1.7\n' + part * 2, 16 * MB, objects=packed)
        self.assertEqual({k: len(v) for k, v in packed.items()}, {7: 60_000})


class SameNamedStreams(Quick):
    def test_entries_that_share_one_chain(self):
        name = '_VBA_PROJECT'
        doc = compound([(name, b'\xcc\x61' + bytes(MB))] + [(name, b'')] * 4000)
        empty = struct.pack('<IQ', 0xFFFFFFFE, 0)
        self.assertGreaterEqual(doc.count(empty), 4000)
        doc = doc.replace(empty, struct.pack('<IQ', 0, 500 * MB))
        missed = []
        out = self.quick(1.5, E.ole_big_streams, doc, 64, missed=missed, name=name.lower())
        self.assertEqual([len(x) for x in out], [MB + 2])
        self.assertGreater(len(missed), 3900)               # so the whole document is searched instead


class RunsOfOneByte(Quick):
    START = b'\xff\xd8\xff\xda\0\2'

    def test_a_long_run_in_a_damaged_picture(self):
        for run, limit in ((30_000, 0.7), (900_000, 4)):
            data = self.START + b'\xff\xe0\0\2' * 10_000 + b'\xff' * run        # (the run goes on to the end of what is read)
            self.assertTrue(self.quick(limit, F.broken, 'jpg', io.BytesIO(data)))
            self.quick(limit, F._jpg_ends, F.Reader(io.BytesIO(self.START + b'\xff' * run)), 6, run)

    def test_the_same_marks_are_found_as_before(self):
        rnd, old = random.Random(15), re.compile(rb'\xff+([^\xff])')
        for _ in range(3000):
            b = bytes(rnd.choice(b'\xff\xff\xff\x00\xd9\xd0\x41') for _ in range(rnd.randrange(40)))
            end = max(0, len(b) - rnd.randrange(4))
            self.assertEqual([(x[1], x.end()) for x in F._JPG_FF.finditer(b, 0, end)], [(x[1], x.end()) for x in old.finditer(b, 0, end)])


class StopWhileReading(unittest.TestCase):
    def test_a_very_large_file_does_not_hold_up_stop(self):
        ctx, r, seen = E.new_ctx(), E.new_result('x.exe'), []
        ctx['cancel'] = threading.Event()

        def pieces(m, f):                                   # Stop is pressed while the third of 400 pieces is read
            for i in range(400):
                seen.append(i)
                if i == 2:
                    ctx['cancel'].set()
                yield b'x' * 1000
        with mock.patch.object(E, '_pieces', pieces):
            with self.assertRaises(OSError):
                E.hash_all(r, bytes(17 * MB), None, ctx['cancel'])
        self.assertEqual((len(seen), r['sha256']), (3, ''))


if __name__ == '__main__':
    unittest.main()
