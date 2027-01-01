# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Riza Karlsen
"""Zips whose list of files says less than what is inside: what the list leaves out is found and checked (zipgaps.py)."""
import io
import os
import struct
import time
import unittest
import zipfile

from tests import _env  # noqa: F401
import engine as E
import zipgaps as G
from tests.test_attached_files import CLEAN, SCRIPT, rate, zipped

RISKY = ('high', 'critical')
NOTES = {'notes.txt': b'just notes\r\n' * 30, 'plan.txt': b'a plan\r\n' * 9}


def why(r):
    return ' | '.join(x[1] for x in r['reasons'])


def parts(z):
    """(the files, the list, how many)"""
    n, size, at = struct.unpack_from('<HII', z, z.rindex(b'PK\5\6') + 10)
    return z[:at], z[at:at + size], n


def end(n, size, at, comment=b'', total=None):
    return b'PK\5\6' + struct.pack('<HHHHIIH', 0, 0, n, n if total is None else total, size, at, len(comment)) + comment


def entries(cd):
    out, i = [], 0
    while cd[i:i + 4] == b'PK\1\2':
        j = i + 46 + sum(struct.unpack_from('<HHH', cd, i + 28))
        out.append(cd[i:j])
        i = j
    return out


def streamed(files, how=zipfile.ZIP_DEFLATED):
    """A zip written to something that cannot go back: the lengths stand behind the data."""
    class Pipe(io.RawIOBase):
        def __init__(self):
            super().__init__()
            self.got = bytearray()

        def writable(self):
            return True

        def write(self, b):
            self.got += b
            return len(b)
    p = Pipe()
    with zipfile.ZipFile(p, 'w', how) as z:
        for n, d in files.items():
            z.writestr(n, d)
    return bytes(p.got)


def tricks(script):
    z, good = zipped({'readme.txt': b'hello\r\n' * 9, 'run.ps1': script}), zipped(NOTES)
    files, listed, n = parts(z)
    more, all_listed, m = parts(zipped({**NOTES, 'run.ps1': script}))
    two = b''.join(entries(all_listed)[:2])
    s_files, s_listed, _ = parts(streamed({'run.ps1': script}))
    return {
        'the list has no length': files + listed + end(n, 0, len(files)),
        'no files, no length': files + listed + end(0, 0, len(files)),
        'all zero': files + listed + end(0, 0, 0),
        'list too short': more + all_listed + end(m, len(two), len(more)),
        'one left out': more + two + end(2, len(two), len(more)),
        'joined to a good one': z + good,
        'joined to an empty one': z + end(0, 0, 0),
        'an empty one in the comment': files + listed + end(n, len(listed), len(files), end(0, 0, 0)),
        'streamed': s_files + s_listed + end(0, 0, 0),
        'no list': files,
        'no end': files + listed,
    }


class Hidden(unittest.TestCase):
    def test_a_harmful_script(self):
        for k, z in tricks(SCRIPT).items():
            for name in ('a.zip', 'a.bin'):
                with self.subTest((k, name)):
                    self.assertIn(rate(name, z)['level'], RISKY)

    def test_from_the_disk_and_inside_another(self):
        for k, z in tricks(SCRIPT).items():
            with self.subTest(k):
                p = os.path.join(_env.work_dir('zip-lists'), 'a.zip')
                with open(p, 'wb') as f:
                    f.write(z)
                r = E.analyze_file(p, E.new_ctx())
                E.finalize(r)
                self.assertIn(r['level'], RISKY)
        self.assertIn(rate('b.zip', zipped({'a.zip': tricks(SCRIPT)['all zero']}))['level'], RISKY)

    def test_hiding_a_script_is_said_even_when_it_is_harmless(self):
        r = rate('a.zip', tricks(CLEAN)['one left out'])
        self.assertIn('hides 1 program/script file(s) from its own list', why(r))
        self.assertEqual(r['level'], 'medium')

    def test_a_harmless_file_left_out_is_no_risk(self):
        files, listed, n = parts(zipped(NOTES))
        one = entries(listed)[0]
        r = rate('a.zip', files + one + end(1, len(one), len(files)))
        self.assertEqual((r['level'], r['score'], r['incomplete']), ('low', 0, False))

    def test_an_older_copy_of_a_listed_file(self):
        files, listed, n = parts(zipped({'run.ps1': CLEAN}))
        z = bytearray(files + files + listed + end(n, len(listed), 2 * len(files)))
        struct.pack_into('<I', z, 2 * len(files) + 42, len(files))
        self.assertNotIn('hides', why(rate('a.zip', bytes(z))))


def put(z, at, form, *values):
    z = bytearray(z)
    struct.pack_into(form, z, at, *values)
    return bytes(z)


def refused(data, name='run.ps1'):
    """{what is wrong: a zip} that Windows opens and zipfile does not: one wrong number in the list, and one in a header."""
    z = zipped({'readme.txt': b'just notes, nothing else here\r\n' * 30, name: data})
    cd = z.index(b'PK\1\2')
    second = struct.unpack_from('<I', z, z.index(b'PK\1\2', cd + 4) + 42)[0]
    out = {}
    for k, b in (('version', put(z, cd + 6, '<H', 99)), ('letters', put(put(z, cd + 8, '<H', 0x800), cd + 46, '<B', 0xFF))):
        out[k] = b
        out[k + ', first too long'] = put(b, 18, '<I', 0x7FFFFFF0)
        out[k + ', first longer'] = put(b, 18, '<I', cd - 40)
        out[k + ', second too short'] = put(b, second + 18, '<I', 5)
        out[k + ', second packed oddly'] = put(b, second + 8, '<H', 0x55)
        out[k + ', second without lengths'] = put(b, second + 14, '<III', 0, 0, 0)
        out[k + ', second said to be encrypted'] = put(b, second + 6, '<H', 1)
        out[k + ', second with its length behind'] = put(b, second + 6, '<HHIIII', 8, 0, 0, 0, 0, 0)
    return out


class Refused(unittest.TestCase):
    def test_what_windows_opens_is_checked(self):
        for name in ('a.zip', 'a.jar'):
            for what, z in refused(SCRIPT).items():
                with self.subTest(what, name=name):
                    self.assertIn(rate(name, z)['level'], RISKY)
        for what, z in refused(CLEAN).items():
            with self.subTest(what):
                self.assertLess(rate('a.zip', z)['score'], 20)

    def test_the_list_says_what_is_there(self):
        z = zipped(NOTES)
        for front in (b'', b'something in front'):
            files, spans, whole = G.listed(io.BytesIO(front + z), len(front + z))
            self.assertEqual(([x[4].decode() for x in files], whole), (list(NOTES), True))
            with zipfile.ZipFile(io.BytesIO(G.rebuild(files))) as again:
                self.assertEqual({n: again.read(n) for n in again.namelist()}, NOTES)
        self.assertEqual(G.listed(io.BytesIO(z[:-3]), len(z) - 3)[0], [])

    def test_numbers_of_eight_bytes(self):
        body, cd, n = parts(zipped(NOTES))
        first = entries(cd)[0]
        packed, full = struct.unpack_from('<II', first, 20)
        more = struct.pack('<HHQQQ', 1, 24, full, packed, 0)
        nl = struct.unpack_from('<H', first, 28)[0]
        big = put(put(put(first, 20, '<II', 0xFFFFFFFF, 0xFFFFFFFF), 30, '<H', len(more)), 42, '<I', 0xFFFFFFFF)[:46 + nl] + more
        z = body + big + b''.join(entries(cd)[1:])
        z += end(n, len(z) - len(body), len(body))
        with zipfile.ZipFile(io.BytesIO(G.rebuild(G.listed(io.BytesIO(z), len(z))[0]))) as again:
            self.assertEqual({x: again.read(x) for x in again.namelist()}, NOTES)

    def test_one_broken_header_does_not_hide_the_others(self):
        body = parts(zipped({'run.ps1': SCRIPT}))[0]
        bad = b'PK\3\4' + struct.pack('<HHHIIIIHH', 20, 8, 0, 0, 0, 0, 0, 5, 60000) + b'a.txt'
        self.assertIn(rate('a.zip', body + bad)['level'], RISKY)

    def test_many_small_ones_take_no_time(self):
        one = b'PK\3\4' + struct.pack('<HHHIIIIHH', 20, 8, 0, 0, 0, 0, 0, 1, 0) + b'a' + b'x' + b'PK\7\x08' + struct.pack('<III', 0, 1, 1)
        z = one * 3000 + one[:31] + bytes(40_000_000)
        start = time.perf_counter()
        G.broken_off(io.BytesIO(z), len(z))
        self.assertLess(time.perf_counter() - start, 8)


class Ordinary(unittest.TestCase):
    def hidden(self, z):
        f = io.BytesIO(z)
        with zipfile.ZipFile(f) as zf:
            spans = []
            for i in zf.infolist():
                nl, el = struct.unpack_from('<HH', z, i.header_offset + 26)
                spans.append((i.header_offset, i.header_offset + 30 + nl + el + i.compress_size))
            return G.unlisted(f, spans, zf.start_dir)

    def test_nothing_is_missing(self):
        inner = zipped({'run.ps1': CLEAN})
        stored = io.BytesIO()
        with zipfile.ZipFile(stored, 'w', zipfile.ZIP_STORED) as z:
            z.writestr('inner.zip', inner)
        for k, z in (('plain', zipped(NOTES)), ('streamed', streamed(NOTES)), ('zip in a zip', stored.getvalue()), ('padding in front', bytes(4000) + zipped(NOTES)), ('empty', end(0, 0, 0))):
            with self.subTest(k):
                self.assertEqual(self.hidden(z), ([], True))

    def test_rebuilt_as_it_was(self):
        for z in (zipped(NOTES), streamed(NOTES)):
            found, whole = G.unlisted(io.BytesIO(z), [], len(z))
            with zipfile.ZipFile(io.BytesIO(G.rebuild(found))) as again:
                self.assertEqual({n: again.read(n) for n in again.namelist()}, NOTES)
            self.assertTrue(whole)


class Limits(unittest.TestCase):
    def test_made_to_take_long(self):
        head = b'PK\3\4' + struct.pack('<HHHIIIIHH', 20, 8, 8, 0, 0, 0, 0, 1, 0) + b'a'
        for k, piece in (('no names', b'PK\3\4'), ('headers only', head), ('bad data', head + b'\xff' * 9), ('good data', head + b'\x03\x00'),
                         ('no end in sight', head + b'\0' + struct.pack('<HH', 5000, 5000 ^ 0xFFFF) + bytes(900))):
            with self.subTest(k):
                b, t = piece * (6 * G.MB // len(piece)), time.perf_counter()
                found, whole = G.unlisted(io.BytesIO(b), [], len(b))
                self.assertLess(time.perf_counter() - t, 3)
                self.assertLessEqual(len(found), G.COUNT_MAX)

    def test_a_download_that_broke_off(self):
        files = {**NOTES, 'a.ps1': CLEAN, 'b.js': b'var a = 1;\n' * 400, 'c.bin': bytes(range(256)) * 40}
        for how, z in (('sized', zipped(files)), ('streamed', streamed(files)), ('not packed', streamed(files, zipfile.ZIP_STORED))):
            listed = z.index(b'PK\1\2')
            for k in list(range(40, listed - 1, 61)) + [listed + 9, listed + 70, len(z) - 30, len(z) - 5]:
                with self.subTest(how, cut=k, of=len(z)):
                    r = rate('a.zip', z[:k])
                    self.assertLess(r['score'], 20, why(r))
                    self.assertTrue(r['incomplete'])

    def test_lengths_behind_the_data_in_both_forms(self):
        for form in ('<IQQ', '<III'):
            one = lambda name, data: b'PK\3\4' + struct.pack('<HHHIIIIHH', 45, 8, 0, 0, 0, 0, 0, len(name), 0) + name + data + b'PK\7\x08' + struct.pack(form, 1, len(data), len(data))
            z = one(b'a.png', b'1' * 300) + one(b'b.dll', b'2' * 400)
            self.assertFalse(G.broken_off(io.BytesIO(z), len(z)))
            for k in (200, 360, 500, len(z) - 30):
                self.assertTrue(G.broken_off(io.BytesIO(z[:k]), k), (form, k))

    def test_an_app_package_that_broke_off(self):
        z = zipped({'AppxManifest.xml': b'<Package/>', 'a.exe': b'just text', 'b.dat': os.urandom(3000), 'AppxSignature.p7x': b'PKCX'})
        self.assertNotIn('without a signature', why(rate('a.msix', z[:2000])))
        self.assertIn('without a signature', why(rate('a.msix', zipped({'AppxManifest.xml': b'<Package/>', 'a.exe': b'just text'}))))

    def test_what_is_there_of_it_is_checked(self):
        z = zipped({'run.ps1': SCRIPT, 'c.bin': os.urandom(9000)})
        self.assertIn(rate('a.zip', z[:-5000])['level'], RISKY)
        z = zipped({'c.txt': b'x', 'run.ps1': SCRIPT + b'\r\n# ' + os.urandom(3000).hex().encode()})        # (the last one, only half of it there)
        self.assertIn(rate('a.zip', z[:-1500])['level'], RISKY)

    def test_a_whole_one_without_a_list_did_not_break_off(self):
        for z in (zipped(NOTES), streamed(NOTES)):
            b = z[:z.index(b'PK\1\2')]
            self.assertFalse(G.broken_off(io.BytesIO(b), len(b)))
            self.assertTrue(G.broken_off(io.BytesIO(b[:-30]), len(b) - 30))
            self.assertTrue(G.broken_off(io.BytesIO(b'in front' + b[:-30]), len(b) - 22))
        self.assertFalse(G.broken_off(io.BytesIO(b''), 0))
        b = zipped({'a.ps1': CLEAN})
        self.assertIn('from its own list', why(rate('a.zip', b[:b.index(b'PK\1\2')])))

    def test_what_was_not_read_is_said(self):
        head = b'PK\3\4' + struct.pack('<HHHIIIIHH', 20, 0, 0, 0, 0, 1, 1, 1, 0) + b'ab'
        self.assertFalse(G.unlisted(io.BytesIO(head * (G.COUNT_MAX + 1)), [], len(head) * (G.COUNT_MAX + 1))[1])
        self.assertTrue(rate('a.zip', head * (G.COUNT_MAX + 1) + end(0, 0, 0))['incomplete'])


if __name__ == '__main__':
    unittest.main()
