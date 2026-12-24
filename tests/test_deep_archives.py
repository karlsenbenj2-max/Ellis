# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Riza Karlsen
"""Archives, looked at closely: .bz2 files, .gz files with a wrong end or another name stored inside, .gz files made of
thousands of empty parts, zip entries with two names, files on a malware list inside every kind of archive, and the
total of a zip that holds a few ordinary scripts.

Every fixture is harmless text, built in memory or in a temporary folder; nothing is run."""
import bz2
import gzip
import io
import lzma
import os
import struct
import subprocess
import tarfile
import threading
import time
import unittest
import zipfile
import zlib
from unittest import mock

from tests import _env
from tests import benign_corpus as BC
from tests.test_bypasses import BAD, scan, why, write, zip_bytes
from tests.test_dotnet_bundle import bundle
from tests.test_electron_code import asar
import engine as E

RUN = BAD.encode()
GOOD = b'Minutes of the allotment society, spring meeting.\r\n'
MB = 1024 * 1024
PACK = {'gz': lambda b: gzip.compress(b, mtime=0), 'bz2': bz2.compress, 'xz': lzma.compress}


def rate(name, data, ctx=None):
    r = E.new_result(name, len(data))
    E.analyze_blob(r, name, data, ctx or E.new_ctx(), 0)
    return E.finalize(r)


def tar(files):
    b = io.BytesIO()
    with tarfile.open(fileobj=b, mode='w', format=tarfile.USTAR_FORMAT) as t:
        for name, data in files:
            ti = tarfile.TarInfo(name)
            ti.size = len(data)
            t.addfile(ti, io.BytesIO(data))
    return b.getvalue()


def names(r):
    return [m['name'] for m in r['members']]


def noise(n):
    """Bytes that do not pack well, the same ones on every run."""
    out, x = bytearray(), b'seed'
    while len(out) < n:
        x = E.hashlib.sha256(x).digest()
        out += x
    return bytes(out[:n])


class Compressed(unittest.TestCase):
    def test_the_same_contents_rate_the_same_in_gz_bz2_and_xz(self):
        bad_tar, good_tar = tar([('readme.txt', GOOD), ('run.bat', RUN)]), tar([('readme.txt', GOOD)])
        for kind, pack in PACK.items():
            with self.subTest(kind):
                for name, data in ((f'x.tar.{kind}', bad_tar), (f'run.bat.{kind}', RUN)):
                    r = rate(name, pack(data))
                    self.assertEqual(names(r), ['run.bat'])
                    self.assertGreaterEqual(r['score'], 45, why(r))
                    self.assertFalse(r['incomplete'], why(r))
                for name, data in ((f'x.tar.{kind}', good_tar), (f'notes.txt.{kind}', GOOD)):
                    r = rate(name, pack(data))
                    self.assertEqual((r['score'], r['verdict']), (0, 'No threats found'), why(r))

    def test_bz2_from_disk_and_inside_a_zip(self):
        packed = bz2.compress(tar([('run.bat', RUN)]))
        r = scan(write(os.path.join(_env.work_dir('bz2'), 'x.tbz2'), packed))
        self.assertEqual((r['kind'], names(r)), ('bz2', ['run.bat']))
        self.assertGreaterEqual(r['score'], 45, why(r))
        r = rate('outer.zip', zip_bytes([('x.tbz2', packed)]))
        self.assertGreaterEqual(r['score'], 45, why(r))
        r = rate('outer.tar', tar([('x.tbz2', packed)]))            # a tar opens only names it knows
        self.assertGreaterEqual(r['score'], 45, why(r))

    def test_several_parts_and_zeros_at_the_end_are_ordinary(self):
        for kind, pack in PACK.items():
            with self.subTest(kind):
                r = rate(f'run.bat.{kind}', pack(b'rem a\r\n') + pack(RUN) + bytes(512))
                self.assertGreaterEqual(r['score'], 45, why(r))
                self.assertFalse(r['incomplete'], why(r))
                r = rate(f'notes.txt.{kind}', pack(GOOD) + pack(GOOD))
                self.assertEqual(r['verdict'], 'No threats found', why(r))
                self.assertIn(f'-> {2 * len(GOOD)} B', r['details']['archive'])

    def test_a_large_file_comes_out_whole(self):
        data = noise(3 * MB) + bytes(6 * MB) + noise(100)
        for kind, pack in PACK.items():
            with self.subTest(kind):
                self.assertTrue(b''.join(E._stream_chunks(kind, io.BytesIO(pack(data)))) == data)


class WrongEnds(unittest.TestCase):
    def ends(self, kind, data):
        whole = PACK[kind](data)
        index = (struct.unpack('<I', whole[-8:-4])[0] + 1) * 4      # .xz: 12 bytes of footer, the index, the checksum
        at = {'gz': -8, 'bz2': -5, 'xz': -13 - index}[kind]
        flipped = bytearray(whole)
        flipped[at] ^= 1
        return {'junk': whole + b'junk', 'checksum': bytes(flipped)}

    def test_what_was_unpacked_before_the_error_is_checked_and_the_gap_is_said(self):
        for kind in PACK:
            for name, data in ((f'x.tar.{kind}', tar([('run.bat', RUN)])), (f'run.bat.{kind}', RUN)):
                for what, packed in self.ends(kind, data).items():
                    with self.subTest(name=name, what=what):
                        r = rate(name, packed)
                        self.assertEqual(names(r), ['run.bat'], why(r))
                        self.assertGreaterEqual(r['score'], 45, why(r))
                        self.assertTrue(r['incomplete'])

    def test_harmless_ones_stay_low_and_say_so(self):
        for kind in PACK:
            for name, data in ((f'x.tar.{kind}', tar([('notes.txt', GOOD)])), (f'notes.txt.{kind}', GOOD)):
                packed = self.ends(kind, data)
                packed['cut'] = PACK[kind](data)[:-12]
                for what, p in packed.items():
                    with self.subTest(name=name, what=what):
                        r = rate(name, p)
                        self.assertEqual((r['level'], r['verdict']), ('low', 'Could not fully scan'), why(r))

    def test_not_a_byte_is_lost_before_a_wrong_checksum(self):
        for kind in PACK:
            for data in (b'x', GOOD, noise(70000), bytes(5 * MB) + GOOD):
                with self.subTest(kind=kind, size=len(data)):
                    got = b''
                    with self.assertRaises(E._BadStream):
                        for c in E._stream_chunks(kind, io.BytesIO(self.ends(kind, data)['checksum'])):
                            got += c
                    self.assertTrue(got == data, (len(got), len(data)))

    def test_an_error_in_the_middle_keeps_the_part_before_it(self):
        data = RUN + noise(400000)
        for kind, pack in dict(PACK, bz2=lambda b: bz2.compress(b, 1)).items():       # 1: blocks of 100 KB
            with self.subTest(kind):
                packed = bytearray(pack(data))
                i = len(packed) // 2
                packed[i:i + 64] = b'\xff' * 64
                r = rate(f'run.bat.{kind}', bytes(packed))
                self.assertIn('damaged', why(r))
                self.assertGreaterEqual(r['score'], 45, why(r))


class ManyEmptyParts(unittest.TestCase):
    EMPTY = gzip.compress(b'', mtime=0)

    def test_stop_and_the_time_limit_end_it(self):
        data = self.EMPTY * 300000
        ctx = E.new_ctx()
        ctx['cancel'] = threading.Event()
        ctx['cancel'].set()
        for c in (ctx, E.new_ctx(seconds=0.2)):
            t = time.perf_counter()
            r = rate('x.gz', data, c)
            self.assertLess(time.perf_counter() - t, 2)
            self.assertTrue(r['incomplete'])
            self.assertFalse(r['bomb'], why(r))

    def test_a_script_behind_empty_parts_is_found(self):
        r = rate('run.bat.gz', self.EMPTY * 2000 + gzip.compress(RUN))
        self.assertGreaterEqual(r['score'], 45, why(r))


def gz_named(stored, data, extra=b''):
    c = zlib.compressobj(9, zlib.DEFLATED, -15)
    return b'\x1f\x8b\x08' + bytes([8 | (4 if extra else 0)]) + bytes(6) + \
        (struct.pack('<H', len(extra)) + extra if extra else b'') + stored.encode('latin1') + b'\0' + \
        c.compress(data) + c.flush() + struct.pack('<II', zlib.crc32(data), len(data))


class StoredName(unittest.TestCase):
    def test_a_script_under_its_stored_name(self):
        for packed in (gz_named('invoice.bat', RUN), gz_named('..\\x\\invoice.bat', RUN, extra=b'ab\x02\x00xx')):
            r = rate('invoice.gz', packed)
            self.assertEqual(names(r), ['invoice.bat'])
            self.assertGreaterEqual(r['score'], 45, why(r))

    def test_an_archive_only_its_stored_name_shows(self):
        inside = b'x' * 50 + zip_bytes([('run.bat', RUN)]) + b'y' * 50      # a zip by its name, not by its first bytes
        self.assertEqual((E.sniff(inside, 'invoice'), E.sniff(inside, 'invoice.zip')), ('other', 'zip'))
        r = rate('invoice.gz', gz_named('invoice.zip', inside))
        self.assertGreaterEqual(r['score'], 45, why(r))

    def test_the_outer_name_still_counts(self):
        r = rate('run.bat.gz', gz_named('notes.html', RUN))
        self.assertEqual(names(r), ['run.bat'])
        self.assertGreaterEqual(r['score'], 45, why(r))

    def test_a_renamed_harmless_one_adds_nothing(self):
        for outer, stored, data in (('backup.gz', 'tidy.bat', b'@echo off\r\necho done\r\n'), ('page.gz', 'index.html', b'<p>Hello</p>'),
                                    ('notes.gz', 'minutes.txt', GOOD), ('x.gz', '', GOOD), ('y.gz', 'a' * 3000, GOOD)):
            r = rate(outer, gz_named(stored, data))
            self.assertEqual((r['score'], r['verdict']), (0, 'No threats found'), (outer, why(r)))


class Listed(unittest.TestCase):
    """A harmless text put on the list for the test."""
    TEXT = b'@echo off\r\necho a harmless line for the list\r\n'

    def boxes(self, data):
        t = tar([('run.bat', data)])
        yield 'a.zip', zip_bytes([('run.bat', data)])
        yield 'a.tar', t
        yield 'a.tar.gz', PACK['gz'](t)
        for kind, pack in PACK.items():
            yield 'run.bat.' + kind, pack(data)
        yield 'a.asar', asar({'run.bat': data + b' ' * (64 - len(data))})

    def test_a_listed_file_is_named_in_every_archive(self):
        body = self.TEXT + b' ' * (64 - len(self.TEXT))
        with mock.patch.object(E, 'INTEL_HASHES', {E.hashlib.sha256(body).hexdigest()}):
            for name, data in self.boxes(body):
                with self.subTest(name):
                    r = rate(name, data)
                    self.assertEqual(r['verdict'], 'Reported as malware', why(r))
        for name, data in self.boxes(body):
            self.assertEqual(rate(name, data)['level'], 'low', name)

    def test_in_a_dotnet_app(self):
        with mock.patch.object(E, 'INTEL_HASHES', {E.hashlib.sha256(self.TEXT).hexdigest()}):
            data = bytes(bundle([('run.bat', self.TEXT, 1)]))
            r = rate('App.exe', data, dict(E.new_ctx(), aegis=False))
        self.assertTrue(r['known_malware'], why(r))

    @unittest.skipUnless(E.IS_WINDOWS and os.path.isfile(E.TAR_EXE), "needs Windows' tar.exe")
    def test_in_a_7z(self):
        d = _env.work_dir('listed')
        write(os.path.join(d, 'run.bat'), self.TEXT)
        subprocess.run([E.TAR_EXE, '--format', '7zip', '-cf', 'a.7z', 'run.bat'], cwd=d, check=True, timeout=60)
        with mock.patch.object(E, 'INTEL_HASHES', {E.hashlib.sha256(self.TEXT).hexdigest()}):
            r = scan(os.path.join(d, 'a.7z'))
        self.assertEqual(r['verdict'], 'Reported as malware', why(r))


def up_field(raw, name):
    body = b'\x01' + struct.pack('<I', zlib.crc32(raw.encode('cp437'))) + name.encode()
    return b'\x01\x00\x00\x00' + struct.pack('<HH', 0x7075, len(body)) + body


def two_names(raw, name, data, where='both'):
    """A zip with one entry whose Unicode name (field 0x7075) is another one than its plain name."""
    b = io.BytesIO()
    zi = zipfile.ZipInfo(raw)
    zi.extra = up_field(raw, name)
    with zipfile.ZipFile(b, 'w') as z:
        z.writestr(zi, data)
    out, mark = bytearray(b.getvalue()), b'\x75\x70'
    first = out.find(mark)
    if where == 'list':                     # only in the list at the end, not in the entry's own header
        out[first:first + 2] = b'zz'
    elif where == 'header':
        i = out.find(mark, first + 2)
        out[i:i + 2] = b'zz'
    return bytes(out)


class TwoNames(unittest.TestCase):
    def test_a_script_is_checked_whichever_name_says_so(self):
        for where in ('both', 'list', 'header'):
            for raw, name in (('run.bat', 'readme.txt'), ('readme.txt', 'run.bat')):
                with self.subTest(where=where, raw=raw):
                    r = rate('x.zip', two_names(raw, name, RUN, where))
                    self.assertGreaterEqual(r['score'], 45, why(r))
                    self.assertEqual(names(r), ['run.bat'])
                    self.assertIn('second name', why(r))
                    self.assertIn('contains 1 program/script file(s)', why(r))

    def test_the_second_name_is_found_behind_other_fields(self):
        field = up_field('readme.txt', 'run.bat')[4:]
        decoy = b'zz' + struct.pack('<H', len(field)) + b'zz' + field[2:]
        for before in (b'', decoy, b'zz\x00\x00', up_field('other.txt', 'a.txt')):
            self.assertEqual(E.zip_unicode_name(b'readme.txt', before + field), 'run.bat')
        for broken in (b'', b'up', b'up\xff\xff', field[:7], decoy, up_field('other.txt', 'run.bat')):
            self.assertEqual(E.zip_unicode_name(b'readme.txt', broken), '')

    def test_the_text_names_the_harmless_name(self):
        packed = bytearray(two_names('run.cmd', 'run.bat', RUN))
        first = packed.find(b'run.bat')
        packed[first:first + 7] = b'run.txt'                                # the entry's own header says a third one
        self.assertIn('has a second name, "run.txt"', why(rate('x.zip', bytes(packed))))

    def test_the_parts_of_an_office_document_are_found_by_their_plain_name(self):
        rels = ('<Relationships><Relationship Id="r1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/'
                'attachedTemplate" Target="https://example.invalid/a.dotm" TargetMode="External"/></Relationships>').encode()
        part = 'word/_rels/settings.xml.rels'
        plain = rate('letter.docx', zip_bytes([(part, rels)]))
        self.assertIn('remote template', why(plain))
        for name in ('word/note.txt', 'word/note.html'):
            self.assertIn('remote template', why(rate('letter.docx', two_names(part, name, rels))))

    def test_both_names_are_interesting(self):
        r = rate('x.zip', two_names('run.ps1', 'run.bat', b'echo hello'))
        self.assertEqual((r['level'], len(r['members'])), ('low', 1), why(r))
        self.assertNotIn('second name', why(r))

    def test_the_same_name_in_other_letters_is_ordinary(self):
        for raw, name in (('r_sum_.txt', 'r\u00e9sum\u00e9.txt'), ('a_o.bat', 'a\u00f1o.bat'), ('____.docx', '\u65e5\u672c\u8a9e.docx')):
            plain = rate('x.zip', zip_bytes([(raw, b'echo hello')]))
            r = rate('x.zip', two_names(raw, name, b'echo hello'))
            self.assertEqual(r['score'], plain['score'], why(r))


def member(score, kind='script', **more):
    return dict(E.new_result('a.zip!f' + str(score)), score=score, kind=kind, level=E.level_of(score),
                reasons=[(score, 'something was seen', False)], **more)


def total(members, app=False):
    r = E.new_result('a.zip')
    E.merge_members(r, members, app)
    return sum(p for p, _, _ in r['reasons'])


class Totals(unittest.TestCase):
    def test_a_project_with_a_few_medium_scripts_is_not_high(self):
        d = _env.work_dir('project')
        BC.build(d)
        medium = []
        for n in ('nightly-maintenance.ps1', 'install-dev-tools.ps1'):
            with open(os.path.join(d, n), 'rb') as f:
                medium.append((n, f.read()))
        medium.append(('tools/setup.ps1', medium[1][1] + b'\n# another one\n'))
        self.assertTrue(all(20 <= rate(n, b)['score'] < 45 for n, b in medium))
        r = rate('project.zip', zip_bytes([('README.txt', GOOD)] + medium))
        self.assertEqual(r['level'], 'medium', (r['score'], why(r)))

    def test_mild_files_share_30_points(self):
        for m in ([25, 20, 20], [40, 40], [44, 44, 44], [40, 5, 5, 5]):
            self.assertLessEqual(total([member(s) for s in m]), 30, m)
        self.assertLessEqual(total([member(40, 'pe'), member(40), member(40)]), 30)

    def test_what_is_serious_by_itself_still_counts_in_full(self):
        self.assertEqual(total([member(60), member(40), member(40)]), 54 + 30)
        self.assertEqual(total([member(40)]), 36)                       # the one file a small archive is about
        self.assertEqual(total([member(40), member(0), member(0)]), 36)
        hard = member(40)
        hard['reasons'] = [(40, 'a rule match', True)]
        self.assertEqual(total([hard, member(40), member(40)]), 36 + 30)

    def test_programs_and_app_code_keep_their_19(self):
        self.assertEqual(total([member(80, 'pe'), member(70, 'pe')]), 19)
        self.assertEqual(total([member(40), member(40)], app=True), 19)


if __name__ == '__main__':
    unittest.main()
