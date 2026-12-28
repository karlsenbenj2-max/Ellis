# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Riza Karlsen
"""Looking inside installers: self-extracting programs (an archive glued after the program) and MSI packages
(cabinets inside a Compound File). Every fixture is harmless bytes made here: the "program" is a header with a
single 'ret' that is never run, and the archives are made with Windows' own tar.exe and makecab.exe."""
import io
import os
import struct
import subprocess
import unittest
import zipfile

from tests import _env
from tests.test_fp_fixes import pe
import engine as E

SETTINGS = {'defender': False, 'online': False}
SYS = os.path.join(os.environ.get('SystemRoot', r'C:\Windows'), 'System32')
DISGUISED = 'invoice.pdf.exe'
FAKE_PROG = b'MZ' + b'\x00' * 400                       # not a working program: nothing to run


def scan(path):
    return next(iter(E.scan_files([path], SETTINGS)))


def bad_payload_folder():
    d = _env.work_dir('payload')
    with open(os.path.join(d, DISGUISED), 'wb') as f:
        f.write(FAKE_PROG)
    return d


def contains_disguised(r):
    return any(DISGUISED in t for p, t, h in r['reasons'])


def ole_file(streams, ssz=512):
    """A minimal Compound File with the given big streams. The first stream's sectors are interleaved with the
    others' so it is not stored in one piece."""
    sectors, fat, dir_entries = [], [], []
    chains = []
    per = [[s[i:i + ssz].ljust(ssz, b'\x00') for i in range(0, len(s), ssz)] for s in streams]
    order = []
    longest = max(len(p) for p in per)
    for i in range(longest):                       # round-robin: stream sectors end up interleaved
        for n, p in enumerate(per):
            if i < len(p):
                order.append((n, i))
    first = {}
    pos = {}
    for idx, (n, i) in enumerate(order):
        sectors.append(per[n][i])
        pos[(n, i)] = idx
    fat = [0xFFFFFFFE] * len(sectors)
    for n, p in enumerate(per):
        for i in range(len(p)):
            fat[pos[(n, i)]] = pos[(n, i + 1)] if i + 1 < len(p) else 0xFFFFFFFE
        first[n] = pos[(n, 0)]
    # directory: root + one entry per stream, in one sector after the data
    def entry(name, typ, start, size):
        nm = name.encode('utf-16-le') + b'\x00\x00'
        e = bytearray(128)
        e[:len(nm)] = nm
        struct.pack_into('<H', e, 64, len(nm))
        e[66] = typ
        struct.pack_into('<III', e, 68, 0xFFFFFFFF, 0xFFFFFFFF, 0xFFFFFFFF)
        struct.pack_into('<IQ', e, 116, start, size)
        return bytes(e)
    dir_sec = len(sectors)
    ents = entry('Root Entry', 5, 0xFFFFFFFE, 0) + b''.join(entry(f's{n}', 2, first[n], len(s)) for n, s in enumerate(streams))
    for i in range(0, len(ents), ssz):
        sectors.append(ents[i:i + ssz].ljust(ssz, b'\x00'))
        fat.append(len(sectors) if i + ssz < len(ents) else 0xFFFFFFFE)
    fat_sec = len(sectors)
    n_fat = (len(fat) + 1 + ssz // 4 - 1) // (ssz // 4)
    fat += [0xFFFFFFFD] * n_fat
    fat += [0xFFFFFFFF] * (n_fat * (ssz // 4) - len(fat))
    for i in range(n_fat):
        sectors.append(struct.pack(f'<{ssz // 4}I', *fat[i * (ssz // 4):(i + 1) * (ssz // 4)]))
    hdr = bytearray(512)
    hdr[:8] = b'\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1'
    struct.pack_into('<HHHH', hdr, 24, 0x3e, 3, 0xFFFE, 9)
    struct.pack_into('<H', hdr, 32, 6)
    struct.pack_into('<I', hdr, 44, n_fat)
    struct.pack_into('<I', hdr, 48, dir_sec)
    struct.pack_into('<I', hdr, 56, 4096)
    struct.pack_into('<II', hdr, 60, 0xFFFFFFFE, 0)
    struct.pack_into('<II', hdr, 68, 0xFFFFFFFE, 0)
    difat = [fat_sec + i for i in range(n_fat)] + [0xFFFFFFFF] * (109 - n_fat)
    struct.pack_into('<109I', hdr, 76, *difat)
    return bytes(hdr) + b''.join(sectors)


class Helpers(unittest.TestCase):
    def test_ole_reader_follows_split_streams(self):
        a, b = os.urandom(9000), os.urandom(5000)
        self.assertEqual(sorted(E.ole_big_streams(ole_file([a, b]))), sorted([a, b]))

    def test_ole_reader_survives_junk(self):
        self.assertEqual(E.ole_big_streams(b'\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1' + os.urandom(3000)), [])
        self.assertEqual(E.ole_big_streams(b'not ole'), [])

    def test_image_end(self):
        self.assertGreater(E.pe_image_end(pe(['GetMessageW'], dll=False)), 0)
        self.assertEqual(E.pe_image_end(b'MZ' + b'\x00' * 100), 0)


class SelfExtractors(unittest.TestCase):
    def test_zip_glued_to_a_program(self):
        z = io.BytesIO()
        with zipfile.ZipFile(z, 'w') as zf:
            zf.write(os.path.join(bad_payload_folder(), DISGUISED), DISGUISED)
        p = os.path.join(_env.work_dir('sfx'), 'setup.exe')
        with open(p, 'wb') as f:
            f.write(pe(['GetMessageW'], dll=False) + b'\x00' * 5000 + z.getvalue())
        r = scan(p)
        self.assertEqual(r['details'].get('installer'), 'self-extracting ZIP archive')
        self.assertTrue(contains_disguised(r), r['reasons'])

    @unittest.skipUnless(os.path.isfile(os.path.join(SYS, 'tar.exe')), "needs Windows' tar.exe")
    def test_7z_glued_to_a_program(self):
        d = bad_payload_folder()
        z = os.path.join(_env.work_dir('sfx7'), 'p.7z')
        subprocess.run([os.path.join(SYS, 'tar.exe'), '--format', '7zip', '-cf', z, '-C', d, DISGUISED], check=True)
        p = os.path.join(os.path.dirname(z), 'setup.exe')
        with open(z, 'rb') as f, open(p, 'wb') as out:
            out.write(pe(['GetMessageW'], dll=False) + b'\x00' * 5000 + f.read())
        r = scan(p)
        self.assertEqual(r['details'].get('installer'), 'self-extracting 7Z archive')
        self.assertTrue(contains_disguised(r), r['reasons'])
        self.assertFalse([n for n in os.listdir(E.APP_DIR) if n.startswith('unpack-')])    # temporary copy gone

    def test_plain_program_has_no_payload(self):
        p = os.path.join(_env.work_dir('nosfx'), 'tool.exe')
        with open(p, 'wb') as f:
            f.write(pe(['GetMessageW'], dll=False) + os.urandom(8000))
        self.assertNotIn('installer', scan(p)['details'])


@unittest.skipUnless(os.path.isfile(os.path.join(SYS, 'makecab.exe')), "needs Windows' makecab.exe")
class Msi(unittest.TestCase):
    def test_cabinet_inside_msi_is_checked(self):
        for kind in ('msi', 'mst'):             # a package, and a file of changes to one
            with self.subTest(kind):
                self.cabinet_inside(kind)

    def cabinet_inside(self, kind):
        d = bad_payload_folder()
        cab = os.path.join(d, 'files.cab')
        subprocess.run([os.path.join(SYS, 'makecab.exe'), os.path.join(d, DISGUISED), cab], check=True,
                       capture_output=True)
        with open(cab, 'rb') as f:
            cabdata = f.read()
        p = os.path.join(_env.work_dir('msi'), 'package.' + kind)
        with open(p, 'wb') as f:
            f.write(ole_file([os.urandom(6000), cabdata.ljust(4096, b'\x00')]))
        r = scan(p)
        self.assertEqual(r['details'].get('installer'), '1 cabinet(s) of files inside')
        self.assertTrue(contains_disguised(r), r['reasons'])


if __name__ == '__main__':
    unittest.main()
