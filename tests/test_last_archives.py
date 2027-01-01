# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Riza Karlsen
"""Archives and installers once more, after all fixes since 1.7.9 were joined: which files inside count, cabinets that
Windows reads and tar.exe does not, cabinets among a program's own resources, and drivers inside a download.

Every fixture is harmless: text, random bytes, or a program whose code is one 'ret'. Nothing is run."""
import os
import random
import struct
import subprocess
import unittest
import zlib
from unittest import mock

from tests import _env
from tests.test_bypasses import BAD, iso, why, write, zip_bytes
from tests.test_deep_archives import member
from tests.test_deep_installers_images import DISGUISED, MAKECAB, NEEDS_TAR, NO_AEGIS, PROG, cabinet, msi, noise
from tests.test_fp_fixes import TOOLKIT, pe
import engine as E

MB = 1024 * 1024
RUN = BAD.encode()
TEXTS = [(f'{n}.txt', b'hello ' * 50) for n in ('one', 'two', 'three')]


def merged(members):
    r = E.new_result('a.zip')
    E.merge_members(r, members)
    return E.finalize(r)


def odd_dll(n):
    """Looks packed and imports a lot: many points, none of them hard evidence."""
    return pe(TOOLKIT + ['SetThreadContext', 'QueueUserAPC', 'CryptUnprotectData', 'InternetReadFile', 'IsDebuggerPresent',
                         'CheckRemoteDebuggerPresent', 'OutputDebugStringW', f'Name{n}']).replace(b'.edata\0\0', b'UPX1\0\0\0\0')


def mszip(files):
    """A cabinet packed with MSZIP: [(name, bytes)]."""
    body = b''.join(b for _, b in files)
    c = zlib.compressobj(9, zlib.DEFLATED, -15)
    packed = b'CK' + c.compress(body) + c.flush()
    at, rows = 0, b''
    for name, b in files:
        rows += struct.pack('<IIHHHH', len(b), at, 0, 0, 0, 0x20) + name.encode() + b'\0'
        at += len(b)
    start = 44 + len(rows)
    return (struct.pack('<4sIIIIIBBHHHHH', b'MSCF', 0, start + 8 + len(packed), 0, 44, 0, 3, 1, 1, len(files), 0, 0, 0)
            + struct.pack('<IHH', start, 1, 1) + rows + struct.pack('<IHH', 0, len(packed), len(body)) + packed)


def with_resources(data):
    """PROG with one more section, which holds `data` and is named as the place of the program's resources."""
    b = bytearray(PROG)
    e = struct.unpack_from('<I', b, 0x3c)[0]
    n = struct.unpack_from('<H', b, e + 6)[0]
    struct.pack_into('<H', b, e + 6, n + 1)
    opt = e + 24
    size = len(data) + -len(data) % 512
    struct.pack_into('<II', b, opt + 96 + 16, 0x5000, len(data))
    struct.pack_into('<I', b, opt + 56, 0x5000 + size + -size % 4096)
    struct.pack_into('<8sIIIIIIHHI', b, opt + 224 + 40 * n, b'.rsrc', size, 0x5000, size, len(b), 0, 0, 0, 0, 0x40000040)
    return bytes(b) + data.ljust(size, b'\0')


def listed_again(cab, old, new):
    """The cabinet with one more entry: the data of `old` once more, under the name `new`, right behind it."""
    b = bytearray(cab)
    at, folders, count = struct.unpack_from('<I', b, 16)[0], *struct.unpack_from('<HH', b, 26)
    p = at
    while True:
        end = b.index(0, p + 16)
        if bytes(b[p + 16:end]) == old.encode():
            break
        p = end + 1
    row = bytes(b[p:p + 16]) + new.encode() + b'\0'
    b[end + 1:end + 1] = row
    struct.pack_into('<I', b, 8, len(b))
    struct.pack_into('<H', b, 28, count + 1)
    for i in range(folders):
        struct.pack_into('<I', b, 36 + 8 * i, struct.unpack_from('<I', b, 36 + 8 * i)[0] + len(row))
    return bytes(b)


class Folder(unittest.TestCase):
    def setUp(self):
        self.d = _env.work_dir('last-archives')

    def rate(self, name, data):
        r = next(iter(E.scan_files([write(os.path.join(self.d, name), data)], NO_AEGIS)))
        self.assertFalse([n for n in os.listdir(E.APP_DIR) if n.startswith('unpack-')])
        return r


class WhatCounts(Folder):
    def test_odd_programs_do_not_push_out_the_worst_file(self):
        dlls = [(f'lib{n}.dll', odd_dll(n)) for n in range(3)]
        for name, make in (('a.zip', zip_bytes), ('a.iso', lambda files: iso(dict(files)))):
            run = RUN.splitlines()[1]                                  # (one of its two acts: High, and less than what the odd programs get)
            alone, r = self.rate(name, make([('run.bat', run)] + TEXTS)), self.rate(name, make([('run.bat', run)] + TEXTS + dlls))
            self.assertGreater(min(m['score'] for m in r['members'] if m['name'].endswith('.dll')),
                               max(m['score'] for m in r['members'] if m['name'] == 'run.bat'))
            self.assertEqual(alone['level'], 'high', why(alone))
            self.assertIn(r['level'], ('high', 'critical'), why(r))
            self.assertIn('contains "run.bat"', why(r))

    def test_known_malware_and_bombs_always_count(self):
        soft = [member(100, 'pe') for _ in range(3)]
        for what in ('known_malware', 'bomb'):
            r = merged(soft + [dict(member(90), **{what: True})])
            self.assertTrue(r[what])
            self.assertIn(r['level'], ('high', 'critical'))
        hard = [dict(member(100), reasons=[(100, 'a rule match', True)]) for _ in range(4)]
        r = merged(hard + [dict(member(90), path='a.zip!the-one', known_malware=True)])
        self.assertIn('the-one', why(r))

    def test_what_shares_its_points_adds_no_more_than_before(self):
        soft = [member(100, 'pe') for _ in range(3)]
        self.assertEqual(merged(soft + [member(40), member(40), member(40)])['score'], 19)
        self.assertEqual(merged([member(100, 'pe') for _ in range(9)])['score'], 19)
        many = merged([dict(member(60), path=f'a.zip!{n}') for n in range(9)])
        self.assertEqual([p for p, _, _ in many['reasons']], [54] * 3)
        self.assertEqual(sum(p for p, _, _ in merged([member(20 + n) for n in range(9)])['reasons']), 30)

    def test_the_same_for_the_add_ons_of_an_app(self):
        a = E.AddOns(E.new_ctx())
        a.risky = [(f'{n}.node', dict(member(100, 'pe'), sha256=str(n))) for n in range(3)] + \
            [('bad.node', dict(member(90, 'pe'), sha256='x', known_malware=True))]
        r = dict(E.new_result('app.exe'), app_code=0)
        a.reasons(r, E.AppCode())
        self.assertTrue(r['known_malware'])
        self.assertIn('bad.node', why(r))


class Cabinets(Folder):
    @NEEDS_TAR
    @unittest.skipUnless(os.path.isfile(MAKECAB), "needs Windows' makecab.exe")
    def test_a_big_cabinet_packed_with_lzx_is_read_whole(self):
        # tar.exe breaks off in both when it gets them in small pieces: in the first through a pipe, in the second also
        # from a file.
        for seed, count in ((8, 6), (5, 10)):
            d = _env.work_dir('lzx')
            rnd = random.Random(seed)
            lines = ['.OPTION EXPLICIT', '.Set CabinetNameTemplate=a.cab', f'.Set DiskDirectoryTemplate="{d}"', '.Set MaxDiskSize=0',
                     '.Set Cabinet=on', '.Set Compress=on', '.Set CompressionType=LZX', '.Set CompressionMemory=21',
                     f'.Set RptFileName="{d}\\a.rpt"', f'.Set InfFileName="{d}\\a.inf"']
            for n in range(count):
                data = bytes(rnd.choices(b'abcdefgh\0\0\0\0\xe8\x55\x8b', k=300_000))
                lines.append(f'"{write(os.path.join(d, f"f{n:02}.dat"), data)}"')
            ddf = write(os.path.join(d, 'a.ddf'), '\r\n'.join(lines) + '\r\n')
            subprocess.run([MAKECAB, '/F', ddf], check=True, capture_output=True, cwd=d)
            with open(os.path.join(d, 'a.cab'), 'rb') as f:
                z = f.read()
            self.assertEqual(struct.unpack_from('<H', z, 42)[0] & 15, 3)            # LZX
            z = listed_again(z, 'f00.dat', 'zzz.dat')
            r = self.rate('b.cab', z)
            self.assertEqual((r['details']['entries'], r['incomplete']), (str(count), False), why(r))
            r = self.rate('p.msi', msi([('Cabs.a', z)]))
            self.assertFalse(r['incomplete'], why(r))

    @NEEDS_TAR
    def test_every_name_of_the_same_data_is_looked_at(self):
        kinds = ['setup.exe', 'setup.dll', 'setup.scr', 'setup.com', 'setup.cpl', 'setup.sys', 'run.bat']
        z = cabinet([(n, 0, RUN) for n in kinds], RUN)
        for name, data in (('a.cab', z), ('p.msi', msi([('Cabs.a', z)]))):
            r = self.rate(name, data)
            self.assertEqual(r['level'], 'critical', why(r))
            self.assertIn('run.bat', why(r))
        self.assertIn('contains 7 program/script', why(self.rate('a.cab', z)))

    @NEEDS_TAR
    def test_every_name_of_the_same_data_is_judged(self):
        r = self.rate('a.cab', cabinet([('a.txt', 0, b'hello'), ('..\\..\\b.txt', 0, b'hello')], b'hello'))
        self.assertIn('outside the extraction folder', why(r))

    @NEEDS_TAR
    def test_names_left_out_for_lack_of_time_are_said(self):
        p = write(os.path.join(self.d, 'a.cab'), cabinet([('a.js', 0, b'hello'), ('a.bat', 0, b'hello')], b'hello'))
        r, ctx = E.new_result(p), dict(E.new_ctx(), aegis=False)
        with mock.patch.object(E, 'analyze_blob', side_effect=lambda *a, **k: ctx.update(deadline=0)):
            E.analyze_cab(r, p, ctx, 0)
        self.assertTrue(r['incomplete'])
        self.assertIn('was not checked (time/size limit)', why(r))

    @NEEDS_TAR
    def test_header_bytes_that_windows_ignores(self):
        for at in (4, 12, 20):
            stored, packed = bytearray(cabinet([('run.bat', 0, RUN)], RUN)), bytearray(mszip([('run.bat', RUN)]))
            stored[at] = packed[at] = 1
            stored, packed = bytes(stored), bytes(packed)
            for name, data in (('a.cab', stored), ('p.msi', msi([('Cabs.a', stored)])), ('s.exe', PROG + packed),
                               ('t.exe', PROG + noise(3000) + packed)):
                r = self.rate(name, data)
                self.assertIn(r['level'], ('high', 'critical'), (at, name, why(r)))
                self.assertFalse(r['incomplete'], (at, name, why(r)))
            with open(os.path.join(self.d, 'a.cab'), 'rb') as f:
                self.assertEqual(f.read(), stored)                                  # only a copy is put right

    def test_the_letters_alone_are_not_a_cabinet(self):
        for data in (b'text with MSCF in it ' * 300, b'MSCF' + noise(5000)):
            r = self.rate('a.exe', PROG + data)
            self.assertNotIn('installer', r['details'])
            self.assertFalse(r['incomplete'], why(r))


class InTheProgram(Folder):
    @NEEDS_TAR
    def test_a_cabinet_among_the_resources_is_opened(self):
        """Windows' own IExpress makes such setups."""
        plain = self.rate('plain.exe', with_resources(b'\0' * 64 + noise(2000)))
        self.assertFalse(plain['incomplete'], why(plain))
        r = self.rate('a.exe', with_resources(b'\0' * 64 + mszip([('run.bat', RUN)]) + b'\0' * 9))
        self.assertIn(r['level'], ('high', 'critical'), why(r))
        self.assertIn('run.bat', str(r['members']) + why(r))
        r = self.rate('b.exe', with_resources(b'\0' * 64 + mszip([(DISGUISED, b'MZ' + bytes(400))]) + b'\0' * 9))
        self.assertIn('installer', r['details'])        # (a setup unpacks its files itself: the name alone is odd at most there)

    @NEEDS_TAR
    def test_an_ordinary_one_adds_nothing(self):
        plain = self.rate('plain.exe', with_resources(b'\0' * 64 + b'hello ' * 60))
        r = self.rate('a.exe', with_resources(b'\0' * 64 + mszip(TEXTS)))
        self.assertEqual((r['score'], r['incomplete']), (plain['score'], False), why(r))
        r = self.rate('b.exe', with_resources(b'\0' * 64 + b'MSCF\0\0\0\0 is how a cabinet starts'))
        self.assertEqual((r['score'], r['incomplete']), (plain['score'], False), why(r))

    @NEEDS_TAR
    def test_what_is_merely_odd_in_one_adds_nothing(self):
        """WdfCoInstaller, Microsoft's helper that comes with many drivers, keeps an old Windows update in there, and the
        programs in that have abilities that harmful ones have too. A driver download with it is not suspicious."""
        odd = odd_dll(1)
        self.assertGreaterEqual(self.rate('odd.dll', odd)['score'], 20)
        plain = self.rate('plain.exe', with_resources(b'\0' * 64 + noise(2000)))
        r = self.rate('a.exe', with_resources(b'\0' * 64 + mszip([('update.dll', odd), ('uninst.dll', odd_dll(2))]) + b'\0' * 9))
        self.assertEqual((r['score'], r['incomplete']), (plain['score'], False), why(r))
        self.assertIn('built in', r['details']['installer'])

    @NEEDS_TAR
    def test_one_that_cannot_be_opened_is_said_without_points(self):
        broken = bytearray(mszip(TEXTS))
        broken[60:] = noise(len(broken) - 60)
        plain = self.rate('plain.exe', with_resources(bytes(64) + noise(len(broken))))
        data = with_resources(bytes(64) + bytes(broken))
        r = self.rate('a.exe', data)
        self.assertTrue(r['incomplete'])
        self.assertEqual(r['score'], plain['score'], why(r))
        for flags in ('r', ''):                                         # '': it could not be checked for withdrawal
            r = E.new_result('a.exe')
            E.analyze_blob(r, 'a.exe', data, dict(E.new_ctx(), aegis=False), 0)
            E.apply_signature(r, 'Valid', 'Some Company', flags=flags)
            self.assertEqual(E.finalize(r)['incomplete'], not flags)
        with mock.patch.object(E, 'TAR_EXE', ''):
            self.assertTrue(self.rate('b.exe', data)['incomplete'])

    def test_damaged_headers_stop_nothing(self):
        good = with_resources(b'MSCF' + bytes(200))
        lo, hi = E.resource_part(good)
        self.assertEqual(good[lo:lo + 4], b'MSCF')
        self.assertEqual(hi, len(good))
        self.assertEqual(E.resource_part(PROG), (0, 0))
        for n in range(0, 0x400, 3):
            E.resource_part(good[:n])
        rnd = random.Random(3)
        for _ in range(500):
            b = bytearray(good)
            for _ in range(8):
                b[rnd.randrange(0x3c, 0x400)] = rnd.randrange(256)
            lo, hi = E.resource_part(bytes(b))
            self.assertLessEqual(hi, len(b))


class Drivers(Folder):
    def test_a_driver_in_a_download_is_ordinary(self):
        b = bytearray(PROG)
        struct.pack_into('<H', b, struct.unpack_from('<I', b, 0x3c)[0] + 24 + 68, 1)
        driver = bytes(b)
        with mock.patch.object(E, 'user_writable', return_value=True):              # whatever folder the tests run in
            r = self.rate('driver.zip', zip_bytes([('x64/net.sys', driver), ('x64/net.inf', b'[Version]\r\n'), ('readme.txt', b'hello')]))
            self.assertEqual(r['level'], 'low', why(r))
            self.assertNotIn('user folder', why(r) + str(r['members']))
            self.assertIn('kernel driver', str(r['members']))
            loose = self.rate('net!x.sys', driver)                                  # a '!' in its own name
            self.assertIn('kernel driver stored in a user folder', why(loose))


if __name__ == '__main__':
    unittest.main()
