# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Riza Karlsen
"""Installers, disk images, big archives and e-mail after the review of 1.7.9: things carried where Ellis did not look
and did not say so, ordinary big archives called zip bombs, and mail that kept a scan busy past its time limit. Every
file here is harmless: text, zero or random bytes, or a program whose code is one 'ret'. Nothing is run."""
import io
import os
import random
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
from tests.test_bypasses import BAD, _rec, iso, scan, why, write, zip_bytes
from tests.test_dotnet_bundle import APP, bundle
from tests.test_fp_fixes import pe
from tests.test_more_containers import eml
import engine as E

MB = 1024 * 1024
SYS = os.path.join(os.environ.get('SystemRoot', r'C:\Windows'), 'System32')
MAKECAB = os.path.join(SYS, 'makecab.exe')
NO_AEGIS = {'defender': False, 'online': False, 'aegis': False}     # the hand-made programs look odd to Aegis
MARK = 'ellis-test-marker-0451'                                     # stands in for text on the threat list
DISGUISED = 'invoice.pdf.exe'
PROG = pe(['GetMessageW'], dll=False)
HELPER = pe(['GetMessageW'], dll=True)


def noise(n, seed=1):
    return random.Random(seed).randbytes(n)


def names(r):
    return [m['name'] for m in r.get('members') or []]


def cabinet(files, body):
    """A cabinet whose files are stored, not packed: [(name, where it starts in body, its bytes)]."""
    rows = b''.join(struct.pack('<IIHHHH', len(b), at, 0, 0, 0, 0x20) + name.encode() + b'\0' for name, at, b in files)
    start = 44 + len(rows)
    return (struct.pack('<4sIIIIIBBHHHHH', b'MSCF', 0, start + 8 + len(body), 0, 44, 0, 3, 1, 1, len(files), 0, 0, 0)
            + struct.pack('<IHH', start, 1, 0) + rows + struct.pack('<IHH', 0, len(body), len(body)) + body)


def msi(streams, root=''):
    """A small Compound File with the given streams ([(name, bytes)]); those under 4 KB go to the mini stream, as in
    every real one."""
    sectors, fat, ents = [], [], []

    def store(data):
        if not data:
            return 0xFFFFFFFE
        first, n = len(sectors), (len(data) + 511) // 512
        sectors.extend(data[i * 512:i * 512 + 512].ljust(512, b'\0') for i in range(n))
        fat.extend(list(range(first + 1, first + n)) + [0xFFFFFFFE])
        return first

    def entry(name, typ, start, size):
        nm = name.encode('utf-16-le') + b'\0\0'
        e = bytearray(128)
        e[:len(nm)] = nm
        struct.pack_into('<H', e, 64, len(nm))
        e[66] = typ
        struct.pack_into('<IQ', e, 116, start, size)
        return bytes(e)
    mini, mini_fat = b'', []
    for name, data in streams:
        if len(data) >= 4096:
            ents.append(entry(name, 2, store(data), len(data)))
        else:
            first, n = len(mini_fat), (len(data) + 63) // 64
            mini += data.ljust(n * 64, b'\0')
            mini_fat += list(range(first + 1, first + n)) + [0xFFFFFFFE]
            ents.append(entry(name, 2, first, len(data)))
    mini_fat += [0xFFFFFFFF] * (-len(mini_fat) % 128)
    table = store(struct.pack(f'<{len(mini_fat)}I', *mini_fat))
    directory = store(entry('Root Entry', 5, store(mini), len(mini)) + b''.join(ents))
    n_fat = 1
    while n_fat * 128 < len(fat) + n_fat:
        n_fat += 1
    at = len(sectors)
    full = fat + [0xFFFFFFFD] * n_fat
    full += [0xFFFFFFFF] * (n_fat * 128 - len(full))
    hdr = bytearray(512)
    hdr[:8] = b'\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1'
    struct.pack_into('<HHHHH', hdr, 24, 0x3e, 3, 0xFFFE, 9, 6)
    struct.pack_into('<II', hdr, 44, n_fat, directory)
    struct.pack_into('<IIIII', hdr, 56, 4096, table, len(mini_fat) // 128, 0xFFFFFFFE, 0)
    struct.pack_into('<109I', hdr, 76, *([at + i for i in range(n_fat)] + [0xFFFFFFFF] * (109 - n_fat)))
    return bytes(hdr) + b''.join(sectors) + struct.pack(f'<{len(full)}I', *full)


def seven_zip(files):
    """A 7z made by Windows' own tar.exe out of a tar on its input: no file per entry is written."""
    t = io.BytesIO()
    with tarfile.open(fileobj=t, mode='w') as tf:
        for name, data in files:
            ti = tarfile.TarInfo(name)
            ti.size = len(data)
            tf.addfile(ti, io.BytesIO(data))
    out = os.path.join(_env.work_dir('7z'), 'a.7z')
    subprocess.run([E.TAR_EXE, '--format', '7zip', '-cf', out, '@-'], input=t.getvalue(), check=True)
    with open(out, 'rb') as f:
        return f.read()


NEEDS_TAR = unittest.skipUnless(os.path.isfile(os.path.join(SYS, 'tar.exe')), "needs Windows' tar.exe")


class Folder(unittest.TestCase):
    def setUp(self):
        self.d = _env.work_dir('installers-images')

    def rate(self, name, data):
        p = write(os.path.join(self.d, name), data)
        return next(iter(E.scan_files([p], NO_AEGIS)))

    def quick(self, seconds, f, *a, **k):
        t = time.perf_counter()
        out = f(*a, **k)
        self.assertLess(time.perf_counter() - t, seconds)
        return out


class Msi(Folder):
    def test_streams_of_every_size_are_read(self):
        sizes = (1, 63, 64, 65, 512, 4095, 4096, 9000)
        data = [(f's{n}', noise(n, n)) for n in sizes]
        self.assertEqual(E.ole_big_streams(msi(data), 100, small=True), [d for _, d in data])
        self.assertEqual(E.ole_big_streams(msi(data), 100), [d for _, d in data if len(d) >= 4096])

    def test_damaged_small_streams_end(self):
        doc = bytearray(msi([('a', b'\1' * 4000), ('b', b'\2' * 4000)]))
        table = 512 + 512 * struct.unpack_from('<I', doc, 60)[0]
        struct.pack_into('<I', doc, table, 0)                       # block 0 is followed by block 0
        out = self.quick(2, E.ole_big_streams, bytes(doc), 100, small=True)
        self.assertLessEqual(sum(map(len, out)), len(doc))
        for at in (56, 60, 64):
            broken = bytearray(doc)
            struct.pack_into('<I', broken, at, 0x7FFFFFFF)
            self.quick(2, E.ole_big_streams, bytes(broken), 100, small=True)

    @unittest.skipUnless(os.path.isfile(MAKECAB), "needs Windows' makecab.exe")
    def test_a_small_cabinet_is_opened(self):
        src = write(os.path.join(self.d, DISGUISED), b'MZ' + b'\0' * 400)
        cab = os.path.join(self.d, 'f.cab')
        subprocess.run([MAKECAB, src, cab], check=True, capture_output=True)
        with open(cab, 'rb') as f:
            data = f.read()
        self.assertLess(len(data), 4096)
        r = self.rate('p.msi', msi([('Cabs.a', data), ('x', noise(5000))]))
        self.assertIn(DISGUISED, why(r))
        self.assertNotEqual(r['level'], 'low')          # (for the name alone)

    @unittest.skipUnless(E.IS_WINDOWS and os.path.isfile(E.TAR_EXE), "needs Windows' tar.exe")
    def test_a_cabinet_that_lists_equal_files_twice_is_opened(self):
        # As WiX makes them (the installer of Node.js, for one). tar.exe calls such a cabinet damaged.
        text, last = b'a licence text\r\n' * 20, b'the end\r\n'
        for files, bodies, level in (
                ([('a/licence.txt', 0, text), ('b/licence.txt', 0, text), ('empty.txt', 0, b''), ('end.txt', len(text), last)],
                 (text, last), 'low'),
                ([('readme.txt', 0, BAD.encode()), ('run.bat', 0, BAD.encode()), ('end.txt', len(BAD), last)],
                 (BAD.encode(), last), 'critical'),
                ([('run.txt', 0, BAD.encode()), ('end.txt', len(BAD), last), ('run.bat', 0, BAD.encode())],
                 (BAD.encode(), last), 'critical')):
            z = cabinet(files, b''.join(bodies))
            for name, b in (('a.cab', z), ('p.msi', msi([('Cabs.a', z), ('x', noise(5000))]))):
                r = self.rate(name, b)
                self.assertNotIn('could not open', why(r), name)
                self.assertFalse(r['incomplete'], (name, why(r)))
                self.assertEqual(r['level'], level, (name, why(r)))
                self.assertIs('run.bat' in why(r), level == 'critical', why(r))

    @unittest.skipUnless(E.IS_WINDOWS and os.path.isfile(E.TAR_EXE), "needs Windows' tar.exe")
    def test_a_file_listed_inside_another_is_opened(self):
        b = cabinet([('a.txt', 0, noise(300)), ('b.js', 100, noise(50))], noise(300))
        r = self.rate('a.cab', b)
        self.assertFalse(r['incomplete'], why(r))
        self.assertIn('b.js', names(r))
        with mock.patch.object(E, 'cab_parts', side_effect=OSError):         # when that is not possible, it is said
            r = self.rate('a.cab', b)
        self.assertTrue(r['incomplete'])
        self.assertIn('inside other files', str(r['details']) + why(r))

    def test_the_list_of_a_cabinet(self):
        def look(files, body=b'x' * 100, change=None):
            z = bytearray(cabinet(files, body))
            if change:
                struct.pack_into(change[0], z, *change[1:])
            return E.cab_file_list(io.BytesIO(bytes(z)))
        a, b = ('a.txt', 0, b'x' * 40), ('b.txt', 40, b'x' * 60)
        self.assertIsNone(look([a, b]))                                         # nothing to put right
        self.assertEqual(look([b, a])[1:], ({}, 0))                             # only out of order
        head, others, lost = look([a, ('c.js', 0, b'x' * 40), b])
        self.assertEqual((others, lost), ({1: ['a.txt']}, 0))                   # the script's name comes first
        self.assertEqual(struct.unpack_from('<H', head, 28)[0], 2)
        self.assertIsNone(look([a, a, ('gap.txt', 41, b'x')]))
        self.assertIsNone(look([a, a], change=('<H', 28, 9)))                   # says that there are more files
        self.assertIsNone(look([a, a], change=('<I', 16, 0x7FFFFFFF)))
        self.assertIsNone(look([a, a], change=('<H', 44 + 8, 0xFFFE)))          # goes on in another cabinet
        for n in range(80):
            E.cab_file_list(io.BytesIO(cabinet([a, a], b'x')[:n]))              # cut short anywhere
        many = [('n%05d.js' % i, 0, b'x') for i in range(60000)]
        self.assertEqual(len(self.quick(3, look, many)[1][1]), 59999)

    def test_a_program_stored_in_the_package_is_checked(self):
        big = PROG + MARK.encode()
        with mock.patch.dict(E.IOCS, strings={MARK}):
            r = self.rate('p.msi', msi([('Binary.a', big), ('x', noise(5000))]))
            self.assertIn('contains text found in malware samples', why(r))
            self.assertIn(r['level'], ('medium', 'high', 'critical'))
        r = self.rate('small.msi', msi([('Binary.a', b'MZ' + b'\0' * 700)]))
        self.assertEqual(names(r), ['installer helper program 1'])

    def test_a_script_stored_in_the_package_is_checked(self):
        for what, text in (('small', BAD.encode()), ('big', b"' a remark\r\n" * 500 + BAD.encode()),
                           ('wide', b'\xff\xfe' + BAD.encode('utf-16-le')),
                           ('odd', b"' a remark with an odd letter \1 in it\r\n" + BAD.encode())):
            r = self.rate(what + '.msi', msi([('Binary.a', text), ('x', noise(5000))]))
            self.assertEqual(names(r), ['installer script 1'], what)
            self.assertIn(r['level'], ('high', 'critical'), (what, why(r)))

    def test_an_ordinary_package_stays_as_it_was(self):
        named = bytearray(HELPER)
        i = named.find(b'.edata')
        named[i:i + 8] = b'.rsrc\0\0\0'
        ver = 'OriginalFilename'.encode('utf-16-le') + b'\0\0' + 'helper.dll'.encode('utf-16-le') + b'\0\0'
        named[0x2640:0x2640 + len(ver)] = ver
        r = self.rate('p.msi', msi([
            ('Binary.dll', bytes(named)), ('Binary.same', bytes(named)), ('Binary.ico', b'\0\0\1\0' + b'\2' * 900),
            ('Binary.png', b'\x89PNG\r\n\x1a\n\0\0\0\rIHDR' + b'<some words about the picture> ' * 20), ('Binary.jpg', noise(2000)),
            ('Cabs.empty', struct.pack('<4sIIIIIBBHHHHH', b'MSCF', 0, 36, 0, 36, 0, 3, 1, 0, 0, 0, 0, 0)),
            ('Binary.ini', b'[Setup]\r\nLanguage=English\r\nTitle=My application\r\n'),
            ('Control.licence', b'{\\rtf1\\ansi Please read this.}' + b' ' * 5000),
            ('\u4840Strings', BAD.encode() * 3)]))                      # the text of the installer's own windows
        self.assertEqual(r['level'], 'low', why(r))
        self.assertFalse(r['incomplete'], why(r))
        self.assertNotIn('renamed', why(r))
        self.assertEqual(sorted(names(r)), ['installer helper program 1', 'installer script 1'])

    def test_what_a_limit_left_out_is_said(self):
        r = self.rate('p.msi', msi([(f'b{i}', b'MZ' + bytes([i]) * 100) for i in range(210)]))
        self.assertTrue(r['incomplete'])
        self.assertIn('were not checked', why(r))
        r = E.new_result('p.msi')
        E.analyze_blob(r, 'p.msi', msi([('a', HELPER)]), E.new_ctx(), E.MAX_NEST)
        self.assertTrue(r['incomplete'])


class SelfExtracting(Folder):
    PAYLOAD = [(DISGUISED, b'MZ' + b'\0' * 400)]

    @NEEDS_TAR
    def test_an_archive_far_behind_the_program_is_opened(self):
        z = seven_zip(self.PAYLOAD)
        for what, between in (('near', noise(5000)), ('far', noise(3 * MB)), ('behind a false start', E.SFX_SIGS[0][0] + noise(9000))):
            r = self.rate(what.replace(' ', '-') + '.exe', PROG + between + z)
            self.assertEqual(r['details'].get('installer'), 'self-extracting 7Z archive', what)
            self.assertIn(DISGUISED, why(r), what)
        self.assertFalse([n for n in os.listdir(E.APP_DIR) if n.startswith('unpack-')])

    @NEEDS_TAR
    def test_a_second_archive_is_opened_too(self):
        r = self.rate('two.exe', PROG + seven_zip([('readme.txt', b'hello ' * 50)]) + b'\0' * 700 + seven_zip(self.PAYLOAD))
        self.assertIn(DISGUISED, why(r))

    @NEEDS_TAR
    def test_a_second_archive_that_cannot_be_opened_is_said_without_points(self):
        """Some large companies' setups carry a cabinet of a kind tar.exe can't read behind the one for their window."""
        first = seven_zip([('readme.txt', b'hello ' * 50)])
        cab = struct.pack('<4sIIIIIBBHHHHH', b'MSCF', 0, 9036, 0, 44, 0, 3, 1, 1, 1, 0, 0, 0) + noise(9000)
        plain, r = self.rate('one.exe', PROG + first), self.rate('two.exe', PROG + first + cab)
        self.assertEqual(r['score'], plain['score'], why(r))
        self.assertFalse(plain['incomplete'])
        self.assertTrue(r['incomplete'])
        self.assertIn('could not check all of "appended CAB archive 2"', why(r))

    @NEEDS_TAR
    def test_further_archives_share_a_little_time(self):
        z = seven_zip([('readme.txt', b'hello ' * 50)])
        with mock.patch.object(E, 'GLUED_SECONDS', -1):
            r = E.new_result('three.exe')
            ctx = dict(E.new_ctx(), aegis=False)
            whole = ctx['deadline']
            E.analyze_blob(r, 'three.exe', PROG + z * 3, ctx, 0)
            E.finalize(r)
        self.assertEqual([m['name'] for m in r['members']], ['appended 7Z archive'])
        self.assertTrue(r['incomplete'])
        self.assertEqual(ctx['deadline'], whole)
        real, seen = E._scan_carved, []

        def full_disk(*a):
            seen.append(1)
            if len(seen) > 1:
                raise OSError('no space left')
            return real(*a)
        with mock.patch.object(E, '_scan_carved', full_disk), self.assertRaises(OSError):
            E.analyze_blob(E.new_result('two.exe'), 'two.exe', PROG + z * 2, ctx, 0)
        self.assertEqual(ctx['deadline'], whole)                    # the rest of the scan keeps its own time

    def test_a_zip_far_behind_the_program_is_opened(self):
        r = self.rate('zip.exe', PROG + noise(3 * MB) + zip_bytes(self.PAYLOAD))
        self.assertEqual(r['details'].get('installer'), 'self-extracting ZIP archive')
        self.assertIn(DISGUISED, why(r))

    def test_four_chance_letters_are_not_a_zip(self):
        r = self.rate('chance.exe', PROG + b'\1' * 6000 + b'PK\x03\x04' + b'\xee' * 6000)
        self.assertNotIn('installer', r['details'])
        self.assertFalse(r['incomplete'], why(r))

    def test_a_mark_at_the_very_end_stops_nothing(self):
        for mark in [sig for sig, _ in E.SFX_SIGS] + [b'PK\x03\x04']:
            for more in range(12):
                r = E.new_result('end.exe')
                E.analyze_blob(r, 'photo.jpg.exe', PROG + mark + b'\0' * more, dict(E.new_ctx(), aegis=False), 0)
                self.assertTrue(r['reasons'])

    def test_a_payload_that_was_not_opened_is_said(self):
        z = b"7z\xbc\xaf'\x1c\0\4" + noise(500)
        with mock.patch.object(E, 'TAR_EXE', ''):
            r = self.rate('sfx.exe', PROG + z)
            self.assertTrue(r['incomplete'])
            self.assertIn('could not be opened from here', why(r))
            r = self.rate('p.msi', msi([('Cabs.a', b'MSCF\0\0\0\0' + noise(300))]))
            self.assertTrue(r['incomplete'])
        for payload in (z, zip_bytes(self.PAYLOAD)):
            r = E.new_result('a.exe')
            E.analyze_blob(r, 'a.exe', PROG + b'\0' * 5000 + payload, dict(E.new_ctx(), aegis=False), E.MAX_NEST)
            self.assertTrue(r['incomplete'])

    def test_packed_data_of_an_unknown_kind_is_said_but_adds_nothing(self):
        plain = self.rate('small.exe', PROG + noise(100_000))
        self.assertFalse(plain['incomplete'])
        r = self.rate('setup.exe', PROG + noise(3 * MB))
        self.assertTrue(r['incomplete'])
        self.assertEqual(r['verdict'], 'Could not fully scan', why(r))
        self.assertIn('could not be opened', why(r))
        self.assertEqual(r['score'], plain['score'] + 6)                # "carries 3 MB of compressed data", as before
        r = self.rate('text.exe', PROG + b'plain words, all of them searched. ' * 90_000)
        self.assertFalse(r['incomplete'], why(r))

    def test_a_signature_vouches_for_packed_data(self):
        for trusted, gap in ((True, False), (False, True)):         # False: it could not be checked for withdrawal
            r = E.new_result('setup.exe')
            E.analyze_blob(r, 'setup.exe', PROG + noise(3 * MB), dict(E.new_ctx(), aegis=False), 0)
            E.apply_signature(r, 'Valid', 'Some Company', flags='r' if trusted else '')
            E.finalize(r)
            self.assertEqual(r['incomplete'], gap)

    def test_a_zip_with_such_an_installer_gets_no_points_for_it(self):
        r = self.rate('a.zip', zip_bytes([('setup.exe', PROG + noise(3 * MB)), ('b.txt', b'x'), ('c.txt', b'y'), ('d.txt', b'z')]))
        self.assertTrue(r['incomplete'])
        self.assertEqual([p for p, t, h in r['reasons'] if 'could not check all of' in t], [0])

    def test_data_full_of_archive_marks_takes_no_time(self):
        for sig, _ in E.SFX_SIGS + ((b'PK\x03\x04', 'zip'),):
            data = sig * (20 * MB // len(sig))
            found, more = self.quick(3, E.glued_archives, data, 0, len(data))
            self.assertLessEqual(len(found), E.GLUED_MAX)


class DotnetApps(Folder):
    APPS = [('Tool.dll', APP, 1), ('Tool.deps.json', b'{}', 3)]

    def test_an_ordinary_app_is_complete(self):
        plain = bundle(self.APPS)
        r = self.rate('Tool.exe', plain)
        self.assertFalse(r['incomplete'], why(r))
        self.assertFalse(self.rate('Padded.exe', plain + b'\0' * 9000)['incomplete'])
        der = b'\x30\x82' + struct.pack('>H', 1000) + noise(1000)
        cert = struct.pack('<IHH', 8 + len(der), 0x200, 2) + der
        signed = bytearray(plain + b'\0' * (-len(plain) % 8))
        opt = struct.unpack_from('<I', signed, 0x3c)[0] + 24
        struct.pack_into('<II', signed, opt + 96 + 32, len(signed), len(cert) + (-len(cert) % 8))
        r = self.rate('Signed.exe', bytes(signed) + cert + b'\0' * (-len(cert) % 8))
        self.assertEqual(r['details'].get('type'), '.NET single-file app')
        self.assertFalse(r['incomplete'], why(r))

    @NEEDS_TAR
    def test_an_archive_the_app_does_not_list_is_opened(self):
        r = self.rate('Tool.exe', bundle(self.APPS) + seven_zip([(DISGUISED, b'MZ' + b'\0' * 400)]))
        self.assertIn(DISGUISED, why(r))

    def test_other_data_the_app_does_not_list_is_said(self):
        for extra in (noise(200), b'plain text'):
            r = self.rate('Tool.exe', bundle(self.APPS) + extra)
            self.assertTrue(r['incomplete'])
            self.assertIn("not in the app's own list", why(r))
        r = self.rate('Zip.exe', bundle(self.APPS) + zip_bytes([(DISGUISED, b'MZ' + b'\0' * 400)]))
        self.assertIn(DISGUISED, why(r))

    def test_a_program_listed_under_a_harmless_name_is_opened(self):
        r = self.rate('Tool.exe', bundle(self.APPS + [('readme.txt', b'MZ' + b'\0' * 400, 0), ('real.txt', b'hello', 0)]))
        self.assertIn('readme.txt', names(r))
        self.assertNotIn('real.txt', names(r))
        self.assertIn('disguised as a .txt file', why(r))


class BigArchives(Folder):
    @NEEDS_TAR
    def test_many_small_files_are_not_a_bomb(self):
        z = seven_zip([(f'src/{i % 50}/{i}.dat', b'') for i in range(20_500)])
        r = self.rate('source.7z', z)
        self.assertFalse(r['bomb'], why(r))
        self.assertTrue(r['incomplete'])
        self.assertIn('more than 20,000 files', why(r))
        self.assertEqual(r['level'], 'low')

    def listed(self, size, packed):
        """What the 7z reader makes of an archive of `packed` bytes that starts with a file of `size` bytes."""
        ti = tarfile.TarInfo('disk.vmdk')
        ti.size = size

        class Tar:
            stdout, stderr, returncode = io.BytesIO(ti.tobuf(tarfile.PAX_FORMAT)), io.BytesIO(), 0
            poll, wait = lambda self: 0, lambda self: 0
            kill = lambda self: None
        p = write(os.path.join(self.d, 'vm.7z'), b'x')
        r = E.new_result(p)
        with mock.patch.object(E.subprocess, 'Popen', lambda *a, **k: Tar()), mock.patch.object(E.os.path, 'getsize', lambda p: packed):
            E.analyze_libarchive(r, p, '7z', E.new_ctx(), 0)
        return r

    def test_a_large_disk_image_in_an_archive_is_not_a_bomb(self):
        r = self.listed(21 * 1024 * MB, 20 * 1024 * MB)
        self.assertFalse(r['bomb'], why(r))
        self.assertTrue(r['incomplete'])
        self.assertTrue(self.listed(21 * 1024 * MB, 5 * MB)['bomb'])

    def test_the_same_in_a_tar(self):
        ti = tarfile.TarInfo('disk.vmdk')
        ti.size = 21 * 1024 * MB
        for packed, is_bomb in ((20 * 1024 * MB, False), (2048, True)):
            r = E.new_result('vm.tar')
            E.analyze_tar(r, io.BytesIO(ti.tobuf()), E.new_ctx(), 0, packed=packed)
            self.assertEqual(r['bomb'], is_bomb, why(r))
        self.assertTrue(self.rate('small.tar', ti.tobuf() + bytes(1024))['bomb'])

    def test_a_zip_with_many_small_files_is_not_a_bomb(self):
        r = self.rate('source.zip', zip_bytes([(f'src/{i % 50}/{i}.dat', b'x' * 40) for i in range(20_500)]))
        self.assertFalse(r['bomb'], why(r))
        self.assertFalse(r['incomplete'])                               # (each of them got at least a quick look)
        with mock.patch.object(E, 'zip_entry_count', lambda src: (100_001, 9 * MB)):
            self.assertTrue(self.rate('huge.zip', zip_bytes([('a.txt', b'x')]))['bomb'])


class DiskImages(Folder):
    def test_a_twin_name_does_not_hide_a_script(self):
        bad = BAD.encode()
        for twins in ({'AAA.BATX': bad, 'RUN.BAT': bad}, {'RUN.BAT': bad, 'ZZZ.BATX': bad}):
            for joliet in (None, twins, {'aaa.batx': bad}):
                r = scan(write(os.path.join(self.d, 'twin.iso'), iso(twins, joliet)))
                self.assertIn('RUN.BAT', names(r), (twins, joliet))
                self.assertIn(r['level'], ('high', 'critical'))

    def test_one_file_in_both_lists_is_still_opened_once(self):
        page, note = b'<html><body>hello</body></html>' * 10, b'just a note ' * 20
        r = scan(write(os.path.join(self.d, 'both.iso'), iso({'PAGE.HTM': page, 'NOTE.TXT': note}, {'My page.html': page, 'My note.txt': note})))
        self.assertEqual(r['details']['image files'], 'My page.html, My note.txt')
        self.assertFalse(r['incomplete'], why(r))

    def test_a_folder_list_that_is_too_long_is_said(self):
        img = bytearray(iso({'A.TXT': b'hello'}, {'A.TXT': b'hello'}))
        root = struct.unpack_from('<I', img, 16 * 2048 + 158)[0]
        img = img.ljust(root * 2048 + 6 * MB, b'\0')
        name = b'RUN.BAT'
        rec = bytearray(_rec(name, 25, 100, False))
        at = root * 2048 + 4 * MB
        img[at:at + len(rec)] = rec
        for sector in (16, 17):
            struct.pack_into('<II', img, sector * 2048 + 158, root, struct.unpack('>I', struct.pack('<I', root))[0])
            struct.pack_into('<II', img, sector * 2048 + 166, 5 * MB, struct.unpack('>I', struct.pack('<I', 5 * MB))[0])
        r = scan(write(os.path.join(self.d, 'long.iso'), bytes(img)))
        self.assertTrue(r['incomplete'], why(r))
        self.assertIn('too long a list', why(r))
        self.assertNotIn('lists different files', why(r))


def nested_mail(depth, lines):
    head = b'From: a@example.invalid\nMIME-Version: 1.0\n'
    return head + b''.join(b'Content-Type: multipart/mixed; boundary="b%d"\n\n--b%d\n' % (i, i) for i in range(depth)) + b'\n' * lines


class Mail(Folder):
    def test_nested_mail_ends_at_the_time_limit(self):
        r = E.new_result('a.eml')
        t = time.perf_counter()
        E.analyze_eml(r, nested_mail(400, 3_000_000), E.new_ctx(seconds=1), 0)
        self.assertLess(time.perf_counter() - t, 10)                    # it was about a minute
        self.assertTrue(r['incomplete'])
        self.assertIn('took too long', why(r))

    def test_stop_works_while_mail_is_read(self):
        ctx = dict(E.new_ctx(), cancel=threading.Event())
        threading.Timer(0.5, ctx['cancel'].set).start()
        r = E.new_result('a.eml')
        t = time.perf_counter()
        E.analyze_eml(r, nested_mail(400, 3_000_000), ctx, 0)
        self.assertLess(time.perf_counter() - t, 10)
        self.assertTrue(r['incomplete'])

    def test_parts_divided_by_the_other_line_break_are_counted(self):
        r = E.new_result('a.eml')
        E.analyze_eml(r, b'MIME-Version: 1.0\rContent-Type: multipart/mixed; boundary="b"\r\r' + b'--b\r\r' * 30_000, E.new_ctx(), 0)
        self.assertIn('too many parts', why(r))

    def test_ordinary_mail_reads_as_before(self):
        big = noise(8 * MB)
        for cte in ('base64', '8bit'):
            files = [('run.bat', BAD.encode(), cte), ('photo.jpg', big, 'base64')]
            seen = []
            real = E.analyze_blob
            with mock.patch.object(E, 'analyze_blob', lambda r, n, b, *a, **k: seen.append((n, b)) or real(r, n, b, *a, **k)):
                r = E.new_result('a.eml')
                E.analyze_eml(r, eml(files), E.new_ctx(), 0)
            self.assertFalse(r['incomplete'], why(r))
            self.assertIn(('photo.jpg', big), seen)
            self.assertIn('contains "run.bat"', why(r))


if __name__ == '__main__':
    unittest.main()
