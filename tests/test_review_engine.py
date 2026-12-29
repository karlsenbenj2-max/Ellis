# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Riza Karlsen
"""The scan engine after the review of 1.7.7: files that could hide something behind a limit or a wrong mark, files
that kept the scan busy for minutes, and results that read as "checked" when part was not. Every file here is
harmless: text, zero bytes, or a program whose code is one 'ret'. Nothing is run."""
import contextlib
import io
import json
import os
import struct
import subprocess
import tarfile
import threading
import time
import unittest
import warnings
import zipfile
import zlib
from unittest import mock

from tests import _env
from tests.test_bypasses import BAD, HOOK_CLASS, iso, scan, why, write, zip_bytes
from tests.test_dotnet_bundle import APP, bundle
from tests.test_fp_fixes import pe
from tests.test_installers import ole_file
import aegis
import chains
import ellis_scan
import engine as E
import protect
import singularity
import streak
import yararules

MB = 1024 * 1024
MZ = b'MZ' + b'\x00' * 600
TAR = os.path.join(os.environ.get('SystemRoot', r'C:\Windows'), 'System32', 'tar.exe')
MAKECAB = os.path.join(os.path.dirname(TAR), 'makecab.exe')


def names(r):
    return [m['name'] for m in r.get('members') or []]


class Folder(unittest.TestCase):
    def setUp(self):
        self.d = _env.work_dir('review-engine')

    def file(self, name, data=b'x'):
        p = os.path.join(self.d, name)
        os.makedirs(os.path.dirname(p), exist_ok=True)
        return write(p, data)

    def quick(self, seconds, f, *a, **k):
        t = time.perf_counter()
        out = f(*a, **k)
        self.assertLess(time.perf_counter() - t, seconds)
        return out


@unittest.skipUnless(os.path.isfile(TAR), "needs Windows' tar.exe")
class SevenZip(Folder):
    def pack(self, name, files):
        src = _env.work_dir('7z-src')
        for n, data in files:
            write(os.path.join(src, n), data)
        z = os.path.join(self.d, 'plain.7z')
        with open(os.path.join(src, 'list.lst'), 'w') as f:
            f.write('\n'.join(n for n, _ in files))
        subprocess.run([TAR, '--format', '7zip', '-cf', z, '-C', src, '-T', os.path.join(src, 'list.lst')], check=True)
        p = os.path.join(self.d, name)
        os.replace(z, p)
        return p

    def test_a_script_after_400_harmless_files_is_opened(self):
        r = scan(self.pack('a.7z', [(f'n{i:03}.txt', b'note %d' % i) for i in range(430)] + [('zz.bat', BAD.encode())]))
        self.assertIn('zz.bat', names(r))
        self.assertFalse(r.get('incomplete'))                   # (the notes got a quick look, all of them)

    def test_a_large_program_with_a_harmless_name_is_opened(self):
        r = scan(self.pack('b.7z', [('photo.dat', MZ.ljust(3 * MB, b'\0')), ('other.dat', b'\1' * 3 * MB)]))
        self.assertEqual(names(r), ['photo.dat'])

    def test_slow_contents_are_still_all_listed(self):
        p = self.pack('slow.7z', [(f'n{i:02}.bat', b'rem %d' % i) for i in range(60)])

        def slow(*a, **k):
            time.sleep(0.1)
        with mock.patch.object(E, 'UNPACK_SECONDS', 3.0), mock.patch.object(E, 'analyze_blob', slow):
            r = E.new_result(p)
            E.analyze_libarchive(r, p, '7z', E.new_ctx(), 0)
        self.assertEqual(r['details']['entries'], '60')
        self.assertIn('no time left', why(r))
        self.assertNotIn('damaged', why(r))
        self.assertTrue(r['incomplete'])

    def test_running_out_of_time_is_not_called_damage(self):
        p = self.pack('big.7z', [(f'n{i:02}.bat', os.urandom(MB)) for i in range(12)])

        def slow(*a, **k):
            time.sleep(1.5)
        with mock.patch.object(E, 'UNPACK_SECONDS', 1.0), mock.patch.object(E, 'analyze_blob', slow):
            r = E.new_result(p)
            E.analyze_libarchive(r, p, '7z', E.new_ctx(), 0)
        self.assertIn('ran out of time', why(r))
        self.assertNotIn('damaged', why(r))

    def test_a_name_in_another_alphabet(self):
        r = scan(self.pack('архив 日本語.7z', [('run.bat', BAD.encode())]))
        self.assertIn('run.bat', names(r))


class Archives(Folder):
    def test_large_program_with_a_harmless_name_in_a_zip(self):
        r = scan(self.file('a.zip', zip_bytes([('p.dat', MZ.ljust(3 * MB, b'\0')), ('q.dat', b'\1' * 3 * MB)])))
        self.assertEqual(names(r), ['p.dat'])

    def test_program_with_a_harmless_name_in_a_tar(self):
        b = io.BytesIO()
        with tarfile.open(fileobj=b, mode='w') as t:
            for name, data in (('photo.jpg', MZ), ('real.jpg', b'\xff\xd8' + b'\1' * 600)):
                ti = tarfile.TarInfo(name)
                ti.size = len(data)
                t.addfile(ti, io.BytesIO(data))
        self.assertEqual(names(scan(self.file('a.tar', b.getvalue()))), ['photo.jpg'])

    def test_a_folder_entry_with_contents_is_a_file(self):
        with warnings.catch_warnings():
            warnings.simplefilter('ignore')
            r = scan(self.file('a.zip', zip_bytes([('run.bat/', BAD)])))
        self.assertIn('run.bat', names(r))

    def test_class_stored_as_a_folder(self):
        plain = scan(self.file('p.jar', zip_bytes([('a/Main.class', HOOK_CLASS)])))
        r = scan(self.file('f.jar', zip_bytes([('a/Main.class/', HOOK_CLASS)])))
        self.assertGreaterEqual(plain['score'], 20)
        self.assertGreaterEqual(r['score'], plain['score'])

    def test_class_with_a_wrong_checksum(self):
        z = bytearray(zip_bytes([('a/Main.class', HOOK_CLASS)]))
        for sig, off in ((b'PK\x03\x04', 14), (b'PK\x01\x02', 16)):
            z[z.find(sig) + off] ^= 0xFF
        plain = scan(self.file('p.jar', zip_bytes([('a/Main.class', HOOK_CLASS)])))
        self.assertGreaterEqual(scan(self.file('c.jar', bytes(z)))['score'], plain['score'])

    def test_class_that_cannot_be_read_is_reported(self):
        b = io.BytesIO()
        with zipfile.ZipFile(b, 'w', zipfile.ZIP_DEFLATED) as zf:
            zf.writestr('a/Main.class', HOOK_CLASS * 20)
        z = bytearray(b.getvalue())
        z[30 + len('a/Main.class')] = 0xFF                       # not a valid deflate block
        self.assertTrue(scan(self.file('d.jar', bytes(z))).get('incomplete'))

    def test_program_cut_at_64_mb_is_not_called_checked(self):
        r = E.new_result('a.exe')
        E.analyze_blob(r, 'a.exe', pe(['GetMessageW'], dll=False), E.new_ctx(), 1, size=100 * MB)
        self.assertTrue(r.get('incomplete'))


class DiskImages(Folder):
    def test_cut_short_image(self):
        img = iso({'A.TXT': b'hello', 'RUN.BAT': BAD.encode()})
        r = scan(self.file('ok.iso', img))
        self.assertFalse(r.get('incomplete'), r['reasons'])
        big = iso({'A.TXT': b'hello', 'BIG.EXE': MZ.ljust(400_000, b'\0')})
        self.assertTrue(scan(self.file('cut.iso', big[:-200_000])).get('incomplete'))

    def test_one_bad_entry_does_not_hide_that_the_lists_differ(self):
        same = {'A.TXT': b'hello', 'PAD.TXT': b'p' * 4321}
        img = iso(dict(same, **{'B.TXT': b'for other tools'}), dict(same, **{'C.TXT': b'for Windows only'}))
        self.assertIn('lists different files', why(scan(self.file('two-lists.iso', img))))
        bad = img.replace(struct.pack('<I', 4321), struct.pack('<I', 50_000_000))       # lies past the end now
        r = scan(self.file('bad-entry.iso', bad))
        self.assertTrue(r.get('incomplete'))
        self.assertIn('lists different files', why(r))

    def test_image_inside_an_archive_that_was_only_partly_read(self):
        r = E.new_result('a.iso')
        E.analyze_blob(r, 'a.iso', iso({'A.TXT': b'hello'}), E.new_ctx(), 1, size=100 * MB)
        self.assertTrue(r.get('incomplete'))

    def test_two_names_for_the_same_data(self):
        r = scan(self.file('two.iso', iso({'README.TXT': BAD.encode(), 'RUN.BAT': BAD.encode()})))
        self.assertIn('RUN.BAT', [n.rsplit('/', 1)[-1] for n in names(r)])


class Documents(Folder):
    def test_batch_file_that_starts_like_utf_16(self):
        plain = scan(self.file('a.bat', BAD))
        for mark in (b'\xff\xfe', b'\xfe\xff'):
            r = scan(self.file('b.bat', mark + b'\r\n' + BAD.encode()))
            self.assertGreaterEqual(r['score'], plain['score'])
        self.assertGreaterEqual(plain['score'], 20)

    def stream(self, data, name=b'/ObjStm'):
        return b'1 0 obj\n<< /Type ' + name + b' /Filter /FlateDecode >>\nstream\n' + zlib.compress(data) + b'\nendstream\nendobj\n'

    def pdf(self, *streams):
        r = E.new_result('a.pdf')
        E.analyze_pdf(r, b'%PDF-1.7\n' + b''.join(streams))
        return r

    JS = b'<< /OpenAction << /S /JavaScript /JS (x) >> >>'

    def test_pdf_action_after_300_object_streams(self):
        self.assertIn('runs JavaScript automatically', why(self.pdf(*[self.stream(b'<< /A %d >>' % i) for i in range(400)], self.stream(self.JS))))

    def test_pdf_object_stream_with_its_name_spelled_in_hex(self):
        self.assertIn('runs JavaScript automatically', why(self.pdf(self.stream(self.JS, b'/Obj#53tm'))))

    def test_pdf_object_stream_that_was_cut_is_reported(self):
        r = self.pdf(self.stream(b' ' * (17 * MB) + self.JS))
        self.assertTrue(r.get('incomplete'))
        self.assertIn('not wholly read', why(r))
        self.assertFalse(self.pdf(self.stream(b'<</Type/StructElem/S/P/K 12/Pg 34 0 R>> ' * 50_000)).get('incomplete'))    # 2 MB, healthy
        self.assertFalse(self.pdf(self.stream(b'<< /A 1 >>')).get('incomplete'))

    def test_macros_next_to_the_words_of_an_encrypted_document(self):
        doc = ole_file([b'Document_Open Shell CreateObject'.ljust(5000, b'\0') + '_VBA_PROJECT'.encode('utf-16-le')
                        + 'EncryptedPackage EncryptionInfo'.encode('utf-16-le')])
        r = E.new_result('a.doc')
        E.analyze_ole(r, doc, 'a.doc')
        self.assertIn('macros', why(r))
        self.assertTrue(r.get('incomplete'))


class OldOffice(Folder):
    def rate(self, stream):
        r = E.new_result('a.doc')
        E.analyze_ole(r, ole_file([stream.ljust(5000, b'\0'), b'\1' * 5000]), 'a.doc')
        return r

    def word(self, flags):
        return b'\xec\xa5' + struct.pack('<HHHHH', 0xC1, 0, 0, 0, flags)

    def excel(self, *records):
        return b''.join(struct.pack('<HH', t, len(d)) + d for t, d in ((0x809, b'\x00\x06\x05\x00' + bytes(12)), *records))

    def test_word_and_excel_files_with_a_password(self):
        for what, data in (('Word', self.word(0x0100 | 0x0200)), ('Excel', self.excel((0x2F, bytes(54)))),
                           ('Excel', self.excel((0x86, b''), (0x2F, bytes(54)))),
                           ('PowerPoint', b'\0\0\xf6\x0f\x2a\0\0\0\x14\0\0\0\xdf\xc4\xd1\xf3')):
            r = self.rate(data)
            self.assertTrue(r.get('incomplete'), what)
            self.assertIn(what, r['details'].get('type', ''))

    def test_a_decoy_part_or_a_small_part_does_not_hide_it(self):
        self.assertEqual(E.old_office_password(self.word(0x0200).ljust(512, b'\0') + self.word(0x0100)), 'Word')
        self.assertEqual(E.old_office_password(bytes(64) + self.excel((0x2F, bytes(54)))), 'Excel')    # among the small parts

    def test_a_file_full_of_the_marks_takes_no_time(self):
        for mark in (b'\xec\xa5', b'\x09\x08\x10\x00\x00\x06\x05\x00', b'\x00\x00\xf6\x0f'):
            data = mark * (32 * 2 ** 20 // len(mark))
            t = time.process_time()
            self.assertEqual(E.old_office_password(data), '')
            self.assertLess(time.process_time() - t, 3)

    def test_files_without_a_password(self):
        for data in (self.word(0x0200), self.excel((0x42, b'\xb0\x04')), b'\0\0\xf6\x0f\x2a\0\0\0\x14\0\0\0\x5f\xc0\x91\xe3', b'text'):
            self.assertFalse(self.rate(data).get('incomplete'))


class Installers(Folder):
    @unittest.skipUnless(os.path.isfile(MAKECAB), "needs Windows' makecab.exe")
    def test_cabinet_behind_eight_other_streams(self):
        src = write(os.path.join(self.d, 'note.txt.exe'), MZ)
        cab = os.path.join(self.d, 'f.cab')
        subprocess.run([MAKECAB, src, cab], check=True, capture_output=True)
        with open(cab, 'rb') as f:
            data = f.read().ljust(4096, b'\0')
        r = scan(self.file('p.msi', ole_file([b'\1' * 5000] * 9 + [data])))
        self.assertEqual(r['details'].get('installer'), '1 cabinet(s) of files inside')

    def test_streams_past_the_limit_are_counted(self):
        missed = []
        self.assertEqual(len(E.ole_big_streams(ole_file([b'AB' + b'\1' * 5000] * 10 + [b'\2' * 5000]), 8, b'AB', missed)), 8)
        self.assertEqual(missed, [5002, 5002])

    def test_streams_that_share_their_sectors_are_not_all_copied(self):
        doc = bytearray(ole_file([b'\1' * 200_000] + [b'\2' * 5000] * 30))
        dir_at = 512 + 512 * struct.unpack_from('<I', doc, 48)[0]
        for i in range(2, 32):
            doc[dir_at + 128 * i + 116:dir_at + 128 * i + 128] = doc[dir_at + 128 + 116:dir_at + 128 + 128]
        missed = []
        out = E.ole_big_streams(bytes(doc), 64, missed=missed)
        self.assertLess(sum(map(len, out)), 2 * len(doc))
        self.assertEqual(len(out) + len(missed), 31)

    def test_a_chain_that_goes_in_a_circle_ends(self):
        doc = bytearray(ole_file([b'\1' * 9000]))
        fat = 512 + 512 * struct.unpack_from('<I', doc, 76)[0]
        struct.pack_into('<I', doc, fat, 0)                      # sector 0 is followed by sector 0
        dir_at = 512 + 512 * struct.unpack_from('<I', doc, 48)[0]
        struct.pack_into('<Q', doc, dir_at + 128 + 120, 400 * MB)     # and says it holds 400 MB
        out = self.quick(2, E.ole_big_streams, bytes(doc))
        self.assertLessEqual(sum(map(len, out)), len(doc))

    def test_bundled_file_that_says_it_is_empty(self):
        data = bytearray(bundle([('Tool.dll', APP, 1), ('big.dll', b'\0' * (30 * MB), 2)]))
        at = data.rfind(struct.pack('<q', 30 * MB))
        data[at:at + 8] = bytes(8)
        seen = []
        real = E.analyze_blob

        def spy(r, name, blob, *a, **k):
            seen.append(len(blob))
            return real(r, name, blob, *a, **k)
        with mock.patch.object(E, 'analyze_blob', spy):
            r = scan(self.file('Tool.exe', bytes(data)))
        self.assertLess(max(seen[1:]), MB)
        self.assertTrue(r.get('incomplete'))


class Time(Folder):
    def test_hidden_powershell_rule_on_a_repeating_text(self):
        for part in ('powershell -w h ', 'powershell -enc ' + 'a' * 39 + ' ', 'powershell ', '-enc ' + 'a' * 60 + ' '):
            self.assertFalse(self.quick(5, E.ps_hidden_encoded, part * (MB // len(part))))

    def test_hidden_powershell_rule_still_finds_both_orders(self):
        enc = 'a' * 60
        self.assertTrue(E.ps_hidden_encoded(f'powershell.exe -nop -w hidden -enc {enc}'))
        self.assertTrue(E.ps_hidden_encoded(f'powershell -enc {enc} -windowstyle hidden'))
        self.assertTrue(E.ps_hidden_encoded(f'pwsh -w 1 -e "{enc}"'))
        self.assertFalse(E.ps_hidden_encoded(f'powershell -w hidden\r-enc {enc}'))
        self.assertFalse(E.ps_hidden_encoded(f'powershell -w hidden\0-enc {enc}'))
        self.assertFalse(E.ps_hidden_encoded(f'powershell -enc {enc}'))

    def test_lzw_time_grows_with_the_size_only(self):
        # clear, 'A', clear, 'A' ... so nothing is ever long, and the old reader kept every bit it had read
        bits = ''.join(f'{c:09b}' for c in (256, 65) * 400_000)
        raw = int(bits, 2).to_bytes(len(bits) // 8, 'big')
        self.assertEqual(self.quick(8, E._pdf_lzw, raw, 8 * MB), b'A' * 400_000)

    def shared_imports(self):
        """A program whose 4,000 libraries all point at the same table of 400 functions."""
        img = bytearray(pe([f'Function{i:04}' for i in range(400)], dll=False))
        base = 0x600
        first = bytes(img[base:base + 20])
        img += bytes(0x40000)
        # the list of libraries moves to the end of a longer .idata section
        at = img.find(b'.idata') + 8
        struct.pack_into('<II', img, at, 0x40000, 0x2000)
        struct.pack_into('<II', img, at + 8, 0x40000, base)
        struct.pack_into('<I', img, at + 44, 0x50000)            # the section after it moves out of the way
        for i in range(4000):
            img[base + 0x20000 + 20 * i:base + 0x20000 + 20 * i + 20] = first
        struct.pack_into('<I', img, 0x80 + 24 + 96 + 8, 0x2000 + 0x20000)
        return bytes(img)

    def test_import_tables_that_share_one_list(self):
        img = self.shared_imports()
        r = E.new_result('a.exe')
        self.quick(6, E.analyze_blob, r, 'a.exe', img, E.new_ctx(), 0, size=len(img))
        read = []
        real = aegis._cstr

        def count(*a, **k):
            read.append(1)
            return real(*a, **k)
        with mock.patch.object(aegis, '_cstr', count):
            self.quick(20, aegis.raw_features, img)
        self.assertLess(len(read), 100_000)                     # was 1.6 million

    def test_number_of_reasons_is_limited_and_the_heavy_ones_stay(self):
        r = E.new_result('a')
        for i in range(5000):
            E.add(r, 1, f'small {i}')
        E.add(r, 40, 'the one that matters', True)
        self.assertLessEqual(len(r['reasons']), E.REASONS_MAX)
        self.assertIn((40, 'the one that matters', True), r['reasons'])


class Walk(Folder):
    def walk(self, mode=False, **k):
        return sorted(os.path.relpath(p.replace('\\\\?\\', ''), self.d) for p in E.iter_files(self.d, 99, mode, **k))

    @unittest.skipUnless(os.name == 'nt', 'Windows folders')
    def test_full_scan_skips_a_windows_folder_only_where_windows_keeps_it(self):
        self.file('winsxs/a.exe', MZ)
        self.file('assembly/b.exe', MZ)
        self.assertEqual(self.walk(E.BY_CONTENT), [r'assembly\b.exe', r'winsxs\a.exe'])
        self.file('node_modules/c.exe', MZ)
        self.assertEqual(self.walk(True), [r'assembly\b.exe', r'winsxs\a.exe'])      # a quick scan leaves out project folders only
        root = os.environ['SystemRoot']
        self.assertTrue(E.windows_owns(os.path.join(root, 'WinSxS')))
        self.assertTrue(E.windows_owns('C:\\$Recycle.Bin'))
        self.assertFalse(E.windows_owns(r'C:\Users\x\WinSxS'))
        self.assertFalse(E.windows_owns(root + r'x\WinSxS'))

    @unittest.skipUnless(os.name == 'nt', 'Windows folders')
    def test_only_the_exact_windows_folders_are_passed_over(self):
        root = os.environ['SystemRoot']
        for sub in (r'Temp\winsxs', r'System32\spool\drivers\color\assembly', r'WinSxS\x\winsxs'):
            self.assertFalse(E.windows_owns(os.path.join(root, sub)), sub)
        for sub in ('assembly', 'servicing', 'SoftwareDistribution', r'Microsoft.NET\assembly'):
            self.assertTrue(E.windows_owns(os.path.join(root, sub)), sub)
        self.assertTrue(E.windows_owns(os.path.join(os.environ['ProgramFiles'], 'WindowsApps')))

    def test_app_aliases_are_not_files_to_scan(self):
        def entry(tag, size):
            return mock.Mock(stat=lambda follow_symlinks: mock.Mock(st_reparse_tag=tag, st_size=size))
        self.assertTrue(E._app_alias(entry(0x8000001B, 0)))
        self.assertFalse(E._app_alias(entry(0x8000001B, 5)))        # holds something of its own: reported, not passed over
        self.assertFalse(E._app_alias(entry(0, 0)))
        real = os.path.join(os.environ.get('USERPROFILE', ''), r'AppData\Local\Microsoft\WindowsApps')
        for p in E.iter_files(real, 1, E.BY_CONTENT):
            self.assertNotEqual(os.lstat(p).st_reparse_tag, 0x8000001B)

    @unittest.skipUnless(os.name == 'nt', 'Windows names')
    def test_a_file_whose_name_ends_in_a_dot_can_be_quarantined_and_put_back(self):
        p = '\\\\?\\' + os.path.join(self.d, 'tool.exe.')
        write(p, MZ)
        E.allow_add('folder', self.d)
        self.addCleanup(lambda: [E.allow_remove(x['id']) for x in E.allow_items()])
        self.assertTrue(E.allowed_entry(p))
        ok, qid = protect.quarantine(p, scan(p))
        self.assertTrue(ok, qid)
        self.assertFalse(os.path.exists(p))
        self.assertEqual(protect.quarantine_restore(qid), p)
        with open(p, 'rb') as f:
            self.assertEqual(f.read(), MZ)
        os.remove(p)
        self.assertTrue(protect.quarantine_refused('\\\\?\\' + os.path.join(os.environ['SystemRoot'], 'System32', 'kernel32.dll')))
        for bad in ('\\\\?\\UNC\\server\\x\\a.exe', '\\\\?\\C:\\a\\..\\b.exe', '\\\\.\\C:\\a.exe', '\\\\?\\C:\\a.txt:b.exe', None):
            with self.assertRaises(ValueError):
                protect._restore_target({'original_path': bad, 'name': os.path.basename(bad or 'x')})

    def test_a_windows_name_with_a_dot_behind_it(self):
        r = E.new_result('\\\\?\\C:\\Users\\x\\AppData\\Local\\svchost.exe.')
        r['name'], r['kind'] = 'svchost.exe.', 'pe'
        E.location_checks(r, r['path'])
        self.assertIn('lives outside Windows', why(r))
        self.assertIn('placed loose', why(r))

    def test_folder_whose_name_starts_like_the_quarantine(self):
        q = os.path.join(self.d, 'quarantine')
        self.file('quarantine/in.txt')
        self.file('quarantine-2/out.txt')
        with mock.patch.object(E, 'QDIR', q):
            self.assertEqual(self.walk(), [os.path.join('quarantine-2', 'out.txt')])

    @unittest.skipUnless(os.name == 'nt', 'Windows file marks')
    def test_program_marked_offline_is_still_looked_at(self):
        import ctypes
        p = self.file('photo.jpg', MZ)
        self.assertTrue(ctypes.windll.kernel32.SetFileAttributesW(p, 0x1000))
        self.assertEqual(self.walk(E.BY_CONTENT), ['photo.jpg'])
        self.assertFalse(E._not_here(0x1000))
        self.assertTrue(E._not_here(0x1000 | 0x400))
        self.assertTrue(E._not_here(0x400000))

    @unittest.skipUnless(os.name == 'nt', 'Windows names')
    def test_names_that_end_in_a_dot(self):
        os.makedirs('\\\\?\\' + os.path.join(self.d, 'odd.'))
        with open('\\\\?\\' + os.path.join(self.d, 'odd.', 'run.bat.'), 'w') as f:
            f.write(BAD)
        found = list(E.iter_files(self.d, 99, True))
        self.assertEqual(len(found), 1)
        self.assertGreaterEqual(scan(found[0])['size'], len(BAD))
        os.remove(found[0])
        os.rmdir('\\\\?\\' + os.path.join(self.d, 'odd.'))

    def test_folders_that_could_not_be_opened_are_listed(self):
        self.file('shut/a.txt')
        self.file('open/b.txt')
        real, shut = os.scandir, os.path.join(self.d, 'shut')

        def scandir(p):
            if p == shut:
                raise PermissionError(13, 'no')
            return real(p)
        unread = []
        with mock.patch.object(E.os, 'scandir', scandir):
            self.assertEqual(self.walk(unread=unread), [os.path.join('open', 'b.txt')])
        self.assertEqual(unread, [shut])


class Streams(Folder):
    @unittest.skipUnless(os.name == 'nt', 'NTFS streams')
    def test_program_in_the_twentieth_stream(self):
        p = self.file('notes.txt', b'shopping list')
        for i in range(20):
            write(f'{p}:s{i:02}', b'just some words, nothing else')
        write(f'{p}:zz.exe', MZ)
        self.assertIn('hidden in an alternate data stream', why(scan(p)))


    @unittest.skipUnless(os.name == 'nt', 'NTFS streams')
    def test_program_behind_more_streams_than_are_opened(self):
        p = self.file('notes.txt', b'shopping list')
        for i in range(70):
            write(f'{p}:s{i:02}', b'just some words, nothing else')
        write(f'{p}:zz.exe', MZ)
        r = scan(p)
        self.assertIn('hidden in an alternate data stream', why(r))
        self.assertIn('were not checked (limit of 64)', why(r))
        self.assertTrue(E.stream_hides_program(p))


class Gaps(Folder):
    """Several things that could not be checked are all listed, but count once."""

    def test_eight_points_in_all(self):
        r = E.new_result('a')
        for t in ('one', 'two', 'three', 'four'):
            E.incomplete(r, t)
        self.assertEqual((E.finalize(r)['score'], r['level'], r['verdict']), (8, 'low', 'Could not fully scan'))
        self.assertEqual(why(r), 'one | two | three | four')

    def test_an_ordinary_portable_app_stays_low(self):
        big = pe([], dll=False) + os.urandom(MB) * 66
        p = os.path.join(self.d, 'app.zip')
        with zipfile.ZipFile(p, 'w') as z:
            z.writestr('App/App.exe', big)
            for i in range(410):                        # (400 documents are opened, and more while they are under 8 MB together)
                z.writestr(f'App/res/f{i}.pdf', '%%PDF-1.4 %d' % i + ' ' * 25000)
        with mock.patch.object(E, 'ROOM_TIME', 1000):       # (more than that while there is time)
            r = scan(p)
        self.assertTrue(r['incomplete'])
        self.assertGreater(sum(t.startswith(('could not check', '1')) or 'not opened' in t for _, t, _ in r['reasons']), 1)
        self.assertEqual(r['level'], 'low', r['reasons'])


class Results(Folder):
    def test_only_online_file_is_not_called_clean(self):
        r = E.new_result('a')
        r['kind'] = 'cloud'
        self.assertNotIn('No threats', E.finalize(r)['verdict'])

    def test_a_remembered_result_depends_on_lists_model_and_own_rules(self):
        s = {}
        gen = E.verdict_gen(s)
        self.assertEqual(gen, E.verdict_gen(s))
        with mock.patch.dict(E.IOCS, {'names': {'other.exe'}}):
            self.assertNotEqual(gen, E.verdict_gen(s))
        with mock.patch.object(aegis, 'active_sha256', return_value='00'):
            self.assertNotEqual(gen, E.verdict_gen(s))
        rules = os.path.join(self.d, 'yara')
        os.makedirs(rules)
        with mock.patch.object(yararules, '_user_rules_dir', return_value=rules):
            before = E.verdict_gen(s)
            write(os.path.join(rules, 'mine.yar'), 'rule a { condition: false }')
            self.assertNotEqual(before, E.verdict_gen(s))

    def test_damaged_list_of_bad_names(self):
        for text in ('[]', '7', '{"names": 5, "sha1": null}'):
            write(os.path.join(self.d, 'iocs.json'), text)
            with mock.patch.object(E, 'APP_DIR', self.d):
                self.assertEqual(set(E.load_iocs()), set(E.DEFAULT_IOCS) - {'_note'})

    def test_saving_the_cache_from_two_threads(self):
        busy, most = [], []

        def slow():
            busy.append(1)
            most.append(len(busy))
            time.sleep(0.05)
            busy.pop()
        with mock.patch.object(E, '_cache_save', slow):
            ts = [threading.Thread(target=E.cache_save) for _ in range(4)]
            [t.start() for t in ts]
            [t.join() for t in ts]
        self.assertEqual(max(most), 1)

    def test_path_of_a_result_when_a_name_has_an_exclamation_mark(self):
        p = self.file('Games!/a.txt')
        z = self.file('Games!/b.zip')
        self.assertEqual(E.disk_path(p), p)
        self.assertEqual(E.disk_path(z + '!in/ner!.exe'), z)
        r = E.new_result(p)
        r['level'] = 'high'
        with mock.patch.object(E, 'allow_items', return_value=[{'kind': 'folder', 'path': os.path.dirname(p)}]):
            E.apply_allow(r)
        self.assertTrue(r.get('allowed'))


class Yara(unittest.TestCase):
    def test_other_threads_wait_for_the_rules(self):
        def slow():
            time.sleep(0.3)
            return 'rules'
        got = []
        with mock.patch.object(yararules, '_loaded', False), mock.patch.object(yararules, '_rules', None), \
                mock.patch.object(yararules, '_compile', slow):
            a = threading.Thread(target=yararules._load)
            a.start()
            time.sleep(0.1)
            got.append(yararules._load())
            a.join()
        self.assertEqual(got, ['rules'])

    def test_only_the_part_that_is_checked_is_copied(self):
        class Big:
            def __len__(self):
                return 1 << 40

            def __getitem__(self, s):
                asked.append(s.stop)
                return b'x'
        asked, rules = [], mock.Mock()
        rules.match.return_value = []
        with mock.patch.object(yararules, '_load', return_value=rules):
            yararules.scan(Big())
        self.assertEqual(asked, [yararules._MAX_SCAN])

    def test_a_failure_is_not_no_match(self):
        status = {}
        with mock.patch.object(yararules, '_load', side_effect=MemoryError):
            yararules.scan(b'x', status=status)
        self.assertTrue(status.get('error'))


class Watching(Folder):
    def test_a_repeating_alert_is_told_again(self):
        now = [0.0]
        d = singularity.Dedup(clock=lambda: now[0])
        shown = 0
        for _ in range(10):
            shown += not d.seen('k')
            now[0] += singularity.DEDUP_WINDOW * 0.6
        self.assertEqual(shown, 5)

    def test_a_step_done_again_counts_from_then(self):
        now = [0.0]
        t = chains.Tracker(lambda *a, **k: None, clock=lambda: now[0])
        t._add('c:\\users\\x\\a.exe', 'downloaded', 'first')
        now[0] = 5000.0
        t._add('c:\\users\\x\\a.exe', 'downloaded', 'second')
        self.assertEqual(t.steps['c:\\users\\x\\a.exe']['downloaded'], (5000.0, 'second'))

    def test_streak_survives_a_file_that_is_busy(self):
        with mock.patch.object(streak, 'newest_event_id', return_value=0):
            led = streak.Ledger(self.d)
            led.d['best'] = 12
            led.save()
            real, fails = open, [2]

            def busy(p, *a, **k):
                if str(p) == led.path and fails[0]:
                    fails[0] -= 1
                    raise PermissionError(13, 'busy')
                return real(p, *a, **k)
            with mock.patch('builtins.open', busy), mock.patch.object(streak.time, 'sleep'):
                self.assertEqual(streak.Ledger(self.d).d['best'], 12)
                fails[0] = 99
                with self.assertRaises(OSError):
                    streak.Ledger(self.d)
            self.assertFalse(os.path.exists(led.path + '.rejected'))
            self.assertEqual(streak.Ledger(self.d).d['best'], 12)


class CommandLine(Folder):
    def run_cli(self, *args, results=None, out=None):
        o, e = out or io.StringIO(), io.StringIO()
        scan_files = E.scan_files if results is None else lambda *a, **k: iter(results)
        with contextlib.redirect_stdout(o), contextlib.redirect_stderr(e), mock.patch.object(E, 'scan_files', scan_files):
            code = ellis_scan.main(['--accept-terms', *args])
        return code, o, e.getvalue()

    def result(self, **k):
        r = E.new_result(self.file('a.txt'))
        r.update(level='low', verdict='No threats found')
        return dict(r, **k)

    def test_not_fully_checked_is_not_exit_code_0(self):
        r = self.result(incomplete=True, verdict='Could not fully scan')
        code, o, _ = self.run_cli(self.d, results=[r])
        self.assertEqual(code, 4)
        self.assertIn('could not be', o.getvalue())
        code, o, _ = self.run_cli('--json', self.d, results=[r])
        row = json.loads(o.getvalue())
        self.assertEqual((code, row['incomplete'], row['verdict']), (4, True, 'Could not fully scan'))
        self.assertEqual(self.run_cli(self.d, results=[self.result()])[0], 0)

    def test_all_lists_an_allowed_file(self):
        code, o, e = self.run_cli('--all', self.d, results=[self.result(level='clean', allowed=True)])
        self.assertEqual(code, 0, e)
        self.assertIn('Allowed', o.getvalue())

    def test_a_name_the_output_cannot_show(self):
        raw = io.BytesIO()
        code, _, e = self.run_cli('--all', self.d, results=[self.result(path='日本.txt'), self.result(path='last.txt')],
                                  out=io.TextIOWrapper(raw, encoding='cp1252', write_through=True))
        self.assertEqual(code, 0, e)
        self.assertIn(b'last.txt', raw.getvalue())


if __name__ == '__main__':
    unittest.main()
