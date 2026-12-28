# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Riza Karlsen
"""What kind of file is this, and how is its text written? A file must not be able to pass as something else: a plain
script that starts like two-byte text, a disc image or a zip behind the first bytes of another type, a PDF that starts
late, an archive with bytes in front, code behind a zero byte, a program under the name of the download mark.

Every fixture is harmless text or bytes built here, looked at in memory where that is possible; nothing is run."""
import io
import os
import shutil
import struct
import subprocess
import tarfile
import time
import unittest
import zlib
from unittest import mock

from tests import _env
import engine as E
import selftest
from tests.test_bypasses import HOOK_CLASS, iso, zip_bytes
from tests.test_more_containers import fat_volume, vhd_fixed
from tests.test_electron_code import HARMLESS, HOOK, STORES, Base as ElectronBase

MB = 1024 * 1024
BAD = 'vss' + 'admin delete sha' + 'dows /all /quiet\r\nSet-Mp' + 'Preference -DisableRealtime' + 'Monitoring $true\r\n'
TAR = os.path.join(os.environ.get('SystemRoot', r'C:\Windows'), 'System32', 'tar.exe')
AUTO_PDF = b'%PDF-1.4\n1 0 obj\n<< /Open' + b'Action << /S /Java' + b'Script /J' + b'S (app.beep(0)) >> >>\nendobj\n%%EOF\n'


def look(name, data):
    r = E.new_result(name)
    E.analyze_blob(r, name, data, E.new_ctx(), 0)
    return E.finalize(r)


def why(r):
    return ' | '.join(t for _, t, _ in r['reasons'])


def wide(text, codec='utf-16-le'):
    return text.encode(codec)


class Text(unittest.TestCase):
    """Without a mark, two-byte text is only a guess, so the plain reading is judged too."""

    def hidden(self, name, data):
        plain, r = look(name, BAD.encode()), look(name, data)
        self.assertGreaterEqual(plain['score'], 45)
        self.assertGreaterEqual(r['score'], plain['score'], (name, why(r)))

    def test_plain_commands_behind_a_two_byte_comment(self):
        for codec in ('utf-16-le', 'utf-16-be', 'utf-32-le', 'utf-32-be'):
            filler = wide('ab ' * 1500, codec)
            for name, start in (('a.ps1', b'#'), ('a.bat', b':'), ('a.vbs', b"'"), ('a.py', b'#')):
                with self.subTest(codec=codec, name=name):
                    data = start + filler + b'\r\n\r\n' + BAD.encode()
                    self.hidden(name, data + b' ' * (-len(data) % 4))

    def test_plain_commands_in_front_of_a_two_byte_tail(self):
        self.hidden('tail.bat', BAD.encode() + b'exit /b\r\n' + wide('ab ' * 1500))

    def test_a_short_file(self):
        self.hidden('short.bat', b':' + wide('ab ' * 200) + b'\r\n\r\n' + BAD.encode())

    def test_web_page(self):
        self.hidden('a.html', b'<!--' + wide('ab ' * 1500) + b'--><script>\r\n' + BAD.encode())

    def test_commands_far_into_the_file(self):
        self.hidden('far.ps1', b'#' + wide('a' * 5 * MB) + b'\r\n' + BAD.encode())

    def test_an_address_in_an_internet_shortcut(self):
        body = b'[InternetShortcut]\r\nURL=file://203.0.113.9/share/a.txt\r\n'
        plain, r = look('a.url', body), look('a.url', b';' + wide('ab ' * 1500) + b'\r\n' + body)
        self.assertGreater(plain['score'], 0)
        self.assertGreaterEqual(r['score'], plain['score'], why(r))

    def test_a_spreadsheet_in_text_form(self):
        self.hidden('a.slk', b'ID;P' + wide('ab ' * 1500) + b'\r\n' + BAD.encode())

    def test_real_two_byte_scripts_are_rated_as_before(self):
        for text in (BAD, 'Write-Host "Backup finished"\r\n' * 200, 'Write-Host "Größe geändert, déjà vu"\r\n' * 200,
                     'Write-Host "Резервная копия"\r\n# ordinary comment with many plain letters\r\n' * 200):
            want = look('a.ps1', text.encode('utf-8'))
            for codec in ('utf-16-le', 'utf-16-be', 'utf-32-le', 'utf-16'):
                r = look('a.ps1', wide(text, codec))
                self.assertEqual((r['score'], sorted(r['reasons'])), (want['score'], sorted(want['reasons'])), codec)

    def test_two_byte_filler_alone_is_no_sign(self):
        r = look('a.ps1', b'#' + wide('ab ' * 1500) + b'\r\nWrite-Host "hello"\r\n')
        self.assertEqual((r['score'], r['reasons']), (0, []))


class DiscImages(unittest.TestCase):
    MARKS = {'onenote': b'\xe4\x52\x5c\x7b\x8c\xd8\xa7\x4d\xae\xb1\x53\x78\xd0\x29\x96\xd3', 'gz': b'\x1f\x8b', 'bz2': b'BZh',
             'ole': b'\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1', 'chm': b'ITSF', 'zip': b'PK\x03\x04', 'pe': b'MZ', 'disk': b'conectix'}

    def test_an_image_that_starts_like_something_else_is_opened(self):
        image = iso({'RUN.BAT': BAD.encode()})
        plain = look('a.iso', image)
        self.assertEqual((plain['kind'], plain['level']), ('iso', 'critical'))
        for kind, mark in self.MARKS.items():
            with self.subTest(kind):
                r = look('a.iso', mark + image[len(mark):])
                self.assertEqual(r['kind'], kind)
                self.assertGreaterEqual(r['score'], plain['score'], why(r))
                self.assertIn('RUN.BAT', why(r))
                self.assertEqual('dressed up' in why(r), kind != 'pe')      # genuine ones can start like a program

    def test_a_vhd_that_was_opened_is_not_called_unread(self):
        image = vhd_fixed(fat_volume({'README.TXT': b'hello'}))
        self.assertFalse(look('a.vhd', image).get('incomplete'))
        for mark in (self.MARKS['onenote'], self.MARKS['chm'], b'L\0\0\0\x01\x14\x02\0'):
            r = look('a.vhd', mark + image[len(mark):])
            self.assertIn('dressed up', why(r))
            self.assertNotIn('could not be opened', r['details'].get('not checked', ''))

    def test_too_deep_is_a_bomb_and_not_a_loop(self):
        r = E.new_result('a.iso')
        image = iso({'RUN.BAT': BAD.encode()})
        E.analyze_blob(r, 'a.iso', self.MARKS['ole'] + image[8:], E.new_ctx(), E.MAX_NEST + 1)
        self.assertTrue(r['bomb'])

    def test_a_harmless_image_that_starts_like_a_program_gets_no_new_points(self):
        r = look('linux.iso', b'MZ' + iso({'README.TXT': b'hello'})[2:])
        self.assertNotIn('dressed up', why(r))
        self.assertNotIn('README', why(r))


class Pdf(unittest.TestCase):
    def test_the_mark_may_come_late(self):
        for front in (0, 500, 592, 596, 700, 1000, 1024):
            r = look('a.pdf', b' ' * front + AUTO_PDF)
            self.assertEqual((r['kind'], r['level']), ('pdf', 'medium'), (front, why(r)))
            self.assertEqual(E.sniff(b' ' * front + AUTO_PDF, 'a.pdf'), 'pdf')

    def test_without_a_mark_where_it_belongs_or_behind_another(self):
        for data in (b' ' * 5000 + AUTO_PDF, AUTO_PDF[9:], b'\x1f\x8b\n' + AUTO_PDF, b'{\\rtf1}\n' + AUTO_PDF):
            r = look('a.pdf', data)
            self.assertIn('runs JavaScript', why(r), data[:12])

    def test_other_files_that_mention_the_mark_stay_what_they_are(self):
        body = b'# ' + b'x' * 700 + b'\r\n# writes %PDF-1.4 files\r\n'
        for name, kind in (('a.ps1', 'script'), ('a.html', 'web'), ('a.txt', 'other'), ('a.log', 'other')):
            r = look(name, body)
            self.assertEqual((r['kind'], r['score']), (kind, 0), (name, why(r)))

    def test_text_named_pdf(self):
        r = look('a.pdf', b'Sorry, the paper you asked for is not here.\r\n' * 40)
        self.assertEqual((r['kind'], r['score'], bool(r.get('incomplete'))), ('other', 0, False))


class ZipBehindAnother(unittest.TestCase):
    def fronts(self):
        import bz2
        import gzip
        import lzma
        b = io.BytesIO()
        with tarfile.open(fileobj=b, mode='w') as t:
            ti = tarfile.TarInfo('readme.txt')
            ti.size = 5
            t.addfile(ti, io.BytesIO(b'hello'))
        return {'tar': b.getvalue().ljust(1200 * 1024, b'\0'), 'gz': gzip.compress(b'hello'), 'bz2': bz2.compress(b'hello'),
                'xz': lzma.compress(b'hello'), 'ole': b'\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1' + bytes(2000), 'iso': iso({'A.TXT': b'hello'})}

    def test_the_zip_at_the_end_is_opened(self):
        for name, body in (('mod.jar', zip_bytes([('a/Main.class', HOOK_CLASS)])), ('files.zip', zip_bytes([('run.bat', BAD)]))):
            plain = look(name, body)
            self.assertGreaterEqual(plain['score'], 45)
            for kind, front in self.fronts().items():
                for tail in (b'', b'\0' * 700):
                    with self.subTest(name=name, front=kind, tail=len(tail)):
                        r = look(name, front + body + tail)
                        self.assertEqual(r['kind'], kind)
                        self.assertGreaterEqual(r['score'], plain['score'], why(r))

    def test_too_deep_is_a_bomb_and_not_a_loop(self):
        r = E.new_result('a.zip')
        E.analyze_blob(r, 'a.zip', self.fronts()['ole'] + zip_bytes([('run.bat', BAD)]), E.new_ctx(), E.MAX_NEST + 1)
        self.assertTrue(r['bomb'])
        self.assertNotIn('run.bat', why(r))

    def test_a_false_end_record_after_the_real_one_does_not_hide_it(self):
        body = zip_bytes([('run.bat', BAD)])
        r = look('files.zip', self.fronts()['tar'] + body + b'PK\x05\x06' + b'\x01' * 40)
        self.assertTrue(r['level'] in ('high', 'critical') or r.get('incomplete'), why(r))

    def test_a_tar_under_the_name_zip_whose_last_file_is_a_zip(self):
        b = io.BytesIO()
        body = zip_bytes([('notes.txt', 'hello')])
        with tarfile.open(fileobj=b, mode='w') as t:
            ti = tarfile.TarInfo('inner.zip')
            ti.size = len(body)
            t.addfile(ti, io.BytesIO(body))
        r = look('backup.zip', b.getvalue())
        self.assertEqual((r['kind'], r['score'], bool(r.get('incomplete'))), ('tar', 0, False), why(r))

    def test_an_office_file_with_a_password_gets_nothing_new(self):
        r = look('budget.xlsx', self.fronts()['ole'] + b'PK\x05\x06' + os.urandom(3000).replace(b'PK', b'xx'))
        self.assertNotIn('dressed up', why(r))
        self.assertNotIn('damaged or unusual archive', why(r))


def stored_cab(name, body):
    """A cabinet with one file that is stored, not packed."""
    entry = struct.pack('<IIHHHH', len(body), 0, 0, 0, 0, 0x20) + name + b'\0'
    start = 36 + 8 + len(entry)
    return (struct.pack('<4sIIIIIBBHHHHH', b'MSCF', 0, start + 8 + len(body), 0, 44, 0, 3, 1, 1, 1, 0, 0, 0)
            + struct.pack('<IHH', start, 1, 0) + entry + struct.pack('<IHH', 0, len(body), len(body)) + body)


def stored_rar(name, body):
    """A RAR 5 archive with one file that is stored, not packed."""
    def block(b):
        b = bytes([len(b)]) + b
        return struct.pack('<I', zlib.crc32(b)) + b
    size = bytes([len(body) & 127 | 128, len(body) >> 7])
    return (b'Rar!\x1a\x07\x01\0' + block(b'\1\0\0') + block(b'\2\2' + size + b'\0' + size + b'\x20\0\0' + bytes([len(name)]) + name)
            + body + block(b'\5\0\0'))


class UnreadableArchives(unittest.TestCase):
    def test_what_could_not_be_opened_is_said(self):
        for ext in ('rar', '7z', 'cab', 'gz', 'tgz', 'bz2', 'xz', 'txz', 'tar', 'iso', 'vhd', 'vhdx'):
            for front in (b'', b'ISc(', b'%PDF-1.4\n', b'{\\rtf1}'):
                r = look('a.' + ext, front + b'these are no archive bytes\r\n' * 40)
                self.assertEqual((r['score'], r['verdict']), (0, 'Could not fully scan'), (ext, front, why(r)))
                self.assertIn('disk image' if ext in ('iso', 'vhd', 'vhdx') else 'archive', r['details']['not checked'])
        # The bare marks, as programs that unpack archives hold them, are no archive: nothing suspicious.
        for mark, _ in E.SFX_SIGS:
            for rest in (bytes(200), b'\x55' * 200):
                r = look('data1.cab', b'ISc(' + bytes(500) + mark + rest)
                self.assertEqual((r['score'], r['verdict']), (0, 'Could not fully scan'), why(r))

    def test_names_used_for_ordinary_data_and_an_empty_tar(self):
        for name in ('disk.img', 'a.bin', 'a.dat', 'notes.txt', 'paper.doc'):
            self.assertFalse(look(name, b'these are no archive bytes\r\n' * 40).get('incomplete'), name)
        self.assertEqual(look('empty.tar', bytes(10240))['verdict'], 'No threats found')

    @unittest.skipUnless(os.path.isfile(TAR), "needs Windows' tar.exe")
    def test_a_cab_and_a_rar_behind_other_bytes_are_opened(self):
        body = (BAD + 'rem\r\n' * 20).encode()
        for ext, z in (('cab', stored_cab(b'run.bat', body)), ('rar', stored_rar(b'run.bat', body))):
            for front in (b'hello, world!', b'x' + E.SFX_SIGS[0][0] + b'x' + z[:8], b'\x1f\x8b' + bytes(2 * MB)):
                r = look('a.' + ext, front + z)
                self.assertIn(f'{ext.upper()} archive after {len(front):,} other bytes', str(r['members']), why(r))
                # (an older tar.exe does not know RAR 5 and says so)
                self.assertTrue('run.bat' in why(r) or ext == 'rar' and r.get('incomplete'), why(r))

    def test_an_archive_that_was_found_but_not_opened_is_said(self):
        with mock.patch.object(E, '_scan_carved', return_value=None):
            r = look('a.cab', b'\x1f\x8b' + bytes(100) + stored_cab(b'a.txt', b'hello'))
        self.assertTrue(r.get('incomplete'), why(r))

    @unittest.skipUnless(os.path.isfile(TAR), "needs Windows' tar.exe")
    def test_an_archive_behind_a_few_bytes_is_opened(self):
        for body, level in ((BAD, 'critical'), ('echo hello\r\n', 'low')):
            d = _env.work_dir('front')
            self.addCleanup(shutil.rmtree, d, True)
            # (the script goes in by way of a tar in memory, so that it never lies on the disk)
            b = io.BytesIO()
            with tarfile.open(fileobj=b, mode='w') as t:
                ti = tarfile.TarInfo('run.bat')
                ti.size = len(body)
                t.addfile(ti, io.BytesIO(body.encode()))
            z = subprocess.run([TAR, '--format', '7zip', '-cf', '-', '@-'], input=b.getvalue(), stdout=subprocess.PIPE, check=True).stdout
            self.assertEqual(z[:2], b'7z')
            for front in (b'hello, world!', b'\x1f\x8b', b'%PDF-1.4\n', b'BZh' + bytes(2 * MB)):
                r = look('a.7z', front + z)
                self.assertEqual(E.level_of(max(r['score'] - 8, 0)) if level == 'low' else r['level'], level, why(r))
                self.assertIn('7Z archive after', str(r['members']))
                self.assertEqual('run.bat' in why(r), level == 'critical', why(r))


class ElectronFiles(ElectronBase):
    def run_app(self, code, name='main.dat', main=None):
        self.setUp()
        self.write(r'resources\app\package.json', '{"main": "%s"}' % (main or name))
        return self.app(code, 'resources\\app\\' + name)

    def test_code_behind_a_zero_byte_is_read(self):
        want = self.run_app(STORES + HOOK, 'main.js')
        self.assertEqual(want['app_code'], 47)
        for name in ('main.dat', 'main.png', 'main'):
            for start in ('/* \0 */\n', '// \0\n', '#!node \0\n', "'\0';", '<!-- \0\n', 'MZ=1;', 'MZ=1;/*\0*/'):
                with self.subTest(name=name, start=start):
                    r = self.run_app(start + STORES + HOOK, name)
                    self.assertEqual((r['app_code'], r['score']), (47, want['score']), r['reasons'])

    def test_pictures_and_other_data_are_still_passed_over(self):
        telling = (STORES + HOOK).encode()
        for start in (b'\x89PNG\r\n\x1a\n\0\0\0\rIHDR', b'\xff\xd8\xff\xe0\0\x10JFIF\0', b'\0\0\x01\0', b'\0\x01\0\0', b'PK\x03\x04\0\0',
                      b'wOFF\0\x01\0\0', b'SQLite format 3\0', b'\0asm\x01\0\0\0', b'\x05\0\0\0\x01\0\0\0'):
            r = self.run_app(start + telling, 'data.dat', 'main.js')
            self.assertEqual(r['app_code'], 0, start)

    def test_harmless_data_adds_nothing(self):
        self.assertEqual(self.run_app('/* \0 */' + HARMLESS)['app_code'], 0)


@unittest.skipUnless(os.name == 'nt', 'NTFS streams')
class Streams(unittest.TestCase):
    MARK = (b'[ZoneTransfer]\r\nZoneId=3\r\nReferrerUrl=https://example.invalid/get?q=1\r\n'
            b'HostUrl=https://example.invalid/files/setup%20tool.exe?sig=' + b'Ab3' * 500 + b'\r\n')

    def setUp(self):
        self.d = _env.work_dir('streams')
        self.addCleanup(shutil.rmtree, self.d, True)

    def rate(self, stream, data):
        p = os.path.join(self.d, f'list{len(os.listdir(self.d))}.txt')
        for name, body in ((p, b'shopping list'), (f'{p}:{stream}', data)):
            with open(name, 'wb') as f:
                f.write(body)
        r = E.analyze_file(p)
        return p, E.finalize(r)

    def test_a_program_under_the_name_of_a_windows_stream(self):
        for name in ('tool.exe', 'SmartScreen', 'Zone.Identifier', 'zone.identifier'):
            p, r = self.rate(name, selftest.fake_pe(b'\0' * 200))
            self.assertTrue(E.stream_hides_program(p), name)
            self.assertIn(r['level'], ('medium', 'high'), (name, why(r)))
            self.assertIn('a program is hidden in an alternate data stream', why(r))

    def test_the_real_marks_are_left_alone(self):
        for name, data in (('Zone.Identifier', self.MARK), ('Zone.Identifier', b'[ZoneTransfer]\r\nZoneId=3'),
                           ('Zone.Identifier', b'[ZoneTransfer]\r\nZoneId=3\r\nHostUrl=about:internet\r\n'),
                           ('Zone.Identifier', b'[ZoneTransfer]\r\nLastWriterPackageFamilyName=Some.App_8wekyb3d8bbwe\r\nZoneId=3\r\n'),
                           ('Zone.Identifier', b'[ZoneTransfer]\r\nZoneId=3\r\nReferrerUrl=C:\\Users\\me\\Downloads\\my files.zip\r\n'),
                           ('SmartScreen', b'Anaheim'), ('SmartScreen', b'Anaheim, and a longer note')):
            p, r = self.rate(name, data)
            self.assertFalse(E.stream_hides_program(p))
            self.assertNotIn('stream', why(r))
            self.assertFalse(r.get('incomplete'), why(r))
        for data in (self.MARK, b'[ZoneTransfer]\r\nZoneId=3\r\nHostIpAddress=203.0.113.7\r\nHostUrl=\r\n'):
            self.assertTrue(E._DOWNLOAD_MARK.fullmatch(data))
        for data in (b'[ZoneTransfer]\r\nZoneId=3\r\nx = 1\r\n', b'[ZoneTransfer]\r\nHostUrl=f("https://a/")',
                     b'[ZoneTransfer]\r\nHostUrl=https://a/ & echo x\r\n', b'[ZoneTransfer]\r\nHostUrl=https://a/<b>x</b>\r\n', b'ZoneId=3\r\n', b''):
            self.assertFalse(E._DOWNLOAD_MARK.fullmatch(data), data)


class Speed(unittest.TestCase):
    def quick(self, what, f, *a):
        """Under a second. A busy test machine may stand still for a moment; a slow pattern is slow every time."""
        for _ in range(3):
            t = time.perf_counter()
            f(*a)
            t = time.perf_counter() - t
            if t < 1:
                return
        self.fail(f'{t:.1f} s: {what}')

    def test_new_patterns_are_linear(self):
        n = 200_000
        fills = [c * n for c in (b'a', b' ', b'(', b'[', b'\n', b'\r\n', b'1', b'1 ', b'1 1 ', b'\0')]
        lines = [b'[ZoneTransfer]\r\n' + x for x in fills]
        lines += [b'[ZoneTransfer]\r\nHostUrl=https://' + x + b'\r\nx' for x in fills] + [b'[ZoneTransfer]' + b'HostUrl=\r\n' * n + b'x',
                  b'[ZoneTransfer]\r\nHostUrl=data:' + b'a' * n, b'[ZoneTransfer]\r\n' + b'HostUrl=C:\\ a \r\n' * n + b'x']
        for rx, f, texts in ((E._PDF_OBJ_START, 'search', fills), (E._NOT_SCRIPT, 'match', fills), (E._DOWNLOAD_MARK, 'fullmatch', fills + lines)):
            for x in texts:
                self.quick((f, x[:40]), getattr(rx, f), x)
        marks = [m * (n // 8) for m, _ in E.SFX_SIGS] + [b'Rar!\x1a\x07\x01\0' * (n // 8), b'Rar!\x1a\x07\0' * (n // 8)]
        for kind, rx in E.ARCHIVE_STARTS:
            for x in fills + marks:
                self.quick((kind, x[:40]), rx.search, x)
        self.quick('zip_list_at_end', E.zip_list_at_end, b'PK\x05\x06' * (n // 4))


if __name__ == '__main__':
    unittest.main()
