# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Riza Karlsen
"""E-mails, PDFs and disk images that could be written so that Ellis read them as something else, read only a part of
them, or gave up early, and then said nothing about it. Every fixture is inert, is built here and stays in memory."""
import base64
import struct
import time
import unittest
import zlib
from unittest import mock

from tests import _env  # noqa: F401
from tests import test_deep_disks_streak as N
from tests import test_more_containers as C
from tests.test_bypasses import BAD, iso, zip_bytes
from tests.test_deep_documents import ACT, AUTO, JS, pdf, points, rate, why
import engine as E

BAD = BAD.encode()
GOOD = C.GOOD
LAUNCH = '/Lau' + 'nch'
MB = E.MB


def names(r):
    return [m['name'] for m in r.get('members') or []]


class Mail(unittest.TestCase):
    def setUp(self):
        self.mail = C.eml([('run.bat', BAD, 'base64')])
        self.plain = rate('a.eml', self.mail)
        self.assertIn('run.bat', names(self.plain))

    def test_what_is_in_front_or_behind_does_not_hide_an_attachment(self):
        tar_word = b'X-Note: ' + b'a' * 249 + b'ustar \n'
        for what, data in {
            'pdf mark': b'X-Note: %PDF-\n' + self.mail,
            'zip behind it': self.mail + zip_bytes([('notes.txt', GOOD)]),
            'program': b'MZ: 1\n' + self.mail,
            'bz2': b'BZh: 1\n' + self.mail,
            'help file': b'ITSF: 1\n' + self.mail,
            'cabinet': b'MSCF: 1\n' + self.mail,
            'tar': tar_word + self.mail,
            'disc': self.mail + b' ' * (0x8001 - len(self.mail)) + b'CD001' + b' ' * 99,
        }.items():
            self.assertNotEqual(E.sniff(data, 'a.eml'), 'eml', what)
            r = rate('a.eml', data)
            self.assertIn('contains "run.bat"', why(r), what)
            self.assertGreaterEqual(r['score'], self.plain['score'], what)
            self.assertIn('run.bat', names(r), what)

    def test_also_under_another_name_and_in_an_archive(self):
        data = b'X-Note: %PDF-\n' + self.mail
        self.assertIn('contains "run.bat"', why(rate('message.dat', data)))
        self.assertIn(rate('a.zip', zip_bytes([('a.eml', data)]))['level'], C.RISKY)

    def test_what_the_other_kind_holds_stays_listed(self):
        r = rate('a.eml', C.eml([('notes.txt', GOOD, 'base64')]) + zip_bytes([('run.bat', BAD)]))
        self.assertIn('run.bat', names(r))
        self.assertIn('notes.txt', names(r))

    def test_ordinary_mail_and_web_pages_saved_as_one_file(self):
        mail = C.eml([('notes.txt', GOOD, 'base64')])
        for data in (b'X-Note: %PDF-\n' + mail, mail + zip_bytes([('notes.txt', GOOD)])):
            r = rate('a.eml', data)
            self.assertEqual((r['level'], r['incomplete']), ('low', False), why(r))
        r = rate('page.mht', b'From: <Saved by a browser>\n' + mail)
        self.assertEqual((r['kind'], r['score']), ('web', 0), why(r))
        self.assertNotIn('attachments', r['details'])

    def test_a_long_one_is_said_to_be_read_in_part(self):
        with mock.patch.object(E, 'MAIL_READ', 100_000):
            r = rate('a.eml', b'X-Note: %PDF-\n' + C.eml([]) + b'\n' * 100_000)
        self.assertTrue(r['incomplete'])
        self.assertIn('of this e-mail was read', why(r))


HIDDEN = f'7 0 8 30 {"<< /OpenAction 8 0 R >>".ljust(30)}<< /S {JS} /JS (x) /Next << /S {LAUNCH} >> >>'.encode()
NOTE = 'not wholly read'


def with_stream(head, raw=None, front='5 0 obj\n', more=''):
    """A PDF with one object stream; head is what its dictionary says besides its type."""
    raw = zlib.compress(HIDDEN) if raw is None else raw
    d = front + '<< /Type /ObjStm /N 2 ' + head.replace('$', str(len(raw))) + ' >>\nstream\n' if '/ObjStm' not in head else front + head
    return pdf()[:-len('trailer\n<< /Root 1 0 R >>\n%%EOF\n')] + d.encode('latin1') + raw + b'\nendstream\nendobj\n' + more.encode() \
        + b'trailer\n<< /Root 7 0 R >>\n%%EOF\n'


class PdfStreams(unittest.TestCase):
    def found(self, data, what):
        r = rate('a.pdf', data)
        self.assertEqual(points(r, AUTO), 20, (what, why(r)))
        self.assertIn(LAUNCH, why(r), what)
        self.assertFalse(r['incomplete'], (what, why(r)))

    def unsure(self, data, what):
        r = rate('a.pdf', data)
        self.assertTrue(r['incomplete'], (what, why(r)))
        self.assertIn(NOTE, why(r), what)
        self.assertNotEqual(r['verdict'], 'No threats found', what)

    def test_words_in_comments_and_strings_do_not_mislead(self):
        rest = '/First 9 /Filter /FlateDecode /Length $'
        for what, data in {
            'ordinary': with_stream(rest),
            'comment': with_stream('/First 9 /Filter %x\n/FlateDecode'),
            'comment with a bracket': with_stream('/First 9 /Filter [%]\n/FlateDecode]'),
            'zero characters': with_stream('/First\x009 /Filter\x00/FlateDecode'),
            'a string with "stream"': with_stream('/X (stream\n) ' + rest),
            'a string with a whole stream': with_stream('/First 9 /X (stream\n7 0 <<>>\nendstream) /Filter /FlateDecode'),
            'a string with "obj"': with_stream('<< /First 9 /Filter /FlateDecode /X (9 0 obj) /Type /ObjStm >>\nstream\n'),
            'a string with a header': with_stream('<< /First 9 /Filter /FlateDecode /X (9 0 obj <<) /Type /ObjStm >>\nstream\n'),
            'another dictionary first': with_stream('/X << /Filter /A85 /First 2 >> ' + rest),
            'comment behind "obj"': with_stream(rest, front='5 0 obj%x\n'),
            'no filter': with_stream('/First 9 /Filter null /Length $', HIDDEN),
        }.items():
            self.found(data, what)

    def test_the_end_of_the_data(self):
        # "endstream" may be part of the data: /Length says where it really ends
        z = zlib.compressobj(0)
        raw = z.compress(b'7 0 8 30 ' + b' endstream '.ljust(30)) + z.flush(zlib.Z_FULL_FLUSH) + z.compress(HIDDEN[39:]) + z.flush()
        self.assertIn(b'endstream', raw)
        r = rate('a.pdf', with_stream('/First 9 /Filter /FlateDecode /Length $', raw))
        self.assertIn(LAUNCH, why(r))
        self.assertFalse(r['incomplete'], why(r))
        self.unsure(with_stream('/First 9 /Filter /FlateDecode /Length 8 0 R', raw), 'length elsewhere')

    def test_what_was_not_unpacked_is_said(self):
        flate = zlib.compress(HIDDEN)
        for what, data in {
            'filter elsewhere': with_stream('/First 9 /Filter 7 0 R'),
            'part of the filters elsewhere': with_stream('/First 9 /Filter [/FlateDecode 7 0 R]', zlib.compress(HIDDEN.hex().encode())),
            'two filters': with_stream('/First 9 /Filter /FlateDecode /Filter /A85'),
            'no filter named': with_stream('/First 9'),
            'cut short': with_stream('/First 9 /Filter /FlateDecode', flate[:-20]),
            'text cut short': with_stream('/First 9 /Filter [/A85 /Fl]', base64.a85encode(flate)[:40]),
            'dictionary that does not end': with_stream('/X [ /First 9 /Filter /FlateDecode'),
        }.items():
            self.unsure(data, what)

    def test_a_guess_still_finds_what_it_can(self):
        r = rate('a.pdf', with_stream('/First 9 /Filter /FlateDecode >>'))
        self.assertIn(LAUNCH, why(r))
        self.assertIn(NOTE, why(r))

    def test_healthy_streams_get_no_note(self):
        flate = zlib.compress(b'7 0 << /A 1 >>')
        for what, data in {
            'usual': with_stream('/First 4 /Filter/FlateDecode/Length $', flate),
            'checksum missing': with_stream('/First 4 /Filter /FlateDecode', flate[:-4]),
            'two steps': with_stream('/First 4 /Filter [/ASCII85Decode/FlateDecode]', base64.a85encode(flate) + b'~>'),
            'parameters': with_stream('/First 4 /Filter [/FlateDecode] /DecodeParms [<< /Predictor 1 >>]', flate),
            'nothing in it': with_stream('/N 0 /First 0 /Filter /FlateDecode', zlib.compress(b'')),
        }.items():
            r = rate('a.pdf', data)
            self.assertEqual((r['score'], r['incomplete']), (0, False), (what, why(r)))

    def test_time(self):
        for part in ('/Type /ObjStm ', '1 0 obj << /Type /ObjStm ', 'obj<<', 'obj<</ObjStm ', 'obj<<(', 'obj%\n', '/ObjStm stream ',
                     '1 0 obj << /Type /ObjStm >> stream\n'):
            data = ('%PDF-1.7\n' + part * (MB // len(part))).encode()
            start = time.perf_counter()
            E.analyze_pdf(E.new_result('a.pdf'), data)
            self.assertLess(time.perf_counter() - start, 15, part)


class PdfHeaders(unittest.TestCase):
    def test_a_newer_copy_is_found_however_its_header_is_written(self):
        old = pdf('/OpenAction 10 0 R', '[3 0 R /Fit]')
        for head in ('10 0 obj', '10\x000\x00obj', '10' + ' ' * 11 + '0 obj', '10 0' + '\n' * 400 + 'obj', '10 %x\n0 obj', '10 0 %9 0\nobj',
                     '10 %9\n0 obj', '10 0' + ' ' * 700 + 'obj', '(a%b) 10 %9\n 0 obj', '(a%b) 10 0 %9\nobj'):
            r = rate('a.pdf', old + f'{head}\n{ACT}\nendobj\n'.encode('latin1'))
            self.assertEqual(points(r, AUTO), 20, (head[:20], why(r)))

    def test_an_ordinary_form_is_as_before(self):
        text = b'(var obj = 1; x = 5 % 2;\n var obj = this; (100%)) '
        r = rate('a.pdf', pdf('/OpenAction 10 0 R', '[3 0 R /Fit]', f'<< /S {JS} /JS (x) >>') + b'20 0 obj\n' + text * 50 + b'\nendobj\n')
        self.assertEqual((points(r, AUTO), r['score']), (0, 8), why(r))

    def test_the_mark_at_the_start_is_missing(self):
        data = pdf(f'/OpenAction {ACT}').split(b'\n', 1)[1]
        for d in (data, data.replace(b' 0 obj', b'\x000\x00obj')):
            r = rate('a.pdf', d)
            self.assertEqual((r['kind'], points(r, AUTO)), ('pdf', 20), why(r))

    def test_the_finder(self):
        self.assertEqual(list(E._pdf_headers(b'%PDF-1.7\n%\xe2\xe3\n1 0 obj\n<<>>\nendobj 12 0  obj <<')), [(1, 21), (12, 43)])
        for part in (b' obj', b'1 0 obj ', b'% obj\n', b'1 ', b'\0', b'1 %\n', b' ' * 600 + b'obj', b'%' * 600 + b'\nobj', b'1 0' + b' ' * 500 + b'%\nobj'):
            start = time.perf_counter()
            for _ in E._pdf_headers(part * (MB // len(part))):
                pass
            self.assertLess(time.perf_counter() - start, 8, part[:20])
        self.assertEqual(list(E._pdf_headers(b'1 0 obj ', 1)), [(None, 4)])


def sector(img, n):
    """Where the root folder of the file list described in this sector starts."""
    return struct.unpack_from('<I', img, n * 2048 + 158)[0] * 2048


def end_of(img, at):
    while img[at]:
        at += img[at]
    return at


class Iso(unittest.TestCase):
    def setUp(self):
        self.img = bytearray(iso({'README.TXT': GOOD}, {'readme.txt': GOOD, 'run.bat': BAD}))
        self.assertEqual(rate('a.iso', bytes(self.img))['level'], 'critical')

    def found(self, img, text):
        r = rate('a.iso', bytes(img))
        self.assertIn('run.bat', names(r), why(r))
        self.assertIn(r['level'], ('high', 'critical'), why(r))
        self.assertTrue(r['incomplete'])
        self.assertIn(text, why(r) + str(r['details']))

    def test_a_bad_record_in_either_list(self):
        for n in (16, 17):
            img = bytearray(self.img)
            img[end_of(img, sector(img, n))] = 5
            self.found(img, 'disk image is damaged')

    def test_a_bad_folder_does_not_end_the_walk(self):
        img = bytearray(iso({'README.TXT': GOOD}, {'a/readme.txt': GOOD, 'run.bat': BAD}))
        root = sector(img, 17)
        at = root
        while not img[at + 25] & 2 or img[at + 32] == 1:
            at += img[at]
        folder = struct.unpack_from('<I', img, at + 2)[0] * 2048
        img[folder] = 5
        self.found(img, 'disk image is damaged')

    def test_a_long_list_that_windows_does_not_show(self):
        img = bytearray(self.img)
        lba = len(img) // 2048
        rec = bytes([40, 0]) + struct.pack('<I', 19) + bytes(4) + struct.pack('<I', 1) + bytes(14) + b'\0\0\0' + bytes([6]) + b'A.TXT;'
        self.assertLessEqual(len(rec), 40)
        page = (rec.ljust(40, b'\0') * 51).ljust(2048, b'\0')
        img += page * 100
        struct.pack_into('<I', img, 16 * 2048 + 158, lba)
        struct.pack_into('<I', img, 16 * 2048 + 166, 100 * 2048)
        self.found(img, 'stopped reading')

    def test_contents_behind_their_attributes(self):
        def moved(front, back):
            img = bytearray(iso({'RUN.BAT': front.ljust(2048) + back}))
            at = sector(img, 16)
            while img[at + 32] < 2:
                at += img[at]
            img[at + 1] = 1
            struct.pack_into('<I', img, at + 10, len(back))
            return rate('a.iso', bytes(img))
        r = moved(GOOD, BAD)
        self.assertIn('RUN.BAT', names(r))
        self.assertIn(r['level'], C.RISKY)
        self.assertEqual(moved(b'\x00\x01 attributes', GOOD)['score'], rate('a.iso', iso({'RUN.BAT': GOOD}))['score'])

    def test_a_folder_behind_its_attributes(self):
        img = bytearray(iso({'a/RUN.BAT': BAD}))
        root = 16 * 2048 + 156
        at = sector(img, 16)
        while img[at + 32:at + 34] != b'\x01a':
            at += img[at]
        for rec in (at, root):
            img[rec + 1] = 1
            struct.pack_into('<I', img, rec + 2, struct.unpack_from('<I', img, rec + 2)[0] - 1)
            self.assertIn('RUN.BAT', ' '.join(names(rate('a.iso', bytes(img)))))

    def test_ordinary_images_get_no_note(self):
        r = rate('a.iso', iso({'README.TXT': GOOD, 'a/B.TXT': GOOD * 2}, {'readme.txt': GOOD, 'a/b.txt': GOOD * 2}))
        self.assertEqual((r['level'], r['incomplete']), ('low', False), why(r))


class WindowsCompressed(N.Base):
    STREAM = N.side_stream('WofCompressedData', b'packed')
    TAG = struct.pack('<IHH', 0x80000017, 16, 0) + bytes(16)

    def disk(self, *attrs):
        return N.with_records(N.PLAIN, {18: C._ntfs_record(18, 1, [N.STD, N.name_attr('run.bat'), *attrs])})

    def test_a_side_stream_alone_does_not_hide_the_contents(self):
        self.found(self.disk(N.data_attr(BAD), self.STREAM))
        v = bytearray(self.disk(C._ntfs_attr(0x80, runs=bytes([0x11, 1, 100]), real=len(BAD)), self.STREAM))
        v[100 * 512:100 * 512 + len(BAD)] = BAD
        self.found(bytes(v))

    def test_with_the_mark_windows_reads_the_stream(self):
        far = C._ntfs_attr(0xc0, runs=bytes([0x11, 1, 100]), real=len(self.TAG))
        for mark in (C._ntfs_attr(0xc0, self.TAG), far):
            v = bytearray(self.disk(N.data_attr(GOOD), self.STREAM, mark))
            v[100 * 512:100 * 512 + len(self.TAG)] = self.TAG
            self.assertIn('could not open "run.bat"', C.why(self.unsure(bytes(v))))


if __name__ == '__main__':
    unittest.main()
