# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Riza Karlsen
"""Three more places contents were passed over: a program inside a disk image under a harmless-looking name, a
password-protected Office document (reported as checked although nothing in it could be read), and the parts of a
PDF packed with something other than plain Flate.

Every fixture is harmless bytes written to a temporary folder. Nothing is run, opened in Office or mounted."""
import base64
import os
import time
import unittest
import zlib

from tests import _env
import engine as E
from tests.test_fp_fixes import pe
from tests.test_more_containers import GOOD, fat_volume, mbr, scan, why, write

PROGRAM = bytes(pe(['MessageBoxA'], dll=False))


class DisguisedInImage(unittest.TestCase):
    def setUp(self):
        self.d = _env.work_dir('moregaps-disk')

    def test_a_program_named_like_a_picture_is_opened(self):
        r = scan(write(os.path.join(self.d, 'stick.img'), mbr(fat_volume({'README.TXT': GOOD, 'HOLIDAY.JPG': PROGRAM}))))
        self.assertIn('"HOLIDAY.JPG"', why(r).upper())
        self.assertIn('disguised', why(r))

    def test_a_real_picture_and_text_are_not_opened(self):
        files = {'README.TXT': GOOD, 'PHOTO.JPG': b'\xff\xd8\xff\xe0' + bytes(300)}
        r = scan(write(os.path.join(self.d, 'ok.img'), mbr(fat_volume(files))))
        self.assertEqual((r['level'], bool(r.get('incomplete'))), ('low', False), why(r))
        self.assertNotIn('PHOTO.JPG', why(r).upper())

    def test_the_look_has_a_limit_that_is_said(self):
        entries = [(f'p{i}.dat', i, 100, False) for i in range(E.PEEK_MAX + 7)]
        r = E.new_result('x.img', 1)
        E.image_files(r, entries, lambda e: b'', {'budget': 10 ** 9, 'deadline': time.time() + 60}, 0, peek=lambda e: b'plain text here......')
        self.assertTrue(r.get('incomplete'))
        self.assertIn('7 files in the disk image were not looked at', why(r))


def ole(*stream_names):
    return b'\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1' + bytes(504) + b''.join(n.encode('utf-16-le') + bytes(64) for n in stream_names) + bytes(2048)


class EncryptedOffice(unittest.TestCase):
    def setUp(self):
        self.d = _env.work_dir('moregaps-office')

    def test_a_password_protected_document_is_not_called_checked(self):
        for name in ('invoice.docx', 'figures.xlsx'):
            r = scan(write(os.path.join(self.d, name), ole('EncryptionInfo', 'EncryptedPackage')))
            self.assertTrue(r.get('incomplete'), (name, why(r)))
            self.assertIn('password-protected Office document', why(r))
            self.assertNotEqual(r['verdict'], 'No threats found')
            self.assertEqual(r['level'], 'low')                    # being protected is not by itself a threat

    def test_an_ordinary_old_document_is_as_before(self):
        r = scan(write(os.path.join(self.d, 'notes.doc'), ole('WordDocument', '1Table')))
        self.assertFalse(r.get('incomplete'), why(r))
        self.assertNotIn('password', why(r))


def pdf(objstm_dict, payload, extra=b''):
    return (b'%PDF-1.5\n1 0 obj\n<< /Type /Catalog /Pages 2 0 R >>\nendobj\n'
            b'5 0 obj\n<< /Type /ObjStm /N 1 /First 4 ' + objstm_dict + b' /Length ' + str(len(payload)).encode() +
            b' >>\nstream\n' + payload + b'\nendstream\nendobj\n' + extra + b'trailer\n<< /Root 1 0 R >>\n%%EOF\n')


HIDDEN = b'7 0 << /OpenAction 8 0 R /S /JavaScript /JS (app.alert\\(1\\)) >>'
AUTO = 'PDF runs JavaScript automatically when opened'


class PdfPacking(unittest.TestCase):
    def setUp(self):
        self.d = _env.work_dir('moregaps-pdf')

    def go(self, name, data):
        return scan(write(os.path.join(self.d, name), data))

    def test_each_packing_is_undone(self):
        hexed = base64.b16encode(zlib.compress(HIDDEN)) + b'>'
        cases = {
            'flate.pdf': (b'/Filter /FlateDecode', zlib.compress(HIDDEN)),
            'hex-flate.pdf': (b'/Filter [/ASCIIHexDecode /FlateDecode]', hexed),
            'a85-flate.pdf': (b'/Filter [ /ASCII85Decode /FlateDecode ]', base64.a85encode(zlib.compress(HIDDEN)) + b'~>'),
            'short-names.pdf': (b'/Filter [/AHx /Fl]', hexed),
            'runlength.pdf': (b'/Filter /RunLengthDecode', b''.join(bytes([len(HIDDEN[i:i + 100]) - 1]) + HIDDEN[i:i + 100]
                                                                 for i in range(0, len(HIDDEN), 100)) + b'\x80'),
            'lzw.pdf': (b'/Filter /LZWDecode', lzw_literal(HIDDEN)),
        }
        for name, (d, payload) in cases.items():
            r = self.go(name, pdf(d, payload))
            self.assertIn(AUTO, why(r), name)
            self.assertFalse(r.get('incomplete'), (name, why(r)))

    def test_lzw_matches_the_example_in_the_pdf_standard(self):
        self.assertEqual(E._pdf_lzw(bytes.fromhex('800B6050220C0C8501'), 100), bytes.fromhex('2D2D2D2D2D412D2D2D42'))
        self.assertEqual(E._pdf_runlength(b'\x02abc\xfeX\x80zz', 100), b'abcXXX')
        self.assertEqual(len(E._pdf_runlength(b'\x81A' * 50, 64)), 64)             # the cap holds

    def test_a_part_that_cannot_be_unpacked_is_said(self):
        for name, d, payload in (('odd.pdf', b'/Filter /JBIG2Decode', b'\x00' * 40),
                                 ('broken.pdf', b'/Filter /FlateDecode', b'not zlib at all'),
                                 ('predictor.pdf', b'/Filter /FlateDecode /DecodeParms << /Predictor 12 /Columns 4 >>',
                                  zlib.compress(HIDDEN))):
            r = self.go(name, pdf(d, payload))
            self.assertTrue(r.get('incomplete'), (name, why(r)))
            self.assertIn('could not be unpacked', why(r), name)

    def test_an_encrypted_pdf_with_packed_objects_is_said(self):
        r = self.go('locked.pdf', pdf(b'/Filter /FlateDecode', os.urandom(60),
                                      extra=b'9 0 obj\n<< /Filter /Standard /V 4 >>\nendobj\n').replace(
            b'<< /Root 1 0 R >>', b'<< /Root 1 0 R /Encrypt 9 0 R >>'))
        self.assertTrue(r.get('incomplete'), why(r))
        self.assertIn('password-protected PDF', why(r))
        self.assertNotIn('could not be unpacked', why(r))            # one plain reason, not two

    def test_an_ordinary_pdf_is_as_before(self):
        plain = b'%PDF-1.4\n1 0 obj\n<< /Type /Catalog /Pages 2 0 R >>\nendobj\ntrailer\n<< /Root 1 0 R >>\n%%EOF\n'
        packed = pdf(b'/Filter /FlateDecode', zlib.compress(b'7 0 << /Type /Page >>'))
        for name, data in (('plain.pdf', plain), ('packed.pdf', packed)):
            r = self.go(name, data)
            self.assertEqual((r['level'], bool(r.get('incomplete')), r['score']), ('low', False, 0), (name, why(r)))


def lzw_literal(data):
    """LZW with a clear code first and every byte as its own 9-bit code (fine for under 250 bytes)."""
    assert len(data) < 250
    codes = [256] + list(data) + [257]
    acc = ''.join(format(c, '09b') for c in codes)
    acc += '0' * (-len(acc) % 8)
    return bytes(int(acc[i:i + 8], 2) for i in range(0, len(acc), 8))


if __name__ == '__main__':
    unittest.main()
