# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Riza Karlsen
"""Attachments that Outlook packed into a winmail.dat (tnef.py). Built in memory, with the inert fragments of the other tests."""
import base64
import struct
import unittest

from tests import _env  # noqa: F401
import tnef
from tests.test_attached_files import CLEAN, SCRIPT, rate, zipped


def part(level, tag, value):
    return struct.pack('<BII', level, tag, len(value)) + value + struct.pack('<H', sum(value) & 0xFFFF)


def text(kind, value):
    return struct.pack('<III', kind, 1, len(value)) + value


def winmail(*files, long=False):
    out = tnef.START + b'\1\0' + part(1, 0x00089006, b'\0\0\1\0')
    for name, body in files:
        out += part(2, 0x00069002, bytes(14))
        if long == 'inside':
            out += part(2, 0x00069005, struct.pack('<I', 2) + text(0x3707001F, name.encode('utf-16-le') + b'\0\0') + text(0x37010102, body))
        else:
            out += part(2, 0x00018010, (name[:6] + '~1.TXT' if long else name).encode() + b'\0') + part(2, 0x0006800F, body)
            out += part(2, 0x00069005, struct.pack('<I', 1) + text(0x3707001E, name.encode() + b'\0')) if long else b''
    return out


def mail(body):
    return (b'From: a@' + b'example.com\r\nTo: b@' + b'example.com\r\nSubject: files\r\nMIME-Version: 1.0\r\nContent-Type: multipart/mixed; boundary="q"\r\n\r\n'
            b'--q\r\nContent-Type: text/plain\r\n\r\nhello\r\n--q\r\nContent-Type: application/ms-tnef; name="winmail.dat"\r\nContent-Transfer-Encoding: base64\r\n'
            b'Content-Disposition: attachment; filename="winmail.dat"\r\n\r\n' + base64.encodebytes(body) + b'\r\n--q--\r\n')


class Winmail(unittest.TestCase):
    def test_what_is_in_it(self):
        want = [('a longer name.txt', b'one'), ('second.pdf', b'two' * 99)]
        for long in (False, True, 'inside'):
            self.assertEqual(tnef.files(winmail(*want, long=long)), (want, True))

    def test_a_harmful_script(self):
        for long in (False, True, 'inside'):
            b = winmail(('notes.txt', b'just notes'), ('run.ps1', SCRIPT), long=long)
            for name, data in (('winmail.dat', b), ('a.bin', b), ('a.eml', mail(b)), ('a.zip', zipped({'winmail.dat': b}))):
                with self.subTest((name, long)):
                    self.assertIn(rate(name, data)['level'], ('high', 'critical'))

    def test_ordinary_attachments(self):
        b = winmail(('notes.txt', b'just notes'), ('report.pdf', b'%PDF-1.4\n%%EOF\n'))
        for name, data in (('winmail.dat', b), ('a.eml', mail(b))):
            self.assertLess(rate(name, data)['score'], 20)
        self.assertLess(rate('winmail.dat', winmail(('hello.ps1', CLEAN)))['score'], 45)

    def test_damaged(self):
        b = winmail(('notes.txt', b'just notes' * 50), ('run.ps1', CLEAN))
        for cut in range(0, len(b), 7):
            tnef.files(b[:cut])
            r = rate('winmail.dat', b[:cut] + b'\xff\xff\xff\xff' + b[cut + 4:])
            self.assertFalse(r.get('error'), cut)
        found, whole = tnef.files(winmail(('run.ps1', SCRIPT))[:-40])
        self.assertEqual((len(found), whole), (1, False))


if __name__ == '__main__':
    unittest.main()
