# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Riza Karlsen
"""Mails that are not written by the rules: mail programs show their attachments all the same. The attachments here are
harmless scripts and texts, built in memory."""
import base64
import binascii
import email.policy
import random
import time
import unittest
from email.message import EmailMessage

from tests import _env  # noqa: F401
import engine as E
from tests.test_attached_files import SCRIPT, rate, zipped

HEAD = b'From: a@example.com\r\nTo: b@example.com\r\nSubject: test\r\nMIME-Version: 1.0\r\n'
MIXED = b'Content-Type: multipart/mixed; boundary="XX"\r\n\r\n'
TEXT = b'--XX\r\nContent-Type: text/plain\r\n\r\nhello\r\n'


def b64(x):
    return base64.encodebytes(x).replace(b'\n', b'\r\n')


def uu(x, name=b'run.bat'):
    lines = b''.join(binascii.b2a_uu(x[i:i + 45]).replace(b'\n', b'\r\n') for i in range(0, len(x), 45))
    return b'begin 644 ' + name + b'\r\n' + lines + b'`\r\nend\r\n'


def part(name, x):
    return (b'--XX\r\nContent-Type: application/octet-stream; name="' + name + b'"\r\nContent-Transfer-Encoding: base64\r\n'
            b'Content-Disposition: attachment; filename="' + name + b'"\r\n\r\n' + b64(x))


def why(r):
    return ' | '.join(x[1] for x in r['reasons'])


PLAIN = HEAD + MIXED + TEXT + part(b'run.bat', SCRIPT) + b'--XX--\r\n'
ODD = {
    'a comment behind the encoding': PLAIN.replace(b': base64', b': base64 (x)'),
    'two boundaries': PLAIN.replace(b'boundary="XX"', b'boundary="ZZ"; boundary="XX"'),
    'a space before the colon': PLAIN.replace(b'-Encoding:', b'-Encoding :'),
    'a space before the colon of the type': PLAIN.replace(b'Content-Type:', b'Content-Type :'),
    'half a type': PLAIN.replace(b'multipart/mixed', b'multipart'),
    'two types': PLAIN.replace(b'MIME-Version: 1.0\r\n', b'MIME-Version: 1.0\r\nContent-Type: text/plain\r\n'),
    'a line that is no header': PLAIN.replace(b'Subject: test\r\n', b'Subject: test\r\nno colon here\r\n'),
    'a blank line in front': b'\r\n' + PLAIN,
    'a mark of UTF-8 in front': b'\xef\xbb\xbf' + PLAIN,
    'two encodings': PLAIN.replace(b'Content-Transfer-Encoding', b'Content-Transfer-Encoding: 7bit\r\nContent-Transfer-Encoding'),
    'a space in the blank line': PLAIN.replace(b'\r\n\r\n', b'\r\n \r\n'),
    'only line feeds, no header line': PLAIN.replace(b'Subject: test\r\n', b'no colon here\r\n').replace(b'\r\n', b'\n'),
    'in the text': HEAD + b'Content-Type: text/plain\r\n\r\nhello\r\n' + uu(SCRIPT),
    'in the text of an old mail': b'From: a@example.com\r\nSubject: x\r\n\r\nhello\r\n\r\n' + uu(SCRIPT) + b'\r\nbye\r\n',
    'in the text, a wrong letter': HEAD + b'\r\nhello\r\n' + uu(SCRIPT).replace(b'\r\nM', b'\r\n\r\nM', 1).replace(b'`\r\nend', b'a\x01\r\n`\r\nend'),
    'in a coded text': HEAD + b'Content-Type: text/plain\r\nContent-Transfer-Encoding: base64\r\n\r\n' + b64(b'hello\r\n' + uu(SCRIPT)),
    'its first line missing': PLAIN.replace(b': base64', b': x-uuencode').replace(b64(SCRIPT), uu(SCRIPT).split(b'\r\n', 1)[1]),
}


class Odd(unittest.TestCase):
    def test_every_attachment_is_rated(self):
        want = rate('a.eml', PLAIN)
        self.assertIn(want['level'], ('high', 'critical'))
        for kind, mail in ODD.items():
            with self.subTest(kind):
                r = rate('a.eml', mail)
                self.assertEqual(r['level'], want['level'], why(r))

    def test_two_names(self):
        """Mail programs differ in which of the two names they go by."""
        for a, b in ((b'run.bat', b'notes.txt'), (b'notes.txt', b'run.bat')):
            mail = PLAIN.replace(b'; name="run.bat"', b'; name="' + a + b'"').replace(b'filename="run.bat"', b'filename="' + b + b'"')
            self.assertIn('run.bat', rate('a.eml', mail)['details']['attachments'])

    def test_a_file_that_says_it_is_text(self):
        mail = HEAD + MIXED + TEXT + b'--XX\r\nContent-Type: text/plain\r\nContent-Transfer-Encoding: base64\r\n\r\n' + b64(zipped({'run.bat': SCRIPT})) + b'--XX--\r\n'
        self.assertIn(rate('a.eml', mail)['level'], ('high', 'critical'))

    def test_a_saved_page(self):
        page = PLAIN.replace(b'multipart/mixed', b'multipart/related')
        want = rate('a.mht', page)['level']
        self.assertIn(want, ('high', 'critical'))
        self.assertEqual(rate('a.mht', page.replace(b'Subject: test\r\n', b'Subject: test\r\nno colon here\r\n'))['level'], want)


class Ordinary(unittest.TestCase):
    def mails(self):
        R = random.Random(5)
        for i in range(60):
            m = EmailMessage(policy=email.policy.SMTP if i % 2 else email.policy.default)
            m['From'], m['To'], m['Subject'] = 'a@example.com', 'b@example.com', R.choice(('Hello', 'Grüße aus Köln', 'Re: list')) + ' %d' % i
            m.set_content(R.choice(('Hello,\n\nsee the file.\n-- \nA\n', 'Grüße\n' * 40, 'begin with the first page.\nThe name = x\n', '--\nline\n--- cut ---\n')))
            if i % 3:
                m.add_alternative('<html><body><p>Grüße %s</p><img src="cid:x"></body></html>' % ('text ' * 50), subtype='html')
            if i % 3 == 2:
                m.get_payload()[1].add_related(bytes(range(256)) * 9, 'image', 'png', cid='<x>')
            for k in range(i % 4):
                data = R.choice((b'%PDF-1.4 text ' * 40, bytes(R.randrange(256) for _ in range(R.randrange(1, 900))), b'a,b\r\n1,2\r\n' * 30, 'Größe\n'.encode() * 9))
                if data[:3] == b'a,b':
                    m.add_attachment(data.decode(), subtype='csv', filename='list.csv')
                else:
                    m.add_attachment(data, 'application', 'octet-stream', filename=R.choice(('a.dat', 'Bericht für März.pdf', 'a very long name ' * 6 + '.dat')))
            if i % 7 == 6:
                outer = EmailMessage(policy=m.policy)
                outer['From'], outer['Subject'] = 'c@example.com', 'Fwd'
                outer.set_content('forwarded\n')
                outer.add_attachment(m)
                m = outer
            yield m.as_bytes()

    def test_nothing_is_found_twice(self):
        for i, raw in enumerate(self.mails()):
            seen = []
            for p in email.message_from_bytes(raw).walk():
                if not p.is_multipart():
                    seen.append((E._mail_name(p), p.get_payload(decode=True) or b''))
            self.assertEqual([(n, len(x)) for n, x in E._mail_leftovers(raw, seen, E.new_ctx())], [], i)
            r = rate('a.eml', raw)
            self.assertEqual((r['level'], r['incomplete']), ('low', False), why(r))

    def test_talk_about_the_old_way(self):
        for text in ('To start, type\r\nbegin 644 name\r\nand end it with\r\nend\r\n', 'begin 644 a.txt\r\n`\r\nend\r\n', 'name="setup.exe" is what I typed\r\n'):
            r = rate('a.eml', HEAD + b'\r\n' + text.encode())
            self.assertEqual((r['score'], r['level']), (0, 'low'), (text, why(r)))


class Hostile(unittest.TestCase):
    def test_large_mails_stay_quick(self):
        for text in (b'\r\n' * 1_500_000, b' ' * 3_000_000, b'begin 644 a\n' * 250_000, b'name="a' * 400_000, b'encoding\n ' * 300_000, b'A: b\n\n' * 500_000):
            start = time.perf_counter()
            rate('a.eml', HEAD + text)
            self.assertLess(time.perf_counter() - start, 6, text[:9])

    def test_damage_makes_no_error(self):
        R = random.Random(3)
        mails = list(ODD.values())
        for i in range(400):
            b = bytearray(R.choice(mails))
            for _ in range(R.choice((1, 3, 9))):
                b[R.randrange(len(b))] = R.randrange(256)
            r = E.new_result('a.eml', len(b))
            E.analyze_eml(r, bytes(b), E.new_ctx(), 0)
            self.assertNotIn('could not be read', str(r['details']))


if __name__ == '__main__':
    unittest.main()
