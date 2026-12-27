# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Riza Karlsen
"""Objects in documents that Office opens with another program or from the web. The objects are built in memory and hold only
the letters that make the rule speak: no code, and addresses that lead nowhere."""
import struct
import time
import unittest

from tests import _env  # noqa: F401
import engine as E
from tests.test_attached_files import rate, zipped
from tests.test_deep_documents import compound
from tests.test_scattered_documents import scatter

CLASS = bytes.fromhex('02ce0200' + '00000000' + 'c000000000000046')               # the old Equation Editor
LINK = bytes.fromhex('e0c9ea79' + 'f9bace11' + '8c8200aa' + '004ba90b')            # an address of the web, as Windows stores one
FAR, NEAR = 'htt' + 'ps://files.example.org/a.doc', ('htt' + 'p://server/a.xls', 'htt' + 'p://10.0.0.5/a.xls', 'htt' + 'p://files.firm.local/a.xls')


def classed(doc, cls):
    """The same document with this class on its first entry."""
    doc = bytearray(doc)
    at = 512 + 512 * struct.unpack_from('<I', doc, 48)[0]
    doc[at + 80:at + 96] = cls
    return bytes(doc)


def equation(font=b'Times New Roman', stream='Equation Native', front=b'\x0a\x01'):
    body = b'\x03\x01\x01\x03\x0a' + front + b'\x08\x81\x00' + font + b'\0' + b'\x02\x81x\0' * 9
    head = struct.pack('<HIHIIIII', 28, 0x20000, 0xC16E, len(body), 0, 0, 0, 0)
    return classed(compound([('\x01CompObj', bytes(100)), (stream, head + body), ('\x01Ole', bytes(20))]), CLASS)


def linked(address):
    text = address.encode('utf-16-le') + b'\0\0'
    return compound([('\x01CompObj', bytes(100)), ('\x01Ole', b'\x01\0\0\2' + bytes(24) + LINK + struct.pack('<I', len(text)) + text + bytes(60))])


def rtf(obj, cls=b'Equation.3', how=b'\\objemb', more=b''):
    n = lambda x: struct.pack('<I', len(x) + 1) + x + b'\0'
    raw = struct.pack('<II', 0x501, 2) + n(cls) + struct.pack('<II', 0, 0) + struct.pack('<I', len(obj)) + obj
    return b'{\\rtf1\\ansi ' + more + b'{\\object' + how + b'{\\*\\objclass ' + cls + b'}{\\*\\objdata ' + raw.hex().encode() + b'}}}'


def why(r):
    return ' | '.join(x[1] for x in r['reasons'])


class Equations(unittest.TestCase):
    def test_an_ordinary_equation(self):
        for doc in (equation(), equation(b'Euclid Math One Extended Bold'), equation(b'Symbol', front=b'\x01')):
            for name, data in (('a.doc', doc), ('a.rtf', rtf(doc)), ('a.docx', self.docx(doc))):
                r = rate(name, data)
                self.assertEqual(r['level'], 'low', why(r))
                self.assertNotIn(E.EQUATION_TRAP, why(r))

    def docx(self, obj):
        return zipped({'[Content_Types].xml': b'<Types/>', 'word/document.xml': b'<w:document/>', 'word/embeddings/oleObject1.bin': obj})

    def test_a_font_name_that_is_too_long(self):
        for front in (b'', b'\x01', b'\x0a\x01', b'\x0a\x00\x01'):
            doc = equation(b'A' * 48, front=front)
            for name, data in (('a.doc', doc), ('a.doc', scatter(doc)), ('a.rtf', rtf(doc)), ('a.docx', self.docx(doc)), ('a.doc', rtf(doc, b'Word.Document.8'))):
                with self.subTest((front, name)):
                    r = rate(name, data)
                    self.assertIn(E.EQUATION_TRAP, why(r))
                    self.assertIn(r['level'], ('high', 'critical'))

    def test_its_data_in_the_wrong_place(self):
        for stream in ('\x01Ole10Native', '\x01oLE10natIVe'):
            self.assertIn(E.EQUATION_TRAP, why(rate('a.rtf', rtf(equation(stream=stream)))))

    def test_another_object_in_that_place(self):
        doc = compound([('\x01CompObj', bytes(100)), ('\x01Ole10Native', bytes(300))])
        self.assertNotIn(E.EQUATION_TRAP, why(rate('a.doc', doc)))


class Links(unittest.TestCase):
    def test_an_object_from_the_web(self):
        for a in (FAR, 'mht' + 'ml:' + FAR + '!x-usc:' + FAR, '//files.example.org@SSL/a/b.doc'):
            for name, data in (('a.doc', linked(a)), ('a.rtf', rtf(linked(a), b'OLE2Link', b'\\objautlink'))):
                with self.subTest((a, name)):
                    r = rate(name, data)
                    self.assertIn(E.WEB_OBJECT, why(r))
                    self.assertEqual(r['level'], 'medium', why(r))

    def test_loaded_when_opened(self):
        r = rate('a.rtf', rtf(linked(FAR), b'OLE2Link', b'\\objautlink\\objupdate'))
        self.assertIn('without a click', why(r))
        self.assertIn(r['level'], ('high', 'critical'))
        r = rate('a.rtf', rtf(linked(NEAR[0]), b'Excel.Sheet.8', b'\\objautlink\\objupdate'))
        self.assertEqual((r['level'], 'without a click' in why(r)), ('low', False), why(r))

    def test_an_object_from_the_own_network(self):
        for a in NEAR:
            self.assertNotIn(E.WEB_OBJECT, why(rate('a.doc', linked(a))), a)

    def test_an_ordinary_link_in_a_sheet(self):
        """The same mark in a sheet is a link to click on."""
        text = FAR.encode('utf-16-le') + b'\0\0'
        doc = compound([('Workbook', bytes(3000) + LINK + struct.pack('<I', len(text)) + text + bytes(3000))])
        self.assertEqual(rate('a.xls', doc)['score'], 0)


class Templates(unittest.TestCase):
    def test_a_template_from_the_web(self):
        for t in (FAR, ''.join("\\'%02x" % ord(c) for c in FAR), ''.join('\\u%d?' % ord(c) for c in FAR), ''.join('\\u%d ' % (ord(c) - 65536) for c in FAR)):
            r = rate('a.rtf', b'{\\rtf1{\\*\\template ' + t.encode() + b'}hello}')
            self.assertEqual(r['level'], 'medium', (t[:20], why(r)))

    def test_ordinary_templates(self):
        for t in ('C:\\\\Users\\\\Public\\\\Normal.dotm', 'Normal.dotm', '\\\\\\\\server\\\\share\\\\letter.dot', NEAR[0], ''):
            self.assertEqual(rate('a.rtf', b'{\\rtf1{\\*\\template ' + t.encode() + b'}see ' + FAR.encode() + b'}')['score'], 0, t)


class Quick(unittest.TestCase):
    def test_large_files(self):
        for data in (b'{\\rtf1' + b'\\template' * 900_000, b'{\\rtf1{\\template ' + b"\\'41" * 2_000_000, compound([('\x01Ole', LINK * 200_000)]),
                     compound([('Equation Native', bytes(28) + b'\x03\1\1\3\n' + b'\x0a' * 3_000_000)])):
            start = time.perf_counter()
            rate('a.rtf' if data[:1] == b'{' else 'a.doc', data)
            self.assertLess(time.perf_counter() - start, 5, data[:20])


if __name__ == '__main__':
    unittest.main()
