# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Riza Karlsen
"""Files dropped into Office documents (an icon in the text; a double-click opens them) are taken out and checked. The documents are
built in memory; the scripts in them are the inert fragments of the other tests."""
import struct
import time
import unittest
import zlib

from tests import _env  # noqa: F401
import engine as E
from tests.test_attached_files import CLEAN, SCRIPT, rate, zipped
from tests.test_deep_documents import compound
from tests.test_scattered_documents import scatter


def why(r):
    return ' | '.join(x[1] for x in r['reasons'])


def package(name, body, kind=3):
    n = name.encode('latin1') + b'\0'
    p = b'\x02\0' + n + b'C:\\files\\' + n + b'\0\0' + struct.pack('<HI', kind, len(n)) + n + struct.pack('<I', len(body)) + body
    return struct.pack('<I', len(p)) + p


def holder(name, body, stream='\x01Ole10Native', **more):
    return compound([('\x01CompObj', bytes(100)), (stream, package(name, body, **more))])


def docx(obj, where='word'):
    return zipped({'[Content_Types].xml': b'<Types/>', where + '/document.xml': b'<w:document/>', where + '/embeddings/oleObject1.bin': obj})


def slides(obj):
    """An old presentation: the object lies packed in the stream of the presentation itself."""
    packed = zlib.compress(obj)
    record = b'\x10\0\x11\x10' + struct.pack('<II', len(packed) + 4, len(obj)) + packed
    return compound([('Current User', bytes(60)), ('PowerPoint Document', bytes(5000) + record + bytes(3000))])


def all_kinds(name, body):
    one = holder(name, body)
    return {'a.docx': docx(one), 'a.xlsx': docx(one, 'xl'), 'a.pptx': docx(one, 'ppt'), 'a.doc': one, 'a.xls': scatter(one), 'a.ppt': slides(one)}


class Dropped(unittest.TestCase):
    def test_a_harmful_script(self):
        for doc, data in all_kinds('notes.ps1', SCRIPT).items():
            with self.subTest(doc):
                r = rate(doc, data)
                self.assertIn(r['level'], ('high', 'critical'), why(r))

    def test_its_name_does_not_matter(self):
        alone = rate('notes.txt', SCRIPT)['score']
        for doc, data in all_kinds('notes.txt', SCRIPT).items():
            with self.subTest(doc):
                self.assertGreaterEqual(rate(doc, data)['score'], min(alone, 20))
        self.assertIn(rate('a.doc', holder('notes.ps1', SCRIPT, stream='\x01oLE10natIVe'))['level'], ('high', 'critical'))

    def test_an_archive_in_a_document(self):
        for doc, data in all_kinds('more.zip', zipped({'run.ps1': SCRIPT})).items():
            with self.subTest(doc):
                self.assertIn(rate(doc, data)['level'], ('high', 'critical'))

    def test_ordinary_files(self):
        for name, body in (('report.pdf', b'%PDF-1.4\n%%EOF\n'), ('list.txt', b'just a list\r\n' * 50), ('table.csv', b'a,b\r\n1,2\r\n' * 50),
                           ('inner.docx', docx(holder('deeper.txt', b'text\r\n' * 9)))):
            for doc, data in all_kinds(name, body).items():
                with self.subTest((name, doc)):
                    r = rate(doc, data)
                    self.assertLess(r['score'], 20, why(r))

    def test_a_harmless_script_is_no_more_than_a_hint(self):
        for doc, data in all_kinds('hello.ps1', CLEAN).items():
            with self.subTest(doc):
                self.assertLess(rate(doc, data)['score'], 45)

    def test_a_link_to_a_file_holds_nothing(self):
        self.assertLess(rate('a.doc', holder('list.txt', b'', kind=1))['score'], 20)


class Limits(unittest.TestCase):
    def test_damaged(self):
        good = holder('notes.ps1', CLEAN)
        for cut in range(0, len(good), max(len(good) // 40, 1)):
            r = rate('a.doc', good[:cut] + b'\xff' * 3 + good[cut + 3:])
            self.assertFalse(r.get('error'), cut)

    def test_packed_to_fill_the_memory(self):
        packed = zlib.compress(bytes(80_000_000), 9)
        record = b'\x10\0\x11\x10' + struct.pack('<II', len(packed) + 4, 0xFFFFFFF0) + packed
        start = time.perf_counter()
        rate('a.ppt', compound([('Current User', bytes(60)), ('PowerPoint Document', record * 30)]))
        self.assertLess(time.perf_counter() - start, 20)


if __name__ == '__main__':
    unittest.main()
