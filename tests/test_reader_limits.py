# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Riza Karlsen
"""Documents, winmail.dat files and zips that are built to take long or to lead the readers past what is in them. Built in memory, with the
inert fragments of the other tests."""
import struct
import time
import unittest
import zlib

from tests import _env  # noqa: F401
import engine as E
import officeways as W
import tnef
import zipgaps as G
from tests import test_dropped_files as D, test_officeways as O, test_tnef as T
from tests.test_attached_files import CLEAN, SCRIPT, plain as P, rate, zipped
from tests.test_deep_documents import compound

RISKY = ('high', 'critical')
TYPES, MB = '[Content_Types].xml', 1024 * 1024
why = O.why


def big(streams):
    """A Compound File with sectors of 4 KB, which can be larger than those of compound(). Every stream is filled up to 4 KB."""
    data, fat = [], []

    def put(b):
        n, first = max(1, -(-len(b) // 4096)), len(fat)
        data.append(b.ljust(n * 4096, b'\0'))
        fat.extend([first + i + 1 for i in range(n - 1)] + [0xFFFFFFFE])
        return first

    def entry(name, kind, start, size):
        raw = name.encode('utf-16-le') + b'\0\0'
        return raw.ljust(64, b'\0') + struct.pack('<HBB', len(raw), kind, 1) + b'\xff' * 12 + bytes(36) + struct.pack('<IQ', start, size)
    rows = [entry('Root Entry', 5, 0xFFFFFFFE, 0)]
    for name, b in streams:
        rows.append(entry(name, 2, put(b), max(len(b), 4096)))
    at, k = put(b''.join(rows)), 1
    while len(fat) + k > k * 1024:
        k += 1
    first = len(fat)
    table = fat + [0xFFFFFFFD] * k
    table += [0xFFFFFFFF] * (k * 1024 - len(table))
    head = (bytes.fromhex('d0cf11e0a1b11ae1') + bytes(16) + struct.pack('<HHHHH', 0x3E, 4, 0xFFFE, 12, 6) + bytes(6)
            + struct.pack('<IIIIIIIII', 1, k, at, 0, 4096, 0xFFFFFFFE, 0, 0xFFFFFFFE, 0)
            + struct.pack('<109I', *([first + i for i in range(k)] + [0xFFFFFFFF] * (109 - k))))
    return head.ljust(4096, b'\0') + b''.join(data) + struct.pack(f'<{len(table)}I', *table)


def action(target):
    text = target.encode('utf-16-le')
    inner = struct.pack('<HHI', 0, 0x0FF3, 16) + bytes(8) + b'\2' + bytes(7) + struct.pack('<HHI', 0x20, 0x0FBA, len(text)) + text
    return struct.pack('<HHI', 15, 0x0FF2, len(inner)) + inner


def show(body, name='PowerPoint Document', first=()):
    return (big if first else compound)([*first, ('Current User', bytes(60)), (name, bytes(5000) + body + bytes(3000))])


class Quick(unittest.TestCase):
    def quick(self, seconds, what, *args):
        start = time.perf_counter()
        got = what(*args)
        self.assertLess(time.perf_counter() - start, seconds)
        return got

    def test_numbers_in_a_field(self):
        quote = P('quo~~te ')
        self.quick(1, lambda: list(E.dde_fields('\x13' + quote + '1' * 26 + 'x')))       # (every two digits more took four times as long)
        letters = ' '.join(str(ord(x)) for x in P('D~~DE') + ' ' + O.SHELL + ' "/c a"')
        for text in (letters, letters.replace(' ', '"  ')):
            self.assertEqual([x[0] for x in E.dde_fields(f'\x13\x13{quote}{text}\x14x\x15\x15')], [O.SHELL])

    def test_records_that_reach_into_each_other(self):
        atom = b'\xf3\x0f\x10\0\0\0' + bytes(8) + b'\2' + bytes(7) + b'\0\0\xba\x0f' + struct.pack('<I', 16000)
        self.assertEqual(self.quick(4, W.old_shapes, atom * 15_000), [])
        self.assertEqual(W.old_shapes(atom * 50 + action(O.COMMAND))[0][0], 45)

    def test_many_shapes_with_one_target(self):
        slide = '<a:hlinkClick r:id="r" action="ppaction://program"/>' * 30_000
        self.assertEqual(self.quick(3, W.shapes, slide, '<Relationship Id="r" Target="' + 'a ' * 3900 + '"/>'), [])
        last = slide + '<a:hlinkClick r:id="rId1" action="ppaction://program"/>'
        self.assertEqual(W.shapes(last, O.relation('hyperlink', O.COMMAND))[0][0], 45)

    def test_a_table_full_of_signs(self):
        for text in ('"=' * MB, '>"=a' * MB, ',=' + O.SHELL + '|', (',=' + O.SHELL + '|') * 300_000):
            self.assertEqual(self.quick(4, lambda: list(E.dde_cells(text))), [])


class Found(unittest.TestCase):
    def test_cells(self):
        ask = O.SHELL + "|'/c a'!A0"
        for text in (f'={ask}', f'1,={ask}', f'1;"  +1+{ask}"', f'a\r\n@SUM(1){ask}', '"' + ' ' * 250 + f'"={ask}'):
            self.assertEqual(list(E.dde_cells(text)), [(O.SHELL, "'/c a'")], text[:20])
        for text in (ask, f'a {ask}', f'={"a" * 300}{ask}', f'=a|{ask}', f'={O.SHELL}|a\r\nb!', f'=x{ask}', '= ' + 'a' * 230 + ' ' + ask):
            self.assertEqual(list(E.dde_cells(text)), [], text[:20])

    def test_streams_by_any_name(self):
        book = O.old_book(O.COMMAND) + bytes(5000)
        for name in ('Workbook', 'WORKBOOK', 'Book'):
            self.assertIn(W.SHEET_FAR, why(rate('a.xls', compound([(name, book)]))))
        self.assertIn(W.SHAPE, why(rate('a.ppt', show(action(O.COMMAND), 'POWERPOINT DOCUMENT'))))
        self.assertIn(W.SHAPE, why(rate('a.ppt', show(action(O.COMMAND), first=[('Pictures', bytes(17 * MB))]))))

    def test_excel_95(self):
        text = O.COMMAND
        formula = bytes(20) + b'\x17' + bytes([len(text)]) + text.encode() + b'\x42\x01\x6e\x00'
        for name, flags, runs in ((b'\1', 0x20, True), (b'Auto_Open', 0, True), (b'Prices', 0, False)):
            book = (O.record(0x809, b'\0\5\5\0' + bytes(4)) + O.record(0x85, bytes(5) + b'\1\1M') +
                    O.record(0x18, struct.pack('<HBBH', flags, 0, len(name), 5) + bytes(8) + name + bytes(5)) + O.record(6, formula) + O.record(10, b''))
            self.assertEqual(W.old_workbook(book) is not None, runs, name)

    def test_objects_in_an_old_presentation(self):
        obj, calm = D.holder('notes.ps1', SCRIPT), D.holder('a.txt', b'text')

        def packed(o, broken=0):
            z = zlib.compress(o)
            return b'\x10\0\x11\x10' + struct.pack('<II', len(z) + 4, len(o)) + (z[:-4] + bytes(4) if broken else z)
        for body in (b'\0\0\x11\x10' + struct.pack('<I', len(obj)) + obj, packed(obj, True)):
            self.assertIn(rate('a.ppt', show(body))['level'], RISKY)
        r = rate('a.ppt', show(packed(calm) * 45))
        self.assertTrue(r['incomplete'])
        self.assertLess(r['score'], 20)
        r = rate('a.ppt', show(packed(calm) * 30))
        self.assertFalse(r['incomplete'])

    def test_parts_with_other_names(self):
        book = b'<workbook><definedNames><definedName name="_xlnm.Auto_Open">M!$A$1</definedName></definedNames></workbook>'
        cells = '<xm:macrosheet><sheetData><c r="A1"><f>%s</f></c></sheetData></xm:macrosheet>'
        f = P('EX~~EC') + f'("{O.COMMAND}"&"{"x" * 1500}")'
        kind = lambda name, t: f'<Override PartName="/{name}" ContentType="application/vnd.{t}+xml"/>'
        types = '<Types>' + kind('xl/b.xml', 'ms-excel.sheet.macroEnabled.main') + kind('xl/worksheets/sheet1.xml', 'ms-excel.macrosheet')
        types += kind('ppt/more/s.xml', 'openxmlformats-officedocument.presentationml.slide') + '</Types>'
        for text in (O.esc(f), ''.join('&#%05d;' % ord(x) for x in f)):
            r = rate('a.xlsm', zipped({TYPES: types.encode(), 'xl/b.xml': book, 'xl/worksheets/sheet1.xml': (cells % text).encode()}))
            self.assertIn(W.SHEET_FAR, why(r))
        r = rate('a.xlsm', zipped({TYPES: types.encode(), 'xl/b.xml': book.replace(b'Auto_Open', b'Prices'), 'xl/worksheets/sheet1.xml': (cells % 'RETURN()').encode()}))
        self.assertLess(r['score'], 20, why(r))
        slide = b'<p:sld><a:hlinkClick r:id="rId1" action="ppaction://program"/></p:sld>'
        r = rate('a.pptx', zipped({TYPES: types.encode(), 'ppt/presentation.xml': b'<p/>', 'ppt/more/s.xml': slide,
                                   'ppt/more/_rels/s.xml.rels': O.relation('hyperlink', O.COMMAND).encode()}))
        self.assertIn(W.SHAPE, why(r))

    def test_relationships_in_utf_16(self):
        rels = O.relation('attached' + 'Template', O.BARE + '/a.dotm')
        for form in ('utf-8', 'utf-16'):
            r = rate('a.docx', zipped({TYPES: b'<Types/>', 'word/document.xml': b'<w:document/>', 'word/_rels/settings.xml.rels': rels.encode(form)}))
            self.assertIn('loads a remote template', why(r))


class Winmail(unittest.TestCase):
    def mail(self, *more):
        return tnef.START + b'\1\0' + T.part(1, 0x00089006, b'\0\0\1\0') + T.part(2, 0x00069002, bytes(14)) + b''.join(T.part(2, *x) for x in more)

    def properties(self, *props):
        return 0x00069005, struct.pack('<I', len(props)) + b''.join(x + bytes(-len(x) % 4) for x in props)

    def test_what_hides_an_attachment(self):
        name = T.text(0x3707001F, 'run.ps1'.encode('utf-16-le') + b'\0\0')
        decoy = T.text(0x0E200102, b'\x02\x01\x01\x37' + struct.pack('<II', 1, 4) + b'text')
        named = struct.pack('<II', 0x80000003, 0)[:4] + bytes(16) + struct.pack('<II', 1, 6) + b'a\0b\0\0\0\0\0' + struct.pack('<I', 5)
        inside = bytes.fromhex('0703020000000000c000000000000046') + T.winmail(('run.ps1', SCRIPT))
        for k, b in enumerate((self.mail(self.properties(decoy, name, T.text(0x37010102, SCRIPT))),
                               self.mail(self.properties(named, name, T.text(0x37010102, SCRIPT))),
                               self.mail(self.properties(T.text(0x3001001E, b'Re: a\0'), T.text(0x3701000D, inside))),
                               self.mail((0x00018010, b'run.ps1\0'), (0x0006800F, SCRIPT), (0x0006800F, b'just text')),
                               self.mail((0x00018010, b'run.ps1\0'), (0x0006800F, b'just text'), self.properties(name, T.text(0x37010102, SCRIPT))))):
            with self.subTest(k):
                r = rate('winmail.dat', b)
                self.assertIn(r['level'], RISKY, why(r))
                self.assertFalse(r['incomplete'])

    def test_one_that_ends_like_a_zip(self):
        z = bytearray(zipped({'a.txt': b'hello'}))
        struct.pack_into('<H', z, len(z) - 2, 2)                # (a remark of two bytes: the checksum of the attachment)
        b = T.winmail(('run.ps1', SCRIPT), ('a.zip', bytes(z)))
        self.assertEqual(E.sniff(b, 'winmail.dat'), 'zip')
        self.assertIn(rate('winmail.dat', b)['level'], RISKY)
        self.assertLess(rate('winmail.dat', T.winmail(('a.txt', b'text'), ('a.zip', bytes(z))))['score'], 20)


class Lists(unittest.TestCase):
    def test_more_listed_files_than_are_opened(self):
        """A zip that Python refuses for one name, with more files than are taken out by the list: nothing hides the others, and they are opened."""
        for script, risky in ((CLEAN, False), (SCRIPT, True)):
            z = bytearray(zipped({'n\u00e4me.txt': b'text', **{f'lib/{i}.js': b'var a = %d;\n' % i for i in range(2500)}, 'run.ps1': script}))
            at = -1
            while (at := z.find('n\u00e4me'.encode(), at + 1)) >= 0:
                z[at + 1:at + 3] = b'\xff\xff'
            r = rate('a.zip', bytes(z))
            self.assertNotIn('hides', why(r))
            self.assertEqual(r['level'] in RISKY, risky, why(r))


if __name__ == '__main__':
    unittest.main()
