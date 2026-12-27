# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Riza Karlsen
"""A document that has Word or Excel start a program through a DDE link. Samples are text made in memory ('~~' splits the
telling words), only read and never opened by Office."""
import html
import io
import time
import unittest
import zipfile

from tests import _env
from tests.test_attached_files import ole, rate
from tests.test_running_code import plain

FIELD = plain(r'DDE~~AUTO c:\\\\windows\\\\system32\\\\c~~md.exe "/k echo hello"')
GOOD = r'DDEAUTO Excel.Sheet.12 "C:\\\\Users\\\\me\\\\cmd budget\\\\2026.xlsx" "Sheet1!R1C1" \\a \\f 5 \\h'
SERVICE, TOPIC = plain('c~~md'), '/c echo hello'


def docx(xml, part='word/document.xml'):
    b = io.BytesIO()
    with zipfile.ZipFile(b, 'w') as z:
        z.writestr('[Content_Types].xml', '<Types/>')
        if part != 'word/document.xml':
            z.writestr('word/document.xml', '<w:document/>')
        z.writestr(part, '<w:document xmlns:w="x"><w:body>' + xml + '</w:body></w:document>')
    return b.getvalue()


def field(text, cut=0):
    parts = [text[i:i + cut] for i in range(0, len(text), cut)] if cut else [text]
    char = '<w:r><w:fldChar w:fldCharType="%s"/></w:r>'
    return char % 'begin' + ''.join(f'<w:r><w:rPr/><w:instrText xml:space="preserve">{html.escape(p)}</w:instrText></w:r>' for p in parts) \
        + char % 'separate' + '<w:r><w:t>x</w:t></w:r>' + char % 'end'


def xlsx(service, topic):
    b = io.BytesIO()
    with zipfile.ZipFile(b, 'w') as z:
        z.writestr('xl/workbook.xml', '<workbook/>')
        z.writestr('xl/externalLinks/externalLink1.xml', f'<externalLink xmlns="x"><ddeLink ddeService="{html.escape(service)}" '
                   f'ddeTopic="{html.escape(topic)}"><ddeItems/></ddeLink></externalLink>')
    return b.getvalue()


def rtf(text):
    return ('{\\rtf1 {\\field{\\*\\fldinst {\\rtlch ' + text.replace('AUTO', '}{\\b AUTO') + '}}{\\fldrslt x}}}').encode()


class Dde(unittest.TestCase):
    def found(self, name, data):
        return [p for p, t, h in rate(name, data)['reasons'] if 'DDE link' in t]

    def test_a_program_is_seen(self):
        numbers = 'QUOTE ' + ' '.join(str(ord(c)) for c in SERVICE)
        for what, name, data in (
                ('field', 'a.docx', docx(field(FIELD))),
                ('field in pieces', 'a.docx', docx(field(FIELD, 2))),
                ('simple field', 'a.docx', docx(f'<w:fldSimple w:instr="{html.escape(FIELD)}"/>')),
                ('in the header', 'a.docx', docx(field(FIELD), 'word/header1.xml')),
                ('letters as numbers', 'a.docx', docx(field(plain('DDE~~AUTO ')).split('<w:r><w:fldChar w:fldCharType="separate"')[0]
                                                      + field(numbers) + field(' "/c echo"').split('/></w:r>', 1)[1])),
                ('workbook', 'a.xlsx', xlsx(SERVICE, TOPIC)),
                ('workbook, behind the name of Excel', 'a.xlsx', xlsx('MSEXCEL', plain(r'\..\..\Windows\System32\c~~md.exe /c echo'))),
                ('old document', 'a.doc', ole({'WordDocument': b'x\x13 ' + FIELD.encode() + b' \x14x\x15'})),
                ('old document, two bytes a letter', 'a.doc', ole({'WordDocument': ('x\x13 ' + FIELD + ' \x14x\x15').encode('utf-16-le')})),
                ('old workbook', 'a.xls', ole({'Workbook': b'\xae\x01' + SERVICE.encode() + b'\x03' + TOPIC.encode()})),
                ('old workbook, two bytes a letter', 'a.xls', ole({'Workbook': b'\xae\x01' + (SERVICE + '\x03' + TOPIC).encode('utf-16-le')})),
                ('behind many harmless ones', 'a.docx', docx(field(GOOD) * 1000 + field(FIELD))),
                ('rtf', 'a.rtf', rtf(FIELD)),
                ('rtf named .doc', 'a.doc', rtf(FIELD)),
                ('table as text', 'a.csv', f"a,b\r\n1,=2+5+{SERVICE}|' {TOPIC}'!A0\r\n".encode())):
            with self.subTest(what):
                self.assertEqual(self.found(name, data), [45], what)

    def test_put_together_by_other_fields(self):
        inner = field(plain('DDE~~AUTO ')).split('<w:r><w:fldChar w:fldCharType="separate"')[0] + field('REF c') + field(' x').split('/></w:r>', 1)[1]
        self.assertEqual(self.found('a.docx', docx(inner)), [30])

    def test_links_to_other_documents_are_fine(self):
        for name, data in (('a.docx', docx(field(GOOD) + field('PAGE') + field(' HYPERLINK "https://example.com/dde" ')
                                           + '<w:t>Type DDEAUTO cmd to see it</w:t>')),
                           ('a.xlsx', xlsx('Excel', r'C:\data\[cmd budget.xlsx]Sheet1')), ('a.xlsx', xlsx('RSLINX', 'PLC1')), ('a.xlsx', xlsx('MT4', 'BID')),
                           ('a.doc', ole({'WordDocument': b'x\x13 ' + GOOD.encode() + b' \x14x\x15 cmd /c'})),
                           ('a.rtf', rtf(GOOD)), ('a.csv', b'a,b\r\n=SUM(A1:A2),"cmd | grep x!"\r\n-5,|cmd|!\r\n')):
            r = rate(name, data)
            self.assertEqual((r['score'], r['incomplete']), (0, False), (name, r['reasons']))

    def test_what_it_runs_is_rated(self):
        from tests.test_attached_files import SCRIPT
        code = '; '.join(SCRIPT.decode().splitlines())
        r = rate('a.xlsx', xlsx(plain('power~~shell'), '-c "' + code + '"'))
        self.assertGreater(r['score'], rate('a.xlsx', xlsx(SERVICE, TOPIC))['score'])

    def test_stays_quick(self):
        start = time.perf_counter()
        for n in (docx('<w:instrText>' * 100_000), docx(field('DDE') * 20_000), docx('<w:fldChar ' * 200_000), docx(field('QUOTE 1 1 1') * 20_000)):
            rate('a.docx', n)
        rate('a.doc', ole({'WordDocument': b'a\0' * 3_000_000}))
        for text in b'\x13 dde', b'\x13\0d\0d\0e\0', b'a\0' * 8 + b'\x03\0', b'cmd\x03':
            rate('a.doc', ole({'WordDocument': text * 300_000}))
        rate('a.rtf', b'{\\rtf1' + b'{\\fldinst dde' * 100_000)
        rate('a.csv', b'=cmd' * 500_000 + b'\n' + b'=1' * 500_000)
        self.assertLess(time.perf_counter() - start, 30)


if __name__ == '__main__':
    unittest.main()
