# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Riza Karlsen
"""Remote desktop files, Office documents, OneNote notebooks and PDFs: time limits, false alarms on ordinary files and
tricks that read "No threats found". Every fixture is inert, is built here and stays in memory; addresses are under the
reserved .invalid name."""
import io
import struct
import time
import unittest
import zipfile
import zlib

from tests import _env  # noqa: F401
import engine as E
from tests.test_disguise import office_file, ovba_compress

MB = E.MB


def rate(name, data):
    r = E.new_result(name, len(data))
    E.analyze_blob(r, name, data, E.new_ctx(), 0)
    E.finalize(r)
    return r


def why(r):
    return ' | '.join(t for _, t, _ in r['reasons'])


def points(r, text):
    return sum(p for p, t, _ in r['reasons'] if text in t)


class RemoteDesktop(unittest.TestCase):
    SHARE = 'drives' + 'toredirect:s:*'
    START = 'alternate ' + 'shell:s:tool'

    def test_blank_lines_take_no_time(self):
        # 12,000 line breaks took over a second and a million would have taken hours: a small step first, so that
        # this test fails and does not hang if the search is ever slow again
        for n in (12_000, 200_000, 4 * MB - 100):
            for blank in ('\n', '\r\n', ' ', '\t\n', '\r', '\x0b', ' \n'):
                text = (blank * (n // len(blank)) + 'x').encode()
                start = time.perf_counter()
                rate('a.rdp', text)
                self.assertLess(time.perf_counter() - start, 0.4 if n < 20_000 else 3, (n, blank))

    def test_settings_are_still_found(self):
        for before in ('', '\r\n\r\n', '\n' * 1000, '  \t', 'full address:s:pc.example.invalid\r\n  '):
            r = rate('a.rdp', (before + self.SHARE + '\r\n\r\n \t' + self.START + '\r\n').encode())
            self.assertEqual((points(r, 'shares this PC'), points(r, 'also starts a program')), (15, 8), repr(before))
        r = rate('a.rdp', (self.START + '\r\n').encode())
        self.assertEqual(points(r, 'also starts a program'), 0)          # only together with the shared drives


# ------------------------------------------------------------------------------------------------------------ OneNote
NOTE = bytes.fromhex('e4525c7b8cd8a74daeb15378d02996d3') + bytes(1024)
NAME_MARK = b'\x9c\x1d\x00\x1c'              # the property that holds an attached file's name


def note(*texts, mark=b''):
    """A notebook as a byte-level reader sees it: the first bytes, then each text the way OneNote stores one."""
    out = NOTE + mark
    for t in texts:
        raw = t.encode('utf-16-le') + b'\0\0'
        out += struct.pack('<I', len(raw)) + raw
    return out + bytes(600)


class OneNote(unittest.TestCase):
    def test_ordinary_words_are_not_a_program(self):
        for text in ('buy a new battery', 'execute the plan', 'combat sports', 'a long debate', 'www.lnked.example',
                     'Node.js', 'deploy.ps1', 'install.cmd', 'setup.msi', 'see example.com', 'version 2.batch', 'notes.txt'):
            r = rate('Section.one', note('Shopping', text, 'Monday'))
            self.assertEqual((r['score'], r['verdict']), (0, 'No threats found'), (text, why(r)))
        far = note('photo.png', 'x' * 3000, 'Node.js', 'deploy.ps1', mark=NAME_MARK)   # an attachment, and elsewhere a page title
        self.assertEqual(rate('Section.one', far)['score'], 0)

    def test_every_kind_of_attached_script_or_program(self):
        for ext in 'hta bat cmd vbs vbe js jse wsf ps1 exe scr lnk chm msi HTA Cmd JS'.split():
            r = rate('Section.one', note('Page', 'attachment.' + ext, 'C:\\Users\\me\\attachment.' + ext, mark=NAME_MARK))
            self.assertEqual(points(r, 'embedded program/script'), 35, ext)

    def test_large_notebooks_stay_quick(self):
        for part in (b'.\0j\0s\0\0\0', b'.\0p\0s\x001\0\0\0', NAME_MARK, b'.\0', b'\0', b'.'):
            data = NOTE + NAME_MARK + part * (8 * MB // len(part))
            start = time.perf_counter()
            E.analyze_onenote(E.new_result('a.one'), data)
            self.assertLess(time.perf_counter() - start, 8, part)


# ------------------------------------------------------------------------------------------------------------- Office
def compound(streams):
    """A real Compound File (512-byte sectors) with these named streams; those under 4 KB go into the small-stream
    area, as Office stores them."""
    small, mini, sectors, fat = b'', [], [], []

    def put(data):
        first = len(sectors)
        for i in range(0, len(data), 512):
            sectors.append(data[i:i + 512].ljust(512, b'\0'))
            fat.append(len(sectors))
        if len(sectors) == first:
            return 0xFFFFFFFE
        fat[-1] = 0xFFFFFFFE
        return first

    def entry(name, kind, start, size):
        raw = name.encode('utf-16-le') + b'\0\0'
        return (raw.ljust(64, b'\0') + struct.pack('<HBB', len(raw), kind, 1) + b'\xff' * 12 + bytes(36)
                + struct.pack('<IQ', start, size))
    entries = []
    for name, data in streams:
        if len(data) >= 4096:
            entries.append(entry(name, 2, put(data), len(data)))
            continue
        first, count = len(mini), (len(data) + 63) // 64
        mini += [first + i + 1 for i in range(count)]
        if count:
            mini[-1] = 0xFFFFFFFE
        small += data.ljust(count * 64, b'\0')
        entries.append(entry(name, 2, first if count else 0xFFFFFFFE, len(data)))
    root = entry('Root Entry', 5, put(small), len(small))
    table = struct.pack(f'<{len(mini)}I', *mini)
    table += b'\xff' * (-len(table) % 512)
    mini_at = put(table)
    directory = root + b''.join(entries)
    dir_at = put(directory + bytes(-len(directory) % 512))
    n_fat = 1
    while (len(sectors) + n_fat) > n_fat * 128:
        n_fat += 1
    fat_at = len(sectors)
    fat += [0xFFFFFFFD] * n_fat
    fat += [0xFFFFFFFF] * (n_fat * 128 - len(fat))
    sectors.append(struct.pack(f'<{len(fat)}I', *fat))
    head = (bytes.fromhex('d0cf11e0a1b11ae1') + bytes(16) + struct.pack('<HHHHH', 0x3E, 3, 0xFFFE, 9, 6) + bytes(6)
            + struct.pack('<IIIIIIIII', 0, n_fat, dir_at, 0, 4096, mini_at, len(table) // 512, 0xFFFFFFFE, 0))
    head += struct.pack('<109I', *([fat_at + i for i in range(n_fat)] + [0xFFFFFFFF] * (109 - n_fat)))
    return head + b''.join(sectors)


def module(*lines, name='ThisDocument'):
    return '\r\n'.join((f'Attribute VB_Name = "{name}"', 'Attribute VB_Base = "0{00020819-0000-0000-C000-000000000046}"')
                       + lines) + '\r\n'


def document(source, text=b'', names=b'Project1 stdole VBAProject Office Sheet1 ', main='Workbook'):
    """An old-format document with one macro module, the project's list of names, and text in the document itself."""
    return compound([(main, text.ljust(6000, b'\0')), ('_VBA_PROJECT', b'\xcc\x61\x88\0\0\0' + names.ljust(2000, b'\0')),
                     ('dir', b'\x01\x02\xb0' + bytes(400)), ('ThisDocument', bytes(700) + ovba_compress(source.encode('latin1')))])


CALL = 'She' + 'll "notepad", 1'
OPENED = 'runs by itself when opened'
CLOSED = 'runs by itself when the document is closed'


class OldOfficeMacros(unittest.TestCase):
    TIDY = module('Private Sub Workbook_Open()', '    Sheets("Start").Select', 'End Sub', name='ThisWorkbook')

    def test_the_reader_finds_a_stream_by_name(self):
        big, little = b'A' * 5000, b'B' * 900
        doc = compound([('Workbook', big), ('dir', b'C' * 100), ('_VBA_PROJECT', little), ('Other', b'')])
        self.assertEqual(E.ole_big_streams(doc, name='_vba_project'), [little])
        self.assertEqual(E.ole_big_streams(doc, name='workbook'), [big])
        self.assertEqual(E.ole_big_streams(doc, name='missing'), [])
        self.assertEqual(E.ole_big_streams(doc), [big])
        for cut in range(0, len(doc), 97):                              # damaged: no error, no endless loop
            E.ole_big_streams(doc[:cut], name='_vba_project', missed=[])

    def test_words_in_a_cell_are_not_macro_code(self):
        for text in (b'Environment policy', b'Shell Australia', b'powershell and wscript training', b'AutoClose'):
            r = rate('Plan.xls', document(self.TIDY, text))
            self.assertEqual((r['score'], r['level']), (18, 'low'), (text, why(r)))

    def test_ordinary_words_in_a_macro(self):
        for line in ("' keep the environment settings", '    MsgBox "Ask Shelley about shellfish"', '    box.AutoClose = True'):
            r = rate('Plan.xls', document(module('Private Sub Workbook_Open()', line, 'End Sub')))
            self.assertNotIn('by itself', why(r), line)
        source = module('Sub Format()', '    box.AutoClose = True', '    ' + CALL, 'End Sub')
        self.assertNotIn('by itself', why(rate('Plan.xls', document(source, names=b'Project1 AutoClose box She' + b'll'))))

    def test_macro_that_starts_a_program_on_opening(self):
        for name in ('Auto' + 'Open', 'Document_' + 'Open', 'Workbook_' + 'Open'):
            r = rate('letter.doc', document(module(f'Sub {name}()', '    ' + CALL, 'End Sub'), main='WordDocument'))
            self.assertEqual(points(r, OPENED), 30, name)

    def test_macro_that_starts_a_program_on_closing(self):
        for name in ('AutoClose', 'AutoExit', 'AutoNew', 'Document_Close', 'Document_New', 'Workbook_BeforeClose'):
            r = rate('letter.doc', document(module(f'Private Sub {name}()', '    ' + CALL, 'End Sub'), main='WordDocument'))
            self.assertEqual((points(r, CLOSED), r['level']), (30, 'high'), (name, why(r)))

    def test_tidying_up_on_closing_is_ordinary(self):
        r = rate('Plan.xls', document(module('Private Sub Workbook_BeforeClose(Cancel As Boolean)',
                                             '    Range("A1").Value = Environ("USERNAME")',
                                             '    Set d = Create' + 'Object("Scripting.Dictionary")', 'End Sub')))
        self.assertEqual(r['score'], 18, why(r))

    def test_blanked_source_leaves_the_list_of_names(self):
        for event, text in (('Document_' + 'Open', OPENED), ('Document_' + 'Close', CLOSED)):
            names = f'Project1 {event} She'.encode() + b'll stdole '
            for source in (module(), module("' nothing here"), module('Sub Tidy()', 'End Sub')):
                r = rate('letter.doc', document(source, names=names, main='WordDocument'))
                self.assertEqual(points(r, text), 30, (event, source))

    def test_source_that_is_stored_unpacked(self):
        # a list of names with nothing in it, and next to the real macros a harmless module in the usual packing
        source = b'\x01\xff\x3f' + module('Sub Document_' + 'Open()', '    ' + CALL, 'End Sub').encode().ljust(4096)
        tidy = ('Module1', ovba_compress(module('Sub Tidy()', 'End Sub').encode()))
        for more in ([], [tidy]):
            for names in (b'\xcc\x61\xff\xff\0\0\0', b'\x07' * 500):
                doc = compound([('WordDocument', bytes(6000)), ('_VBA_PROJECT', names), ('ThisDocument', source)] + more)
                self.assertEqual(points(rate('letter.doc', doc), OPENED), 30, (len(more), len(names)))

    def test_everything_is_searched_when_no_macro_is_in_the_source(self):
        doc = document('', b'Document_' + b'Open Create' + b'Object ', names=b'\x07' * 500, main='WordDocument')
        self.assertEqual(points(rate('letter.doc', doc), OPENED), 30)

    def test_everything_is_searched_when_the_project_cannot_be_read(self):
        # no list of names to be found, and no source: as before, any place in the file counts
        blank = office_file('').replace(b'\x01\0\0', b'\0\0\0') + b'Document_' + b'Open Create' + b'Object '
        self.assertEqual(points(rate('letter.doc', blank), OPENED), 30)
        stub = compound([('_VBA_PROJECT', b'\xcc\x61\xff\xff\0\0\0'), ('Data', b'Document_' + b'Open Create' + b'Object '.ljust(5000))])
        self.assertEqual(points(rate('letter.doc', stub), OPENED), 30)


def package(entries):
    out = io.BytesIO()
    with zipfile.ZipFile(out, 'w', zipfile.ZIP_DEFLATED) as z:
        for name, data in entries:
            z.writestr(name, data)
    return out.getvalue()


TYPES = ('[Content_Types].xml', '<Types/>')
AUTO_MACRO = module('Private Sub Document_' + 'Open()', '    ' + CALL, 'End Sub')


class LargeMacroPart(unittest.TestCase):
    def word(self, part, data, name='letter.docm'):
        return rate(name, package([TYPES, ('word/document.xml', '<w:document/>'), (part, data)]))

    def test_padding_does_not_hide_the_macros(self):
        macros = document(AUTO_MACRO)
        small = self.word('word/vbaProject.bin', macros)
        self.assertIn(OPENED, why(small))
        for part in ('word/vbaProject.bin', 'word/data.bin', 'word/embeddings/oleObject1.bin'):
            r = self.word(part, macros + bytes(2 * MB))
            self.assertIn(OPENED, why(r), part)
            self.assertGreaterEqual(r['score'], small['score'] - 18, part)

    def test_a_part_too_large_to_read_is_said(self):
        r = self.word('word/vbaProject.bin', document(AUTO_MACRO) + bytes(65 * MB))       # (64 MB of a file in an archive are read)
        self.assertTrue(r['incomplete'], why(r))

    def test_large_files_in_other_archives_are_as_before(self):
        # many programs save their own files in the same container; two of them in a zip are nothing to report
        model = compound([('Contents', b'\x07' * 5000)]) + bytes(33 * MB)
        r = rate('models.zip', package([('a.model', model), ('b.model', model)]))
        self.assertEqual((r['score'], r['incomplete']), (0, False), why(r))


OLE_TYPE = 'http://schemas.openxmlformats.org/officeDocument/2006/relationships/oleObject'


class RemoteObjects(unittest.TestCase):
    LOADS = 'loads a remote template/object'

    def rels(self, target, tag='Relationship', kind=OLE_TYPE):
        return f'<{tag}s><{tag} Id="rId5" Type="{kind}" Target="{target}" TargetMode="External"/></{tag}s>'

    def office(self, name, rels):
        folder = 'ppt' if name.split('.')[-1].startswith('p') else 'word'
        main = {'ppt': 'ppt/presentation.xml', 'word': 'word/document.xml'}[folder]
        return rate(name, package([TYPES, (main, '<x/>'), (folder + '/_rels/document.xml.rels', rels)]))

    PREFIXES = ('mht' + 'ml:', 'scr' + 'ipt:', 'scriptlet:', 'url:', 'mht' + 'ml:mht' + 'ml:')

    def test_addresses_behind_a_prefix(self):
        web = 'http://files.example.invalid/x'
        for target in [web] + [p + web for p in self.PREFIXES] + [self.PREFIXES[0] + web + '!x-usc:' + web, self.PREFIXES[1] + '\\\\pc.invalid\\x\\y']:
            for name in ('a.docx', 'a.pptx', 'a.ppsx', 'a.potx', 'a.dotx'):
                r = self.office(name, self.rels(target))
                self.assertIn(self.LOADS, why(r), (name, target))
                self.assertIn('Office_Remote_Template_Injection', why(r), (name, target))

    def test_a_named_tag(self):
        self.assertIn(self.LOADS, why(self.office('a.docx', self.rels('http://files.example.invalid/x', 'p:Relationship'))))

    def test_local_files_and_links_stay_quiet(self):
        link = OLE_TYPE.replace('oleObject', 'hyperlink')
        for name in ('a.docx', 'a.ppsx', 'a.potx', 'a.xlam', 'a.xltx'):
            for target, kind in (('file:///C:/plans/budget.xlsx', OLE_TYPE), (self.PREFIXES[0] + 'file:///C:/plans/a.mht', OLE_TYPE),
                                 ('C:\\plans\\budget.xlsx', OLE_TYPE), ('https://www.example.org/', link), ('mailto:a@example.org', link)):
                r = self.office(name, self.rels(target, kind=kind))
                self.assertEqual((r['score'], r['verdict']), (0, 'No threats found'), (name, target, why(r)))

    def test_show_files_are_part_of_every_scan(self):
        self.assertLessEqual({'ppsx', 'ppsm', 'potx', 'ppam', 'xlam', 'dotx', 'xltx'}, E.INTERESTING_EXT)

    def test_time(self):
        for part in ('<', '<a', '<' + 'a' * 40, 'a:', '<a:relationship ', ' '):
            start = time.perf_counter()
            E.remote_relationship(part * (400_000 // len(part)))
            self.assertLess(time.perf_counter() - start, 3, part)
        start = time.perf_counter()
        E.remote_relationship(f'<relationship type="{OLE_TYPE.lower()}" targetmode="external" target="' + 'url:' * 900 + '"/>')
        self.assertLess(time.perf_counter() - start, 1)


# ---------------------------------------------------------------------------------------------------------------- PDF
JS = '/JavaS' + 'cript'
ACT = f'<< /S {JS} /JS (app.alert\\(1\\)) >>'
FORMAT = f'<< /S {JS} /JS (AFNumber_Format\\(2, 0, 0, 0, "", true\\);) >>'
AUTO = 'runs JavaS' + 'cript automatically when opened'
LINK = 'opens a web link automatically'


def pdf(catalog='', *objects):
    """objects: whole bodies, numbered from 10 on. Page 3 has an ordinary web link."""
    out = [f'1 0 obj\n<< /Type /Catalog /Pages 2 0 R {catalog} >>\nendobj', '2 0 obj\n<< /Type /Pages /Kids [3 0 R] /Count 1 >>\nendobj',
           '3 0 obj\n<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] /Annots [4 0 R] >>\nendobj',
           '4 0 obj\n<< /Type /Annot /Subtype /Link /A << /S /URI /URI (https://www.example.org/) >> >>\nendobj']
    out += [f'{i} 0 obj\n{o}\nendobj' for i, o in enumerate(objects, 10)]
    return ('%PDF-1.7\n' + '\n'.join(out) + '\ntrailer\n<< /Root 1 0 R >>\n%%EOF\n').encode('latin1')


def packed(objects, extra=''):
    """An object stream holding {number: body}."""
    body, nums = '', ''
    for n, o in objects.items():
        nums += f'{n} {len(body)} '
        body += o + ' '
    raw = zlib.compress((nums + body).encode('latin1'))
    return (f'<< /Type /ObjStm /N {len(objects)} /First {len(nums)} /Filter /FlateDecode {extra}/Length {len(raw)} >>\nstream\n'
            + raw.decode('latin1') + '\nendstream')


def field(aa, more=''):
    return f'<< /FT /Tx /Type /Annot /Subtype /Widget /T (Price %) /DA (/Helv 0 Tf) /MK << /BC [0] >> {more}/AA {aa} >>'


class PdfForms(unittest.TestCase):
    def test_a_field_that_formats_a_number(self):
        for name, data in {
            'inline': pdf('/AcroForm << /Fields [10 0 R] >>', field(f'<< /K {FORMAT} /F {FORMAT} >>')),
            'actions elsewhere': pdf('', field('<</F 11 0 R/K 11 0 R>>'), FORMAT),
            'reference': pdf('', field('11 0 R'), f'<< /F {FORMAT} >>'),
            'packed': pdf('', packed({20: field('21 0 R'), 21: '<< /F 22 0 R >>', 22: FORMAT})),
            'sum': pdf('', field(f'<< /C {FORMAT} >>')),
            'packed sum': pdf('', packed({19: '<< /Type /Page >>', 20: field('<< /C 22 0 R >>'), 22: FORMAT})),
            'starts at page 1': pdf('/OpenAction [3 0 R /Fit]', field(f'<< /V {FORMAT} >>')),
        }.items():
            r = rate('form.pdf', data)
            self.assertNotIn(AUTO, why(r), name)
            self.assertNotIn(LINK, why(r), name)
            self.assertEqual((r['level'], r['score']), ('low', 8), (name, why(r)))

    def test_scripts_that_do_start_by_themselves(self):
        for name, data in {
            'inline': pdf(f'/OpenAction {ACT}'),
            'reference': pdf('/OpenAction 10 0 R', ACT),
            'packed': pdf('/OpenAction 20 0 R', packed({20: ACT})),
            'unknown object': pdf('/OpenAction 77 0 R', ACT),
            'after a view': pdf(f'/OpenAction << /S /GoTo /D [3 0 R /Fit] /Next {ACT} >>'),
            'two kinds': pdf(f'/OpenAction << /S /GoTo /S {JS} /JS (x) >>'),
            'list with an action': pdf(f'/OpenAction [{ACT}]'),
            'document': pdf(f'/AA << /WC {ACT} >>'),
            'page opened': pdf('', f'<< /Type /Page /AA << /O {ACT} >> >>'),
            'page closed': pdf('', f'<< /Type /Page /AA << /C {ACT} >> >>'),
            'page closed, with a decoy': pdf('', f'<< /Type /Page /AA << /K 1 /C {ACT} >> >>'),
            'pointer over it': pdf('', field(f'<< /E {ACT} >>')),
            'page part shown': pdf('', field(f'<< /PV {ACT} >>')),
            'damaged': pdf('', field(f'<< /F {ACT} ]')),
            # the later copy of an object replaces the first, also when it is packed
            'object replaced': pdf('/OpenAction 10 0 R', '[3 0 R /Fit]') + b'10 0 obj\n' + ACT.encode() + b'\nendobj\n',
            'object replaced by a packed one': pdf('/OpenAction 10 0 R', '[3 0 R /Fit]', packed({10: ACT})),
            'replaced by one that cannot be unpacked': pdf('/OpenAction 10 0 R', '[3 0 R /Fit]', ACT, packed({10: ACT}).replace('/FlateDecode', '/Other')),
            'packed list unreadable': pdf('/OpenAction 10 0 R', '[3 0 R /Fit]', packed({10: ACT}).replace('/First', '/First 9 0 R /Was')),
        }.items():
            r = rate('a.pdf', data)
            self.assertEqual(points(r, AUTO), 20, (name, why(r)))

    def test_document_script_is_named_for_what_it_is(self):
        for names in ('/Names << ' + JS + ' << /Names [(a) 10 0 R] >> >>', '/Names << ' + JS + ' 11 0 R >>'):
            r = rate('a.pdf', pdf(names, ACT, '<< /Names [(a) 10 0 R] >>'))
            self.assertIn('can run when it is opened', why(r))
            self.assertEqual(r['score'], 8, why(r))

    def test_link_that_opens_by_itself(self):
        go = '<< /S /URI /URI (https://www.example.org/) >>'
        for data in (pdf(f'/OpenAction {go}'), pdf('/OpenAction 10 0 R', go), pdf('/OpenAction 20 0 R', packed({20: go}))):
            r = rate('a.pdf', data)
            self.assertEqual(points(r, LINK), 4, why(r))
        for data in (pdf('/OpenAction [3 0 R /Fit]'), pdf('/OpenAction [0 /XYZ null null 0]'), pdf('/OpenAction 10 0 R', '[3 0 R /FitH 800]'),
                     pdf('/OpenAction << /S /GoTo /D [3 0 R /Fit] >>'), pdf('/OpenAction 10 0 R', '<</S/GoTo/D[3 0 R/XYZ 0 792 0]>>')):
            r = rate('a.pdf', data)
            self.assertEqual((r['score'], r['verdict']), (0, 'No threats found'), why(r))

    def test_dictionary_reader(self):
        d = b'<< /A /B /C 1 0 R /D (a >> \\) (b) /X) /E [/F << /G 1 >>] /H <3E3E> /I true % >> /J\n /K <</L 1>>/M/N>> /O'
        self.assertEqual(sorted(E._pdf_keys(d, 0)), [b'/A', b'/C', b'/D', b'/E', b'/H', b'/I', b'/K', b'/M'])
        for bad in (b'', b'<<', b'<< /A', b'<< /A ]', b'<< /A (', b'[1]', b'<< /A [ >> ]'):
            self.assertIsNone(E._pdf_keys(bad, 0), bad)

    def test_time(self):
        for part in ('/AA ', '/AA<<', '/OpenAction ', '/OpenAction 1 0 R ', '/AA 1 0 R 1 0 obj ', '<', '<<', '(', '[', '%', '1 ', ' ',
                     '\n', '/', '/AA<</C 1>>', '<< /AA<</C 1>> ', '1 0 obj' + ' ' * 900, JS + ' ', '[ 0 '):
            for size in (200_000, 2 * MB):
                data = ('%PDF-1.7\n' + JS + ' ' + part * (size // len(part))).encode()
                start = time.perf_counter()
                E.analyze_pdf(E.new_result('a.pdf'), data)
                self.assertLess(time.perf_counter() - start, 9, (part, size))


class PdfPackingSteps(unittest.TestCase):
    def pdf(self, steps, size=4 * MB):
        run = zlib.compress(b'\x81 ' * (size // 128))                    # run-length data that unpacks to spaces
        return (b'%PDF-1.5\n5 0 obj\n<< /Type /ObjStm /N 1 /First 4 /Filter [/FlateDecode' + b'/RL' * steps + b'] >>\nstream\n'
                + run + b'\nendstream\nendobj\n%%EOF\n')

    def test_a_long_list_of_steps_is_refused_and_said(self):
        start = time.perf_counter()
        r = rate('a.pdf', self.pdf(40))
        self.assertLess(time.perf_counter() - start, 1)
        self.assertTrue(r['incomplete'])
        self.assertIn('not wholly read', why(r))

    def test_ordinary_lists_are_undone(self):
        self.assertFalse(rate('a.pdf', self.pdf(1, 1 * MB))['incomplete'])

    def test_stop_and_the_time_limit_reach_the_unpacking(self):
        ctx = E.new_ctx()
        ctx['deadline'] = time.time() - 1
        r = E.new_result('a.pdf')
        E.analyze_blob(r, 'a.pdf', self.pdf(3), ctx, 0)
        self.assertTrue(r['incomplete'], why(r))
        asked = []
        with self.assertRaises(ValueError):
            E._pdf_unpack(zlib.compress(b'\x80'), b'/Filter [/Fl /RL /RL]', 100, lambda: asked.append(1) or len(asked) > 2)
        self.assertEqual(len(asked), 3)


if __name__ == '__main__':
    unittest.main()
