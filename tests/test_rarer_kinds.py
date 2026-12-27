# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Riza Karlsen
"""Kinds of files that were not looked at before: Excel add-ins, Publisher and other rarer Office types, the macros of
LibreOffice documents and of Word documents saved as a web page or as XML, links in .xlsb files, Windows images (.wim),
Python's .pth files and notebooks, and commands that other languages hand to Windows. Every sample is built here from
inert text and is only rated in memory."""
import base64
import binascii
import ctypes
import hashlib
import html
import io
import json
import os
import quopri
import re
import struct
import sys
import time
import unittest
import zipfile
import zlib

from tests import _env
import engine as E
import wimfile as W
from tests.test_disguise import MACRO, PLAIN_MACRO, office_file
from tests.test_running_code import BAD, plain
from tests.test_webcode import COPIED, FINE, HARM

SCRIPT = '\n'.join(plain(BAD[n]) for n in [n for n in BAD if 'cookies' in n or 'shadow' in n or 'Defender' in n][:3] or list(BAD)[:3])
CLEAN = 'Get-Date\r\nWrite-Host "hello"\r\n'
PS = plain('power~~shell -NoP -c ')
RUNS = 'macro runs by itself when opened'


def u16(s):
    return s.encode('utf-16-le')


def rate(name, data):
    r = E.new_result('C:\\x\\' + name)
    r['name'] = name
    E.analyze_blob(r, name, data, E.new_ctx(), 0)
    return E.finalize(r)


def why(r):
    return ' | '.join(t for _, t, _ in r['reasons'])


def one_line(t):
    return '; '.join(x.strip() for x in t.splitlines() if x.strip())


def zipped(files):
    b = io.BytesIO()
    with zipfile.ZipFile(b, 'w', zipfile.ZIP_DEFLATED) as z:
        for n, d in files.items():
            z.writestr(n, d)
    return b.getvalue()


class OfficeKinds(unittest.TestCase):
    OLD = 'xla xlw pps pot ppa wbk wiz pub vsd mpp'.split()
    NEW = {'vsdm': 'visio', 'vssm': 'visio', 'sldm': 'ppt'}

    def test_a_folder_scan_looks_at_them(self):
        d = _env.work_dir('rarer-list')
        names = ['a.' + x for x in self.OLD + list(self.NEW) + ['odt', 'ods', 'odp', 'fodt', 'wim', 'pyz']]
        for n in names + ['a.xyz']:
            with open(os.path.join(d, n), 'wb') as f:
                f.write(b'x')
        got = {os.path.basename(p) for p in E.iter_files(d, only_interesting=True)}
        self.assertEqual(got, set(names))

    def test_macros_in_them(self):
        for x in self.OLD:
            self.assertIn(RUNS, why(rate('a.' + x, office_file(MACRO))), x)
            self.assertEqual(rate('a.' + x, office_file(PLAIN_MACRO))['level'], 'low', x)
        for x, folder in self.NEW.items():
            z = zipped({'[Content_Types].xml': '<Types/>', folder + '/vbaProject.bin': office_file(MACRO)})
            self.assertIn(RUNS, why(rate('a.' + x, z)), x)


def active_mime(macros, gap=50):
    return b'ActiveMime\0\0\x01\xf0\x04\0\0\0'.ljust(gap, b'\xff') + zlib.compress(macros)


class SavedAsWebPageOrXml(unittest.TestCase):
    """Word packs the macros of a document saved as .mht or .xml into a block that starts with "ActiveMime"."""

    def page(self, block):
        return (b'MIME-Version: 1.0\r\nContent-Type: multipart/related; boundary="b"\r\n\r\n--b\r\nContent-Location: file:///C:/a/document.htm\r\n'
                b'Content-Type: text/html\r\n\r\n<html><body>Hello</body></html>\r\n--b\r\nContent-Location: file:///C:/a/editdata.mso\r\n'
                b'Content-Transfer-Encoding: base64\r\nContent-Type: application/x-mso\r\n\r\n' + base64.encodebytes(block) + b'\r\n--b--\r\n')

    def xml(self, block):
        return (b'<?xml version="1.0"?><?mso-application progid="Word.Document"?><w:wordDocument xmlns:w="http://schemas.microsoft.com/office/word/2003/wordml">'
                b'<w:docSuppData><w:binData w:name="editdata.mso">' + base64.encodebytes(block) + b'</w:binData></w:docSuppData></w:wordDocument>')

    def test_macros_are_found(self):
        for gap in (50, 0x22A):
            bad, ok = active_mime(office_file(MACRO), gap), active_mime(office_file(PLAIN_MACRO), gap)
            for name, f in (('a.mht', self.page), ('a.doc', self.page), ('a.xml', self.xml), ('a.doc', self.xml)):
                self.assertIn(RUNS, why(rate(name, f(bad))), (name, gap))
                r = rate(name, f(ok))
                self.assertNotIn(RUNS, why(r), (name, gap))
                self.assertEqual(r['level'], 'low', (name, why(r)))

    def test_the_container_itself_in_xml(self):
        self.assertIn(RUNS, why(rate('a.xml', self.xml(office_file(MACRO)))))

    def test_a_damaged_block_is_said(self):
        self.assertTrue(rate('a.mht', self.page(b'ActiveMime' + b'\x78\x9c' * 60))['incomplete'])

    def test_ordinary_pages_and_xml_stay_clean(self):
        for name, d in (('a.mht', self.page(b'\x89PNG' * 50)), ('a.xml', b'<a>' + base64.b64encode(b'nothing special' * 90) + b'</a>')):
            r = rate(name, d)
            self.assertEqual((r['score'], bool(r['incomplete'])), (0, False), why(r))


def saved_page(parts):
    """A web page as a browser saves it in one file: [(content type, encoding, address, contents)]."""
    out = b'From: <Saved by Blink>\r\nSnapshot-Content-Location: https://example.com/\r\nMIME-Version: 1.0\r\nContent-Type: multipart/related; boundary="b"\r\n\r\n'
    for ctype, coded, at, d in parts:
        d = base64.encodebytes(d) if coded == 'base64' else quopri.encodestring(d) if coded == 'quoted-printable' else d
        out += f'--b\r\nContent-Type: {ctype}\r\nContent-Transfer-Encoding: {coded}\r\nContent-Location: {at}\r\n\r\n'.encode() + d + b'\r\n'
    return out + b'--b--\r\n'


class SavedPages(unittest.TestCase):
    """Browsers write a page into an .mht file as base64 or quoted-printable."""
    CODES = ('base64', 'quoted-printable', 'binary')

    def test_the_page_is_rated_like_any_other(self):
        for kind in ('base64', 'backwards', 'in an attribute'):
            for coded in self.CODES:
                for text, bad in ((HARM, True), (FINE, False)):
                    p = COPIED[kind](text)
                    r = rate('a.mht', saved_page([('text/html', coded, 'https://example.com/', p.encode())]))
                    self.assertEqual(r['level'] in ('high', 'critical'), bad, (kind, coded, why(r)))
                    self.assertEqual(r['level'], rate('a.html', p.encode())['level'], (kind, coded))

    def test_a_page_without_parts(self):
        p = base64.encodebytes(COPIED['base64'](HARM).encode())
        r = rate('a.mhtml', b'MIME-Version: 1.0\r\nContent-Type: text/html\r\nContent-Transfer-Encoding: base64\r\n\r\n' + p)
        self.assertIn(r['level'], ('high', 'critical'), why(r))

    def test_files_that_do_not_belong_in_a_page(self):
        page = ('text/html', 'base64', 'https://example.com/', b'<p>Hello</p>')
        for name in ('run.ps1', 'https://example.com/a/run.ps1?x=1', 'file:///C:/a/run.ps1'):
            r = rate('a.mht', saved_page([page, ('application/octet-stream', 'base64', name, SCRIPT.encode())]))
            self.assertIn(r['level'], ('high', 'critical'), why(r))
            self.assertIn('run.ps1', r['details']['attachments'])
        z = zipped({'run.ps1': SCRIPT})
        self.assertIn(rate('a.mht', saved_page([page, ('image/png', 'base64', 'https://example.com/a.png', z)]))['level'], ('high', 'critical'))

    def test_an_ordinary_saved_page(self):
        r = rate('a.mht', saved_page([
            ('text/html', 'quoted-printable', 'https://example.com/', b'<html><body><h1>News</h1><img src="a.png"></body></html>'),
            ('text/css', 'quoted-printable', 'cid:css@example.com', b'h1 { color: red }'), ('image/png', 'base64', 'https://example.com/a.png', b'\x89PNG\r\n\x1a\n' + bytes(500)),
            ('font/woff2', 'base64', 'https://example.com/a.woff2', b'wOF2' + bytes(500)), ('application/javascript', 'base64', 'https://example.com/a.js', b'console.log("hello")')]))
        self.assertEqual((r['score'], bool(r['incomplete'])), (0, False), why(r))
        self.assertNotIn('attachments', r['details'])

    def test_one_that_is_taken_to_be_too_much_is_said(self):
        for d in (saved_page([('text/html', 'base64', 'a', b'<p>x</p>')] * 401), saved_page([]) + b'\r\n--b' * 20001):
            t = time.time()
            self.assertTrue(rate('a.mht', d)['incomplete'])
            self.assertLess(time.time() - t, 20)


def uue(name, d, check=b''):
    return b'begin 644 ' + name + b'\n' + b''.join(binascii.b2a_uu(d[i:i + 45]).rstrip(b'\n') + check + b'\n' for i in range(0, len(d), 45)) + b'`\nend\n'


class WrittenAsText(unittest.TestCase):
    """.uue files, which WinRAR opens like an archive."""
    def test_what_is_in_them_counts(self):
        for check in (b'', b'x'):
            bad = b'Hello\n\n' + uue(b'notes.txt', b'nothing', check) + b'\n' + uue(b'run.ps1', SCRIPT.encode(), check)
            r = rate('a.uue', bad)
            self.assertIn(r['level'], ('high', 'critical'), why(r))
            self.assertFalse(r['incomplete'], why(r))
            r = rate('a.uu', bad.replace(b'\n', b'\r\n'))
            self.assertIn(r['level'], ('high', 'critical'), why(r))
            self.assertEqual(rate('a.uue', uue(b'run.ps1', CLEAN.encode(), check))['level'], 'low')

    def test_a_folder_scan_looks_at_them(self):
        self.assertIn('uue', E.INTERESTING_EXT)

    def test_damaged_ones_are_said(self):
        for d in (b'nothing in here', uue(b'a.txt', b'x' * 90)[:-40], b'begin 644 a.txt\n\xff\xff\xff\xff\n'):
            self.assertTrue(rate('a.uue', d)['incomplete'], d)

    def test_many_beginnings_take_no_time(self):
        t = time.time()
        rate('a.uue', b'begin 644 a\n' * 200_000)
        self.assertLess(time.time() - t, 10)


class LibreOffice(unittest.TestCase):
    EVENT = ('<office:event-listeners><script:event-listener script:language="ooo:script" script:event-name="{}" '
             'xlink:href="vnd.sun.star.script:Standard.Module1.Main?language=Basic&amp;location=document"/></office:event-listeners>')

    def module(self, line):
        return ('<script:module xmlns:script="http://openoffice.org/2000/script" script:name="Module1" script:language="StarBasic">'
                + html.escape('Sub Main\n' + line + '\nEnd Sub\n') + '</script:module>')

    def doc(self, line, event='dom:load'):
        return zipped({'mimetype': 'application/vnd.oasis.opendocument.text', 'content.xml': '<office:document-content>' + (self.EVENT.format(event) if event else '')
                       + '</office:document-content>', 'Basic/Standard/Module1.xml': self.module(line)})

    def bad(self):
        return plain('She~~ll("') + PS + one_line(SCRIPT).replace('"', "'") + '")'

    def test_macro_that_starts_a_program(self):
        r = rate('a.odt', self.doc(plain('She~~ll("notepad.exe")')))
        self.assertIn(RUNS, why(r))
        self.assertIn(r['level'], ('high', 'critical'))
        self.assertGreater(rate('a.odt', self.doc(self.bad()))['score'], 90)

    def test_ordinary_macros(self):
        for d in (self.doc('MsgBox "hello"'), self.doc(plain('She~~ll("notepad.exe")'), event=None)):
            r = rate('a.odt', d)
            self.assertNotIn(RUNS, why(r))
            self.assertEqual(r['level'], 'low', why(r))

    def test_no_macros_no_points(self):
        r = rate('a.odt', zipped({'content.xml': '<office:document-content/>', 'Basic/script-lc.xml': '<library:libraries/>'}))
        self.assertEqual(r['score'], 0, why(r))

    def test_the_flat_form(self):
        t = '<?xml version="1.0"?><office:document xmlns:office="urn:oasis:names:tc:opendocument:xmlns:office:1.0">' + self.EVENT.format('dom:load')
        for name in ('a.fodt', 'a.xml'):
            r = rate(name, (t + self.module(plain('She~~ll("notepad.exe")')) + '</office:document>').encode())
            self.assertIn(RUNS, why(r), name)


def record(kind, d):
    n = len(d)
    size = bytes([n]) if n < 128 else bytes([n & 127 | 128, n >> 7])
    return (bytes([kind]) if kind < 128 else bytes([kind & 127 | 128, kind >> 7])) + size + d


class BinaryExcelLinks(unittest.TestCase):
    def book(self, kind, service, topic):
        text = lambda s: struct.pack('<I', len(s)) + u16(s)
        link = record(1, b'\0' * 200) + record(360, struct.pack('<H', kind) + text(service) + text(topic)) + record(361, b'')
        return zipped({'[Content_Types].xml': '<Types/>', 'xl/workbook.bin': b'\x83\x01\x00', 'xl/externalLinks/externalLink1.bin': link})

    def test_a_link_that_starts_a_program(self):
        r = rate('a.xlsb', self.book(1, plain('c~~md'), plain('/c cal~~c.exe') + ' ' * 80))
        self.assertIn('has Word or Excel start a program', why(r))

    def test_ordinary_links(self):
        for kind, a, b in ((1, 'Excel', '[Book2.xlsx]Sheet1'), (0, plain('c~~md'), 'x'), (1, 'TradeServer', 'EURUSD')):
            self.assertEqual(rate('a.xlsb', self.book(kind, a, b))['score'], 0)

    def test_damaged_links(self):
        for b in (b'', b'\xff', b'\xff' * 5000, b'\x01\x0a\x01\0\xff\xff\xff\xff\0\0\0\0', record(1, b'\x01\0' + b'\x03\0\0\0')):
            self.assertEqual(E.xlsb_links(b), [])


class OtherLanguages(unittest.TestCase):
    def both(self, name, make, low=0):
        bad, ok = rate(name, make(SCRIPT).encode()), rate(name, make(CLEAN).encode())
        self.assertIn(bad['level'], ('high', 'critical'), (name, why(bad)))
        self.assertLessEqual(ok['score'], low, (name, why(ok)))

    def py(self, t):
        return 'import subprocess; subprocess.run(["powershell","-c",r"""' + one_line(t) + '"""])\n'

    def test_pth_lines_that_python_runs(self):
        self.both('a.pth', self.py)
        self.assertEqual(rate('a.pth', ('# ' + self.py(SCRIPT) + 'C:\\lib\n').encode())['score'], 0)      # only paths and a comment
        self.assertEqual(rate('a.pth', b"import os; var = 'SETUPTOOLS_USE_DISTUTILS'; enabled = os.environ.get(var, 'local') == 'local'; "
                                       b"enabled and __import__('_distutils_hack').add_shim();\n")['score'], 0)

    def test_notebooks(self):
        def book(t):
            return json.dumps({'cells': [{'cell_type': 'markdown', 'source': ['text']}, {'cell_type': 'code', 'source': [self.py(t)], 'outputs': []}], 'nbformat': 4})
        self.both('a.ipynb', book)
        for d in (b'{}', b'[]', b'{"cells": 5}', b'{"cells": [1, {"cell_type": "code"}]}', b'not json', b'[' * 5000):
            self.assertEqual(rate('a.ipynb', d)['score'], 0)

    def test_commands_for_windows_in_other_languages(self):
        for name, f in {
            'a.ts': lambda t: 'import c from "child_process";c.execSync(' + json.dumps(PS + one_line(t)) + ')',
            'a.php': lambda t: '<?php shell_exec(' + json.dumps(PS + one_line(t)) + ');',
            'a.rb': lambda t: 'system ' + json.dumps(PS + one_line(t)),
            'a.pl': lambda t: 'system(' + json.dumps(PS + one_line(t)) + ');',
            'a.gradle': lambda t: 'task a(type: Exec) { commandLine "powershell", "-c", ' + json.dumps(one_line(t)) + ' }',
            'a.sh': lambda t: '#!/bin/sh\necho start\n' + PS + '"' + one_line(t).replace('"', '\\"') + '"\n',
        }.items():
            self.both(name, f)

    def test_python_apps(self):
        for x in ('pyz', 'pyzw'):
            app = b'#!/usr/bin/env python3\n' + zipped({'__main__.py': self.py(SCRIPT)})
            self.assertIn(rate('a.' + x, app)['level'], ('high', 'critical'))


# ------------------------------------------------------------------------------------------------ Windows images
def pack_xpress(d):
    nt = ctypes.WinDLL('ntdll')
    a, c, n = ctypes.c_ulong(), ctypes.c_ulong(), ctypes.c_ulong()
    nt.RtlGetCompressionWorkSpaceSize(ctypes.c_ushort(4), ctypes.byref(a), ctypes.byref(c))
    out = ctypes.create_string_buffer(len(d) + 4096)
    if nt.RtlCompressBuffer(ctypes.c_ushort(4), d, len(d), out, len(out), 4096, ctypes.byref(n), ctypes.create_string_buffer(a.value)):
        return d
    return out.raw[:n.value]


def wim(tree, packed=False, flags=None, spoil=None):
    """tree: {name: bytes, or a folder in the same form}"""
    body, table = bytearray(208), b''

    def put(d, kind):
        nonlocal table
        at, how, raw = len(body), kind, d
        if packed and d:
            parts = [pack_xpress(d[i:i + 32768]) for i in range(0, len(d), 32768)]
            parts = [p if len(p) < len(d[k * 32768:(k + 1) * 32768]) else d[k * 32768:(k + 1) * 32768] for k, p in enumerate(parts)]
            ends = [sum(map(len, parts[:k])) for k in range(1, len(parts))]
            raw, how = struct.pack(f'<{len(ends)}I', *ends) + b''.join(parts), kind | 4
        body.extend(raw)
        res = struct.pack('<QQQ', len(raw) | how << 56, at, len(d))
        table += res + struct.pack('<HI', 1, 1) + hashlib.sha1(d).digest()
        return res

    def entry(name, attr, sha1, below):
        n = u16(name)
        d = struct.pack('<IiQ', attr, -1, below) + b'\0' * 40 + sha1 + b'\0' * 12 + struct.pack('<HHH', 0, 0, len(n)) + n + b'\0\0'
        return (struct.pack('<Q', len(d) + 8) + d).ljust(len(d) + 8 + 7 & ~7, b'\0')
    meta = bytearray(struct.pack('<II', 8, 0))

    def folder(items, slot):
        struct.pack_into('<Q', meta, slot + 16, len(meta))
        slots = []
        for name, v in items.items():
            if isinstance(v, dict):
                slots.append((len(meta), v))
                meta.extend(entry(name, 0x10, bytes(20), 0))
            else:
                put(v, 0)
                meta.extend(entry(name, 0x20, hashlib.sha1(v).digest(), 0))
        meta.extend(b'\0' * 8)
        for s, v in slots:
            folder(v, s)
    meta.extend(entry('', 0x10, bytes(20), 0))
    folder(tree, 8)
    put(bytes(meta), 2)
    at = len(body)
    body.extend(table)
    body[:208] = (b'MSWIM\0\0\0' + struct.pack('<IIII', 208, 0x10D00, flags if flags is not None else 0x20002 if packed else 0, 32768) + b'\1' * 16
                  + struct.pack('<HHI', 1, 1, 1) + struct.pack('<QQQ', len(table) | 2 << 56, at, len(table))).ljust(208, b'\0')
    if spoil is not None:
        body[spoil] ^= 0xFF
    return bytes(body)


class WindowsImages(unittest.TestCase):
    NOTE = b'A plain note, line by line, and then some more.\r\n' * 3000

    def forms(self):
        return (False, True) if sys.platform == 'win32' else (False,)

    def test_everything_is_listed_and_read(self):
        tree = {'readme.txt': self.NOTE, 'docs': {'more': {'run.ps1': CLEAN.encode()}, 'pic.png': os.urandom(70000)}}
        for packed in self.forms():
            files, notes = W.files_in(wim(tree, packed))
            self.assertEqual(notes, [])
            got = {n: read(None) for n, _, _, read in files}
            self.assertEqual(got, {'readme.txt': self.NOTE, 'docs/more/run.ps1': CLEAN.encode(), 'docs/pic.png': tree['docs']['pic.png']})
            self.assertEqual([read(20) for n, _, _, read in files if n == 'readme.txt'], [self.NOTE[:20]])

    def test_a_script_in_it_counts(self):
        for packed in self.forms():
            bad, ok = (rate('a.wim', wim({'a': {'run.ps1': t.encode()}, 'n.txt': self.NOTE}, packed)) for t in (SCRIPT, CLEAN))
            self.assertIn(bad['level'], ('high', 'critical'), why(bad))
            self.assertEqual((ok['score'], bool(ok['incomplete'])), (0, False), why(ok))
            self.assertIn(rate('a.zip', zipped({'b.wim': wim({'run.ps1': SCRIPT.encode()}, packed)}))['level'], ('high', 'critical'))

    def test_what_cannot_be_read_is_said(self):
        tree = {'n.txt': self.NOTE, 'run.ps1': SCRIPT.encode()}
        self.assertTrue(rate('a.wim', wim(tree, spoil=len(self.NOTE) + 210))['incomplete'])              # the checksum of run.ps1 no longer fits
        self.assertTrue(rate('a.wim', b'MSWIM\0\0\0' + b'\0' * 300)['incomplete'])
        self.assertTrue(rate('a.wim', b'something else entirely' * 50)['incomplete'])
        self.assertTrue(rate('a.wim', wim(tree)[:-60])['incomplete'])
        if sys.platform == 'win32':
            self.assertTrue(rate('a.wim', wim(tree, True, flags=0x40002))['incomplete'])                  # LZX

    def test_damaged_images_do_not_raise_or_run_away(self):
        import random
        rnd, t = random.Random(4), time.time()
        for packed in self.forms():
            good = wim({'a': {'b': {'c.txt': self.NOTE[:500]}}, 'run.ps1': CLEAN.encode()}, packed)
            for _ in range(300):
                b = bytearray(good)
                for _ in range(rnd.randint(1, 6)):
                    b[rnd.randrange(8, len(b))] = rnd.choice((0, 1, 8, 102, 127, 255))
                r = rate('a.wim', bytes(b))
                self.assertFalse(r['error'])
        self.assertLess(time.time() - t, 30)


class Names(unittest.TestCase):
    def test_every_kind_has_a_name_for_people(self):
        root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))

        def read(*p):
            with open(os.path.join(root, *p), encoding='utf-8') as f:
                return f.read()
        sniff = read('engine.py').split('\ndef sniff(', 1)[1].split('\ndef ', 1)[0]
        kinds = set(re.findall(r"return '(\w+)'", sniff)) | {'script', 'urlfile', 'zst', 'cpio', 'lha', 'lzma'}
        self.assertGreater(len(kinds), 25)
        window, page = read('native', 'EllisNative', 'Core', 'Fmt.cs'), read('ui', 'app.js').split('const KIND = {', 1)[1].split('};', 1)[0]
        for k in kinds:
            self.assertIn(f'["{k}"] = "', window)
            self.assertRegex(page, rf"(?<!\w)'?{k}'?: '")


class StaysQuick(unittest.TestCase):
    """Made-up files that a careless search would take minutes for."""

    def test_large_files(self):
        t = time.time()
        E.active_mime(b'ActiveMime' + zlib.compress(b'\0' * (30 << 20))[:2000] + b'\x78\x9c' * 1000)
        for name, unit in (('a.mht', b'QWN0aXZlTWltZ '), ('a.fodt', b'<script:event-listener script:event-name="dom:load" '), ('a.fodt', b'<script:module '),
                           ('a.xml', b'http://schemas.microsoft.com/office 0M8R4KGxGuE '), ('a.sh', b'reg cmd '), ('a.rb', b'system '), ('a.pth', b'import a\n')):
            rate(name, (unit * (6 << 20))[:6 << 20])
        self.assertLess(time.time() - t, 60)


if __name__ == '__main__':
    unittest.main()
