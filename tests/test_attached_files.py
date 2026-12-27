# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Riza Karlsen
"""Files inside mails, notebooks, calendar entries, PDFs and less common archives are opened and rated. Every sample is
made in memory; nothing is run."""
import base64
import email.message
import gzip
import io
import lzma
import os
import struct
import subprocess
import tarfile
import time
import unittest
import uuid
import zipfile
import zlib

from tests import _env
from tests.test_running_code import BAD, plain
import engine as E

SCRIPT = '\n'.join(plain(BAD[n]) for n in list(BAD)[:3]).encode()
CLEAN = b'Get-Date\r\nWrite-Host "hello"\r\n'


def zipped(files, comp=zipfile.ZIP_DEFLATED):
    b = io.BytesIO()
    with zipfile.ZipFile(b, 'w', comp) as z:
        for n, d in files.items(): z.writestr(n, d)
    return b.getvalue()


def tarred(d, mode='w'):
    b = io.BytesIO()
    with tarfile.open(fileobj=b, mode=mode) as t:
        i = tarfile.TarInfo('run.ps1'); i.size = len(d); t.addfile(i, io.BytesIO(d))
    return b.getvalue()


def zst(d):         # a zstd frame of raw blocks: no compression needed
    out = struct.pack('<IB', 0xFD2FB528, 0xA0) + struct.pack('<I', len(d)); parts = [d[i:i + 65536] for i in range(0, len(d), 65536)]
    for i, p in enumerate(parts): out += struct.pack('<I', (len(p) << 3) | (i == len(parts) - 1))[:3] + p
    return out


def ole(tree):      # a small compound file. tree: {name: bytes, or a folder in the same form}; everything in ordinary sectors
    SEC, FREE, END = 512, 0xFFFFFFFF, 0xFFFFFFFE; data, fat, rows = b'', [], [None]
    def put(d):
        nonlocal data
        s = len(fat); n = max(1, -(-len(d) // SEC)); fat.extend([s + i + 1 for i in range(n - 1)] + [END]); data += d.ljust(n * SEC, b'\0'); return s
    def ent(name, typ, start, size, right=FREE, child=FREE):
        n = (name + '\0').encode('utf-16-le'); return n.ljust(64, b'\0') + struct.pack('<HBBIII', len(n), typ, 1, FREE, right, child) + b'\0' * 36 + struct.pack('<IQ', start, size)
    def folder(tree):
        first = FREE
        for name, v in reversed(list(tree.items())):
            i = len(rows); rows.append(None)
            if isinstance(v, dict): rows[i] = ent(name, 1, 0, 0, first, folder(v))
            else: v = v.ljust(4096, b'\0'); rows[i] = ent(name, 2, put(v), len(v), first)
            first = i
        return first
    rows[0] = ent('Root Entry', 5, END, 0, child=folder(tree))
    while len(rows) % 4: rows.append(b'\0' * 68 + struct.pack('<III', FREE, FREE, FREE) + b'\0' * 48)
    ds = put(b''.join(rows)); fs = len(fat); k = 1
    while (len(fat) + k) * 4 > k * SEC: k += 1
    f = fat + [0xFFFFFFFD] * k; f += [FREE] * (k * 128 - len(f)); data += struct.pack('<%dI' % len(f), *f)
    h = b'\xD0\xCF\x11\xE0\xA1\xB1\x1A\xE1' + b'\0' * 16 + struct.pack('<HHHHH', 0x3E, 3, 0xFFFE, 9, 6) + b'\0' * 6 + struct.pack('<IIIIIIIII', 0, k, ds, 0, 4096, END, 0, END, 0)
    return h + struct.pack('<109I', *([fs + i for i in range(k)] + [FREE] * (109 - k))) + data


PROPS = '__properties_version1.0'
def attached(d, name='run.ps1'): return {PROPS: b'x', '__substg1.0_3707001F': name.encode('utf-16-le'), '__substg1.0_37010102': d}
def msg(d): return ole({PROPS: b'x', '__substg1.0_0037001F': 'Invoice'.encode('utf-16-le'), '__attach_version1.0_#00000000': attached(b'hello', 'a.txt'), '__attach_version1.0_#00000001': attached(d)})
def msg2(d): return ole({PROPS: b'x', '__attach_version1.0_#00000000': {PROPS: b'x', '__substg1.0_3701000D': {PROPS: b'x', '__attach_version1.0_#00000000': attached(d)}}})


def one(d):         # a OneNote file with one attached file (FileDataStoreObject)
    return (uuid.UUID('7B5C52E4-D88C-4DA7-AEB1-5378D02996D3').bytes_le + b'\0' * 1008 + 'run.ps1'.encode('utf-16-le') + b'\0' * 32
            + uuid.UUID('BDE316E7-2665-4511-A4C4-8D4D0B7A9EAC').bytes_le + struct.pack('<QIQ', len(d), 0, 0) + d.ljust(-(-len(d) // 8) * 8, b'\0') + uuid.UUID('71FBA722-0F79-4A0B-BB13-899256426B24').bytes_le)


def eml(d, name='run.ps1'):
    m = email.message.EmailMessage(); m['Subject'] = 'a'; m['From'] = 'a@example.com'; m.set_content('hello'); m.add_attachment(d, maintype='application', subtype='octet-stream', filename=name); return m.as_bytes()


def ics(d): return b'BEGIN:VCALENDAR\r\nVERSION:2.0\r\nBEGIN:VEVENT\r\nSUMMARY:a\r\nATTACH;FILENAME=run.ps1;ENCODING=BASE64;VALUE=BINARY:' + base64.b64encode(d) + b'\r\nEND:VEVENT\r\nEND:VCALENDAR\r\n'


def pdf(d):
    s = zlib.compress(d); return (b'%%PDF-1.7\n1 0 obj<</Type/Catalog/Names<</EmbeddedFiles<</Names[(run.ps1)2 0 R]>>>>>>endobj\n2 0 obj<</Type/Filespec/F(run.ps1)/EF<</F 3 0 R>>>>endobj\n'
        b'3 0 obj<</Type/EmbeddedFile/Filter/FlateDecode/Length %d>>stream\n' % len(s) + s + b'\nendstream endobj\ntrailer<</Root 1 0 R>>\n%%%%EOF')


def cpio(d):
    def e(n, b): h = b'070701' + b''.join(b'%08X' % v for v in (1, 0o100644, 0, 0, 1, 0, len(b), 0, 0, 0, 0, len(n) + 1, 0)) + n + b'\0'; h += b'\0' * (-len(h) % 4); return h + b + b'\0' * (-len(b) % 4)
    return e(b'run.ps1', d) + e(b'TRAILER!!!', b'')


def seven(d):       # Windows' own tar.exe, from memory to memory
    return subprocess.run([E.TAR_EXE, '--format', '7zip', '-cf', '-', '@-'], input=tarred(d), capture_output=True, check=True).stdout


def rate(name, data, depth=0):
    r = E.new_result('C:\\x\\' + name)
    r['name'] = name
    E.analyze_blob(r, name, data, E.new_ctx(), depth)
    E.finalize(r)
    return r


class Opened(unittest.TestCase):
    def check(self, name, make):
        bad, ok = rate(name, make(SCRIPT)), rate(name, make(CLEAN))
        self.assertEqual((bad['level'], bad['incomplete']), ('critical', False), (name, bad['reasons']))
        self.assertEqual((ok['level'], ok['incomplete']), ('low', False), (name, ok['reasons']))
        self.assertIn('run.ps1', str(bad['members'][0]))

    def test_mail_saved_by_outlook(self):
        self.check('a.msg', msg)
        self.check('a.msg', msg2)                       # a mail attached to it
        self.check('renamed.dat', msg)
        self.check('a.eml', lambda d: eml(msg(d), 'b.msg'))

    def test_notebook(self):
        self.check('a.one', one)

    def test_calendar_entry(self):
        self.check('a.ics', ics)
        folded = lambda d: b'\r\n '.join(ics(d)[i:i + 70] for i in range(0, len(ics(d)), 70))
        self.check('a.ics', lambda d: folded(d).replace(b'\r\n \r\n', b'\r\n'))

    def test_pdf(self):
        self.check('a.pdf', pdf)
        self.check('a.pdf', lambda d: pdf(d).replace(b'(run.ps1)', b'<FEFF00720075006E002E007000730031>'))
        self.check('a.pdf', lambda d: pdf(d).replace(b'/EF', b'/XX'))       # the name is all that is left

    def test_encrypted_pdf_gives_no_points(self):
        r = rate('a.pdf', pdf(CLEAN).replace(b'/Root 1 0 R', b'/Root 1 0 R/Encrypt 9 0 R'))
        self.assertEqual((r['score'], r['incomplete']), (0, True))

    def test_lzma(self):
        r = rate('run.ps1.lzma', lzma.compress(SCRIPT, lzma.FORMAT_ALONE))
        self.assertEqual(r['level'], 'critical')
        self.check('a.tar.lzma', lambda d: lzma.compress(tarred(d), lzma.FORMAT_ALONE))

    @unittest.skipUnless(os.path.isfile(E.TAR_EXE or ''), 'needs tar.exe')
    def test_archives_that_windows_can_open(self):
        self.check('a.cpio', cpio)
        try:
            seven(CLEAN)
        except (subprocess.CalledProcessError, OSError):
            self.skipTest('this tar.exe writes no 7z')
        self.check('a.zip', lambda d: zipped({'b.7z': seven(d)}))
        self.check('a.eml', lambda d: eml(seven(d), 'b.7z'))

    @unittest.skipUnless(os.path.isfile(E.TAR_EXE or ''), 'needs tar.exe')
    def test_zst(self):
        if b'zstd' not in subprocess.run([E.TAR_EXE, '--version'], capture_output=True).stdout:
            self.skipTest('this tar.exe does not read zst')
        self.check('a.tar.zst', lambda d: zst(tarred(d)))
        self.check('a.tzst', lambda d: zst(tarred(d)))
        for name, said in ('kernel.bin2.zst', False), ('run.ps1.zst', False), ('a.tzst', False):    # a single file
            r = rate(name, zst(CLEAN))
            self.assertEqual((r['score'], r['incomplete']), (0, said), name)
        self.assertEqual(rate('data.pack', zst(CLEAN))['kind'], 'other')


class Damaged(unittest.TestCase):
    def test_folders_of_a_mail_that_go_round(self):
        good = msg(SCRIPT)
        at = good.index('__attach_version1.0_#00000001'.encode('utf-16-le'))
        for field in 68, 72, 76:                        # left, right, child
            for to in range(12):
                b = bytearray(good)
                struct.pack_into('<I', b, at + field, to)
                rate('a.msg', bytes(b))
        self.assertEqual(rate('a.msg', good)['level'], 'critical')

    def test_cut_short(self):
        for name, make in ('a.msg', msg), ('a.one', one), ('a.pdf', pdf), ('a.ics', ics), ('a.cpio', cpio), ('a.tzst', lambda d: zst(tarred(d))):
            data = make(CLEAN)
            for n in range(1, 8):
                r = rate(name, data[:len(data) * n // 8])
                self.assertIn(r['level'], ('low', 'medium'), (name, n, r['reasons']))

    def test_a_document_is_still_read_as_one(self):
        # the mark of a mail inside a document with macros must not keep the macros from being looked at
        for name in 'a.doc', 'a.msg', 'a':
            r = rate(name, ole({PROPS: b'x', '_VBA_PROJECT': b'x', 'x': b'y'}))
            self.assertTrue([t for p, t, h in r['reasons'] if 'macros' in t], name)

    def test_nested_too_deep(self):
        for name, make in ('a.msg', msg), ('a.one', one), ('a.pdf', pdf), ('a.ics', ics):
            r = rate(name, make(SCRIPT), E.MAX_NEST + 1)
            self.assertTrue(r['incomplete'], name)

    def test_stays_quick(self):
        guid = E._ONE_FILE
        start = time.perf_counter()
        rate('a.one', uuid.UUID('7B5C52E4-D88C-4DA7-AEB1-5378D02996D3').bytes_le + (guid + b'\1' + bytes(19)) * 100_000)
        rate('a.one', uuid.UUID('7B5C52E4-D88C-4DA7-AEB1-5378D02996D3').bytes_le + guid + b'\1' + bytes(19) + b'a\0' * 4_000_000 + b'.\0a\0b\0' * 500_000)
        rate('a.pdf', b'%PDF-1.7\n' + b'/EF<</F 3 0 R>>/F(' * 50_000)
        rate('a.pdf', b'%PDF-1.7\n' + b'1 0 obj<</Type/EmbeddedFile>>stream\n' * 20_000)
        rate('a.ics', b'ATTACH;' * 100_000 + b'\nATTACH;ENCODING=BASE64:QUJDREVGRw==' * 5_000)
        self.assertLess(time.perf_counter() - start, 40)



class OddTars(unittest.TestCase):
    def test_a_type_nobody_knows_unpacks_as_a_file(self):
        for typ in (b'9', b'A', b'0'):
            for script, risky in ((SCRIPT, True), (CLEAN, False)):
                b = io.BytesIO()
                with tarfile.open(fileobj=b, mode='w') as t:
                    i = tarfile.TarInfo('run.ps1')
                    i.size, i.type = len(script), typ
                    t.addfile(i, io.BytesIO(script))
                for name, data in (('a.tar', b.getvalue()), ('a.tar.gz', gzip.compress(b.getvalue()))):
                    with self.subTest((typ, risky, name)):
                        self.assertEqual(rate(name, data)['level'] in ('high', 'critical'), risky)


if __name__ == '__main__':
    unittest.main()
