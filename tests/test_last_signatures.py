# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Riza Karlsen
"""What a valid signature does and does not speak for, known add-ons of Electron apps, and PDFs without their mark
(review of the joined code before the release). Every file is a harmless one made here; signatures are only pretended."""
import hashlib
import os
import shutil
import struct
import tempfile
import unittest
from unittest import mock

from tests import _env
from tests import test_electron_code as TE
from tests.test_fp_fixes import pe
import engine as E

OFF = {'defender': False, 'online': False}
MICROSOFT = ('Valid', 'Microsoft Windows', 'Catalog', 'rm')


def scan(path, sig=MICROSOFT):
    """The rating of this file when Windows gives this answer about its signature."""
    with mock.patch.object(E, 'check_signatures', lambda paths: {p: sig for p in paths}):
        return next(iter(E.scan_files([path], OFF)))


class UncheckedSignatures(unittest.TestCase):
    def rate(self, points, signer, flags):
        r = E.new_result(r'C:\Program Files\Tool\tool.exe')
        r['kind'] = 'pe'
        E.add(r, points, 'what the program could do')
        E.apply_signature(r, 'Valid', signer, 'Authenticode', flags)
        return E.finalize(r)

    def test_ordinary_signed_programs_stay_low(self):
        """42 and 44 are the most that signed programs from known makers had in a look at 459 installed ones. Windows
        has no withdrawal list for most makers, so this must not make their programs "Suspicious"."""
        for points, signer in ((42, 'A Maker Ltd'), (44, 'Google LLC')):
            r = self.rate(points, signer, 'o')
            self.assertEqual(r['level'], 'low', (signer, r['score']))
            self.assertIn('could not check', r['details']['signed by'])

    def test_it_still_counts_for_less_than_a_checked_one(self):
        for signer in ('A Maker Ltd', 'Google LLC'):
            score = [self.rate(80, signer, flags)['score'] for flags in ('r', 'o', '')]
            self.assertTrue(score[0] < score[1] < score[2], score)
        self.assertEqual(self.rate(70, 'A Maker Ltd', 'o')['level'], 'medium')


@unittest.skipUnless(os.name == 'nt', 'Windows only')
class InACatalog(unittest.TestCase):
    """WebView2's library in Windows' own folder: signed inside Microsoft, and listed in a catalog of Windows."""

    def verify(self, embedded, catalog):
        import wintrust as W
        folder = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, folder, True)
        path = os.path.join(folder, 'a.dll')
        with open(path, 'wb') as f:
            f.write(b'MZ')
        with mock.patch.object(W, '_trust', lambda *a: (embedded, '', '')), mock.patch.object(W, '_catalog', lambda *a: catalog):
            return W.verify(path)

    def test_the_catalog_counts_when_nothing_is_known_against_the_signature(self):
        good = ('Valid', 'Microsoft Windows', 'rm')
        for code in (0x800B0109, 0x800B010A, 0x800B010D, 0x800B0101, 0x800B0100):
            self.assertEqual(self.verify(code, good), ('Valid', 'Microsoft Windows', 'Catalog', 'rm'), hex(code))

    def test_it_does_not_when_the_file_was_changed_or_the_certificate_withdrawn(self):
        good = ('Valid', 'Microsoft Windows', 'rm')
        for code, status in ((0x80096010, 'HashMismatch'), (0x800B010C, 'NotTrusted'), (0x800B0111, 'NotTrusted'), (0x800B0004, 'NotTrusted')):
            self.assertEqual(self.verify(code, good)[:3], (status, '', 'Authenticode'), hex(code))

    def test_a_catalog_that_is_not_trusted_changes_nothing(self):
        for catalog in (None, ('NotTrusted', '', ''), ('UnknownError', '', '')):
            self.assertEqual(self.verify(0x800B0109, catalog), ('NotTrusted', '', 'Authenticode', ''))

    def test_an_older_answer_is_asked_again(self):
        answers = [('NotTrusted', '', 'Authenticode', ''), ('Valid', 'Microsoft Windows', 'Catalog', 'rm')]
        kept = {}
        with mock.patch.object(E, 'cache_get', lambda p, st, part: kept.get(p)), \
                mock.patch.object(E, 'cache_put', lambda p, st, part, v, *k: kept.update({p: v})), \
                mock.patch.object(E, 'WT', mock.Mock(verify=lambda p: answers[0])):
            self.assertEqual(E.check_signatures([__file__])[__file__], answers[0])
            answers.pop(0)
            self.assertEqual(E.check_signatures([__file__])[__file__][0], 'NotTrusted')     # kept
            kept[__file__][5] = 1                                                           # as an older version kept it
            self.assertEqual(E.check_signatures([__file__])[__file__][0], 'Valid')


class OutsideTheSignature(unittest.TestCase):
    def setUp(self):
        self.dir = _env.work_dir('outside')

    def file(self, name, data):
        p = os.path.join(self.dir, name)
        with open(p, 'wb') as f:
            f.write(data)
        return p

    @unittest.skipUnless(os.name == 'nt', 'NTFS streams')
    def test_a_program_in_a_stream_of_a_signed_file(self):
        for name in ('tool.exe', 'tool.dll', 'tool.ps1'):
            p = self.file(name, b'# a remark\r\n' if name.endswith('ps1') else pe(['MessageBoxW']))
            before = scan(p)
            self.assertEqual((before['level'], before['verdict']), ('low', 'Trusted (signed)'), before['reasons'])
            try:
                with open(p + ':report.pdf.exe', 'wb') as f:
                    f.write(pe(['MessageBoxW'], dll=False))
            except OSError:
                self.skipTest('this disk has no streams')
            r = scan(p)
            self.assertTrue(r['signed_valid'])
            self.assertGreaterEqual(r['score'], 30, r['reasons'])
            self.assertNotEqual(r['level'], 'low')

    @unittest.skipUnless(os.name == 'nt', 'NTFS streams')
    def test_notes_in_a_stream_change_nothing(self):
        p = self.file('tool.exe', pe(['MessageBoxW']))
        before = scan(p)['score']
        try:
            with open(p + ':sync.note', 'wb') as f:
                f.write(b'last synchronised on Monday, version 12\r\n')
        except OSError:
            self.skipTest('this disk has no streams')
        r = scan(p)
        self.assertEqual((r['score'], r['verdict']), (before, 'Trusted (signed)'), r['reasons'])

    def test_the_rest_of_the_file_keeps_the_discount(self):
        r = E.new_result(r'C:\x\tool.exe')
        r['kind'] = 'pe'
        E.add(r, 50, 'what the program could do')
        before = list(r['reasons'])
        E.add(r, 30, 'something in a stream')
        E.add(r, 20, 'something certain in a stream', True)
        E.not_covered(r, before)
        self.assertEqual(E.finalize(r)['score'], 100)
        E.apply_signature(r, *MICROSOFT)
        self.assertEqual(E.finalize(r)['score'], 50)                # 50 x 0.4 - 25 is nothing, and 30 + 20 in full

    def test_a_script_in_the_signature_block(self):
        """Windows runs an .hta by its name, and a signature stays valid whatever its own block has at its end."""
        img = bytearray(pe(['MessageBoxW']))
        img += bytes(-len(img) % 8)
        der = b'\x30\x82' + struct.pack('>H', 60) + b'\x01' * 60

        def page(extra):
            body = der + extra
            block = struct.pack('<IHH', 8 + len(body), 0x200, 2) + body
            block += bytes(-len(block) % 8)
            out = bytearray(img + block)
            struct.pack_into('<II', out, 0x80 + 24 + 96 + 8 * 4, len(img), len(block))
            with mock.patch.object(E, 'analyze_script', lambda r, data, name, ctx=None: E.add(r, 40, 'a sign in the page')):
                return scan(self.file('page.hta', bytes(out)))
        r = page(b'<p>words</p>' * 20)
        self.assertIn('outside the signature', r['details'])
        self.assertGreaterEqual(r['score'], 40 + 15, r['reasons'])
        r = page(b'')
        self.assertNotIn('outside the signature', r['details'])
        self.assertLess(r['score'], 20, 'all of this one is signed')


class KnownAddOns(TE.Base):
    ADDON = pe(['MessageBoxW'], dll=True)

    def app(self, rel, data):
        self.write(r'resources\app\main.js', "require('./tool.node')")
        self.write(rel, data)
        return self.rate(self.write('App.exe', TE.EXE))

    def test_an_add_on_on_the_list_of_malware(self):
        sha = hashlib.sha256(self.ADDON).hexdigest()
        for rel, data in ((r'resources\app\tool.node', self.ADDON),
                          (r'resources\app.asar', TE.asar({'main.js': 'x', 'lib/tool.node': self.ADDON}))):
            with self.subTest(rel):
                self.setUp()
                r = self.app(rel, data)
                self.assertEqual((r['known_malware'], r['app_code']), (False, 0), r['reasons'])
                with mock.patch.object(E, 'INTEL_HASHES', {sha}):
                    r = self.app(rel, data)
                self.assertEqual((r['known_malware'], r['verdict']), (True, 'Reported as malware'), r['reasons'])
                self.assertIn('tool.node', ' '.join(t for _, t, _ in r['reasons']))


class PdfWithoutItsMark(unittest.TestCase):
    def test_zero_bytes_are_white_space_too(self):
        for gap in (b' ', b'\0', b'\r\n'):
            data = gap.join((b'1', b'0', b'obj')) + b'\n<< /Type /Catalog >>\nendobj\n'
            r = E.new_result('x.pdf', len(data))
            E.analyze_blob(r, 'x.pdf', data, E.new_ctx(), 0)
            self.assertEqual(r['kind'], 'pdf', gap)

    def test_no_name_is_given_to_two_things(self):
        """Two changes written apart both named a pattern _PDF_OBJ, and the later one took the place of the first."""
        import ast
        with open(os.path.join(_env.ROOT, 'engine.py'), encoding='utf-8') as f:
            names = [t.id for x in ast.parse(f.read()).body if isinstance(x, ast.Assign) for t in x.targets
                     if isinstance(t, ast.Name) and t.id.startswith('_') and isinstance(x.value, ast.Call)]
        self.assertEqual([n for n in set(names) if names.count(n) > 1], [])


if __name__ == '__main__':
    unittest.main()
