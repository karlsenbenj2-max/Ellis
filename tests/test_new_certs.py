# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2027 Riza Karlsen
"""A downloaded program with a certificate that is only days old, and programs that say OpenAI or Anthropic made them. Criminals
buy certificates and use them for days; honest makers renew theirs too, so a new one only speaks less for a program, and the same
file is rated the same whatever was checked before. The programs in these tests are headers and version details without any
code; nothing is signed, saved or run."""
import ctypes
import os
import re
import time
import unittest
from unittest import mock

from tests import _env  # noqa: F401
from tests.test_deep_programs import version, with_resources
import engine as E
import wintrust as W

NEW_MAKER = 'New Little Maker Ltd'


def rated(points, flags, signer=NEW_MAKER, downloaded=True, seen=(), hard=False):
    r = E.new_result('C:\\Users\\me\\Downloads\\tool.exe')
    r['kind'], r['downloaded'] = 'pe', downloaded
    E.add(r, points, 'test heuristic', hard)
    entries = {p: E.json.dumps({'k': [1, 2, 3, 4, 5], 's': ['Valid', signer, 'Authenticode', 1798848000.25, f, 1]},
                               separators=(',', ':')) for p, f in seen}
    with mock.patch.dict(E._fc, data=entries):
        E.apply_signature(r, 'Valid', signer, 'Authenticode', flags)
    return E.finalize(r)


class NewCertificates(unittest.TestCase):
    def test_a_downloaded_program_with_a_new_certificate_gets_less_off(self):
        for points, flags in ((70, 'r'), (70, 'o'), (60, 'r')):
            self.assertLess(rated(points, flags)['score'], rated(points, flags + 'n')['score'])
        r = rated(70, 'on')
        self.assertEqual((r['score'], r['level']), (48, 'high'))               # 70 x 0.8 - 8; with an older certificate 37
        self.assertTrue(any('issued in the last' in t and p < 0 for p, t, _ in r['reasons']))

    def test_the_rating_does_not_depend_on_what_was_checked_before(self):
        alone = rated(70, 'rn')
        for seen in ([('c:\\program files\\little\\little.exe', 'r')], [('c:\\a.exe', 'rn')]):
            r = rated(70, 'rn', seen=seen)
            self.assertEqual((r['score'], r['reasons']), (alone['score'], alone['reasons']))

    def test_what_was_installed_or_updated_here_is_rated_as_before(self):
        for points in (30, 70, 100):
            self.assertEqual(rated(points, 'rn', downloaded=False)['score'], rated(points, 'r', downloaded=False)['score'])

    def test_it_is_never_a_reason_against_a_program(self):
        for points in (0, 5, 10, 20, 30):
            r = rated(points, 'rn')
            self.assertEqual(r['level'], 'low')
            self.assertEqual([t for p, t, _ in r['reasons'] if p > 0 and t != 'test heuristic'], [])
            self.assertLessEqual(r['score'], points)

    def test_large_makers_and_microsoft_are_rated_as_before(self):
        for signer, flags in (('Google LLC', 'r'), ('OpenAI OpCo, LLC', 'o'), ('Microsoft Windows Hardware Compatibility Publisher', 'rm')):
            self.assertEqual(rated(70, flags + 'n', signer)['score'], rated(70, flags, signer)['score'], signer)

    def test_when_it_could_not_be_checked_nothing_comes_off(self):
        self.assertEqual(rated(70, 'n')['score'], 70)

    def test_a_program_in_a_downloaded_container_counts_as_downloaded(self):
        import memsign
        got = []
        for downloaded in (False, True):
            r = E.new_result('C:\\x\\a.zip!tool.exe')
            r['kind'] = 'pe'
            E.add(r, 70, 'test heuristic')
            with mock.patch.object(memsign, 'verify', lambda _: ('Valid', NEW_MAKER, 'Authenticode', 'rn')):
                E.packed_signature(r, b'', downloaded)
            got.append(E.finalize(r)['score'])
        self.assertEqual(got, [27, 48])

    def test_the_age_is_read_from_the_certificate(self):
        for days, new in ((-900, False), (-3, False), (-1, True), (0, True), (W.NEW_CERT - 1, True), (W.NEW_CERT + 1, False), (400, False)):
            t = int((time.time() - days * 86400 + 11644473600) * 1e7)
            info = W._CERT_INFO(since=W.wintypes.FILETIME(t & 0xFFFFFFFF, t >> 32))
            cert = W._CERT_CONTEXT(info=ctypes.pointer(info))
            self.assertEqual(W.new_cert(ctypes.addressof(cert)), new, days)

    @unittest.skipUnless(os.name == 'nt', 'asks Windows')
    def test_a_program_of_windows(self):
        st, _, _, flags = W.verify(os.path.join(os.environ['WINDIR'], 'System32', 'kernel32.dll'))
        self.assertEqual(st, 'Valid')
        self.assertTrue(set(flags) <= set('romn'), flags)

    def test_the_page_says_the_same(self):
        with open(os.path.join(os.path.dirname(os.path.abspath(E.__file__)), 'DETECTIONS.md'), encoding='utf-8') as f:
            m = re.search(r'issued in the last (\d+) days .*? takes only (\d+) points off and the heuristic reasons count for (\d+)%', f.read())
        self.assertIsNotNone(m)
        self.assertEqual(tuple(map(int, m.groups())), (W.NEW_CERT, E.NEW_SIGNER[0], round(E.NEW_SIGNER[1] * 100)))


def says(signature=('NotSigned', '', '', ''), name='ChatGPT Setup.exe', dll=False, program=None, **names):
    r = E.new_result('C:\\Users\\me\\Downloads\\' + name)
    data = with_resources([(16, version(**names))], dll=dll)
    E.analyze_pe(r, data, len(data))
    r['kind'] = 'pe'
    if program:
        r['details']['program'] = program
    with mock.patch.dict(E._fc, data={}):
        E.apply_signature(r, *signature)
    return [(p, t) for p, t, _ in r['reasons'] if 'made by' in t]


class AiMakers(unittest.TestCase):
    def test_unsigned_but_says_it_is_theirs(self):
        for comp, prod in (('OpenAI', 'ChatGPT'), ('OpenAI, L.L.C.', 'ChatGPT'), ('OpenAI OpCo, LLC', 'Codex'), ('Anthropic, PBC', 'Claude'),
                           ('Anthropic PBC', 'Claude Code'), ('ANTHROPIC', 'Claude')):
            got = says(CompanyName=comp, ProductName=prod)
            self.assertEqual(len(got), 1, comp)
            self.assertGreaterEqual(got[0][0], 10)

    def test_signed_by_somebody_else(self):
        got = says(('Valid', NEW_MAKER, 'Authenticode', 'rn'), CompanyName='OpenAI', ProductName='ChatGPT')
        self.assertEqual([p for p, _ in got], [10])
        self.assertIn(NEW_MAKER, got[0][1])

    def test_the_real_ones(self):
        for signer, comp in (('OpenAI OpCo, LLC', 'OpenAI'), ('Anthropic, PBC', 'Anthropic PBC'), ('Microsoft Corporation', 'OpenAI'),
                             ('OpenAI, L.L.C.', 'OpenAI'), ('OpenAI, Inc.', 'OpenAI'), ('Anthropic, Inc.', 'Anthropic')):
            self.assertEqual(says(('Valid', signer, 'Authenticode', 'rmn'), CompanyName=comp, ProductName='x'), [], signer)

    def test_honest_programs_for_these_services(self):
        for name, names in (
                ('ChatGPT.exe', dict(CompanyName='lencx', ProductName='ChatGPT', FileDescription='ChatGPT Desktop Application')),
                ('claude-desktop-helper.exe', dict(CompanyName='Some Person', ProductName='Claude Desktop Helper')),
                ('tool.exe', dict(ProductName='ChatGPT for Notepad')), ('x.exe', dict(CompanyName='OpenAI Tools for Everyone', ProductName='x')),
                ('y.exe', dict(CompanyName='Friends of Anthropic', ProductName='y')), ('OpenAI Translator.exe', dict(CompanyName='yetone', ProductName='OpenAI Translator')),
                ('ollama.exe', dict(CompanyName='Ollama', ProductName='Ollama')), ('Claude.exe', dict(CompanyName='Claude Martin', ProductName='Invoices'))):
            self.assertEqual(says(name=name, **names), [], name)
            self.assertEqual(says(('Valid', NEW_MAKER, 'Authenticode', 'rn'), name=name, **names), [], name)

    def test_what_the_net_tools_fill_in_by_themselves(self):
        self.assertEqual(says(name='OpenAI.dll', dll=True, program='32-bit DLL (.NET)', CompanyName='OpenAI', ProductName='OpenAI .NET'), [])
        self.assertEqual(says(name='Anthropic.exe', program='64-bit program (.NET)', CompanyName='Anthropic', ProductName='Anthropic'), [])
        self.assertEqual(len(says(name='a.exe', program='64-bit program (.NET)', CompanyName='OpenAI', ProductName='ChatGPT')), 1)


if __name__ == '__main__':
    unittest.main()
