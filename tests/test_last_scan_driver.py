# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Riza Karlsen
"""Two scan results that looked better than they were: a signed file with a program in one of its alternate data
streams ("Trusted (signed)"), and a folder of online-only files ("checked, nothing risky found")."""
import os
import unittest
from unittest import mock

from tests import _env
import engine as E
import selftest
from tests.test_fp_fixes import pe
from tests.test_small_gaps import streams_work

OFF = {'defender': False, 'online': False}
SIGNED = {'catalog': ('Valid', 'Microsoft Windows', 'Catalog', 'rm'),
          'inside': ('Valid', 'Microsoft Corporation', 'Authenticode', 'rm'),
          'no list of withdrawn certificates': ('Valid', 'Microsoft Windows', 'Catalog', 'om')}
BODIES = {'tool.exe': pe(['ExitProcess', 'GetModuleHandleW'], dll=False), 'part.dll': pe(['ExitProcess']),
          'run.ps1': b'Write-Output "hello"\r\n'}


@unittest.skipUnless(os.name == 'nt', 'alternate data streams are an NTFS feature')
class SignedCarrier(unittest.TestCase):
    def setUp(self):
        self.d = _env.work_dir('x05streams')
        if not streams_work(self.d):
            self.skipTest('this drive keeps no alternate data streams')

    def scan(self, name, answer, stream=None, data=b''):
        p = os.path.join(self.d, name)
        with open(p, 'wb') as f:
            f.write(BODIES[name])
        if stream:
            with open(f'{p}:{stream}', 'wb') as f:
                f.write(data)
        with mock.patch.object(E, 'check_signatures', lambda paths: {q: answer for q in paths}):
            return [next(iter(E.scan_files([p], OFF))) for _ in range(2)]      # the second one may be a remembered result

    def test_a_signature_does_not_cover_what_is_in_a_stream(self):
        for name in BODIES:
            for how, answer in SIGNED.items():
                with self.subTest(name, how=how):
                    for r in self.scan(name, answer, 'extra.dll', selftest.fake_pe()):
                        self.assertIn(r['level'], ('medium', 'high', 'critical'), r['reasons'])
                        self.assertGreaterEqual(r['score'], 30)
                        self.assertNotEqual(r['verdict'], 'Trusted (signed)')
                        self.assertNotIn('Last full check', r['details'])
                        self.assertTrue(r['signed_valid'])                  # that part is still true, and shown
                        self.assertIn('signed by', r['details'])

    def test_it_counts_as_much_as_next_to_an_unsigned_file(self):
        r = E.new_result('a.exe')
        r.update(kind='pe', outside_why=['hidden', 'contains it'])
        E.add(r, 30, 'hidden')
        E.add(r, 25, 'contains it')
        E.add(r, 60, 'definite, of the file', True)
        E.finalize(r)
        self.assertEqual(r['score'], 100)
        r['reasons'].pop()
        E.apply_signature(r, *SIGNED['catalog'])
        E.finalize(r)
        self.assertEqual((r['score'], r['level']), (55, 'high'))

    def test_other_reasons_are_lowered_as_before(self):
        r = E.new_result('a.exe')
        r.update(kind='pe')
        E.add(r, 60, 'a sign of the file itself')
        E.apply_signature(r, *SIGNED['catalog'])
        E.finalize(r)
        self.assertEqual((r['score'], r['verdict']), (0, 'Trusted (signed)'))

    def test_signed_files_with_ordinary_streams_stay_trusted(self):
        for name in BODIES:
            for stream, data in ((None, b''), ('Zone.Identifier', b'[ZoneTransfer]\r\nZoneId=3\r\n'),
                                 ('note', b'sync tool remark: version 12 of this file'), ('SmartScreen', b'Anaheim' + bytes(20))):
                with self.subTest(name, stream=stream):
                    for r in self.scan(name, SIGNED['inside'], stream, data):
                        self.assertEqual((r['score'], r['verdict']), (0, 'Trusted (signed)'), r['reasons'])


if os.name == 'nt':
    from tests.test_deep_scan_summaries import ScanBase, put

    class OnlineOnly(ScanBase):
        """Files that are only in OneDrive are never opened (that would download them)."""

        def scan(self, online, here=0, single=False):
            d = _env.work_dir('x05online')
            paths = [put(d, f'on{i}.bat') for i in range(online)]
            for i in range(here):
                put(d, f'z{i}.bat')
            real, marked = os.stat, set(paths)

            class Stat:
                def __init__(self, st):
                    self._st, self.st_file_attributes = st, 0x400020

                def __getattr__(self, k):
                    return getattr(self._st, k)
            self.patch(os, 'stat', lambda q, *a, **k: Stat(real(q, *a, **k)) if q in marked else real(q, *a, **k))
            c = self.core()
            targets = [(paths[0], 1, False)] if single else [(d, 99, False)]
            return c, d, *self.finish(c, lambda: c.start_scan_targets(targets, 'x', 'files' if single else 'folder'))

        def test_a_folder_of_them_was_not_checked(self):
            c, _, done, said = self.scan(5)
            self.assertEqual((done['files'], done['scanned'], done['errors'], done['failed'], done['counts']['low']), (0, 0, 5, False, 0))
            self.assertEqual(len(said), 1)
            self.assertIn('5 files are only online', said[0])
            self.assertIn('not checked', said[0])
            self.assertEqual([s['verdict'] for s in c.clean_unsent], ['Not checked: only online'] * 5)     # "Show clean files"

        def test_one_picked_file(self):
            _, _, done, said = self.scan(1, single=True)
            self.assertEqual((done['files'], done['errors']), (0, 1))
            self.assertTrue(said[0].startswith('1 file is only online, so it was not checked'), said)

        def test_the_others_are_counted_as_before(self):
            _, _, done, said = self.scan(2, here=3)
            self.assertEqual((done['files'], done['scanned'], done['errors'], done['counts']['low'], len(said)), (3, 3, 2, 3, 1))
            _, _, done, said = self.scan(0, here=3)
            self.assertEqual((done['files'], done['scanned'], done['errors'], said), (3, 3, 0, []))

        def test_files_the_user_allowed_are_no_gap(self):
            self.patch(E, 'apply_allow', lambda r: r.update(allowed=True, level='clean'))
            _, _, done, said = self.scan(2, here=1)
            self.assertEqual((done['files'], done['errors'], said), (3, 0, []))

        def test_the_daily_check_does_not_call_it_nothing_risky(self):
            c = self.core()
            c.ledger = None
            c.settings = dict(c.settings, notify=False)
            c.state.pop('daily_history', None)
            c.state['last_scan'] = None

            def start(kind):
                c.state['last_scan'] = {'files': 0, 'scanned': 0, 'errors': 2, 'folders_unread': 0, 'stopped': False,
                                        'failed': False, 'counts': {'low': 0}}
                return {'ok': True}
            c.start_scan = start
            c._routine_worker('daily', ['quick'])
            self.assertEqual(c.state['daily_history'][-1]['lines'], ['Quick scan: nothing was checked, 2 could not be scanned'])


if __name__ == '__main__':
    unittest.main()
