# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Riza Karlsen
"""How far a digital signature and an earlier result are trusted (review of 1.1.0, M5-M7): a signature whose
revocation could not be checked lowers nothing, a Microsoft name needs a Microsoft root, data hidden in the
signature block is reported, a file replaced between the content check and the signature check gets neither, and a
file rewritten in place is not taken for the one checked before. Fixtures are harmless bytes built here; no
certificate is created or installed and nothing is run."""
import ctypes
import os
import struct
import time
import unittest
from unittest import mock

from tests import _env
import engine as E
import wintrust as W

SETTINGS = {'defender': False, 'online': False}


def write(path, data):
    with open(path, 'wb') as f:
        f.write(data)
    return path


def signed(signer, flags, points=70):
    r = E.new_result('C:\\Users\\me\\Downloads\\tool.exe')
    r['kind'] = 'pe'
    E.add(r, points, 'test heuristic')
    E.apply_signature(r, 'Valid', signer, 'Authenticode', flags)
    E.finalize(r)
    return r


def cert_entry(der_len, pad=0):
    der = b'\x30\x82' + struct.pack('>H', der_len - 4) + b'\x01' * (der_len - 4)
    body = der + b'P' * pad
    raw = struct.pack('<IHH', 8 + len(body), 0x200, 2) + body
    return raw + b'\x00' * (-len(raw) % 8)


class SignatureDiscount(unittest.TestCase):
    def test_checked_signature_still_lowers_the_score(self):
        r = signed('Some Software Ltd', 'r')
        self.assertEqual(r['score'], 27)                        # 70 x 0.6 - 15
        self.assertTrue(r['signed_valid'])

    def test_a_signature_windows_accepts_unchecked_lowers_less(self):
        r = signed('Some Software Ltd', 'o')
        self.assertEqual((r['score'], r['level']), (37, 'medium'))  # 70 x 0.7 - 12; checked, it is 27
        self.assertIn('could not check', r['details']['signed by'])
        r = signed('Google LLC', 'o')
        self.assertEqual((r['score'], r['level']), (13, 'low'))     # 70 x 0.5 - 22; checked, it is 3
        self.assertTrue(r['trusted_signer'])
        self.assertEqual(signed('Some Software Ltd', 'o', 46)['level'], 'medium')
        self.assertEqual(signed('Some Software Ltd', 'o', 44)['level'], 'low')     # ordinary signed programs stay Low
        self.assertNotIn('could not check', signed('Some Software Ltd', 'r')['details']['signed by'])

    def test_answers_remembered_before_this_are_asked_again(self):
        p = os.path.join(_env.work_dir('sig'), 'a.exe')
        with open(p, 'wb') as f:
            f.write(b'MZ')
        with mock.patch.object(E, 'IS_WINDOWS', True), mock.patch.object(E, 'WT', mock.Mock()) as wt, \
                mock.patch.object(E, 'cache_get', return_value=['Valid', 'X', 'Authenticode', time.time(), 'r']), \
                mock.patch.object(E, 'cache_put') as put:
            wt.verify.return_value = ('Valid', 'X', 'Authenticode', 'o')
            self.assertEqual(E.check_signatures([p]), {p: ('Valid', 'X', 'Authenticode', 'o')})
            with mock.patch.object(E, 'cache_get', return_value=put.call_args.args[3]):
                wt.verify.side_effect = AssertionError('remembered')
                self.assertEqual(E.check_signatures([p])[p][3], 'o')

    def test_signature_with_unknown_revocation_lowers_nothing(self):
        r = signed('Some Software Ltd', '')
        self.assertEqual(r['score'], 70)
        self.assertEqual(r['level'], 'high')
        self.assertTrue(r['signed_valid'])                      # still shown as signed
        self.assertIn('could not check', r['details']['signed by'])
        self.assertFalse(any(p < 0 for p, _, _ in r['reasons']))

    def test_big_publisher_name_with_unknown_revocation_is_not_trusted(self):
        r = signed('Google LLC', '')
        self.assertFalse(r['trusted_signer'])
        self.assertEqual(r['score'], 70)

    def test_microsoft_name_without_a_microsoft_root_is_flagged(self):
        r = signed('Microsoft Corporation', 'r', points=10)
        self.assertFalse(r['trusted_signer'])
        self.assertTrue(any('does not come from Microsoft' in t and h for _, t, h in r['reasons']))
        self.assertGreaterEqual(r['score'], 45)

    def test_microsoft_name_with_a_microsoft_root_is_trusted(self):
        r = signed('Microsoft Corporation', 'rm')
        self.assertTrue(r['trusted_signer'])
        self.assertEqual(r['score'], 3)                         # 70 x 0.4 - 25

    def test_fake_microsoft_signature_does_not_clear_the_system_name_reason(self):
        r = E.new_result('C:\\Users\\me\\AppData\\Roaming\\x\\svchost.exe')
        r['kind'], r['original_name'] = 'pe', 'svchost.exe'
        E.add(r, 45, E.SYSTEM_IMPOSTER + ' (svchost.exe) but lives outside Windows', True)
        E.apply_signature(r, 'Valid', 'Microsoft Windows', 'Authenticode', 'r')
        self.assertTrue(any(t.startswith(E.SYSTEM_IMPOSTER) for _, t, _ in r['reasons']))


class WinVerifyTrustFlags(unittest.TestCase):
    def run_trust(self, results, known=True):
        calls = []

        class FakeWT:
            def WinVerifyTrust(self, hwnd, guid, data):
                if data._obj.dwStateAction == W.WTD_STATEACTION_CLOSE:
                    return 0
                calls.append(data._obj.fdwRevocationChecks)
                return results[len(calls) - 1]

        with mock.patch.object(W, '_load', return_value=(FakeWT(), None, None)), \
                mock.patch.object(W, '_signer', return_value=('Some Software Ltd', False, known)):
            return W._trust(W.WTD_CHOICE_FILE, None), calls

    def test_first_round_answer_is_marked_as_revocation_checked(self):
        (hr, name, flags), calls = self.run_trust([0])
        self.assertEqual((hr, name, flags, calls), (0, 'Some Software Ltd', 'r', [W.WTD_REVOKE_WHOLECHAIN]))

    def test_an_answer_without_a_revocation_list_is_marked_as_such(self):
        self.assertEqual(self.run_trust([0], known=False)[0], (0, 'Some Software Ltd', 'o'))

    def test_the_status_of_the_chain_tells(self):
        chain = (ctypes.c_uint32 * 4)(16)
        s = W._PROV_SGNR(cbStruct=ctypes.sizeof(W._PROV_SGNR), pChainContext=ctypes.addressof(chain))
        for status, known in ((0, True), (0x40, False), (0x1000000, False), (0x1000040, False), (0x8, True)):
            chain[1] = status
            self.assertEqual(W._revocation_known(ctypes.addressof(s)), known, hex(status))
        s.pChainContext = None
        self.assertFalse(W._revocation_known(ctypes.addressof(s)))

    def test_answer_from_the_no_revocation_retry_is_not(self):
        (hr, name, flags), calls = self.run_trust([0x800B010E - (1 << 32), 0])
        self.assertEqual((hr, name, flags), (0, 'Some Software Ltd', ''))
        self.assertEqual(calls, [W.WTD_REVOKE_WHOLECHAIN, W.WTD_REVOKE_NONE])

    def test_a_windows_program_chains_to_a_microsoft_root_and_python_does_not(self):
        import sys
        st, cn, typ, flags = W.verify(os.path.join(os.environ['WINDIR'], 'System32', 'kernel32.dll'))
        self.assertEqual(st, 'Valid')
        self.assertIn('m', flags)
        st, cn, typ, flags = W.verify(sys.executable)
        if st == 'Valid' and not cn.lower().startswith('microsoft'):
            self.assertNotIn('m', flags)


class SignatureBlock(unittest.TestCase):
    def test_exact_signature_blocks_have_nothing_extra(self):
        t = cert_entry(1500) + cert_entry(2001)
        self.assertEqual(E.cert_table_extra(b'\x00' * 64 + t, 64, len(t)), 0)

    def test_data_after_the_signature_inside_its_entry_is_counted(self):
        t = cert_entry(1500, pad=4096)
        self.assertEqual(E.cert_table_extra(t, 0, len(t)), 4096)

    def test_data_after_the_last_entry_is_counted(self):
        t = cert_entry(1500) + b'Q' * 800
        self.assertEqual(E.cert_table_extra(t, 0, len(t)), 800)

    def test_damaged_table_does_not_raise(self):
        for t in (b'', b'\x00' * 7, struct.pack('<IHH', 0xFFFFFFF0, 0x200, 2) + b'\x30\x84', b'\xff' * 64):
            E.cert_table_extra(t, 0, len(t))


    def test_signed_program_with_data_added_inside_its_signature_block_is_reported(self):
        """A copy of the Python program running these tests, with 1 KB of the letter P added inside its certificate
        table. The copy is only read, never run."""
        import sys
        with open(sys.executable, 'rb') as f:
            b = bytearray(f.read())
        pe = struct.unpack_from('<I', b, 0x3c)[0]
        dd = pe + 24 + (112 if struct.unpack_from('<H', b, pe + 24)[0] == 0x20b else 96) + 4 * 8
        off, sz = struct.unpack_from('<II', b, dd)
        if not sz or off + sz != len(b) or struct.unpack_from('<I', b, off)[0] + 7 & ~7 != sz:
            self.skipTest('this Python has no single embedded signature at its end')
        d = _env.work_dir('padded')
        plain = write(os.path.join(d, 'plain.exe'), bytes(b))
        struct.pack_into('<I', b, off, struct.unpack_from('<I', b, off)[0] + 1024)
        struct.pack_into('<II', b, dd, off, sz + 1024)
        padded = write(os.path.join(d, 'padded.exe'), bytes(b) + b'P' * 1024)
        text = lambda p: ' '.join(t for _, t, _ in list(E.scan_files([p], SETTINGS))[0]['reasons'])
        self.assertNotIn('signature block', text(plain))
        r = list(E.scan_files([padded], SETTINGS))[0]
        hit = [x for x in r['reasons'] if 'inside its signature block' in x[1]]
        self.assertTrue(hit and hit[0][2], r['reasons'])            # reported, as points a signature cannot discount


class SameFileThroughout(unittest.TestCase):
    def test_file_replaced_before_the_signature_check_gets_no_signature(self):
        d = _env.work_dir('swap')
        p = write(os.path.join(d, 'job.ps1'), b'Write-Output "hello"\r\n' + b'# pad\r\n' * 20)
        st = os.stat(p)

        def swap_then_answer(paths):
            write(p, b'Write-Output "other"\r\n' + b'# pad\r\n' * 20)       # same size
            os.utime(p, ns=(st.st_atime_ns, st.st_mtime_ns))                # modified time put back
            return {x: ('Valid', 'Good Software Ltd', 'Authenticode', 'r') for x in paths}

        with mock.patch.object(E, 'check_signatures', swap_then_answer):
            r = list(E.scan_files([p], SETTINGS))[0]
        if not E.file_usn(p):
            self.skipTest('this drive has no change numbers')
        self.assertFalse(r['signed_valid'])
        self.assertTrue(r.get('incomplete'))
        self.assertIn('changed while it was being checked', ' '.join(t for _, t, _ in r['reasons']))
        self.assertIsNone(E.cache_get(p, os.stat(p), 'v'))

    def touch(self, p):
        """Moves the change number and nothing else."""
        before, st = E.file_usn(p), os.stat(p)
        os.utime(p, ns=(st.st_atime_ns, st.st_mtime_ns + 10 ** 9))
        os.utime(p, ns=(st.st_atime_ns, st.st_mtime_ns))
        self.assertNotEqual(E.file_usn(p), before)
        self.assertEqual(E._stat_key(os.stat(p)), E._stat_key(st))

    def touched(self, name, change, text=b'Write-Output "hello"\r\n'):
        """Scans a signed file; `change` is run once, between reading it and asking for its signature."""
        d = _env.work_dir('touched')
        p = write(os.path.join(d, name), text)
        if not E.file_usn(p):
            self.skipTest('this drive has no change numbers')
        asked = []

        def answer(paths):
            asked.append(paths)
            if len(asked) == 1:
                change(p)
            return {x: ('Valid', 'Good Software Ltd', 'Authenticode', 'r') for x in paths}
        with mock.patch.object(E, 'check_signatures', answer):
            return list(E.scan_files([p], SETTINGS))[0], asked, p

    def test_a_first_start_does_not_count_as_a_change(self):
        """Windows raises the change number of every program that starts for the first time. Ellis then said that the
        file had changed and left its signature out: Roblox Studio, signed, was told as High."""
        r, asked, p = self.touched('tool.ps1', self.touch)
        self.assertNotIn('changed while', ' '.join(t for _, t, _ in r['reasons']))
        self.assertTrue(r['signed_valid'])
        self.assertFalse(r.get('incomplete'))
        self.assertEqual(asked, [[p], [p]])                         # the first answer is not trusted
        self.assertIsNotNone(E.cache_get(p, os.stat(p), 'v'))

    def test_a_file_that_keeps_changing_or_reads_differently_counts_as_changed(self):
        def rewrite(p):
            st = os.stat(p)
            write(p, b'Write-Output "other"\r\n')
            os.utime(p, ns=(st.st_atime_ns, st.st_mtime_ns))

        def longer(p):
            write(p, b'Write-Output "hello"\r\n# more\r\n')
        for change in (rewrite, longer):
            with self.subTest(change.__name__):
                r, asked, p = self.touched(change.__name__ + '.ps1', change)
                self.assertIn('changed while it was being checked', ' '.join(t for _, t, _ in r['reasons']))
                self.assertFalse(r['signed_valid'])
        touch, real, n = self.touch, E.analyze_file, []

        def analyze(p, ctx=None):
            r = real(p, ctx)
            n.append(p)
            touch(p)
            return r
        with mock.patch.object(E, 'analyze_file', analyze):         # touched at every reading: told, and no endless loop
            r, asked, p = self.touched('busy.ps1', touch)
        self.assertEqual(len(n), 2)
        self.assertFalse(r['signed_valid'])

        def other(p, ctx=None):                                     # the second reading finds less: the first one stays
            r = real(p, ctx)
            n.append(p)
            if len(n) == 3:
                E.add(r, 30, 'only the first reading saw this')
            return r
        with mock.patch.object(E, 'analyze_file', other):
            r, asked, p = self.touched('less.ps1', touch)
        self.assertIn('only the first reading saw this', ' '.join(t for _, t, _ in r['reasons']))
        self.assertIn('changed while', ' '.join(t for _, t, _ in r['reasons']))

    def test_unchanged_file_keeps_its_signature_and_is_remembered(self):
        d = _env.work_dir('same')
        p = write(os.path.join(d, 'job.ps1'), b'Write-Output "hello"\r\n')
        ok = lambda paths: {x: ('Valid', 'Good Software Ltd', 'Authenticode', 'r') for x in paths}
        with mock.patch.object(E, 'check_signatures', ok):
            r = list(E.scan_files([p], SETTINGS))[0]
            self.assertTrue(r['signed_valid'])
            self.assertFalse(r.get('incomplete'))
            again = list(E.scan_files([p], SETTINGS))[0]
        self.assertIn('Last full check', again['details'])          # the cache still works for an untouched file


class RewrittenInPlace(unittest.TestCase):
    def test_same_size_and_time_after_a_rewrite_is_not_a_cache_hit(self):
        d = _env.work_dir('rewrite')
        p = write(os.path.join(d, 'index.js'), b'A' * 4096)
        if not E.file_usn(p):
            self.skipTest('this drive has no change numbers')
        st = os.stat(p)
        E.cache_put(p, st, 'test', 'clean')
        self.assertEqual(E.cache_get(p, os.stat(p), 'test'), 'clean')
        with open(p, 'r+b') as f:                                   # same file, same size, new content
            f.write(b'B' * 4096)
        os.utime(p, ns=(st.st_atime_ns, st.st_mtime_ns))
        now = os.stat(p)
        self.assertEqual(E._stat_key(now), E._stat_key(st))         # everything a program can set is the same
        self.assertIsNone(E.cache_get(p, now, 'test'))

    def test_fact_worked_out_while_the_file_changed_is_never_reused(self):
        d = _env.work_dir('during')
        p = write(os.path.join(d, 'a.bin'), b'A' * 512)
        if not E.file_usn(p):
            self.skipTest('this drive has no change numbers')
        st = os.stat(p)
        before = E._cache_key(st, p)
        with open(p, 'r+b') as f:
            f.write(b'B' * 512)
        os.utime(p, ns=(st.st_atime_ns, st.st_mtime_ns))
        E.cache_put(p, st, 'test', 'clean', before)                 # the answer is about the old content
        self.assertIsNone(E.cache_get(p, os.stat(p), 'test'))

    def test_entry_from_an_earlier_version_is_checked_again(self):
        d = _env.work_dir('oldkey')
        p = write(os.path.join(d, 'a.bin'), b'A' * 64)
        st = os.stat(p)
        with E._fc_lock:
            E._fcache().put(p, E.json.dumps({'k': E._stat_key(st), 'test': 'clean'}))
        self.assertIsNone(E.cache_get(p, st, 'test'))

    def test_missing_file_has_no_change_number(self):
        self.assertEqual(E.file_usn(os.path.join(_env.work_dir('none'), 'nope.bin')), 0)


if __name__ == '__main__':
    unittest.main()
