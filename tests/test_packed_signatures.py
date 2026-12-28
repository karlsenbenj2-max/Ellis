# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Riza Karlsen
"""Signatures of programs that lie in an archive or a setup (memsign.py). The signed program in these tests is one that is on every
PC with Python; it is only read. Changed copies of it stay in memory, or lie in a folder of the test for a question to Windows."""
import ctypes
import glob
import hashlib
import io
import os
import random
import struct
import sys
import tempfile
import unittest
import zipfile
from unittest import mock

from tests import _env  # noqa: F401
import engine as E
import memsign as M
from tests.test_fp_fixes import pe

INJECTS = ['WriteProcessMemory', 'CreateRemoteThread', 'VirtualAllocEx', 'OpenProcess']


def der(tag, b):
    n = len(b)
    return bytes([tag]) + (bytes([n]) if n < 128 else b'\x82' + struct.pack('>H', n)) + b


def signed(program, alg='608648016503040201', kind='sha256', digest=None, behind=b''):
    """The program with a signature block over its real fingerprint, which nobody signed."""
    program += bytes(-len(program) % 8)
    b = bytearray(program)
    e, = struct.unpack_from('<I', b, 60)
    entry = e + 24 + (112 if b[e + 24:e + 26] == b'\x0b\x02' else 96) + 32
    h = hashlib.new(kind, bytes(b[:e + 88]) + bytes(b[e + 92:entry]) + bytes(b[entry + 8:])).digest() if digest is None else digest
    info = der(0x30, der(0x30, der(6, bytes.fromhex(alg)) + b'\5\0') + der(4, h))
    what = der(0x30, der(6, bytes.fromhex('2b06010401823702010f')) + der(0x30, b'\3\1\0'))
    p7 = der(0x30, der(6, bytes.fromhex('2a864886f70d010702')) + der(0xa0, der(0x30, b'\2\1\1' + der(0x31, b'') + der(
        0x30, der(6, bytes.fromhex('2b060104018237020104')) + der(0xa0, der(0x30, what + info)))))) + behind
    n = 8 + len(p7)
    table = struct.pack('<IHH', n, 0x200, 2) + p7 + bytes(-n % 8)
    struct.pack_into('<II', b, entry, len(b), len(table))
    return bytes(b) + table


def real():
    """A program with a signature that both ways find valid, or None."""
    if os.name != 'nt':
        return None
    import wintrust
    base = os.path.dirname(getattr(sys, '_base_executable', '') or sys.executable)
    pf = os.environ.get('ProgramFiles', 'C:\\Program Files')
    for p in [*glob.glob(os.path.join(base, 'python*.exe')), *glob.glob(os.path.join(base, 'python3*.dll')), *glob.glob(pf + '\\PowerShell\\7\\*.dll')[:30]]:
        try:
            with open(p, 'rb') as f:
                d = f.read(20 << 20)
        except OSError:
            continue
        if wintrust.verify(p)[0] == 'Valid' and (M.verify(d) or ' ')[0] == 'Valid':
            return p, d
    return None


REAL = real()


class Fingerprint(unittest.TestCase):
    PROGRAM = pe(['MessageBoxW'], dll=False)

    def test_changed_after_signing(self):
        good = signed(self.PROGRAM)
        self.assertTrue(M.signature_of(good)[1])
        self.assertIsNone(M.verify(good))                               # (it fits, but nobody signed it)
        for at in (3, 0x90, 0x1000, len(self.PROGRAM) - 1):
            bad = bytearray(good)
            bad[at] ^= 1
            if struct.unpack_from('<I', bad, 60) == struct.unpack_from('<I', good, 60):
                with self.subTest(at):
                    self.assertEqual((M.verify(bytes(bad)) or ' ')[0], 'HashMismatch')

    def test_what_is_never_valid(self):
        """Even when the certificates were right."""
        with mock.patch.object(M, '_trusted', lambda p7: ('Example', 'r')), mock.patch.object(M.os, 'name', 'nt'):
            self.assertEqual(M.verify(signed(self.PROGRAM))[0], 'Valid')
            for how, b in {'SHA-1': signed(self.PROGRAM, '2b0e03021a', 'sha1'), 'MD5': signed(self.PROGRAM, '2a864886f70d0205', 'md5'), 'unknown': signed(self.PROGRAM, '2a0304'),
                           'behind the signature': signed(self.PROGRAM) + bytes(16), 'cut off': signed(self.PROGRAM)[:-8], 'unsigned': self.PROGRAM}.items():
                with self.subTest(how):
                    self.assertIsNone(M.verify(b))

    def test_broken_files(self):
        good, R = signed(self.PROGRAM), random.Random(4)
        for _ in range(3000):
            b = bytearray(good)
            for _ in range(R.randrange(1, 6)):
                b[R.choice((R.randrange(60, 0x180), R.randrange(len(self.PROGRAM), len(b))))] = R.randrange(256)
            M.signature_of(bytes(b[:R.randrange(len(b))] if R.random() < .2 else b))
        for b in (b'', b'MZ', b'MZ' + bytes(62), b'MZ' + b'\xff' * 70):
            self.assertIsNone(M.verify(b))


@unittest.skipUnless(REAL, 'no signed program on this PC')
class Windows(unittest.TestCase):
    def test_the_same_answer_as_windows(self):
        import wintrust
        self.assertEqual(M.verify(REAL[1]), wintrust.verify(REAL[0]))

    def test_never_valid_when_windows_refuses(self):
        import wintrust
        d, R = REAL[1], random.Random(6)
        e, = struct.unpack_from('<I', d, 60)
        at, size = struct.unpack_from('<II', d, e + 24 + (112 if d[e + 24:e + 26] == b'\x0b\x02' else 96) + 32)
        n, = struct.unpack_from('<I', d, at)
        said = []
        with tempfile.TemporaryDirectory() as t:
            for i in [at + 8 + R.randrange(n - 8) for _ in range(60)] + [R.randrange(e + 200, at) for _ in range(5)] + [at + n - 9, at + n - 40]:
                b = bytearray(d)
                b[i] ^= 1 << R.randrange(8)
                mine = (M.verify(bytes(b)) or ' ')[0]
                if mine == 'Valid':
                    p = os.path.join(t, 'a.bin')
                    with open(p, 'wb') as f:
                        f.write(b)
                    said.append(wintrust.verify(p)[0])
                if i < at:
                    self.assertEqual(mine, 'HashMismatch')
        self.assertLessEqual(set(said), {'Valid'})

    def test_a_signature_of_another_program(self):
        """The block of a signed program, copied to one that nobody signed."""
        d = REAL[1]
        e, = struct.unpack_from('<I', d, 60)
        at, size = struct.unpack_from('<II', d, e + 24 + (112 if d[e + 24:e + 26] == b'\x0b\x02' else 96) + 32)
        b = bytearray(pe(INJECTS, dll=False))
        b += bytes(-len(b) % 8)
        f, = struct.unpack_from('<I', b, 60)
        struct.pack_into('<II', b, f + 24 + (112 if b[f + 24:f + 26] == b'\x0b\x02' else 96) + 32, len(b), size)
        self.assertEqual(M.verify(bytes(b) + d[at:at + size])[0], 'HashMismatch')


class Attached(unittest.TestCase):
    """What may be attached to a signature. A time stamp of the old form (Chrome and Brave have one) counts as none: anybody can take it
    off, and the certificate is then checked as of today. Everything unknown still refuses the signature."""
    def stamped(self, *oids):
        value = M._BLOB(0, None)
        attrs = (M._ATTR * len(oids))(*[M._ATTR(x, 1, ctypes.pointer(value)) for x in oids])
        found = M._ATTRS(len(oids), attrs)
        with mock.patch.object(M, '_param', lambda c, msg, what, kind=None: (ctypes.create_string_buffer(ctypes.string_at(ctypes.byref(found), ctypes.sizeof(found)),
                                                                                                         ctypes.sizeof(found)) if what == 10 else b'd', 1)):
            return M._stamped(mock.Mock(CryptVerifyTimeStampSignature=lambda *a: 0), None, None)

    def test_an_old_time_stamp_is_none(self):
        self.assertIsNone(self.stamped(b'1.2.840.113549.1.9.6'))
        self.assertIsNone(self.stamped(b'1.3.6.1.4.1.311.2.4.1', b'1.2.840.113549.1.9.6'))

    def test_what_refuses_the_signature(self):
        for oids in ((b'1.2.3.4',), (b'1.3.6.1.4.1.311.3.3.1',), (b'1.2.840.113549.1.9.6', b'1.3.6.1.4.1.311.3.3.1')):     # (unknown; a stamp that is broken)
            with self.subTest(oids), self.assertRaises(ValueError):
                self.stamped(*oids)


class InArchives(unittest.TestCase):
    @staticmethod
    def rate(data, answer=None, name='tool.dll'):
        b = io.BytesIO()
        with zipfile.ZipFile(b, 'w') as z:
            z.writestr(name, data)
            for i in range(4):
                z.writestr(f'{i}.txt', 'a')
        r, ctx = E.new_result('a.zip', len(b.getvalue())), E.new_ctx()
        ctx['aegis'] = False
        with mock.patch.object(M, 'verify', return_value=answer) as asked:
            E.analyze_blob(r, 'a.zip', b.getvalue(), ctx, 0)
        E.finalize(r)
        return r, next(m for m in r['members'] if m['name'] == name), asked.call_count

    def test_a_signed_program(self):
        bad = pe(INJECTS)
        plain, ok = self.rate(bad), self.rate(bad, ('Valid', 'Example Company', 'Authenticode', 'r'))
        self.assertGreaterEqual(plain[1]['score'], 20)
        self.assertLess(ok[1]['score'], 20)
        self.assertLess(ok[0]['score'], plain[0]['score'])

    def test_any_other_answer_changes_nothing(self):
        bad = pe(INJECTS)
        plain = self.rate(bad)[1]['score']
        for answer in (('HashMismatch', '', 'Authenticode', ''), ('NotSigned', '', '', ''), ('NotTrusted', 'Microsoft Corporation', 'Authenticode', '')):
            with self.subTest(answer[0]):
                self.assertEqual(self.rate(bad, answer)[1]['score'], plain)

    def test_a_name_that_is_not_theirs(self):
        r = self.rate(pe(INJECTS), ('Valid', 'Microsoft Corporation', 'Authenticode', 'r'))
        self.assertGreaterEqual(r[1]['score'], 45)                      # (its root is not one of Microsoft's)

    def test_hard_evidence_stays(self):
        r = self.rate(pe(INJECTS, dll=False), ('Valid', 'Example Company', 'Authenticode', 'r'), 'photo.jpg')
        self.assertGreaterEqual(r[1]['score'], 25)                      # (40 less what any signature takes off, as on the disk)

    def test_only_asked_when_needed(self):
        self.assertEqual(self.rate(pe(['MessageBoxW']))[2], 0)
        self.assertEqual(self.rate(pe(INJECTS))[2], 1)


if __name__ == '__main__':
    unittest.main()
