# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Riza Karlsen
"""A .NET program keeps the files built into it (its managed resources) in the same section as its code. Until rules
2026-12-14.2 that whole section was measured as code, so any .NET program with a zip or pictures built in was told
"its code is compressed or encrypted". Ellis said that about its own Ellis.dll, which carries its engine as a zip.

Harmless fixtures only: a header, a 'ret', and filler bytes. Nothing here can run."""
import os
import random
import struct
import sys
import tempfile
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
import engine as E                                                                  # noqa: E402

HIGH = 'its code is compressed or encrypted'
BUILT_IN = 'has compressed or encrypted files built into it'


def noise(n, seed=7):
    return random.Random(seed).randbytes(n)


def dotnet_pe(code, resources, managed=True):
    """A minimal 32-bit PE with one code section: a CLR header, then `code`, then `resources`."""
    e, opt_size, hdr, rva0, raw0 = 0x80, 224, 0x400, 0x2000, 0x400
    body = bytearray(72) + code
    res_rva = rva0 + len(body)
    body += resources
    body += b'\x00' * (-len(body) % 0x200)
    if managed:
        struct.pack_into('<IHHIIII', body, 0, 72, 2, 5, rva0 + 72, 16, 1, 0)        # cb, versions, MetaData, Flags, entry
        struct.pack_into('<II', body, 24, res_rva if resources else 0, len(resources))
    dos = bytearray(e)
    dos[0:2] = b'MZ'
    struct.pack_into('<I', dos, 0x3c, e)
    coff = struct.pack('<4sHHIIIHH', b'PE\x00\x00', 0x14c, 1, 0x5f000000, 0, 0, opt_size, 0x0102)
    opt = bytearray(opt_size)
    struct.pack_into('<HBBIIIII', opt, 0, 0x10b, 14, 0, len(body), 0, 0, rva0 + 72, rva0)
    struct.pack_into('<I', opt, 28, 0x400000)
    struct.pack_into('<IIHHHHHHIIIIHH', opt, 32, 0x2000, 0x200, 6, 0, 0, 0, 6, 0, 0, rva0 + len(body) + 0x2000, hdr, 0, 3, 0x8140)
    struct.pack_into('<IIIIII', opt, 72, 0x100000, 0x1000, 0x100000, 0x1000, 0, 16)
    if managed:
        struct.pack_into('<II', opt, 96 + 8 * 14, rva0, 72)
    sec = struct.pack('<8sIIIIIIHHI', b'.text', len(body), rva0, len(body), raw0, 0, 0, 0, 0, 0x60000020)
    img = bytearray(dos + coff + opt + sec)
    img += b'\x00' * (hdr - len(img))
    return bytes(img + body)


class DotnetResources(unittest.TestCase):
    def reasons(self, data):
        d = tempfile.mkdtemp(prefix='ellis-dn-')
        p = os.path.join(d, 'sample.dll')
        try:
            with open(p, 'wb') as f:
                f.write(data)
            r = list(E.scan_files([p], {'defender': False, 'online': False}))[0]
            return [x[1] if isinstance(x, (list, tuple)) else str(x) for x in r.get('reasons', [])], r
        finally:
            os.remove(p)
            os.rmdir(d)

    def has(self, reasons, text):
        return any(text in str(x) for x in reasons)

    def test_built_in_files_do_not_make_the_code_look_packed(self):
        plain = (b'\x2a\x00\x02\x7b\x01\x00\x00\x04' * 4096)                         # ordinary, repetitive code bytes
        reasons, r = self.reasons(dotnet_pe(plain, noise(256 * 1024)))
        self.assertFalse(self.has(reasons, HIGH), reasons)
        self.assertTrue(self.has(reasons, BUILT_IN), reasons)

    def test_code_that_really_is_packed_is_still_reported(self):
        reasons, r = self.reasons(dotnet_pe(noise(256 * 1024), b''))
        self.assertTrue(self.has(reasons, HIGH), reasons)
        reasons, r = self.reasons(dotnet_pe(noise(256 * 1024), noise(128 * 1024, 9)))
        self.assertTrue(self.has(reasons, HIGH), reasons)

    def test_a_program_that_is_not_dotnet_is_measured_as_before(self):
        mixed = b'\x90' * 1024 + noise(256 * 1024)
        reasons, r = self.reasons(dotnet_pe(mixed, b'', managed=False))
        self.assertTrue(self.has(reasons, HIGH), reasons)

    def test_small_or_plain_built_in_files_say_nothing(self):
        plain = b'\x2a\x00\x02\x7b' * 8192
        reasons, r = self.reasons(dotnet_pe(plain, noise(8 * 1024)))
        self.assertFalse(self.has(reasons, HIGH) or self.has(reasons, BUILT_IN), reasons)
        reasons, r = self.reasons(dotnet_pe(plain, b'plain text ' * 20000))
        self.assertFalse(self.has(reasons, HIGH) or self.has(reasons, BUILT_IN), reasons)

    def test_a_damaged_resource_entry_is_ignored(self):
        data = bytearray(dotnet_pe(b'\x2a\x00' * 4096, noise(128 * 1024)))
        struct.pack_into('<II', data, 0x400 + 24, 0x7fff0000, 0x7fffffff)            # points nowhere
        self.assertIsNone(E.dotnet_resources(bytes(data), [(0, 0)] * 14 + [(0x2000, 72), (0, 0)],
                                             [(b'.text', len(data) - 0x400, 0x2000, len(data) - 0x400, 0x400, 0x60000020)]))
        reasons, r = self.reasons(bytes(data))                                        # and the scan still finishes
        self.assertTrue(self.has(reasons, HIGH), reasons)


if __name__ == '__main__':
    unittest.main()
