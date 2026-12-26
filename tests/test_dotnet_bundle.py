# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Riza Karlsen
""".NET single-file apps. GameMaker's ProjectTool.exe was rated Critical 81 (2026-12-11): the program part of such an
app is Microsoft's .NET host with the runtime built in, and its AMSI support, debugger imports and version text
("mscordaccore.dll", "Microsoft Corporation") were read as the app's own. The app's own files, packed after it,
were never looked at. The fixtures are harmless: a header-only program whose code is one 'ret', never run."""
import os
import struct
import unittest
import zlib
from unittest import mock

from tests import _env
from tests.test_fp_fixes import pe
import engine as E

SETTINGS = {'defender': False, 'online': False, 'aegis': False}   # the hand-made fixture looks odd to Aegis
SIG = E.DOTNET_BUNDLE_SIG if hasattr(E, 'DOTNET_BUNDLE_SIG') else bytes.fromhex(
    '8b1202b96a612038727b930214d7a03213f5b9e6efae3318ee3b2dce24b36aae')


def u16(k, v):
    return k.encode('utf-16-le') + b'\x00\x00' + v.encode('utf-16-le') + b'\x00\x00'


def host():
    """A stand-in for Microsoft's single-file host: debugger-style imports, the AMSI function name, and the
    runtime's version text in a .rsrc section."""
    img = bytearray(pe(['VirtualAllocEx', 'WriteProcessMemory', 'GetMessageW'], dll=False))
    i = img.find(b'.edata')
    img[i:i + 8] = b'.rsrc\x00\x00\x00'
    ver = u16('CompanyName', 'Microsoft Corporation') + u16('OriginalFilename', 'mscordaccore.dll') + \
        u16('ProductName', 'Microsoft .NET')
    img[0x2600 + 0x40:0x2600 + 0x40 + len(ver)] = ver
    img[0x600 + 0x1100:0x600 + 0x1100 + 15] = b'AmsiScanBuffer\x00'
    return img


def rstr(s):
    b = s.encode()
    return bytes([len(b)]) + b


def bundle(files):
    """host + packed files + manifest, as the .NET SDK lays them out (bundle format 6, deflate-compressed)."""
    img = host()
    out = bytearray(img)
    entries = []
    for name, data, typ in files:
        packed = zlib.compressobj(9, zlib.DEFLATED, -15)
        c = packed.compress(data) + packed.flush()
        entries.append((len(out), len(data), len(c), typ, name))
        out += c
    hdr = len(out)
    out += struct.pack('<IIi', 6, 0, len(entries)) + rstr('testbundleid') + b'\x00' * 40
    for off, sz, csz, typ, name in entries:
        out += struct.pack('<qqq', off, sz, csz) + bytes([typ]) + rstr(name)
    mark = 0x600 + 0x1000                                   # inside the host image, as in the real one
    out[mark:mark + 8] = struct.pack('<q', hdr)
    out[mark + 8:mark + 8 + len(SIG)] = SIG
    return bytes(out)


def scan(name, data):
    p = os.path.join(_env.work_dir('bundle'), name)
    with open(p, 'wb') as f:
        f.write(data)
    return next(iter(E.scan_files([p], SETTINGS)))


def why(r):
    return [t for p, t, h in r['reasons'] if p > 0]


APP = pe(['GetMessageW'], dll=True) + os.urandom(3000)


def packed_first(files, rest):
    """A bundle whose first file is stored as it is, on a multiple of 4,096, with `rest` in the space before it."""
    out = host()
    out += rest + b'\0' * (-(len(out) + len(rest)) % 4096)
    entries = []
    for name, data, typ in files:
        entries.append((len(out), len(data), 0, typ, name))
        out += data
    hdr = len(out)
    out += struct.pack('<IIi', 6, 0, len(entries)) + rstr('testbundleid') + b'\x00' * 40
    for off, sz, csz, typ, name in entries:
        out += struct.pack('<qqq', off, sz, csz) + bytes([typ]) + rstr(name)
    mark = 0x600 + 0x1000
    out[mark:mark + 8] = struct.pack('<q', hdr)
    out[mark + 8:mark + 8 + len(SIG)] = SIG
    return bytes(out)


class LeftBehind(unittest.TestCase):
    """Ellis called its own program Suspicious: .NET's packer had tried to compress the first file, wrote it as it is
    instead, and left a kilobyte of the first try in front of it."""
    SAYS = "not in the app's own list"

    def odd(self, rest):
        return [t for t in why(scan('Tool.exe', packed_first([('Tool.dll', APP, 1)], rest))) if self.SAYS in t]

    def test_the_packers_first_try(self):
        room = -len(host()) % 4096
        z = zlib.compressobj(9, zlib.DEFLATED, -15)
        tried = z.compress(APP) + z.flush()
        self.assertGreater(len(tried), room)                    # cut off where the file begins, as in the real one
        self.assertFalse(self.odd(tried[:room]))

    def test_anything_else_there_is_reported(self):
        room = -len(host()) % 4096
        z = zlib.compressobj(9, zlib.DEFLATED, -15)
        tried = bytearray((z.compress(APP) + z.flush())[:room])
        other = zlib.compressobj(9, zlib.DEFLATED, -15)
        other = (other.compress(os.urandom(9000)) + other.flush())[:room]
        changed = bytes(tried[:-9]) + bytes(x ^ 255 for x in tried[-9:])
        for what, rest in (('data', os.urandom(room)), ('another file', other), ('changed', changed), ('a short text', b'x' * 40)):
            with self.subTest(what):
                self.assertTrue(self.odd(rest))


class Bundle(unittest.TestCase):
    def test_runtime_traits_are_not_the_apps(self):
        r = scan('ProjectTool.exe', bundle([('ProjectTool.dll', APP, 1), ('ProjectTool.deps.json', b'{}', 3)]))
        self.assertEqual(r['details'].get('type'), '.NET single-file app')
        self.assertFalse([t for t in why(r) if 'claims to be made by' in t or 'was renamed' in t
                          or 'antivirus' in t], why(r))
        self.assertTrue(any('counts less' in t for t in why(r) if 'injection' in t))
        runtime = sum(p for p, t, h in r['reasons'] if 'injection' in t or 'antivirus' in t or 'claims' in t
                      or 'renamed' in t)
        self.assertLessEqual(runtime, 10, why(r))                    # was 20 + 20 + 25 + 5 before the fix

    def test_bundled_files_are_checked(self):
        bad = b'MZ' + b'\x00' * 400
        r = scan('Tool.exe', bundle([('Tool.dll', APP, 1), ('invoice.pdf.exe', bad, 2)]))
        self.assertTrue(any('invoice.pdf.exe' in t for t in why(r)), why(r))
        self.assertIn('invoice.pdf.exe', [m['name'] for m in r['members']])

    def test_the_last_of_many_files(self):
        """Proton Drive brings 669 programs along; only the first 300 were looked at (2026-12-26)."""
        small = [(f'Part{i}.dll', b'MZ' + bytes([i % 251]) * 80, 1) for i in range(400)]
        whole = bundle(small + [('invoice.pdf.exe', b'MZ' + b'\x00' * 400, 2)])
        r = scan('Large.exe', whole)
        self.assertTrue(any('invoice.pdf.exe' in t for t in why(r)), why(r))
        self.assertFalse(any('were not checked' in t for t in why(r)), why(r))
        with mock.patch.object(E, 'BUNDLE_FILES', 100):                 # there is still a limit, and Ellis says so
            r = scan('Limit.exe', whole + b' ')
        self.assertTrue(any('301 files bundled in this app were not checked (limit of 100)' in t for t in why(r)), why(r))
        self.assertTrue(r['incomplete'])

    def test_damaged_manifest_is_not_a_bundle(self):
        data = bytearray(bundle([('Tool.dll', APP, 1)]))
        mark = 0x600 + 0x1000
        data[mark:mark + 8] = struct.pack('<q', len(data) + 100)          # points outside the file
        self.assertIsNone(E.dotnet_bundle(bytes(data), E.pe_image_end(bytes(data))))
        r = scan('fake.exe', bytes(data))
        self.assertTrue(any('claims to be made by' in t for t in why(r)), why(r))   # still judged as before

    @mock.patch.object(E, 'DOTNET_HOST_MIN', 0)
    @mock.patch.object(E, 'export_names', lambda *a: [b'DotNetRuntimeInfo'])
    def test_the_empty_host_from_the_sdk(self):
        """singlefilehost.exe in the .NET SDK was rated Critical 75 (2026-12-22), so Gatekeeper would have stopped it."""
        img, mark = host(), 0x600 + 0x1000
        img[mark + 8:mark + 8 + len(SIG)] = SIG                             # the place before it stays zero: no app yet
        r = scan('singlefilehost.exe', bytes(img))
        self.assertFalse([t for t in why(r) if 'claims to be made by' in t or 'was renamed' in t or 'antivirus' in t], why(r))
        self.assertTrue(any('injection' in t and 'counts less' in t for t in why(r)), why(r))
        self.assertNotIn(r['level'], ('high', 'critical'), why(r))          # the real one, outside a Temp folder, is Low
        moved = bytearray(img)
        moved[mark:mark + 8] = struct.pack('<q', 0x700)
        for what, data in (('no marker', bytes(host())), ('something follows it', bytes(img) + b'x' * 5000),
                           ('points to an app that is not there', bytes(moved))):
            r = scan('singlefilehost.exe', data)
            self.assertTrue(any('claims to be made by' in t for t in why(r)), what)
            self.assertFalse(any('counts less' in t for t in why(r)), what)
            self.assertIn(r['level'], ('high', 'critical'), what)

    def test_entry_outside_the_file_is_refused(self):
        data = bytearray(bundle([('Tool.dll', APP, 1)]))
        hdr = struct.unpack_from('<q', data, 0x600 + 0x1000)[0]
        o = hdr + 12 + 1 + len('testbundleid') + 40
        struct.pack_into('<q', data, o, 16)                                 # first file "inside" the host
        self.assertIsNone(E.dotnet_bundle(bytes(data), E.pe_image_end(bytes(data))))


if __name__ == '__main__':
    unittest.main()
