# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Riza Karlsen
"""False alarms found on real installs, each kept fixed: the rule still fires on what it is for, and no longer on the
ordinary file that tripped it. Fixtures are harmless bytes and text built here; nothing is run."""
import os
import struct
import unittest

from tests import _env
import engine as E

SETTINGS = {'defender': False, 'online': False}


def pe(funcs, dll=True, exports=0):
    """A harmless 32-bit PE whose code is a single 'ret', importing user32 functions by name, with `exports` named
    exports declared (only the count is filled in)."""
    e_lfanew, opt_size, hdr = 0x80, 224, 0x400
    dos = bytearray(0x80)
    dos[0:2] = b'MZ'
    struct.pack_into('<I', dos, 0x3c, e_lfanew)
    chars = 0x0102 | (0x2000 if dll else 0)
    coff = struct.pack('<4sHHIIIHH', b'PE\x00\x00', 0x14c, 3, 0x5f000000, 0, 0, opt_size, chars)
    opt = bytearray(opt_size)
    struct.pack_into('<HBBIIIII', opt, 0, 0x10b, 14, 0, 0x200, 0x2000, 0, 0x1000, 0x1000)
    struct.pack_into('<I', opt, 28, 0x10000000)
    struct.pack_into('<IIHHHHHHIIIIHH', opt, 32, 0x1000, 0x200, 6, 0, 0, 0, 6, 0, 0, 0x5000, hdr, 0, 2, 0x8140)
    struct.pack_into('<IIIIII', opt, 72, 0x100000, 0x1000, 0x100000, 0x1000, 0, 16)
    if exports:
        struct.pack_into('<II', opt, 96, 0x4000, 40)
    struct.pack_into('<II', opt, 96 + 8, 0x2000, 40)
    secs = struct.pack('<8sIIIIIIHHI', b'.text', 0x10, 0x1000, 0x200, 0x400, 0, 0, 0, 0, 0x60000020)
    secs += struct.pack('<8sIIIIIIHHI', b'.idata', 0x2000, 0x2000, 0x2000, 0x600, 0, 0, 0, 0, 0xC0000040)
    secs += struct.pack('<8sIIIIIIHHI', b'.edata', 0x200, 0x4000, 0x200, 0x2600, 0, 0, 0, 0, 0x40000040)
    img = bytearray(dos + coff + opt + secs)
    img += b'\x00' * (hdr - len(img))
    text = bytearray(0x200)
    text[0] = 0xC3
    img += text
    idata = bytearray(0x2000)
    ilt, name = 0x2000 + 0x100, 0x2000 + 0x80
    struct.pack_into('<IIIII', idata, 0, ilt, 0, 0, name, ilt)
    idata[0x80:0x80 + 11] = b'user32.dll\x00'
    pos = 0x400
    for i, f in enumerate(funcs):
        struct.pack_into('<I', idata, 0x100 + 4 * i, 0x2000 + pos)
        idata[pos + 2:pos + 2 + len(f) + 1] = f.encode() + b'\x00'
        pos += len(f) + 4
    img += idata
    edata = bytearray(0x200)
    struct.pack_into('<I', edata, 24, exports)
    img += edata
    return bytes(img)


TOOLKIT = ['RegisterClassExW', 'CreateWindowExW', 'SetWindowsHookExW', 'GetAsyncKeyState', 'BitBlt',
           'GetClipboardData', 'CreateCompatibleBitmap', 'GetDesktopWindow', 'DefWindowProcW', 'GetMessageW',
           'DispatchMessageW']


def scan(name, data):
    p = os.path.join(_env.work_dir('fpfix'), name)
    with open(p, 'wb') as f:
        f.write(data)
    E.clear_cache() if hasattr(E, 'clear_cache') else None
    return next(iter(E.scan_files([p], SETTINGS)))


def points(r, start):
    return [x[0] for x in r['reasons'] if x[1].startswith(start)]


class WindowToolkit(unittest.TestCase):
    """tk86.dll in Git for Windows was rated Medium for keystrokes and screenshots (2026-12-11)."""

    def test_toolkit_library_counts_half(self):
        r = scan('tk86.dll', pe(TOOLKIT, exports=300))
        self.assertEqual(points(r, 'can record keystrokes'), [5])
        self.assertEqual(points(r, 'can take screenshots'), [4])

    def test_few_exports_still_full_points(self):
        r = scan('hook.dll', pe(TOOLKIT, exports=3))
        self.assertEqual(points(r, 'can record keystrokes'), [10])

    def test_program_still_full_points(self):
        r = scan('keys.exe', pe(TOOLKIT, dll=False))
        self.assertEqual(points(r, 'can record keystrokes'), [10])
        self.assertEqual(points(r, 'can take screenshots'), [8])

    def test_no_windows_of_its_own_full_points(self):
        r = scan('lib.dll', pe([f for f in TOOLKIT if not f.startswith(('Register', 'Create'))], exports=300))
        self.assertEqual(points(r, 'can record keystrokes'), [10])


class LocalStateWords(unittest.TestCase):
    """git-bundle.html (Git's help page) was rated Medium as a password stealer for the words "local state"."""

    def test_plain_english_is_not_a_stealer(self):
        r = scan('git-bundle.html', b'<html><body><p>You will not include other local state, such as the contents '
                                    b'of the index, working tree, the stash.</p></body></html>')
        self.assertEqual(points(r, 'reads browser passwords'), [])

    def test_browser_key_file_is_still_caught(self):
        for code in (b"key = open(os.path.join(base, 'Local State')).read()\n",
                     b"$p = \"$env:LOCALAPPDATA\\Google\\Chrome\\User Data\\Local State\"\n"):
            r = scan('grab.py' if code.startswith(b'key') else 'grab.ps1', code)
            self.assertTrue(points(r, 'reads browser passwords'), code)


if __name__ == '__main__':
    unittest.main()
