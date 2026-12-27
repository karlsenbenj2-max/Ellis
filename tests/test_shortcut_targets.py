# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Riza Karlsen
"""A shortcut can name its target in three places, and Windows does not go by the one that is easiest to read. The shortcuts
are built in memory and never opened."""
import struct
import unittest

from tests import _env  # noqa: F401
import engine as E
from tests.test_attached_files import rate
from tests.test_disguised_macros import COMMANDS, PY, quoted

PYTHON, NOTEPAD, CMD = 'C:\\Python313\\python.exe', 'C:\\Windows\\System32\\notepad.exe', 'C:\\Windows\\System32\\cmd.exe'
LIES = 'names one program as its target but starts another'


def entry(kind, name, form=9):
    """One entry of the list of folders and files, as Windows writes it: a short name, then the long one."""
    if kind == 0x1F:
        body = b'\x1f\x50' + bytes(16)
    elif kind == 0x2F:
        body = b'\x2f' + name.encode() + bytes(22 - len(name))
    else:
        short = name[:8].upper().encode() + b'\0'
        body = bytes([kind, 0]) + bytes(10) + short + bytes(len(short) % 2)
        at = len(body) + 2
        if form:
            front = {3: 20, 7: 38, 8: 42, 9: 46}[form]
            block = struct.pack('<HHI', 0, form, 0xBEEF0004).ljust(front, b'\0') + name.encode('utf-16-le') + b'\0\0'
            body += struct.pack('<H', len(block) + 2) + block[2:] + struct.pack('<H', at)
        else:
            body = bytes([kind, 0]) + bytes(10) + name.encode() + b'\0'
    return struct.pack('<H', len(body) + 2) + body


def shortcut(args, listed='', plain='', variable='', form=9):
    flags, out = 0x80 | (0x20 if args else 0), b''
    if listed:
        drive, *way = listed.split('\\')
        items = entry(0x1F, '') + entry(0x2F, drive + '\\') + b''.join(entry(0x32 if x is way[-1] else 0x31, x, form) for x in way) + b'\0\0'
        out, flags = out + struct.pack('<H', len(items)) + items, flags | 1
    if plain:
        path = plain.encode('latin1') + b'\0'
        out, flags = out + struct.pack('<IIIIIII', 28 + len(path), 28, 1, 0, 28, 0, 0) + path, flags | 2
    if args:
        out += struct.pack('<H', len(args)) + args.encode('utf-16-le')
    if variable:
        out += struct.pack('<II', 788, 0xA0000001) + variable.encode('latin1').ljust(260, b'\0') + variable.encode('utf-16-le').ljust(520, b'\0')
        flags |= 0x200
    return bytes.fromhex('4c0000000114020000000000c000000000000046') + struct.pack('<I', flags) + bytes(52) + out + bytes(4)


def why(r):
    return ' | '.join(x[1] for x in r['reasons'])


class Targets(unittest.TestCase):
    def test_every_place_is_read(self):
        self.assertEqual(E.lnk_targets(shortcut('x', plain=PYTHON)), [PYTHON])
        self.assertEqual(E.lnk_targets(shortcut('x', variable='%windir%\\a.exe')), ['%windir%\\a.exe'])
        for form in (0, 3, 7, 8, 9):
            with self.subTest(form):
                self.assertEqual(E.lnk_targets(shortcut('x', listed='C:\\Some Folder\\long name.exe', form=form)), ['long name.exe'])
        self.assertEqual(E.lnk_targets(shortcut('x', PYTHON, NOTEPAD, '%windir%\\a.exe')), ['%windir%\\a.exe', 'python.exe', NOTEPAD])

    def test_nothing_to_read(self):
        b = shortcut('x', PYTHON, NOTEPAD, '%windir%\\a.exe')
        for broken in (b'', b'L\0\0\0', b[:78], b[:100], b[:20] + b'\xff' * 80, shortcut('x')):
            self.assertIsInstance(E.lnk_targets(broken), list)
        for i in range(20, len(b), 3):
            E.lnk_targets(b[:i] + b'\xff\xff' + b[i + 2:])
            E.lnk_targets(b[:i])


class Rated(unittest.TestCase):
    def code(self):
        return ['-c "' + quoted(f(COMMANDS[0]).replace('\n', '; ')) + '"' for f in PY.values()]

    def test_code_is_rated_wherever_the_target_stands(self):
        for args in self.code():
            for k, places in (('plain', {'plain': PYTHON}), ('list', {'listed': PYTHON}), ('variable', {'variable': '%localappdata%\\python.exe'})):
                with self.subTest((k, args[:20])):
                    r = rate('a.lnk', shortcut(args, **places))
                    self.assertNotEqual(r['level'], 'low')
                    self.assertNotIn(LIES, why(r))

    def test_a_harmless_name_in_front_does_not_help(self):
        for args in self.code():
            alone = rate('a.lnk', shortcut(args, plain=PYTHON))['score']
            for places in ({'listed': PYTHON, 'plain': NOTEPAD}, {'variable': PYTHON, 'plain': NOTEPAD}, {'variable': PYTHON, 'listed': NOTEPAD}):
                with self.subTest((places, args[:20])):
                    r = rate('a.lnk', shortcut(args, **places))
                    self.assertIn(LIES, why(r))
                    self.assertGreaterEqual(r['score'], min(alone, 75))

    def test_a_contradiction_alone(self):
        self.assertEqual(rate('a.lnk', shortcut('', listed=PYTHON, plain=NOTEPAD))['level'], 'medium')

    def test_the_makers_exceptions_need_one_target(self):
        args = '/k "C:\\Program Files\\Tools\\vars64.bat"'
        self.assertEqual(rate('a.lnk', shortcut(args, CMD, CMD))['level'], 'low')
        for name in ('%comspec%', '%ComSpec%', '%windir%\\system32\\cmd.exe'):          # Visual Studio's prompts
            self.assertEqual(rate('a.lnk', shortcut(args, CMD, CMD, name))['level'], 'low')
        self.assertNotEqual(rate('a.lnk', shortcut(args, NOTEPAD, NOTEPAD, '%comspec%'))['level'], 'low')
        self.assertNotEqual(rate('a.lnk', shortcut(args, 'C:\\Users\\Public\\other.exe', CMD))['level'], 'low')

    def test_ordinary_shortcuts(self):
        for args in ('', '"C:\\Notes\\a.txt"', '--profile Default'):
            for places in ({'listed': NOTEPAD, 'plain': NOTEPAD}, {'listed': NOTEPAD, 'plain': NOTEPAD.upper()}, {'variable': '%windir%\\System32\\notepad.exe', 'listed': NOTEPAD, 'plain': NOTEPAD}, {}):
                with self.subTest((args, places)):
                    self.assertEqual(rate('a.lnk', shortcut(args, **places))['score'], 0)

    def test_windows_stops_at_a_zero_character(self):
        self.assertEqual(E.lnk_parts(shortcut('one\0two', plain=NOTEPAD)), (NOTEPAD, 'one'))


if __name__ == '__main__':
    unittest.main()
