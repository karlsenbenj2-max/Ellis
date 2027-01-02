# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Riza Karlsen
"""Finds the files that a script or a web page carries in its own text: a program as base64, as hex or as a list of numbers, maybe cut
into pieces, compressed, backwards, with some letters swapped, or scrambled with a repeated key. Works on the text alone. Nothing is
run and nothing is written to disk; engine.py checks what comes out like a file inside an archive.

Pictures, fonts and tables are carried the same way every day. So nothing is unpacked before its first bytes are known to be those of
a program, a shortcut, an installer, a disk image or an archive, and a program has to have its second mark in the right place too."""
import base64
import binascii
import bz2
import itertools
import lzma
import operator
import re
import struct
import time
import zlib

import locked
import undisguise as U

MOST, ROOM, SIZE = 20, 64 << 20, 32 << 20           # files of one script, bytes of all of them, and of one
TEXT = 24_000_000                                   # letters of one text looked at
_STARTS = ((b'MZ', 'exe'), (b'L\0\0\0\x01\x14\x02\0', 'lnk'), (b'MSCF\0\0\0\0', 'cab'), (b'\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1', 'ole'), (b'7z\xbc\xaf\x27\x1c', '7z'),
           (b'Rar!\x1a\x07', 'rar'), (b'PK\x03\x04', 'zip'))
_PACKED = (b'\x1f\x8b\x08', b'BZh', b'\xfd7zXZ\0', b'\x5d\0\0')
_ZLIB = (b'\x78\x01', b'\x78\x5e', b'\x78\x9c', b'\x78\xda')
# Long runs of the letters of base64 (hex has some of the same). Shorter ones are names and words
_RUN = re.compile(r'(?<![A-Za-z0-9+/])[A-Za-z0-9+/]{40,}+={0,2}')
_TAIL = re.compile(r'[A-Za-z0-9+/]{1,39}+={0,2}(?![A-Za-z0-9+/=])')
_GAP = 120                                          # letters between two pieces: quotes, a plus, a name, "echo"
_NUMBER = r'(?:0x[0-9a-f]{1,3}|&h[0-9a-f]{1,3}|-?\d{1,4})'
# (any length from 8 on, or a crafted text of short lists would be read again from every number in them)
_LIST = re.compile(r'(?<![\w.-])(?:' + _NUMBER + r'(?:[ \t]{0,3}[,;:|_][ \t]{0,3}(?:_?\r?\n[ \t]{0,40})?|[ \t]{1,3}|-)){8,}+(?:' + _NUMBER + ')?', re.I)
_PAIRS = re.compile(r'(?:(?:\\x|0x|%)?[0-9a-f]{2}[ \t,:-]{1,3}(?:\\?\r?\n[ \t]{0,40})?|\\x[0-9a-f]{2}){8,}+(?:(?:\\x|0x|%)?[0-9a-f]{2})?', re.I)
_BLOCK = 200                                        # (half of what a find has to have: so each find covers a whole block)
_THESE = r'\dA-Fa-fXxHh\\&%_ \t\r\n,;:|-'         # all letters that the two above can have
_IN_A_ROW, _OTHER = re.compile('[' + _THESE + ']{%d,}+' % _BLOCK), re.compile('[^' + _THESE + ']')
_VALUES = re.compile(r'0x[0-9a-f]{1,3}|&h[0-9a-f]{1,3}|-?\d{1,4}', re.I)

# A row of a hex dump: where it is, its bytes, and often the same bytes as letters
_ROW = re.compile(r'^[ \t]{0,8}([0-9a-f]{4,16})[h:]?[ \t]{1,4}((?:[0-9a-f]{2}[ \t-]{0,3}){1,32})', re.I | re.M)
_FRAME = re.compile(r'-----BEGIN [A-Z0-9 ]{1,40}-----\s{0,4}([A-Za-z0-9+/]{32})')
_LETTERS = b'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/='
_DIGITS = b'0123456789abcdefABCDEFxXhH&,;:_|%\\- \t\r\n'
SMALL, STEP = 1 << 16, 256                          # letters of a text that is read whole; how often a larger one is looked at


def _is_program(b):
    at = struct.unpack_from('<I', b, 0x3c)[0] if len(b) >= 0x40 else 0
    return b[:2] == b'MZ' and 0x40 <= at < len(b) and b[at:at + 4] == b'PE\0\0'


def kind_of(b, whole=True):
    """'exe', 'zip' ... for the bytes of a file, or ''. whole: False when these are only the first ones."""
    for start, kind in _STARTS:
        if b.startswith(start):
            return kind if kind != 'exe' or not whole or _is_program(b) else ''
    return 'iso' if b[0x8001:0x8006] == b'CD001' else ''


def _unpacked(b, most):
    """What compressed bytes hold, at most that much of it, or b''."""
    try:
        if b.startswith(b'\x1f\x8b'):
            return zlib.decompressobj(31).decompress(b, most)
        if b.startswith(b'BZh'):
            return bz2.BZ2Decompressor().decompress(b, most)
        if b.startswith((b'\xfd7zXZ\0', b'\x5d\0\0')):
            return lzma.LZMADecompressor(memlimit=64 << 20).decompress(b, most)
        if b.startswith(_ZLIB):
            return zlib.decompressobj(15).decompress(b, most)
        return zlib.decompressobj(-15).decompress(b, most) if len(b) > 100 else b''
    except (zlib.error, OSError, EOFError, ValueError, lzma.LZMAError):
        return b''


def _key(b):
    """The repeated key that these bytes were scrambled with, when a program or compressed bytes come out, or b''. No key has to be
    read from the script: the start of every program has a long row of zeros, and there the key itself stands in the open."""
    if len(b) < 200:
        return b''
    one = b[0] ^ 0x1f
    if one and b[1] ^ one == 0x8b and b[2] ^ one == 8:
        return bytes([one])
    zeros = b[0x1c:0x3c]
    for n in range(1, 33):
        if any(zeros[i] != zeros[i + n] for i in range(len(zeros) - n)):
            continue
        key = bytes(zeros[(i - 0x1c) % n] for i in range(n))
        if b[0] ^ key[0] == 0x4d and b[1] ^ key[1 % n] == 0x5a:
            return key if any(key) else b''
    return b''


def _xor(b, key):
    n = len(b)
    long = (key * (n // len(key) + 1))[:n]
    return (int.from_bytes(b, 'big') ^ int.from_bytes(long, 'big')).to_bytes(n, 'big')


def _less(b, key):
    """The bytes with a repeated key taken off instead of crossed out."""
    out = bytearray(b)
    for i, k in enumerate(key):
        out[i::len(key)] = b[i::len(key)].translate(bytes((x - k) & 255 for x in range(256)))
    return bytes(out)


def _turning(b):
    """(the key for 256 bytes, is it to be taken off) when it grows from byte to byte, or None. In the row of zeros it stands in the open
    too: k + 3 for the next one, or k * 5 + 3, in steps of a byte. Then it comes again after 256 bytes at the latest."""
    row = b[0x1c:0x3c]
    if len(b) < 200 or len(set(row)) == 1 and not row[0]:
        return None
    for a in (1, *range(3, 256, 2)) if len(set(row)) > 1 else (1,):
        c = row[1] - a * row[0] & 255
        if all((a * x + c) & 255 == y for x, y in zip(row, row[1:])):
            key, back = [row[0]], pow(a, -1, 256)
            for _ in range(0x1c):
                key.append((key[-1] - c) * back & 255)
            key.reverse()
            while len(key) < 256:
                key.append((a * key[-1] + c) & 255)
            for less in (False, True):
                if [(x - k) & 255 if less else x ^ k for x, k in zip(b[:2], key)] == [0x4d, 0x5a]:
                    return bytes(key), less
    return None


# each byte was changed by the one before it, or by what that one was before
_LINKED = (lambda b: b[:1] + bytes(map(operator.xor, b[1:], b)), lambda b: b[:1] + bytes([(x - y) & 255 for x, y in zip(b[1:], b)]),
           lambda b: bytes(itertools.accumulate(b, operator.xor)), lambda b: bytes(itertools.accumulate(b, lambda x, y: x + y & 255)))


def _loop(b, whole=True):
    """The program that comes out of these bytes when a loop with a changing key is undone, or b''. whole: False when these are only the first."""
    if len(b) < 200 or b[:2] == b'MZ':
        return b''
    way = _turning(b)
    if way:
        x = (_less if way[1] else _xor)(b, way[0])
        return x if not whole or _is_program(x) else b''
    for f in _LINKED:
        x = f(b[:0x40])
        if x[1] ^ x[0x20] == 0x5a and len(set(x[0x1c:0x3c])) == 1 or (x[1] - x[0x20]) & 255 == 0x5a and len(set(x[0x1c:0x3c])) == 1:
            x = f(b)
            k = bytes([x[0x20]])
            for y in (_xor(x, k), _less(x, k)):
                y = b'M' + y[1:]                                        # (the first one was changed by a number of the script)
                if y[1] == 0x5a and (not whole or _is_program(y)):
                    return y
    return b''


def _file(b, how):
    """(how it was hidden, kind, bytes) of the file that these bytes are, or None."""
    if kind := kind_of(b):
        return how, kind, b
    if b.startswith(_PACKED + _ZLIB) or len(b) > 300 and kind_of(_unpacked(b[:4096], 64), False):
        x = _unpacked(b, SIZE)
        return (how + ', compressed', kind_of(x), x) if kind_of(x) else None
    key = _key(b)
    if key:
        x = _xor(b[:SIZE], key)
        x = x if kind_of(x) else _unpacked(x, SIZE)
        if kind := kind_of(x):
            return how + ', scrambled with a key', kind, x
    x = _loop(b[:SIZE])
    return (how + ', scrambled with a key', 'exe', x) if x else None


def _from_letters(s, how):
    """The same for a string of base64 or hex. Only its start is decoded unless that is the start of something."""
    try:
        if not re.search('[^0-9a-fA-F]', s[:400]):
            head = bytes.fromhex(s[:400 - 400 % 2])
            if _worth(head):
                return _file(bytes.fromhex(s[:len(s) // 2 * 2]), how + 'hex')
        s = s.rstrip('=')
        if _worth(base64.b64decode(s[:len(s[:4000]) // 4 * 4])) or len(s) > 45_000:             # (a disk image has its mark further on)
            s = s[:-1] if len(s) % 4 == 1 else s
            return _file(base64.b64decode(s + '=' * (-len(s) % 4)), how + 'base64')
    except (ValueError, binascii.Error):
        pass
    return None


def _worth(head):
    return bool(kind_of(head, False) or head.startswith(_PACKED + _ZLIB) or _key(head) or kind_of(_unpacked(head, 64), False) or _loop(head, False))


_BEGINS = ('TVqQ', 'TVpQ', 'TVoA', 'TVpB', 'TVro', 'TVrf', 'H4sI', 'UEsDB', 'TAAAAAEU', '0M8R4KGx', '4d5a90', '4D5A90', 'N3q8rycc', 'UmFyIRoH', 'TVNDRgAAAA')


def _runs(text):
    """The long runs of a text, with those that stand close together put together: the pieces of one string."""
    group, before, end = [], '', 0

    def close():
        if group:
            m = before and text.startswith(before, end) and _TAIL.match(text, end + len(before))
            return ''.join(group) + (m[0] if m and not group[-1].endswith('=') else '')
    for m in _RUN.finditer(text):
        x = m[0]
        if group and (m.start() - end > _GAP or group[-1].endswith('=') or x.startswith(_BEGINS)):
            yield close()
            group, before = [], ''
        elif group:
            before = text[end:m.start()]
        group.append(x)
        end = m.end()
    if group:
        yield close()


def _swapped(text):
    """The text with the letters swapped back that the script swaps."""
    if 'replace' not in text.lower():
        return ''
    out = text
    for m in dict.fromkeys((m[1] or m[2][1:-1], m[3][1:-1] if m[3] else '') for m in itertools.islice(U._SWAPS.finditer(text), 40)):
        a, b = m
        if a and a != b and (len(a) > 1 or not a.isalnum()) and len(b) <= len(a) + 2 and not re.search(r'\s|["\'(),;=]', a) and out.count(a) > 20:
            out = out.replace(a, b)
    return out if out != text else ''


def _dumps(text):
    """The bytes of the hex dumps in a text."""
    rows, wide = [], 0

    def whole():
        try:
            return bytes.fromhex(''.join(re.sub(r'[ \t-]', '', x)[:2 * wide] for x in rows)) if len(rows) >= 20 else b''
        except ValueError:                              # (the last row is short, and took a letter from beside it)
            return b''
    for m in _ROW.finditer(text):
        at = int(m[1], 16)
        if at == 0:
            yield whole()
            rows, wide = [m[2]], 0
        elif rows:
            if len(rows) == 1 and 8 <= at <= 32:
                wide = at
            if at == len(rows) * wide:
                rows.append(m[2])
    yield whole()


def _data(s):
    """Are these 128 letters like those of a file written as text? (A hex dump has 16 other letters in a row of 77.)"""
    return len(s) > 40 and (len(s.translate(None, _LETTERS)) <= 14 or len(s.translate(None, _DIGITS)) <= 36)


def begins(head):
    """Do the first 4 KB of a file look like a program, a shortcut or an archive that is written as text? A Full scan asks this
    about every file whose name does not say that it can be harmful."""
    if head[:2] in (b'\xff\xfe', b'\xfe\xff'):
        head = head[:len(head) // 2 * 2].decode('utf-16', 'replace').encode('latin-1', 'replace')
    elif head[1:2] == b'\0':
        head = head[::2]
    if b'\0' in head or sum(_data(head[i:i + 128]) for i in range(0, len(head), STEP)) < 3:
        return False
    text = head.decode('latin-1')
    return framed(text) or bool(files([text]))


def like_data(text):
    """The parts of a text that can be a file written as letters or numbers. A large log or list has none, and that is known
    after a look at every few hundredth letter: reading all of it as closely as a script takes a tenth of a second for each MB."""
    if len(text) <= SMALL:
        return [text]
    b, out, first, last, hits = text[:TEXT].encode('latin-1', 'replace'), [], None, 0, 0
    for i in range(0, len(b) + 3 * STEP, STEP):
        s = b[i:i + 128]
        if _data(s):
            first, last, hits = i if first is None else first, i, hits + 1 if first is not None else 1
        elif first is not None and i - last > STEP:
            if hits >= 3 and hits * STEP >= (last - first + STEP) * 0.8:          # (lines with a date are like numbers now and then)
                out.append(text[max(0, first - 2 * STEP):last + 3 * STEP])
            first = None
    return out


def framed(text):
    """Does the text say it is a certificate or a key, and hold a program, an archive or something packed?"""
    return any(kind_of(b, False) or b.startswith(_PACKED[:3]) for b in (base64.b64decode(m[1]) for m in itertools.islice(_FRAME.finditer(text), 500)))


def _zones(text):
    """[(start, end)] of the stretches of 400 letters and more in which _LIST or _PAIRS can find something. Speed: only every 200th letter is looked at."""
    out, at = [], 0
    while at <= len(text) - _BLOCK:
        if not (m := _IN_A_ROW.match(text, at)):
            at += _BLOCK
            continue
        start = max(at - _BLOCK, 0, out[-1][1] if out else 0)
        for x in _OTHER.finditer(text, start, at):
            start = x.end()
        out.append((start, m.end()))
        at = (m.end() // _BLOCK + 1) * _BLOCK
    return out


def files(texts, until=None):
    """[(how it was hidden, kind, bytes)] of the files that these texts carry."""
    out, seen, room = [], set(), ROOM

    def found(f):
        nonlocal room
        if f and hash(f[2]) not in seen and len(f[2]) <= room:
            seen.add(hash(f[2]))
            room -= len(f[2])
            out.append(f)
    for text in dict.fromkeys(texts):
        text = text[:TEXT]
        if '\\' in text:                                                # "...\\n..." and "\\/" inside a string
            text = text.replace('\\/', '/').replace('\\r', '  ').replace('\\n', '  ')
        for t, how in ((text, ''), (_swapped(text), 'with letters swapped, ')):
            for s in _runs(t):
                if len(out) >= MOST or until and time.time() > until:
                    return out
                if len(s) >= 300:
                    f = _from_letters(s, how)
                    found(f or _from_letters(s[::-1].lstrip('='), how + 'backwards, '))
        for b in _dumps(text):
            found(b and _file(b, 'a hex dump'))
        zones = _zones(text)
        for rx, hexed in ((_LIST, False), (_PAIRS, True)):
            for m in itertools.islice((m for zone in zones for m in rx.finditer(text, *zone) if m.end() - m.start() >= 400), 200):
                if len(out) >= MOST or until and time.time() > until:
                    return out
                b = _pairs(m[0]) if hexed else _numbers(m[0])
                if b:
                    found(_file(b, 'hex' if hexed else 'numbers') or _file(b[::-1], 'backwards, ' + ('hex' if hexed else 'numbers')))
    return out


def encrypted(text, ext):
    """The same for files that the script carries encrypted, with the key in the script (locked.py)."""
    how = 'encrypted, with its key beside it'
    if not locked.may(text):
        return []
    found = U.opened(text, ext)[1]
    U._LARGE.clear()
    return [f for f in (_file(b, how) for b in found) if f]


def _numbers(s):
    def values(part):
        return [int(x[2:], 16) if x[:2].lower() in ('0x', '&h') else int(x) for x in _VALUES.findall(part.replace('-', ' ') if '-' in part and not re.search(r'[,;]\s*-', part) else part)]
    if any(not -512 <= x <= 1023 for x in values(s[:1200])[:-1]):      # (with a number added a byte is more than 255)
        return b''
    nums = values(s)
    return bytes(x & 255 for x in nums) if all(-512 <= x <= 1023 for x in nums) else b''


def _pairs(s):
    try:
        return bytes.fromhex(re.sub(r'\\x|0x|[^0-9a-fA-F]', '', s, flags=re.I))
    except ValueError:
        return b''
