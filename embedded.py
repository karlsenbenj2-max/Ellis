# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Riza Karlsen
"""Pictures and WebAssembly modules that scripts carry as base64 text. A long block of base64 is how a program is hidden in a
script, and also how every larger web tool carries its icons. Which of the two it is can be told: the parts of a real picture
say how long they are and unpack to exactly the size of the picture, with nothing left over, and its dots are not mere noise, as a
packed or encrypted program would be that somebody stored as dots."""
import base64
import re
import zlib

_BLOCK = re.compile(rb'(?<![A-Za-z0-9+/])(?:iVBORw0KGgo|AGFzbQEAAAA)[A-Za-z0-9+/]{1000,}+={0,2}')
_STARTS = ('ivborw0kggo', 'agfzbqeaaaa')                                # the same in lower case
_LOW_BLOCK = re.compile(r'(?<![a-z0-9+/])(?:ivborw0kggo|agfzbqeaaaa)[a-z0-9+/]{1000,}+={0,2}')
# A script that reads the single dots of a picture can keep anything in them
_READS_DOTS = re.compile(r'getpixel|lockbits|getimagedata|readpixels|image\.open\(|copypixels|pixelreader')
_MOST, _ALL = 16 << 20, 384 << 20                                       # bytes of an unpacked picture, and of all those in one script
_WINDOW = 4096
_NOTES = 16 << 10                                                       # bytes of remarks and colour tables in a picture or module


def noise(b, most):
    """True when some stretch of these bytes can hardly be made smaller. (Of 1,231 real pictures none came above 0.96, and those that
    scripts carry stayed below 0.4; what is packed or encrypted always has 1.0.)"""
    return any(len(zlib.compress(b[i:i + _WINDOW], 1)) > most * _WINDOW for i in range(0, len(b), _WINDOW))


def picture(b, left=None):
    """True for a PNG that is a picture from its first byte to its last. left: a list with the number of bytes that may still be
    unpacked. What goes beyond it is not called a picture."""
    n = len(b)
    if b[:8] != b'\x89PNG\r\n\x1a\n' or b[12:16] != b'IHDR' or n < 57:
        return False
    wide, high, depth, colour, weave = int.from_bytes(b[16:20], 'big'), int.from_bytes(b[20:24], 'big'), b[24], b[25], b[28]
    dots = {0: 1, 2: 3, 3: 1, 4: 2, 6: 4}.get(colour, 0) * depth
    if not dots or depth not in (1, 2, 4, 8, 16) or weave > 1:
        return False
    rows = ((0, 0, 8, 8), (4, 0, 8, 8), (0, 4, 4, 8), (2, 0, 4, 4), (0, 2, 2, 4), (1, 0, 2, 2), (0, 1, 1, 2)) if weave else ((0, 0, 1, 1),)
    want = 0
    for x, y, dx, dy in rows:
        w, h = max(wide - x + dx - 1, 0) // dx, max(high - y + dy - 1, 0) // dy
        want += h * (1 + (w * dots + 7) // 8) if w else 0
    if not 0 < want <= (_MOST if left is None else min(_MOST, left[0])):
        return False
    if left:
        left[0] -= want
    i, notes, got, unpack, left = 33, 0, 0, zlib.decompressobj(), b''
    try:
        while i + 12 <= n:
            size, kind = int.from_bytes(b[i:i + 4], 'big'), b[i + 4:i + 8]
            part = b[i + 8:i + 8 + size]
            i += 12 + size
            if kind == b'IDAT':
                while part:
                    out = unpack.decompress(part, 1 << 20)
                    got, part = got + len(out), unpack.unconsumed_tail
                    left += out
                    whole = len(left) // _WINDOW * _WINDOW
                    if got > want or unpack.unused_data or noise(left[:whole], 0.7):
                        return False
                    left = left[whole:]
            elif kind == b'IEND':
                return size == 0 and i == n and got == want and unpack.eof
            else:
                notes += size
                if notes > _NOTES:
                    return False
    except zlib.error:
        pass
    return False


def module(b):
    """True for a WebAssembly module whose parts follow each other up to its last byte. (It runs shut in, without a way to files
    or programs of its own.)"""
    if b[:8] != b'\0asm\1\0\0\0':
        return False
    i, notes, n = 8, 0, len(b)
    while i < n:
        kind, i, size, shift = b[i], i + 1, 0, 0
        while True:
            if i >= n or shift > 28:
                return False
            size |= (b[i] & 127) << shift
            shift += 7
            i += 1
            if not b[i - 1] & 128:
                break
        i += size
        notes += 0 if kind else size
        if kind > 13 or notes > _NOTES:
            return False
    return i == n and not noise(b, 0.9)


def without(t, data, modules=True):
    """The text of a script (lower case) without the pictures, and the modules, that it carries as base64. `data` is its file:
    upper and lower case mean different things in base64."""
    if not any(x in t for x in _STARTS) or _READS_DOTS.search(t):
        return t
    whole, left, seen = set(), [_ALL], set()
    for m in _BLOCK.finditer(bytes(data).replace(b'\0', b'')):
        if m[0] in seen:
            continue
        seen.add(m[0])
        x = m[0].rstrip(b'=')
        try:
            b = base64.b64decode(x + b'=' * (-len(x) % 4))
        except ValueError:
            continue
        if picture(b, left) or modules and module(b):
            whole.add(m[0].lower().decode('ascii'))
    return _LOW_BLOCK.sub(lambda m: '' if m[0] in whole else m[0], t) if whole else t
