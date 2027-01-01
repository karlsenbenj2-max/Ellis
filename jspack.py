# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Riza Karlsen
"""Finds the JavaScript in programs that bring their own engine for it: Bun, Node.js ("single executable"), pkg and nexe.

Such a program is the ordinary engine, often 40 to 100 MB of it, with the author's own code behind it or in one of its parts. Only places are
looked up here; nothing is run."""
import json
import re
import struct

SMALL = 15 * 1024 * 1024                # no engine is smaller
MOST_FILES, MOST_CODE = 20000, 96 * 1024 * 1024
UNREAD = '.jsc'                         # the end of a name that stands for code which only the engine can read
_BUN = b'\n---- Bun! ----\n'
_NEXE = b'<nexe~~sentinel>'
_SEA = struct.pack('<I', 0x143DA20)
_PKG = re.compile(rb'(PAYLOAD|PRELUDE)_(POSITION|SIZE) = \'(\d{1,12}) {0,40}\'')
_PKG_FILE = re.compile(r'"((?:[A-Za-z]:|/)[^"\r\n]{1,1000})":\{((?:"\d":\[\d{1,12},\d{1,12}\],?){1,6})\}')
_PKG_PART = re.compile(r'"([01])":\[(\d{1,12}),(\d{1,12})\]')
_JS = re.compile(r'\.(?:[cm]?js|jsx|[cm]?ts|tsx|json)$', re.I)


def _bun(data):
    at = data.rfind(_BUN)
    for _ in range(20_000):                                # (the engine itself holds these words as well, and anybody can write them behind it)
        if at < 64:
            return []
        for head in (32, 24, 40, 48):
            count, mods, size = struct.unpack_from('<QII', data, at - head)
            start = at - head - count
            if not 32 <= count <= at - head or not size or mods + size > count:
                continue
            for step in (36, 52, 32, 40, 48, 56, 60, 64):
                if size % step or size // step > MOST_FILES:
                    continue
                out = []
                for k in range(size // step):
                    n_at, n_len, c_at, c_len = struct.unpack_from('<4I', data, start + mods + k * step)
                    name = bytes(data[start + n_at:start + n_at + min(n_len, 1000)])
                    if not 0 < n_len < 1000 or n_at + n_len > count or c_at + c_len > count or any(x < 32 for x in name) or not re.search(rb'bunfs|~BUN', name):
                        break
                    b_at, b_len = struct.unpack_from('<2I', data, start + mods + k * step + 24)
                    if not c_len and step >= 36 and b_at + b_len <= count:        # only made ready for the engine; its texts are still in it
                        c_at, c_len = b_at, b_len
                    out.append((name.decode('utf-8', 'replace'), start + c_at, c_len))
                else:
                    # A file with nothing in it, and much before the first one that the list does not name: code that only the engine can read
                    first = min((x[1] for x in out if x[2]), default=at)
                    if first - start > 1024 * 1024:
                        out += [(name + UNREAD, start, 1) for name, _, size in out if not size][:1]
                    return out
        at = data.rfind(_BUN, 0, at)
    return []


def _nexe(data):
    at = data.rfind(_NEXE, max(0, len(data) - 1024 * 1024))
    if at < 0 or at + 32 > len(data):
        return []
    code, rest = struct.unpack_from('<2d', data, at + 16)
    if not (1 <= code <= at and 0 <= rest <= at - code):   # (also when one of them is no number at all)
        return []
    return [('main.js', at - int(rest) - int(code), int(code)), ('bundle.js', at - int(rest), int(rest))]


def _sea(data, lo, hi):
    at = data.find(_SEA, lo, hi)
    while 0 <= at < hi - 24:
        for skip in (8, 9, 12):                            # (newer versions have more fields before the name)
            n = struct.unpack_from('<Q', data, at + skip)[0]
            p = at + skip + 8 + n
            if 0 < n < 4096 and p + 8 <= hi and all(x >= 32 for x in bytes(data[at + skip + 8:p])):
                size = struct.unpack_from('<Q', data, p)[0]
                if 0 < size <= hi - p - 8:
                    return [(bytes(data[at + skip + 8:p]).decode('utf-8', 'replace'), p + 8, size)]
        at = data.find(_SEA, at + 4, hi)
    return []


def _pkg(data):
    at = data.find(b"PAYLOAD_POSITION = '")
    if at < 0:
        return []
    got = {(a + b'_' + b).decode(): int(c) for a, b, c in _PKG.findall(bytes(data[max(0, at - 200):at + 600]))}
    start, size, pre, n = (got.get(x, 0) for x in ('PAYLOAD_POSITION', 'PAYLOAD_SIZE', 'PRELUDE_POSITION', 'PRELUDE_SIZE'))
    if not start or not size or start + size > len(data):
        return []
    out = []
    if pre and n and pre + n <= len(data):
        for name, parts in _PKG_FILE.findall(bytes(data[pre:pre + min(n, 32 * 1024 * 1024)]).decode('utf-8', 'replace')):
            for kind, a, b in _PKG_PART.findall(parts):    # 0: made ready for the engine (its texts are still in it), 1: as written
                if int(a) + int(b) <= size and len(out) < MOST_FILES:
                    try:
                        name = json.loads('"' + name + '"')
                    except ValueError:
                        pass
                    out.append((name, start + int(a), int(b)))
    return out or [('payload.js', start, size)]


def files(data, resources=(0, 0)):
    """(what it was made with, [(name, place, size)] of the author's own code), or ('', [])."""
    if len(data) < SMALL:
        return '', []
    for maker, look in (('nexe', _nexe), ('Node.js', lambda d: _sea(d, *resources)), ('Bun', _bun), ('pkg', _pkg)):
        try:
            got = look(data)
        except (struct.error, ValueError, OverflowError):
            continue
        if got:
            return maker, sorted((x for x in got if x[2] > 0), key=lambda x: ('node_modules' in x[0], not _JS.search(x[0]), x[2]))
    return '', []


def readable(raw):
    """Is this code or text, or made ready from it, and not a program, a picture or packed data?"""
    return raw[:2] not in (b'MZ', b'PK', b'\x1f\x8b', b'\x89P', b'\xff\xd8') and raw[:4] not in (b'\0asm', b'wOFF', b'wOF2', b'\x28\xb5\x2f\xfd')
