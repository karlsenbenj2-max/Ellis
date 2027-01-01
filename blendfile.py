# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Riza Karlsen
"""The Python scripts inside a Blender scene (.blend). Blender can run them by itself when the scene is opened, and scenes from
exchange sites have brought password stealers that way. Most scripts in scenes are ordinary ones that show the controls of a
character, so finding one means nothing: the engine rates what it does.

A scene is a row of blocks, each with a mark of four letters and its length. A script is a block "TX" and behind it, in blocks
marked "DATA", first the records of its lines and then the lines themselves. Nothing is opened with Blender, nothing is run.
"""
import re
import struct

MB = 1024 * 1024
BLOCKS_MAX, TEXT_MAX = 5_000_000, 32 * MB
_OLD = re.compile(rb'BLENDER([_-])([vV])\d{3}')
_NEW = re.compile(rb'BLENDER(\d\d)([_-])\d\d([vV])\d{4}')
# in the formula of a "driver", which is Python as well. One that brings in such a module is there to run something.
_BEFORE, _IMPORT = re.compile(rb'[\x20-\x7e]*\Z'), re.compile(rb'__import__[\x20-\x7e]{1,255}')
_OUTSIDE = re.compile(rb'__import__\s?\(\s?["\'](?:os|subprocess|ctypes|socket|urllib|builtins|importlib|base64|shutil)\b')


_NO_TEXT = re.compile(rb'[\0-\x08\x0e-\x1f]')


def is_scene(head):
    return bool(_OLD.match(head) or _NEW.match(head))


def scripts(data, stop=lambda: False):
    """([the text of a script as bytes], was all of it read?)"""
    head = bytes(data[:32])
    m = _OLD.match(head)
    if m:
        at, wide, order = 12, m[1] == b'-', '<' if m[2] == b'v' else '>'
        # mark, length, old address, kind of record, how many
        block, where = struct.Struct(order + ('4siQii' if wide else '4siIii')), (0, 1, 3)
    else:
        m = _NEW.match(head)
        if not m:
            return [], False
        at, order = int(m[1]), '<' if m[3] == b'v' else '>'
        block, where = struct.Struct(order + '4siQqq'), (0, 3, 1)       # mark, kind of record, old address, length, how many
    out, lines, inside, left, n = [], [], False, TEXT_MAX, len(data)
    whole = False
    for k in range(BLOCKS_MAX):
        if at + block.size > n or not k & 0xFFFF and k and stop():
            break
        x = block.unpack_from(data, at)
        mark, size, kind = (x[i] for i in where)
        at += block.size
        if size < 0:
            break
        if mark == b'ENDB':
            whole = True
            break
        if mark == b'DATA':
            if inside and size and left > 0:
                line = bytes(data[at:at + min(size, left)]).partition(b'\0')[0]
                # (The records of the lines have a kind. Blender does not mind a line that claims to have one too. A record begins
                # with addresses, which are no text.)
                if kind == 0 or len(line) >= 16 and not _NO_TEXT.search(line):
                    left -= len(line) + 1
                    lines.append(line)
        else:
            if lines:
                out.append(b'\n'.join(lines))
                lines = []
            inside = mark[:2] == b'TX' and mark[2:] == b'\0\0'
        at += size
    if lines:
        out.append(b'\n'.join(lines))
    if left <= 0:
        whole = False
    return out, whole


def formulas(data, stop=lambda: False):
    """Formulas that bring in a module which reaches outside Blender, from anywhere in the scene."""
    data, out, at, k = data if hasattr(data, 'find') else bytes(data), {}, 0, 0
    while (i := data.find(b'__import__', at)) >= 0:
        k += 1
        if not k & 0xFFF and stop():
            break
        m = _IMPORT.match(bytes(data[i:i + 265]))
        if m and _OUTSIDE.search(m[0]):
            out[(_BEFORE.search(bytes(data[max(at, i - 255):i]))[0] + m[0]).strip()] = 1
        at = i + (m.end() if m else 10)
    return list(out)
