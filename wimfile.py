# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Riza Karlsen
"""Lists and reads the files inside a Windows image (.wim) straight from its bytes. Nothing is mounted, unpacked to the
disk or run.

An image holds every file once, named by its SHA-1, and a tree of folders that says which name belongs to which SHA-1.
Files can be stored as they are, which is what 7-Zip makes, or packed with XPRESS, which is what Windows makes unless told
otherwise and what Windows can unpack for us, or with LZX, which lzx.py unpacks. The last way of packing (LZMS) is not read:
such files are listed by name, and reading one raises an error, so that the caller says that it was not checked. The SHA-1 is
compared too, so a file that was unpacked wrongly never passes as read. Every loop has a limit, because the images are expected to
be hostile.
"""
import ctypes
import hashlib
import struct
import sys

MB = 1024 * 1024
MARK = b'MSWIM\0\0\0'
HEAD = 208
XPRESS, LZX = 0x20000, 0x40000          # in the header: how the packed parts are packed
METADATA, PACKED, SPANNED, SOLID = 2, 4, 8, 16
MAX_PARTS = 200000                      # files listed in the table
MAX_FILES = 5000                        # names listed per image, as for the other disk images
MAX_TREE = 64 * MB                      # of one tree of folders
NOTHING = bytes(20)


class Unread(Exception):
    pass


def _resource(b, i):
    """(size in the image, flags, place, size unpacked) of the 24 bytes that describe a part."""
    size, at, full = struct.unpack_from('<QQQ', b, i)
    return size & (1 << 56) - 1, size >> 56, at, full


_xpress = None


def unpack_xpress(b, size):
    """Windows' own function for one packed piece."""
    global _xpress
    if sys.platform != 'win32':
        raise Unread('packed')
    if _xpress is None:
        nt = ctypes.WinDLL('ntdll')
        a, c = ctypes.c_ulong(), ctypes.c_ulong()
        if nt.RtlGetCompressionWorkSpaceSize(ctypes.c_ushort(4), ctypes.byref(a), ctypes.byref(c)):
            raise Unread('packed')
        nt.RtlDecompressBufferEx.argtypes = (ctypes.c_ushort, ctypes.c_void_p, ctypes.c_ulong, ctypes.c_void_p, ctypes.c_ulong,
                                             ctypes.POINTER(ctypes.c_ulong), ctypes.c_void_p)
        nt.RtlDecompressBufferEx.restype = ctypes.c_ulong
        _xpress = nt.RtlDecompressBufferEx, max(a.value, c.value, 1)
    call, room = _xpress
    out, done = ctypes.create_string_buffer(size), ctypes.c_ulong()
    if call(4, out, size, bytes(b), len(b), ctypes.byref(done), ctypes.create_string_buffer(room)) or done.value != size:
        raise Unread('damaged')
    return out.raw


def unpack_lzx(b, size, window):
    import lzx
    try:
        return lzx.unpack(b, size, window)
    except (ValueError, IndexError, struct.error):
        raise Unread('damaged') from None


class Image:
    def __init__(self, data):
        self.data = data
        if bytes(data[:8]) != MARK or len(data) < HEAD:
            raise ValueError('no Windows image')
        self.flags, self.chunk, _, self.part, self.parts, self.images = struct.unpack_from('<II16sHHI', data, 16)
        self.table = _resource(data, 48)

    def read(self, res, limit=None, sha1=None):
        """The contents of one part, or its first `limit` bytes. sha1: what the whole must have."""
        size, flags, at, full = res
        want = full if limit is None else min(full, limit)
        if flags & (SPANNED | SOLID) or at + size > len(self.data):
            raise Unread('not in this file')
        if not flags & PACKED:
            if size != full:
                raise Unread('damaged')
            out = bytes(self.data[at:at + want])
        else:
            lzx = self.flags & LZX
            if not self.flags & (XPRESS | LZX) or self.chunk & self.chunk - 1 or not (1 << 15 <= self.chunk <= 1 << 21 if lzx else 4096 <= self.chunk <= 1 << 26):
                raise Unread('packed')
            n = -(-full // self.chunk)
            wide = 8 if full > 0xFFFFFFFF else 4
            head = wide * (n - 1)
            if n < 1 or head > size:
                raise Unread('damaged')
            todo = -(-want // self.chunk)
            ends = struct.unpack_from(f'<{min(todo, n - 1)}{"Q" if wide == 8 else "I"}', self.data, at)
            out, got = [], 0
            for k in range(todo):
                a = ends[k - 1] if k else 0
                e = ends[k] if k < n - 1 else size - head
                left = min(self.chunk, full - k * self.chunk)
                if not a < e <= size - head or e - a > left:
                    raise Unread('damaged')
                piece = bytes(self.data[at + head + a:at + head + e])
                out.append(piece if len(piece) == left else unpack_lzx(piece, left, self.chunk.bit_length() - 1) if lzx else unpack_xpress(piece, left))
                got += left
            out = b''.join(out)[:want]
        if sha1 and want == full and hashlib.sha1(out, usedforsecurity=False).digest() != sha1:
            raise Unread('damaged')
        return out


def _tree(b, stop, out):
    """Adds (name, SHA-1, hidden) of the files in one tree of folders. False when it is damaged or too large."""
    first = struct.unpack_from('<I', b)[0]
    todo, seen, steps, whole = [(max((first + 7) & ~7, 8), '')], set(), 0, True
    while todo:
        at, where = todo.pop()
        if at in seen:
            continue
        seen.add(at)
        while at + 8 <= len(b):
            size = struct.unpack_from('<Q', b, at)[0]
            if size <= 8:
                break
            steps += 1
            if steps > MAX_PARTS or len(out) >= MAX_FILES or steps % 256 == 0 and stop():
                return False
            if size < 102 or at + size > len(b):
                whole = False
                break
            attr, _, below = struct.unpack_from('<IiQ', b, at + 8)
            streams, _, n = struct.unpack_from('<HHH', b, at + 96)
            sha1 = b[at + 64:at + 84]
            name = where + b[at + 102:min(at + 102 + n, at + size)].decode('utf-16-le', 'replace')
            at += size + 7 & ~7
            for _ in range(streams):                    # more contents of the same file, the main one among them perhaps
                if at + 38 > len(b):
                    whole = False
                    break
                size, _, other, k = struct.unpack_from('<QQ20sH', b, at)
                if size < 38 or at + size > len(b):
                    whole = False
                    break
                title = b[at + 38:at + 38 + k].decode('utf-16-le', 'replace')
                if not title:
                    sha1 = other if sha1 == NOTHING else sha1
                elif other != NOTHING:
                    out.append((f'{name}:{title}', other, False))
                at += size + 7 & ~7
            if attr & 0x10:
                if below and len(where) < 2000:
                    todo.append((below, name + '/' if name else where))
            elif not attr & 0x400 and sha1 != NOTHING:
                out.append((name, sha1, bool(attr & 2)))
    return whole


def files_in(data, stop=lambda: False):
    """([(name, size, hidden, read)], [what was not checked]). read(limit) gives a file's bytes or raises an error."""
    im, notes, parts, trees = Image(data), [], {}, []
    if im.parts > 1:
        notes.append(f'this is part {im.part} of {im.parts} of a Windows image, so not everything in it could be checked')
    try:
        table = im.read(im.table, MAX_PARTS * 50)
    except (Unread, struct.error):
        return [], notes + ['the list of files in this Windows image could not be read, so its contents were not checked']
    if im.table[3] > len(table):
        notes.append('this Windows image holds more files than Ellis reads')
    for i in range(0, len(table) - 49, 50):
        res, sha1 = _resource(table, i), table[i + 30:i + 50]
        if res[1] & METADATA:
            trees.append((res, sha1))
        else:
            parts[sha1] = res
    names, unread, cut = [], 0, False
    for res, sha1 in trees[:50]:
        try:
            if res[3] > MAX_TREE:
                raise Unread('too large')
            cut |= not _tree(im.read(res, sha1=sha1), stop, names)
        except (Unread, struct.error):
            unread += 1
    if unread or not trees:
        notes.append('the folders of this Windows image are packed in a way that Ellis cannot read, so its contents were not checked')
    if cut or len(trees) > 50:
        notes.append('not every file in this Windows image was listed (too many, damaged, or no time left)')
    if trees and not names and parts and not unread:
        notes.append('this Windows image holds files that its folders do not name, so they were not checked')
    out, known = [], set()
    for name, sha1, hidden in names:
        if (name, sha1) in known:                       # the same file in the next image of the same .wim
            continue
        known.add((name, sha1))
        res = parts.get(sha1)

        def read(limit, res=res, sha1=sha1):
            if not res:
                raise Unread('not in this file')
            return im.read(res, limit, sha1)
        out.append((name, res[3] if res else 0, hidden, read))
    return out, notes
