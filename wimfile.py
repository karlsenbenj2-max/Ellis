# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Riza Karlsen
"""Lists and reads the files inside a Windows image (.wim) straight from its bytes. Nothing is mounted, unpacked to the
disk or run.

An image holds every file once, named by its SHA-1, and a tree of folders that says which name belongs to which SHA-1.
Files can be stored as they are, which is what 7-Zip makes, or packed with XPRESS, which is what Windows makes unless told
otherwise, or with LZMS, the smallest form; Windows can unpack both for us. LZX is unpacked by lzx.py. In the newest images
(.esd, "solid") many files are packed together as one. Where a file cannot be unpacked, as XPRESS and LZMS on Linux, it is
listed by name and reading it raises an error, so that the caller says that it was not checked. The SHA-1 is compared too,
so a file that was unpacked wrongly never passes as read. Every loop has a limit, because the images are expected to be
hostile.
"""
import bisect
import ctypes
import hashlib
import struct
import sys

MB = 1024 * 1024
MARK = b'MSWIM\0\0\0'
HEAD = 208
XPRESS, LZX, LZMS = 0x20000, 0x40000, 0x80000       # in the header: how the packed parts are packed
KINDS = (0, XPRESS, LZX, LZMS)          # the same in front of files that are packed together
TOGETHER = 0xE00                        # the version of images in which files are packed together
WHOLE = 1 << 32                         # in their table: this line is the pack itself, not a file in it
MAX_PIECES = 200000                     # of one pack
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


_cabinet = None


def unpack_lzms(b, size):
    """Windows' own function for one packed piece (cabinet.dll, since Windows 8)."""
    global _cabinet
    if sys.platform != 'win32':
        raise Unread('packed')
    if _cabinet is None:
        try:
            c = ctypes.WinDLL('cabinet')
            many = ctypes.c_size_t
            c.CreateDecompressor.argtypes = (ctypes.c_ulong, ctypes.c_void_p, ctypes.POINTER(ctypes.c_void_p))
            c.Decompress.argtypes = (ctypes.c_void_p, ctypes.c_void_p, many, ctypes.c_void_p, many, ctypes.POINTER(many))
            c.CloseDecompressor.argtypes = (ctypes.c_void_p,)
        except (OSError, AttributeError):
            raise Unread('packed') from None
        _cabinet = c
    h, done = ctypes.c_void_p(), ctypes.c_size_t()
    if not _cabinet.CreateDecompressor(5 | 1 << 29, None, ctypes.byref(h)):         # LZMS, without a header of its own
        raise Unread('packed')
    try:
        out = ctypes.create_string_buffer(size)
        if not _cabinet.Decompress(h, b, len(b), out, size, ctypes.byref(done)) or done.value != size:
            raise Unread('damaged')
        return out.raw
    finally:
        _cabinet.CloseDecompressor(h)


def unpack_lzx(b, size, window):
    import lzx
    try:
        return lzx.unpack(b, size, window)
    except (ValueError, IndexError, struct.error):
        raise Unread('damaged') from None


def unpack(b, size, kind, chunk):
    if len(b) == size:
        return b
    return unpack_lzms(b, size) if kind == LZMS else unpack_lzx(b, size, chunk.bit_length() - 1) if kind == LZX else unpack_xpress(b, size)


def _fits(kind, chunk):
    low, high = {XPRESS: (1 << 12, 1 << 26), LZX: (1 << 15, 1 << 21), LZMS: (1 << 15, 1 << 26)}.get(kind, (1 << 12, 1 << 26))
    return not chunk & chunk - 1 and low <= chunk <= high


class Together:
    """Files packed together as one, piece by piece. The piece unpacked last is kept, because the next file is mostly in
    it as well and one piece can be 64 MB."""
    def __init__(self, im, res):
        size, _, at, _ = res
        if at + size > len(im.data) or size < 16:
            raise Unread('not in this file')
        self.im = im
        self.full, self.chunk, kind = struct.unpack_from('<QII', im.data, at)
        if kind > 3 or not _fits(KINDS[kind], self.chunk):
            raise Unread('packed')
        self.kind, n = KINDS[kind], -(-self.full // self.chunk)
        if n > MAX_PIECES or 16 + 4 * n > size:
            raise Unread('damaged')
        self.ends, e = [], 0
        for x in struct.unpack_from(f'<{n}I', im.data, at + 16):
            e += x
            self.ends.append(e)
        self.at, self.room = at + 16 + 4 * n, size - 16 - 4 * n

    def piece(self, k):
        if self.im.stop():
            raise Unread('no time left')
        if self.im.last[0] is self and self.im.last[1] == k:
            return self.im.last[2]
        a, e = self.ends[k - 1] if k else 0, self.ends[k]
        left = min(self.chunk, self.full - k * self.chunk)
        if not a < e <= self.room or e - a > left or not self.kind and e - a != left:
            raise Unread('damaged')
        self.im.last = (None, 0, b'')                   # first let go of the old one
        out = unpack(bytes(self.im.data[self.at + a:self.at + e]), left, self.kind, self.chunk)
        self.im.last = (self, k, out)
        return out

    def read(self, at, want):
        out = []
        while want > 0:
            k, skip = divmod(at, self.chunk)
            out.append(self.piece(k)[skip:skip + want])
            at, want = at + len(out[-1]), want - len(out[-1])
        return b''.join(out)


class Image:
    def __init__(self, data, stop=lambda: False):
        self.data, self.stop = data, stop
        if bytes(data[:8]) != MARK or len(data) < HEAD:
            raise ValueError('no Windows image')
        self.flags, self.chunk, _, self.part, self.parts, self.images = struct.unpack_from('<II16sHHI', data, 16)
        self.version = struct.unpack_from('<I', data, 12)[0]
        self.table = _resource(data, 48)
        self.last = (None, 0, b'')

    def read(self, res, limit=None, sha1=None):
        """The contents of one part, or its first `limit` bytes. sha1: what the whole must have."""
        size, flags, at, full = res
        want = full if limit is None else min(full, limit)
        if isinstance(flags, Together):
            out = flags.read(at, want)
        elif flags & SPANNED or at + size > len(self.data):
            raise Unread('not in this file')
        elif not flags & PACKED:
            if size != full:
                raise Unread('damaged')
            out = bytes(self.data[at:at + want])
        else:
            kind = next((k for k in (LZX, LZMS, XPRESS) if self.flags & k), 0)
            if not kind or not _fits(kind, self.chunk):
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
                if not k & 31 and self.stop():
                    raise Unread('no time left')
                a = ends[k - 1] if k else 0
                e = ends[k] if k < n - 1 else size - head
                left = min(self.chunk, full - k * self.chunk)
                if not a < e <= size - head or e - a > left:
                    raise Unread('damaged')
                out.append(unpack(bytes(self.data[at + head + a:at + head + e]), left, kind, self.chunk))
                got += left
            out = b''.join(out)[:want]
        if sha1 and want == full and hashlib.sha1(out, usedforsecurity=False).digest() != sha1:
            raise Unread('damaged')
        return out


def _together(im, lines):
    """What a run of lines in the table about files that are packed together says: [(res, SHA-1, flags, place)]. Their places
    count through all packs of the run as if they were one."""
    packs, starts, n = [], [], 0
    for res, _ in lines:
        if res[3] == WHOLE:
            try:
                p = Together(im, res)
            except (Unread, struct.error):              # (where the next one starts is not known then either)
                break
            packs.append(p)
            starts.append(n)
            n += p.full
    out = []
    for (size, flags, at, full), sha1 in lines:
        if full != WHOLE:
            k = bisect.bisect_right(starts, at) - 1
            ok = k >= 0 and at - starts[k] + size <= packs[k].full
            out.append(((size, packs[k], at - starts[k], size) if ok else (size, SPANNED, 0, size), sha1, flags, at))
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
            steps += streams                            # (many entries can lead to the same long row of them)
            if steps > MAX_PARTS or streams > 255 and stop():
                return False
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
                if below and len(where) < 32000:        # (no path in Windows is longer)
                    todo.append((below, name + '/' if name else where))
                elif below:
                    whole = False
            elif not attr & 0x400 and sha1 != NOTHING:
                out.append((name, sha1, bool(attr & 2)))
    return whole


def files_in(data, stop=lambda: False):
    """([(name, size, hidden, read)], [what was not checked]). read(limit) gives a file's bytes or raises an error."""
    im, notes, parts, trees = Image(data, stop), [], {}, []
    if im.parts > 1:
        notes.append(f'this is part {im.part} of {im.parts} of a Windows image, so not everything in it could be checked')
    try:
        table = im.read(im.table, MAX_PARTS * 50)
    except (Unread, struct.error):
        return [], notes + ['the list of files in this Windows image could not be read, so its contents were not checked']
    if im.table[3] > len(table):
        notes.append('this Windows image holds more files than Ellis reads')
    lines = [(_resource(table, i), table[i + 30:i + 50]) for i in range(0, len(table) - 49, 50)]
    i, order = 0, {}
    while i < len(lines):
        run = i
        while im.version == TOGETHER and run < len(lines) and lines[run][0][1] & SOLID:
            run += 1
        for res, sha1, flags, at in _together(im, lines[i:run]) if run > i else [(*lines[i], lines[i][0][1], 0)]:
            if flags & METADATA:
                trees.append((res, sha1))
            else:
                parts[sha1] = res
                if run > i:
                    order[sha1] = i, at
        i = max(run, i + 1)
    names, unread, cut = [], 0, False
    trees = list(dict.fromkeys(trees))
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
        out.append((name, res[3] if res else 0, hidden, read, sha1))
    if order:                                           # in the order in which they are packed, so that each piece is unpacked once
        out.sort(key=lambda e: order.get(e[4], (-1, 0)))
    return [e[:4] for e in out], notes
