# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Riza Karlsen
"""Files inside a zip that the zip's own list of files does not mention.

A zip ends with a list of its files, and most programs show what that list says. But every file also has a header of its own
right in front of its data, and the list can be made to say less than what is there: Windows' Explorer goes by the number of
files, Python by the size of the list, some programs do not read the list at all, and of two zips joined together one
program opens the first and another the second. unlisted() finds such files by their own headers, in the parts of the zip that
no listed file covers, and rebuild() makes an ordinary zip of them in memory, so that they can be checked like any other."""
import struct
import zlib

MB = 1024 * 1024
LOCAL, CENTRAL = b'PK\x03\x04', b'PK\x01\x02'
METHODS = {0, 1, 6, 8, 9, 12, 14, 20, 93, 95, 96, 97, 98, 99}
READ_MAX, COUNT_MAX, INFLATE_MAX = 64 * MB, 2000, 128 * MB


def gaps(spans, end):
    """The parts of 0..end that no span covers and that are long enough for a file with its header."""
    out, at = [], 0
    for a, b in sorted(spans):
        if min(a, end) - at > 30:
            out.append((at, min(a, end)))
        at = max(at, b)
    if end - at > 30:
        out.append((at, end))
    return out


def _header(b, i):
    """(flags, method, crc, packed size, size, name, where the data starts) of the file header at b[i], or None."""
    if i + 30 > len(b):
        return None
    need, flags, method, _, crc, packed, size, nl, el = struct.unpack_from('<HHHIIIIHH', b, i + 4)
    name = b[i + 30:i + 30 + nl]
    if need & 0xFF > 63 or method not in METHODS or not 0 < nl <= 1024 or len(name) < nl or min(name) < 32:
        return None
    return flags, method, crc, packed, size, name, i + 30 + nl + el


def _inflated(b, at, budget):
    """(where the packed data ends, size, crc) of data whose header does not say how long it is, or None. budget: [how much may
    still be unpacked for this purpose], also counted down when the attempt fails."""
    d, size, crc, piece = zlib.decompressobj(-15), 0, 0, b[at:at + 64 * 1024]
    at += len(piece)
    try:
        while not d.eof:
            out = d.decompress(piece, MB)
            size, crc = size + len(out), zlib.crc32(out, crc)
            budget[0] -= len(out) + 1000
            piece = d.unconsumed_tail
            if not piece and not d.eof:
                piece = b[at:at + 64 * 1024]
                at += len(piece)
                if not piece and not out:
                    return None
            if budget[0] <= 0:
                return None
    except zlib.error:
        return None
    return at - len(d.unused_data), size, crc


def unlisted(src, spans, end):
    """([(flags, method, crc, size, name, packed data)], were all looked at?) for the files in src (an open file) before end
    that lie in none of the spans [(start, end)] of the listed ones."""
    out, whole, left, budget = [], True, READ_MAX, [INFLATE_MAX]
    for lo, hi in gaps(spans, end):
        if left <= 0 or len(out) >= COUNT_MAX:
            return out, False
        src.seek(lo)
        b = src.read(min(hi - lo, left))
        left -= len(b)
        whole = whole and len(b) == hi - lo
        i = b.find(LOCAL)
        while i >= 0:
            h = _header(b, i)
            if not h:
                i = b.find(LOCAL, i + 1)
                continue
            if len(out) >= COUNT_MAX:
                return out, False
            flags, method, crc, packed, size, name, at = h
            stop = at + packed
            if flags & 8 and not packed or packed == 0xFFFFFFFF:            # the length stands behind the data
                found = _inflated(b, at, budget) if method == 8 and budget[0] > 0 else None
                if found:
                    stop, size, crc = found
                else:
                    stop = len(b)
                    for mark in (LOCAL, CENTRAL, b'PK\x07\x08'):          # each only as far as the one before was found
                        x = b.find(mark, at, stop)
                        stop = x if x >= 0 else stop
                    size = stop - at if method == 0 else size
                    crc = zlib.crc32(b[at:stop]) if method == 0 else crc
            out.append((flags & ~8, method, crc, size, name, b[at:stop]))
            i = b.find(LOCAL, max(stop, i + 30))
    return out, whole


def broken_off(src, end):
    """Does this zip without a readable list end in the middle of a file or of its list, as a download does that broke off? Then the list, which
    stands at the end, is missing for that reason. One that ends where a file ends was made without a list."""
    src.seek(0)
    at, left = max(src.read(MB).find(LOCAL), 0), INFLATE_MAX         # (something may stand before the first file)
    for _ in range(100_000):
        src.seek(at)
        b = src.read(30 + 1024)
        if len(b) < 30:
            return 0 < len(b) and (LOCAL.startswith(b[:4]) or CENTRAL.startswith(b[:4]))
        if b[:4] == CENTRAL:                                    # (only the end of the list is missing)
            return not _has_end(src, at, end)
        h = _header(b, 0) if b[:4] == LOCAL else None
        if not h:
            return b[:4] == LOCAL and len(b) < 30 + struct.unpack_from('<H', b, 26)[0]
        flags, method, _, packed, _, _, start = h
        at += start
        if flags & 8 and not packed or packed == 0xFFFFFFFF:    # the length stands behind the data
            if method == 0:                                     # (then only the note behind the data tells where that ends)
                stop = _stored_end(src, at)
                if not stop:
                    return True
                at = stop
                continue
            if method != 8:
                return False
            src.seek(at)
            d = zlib.decompressobj(-15)
            try:
                while not d.eof:
                    piece = d.unconsumed_tail or src.read(64 * 1024)
                    if not piece:
                        return True
                    left -= len(d.decompress(piece, MB)) + 1000
                    if left <= 0:
                        return False
            except zlib.error:
                return False
            at = src.tell() - len(d.unused_data)
            src.seek(at)
            b = src.read(28)
            nexts = [x for x in (b.find(LOCAL), b.find(CENTRAL)) if x >= 0]
            if not nexts:                                       # (that length alone takes 12 to 24 bytes)
                return len(b) < 28 and len(b) not in (12, 16, 20, 24)
            at += min(nexts)
        else:
            at += packed
            if at > end:
                return True
    return False


def mended(files):
    """The same files, the last one with only as much of it as is there: it can be read then like any other."""
    flags, method, crc, size, name, data = files[-1]
    if flags & 1 or method not in (0, 8):
        return files
    if method == 8:
        d = zlib.decompressobj(-15)
        try:
            part = d.decompress(data, READ_MAX)
        except zlib.error:
            return files
        if d.eof or d.unconsumed_tail:
            return files
        data = part
    elif len(data) >= size:
        return files
    return files[:-1] + [(flags, 0, zlib.crc32(data), len(data), name, data)]


def _stored_end(src, at):
    """Where the next file begins after one that is not packed and whose length stands behind it, or 0."""
    src.seek(at)
    b = src.read(READ_MAX)
    i = b.find(b'PK\x07\x08')
    while i >= 0:
        for form, n in (('<Q', 24), ('<I', 16)):                # (the long form first: its start looks like the short one)
            if i + n <= len(b) and struct.unpack_from(form, b, i + 8)[0] == i:
                return at + i + n
        i = b.find(b'PK\x07\x08', i + 4)
    return 0


def _has_end(src, at, end):
    src.seek(max(at, end - 66_000))
    tail = src.read(66_000)
    return 0 <= tail.rfind(b'PK\x05\x06') <= len(tail) - 22     # (22: the whole of it)


def rebuild(files):
    """An ordinary zip of the files that unlisted() found."""
    body, listed = bytearray(), bytearray()
    for flags, method, crc, size, name, data in files:
        head = struct.pack('<HHHIIIIH', 20, flags, method, 0x210000, crc, len(data), size, len(name))
        listed += CENTRAL + struct.pack('<H', 20) + head + struct.pack('<HHHHII', 0, 0, 0, 0, 0, len(body)) + name
        body += LOCAL + head + struct.pack('<H', 0) + name + data
    n = min(len(files), 0xFFFF)
    return bytes(body + listed + b'PK\x05\x06' + struct.pack('<HHHHIIH', 0, 0, n, n, len(listed), len(body), 0))
