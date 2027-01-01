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


def listed(src, end, names=None):
    """([(flags, method, crc, size, name, packed data)], their spans, all of them?) by the zip's own list, for one that zipfile does not open.
    Windows reads many of those: it takes the sizes from the list, and from the header in front of a file only how long that header is.
    names: a set that gets the names of all files in the list, also of those that are too many to be taken out here."""
    src.seek(max(0, end - 66_000))
    tail = src.read(66_000)
    at = _last_end(tail)
    if at < 0:
        return [], [], True
    count, size, start = struct.unpack_from('<HII', tail, at + 10)
    first = end - len(tail) + at - size                     # (the list stands right in front of its end, wherever the zip begins)
    if 0xFFFFFFFF in (size, start) or count == 0xFFFF:
        k = tail.rfind(b'PK\x06\x06', 0, at)
        if k < 0 or k + 56 > len(tail):
            return [], [], True
        size, start = struct.unpack_from('<QQ', tail, k + 40)
        first = end - len(tail) + k - size
    if not 0 < size <= 16 * MB or first < 0:
        return [], [], True
    src.seek(first)
    b, shift, out, spans, j, left = src.read(size), first - start, [], [], 0, READ_MAX
    whole = True
    while b[j:j + 4] == CENTRAL and j + 46 <= len(b):
        flags, method, _, crc, packed, full, nl, el, cl = struct.unpack_from('<HHIIIIHHH', b, j + 8)
        where = struct.unpack_from('<I', b, j + 42)[0]
        name, more = b[j + 46:j + 46 + nl], b[j + 46 + nl:j + 46 + nl + el]
        j += 46 + nl + el + cl
        if names is not None:
            names.add(name)
        if len(out) >= COUNT_MAX or left <= 0:
            whole = False
            continue
        if 0xFFFFFFFF in (packed, full, where):              # (numbers of eight bytes, only for those that need them)
            k = 0
            while k + 4 <= len(more) and more[k:k + 2] != b'\1\0':
                k += 4 + struct.unpack_from('<H', more, k + 2)[0]
            big = [int.from_bytes(more[x:x + 8], 'little') for x in range(k + 4, len(more) - 7, 8)] + [0, 0, 0]
            full = big.pop(0) if full == 0xFFFFFFFF else full
            packed = big.pop(0) if packed == 0xFFFFFFFF else packed
            where = big.pop(0) if where == 0xFFFFFFFF else where
        where += shift
        if not 0 <= where < end:
            continue
        src.seek(where)
        h = src.read(30)
        if len(h) < 30 or h[:4] != LOCAL:
            continue
        at = where + 30 + sum(struct.unpack_from('<HH', h, 26))
        src.seek(at)
        data = src.read(min(packed, left))
        left -= len(data)
        try:
            name.decode('utf-8')
        except ValueError:
            flags &= ~0x800
        out.append((flags & ~8, method, crc, full, name, data))
        spans.append((where, at + packed))
    return out, spans, whole


def _last_end(tail):
    """Where the mark of the end stands whose remark reaches exactly to the end of the file, or -1."""
    at = tail.rfind(b'PK\x05\x06')
    while at >= 0 and not (at + 22 <= len(tail) and at + 22 + struct.unpack_from('<H', tail, at + 20)[0] == len(tail)):
        at = tail.rfind(b'PK\x05\x06', 0, at)
    return at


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
            at = min(at, len(b))                                            # (a length that leads past the end)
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
    src.seek(max(0, end - 66_000))
    if _last_end(src.read(66_000)) >= 0:                     # its end is there, so nothing broke off
        return False
    src.seek(0)
    room = [4 * READ_MAX]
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
                stop = _stored_end(src, at, room)
                if not stop:
                    return room[0] > 0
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


def _stored_end(src, at, room):
    """Where the next file begins after one that is not packed and whose length stands behind it, or 0. room: [how much may still be read]"""
    src.seek(at)
    b, done, step = b'', 0, 64 * 1024                        # done: how far b begins behind at
    while room[0] > 0 and done < READ_MAX:
        piece = src.read(step)
        room[0] -= step
        b, step = b + piece, MB
        i = b.find(b'PK\x07\x08')
        while i >= 0 and (i + 24 <= len(b) or not piece) and room[0] > 0:
            room[0] -= 1000                                 # (a file full of such marks would take long)
            for form, n in (('<Q', 24), ('<I', 16)):            # (the long form first: its start looks like the short one)
                if i + n <= len(b) and struct.unpack_from(form, b, i + 8)[0] == done + i:
                    return at + done + i + n
            i = b.find(b'PK\x07\x08', i + 4)
        if not piece:
            break
        keep = i if i >= 0 else max(len(b) - 3, 0)
        b, done = b[keep:], done + keep
    return 0


def _has_end(src, at, end):
    src.seek(max(at, end - 66_000))
    tail = src.read(66_000)
    return 0 <= tail.rfind(b'PK\x05\x06') <= len(tail) - 22     # (22: the whole of it)


def rebuild(files):
    """An ordinary zip of the files that unlisted() found."""
    body, listed = bytearray(), bytearray()
    for flags, method, crc, size, name, data in files:
        try:
            head = struct.pack('<HHHIIIIH', 20, flags, method, 0x210000, crc, len(data), size, len(name))
        except struct.error:                                # (one with a size that cannot be must not hide the others)
            continue
        listed += CENTRAL + struct.pack('<H', 20) + head + struct.pack('<HHHHII', 0, 0, 0, 0, 0, len(body)) + name
        body += LOCAL + head + struct.pack('<H', 0) + name + data
    n = min(len(files), 0xFFFF)
    return bytes(body + listed + b'PK\x05\x06' + struct.pack('<HHHHIIH', 0, 0, n, n, len(listed), len(body), 0))
