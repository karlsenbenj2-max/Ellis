# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Riza Karlsen
"""Reads what a Microsoft Access database (.mdb, .accdb) keeps outside its ordinary rows, straight from its bytes: the
macro project and every long value. Nothing is opened with Access or with Windows' database engine, and nothing is run.

A database is a row of pages (4 KB, or 2 KB up to Access 97). A long value is a row in a page marked "LVAL", or a chain
of such rows, each beginning with the place of the next. Access 2007 and later keep every part of the macro project as a
long value of its own. Access 2000 to 2003 cut an OLE file with the project in it into numbered pieces, one per row of a
table. Pages can be encoded with a key that stands in the file itself; a real password of the newer versions keeps
everything secret, and then this module says so. Every loop has a limit, because the files are expected to be hostile.
"""
import struct

MB = 1024 * 1024
STARTS = b'\0\1\0\0Standard Jet DB\0', b'\0\1\0\0Standard ACE DB\0'
PIECE_MIN = 128                 # bytes; shorter rows hold no piece of an OLE file (Access writes 3,992 into one)
OLE = b'\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1'
VALUE_MAX = 32 * MB
_MASK = struct.pack('<I', 0x6B39DAC7)            # what the first page is masked with, in every database


def is_database(data):
    return bytes(data[:20]) in STARTS


def rc4(key, b):
    s, j = list(range(256)), 0
    k = (key * (256 // len(key) + 1))[:256]
    for i in range(256):
        x = s[i]
        j = (j + x + k[i]) & 255
        s[i] = s[j]
        s[j] = x
    out, i, j = bytearray(b), 0, 0
    for n in range(len(out)):
        i = (i + 1) & 255
        x = s[i]
        j = (j + x) & 255
        y = s[i] = s[j]
        s[j] = x
        out[n] ^= s[(x + y) & 255]
    return bytes(out)


class Database:
    def __init__(self, data, stop=lambda: False):
        if not is_database(data):
            raise ValueError('no Access database')
        self.data, self.stop, self.notes = data, stop, []
        self.old = data[0x14] == 0                      # Access 97 and before
        self.size = 2048 if self.old else 4096
        self.count = -(-len(data) // self.size)
        head = rc4(_MASK, bytes(data[0x18:0x18 + (126 if self.old else 128)])).ljust(128, b'\0')
        self.key = struct.unpack_from('<I', head, 0x3E - 0x18)[0]
        self.secret = data[0x14] >= 2 and self.key != 0 and struct.unpack_from('<H', bytes(data[0x299:0x29B]).ljust(2, b'\0'))[0] != 0
        self.long, self.tables = {}, {}                 # page -> its rows; table -> pages
        if self.secret:
            self.notes.append('this Access database is locked with a password: everything in it is encrypted, so it could not be checked')
            return
        for n in range(1, self.count):
            if n % 512 == 0 and stop():
                self.notes.append('not all of this Access database was read (time limit)')
                break
            h = bytes(data[n * self.size:n * self.size + 8])
            if self.key:
                h = rc4(struct.pack('<I', self.key ^ n), h)
            if h[:1] != b'\1' or len(h) < 8:
                continue
            if h[4:8] == b'LVAL':
                self.long[n] = None
            else:
                self.tables.setdefault(h[4:8], []).append(n)

    def rows(self, n):
        """The rows of page n: {number: (from, to)} and the page."""
        b = bytes(self.data[n * self.size:(n + 1) * self.size])
        if self.key:
            b = rc4(struct.pack('<I', self.key ^ n), b)
        first = 8 if self.old else 12
        if len(b) < first + 2:
            return b, {}
        count = min(struct.unpack_from('<H', b, first)[0], (len(b) - first - 2) // 2, 256)
        out, end = {}, self.size
        for k, x in enumerate(struct.unpack_from(f'<{count}H', b, first + 2)):
            at = x & 0x1FFF
            if at > end or at < first + 2:
                break
            if not x & 0xC000:                          # (deleted, or moved to another page)
                out[k] = at, min(end, len(b))
            end = at
        return b, out

    def _row(self, at):
        page, k = at
        if page not in self.long:
            return None
        if self.long[page] is None:
            b, rows = self.rows(page)
            self.long[page] = {i: b[a:e] for i, (a, e) in rows.items()}
        return self.long[page].get(k)

    def _next(self, row):
        """The place that the first four bytes of a row name, if there is a long value there."""
        if len(row) < 4:
            return None
        at = row[1] | row[2] << 8 | row[3] << 16, row[0]
        return at if self._row(at) is not None else None

    def values(self):
        """Every long value. Whether a row is a whole value or the first of a chain is said only where the value belongs, so
        a row that names another one is taken for a chain. Rows in a ring come last, twice around, because their
        beginning is not known."""
        later, used, spent = set(), set(), 0
        for page in list(self.long):
            if self.stop():
                self.notes.append('not all of this Access database was read (time limit)')
                return
            self._row((page, 0))
            for k, row in (self.long[page] or {}).items():
                to = self._next(row)
                if to:
                    later.add(to)
        every = [(p, k) for p, rows in self.long.items() for k in rows or ()]
        limit = 4 * len(self.data) + MB
        for ring in (False, True):
            for start in every:
                if start in used or start in later and not ring:
                    continue
                at, out, size, again, seen = start, [], 0, 0, set()
                while at and at not in seen and size < VALUE_MAX and again < 65536:
                    row = self._row(at)
                    to = self._next(row)
                    seen.add(at)
                    again += len(row) if at in used else 0          # part of another value already: only its beginning once more
                    out.append(row[4:] if to or out or row[:4] == bytes(4) else row)
                    size += len(row)
                    at = to
                used |= seen
                spent += size
                if spent > limit or self.stop():
                    self.notes.append('not all of this Access database was read (too much, or no time left)')
                    return
                yield b''.join(out + out if ring else out)

    def project(self):
        """The OLE files that Access up to 2003 cuts into rows: a number and a piece side by side, always of the same
        length. (Newer versions do not have this table.)"""
        head = 1 if self.old else 2                         # the number of columns; at the end one byte says which are empty
        for pages in self.tables.values():
            lengths, begins = {}, set()
            for n in pages:
                if self.stop():
                    self.notes.append('not all of this Access database was read (time limit)')
                    return
                b, rows = self.rows(n)
                for a, e in rows.values():
                    if e - a >= PIECE_MIN:
                        lengths.setdefault(e - a, []).append(b[a:e])
                        for at in (head, head + 4):         # the number can stand after the piece or before it
                            if b[a + at:a + at + 8] == OLE:
                                begins.add((e - a, at))
            for size, at in begins:
                room, pieces = size - head - 5, {}
                for row in lengths[size]:
                    k = row[head:head + 4] if at > head else row[head + room:head + room + 4]
                    pieces[struct.unpack('<i', k)[0]] = row[at:at + room]
                whole = [pieces[k] for k in sorted(pieces)]
                while whole and whole[0][:8] != OLE:
                    whole.pop(0)
                yield b''.join(whole)


def text_of(b):
    """The text of a long value: two bytes for each letter, or the short form of Access 2000 and later."""
    if b[:2] != b'\xff\xfe':
        return b[:len(b) & ~1].decode('utf-16-le', 'replace')
    out, i, short = [], 2, True
    while i < len(b):
        if short:
            e = b.find(b'\0', i)
            e = len(b) if e < 0 else e
            out.append(b[i:e].decode('latin-1'))
        else:
            e = i
            while e + 1 < len(b) and b[e:e + 1] != b'\0':
                e += 2
            out.append(b[i:e].decode('utf-16-le', 'replace'))
        i, short = e + 1, not short
    return ''.join(out)
