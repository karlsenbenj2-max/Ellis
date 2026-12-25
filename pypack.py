# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Riza Karlsen
"""Reads programs that PyInstaller packed: a small starter with a package behind it, which holds the Python code of the
program, compiled, and often Python itself.

Nothing is run. Python's own reader for compiled code (marshal) can be crashed by a made-up file, so this has one of its
own. It keeps only the names and the texts, and it stops at fixed limits."""
import hashlib
import re
import struct
import zlib

COOKIE = b'MEI\014\013\012\013\016'
COOKIE_SIZE = 88                        # since PyInstaller 2.1; before that 24
ENTRIES_MAX = 50_000                    # files in a package; modules in its archive of modules
CODE_MAX = 16 << 20                     # one module, unpacked
# The starters that come with PyInstaller for Windows (starter_id). In a program with one of these, all that is the
# program's own lies in the package. A version that is missing here only means that the starter is rated like any program.
STARTERS = {
    'cdcaf704b631fb3d6ab73f3f214527ca704d750be0fbbe9cf67cb13394517329': '6.22.3, 64-bit, with a console',
    'acc3b49c24929b3b2973db2e6e907107c465e9c2643f2cf7837524adc601eb84': '6.22.3, 64-bit, with windows',
}
OBJECTS_MAX = 400_000                   # objects read from one module
DEPTH_MAX = 100                         # functions, classes and tuples in each other
TEXT_MAX = 8 << 20                      # letters kept of one module


class Bad(ValueError):
    """Not what it says it is, or beyond a limit."""


class Package:
    """entries: [(type, name, start, packed size, size, packed or not)], the places counted from the start of the data."""

    def __init__(self, start, end, version, entries, list_at):
        self.start, self.end, self.version, self.entries, self.list_at = start, end, version, entries, list_at


def find_package(data, lo, hi):
    """The package between lo and hi, or None when there is none. Raises Bad for one that cannot be read."""
    at = hi
    for _ in range(20):                 # the mark also stands in the starter itself, and anybody can add one more
        at = data.rfind(COOKIE, lo, at)
        if at < 0:
            return None
        for size in (COOKIE_SIZE, 24):
            if at + size > hi:
                continue
            length, toc, toc_len, version = struct.unpack_from('>4I', data, at + 8)
            start = at + size - length
            if length > size and lo <= start < at and toc + toc_len <= length - size and toc_len:
                return Package(start, at + size, version, _entries(data, start, start + toc, start + toc + toc_len, at), start + toc)
    raise Bad('no usable list of files')


def _entries(data, start, p, end, limit):
    out = []
    while p < end:
        if p + 18 > end or len(out) >= ENTRIES_MAX:
            raise Bad('the list of files is damaged or too long')
        n, pos, packed, size, flag, kind = struct.unpack_from('>4IBc', data, p)
        if n < 18 or p + n > end or start + pos + packed > limit:
            raise Bad('an entry in the list of files is damaged')
        name = bytes(data[p + 18:p + n]).split(b'\0', 1)[0].decode('utf-8', 'replace')
        out.append((kind.decode('latin1'), name, start + pos, packed, size, bool(flag)))
        p += n
    return out


def unpack(raw, most):
    """The unpacked data, at most `most` bytes of it, and whether that was all."""
    d = zlib.decompressobj()
    try:
        out = d.decompress(raw, max(1, most))
    except zlib.error as e:
        raise Bad('cannot be unpacked') from e
    return out, d.eof


def content(data, entry, most):
    """(what is in one file of the package, whether that is all of it)"""
    _, _, at, packed, _, flag = entry
    if flag:
        return unpack(bytes(data[at:at + packed]), most)
    return bytes(data[at:at + min(packed, most)]), packed <= most


class _Reader:
    """The names and texts in Python's compiled form ("marshal"), for Python 3."""

    def __init__(self, data, version):
        self.d, self.p, self.left, self.refs, self.v = data, 0, OBJECTS_MAX, [], version
        self.room = TEXT_MAX

    def take(self, n):
        if n < 0 or self.p + n > len(self.d):
            raise Bad('ends too early')
        self.p += n
        return self.d[self.p - n:self.p]

    def long(self):
        return int.from_bytes(self.take(4), 'little', signed=True)

    def text(self, n, how):
        s = self.take(n).decode(how, 'replace')
        self.room -= n
        if self.room < 0:
            raise Bad('too much text')
        return s

    def many(self, n, depth):
        if not 0 <= n <= self.left:
            raise Bad('a list is too long')
        return [self.read(depth + 1) for _ in range(n)]

    def read(self, depth=0):
        self.left -= 1
        if self.left < 0 or depth > DEPTH_MAX:
            raise Bad('too many or too deep')
        t = self.take(1)[0]
        ref, t = t & 0x80, chr(t & 0x7F)
        slot = None
        if ref:
            slot = len(self.refs)
            self.refs.append(None)
        if t in 'zZ':
            x = self.text(self.take(1)[0], 'latin1')
        elif t in 'aA':
            x = self.text(self.long(), 'latin1')
        elif t in 'ut':
            x = self.text(self.long(), 'utf-8')
        elif t == 's':
            x = self.take(self.long())
        elif t == ')':
            x = tuple(self.many(self.take(1)[0], depth))
        elif t in '([<>':
            x = tuple(self.many(self.long(), depth))
        elif t == 'r':
            n = self.long()
            if not 0 <= n < len(self.refs):
                raise Bad('points to nothing')
            return self.refs[n]
        elif t == 'c':
            x = self.code(depth)
        elif t in 'NFTS.0':
            x = None if t != '0' else _END
        elif t == 'i':
            x = self.long()
        elif t == 'l':
            n = self.long()
            self.take(abs(n) * 2)
            x = 0
        elif t == 'g':
            self.take(8)
            x = 0
        elif t == 'I':
            self.take(8)
            x = 0
        elif t == 'y':
            self.take(16)
            x = 0
        elif t == 'f':
            self.take(self.take(1)[0])
            x = 0
        elif t == 'x':
            self.take(self.take(1)[0])
            self.take(self.take(1)[0])
            x = 0
        elif t == '{':
            out = []
            while (k := self.read(depth + 1)) is not _END:
                out += [k, self.read(depth + 1)]
            x = tuple(out)
        elif t == ':':
            x = tuple(self.many(3, depth))
        else:
            raise Bad('an unknown kind of object')
        if slot is not None:
            self.refs[slot] = x
        return x

    def code(self, depth):
        new = self.v >= 311
        for _ in range(5 if new or self.v < 308 else 6):
            self.long()
        _, consts, names = self.read(depth + 1), self.read(depth + 1), self.read(depth + 1)
        local = [self.read(depth + 1) for _ in range(2 if new else 3)][0]
        for _ in range(3 if new else 2):        # file, name (and the long name)
            self.read(depth + 1)
        self.long()
        for _ in range(2 if new else 1):
            self.read(depth + 1)
        if not isinstance(consts, tuple) or not isinstance(names, tuple):
            raise Bad('not the code of this version of Python')
        return Code(tuple(n for n in names if isinstance(n, str)), consts,
                    tuple(n for n in local if isinstance(n, str)) if isinstance(local, tuple) else ())


_END = object()


class Code:
    """One function, class or module: the names it uses, its fixed values and its own variables."""

    def __init__(self, names, consts, local):
        self.names, self.consts, self.local = names, consts, local

    def parts(self):
        """[(this or a function or class defined in it, its texts and bytes)]. A file can use one list in a thousand
        places, and lists in lists: each list and each function is looked at once, so that takes no more time than
        reading the file did."""
        out, todo, seen, size = [], [self], set(), 0
        while todo:
            c, found, inner = todo.pop(), [], []
            look = [c.consts]
            while look:
                x = look.pop()
                if isinstance(x, (str, bytes)):
                    found.append(x)
                    size += len(x) + 1
                    if size > 4 * TEXT_MAX:
                        raise Bad('too much text')
                elif isinstance(x, (tuple, Code)) and id(x) not in seen:
                    seen.add(id(x))
                    if isinstance(x, tuple):
                        look += reversed(x)
                    else:
                        inner.append(x)
            out.append((c, found))
            todo += reversed(inner)
        return out


def read_code(raw, version):
    """The compiled code of a module -> Code. version: 313 for Python 3.13. A wrong one is no way to hide: the others are
    tried as well."""
    why = None
    for v in dict.fromkeys((version, 313, 310, 307)):
        if not 300 <= v < 400:
            continue
        try:
            x = _Reader(raw, v).read()
            if isinstance(x, Code):
                return x
            why = why or Bad('is not code')
        except (Bad, RecursionError) as e:
            why = why or e
    raise Bad(str(why or 'is not code of Python 3'))


def modules(blob, version):
    """The archive of modules in a package: [(name, start, packed size)], counted from the start of the blob."""
    if blob[:4] != b'PYZ\0' or len(blob) < 12:
        raise Bad('not an archive of modules')
    at, = struct.unpack_from('>I', blob, 8)
    toc = _Reader(blob, version)
    toc.p, toc.left = at, ENTRIES_MAX * 8
    rows = toc.read()
    if not isinstance(rows, tuple):
        raise Bad('its list of modules is damaged')
    if rows and not isinstance(rows[0], tuple):         # a dictionary, as older versions wrote it
        rows = tuple(zip(rows[::2], rows[1::2]))
    out = []
    for row in rows:
        try:
            name, (_, start, size) = row
            if not isinstance(name, str) or not 0 <= start <= start + size <= len(blob):
                raise ValueError
        except (TypeError, ValueError):
            raise Bad('its list of modules is damaged') from None
        out.append((name, start, size))
    return out


def as_text(parts):
    """What Code.parts() gives, as lines a rule can read: for each function its names, then each text on a line of its own."""
    out = []
    for c, texts in parts:
        if c.names:
            out.append(' '.join(c.names))
        for x in texts:
            if len(x) > 2:
                out.append('"' + (x.decode('latin1') if isinstance(x, bytes) else x) + '"')
    return '\n'.join(out)


def starter_id(data):
    """A fingerprint of the starter itself: every section but its resources (the icon and version of the program are put
    there), without the time stamps that PyInstaller writes in. '' for a file that isn't built like one."""
    try:
        pe, = struct.unpack_from('<I', data, 0x3C)
        machine, count = struct.unpack_from('<HH', data, pe + 4)
        opt, = struct.unpack_from('<H', data, pe + 20)
        o = pe + 24
        wide = data[o:o + 2] == b'\x0b\x02'
        dirs = o + (112 if wide else 96)
        dbg, dbg_size = struct.unpack_from('<II', data, dirs + 48)
        # what Windows calls or loads on its own: the start, imports, exports, exceptions, TLS, load settings, late imports, .NET
        head = [struct.pack('<H', machine), bytes(data[o + 16:o + 20])]
        head += [bytes(data[dirs + 8 * k:dirs + 8 * k + 8]) for k in (0, 1, 3, 9, 10, 11, 12, 13, 14)]
        h = hashlib.sha256(b''.join(head))
        if not 0 < count <= 20 or dbg_size > 28 * 20:
            return ''
        for k in range(count):
            s = bytes(data[o + opt + 40 * k:o + opt + 40 * k + 40])
            name, (size, va, raw, at) = s[:8].rstrip(b'\0'), struct.unpack_from('<4I', s, 8)
            if name == b'.rsrc':
                if struct.unpack_from('<I', s, 36)[0] & 0x20000000:         # resources that could be run as code
                    return ''
                continue
            body = bytearray(data[at:at + raw])
            if va <= dbg < va + raw:
                for p in range(dbg - va, dbg - va + dbg_size, 28):
                    body[p + 4:p + 8] = bytes(4)
            # (.reloc comes after the resources, so its place depends on how big those are)
            h.update(b'%s|%d|%d|' % (name, size, 0 if name == b'.reloc' else va) + s[36:40] + bytes(body).rstrip(b'\0') + b'|')
        return h.hexdigest()
    except (struct.error, IndexError):
        return ''


def is_packed_text(x):
    """A long text or piece of data that looks encoded, compressed or encrypted."""
    if len(x) < 400:
        return False
    if isinstance(x, str):
        return bool(re.fullmatch(r'[A-Za-z0-9+/=_\s-]{400,}', x[:20000])) and x.count(' ') * 50 < len(x)
    some = x[:20000]
    return len(set(some)) > 150 or bool(re.fullmatch(rb'[A-Za-z0-9+/=_\s-]{400,}', some)) and some.count(b' ') * 50 < len(some)
