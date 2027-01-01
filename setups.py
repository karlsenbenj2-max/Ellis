# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Riza Karlsen
"""Takes setup programs apart that were made with NSIS or Inno Setup: the files they would install, and what their script
would start or write. Nothing is run or written to disk. Everything read here can be made up by whoever made the file, so
each step has a fixed limit, and what cannot be read raises Bad."""
import bz2
import hashlib
import lzma
import re
import struct
import zlib

MB = 1 << 20
HEADER_MAX = 64 * MB                    # the script of a setup, unpacked
FILE_MAX = 64 * MB                      # kept of one file; the rest is only skipped
ARCHIVE_MAX = 512 * MB                  # kept of an archive among the files
ARCHIVES = (b"7z\xbc\xaf'\x1c", b'PK\x03\x04', b'Rar!\x1a\x07', b'MSCF')
FILES_MAX = 20_000
WORK_MAX = 6_000_000                    # letters read to put the texts of one script together
DICT_MAX = 256 * MB                     # memory a packed part may ask for
TEXT_MAX = 8192                         # letters of one text, once its variables are filled in
SCRIPT_MAX = 2 * MB                     # letters kept of all commands together


class Bad(ValueError):
    """Not what it says it is, packed in a way that is not known here, or beyond a limit."""


class Late(Bad):
    """There was no time to read all of it."""


def _lzma1(props, more=()):
    """A reader for LZMA without a header of its own; props: the five bytes that say how it was packed."""
    d, size = props[0], struct.unpack_from('<I', props, 1)[0]
    if d >= 225 or size > DICT_MAX:
        raise Bad('unusual packing')
    return lzma.LZMADecompressor(lzma.FORMAT_RAW, filters=[*more, {
        'id': lzma.FILTER_LZMA1, 'dict_size': max(size, 4096), 'lc': d % 9, 'lp': d // 9 % 5, 'pb': d // 45}])


class _Zlib:
    def __init__(self):
        self._d = zlib.decompressobj(-15)

    eof = property(lambda self: self._d.eof)

    def decompress(self, raw, most):
        return self._d.decompress(self._d.unconsumed_tail + raw, most)


class Stream:
    """Unpacks data[lo:hi] piece by piece. stop() tells whether the time is up."""

    def __init__(self, stop, reader, data, lo, hi):
        self.stop, self.d, self.data, self.at, self.hi = stop, reader, data, lo, hi

    def some(self, n):
        """Up to n bytes; b'' at the end."""
        while not self.d.eof:
            raw = b''
            if getattr(self.d, 'needs_input', True) and not getattr(getattr(self.d, '_d', None), 'unconsumed_tail', b''):
                raw = bytes(self.data[self.at:min(self.at + 65536, self.hi)])
                self.at += len(raw)
                if not raw:
                    return b''
            try:
                out = self.d.decompress(raw, n)
            except (lzma.LZMAError, zlib.error, OSError, EOFError, ValueError, MemoryError):
                raise Bad('damaged') from None
            if out:
                return out
        return b''

    def read(self, n):
        out, have = [], 0
        while have < n:
            if self.stop():
                raise Late('the time is up')
            b = self.some(min(n - have, MB))
            if not b:
                break
            out.append(b)
            have += len(b)
        return b''.join(out)

    def start_of(self, size):
        """What is kept of the next file: all of an archive (it cannot be opened in part), else the first FILE_MAX bytes."""
        head = self.read(min(size, 8))
        return head + self.read(min(size, ARCHIVE_MAX if head.startswith(ARCHIVES) else FILE_MAX) - len(head))

    def skip(self, n):
        while n > 0:
            if self.stop():
                raise Late('the time is up')
            b = self.some(min(n, MB))
            if not b:
                return
            n -= len(b)


class _Bzip2(Stream):
    """The bzip2 of NSIS: without the marks, checksums and block sizes of the usual one, so Python's own cannot read it. About a
    second for each MB that comes out."""
    BLOCK = 900_000

    def __init__(self, stop, data, lo, hi):
        super().__init__(stop, None, data, lo, hi)
        self.bit, self.last, self.out, self.over = lo * 8, hi * 8, memoryview(b''), False

    def some(self, n):
        while not len(self.out) and not self.over:
            if self.stop():
                raise Late('the time is up')
            self.out = memoryview(self._block())
        b, self.out = bytes(self.out[:n]), self.out[n:]
        return b

    def _take(self, n):
        at = self.bit >> 3
        v = int.from_bytes(bytes(self.data[at:min(at + 8, self.hi)]).ljust(8, b'\0'), 'big') >> 64 - (self.bit & 7) - n & (1 << n) - 1
        self.bit += n
        if self.bit > self.last:
            raise Bad('cut off')
        return v

    def _codes(self, count):
        """A table that gives (letter << 5 | bits it takes) for the next bits, and how many bits that are."""
        take, size, sizes = self._take, self._take(5), []
        for _ in range(count):
            while True:
                if not 1 <= size <= 20:
                    raise Bad('damaged')
                if not take(1):
                    break
                size += -1 if take(1) else 1
            sizes.append(size)
        wide, table = max(sizes), []
        for n in range(min(sizes), wide + 1):
            for x, size in enumerate(sizes):
                if size == n:
                    table += [x << 5 | n] * (1 << wide - n)
                    if len(table) > 1 << wide:
                        raise Bad('damaged')
        return table + [0] * ((1 << wide) - len(table)), wide

    def _block(self):
        take = self._take
        mark = take(8)
        if mark == 0x17:
            self.over = True
            return b''
        if mark != 0x31:
            raise Bad('damaged')
        start, rows = take(24), take(16)
        front = []                                              # the letters that occur, the last one used in front
        for k in range(16):
            if rows >> 15 - k & 1:
                row = take(16)
                front += [k * 16 + j for j in range(16) if row >> 15 - j & 1]
        groups, count = take(3), take(15)
        if not front or not 2 <= groups <= 6 or not count:
            raise Bad('damaged')
        order, chosen = list(range(groups)), []
        for _ in range(count):
            k = 0
            while take(1):
                k += 1
                if k >= groups:
                    raise Bad('damaged')
            order.insert(0, order.pop(k))
            chosen.append(order[0])
        end = len(front) + 1
        tables = [self._codes(end + 1) for _ in range(groups)]
        got, run, step, data, bit = bytearray(), 0, 1, self.data, self.bit
        for g in chosen:                                        # 50 letters with each table, 20 bits each at most
            table, wide = tables[g]
            at, mask = bit >> 3, (1 << wide) - 1
            bits = int.from_bytes(bytes(data[at:min(at + 136, self.hi)]).ljust(136, b'\0'), 'big')
            left = first = 1088 - (bit & 7)
            for _ in range(50):
                x = table[bits >> left - wide & mask]
                left -= x & 31
                if not x:
                    raise Bad('damaged')
                x >>= 5
                if x < 2:                                       # how often the letter in front comes again
                    run += step << x
                    step <<= 1
                    if run > self.BLOCK:
                        raise Bad('damaged')
                    continue
                if run:
                    got += bytes((front[0],)) * run
                    run, step = 0, 1
                if x == end:
                    break
                c = front.pop(x - 1)
                front.insert(0, c)
                got.append(c)
            bit += first - left
            if bit > self.last:
                raise Bad('cut off')
            if x == end:
                break
            if len(got) > self.BLOCK:
                raise Bad('damaged')
        else:
            raise Bad('damaged')
        self.bit, n = bit, len(got)
        if start >= n or n > self.BLOCK:
            raise Bad('damaged')
        nexts = sorted(range(n), key=got.__getitem__)           # undoes the sorting of the block
        out, p = bytearray(n), nexts[start]
        for i in range(n):
            out[i] = got[p]
            p = nexts[p]
        return _FOUR.sub(lambda m: m[1] * (4 + m[2][0]), bytes(out))


class _Pieces(Stream):
    """How NSISBI packs: piece after piece, each by itself and with its size in three bytes before it, up to a size of 0."""

    def __init__(self, stop, make, data, lo, hi):
        super().__init__(stop, None, data, lo, hi)
        self.make, self.piece = make, None

    def some(self, n):
        while True:
            b = self.piece.some(n) if self.piece else b''
            if b:
                return b
            size = int.from_bytes(bytes(self.data[self.at:min(self.at + 3, self.hi)]), 'little')
            if not size:
                self.piece = None
                return b''
            if self.stop():
                raise Late('the time is up')
            lo, self.at = self.at + 3, self.at + 3 + size
            if self.at > self.hi:
                raise Bad('cut off')
            self.piece = self.make(lo, self.at)


_FOUR = re.compile(rb'(.)\1\1\1(.)', re.S)                       # four of the same, and how many more


# ---- NSIS ------------------------------------------------------------------------------------------------------------
NSIS_MARK = b'\xef\xbe\xad\xdeNullsoftInst'
_VARS = [str(n) for n in range(10)] + ['R%d' % n for n in range(10)] + [
    'CMDLINE', 'INSTDIR', 'OUTDIR', 'EXEDIR', 'LANGUAGE', 'TEMP', 'PLUGINSDIR', 'EXEPATH', 'EXEFILE', 'HWNDPARENT', '_CLICK', '_OUTDIR']
_FOLDERS = {2: '%APPDATA%\\Microsoft\\Windows\\Start Menu\\Programs', 5: '%USERPROFILE%\\Documents', 7: '%APPDATA%\\Microsoft\\Windows\\Start Menu\\Programs\\Startup',
            16: '%USERPROFILE%\\Desktop', 24: '%ProgramData%\\Microsoft\\Windows\\Start Menu\\Programs\\Startup', 26: '%APPDATA%', 28: '%LOCALAPPDATA%',
            35: '%ProgramData%', 36: 'C:\\Windows', 37: 'C:\\Windows\\System32', 38: '%ProgramFiles%', 40: '%USERPROFILE%'}
_ROOTS = {0x80000000: 'HKCR', 0x80000001: 'HKCU', 0x80000002: 'HKLM', 0x80000003: 'HKU', 0: 'HKCU'}
_PUSH, _SET, _SHELL, _RUN, _FILE, _REG, _LINK = 31, 25, 40, 41, 20, 51, 45


def find_nsis(data, lo=0, hi=None):
    """Where the package of an NSIS setup starts, or -1. It lies at a multiple of 512 behind the starter."""
    hi, at = len(data) if hi is None else hi, lo
    for _ in range(64):
        at = data.find(NSIS_MARK, at, hi)
        if at < 0:
            return -1
        if at >= 4:
            flags, = struct.unpack_from('<I', data, at - 4)
            if flags < 256 and at + 24 <= hi and 100 < struct.unpack_from('<I', data, at + 16)[0] <= HEADER_MAX:
                return at - 4
        at += 1
    return -1


class Nsis:
    """script: [(what, text)] in the order of the setup's own steps; names: {place of a file: its name}; files() unpacks."""

    def __init__(self, data, at, stop=lambda: False):
        self.data, self.stop, self.work = data, stop, 0
        size, total = struct.unpack_from('<II', data, at + 20)
        self.big, lo, w = False, at + 28, 4                     # w: the bytes of a size
        if struct.unpack_from('<I', data, at)[0] & 16:          # NSISBI, a variant for packages over 2 GB
            total, more = struct.unpack_from('<QI', data, at + 24)
            if more or total >> 48:
                raise Bad('an unknown kind of NSIS setup')
            self.big, lo, w = True, at + 36, 8
        self.w, self.top = w, 1 << w * 8 - 1                    # the highest bit of a size says that the part is packed
        self.end = hi = min(at + total, len(data)) if total > 28 else len(data)
        self.whole = at + total <= len(data)
        head = bytes(data[lo:lo + 12])
        if len(head) < 12:
            raise Bad('cut off')
        first = int.from_bytes(head[:w], 'little')
        self.solid = None
        n = first & self.top - 1
        if first & self.top and (self.big and first >> 56 == 0x80 and lo + w + n <= hi or not self.big and not self._is_lzma(head) and not (self._is_bzip2(head) and (first >> 24 != 0x80 or lo + 4 + n > hi))):
            if lo + w + n > hi:                                 # every part packed by itself
                raise Bad('cut off')
            body = self._stream(lo + w, lo + w + n).read(size + 1)
            self.blocks = lo + w + n
        elif first == size:                                     # not packed at all
            body, self.blocks = bytes(data[lo + w:lo + w + size]), lo + w + size
        else:                                                   # all in one
            self.solid = self._stream(lo, hi)
            n = self.solid.read(w)
            if len(n) < w or int.from_bytes(n, 'little') != size:
                raise Bad('packed in a way that is not known here')
            body, self.blocks = self.solid.read(size), 0
        if len(body) != size:
            raise Bad('damaged')
        self._read_script(body)

    @staticmethod
    def _is_lzma(b, any_size=False):
        """1 or 2 when b starts like LZMA, without or with the byte that tells about its filter; else 0. any_size: NSISBI asks for
        just the memory it needs, NSIS for a round number."""
        for more in (0, 1):
            if (not more or b[0] < 2) and b[more] == 0x5d and (any_size and b[more + 4] < 17 or b[more + 1:more + 3] == b'\0\0') and not b[more + 5]:
                return more + 1
        return 0

    @staticmethod
    def _is_bzip2(b):
        return b[0] == 0x31 and b[1] < 14

    def _stream(self, lo, hi):
        return _Pieces(self.stop, self._piece, self.data, lo, hi) if self.big else self._piece(lo, hi)

    def _piece(self, lo, hi):
        """Unpacks what lies there, however it is packed."""
        b = bytes(self.data[lo:lo + 12]).ljust(12, b'\0')
        more = self._is_lzma(b, self.big) - 1
        if more >= 0:
            return Stream(self.stop, _lzma1(b[more:more + 5], [{'id': lzma.FILTER_X86}] if more and b[0] else []), self.data, lo + more + 5, hi)
        return _Bzip2(self.stop, self.data, lo, hi) if self._is_bzip2(b) else Stream(self.stop, _Zlib(), self.data, lo, hi)

    def _read_script(self, h):
        self.names, self.script, self.gap = {}, [], False
        for wide in (4, 8):                                     # (32-bit and 64-bit starters)
            rows = [struct.unpack_from('<IIII'[:wide // 2 + 1] if wide == 4 else '<QI', h, 4 + k * (wide + 4)) for k in range(8)]
            (_, _), (_, _), (code, count), (texts, _), (langs, _) = rows[:5]
            if 4 + 8 * (wide + 4) <= code <= texts <= len(h) and code + count * 28 <= texts and langs <= len(h) and texts <= langs:
                break
        else:
            raise Bad('an unknown kind of script')
        raw = h[texts:langs]
        self.unicode = raw[:2] == b'\0\0'
        self.raw, self.old = raw, False
        step = 36 if self.big else 28                           # (two more values, which nothing here needs)
        if code + count * step > texts:
            raise Bad('an unknown kind of script')
        ops = [struct.unpack_from('<7I', h, code + step * k) for k in range(min(count, 200_000))]
        self.gap = count > 200_000
        # NSIS 2 marks variables in a text with the letters 252 to 255, NSIS 3 with 1 to 4.
        if self.unicode:
            self.old = sum(raw.count(struct.pack('<H', c)) for c in (0xe001, 0xe002, 0xe003)) > 3
        else:
            self.old = raw.count(b'\xfd') > raw.count(b'\x03')
        self.values, cache = {}, {}
        for op, a, b, c, d, e, f in ops:
            if self.big and op > _FILE:                         # (NSISBI has two more kinds of steps there)
                op -= 2
            if op == _FILE:
                self.names.setdefault(c, self.text(b, cache))
            elif op == _SET and not self.gap:
                new = self.filled(b, cache)
                if a < 4096 and not self.text(c, cache) and not self.text(d, cache):
                    self.values[a] = new
                self._say('text', b, cache)
            elif op == _PUSH and not b and not c:
                self._say('text', a, cache)
            elif op == _RUN:
                self._say('run', a, cache)
            elif op == _SHELL:
                for x in (0, 1):
                    get = self.filled if x else self.text
                    self._add('run', f'{get(b, cache)} {get(c, cache)}'.strip())
            elif op == _LINK:
                self._add('run', f'{self.filled(b, cache)} {self.filled(c, cache)}'.strip())
            elif op == _REG and a in _ROOTS:
                key = _ROOTS[a] + '\\' + self.filled(b, cache)
                self._add('reg', (key, self.filled(c, cache), str(self.text(d, cache)) if e != 4 else self.filled(d, cache)))
            if self._size > SCRIPT_MAX or self.work > WORK_MAX:
                self.gap = True
                break

    _size = 0

    def _add(self, kind, text):
        if text and (kind, text) not in self._seen:
            self._seen.add((kind, text))
            self.script.append((kind, text))
            self._size += len(text) if isinstance(text, str) else sum(map(len, text))

    def _say(self, kind, at, cache):
        self._add(kind, self.text(at, cache))
        self._add(kind, self.filled(at, cache))

    @property
    def _seen(self):
        return self.__dict__.setdefault('_had', set())

    def parts(self, at, cache):
        """A text as a list: letters, and the numbers of variables."""
        if at in cache:
            return cache[at]
        raw, out, word, step = self.raw, [], [], 2 if self.unicode else 1
        p, end = at * step, min(len(self.raw), at * step + TEXT_MAX * step)
        marks = (0xe000, 0xe001, 0xe002, 0xe003) if self.old and self.unicode else (252, 253, 254, 255) if self.old else (4, 3, 2, 1)
        while 0 <= p < end:
            c = raw[p] | raw[p + 1] << 8 if step == 2 and p + 1 < len(raw) else raw[p]
            p += step
            if not c:
                break
            if c in marks and p + 1 < len(raw):
                x, y = raw[p], raw[p + 1]
                if c == marks[0]:
                    word.append(chr(x | y << 8 if step == 2 else x))
                    p += step
                    continue
                p += 2
                if c == marks[1]:
                    out += [''.join(word), (x & 127) | (y & 127) << 7]
                    word = []
                elif c == marks[2]:
                    word.append(_FOLDERS.get(x, '%ProgramFiles%' if x & 128 else '%folder%'))
            elif c < 0xd800 or c > 0xdfff:
                word.append(chr(c) if step == 2 else bytes([c]).decode('cp1252', 'replace'))
        self.work += p - at * step
        cache[at] = out = [x for x in [*out, ''.join(word)] if x != '']
        return out

    def text(self, at, cache):
        return ''.join(x if isinstance(x, str) else '$' + _VARS[x] if x < len(_VARS) else f'$v{x}' for x in self.parts(at, cache))[:TEXT_MAX]

    def filled(self, at, cache):
        return ''.join(x if isinstance(x, str) else self.values.get(x) if self.values.get(x) is not None and x not in (21, 22, 23, 25, 26)
                       else '$' + _VARS[x] if x < len(_VARS) else f'$v{x}' for x in self.parts(at, cache))[:TEXT_MAX]

    def files(self):
        """[(name, contents, size)] one after the other. Every part is given, also one that no step of the script names."""
        at = 0                                                  # counted like the script does, from the first part
        for n in range(FILES_MAX):
            name = self.names.get(at, f'part {n + 1}')
            if self.solid:
                b = self.solid.read(self.w)
                if len(b) < self.w:
                    return
                size = int.from_bytes(b, 'little')
                if size & self.top:
                    raise Bad('damaged')
                keep = self.solid.start_of(size)
                self.solid.skip(size - len(keep))
                at += self.w + size
            else:
                p, w = self.blocks + at, self.w
                if p + w > self.end:
                    return
                size = int.from_bytes(bytes(self.data[p:p + w]), 'little')
                packed, size = size & self.top, size & self.top - 1
                if p + w + size > self.end:
                    if self.end - p <= 8:                       # (the checksum of the whole package)
                        return
                    raise Bad('damaged')
                at += w + size
                p += w
                if packed:
                    s = self._stream(p, p + size)
                    keep = s.start_of(1 << 40)
                    size = len(keep) + bool(s.some(1))          # (how much more there is does not matter)
                else:
                    most = ARCHIVE_MAX if bytes(self.data[p:p + 8]).startswith(ARCHIVES) else FILE_MAX
                    keep = bytes(self.data[p:p + min(size, most)])
            yield name, keep, size
        raise Bad('too many files')


# ---- Inno Setup ------------------------------------------------------------------------------------------------------
INNO_MARK = b'rDlPtS'
_INNO_DATA = b'Inno Setup Setup Data ('
_INNO_TEXTS = b'Inno Setup Messages ('
_CHUNK = b'zlb\x1a'
_HASHES = {20: hashlib.sha1, 32: hashlib.sha256}


def find_inno(data, lo=0, hi=None):
    """Where an Inno Setup program says where its parts lie, or -1."""
    hi, at = len(data) if hi is None else hi, lo
    for _ in range(64):
        at = data.find(INNO_MARK, at, hi)
        if at < 0:
            return -1
        try:
            _places(data, at)
            return at
        except (Bad, struct.error):
            at += 1
    return -1


def uninstaller(d, end):
    """Is this the uninstaller that Inno Setup leaves behind (unins000.exe), whole and with nothing added? end: where the program
    itself ends. Behind it lies only the file with its messages, which says how long it is and has a checksum, some 100 bytes about
    the language, and the place of it all."""
    n = len(d)
    if n > 64 << 20 or bytes(d[0x30:0x34]) != b'InUn' or not 0x200 < end < n - 100:
        return False
    at = end if bytes(d[end:end + len(_INNO_TEXTS)]) == _INNO_TEXTS else end + 32
    for tail, form in ((12, '<q'), (8, '<I')):                  # (newer versions have room for larger programs)
        if bytes(d[n - tail:n - tail + 4]) == b'IMsg' and struct.unpack_from(form, d, n - tail + 4)[0] == at:
            break
    else:
        return False
    head = bytes(d[at:at + 64]).rstrip(b'\0')
    if not re.fullmatch(rb'Inno Setup Messages \([\d.]{3,12}\)(?: \(u\))?', head) or at + 80 > n:
        return False
    _, size, size_not, crc = struct.unpack_from('<IIII', d, at + 64)
    if size ^ size_not != 0xffffffff or not 80 < size < 128 << 10 or not 0 <= n - tail - at - size <= 400:
        return False
    return zlib.crc32(bytes(d[at + 80:at + size])) == crc and 0 < d.find(head, 0, end) and 0 < d.find(_INNO_DATA, 0, end)


def _places(data, at):
    """(engine of the setup, its size, script, files) as places in the file."""
    kind, = struct.unpack_from('<I', data, at + 12)
    if kind == 1:
        _, exe, size, _, script, files, _ = struct.unpack_from('<7I', data, at + 16)
    elif kind == 2:                                             # since 6.5
        _, exe, size, _, script, files = struct.unpack_from('<QQIIQQ', data, at + 16)
    else:
        raise Bad('an unknown version')
    if not script or script + 64 > len(data) or files > len(data) or exe > len(data) or bytes(data[script:script + len(_INNO_DATA)]) != _INNO_DATA:
        raise Bad('its script is not where it says')
    return exe, size, script, files


class _Joined:
    """Pieces of several files, read as if they were one."""

    def __init__(self, parts):                                  # [(bytes, from, to)]
        self.parts = parts

    def __len__(self):
        return sum(hi - lo for _, lo, hi in self.parts)

    def __getitem__(self, s):
        lo, hi, _ = s.indices(len(self))
        out, at = [], 0
        for b, a, z in self.parts:
            if lo < at + z - a and hi > at:
                out.append(bytes(b[a + max(0, lo - at):a + min(z - a, hi - at)]))
            at += z - a
        return b''.join(out)


class Inno:
    """script: [(what, text)]; files() unpacks. The versions of Inno Setup differ in many small ways, so nothing here goes
    by the version: each reading is tried and must fit (checksums, the numbers of the files, the fingerprint of each)."""

    def __init__(self, data, at, stop=lambda: False, beside=None):
        """beside(1), beside(2) ...: the contents of setup-1.bin, setup-2.bin and so on, or None."""
        self.data, self.gap, self.stop, self.beside, self.more = data, False, stop, beside, {}
        self.exe, self.exe_size, start, self.base = _places(data, at)
        self.version = bytes(data[start:start + 64]).split(b'\0')[0].decode('latin-1')
        head, p = self._block(start + 64, 120)
        self.end = p
        self.rows = []
        self.apart = not self.base and self._slice(0) is not None
        if self.base or self.apart:
            table, self.end = self._block(p, 0)
            self.rows = self._table(table)
            if self.base:
                self.end = max([self.end] + [self.base + r[0][1] + 4 + r[3] for r in self.rows])
        self.start = min(x for x in (self.exe, start, self.base) if x)
        self._read_script(head)

    def _slice(self, n):
        """(contents, size of its head) of one of the files beside the program, or None."""
        if n not in self.more:
            b = self.beside(n + 1) if self.beside and n < 1000 else None
            head = bytes(b[:8]) if b is not None else b''
            self.more[n] = (b, 12 if head[5:7] == b'32' else 16) if head[:5] == b'idska' and head[7:] == b'\x1a' else None
        return self.more[n]

    def _where(self, first, place, size):
        """(data, place) where that many bytes of the packed files start. They can go on in the next file."""
        if not self.apart:
            return self.data, self.base + place
        parts, n = [], first
        while size > 0 and n - first < 100:
            b = self._slice(n)
            if b is None:
                raise Bad('one of the files beside it is missing')
            lo = place if n == first else b[1]
            if lo >= len(b[0]):
                raise Bad('damaged')
            hi = min(len(b[0]), lo + size)
            parts.append((b[0], lo, hi))
            size, n = size - (hi - lo), n + 1
        return _Joined(parts), 0

    def _block(self, at, slack):
        """Unpacks one block: a checksum, its size, whether it is packed; then pieces of 4,096 bytes, each with a checksum."""
        d = self.data
        for p in range(at, at + slack + 1):
            for n in (5, 9):                                    # (the size has 4 bytes, since 7.0 it can have 8)
                b = bytes(d[p:p + 4 + n])
                if len(b) == 4 + n and zlib.crc32(b[4:]) == struct.unpack_from('<I', b)[0] and b[-1] < 2:
                    size = int.from_bytes(b[4:-1], 'little')
                    break
            else:
                continue
            break
        else:
            raise Bad('packed in a way that is not known here')
        q = p + 4 + n
        if size > HEADER_MAX or q + size > len(d):
            raise Bad('cut off')
        out, end = [], q + size
        while q < end:
            piece = bytes(d[q + 4:min(q + 4100, end)])
            if len(piece) < 1 or zlib.crc32(piece) != struct.unpack_from('<I', d, q)[0]:
                raise Bad('damaged')
            out.append(piece)
            q += 4 + len(piece)
        raw = b''.join(out)
        if b[-1]:
            raw = (Stream(self.stop, _lzma1(raw[:5]), raw, 5, len(raw)) if raw[:1] == b'\x5d' else Stream(self.stop, _ZlibHead(), raw, 0, len(raw))).read(HEADER_MAX + 1)
            if len(raw) > HEADER_MAX:
                raise Bad('too large')
        return raw, end

    def _table(self, t):
        """[(place of its chunk, place in that, size, packed size of the chunk, fingerprint, number)]"""
        room = len(self.data) - self.base if self.base else 1 << 50
        for wide in (4, 8):
            for sha in (32, 20):
                for tail in (18, 19, 17, 20):
                    rec = 8 + wide + 24 + sha + tail
                    if not t or len(t) % rec or len(t) // rec > FILES_MAX * 5:
                        continue
                    out = []
                    for k in range(len(t) // rec):
                        p = k * rec
                        first, last = struct.unpack_from('<II', t, p)
                        place = int.from_bytes(t[p + 8:p + 8 + wide], 'little')
                        sub, size, packed = struct.unpack_from('<QQQ', t, p + 8 + wide)
                        if first > last or place + 4 > room or sub >> 40 or size >> 40 or packed > room or \
                                not k and self.base and bytes(self.data[self.base + place:self.base + place + 4]) != _CHUNK:
                            break
                        q = p + 32 + wide
                        out.append(((first, place), sub, size, packed, t[q:q + sha], k))
                    else:
                        return out
        if t:
            raise Bad('an unknown list of files')
        return []

    def _read_script(self, h):
        self.names, self.script = {}, []
        # Every text has its length in front of it. They are found by that, not by the version's own order of things.
        found, p, n, end = [], 0, 0, len(h)
        self.unicode = h.count(b'{\0a\0p\0p\0}\0') + h.count(b'{\0t\0m\0p\0}\0') + h.count(b'S\0e\0t\0u\0p\0') > h.count(b'{app}') + h.count(b'{tmp}')
        pat = _TEXTS_WIDE if self.unicode else _TEXTS_ANSI
        for m in pat.finditer(h):
            p = m.start()
            n = len(m.group())
            for q in range(max(0, p - 4), min(p + n, p + 4096)):    # letters in front of it can be part of something else
                if q + 4 > end:
                    break
                size, = struct.unpack_from('<I', h, q)
                if 2 <= size <= p + n - q - 4 and not (self.unicode and size & 1):
                    b = h[q + 4:q + 4 + size]
                    found.append((q, q + 4 + size, b.decode('utf-16-le' if self.unicode else 'cp1252', 'replace')))
                    break
                if q >= p and q - p > 8:
                    break
        self.found = found
        nexts = {a: (b, t) for a, b, t in found}
        size, had = 0, set()
        for a, b, t in found:
            t = t[:TEXT_MAX]
            more = nexts.get(b, (0, ''))[1][:TEXT_MAX]
            for kind, x in (('text', t), ('run', f'"{t}" {more}' if more and _PROGRAM.search(t) else '')):
                if x and (kind, x) not in had and size < SCRIPT_MAX:
                    had.add((kind, x))
                    self.script.append((kind, x))
                    size += len(x)
        self.gap |= size >= SCRIPT_MAX
        # The texts in the setup's own compiled code (Pascal, its mark is IFPS).
        at = h.find(b'IFPS')
        if at >= 4:
            n, = struct.unpack_from('<I', h, at - 4)
            code = h[at:at + min(n, 8 * MB)]
            for w, pat in ((1, _TEXTS_WIDE), (0, _TEXTS_ANSI)):
                for m in pat.finditer(code):
                    x = m.group().decode('utf-16-le' if w else 'cp1252', 'replace')[:TEXT_MAX]
                    if len(x) > 5 and ('code', x) not in had and size < SCRIPT_MAX:
                        had.add(('code', x))
                        self.script.append(('code', x))
                        size += len(x)
        self._name_files(h, found)

    def _name_files(self, h, found):
        """Which file goes where: behind the texts of each entry stand two versions of Windows (10 bytes each), and then the
        number of the file. How many texts there are depends on the version of Inno Setup: the number that fits is right."""
        n, best = len(self.rows), {}
        starts = [(b, t) for a, b, t in found if t[:1] == '{' or t[1:3] == ':\\'][:40_000]
        if not n:
            return
        for count, after in [(c, x) for x in (20, 53) for c in range(6, 20)]:       # (since 6.5 a fingerprint stands there too)
            got = {}
            if len(best) == n or self.stop():
                break
            for p, t in starts:
                for _ in range(count):
                    if p + 4 > len(h):
                        break
                    size, = struct.unpack_from('<I', h, p)
                    if size > 65536 or p + 4 + size > len(h):
                        break
                    p += 4 + size
                else:
                    if p + after + 4 <= len(h):
                        k, = struct.unpack_from('<I', h, p + after)
                        if k < n and (k not in got or '.' not in got[k] and '.' in t):
                            got[k] = t
            if len(got) > len(best):
                best = got
        if len(best) * 2 >= n:
            self.names = best

    def engine(self):
        """The program that the starter unpacks and runs: Inno Setup's own, in an honest setup. b'' when there is none."""
        if not self.exe:
            return b''
        return undo_calls(self._block(self.exe, 0)[0])

    def files(self):
        rows = sorted(self.rows)
        self.gap |= bool(self.base) and any(r[0][0] for r in rows)
        at = 0
        while at < len(rows):
            place, packed = rows[at][0], rows[at][3]
            last = at
            while last < len(rows) and rows[last][0] == place:
                last += 1
            yield from self._chunk(*place, packed, rows[at:last])
            at = last

    def _chunk(self, first, place, packed, rows):
        data, p = self._where(first, place, packed + 4)
        if bytes(data[p:p + 4]) != _CHUNK or p + 4 + packed > len(data):
            raise Bad('damaged')
        lo, hi = p + 4, p + 4 + packed
        why = 'packed in a way that is not known here, or with a password'
        for make in self._readers(data, lo, hi, sum(r[2] for r in rows) == packed):
            try:
                s = make()
                pos, done = 0, 0
                for _, sub, size, _, want, k in rows:
                    if sub < pos:                               # the same contents under a second name
                        continue
                    s.skip(sub - pos)
                    b = s.start_of(size)
                    whole = len(b) == size
                    if len(b) < min(size, FILE_MAX):
                        raise Bad('damaged')
                    s.skip(size - len(b))
                    pos = sub + size
                    if whole:
                        fits = _HASHES[len(want)](b).digest() == want
                        if not fits:
                            other = undo_calls(b)
                            if _HASHES[len(want)](other).digest() == want:
                                b, fits = other, True
                        if not fits and not done:
                            raise Bad(why)
                    done += 1
                    yield self.names.get(k, f'part {k + 1}'), b, size
                return
            except Bad as e:
                if done or isinstance(e, Late):
                    raise
                why = str(e)
        raise Bad(why)

    def _readers(self, d, lo, hi, stored):
        head = bytes(d[lo:lo + 8])
        if stored:
            yield lambda: _Stored(self.stop, None, d, lo, hi)
        if head[:1] == b'\x5d':
            yield lambda: Stream(self.stop, _lzma1(head[:5]), d, lo + 5, hi)
        if head and head[0] <= 40:
            size = (2 | head[0] & 1) << (head[0] // 2 + 11)
            if size <= DICT_MAX:
                yield lambda: Stream(self.stop, lzma.LZMADecompressor(lzma.FORMAT_RAW, filters=[{'id': lzma.FILTER_LZMA2, 'dict_size': size}]), d, lo + 1, hi)
        if head[:3] == b'BZh':
            yield lambda: Stream(self.stop, bz2.BZ2Decompressor(), d, lo, hi)
        if head[:1] == b'\x78':
            yield lambda: Stream(self.stop, _ZlibHead(), d, lo, hi)


class _ZlibHead(_Zlib):
    def __init__(self):
        self._d = zlib.decompressobj()


class _Stored(Stream):
    def some(self, n):
        b = bytes(self.data[self.at:min(self.at + n, self.hi)])
        self.at += len(b)
        return b


_TEXTS_WIDE = re.compile(rb'(?:[\t\n\r\x20-\x7e\xa0-\xff]\0){2,}')
_TEXTS_ANSI = re.compile(rb'[\t\n\r\x20-\x7e\xa0-\xff]{3,}')
_PROGRAM = re.compile(r'(?i)^(?:(?:\{[^}]*\}|[a-z]:)[^"\n]{0,300}?|[^"\n\\/]{0,80}?)(?:\.(?:exe|com|bat|cmd|vbs|js|ps1|msi)|\{cmd\}|\\cmd|powershell|^cmd)$|^\{cmd\}$')
_CALL = re.compile(b'[\xe8\xe9]')


def undo_calls(b):
    """Inno Setup changes the addresses of calls in programs so that they pack better. This changes them back."""
    out, n = bytearray(b), len(b)
    for lo in range(0, n, 65536):
        hi = min(lo + 65536, n)
        p = lo
        while True:
            m = _CALL.search(b, p, max(hi - 4, p))
            if not m:
                break
            p = m.start() + 1
            top = b[p + 3]
            if top == 0 or top == 255:
                rel = (b[p] | b[p + 1] << 8 | b[p + 2] << 16) - (p + 4 & 0xffffff) & 0xffffff
                out[p], out[p + 1], out[p + 2] = rel & 255, rel >> 8 & 255, rel >> 16
                if rel & 0x800000:
                    out[p + 3] = top ^ 255
            p += 4
    return bytes(out)
