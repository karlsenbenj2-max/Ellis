# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Riza Karlsen
"""Is a document, picture or film still whole further in? For the ransomware watch (ransom.py).

Some ransomware leaves the start of a file alone, or damages only every other piece, to be quick and to stay unnoticed.
The first bytes then still look right. Most formats can be followed inwards, though: a .docx lists where its parts are
and keeps a checksum of each, a .png is a chain of pieces, and in a .jpg every FF byte must be followed by certain
others. Where such a chain leads to random bytes, the file was overwritten.

broken() answers only when it is sure: a file that is cut short, odd or of an unknown kind is not called broken. It
reads a few places of the file, at most BUDGET bytes, and never changes anything. whole() is the other side: it says yes
only when it could check the whole file (for Rewind)."""
import io
import math
import re
import struct
import zipfile
import zlib

BUDGET = 6 << 20                # bytes read from one file at most
OUT_MAX = 64 << 20              # bytes unpacked from one file at most
RANDOM = 7.2                    # bits per byte in 4 KB from which data counts as random (text about 4.5, encrypted 7.95)


def entropy(b):
    if not b:
        return 0.0
    n = len(b)
    return -sum(c / n * math.log2(c / n) for c in map(b.count, range(256)) if c)


class Reader:
    """Reads places of a file and keeps count of how much."""

    def __init__(self, f):
        self.f, self.left = f, BUDGET
        f.seek(0, 2)
        self.size = f.tell()
        self.size = self._filled()

    def _filled(self):
        """Where the contents end. After a power cut, or while a download is running, the rest of a file is zeros: such
        a file is cut short, not overwritten."""
        if self.size < 16 or self.at(self.size - 16, 16) != bytes(16):
            return self.size
        lo, hi = 0, (self.size + 4095) // 4096                  # in blocks of 4 KB; from hi on all is zero
        while lo < hi:
            mid = (lo + hi) // 2
            if self.at(mid * 4096, 4096).strip(b'\0'):
                lo = mid + 1
            else:
                hi = mid
        return (lo - 1) * 4096 + len(self.at((lo - 1) * 4096, 4096).rstrip(b'\0')) if lo else 0

    def at(self, pos, n):
        if pos < 0 or pos >= self.size or n <= 0 or self.left <= 0:
            return b''
        self.f.seek(pos)
        b = self.f.read(min(n, self.left, self.size - pos))
        self.left -= len(b)
        return b

    def random_at(self, pos):
        """Does the file hold random bytes here? (Not zeros, text or the end: those have other causes.)"""
        b = self.at(min(pos, max(0, self.size - 4096)), 4096)
        return len(b) >= 1024 and entropy(b) > RANDOM


def _zip_from_start(r):
    """A zip without its list of contents: cut short, still being written, or overwritten? Its parts tell, from the
    first one on. One that simply stops is cut short."""
    pos, out, slack = 0, 0, 0
    for _ in range(400):
        h = r.at(pos, 30)
        if len(h) < 30:
            return ''
        if h[:4] != b'PK\x03\x04':
            if slack and r.at(pos + slack, 4) == b'PK\x03\x04':
                pos, slack = pos + slack, 0                     # a very large part has a longer closing note
                continue
            return 'a part of it is overwritten' if h[:2] != b'PK' and r.random_at(pos) else ''
        flags, method = struct.unpack_from('<HH', h, 6)
        crc, packed, full, n, x = struct.unpack_from('<IIIHH', h, 14)
        at, later = pos + 30 + n + x, flags & 8                 # 8: length and checksum come after the part
        if flags & 1 or method not in (0, 8) or packed == 0xFFFFFFFF or (later and method == 0) or out > OUT_MAX:
            return ''
        data = r.at(at, 4 << 20 if later else min(packed, 4 << 20))
        d = zlib.decompressobj(-15)
        try:
            plain = d.decompress(data, 16 << 20) if method == 8 else data
        except zlib.error:
            return 'a part of it is overwritten'
        out += len(plain)
        if later:
            note = d.unused_data[:16]
            if not d.eof or len(note) < 16:
                return ''
            pos, slack = at + len(data) - len(d.unused_data), 8
            marked = note[:4] == b'PK\x07\x08'
            crc = struct.unpack_from('<I', note, 4 if marked else 0)[0]
            pos += 16 if marked else 12
            whole = True
        else:
            whole = len(data) == packed and (method == 0 or d.eof)
            pos, slack = at + packed, 0
        if whole and zlib.crc32(plain) != crc:
            return 'a part of it is overwritten'
    return ''


def _zip(r):
    tail_at = max(0, r.size - 65557)
    tail = r.at(tail_at, 65557)
    i = tail.rfind(b'PK\x05\x06')
    if i < 0 or i + 22 > len(tail):
        return _zip_from_start(r)
    count, cd_size, cd_off = struct.unpack_from('<HII', tail, i + 10)
    if cd_off == 0xFFFFFFFF or cd_size > (4 << 20):
        return ''                                           # a huge one: not followed
    if count and not cd_off:
        return _zip_from_start(r)                           # not possible in a whole one: its last bytes are missing
    cd_at = tail_at + i - cd_size                           # where it is, also when something was put before the zip
    shift = cd_at - cd_off
    if tail_at + i >= 20 and tail[max(0, i - 20):i].startswith(b'PK\x06\x07'):
        return ''                                           # zip64
    cd = r.at(cd_at, cd_size)
    parts, pos = [], 0
    while len(parts) < min(count, 4000) and pos + 46 <= len(cd):
        if cd[pos:pos + 4] != b'PK\x01\x02':
            return 'its list of contents is damaged' if r.random_at(cd_at + pos) else ''
        flags, method = struct.unpack_from('<HH', cd, pos + 8)
        crc, packed, full, n, x, c = struct.unpack_from('<IIIHHH', cd, pos + 16)
        parts.append((packed, struct.unpack_from('<I', cd, pos + 42)[0] + shift, flags, method, crc, full))
        pos += 46 + n + x + c
    if shift and parts:                                     # the last bytes can be missing, and with them half of cd_off
        first = min(p[1] for p in parts)
        if r.at(first, 4) != b'PK\x03\x04' and r.at(first - shift, 4) == b'PK\x03\x04':
            parts = [(p[0], p[1] - shift) + p[2:] for p in parts]
    out = 0
    for packed, at, flags, method, crc, full in sorted(parts, reverse=True)[:12] + parts[:12]:
        head = r.at(at, 30)
        if len(head) < 30:
            continue
        if head[:4] != b'PK\x03\x04':
            if r.random_at(at):
                return 'a part of it is overwritten'
            continue
        if flags & 1 or method not in (0, 8) or packed > min(r.left, 4 << 20) or out + full > OUT_MAX:
            continue                                        # with a password, packed another way, or too large to unpack here
        n, x = struct.unpack_from('<HH', head, 26)
        data = r.at(at + 30 + n + x, packed)
        if len(data) < packed:
            continue
        try:
            plain = zlib.decompressobj(-15).decompress(data, OUT_MAX) if method == 8 else data
        except zlib.error:
            plain = None
        out += full
        if plain is None or zlib.crc32(plain) != crc:
            return 'a part of it is overwritten'
    return ''


def _png(r):
    tail = r.at(r.size - 16, 16)
    r.size -= len(tail) - len(tail.rstrip(b'\0'))           # a whole one never ends in zeros: its last bytes are missing
    pos, names = 8, 0
    while pos + 12 <= r.size and names < 4000 and r.left > 0:
        h = r.at(pos, 8)
        if len(h) < 8:
            return ''
        n, kind = struct.unpack('>I4s', h)
        if not kind.isalpha():
            return 'a part of it is overwritten' if r.random_at(pos) else ''
        if kind == b'IEND' or n > r.size - pos - 12:            # the end, or cut short
            return ''
        if n <= min(r.left - 4, 4 << 20):
            d = r.at(pos + 8, n + 4)
            if len(d) == n + 4 and zlib.crc32(kind + d[:n]) != struct.unpack('>I', d[n:])[0]:
                return 'a part of it is overwritten' if any(r.random_at(pos + 8 + x) for x in (0, n // 2, max(0, n - 4096))) else ''
        pos, names = pos + 12 + n, names + 1
    return ''


_JPG_FF = re.compile(rb'\xff([^\xff])')          # (the last FF of a run; \xff+ tried a long run again from each of its FFs)
_JPG_PARTS = {0xC4, 0xCC, 0xDA, 0xDB, 0xDC, 0xDD, 0xFE, *range(0xE0, 0xF0)}  # between the scans of one picture


def _jpg_ends(r, pos, stop):
    """Follows the picture's data from pos on: True when it comes to its own end before stop, False when something else
    comes first, None when it did not find out."""
    r.left += OUT_MAX                       # (only for a file that already looks damaged: few of them)
    while pos < stop:
        b = r.at(pos, 1 << 20)
        if len(b) < 64:
            return None
        skip = 0
        for x in _JPG_FF.finditer(b, 0, len(b) - 3):
            mark, at = x[1][0], x.end()
            if at <= skip or not mark or 0xD0 <= mark <= 0xD7:
                continue
            if mark not in _JPG_PARTS:
                return mark == 0xD9
            skip = at + struct.unpack('>H', b[at:at + 2])[0]
        pos += max(len(b) - 4, skip)
    return None


def _jpg(r):
    pos = 2
    for _ in range(80):
        h = r.at(pos, 4)
        if len(h) < 4:
            return ''
        if h[0] != 0xFF:
            return 'a part of it is overwritten' if r.random_at(pos) else ''
        if h[1] == 0xFF:
            pos += 1
            continue
        if h[1] == 0xDA:
            break
        if h[1] == 0xD9:
            return ''
        pos += 2 + (0 if h[1] in range(0xD0, 0xD8) or h[1] == 1 else struct.unpack('>H', h[2:])[0])
    else:
        return ''
    # The picture itself. In it, FF is followed by 00 or a restart mark; anything else is a mark, and those are few.
    # Behind its end there may be anything: phones put a short film there.
    bad = 0
    room = r.size - pos
    start = pos + 2 + struct.unpack('>H', h[2:])[0]
    for share in (0.0, 0.05, 0.2, 0.4, 0.6, 0.8):
        b = r.at(pos + 12 + int(room * share), 16384)
        after = [x[0] for x in _JPG_FF.findall(b)]
        wrong = sum(1 for x in after if x and not 0xD0 <= x <= 0xD7)
        if b'\xff\xd9' in b and wrong < 12:
            break                                           # the end of the picture; what follows may be a film or anything
        if len(after) >= 20 and wrong > len(after) * 0.5:
            bad += 1
            if bad == 1 and _jpg_ends(r, start, pos + 12 + int(room * share) + 16384):
                break
            if bad == 2 or not share:
                return 'a part of it is overwritten'
    return ''


def _boxes(r):
    """MP4, MOV and HEIC: boxes one after the other, each with its length and a name of four letters."""
    pos = 0
    for _ in range(400):
        h = r.at(pos, 16)
        if len(h) < 8:
            return ''
        n, kind = struct.unpack('>I4s', h[:8])
        if n == 1 and len(h) == 16:
            n = struct.unpack('>Q', h[8:])[0]
        named = re.fullmatch(rb'[A-Za-z0-9 _\xa9-]{4}', kind)
        if not named:
            return 'a part of it is overwritten' if r.random_at(pos) else ''
        if kind == b'moov':
            inner, end = pos + 8, pos + n
            for _ in range(200):
                if inner + 8 > min(end, r.size):
                    break
                m, k = struct.unpack('>I4s', r.at(inner, 8).ljust(8, b'\0'))
                if not re.fullmatch(rb'[A-Za-z0-9 _\xa9-]{4}', k):
                    if r.random_at(inner):
                        return 'a part of it is overwritten'
                    break
                if m < 8:
                    break
                inner += m
        if n < 8:
            return ''
        pos += n
    return ''


def _ole(r):
    """Word, Excel and PowerPoint files of the old kind: the start says where the list of contents is."""
    h = r.at(0, 76)
    if len(h) < 76 or struct.unpack_from('<H', h, 30)[0] not in (9, 12):
        return ''
    at = (struct.unpack_from('<I', h, 48)[0] + 1) << struct.unpack_from('<H', h, 30)[0]
    b = r.at(at, 20)
    if len(b) == 20 and b[:20] != 'Root Entry'.encode('utf-16-le') and not b.startswith(b'R\0'):
        return 'its list of contents is overwritten' if r.random_at(at) else ''
    return ''


def _7z(r):
    h = r.at(0, 32)
    if len(h) < 32:
        return ''
    at, n, crc = struct.unpack_from('<QQI', h, 12)
    if not 0 < n <= (2 << 20) or 32 + at + n > r.size:
        return ''
    return 'its list of contents is overwritten' if zlib.crc32(r.at(32 + at, n)) != crc and r.random_at(32 + at) else ''


_OBJ = re.compile(rb'\s*\d+\s+\d+\s+obj\b')


def _pdf(r):
    tail = r.at(max(0, r.size - 4096), 4096)
    m = None
    for m in re.finditer(rb'startxref\s+(\d+)\s', tail):
        pass
    at = int(m.group(1)) if m else 0
    x = r.at(at, 200000) if m else b''                          # without an end it may only be cut short
    if not x.lstrip().startswith(b'xref'):
        if x and not _OBJ.match(x[:60]) and r.random_at(at):
            return 'its list of contents is overwritten'
    else:
        rows = [int(o) for o in re.findall(rb'(\d{10}) \d{5} n', x) if int(o)]
        for o in rows[::max(1, len(rows) // 40)]:
            if not _OBJ.match(r.at(max(0, o - 2), 40)[0 if o < 2 else 2:]) and r.random_at(o):
                return 'a part of it is overwritten'
    # each piece says how long it is, and "endstream" follows it (a /Length in the object before it is something else)
    whole = r.at(0, 3 << 20)
    for i, s in enumerate(re.finditer(rb'/Length\s+(\d+)(?!\d|\s+\d+\s+R)(?:(?!endobj)[^\0]){0,400}?\bstream\r?\n', whole)):
        end = s.end() + int(s.group(1))
        after = r.at(end, 4096)
        if len(after) == 4096 and b'endstream' not in after[:64] and entropy(after) > RANDOM \
                and b'endstream' not in r.at(max(0, end - 64), 64):
            return 'a part of it is overwritten'
        if i >= 40:
            break
    return ''


def _text(r):
    # Only for a file that starts as plain text. Game saves named .json and text in other writing systems are left alone.
    if sum(1 for x in r.at(0, 4096) if 32 <= x < 127 or x in (9, 10, 13)) < 4096 * 0.8:
        return ''
    for share in (0.25, 0.5, 0.75, 1.0):
        b = r.at(min(int(r.size * share), r.size - 8192), 8192)
        for part in (b[:4096], b[4096:]):
            if len(part) == 4096 and sum(1 for x in part if 32 <= x < 127 or x in (9, 10, 13)) < 4096 * 0.6 and entropy(part) > 7.7:
                return 'a part of it is overwritten'
    return ''


CHECKS = {_zip: ('docx', 'xlsx', 'pptx', 'odt', 'ods', 'odp', 'zip', 'epub', 'vsdx'), _png: ('png',), _jpg: ('jpg', 'jpeg'),
          _boxes: ('mp4', 'mov', 'm4a', 'heic'), _ole: ('doc', 'xls', 'ppt', 'msg', 'vsd'), _7z: ('7z',), _pdf: ('pdf',),
          _text: ('txt', 'csv', 'md', 'json', 'xml', 'html', 'htm', 'py', 'js', 'ini', 'log', 'tex', 'srt', 'rtf')}
CHECK_OF = {e: f for f, exts in CHECKS.items() for e in exts}
STARTS = {_zip: (b'PK\x03\x04',), _png: (b'\x89PNG\r\n\x1a\n',), _jpg: (b'\xff\xd8\xff',), _ole: (b'\xd0\xcf\x11\xe0',), _7z: (b"7z\xbc\xaf'\x1c",),
          _pdf: (b'%PDF',)}


PICTURES = ('png', 'jpg', 'jpeg')
CAN_BE_WHOLE = PICTURES + ('docx', 'xlsx', 'pptx', 'odt', 'ods', 'odp', 'epub', 'vsdx', 'docm', 'xlsm', 'pptm', 'dotx', 'dotm', 'xltx',
                           'xltm', 'potx', 'potm', 'ppsx', 'ppsm', 'xlsb')          # the kinds whole() can say yes to


def _whole_zip(b):
    with zipfile.ZipFile(io.BytesIO(b)) as z:
        parts = z.infolist()
        if not {'[Content_Types].xml', 'mimetype'} & {p.filename for p in parts}:
            return False                                        # some other zip: what is inside could be scrambled itself
        if any(p.flag_bits & 1 or p.compress_type not in (0, 8) for p in parts) or sum(p.file_size for p in parts) > 4 * OUT_MAX:
            return False
        return z.testzip() is None                              # unpacks every part and compares its checksum


def _whole_png(b):
    pos = 8
    while pos + 12 <= len(b):
        n, kind = struct.unpack_from('>I4s', b, pos)
        end = pos + 12 + n
        if end > len(b) or zlib.crc32(b[pos + 4:end - 4]) != struct.unpack_from('>I', b, end - 4)[0]:
            return False
        if kind == b'IEND':
            return True
        pos = end
    return False


def _between_scans(mark, d):
    """Is this piece one that may stand after the first scan of a picture, and is it built as it must be? Its length says
    where to go on, so a chance match in random bytes would jump over the rest of the damage."""
    if mark == 0xDA:
        return 1 <= d[0] <= 4 and len(d) == 4 + 2 * d[0]
    if mark == 0xC4:
        at = 0
        while at < len(d) and not d[at] & 0xEE:
            at += 17 + sum(d[at + 1:at + 17])
        return at == len(d) > 0
    if mark == 0xDB:
        return len(d) % 65 == 0 and len(d) > 0 and max(d[::65]) < 4
    return mark in (0xDC, 0xDD) and len(d) == 2


def _whole_jpg(b):
    """In a picture every FF is followed by 00, a restart mark (when it says that it has them) or a well-built piece, up
    to its closing mark. In 4 KB of random bytes there are about 16 FFs, and hardly ever does that hold for all of them."""
    pos, scans, restarts = 2, 0, False
    while True:
        at = b.find(b'\xff', pos)
        if at < 0 or not scans and at != pos:
            return False
        mark = b[at + 1:at + 65].lstrip(b'\xff')[:1]
        if not mark:
            return False
        pos = b.index(mark, at + 1) + 1
        mark = mark[0]
        if scans and (not mark or restarts and 0xD0 <= mark <= 0xD7):
            continue
        if mark == 0xD9:
            rest = b[pos:pos + 1024]                            # a film or a second picture may follow, not random bytes
            return scans > 0 and (rest.startswith(b'\xff\xd8') or rest[4:8] == b'ftyp' or entropy(rest) < 6.5)
        n = struct.unpack_from('>H', b, pos)[0]
        if not (_between_scans(mark, b[pos + 2:pos + n]) if scans else mark in _JPG_PARTS or 0xC0 <= mark <= 0xCF):
            return False
        restarts |= mark == 0xDD
        scans += mark == 0xDA
        pos += n


def whole(kind, b):
    """True only when these contents of a file of this kind could be checked all the way through: every part of a .docx,
    .xlsx, .odt or .epub and every piece of a .png against its checksum, and all the picture data of a .jpg. False also
    means that Ellis cannot tell, as for a text file."""
    try:
        if kind in PICTURES:
            return _whole_png(b) if b.startswith(b'\x89PNG\r\n\x1a\n') else b.startswith(b'\xff\xd8\xff') and _whole_jpg(b)
        return b.startswith(b'PK\x03\x04') and _whole_zip(b)
    except (zipfile.BadZipFile, zlib.error, OSError, ValueError, struct.error, IndexError, OverflowError, MemoryError, RuntimeError, EOFError):
        return False


def broken(kind, f):
    """Why the file `f` (open for reading bytes) of this kind ('jpg', 'docx' ...) is damaged further in, or ''. Its
    start is looks_encrypted()'s business: a file that starts like another kind is followed as that kind."""
    try:
        r = Reader(f)
        if r.size <= 8192:
            return ''
        head = r.at(0, 16)
        check = next((c for c, ms in STARTS.items() if head.startswith(ms)), None)
        if check is None:
            check = _boxes if head[4:8] == b'ftyp' else CHECK_OF.get(kind)
            if check in STARTS or (check is _boxes and head[4:8] not in (b'ftyp', b'moov', b'mdat', b'wide', b'free', b'skip')):
                return ''
        return check(r) if check else ''
    except (OSError, ValueError, struct.error, IndexError, OverflowError, MemoryError):
        return ''
