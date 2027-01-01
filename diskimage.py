# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Riza Karlsen
"""Lists and reads the files inside a virtual hard disk image (.vhd, .vhdx) without mounting it.

Three layers, each read straight from the bytes of the image:
  1. the image format: a fixed VHD (the disk, then a 512-byte footer), a dynamic VHD (blocks found through a table)
     or a VHDX (blocks found through its region table, metadata and block table);
  2. the partition table: MBR (with logical drives), GPT, or none at all;
  3. the file system of each partition: FAT12/16/32, exFAT or NTFS.
Anything else (another file system, BitLocker, a disk that depends on a parent image) is reported in `notes`, so the
caller can say it was not checked. Nothing is written, mounted or run, and every loop has a limit: the images this
reads are expected to be hostile.
"""
import struct
import uuid

MB = 1024 * 1024
MAX_FILES = 5000            # files listed per image
MAX_STEPS = 3000000         # folder entries, clusters and file records looked at per image
MAX_MFT = 64 * MB           # of an NTFS file table
DIR_BYTES = 4 * MB          # of one folder
GPT_LINES = 1024            # of a table of partitions; Windows makes 128

_GUID = lambda s: uuid.UUID(s).bytes_le
VHDX_BAT, VHDX_META = _GUID('2dc27766-f623-4200-9d64-115e9bfd4a08'), _GUID('8b7ca206-4790-4b9a-b8fe-575f050f886e')
VHDX_FILE, VHDX_SIZE = _GUID('caa16737-fa36-4d43-b3b6-33f0aa44e76b'), _GUID('2fa54224-cd1b-4876-b211-5dbed83bf4b8')
VHDX_SECTOR = _GUID('8141bf1d-a96f-4709-ba47-f233a8faab5f')
GPT_RESERVED = _GUID('e3c9e316-0b5c-4db8-817d-f92df00215ae')        # Microsoft reserved partition: holds no files

WOF_TAG, WOF_STREAM = 0x80000017, 'WofCompressedData'.encode('utf-16-le')     # a file packed with "compact /exe"

NOTE_PARENT = 'the disk image only holds the changes to another disk image, so not everything in it could be checked'
NOTE_LOG = 'the disk image was not closed properly, so its latest changes may not have been checked'
NOTE_FORMAT = 'part of the disk image is in a format Ellis does not open (not FAT, exFAT or NTFS), so its files were not checked'
NOTE_LOCKED = 'part of the disk image is encrypted (BitLocker), so its files could not be checked'
NOTE_NOTHING = 'no file system Ellis can read was found in the disk image, so its contents were not checked'
NOTE_DAMAGED = 'part of the disk image is damaged, so not all of it was checked'
NOTE_DEEP = 'folders nested more than 16 deep in the disk image were not opened'
NOTE_PARTS = 'the disk image has more partitions than Ellis reads, so not all of it was checked'
NOTE_RECORDS = 'the disk image holds more files than Ellis lists in one scan, so not all of it was checked'
NOTE_BIG_FOLDER = 'a folder in the disk image is larger than Ellis reads, so not all of it was checked'


class Unreadable(Exception):
    """The image (or one file in it) cannot be read by this module."""


class _Stop(Exception):
    """A limit was reached."""


class _Work:
    def __init__(self, expired):
        self.steps, self.expired, self.check = 0, expired, 2000

    def tick(self, n=1):
        self.steps += n
        if self.steps > MAX_STEPS:
            raise _Stop
        if self.steps >= self.check:
            self.check = self.steps + 2000
            if self.expired():
                raise _Stop


def _u16(b, o):
    return struct.unpack_from('<H', b, o)[0]


def _u32(b, o):
    return struct.unpack_from('<I', b, o)[0]


def _u64(b, o):
    return struct.unpack_from('<Q', b, o)[0]


def _pow2(n, lo, hi):
    return lo <= n <= hi and n & (n - 1) == 0


# ----------------------------------------------------------------------------- 1. the image: where the disk's bytes are
class _Disk:
    """The disk inside the image. where(i) gives the place in the file of block i, or None for a block that was
    never written (it reads as zeros, as does anything the file is too short to hold)."""
    def __init__(self, data, size, block, where, sector=512):
        self.data, self.size, self.block, self.where, self.sector = data, size, block, where, sector

    def read(self, off, n):
        if off < 0 or n <= 0 or off >= self.size:
            return b''
        n = min(n, self.size - off)
        out = []
        while n > 0:
            i, o = divmod(off, self.block)
            take = min(n, self.block - o)
            pos = self.where(i)
            piece = bytes(self.data[pos + o:pos + o + take]) if pos is not None else b''
            out.append(piece if len(piece) == take else piece + bytes(take - len(piece)))
            off += take
            n -= take
        return out[0] if len(out) == 1 else b''.join(out)


def vhd_footer(data):
    """The footer a VHD ends with (512 bytes; 511 in images from very old tools), or b''."""
    n = len(data)
    for size in (512, 511):
        if n >= size and bytes(data[n - size:n - size + 8]) == b'conectix':
            return bytes(data[n - size:n])
    return b''


def is_image(data):
    return bytes(data[:8]) in (b'conectix', b'vhdxfile') or bool(vhd_footer(data))


def raw_start(data):
    """True when the bytes start like a bare disk or volume with no VHD wrapping around it: a FAT, exFAT, NTFS or
    BitLocker volume, a GPT disk, or an MBR disk whose partition holds one of those. Strict on purpose: it decides
    whether a .img or .bin file is opened as a disk."""
    b = bytes(data[:1024])
    if len(b) < 512:
        return False
    if _fs_kind(b[:512]):
        return True
    if b[510:512] != b'\x55\xaa':
        return False
    if b[512:520] == b'EFI PART':
        return True
    for i in range(4):
        e = b[446 + 16 * i:462 + 16 * i]
        if e[4] and e[0] in (0, 0x80):
            start = _u32(e, 8) * 512
            if 0 < start < len(data) and _fs_kind(bytes(data[start:start + 512])):
                return True
    return False


def open_image(data):
    """-> (disk, notes). Raises Unreadable when the image's own structures cannot be followed."""
    notes = []
    try:
        if bytes(data[:8]) == b'vhdxfile':
            return _open_vhdx(data, notes), notes
        tail = vhd_footer(data)
        foot = tail or bytes(data[:512])            # Windows goes by the footer; the copy at the start is its backup
        if foot[:8] != b'conectix' or len(foot) < 64:
            raise Unreadable('not a disk image')
        kind = struct.unpack_from('>I', foot, 60)[0]
        if kind in (3, 4):
            return _open_dynamic_vhd(data, foot, kind, notes), notes
        if not tail or len(data) <= len(tail):
            raise Unreadable('no disk in the image')
        size = len(data) - len(tail)
        return _Disk(data, size, size, lambda i: 0), notes    # a fixed disk is one block: the file from its start
    except (struct.error, IndexError, ValueError, KeyError, OverflowError) as e:
        raise Unreadable(e.__class__.__name__)


def _open_dynamic_vhd(data, foot, kind, notes):
    size, at = struct.unpack_from('>Q', foot, 48)[0], struct.unpack_from('>Q', foot, 16)[0]
    head = bytes(data[at:at + 1024]) if at < len(data) else b''
    if head[:8] != b'cxsparse':
        raise Unreadable('no block table')
    table_at, _ver, entries, block = struct.unpack_from('>QIII', head, 16)
    if not _pow2(block, 4096, 256 * MB) or not 0 < size <= 1 << 46:
        raise Unreadable('block size')
    entries = min(entries, -(-size // block), 4 * MB)
    table = bytes(data[table_at:table_at + 4 * entries]) if table_at < len(data) else b''
    bitmap = -(-(block // 512 // 8) // 512) * 512           # each block starts with a map of its sectors

    def where(i):
        if 4 * i + 4 > len(table):
            return None
        e = struct.unpack_from('>I', table, 4 * i)[0]
        return None if e == 0xffffffff else e * 512 + bitmap
    if kind == 4:
        notes.append(NOTE_PARENT)
    return _Disk(data, size, block, where)


def _open_vhdx(data, notes):
    regions = {}
    for base in (0x30000, 0x40000):                         # the region table, and its copy
        t = bytes(data[base:base + 0x10000])
        if t[:4] != b'regi':
            continue
        for k in range(min(_u32(t, 8), 2047)):
            e = t[16 + 32 * k:48 + 32 * k]
            if len(e) < 32:
                break
            regions.setdefault(e[:16], (_u64(e, 16), _u32(e, 24)))
        if VHDX_BAT in regions and VHDX_META in regions:
            break
    if VHDX_BAT not in regions or VHDX_META not in regions:
        raise Unreadable('no region table')
    at, ln = regions[VHDX_META]
    meta = bytes(data[at:at + min(ln, MB)]) if at < len(data) else b''
    if meta[:8] != b'metadata':
        raise Unreadable('no metadata')
    items = {}
    for k in range(min(_u16(meta, 10), 2047)):
        e = meta[32 + 32 * k:64 + 32 * k]
        if len(e) < 32:
            break
        items.setdefault(e[:16], meta[_u32(e, 16):_u32(e, 16) + min(_u32(e, 20), 64)])
    block, flags = struct.unpack_from('<II', items[VHDX_FILE])
    size, sector = _u64(items[VHDX_SIZE], 0), _u32(items[VHDX_SECTOR], 0)
    if not _pow2(block, MB, 256 * MB) or sector not in (512, 4096) or not 0 < size <= 1 << 46:
        raise Unreadable('block size')
    ratio = (1 << 23) * sector // block                     # after this many blocks the table has an entry of its own
    blocks = -(-size // block)
    at, ln = regions[VHDX_BAT]
    table = bytes(data[at:at + min(ln, 8 * (blocks + blocks // ratio + 1), 32 * MB)]) if at < len(data) else b''

    def where(i):
        k = i + i // ratio
        if 8 * k + 8 > len(table):
            return None
        e = _u64(table, 8 * k)
        return (e >> 20) * MB if e & 7 in (6, 7) else None
    if flags & 2:
        notes.append(NOTE_PARENT)
    heads = [h for h in (bytes(data[o:o + 64]) for o in (0x10000, 0x20000)) if h[:4] == b'head' and len(h) == 64]
    if heads and max(heads, key=lambda h: _u64(h, 8))[48:64] != bytes(16):
        notes.append(NOTE_LOG)                              # changes still waiting in the image's log are not applied here
    return _Disk(data, size, block, where, sector)


# ----------------------------------------------------------------------------- 2. partitions
def _fs_kind(b):
    if len(b) < 512:
        return ''
    tag = b[3:11]
    if tag == b'NTFS    ':
        return 'ntfs'
    if tag == b'EXFAT   ':
        return 'exfat'
    if tag == b'-FVE-FS-':
        return 'locked'
    if b[0] in (0xeb, 0xe9) and _pow2(_u16(b, 11), 512, 4096) and _pow2(b[13], 1, 128) and _u16(b, 14) and b[16] in (1, 2) \
            and (_u16(b, 22) or _u32(b, 36)):
        return 'fat'
    return ''


def _volumes(disk, notes):
    """Where each partition starts, in bytes. A disk formatted without a partition table is one volume at 0. Its first sector can
    look like both, though, and Windows need not choose the one that this module would: then both are read."""
    b = disk.read(0, 512)
    if _fs_kind(b):
        return [0] + [s for s in _partitions(disk, b, []) if s and _fs_kind(disk.read(s, 512))]
    return _partitions(disk, b, notes)


def _partitions(disk, b, notes):
    ss, out = disk.sector, []

    def more():
        if NOTE_PARTS not in notes:
            notes.append(NOTE_PARTS)

    def gpt():
        h = disk.read(ss, 512)
        if h[:8] != b'EFI PART':
            return False
        size = _u32(h, 84)
        if not 128 <= size <= 1024:
            return True
        if _u32(h, 80) > GPT_LINES:
            more()
        table = disk.read(_u64(h, 72) * ss, min(_u32(h, 80), GPT_LINES) * size)
        for i in range(0, len(table) - size + 1, size):
            e = table[i:i + size]
            if e[:16] not in (bytes(16), GPT_RESERVED):
                out.append(_u64(e, 32) * ss)
        return True
    if len(b) < 512 or b[510:512] != b'\x55\xaa':
        gpt()
        return out
    for i in range(4):
        e = b[446 + 16 * i:462 + 16 * i]
        kind, start = e[4], _u32(e, 8)
        if kind == 0xee and gpt():
            return out
        if kind in (0x05, 0x0f, 0x85):                      # extended partition: a chain of logical drives
            nxt = 0
            for _ in range(32):
                x = disk.read((start + nxt) * ss, 512)
                if len(x) < 512 or x[510:512] != b'\x55\xaa':
                    break
                if x[446 + 4]:
                    out.append((start + nxt + _u32(x, 446 + 8)) * ss)
                nxt = _u32(x, 462 + 8)
                if not x[462 + 4] or not nxt:
                    break
            else:
                more()
        elif kind:
            out.append(start * ss)
    return out


def _read_extents(disk, base, extents, want, work):
    """The bytes of a file stored in pieces: extents are [offset in the volume or None for a hole, length]."""
    out, got = [], 0
    for off, ln in extents:
        if got >= want:
            break
        take = min(ln, want - got)
        work.tick(1 + take // 65536)
        piece = b'' if off is None else disk.read(base + off, take)
        out.append(piece if len(piece) == take else piece + bytes(take - len(piece)))
        got += take
    return b''.join(out)


def _add(out, path, size, hidden, read):
    out.append((path, size, hidden, read))
    if len(out) > MAX_FILES:
        raise _Stop


# ----------------------------------------------------------------------------- 3a. FAT12, FAT16, FAT32
def _fat_files(disk, base, b, prefix, out, work, notes):
    bps, spc, rsv, nfat, rootn = _u16(b, 11), b[13], _u16(b, 14), b[16], _u16(b, 17)
    total = _u16(b, 19) or _u32(b, 32)
    fsz = _u16(b, 22) or _u32(b, 36)
    root_at = rsv + nfat * fsz
    first = root_at + (rootn * 32 + bps - 1) // bps
    nclus = max(0, total - first) // spc
    # Windows takes a volume whose 16-bit table size is 0 for FAT32, however few clusters it has
    bits = 32 if not _u16(b, 22) else 12 if nclus < 4085 else 16
    csz = bps * spc
    fat = disk.read(base + rsv * bps, min(fsz * bps, 32 * MB))

    def nxt(c):
        if bits == 12:
            o = c + c // 2
            if o + 2 > len(fat):
                return 0
            v = _u16(fat, o)
            return v >> 4 if c & 1 else v & 0xfff
        o = c * (bits // 8)
        if o + 4 > len(fat):
            return 0
        return _u16(fat, o) if bits == 16 else _u32(fat, o) & 0x0fffffff

    def chain(c, want):
        ext, n = [], 0
        while 2 <= c < nclus + 2 and n < want:               # a chain that loops ends when `want` bytes are mapped
            work.tick()
            off = (first + (c - 2) * spc) * bps
            if ext and ext[-1][0] + ext[-1][1] == off:
                ext[-1][1] += csz
            else:
                ext.append([off, csz])
            n += csz
            c = nxt(c)
        return ext

    def read_file(c, size):
        return lambda cap: _read_extents(disk, base, chain(c, min(size, cap)), min(size, cap), work)
    seen = set()

    def walk(raw, path, lvl):
        long = []
        for i in range(0, len(raw) - 31, 32):
            e = raw[i:i + 32]
            work.tick()
            if e[0] == 0:
                break
            attr = e[11]
            if e[0] == 0xe5:                                # a deleted entry
                long = []
                continue
            if attr & 0x3f == 0x0f:                         # one piece of a long name; the pieces come last one first
                long.append((e[13], e[1:11] + e[14:26] + e[28:32]))
                continue
            pieces, long = long, []
            if attr & 0x08 or e[0] == 0x2e:                 # the volume's label, "." and ".."
                continue
            short = e[0:11]
            stem, ext3 = short[0:8].rstrip(b' '), short[8:11].rstrip(b' ')
            name = (stem + (b'.' + ext3 if ext3 else b'')).decode('latin1')
            s = 0
            for ch in short:
                s = (((s & 1) << 7) + (s >> 1) + ch) & 0xff
            if pieces and all(p[0] == s for p in pieces):   # Windows drops a long name whose check value is wrong
                full = b''.join(p[1] for p in reversed(pieces)).decode('utf-16-le', 'replace').split('\x00')[0]
                name = full.rstrip('￿') or name
            c = _u16(e, 26) | (_u16(e, 20) << 16 if bits == 32 else 0)
            if attr & 0x10:
                if lvl >= 16:
                    if NOTE_DEEP not in notes:
                        notes.append(NOTE_DEEP)
                elif c not in seen:                         # a folder that lists itself or an earlier folder
                    seen.add(c)
                    walk(_read_extents(disk, base, chain(c, DIR_BYTES), DIR_BYTES, work), path + name + '/', lvl + 1)
            else:
                size = _u32(e, 28)
                _add(out, path + name, size, bool(attr & 2), read_file(c, size))
    if bits == 32:
        root = _u32(b, 44)
        seen.add(root)
        walk(_read_extents(disk, base, chain(root, DIR_BYTES), DIR_BYTES, work), prefix, 0)
    else:
        walk(disk.read(base + root_at * bps, min(rootn * 32, DIR_BYTES)), prefix, 0)


# ----------------------------------------------------------------------------- 3b. exFAT
def _exfat_files(disk, base, b, prefix, out, work, notes):
    fat_at, fat_len, heap, nclus, root = struct.unpack_from('<IIIII', b, 80)
    if not 9 <= b[108] <= 12 or b[109] > 25 - b[108]:
        raise ValueError('sector size')
    bps = 1 << b[108]
    csz = bps << b[109]
    fat = disk.read(base + fat_at * bps, min(fat_len * bps, 32 * MB))

    def extents(c, want, in_a_row):
        if in_a_row:                                        # stored in one piece: the table is not used
            return [[heap * bps + (c - 2) * csz, -(-want // csz) * csz]] if 2 <= c < nclus + 2 else []
        ext, n = [], 0
        while 2 <= c < nclus + 2 and n < want:
            work.tick()
            off = heap * bps + (c - 2) * csz
            if ext and ext[-1][0] + ext[-1][1] == off:
                ext[-1][1] += csz
            else:
                ext.append([off, csz])
            n += csz
            c = _u32(fat, 4 * c) if 4 * c + 4 <= len(fat) else 0
        return ext

    def read_file(c, size, in_a_row):
        return lambda cap: _read_extents(disk, base, extents(c, min(size, cap), in_a_row), min(size, cap), work)
    seen = {root}

    def walk(raw, path, lvl):
        """raw: the folder's entries, one more than DIR_BYTES holds when the folder is larger than that."""
        i = 0
        while i + 32 <= len(raw):
            work.tick()
            kind = raw[i]
            if kind == 0:
                break
            if kind != 0x85:                                # not the first entry of a file: the label, the map, a deleted file
                i += 32
                continue
            attr = _u16(raw, i + 4)
            sec = raw[i + 32:i + 32 + 32 * raw[i + 1]]
            i += 32 + len(sec)
            if len(sec) < 64 or sec[0] != 0xc0:
                continue
            flags, c, size = sec[1], _u32(sec, 20), _u64(sec, 24)
            name = b''.join(sec[k + 2:k + 32] for k in range(32, len(sec) - 31, 32) if sec[k] == 0xc1)
            name = name.decode('utf-16-le', 'replace')[:sec[3]] or '?'
            if attr & 0x10:
                if lvl >= 16:
                    if NOTE_DEEP not in notes:
                        notes.append(NOTE_DEEP)
                elif c not in seen:
                    seen.add(c)
                    want = min(size, DIR_BYTES + 32)
                    walk(_read_extents(disk, base, extents(c, want, flags & 2), want, work), path + name + '/', lvl + 1)
            else:
                _add(out, path + name, size, bool(attr & 2), read_file(c, size, flags & 2))
        else:                                               # no end mark in what was read
            if len(raw) > DIR_BYTES and NOTE_BIG_FOLDER not in notes:
                notes.append(NOTE_BIG_FOLDER)
    want = DIR_BYTES + 32
    walk(_read_extents(disk, base, extents(root, want, False), want, work), prefix, 0)


# ----------------------------------------------------------------------------- 3c. NTFS
def _ntfs_files(disk, base, b, prefix, out, work, notes):
    bps, spc = _u16(b, 11), b[13]
    csz = bps * (1 << (256 - spc) if spc > 128 else spc)
    raw_size = struct.unpack_from('<b', b, 64)[0]
    rsz = 1 << -raw_size if -32 < raw_size < 0 else raw_size * csz
    if not _pow2(bps, 512, 4096) or not _pow2(csz, 512, 2 * MB) or not _pow2(rsz, 512, 65536):
        raise ValueError('sizes')

    def record(raw):
        """One file record with the last two bytes of each of its sectors put back (they are swapped for a check
        value on disk), or None when it is not a record or the check fails."""
        if len(raw) < rsz or raw[:4] != b'FILE':
            return None
        at, n = _u16(raw, 4), _u16(raw, 6)
        if n < 1 or at + 2 * n > rsz:
            return None
        raw = bytearray(raw)
        for k in range(1, n):
            p = k * 512 - 2
            if p + 2 > rsz:
                break
            if raw[p:p + 2] != raw[at:at + 2]:
                return None
            raw[p:p + 2] = raw[at + 2 * k:at + 2 * k + 2]
        return bytes(raw)

    def attributes(rec):
        o = _u16(rec, 20)
        for _ in range(64):
            if o + 16 > len(rec):
                return
            kind, ln = _u32(rec, o), _u32(rec, o + 4)
            if kind == 0xffffffff or ln < 16 or o + ln > len(rec):
                return
            yield kind, rec[o:o + ln]
            o += ln

    def runs(a):
        """Where a file's contents are: runs of clusters, each placed relative to the one before."""
        ext, lcn, p = [], 0, _u16(a, 32)
        while p < len(a) and a[p] and len(ext) < 8192:
            work.tick()
            nl, no = a[p] & 15, a[p] >> 4
            p += 1
            if not 0 < nl <= 8 or no > 8 or p + nl + no > len(a):
                raise ValueError('run list')
            ln = int.from_bytes(a[p:p + nl], 'little')
            p += nl
            if no:
                lcn += int.from_bytes(a[p:p + no], 'little', signed=True)
                p += no
                if lcn < 0:
                    raise ValueError('run list')
                ext.append([lcn * csz, ln * csz])
            else:
                ext.append([None, ln * csz])                # a hole: reads as zeros
        return ext
    rec0 = record(disk.read(base + _u64(b, 48) * csz, rsz))
    if rec0 is None:
        raise ValueError('file table')
    table = next((a for k, a in attributes(rec0) if k == 0x80 and a[8] and not a[9]), None)
    if table is None:
        raise ValueError('file table')
    size = _u64(table, 48)
    if size > MAX_MFT and NOTE_RECORDS not in notes:
        notes.append(NOTE_RECORDS)
    mft = _read_extents(disk, base, runs(table), min(size, MAX_MFT), work)
    if len(mft) < min(size, MAX_MFT) and NOTE_DAMAGED not in notes:
        notes.append(NOTE_DAMAGED)                          # the rest of the table is listed somewhere this does not follow
    names, short, files, parts, packed, streams = {}, {}, {}, {}, set(), set()
    for n in range(len(mft) // rsz):
        work.tick()
        rec = record(mft[n * rsz:(n + 1) * rsz])
        if rec is None or not _u16(rec, 22) & 1:            # not a record, or a deleted file
            continue
        owner = _u64(rec, 32) & 0xffffffffffff or n         # a record that continues another file's record
        hidden = False
        for kind, a in attributes(rec):
            try:
                if a[8] == 0:
                    body = a[_u16(a, 20):_u16(a, 20) + _u32(a, 16)]
                if kind == 0x10 and a[8] == 0 and len(body) >= 36:
                    hidden = bool(_u32(body, 32) & 2)
                elif kind == 0x30 and a[8] == 0 and len(body) >= 66:
                    # A file has one name for each folder entry that leads to it (hard links). 2 marks the short 8.3
                    # name, used only if there is no other.
                    (short if body[65] == 2 else names).setdefault(owner, []).append(
                        (_u64(body, 0) & 0xffffffffffff, body[66:66 + 2 * body[64]].decode('utf-16-le', 'replace')))
                elif kind == 0xc0:
                    if a[8]:                                # normally in the record itself, but it may be elsewhere
                        body = _read_extents(disk, base, runs(a), 4, work)
                    if len(body) >= 4 and _u32(body, 0) == WOF_TAG:
                        packed.add(owner)
                elif kind == 0x80 and a[9]:                 # a side stream
                    if a[_u16(a, 10):_u16(a, 10) + 2 * a[9]] == WOF_STREAM:
                        streams.add(owner)
                elif kind == 0x80:                          # the file's contents
                    if a[8] == 0:
                        parts.setdefault(owner, []).append((0, body, None, 0))
                    else:
                        # (where it lies is worked out when it is read: a small image can claim millions of pieces)
                        parts.setdefault(owner, []).append((_u64(a, 16), a, _u64(a, 48), _u16(a, 12)))
            except (struct.error, IndexError, ValueError):
                parts.setdefault(owner, []).append((0, None, 0, 0))
        if owner == n:
            if not _u16(rec, 22) & 2 and n >= 16:           # records 0-15 are the file system's own
                files[n] = hidden
    for n, only in short.items():
        names.setdefault(n, only)

    def empty(p):
        """Does this piece of a file have no place on the disk?"""
        try:
            return p[1] is not None and p[2] is not None and all(e[0] is None for e in runs(p[1]))
        except ValueError:
            return False

    def path_of(parent, nm):
        bits, cur = [nm], None
        for _ in range(63):
            if parent == 5 or parent == cur or parent not in names:
                break
            cur = parent
            parent, nm = names[cur][0]
            bits.append(nm)
        return '/'.join(reversed(bits))

    def read_file(pieces, size, squeezed):
        def read(cap):
            if squeezed:                                    # only a hole is left where the contents should be
                raise Unreadable('compressed by Windows')
            want = min(size, cap)
            first = pieces[0]
            if first[1] is None:
                raise Unreadable('damaged record')
            if first[2] is None:
                return bytes(first[1][:want])
            if any(p[3] & 0x40ff for p in pieces):
                raise Unreadable('compressed or encrypted')
            ext = []
            for p in pieces:
                ext += runs(p[1])
            if sum(e[1] for e in ext) < want:
                raise Unreadable('not all of the file could be found')
            return _read_extents(disk, base, ext, want, work)
        return read
    for n, hidden in files.items():
        pieces = sorted(parts.get(n, ()), key=lambda p: p[0])
        if not pieces:
            continue
        first = pieces[0]
        size = len(first[1]) if first[2] is None and first[1] is not None else first[2] or 0
        if n not in names and size and NOTE_DAMAGED not in notes:
            notes.append(NOTE_DAMAGED)
        # The mark is what makes Windows unpack the side stream. Without it the stream means nothing as long as the file has
        # contents of its own; it only tells why they are missing.
        gone = n in streams and all(empty(p) for p in pieces)
        read = read_file(pieces, size, n in packed or gone)     # one for all its names: the caller can tell it is one file
        for parent, nm in dict.fromkeys(names.get(n, ())):
            _add(out, prefix + path_of(parent, nm), size, hidden, read)


# ----------------------------------------------------------------------------- all together
_READERS = {'fat': _fat_files, 'exfat': _exfat_files, 'ntfs': _ntfs_files}


def files_in(data, expired=lambda: False, raw=False):
    """-> (files, notes). files: [(path inside the image, size, hidden, read)], where read(cap) returns up to `cap`
    bytes of the file or raises. notes: plain sentences about anything that could not be checked.
    raw=True: the bytes are the disk itself (a .img made by a disk-copying tool), with no VHD or VHDX around it.
    Raises Unreadable when the image itself cannot be followed."""
    disk, notes = (_Disk(data, len(data), len(data), lambda i: 0), []) if raw else open_image(data)
    work, out = _Work(expired), []

    def note(text):
        if text not in notes:
            notes.append(text)
    try:
        starts = [s for s in dict.fromkeys(_volumes(disk, notes)) if 0 <= s < disk.size]
        if len(starts) > 8:
            note(NOTE_PARTS)
        read = 0
        for k, start in enumerate(starts[:8], 1):
            b = disk.read(start, 512)
            kind = _fs_kind(b)
            if kind == 'locked':
                note(NOTE_LOCKED)
            elif not kind:
                if b.strip(b'\x00'):                        # an all-zero start is a partition that was never formatted
                    note(NOTE_FORMAT)
            else:
                read += 1
                try:
                    _READERS[kind](disk, start, b, f'partition {k}/' if len(starts) > 1 else '', out, work, notes)
                except (struct.error, IndexError, ValueError, KeyError, OverflowError, RecursionError, MemoryError):
                    note(NOTE_DAMAGED)
        if not read and not notes:
            note(NOTE_NOTHING)
    except _Stop:
        note(f"stopped reading the disk image's folders after {len(out):,} files (limit)")
    except (struct.error, IndexError, ValueError, KeyError, OverflowError):
        note(NOTE_DAMAGED)
    return out, notes
