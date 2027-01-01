# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Riza Karlsen
"""The list of files of a disc image in the form UDF (ECMA-167, OSTA UDF 1.02 to 2.60), read only.

An .iso can hold up to three lists of files, and Windows shows the UDF one when there is one. Every image that Windows' own
tools write has it. files() gives (name, pieces, size, hidden) for every file, where pieces are (offset in the image, length),
with offset -1 for a stretch of zeros; read() puts them together."""
import bisect
import struct

SECTOR = 2048
FILES_MAX, RECORDS_MAX, DEPTH_MAX, PIECES_MAX = 20000, 100000, 32, 20000
FOLDER_MAX, FOLDERS_MAX = 8 * 1024 * 1024, 64 * 1024 * 1024             # one folder's list, and all of them together


class Broken(ValueError):
    """Not an image this module can read."""


def _tag(b):
    """The kind of the block b, or 0 when its first bytes are not in order."""
    if len(b) < 16 or (sum(b[:4]) + sum(b[5:16])) & 0xFF != b[4]:
        return 0
    return b[0] | b[1] << 8


def _name(b):
    if not b:
        return ''
    return b[1:].decode('utf-16-be', 'replace') if b[0] in (16, 255) else b[1:].decode('latin1')


class _Volume:
    def __init__(self, data, at, size):
        self.data, self.cut, self.records, self.left = data, False, 0, FOLDERS_MAX
        self.parts = {}                                     # number in addresses: [(first block, how many, sector)]
        part, volume, seen = {}, None, set()
        end, steps = at + min(size // SECTOR, 256), 0
        while at < end and steps < 512:
            b, steps = self.sector(at), steps + 1
            kind, at = _tag(b), at + 1
            if kind == 3:                                   # the list goes on elsewhere
                size, to = struct.unpack_from('<II', b, 20)
                if to in seen:
                    break
                seen.add(to)
                at, end = to, to + min(size // SECTOR, 256)
            elif kind == 5:
                order, number = struct.unpack_from('<I', b, 16)[0], struct.unpack_from('<H', b, 22)[0]
                if number not in part or order >= part[number][0]:
                    part[number] = (order,) + struct.unpack_from('<II', b, 188)
            elif kind == 6 and (volume is None or struct.unpack_from('<I', b, 16)[0] >= struct.unpack_from('<I', volume, 16)[0]):
                volume = b
            elif kind == 8:
                break
        if volume is None or not part:
            raise Broken('no volume')
        if struct.unpack_from('<I', volume, 212)[0] != SECTOR:
            raise Broken('blocks of another size')
        i, later = 440, []
        for k in range(min(struct.unpack_from('<I', volume, 268)[0], 8)):
            if i + 6 > len(volume) or volume[i + 1] < 6:
                raise Broken('partition map')
            two = volume[i] == 2 and volume[i + 1] >= 64
            number = struct.unpack_from('<H', volume, i + (38 if two else 4))[0]
            what = bytes(volume[i + 5:i + 28]) if two else b''
            if number not in part or b'Virtual' in what:
                raise Broken('partition of another kind')
            self.parts[k] = [(0, part[number][2], part[number][1])]
            if b'Metadata' in what:
                later.append((k,) + struct.unpack_from('<II', volume, i + 40))
            i += volume[i + 1]
        for k, *places in later:                            # a partition that is itself a file: the lists of files lie in it
            for place in places:
                try:
                    kind, pieces, size, _ = self.entry(place, k)
                    break
                except Broken:
                    continue
            else:
                raise Broken('metadata')
            blocks, first = [], 0
            for off, n in pieces:
                if off >= 0 and n >= SECTOR:
                    blocks.append((first, n // SECTOR, off // SECTOR))
                first += n // SECTOR
            self.parts[k] = blocks
        size, block, ref = struct.unpack_from('<IIH', volume, 248)
        b = self.sector(self.where(block, ref))
        if _tag(b) != 256:
            raise Broken('no file set')
        self.root = struct.unpack_from('<IH', b, 404)

    def sector(self, at):
        b = bytes(self.data[at * SECTOR:at * SECTOR + SECTOR])
        if len(b) < SECTOR:
            raise Broken('past the end')
        return b

    def where(self, block, ref):
        rows = self.parts.get(ref, ())                      # (in order; a partition that is a file can have thousands)
        i = bisect.bisect_right(rows, block, key=lambda x: x[0]) - 1
        if i >= 0 and block < rows[i][0] + rows[i][1]:
            return rows[i][2] + block - rows[i][0]
        raise Broken('address outside')

    def entry(self, block, ref):
        """(kind, pieces, size, sector) of the file or folder whose entry stands there."""
        at = self.where(block, ref)
        b = self.sector(at)
        kind = _tag(b)
        if kind not in (261, 266) or struct.unpack_from('<H', b, 20)[0] != 4:
            raise Broken('no file entry')
        size = struct.unpack_from('<Q', b, 56)[0]
        base = 176 if kind == 261 else 216
        ea, ads = struct.unpack_from('<II', b, base - 8)
        i, form = base + ea, struct.unpack_from('<H', b, 34)[0] & 7
        if i + ads > SECTOR:
            raise Broken('file entry')
        if form == 3:                                       # a small file lies in the entry itself
            return b[27], [(at * SECTOR + i, min(ads, size))], size, at
        return b[27], self.pieces(b[i:i + ads], form, ref, size), size, at

    def pieces(self, b, form, ref, size):
        if form > 2:
            raise Broken('addresses')
        step, out, left, i, hops = (8, 16, 20)[form], [], size, 0, 0
        while i + step <= len(b) and left > 0:
            n, block = struct.unpack_from('<I', b, i)[0], struct.unpack_from('<I', b, i + (12 if form == 2 else 4))[0]
            if form:
                ref = struct.unpack_from('<H', b, i + (16 if form == 2 else 8))[0]
            how, n, i = n >> 30, n & 0x3FFFFFFF, i + step
            if not n:
                break
            if how == 3:                                    # more addresses elsewhere
                b, i, hops = self.sector(self.where(block, ref)), 24, hops + 1
                if _tag(b) != 258 or hops > 2000:
                    raise Broken('addresses')
                b = b[:24 + struct.unpack_from('<I', b, 20)[0]]
                continue
            out.append((self.where(block, ref) * SECTOR if how == 0 else -1, min(n, left)))
            left -= n
            if len(out) > PIECES_MAX:
                raise Broken('too many pieces')
        return out

    def files(self):
        out, todo, seen, known = [], [(self.root[0], self.root[1], '', 0)], set(), {}
        while todo:
            block, ref, prefix, depth = todo.pop()
            try:
                kind, pieces, size, at = self.entry(block, ref)
            except Broken:
                self.cut = True
                continue
            if at in seen:                                  # a folder that lists itself or an earlier one
                continue
            seen.add(at)
            b, i = read(self.data, pieces, min(FOLDER_MAX, self.left)), 0
            self.left -= len(b)
            if len(b) < size:
                self.cut = True
            while i + 38 <= len(b):
                self.records += 1
                if self.records > RECORDS_MAX or len(out) >= FILES_MAX:
                    self.cut = True
                    return out
                if _tag(b[i:i + 16]) != 257:
                    self.cut = True
                    break
                marks, nl, (sub, sub_ref), iu = b[i + 18], b[i + 19], struct.unpack_from('<IH', b, i + 24), struct.unpack_from('<H', b, i + 36)[0]
                name = _name(b[i + 38 + iu:i + 38 + iu + nl])
                i += 38 + iu + nl + 3 & ~3
                if marks & 12:                              # deleted, or the folder above
                    continue
                if marks & 2:
                    if depth < DEPTH_MAX:
                        todo.append((sub, sub_ref, prefix + name + '/', depth + 1))
                    else:
                        self.cut = True
                    continue
                if (sub, sub_ref) not in known:             # (a file can have several names)
                    try:
                        _, pieces, n, _ = self.entry(sub, sub_ref)
                    except Broken:
                        known[sub, sub_ref] = None
                    else:
                        known[sub, sub_ref] = tuple(pieces), n
                if not known[sub, sub_ref]:
                    self.cut = True
                    continue
                self.records += len(known[sub, sub_ref][0]) // 4        # (a file in very many pieces takes time as well)
                out.append((prefix + name, *known[sub, sub_ref], bool(marks & 1)))
        return out


def read(data, pieces, limit):
    """The first limit bytes of a file."""
    out = bytearray()
    for off, n in pieces:
        n = min(n, limit - len(out))
        if n <= 0:
            break
        out += bytes(n) if off < 0 else bytes(data[off:off + n])
    return bytes(out)


def files(data):
    """([(name, pieces, size, hidden)], were all lists read whole?). Broken when there is no such list, or one of a kind that
    this module does not read. Programs look for the start in several places, so each one that differs is read."""
    last, volumes, whole, error = len(data) // SECTOR - 1, {}, True, None
    for at in (256, last, last - 256, 512):
        b = bytes(data[at * SECTOR:at * SECTOR + SECTOR]) if at > 0 else b''
        if len(b) < SECTOR or _tag(b) != 2:
            continue
        size, place, size2, place2 = struct.unpack_from('<IIII', b, 16)
        lost = True
        for n, to in ((size, place), (size2, place2)):      # the second is a spare copy, for when the first is damaged
            if to in volumes:
                lost = False
                break
            try:
                volumes[to] = _Volume(data, to, n)
                lost = False
                break
            except (Broken, struct.error, IndexError) as e:
                error = e
        whole = whole and not lost                          # (a list that only some programs find, and that cannot be read)
    if not volumes:
        raise Broken(str(error or 'no start'))
    out, have = [], set()
    for v in volumes.values():
        for e in v.files():
            if len(volumes) == 1:
                out.append(e)
            elif e not in have:
                have.add(e)
                out.append(e)
        whole = whole and not v.cut
    return out, whole
