# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Riza Karlsen
"""Unpacks LZX, the way of packing that Windows images (.wim) use when they are made as small as possible. Windows offers no
function for it. It follows Microsoft's public description of the format ([MS-PATCH], "LZX DELTA Compression and
Decompression") with the shorter block headers of Windows images. Nothing is run and nothing is written to the disk.

A piece of an image holds at most 2 MB and stands for itself: no piece needs the one before it. It is a row of blocks:
bytes as they are, or codes for single bytes and for "copy so many bytes from so far back". Whatever does not add up ends
in ValueError. Each step puts out at least one byte or ends a block, so the work is limited by the size that is asked for.
"""
import array
import struct
import sys

_BASE, _EXTRA = [], []
for _k in range(52):
    _EXTRA.append(0 if _k < 4 else min((_k >> 1) - 1, 17))
    _BASE.append(_BASE[-1] + (1 << _EXTRA[_k - 1]) if _k else 0)
_SLOTS = {15: 30, 16: 32, 17: 34, 18: 36, 19: 38, 20: 42, 21: 50}
_FAST = 11                              # codes up to this length are looked up in one step


class _Table:
    """The codes of one tree, looked up by the next 16 bits. The length of a code is in the lowest 5 bits of an entry."""
    __slots__ = 'fast', 'slow', 'empty'

    def __init__(self, lengths):
        count = [0] * 17
        for n in lengths:
            count[n] += 1
        self.empty = count[0] == len(lengths)
        code, start, left = 0, [0] * 18, 1
        for n in range(1, 17):
            left = left * 2 - count[n]
            if left < 0:
                raise ValueError('codes that overlap')
            start[n] = code
            code = code + count[n] << 1
        # (All codes together have to fill the room, except that a tree may be empty or, as some packers write it, hold one code.)
        if left and not self.empty and len(lengths) - count[0] > 1:
            raise ValueError('codes that are missing')
        self.fast, self.slow = [0] * (1 << _FAST), {}
        for symbol, n in enumerate(lengths):
            if not n:
                continue
            c = start[n]
            start[n] += 1
            entry = symbol << 5 | n
            if n <= _FAST:
                at = c << _FAST - n
                self.fast[at:at + (1 << _FAST - n)] = [entry] * (1 << _FAST - n)
            else:
                self.slow[1 << n | c] = entry
                self.fast[c >> n - _FAST] = -1


def _long(table, bits16):
    for n in range(_FAST + 1, 17):
        e = table.slow.get(1 << n | bits16 >> 16 - n)
        if e:
            return e
    raise ValueError('an unknown code')


class _Bits:
    """The packed bytes as 16-bit words, highest bit first. After the end come zeros, but only a few."""

    def __init__(self, data):
        if len(data) & 1:
            data += b'\0'
        words = array.array('H', data)
        if sys.byteorder == 'big':
            words.byteswap()
        self.words, self.end = words, len(words)
        words.extend([0] * 8)
        self.at, self.have, self.hold = 0, 0, 0

    def take(self, n):
        while self.have < n:
            if self.at >= self.end + 4:
                raise ValueError('ends early')
            self.hold = (self.hold << 16 | self.words[self.at]) & 0xFFFFFFFFFFFF
            self.at += 1
            self.have += 16
        self.have -= n
        x = self.hold >> self.have & (1 << n) - 1
        self.hold &= (1 << self.have) - 1
        return x

    def symbol(self, table):
        while self.have < 16:
            if self.at >= self.end + 4:
                raise ValueError('ends early')
            self.hold = self.hold << 16 | self.words[self.at]
            self.at += 1
            self.have += 16
        x = self.hold >> self.have - 16 & 0xFFFF
        e = table.fast[x >> 16 - _FAST]
        if e < 0:
            e = _long(table, x)
        elif not e:
            raise ValueError('an unknown code')
        self.have -= e & 31
        self.hold &= (1 << self.have) - 1
        return e >> 5


def _lengths(bits, old, start, end):
    """Reads the lengths of the codes start..end, which are given as differences to those of the block before."""
    small = _Table([bits.take(4) for _ in range(20)])
    i = start
    while i < end:
        s = bits.symbol(small)
        if s < 17:
            old[i] = (old[i] - s) % 17
            i += 1
            continue
        if s == 17:
            n, x = bits.take(4) + 4, 0
        elif s == 18:
            n, x = bits.take(5) + 20, 0
        else:
            n, s = bits.take(1) + 4, bits.symbol(small)
            if s > 16:
                raise ValueError('a wrong length')
            x = (old[i] - s) % 17
        if i + n > end:
            raise ValueError('too many lengths')
        old[i:i + n] = [x] * n
        i += n


def _undo_calls(out, place=0, size=12_000_000):
    """The packer has turned the targets of call instructions into places, which pack better. This turns them back.
    place: where `out` begins in the whole."""
    i, stop = 0, len(out) - 10
    while True:
        i = out.find(0xE8, i, max(stop, 0))
        if i < 0:
            return
        x = struct.unpack_from('<i', out, i + 1)[0]
        if -place - i <= x < size:
            struct.pack_into('<I', out, i + 1, (x - place - i if x >= 0 else x + size) & 0xFFFFFFFF)
        i += 5


def unpack(data, size, window=15):
    """The `size` bytes that one packed piece of a Windows image holds. window: the power of two of the size of the pieces."""
    slots = _SLOTS.get(window)
    if not slots or not 0 < size <= 1 << window:
        raise ValueError('a size that cannot be')
    bits, out = _Bits(bytes(data)), bytearray()
    recent, main, longer = [1, 1, 1], [0] * (256 + slots * 8), [0] * 249
    while len(out) < size:
        kind = bits.take(3)
        n = 1 << 15 if bits.take(1) else bits.take(24 if window >= 16 else 16)
        if not n or n > size - len(out):
            raise ValueError('a block that is too large')
        if kind == 3:
            _stored(bits, out, n, recent)
        else:
            _copies(bits, out, n, _trees(bits, kind, main, longer), recent)
    _undo_calls(out)
    return bytes(out)


def unpack_stream(data, size, window):
    """The same for a piece of a longer stream, as compiled help files have it: longer block headers, blocks that go on over the edge of a
    frame of 32 KB, and after every frame the next whole word."""
    slots = _SLOTS.get(window)
    if not slots or not 0 < size <= 1 << 26:
        raise ValueError('a size that cannot be')
    raw = bytes(data)
    bits, out = _Bits(raw), bytearray()
    recent, main, longer = [1, 1, 1], [0] * (256 + slots * 8), [0] * 249
    calls = bits.take(16) << 16 | bits.take(16) if bits.take(1) else 0
    calls -= calls >> 31 << 32                             # (a number with a sign: below zero nothing is turned back)
    left = kind = place = odd = 0
    trees = None
    while len(out) < size:
        edge = min(size, (len(out) // 0x8000 + 1) * 0x8000)
        while len(out) < edge:
            if not left:
                kind, left = bits.take(3), bits.take(24)
                if not left:
                    raise ValueError('an empty block')
                if kind == 3:                                       # bytes as they are, from the next whole word on
                    place = (bits.at - (bits.have >> 4) + (not bits.have & 15)) * 2
                    if place + 12 > len(raw):
                        raise ValueError('ends early')
                    recent[:] = struct.unpack_from('<3I', raw, place)
                    place, odd = place + 12, left & 1
                else:
                    trees = _trees(bits, kind, main, longer)
            n = min(left, edge - len(out))
            if kind == 3:
                if place + n > len(raw):
                    raise ValueError('ends early')
                out += raw[place:place + n]
                place += n
                if n == left:
                    bits.at, bits.have, bits.hold = place + odd >> 1, 0, 0
            else:
                _copies(bits, out, n, trees, recent)
            left -= n
        if kind != 3 or not left:
            bits.take(bits.have & 15)
    if calls:
        for k in range(0, len(out), 0x8000):
            part = out[k:k + 0x8000]
            _undo_calls(part, k, calls)
            out[k:k + 0x8000] = part
    return bytes(out)


def _stored(bits, out, n, recent):
    """A block of bytes as they are. It begins with the next whole word."""
    bits.at -= bits.have >> 4                                   # (words that were read ahead)
    if not bits.have & 15:
        bits.at += 1                                            # (on the edge of a word a whole one is left out)
    bits.hold = bits.have = 0
    if bits.at * 2 + 12 + n > bits.end * 2:
        raise ValueError('ends early')
    words = bits.words[bits.at:bits.at + 6 + (n + 1 >> 1)]
    if sys.byteorder == 'big':
        words.byteswap()
    raw = words.tobytes()
    recent[:] = struct.unpack_from('<3I', raw)
    out += raw[12:12 + n]
    bits.at += len(words)


def _trees(bits, kind, main_lengths, long_lengths):
    """The codes at the start of a packed block: (single bytes and copies, long copies, the last three bits of a distance or None)"""
    if kind not in (1, 2):
        raise ValueError('an unknown kind of block')
    aligned = _Table([bits.take(3) for _ in range(8)]) if kind == 2 else None
    _lengths(bits, main_lengths, 0, 256)
    _lengths(bits, main_lengths, 256, len(main_lengths))
    main = _Table(main_lengths)
    _lengths(bits, long_lengths, 0, 249)
    return main, _Table(long_lengths), aligned


def _copies(bits, out, n, trees, recent):
    """The next n bytes of a packed block."""
    (main, longer, aligned), (r0, r1, r2) = trees, recent
    # The state of the bits is kept in local names here: this loop runs once for every byte or copy.
    words, at, stop, have, hold = bits.words, bits.at, bits.end + 4, bits.have, bits.hold
    fast, end, put = main.fast, len(out) + n, out.append
    while len(out) < end:
        if have < 16:
            if at >= stop:
                raise ValueError('ends early')
            hold = hold << 16 | words[at]
            at += 1
            have += 16
        x = hold >> have - 16
        e = fast[x >> 16 - _FAST]
        if e <= 0:
            if not e:
                raise ValueError('an unknown code')
            e = _long(main, x)
        have -= e & 31
        hold &= (1 << have) - 1
        e >>= 5
        if e < 256:
            put(e)
            continue
        e -= 256
        length, slot = (e & 7) + 2, e >> 3
        if length == 9:
            bits.at, bits.have, bits.hold = at, have, hold
            length += bits.symbol(longer)
            at, have, hold = bits.at, bits.have, bits.hold
        if slot > 2:
            extra = _EXTRA[slot]
            back = _BASE[slot] - 2
            if extra:
                bits.at, bits.have, bits.hold = at, have, hold
                if aligned is not None and extra >= 3:
                    back += (bits.take(extra - 3) << 3) + bits.symbol(aligned)
                else:
                    back += bits.take(extra)
                at, have, hold = bits.at, bits.have, bits.hold
            r0, r1, r2 = back, r0, r1
        elif slot == 1:
            r0, r1 = r1, r0
        elif slot == 2:
            r0, r2 = r2, r0
        here = len(out)
        if not 0 < r0 <= here or here + length > end:
            raise ValueError('a copy from nowhere')
        if r0 >= length:
            out += out[here - r0:here - r0 + length]
        else:
            piece = out[here - r0:]
            out += (piece * (length // r0 + 1))[:length]
    bits.at, bits.have, bits.hold = at, have, hold
    recent[:] = r0, r1, r2
