# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Riza Karlsen
"""Unpacks a single file that is packed as .zst (Zstandard), with Windows' own tar.exe.

tar.exe can undo this packing, but it only opens archives, and a single packed file has no list of names. So the packed
parts, as they are, get the frame of a zip in a temporary file, and tar.exe writes what is in it to its output, which is
read here. Nothing unpacked is written to the disk and nothing is run.

A .zst file is a row of parts ("frames"), each a row of blocks that say how long they are, so where a part ends is known
without unpacking it. tar.exe wants to know how large each part gets. Most files say it. Where one does not, a first run
with a size that is too large makes tar.exe name the right one. Every loop has a limit, because the files are expected to
be hostile.

The part of tar.exe that reads zips gives up on a few files that are in order. Then the parts are put behind each other, with
the header of a tar as a part of its own in front: another part of tar.exe reads that.

A part names how far back it may point into what is already unpacked (its window). tar.exe refuses one of over 128 MB, whether that is
used or not. Such a part gets another start here, which says 128 MB. Does it point further back all the same, then tar.exe stops with an
error, or its checksum is wrong; one that is large and has none is never taken for whole.
"""
import os
import re
import struct
import subprocess
import tarfile
import threading

MB = 1024 * 1024
MARK = b'\x28\xb5\x2f\xfd'
MOST_PARTS = 20000
MOST_BLOCKS = 2_000_000
MOST_PACKED = 256 * MB
WINDOW = 128 * MB                       # tar.exe takes no larger one
BLOCK = 128 * 1024                      # no block holds more than this
_SAID = re.compile(rb'^(\d{1,5}): [^\r\n(]{0,80}\(read (\d{1,12}), expected', re.M)


class Broken(Exception):
    """Not all of it could be unpacked. What came before is right."""


def parts(data, most=MOST_PACKED):
    """([(start, end, size, whether the size is certain)], whether these are all). data: bytes or an mmap."""
    out, i, blocks, n = [], 0, 0, len(data)
    while i < n:
        if len(out) >= MOST_PARTS or n - i < 8:
            return out, False
        mark = int.from_bytes(data[i:i + 4], 'little')
        if mark & 0xFFFFFFF0 == 0x184D2A50:                         # a part that every unpacker leaves out
            i += 8 + int.from_bytes(data[i + 4:i + 8], 'little')
            blocks += 1
            if i > n or blocks > MOST_BLOCKS:
                return out, False
            continue
        if data[i:i + 4] != MARK:
            return out, False
        how = data[i + 4]
        at = i + 5 + (not how & 32) + (0, 1, 2, 4)[how & 3]
        k = (how >> 5 & 1, 2, 4, 8)[how >> 6]
        size, room, last = int.from_bytes(data[at:at + k], 'little') + (256 if k == 2 else 0), 0, 0
        at += k
        while not last:
            x, blocks = int.from_bytes(data[at:at + 3], 'little'), blocks + 1
            last, kind, length = x & 1, x >> 1 & 3, x >> 3
            at += 3 + (1 if kind == 1 else length)
            room += length if kind < 2 else BLOCK
            if at > n or at > most or blocks > MOST_BLOCKS:         # cut off, or too large: what is there up to here
                end = min(n, most)
                return out + ([(i, end, size if k else room, bool(k))] if end > i else []), False
        at += 4 * (how >> 2 & 1)                                    # a checksum
        out.append((i, min(at, n), size if k else room, bool(k)))
        i = at
    return out, i == n


def _start(data, at):
    """(how long the header of this part is, the bytes to put there, whether they are others than before)"""
    how = data[at + 4]
    k, i = (how >> 5 & 1, 2, 4, 8)[how >> 6], at + 5
    n = 5 + (not how & 32) + (0, 1, 2, 4)[how & 3] + k
    if how & 32:                                                    # all of it is the window
        window = int.from_bytes(data[at + n - k:at + n], 'little')
    else:
        window, i = (8 + (data[i] & 7)) << 7 + (data[i] >> 3), i + 1
    if window <= WINDOW:
        return n, data[at:at + n], False
    return n, MARK + bytes([how & ~32, 17 << 3]) + data[i:at + n], True


def _unsure(data, row):
    """Could this part have pointed further back than tar.exe allows, with nothing that would show it?"""
    return row[2] > WINDOW and not data[row[0] + 4] & 4 and _start(data, row[0])[2]


def _wrap(data, rows, sizes, out):
    """Writes the parts to `out` as a zip whose files are named by their number."""
    table = b''
    for k, (start, end, _, _) in enumerate(rows):
        name, at, size = b'%d' % k, out.tell(), min(sizes[k], 0xFFFFFFFE)
        old, head, _ = _start(data, start)
        length = len(head) + max(end - start - old, 0)
        out.write(struct.pack('<4sHHHHHIIIHH', b'PK\x03\x04', 63, 0, 93, 0, 33, 0, length, size, len(name), 0) + name + head)
        for i in range(start + old, end, 4 * MB):
            out.write(data[i:min(end, i + 4 * MB)])
        table += struct.pack('<4sHHHHHHIIIHHHHHII', b'PK\x01\x02', 63, 63, 0, 93, 0, 33, 0, length, size, len(name), 0, 0, 0, 0, 0, at) + name
    at = out.tell()
    out.write(table + struct.pack('<4sHHHHIIH', b'PK\x05\x06', 0, 0, len(rows), len(rows), len(table), at, 0))
    out.flush()


def _bare(b):
    """These few bytes as a part of their own, not packed."""
    return MARK + struct.pack('<BI', 0xA0, len(b)) + struct.pack('<I', len(b) << 3 | 1)[:3] + b


def _wrap_tar(data, rows, sizes, out):
    """Writes the parts to `out` as one packed tar with a single file."""
    total = sum(sizes)
    head = tarfile.TarInfo('0')
    head.size = total
    out.write(_bare(head.tobuf(tarfile.GNU_FORMAT)))
    for start, end, _, _ in rows:
        old, head, _ = _start(data, start)
        out.write(head)
        for i in range(start + old, end, 4 * MB):
            out.write(data[i:min(end, i + 4 * MB)])
    out.write(_bare(bytes(-total % 512 + 1024)))
    out.flush()


def unpack(data, tar_exe, folder, left):
    """What a .zst file holds, in pieces of at most 1 MB. folder: for the temporary file, which the caller removes. left(): how
    many seconds there still are. Raises Broken at the end if that was not all."""
    rows, whole = parts(data)
    if not rows:
        raise Broken('no packed part')
    sizes, path = [x[2] for x in rows], os.path.join(folder, 'single.bin')
    late = threading.Event()

    def run(out):
        with open(path, 'rb') as src:
            # (the checksums in the zip are not known. The packed parts have their own.)
            p = subprocess.Popen([tar_exe, '-xOf', '-', '--options', 'zip:ignorecrc32'], stdin=src, stdout=out, stderr=subprocess.PIPE,
                                 cwd=os.path.dirname(tar_exe), creationflags=(0x08000000 | 0x00004000) if os.name == 'nt' else 0)

        def stop():
            late.set()
            p.kill()
        timer = threading.Timer(max(1.0, left()), stop)
        timer.daemon = True
        timer.start()
        said = []
        reader = threading.Thread(target=lambda: said.append(p.stderr.read(4 * MB)), daemon=True)
        reader.start()
        return p, timer, reader, said

    def end(p, timer, reader):
        p.kill()
        timer.cancel()
        reader.join(10)
        p.wait(10)
        for f in (p.stdout, p.stderr):
            if f:
                f.close()

    if not all(x[3] for x in rows):
        with open(path, 'wb') as f:
            _wrap(data, rows, sizes, f)
        p, timer, reader, said = run(subprocess.DEVNULL)
        try:
            reader.join()
        finally:
            end(p, timer, reader)
        if late.is_set():
            raise Broken('no time left')
        for m in _SAID.finditer(said[0] if said else b''):
            if int(m[1]) < len(sizes) and not rows[int(m[1])][3]:
                sizes[int(m[1])] = int(m[2])
    given, good = 0, False
    for wrap in (_wrap, _wrap_tar):
        with open(path, 'wb') as f:
            wrap(data, rows, sizes, f)
        p, timer, reader, said = run(subprocess.PIPE)
        come = 0
        try:
            while True:
                piece = p.stdout.read(1 * MB)
                if not piece:
                    break
                come += len(piece)
                if come > given:                                    # (else the first way had it already)
                    yield piece[-(come - given):] if come - given < len(piece) else piece
                    given = come
            good = p.wait(10) == 0
        finally:
            end(p, timer, reader)
        if good or late.is_set() or given >= sum(sizes):
            break
    if good and whole and any(_unsure(data, x) for x in rows):
        raise Broken('it may point further back than can be read here')
    if late.is_set() or not good or not whole:
        raise Broken('no time left' if late.is_set() else 'it has errors or ends early' if not good else 'it is too large or has other data behind it')
