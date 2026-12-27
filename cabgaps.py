# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Riza Karlsen
"""Cabinets (.cab) that Windows opens and tar.exe does not.

Windows asks little of a cabinet: files may leave gaps between them or lie inside one another, a packed part (a "folder") may
claim more blocks than it has, and nobody looks at the number of the cabinet. tar.exe calls each of these damaged and gives
nothing. read() goes through the list of files as Windows does, and part() makes an ordinary cabinet of one packed part, with a
single file in it that covers the whole part. That one tar.exe unpacks, and the files are cut out of what it gives."""
import struct

MB = 1024 * 1024
FILES_MAX, FOLDERS_MAX, BLOCKS_MAX = 20000, 200, 40000


class Broken(Exception):
    pass


def read(f, size):
    """({folder: [place of its blocks, bytes in front of each block's data, way of packing]}, [(name, folder, start, size)],
    is that all of it?). f is at the start of the cabinet."""
    base = f.tell()
    h = f.read(36)
    if len(h) < 36 or h[:4] != b'MSCF':
        raise Broken
    at, n_folders, n_files, flags = struct.unpack_from('<I', h, 16)[0], *struct.unpack_from('<HHH', h, 26)
    per_folder = per_block = 0
    if flags & 4:
        extra, per_folder, per_block = struct.unpack('<HBB', f.read(4))
        f.seek(extra, 1)
    if flags & 3:                                           # the names of the cabinet before this one and of the next
        here = f.tell()
        names = f.read(2048)
        p = 0
        for _ in range(2 * ((flags & 1) + (flags >> 1 & 1))):
            p = names.find(0, p) + 1
            if not p:
                raise Broken
        f.seek(here + p)
    folders, whole = {}, not flags & 3
    rows = f.read(min(n_folders, FOLDERS_MAX) * (8 + per_folder))
    for i in range(len(rows) // (8 + per_folder)):
        where, _, kind = struct.unpack_from('<IHH', rows, i * (8 + per_folder))
        folders[i] = [where, per_block, kind]
    if at >= size:
        raise Broken
    f.seek(base + at)
    b, p, files = f.read(min(n_files, FILES_MAX) * 273), 0, []
    whole = whole and n_files <= FILES_MAX
    for _ in range(min(n_files, FILES_MAX)):
        end = b.find(0, p + 16, p + 16 + 257)
        if end < 0:
            whole = False
            break
        length, start, folder, _, _, marks = struct.unpack_from('<IIHHHH', b, p)
        name = b[p + 16:end].decode('utf-8' if marks & 0x80 else 'cp1252', 'replace')
        if folder in folders:
            files.append((name, folder, start, length))
        else:                                               # it begins or goes on in another cabinet, or the list is damaged
            whole = False
        p = end + 1
    return folders, files, whole


def part(f, base, folder, need):
    """An ordinary cabinet with one file of up to `need` bytes: all that this folder holds. (its bytes, the size of the file)."""
    where, extra, kind = folder
    f.seek(base + where)
    blocks, total, packed = [], 0, 0
    while total < need and len(blocks) < BLOCKS_MAX:
        head = f.read(8)
        if len(head) < 8:
            break
        n, plain = struct.unpack_from('<HH', head, 4)
        if not n or not 0 < plain <= 0x8000 or n > 0x8000 + 6144:
            break
        data = f.read(extra + n)
        if len(data) < extra + n:
            break
        blocks.append(head + data)
        total += plain
        packed += len(head) + len(data)
    if not blocks:
        raise Broken
    need = min(need, total)
    entry = struct.pack('<IIHHHH', need, 0, 0, 0x21, 0, 0x20) + b'x\0'
    front = 36 + 4 + 8
    head = b'MSCF' + struct.pack('<IIIIIBBHHHHH', 0, front + len(entry) + packed, 0, front, 0, 3, 1, 1, 1, 4, 0, 0)
    return head + struct.pack('<HBB', 0, 0, extra) + struct.pack('<IHH', front + len(entry), len(blocks), kind) + entry + b''.join(blocks), need
