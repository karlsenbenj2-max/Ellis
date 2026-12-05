# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 The Ellis authors
r"""Zips a folder (dist\Ellis) into the Setup payload, reproducibly.

    python installer/make_payload.py <folder> <out.zip>

Entries are sorted, use forward slashes, carry one fixed timestamp (SOURCE_DATE_EPOCH, or
2026-01-01) and plain file attributes, so the same input always gives the same zip bytes.
"""
import os
import sys
import time
import zipfile


def main(src, out):
    epoch = int(os.environ.get('SOURCE_DATE_EPOCH', '1767225600'))      # 2026-01-01 00:00 UTC
    stamp = time.gmtime(max(epoch, 315532800))[:6]
    files = []
    for root, dirs, names in os.walk(src):
        dirs.sort()
        for n in sorted(names):
            full = os.path.join(root, n)
            files.append((os.path.relpath(full, src).replace(os.sep, '/'), full))
    files.sort()
    if not any(r.lower() == 'ellis.exe' for r, _ in files):
        sys.exit(f'make_payload: {src} has no Ellis.exe')
    tmp = out + '.tmp'
    total = 0
    with zipfile.ZipFile(tmp, 'w', zipfile.ZIP_DEFLATED, compresslevel=9) as z:
        for rel, full in files:
            zi = zipfile.ZipInfo(rel, stamp)
            zi.compress_type = zipfile.ZIP_DEFLATED
            zi.external_attr = 0x20                                       # FILE_ATTRIBUTE_ARCHIVE
            zi.create_system = 0                                          # MS-DOS/Windows
            with open(full, 'rb') as f:
                data = f.read()
            total += len(data)
            z.writestr(zi, data, compress_type=zipfile.ZIP_DEFLATED, compresslevel=9)
    os.replace(tmp, out)
    print(f'payload: {len(files)} files, {total / 1048576:.1f} MB -> {os.path.getsize(out) / 1048576:.1f} MB zip')


if __name__ == '__main__':
    if len(sys.argv) != 3:
        sys.exit(__doc__)
    main(sys.argv[1], sys.argv[2])
