# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Riza Karlsen
"""The attachments in a winmail.dat, Outlook's own way of packing them (TNEF). Only read, nothing is written anywhere."""
import struct

START = b'\x78\x9f\x3e\x22'
FILES_MAX = 1000


def _long(props, kinds):
    """The first value of one of these properties (type and number as they stand in the file), or None."""
    for kind in kinds:
        at = props.find(kind)
        if 0 <= at <= len(props) - 12:
            count, n = struct.unpack_from('<II', props, at + 4)
            if count == 1 and at + 12 + n <= len(props):
                return props[at + 12:at + 12 + n]
    return None


def files(b):
    """([(name, contents)], whether all of it could be read)"""
    out, one, at, whole = [], None, 6, b[:4] == START
    while whole and at + 9 <= len(b) and len(out) < FILES_MAX:
        level, tag, n = struct.unpack_from('<BII', b, at)
        if level not in (1, 2) or at + 9 + n > len(b):
            whole = False
            n = min(n, len(b) - at - 9)                         # what is there of it is checked all the same
        value = b[at + 9:at + 9 + n]
        at += 9 + n + 2
        if level != 2:
            continue
        if tag == 0x00069002 or one is None:                    # the next attachment begins
            one = ['', b'']
            out.append(one)
        if tag == 0x00018010:
            one[0] = one[0] or value.split(b'\0')[0].decode('cp1252', 'replace')
        elif tag == 0x0006800F:
            one[1] = value
        elif tag == 0x00069005:
            wide = _long(value, (b'\x1f\x00\x07\x37',))
            name = wide.decode('utf-16-le', 'replace') if wide else (_long(value, (b'\x1e\x00\x07\x37',)) or b'').decode('cp1252', 'replace')
            one[0] = name.split('\0')[0] or one[0]
            one[1] = one[1] or _long(value, (b'\x02\x01\x01\x37', b'\x0d\x00\x01\x37')) or b''
    return [(name or f'attachment {i}', data) for i, (name, data) in enumerate(out, 1) if data], whole and len(out) < FILES_MAX
