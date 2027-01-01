# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Riza Karlsen
"""The attachments in a winmail.dat, Outlook's own way of packing them (TNEF). Only read, nothing is written anywhere."""
import struct

START = b'\x78\x9f\x3e\x22'
FILES_MAX, PROPERTIES_MAX = 1000, 20_000


_SIZES = {2: 4, 3: 4, 4: 4, 0x0A: 4, 0x0B: 4, 5: 8, 6: 8, 7: 8, 0x14: 8, 0x40: 8, 0x48: 16}          # of the kinds that always have the same
_LONG = {0x1E, 0x1F, 0x0102, 0x0D}                          # texts, bytes and objects: each with its length in front


_DATA = b'\x02\x01\x01\x37', b'\x0d\x00\x01\x37'                        # what is attached: as bytes, as an object


def _properties(b, more):
    """({type and number as they stand in the file: the first value}, whether all of them could be read; None: there are too many).
    more: gets every value that is the contents of an attachment, for when somebody put in two."""
    out, left = {}, PROPERTIES_MAX
    try:
        count, i = struct.unpack_from('<I', b)[0], 4
        for _ in range(count):
            left -= 1
            if left < 0:
                return out, None
            kind, number = struct.unpack_from('<HH', b, i)
            key, i = b[i:i + 4], i + 4
            if number >= 0x8000:                            # one with a name of its own
                n = struct.unpack_from('<I', b, i + 20)[0] if struct.unpack_from('<I', b, i + 16)[0] else 0
                i += 24 + (n + 3 & ~3)
            values = 1
            if kind & 0x1000 or kind in _LONG:
                values, i = struct.unpack_from('<I', b, i)[0], i + 4
            if kind & 0xEFFF not in _LONG:
                i += _SIZES[kind & 0xEFFF] * values
                continue
            left -= values
            if left < 0:
                return out, None
            for _ in range(values):
                n = struct.unpack_from('<I', b, i)[0]
                if i + 4 + n > len(b):
                    return out, False
                if kind in _LONG:
                    value = b[i + 4:i + 4 + n]
                    out.setdefault(key, value)
                    if key in _DATA:
                        more.append(value)
                i += 4 + (n + 3 & ~3)
    except (struct.error, KeyError):
        return out, False
    return out, True


def _long(props, kinds, known, whole):
    """The first value of one of these properties (type and number as they stand in the file), or None. known, whole: from _properties()"""
    for kind in kinds:
        if kind in known or whole:
            if known.get(kind):
                return known[kind]
            continue
        for x in _looked_for(props, kind):
            return x
    return None


def _looked_for(props, kind):
    """What looks like the values of this property, where the properties cannot be followed."""
    at, out = props.find(kind), []
    for _ in range(1000):
        if not 0 <= at <= len(props) - 12 or len(out) >= 20:
            break
        count, n = struct.unpack_from('<II', props, at + 4)
        if count == 1 and at + 12 + n <= len(props):
            out.append(props[at + 12:at + 12 + n])
        at = props.find(kind, at + 1)
    return out


def files(b):
    """([(name, contents)], whether all of it could be read)"""
    out, one, at, whole, missed = [], None, 6, b[:4] == START, False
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
            if one[1]:                                      # (a second one must not hide the first)
                one = [one[0], b'']
                out.append(one)
            one[1] = value
        elif tag == 0x00069005:
            more = []
            props = _properties(value, more)
            missed = missed or props[1] is None
            if props[1] is False:                               # (what is looked for then can be the wrong one, so all are taken)
                more += [x for kind in _DATA for x in _looked_for(value, kind)]
                missed = missed or any(len(set(_looked_for(value, kind))) > 1 for kind in _DATA + (b'\x1f\x00\x07\x37', b'\x1e\x00\x07\x37'))
            wide = _long(value, (b'\x1f\x00\x07\x37',), *props)
            name = wide.decode('utf-16-le', 'replace') if wide else (_long(value, (b'\x1e\x00\x07\x37',), *props) or b'').decode('cp1252', 'replace')
            if not name and not one[0]:                         # (its short name)
                wide = _long(value, (b'\x1f\x00\x04\x37',), *props)
                name = wide.decode('utf-16-le', 'replace') if wide else (_long(value, (b'\x1e\x00\x04\x37',), *props) or b'').decode('cp1252', 'replace')
            one[0] = name.split('\0')[0] or one[0]
            for data in dict.fromkeys(more or [_long(value, _DATA, *props) or b'']):
                if data[8:16] == b'\xc0\0\0\0\0\0\0\x46':          # a mail or an object in it: the kind of object stands in front
                    data = data[16:]
                if one[1] and data and data != one[1]:          # (a second one must not hide the first, nor the first the second)
                    out.append([one[0], data])
                one[1] = one[1] or data
    return [(name or f'attachment {i}', data) for i, (name, data) in enumerate(out, 1) if data], whole and not missed and len(out) < FILES_MAX
