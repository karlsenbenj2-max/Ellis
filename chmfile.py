# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Riza Karlsen
"""Reads the pages in compiled help files (.chm), which are packed, and finds what they start.

The file is a list of names with places, in pieces of a fixed size, and one large packed stream that can be entered every 64 KB or so. Help about
programs shows commands on many pages; that is only text. What counts is what a page starts: its objects with a command, and its scripts."""
import html
import re
import struct

import lzx

MOST_NAMES, MOST_OUT = 60000, 48 * 1024 * 1024
_TABLE = '::DataSpace/Storage/MSCompressed/Transform/{7FC28940-9D31-11D0-9B27-00A0C91E9C7C}/InstanceData/ResetTable'
_OBJECT, _OBJECT_END = re.compile(r'<object\b', re.I), re.compile(r'</object', re.I)
_PARAM = re.compile(r'<param\b[^>]{0,200}?\bname\s{0,9}=\s{0,9}["\']?(\w{1,40})["\']?[^>]{0,200}?\bvalue\s{0,9}=\s{0,9}(?:"([^"]{0,4000})"|\'([^\']{0,4000})\'|([^\s>]{1,4000}))', re.I)
_SCRIPT, _SCRIPT_END = re.compile(r'<script\b([^>]{0,500})>', re.I), re.compile(r'</script', re.I)
PAGES = {'htm', 'html', 'xhtml', 'js', 'vbs', 'hta', 'wsf', 'sct'}


class Bad(ValueError):
    """Not a help file that can be read."""


def _number(b, at):
    x = 0
    for k in range(at, at + 10):
        x = x << 7 | b[k] & 0x7F
        if b[k] < 0x80:
            return x, k + 1
    raise Bad('a number that is too long')


class Help:
    def __init__(self, data):
        self.data = data
        try:
            self._read()
        except (struct.error, IndexError) as e:
            raise Bad('ends early') from e

    def _read(self):
        b = self.data
        if bytes(b[:4]) != b'ITSF':
            raise Bad('no help file')
        version, head = struct.unpack_from('<II', b, 4)
        top, size = struct.unpack_from('<QQ', b, 0x48)
        self.base = struct.unpack_from('<Q', b, 0x58)[0] if version >= 3 and head >= 0x60 else top + size
        if bytes(b[top:top + 4]) != b'ITSP':
            raise Bad('no list of names')
        skip, piece = struct.unpack_from('<I', b, top + 8)[0], struct.unpack_from('<I', b, top + 16)[0]
        count = struct.unpack_from('<I', b, top + 0x2C)[0]
        if not 64 <= piece <= 1 << 20 or count > 1 << 20:
            raise Bad('a size that cannot be')
        self.names, self.cut = {}, False                       # cut: there are more names than were read
        for k in range(count):
            at = top + skip + k * piece
            part = bytes(b[at:at + piece])
            if part[:4] != b'PMGL' or len(part) < piece:
                continue
            p, end = 0x14, piece - min(struct.unpack_from('<I', part, 4)[0], piece)
            while p < end:
                if len(self.names) >= MOST_NAMES:
                    self.cut = True
                    break
                n, p = _number(part, p)
                name = part[p:p + n].decode('utf-8', 'replace')
                where, p = _number(part, p + n)
                start, p = _number(part, p)
                size, p = _number(part, p)
                if self.names.get(name, (where, start, size)) != (where, start, size):      # Windows opens one of the two: both are looked at
                    if name[:1] != '/':
                        raise Bad('two parts of one name')
                    name = f'/{len(self.names)}{name}'
                self.names[name] = where, start, size
        self.packed = None
        content, control, table = (self.names.get(x) for x in ('::DataSpace/Storage/MSCompressed/Content', '::DataSpace/Storage/MSCompressed/ControlData', _TABLE))
        if content and control and table:
            c, t = self._raw(control), self._raw(table)
            if c[4:8] != b'LZXC' or len(t) < 0x28:
                raise Bad('an unknown way of packing')
            kind, every, window = struct.unpack_from('<III', c, 8)
            unit = 0x8000 if kind == 2 else 1
            entries, width, skip, whole, packed, frame = struct.unpack_from('<IIIQQQ', t, 4)
            every, window = every * unit // 0x8000, (window * unit).bit_length() - 1
            if frame != 0x8000 or width != 8 or not 0 < every <= 1024 or not 15 <= window <= 21 or skip + entries * 8 > len(t):
                raise Bad('an unknown way of packing')
            self.packed = self.base + content[1], list(struct.unpack_from(f'<{entries}Q', t, skip)) + [packed], every, window, whole
        self.have, self.out = {}, 0

    def _raw(self, entry):
        return bytes(self.data[self.base + entry[1]:self.base + entry[1] + entry[2]])

    def _piece(self, k):
        """What the packed stream holds from one place on where it can be entered to the next."""
        if k not in self.have:
            start, places, every, window, whole = self.packed
            a, b = places[k * every], places[min((k + 1) * every, len(places) - 1)]
            size = min(every * 0x8000, whole - k * every * 0x8000)
            if self.out + size > MOST_OUT:
                raise Bad('too large to be read whole')
            self.out += size
            self.have.clear()                              # (files are asked for in their order: one piece is enough)
            self.have[k] = lzx.unpack_stream(self.data[start + a:start + b], size, window)
        return self.have[k]

    def read(self, name, most=8 * 1024 * 1024):
        where, start, size = self.names[name]
        size = min(size, most)
        if where == 0:
            return self._raw((0, start, size))
        if where != 1 or not self.packed:
            raise Bad('a place that is not known')
        step, out, at = self.packed[2] * 0x8000, [], start
        try:
            while at < start + size:
                part = self._piece(at // step)[at % step:at % step + start + size - at]
                if not part:
                    raise Bad('ends early')
                out.append(part)
                at += len(part)
        except IndexError as e:
            raise Bad('ends early') from e
        return b''.join(out)

    def files(self):
        """The names of the files that were put in, in the order in which they lie there."""
        return sorted((x for x, e in self.names.items() if x[:1] == '/' and x[:2] not in ('/#', '/$') and e[2]), key=lambda x: self.names[x][:2])


def _between(page, opening, closing, longest, most):
    """[(opening, what stands between it and its end)]. Many that are opened and never closed cost no more time than others."""
    out, at, end = [], 0, None
    while len(out) < most:
        m = opening.search(page, at)
        if m and (not end or end.start() < m.end()):
            end = closing.search(page, m.end())
        if not m or not end:
            break
        at = m.end()
        if 0 < end.start() - at <= longest:
            out.append((m, page[at:end.start()]))
            at = end.end()
    return out


def starts(page):
    """([command], [(kind, script)]) of one page."""
    runs, scripts = [], []
    for _, text in _between(page, _OBJECT, _OBJECT_END, 400000, 5000):
        said = {k.lower(): html.unescape(a or b or c) for k, a, b, c in _PARAM.findall(text)}
        if said.get('command', '').strip().lower().split(',')[0] == 'shortcut' or 'item1' in said and said['item1'].lstrip()[:1] == ',':
            # ",program,what it is told": what stands before the first comma is the class of a window
            parts = said.get('item1', '').split(',', 2)
            if len(parts) > 1 and parts[1].strip():
                runs.append(' '.join(x.strip() for x in parts[1:]))
    for m, text in _between(page, _SCRIPT, _SCRIPT_END, 4000000, 2000):
        scripts.append(('vbs' if re.search(r'vbs', m[1], re.I) else 'js', text))
    return runs, scripts
