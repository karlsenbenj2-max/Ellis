# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Riza Karlsen
"""What an installer package for Windows (.msi) does apart from placing files: its own actions and its entries for the registry.

Such a package is a small database inside a compound file. Every table is one stream, kept column by column, whose texts are numbers of entries in
a common list of texts. The names of the streams are packed, two letters into one."""
import codecs
import re
import struct

import regfile
import setupscript

MOST_ROWS, MOST_TEXT = 200_000, 64 * 1024 * 1024
_LETTERS = '0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz._'
_ROOT = {0: 'hkcr', 1: 'hkcu', 2: 'hklm', 3: 'hku', -1: 'hkcu'}
_PLACES = {'systemfolder': 'C:\\Windows\\System32\\', 'system64folder': 'C:\\Windows\\System32\\', 'system16folder': 'C:\\Windows\\System\\', 'windowsfolder': 'C:\\Windows\\',
           'windowsvolume': 'C:\\', 'tempfolder': '%TEMP%\\', 'appdatafolder': '%APPDATA%\\', 'localappdatafolder': '%LOCALAPPDATA%\\', 'commonappdatafolder': 'C:\\ProgramData\\',
           'startupfolder': '%APPDATA%\\Microsoft\\Windows\\Start Menu\\Programs\\Startup\\'}
_HOLE = re.compile(r'\[(?:([%#!$]?)([^\[\]\\\r\n][^\[\]\r\n]{0,100})|\\(.))\]')


class Unread(ValueError):
    """An installer package, but one whose tables cannot be read."""


def packed(name, table=True):
    """The name of a table as the compound file has it."""
    out, k = ['\u4840'] if table else [], 0
    while k < len(name):
        a = _LETTERS.find(name[k])
        b = _LETTERS.find(name[k + 1]) if k + 1 < len(name) else -1
        if a < 0:
            out.append(name[k])
        elif b < 0:
            out.append(chr(0x4800 + a))
        else:
            out.append(chr(0x3800 + a + (b << 6)))
            k += 1
        k += 1
    return ''.join(out)


def _texts(pool, data):
    """([text], size of a number that stands for one)"""
    if len(pool) < 4:
        return [''], 2
    page, flags = struct.unpack_from('<HH', pool)
    code = {0: 'cp1252', 65001: 'utf-8', 20127: 'cp1252', 28591: 'latin-1', 1200: 'utf-16-le', 10000: 'mac-roman', 65000: 'utf-7'}.get(page, f'cp{page}')
    try:
        codecs.lookup(code)
    except LookupError:
        code = 'cp1252'
    out, at, k, end = [''], 0, 4, len(pool) - 3
    while k < end:
        size, used = struct.unpack_from('<HH', pool, k)
        k += 4
        if not size and used:                              # a text of 64 KB or more: its size takes the next entry
            if k >= end:
                break
            size = struct.unpack_from('<I', pool, k)[0]
            k += 4
        out.append(data[at:at + size].decode(code, 'replace') if size else '')
        at += size
        if at > len(data):
            break
    return out, 3 if flags & 0x8000 else 2


def _rows(raw, kinds, texts, wide):
    """The rows of a table. kinds: for each column 's' (a text) or the number of bytes of a number."""
    sizes = [wide if x == 's' else x for x in kinds]
    count, cols, at = len(raw) // sum(sizes), [], 0
    for kind, size in zip(kinds, sizes):
        part = raw[at:at + count * size]
        col = [int.from_bytes(part[k * size:k * size + size], 'little') for k in range(min(count, MOST_ROWS))]
        cols.append([texts[x] if x < len(texts) else '' for x in col] if kind == 's' else [x - (1 << (size * 8 - 1)) for x in col])
        at += count * size
    return list(zip(*cols))


def tables(data, wanted, cut=None):
    """{name: [{column: value}]} of these tables. Empty when this is no such package. cut: gets the names of tables with more than MOST_ROWS rows."""
    import engine as E
    own = {packed(x): x for x in ('_StringPool', '_StringData', '_Columns', *wanted)}
    names = []

    def want(name, head):
        if name in own and own[name] not in names:
            names.append(own[name])
            return True
        return False
    missed = []
    streams = E.ole_big_streams(data, len(own), missed=missed, small=True, want=want)
    got = dict(zip(names, streams))
    if not names:
        return {}
    if missed or len(streams) != len(names) or '_StringPool' not in got or '_StringData' not in got or sum(map(len, streams)) > MOST_TEXT:
        raise Unread('the tables cannot be read')
    texts, wide = _texts(got['_StringPool'], got['_StringData'])
    cols = {}
    for table, number, name, kind in _rows(got.get('_Columns', b''), ['s', 2, 's', 2], texts, wide):
        if table in wanted:
            kind &= 0xFFFF
            cols.setdefault(table, {})[number] = (name, 's' if kind & 0x0800 and kind & 0xFFF != 0x900 else 4 if kind & 0xFF == 4 else 2)
    out = {}
    for table, those in cols.items():
        if table in got:
            those = [those[k] for k in sorted(those)]
            if cut is not None and len(got[table]) // sum(wide if x[1] == 's' else x[1] for x in those) > MOST_ROWS:
                cut.append(table)
            out[table] = [dict(zip([x[0] for x in those], row)) for row in _rows(got[table], [x[1] for x in those], texts, wide)]
    return out


def _filled(text, values, deep=0, left=None):
    """The text with the values that the package gives its properties in the places that are left open for them.
    left: how many places are still filled; properties that name one another would go on for ever."""
    left = [500] if left is None else left

    def put(m):
        if m[3]:                                           # (a bracket that is meant as one)
            return m[3]
        name = m[2]
        left[0] -= 1
        if left[0] < 0:
            return ''
        if m[1] == '%':
            return '%' + name + '%'
        if m[1]:
            return 'C:\\Program Files\\App\\a.exe'
        if name == '~':
            return ' '
        if name.lower() in _PLACES:
            return _PLACES[name.lower()]
        if name in values and deep < 3:
            return _filled(values[name][:20000], values, deep + 1, left)[:20000]
        return 'C:\\Program Files\\App\\' if re.search(r'dir|folder|path', name, re.I) else ''
    return _HOLE.sub(put, text[:200_000]) if '[' in text else text[:200_000]


def _value(raw):
    """(text, is it a number) of an entry for the registry as the package writes it."""
    if raw[:2] == '##':
        return raw[1:], False
    if raw[:2] in ('#%', '#x', '#X'):
        return raw[2:], False
    if raw[:1] == '#':
        return raw[1:], True
    return raw, False


def lines(data, cut=None):
    """(what the package does as commands, [(points, reason)] of its own, [(kind of script, text)]), or None when this is no such package.
    cut: see tables()"""
    got = tables(data, ('CustomAction', 'Property', 'Registry'), cut)
    if not got:
        return None
    values = {str(x.get('Property', '')): str(x.get('Value', '')) for x in got.get('Property', [])}
    room = [16 * 1024 * 1024]                              # what all the filled texts together may take

    def filled(text, most=20000):
        out = _filled(text, values) if room[0] > 0 else text
        room[0] -= len(out)
        return out[:most]

    def whole(x):
        return x if isinstance(x, int) else 0
    runs, scripts, keys = [], [], []
    rows = [(whole(x.get('Type')) & 0x3F, str(x.get('Source', '')), str(x.get('Target', ''))) for x in got.get('CustomAction', [])]
    for kind, source, target in rows:
        if kind == 51 and source not in values:            # (sets a property, often the command that a helper then starts)
            values[source] = target
    for kind, source, target in rows:
        said = filled(target).strip()
        if kind in (37, 38):
            scripts.append(('js' if kind == 37 else 'vbs', target))
        elif kind in (53, 54):
            scripts.append(('js' if kind == 53 else 'vbs', filled(values.get(source, ''), 1024 * 1024)))
        elif kind == 50:
            runs.append((filled(values.get(source, '')) + ' ' + said).strip())
        elif kind in (2, 18, 34, 51) and re.search(r'[\s\\]', said):
            runs.append(said)
    for x in got.get('Registry', []):
        if not x.get('Key'):
            continue
        text, number = _value(filled(str(x.get('Value', ''))))
        setupscript._write(keys, _ROOT.get(whole(x.get('Root')) if x.get('Root') is not None else None, ''), filled(str(x.get('Key', ''))), filled(str(x.get('Name', ''))), text, number)
    runs = [' '.join(y.strip() for y in re.split(r'[\r\n]+', x[:20000])) for x in dict.fromkeys(runs) if x]
    return setupscript.steps(keys, runs) + (scripts,)
