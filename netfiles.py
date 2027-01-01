# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Riza Karlsen
"""The files that a .NET program carries inside itself, and the script in a program that was made from a PowerShell script (PS2EXE and the like).

Such a program hands its script to the PowerShell in Windows without starting its program, so no command line shows it. The script lies in
the program either as one of its files or as one long packed text."""
import base64
import re
import struct
import zlib

import netcode

MOST_FILES, MOST_TEXTS, MOST_SIZE = 50_000, 200_000, 64 * 1024 * 1024       # (a program in many languages has thousands of short texts)
MOST_SCRIPTS, LEAST = 60, 30                                                # (a file below 30 bytes does nothing)
_SET, _STUB = b'\xce\xca\xef\xbe', b'This program '                       # (how a set of resources begins; what stands at the start of programs)
_BASE64 = re.compile(rb'\s{0,9}TV(?:[qp]Q|oA|ro|pA)A')
_PACKED = re.compile(r'[A-Za-z0-9+/\s]{60,}={0,2}\s*')
_BATCH = re.compile(r'\s{0,40}@echo\s{1,4}off\b', re.I)
_LANGUAGE = re.compile(r'(?m)^[ \t]*(?:param\s*\(|function\s+[\w-]+|\$[\w:{]+\s*=|#|<#|[A-Z][a-z]+-[A-Z]\w+|\[\w|if\s*\(|try\s*\{|Add-Type)|\b(?:Write|Get|Set|New|Start|Invoke|Add)-[A-Z]\w+|\biex\b', re.I)


def files(t, m):
    """[(name, place, size)] of the files inside, without tiny ones. MOST_FILES of them: there may be more."""
    head = t.at(struct.unpack_from('<I', m, struct.unpack_from('<I', m, 60)[0] + 24 + (112 if struct.unpack_from('<H', m, struct.unpack_from('<I', m, 60)[0] + 24)[0] == 0x20B else 96) + 14 * 8)[0])
    rva, size = struct.unpack_from('<II', m, head + 24)
    if not rva or not size:
        return []
    base, out, left = t.at(rva), [], 2 * len(m)
    for offset, _, name, where in t.rows(0x28, MOST_FILES):
        if where or offset + 4 > size or base + offset + 4 > len(m):      # (kept in another file, or nowhere: that must not hide the others)
            continue
        n = struct.unpack_from('<I', m, base + offset)[0]
        if LEAST <= n <= size - offset - 4 and base + offset + 4 + n <= len(m):
            out.append((t.name(name), base + offset + 4, n))
            if bytes(m[base + offset + 4:base + offset + 8]) == _SET and len(out) < MOST_FILES and n <= left:
                left -= n                                       # (many names for the same large one cost nothing)
                try:
                    inner = packed_set(bytes(m[base + offset + 4:base + offset + 4 + min(n, MOST_SIZE)]), base + offset + 4)
                    out += [x for x in inner if x[2] >= LEAST][:MOST_FILES - len(out)]
                except (struct.error, IndexError):
                    pass
    return out[:MOST_FILES]


def _count(b, i):
    """(a number in the form that .NET writes in front of a text, where it ends)"""
    n = 0
    for k in range(5):
        n |= (b[i + k] & 0x7F) << 7 * k
        if b[i + k] < 0x80:
            return n, i + k + 1
    raise IndexError


def packed_set(b, base=0):
    """[(name, place, size)] of what lies in a set of resources (.resources): what Visual Studio makes of the files, pictures and texts that
    somebody adds to a program. Only whole files and texts, no objects."""
    i = 12 + struct.unpack_from('<I', b, 8)[0]
    form, every, types = struct.unpack_from('<III', b, i)
    i += 12
    if form != 2 or types > 1000:
        return []
    for _ in range(types):
        n, i = _count(b, i)
        i += n
    i += -i % 8
    places = struct.unpack_from(f'<{min(every, MOST_FILES)}I', b, i + 4 * every)      # (in front of them a number for each name)
    i += 8 * every
    data, names, out = struct.unpack_from('<I', b, i)[0], i + 4, []
    for place in places:
        try:
            n, at = _count(b, names + place)
            name = b[at:at + min(n, 1000)].decode('utf-16-le', 'replace')
            kind, at = _count(b, data + struct.unpack_from('<I', b, at + n)[0])
            if kind == 1:                                               # a text
                n, at = _count(b, at)
            elif kind in (0x20, 0x21):                                  # a file
                n, at = struct.unpack_from('<I', b, at)[0], at + 4
            else:
                continue
        except (struct.error, IndexError):
            continue
        if 0 < n <= len(b) - at:
            out.append((name, base + at, n))
    return out


def opened(m, at, size):
    """(the program in a file that was packed or made unrecognisable, how) or (None, ''): packed, as text, backwards, or each byte changed by
    the same number. (None, 'packed') when it is damaged further in."""
    if size < 200:
        return None, ''
    head = bytes(m[at:at + 1024])
    if head[:2] == b'MZ':
        return None, ''
    for skip in (0, 4):                                                 # (some write the length in front)
        for bits in (31, 15, -15):
            if bits == 31 and head[skip:skip + 2] != b'\x1f\x8b' or bits == 15 and (head[skip] & 15 != 8 or int.from_bytes(head[skip:skip + 2], 'big') % 31):
                continue
            try:
                first = zlib.decompressobj(bits).decompress(head[skip:], 1024)
            except zlib.error:
                continue
            if first[:2] == b'MZ' and (_STUB in first or b'PE\0\0' in first):
                try:
                    return zlib.decompressobj(bits).decompress(bytes(m[at + skip:at + min(size, MOST_SIZE)]), MOST_SIZE), 'packed'
                except zlib.error:
                    return None, 'packed'
    if _BASE64.match(head):
        try:
            return base64.b64decode(re.sub(rb'\s', b'', bytes(m[at:at + min(size, MOST_SIZE)]))), 'text'
        except ValueError:
            pass
    if bytes(m[at + size - 2:at + size]) == b'ZM' and _STUB[::-1] in bytes(m[at + max(size - 1024, 0):at + size]):
        return bytes(m[at:at + min(size, MOST_SIZE)])[::-1], 'backwards'
    k = head[0] ^ 0x4D
    if k and head[1] ^ k == 0x5A and _STUB in (head := head.translate(table := bytes(x ^ k for x in range(256)))):
        return bytes(m[at:at + min(size, MOST_SIZE)]).translate(table), 'changed'
    return None, ''


def script_text(raw):
    """The bytes as a PowerShell script, or ''."""
    for how in ('utf-8-sig', 'utf-16'):
        if how == 'utf-16' and raw[:2] not in (b'\xff\xfe', b'\xfe\xff') and raw[1:2] != b'\0':
            continue
        try:
            text = raw.decode(how)
        except UnicodeDecodeError:
            continue
        if sum(c < ' ' and c not in '\r\n\t' for c in text[:4000]) == 0 and _LANGUAGE.search(text[:20000]):
            return text
    return ''


def script_kind(m, at, size):
    """The ending that a file without one of a script should have: 'ps1' or 'bat' when it reads like one, else ''."""
    if not 60 <= size <= 4 << 20 or any(x < 9 for x in bytes(m[at:at + 64]).replace(b'\0', b'')):
        return ''
    text = script_text(bytes(m[at:at + size]))
    return 'bat' if _BATCH.match(text or bytes(m[at:at + 64]).decode('latin-1')) else 'ps1' if text else ''


def scripts(t, m):
    """The PowerShell scripts that the program holds as long packed texts, when it can hand one to PowerShell. MOST_SCRIPTS of them: there
    may be more."""
    a, size = t.names
    if m[a:a + size].find(b'AddScript\0') < 0:
        return []
    (a, size), out, i, n = t.texts, [], 1, 0
    while i < size and n < MOST_TEXTS and len(out) < MOST_SCRIPTS:
        n += 1
        at, length = t._length(a + i)
        if length > 120 and at + length <= a + size:
            text = bytes(m[at:at + min(length & ~1, 32 * 1024 * 1024)])
            text = text.decode('utf-16-le', 'replace')
            if _PACKED.fullmatch(text):
                try:
                    text = script_text(base64.b64decode(re.sub(r'\s', '', text)))
                except ValueError:
                    text = ''
            else:
                text = text if script_text(text.encode('utf-8', 'replace')) else ''
            if text and text not in out:
                out.append(text)
        i = at - a + max(length, 0)
    return out


def read(m):
    """([(name, place, size)], [script]) of a program; empty when it is none of .NET or cannot be read."""
    try:
        t = netcode.Tables(m)
    except (netcode.Broken, struct.error, IndexError, KeyError, ValueError, ZeroDivisionError):
        return [], []
    out = []
    for look in (files, scripts):
        try:
            out.append(look(t, m))
        except (netcode.Broken, struct.error, IndexError, KeyError, ValueError):
            out.append([])
    return out[0], out[1]
