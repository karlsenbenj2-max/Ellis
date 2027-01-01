# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Riza Karlsen
"""The files that a .NET program carries inside itself, and the script in a program that was made from a PowerShell script (PS2EXE and the like).

Such a program hands its script to the PowerShell in Windows without starting its program, so no command line shows it. The script lies in
the program either as one of its files or as one long packed text."""
import base64
import re
import struct

import netcode

MOST_FILES, MOST_TEXTS, MOST_SIZE = 2000, 200_000, 64 * 1024 * 1024
_PACKED = re.compile(r'[A-Za-z0-9+/\s]{60,}={0,2}\s*')
_LANGUAGE = re.compile(r'(?m)^\s*(?:param\s*\(|function\s+[\w-]+|\$[\w:{]+\s*=|#|<#|[A-Z][a-z]+-[A-Z]\w+|\[\w|if\s*\(|try\s*\{|Add-Type)|\b(?:Write|Get|Set|New|Start|Invoke|Add)-[A-Z]\w+|\biex\b', re.I)


def files(t, m):
    """[(name, place, size)] of the files inside."""
    head = t.at(struct.unpack_from('<I', m, struct.unpack_from('<I', m, 60)[0] + 24 + (112 if struct.unpack_from('<H', m, struct.unpack_from('<I', m, 60)[0] + 24)[0] == 0x20B else 96) + 14 * 8)[0])
    rva, size = struct.unpack_from('<II', m, head + 24)
    if not rva or not size:
        return []
    base, out = t.at(rva), []
    for offset, _, name, where in t.rows(0x28, MOST_FILES):
        if where or offset + 4 > size:                     # (kept in another file)
            continue
        n = struct.unpack_from('<I', m, base + offset)[0]
        if 0 < n <= size - offset - 4 and base + offset + 4 + n <= len(m):
            out.append((t.name(name), base + offset + 4, n))
    return out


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


def scripts(t, m):
    """The PowerShell scripts that the program holds as long packed texts, when it can hand one to PowerShell."""
    a, size = t.names
    if m[a:a + size].find(b'AddScript\0') < 0:
        return []
    (a, size), out, i, n = t.texts, [], 1, 0
    while i < size and n < MOST_TEXTS and len(out) < 8:
        n += 1
        at, length = t._length(a + i)
        if length > 120 and at + length <= a + size:
            text = bytes(m[at:at + min(length & ~1, 32 * 1024 * 1024)])
            if not any(text[1:200:2]):
                text = text.decode('utf-16-le', 'replace')
                if _PACKED.fullmatch(text):
                    try:
                        text = script_text(base64.b64decode(re.sub(r'\s', '', text)))
                    except ValueError:
                        text = ''
                else:
                    text = text if script_text(text.encode('utf-8', 'replace')) else ''
                if text:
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
