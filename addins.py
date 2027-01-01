# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Riza Karlsen
"""Code that slips into another program: add-ins for Excel and Word that are programs themselves, and a changed start file of Discord."""
import lzma
import re
import struct

ADDIN = 'add-in that is a program: Excel or Word runs it as soon as it is opened'
DISCORD = 'changed start file of Discord: this code runs inside Discord and can take over the account'
EXTS = {'xll', 'wll'}
MOST, SCRIPTS, ROOM = 20_000, 20, 64 * 1024 * 1024
_SEVEN = re.compile(r'(?m)^\s{0,9}(RunProgram|AutoInstall|ExecuteFile|ExecuteParameters)\s{0,9}=\s{0,9}"((?:[^"\\\r\n]|\\.){1,4000})"', re.I)
_WINRAR = re.compile(rb'(?im)(?:^|(?<=CMT))(?:pre)?setup=([^\r\n\0]{3,2000})')
_IEXPRESS = {'RUNPROGRAM', 'POSTRUNPROGRAM', 'ADMQCMD', 'USRQCMD'}
_AHK = ('>AUTOHOTKEY SCRIPT<', '>AHK WITH ICON<')
_PACKED = re.compile(r'(?:ASSEMBLY|NATIVE_LIBRARY|DNA|SOURCE)(?:_LZMA)?\Z')
_ONLY_LOADS = re.compile(r'(?:module\.exports\s*=\s*)?require\(\s*(?:\'[^\'\r\n]{1,400}\'|"[^"\r\n]{1,400}")\s*\)\s*;?\s*')
_REMARK = re.compile(r'/\*.*?(?:\*/|\Z)|(?m:^[ \t]*//[^\n]*$)|(?m:^[ \t]*[\'"]use strict[\'"];?\s*$)', re.S)


def resources(data, part, wanted=lambda kind: True, missed=None):
    """[(type, name, start, size)] of what a program keeps in its resources. part: where they lie in the file (engine.resource_part).
    wanted: says which types are asked for, so that a heap of pictures does not use up the limit. missed: gets an entry when there was more."""
    lo, hi = part
    if hi - lo < 16:
        return []
    e = struct.unpack_from('<I', data, 0x3c)[0]
    dirs = e + 24 + (112 if bytes(data[e + 24:e + 26]) == b'\x0b\x02' else 96)
    base = struct.unpack_from('<I', data, dirs + 2 * 8)[0]

    visited, missed = [0], [] if missed is None else missed

    def entries(at):
        if not 0 <= at <= hi - lo - 16:
            return
        for k in range(sum(struct.unpack_from('<HH', data, lo + at + 12))):
            visited[0] += 1
            if lo + at + 24 + 8 * k > hi:
                return
            if visited[0] > 10 * MOST:                     # (a list can lead back to itself)
                missed.append('')
                return
            name, place = struct.unpack_from('<II', data, lo + at + 16 + 8 * k)
            if name & 0x80000000:
                s = lo + (name & 0x7FFFFFFF)
                n = struct.unpack_from('<H', data, s)[0] if s + 2 <= hi else 0
                name = bytes(data[s + 2:s + 2 + 2 * min(n, 200)]).decode('utf-16-le', 'replace')
            yield name, place
    out = []
    for kind, a in entries(0):
        if not wanted(kind):
            continue
        for name, b in entries(a & 0x7FFFFFFF) if a & 0x80000000 else ():
            for _, c in entries(b & 0x7FFFFFFF) if b & 0x80000000 else ((0, b),):
                if c & 0x80000000 or lo + c + 16 > hi:
                    continue
                rva, size = struct.unpack_from('<II', data, lo + c)
                start = lo + rva - base
                if lo <= start and start + size <= hi:
                    out.append((kind, name, start, size))
                if len(out) >= MOST:
                    missed.append('')
                    return out
    return out


def carried(data, part, missed=None):
    """[(name, contents)] of the .NET programs, libraries and scripts that an add-in made with Excel-DNA brings along; most are packed.
    missed: takes the names of those that could not be opened."""
    out, left, missed = [], ROOM, [] if missed is None else missed
    try:
        found = resources(data, part, lambda kind: isinstance(kind, str) and _PACKED.match(kind.upper()), missed)
    except struct.error:
        return out
    for kind, name, start, size in found:
        if left <= 0:                                      # (one large one in front must not hide the others)
            missed.append(str(name))
            break
        raw = bytes(data[start:start + min(size, ROOM)])
        if kind.upper().endswith('_LZMA'):
            try:
                raw = lzma.LZMADecompressor(lzma.FORMAT_ALONE, memlimit=256 * 1024 * 1024).decompress(raw, left)
            except (lzma.LZMAError, EOFError, MemoryError):
                missed.append(str(name))
                if len(missed) >= 20:
                    break
                continue
        left -= len(raw)
        ending = '.dll' if raw[:2] == b'MZ' else '.cs' if kind.upper().startswith('SOURCE') else '.xml'
        out.append((str(name) + ending, raw))
    return out


def told(data, part, missed=None):
    """([command], [AutoHotkey script]) that a program keeps in its resources as plain text: what a setup made with IExpress starts, and the
    script of a program made with AutoHotkey. missed: gets an entry when there was more than is given back."""
    runs, scripts, places, missed = [], [], set(), [] if missed is None else missed
    try:
        found = resources(data, part, lambda kind: kind == 10, missed)      # (10: data of any kind)
    except struct.error:
        return runs, scripts
    # AutoHotkey runs the one with its own name, so that one comes first
    for kind, name, start, size in sorted(found, key=lambda x: x[1] not in _AHK):
        if size < 4:
            continue
        if isinstance(name, str) and name.upper() in _IEXPRESS:
            text = bytes(data[start:start + min(size, 4000)]).split(b'\0')[0].decode('cp1252', 'replace').strip()
            if text and text != '<None>' and text not in runs:
                runs.append(text)
        elif name in _AHK or bytes(data[start:start + 64]).lstrip(b'\xef\xbb\xbf \r\n').startswith(b'; <COMPILER: '):
            if start in places:                            # (many names can stand for the same bytes)
                continue
            if len(scripts) >= SCRIPTS:
                missed.append(str(name))
                break
            places.add(start)
            scripts.append(bytes(data[start:start + min(size, 8 * 1024 * 1024)]))
    return runs, scripts


def after_unpacking(data, end):
    """[command] that a self-extracting archive made with 7-Zip or WinRAR starts when it has unpacked itself. end: where the program itself ends.
    (WinRAR can also pack this text; then it is not seen here.)"""
    out, head = [], bytes(data[end:end + 1024 * 1024])
    at = head.find(b';!@Install@!UTF-8!')
    if at >= 0:
        text = head[at:at + 64 * 1024].split(b';!@InstallEnd@!')[0].decode('utf-8', 'replace')
        said = {}
        for k, v in _SEVEN.findall(text):
            v = re.sub(r'\\(.)', lambda m: {'n': ' ', 't': ' '}.get(m[1], m[1]), v)
            k = k.lower()
            if k in ('runprogram', 'autoinstall'):
                out.append(re.sub(r'(?i)^(?:(?:hidcon|nowait|fm\d|forcenowait|shc|x\d{2}):)+', '', v))
            else:
                said[k] = v
        if said.get('executefile'):
            out.append((said['executefile'] + ' ' + said.get('executeparameters', '')).strip())
    if b'Rar!\x1a\x07' in head:
        for part in (head, bytes(data[max(end, len(data) - 64 * 1024):])):
            out += [x.decode('utf-8', 'replace').strip() for x in _WINRAR.findall(part)]
    return list(dict.fromkeys(x for x in out if x))[:50]


def start_of_discord(path, data):
    """Is this the small file with which Discord starts its own code, and does it do more than that? (BetterDiscord only adds a line that loads
    its own file.)"""
    p = str(path).replace('/', '\\').lower()
    if not p.endswith('\\index.js') or '\\discord_desktop_core' not in p:
        return False
    if len(data) > 200_000:                                # (the real one is one line)
        return True
    text = _REMARK.sub(' ', bytes(data).decode('utf-8', 'replace').lstrip('\ufeff'))
    return bool(_ONLY_LOADS.sub(' ', text).strip()) and len(data) > 8
