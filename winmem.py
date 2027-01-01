# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Riza Karlsen
"""Scripts that call Windows' own functions to put machine code into memory, their own or that of another program, and start it, or to copy
the memory of the program that holds the passwords of Windows.

coderules.py knows this for PowerShell, C# and the plain form in Python. AutoHotkey and AutoIt have DllCall, Node.js and Lua a library (ffi),
and Python can look a function up by its name; there the name stands in a text. One function of the three kinds says nothing (tools that read
the list of another window reserve memory there and write to it), and a library that offers all of Windows has them far apart. Nothing is run."""
import re

import fetchrun as F

INTO = 'puts machine code into memory and starts it'
TAKES = 'reads saved Windows passwords'
NEAR = 6000                                             # letters between the first and the last of the three
MOST = 20_000                                            # places looked at in one script

_p = F._p
_GATE = {'ahk': r'\bdllcall\b', 'au3': r'\bdllcall(?:address)?\b', 'lua': r'''\brequire\s{0,3}\(?\s{0,3}["'](?:ffi|alien)["']''',
         'js': r'''["'`](?:ffi|ffi-napi|ffi-rs|koffi|node-ffi|win32-api|bun:ffi)["'`]|\bdeno\.dlopen\b''', 'py': r'\b(?:ctypes|cffi|windll|win32process)\b'}
_GATE = {k: re.compile(v, re.I) for k, v in _GATE.items()}
_GATE.update(ah2=_GATE['ahk'], mjs=_GATE['js'], cjs=_GATE['js'], ts=_GATE['js'], pyw=_GATE['py'])
_USED = _p(r'''["'`.\\/](?:(virtual~~alloc(?:ex)?(?:numa|2)?|virtual~~protect(?:ex)?|(?:nt|zw)(?:allocate|protect)virtual~~memory|(?:nt|zw)mapviewof~~section)|'''
           r'''(rtl(?:move|copy)~~memory|write~~processmemory|(?:nt|zw)write~~virtualmemory|memmove)|'''
           r'''(create(?:remote)?~~thread(?:ex)?|(?:nt|zw)create~~threadex|rtlcreateuser~~thread|queueuser~~apc|(?:nt|zw)queueapc~~thread|set~~threadcontext)|'''
           r'''(minidump~~writedump))["'`(]''', re.I)
_FILLS = {'ahk': r'\bnumput\s{0,3}\(', 'ah2': r'\bnumput\s{0,3}\(', 'au3': r'\bdllstructsetdata\s{0,3}\(', 'lua': r'\bffi\.copy\s{0,3}\('}      # writes to memory without Windows
_FILLS = {k: re.compile(v, re.I) for k, v in _FILLS.items()}
_HOLDER = _p(r'''\bls~~ass(?:\.exe)?["'`]''', re.I)
_REMARKS = {'ahk': r'^\s{0,40};[^\n]*', 'ah2': r'^\s{0,40};[^\n]*', 'au3': r'^\s{0,40};[^\n]*', 'lua': r'^\s{0,40}--[^\n]*', 'py': r'^\s{0,40}#[^\n]*', 'pyw': r'^\s{0,40}#[^\n]*'}
_REMARKS = {k: re.compile(v, re.M) for k, v in _REMARKS.items()}


def signs(ext, text):
    """[(points, reason)] for one script."""
    gate = _GATE.get(ext)
    if not gate or _GATE['js'] is gate and not ('ffi' in text or 'win32-api' in text or 'dlopen' in text) or not gate.search(text):      # (the first is far quicker)
        return []
    text = F._JOINED.sub('', text[:F.MOST])
    if ext in _REMARKS:
        text = _REMARKS[ext].sub('', text)
    spots, dumps = [], False
    for _, m in zip(range(MOST), _USED.finditer(text)):
        if m[4]:
            dumps = True
        else:
            spots.append((m.start(), m.lastindex))
    out = [(45, TAKES)] if dumps and _HOLDER.search(text) else []
    kinds = {k for _, k in spots}
    if {1, 3} <= kinds and 2 not in kinds and ext in _FILLS:
        spots += [(m.start(), 2) for _, m in zip(range(MOST), _FILLS[ext].finditer(text))]
        spots.sort()
    last = {}
    for at, kind in spots:
        last[kind] = at
        if len(last) == 3 and at - min(last.values()) <= NEAR:
            return out + [(45, INTO)]
    return out
