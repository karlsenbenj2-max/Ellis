# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Riza Karlsen
"""Program text in Go, Rust, C#, Java, Kotlin and Lua that fetches a program and starts it, or runs code it fetched. Nothing is built or run:
the text is read (tests/test_srcfetch.py).

A Go module can do this in init() and a Rust crate in build.rs, which run as soon as somebody uses or builds them. In other places it is also
what an updater does, so an ordinary address there says little; one that is hidden, or bare, says more. The file that is started must be the
one that was saved: the same name in the text, or the same variable."""
import re
import time

import fetchrun as F

BY_ITSELF = 'fetches a program from the internet and starts it as soon as somebody uses or builds this code'
NEAR = 3000
_p = F._p
_FETCH = {
    'go': _p(r'\bhttp\.(?:Get|Post|NewRequest(?:WithContext)?)\s{0,3}\('),
    'rs': _p(r'\b(?:reqwest::(?:blocking::)?get|ureq::get|minreq::get|attohttpc::get|\w{1,30}\.get)\s{0,3}\((?=\s{0,3}["&\w])'),
    'cs': _p(r'\.(?:Down~~load(?:File|Data|String)(?:Async|TaskAsync)?|Get(?:ByteArray|Stream|String)?Async|OpenRead)\s{0,3}\('),
    'java': _p(r'\bnew\s{1,3}URL\s{0,3}\(|\bURI\.create\s{0,3}\(|(?<![\w.])URL\s{0,3}\('),
    'lua': _p(r'\b(?:[\w.]{1,30}\.request|https?\.get)\s{0,3}\(|\brequire\s{0,3}\(?\s{0,3}["\'](?:socket\.http|ssl\.https)["\']\s{0,3}\)?\.request\s{0,3}\(')}
_SAVE = {
    'go': _p(r'\b(?:os|ioutil)\.(?:Create|OpenFile|WriteFile)\s{0,3}\('),
    'rs': _p(r'\b(?:fs::write|File::create)\s{0,3}\('),
    'cs': _p(r'\.Down~~loadFile(?:Async|TaskAsync)?\s{0,3}\(|\bFile\.(?:WriteAllBytes(?:Async)?|Create|OpenWrite)\s{0,3}\(|\bnew\s{1,3}FileStream\s{0,3}\('),
    'java': _p(r'\bFiles\.(?:copy|write)\s{0,3}\(|\bFileOutputStream\s{0,3}\(|\bcopyURLToFile\s{0,3}\(|\.writeBytes\s{0,3}\('),
    'lua': _p(r'\bio\.open\s{0,3}\(')}
_START = {
    'go': _p(r'\bex~~ec\.Command(?:Context)?\s{0,3}\(|\bos\.StartProcess\s{0,3}\('),
    'rs': _p(r'\bCommand::new\s{0,3}\('),
    'cs': _p(r'\bProcess\.Start\s{0,3}\(|\bnew\s{1,3}ProcessStartInfo\s{0,3}\('),
    'java': _p(r'\.ex~~ec\s{0,3}\(|\bProcessBuilder\s{0,3}\(|\bDesktop\.getDesktop\(\)\.open\s{0,3}\('),
    'lua': _p(r'\bos\.ex~~ecute\s{0,3}\(|\bio\.popen\s{0,3}\(')}
# Code that was fetched and is run inside the program itself.
_INSIDE = {'cs': _p(r'\bAssembly\.Lo~~ad\s{0,3}\('), 'lua': _p(r'(?<![\w.])lo~~ad(?:string)?\s{0,3}\('),
           'java': _p(r'\.defineClass\s{0,3}\(|\bnew\s{1,3}URLClassLo~~ader\s{0,3}\(')}
_KINDS = {'go': 'go', 'rs': 'rs', 'cs': 'cs', 'java': 'java', 'kt': 'java', 'lua': 'lua'}
EXTS = frozenset(_KINDS)

_FILE = re.compile(r'["`\']([^"`\'\n]{1,200})["`\']')
_SET = re.compile(r'(?<![\w.])(?:let\s{1,3}(?:mut\s{1,3})?|val\s{1,3}|var\s{1,3}|local\s{1,3}|string\s{1,3}|String\s{1,3}|Path\s{1,3}|File\s{1,3})?([A-Za-z_]\w{0,60})\s{0,3}(?:,\s{0,3}\w{1,30}\s{0,3})?:?=(?!=)\s{0,3}([^;\n]{1,400})')
_AS_STARTED = {'go': re.compile(r'\bfunc\s{1,3}init\s{0,3}\(\s{0,3}\)\s{0,3}\{')}


def _files(part):
    """The names of files in this piece of text, without their folders."""
    out = set()
    for m in _FILE.finditer(part):
        name = re.split(r'[\\/]', m[1])[-1].lower()
        if re.search(r'[a-z0-9]\.[a-z0-9]{1,5}$', name) and '://' not in m[1] or re.fullmatch(r'[\w-]{4,40}', name) and re.search(r'[\\/]', m[1]):
            out.add(name)
    return out


def _named(text, part):
    """The variables in this piece that were given a value in `text`, and the files behind them."""
    names = set(re.findall(r'(?<![\w.])[A-Za-z_]\w{0,60}(?!\s{0,3}[\w(:.])', _FILE.sub('""', part)))
    files = _files(part)
    kept = set()
    for m in _SET.finditer(text):
        if m[1] in names and (_files(m[2]) or re.search(r'(?i)temp|join|path|combine', m[2])):
            kept.add(m[1])
            files |= _files(m[2])
    return kept, files


def _by_itself(kind, name, text, at):
    if kind == 'rs':
        return re.split(r'[\\/]', name)[-1].lower() == 'build.rs'
    if kind != 'go':
        return False
    for m in _AS_STARTED['go'].finditer(text, max(at - 20000, 0), at):
        if '\n}' not in text[m.end():at] and '\nfunc ' not in text[m.end():at]:
            return True
    return False


def signs(ext, text, name=''):
    """[(points, reason)] for one file of program text."""
    kind = _KINDS.get(ext)
    if not kind or not (_START[kind].search(text) or kind in _INSIDE and _INSIDE[kind].search(text)):
        return []
    text, until, best = text[:F.MOST], time.monotonic() + F.SECONDS, {}

    def rate(where, itself, inside):
        if where == 'maker' or not where and not itself:
            return
        if itself:
            pts, why = (60 if where in ('hidden', 'bare') else 50 if where else 20), BY_ITSELF
        elif inside:
            pts, why = (50, F.OTHER) if where == 'open' else (60, F.HIDDEN if where == 'hidden' else F.BARE)
        else:
            pts, why = F.SAVES[where][0] if where != 'open' else 20, F.SAVES[where][1]
        best[why] = max(pts, best.get(why, 0))

    for _, m in zip(range(F.CALLS), _FETCH[kind].finditer(text)):
        if time.monotonic() > until:
            break
        if F._in_remark(text, m.start()):
            continue
        arg = F._call(text, m.end())
        part = text[max(m.start() - 600, 0):m.end() + NEAR]
        address = re.sub(r'^\s{0,3}(?:&|\w{1,20},\s{0,3})?(?:"(?:GET|POST)",\s{0,3})?', '', arg)
        where = F._where(address, text.replace(':=', ' =') if kind == 'go' else text, m.start())
        itself = _by_itself(kind, name, text, m.start())
        if kind in _INSIDE:
            before = text[max(m.start() - 300, 0):m.start()].rpartition('\n')[2]
            given = re.search(r'([A-Za-z_]\w{0,60})\s{0,3}(?:,\s{0,3}\w{1,30}\s{0,3})?=\s{0,3}[^=;]{0,200}$', before)
            for _, x in zip(range(20), _INSIDE[kind].finditer(text, max(m.start() - 300, 0), m.end() + NEAR)):
                body = F._call(text, x.end())
                if x.end() <= m.start() < x.end() + len(body) or given and x.start() > m.start() and F._uses(body, {given[1]}):
                    rate(where, itself, True)
        saved = [F._call(part, x.end()) for _, x in zip(range(20), _SAVE[kind].finditer(part))]
        if not saved:
            continue
        kept, files = set(), set()
        for x in saved:
            a, b = _named(part, x)
            kept, files = kept | a, files | b
        for _, x in zip(range(20), _START[kind].finditer(part)):
            a, b = _named(part, F._call(part, x.end()))
            if a & kept or b & files:
                rate(where, itself, False)
                break
    return sorted(((p, w) for w, p in best.items()), reverse=True)
