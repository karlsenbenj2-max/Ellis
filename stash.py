# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Riza Karlsen
"""Scripts that take their real code out of a file nobody would look at (a picture, a font, a sound), out of the registry or out of characters
that cannot be seen, and run it.

The script alone shows nothing harmful then, and the picture is a real picture. What gives it away is that something read from there is run
as code: no ordinary program does that. The value is followed by its name from where it is read to where it is run. Nothing is run here."""
import bisect
import re

PICTURE = 'runs code that is hidden in a picture, a font or another file that holds no code'
REGISTRY = 'runs code that it keeps in the registry'
UNSEEN = 'runs code that is written in characters nobody can see'
MOST = 4 * 2 ** 20
STEPS = 60_000                                          # statements looked at in one script
FAR, SHORT = 6000, 1500                                 # letters over which a name is followed; one of a single letter stands for many things in a large script

_FILE = re.compile(r'''\.(?:png|jpe?g|gif|bmp|ico|webp|tiff?|svg|ttf|otf|woff2?|eot|mp3|mp4|wav|ogg|avi|webm)["'`]''', re.I)
_KEEPS = re.compile(r'\bregread\s{0,3}\(|\bqueryvalue(?:ex)?\s{0,3}\(|\bget-itemproperty(?:value)?\b|\bregistry\]?::getvalue\(', re.I)
_READS = {                                              # what reads a file, for each language: "open" is an everyday word in the scripts of web pages
    'js': re.compile(r'\b(?:read(?:Text)?File(?:Sync)?|createReadStream|Bun\.file|Jimp|sharp|loadImage)\b'),
    'py': re.compile(r'\b(?:open|read_bytes|read_text|imread|fromfile)\b'),
    'ps1': re.compile(r'\b(?:readall(?:bytes|text|lines)|get-content|gc|cat|type|open(?:read|text)?|bitmap|fromfile|filestream|streamreader)\b', re.I),
    'vbs': re.compile(r'\b(?:opentextfile|loadfromfile)\b', re.I),
    'lua': re.compile(r'\bopen\b'),
    'php': re.compile(r'\b(?:file_get_contents|fopen|readfile|file|imagecreatefrom\w{3,5}|include(?:_once)?|require(?:_once)?)\b', re.I),
}
_JS_READS = ('readFile', 'readTextFile', 'createReadStream', 'Bun.file', 'Jimp', 'sharp', 'loadImage', 'egRead')
_RUNS = {
    'js': re.compile(r'\beval\s{0,3}\(|(?<![\w.$])(?:new\s{1,3})?Function\s{0,3}\(|\brunIn(?:This|New)?Context\s{0,3}\(|\bvm\.(?:Script|compileFunction)\s{0,3}\(|\._compile\s{0,3}\('),
    'py': re.compile(r'(?<![\w.])(?:exec|eval)\s{0,3}\(|\bmarshal\.loads\s{0,3}\('),
    'ps1': re.compile(r'(?<![\w-])(?:iex|invoke-expression)\b|assembly\]::(?:unsafe)?load\w{0,5}\(|\[scriptblock\]::create\(|\.invokescript\(|newscriptblock\(', re.I),
    'vbs': re.compile(r'\bexecute(?:global)?\b|\beval\s{0,3}\(', re.I),
    'lua': re.compile(r'(?<![\w.:])load(?:string)?\s{0,3}\('),
    'php': re.compile(r'(?<![\w>:$])(?:eval|assert)\s{0,3}\(|(?<![\w>:$])(?:include|require)(?:_once)?\b', re.I),
}
_SAME = {'mjs': 'js', 'cjs': 'js', 'ts': 'js', 'pyw': 'py', 'psm1': 'ps1'}
_GIVEN = re.compile(r'(?:^|[\s,({}])\$?([A-Za-z_]\w{0,60})\s{0,3}(?:\[[^\]\n]{0,40}\]\s{0,3})?[:+.]?=(?![=>])')
_FOR = re.compile(r'\bfor(?:each)?\s{0,3}\(?\s{0,3}(?:const\s|let\s|var\s)?\s{0,3}\$?([A-Za-z_]\w{0,60})\s{1,3}(?:in|of)\b', re.I)
_WITH = re.compile(r'\bas\s{1,3}([A-Za-z_]\w{0,60})\s{0,3}:')
_SPLIT = re.compile(r'[;\n]')
_UNSEEN = re.compile(r'\b0xe0100\b|\b917760\b|\\u\{e0100\}', re.I)
_UNSEEN2 = re.compile(r'\b0xfe00\b|\b65024\b|\\ufe00', re.I)
_REMOVES = re.compile(r'uninstallstring|pschildname|msiexec|modifypath', re.I)      # (the command that removes a program stands in the registry, and scripts run it from there)


def _unseen(text, runs):
    if not ('0100' in text and ('E0100' in text or 'e0100' in text) or '917760' in text):       # (far quicker than the pattern)
        return False
    both = [[m.span() for m in rx.finditer(text)] for rx in (_UNSEEN2, runs)]
    for m in _UNSEEN.finditer(text) if all(both) else ():
        near = [x[(i := bisect.bisect_left(x, (m.start() - 1500, 0))):i + 1] for x in both]
        if all(x and x[0][1] <= m.end() + 1500 for x in near):
            return True
    return False


def signs(ext, text):
    """[(points, reason)] for one script."""
    ext = _SAME.get(ext, ext)
    runs = _RUNS.get(ext)
    if not runs:
        return []
    text = text[:MOST]
    out = [(45, UNSEEN)] if ext == 'js' and _unseen(text, runs) else []
    if ext == 'js' and not any(x in text for x in _JS_READS):           # (by far the quickest look, and most scripts end here)
        return out
    reads = _READS[ext]
    kept = (ext != 'js' or 'egRead' in text) and _KEEPS.search(text)
    # (first the name of a picture, which is rare, and then what stands in front of it: far quicker than the common words)
    if not (kept or any(reads.search(text, max(m.start() - 1000, 0), m.start()) for _, m in zip(range(2000), _FILE.finditer(text)))) or not runs.search(text):
        return out
    names, found, at = {}, set(), 0
    for _, step in zip(range(STEPS), _SPLIT.split(text)):
        here, at = at, at + len(step) + 1
        if len(step) < 5:
            continue
        step = step[:4000]
        why = None
        if (f := _FILE.search(step)) and reads.search(step, 0, f.start()):
            why = PICTURE
            if ext == 'php' and re.search(r'\b(?:include|require)(?:_once)?\b[^;\n]{0,300}\.svg["\']\s{0,3}\)?\s{0,3}$', step, re.I):
                continue
        elif kept and _KEEPS.search(step) and not _REMOVES.search(step):
            why = REGISTRY
        if names and not why:
            for n, (since, reason, use) in list(names.items()):
                if here - since > (SHORT if len(n) == 1 else FAR):
                    del names[n]
                elif use.search(step) and not (reason == REGISTRY and _REMOVES.search(step)):
                    why = reason
                    break
        if not why:
            continue
        for m in runs.finditer(step):
            # what is run: behind the word, or in PowerShell also in front of it ($text | iex)
            part = step[max(m.start() - 300, 0) if ext == 'ps1' else m.end():m.end() + 500]
            if _FILE.search(part) or _KEEPS.search(part) or any(use.search(part) for _, _, use in names.values()):
                found.add(why)
        for rx in (_GIVEN, _FOR, _WITH):
            for m in rx.finditer(step[:400]):
                n = m[1]
                if len(names) < 40 or n in names:
                    names[n] = (here, why, re.compile((r'\$' if ext in ('ps1', 'php') else r'(?<![\w$.])') + re.escape(n) + (r'\b(?!(?:\.\w{1,40})?\)?["\']?\\)' if ext == 'ps1' and why == REGISTRY else r'\b'), re.I if ext in ('ps1', 'vbs') else 0))
    return out + [(45, x) for x in sorted(found)]
