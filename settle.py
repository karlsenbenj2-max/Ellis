# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Riza Karlsen
"""Programs that put a copy of themselves in another folder and let Windows start that copy at every sign-in. Python, Node.js, Go, Rust, C#. Nothing is run:
the text is read (tests/test_settle.py).

A setup for one user does this too, so by itself it is only a hint (Medium). A program that also hides the copy does not want to be found. A program
that starts with Windows from where it is gets nothing here: that is an ordinary setting."""
import re
import time

import fetchrun as F

STAYS = 'makes a hidden script, or a program in a folder that any program can write to, start with Windows'       # (the words of coderules.py: counted once)
HIDES = 'hides the copy of itself that starts with Windows'
_p = F._p
_SELF = {
    'py': re.compile(r'\bsys\.(?:executable|argv\[0\])|\b__file__\b'),
    'js': re.compile(r'\bprocess\.(?:execPath|argv\[[01]\]|argv0)|\b__filename\b'),
    'go': re.compile(r'\bos\.(?:Executable\(\)|Args\[0\])'),
    'rs': re.compile(r'\bcurrent_exe\(\)'),
    'cs': re.compile(r'\bApplication\.ExecutablePath|\bGet(?:Executing|Entry)Assembly\(\)\.Location|\bEnvironment\.ProcessPath|\bMainModule\.FileName')}
_KINDS = {'go': 'go', 'rs': 'rs', 'cs': 'cs'}
_COPY = re.compile(r'\b(?:copy2?|copyfile|copyFile(?:Sync)?|Copy|CopyFile[AW]?|CopyTo|move|rename(?:Sync)?)\s{0,3}\(')
_RUN_KEY = _p(r'(?i)curr~~entversion[\\/]{1,4}run(?:once)?\b')
_STARTUP = _p(r'(?i)start menu[\\/]{1,4}programs[\\/]{1,4}start~~up\b|SpecialFolder\.Start~~up\b')
_SETS = _p(r'\b(?:Set~~ValueEx[AW]?|SetString~~Value|SetExpandString~~Value|Set~~Value|set_~~value)\s{0,3}\(')
_TOOL = _p(r'(?i)\breg(?:\.exe)?\s{1,3}add\b[^\n]{0,200}?curr~~entversion[\\/]{1,4}run|\bschta~~sks(?:\.exe)?\s{1,3}/create\b')
_HIDE = _p(r'(?i)\batt~~rib(?:\.exe)?\s{1,3}[^\n]{0,20}?\+h\b|\bSetFile~~Attributes[AW]?\s{0,3}\(|\bFile\.SetAttr~~ibutes\s{0,3}\(')
_GIVEN = re.compile(r'(?<![\w$.])([A-Za-z_$][\w$]{0,60})(?:\s{0,3},\s{0,3}\w{1,40})?\s{0,3}(?::=|=(?![=>]))\s{0,3}([^\n;]{1,300})')


def _named(part, names):
    return bool(names and any(x in names for x in re.findall(r'[A-Za-z_$][\w$]*|"[^"]*', part)) or F._files(part) & names)


def _follow(given, names, rx=None):
    """These names and the ones that are made from them."""
    names = set(names)
    for _ in range(3):
        more = {n for n, v in given if n not in names and (rx and rx.search(v) or _named(v, names))}
        if not more or len(names) > 200:
            break
        names |= more
    return names


def _copies(text, me, until):
    """[(names, how it is written)] of the places to which the program copies itself."""
    out, given = [], [(m[1], m[2]) for _, m in zip(range(20_000), _GIVEN.finditer(text))]
    mine = _follow(given, (), me)
    for m in _COPY.finditer(text):
        if time.monotonic() > until:
            break
        args = F._call(text, m.end(), 600)
        first = F._first(args)
        second = F._first(args[len(first) + 1:])
        if text[m.start():m.start() + 5] == 'Copy(' and re.search(r'\bio\.$', text[max(m.start() - 4, 0):m.start()]):
            first, second = second, first                           # (Go: the target comes first)
        if not (me.search(first) or _named(first, mine)) or not second.strip():
            continue
        names = {x for x in F._files(second) if x[0] == '"'}
        if plain := re.fullmatch(r'\s*&?\s*([A-Za-z_$][\w$]*)(?:\.\w{1,20}\(\))?\s*', second):
            names.add(plain[1])
            made = [v for n, v in given if n == plain[1]]
            second += '\n' + '\n'.join(made)
            for v in made:                                          # (an opened file: its path is what counts)
                if x := re.search(r'\b(?:os\.Create|File::create|open|createWriteStream)\s{0,3}\(\s{0,3}&?([A-Za-z_$][\w$]*)', v):
                    names.add(x[1])
        out.append((_follow(given, names - mine), second))
    return out


# Scripts of Windows: what they call themselves, how they copy, hide and stay, each on a line of its own.
_ME = re.compile(r'\$PSCommandPath\b|\$MyInvocation\.(?:MyCommand\.(?:Path|Definition|Source)|InvocationName)\b|%~(?:f|dpnx)0|WScript\.ScriptFullName\b|%?\bA_ScriptFullPath\b%?|@ScriptFullPath\b', re.I)
_COPIES = re.compile(r'(?<![\w-])(?:copy-item|cpi|copy|xcopy|cp|filecopy|copyfile|move-item|move)\b', re.I)
_HOLDS = re.compile(r'^\s{0,40}(?:@?set\s{1,3}(?:/\w\s{1,3})?"?|(?:local|global|dim)\s{1,3})?\$?(\w{1,60})\s{0,3}[:+]?=(?!=)\s{0,3}(.{1,2000})', re.I)
_STARTS_IT = _p(r'curr~~entversion\\{1,2}run(?:once)?\b|\bregister-scheduled~~task\b|\bschta~~sks(?:\.exe)?\s[^\n]{0,20}/create\b', re.I)
_WRITES_IT = _p(r'\b(?:set|new)-item(?:pro~~perty)?\b|\breg(?:\.exe)?["\']?\s{1,3}add\b|\breg~~write\b|\bregister-|\bschta~~sks|::set~~value\(', re.I)
_START_FOLDER = _p(r'\\start~~up\\|%?\ba_start~~up(?:common)?\b|@start~~up(?:common)?dir\b|getfolderpath\([^()\n]{0,60}start~~up|specialfolders\([^()\n]{0,20}start~~up', re.I)
_HIDES_IT = _p(r'\batt~~rib(?:\.exe)?\s[^\n]{0,30}?\+h\b|\bfileset~~attrib\b[^\n]{0,400}?\+\w{0,4}h|\.attributes\s{0,3}(?:\+|-bor)?=[^\n]{0,80}?(?:hidden|\b[2367]\b|\b34\b)', re.I)
_EVERYDAY = {'env', 'appdata', 'localappdata', 'temp', 'tmp', 'userprofile', 'public', 'programdata', 'home', 'true', 'false', 'force', 'path', 'destination', 'recurse', 'nul', 'null',
             'a_appdata', 'a_startup', 'a_temp', 'appdatadir', 'startupdir', 'tempdir', 'y', 'f', 'overwrite', 'startup'}


def _tokens(part):
    """Names of variables and of files in a piece of a script."""
    part = _ME.sub(' ', part)
    return ({x.lower() for x in re.findall(r'[$%@]?\b([A-Za-z_]\w{0,60})(?![\w.(:-])', re.sub(r'"[^"$%\n]{0,1000}"', ' ', part))} - _EVERYDAY) | \
        {'"' + x.lower() for x in re.findall(r'([\w-]{1,60}\.(?:ps1|bat|cmd|vbs|vbe|js|jse|wsf|hta|exe|scr|com|pif|ahk|au3))\b', part, re.I)}


def _script(text):
    """[(points, reason)] for a script of Windows."""
    if not _ME.search(text) or not (_STARTS_IT.search(text) or _START_FOLDER.search(text)):
        return []
    lines = [y for x in text.split('\n')[:20_000] for y in ([x] if len(x) < 4000 else [z[:4000] for z in re.split(r'[;&]', x)[:20_000]])]      # (a whole script on one line)
    given = [(m[1].lower(), m[2]) for m in map(_HOLDS.match, lines) if m]
    mine, copy, stays = {n for n, v in given if _ME.search(v) and not _COPIES.search(v)}, set(), False
    for line in lines:
        if (c := _COPIES.search(line)) and (m := _ME.search(line, c.end()) or mine and re.compile(r'(?<!\w)[$%]?(?:' + '|'.join(map(re.escape, sorted(mine)[:20])) + r')(?!\w)%?', re.I).search(line, c.end())):
            rest = line[m.end():]
            copy |= _tokens(rest) - mine
            stays = stays or bool(_START_FOLDER.search(rest))
    if not copy and not stays:
        return []
    files = {n: {x for x in _tokens(v) if x[0] == '"'} for n, v in given}
    copy |= {x for n in list(copy) for x in files.get(n, ())}
    stays = stays or any(n in copy and _START_FOLDER.search(v) for n, v in given)
    names = copy | {n for n, v in given if _tokens(v) & copy and n not in mine}          # ($a = New-...Action -Argument "-File $d")
    stays = stays or any(_STARTS_IT.search(x) and _WRITES_IT.search(x) and _tokens(_quoted(x)) & names for x in lines)
    if not stays:
        return []
    return [(25, STAYS)] + ([(20, HIDES)] if any(_HIDES_IT.search(x) and _tokens(_quoted(x)) & copy for x in lines) else [])


def _quoted(line):
    return line.replace('"', ' ').replace("'", ' ')


def signs(ext, text):
    """[(points, reason)] for one program."""
    if ext in ('ps1', 'psm1', 'bat', 'cmd', 'vbs', 'ahk', 'au3'):
        return _script(text[:F.MOST])
    kind = 'py' if ext in F.PYTHON else 'js' if ext in F.NODE else _KINDS.get(ext)
    text = text[:F.MOST]
    if not kind or not _SELF[kind].search(text) or not (_RUN_KEY.search(text) or _STARTUP.search(text) or _TOOL.search(text)):
        return []
    until, key = time.monotonic() + F.SECONDS, _RUN_KEY.search(text)
    for names, where in _copies(text, _SELF[kind], until):
        if time.monotonic() > until:
            break
        stays = bool(_STARTUP.search(where))
        if not stays and names:
            stays = bool(key) and any(_named(F._call(text, m.end(), 600), names) for _, m in zip(range(5000), _SETS.finditer(text)))
            stays = stays or any(_named(text[m.start():m.end() + 400].split('\n')[0], names) for _, m in zip(range(5000), _TOOL.finditer(text)))
        if stays:
            hides = any(_named(text[m.start():m.end() + 300].split('\n')[0], names) for _, m in zip(range(5000), _HIDE.finditer(text)))
            return [(25, STAYS)] + ([(20, HIDES)] if hides else [])
    return []
