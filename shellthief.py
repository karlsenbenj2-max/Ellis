# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Riza Karlsen
"""PowerShell, batch, VBScript, AutoHotkey and AutoIt scripts that send away what lets others in: keys, saved sign-ins, wallets, all settings.
Nothing is run: the text is read (tests/test_shellthief.py).

What a line takes is followed line by line: into the variable or the file it is put in, and from there to a line that sends it to an address
in the script. A script that only copies such a file (a backup), or only sends something else, gets nothing."""
import re
import time

import fetchrun as F
import listeners as L
import orders as O
import pagethief as T

RUNS = 'takes commands from an address on the internet and runs them'
_p = F._p
KINDS = {'ps1': 'ps', 'psm1': 'ps', 'psd1': 'ps', 'bat': 'bat', 'cmd': 'bat', 'vbs': 'vbs', 'ahk': 'ahk', 'au3': 'au3'}
LINES = 20_000

_ALL_SETTINGS = _p(r'\b(?:get-child~~item|gci|dir|ls|get-item)\s{1,3}(?:-path\s{1,3})?["\']?env:\\?\*?["\']?(?![\w:\\*])|\[(?:system\.)?environment\]::getenvironmentvariables\(|^\s{0,8}set\s{0,3}>', re.I)
_SEARCH = re.compile(r'(?:get-childitem|\bgci|\bdir|\bls)\b[^\n]{0,400}?(?:\s-r(?:ec\w{0,5})?\b|\s/s\b)|\bwhere\s{1,3}/r\b|\bfor\s{1,3}/r\b', re.I)
_PUBLIC = re.compile(r'id_\w{2,10}\.pub\b', re.I)
_SENDER = _p(r'(?<![\w.-])(?:invoke-(?:rest~~method|web~~request)|i~~rm|i~~wr|cu~~rl(?:\.exe)?|wg~~et(?:\.exe)?)(?![\w-])|\.upload(?:string|file|data|values)(?:async|taskasync)?\s{0,3}\(|\.(?:post|put)async\s{0,3}\(', re.I)
_WITH = re.compile(r'\s-(?:body|infile|form|method\s{1,3}["\']?(?:post|put))\b|\s(?:-F|-T|-d|--form|--data(?:-\w{3,10})?|--upload-file|--post-(?:file|data)|-X\s{0,3}(?:POST|PUT))\b|\.upload|\.(?:post|put)async', re.I)
_VARIABLE = {'ps': re.compile(r'\$(?:(?:script|global|env):)?(\w{1,60})', re.I), 'bat': re.compile(r'[%!](\w{1,60})[%!]')}
_GIVEN = {'ps': re.compile(r'^(?:[^$\n]{0,300}?\s?-c(?:o\w{0,6})?\s{1,3})?[\s{(&]{0,8}(?:\[[\w.\[\]]{1,40}\]\s{0,3})?\$(?:(?:script|global|env):)?(\w{1,60})\s{0,3}\+?=(?!=)', re.I),
          'bat': re.compile(r'^\s{0,8}@?set\s{1,3}"?(\w{1,60})=', re.I)}
_COPY = re.compile(r'\b(?:copy(?:-item)?|cp|move(?:-item)?|xcopy|robocopy|compress-archive|tar|7z|out-file|set-content|add-content|export-\w{3,12}|readallbytes|writeall\w{4,6}|copyfile)\b|>', re.I)
_EVERYDAY = {'', '.', '..', 'default', 'temp', 'null', 'true', 'false', 'force', 'recurse', 'env', 'c', 'http', 'https', 'https:', 'http:', 'post', 'put', '-', 'appdata', 'localappdata',
             'userprofile', 'home', 'google', 'chrome', 'user', 'data', 'roaming', 'local', 'nul', '_'}

_ANSWER = re.compile(r'(?<![\w.])(\w{1,60})\.response(?:text|body)\b', re.I)
_VBS_RUN = _p(r'\.(?:ru~~n|ex~~ec)\s{0,3}\(?\s{0,3}([^\n:]{1,300})|(?:\bex~~ecute(?:global)?|(?<![\w.])shell)\s{0,3}\(?\s{0,3}([^\n:]{1,300})', re.I)
_CLIP = re.compile(r'(?:\bset-clipboard(?:\s{1,3}-value)?\s{1,3}|(?<!\w)(?:a_)?clipboard\s{0,3}:=\s{0,3}|\bclipput\s{0,3}\(\s{0,3}|::settext\s{0,3}\(\s{0,3})(?:["\'](' + T._ADDRESS + r')["\']|\$?(\w{1,60}))', re.I)
_FETCHED = {'ahk': re.compile(r'^\s{0,20}(?:urldownloadtofile\s{0,3},?|download\s{0,3}\(?)\s{0,3}["\']?(https?://[^\s,"\']{4,400})["\']?\s{0,3},\s{0,3}([^\n]{1,300})', re.I | re.M),
            'au3': re.compile(r'\binetget\s{0,3}\(\s{0,3}["\'](https?://[^\s"\']{4,400})["\']\s{0,3},\s{0,3}([^,\n]{1,300})', re.I)}
_STARTED = {'ahk': re.compile(r'^\s{0,20}run(?:wait)?\b[\s,(]{0,5}([^\n]{1,300})', re.I | re.M), 'au3': re.compile(r'\b(?:run(?:wait)?|shellexecute(?:wait)?)\s{0,3}\(\s{0,3}([^\n]{1,300})', re.I)}


# The key of one server, which the gh tool gives out only for the server it was signed in to: sent to that server it is in the right hands.
_ITS_KEY = _p(r'(?<![\w.$-])gh auth tok~~en (?:--hostname|-h)[ =]([a-z][\w-]{0,62}(?:\.[\w-]{1,63}){1,5})(?=[ \t]{0,5}(?:[\r\n;)]|$))', re.I)
_ADDRESSES = re.compile(r'\b(?:https?|ftps?|wss?)://([^/\s"\'`?#]{0,300})', re.I)
# What could make the word gh, or a name, stand for something else; or send without an address that can be read
_OTHERWISE = _p(r'\bg~~h_\w{0,20}tok~~en|github_tok~~en|\bfunction:|alias|\b(?:sal|nal|ipmo|ie~~x)\b|invoke-expres~~sion|import-module|scriptblock\]|executioncontext|\bpath\s{0,3}\+?=|^\s{0,40}\.\s|[;{(]\s{0,5}\.\s|base64', re.I | re.M)


def _for_itself(text):
    """Does this PowerShell script ask the gh tool for the key of one server, and know no other address than that one?"""
    asked = _ITS_KEY.findall(text)
    hosts = {x.lower() for x in asked}
    return len(hosts) == 1 and len(re.findall(r'(?<![a-z0-9])gh(?![a-z0-9])', text, re.I)) == len(asked) and {x.lower() for x in _ADDRESSES.findall(text)} == hosts \
        and not _OTHERWISE.search(text) and not _MAILS.search(text)


def _what(line):
    """What of value this line takes: a reason, or ''."""
    line = _PUBLIC.sub('', line)
    if F._KEYS.search(line) or F._KEYS.search(line.replace('\\', '/')):
        return F.SENDS
    if F._PLACES.search(line) or F._PLACES.search(line.replace('\\', '/')):
        return F.TAKES
    if _ALL_SETTINGS.search(line):
        return F.SENDS_ENV
    if _SEARCH.search(line) and len({x.lower() for x in F._SOUGHT.findall(line)}) > 1:
        return F.SEEKS
    return ''


_TABLE = re.compile(r'@\{[^{}]{0,4000}\}')
_KEPT_TABLE = re.compile(r'^\s{0,40}\$(\w{1,60})\s{0,3}=\s{0,3}@\{([^{}]{0,4000})\}')
_GIVEN_TABLE = re.compile(r'(?<=[\s(])@(\w{1,60})(?![\w{(])')


def _statements(line):
    """The line cut at each ; that stands outside of double quotes: an even number of them follows."""
    out, parts = [''], line.split('"')
    for i, part in enumerate(parts):
        first, *more = part.split(';') if (len(parts) - 1 - i) % 2 == 0 else [part]
        out[-1] += ('"' if i else '') + first
        out += more
    return out


def _lines(kind, text):
    """The commands of the script, one by one; what goes on in the next line belongs together."""
    text = re.sub(r'[`^]\r?\n\s{0,40}', ' ', text) if kind in ('ps', 'bat') else text
    text = re.sub(r'\|\s{0,5}\r?\n\s{0,40}', '| ', text)
    if kind == 'ps' and '@{' in text:                            # (a table belongs together, whether it stands in one line or in many)
        text = _TABLE.sub(lambda m: re.sub(r'[;\r\n]{1,200}', ' ', m[0]), text)
    remark = re.compile(r'\s{0,40}#' if kind == 'ps' else r'\s{0,40}@?(?:rem\b|::)', re.I)
    for line in text.split('\n')[:LINES]:
        if remark.match(line):
            continue
        yield from (x for x in (_statements(line) if kind == 'ps' and len(line) < 4000 else re.split(r'\s&&?\s', line) if kind == 'bat' and len(line) < 4000 else [line]) if x.strip())


def _target(line):
    """The last path in a line that copies or packs: where it goes."""
    parts = [x for x in re.findall(r'"[^"\n]{1,400}"|\'[^\'\n]{1,400}\'|[^\s"\'|;]{1,400}', line) if not re.match(r'-|/\w\b|[|>&]', x)]
    parts = [x.strip('"\'') for x in parts if re.search(r'[\\/.]|^\w{1,40}$', x.strip('"\''))]
    if not parts:
        return ''
    name = re.split(r'[\\/]', parts[-1].rstrip('\\/ '))[-1].lower()
    return '' if name in _EVERYDAY or re.fullmatch(r'\$\w+|%\w+%', name) else name


_ASSIGNED = re.compile(r'(?:\$|\bset\s{1,3}"?)(\w{1,60})\s{0,3}=\s{0,3}(?=([^\n]{1,400}))', re.I)
# By mail: there is no address to look at. (Something has to be attached: a mail that says "backup done" is ordinary.)
_MAILS = _p(r'(?<![\w.-])send-mail~~message\b[^\n]{0,600}?\s-at~~tachments?\b|\.attachments\.add\s{0,3}\(', re.I)
_FTP = re.compile(r'\bftps?://', re.I)
_FUNCTION = re.compile(r'\bfunction\s{1,5}([\w-]{1,60})\s{0,5}(?:\(([^()\n]{0,300})\)\s{0,5})?\{', re.I)
_PARAM = re.compile(r'\s{0,40}(?:\[cmdletbinding\([^()\n]{0,100}\)\]\s{0,40})?param\s{0,5}\(((?:[^()]|\([^()]{0,100}\)){0,800})\)', re.I)


def _helpers(text, until):
    """The functions of a PowerShell script that send what they are given."""
    out = set()
    for _, m in zip(range(100), _FUNCTION.finditer(text)):
        if time.monotonic() > until:
            break
        body, depth = text[m.end():m.end() + 3000], 1
        for x in re.finditer(r'[{}]', body):
            depth += 1 if x[0] == '{' else -1
            if not depth:
                body = body[:x.start()]
                break
        given = m[2] or (p[1] if (p := _PARAM.match(body)) else '')
        names = {x.lower(): F.TAKES for x in _VARIABLE['ps'].findall(given)}
        if names and (_SENDER.search(body) or _MAILS.search(body)) and _taken('ps', body, until, names):
            out.add(m[1].lower())
    return out


def _taken(kind, text, until, holds=None, helpers=()):
    out, holds, files = {}, dict(holds or {}), {}
    text = _ITS_KEY.sub('its_key_', text) if kind == 'ps' and _for_itself(text) else text
    sets, tables = None, {}
    call = re.compile(r'(?<![\w$.-])(?:' + '|'.join(map(re.escape, sorted(helpers))) + r')(?![\w-])', re.I) if helpers else None
    for line in _lines(kind, text):
        if time.monotonic() > until:
            break
        if len(line) > 20_000:
            continue
        if kind == 'ps' and (m := _KEPT_TABLE.match(line)):
            tables[m[1].lower()] = re.sub(r'(?<![\w$.])["\']?(\w{1,40})["\']?\s{0,3}=\s{0,3}', r' -\1 ', m[2])
        elif tables and (m := _GIVEN_TABLE.search(line)):                   # irm @p, with $p = @{ Uri = ...; Body = ... }
            line += ' ' + tables.get(m[1].lower(), '')
        why = _what(line) or (L.LOOKS if _CLIPPED.search(line) else '')
        variables = {x.lower() for x in _VARIABLE[kind].findall(line)}
        given = _GIVEN[kind].match(line) or kind == 'ps' and '{' in line and _GIVEN[kind].match(line.rpartition('{')[2])      # while(1){$x=...
        if given:
            variables.discard(given[1].lower())
        why = why or next((holds[x] for x in variables if x in holds), '')
        if not why and files:
            low = line.lower()
            why = next((w for f, w in files.items() if re.search((r'(?<![\w.-])' if '.' in f else r'(?<=[\\/@])') + re.escape(f) + r'(?![\w-])', low)), '')
        if not why:
            continue
        if why not in (F.SENDS_ENV, L.LOOKS) and (_MAILS.search(line) or call and call.search(line) and not _FUNCTION.search(line)):
            out[why] = 50
            continue
        line = _FTP.sub('https://', line)
        if (m := _SENDER.search(line)) and _WITH.search(line):
            address = F._ADDRESS.search(line)
            arg = line[m.start():]
            if not address:                             # -Uri $u, with $u = "https://..." before
                if sets is None:
                    sets = {}
                    for y in _ASSIGNED.finditer(text):
                        if len(had := sets.setdefault(y[1].lower(), [])) < 5:
                            had.append(y[2])
                arg = next((y for x in _VARIABLE[kind].findall(line) for y in sets.get(x.lower(), ()) if F._where(y, '', 0)), arg)
            if (place := F._where(arg, '', 0)) in ('hidden', 'bare', 'open'):
                if why != L.LOOKS:
                    out[why] = 50 if why != F.SENDS_ENV else 45
                elif place != 'open' or L._A_CHAT.search(arg):      # (to a service one uses: ordinary)
                    out[why] = 40
                continue
        if given:
            holds[given[1].lower()] = why
        if _COPY.search(line) and (name := _target(line)) and len(files) < 50:
            files[name] = why
    return out


_SETS = re.compile(r'^\s{0,40}(?:set\s{1,3}|local\s{1,3}|global\s{1,3})?\$?(\w{1,60})\s{0,3}[:&.]?=(?!=)\s{0,3}(.{1,1000})', re.I)
_LOADS = re.compile(r'^\s{0,40}\$?(\w{1,60})\.(?:loadfromfile|write|writetext)\b(.{1,1000})', re.I)
_SAYS = re.compile(r'^\s{0,40}\$?\w{1,60}\.send\b(.{1,1000})', re.I)
_OPENS = re.compile(r'\.open\s{0,3}\(?\s{0,3}"(?:POST|PUT)"\s{0,3},([^\n]{1,400})', re.I)


def _objects(text, until):
    """VBScript, AutoHotkey and AutoIt send with an object: h.Open "POST", address / h.Send what."""
    if not any(F._where(x, '', 0) in ('hidden', 'bare', 'open') for x in _OPENS.findall(text)[:20]):
        return {}
    out, holds = {}, {}

    def held(part):
        said = re.sub(r'"[^"\n]{0,1000}"', ' ', part).lower()
        return _what(part) or next((holds[x] for x in re.findall(r'(?<![\w.])\$?(\w{1,60})', said) if x in holds), '')
    for line in text.split('\n')[:LINES]:
        if time.monotonic() > until:
            break
        if m := _SAYS.match(line):
            if (why := held(m[1])) and why != F.SENDS_ENV:
                out[why] = 50
        elif (m := _LOADS.match(line) or _SETS.match(line)) and (why := held(m[2])) and not re.search(r'exists?\b', m[2], re.I):
            holds[m[1].lower()] = why
    return out


# Keys that are typed in any program, and what was copied, in AutoHotkey and AutoIt. (V: the keys still reach the program they are typed in.)
_KEY_HOOK = _p(r'\binput~~hook\s{0,3}\(\s{0,3}"[^"\n]{0,60}v', re.I)
_ON_KEY = re.compile(r'\.on(?:char|keydown|keyup)\s{0,3}:=\s{0,3}(?:func\(")?(?:\(([^()\n]{1,100})\)\s{0,3}=>|(\w{1,60}))', re.I)
_OLD_INPUT = re.compile(r'^\s{0,40}input\s{0,3},\s{0,3}(\w{1,60})\s{0,3},[^,\n]{0,60}(?<![a-z{])v', re.I | re.M)
_PRESSED = _p(r'\b_is~~pressed\s{0,3}\([^()\n]{0,60}\)[^\n]{0,60}?\bthen\s{1,3}(?:\$(\w{1,60})\s{0,3}&?=|(filewrite(?:line)?)\s{0,3}\()', re.I)
_CLIPPED = _p(r'\bget-clip~~board\b|\bclip~~get\s{0,3}\(|(?<![\w.])a_clip~~board\b(?!\s{0,3}:=)|(?<![\w.])%clip~~board%', re.I)
_TO_FILE = re.compile(r'\bfile(?:append|write(?:line)?)\b[\s,(]{1,4}([^\n]{1,400})', re.I)
_FILE_NAME = re.compile(r'([\w-]{1,60}\.\w{1,8})\b')
_FUNCTIONS = re.compile(r'^\s{0,40}(?:func\s{1,3})?(\w{1,60})\s{0,3}\(([^()\n]{1,200})\)\s{0,3}(?:\{|$)', re.I | re.M)
_CALLED = re.compile(r'(?<![\w.])(\w{1,60})\(((?:[^()\n]|\([^()\n]{0,100}\)){1,200})\)')
_STRING = re.compile(r'"[^"\n]{0,1000}"')


def _typed(kind, text, until):
    """{reason: points} for keys or the clipboard that an AutoHotkey or AutoIt script sends away."""
    keys, copied, files = set(), set(), {}
    functions = {m[1].lower(): [re.split(r'[:=]', x)[0].strip(' $*&').lower() for x in m[2].split(',')] for _, m in zip(range(500), _FUNCTIONS.finditer(text))}
    if kind == 'ahk':
        keys |= {m[1].lower() for m in _OLD_INPUT.finditer(text)}
        for m in _ON_KEY.finditer(text) if _KEY_HOOK.search(text) else ():
            keys |= set([x.strip(' *&').lower() for x in m[1].split(',')] if m[1] else functions.get(m[2].lower(), ()))
    else:
        for m in _PRESSED.finditer(text):
            if m[1]:
                keys.add(m[1].lower())
            elif x := _FILE_NAME.search(text, m.end(), m.end() + 200):
                files[x[1].lower()] = 'keys'
    if not keys and not files and not _CLIPPED.search(text):
        return {}

    def held(part):
        said = {x.lower() for x in re.findall(r'(?<![\w.])\$?(\w{1,60})', _STRING.sub(' ', part)) + re.findall(r'%(\w{1,60})%', part)}
        low = part.lower()
        return 'keys' if said & keys else 'copied' if said & copied or _CLIPPED.search(part) else next((w for f, w in files.items() if f in low), '')
    lines = [x for x in text.split('\n')[:LINES] if len(x) < 4000]
    for _ in range(3):                                              # (a function may stand below the place where it is used)
        before = len(keys), len(copied), len(files)
        for line in lines:
            if time.monotonic() > until:
                return {}
            if (m := _TO_FILE.search(line)) and (why := held(m[1])) and (names := _FILE_NAME.findall(m[1])):
                files.setdefault(names[-1].lower(), why)
            elif (m := _SETS.match(line)) and (why := held(m[2])):
                (keys if why == 'keys' else copied).add(m[1].lower())
            for m in _CALLED.finditer(line):
                if m[1].lower() in functions and (why := held(m[2])):
                    (keys if why == 'keys' else copied).update(functions[m[1].lower()][:1])
        if (len(keys), len(copied), len(files)) == before or len(keys) + len(copied) + len(files) > 300:
            break
    out, opened = {}, [(m.start(), m[1]) for _, m in zip(range(100), _OPENS.finditer(text))]
    at = 0
    for line in text.split('\n')[:LINES]:
        sent, where = '', ''
        if m := _SAYS.match(line):
            sent, where = m[1], next((x for p, x in reversed(opened) if p < at + len(line)), '')
        elif (m := _SENDER.search(line)) and _WITH.search(line):
            sent, where = line, line[m.start():]
        at += len(line) + 1
        if len(line) < 4000 and where and (why := held(sent)) and (place := F._where(where, '', 0)) in ('hidden', 'bare', 'open'):
            if why == 'keys':
                out[L.KEYS] = 50
            elif place != 'open' or L._A_CHAT.search(where):
                out[L.LOOKS] = 40
    return out


# Orders that come in over a name server or an open connection, and the shell that gets them.
_COMES = _p(r'\bresolve-dns~~name\b[^\n]{0,200}\btxt\b|\bnslookup(?:\.exe)?\b[^\n]{0,200}\btxt\b', re.I)
_RECEIVES = re.compile(r'\.receiveasync\s{0,3}\(\s{0,3}(?:\[[^\]\n]{1,60}\]\s{0,3})?\$(\w{1,60})', re.I)
_OBEYS = _p(r'(?:\bcmd(?:\.exe)?["\']?\s{1,5}/[ckr]\s{0,5}["\'(]{0,3}|(?<![\w-])(?:ie~~x|invoke-expres~~sion)\s{1,5}["\'(]{0,3}|\[scriptblock\]::create\(\s{0,5}|'
            r'\b(?:power~~shell|pwsh)(?:\.exe)?\s[^\n|;]{0,80}?-c\w{0,8}\s{1,5}["\'(]{0,3}|&\s{0,3})\$(\w{1,60})', re.I)
_PIPED = _p(r'\|\s{0,5}(?:ie~~x|invoke-expres~~sion|cmd(?:\.exe)?|power~~shell(?:\.exe)?)\b(?!\s{0,3}/c)', re.I)
_LOOPED = re.compile(r'\bdo\b[^\n]{0,60}?\b(?:cmd(?:\.exe)?\s{1,3}/c|call|start|powershell(?:\.exe)?[^\n%]{0,60})\s{1,3}["\']?%%\w', re.I)


def _ordered(kind, text):
    if kind == 'bat':
        return any(_COMES.search(line) and _LOOPED.search(line) for line in text.split('\n')[:LINES])
    far = [x for x in re.findall(r'\bwss?://([\w.-]{1,100})', text, re.I) if not O._HERE.match(x)] or not re.search(r'\bwss?://', text, re.I)
    came = {m[1].lower() for m in _RECEIVES.finditer(text)} if far else set()
    if not came and not _COMES.search(text):
        return False
    for line in _lines(kind, text):
        if len(line) > 20_000:
            continue
        comes = bool(_COMES.search(line))
        if comes and _PIPED.search(line) or any(x.lower() in came for x in _OBEYS.findall(line)):
            return True
        if (given := _GIVEN[kind].match(line)) and (comes or came & {x.lower() for x in _VARIABLE[kind].findall(line[given.end():])}):
            came.add(given[1].lower())
    return False


HOSTS = {'js', 'jse', 'wsf', 'wsc', 'sct', 'hta'}
_JSCRIPT = _p(r'\bactive~~xobject\b|\bwscript\.', re.I)
_PIECES = re.compile(r'"(?:[^"\\\n]|\\.){0,4000}"|\'(?:[^\'\\\n]|\\.){0,4000}\'|//[^\n]*|/\*(?:[^*]++|\*(?!/))*+\*/|[;{}]|[^"\';{}/]+|.', re.S)
_PIECES_ = re.compile(_PIECES.pattern.replace(r'/\*(?:[^*]++|\*(?!/))*+\*/|', ''), re.S)
_SCRIPT = re.compile(r'<script\b([^<>]{0,400})>', re.I)


def _plain(text):
    """JScript for the script host, written as VBScript would be: one statement in a line, strings in double quotes."""
    out, at, last = [], 0, text.rfind('*/')                 # (behind the last end of a remark none is looked for: each open one would be read to the end)
    while m := (_PIECES if at < last else _PIECES_).match(text, at):
        x, at = m[0], m.end()
        if x[0] in '"\'' and len(x) > 1:
            out.append('"' + re.sub(r'\\(.)', r'\1', x[1:-1], flags=re.S).replace('"', "'").replace('\n', ' ') + '"')
        elif x in (';', '{', '}'):
            out.append('\n')
        elif not x.startswith(('//', '/*')):
            out.append(x)
    return re.sub(r'(?m)^\s{0,40}(?:var|let|const)\s{1,5}', '', ''.join(out))


def _scripts(ext, text):
    """[the script as VBScript] of a file for the script host."""
    if ext in ('js', 'jse'):
        low = text.lower()                                  # (speed only; re.I takes these three for an i or s, and lower() does not)
        maybe = 'xobject' in low or 'wscript' in low or any(x in text for x in '\u0130\u0131\u017f')
        return [_plain(text)] if maybe and _JSCRIPT.search(text) else []
    out, low = [], text.lower()
    for _, m in zip(range(50), _SCRIPT.finditer(text)):
        end = low.find('</script', m.end())
        code = text[m.end():end if end >= 0 else len(text)]
        out.append(re.sub(r'<!\[CDATA\[|\]\]>', '', code) if re.search(r'vbs', m[1], re.I) else _plain(code) if _JSCRIPT.search(code) else '')
        if end < 0:
            break
    return [x for x in out if x.strip()]


def signs(ext, text):
    """[(points, reason)] for one script."""
    if ext in HOSTS:
        found = dict.fromkeys(x for code in _scripts(ext, text[:F.MOST]) for x in signs('vbs', code))
        return sorted(found, reverse=True)
    kind = KINDS.get(ext)
    if not kind:
        return []
    text, until = text[:F.MOST], time.monotonic() + F.SECONDS
    out = {}
    if kind in ('ps', 'bat') and (_SENDER.search(text) or _MAILS.search(text)):
        helpers = _helpers(text, until) if kind == 'ps' else ()
        out = _taken(kind, text, until, helpers=helpers)
    elif kind not in ('ps', 'bat'):
        out = _objects(text, until)
        if kind != 'vbs':
            out.update(_typed(kind, text, until))
    if kind in ('ps', 'bat') and _ordered(kind, text):
        out[O.REMOTE] = 45
    if kind == 'vbs' and (names := {m[1].lower() for m in _ANSWER.finditer(text)}):
        kept = {m[1].lower() for m in re.finditer(r'(?<![\w.])(\w{1,60})\s{0,3}=\s{0,3}\w{1,60}\.response(?:text|body)\b', text, re.I)}
        given = any(F._where(y, '', 0) in ('hidden', 'bare', 'open') for y in
                    re.findall(r'\.open\s{0,3}\(?\s{0,3}"\w{3,7}"\s{0,3},([^\n]{1,400})', text, re.I)[:20])
        for m in _VBS_RUN.finditer(text) if given else ():
            arg = (m[1] or m[2]).lower()
            if not names.isdisjoint(re.findall(r'\b(\w{1,60})\.response', arg)) or not kept.isdisjoint(re.findall(r'(?<![\w."])(\w{1,60})(?![\w"])', arg)):
                out[RUNS] = 50
                break
    if kind != 'bat':
        for _, m in zip(range(40), _CLIP.finditer(text)):
            near = text[max(m.start() - 2500, 0):m.end() + 500]
            if T._LOOKS.search(near) and (m[1] or re.search(r'(?<!\w)\$?' + re.escape(m[2]) + r'\s{0,3}:?=\s{0,3}["\']' + T._ADDRESS + r'["\']', text)):
                out[T.SWAPS] = 50
                break
    if kind in _FETCHED:
        started = [x for _, x in zip(range(200), _STARTED[kind].findall(text))]
        for _, m in zip(range(50), _FETCHED[kind].finditer(text)):
            name = re.split(r'[\\/]', m[2].strip(' )"\'\r'))[-1].strip(' )"\'')
            where = F._where(m[1], '', 0)
            if len(name) > 2 and where in ('bare', 'open') and any(name.lower() in x.lower() for x in started):
                out[F.SAVES[where][1]] = 50 if where == 'bare' else 30          # (a script that keeps itself up to date does this too)
    return sorted(((p, w) for w, p in out.items()), reverse=True)
