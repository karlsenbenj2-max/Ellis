# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Riza Karlsen
"""The ways in which a Python or Node.js program sends something away, and the detours a file takes first: copied, packed, opened under another name,
handed to a function of the program. Nothing is run: the text is read (tests/test_sentaway.py).

fetchrun.py finds the place where a file of a browser, a wallet or a key is named; here it is followed from there to a call that sends it. Only what is
followed all the way counts: a program that reads such a file and sends something else gets nothing."""
import re
import time

import fetchrun as F

BEFORE, AFTER = 300, 2500               # letters round a place that are looked at
_N = F._NAME

# Calls that send, with words of which one must be in the text. The first group, if there is one, is sent as well.
_WAYS = [(tuple(w.replace('~~', '') for w in words), F._p(rx)) for words, rx in (
    (('send_', 'sendDoc', 'sendMail', 'sendPhoto', 'sendFile', 'sendMedia', 'sendmail', 'sendall', 'sendfile'),
     r'\.(?:send_(?:document|media_group|photo|file|message)|sendDocument|sendPhoto|sendMediaGroup|sendFile|sendMail|sendmail|sendall|sendfile)\s{0,3}\('),
    (('storbinary', 'storlines'), r'\.stor(?:binary|lines)\s{0,3}\('),
    (('web~~hook', 'Web~~hook'), r'\.add_file\s{0,3}\(|\.send\s{0,3}\((?=\s{0,3}\{[^{}\n]{0,200}\bfiles\b)'),
    (('disc~~ord',), r'\bFile\s{0,3}\(|\bAttachmentBuilder\s{0,3}\('),
    (('socket.socket', 'create_connection', 'WebSocket', 'websocket'), r'(?<=\w)\.send\s{0,3}\('),
    (('.submit(',), r'(?<![\w$.])(' + _N + r')\.submit\s{0,3}\('))]
# The same for what can also be a program's own store: not for keys, with which a program signs in there.
_STORES = [(words, re.compile(rx)) for words, rx in (
    (('paramiko', 'pysftp', 'asyncssh'), r'\.put\s{0,3}\('),
    (('upload_file', 'put_object'), r'\.(?:upload_file(?:obj)?|put_object)\s{0,3}\('),
    (('net.connect', 'net.Socket', 'net.createConnection'), r'(?<![^\s;=(])([^\s;=][^\n;=]{0,200})\.pipe\s{0,3}\('))]
_SESSION = re.compile(r'(?<![\w$])(?!axios|got|needle|requests|httpx|superagent|request\b)' + _N + r'\.(?:post|put)\s{0,3}\((?=\s{0,3}(?:f?["\'`]https?:|' + _N + r'\s{0,3},))')
_REQUEST = re.compile(r'\.request\s{0,3}\((?=\s{0,3}["\'](?:POST|PUT)["\'])')
_HOST = re.compile(r'\bHTTPS?Connection\s{0,3}\(\s{0,3}["\']([\w.-]{4,200})')

_AS = re.compile(r'([^\n;]{1,300}?)\s{1,3}as\s{1,3}(' + _N + r')')
_COPY = re.compile(r'\b(?:copy2?|copyfile|copyFile(?:Sync)?|move|rename(?:Sync)?|replace)\s{0,3}\(')
_INTO = re.compile(r'(?<![\w$.])(' + _N + r')\.(?:write|writestr|file|add|addFile|addLocalFile|addLocalFolder|append|attach|add_attachment|set_payload|directory)\s{0,3}\(')
_OUT_OF = re.compile(r'(?<![\w$.])(' + _N + r')\.(?:writeZip|pipe|save)\s{0,3}\(')
_PACK = re.compile(r'\b(?:ZipFile|tarfile\.open|TarFile)\s{0,3}\(')
_ARCHIVE = re.compile(r'\bmake_archive\s{0,3}\(\s{0,3}["\']([\w./-]{1,60})["\']')
_FUNCTION = re.compile(r'\bdef\s{1,3}(\w{1,60})\s{0,3}\(([^()\n]{0,300})\)[^\n:]{0,60}:|\bfunction\s{1,3}(' + _N + r')\s{0,3}\(([^()\n]{0,300})\)\s{0,3}\{|'
                       r'(?<![\w$.])(' + _N + r')\s{0,3}=\s{0,3}(?:async\s{0,3})?(?:function\s{0,3})?\(([^()\n]{0,300})\)\s{0,3}(?:=>)?\s{0,3}\{')
_RETURNS = re.compile(r'\breturn\s{1,3}([^\n;]{1,300})')


def _target(part):
    """What a file is called from now on: the last part of a path that is written out, or a variable."""
    part = F._first(part).strip()
    said = {x for x in F._files(part) if x[0] == '"'}
    return said or ({part} if re.fullmatch(_N, part) else set())


class Trail:
    """What is followed: names of variables, files ('"a.zip'), and what the thing itself looks like."""

    def __init__(self, what, got=()):
        self.what, self.got = what, set(got)

    def in_(self, part):
        return bool(self.what and self.what.search(part) or self.got and F._files(part) & self.got)

    def follow(self, near):
        for _ in range(3):                                          # (a name may be used above the place where it is given)
            before = len(self.got)
            for m in F._MADE_OF.finditer(near):
                if m[1] and self.in_(m[3].split(':')[0]) or m[2] and self.in_(m[3]):
                    self.got.add(m[1] or m[2])
            for m in re.finditer(r'\bfor\s{1,3}(\w{1,60})\s{0,3},\s{0,3}(\w{1,60})\s{1,3}in\s{1,3}([^\n:]{1,200})', near):
                if self.in_(m[3]):
                    self.got |= {m[1], m[2]}
            for m in _AS.finditer(near):
                if self.in_(m[1]):
                    self.got.add(m[2])
            for m in _COPY.finditer(near):
                args = F._call(near, m.end(), 600)
                if self.in_(source := F._first(args)):
                    self.got |= _target(args[len(source) + 1:])
            for m in _INTO.finditer(near):
                if self.in_(F._call(near, m.end(), 600)):
                    self.got.add(m[1])
            for m in _OUT_OF.finditer(near):
                if m[1] in self.got:
                    self.got |= {x for x in F._files(F._call(near, m.end(), 300)) if x[0] == '"'}
            for m in _PACK.finditer(near):
                args = F._call(near, m.end(), 300)
                line = near[near.rfind('\n', 0, m.start()) + 1:m.end() + len(args) + 80].split('\n')[0]
                if (x := re.search(r'\bas\s{1,3}(\w{1,60})|^\s{0,40}(\w{1,60})\s{0,3}=', line)) and (x[1] or x[2]) in self.got:
                    self.got |= _target(args)
            for m in _ARCHIVE.finditer(near):
                if self.in_(F._call(near, near.index('(', m.start()) + 1, 600)):
                    self.got |= {'"' + m[1].rpartition('/')[2].lower() + x for x in ('.zip', '.tar', '.tar.gz')}
            self.got -= {'self', 'open', 'print', 'str', 'None', 'True', 'False'}
            if len(self.got) == before or len(self.got) > 200:
                break


def _foreign(where, strict):
    return where in ('open', 'bare', 'hidden') or not where and not strict


_ABOUT = [None, None]           # the last script, and what is true of all of it: outs() is asked about hundreds of places in one script


def _about(text):
    """(the patterns of _WAYS and of _STORES that can fit, can there be a session, is another PC named) for a whole script."""
    which, last = (len(text), hash(text)), _ABOUT[:]
    if last[0] != which:
        ways, stores = ([(words, rx) for words, rx in those if any(w in text for w in words)] for those in (_WAYS, _STORES))
        h = _HOST.search(text)
        last = _ABOUT[:] = [which, (ways, stores, 'ession' in text or 'Client' in text, bool(h and not F._MAKERS.search(h[1]) and h[1] != 'localhost'))]
    return last[1]


def outs(text, start, end, strict=False, sockets=True):
    """[(position, what is sent)] of the calls between start and end that send something to an address that is not known as a maker's or this PC. strict: the
    address must be told, and a store of the program's own does not count. sockets: a plain socket, whose other end is not told, counts too."""
    near, out = text[start:end], []
    ways, stores, session, elsewhere = _about(text)
    for words, rx in ways + ([] if strict else stores):
        if sockets or 'WebSocket' not in words:
            out += [(start + m.start(), F._call(near, m.end()) + '\n' + (m[1] or '' if rx.groups else '')) for _, m in zip(range(20), rx.finditer(near))]
    for _, m in zip(range(20), F._POST.finditer(near)):
        sent = F._sent(near, m)
        if _foreign(F._where(sent, text, start + m.start()), strict):
            out.append((start + m.start(), sent))
    if session:
        for _, m in zip(range(20), _SESSION.finditer(near)):
            sent = F._call(near, m.end())
            if _foreign(F._where(sent, text, start + m.start()), strict):
                out.append((start + m.start(), sent))
    if elsewhere:
        out += [(start + m.start(), F._call(near, m.end())) for _, m in zip(range(20), _REQUEST.finditer(near))]
    return out


def helpers(text, strict, until):
    """{name: numbers of its parameters} of the functions of the program that send what they are given."""
    out = {}
    for _, m in zip(range(300), _FUNCTION.finditer(text)):
        if time.monotonic() > until:
            break
        name, given = next(((m[i], m[i + 1]) for i in (1, 3, 5) if m[i]), ('', ''))
        given = [re.split(r'[:=]', x)[0].strip(' *') for x in given.split(',')]
        given = [x for x in given if x != 'self']
        end = m.end() + 1500
        if x := re.search(r'\n(?:async\s{1,3})?(?:def|class|function)\b', text[m.end():end]):
            end = m.end() + x.start()
        found = outs(text, m.end(), end, strict) if any(given) else []
        for i, x in enumerate(given if found else ()):
            if x:
                trail = Trail(None, {x})
                trail.follow(text[m.end():end])
                if any(trail.in_(sent) for _, sent in found):
                    out.setdefault(name, set()).add(i)
    return out


def sent(text, spots, what, strict=False, until=0):
    """Is what is named at one of these places (matches) sent away? what: the pattern of it."""
    until = until or time.monotonic() + F.SECONDS
    known = None
    queue, seen, more = [(m.start(), m.end(), what, frozenset()) for m in spots], set(), 0
    while queue and time.monotonic() < until:
        a, b, rx, got = queue.pop(0)
        if (a // 200, got) in seen:
            continue
        seen.add((a // 200, got))
        start, end = max(a - BEFORE, 0), b + AFTER
        near = text[start:end]
        trail = Trail(rx, got)
        trail.follow(near)
        if any(trail.in_(x) for _, x in outs(text, start, end, strict)):
            return True
        if known is None:
            known = helpers(text, strict, until)
        for name, which in known.items():
            for _, m in zip(range(20), re.finditer(r'(?<!def )(?<!function )(?<![\w$])' + re.escape(name) + r'\s{0,3}\(', near)):
                args = F._call(near, m.end(), 800)
                for i in range(max(which) + 1):
                    first = F._first(args)
                    if i in which and trail.in_(first):
                        return True
                    args = args[len(first) + 1:]
        if more > 30:
            continue
        # What is used further away: a table at the top of the file, and what a function gives back.
        far = set()
        if rx and (x := re.search(r'(?:^|\n)[ \t]{0,20}(' + _N + r')\s{0,3}=\s{0,3}[\[{(](?:(?!\n\S)[\s\S]){0,1500}\Z', text[max(a - 1500, 0):a])):
            far.add(x[1])
        f = None
        for f in _FUNCTION.finditer(text, max(a - 1500, 0), a):
            pass
        if f and '\ndef ' not in text[f.end():a] and any(trail.in_(x[1]) for x in _RETURNS.finditer(text, a, min(b + AFTER, len(text)))):
            far.add(f[1] or f[3] or f[5])
        for name in far:
            for _, m in zip(range(12), re.finditer(r'(?<!def )(?<!function )(?<![\w$.])' + re.escape(name) + r'(?![\w$])', text)):
                if not start <= m.start() < b:
                    queue.insert(0, (m.start(), m.end(), None, frozenset({name})))
                    more += 1
    return False
