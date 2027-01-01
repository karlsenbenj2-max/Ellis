# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Riza Karlsen
"""Programs that hand what comes in over a network to a shell: from an open connection, a message service, a mailbox or a name server, or from whoever
calls a page of the program. Python, Node.js, Go, Rust, C#, Java and Kotlin. Nothing is run: the text is read (tests/test_orders.py).

Many programs listen to a network and start programs. It counts only when what came in is itself the command: a page that starts "git log" with a
word from the visitor is careless, but no door for everybody. fetchrun.py knows the same for answers of web addresses, listeners.py for chats."""
import itertools
import re
import time

import fetchrun as F
import sentaway

REMOTE = 'takes commands over the network (remote shell)'                       # (the words of the older rule in engine.py: counted once)
DOOR = 'lets whoever reaches this PC over the network run commands on it'
_N = F._NAME
_p = F._p

# Python: (words of which one must be in the text, what comes in)
_PY_IN = (
    (('websocket',), re.compile(r'\.recv\s{0,3}\(')),
    (('imaplib', 'poplib'), re.compile(r'\.get_payload\s{0,3}\(')),
    (('dns.resolver', 'dnspython'), re.compile(r'\bresolver\.(?:resolve|query)\s{0,3}\(|\bResolver\(\)\.(?:resolve|query)\s{0,3}\(')))
_PY_EACH = re.compile(r'\basync\s{1,3}for\s{1,3}(\w{1,60})\s{1,3}in\s{1,3}\w')
_PY_DEF = re.compile(r'^([ \t]*)(?:async[ \t]+)?def[ \t]+(\w{1,60})[ \t]*\(([^()\n]{1,300})\)[^\n:]{0,60}:', re.M)
_PY_ASKED = re.compile(r'\brequest\.(?:args|form|values|json|data|get_data|get_json|query_params|GET|POST|query)\b')
_ROUTE = re.compile(r'@\w{1,40}\.(?:route|get|post|put|websocket)\s{0,3}\(')
_JS_IN = _p(r'(?<![\w$.])(' + _N + r')\s{0,3}=\s{0,3}(?:new\s{1,3}(?:net|tls)\.(?:Socket|TLSSocket)|(?:net|tls)\.(?:connect|createConnection)|(?:' + _N + r'|require\(["\']mqtt["\']\))\.connect)\s{0,3}\(')
_JS_ROUTE = re.compile(r'\.(?:get|post|put|all|use)\s{0,3}\(\s{0,3}["\'/`]|\bcreateServer\s{0,3}\(')
_HOST = re.compile(r'\b(?:wss?|mqtts?|tcp|https?)://([\w.-]{1,200})', re.I)
_HERE = re.compile(r'(?:localhost|(?:127\.|10\.|192\.168\.|0\.0\.0\.0|172\.(?:1[6-9]|2\d|3[01])\.)[\d.]*)$', re.I)      # (not 10.example.com)

# The compiled languages: what opens a connection, what starts a shell, and where a shell gets its orders.
_SHELL = r'["\'](?:[^"\'\n]{0,80}[\\/])?(?:c~~md|power~~shell|pw~~sh|ba~~sh|sh)(?:\.exe)?["\']'
_OPENS = {'go': r'\b(?:net|tls)\.Dial(?:Timeout|TCP)?\s{0,3}\(', 'rs': r'\bTcpStream::connect\s{0,3}\(', 'cs': r'\bnew\s{1,3}(?:TcpClient|Socket|ClientWebSocket)\s{0,3}\(',
          'java': r'\bnew\s{1,3}Socket\s{0,3}\(|(?<![\w.])Socket\s{0,3}\((?=[^()\n]{1,100},)'}
_OPENS = {k: re.compile(x) for k, x in _OPENS.items()}
_STARTS = {'go': _p(r'\bex~~ec\.Command(?:Context)?\s{0,3}\((?=[^)\n]{0,60}?' + _SHELL + ')'), 'rs': _p(r'\bCom~~mand::new\s{0,3}\(\s{0,3}' + _SHELL),
           'cs': _p(_SHELL), 'java': _p(r'\b(?:Pro~~cessBuilder|ex~~ec)\s{0,3}\((?=[^)\n]{0,60}?' + _SHELL + ')')}
_GIVEN = {'go': re.compile(r'\.Stdin\s{0,3}=\s{0,3}([^\n;]{1,200})'), 'rs': re.compile(r'\.(?:args?|stdin)\s{0,3}\(([^\n;]{1,200})'),
          'cs': re.compile(r'\.(?:Arguments\s{0,3}=|StandardInput\.Write(?:Line)?\s{0,3}\()\s{0,3}([^\n;]{1,300})'),
          'java': re.compile(r'\.write\s{0,3}\(([^\n;]{1,200})')}
_READS = re.compile(r'\.read_line\s{0,3}\(\s{0,3}&mut\s{1,3}(\w{1,60})|\.read(?:_to_string|_to_end)?\s{0,3}\(\s{0,3}&mut\s{1,3}(\w{1,60})')
_KINDS = {'go': 'go', 'rs': 'rs', 'cs': 'cs', 'java': 'java', 'kt': 'java'}


def _is_order(part, trail):
    """Is what a shell gets here the thing itself, and not only a word in a command that is written out?"""
    first = F._first(part).strip()
    return not re.match(r'[frbFRB]{0,2}["\'`]|\[', first) and trail.in_(first)


def _shell_gets(text, start, end, run, trail):
    near = text[start:end]
    trail.follow(near)
    for x in re.findall(r'(?<![\w$.])(\w{1,60})\s{0,3}=\s{0,3}(?=(\[[^\n]{1,400}))', near):
        if F.fixed(x[1]):
            trail.got.discard(x[0])
    return any(_is_order(F._call(near, m.end(), 1500), trail) for _, m in zip(range(30), run.finditer(near)))


def _body(text, m):
    """Where the function ends that begins here: at the next line that is not further in."""
    deep, at = len(m[1].expandtabs()), text.find('\n', m.end())
    if at < 0 or text[m.end():at].strip():                          # (def f(): return ...)
        return len(text) if at < 0 else at
    end = min(at + 5000, len(text))
    for x in re.finditer(r'\n([ \t]*)\S', text[at:end]):
        if len(x[1].expandtabs()) <= deep:
            return at + x.start()
    return end


_TO = re.compile(r'\b(?:wss?|mqtts?|tcp)://([\w.-]{1,200})|\bconnect(?:_async)?\s{0,3}\(\s{0,3}["\']([\w.-]{1,200})["\']', re.I)
_TO_NAME = re.compile(r'\b(?:wss?|mqtts?|tcp)://(?:["\']\s{0,3}\+\s{0,3}|\{)(\w{1,60})|\b(?:connect(?:_async)?|create_connection|WebSocketApp)\s{0,3}\(\s{0,3}\(?\s{0,3}(\w{1,60})\s{0,3}[,)]')
_IS = re.compile(r'\s{0,3}=(?!=)\s{0,3}([^\n]{1,300})')
_ASKS_FOR = re.compile(r'getenv|environ|argv|input\s{0,3}\(|config|settings|args\b', re.I)


def _far(text):
    """May the other end be another computer? Not when what it connects to is this PC or the own network. A word about localhost elsewhere, in a remark or
    as the "origin", says nothing when the address that is used is another one."""
    text = F._REMARKS.sub('', text)
    text = re.sub(r'\borigin\b["\']?\s{0,3}[=:][^\n,)]{0,200}', '', text, flags=re.I)
    here = [bool(_HERE.match(m[1] or m[2])) for _, m in zip(range(200), _TO.finditer(text))]
    places = F.Places(text)
    for name in {m[1] or m[2] for _, m in zip(range(50), _TO_NAME.finditer(text))}:
        for value in itertools.islice((m[1] for at in places.of(name) if (m := _IS.match(text, at + len(name)))), 20):
            said = re.match(r'[rf]?["\'](?:\w{2,6}://)?([\w.-]{1,200})(?::\d{1,5})?[/"\']', value)
            if said or not _ASKS_FOR.search(value):
                here.append(bool(said and _HERE.match(said[1])))
    here = here or [bool(_HERE.match(h)) for h in _HOST.findall(text)[:200]]
    return not (here and all(here))


def _python(text, until):
    run, best = F._PY_SHELL, {}
    if not run.search(text):
        return best
    far = _far(text)
    for words, rx in _PY_IN if far else ():
        for _, m in zip(range(20), rx.finditer(text) if any(w in text for w in words) else ()):
            if time.monotonic() < until and not F._in_remark(text, m.start()) and _shell_gets(text, text.rfind('\n', 0, m.start()) + 1, m.end() + 1500, run, sentaway.Trail(rx)):
                best[REMOTE] = 45
    if far and 'websocket' in text:
        for _, m in zip(range(20), _PY_EACH.finditer(text)):
            if time.monotonic() < until and _shell_gets(text, m.end(), m.end() + 1500, run, sentaway.Trail(None, {m[1]})):
                best[REMOTE] = 45
    asks = any(w in text for w in ('flask', 'fastapi', 'bottle', 'django', 'starlette', 'sanic', 'aiohttp'))
    waits = far and any(w in text for w in ('websocket', 'socketio', 'mqtt'))
    for _, m in zip(range(300), _PY_DEF.finditer(text) if asks or waits else ()):
        if time.monotonic() > until:
            break
        above = text[max(m.start() - 300, 0):m.start()].rstrip('\n').rpartition('\n\n')[2]
        above = '\n'.join(x for x in above.split('\n')[-4:] if x.lstrip().startswith('@'))
        route = asks and bool(_ROUTE.search(above))
        if not (route or waits and (m[2].startswith('on_message') or re.search(r'\.(?:on|event)\b', above) or re.search(r'\bon_message\s{0,3}=\s{0,3}' + m[2] + r'\b', text))):
            continue
        given = {x.split(':')[0].split('=')[0].strip(' *') for x in m[3].split(',')} - {'self', '', 'request'}
        if _shell_gets(text, m.end(), _body(text, m), run, sentaway.Trail(None, given)):
            best[DOOR if route else REMOTE] = 45
    if asks:
        for _, m in zip(range(50), _PY_ASKED.finditer(text)):
            if time.monotonic() < until and not F._in_remark(text, m.start()) and \
                    _shell_gets(text, text.rfind('\n', 0, m.start()) + 1, m.end() + 800, run, sentaway.Trail(_PY_ASKED)):
                best[DOOR] = 45
    return best


def _node(text, until):
    best = {}
    if 'child_' + 'process' not in text or not (run := F._shells(text)):
        return best
    for _, m in zip(range(20), _JS_IN.finditer(text) if any(x in text for x in ('net.', 'tls.', 'mqtt')) else ()):
        host = F._call(text, m.end(), 300)
        if (h := _HOST.search(host) or re.search(r'["\']([\w.-]{4,100})["\']', host)) and _HERE.match(h[1]):
            continue
        for _, x in zip(range(20), re.finditer(r'(?<![\w$.])' + re.escape(m[1]) + r'\.on\s{0,3}\(\s{0,3}["\'](?:data|message|line)["\']\s{0,3},', text)):
            body = F._call(text, text.index('(', x.start()) + 1, 4000)
            if time.monotonic() < until and (given := F._CALLED_BACK.search(body)):
                names = set(F._NAMES.findall(given[1] or given[2] or given[3] or ''))
                if _shell_gets(body, 0, len(body), run, sentaway.Trail(None, names)):
                    best[REMOTE] = 45
    for _, m in zip(range(100), _JS_ROUTE.finditer(text) if any(x in text for x in ('express', 'fastify', 'koa', 'createServer')) else ()):
        if time.monotonic() > until:
            break
        body = F._call(text, text.index('(', m.start()) + 1, 4000)
        if given := F._CALLED_BACK.search(body):
            names = F._NAMES.findall(given[1] or given[2] or given[3] or '')
            names = [x for x in names if x != 'async'][:1]
            asked = re.compile(r'(?<![\w$.])' + re.escape(names[0]) + r'\.(?:query|body|params|headers)\b') if names else None
            if asked and asked.search(body) and _shell_gets(body, 0, len(body), run, sentaway.Trail(asked)):
                best[DOOR] = 45
    return best


def _built(kind, text, until):
    if not _OPENS[kind].search(text) or not _STARTS[kind].search(text):
        return {}
    text = text.replace(':=', ' =') if kind == 'go' else text
    for _, m in zip(range(20), _OPENS[kind].finditer(text)):
        if time.monotonic() > until:
            break
        if F._in_remark(text, m.start()) or _HERE.match((re.search(r'["\']([\w.-]{1,200})', F._call(text, m.end(), 300)) or ('', ''))[1]):
            continue
        near = text[max(m.start() - 1500, 0):m.end() + 3000]
        if not _STARTS[kind].search(near):
            continue
        trail = sentaway.Trail(_OPENS[kind])
        for _ in range(2):
            trail.follow(near)
            for x in re.finditer(r'(\w{1,60})\s{0,3},\s{0,3}\w{1,60}\s{0,3}=(?!=)\s{0,3}([^\n;]{1,300})', near):         # c, err := net.Dial(...)
                if trail.in_(x[2]):
                    trail.got.add(x[1])
            for x in _READS.finditer(near) if kind == 'rs' else ():
                if trail.in_(near[near.rfind('\n', 0, x.start()) + 1:x.start()]):
                    trail.got.add(x[1] or x[2])
        trail.got -= {'_', 'err'}
        if any(trail.in_(x[1]) for x in _GIVEN[kind].finditer(near)) or any(trail.in_(F._call(near, near.index('(', x.start()) + 1, 600)) for x in _STARTS[kind].finditer(near) if '(' in x[0]):
            return {REMOTE: 45}
    return {}


_MAY = re.compile(rb'\bnet\.|\btls\.|mqtt|express|fastify|\bkoa\b|createServer')


def may(data):
    """Can a script of an Electron program say anything here? (Far quicker than the rules.)"""
    return b'child_' + b'process' in data and _MAY.search(data) is not None


def signs(ext, text):
    """[(points, reason)] for one program."""
    text = text[:F.MOST]
    text = F._plain_names(ext, text) if ext in F.PYTHON or ext in F.NODE and 'child_' + 'process' in text else text
    text, until = F.own_tables(text), time.monotonic() + F.SECONDS
    if ext in F.PYTHON:
        out = _python(text, until)
    elif ext in F.NODE:
        out = _node(text, until)
    else:
        out = _built(_KINDS[ext], text, until) if ext in _KINDS else {}
    return [(pts, why) for why, pts in out.items()]
