# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Riza Karlsen
"""Python and Node.js programs that listen: to a chat, whose messages they hand to a shell, or to the keys that are typed anywhere, which they
send away. Nothing is run: the text is read (tests/test_listeners.py).

A bot that answers in a chat is ordinary, also one that starts a program of its own. Only when the text of a message itself reaches the shell can
whoever writes there do anything on this PC. Somebody may want that for their own computer: with a check of who writes it counts less."""
import re
import time

import fetchrun as F

CHAT = 'runs what somebody writes in a chat as a command on this PC'
KEYS = 'notes the keys you type in any program and sends them to an address on the internet'
MOST = 60                               # handlers looked at in one file
_p = F._p

_PY_CHAT = _p(r'^[ \t]*(?:import|from)[ \t]+(?:disc~~ord|nextcord|disnake|tele~~bot|tele~~gram|aiogram|pyrogram|telethon|slack_bolt)\b', re.M)
_JS_CHAT = _p(r'["\'](?:disc~~ord\.js|telegraf|grammy|node-tele~~gram-bot-api|@slack/bolt|eris)["\']')
_PY_DEF = re.compile(r'^([ \t]*)(?:async[ \t]+)?def[ \t]+(\w{1,60})[ \t]*\(([^()\n]{1,300}(?:\([^()\n]{0,60}\)[^()\n]{0,200})?)\)[^\n:]{0,60}:', re.M)
_PY_ASKED = re.compile(r'\bon_message\b|message_handler|\.message\b|\.on\(|\.on_message|\.command\b|\.command\(|\.listen\(|\.event\b')
_JS_HEARD = re.compile(r'\.(?:on|command|hears|message|onText)\(\s{0,3}(?:["\'](?:message(?:Create)?|text)["\']|["\'/][^\n,]{0,80})\s{0,3},')
_TEXT_OF = r'(?:content|text|message\.text|args|match|update\.message\.text)'
_WHO = re.compile(r'\b(?:author|from_user|from|chat|sender|user)(?:\.|_)id\b|\bis_owner\b|\bhas_permissions\b|\b(?:OWNER|ADMIN)\w{0,20}\b', re.I)

_JS_KEYS = _p(r'["\'](?:node-global-key-lis~~tener|io~~hook|uio~~hook-napi|gkm|node-key-sender-lis~~tener)["\']')
_JS_ON_KEY = re.compile(r'\.(?:addListener|on)\(\s{0,3}(?:["\']key(?:down|up|press|\.pressed)["\']\s{0,3},\s{0,3})?(?:function\s{0,3}\w{0,30}\s{0,3})?\(?\s{0,3}(' + F._NAME + r')')


def _body(text, m):
    """The lines that belong to this function: those that are further in than its "def"."""
    out, deep = [], len(m[1].expandtabs())
    for line in text[m.end():m.end() + 6000].split('\n')[1:]:
        if line.strip() and len(line.expandtabs()) - len(line.expandtabs().lstrip()) <= deep:
            break
        out.append(line)
    return text[m.end():m.end() + 6000].split('\n')[0] + '\n' + '\n'.join(out)


def _reaches(body, run, given, whole):
    """Does the text of a message reach a call that runs commands? given: the names of the message, whole: names that are its text already."""
    said = re.compile(r'(?<![\w$.])(?:' + '|'.join(map(re.escape, given)) + r')\.' + _TEXT_OF + r'\b') if given else None
    names = set(whole)
    for m in re.finditer(r'(?<![\w$.])(?:const\s{1,3}|let\s{1,3}|var\s{1,3})?(' + F._NAME + r')\s{0,3}=(?![=>])\s{0,3}([^\n;]{1,400})', body):
        if said and said.search(m[2]) or F._uses(m[2], names):
            names.add(m[1])
    for _, x in zip(range(40), run.finditer(body)):
        call = F._call(body, x.end(), 1500)
        first = call.split('=>')[0]                     # (what the answer is given to is no command)
        if said and said.search(first) or F._uses(first, names):
            return True
    return False


def _chat(text, js, until):
    run = F._shells(text) if js else F._PY_SHELL
    if not (_JS_CHAT if js else _PY_CHAT).search(text) or not run.search(text):
        return 0
    best = 0
    for _, m in zip(range(MOST), (_JS_HEARD if js else _PY_DEF).finditer(text)):
        if time.monotonic() > until:
            break
        if F._in_remark(text, m.start()):
            continue
        whole = []
        if js:
            body = F._call(text, text.index('(', m.start()) + 1, 6000)
            given = F._CALLED_BACK.search(body)
            given = F._NAMES.findall(given[1] or given[2] or given[3] or '') if given else []
        else:
            above = text[max(m.start() - 300, 0):m.start()].rstrip('\n').rpartition('\n\n')[2]
            if not (_PY_ASKED.search(above) or m[2].startswith('on_message') or re.search(r'Handler\([^\n]{0,200}\b' + m[2] + r'\b', text)):
                continue
            given = [x.split(':')[0].split('=')[0].strip(' *') for x in m[3].split(',')]
            if re.search(r'\.command\b', above):        # @bot.command() async def run(ctx, *, what)
                whole = [x for x in given[1:] if x]
            body = _body(text, m)
        given = [x for x in given if re.fullmatch(F._NAME, x) and x not in ('self', 'async')]
        if (given or whole) and _reaches(body, run, given, whole):
            best = max(best, 30 if _WHO.search(body) else 45)
    return best


def _keys(text, until):
    if not _JS_KEYS.search(text):
        return 0
    for _, m in zip(range(MOST), _JS_ON_KEY.finditer(text)):
        if time.monotonic() > until:
            break
        body = F._call(text, text.index('(', m.start()) + 1, 4000)
        kept = {x[1] for x in re.finditer(r'(?<![\w$.])(' + F._NAME + r')\s{0,3}(?:\+=|\.push\()\s{0,3}([^\n;]{1,300})', body) if F._uses(x[2], {m[1]})}
        for _, p in zip(range(30), F._POST.finditer(text)):
            sent = F._sent(text, p)
            inside = m.start() < p.start() < m.end() + len(body)
            if F._where(sent, text, p.start()) in ('hidden', 'bare', 'open') and (F._uses(sent, kept) or inside and F._uses(sent, {m[1]})):
                return 50
    return 0


def may(data):
    """Can a script of an app with these bytes get a point here at all?"""
    return bool(_MAY.search(data))


_MAY = re.compile(_JS_CHAT.pattern.encode() + b'|' + _JS_KEYS.pattern.encode())


def signs(ext, text):
    """[(points, reason)] for a program in Python or for Node.js."""
    js = ext in F.NODE
    if not js and ext not in F.PYTHON:
        return []
    text, until = text[:F.MOST], time.monotonic() + F.SECONDS
    out = [(_chat(text, js, until), CHAT)] + ([(_keys(text, until), KEYS)] if js else [])
    return [x for x in out if x[0]]
