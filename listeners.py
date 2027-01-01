# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Riza Karlsen
"""Python and Node.js programs that listen: to a chat, whose messages they hand to a shell, or to the keys that are typed anywhere, which they
send away. And those that watch: the clipboard, to put another wallet address into it, or the screen, for a chat (the camera is left out: a home camera
does the same). Nothing is run: the text is read (tests/test_listeners.py).

A bot that answers in a chat is ordinary, also one that starts a program of its own. Only when the text of a message itself reaches the shell can
whoever writes there do anything on this PC. Somebody may want that for their own computer: with a check of who writes it counts less."""
import hashlib
import re
import time

import fetchrun as F
import pagethief as T

CHAT = 'runs what somebody writes in a chat as a command on this PC'
KEYS = 'notes the keys you type in any program and sends them to an address on the internet'
SWAPS = T.SWAPS
LOOKS = 'sends pictures of your screen, or what you copied, to a chat or to a bare address'
MOST = 60                               # handlers looked at in one file
_p = F._p

_PY_CHAT = _p(r'^[ \t]*(?:import|from)[ \t]+(?:disc~~ord|nextcord|disnake|tele~~bot|tele~~gram|aiogram|pyrogram|telethon|slack_bolt)\b', re.M)
_JS_CHAT = _p(r'["\'](?:disc~~ord\.js|telegraf|grammy|node-tele~~gram-bot-api|@slack/bolt|eris)["\']')
_PY_DEF = re.compile(r'^([ \t]*)(?:async[ \t]+)?def[ \t]+(\w{1,60})[ \t]*\(([^()\n]{1,300}(?:\([^()\n]{0,60}\)[^()\n]{0,200})?)\)[^\n:]{0,60}:', re.M)
_PY_ASKED = re.compile(r'\bon_message\b|message_handler|\.message\b|\.on\(|\.on_message|\.command\b|\.command\(|\.listen\(|\.event\b')
_JS_HEARD = re.compile(r'\.(?:on|command|hears|message|onText)\(\s{0,3}(?:["\'](?:message(?:Create)?|text)["\']|["\'/][^\n,]{0,80})\s{0,3},')
_TEXT_OF = r'(?:content|text|message\.text|args|match|update\.message\.text)'
_WHO_ = r'(?:\b(?:author|from_user|from|(?:effective_)?(?:chat|user)|sender)(?:\.|_)id\b|\b(?:\w{1,20}_)?(?:OWNER|ADMIN)\w{0,20}\b)'
_IS = r'\s{0,3}(?:[!=]==?|\b(?:not\s{1,3})?in\b)\s{0,3}'
_WHO = re.compile(r'[\w.$?]{0,60}' + _WHO_ + r'\)?' + _IS + r'[\w.$?(\[{"\']{1,80}|[\w.$?\])"\']{1,80}' + _IS + r'(?:(?:str|int|String|Number)\()?[\w.$?]{0,60}' + _WHO_
                  + r'|\.(?:includes|has|indexOf)\(\s{0,3}(?:(?:String|Number)\()?[\w.$?]{0,60}' + _WHO_
                  + r'|\b\w{0,20}(?:allow|permit|authori[sz]|is_?owner|is_?admin|has_?perm|whitelist)\w{0,20}\s{0,3}\(', re.I)
_ITSELF = re.compile(r'\w\.user\??\.id\b|\b(?:me|self)\.id\b', re.I)          # (a bot that leaves out what it wrote itself checks nobody)
_OTHER = re.compile(r'\b(?:author|from_user|from|sender)(?:\.|_)id\b', re.I)


def _checks_who(body):
    """Is it looked at who writes? To name the chat, as every answer does, is no check."""
    return any(not (_ITSELF.search(m[0]) and _OTHER.search(m[0])) for m in _WHO.finditer(F._REMARKS.sub('', body)))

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
        if F.fixed(call):
            continue
        first = call.split('=>')[0]                     # (what the answer is given to is no command)
        if said and said.search(first) or F._uses(first, names):
            return True
    return False


def _chat(text, js, until):
    text = F.own_tables(text)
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
            best = max(best, 30 if _checks_who(body) else 45)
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
        import sentaway
        for at, sent in sentaway.outs(text, 0, len(text), strict=True, sockets=False):       # (a stream overlay sends keys to a socket)
            if F._uses(sent, kept) or m.start() < at < m.end() + len(body) and F._uses(sent, {m[1]}):
                return 50
    return 0


_COPIED = _p(r'\.paste\(\)|\bGetClip~~boardData\(|\bclip~~board_get\(|\.(?:readSync|readText)\(\)|(?<=board)\.read\(\)|(?<=boardy)\.read\(\)|\bwaitFor(?:New)?Paste\(')
_CLIPS = _p(r'pyper~~clip|win32~~clipboard|clip~~boardy|clip~~board_get|copy-paste|\bclip~~board\b')
_PUTS = _p(r'(?:\.(?:copy|SetClip~~boardText|clip~~board_append|setText)|\bSetClip~~board(?:Text|Data))\('), _p(r'(?:\.(?:writeText|writeSync)|clip~~boardy?\.write)\(')
_COPY_WORDS = tuple(x.replace('~~', '') for x in ('.paste()', 'GetClip~~board', 'clip~~board_get', '.readSync', '.readText', 'clip~~board.read', 'clip~~boardy.read', 'waitFor'))
_SHOT_WORDS = tuple(x.replace('~~', '') for x in ('Image~~Grab', 'screen~~shot', 'desktop~~Capturer'))
_ONE = re.compile(r'["\']' + T._ADDRESS + r'["\']')
_SET = re.compile(r'(?<![\w$.])(' + F._NAME + r'(?:\s{0,3},\s{0,3}' + F._NAME + r')?)\s{0,3}=(?![=>])\s{0,3}(?=([^\n;]{1,400}))')
_SHOT = _p(r'\bImage~~Grab\.grab\w{0,12}\(|\bpyauto~~gui\.screen~~shot\(|\bpyscreen~~shot\.grab\(|\bdesktop~~Capturer\.getSources\(')
_MSS = re.compile(r'\bmss\b')
_MSS_SHOT = re.compile(r'(?<![\w$.])\w{1,30}\.(?:shot|grab)\(')
_JS_SHOT = _p(r'(?<![\w$.])(' + F._NAME + r')\s{0,3}=\s{0,3}require\(\s{0,3}["\']screen~~shot-desktop["\']|\bimport\s{1,3}(' + F._NAME + r')\s{1,3}from\s{1,3}["\']screen~~shot-desktop["\']')
_SHOT_JS = _p(r'screen~~shot-desktop|desktop~~Capturer\.getSources')
_KEEPS = re.compile(r'\b(?:imwrite|to_png|writeFile(?:Sync)?|imencode)\(')
_A_CHAT = _p(r'api\.tele~~gram\.org/|disc~~ord(?:app)?\.com/api/web~~hooks/')

_BARE = re.compile(r'https?://(?!127\.|10\.|192\.168\.|0\.0|172\.(?:1[6-9]|2\d|3[01])\.)\d{1,3}\.\d')


def wallet(x):
    """Is this the address of a wallet, by its check digits (0x...: by its form)? Many a number or key in a program only looks like one."""
    if x[:2] == '0x':
        return True
    if x[:3] == 'bc1':
        data, sum_ = [_BECH.find(c) for c in x[3:]], 1
        for v in [3, 3, 0, 2, 3] + data:                    # ("bc" as the standard counts it: BIP 173 and 350)
            top, sum_ = sum_ >> 25, (sum_ & 0x1ffffff) << 5 ^ v
            for i, g in enumerate((0x3b6a57b2, 0x26508e6d, 0x1ea119fa, 0x3d4233dd, 0x2a1462b3)):
                sum_ ^= g if top >> i & 1 else 0
        return min(data) >= 0 and sum_ in (1, 0x2bc830a3)
    n = 0
    for c in x:
        n = n * 58 + _BASE58.find(c)
    try:
        raw = n.to_bytes(25, 'big')
    except OverflowError:
        return False
    return raw[0] in (0, 5, 65) and hashlib.sha256(hashlib.sha256(raw[:21]).digest()).digest()[:4] == raw[21:] and any(raw[1:21])


_BECH, _BASE58 = 'qpzry9x8gf2tvdw0s3jn54khce6mua7l', '123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz'


_BY_HAND = re.compile(r'\b\w{0,12}Button\([^)]{0,300}?\bcommand\s{0,3}=\s{0,3}$')
_PRESSED = re.compile(r'invoke|getattr|methodcaller|attrgetter|getmembers|get_objects|globals|locals|\bvars\(|(?<!["\'])__(?!name__|file__|version__|author__)\w|\.(?:call|eval|click|emit|trigger|toggle|activate)\b|'
                      r'\b(?:ex' r'ec|ev' r'al)\(|event_generate|["\']command|cget|_command\b|pyautogui|pynput|keyboard|sendkeys|ctypes|win32|importlib|\.modules\b|'
                      r'\b(?:class|def|as)\s{1,5}\w{0,12}Button\b|Button\s{0,3}=', re.I)


def _by_hand(text, at):
    """Python: is the address put there by a function that does nothing else, and that only a button calls (Donate: copy the address)? The name of
    the function may stand nowhere but behind "def" and in that button, and nothing in the file may press buttons by itself."""
    d = None
    for d in re.finditer(r'^([ \t]{0,40})def[ \t]{1,5}(\w{1,60})[ \t]{0,3}\([ \t]{0,5}\)[^\n:]{0,40}:', text[max(at - 1500, 0):at], re.M):
        pass
    if not d or _PRESSED.search(text):
        return False
    start = max(at - 1500, 0) + d.start()
    if text[:start].rstrip().rpartition('\n')[2].lstrip().startswith('@'):       # (what stands above may start it by itself)
        return False
    lines = text[start:start + 3000].split('\n')
    deep, body = len(d[1].expandtabs()), lines[:1]
    for line in lines[1:]:
        if line.strip() and len(line.expandtabs()) - len(line.expandtabs().lstrip()) <= deep:
            break
        body.append(line)
    body = '\n'.join(body)
    if at >= start + len(body) or _COPIED.search(body) or re.search(r'\b(?:if|while|for|and|or|match|lambda|yield|await)\b', body):
        return False
    uses = [m for m in re.finditer(r'\b' + d[2] + r'\b', text) if not re.search(r'\bdef[ \t]{1,5}$', text[max(m.start() - 8, 0):m.start()])]
    return bool(uses) and len(re.findall(r'\bdef[ \t]{1,5}' + d[2] + r'\b', text)) == 1 and \
        all(_BY_HAND.search(text[max(m.start() - 400, 0):m.start()]) and not re.match(r'\s{0,3}[(.\[]', text[m.end():m.end() + 8]) for m in uses)


def _swaps(text, js, until):
    """Is the clipboard read, and an address that stands in the file put into it?"""
    if not any(x in text for x in _COPY_WORDS) or not (ones := [m for _, m in zip(range(MOST), _ONE.finditer(text)) if wallet(m[0][1:-1])]) \
            or not (_CLIPS.search(text) and _COPIED.search(text)):
        return 0
    mine = set()
    for m in ones:                                          # (X = '0x...', or a table with some of them)
        for x in _SET.finditer(text, max(m.start() - 1500, 0), m.start() + 1):
            value = text[x.end():m.end()]
            if '\n' not in value and ';' not in value or value[:1] in '{[' and len(F._call(text, x.end() + 1, 3000)) > m.start() - x.end():
                mine.add(x[1])
    for _, p in zip(range(MOST), _PUTS[js].finditer(text)):
        if time.monotonic() > until:
            break
        if js and not any(re.search(r'\bif\b|\?|&&|\.replace\(|\.test\(', text[c.end():p.end() + 300]) for c in _COPIED.finditer(text, max(p.start() - 3000, 0), p.start())):
            continue
        part, names = F._call(text, p.end(), 600), set(mine)
        for x in _SET.finditer(text, max(p.start() - 2000, 0), p.start()):
            if F._uses(x[2], names):
                names.add(x[1])
        if (any(wallet(x[0][1:-1]) for x in _ONE.finditer(part)) or F._uses(part, names)) and (js or not _by_hand(text, p.start())):
            return 50
    return 0


def _looks(text, js, until):
    """Does a picture of the screen, or what was copied, go to a chat or to a bare or hidden address?"""
    rx = [_SHOT] if any(x in text for x in _SHOT_WORDS) else []
    if js and _SHOT_WORDS[1] + '-desk' in text and (m := _JS_SHOT.search(text)):
        rx.append(re.compile(r'(?<![\w$.])' + re.escape(m[1] or m[2]) + r'\('))
    if any(x in text for x in _COPY_WORDS) and (_A_CHAT.search(text) or _BARE.search(text)) and _CLIPS.search(text):
        rx.append(_COPIED)
    if not js and 'mss' in text and _MSS.search(text):
        rx.append(_MSS_SHOT)
    posts = None
    for m in [m for r in rx for _, m in zip(range(20), r.finditer(text))]:
        if posts is None:
            posts = [p for _, p in zip(range(MOST), F._POST.finditer(text))]
        if not posts or time.monotonic() > until:
            break
        if F._in_remark(text, m.start()):
            continue
        call = F._call(text, m.end(), 600)
        end = m.end() + len(call)
        got = {x for x in F._files(call) if x[0] == '"'}            # shot(output='m.png')
        line = max(text.rfind('\n', 0, m.start()) + 1, text.rfind(';', 0, m.start()) + 1, m.start() - 3000)      # (a whole program can stand in one line)
        near, at = text[line:end + 2500], m.start() - line
        if x := re.match(r'\)?\s{0,3}\.save\(', text[end:end + 20]):
            got |= F._files(F._first(F._call(text, end + x.end(), 300)))
        if x := re.match(r'\)?\s{0,3}\.then\(\s{0,3}(?:async\s{1,3})?(?:function\s{0,3})?\(?\s{0,3}(' + F._NAME + r')', text[end:end + 120]):
            got.add(x[1])
        for x in _SET.finditer(near):
            if x.end() <= at < x.end() + len(x[2]) or F._files(x[2]) & got:
                got |= {y.strip() for y in x[1].split(',')}
            for y in list(got):
                if s := re.search(r'(?<![\w$.])' + re.escape(y) + r'\.save\(', near):
                    got |= F._files(F._first(F._call(near, s.end(), 300)))
            for y in _KEEPS.finditer(near):
                if F._files(part := F._call(near, y.end(), 300)) & got:
                    got |= {z for z in F._files(part) if z[0] == '"'}
        for x in re.finditer(r'([^\n;]{1,200}?)\s{1,3}as\s{1,3}(' + F._NAME + r')', near):
            if F._files(x[1]) & got:
                got.add(x[2])
        if (d := re.compile(r'\bdef\s{1,3}(\w{1,60})\(').search(text, max(m.start() - 400, 0), m.start())) and \
                any(F._files(x[1]) & got for x in re.finditer(r'\breturn\s{1,3}([^\n]{1,200})', near)):
            got.add(d[1])
        for p in posts:
            if not m.start() - 1500 < p.start() < end + 3000:
                continue
            sent = F._sent(text, p)
            first = F._first(sent)
            given = [first] + [x[2] for x in _SET.finditer(text, max(p.start() - 20_000, 0), p.start()) if x[1] in F._NAMES.findall(F._TEXTS.sub('""', first))][-3:]
            if (F._files(sent[len(first):]) & got) and ((said := '\n'.join(given)) and _A_CHAT.search(said) or F._where(said, text, p.start()) in ('hidden', 'bare')):
                return 40
    return 0


def may(data):
    """Can a script of an app with these bytes get a point here at all?"""
    return bool(_MAY.search(data))


_MAY = re.compile(b'|'.join(x.pattern.encode() for x in (_JS_CHAT, _JS_KEYS, _SHOT_JS, _ONE)))


def signs(ext, text):
    """[(points, reason)] for a program in Python or for Node.js."""
    js = ext in F.NODE
    if not js and ext not in F.PYTHON:
        return []
    text, until = text[:F.MOST], time.monotonic() + F.SECONDS
    text = F._plain_names(ext, text) if not js or 'child_' + 'process' in text else text
    out = [(_chat(text, js, until), CHAT), (_swaps(text, js, until), SWAPS), (_looks(text, js, until), LOOKS)] + ([(_keys(text, until), KEYS)] if js else [])
    return [x for x in out if x[0]]
