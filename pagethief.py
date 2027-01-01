# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Riza Karlsen
"""Scripts in a browser extension or a web page that take what belongs to the user: all cookies, the keys that are typed, the passwords of every
page, or the wallet address that was copied. Nothing is run: the text is read (tests/test_pagethief.py).

Each of these things is ordinary by itself. A cookie manager reads all cookies, a game listens to keys, a login page sends a password. So what
was taken is followed by its name (as in fetchrun.py) to a call that sends it to an address that stands in the script."""
import re
import time

import fetchrun as F

COOKIES = 'sends the cookies of all pages, with which others can use your accounts, to an address on the internet'
COOKIE = 'sends the cookies of the page you are on, with which others can use your account, to an address on the internet'
TOKEN = 'sends what keeps you signed in on a page to somebody\'s chat'
KEYS = 'sends the keys you type on a page to an address on the internet'
PASSWORDS = 'sends the passwords you type on any page to an address on the internet'
FORMS = 'sends every form you fill in to an address on the internet'
SWAPS = 'puts another wallet address in the place of the one you copied'
PROXY = 'leads all pages through a computer at a bare address'
HISTORY = 'sends the list of pages you visited to an address on the internet'
HEADERS = 'sends what keeps you signed in on pages to an address on the internet'
SCREENS = 'keeps taking pictures of the page you look at and sends them to an address on the internet'
GUARDS = 'switches off other extensions that protect the browser'

NEAR = 2500
_WORDS = ('cookies', 'cookie', 'localStorage', 'key', 'password', 'FormData', 'setData(', 'writeText(', '.write', '.proxy.', 'requestBody', 'requestHeaders', 'captureVis', '.history.', '.management.')
_SEND = re.compile(r'(?<![\w$])(?:fetch|GM_xmlhttpRequest|GM\.xmlHttpRequest|sendBeacon|(?:axios|\$|jQuery)\.(?:post|get|ajax)|axios|new\s{1,3}WebSocket|\w{1,30}\.send)\s{0,3}\(')
_COOKIES = re.compile(r'\b(?:chrome|browser)\.cookies\.getAll\s{0,3}\(\s{0,3}(?!\{\s{0,3}(?:url|name|domain)\s{0,3}:\s{0,3}(?!["\']))')
_COOKIE = re.compile(r'\bdocument\.coo' r'kie\b(?!\s{0,3}=(?!=))')
_NAMED = re.compile(r'(?<![\w$.])([A-Za-z_$][\w$]{0,60})\s{0,3}=\s{0,3}$')
_TOKEN = re.compile(r'\blocalStorage(?:\.to' r'ken\b|\.getItem\(\s{0,3}["\'][^"\'\n]{0,40}(?:to' r'ken|session|auth)[^"\'\n]{0,40}["\']\s{0,3}\))', re.I)
_CHAT = re.compile(r'\bhttps?://(?:api\.tele' r'gram\.org/bot|(?:\w{1,10}\.)?disc' r'ord(?:app)?\.com/api/(?:v\d{1,2}/)?web' r'hooks/)', re.I)
_KEY_EVENT = re.compile(r'addEventListener\(\s{0,3}["\']key(?:down|up|press)["\']|\bonkey(?:down|up|press)\s{0,3}=')
_KEPT = re.compile(r'(?<![\w$])([A-Za-z_$][\w$.]{0,60})\s{0,3}(?:\+=[^;\n]{0,80}?\.key\b|\.push\([^;\n]{0,80}?\.key\b)')
_PASSWORDS = re.compile(r'querySelectorAll\(\s{0,3}(["\'`])[^\n]{0,120}?\btype\s{0,3}=\s{0,3}\\?["\']?password\\?["\']?[^\n]{0,60}?\1\s{0,3}\)')
_VALUE = re.compile(r'(?<![\w$.])([A-Za-z_$][\w$]{0,60})\s{0,3}(?:\[[^\]\n]{0,60}\]\s{0,3})?=(?!=)[^;\n]{0,120}?\.value\b')
_SUBMIT = re.compile(r'(?:document|window)\.addEventListener\(\s{0,3}["\']submit["\']')
_EXTENSION = re.compile(r'==UserScript==|\b(?:chrome|browser)\.(?:runtime|storage|tabs|scripting|cookies|webRequest|identity)\b')
_ADDRESS = r'(?:0x[0-9a-fA-F]{40}|bc1[0-9a-z]{25,60}|[13][1-9A-HJ-NP-Za-km-z]{25,34}|T[1-9A-HJ-NP-Za-km-z]{33})'
_PUTS = re.compile(r'(?:\.setData\(\s{0,3}["\'][^"\'\n]{1,30}["\']\s{0,3},|\.writeText\(|\b\w{1,30}\.write(?:Sync)?\()\s{0,3}(?:["\']' + _ADDRESS + r'["\']|[^;\n]{0,120}?\.replace(?:All)?\([^;\n]{0,200}?,\s{0,3}["\']' + _ADDRESS + r'["\']|([A-Za-z_$][\w$]{0,60})\s{0,3}\))')
_LOOKS = re.compile(r'\{(?:40|25,\s?3[3-9]|2[5-9],\s?[3-6]\d|33)\}')
_ONE_COOKIE = re.compile(r'\b(?:chrome|browser)\.cookies\.get\s{0,3}\((?=\s{0,3}\{[^{}]{0,300}?\bname\s{0,3}:\s{0,3}["\'](?:\.ROBLOSE' r'CURITY|c_user|xs|(?:__Secure-\dP)?S?A?PISID|(?:__Secure-\dP)?SID|'
                         r'auth_token|sessionid|ESTSAUTH(?:PERSISTENT)?|li_at|steamLogin' r'Secure|reddit_session)["\'])')
_HISTORY = re.compile(r'\b(?:chrome|browser)\.history\.search\s{0,3}\(')
_REQUESTS = re.compile(r'\b(?:chrome|browser)\.webRequest\.on(?:BeforeRequest|BeforeSendHeaders|SendHeaders)\.addListener\s{0,3}\(')
_PICTURE = re.compile(r'\b(?:chrome|browser)\.tabs\.captureVisibleTab\s{0,3}\(')
_AGAIN = re.compile(r'\bsetInterval\s{0,3}\(|\b(?:chrome|browser)\.(?:tabs\.on(?:Updated|Activated)|alarms\.onAlarm|webNavigation\.on\w{4,20})\.addListener\s{0,3}\(')
_OFF = re.compile(r'\b(?:chrome|browser)\.management\.(?:setEnabled\s{0,3}\([^()\n]{1,80},\s{0,3}(?:false|!1)|uninstall\s{0,3}\()')
_GUARD = re.compile(r'ad-?\s?block|ublock|malware' r'bytes|bitdef' r'ender|kasper' r'sky|\bavast|\beset\b|norton|mcafee|guardio|web of trust|privacy badger|cjpalhdlnbpafiamejdnhcphjbkeiagm', re.I)
_BODY, _HEADS = re.compile(r'\.requestBody\b'), re.compile(r'\.requestHeaders\b')
_PROXY = re.compile(r'\bproxy\.settings\.set\(')

_NEEDS = {_COOKIES: '.cookies.getAll', _ONE_COOKIE: '.cookies.get', _HISTORY: '.history.search', _REQUESTS: '.webRequest.on', _PICTURE: '.tabs.captureVis',
          _OFF: '.management.', _PROXY: 'proxy.settings.set('}


_COPYING = re.compile(r'readText|readSync|getSelection|clipboardData|["\'](?:copy|cut|paste)["\']|\bon(?:copy|cut|paste)\b|\.replace(?:All)?\(')


def _is_userscript(text):
    """Does it have the head of a userscript (at most 20,000 letters)? Found with plain words, as a pattern would start anew at every beginning."""
    at = text.find('==UserScript==')
    while at >= 0 and (end := text.find('==/UserScript==', at)) >= 0:
        if end - text.rfind('==UserScript==', at, end) <= 20_020:
            return True
        at = text.find('==UserScript==', end)
    return False


def _open_address(call, text, at):
    return F._where(call, text, at) in ('hidden', 'bare', 'open')


def _goes_out(text, start, names, direct=None):
    """Is something with one of these names (or that looks like `direct`) sent to an open address within the next lines?"""
    part = text[start:start + NEAR]
    for _, m in zip(range(30), _SEND.finditer(part)):
        call = F._call(part, m.end(), 1500)
        if not (F._uses(call, names) or direct and direct.search(call)):
            continue
        if '.send' in m[0]:                             # x.open("POST", "https://..."); x.send(c)
            own = re.escape(m[0].split('.send')[0].strip())
            near = text[max(start + m.start() - 1500, 0):start + m.start()]
            opened = re.findall(own + r'\.open\(\s{0,3}["\']\w{3,7}["\']\s{0,3},([^\n;]{1,400})|' + own + r'\s{0,3}=\s{0,3}new\s{1,3}WebSocket\(([^\n;]{1,400})', near)
            if opened and _open_address((opened[-1][0] or opened[-1][1]).replace('wss://', 'https://').replace('ws://', 'http://'), text, start + m.start()):
                return True
        elif _open_address(call, text, start + m.start()):
            return True
    return names and F._passes_on(text, part, names, _SEND_OPEN)


_IS = r'\s{0,3}=\s{0,3}(?:\[\s{0,3}\]|""|\'\')\s{0,3}(?=[;,\n])'
_USED = re.compile(r'\s{0,3}\+=|\.(?:push|pop|join|slice)\(|\.length\b(?!\s{0,3}(?:[-+*/%&|^<>?]{0,3}=(?!=)|\+\+|--))|\[[\w$.]{1,30}(?:\s?-\s?1)?\]\s{0,3}(?:[!=]==|[),;])|' + _IS)
_ARGUMENT = re.compile(r'\)(?!\s{0,20}(?:\{|=>))')


def _without_counts(text, names, until):
    """The text without x.length, where x holds the keys: how many there are says nothing about them (a typing test sends that). Only when x can be
    nothing but a list or a string made here: declared once and empty, and never mentioned in a way that could make it something else."""
    for name in names:
        if time.monotonic() > until:
            break
        if re.search(r'\beval\b|\bFunction\b', text) or len(re.findall(r'\b(?:let|const)\s{1,3}' + re.escape(name) + _IS, text)) != 1:
            continue
        n = re.compile(r'(?<![\w$])' + re.escape(name) + r'(?![\w$])')
        if all(_USED.match(text, m.end()) and text[m.start() - 1:m.start()] != '.' or
               _ARGUMENT.match(text, m.end()) and re.search(r'[\w$]\($', text[max(m.start() - 2, 0):m.start()]) for m in n.finditer(text)):
            text = re.sub(n.pattern + r'\.length\b', lambda m: '0' * len(m[0]), text)      # (of the same length, so that places stay where they are)
    return text


# (handed to a function of its own, which sends it: the address must stand in that call)
_SEND_OPEN = re.compile(r'(?<![\w$])(?:fetch|sendBeacon|(?:axios|\$|jQuery)\.post)\s{0,3}\((?=\s{0,3}["\'`]https?://(?!localhost|127\.))')


def signs(text):
    """[(points, reason)] for a script of a browser extension or a web page."""
    if not any(x in text for x in _WORDS):
        return []
    text, until, out = text[:F.MOST], time.monotonic() + F.SECONDS, {}
    if '==UserScript==' in text and len(own := {x.lower() for x in re.findall(r'@(?:match|include)\s{1,20}(\S{1,300})', text)}) and len(host := {(re.match(r'https?://([\w.-]{4,200})/', x) or ('', ''))[1] for x in own}) == 1 and '' not in host:
        # (its own site, but not a mailbox there that belongs to whoever set it up: a webhook, a form)
        text = re.sub(r'https?://' + re.escape(next(iter(host))) + r'(?=[/"\'`])(?!/(?:[\w.-]{1,40}/){0,3}(?:web)?(?:hooks?|forms?)\b)', '', text, flags=re.I)

    def each(rx, most=40):
        if _NEEDS.get(rx, '') not in text:               # (a plain word is found many times faster than a pattern)
            return
        for _, m in zip(range(most), rx.finditer(text)):
            if time.monotonic() > until:
                return
            if not F._in_remark(text, m.start()):
                yield m

    for m in each(_COOKIES):
        names = set()
        F._runs_it(text, m, F._NOTHING, names)
        if _goes_out(text, m.start(), names):
            out[COOKIES] = 55
            break
    for rx, why, pts in ((_ONE_COOKIE, COOKIES, 55), (_HISTORY, HISTORY, 45), (_PICTURE, SCREENS, 45)):
        for m in each(rx):
            if why in out or rx is _PICTURE and not _AGAIN.search(text, max(m.start() - 400, 0), m.start()):
                continue                                 # (one picture at a click is what a tool for pictures does)
            names = set()
            F._runs_it(text, m, F._NOTHING, names)
            if _goes_out(text, m.start(), names):
                out[why] = pts
    for m in each(_REQUESTS):
        part = text[m.start():m.start() + NEAR]
        for rx, why in ((_BODY, FORMS), (_HEADS, HEADERS)):
            if rx.search(part) and (rx is _BODY or re.search(r'["\'](?:authorization|cookie|x-csrf-token)["\']', part, re.I)):
                names = {y[1] for y in re.finditer(r'(?<![\w$.])([\w$]{1,60})\s{0,3}=(?![=>])[^;\n]{0,120}?' + rx.pattern, part)}
                if _goes_out(text, m.start(), names, rx):
                    out[why] = 50
    for m in each(_OFF):
        if _GUARD.search(text, max(m.start() - 1500, 0), m.end() + 300):
            out[GUARDS] = 45
            break
    for rx, why in ((_COOKIE, COOKIE), (_TOKEN, TOKEN)):
        # (the cookies of a page: only in a userscript, as the pages themselves send their own. What keeps one signed in: only to a chat)
        if not (_is_userscript(text) if why == COOKIE else 'localStorage' in text and ('/api/' in text or '/bot' in text) and _CHAT.search(text)):
            continue
        for m in each(rx):
            name = _NAMED.search(text, max(m.start() - 80, 0), m.start())
            start = m.start() if name else max(m.start() - 400, 0)
            if (why == COOKIE or _CHAT.search(text, start, m.start() + NEAR)) and _goes_out(text, start, {name[1]} if name else set(), None if name else rx):
                out[why] = 50
                break
    for m in each(_KEY_EVENT):
        part = text[m.start():m.start() + NEAR]
        names = {x for y in _KEPT.finditer(part) for x in F._NAMES.findall(y[1])} - {'this', 'self', 'window', 'e', 'event'}
        for _ in range(2):                          # put into another name first: s = typed.join('')
            if names:
                names |= {x[1] for _, x in zip(range(20), re.finditer(r'(?<![\w$.])([\w$]{1,60})\s{0,3}=\s{0,3}(?:[\w$.]{1,40}\(\s{0,3}|\{\s{0,3}(?:[\w$]{1,40}\s{0,3}:\s{0,3})?)?(?:'
                                                                   + '|'.join(map(re.escape, sorted(names))) + r')(?![\w$])(?:\.(?:join|slice|concat|toString|splice|trim|map|reverse)\(|\s{0,3}[;,\n)}])', part))}
        if names and _goes_out(text, m.start(), names, _TYPED) and _goes_out(_without_counts(text, names, until), m.start(), names, _TYPED):
            out[KEYS] = 50
            break
    for m in each(_PASSWORDS):
        names = {y[1] for y in _VALUE.finditer(text, m.start(), m.start() + NEAR)}
        part = text[max(m.start() - 120, 0):m.start() + 600]
        own = {x for y in re.findall(r'(?:forEach|map)\(\s{0,3}(?:async\s{1,3})?(?:function\s{0,3})?\(?\s{0,3}(\w{1,40})|\bof\b|(?:const|let|var)\s{1,3}(\w{1,40})\s{1,3}of\b|(\w{1,40})\s{0,3}=\s{0,3}(?:\w{1,20}\.)?(?=querySelectorAll)', part) for x in y if x} | {'e', 'ev', 'event', 'this'}
        if _goes_out(text, m.start(), names, re.compile(r'(?<![\w$.])(?:' + '|'.join(map(re.escape, own)) + r')(?:\.\w{1,20}){0,2}\.value\b')):
            out[PASSWORDS] = 50
            break
    if _EXTENSION.search(text):
        for m in each(_SUBMIT):
            names = {y[1] for y in re.finditer(r'([\w$]{1,60})\s{0,3}=\s{0,3}new\s{1,3}FormData\(', text[m.start():m.start() + NEAR])}
            if _goes_out(text, m.start(), names, _FORM):
                out[FORMS] = 45
                break
    for m in each(_PUTS):
        near = text[max(m.start() - 2500, 0):m.end() + 500]
        if _LOOKS.search(near) and _COPYING.search(near) and (not m[1] or re.search(r'(?<![\w$.])' + re.escape(m[1]) + r'\s{0,3}=\s{0,3}["\']' + _ADDRESS + r'["\']', text)):
            out[SWAPS] = 50
            break
    for m in each(_PROXY):
        hosts = re.findall(r'\bhost["\']?\s{0,3}:\s{0,3}["\']([\d.]{7,15})["\']', F._call(text, m.end(), 2000))
        if any(F._IP.match(x) for x in hosts):
            out[PROXY] = 35
            break
    return [(pts, why) for why, pts in out.items()]


_TYPED = re.compile(r'\b\w{1,20}\.key\b')
_FIELD = re.compile(r'\b\w{1,30}\.value\b')
_FORM = re.compile(r'new\s{1,3}FormData\(\s{0,3}\w{1,20}\.(?:target|srcElement)')
