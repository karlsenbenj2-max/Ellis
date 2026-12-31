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

NEAR = 2500
_WORDS = ('cookies', 'cookie', 'localStorage', 'key', 'password', 'FormData', 'setData(', 'writeText(', '.write', '.proxy.')
_SEND = re.compile(r'(?<![\w$])(?:fetch|GM_xmlhttpRequest|GM\.xmlHttpRequest|sendBeacon|(?:axios|\$|jQuery)\.(?:post|get|ajax)|axios|new\s{1,3}WebSocket|\w{1,30}\.send)\s{0,3}\(')
_COOKIES = re.compile(r'\b(?:chrome|browser)\.cookies\.getAll\s{0,3}\(\s{0,3}(?!\{\s{0,3}(?:url|name|domain)\s{0,3}:\s{0,3}(?!["\']))')
_USERSCRIPT = re.compile(r'==UserScript==[\s\S]{0,20000}?==/UserScript==')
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
_PROXY = re.compile(r'\bproxy\.settings\.set\(')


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


# (handed to a function of its own, which sends it: the address must stand in that call)
_SEND_OPEN = re.compile(r'(?<![\w$])(?:fetch|sendBeacon|(?:axios|\$|jQuery)\.post)\s{0,3}\((?=\s{0,3}["\'`]https?://(?!localhost|127\.))')


def signs(text):
    """[(points, reason)] for a script of a browser extension or a web page."""
    if not any(x in text for x in _WORDS):
        return []
    text, until, out = text[:F.MOST], time.monotonic() + F.SECONDS, {}

    def each(rx, most=40):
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
    for rx, why in ((_COOKIE, COOKIE), (_TOKEN, TOKEN)):
        # (the cookies of a page: only in a userscript, as the pages themselves send their own. What keeps one signed in: only to a chat)
        if not ('==UserScript==' in text and _USERSCRIPT.search(text) if why == COOKIE else 'localStorage' in text and ('/api/' in text or '/bot' in text) and _CHAT.search(text)):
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
        if names and _goes_out(text, m.start(), names, _TYPED):
            out[KEYS] = 50
            break
    for m in each(_PASSWORDS):
        names = {y[1] for y in _VALUE.finditer(text, m.start(), m.start() + NEAR)}
        if _goes_out(text, m.start(), names, _FIELD):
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
        if _LOOKS.search(near) and (not m[1] or re.search(r'(?<![\w$.])' + re.escape(m[1]) + r'\s{0,3}=\s{0,3}["\']' + _ADDRESS + r'["\']', text)):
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
