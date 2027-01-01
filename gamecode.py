# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Riza Karlsen
"""Lua scripts for games that fetch code from the internet and run it: FiveM and Garry's Mod servers, where this is the usual back door, and Roblox.

Lua on its own (LuaSocket and others) is read in srcfetch.py. Nothing is run here."""
import re

SERVER = 'fetches code from the internet and runs it inside a game server'
ROBLOX = 'fetches code from the internet and runs it inside Roblox'
MOST = 4 * 2 ** 20
_RUN = r'(?<![\w.:])(?:assert\s{0,3}\(\s{0,3})?lo' r'ad(?:string)?\s{0,3}\('
_FIVEM = re.compile(r'\bPerformHttp' r'Request(?:Await)?\s{0,3}\((?=[^\n]{0,400}?https?://|\s{0,3}[A-Za-z_])')
_GMOD = re.compile(r'\bhttp\.(?:Fetch|Post)\s{0,3}\(')
_RUN_FIVEM = re.compile(_RUN)
_RUN_GMOD = re.compile(r'\b(?:Run' r'String(?:Ex)?|Compile' r'String)\s{0,3}\(')
_RUN_ROBLOX = re.compile(r'(?<![\w.:])lo' r'ad(?:string)?\s{0,3}\(\s{0,3}(?:game\s{0,3}:\s{0,3}HttpGet(?:Async)?|(?:syn\.|http\.)?request)\s{0,3}\(')
_REMARK = re.compile(r'--(?:\[(={0,200})\[)?')
_NAME = re.compile(r'function\s{0,3}\(([^)\n]{0,120})\)')


def _plain(text):
    """The text without its remarks. A long one that is never closed counts as one line, and its end is looked for only once."""
    out, at, open_ended = [], 0, set()
    while m := _REMARK.search(text, at):
        out.append(text[at:m.start()])
        end = -1
        if m[1] is not None and m[1] not in open_ended:
            end = text.find(']' + m[1] + ']', m.end())
            if end < 0:
                open_ended.add(m[1])
        if end >= 0:
            at = end + len(m[1]) + 2
        else:
            at = text.find('\n', m.end())
            at = len(text) if at < 0 else at
    return ' '.join(out + [text[at:]])


def signs(text):
    """[(points, reason)] for one Lua script."""
    text = text[:MOST]
    if not any(x in text for x in ('PerformHttp', 'http.', 'HttpGet', 'request')):
        return []
    text = _plain(text)
    for call, run in ((_FIVEM, _RUN_FIVEM), (_GMOD, _RUN_GMOD)):
        for _, m in zip(range(5000), call.finditer(text)):
            part = text[m.end():m.end() + 900]
            # what is run must be what came back: one of the names that the function takes
            got = _NAME.search(part)
            names = [x.strip() for x in got[1].split(',') if x.strip().isidentifier()] if got else []
            for r in run.finditer(part, got.end()) if names else ():
                if re.match(r'[^\n]{0,60}?(?<![\w.])(?:' + '|'.join(map(re.escape, names)) + r')\b', part[r.end():]):
                    return [(45, SERVER)]
    return [(25, ROBLOX)] if _RUN_ROBLOX.search(text) else []
