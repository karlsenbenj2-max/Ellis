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
_REMARK = re.compile(r'--(?:\[(=*)\[[\s\S]*?\]\1\]|[^\n]*)')
_NAME = re.compile(r'function\s{0,3}\(([^)\n]{0,120})\)')


def signs(text):
    """[(points, reason)] for one Lua script."""
    text = text[:MOST]
    if not any(x in text for x in ('PerformHttp', 'http.', 'HttpGet', 'request')):
        return []
    text = _REMARK.sub(' ', text)
    for call, run in ((_FIVEM, _RUN_FIVEM), (_GMOD, _RUN_GMOD)):
        for _, m in zip(range(200), call.finditer(text)):
            part = text[m.end():m.end() + 900]
            # what is run must be what came back: one of the names that the function takes
            got = _NAME.search(part)
            names = [x.strip() for x in got[1].split(',') if x.strip().isidentifier()] if got else []
            for r in run.finditer(part, got.end()) if names else ():
                if re.match(r'[^\n]{0,60}?(?<![\w.])(?:' + '|'.join(map(re.escape, names)) + r')\b', part[r.end():]):
                    return [(45, SERVER)]
    return [(25, ROBLOX)] if _RUN_ROBLOX.search(text) else []
