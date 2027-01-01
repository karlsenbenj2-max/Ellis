# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Riza Karlsen
"""Rarer file types of Windows that open or start something: libraries and search connectors, contacts, app installers, Office add-ins and tasks.

They are XML, and every one of them names addresses of Microsoft that only say which kind of file it is. Those are left out first; what counts is the
place that the file really leads to."""
import html
import re

SHARE = 'opens a folder on a computer on the internet as if it were one of your own'
PAGE = 'opens a place on the internet as if it were a folder of yours'
BARE_APP = 'installs an app from a bare address on the internet'
ADDIN = 'installs an Office add-in from a bare address on the internet'
CONTACT = 'contact whose web address starts a program on this PC'
TASK = 'task that starts a program out of an open folder by itself'
FOLDERS = {'search-ms', 'library-ms', 'searchconnector-ms'}
_KIND = re.compile(r'\bxmlns(?::[\w.-]{1,40})?\s{0,3}=\s{0,3}(?:"[^"]{0,300}"|\'[^\']{0,300}\')|http://(?:schemas\.microsoft\.com|www\.w3\.org)/[^\s"\'<>]{0,300}', re.I)
_PLACE = re.compile(r'(?:https?:|file:|webdav:)?[\\/]{2,5}[^\s"\'<>|]{3,1000}', re.I)
_BARE = re.compile(r'https?://(?!127\.|10\.|192\.168\.|169\.254\.|172\.(?:1[6-9]|2\d|3[01])\.)(?:\d{1,3}\.){3}\d{1,3}(?::\d{1,5})?(?:/|$)', re.I)
_VALUE = re.compile(r'<(?:\w{1,20}:)?value\b[^>]{0,200}>([^<]{1,2000})<', re.I)
_COMMAND = re.compile(r'<(?:\w{1,20}:)?command\b[^>]{0,200}>([^<]{1,2000})<', re.I)
_TRIGGER = re.compile(r'<(?:logon|boot|time|calendar|registration|idle|event|sessionstatechange)trigger\b', re.I)
_RUNS = re.compile(r'\.(?:cpl|exe|scr|com|bat|cmd|lnk|hta|js|jse|vbs|vbe|wsf|ps1|msi|pif)\s*$', re.I)


def signs(ext, text):
    """[(points, reason)]"""
    import detour
    import engine as E
    text, out = text[:2_000_000], []
    if ext in FOLDERS:
        places = [html.unescape(x) for x in _PLACE.findall(_KIND.sub(' ', text))[:200]]
        far = [x for x in places if E.far_address(x)]
        if any(not x.lower().startswith('http') or re.search(r'@ssl|davwwwroot', x, re.I) for x in far):
            out.append((45, SHARE))
        elif far:
            out.append((30, PAGE))
    elif ext == 'appinstaller':
        if any(_BARE.match(x) for x in _PLACE.findall(text)[:200]):
            out.append((30, BARE_APP))
    elif ext == 'vsto':
        if any(_BARE.match(x) for x in _PLACE.findall(text)[:200]):
            out.append((45, ADDIN))
    elif ext == 'contact':
        if any(_RUNS.search(x) and not re.match(r'\s*(?:https?|mailto):', x, re.I) for x in _VALUE.findall(text)[:200]):
            out.append((45, CONTACT))
    elif ext in ('xml', 'job') and '/windows/2004/02/mit/task' in text and _TRIGGER.search(text):
        if any(detour._BARE.search(html.unescape(x)) for x in _COMMAND.findall(text)[:50]):
            out.append((30, TASK))
    return out
