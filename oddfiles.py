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
QUERY = 'makes Excel fetch its contents from a bare address on the internet'
LAUNCH = 'starts a program from a bare address on the internet'
THEME = 'theme that loads a file from a computer on the internet: that hands over your sign-in, and a file of this kind can run code'
SETUP = 'setup file that has Windows fetch a script from the internet and run it'
BUILD = 'build file that runs a harmful command: '
FOLDERS = {'search-ms', 'library-ms', 'searchconnector-ms'}
EXTS = FOLDERS | {'appinstaller', 'vsto', 'iqy', 'jnlp', 'application', 'theme', 'themepack', 'inf', 'gradle', 'groovy', 'contact'}      # (and some .xml and .job)
MOST, MOST_INF = 4 * 2 ** 20, 32 * 2 ** 20                    # (those of drivers for graphics cards are large)
_KIND = re.compile(r'\bxmlns(?::[\w.-]{1,40})?\s{0,3}=\s{0,3}(?:"[^"]{0,300}"|\'[^\']{0,300}\')|http://(?:schemas\.microsoft\.com|www\.w3\.org)/[^\s"\'<>]{0,300}', re.I)
_PLACE = re.compile(r'(?:https?:|file:|webdav:)?[\\/]{2,5}[^\s"\'<>|]{3,1000}', re.I)
_BARE = re.compile(r'https?://(?!127\.|10\.|192\.168\.|169\.254\.|172\.(?:1[6-9]|2\d|3[01])\.)(?:\d{1,3}\.){3}\d{1,3}(?::\d{1,5})?(?:/|$)', re.I)
_VALUE = re.compile(r'<(?:\w{1,20}:)?value\b[^>]{0,200}>([^<]{1,2000})<', re.I)
_COMMAND = re.compile(r'<(?:\w{1,20}:)?command\b[^>]{0,200}>([^<]{1,2000})<', re.I)
_TRIGGER = re.compile(r'<(?:logon|boot|time|calendar|registration|idle|event|sessionstatechange)trigger\b', re.I)
_THEME = re.compile(r'(?m)^[ \t]*(?:scrnsave\.exe|path|wallpaper|brandimage|[\w.]{1,40})[ \t]*=[ \t]*(\\\\[^\r\n]{3,500}|file:[^\r\n]{3,500})')
_SCRIPT_DLL = re.compile('scr' r'obj\.dll[ \t]{0,9},[ \t]{0,9}n?i?[ \t]{0,9},[ \t]{0,9}["\']?https?:', re.I)
# (a quote behind a backslash begins no text: a row of those would be read again from every one of them)
_EXECUTE = re.compile(r'''(?:\[((?:[^\[\]"']|"(?:[^"\\\n]|\\.){0,4000}"|'(?:[^'\\\n]|\\.){0,4000}'){1,200})\]|(?<!\\)("(?:[^"\\\n]|\\.){1,4000}"|'(?:[^'\\\n]|\\.){1,4000}'))\s{0,9}\.\s{0,9}execute\s{0,9}\('''
                      r'''|\bcommandline\b[ \t(=\[]{1,9}([^\n]{1,8000})''', re.I)
_QUOTED = re.compile(r'(?<!\\)"((?:[^"\\\n]|\\.){0,4000})"|(?<!\\)\'((?:[^\'\\\n]|\\.){0,4000})\'')
_RUNS = re.compile(r'\.(?:cpl|exe|scr|com|bat|cmd|lnk|hta|js|jse|vbs|vbe|wsf|ps1|msi|pif)\s*$', re.I)


def _each(rx, text):
    """What the rule finds, each thing once: a heap of harmless places in front must not hide the one that counts."""
    return list(dict.fromkeys(rx.findall(text)))


def signs(ext, text):
    """[(points, reason)]"""
    import detour
    import engine as E
    text, out = text[:MOST_INF if ext == 'inf' else MOST], []
    if ext in FOLDERS:
        places = [html.unescape(x) for x in _each(_PLACE, _KIND.sub(' ', text))]
        far = [x for x in places if E.far_address(x)]
        if any(not x.lower().startswith('http') or re.search(r'@ssl|davwwwroot', x, re.I) for x in far):
            out.append((45, SHARE))
        elif far:
            out.append((30, PAGE))
    elif ext == 'appinstaller':
        if any(_BARE.match(x) for x in _each(_PLACE, text)):
            out.append((30, BARE_APP))
    elif ext == 'vsto':
        if any(_BARE.match(x) for x in _each(_PLACE, text)):
            out.append((45, ADDIN))
    elif ext in ('iqy', 'jnlp', 'application'):
        if any(_BARE.match(x) for x in _each(_PLACE, _KIND.sub(' ', text))):
            out.append((45, QUERY if ext == 'iqy' else LAUNCH))
    elif ext in ('theme', 'themepack'):
        if any(E.far_address(x.strip()) for x in _each(_THEME, text)):
            out.append((45, THEME))
    elif ext == 'inf':
        if _SCRIPT_DLL.search(text):
            out.append((50, SETUP))
    elif ext in ('gradle', 'groovy'):
        for m in list(_EXECUTE.finditer(text))[:200]:
            said = ' '.join(re.sub(r'\\(.)', r'\1', a or b) for a, b in _QUOTED.findall(m[1] or m[2] or m[3] or ''))
            r = E.new_result('')
            E.analyze_command(r, said)
            E.finalize(r)
            if r['score'] >= 45:
                out.append((min(r['score'], 60), BUILD + max(r['reasons'], key=lambda x: x[0])[1][:120]))
                break
    elif ext == 'contact':
        if any(_RUNS.search(x) and not re.match(r'\s*(?:https?|mailto):', x, re.I) for x in _each(_VALUE, text)):
            out.append((45, CONTACT))
    elif ext in ('xml', 'job') and '/windows/2004/02/mit/task' in text and _TRIGGER.search(text):
        if any(detour._BARE.search(html.unescape(x)) for x in _each(_COMMAND, text)):
            out.append((30, TASK))
    return out
