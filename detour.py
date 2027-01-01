# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Riza Karlsen
"""Shortcuts that reach their goal by a detour: a program of Windows, a browser or a harmless interpreter that is told to open something foreign.

The program itself is in order, and nothing in the line looks like a command. What gives it away is where the thing lies that it opens: on another
computer outside the own network, or in a folder that any program can write to."""
import re

STARTS = 'shortcut that has a program of Windows start something out of a folder that any program can write to'
FAR = 'shortcut that has Windows open something from a computer on the internet'
COPIES = 'shortcut that copies a file from a computer on the internet into an open folder'
CARRIED = 'shortcut that starts code with an interpreter it brought along'
TYPED = 'shortcut that hands program code to an interpreter'
ICON = 'points to a network share - opening the folder can leak your Windows login hash'
EXTENSION = 'loads an extension into the browser out of a folder that any program can write to'
ORDERS = 'shortcut that has the ftp program of Windows carry out a list of orders'
_OPEN = re.compile(r'(?:%(?:temp|tmp|appdata|localappdata|public|programdata)%|\\te?mp\\|\\programdata\\|\\appdata\\(?!local\\(?:programs|microsoft)\\)|\\users\\public\\)[^"|&;<>]{1,300}', re.I)
_BARE = re.compile(r'\\te?mp\\|\\users\\public\\', re.I)
_INTERPRETER = re.compile(r'(?:python|pythonw|node|java|javaw|php|php-win|perl|wperl|ruby|rubyw|lua|luajit|deno|bun)(?:\d{1,3}(?:\.\d{1,2})?)?\.exe', re.I)
_BROWSER = re.compile(r'(?:chrome|msedge|brave|opera|vivaldi|chromium|launcher)\.exe', re.I)
_FAR_FILE = re.compile(r'(?:https?|file):/{2,5}[^\s"]{3,1000}|\\\\[^\s\\"]{3,255}\\[^"\s]{1,500}', re.I)


def _far(text):
    import engine as E
    return any(E.far_address(x) for x in _FAR_FILE.findall(text)[:5000])


def signs(target, args, icon=''):
    """[(points, reason)]"""
    import engine as E
    target, args = target or '', re.sub(r'\s{9,}', ' ', args or '')[:70_000]        # (what starts far behind blanks is run as well)
    name, out = re.split(r'[\\/]', target.strip('" '))[-1].lower(), []
    if name == 'pcal' 'ua.exe' and re.search(r'(?:^|\s)-a\s', args, re.I):
        out.append((45, FAR) if _far(args) else (45, STARTS) if _OPEN.search(args) else None)
    elif name == 'explorer.exe':
        crumb = re.search(r'search(?:-ms)?:[^"]{0,2000}?location:([^&"]{3,500})', args, re.I)
        if crumb and E.far_address(crumb[1].replace('%5C', '\\').replace('%5c', '\\')) or re.search(r'^\s*(?:/\w+,?\s*)?"?\\\\', args) and _far(args):
            out.append((45, FAR))
    elif name in ('control.exe', 'hh.exe', 'odbc' 'conf.exe', 'msinfo32.exe', 'presentationhost.exe', 'mmc.exe', 'wmplayer.exe', 'winhlp32.exe'):
        out.append((45, FAR) if _far(args) else (45, STARTS) if name in ('control.exe', 'odbc' 'conf.exe') and re.search(r'\.(?:cpl|dll|rsp)\b', args, re.I) and _OPEN.search(args) else None)
    elif name in ('scp.exe', 'sftp.exe'):
        m = re.search(r'(?:^|\s)"?(?:[\w.-]{1,64}@)?((?:[\w-]{1,63}\.){1,6}[\w-]{2,24}):\S', args)
        if m and E.far_address('https://' + m[1] + '/') and _OPEN.search(args):
            out.append((45, COPIES))
    elif name == 'ftp.exe' and re.search(r'(?:^|\s)-s:', args, re.I):
        out.append((25, ORDERS))
    elif re.fullmatch(r'autoit3(?:_x64)?\.exe|autohotkey\w{0,6}\.exe', name):
        if _OPEN.search(target) and _OPEN.search(args):
            out.append((45, CARRIED))
    elif _INTERPRETER.fullmatch(name):
        if re.search(r'(?:^|\s)(?:-e|-p|--eval|-r|-c)\s{1,9}["\']', args) and re.search(r'child_' r'process|sub' r'process|os\.(?:system|popen)|\bsystem\(|\bexec\(|urlopen|https?://', args):
            out.append((45, TYPED))
        elif _BARE.search(target) and args.strip():
            out.append((45, CARRIED))
    elif _BROWSER.fullmatch(name):
        m = re.search(r'--load-ext' r'ension=("[^"]{1,1000}"|\S{1,1000})', args, re.I)
        if m and _OPEN.search(m[1].strip('"') + '\\'):
            out.append((45, EXTENSION))
    if icon.startswith('\\\\') and E.far_address(icon):
        out.append((25, ICON))
    return [x for x in out if x]
