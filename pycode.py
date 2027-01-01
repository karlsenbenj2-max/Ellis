# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Riza Karlsen
"""Compiled Python (from a packed program or a .pyc file): which names and which texts stand in one and the same module or function.

pypack.py reads the tables out of the compiled form; nothing is loaded or run. A program of some size has every word somewhere, so what counts is what
one module brings together, and for a shell or for fetched code even one and the same function."""
import itertools
import re

import javacode as J

TAKES = 'collects the sign-ins that browsers and other programs keep and sends them over the internet'
WATCHES = 'records keys, the screen or the camera and sends it to somebody\'s chat or to a bare address'
REMOTE = 'takes commands over the network (remote shell)'
SWAPS = 'puts another wallet address in the place of the one you copied'
MACHINE = 'puts machine code into memory and starts it'
_SEND = {'post', 'put', 'urlopen', 'sendto', 'sendall', 'send', 'send_document', 'send_message', 'sendDocument', 'storbinary', 'request', 'sendmail', 'send_file', 'send_photo'}
_START = {'system', 'popen', 'Popen', 'call', 'run', 'check_output', 'getoutput', 'getstatusoutput', 'ShellExecuteW', 'ShellExecute', 'WinExec', 'startfile', 'create_subprocess_shell'}
_ANSWER = {'check_output', 'getoutput', 'Popen', 'popen', 'run', 'create_subprocess_shell'}
_FETCH = {'urlopen', 'get', 'urlretrieve', 'request'}
_RECORD = {'on_press', 'on_release', 'ImageGrab', 'grab', 'screenshot', 'VideoCapture', 'GetAsyncKeyState', 'SetWindowsHookExA', 'SetWindowsHookExW', 'hook', 'mss'}
_CHAT = re.compile(r'https?://(?:api\.tele' r'gram\.org/bot|(?:\w{1,10}\.)?disc' r'ord(?:app)?\.com/api/(?:v\d{1,2}/)?web' r'hooks/)', re.I)
_WALLET = re.compile(r'(?:0x[0-9a-fA-F]{40}|bc1[0-9a-z]{25,60}|[13][1-9A-HJ-NP-Za-km-z]{25,34}|T[1-9A-HJ-NP-Za-km-z]{33})\Z')
_WALLET_RULE = re.compile(r'\{(?:40|25,\s?3[3-9]|2[5-9],\s?[3-6]\d|33)\}')
_STORES = re.compile(r'Login Data|Web Data|Local State|Network.{1,2}Cookies|key4\.db|logins\.json|cookies\.sqlite|Local Storage.{0,3}leveldb|tdata\b|ssfn|wallet\.dat|Exodus|Electrum|Atomic|MetaMask|nkbihfbeogaeaoehlefnkodbefgpgknn', re.I)


def signs(parts):
    """[(points, reason)] for one module: [(code, its texts)] as pypack.Code.parts() gives them."""
    import engine as E
    names, texts, out, blobs = set(), [], {}, 0
    for c, found in parts:
        names.update(c.names)
        names.update(c.local)
        for x in found:
            if isinstance(x, str):
                if len(x) < 20_000:
                    texts.append(x)
            else:
                blobs = max(blobs, len(x))
    far = [m[1].lower() for x in texts for m in J._ADDRESS.finditer(x[:4000])]
    bare = any(J._IP.fullmatch(x) for x in far) or any(J._IP.fullmatch(x) for x in texts)
    chat = any(_CHAT.search(x) for x in texts)
    sends = bool(names & _SEND) and (chat or bare or any(x and not x.startswith(('localhost', '127.')) for x in far))
    if sends:
        kinds = {m[0].lower() for x in texts if len(x) < 400 for m in _STORES.finditer(x)}
        if len(kinds) >= 2 and (names & {'CryptUnprotectData', 'CryptUnprotectMemory'} or chat or bare and len(kinds) >= 3):
            out[TAKES] = 60
        if (chat or bare) and names & _RECORD and (names & {'on_press', 'on_release', 'GetAsyncKeyState', 'hook'} or chat):
            out[WATCHES] = 45
    if names & {'paste', 'GetClipboardData', 'clipboard_get'} and names & {'copy', 'SetClipboardData', 'SetClipboardText', 'clipboard_append'} \
            and any(_WALLET.match(x) for x in texts) and any(_WALLET_RULE.search(x) for x in texts):
        out[SWAPS] = 50
    if blobs >= 200 and names & {'VirtualAlloc', 'VirtualAllocEx', 'VirtualProtect'} and names & {'CreateThread', 'CreateRemoteThread', 'NtCreateThreadEx', 'EnumWindows', 'QueueUserAPC'} \
            and names & {'RtlMoveMemory', 'WriteProcessMemory', 'memmove', 'from_buffer'}:
        out[MACHINE] = 50
    if names & _START:
        for x in dict.fromkeys(itertools.islice(J._commands([x for x in texts if len(x) < 8000]), 60)):
            r = E.new_result('')
            E.analyze_command(r, x)
            E.finalize(r)
            if r['score'] >= 45:
                out[J.COMMAND + max(r['reasons'], key=lambda y: y[0])[1][:120]] = min(r['score'], 60)
                break
    for c, found in parts:
        own = set(c.names)
        if {'connect', 'recv'} <= own and own & _ANSWER and own & {'send', 'sendall'} and ('shell' in found or 'cmd.exe' in found or '/bin/sh' in found):
            out[REMOTE] = 50
        if own & _FETCH and own & {'exec', 'eval'}:
            for x in (x for x in found if isinstance(x, str)):
                for m in J._ADDRESS.finditer(x[:4000]):
                    if J._IP.fullmatch(m[1]):
                        out[J.LOADS] = 50
                    elif m[1].lower() in ('pastebin.com', 'rentry.co', 'paste.ee', 'hastebin.com') or any(m[1].lower() == y for y in E.ABUSED_HOSTS if '.' in y):
                        out[J.ODD] = 45
    return [(pts, why) for why, pts in out.items()]
