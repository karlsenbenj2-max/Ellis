# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Riza Karlsen
"""Compiled Java classes: which calls and which texts stand in one and the same class.

A large program has every word somewhere. What counts here is what one class brings together: a command that it starts, sign-ins that it reads and an
address that it talks to. Only the table of constants at the start of a class is read; nothing is loaded or run."""
import base64
import itertools
import re
import struct

REMOTE = 'takes commands over the network (remote shell)'
TAKES = 'reads the sign-ins that other programs keep and talks to an address on the internet'
LOADS = 'fetches code from a bare address on the internet and runs it'
ODD = 'fetches code from a site that is often abused and runs it'
COMMAND = 'starts a command of Windows that is dangerous by itself: '
HIDDEN = 'hides the address that it fetches code from'
STAYS = 'puts a file into the folder of programs that start with Windows'
MOST = 65_535                               # constants of one class (as many as the format allows)
_SIZES = {3: 4, 4: 4, 5: 8, 6: 8, 7: 2, 8: 2, 9: 4, 10: 4, 11: 4, 12: 4, 15: 3, 16: 2, 17: 4, 18: 4, 19: 2, 20: 2}
_LOOK = re.compile(rb'java/lang/Runtime|java/lang/ProcessBuilder|URLClassLoader|defineClass|java/net/Socket|leveldb|Login Data|launcher_|\\Startup')
_PROGRAM = re.compile(r'"?(?:[a-z]:\\[^"]{1,120}\\|%\w{1,20}%\\[^"]{0,120}\\?)?(?:cmd|power' r'shell|pwsh|ms' r'hta|wscript|cscript|rund' r'll32|regs' r'vr32|cert' r'util|bits' r'admin|'
                      r'sch' r'tasks|reg|curl|wmic|net|netsh|attrib|msiexec|conhost|forfiles)(?:\.exe)?"?(?:\s|$)', re.I)
_ADDRESS = re.compile(r'https?://([^\s/"\'<>:@\x01]{1,255})(?::\d{1,5})?(?:/|$)', re.I)
_IP = re.compile(r'(?!127\.|10\.|0\.|192\.168\.|169\.254\.|172\.(?:1[6-9]|2\d|3[01])\.)\d{1,3}(?:\.\d{1,3}){3}')
_BROWSERS = re.compile(r'Login Data|Local Storage.{0,3}leveldb|\\?Network.{1,2}Cookies|key4\.db|logins\.json|Local State', re.I)
_GAMES = re.compile(r'launcher_(?:accounts|profiles|msa_credentials)|(?:essential|feather|lunarclient)\W.{0,30}accounts|TlauncherProfiles|\.minecraft.{1,3}(?:usercache|launcher_)', re.I)
_TALK = re.compile(r'discord(?:canary|ptb)?\\|Discord(?: Canary| PTB)?$|Telegram Desktop.{1,3}tdata', re.I)
_ENCODED = re.compile(r'(?:[A-Za-z0-9+/]{4}){5,}(?:[A-Za-z0-9+/]{2}==|[A-Za-z0-9+/]{3}=)?')


def table(data):
    """(calls as 'class.method', texts) of a class file, or None when it is not one."""
    data = bytes(data)
    if data[:4] != b'\xca\xfe\xba\xbe' or len(data) < 10:
        return None
    n, at, words, classes, pairs, texts, calls = struct.unpack_from('>H', data, 8)[0], 10, {}, {}, {}, [], []
    i = 1
    try:
        while i < min(n, MOST):
            tag = data[at]
            if tag == 1:
                size = struct.unpack_from('>H', data, at + 1)[0]
                words[i] = data[at + 3:at + 3 + size]
                at += 3 + size
            else:
                if tag == 7:
                    classes[i] = struct.unpack_from('>H', data, at + 1)[0]
                elif tag == 8:
                    texts.append(struct.unpack_from('>H', data, at + 1)[0])
                elif tag == 12:
                    pairs[i] = struct.unpack_from('>H', data, at + 1)[0]
                elif tag in (10, 11):
                    calls.append(struct.unpack_from('>HH', data, at + 1))
                at += 1 + _SIZES[tag]
                i += tag in (5, 6)                  # (large numbers take two places)
            i += 1
    except (KeyError, IndexError, struct.error):
        pass                                        # (damaged: what was read so far still counts)

    # (each word once: 65,000 constants may all point to one and the same long word. No name that is looked for has 300 letters.)
    short = {k: words.get(k, b'')[:300].decode('utf-8', 'replace') for k in {*classes.values(), *pairs.values()}}
    known = {k: words.get(k, b'').decode('utf-8', 'replace') for k in set(texts)}
    return {short.get(classes.get(c), '') + '.' + short.get(pairs.get(p), '') for c, p in set(calls)}, [known[k] for k in texts]


def _commands(texts):
    """The commands that this class can start: a text that names a program of Windows, with the texts that follow it in the class."""
    seen = set()
    for i, x in enumerate(texts):
        if len(x) < 20_000 and (key := tuple(map(id, texts[i:i + 8]))) not in seen and _PROGRAM.match(x):
            seen.add(key)
            yield x.replace('\x01', ' ')
            yield ' '.join(y.replace('\x01', ' ') for y in texts[i:i + 8] if len(y) < 20_000)


def _decoded(texts):
    for x in texts[:2000]:
        if 20 <= len(x) <= 4000 and _ENCODED.fullmatch(x):
            try:
                y = base64.b64decode(x).decode('ascii')
            except ValueError:
                continue
            if y.isprintable():
                yield y


def signs(data, ctx=None):
    """[(points, reason)] for one class."""
    import engine as E
    if not _LOOK.search(data) or not (got := table(data)):
        return []
    calls, texts = got
    names, out = {x.rsplit('.', 1)[0] for x in calls}, {}
    starts = 'java/lang/Runtime.exec' in calls or 'java/lang/ProcessBuilder.start' in calls
    opens = {'java/net/URL.openStream', 'java/net/URL.openConnection', 'java/net/HttpURLConnection.getInputStream', 'java/net/URLConnection.getInputStream',
             'java/net/http/HttpClient.send'} & calls
    loads = 'java/net/URLClassLoader.<init>' in calls or 'java/net/URLClassLoader.newInstance' in calls or any(x.endswith('.defineClass') for x in calls) and opens
    if starts:
        if 'java/net/Socket.<init>' in calls and {'java/lang/Process.getInputStream', 'java/lang/Process.getOutputStream'} <= calls \
                and any(re.fullmatch(r'(?:.{0,40}[\\/])?(?:cmd(?:\.exe)?|power' r'shell(?:\.exe)?|(?:ba|z)?sh)', x, re.I) for x in texts):
            out[REMOTE] = 60
        for x in dict.fromkeys(itertools.islice(_commands(texts), 80)):
            r = E.new_result('')
            E.analyze_command(r, x)
            E.finalize(r)
            if r['score'] >= 45:
                worst = max(r['reasons'], key=lambda y: y[0])[1]
                out[COMMAND + worst[:120]] = min(r['score'], 60)
                break
    texts = list(dict.fromkeys(texts))
    hidden = [y for y in _decoded(texts) if _ADDRESS.match(y)] if starts or loads or opens else []
    if starts and opens or loads:
        for x in texts + hidden:
            for m in _ADDRESS.finditer(x[:4000]):
                host = m[1].lower()
                if _IP.fullmatch(host):
                    out[LOADS] = 50
                elif any(host == y or host.endswith('.' + y) for y in E.ABUSED_HOSTS if '.' in y):
                    out[ODD] = 45
                elif x in hidden and not host.endswith(('.example', 'localhost')):
                    out[HIDDEN] = 45
    far = opens or 'java/net/Socket.<init>' in calls or 'java/net/HttpURLConnection.getOutputStream' in calls
    if far and any(_ADDRESS.search(x) for x in texts + hidden):
        kinds = sum(any(rx.search(x) for x in texts if len(x) < 400) for rx in (_BROWSERS, _GAMES, _TALK))
        if kinds >= 2 or len({m[0].lower() for x in texts if len(x) < 400 for m in _BROWSERS.finditer(x)}) >= 2:
            out[TAKES] = 50
    if any(re.search(r'Start Menu.{1,3}Programs.{1,3}Startup', x, re.I) for x in texts) and ({'java/nio/file/Files.copy', 'java/nio/file/Files.write', 'java/io/FileOutputStream.<init>'} & calls):
        out[STAYS] = 30
    return [(pts, why) for why, pts in out.items()] if names else []
