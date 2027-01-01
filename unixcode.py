# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Riza Karlsen
"""What a shell script for Linux, macOS or Git Bash would do, worked out from its text alone. Nothing is run and nothing is fetched.

The script is walked through as a shell would: variables get their values, pipes hand on what echo, base64, rev and the like make of a text,
and files exist in a dictionary. What comes from the internet is only a mark with the address in it. So it does not matter how a command is
put together: what counts is what ends up being started, and what is only told to the reader or stands in a comment does not count.
engine.py calls signs() for every shell script (tests/test_unix_scripts.py)."""
import base64
import binascii
import bz2
import codecs
import collections
import lzma
import posixpath
import re
import time
import zlib


def _p(t):
    return t.replace('~~', '')


MOST = 300_000                  # letters of a script that are walked through; of a longer one the lines that matter
WORK, SECONDS, DEPTH = 4_000_000, 3, 10
VALUE = 200_000                 # letters of one value

FETCHED, END, SECRET = '\ue000', '\ue001', '\ue002'
_MARK = re.compile(FETCHED + '([^' + END + ']*)' + END)

SHELLS = {'sh', 'bash', 'dash', 'ash', 'zsh', 'ksh', 'mksh', 'csh', 'tcsh', 'fish'}
_OTHERS = re.compile(r'(?:python|perl|ruby|php|node|lua|osascript)[\d.]*\Z')
_BEFORE = {'sudo', 'nohup', 'exec', 'command', 'builtin', 'setsid', 'env', 'time', 'nice', 'ionice', 'doas', 'busybox', 'stdbuf', 'timeout', 'xargs', 'chroot', 'unbuffer', 'su'}
_WORDS = {'if', 'then', 'elif', 'else', 'do', 'while', 'until', '!', '{', 'time', 'coproc'}
_ENDS = {'done', 'fi', 'esac', '}', '(group)'}
_NO_SECRET = {'chmod', 'mkdir', 'ssh-keygen', 'ssh-copy-id', 'rm', '[', '[[', 'test', 'ls', 'ssh', 'ssh-add', 'chown', 'touch', 'echo', 'printf', 'stat', 'find', 'mount', 'docker', 'git'}

_PLAIN = re.compile(r'''[^\s'"`$\\;&|()<>#]+''')
_IN_QUOTES = re.compile(r'[^"\\$`]+')
_OP = re.compile(r'&>>?|\|\||&&|;;&?|;&|\|&|[;&|]')
_TO = re.compile(r'<<<|<<-?|<>|<&|>>|>&|>\||[<>]')
_HERE = re.compile(r'''[ \t]{0,20}(\\?|['"])([\w.-]{1,60})['"]?''')
_NAME = re.compile(r'\$(\w+|[@*#?$!-])')
_BRACED = re.compile(r'\$\{([!#]?)(\w+|[@*])((?:[^{}\n]|\$\{\w{1,40}\}){0,300})\}')
_ANSI = re.compile(r"\$'((?:[^'\\]|\\.)*+)'", re.S)
_ESCAPE = re.compile(r'\\(?:x([0-9a-fA-F]{1,2})|0?([0-7]{1,3})|u([0-9a-fA-F]{1,4})|(.))', re.S)
_SET = re.compile(r'([A-Za-z_]\w{0,80})(?:\[[^\]]{0,60}\])?(\+?)=(.*)\Z', re.S)
_FUNCTION = re.compile(r'^[ \t]*+(?:function[ \t]+)?([\w-]{1,60}+)[ \t]*+(?:\([ \t]*\))?[ \t]*+\{[ \t]*+\n', re.M)
_URL = re.compile(r'(?:(?:https?|ftp)://)?((?:[\w-]+\.)+[\w-]+|\d{8,10}|0x[0-9a-f]{8}|localhost|\[[0-9a-f:]+\])(?::\d+)?(?:[/?]|\Z)', re.I)
# (numbers only: 10.example.com is a name like any other, and not every address in brackets is at home)
_OWN_NET = re.compile(r'(?:(?:127|10)\.|192\.168\.|172\.(?:1[6-9]|2\d|3[01])\.|169\.254\.|0\.0\.0\.0)[\d.]*\Z|localhost\Z|\[(?:::1?\]|f[cd][0-9a-f]{2}:|fe[89ab][0-9a-f]:)|.*\.(?:local|lan|internal|test|localhost)\Z', re.I)
_HIDEOUT, _OPEN_ROOM, _DOTTED = re.compile(r'/dev/shm/|/dev/\.'), re.compile(r'(?:/tmp|/var/run|/run)(?=/)'), re.compile(r'/\.[^/.]')
_PROCESSORS = re.compile(r'(?<![a-z0-9])(mips(?:el|64)?|mpsl|arm(?:v?[4-8]\w{0,2})?|x86(?:_64)?|i[3-6]86|sh4|ppc|m68k|spc|sparc|arc|powerpc)(?![a-z0-9])', re.I)
_STAYS = re.compile(_p(r'/etc/cr~~on|/var/spool/cr~~on|\.(?:bashrc|profile|bash_profile|bash_login|zshrc|zprofile|zshenv)\Z|/etc/(?:profile|rc\.local|bash\.bashrc|rc\d?\.d/|init\.d/|init/|update-motd)|/systemd/|/Launch(?:Agents|Daemons)/|/autostart/'))
_SCHEDULE = re.compile(r'^[ \t]*(?:@\w{1,12}|(?:[\d*/,-]{1,20}[ \t]+){4}[\d*/,\w-]{1,20})[ \t]+(?:root[ \t]+)?', re.M)
_SECRETS = re.compile(_p(r'\.s~~sh(?:/(?:id_\w+|\*.*|config)?)?\Z|\.a~~ws(?:/(?:cred~~entials|\*)?)?\Z|\.gnu~~pg(?:/.*)?\Z|\.kube(?:/config)?\Z|login\.key~~chain|/etc/sha~~dow\Z|\.(?:electrum|ethereum|bitcoin)\b|wal~~let\.dat'
                         r'|/Login Da~~ta|/Cookies\Z|logins\.json|key4\.db|\.docker/config\.json|\.netrc\Z|\.git-cred~~entials|\.bash_history|\.config/gcloud|/(?:Exodus|Electrum|atomic)\b'), re.I)
_DISK = re.compile(r'of=/dev/(?:sd[a-z]|hd[a-z]|vd[a-z]|nvme\dn\d|r?disk\d|mmcblk\d)\Z')
_TALKS = re.compile(_p(r'soc~~ket|TCPSoc~~ket|fsock~~open|IO::Soc~~ket|net\.conn~~ect'), re.I)
_AS_SHELL = re.compile(_p(r'du~~p2|pty\.sp~~awn|/bin/(?:ba|z|da)?s~~h|(?:subpro~~cess|child_pro~~cess|popen|ex~~ec|sys~~tem)\b.{0,200}\b(?:ba|z)?s~~h\b|open3?\(\s?STD(?:IN|OUT)'), re.S)
_FORK = re.compile(_p(r':\(\)\s?\{\s?:\s?\|\s?:\s?&\s?\}\s?;\s?~~:'))
_RUNS = re.compile(_p(r'\b(?:ex~~ec|ev~~al|sys~~tem|popen|call|run|spawn)\s{0,3}[(\s]'))
_GETS = re.compile(r'(?:urlopen|urlretrieve|requests\.get|http\.get|LWP|file_get_contents|open-uri|URI\.open|fetch)[^\n]{0,200}?((?:https?|ftp)://[^\s"\'\\)]{4,300})', re.I)
_LONG_64 = re.compile(r'["\']([A-Za-z0-9+/]{24,}={0,2})["\']')
_ALL_OF = re.compile(r'"\$\{\w+\[@\]\}"')
_RANSOM = re.compile(r'\b(?:bitcoin|btc|monero|ransom)\b', re.I)
_LOCKS = re.compile(r'\bopenssl\s+(?:enc|aes)[^\n]{0,200}(?:-e\b|-in\b|-pass|-k\b)|\bgpg\b[^\n]{0,100}(?:-c\b|--symmetric|--encrypt)')
_RIVALS = re.compile(_p(r'xm~~rig|kin~~sing|kdev~~tmpfsi|min~~erd|cryptoni~~ght|xmr-stak'), re.I)
_GUARDS = re.compile(r'falcon|clamav|clamd|auditd|apparmor|sentinel|aliyun|ossec|wazuh|rsyslog|firewalld|\bufw\b', re.I)
_GOOD_PRELOAD = re.compile(r'jemalloc|tcmalloc|mimalloc|arm(?:mem|v)|faketime|snoopy')
_MATTERS = re.compile(_p(r'/dev/(?:tcp|udp|shm)|\b(?:cu~~rl|wg~~et|nc|ncat|netcat|soc~~at|telnet|xx~~d|rev|osa~~script|cron~~tab|mkf~~ifo|dd|ev~~al|base~~64|gunzip|rm|ch~~mod|tar|source|ba~~sh|sh|zsh)\b|ld\.so|--no-pre'
                         r'|^\s{0,20}(?:export\s)?\w{1,40}=[^\n]{0,400}$|^\s{0,20}\.?/|\$\w{1,30}\$\w'), re.M)

# (a word, and what must stand somewhere behind it on the same line)
_SURE = [(re.compile(_p(a)), re.compile(b)) for a, b in ((r'/dev/(?:tcp|udp)/', ''), (r'\b(?:cu~~rl|wg~~et)\b', r'\|\s{0,5}(?:sudo\s)?(?:ba|z)?sh\b|http'), (r'base~~64', r'\|'), (r'\bnc\b', r'-\w{0,20}e'))]

GO_TO = 'fetches code from a bare address on the internet and runs it at once'
RUNS_ODD = 'fetches code from a site that is often abused and runs it at once'
RUNS_OPEN = 'fetches code without encryption and runs it at once'
HIDES_FILE = 'starts a file from the internet out of a hiding place'
REMOTE = 'takes commands over the network (remote shell)'
AGAIN = 'sets up something that fetches code and runs it again and again'
SENDS = 'sends keys, passwords or wallets over the internet'


class _Enough(Exception):
    pass


class _Command:
    __slots__ = ('words', 'to', 'wait', 'here')

    def __init__(self, words=()):
        self.words, self.to, self.wait, self.here = list(words), [], None, None


def _hideout(path):
    """Is this a folder where nobody looks? (/var/tmp is found by its end.)"""
    return bool(_HIDEOUT.search(path) or (m := _OPEN_ROOM.search(path)) and _DOTTED.search(path, m.end()))


def _unescaped(s):
    def one(m):
        if m[1] or m[3]:
            return chr(int(m[1] or m[3], 16))
        return chr(int(m[2], 8) & 255) if m[2] else {'n': '\n', 't': '\t', 'r': '\r', 'a': '', 'b': '', 'e': '', 'E': ''}.get(m[4], m[4] if m[4] in '\\\'"' else '\\' + m[4])
    return _ESCAPE.sub(one, s)


def _text(b):
    try:
        return b.decode('utf-8')
    except UnicodeDecodeError:
        return b.decode('latin1')


def _from_64(s):
    s = re.sub(r'[^A-Za-z0-9+/]', '', s)
    try:
        return _text(base64.b64decode(s[:len(s) // 4 * 4 + (len(s) % 4 if len(s) % 4 > 1 else 0)] + '=' * (-len(s) % 4 if len(s) % 4 > 1 else 0)))
    except (ValueError, binascii.Error):
        return None


def _unpacked(s):
    b = s.encode('latin1', 'replace')
    for f in (lambda: zlib.decompressobj(47).decompress(b, VALUE), lambda: bz2.BZ2Decompressor().decompress(b, VALUE), lambda: lzma.LZMADecompressor(memlimit=1 << 27).decompress(b, VALUE)):
        try:
            return _text(f())
        except (zlib.error, OSError, ValueError, EOFError, lzma.LZMAError):
            pass
    return None


def _letters(s):
    """What tr understands by a set of letters."""
    s = _unescaped(s)
    for name, x in (('[:lower:]', 'a-z'), ('[:upper:]', 'A-Z'), ('[:digit:]', '0-9')):
        s = s.replace(name, x)
    return re.sub(r'(.)-(.)', lambda m: ''.join(map(chr, range(ord(m[1]), min(ord(m[2]), ord(m[1]) + 300) + 1))), s, flags=re.S)


def _host(url):
    m = _URL.match(url)
    return m[1].lower() if m else ''


def _bare(host):
    """A number on the internet instead of a name."""
    return re.fullmatch(r'[\d.]{7,}|0x[0-9a-f]+|\[.*', host) is not None and not _OWN_NET.match(host)


class _Shell:
    def __init__(self, abused=()):
        self.env, self.files, self.functions, self.found, self.weak, self.texts = {'IFS': ' ', 'HOME': '~'}, {}, {}, {}, {}, []
        self.made, self.kinds, self.abused = set(), set(), abused          # made: texts that came out of a decoding
        self.cwd, self.last, self.depth, self.hiding, self.hid, self.stays = '', None, 0, 0, False, False
        self.line_open = self.pipe_file = False                            # a connection of its own (exec 5<>/dev/tcp/...), a named pipe
        self.calls = {}
        self.work, self.until = WORK, time.monotonic() + SECONDS

    def use(self, n):
        self.work -= n + 20
        if self.work < 0 or time.monotonic() > self.until:
            raise _Enough

    def add(self, pts, why):
        self.found[why] = max(pts, self.found.get(why, 0))
        self.hid |= bool(self.hiding) and pts >= 20

    # ---- the text

    def close(self, text, i):
        """The place of the bracket that closes the one before i."""
        stack, look, start = ['('], re.compile(r'\\.|[\'"()]', re.S), i
        while m := look.search(text, i):
            c, i = m[0], m.end()
            if c == "'" and stack[-1] != '"':
                i = text.find("'", i) + 1 or len(text)
            elif c == '"':
                stack.pop() if stack[-1] == '"' else stack.append('"')
            elif c == '(' and (stack[-1] != '"' or text[i - 2:i - 1] == '$'):
                stack.append('(')
            elif c == ')' and stack[-1] == '(':
                stack.pop()
                if not stack:
                    self.use(i - start)
                    return i - 1
        self.use(len(text) - start)
        return len(text)

    def inside(self, code):
        """What a command in $(...) says."""
        if self.depth >= DEPTH:
            return ''
        kept, self.last = self.last, None
        self.run(code)
        out, self.last = self.last, kept
        return (out or '').rstrip('\n')

    def dollar(self, text, i, before=''):
        """(the place after it, the value) of what starts with a dollar sign at i."""
        c = text[i + 1:i + 2]
        if c == '(':
            if text.startswith('((', i + 1):
                j = text.find('))', i)
                return (j + 2 if j >= 0 else len(text)), '0'
            j = self.close(text, i + 2)
            return j + 1, self.inside(text[i + 2:j])
        if c == "'" and (m := _ANSI.match(text, i)):
            s = _unescaped(m[1])
            if s != m[1]:
                self.made.add(s.strip())
            return m.end(), s
        m = _BRACED.match(text, i) if c == '{' else _NAME.match(text, i)
        if not m:
            return i + 1, '$'
        name, rest = (m[2], m[3]) if c == '{' else (m[1], '')
        value = self.env.get(name, '')
        if c == '{' and m[1] == '!':
            value = self.env.get(value, '')
        if rest[:2] in (':-', ':=') or rest[:1] in '-=' and rest:
            value = value or self.said(rest.lstrip(':')[1:])
        elif value and (x := re.fullmatch(r':\s?(\d{1,6})(?::(\d{1,6}))?', rest)):
            value = value[int(x[1]):int(x[1]) + int(x[2]) if x[2] else None]
        elif value and (x := re.fullmatch(r'(//?)((?:[^/\\]|\\.)+)/?(.*)', rest)) and not re.search(r'[*?\[]', x[2]):
            value = value.replace(re.sub(r'\\(.)', r'\1', x[2]), x[3], -1 if x[1] == '//' else 1)
        self.use(len(value))
        if not value and not (before[-1:].isalpha() and text[m.end():m.end() + 1].isalpha()):
            value = m[0]                                                    # (unknown: "rm -rf $DIR/*" must not become "rm -rf /*")
        return m.end(), value[:VALUE]

    def ticks(self, text, i):
        m = re.compile(r'((?:[^`\\]|\\.)*+)`?', re.S).match(text, i + 1)
        self.use(m.end() - i)
        return m.end(), self.inside(re.sub(r'\\([`$\\])', r'\1', m[1]))

    def quoted(self, text, i):
        """(the place after it, the value) of a text in double quotes, from the first letter inside."""
        out, n = [], len(text)
        while i < n:
            if m := _IN_QUOTES.match(text, i):
                out.append(m[0])
                i = m.end()
                continue
            c = text[i]
            if c == '"':
                return i + 1, ''.join(out)
            if c == '\\':
                x = text[i + 1:i + 2]
                out.append('' if x == '\n' else x if x in '"\\$`' else '\\' + x)
                i += 2
                continue
            i, x = self.dollar(text, i, out[-1] if out else '') if c == '$' else self.ticks(text, i)
            out.append(x)
        return n, ''.join(out)

    def said(self, text):
        """A text as a shell reads it between double quotes."""
        return self.quoted(text.replace('"', '\\"'), 0)[1]

    def tokens(self, text):
        """('word', value), ('to', > or < or the like), ('here', [text]), ('op', sign). One after the other, for a value may have changed."""
        i, n, buf, waiting = 0, len(text), None, []
        while i < n:
            if m := _PLAIN.match(text, i):
                buf = (buf or '') + m[0]
                i = m.end()
                continue
            c = text[i]
            if c in "'\"$`\\" or c == '#' and buf is not None:
                split = False
                if c == '"' and (m := _ALL_OF.match(text, i)):              # ("${list[@]}" falls into words, too)
                    text = text[:i] + text[i + 1:m.end() - 1] + '  ' + text[m.end():] if n < 2000 else text
                    c = text[i]
                if c == "'":
                    j = text.find("'", i + 1)
                    j = n if j < 0 else j
                    x, i = text[i + 1:j], j + 1
                elif c == '"':
                    i, x = self.quoted(text, i + 1)
                elif c == '\\':
                    x = text[i + 1:i + 2].replace('\n', '')
                    i += 2
                    if not x and buf is None:
                        continue
                elif c == '#':
                    x, i = '#', i + 1
                else:
                    split = text[i + 1:i + 2] != "'"
                    i, x = self.dollar(text, i, buf or '') if c == '$' else self.ticks(text, i)
                self.use(len(x))
                if split and FETCHED not in x and re.search(r'\s', x) and not (buf and _SET.match(buf)):
                    parts = x.split()                                       # (a value without quotes falls into words)
                    if x[0].isspace() and buf is not None:
                        yield 'word', buf
                        buf = None
                    for y in parts[:-1]:
                        yield 'word', (buf or '') + y
                        buf = None
                    buf = (buf or '') + parts[-1] if parts else buf
                    if parts and x[-1].isspace():
                        yield 'word', buf
                        buf = None
                else:
                    buf = (buf or '') + x
                continue
            if c in '<>' and text[i + 1:i + 2] == '(':                      # <(command): a file with what it says
                j = self.close(text, i + 2)
                name = f'/dev/fd/{len(self.files) + 60}'
                self.files[name] = self.inside(text[i + 2:j])
                buf, i = (buf or '') + name, j + 1
                continue
            if c == '(' and buf and _SET.fullmatch(buf) and buf.endswith('='):      # a=(one two)
                j = self.close(text, i + 1)
                buf, i = buf + ' '.join(x for k, x in self.tokens(text[i + 1:j]) if k == 'word'), j + 1
                continue
            if c in '<>' and buf is not None and buf.isdigit():
                buf = None
            if buf is not None:
                yield 'word', buf
                buf = None
            if c == '#':
                i = text.find('\n', i)
                i = n if i < 0 else i
            elif c in '<>':
                m = _TO.match(text, i)
                i = m.end()
                if m[0] in ('<<', '<<-') and (h := _HERE.match(text, i)):
                    waiting.append((h[1], h[2], [''], m[0] == '<<-'))
                    i = h.end()
                    yield 'here', waiting[-1][2]
                else:
                    yield 'to', m[0]
            elif c == '\n':
                i += 1
                for quote, end, holder, tabs in waiting:
                    m = re.compile(r'^' + r'\t*' * tabs + re.escape(end) + r'[ \t\r]*$', re.M).search(text, i)
                    body = text[i:m.start() if m else n]
                    self.use(len(body))
                    holder[0] = body if quote else self.said(body)
                    i = min(m.end() + 1, n) if m else n
                waiting = []
                yield 'op', '\n'
            elif c in ';&|':
                m = _OP.match(text, i)
                i = m.end()
                yield ('to', '>&') if m[0][:2] == '&>' else ('op', m[0])
            else:
                i += 1
                if c in '()':
                    yield 'op', c
        if buf is not None:
            yield 'word', buf
        yield 'op', '\n'

    # ---- what it does

    def run(self, text, made=False):
        if self.depth >= DEPTH or not text:
            return
        self.use(len(text) // 4)
        self.depth += 1
        self.hiding += made
        try:
            at = 0
            while '{' in text and (m := _FUNCTION.search(text, at)):
                end = text.find('\n}', m.end(), m.end() + 8002)
                at = m.end() if end < 0 else end + 2
                if end >= 0:
                    self.functions[m[1]] = text[m.end():end]
            cmd, pipe = _Command(), []
            for kind, x in self.tokens(text):
                if kind == 'word':
                    if cmd.wait:
                        cmd.to.append((cmd.wait, x))
                        cmd.wait = None
                    else:
                        cmd.words.append(x)
                elif kind == 'to':
                    cmd.wait = x
                elif kind == 'here':
                    cmd.here = x
                elif x == '(':
                    cmd = _Command()                                        # (a group, or the name of a function)
                else:
                    if cmd.words or cmd.to or cmd.here:
                        pipe.append(cmd)
                    cmd = _Command()
                    if x not in ('|', '|&') and pipe:
                        self.pipeline(pipe)
                        pipe = []
                    if x == ')':
                        cmd = _Command(['(group)'])
        finally:
            self.depth -= 1
            self.hiding -= made

    def pipeline(self, pipe):
        said = None
        for a, b in zip(pipe, pipe[1:]):
            if self.name(a) in SHELLS and self.name(b) in ('nc', 'ncat', 'netcat', 'telnet', 'openssl', 'socat') and (self.pipe_file or '-i' in a.words or len(a.words) == 1):
                self.add(75, REMOTE)
        for cmd in pipe:
            self.use(10)
            said = self.command(cmd, said)
        if pipe[0].words[:1] != ['(group)'] or len(pipe) > 1:
            self.last = said if said is not None or len(pipe) > 1 else self.last if pipe[0].words and pipe[0].words[0] in _ENDS else said

    def name(self, cmd):
        w = self.bare(cmd.words)
        return posixpath.basename(w[0]).lower() if w else ''

    def bare(self, words):
        """The command without what only stands in front of it: if, sudo -u root, nohup, a=b."""
        w = list(words)
        while w:
            x = posixpath.basename(w[0])
            if x in _WORDS or _SET.match(w[0]) and not w[0].startswith('/'):
                w.pop(0)
            elif x in _BEFORE and len(w) > 1:
                w.pop(0)
                while w and (w[0].startswith('-') or x == 'timeout' and re.fullmatch(r'\d+[smh]?', w[0]) or x == 'env' and _SET.match(w[0])):
                    y = w.pop(0)
                    if x == 'command' and y in ('-v', '-V') or x == 'su' and y == '-c':
                        return [] if x == 'command' else ['sh', '-c', *w]
                    if x == 'sudo' and y in ('-u', '-g', '-p') or x in ('nice', 'ionice', 'xargs', 'stdbuf') and y in ('-n', '-I', '-P', '-c'):
                        w = w[1:]
            else:
                break
        return w

    def path(self, p):
        p = posixpath.normpath(posixpath.join(self.cwd, p)) if p else p
        return p

    def of(self, p):
        """What is in this file, as far as the script made it itself."""
        return self.files.get(p, self.files.get(self.path(p)))

    def secret(self, p):
        """Whether a secret is in this file or folder."""
        if _SECRETS.search(p) or SECRET in p or SECRET in (self.of(p) or ''):
            return True
        p = self.path(p).rstrip('/*') + '/'
        return len(p) > 2 and any(SECRET in x for name, x in self.files.items() if name.startswith(p))

    def put(self, p, text, more=False):
        if text is None:
            text = ''
        p = self.path(p)
        text = ((self.files.get(p) or '') + text if more else text)[:VALUE]
        self.use(len(text))
        self.files[p] = text
        if len(self.files) > 3000:
            raise _Enough
        if p.endswith(_p('ld.so.pre~~load')) and any(not _GOOD_PRELOAD.search(x) or _hideout(x) for x in re.split(r'[\s:]+', text.strip()) if x):
            self.add(50, 'loads a library of its own into every program')
        elif _STAYS.search(p):
            self.staying(text)

    def staying(self, text):
        """What is run again and again: a schedule, or what starts with the computer or at login."""
        text = re.sub(r'<string>([^<]{0,5000})</string>', lambda m: " '" + m[1].replace("'", "'\\''").replace('&amp;', '&').replace('&gt;', '>').replace('&lt;', '<') + "' ", text)
        text = _SCHEDULE.sub('', re.sub(r'^[ \t]*Exec\w{0,12}=[-@+!]?', '', re.sub(r'</?[a-z]+>', ' ', text), flags=re.M))
        kept, self.stays = self.stays, True
        last = self.last
        self.run(text)
        self.stays, self.last = kept, last

    def started(self, text, path=''):
        """A text that is run as a program."""
        for url in dict.fromkeys(_MARK.findall(text)):
            host = _host(url)
            self.kinds.update(x.lower() for x in _PROCESSORS.findall(url))
            if not host or _OWN_NET.match(host):
                continue
            if self.stays:
                self.add(50, AGAIN)
            if re.fullmatch(r'[\d.]+|0x[0-9a-f]+|\[.*', host):
                self.add(55, GO_TO)
            elif any(x in host for x in self.abused):
                self.add(50, RUNS_ODD)
            elif path and _hideout(self.path(path)):
                self.add(50, HIDES_FILE)
            elif re.match(r'http://', url, re.I):
                self.add(15, RUNS_OPEN)
        text = _MARK.sub(' ', text).replace(SECRET, '')
        if text.strip():
            made = text.strip() in self.made
            if made:
                self.texts.append(text)
            self.run(text, made)

    def sends(self, url, texts):
        """Something goes to this address: is it a secret?"""
        for x in texts:
            path = x.split('@', 1)[1].split(';')[0] if '@' in x else x
            if SECRET in x or path and self.secret(path):
                if not _OWN_NET.match(_host(url)):
                    self.add(60, SENDS)

    def command(self, cmd, stdin):
        words = cmd.words
        while words and words[0] in _WORDS:
            words = words[1:]
        plain = 0
        while plain < len(words) and (m := _SET.match(words[plain])):
            self.env[m[1]] = ((self.env.get(m[1], '') if m[2] else '') + m[3])[:VALUE]
            self.use(len(self.env[m[1]]))
            plain += 1
        if plain == len(words) and not cmd.to and not cmd.here:
            return None
        if cmd.here:
            stdin = cmd.here[0]
        out, name, network = None, self.name(cmd), False
        for op, target in cmd.to:
            if re.match(r'/dev/(?:tcp|udp)/', target):
                network = not _OWN_NET.match(target.split('/')[3] if target.count('/') > 2 else '')
            elif op == '<<<':
                stdin = target + '\n'
            elif op == '<':
                stdin = self.of(target) or (SECRET if _SECRETS.search(target) else stdin)
        if network and name in SHELLS:
            self.add(75, REMOTE)
        if words and words[0] == 'exec' and network:
            self.line_open = True
        elif self.line_open and (name in SHELLS or words[:1] and (words[0].startswith('$') or name == 'eval')) and any(op in ('<&', '>&') and t.isdigit() and int(t) > 2 for op, t in cmd.to):
            self.add(75, REMOTE)
        w = self.bare(words)
        if w:
            out = self.does(name, w, stdin)
        elif words[:1] and words[0] in _BEFORE:
            out = stdin
        saved = False
        for op, target in cmd.to:
            if '>' in op and target and not target.isdigit() and target != '-' and not target.startswith('/dev/'):
                self.put(target, out, op == '>>')
                saved = True
            elif '>' in op and target.startswith('/dev/shm/'):
                self.put(target, out, op == '>>')
                saved = True
        if network and out and SECRET in out:
            self.add(60, SENDS)
        return None if saved else out

    def does(self, name, w, stdin):
        """What this command says, when that can be known."""
        args, a = w[1:], [x for x in w[1:] if not x.startswith('-')]
        if name in _ENDS:
            return self.last
        if name == 'for' and len(args) > 2 and args[1] == 'in':
            self.env[args[0]] = next((x for x in args[2:] if _bare(_host(x))), args[2])      # (one turn is followed: that of a bare address)
            self.kinds.update(x.lower() for y in args[2:] for x in _PROCESSORS.findall(y))
        elif name in ('export', 'local', 'declare', 'readonly', 'typeset'):
            for m in filter(None, map(_SET.match, a)):
                self.env[m[1]] = m[3]
        elif name == 'cd' and a:
            self.cwd = self.path(a[0])
        elif name in ('echo', 'printf'):
            return self.echo(name, args)
        elif name in SHELLS:
            return self.shell(args, stdin)
        elif name == 'eval':
            self.started(' '.join(args))
            return self.last
        elif name in ('source', '.') and a:
            self.started(self.of(a[0]) or '', a[0])
        elif name in ('curl', 'wget', 'fetch', 'aria2c', 'lwp-download'):
            return self.fetch(name, args, stdin)
        elif name in ('nc', 'ncat', 'netcat'):
            shell = any(posixpath.basename(x.split(' ')[0]) in SHELLS for x in args)
            if shell and any(re.match(r'-\w*[ec]|--(?:sh-)?exec', x) for x in args):
                self.add(75, REMOTE)
            self.sends(a[0] if a else '', [stdin or ''])
            return f'{FETCHED}{a[0]}{END}' if a and not any(re.match(r'-\w*[lz]', x) for x in args) else None
        elif name == 'socat':
            t = ' '.join(args).lower()
            if re.search(r'(?:exec|system):\S{0,40}?\b(?:ba|z|da)?sh\b', t) and re.search(r'\b(?:tcp|openssl|udp)[\w-]{0,20}:', t):
                self.add(75, REMOTE)
        elif name == 'crontab':
            self.staying(self.of(a[0]) or '' if a and a[0] != '-' else stdin or '')
        elif name == 'mkfifo':
            self.pipe_file = True
        elif _OTHERS.match(name):
            return self.other(name, args, stdin)
        elif name in ('base64', 'xxd', 'openssl', 'gunzip', 'zcat', 'gzip', 'bunzip2', 'bzcat', 'bzip2', 'xz', 'unxz', 'xzcat', 'rev', 'tr', 'sed', 'uudecode'):
            return self.turned(name, args, stdin)
        elif name in ('rm', 'shred', 'dd', 'pkill', 'killall', 'kill', 'systemctl', 'service', 'history', 'unset', 'setenforce', 'ufw', 'iptables', 'chattr'):
            return self.harms(name, args, a, stdin)
        elif name in ('mv', 'cp', 'install', 'ln') and len(a) > 1:
            x = self.of(a[-2])
            if x is not None or _SECRETS.search(a[-2]):
                self.put(posixpath.join(a[-1], posixpath.basename(a[-2])) if a[-1].endswith('/') else a[-1], x if x is not None else SECRET)
        elif name in ('env', 'printenv', 'set') and not args:
            return SECRET
        elif name == 'tee':
            for x in a:
                self.put(x, stdin, '-a' in args)
            return stdin
        elif name in self.functions:
            self.calls[name] = self.calls.get(name, 0) + 1
            if self.calls[name] > 500:                                      # (functions that call each other would never end)
                return None
            kept = {str(i): self.env.get(str(i), '') for i in range(1, 10)}
            self.env.update({str(i): x for i, x in enumerate(args[:9], 1)})
            self.env['@'] = ' '.join(args)
            self.run(self.functions[name])
            self.env.update(kept)
            return self.last
        elif self.of(w[0]) is not None and ('/' in w[0] or w[0] in self.files):
            self.started(self.of(w[0]), w[0])
        else:
            return self.rest(name, args, a, stdin)
        return None

    def rest(self, name, args, a, stdin):
        if any(_RIVALS.search(x) for x in (name, *a)) or any(re.match(_p(r'stra~~tum\+?\w*://'), x) for x in args):
            self.add(25, 'mines coins for somebody')
        if name == 'cat':
            got = [x for x in map(self.of, a) if x is not None] if a else [stdin or '']
            if any(_SECRETS.search(x) for x in a):
                got.append(SECRET)
            return ''.join(got)[:VALUE] or None
        if name in _NO_SECRET:
            return None
        known = [self.of(x) or '' for x in a if self.of(x)]
        if SECRET in (stdin or '') or any(map(self.secret, a)):
            for x in a if name in ('tar', 'zip', '7z', '7za', 'gpg', 'ditto', 'rsync', 'sqlite3') else ():
                if not _SECRETS.search(x) and re.search(r'[./]', x):
                    self.put(x, SECRET)
            return SECRET
        marks = [x for y in (stdin or '', *known) for x in _MARK.findall(y)]
        return ''.join(FETCHED + x + END for x in marks[:5]) or None        # (what grep or head leaves of it still comes from there)

    def echo(self, name, args):
        while args and re.fullmatch(r'-[neE]+', args[0]):
            args = args[1:]
        s = ' '.join(args)
        if name == 'printf' and args:
            values, s = args[1:], _unescaped(args[0])
            if '%' in s:
                if s.count('%') == 1 and len(values) > 1:
                    s = s * len(values)
                values = iter(values)
                s = re.sub(r'%(-?\d*)([sbdcxq%])', lambda m: '%' if m[2] == '%' else _unescaped(next(values, '')) if m[2] == 'b' else next(values, ''), s)
        else:
            s = _unescaped(s) + '\n'
        if '\\x' in ' '.join(args) or re.search(r'\\0?\d{2}', ' '.join(args)):
            self.made.add(s.strip())
        self.use(len(s))
        return s[:VALUE]

    def shell(self, args, stdin):
        value = False
        for i, x in enumerate(args):
            if value:                                                       # (the word behind -o: bash -eo pipefail -c ...)
                value = False
                continue
            if re.fullmatch(r'-\w*c', x) and i + 1 < len(args):
                rest = [y for y in args[i + 1:] if not y.startswith('-')]
                self.started(rest[0] if rest else '')
                return self.last
            if re.fullmatch(r'-\w*s\w*|-|/dev/stdin|/dev/fd/0|/proc/self/fd/0', x):     # (the script comes in, the words behind it are for the script)
                self.started(stdin or '')
                return self.last
            value = re.fullmatch(r'[-+]\w*[oO]|--rcfile|--init-file', x) is not None
            if not x.startswith(('-', '+')):
                if self.of(x) is not None:
                    self.started(self.of(x), x)
                    return self.last
                break
        else:
            if stdin:
                self.started(stdin)
                return self.last
        return None

    def other(self, name, args, stdin):
        """A line of Python, Perl or the like, or AppleScript."""
        code = ''
        for i, x in enumerate(args):
            if re.fullmatch(r'-\w*[ecr]', x) and i + 1 < len(args):
                code += args[i + 1] + '\n'
            elif not x.startswith('-') and not code and self.of(x) is not None:
                code = self.of(x)
                break
        code = code or stdin or ''
        for url in _MARK.findall(code):
            self.started(FETCHED + url + END)
        if name == 'osascript':
            if re.search(_p(r'hidden ans~~wer'), code) and re.search(r'password|passwort|contrase|mot de passe|\bkey ?chain', code, re.I):
                self.add(15, 'asks for a password in a window of its own')
                return SECRET
            for m in re.finditer(r'do shell script "((?:[^"\\]|\\.)*+)"', code):
                self.started(re.sub(r'\\(.)', r'\1', m[1]))
            return None
        inner = '\n'.join(filter(None, map(_from_64, _LONG_64.findall(code)[:5]))) if 'b64' in code or 'base64' in code or 'decode' in code else ''
        self.use(len(code) + len(inner))
        self.hiding += bool(inner)
        for x in (code, inner):
            if _TALKS.search(x) and _AS_SHELL.search(x):
                self.add(75, REMOTE)
            if _RUNS.search(code):
                for m in _GETS.finditer(x):
                    self.started(FETCHED + m[1] + END)
        self.hiding -= bool(inner)
        return None

    def fetch(self, name, args, stdin):
        url, to, sent, i, output = '', None, [], 0, name != 'wget'
        while i < len(args):
            x = args[i]
            value = args[i + 1] if i + 1 < len(args) else ''
            if name == 'curl' and re.fullmatch(r'-[a-zA-Z]*[dFT]|--data(?:-\w+)?|--form(?:-string)?|--upload-file|--json', x):
                sent.append(stdin or '' if value in ('@-', '-') else value)
                i += 1
            elif x.startswith(('--data', '--post-', '--form', '--body-', '--json', '--upload-file=')) and '=' in x:
                sent.append(('@' if 'file' in x.split('=')[0] else '') + x.split('=', 1)[1])
            elif name == 'curl' and re.fullmatch(r'-[a-zA-Z]*o|--output', x) or name != 'curl' and re.fullmatch(r'-\w*O|--output-document|-o', x) and not (name == 'wget' and x == '-o'):
                to, i = value, i + 1
            elif name == 'wget' and re.match(r'-\w*O.', x):
                to = x.split('O', 1)[1]
            elif x.startswith(('--output=', '--output-document=')):
                to = x.split('=', 1)[1]
            elif name == 'curl' and re.fullmatch(r'-[a-zA-Z]*O|--remote-name', x):
                to = to or '*'
            elif re.fullmatch(r'-[HAeuxbmXwCrcKUPQ]|--(?:header|user-agent|user|proxy|proto|max-time|retry|request|connect-timeout|referer|cookie|tries|timeout|retry-delay|write-out)|-[tT]', x) and not (name == 'wget' and x in ('-c', '-x', '-r', '-b', '-m', '-K', '-w', '-H')):
                i += 1
            elif not x.startswith('-') and (not url or _URL.match(x)) or x.startswith('--url='):
                url = x.removeprefix('--url=')
            i += 1
        if sent or SECRET in url:
            self.sends(url, [*sent, *([url] if SECRET in url else [])])
        if not url or not (_host(url) or '$' in url):
            return None
        got = FETCHED + url.replace(END, '')[:2000] + END
        if to == '*' or name == 'wget' and to is None:
            to = posixpath.basename(url.split('?')[0]) or 'index.html'
        if to in (None, '-', '/dev/stdout'):
            return got
        self.put(to, got)
        return None

    def turned(self, name, args, stdin):
        """The commands that turn one text into another."""
        a = [x for x in args if not x.startswith('-')]
        if name in ('base64', 'xxd', 'gunzip', 'zcat', 'gzip', 'rev', 'xz', 'bzip2', 'bunzip2', 'bzcat', 'xzcat', 'unxz') and a and (x := self.of(a[0])) is not None:
            stdin = x
        if any(_SECRETS.search(x) for x in a) or SECRET in (stdin or ''):
            return SECRET
        if stdin is None:
            return None
        if marks := _MARK.findall(stdin):
            return ''.join(FETCHED + x + END for x in marks[:5])
        short = ''.join(x[1:] for x in args if re.fullmatch(r'-\w+', x))
        s = None
        self.use(len(stdin) * 2)
        if name == 'base64' and ('d' in short or 'D' in short or '--decode' in args) or name == 'openssl' and '-d' in args and ('base64' in args or '-base64' in args or '-a' in args and 'enc' in args and len(args) < 5):
            s = _from_64(stdin)
        elif name == 'xxd' and 'r' in short:
            x = re.sub(r'\s|0x', '', stdin)
            s = _text(bytes.fromhex(x)) if re.fullmatch(r'(?:[0-9a-fA-F]{2})++', x) else None
        elif name == 'rev':
            s = '\n'.join(x[::-1] for x in stdin.split('\n'))
        elif name in ('gunzip', 'zcat', 'bunzip2', 'bzcat', 'unxz', 'xzcat') or 'd' in short:
            s = _unpacked(stdin)
        elif name == 'tr' and a:
            x = _letters(a[0])
            if '-d' in args:
                s = stdin.translate({ord(c): None for c in x})
            elif len(a) > 1 and (y := _letters(a[1])):
                s = stdin.translate({ord(c): y[min(i, len(y) - 1)] for i, c in reversed(list(enumerate(x)))})
        elif name == 'sed' and (m := next(filter(None, (re.fullmatch(r's(.)((?:(?!\1)[^\\\[\]*.^$+?(){}]|\\.)*)\1((?:(?!\1).)*)\1(g?)', x) for x in a)), None)):
            s = stdin.replace(re.sub(r'\\(.)', r'\1', m[2]), m[3], -1 if m[4] else 1) if m[2] else stdin
        elif name == 'sed':
            return stdin
        if s:
            s = s[:VALUE]
            self.made.add(s.strip())
        return s

    def harms(self, name, args, a, stdin):
        joined = ' '.join(args)
        if name == 'rm' and re.search(r'(?:^|\s)-\w*[rR]|--recursive', joined):
            whole = [x for x in a if x in ('/', '/*', '/.*')]
            if whole or '--no-preserve-root' in args and '/' in a:
                self.add(60, 'deletes everything on the computer')
            elif any(re.fullmatch(r'~/?\*?|/home/?\*?|/Users/?\*?', x) for x in a):
                self.add(45, 'deletes all files of the user')
            elif any(x.startswith('/var/log') for x in a):
                self.weak['deletes the logs'] = 10
        elif name == 'dd' and any(_DISK.match(x) for x in args) and re.search(r'if=/dev/(?:zero|u?random)', joined):
            self.add(20 if 'count=' in joined else 50, 'overwrites a whole disk')
        elif name in ('pkill', 'killall', 'kill') and _RIVALS.search(joined):
            self.add(25, 'stops the miners of others')
        elif name in ('systemctl', 'service') and re.search(r'\b(?:stop|disable|mask)\b', joined) and _GUARDS.search(joined) or name == 'setenforce' and a[:1] == ['0'] or name == 'ufw' and 'disable' in a or name == 'iptables' and '-F' in args:
            self.weak['turns protection off'] = 10
        elif name == 'history' and '-c' in args or name == 'unset' and 'HISTFILE' in a:
            self.weak['clears its traces'] = 10
        elif name == 'chattr' and any('i' in x for x in args if x.startswith('+')):
            self.weak['makes its files hard to delete'] = 10
        return None


def _shorter(text):
    """Of a very long script the lines that can matter."""
    if len(text) <= MOST:
        return text
    out, size, last = [], 0, -1
    for m in _MATTERS.finditer(text):
        if m.start() < last:
            continue
        a, z = text.rfind('\n', max(m.start() - 2000, 0), m.start()) + 1, text.find('\n', m.end(), m.end() + 20_000)
        z = z if z >= 0 else min(m.end() + 20_000, len(text))
        out.append(text[max(a, last if last > 0 else 0, m.start() - 2000):z])
        last, size = z, size + len(out[-1])
        if size > MOST:
            break
    return '\n'.join(out)

UNMARKS = 'takes the mark of a download off a file from the internet and starts it out of a folder for temporary files'
STARTS_HIDDEN = 'has a program start by itself out of a hiding place'
NO_TRACE = 'switches off the list of commands and runs code from the internet'
_FETCHED_TO = re.compile(_p(r'\bcu~~rl\b[^\n;|&]{0,300}?\s(?:-\w{0,6}o|--output)\s{0,3}["\']?(/(?:private/)?(?:var/)?tmp/[\w./-]{1,100})'))
_UNIT = re.compile(r'(?:/Library/Launch(?:Agents|Daemons)/|/systemd/(?:system|user)/)[\w.@-]{1,80}')
_FROM_HIDING = re.compile(r'(?:<string>|^[ \t]{0,8}ExecStart=[-@+!]{0,3})(?:/(?:private/)?(?:var/)?tmp/|/dev/shm/|/U(?:sers/Shared)/\.|(?:/Users/[\w.-]{1,40}|/home/[\w.-]{1,40}|\$HOME|~)/\.(?!local/|config/|nvm/|cargo/|npm|bun/|deno/|pyenv/|asdf/)[\w-]{1,40}(?:</string>|[ \t]|$))', re.M)
_NO_LIST = re.compile(r'\bunset\s{1,3}HISTFILE\b|\bHISTFILE=(?:/dev/null|["\']{2}|(?=[\s;]))|\bHISTSIZE=0\b|\bset\s{1,3}\+o\s{1,3}history\b')
_TO_A_SHELL = re.compile(_p(r'\b(?:cu~~rl|wg~~et)\b([^\n|;]{0,600})\|\s{0,5}(?:sudo\s{1,3}(?:-\w\s{1,3})?)?(?:/\S{1,20}/)?(?:ba|z|da)?sh\b'))


def together(text):
    """[(points, reason)] for lines that are ordinary one by one and not together."""
    import fetchrun as F
    text, out = '\n'.join(x for x in text[:MOST].split('\n') if not x.lstrip().startswith('#')), []
    if 'com.apple.quarantine' in text:
        for m in list(_FETCHED_TO.finditer(text))[:20]:
            path, rest = re.escape(m[1]), text[m.end():m.end() + 4000]
            if not F._MAKERS.search(_named_host(text[max(m.start() - 1, 0):m.end() + 300].split('\n')[0])) and re.search(r'\bxattr\b[^\n;]{0,200}?' + path, rest) \
                    and re.search(r'(?:^|[;&|]|\bopen|\bsudo|\bnohup)[ \t]{0,8}["\']?' + path + r'(?![\w./-])', rest, re.M):
                out.append((50, UNMARKS))
                break
    if _UNIT.search(text) and _FROM_HIDING.search(text):
        out.append((45, STARTS_HIDDEN))
    if _NO_LIST.search(text) and any(not F._MAKERS.search(_named_host(m[1])) for m in list(_TO_A_SHELL.finditer(text))[:20]):
        out.append((45, NO_TRACE))
    return out


def _named_host(text):
    m = re.search(r'https?://([\w.-]{1,200})', text)
    return m[1] if m else ''


def signs(text, abused=()):
    """([(points, reason)], [texts that were hidden in it])"""
    text = text.replace('\r\n', '\n').translate({0xe000: None, 0xe001: None, 0xe002: None})
    s = _Shell(abused)
    try:
        s.run(_shorter(text))
    except (_Enough, RecursionError):                                   # (then at least the last lines that can matter, with new strength)
        for part in (_shorter(text[-MOST // 10:]), '\n'.join(x for x in text[:3_000_000].split('\n') if len(x) < 3000 and any((m := a.search(x)) and b.search(x, m.end()) for a, b in _SURE))[:MOST // 10]):
            s.work, s.until, s.depth, s.hiding = WORK // 4, time.monotonic() + SECONDS / 3, 0, 0
            try:
                s.run(part)
            except (_Enough, RecursionError):
                pass
    if _FORK.search(text):
        s.add(45, 'starts itself without end until the computer stands still')
    if _RANSOM.search(text) and _LOCKS.search(text) and re.search(_p(r'\b(?:find|for)\b'), text) and re.search(r'\b(?:rm|shred|mv)\b', text):
        s.add(60, 'encrypts files and asks for money')
    if len(s.kinds) > 3 and {GO_TO, RUNS_ODD, RUNS_OPEN} & set(s.found):
        s.add(30, 'has the same program for every kind of processor')
    found = [(pts, why) for why, pts in s.found.items()]
    found += [x for x in together(text) if x[1] not in s.found]
    if any(pts >= 45 for pts, _ in found):
        found += [(pts, why) for why, pts in s.weak.items()]
    if s.hid:
        found.append((20, 'hides what it does (decoded and run at once)'))
    return found, list(dict.fromkeys(s.texts))[:20]


# A command for a shell inside a build file or program code: something fetched that goes to a shell, or a connection a shell is tied to
# The first two are put together out of their two ends: tried from every beginning, a line full of beginnings takes minutes
_ENDS_OF = re.compile(_p(r'(?P<line>\n)|(?P<fetch>\b(?:cu~~rl|wg~~et)\b)|(?P<echo>\becho(?=\s))|(?P<sh>\|\s{0,20}(?:su~~do\s{1,5})?(?:/\S{1,20}/)?(?:ba|z|k|da)?sh\b)|'
                          r'(?P<code>\|\s{0,5}base~~64\s{1,3}-(?=[^\n]{1,80}?(?P<end>\|\s{0,5}(?:su~~do\s{1,5})?(?:ba|z|k|da)?sh\b)))'), re.I)
_HANDED = re.compile(_p(r'\b(?:ba|z|k|da)?sh\b(?:(?!\b(?:ba|z|k|da)?sh\b)[^\n]){0,200}?/dev/t~~cp/|\b(?:ba|z|k|da)?sh\s{1,5}-c\s[^\n]{0,40}\$\(\s{0,5}(?:cu~~rl|wg~~et)\b'), re.I)
_HANDED_FAST = re.compile(_p(r'\b(?:cu~~rl|wg~~et)\b|/dev/t~~cp/|\bbase~~64\s{1,3}-').encode())
_TEXT_ENDS = re.compile(r'(?<!\\)["`]|(?<!\\)\'(?=\s{0,5}(?:[,)\]}]|$))')


def _handed_at(text):
    """(start, end) of the first such command, or None."""
    fetches, echoes, best = collections.deque(), collections.deque(), None
    for m in _ENDS_OF.finditer(text):
        kind, at = m.lastgroup if m.lastgroup != 'end' else 'code', m.start()
        if kind == 'line':
            fetches.clear()
            echoes.clear()
        elif kind == 'fetch':
            fetches.append((at, m.end()))
        elif kind == 'echo':
            echoes.append((at, m.end() + 1))
        else:
            much, least, first = (fetches, 0, 2000) if kind == 'sh' else (echoes, 8, 16000)
            while much and at - much[0][1] > first:
                much.popleft()
            if much and at - much[0][1] >= least:
                best = much[0][0], m.end('end') if kind == 'code' else m.end()
                break
    other = _HANDED.search(text)
    return min(filter(None, (best, other and other.span())), default=None)


def names_a_fetch(data):
    """Can there be anything for handed() in this? A look that costs next to nothing."""
    return _HANDED_FAST.search(data) is not None


def may_hand(data):
    """Is there such a command in this small file? For the quick look at what an archive holds."""
    return names_a_fetch(data) and _handed_at(bytes(data).decode('utf-8', 'replace')) is not None


def handed(data, abused=(), most=500, prose=False):
    """[(points, reason)] for the commands for Linux or macOS in a build file or in program code. Only what is serious by itself counts.
    prose: a text for a reader, in which a line that begins like a remark is a heading or a point of a list."""
    if not names_a_fetch(data):
        return []
    out, seen, until = {}, set(), time.monotonic() + SECONDS
    for line in bytes(data).decode('utf-8', 'replace').split('\n'):
        if time.monotonic() > until:
            break
        if not prose and line.lstrip()[:2] in ('//', '# ', '* ', '--') and not line.startswith('//go:generate ') or not (m := _handed_at(line)):
            continue
        line = line[m[0]:m[1] + 20_000]                                     # (a line can be a whole program)
        end = _TEXT_ENDS.search(line, m[1] - m[0])
        for y in {line, line[:end.start()] if end else line}:
            if y not in seen and len(seen) < most:
                seen.add(y)
                for pts, why in signs(y.replace('\\"', '"'), abused)[0]:
                    if pts >= 45:
                        out[why] = max(pts, out.get(why, 0))
    return [(pts, why) for why, pts in out.items()]


_FIRST = re.compile(rb'\s{0,3}#!\s{0,3}/\S{1,60}(?:\s{1,3}-\S{1,20}){0,2}(?:\s{1,3}\S{1,40})?')
ENDINGS = {'sh', 'bash', 'zsh', 'ksh', 'dash', 'command'}


def is_script(ext, data):
    """Whether this is a shell script: by its name, or by its first line when the name says nothing."""
    if ext in ENDINGS:
        return True
    head = bytes(data[:200]).removeprefix(b'\xef\xbb\xbf')
    m = _FIRST.match(head)
    return bool(m) and any(x.rsplit(b'/', 1)[-1].decode('latin1') in SHELLS for x in m[0].replace(b'#!', b' ').split())
