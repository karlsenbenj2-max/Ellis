# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Riza Karlsen
"""Reads what a script hides. Attackers write a command as base64, compressed, backwards, as numbers, cut into pieces or with letters
swapped, and undo that when the script runs. Here the same is worked out from the text alone: nothing of the script is ever run, only
the fixed steps below are applied to the strings and numbers in it. What comes out is text, which coderules.py and engine.py rate.

Most strings in ordinary programs are none of this, so everything that does not turn into readable text is dropped at once. All
patterns are linear, and there is a limit for the size, the number and the depth of what is unpacked (tests/test_undisguise.py)."""
import base64
import binascii
import bz2
import codecs
import itertools
import lzma
import re
import time
import zlib
from urllib.parse import unquote

import locked
import ownloop
import shuffled

LAYER = 1_000_000               # letters of one layer
ROOM = 3_000_000                # letters of all layers of one file
LAYERS, DEPTH = 300, 5
SMALL = 300_000                 # only in a text up to this size are single words put together, and keys tried
# languages with \x41 in strings; '10': \112 counts in tens; '"': only in double quotes
SLASHED = {**dict.fromkeys(('js', 'jse', 'mjs', 'cjs', 'ts', 'mts', 'cts', 'py', 'pyw', 'hta', 'wsf'), 'all'), 'lua': '10', **dict.fromkeys(('php', 'pl', 'rb'), '"')}

_CHAR = (r'(?:\bchr[wb$]?\(\s{0,3}(?:&h[0-9a-f]{1,4}|0x[0-9a-f]{1,4}|\d{1,5})\s{0,3}\)|\[char\]\s{0,3}\(?\s{0,3}(?:0x[0-9a-f]{1,4}|\d{1,5})\b\s{0,3}\)?|'
         r'string\.fromcharcode\(\s{0,3}(?:0x[0-9a-f]{1,4}|\d{1,5})\s{0,3}\))')
_PLAIN = r'"(?:[^"\n]|"")*+"|\'(?:[^\'\n]|\'\')*+\''
_CODES = re.compile(r'(?:\\x[0-9a-fA-F]{2}|\\u[0-9a-fA-F]{4}|\\\d{3}){4}')
_ECHO = re.compile(r'^[\s@(]*(?:(>>?)\s*("[^"\n]{1,300}"|[^\s>&|]{1,300})\s*)?echo[ .:(](.*)$', re.I)
_INTO = re.compile(r'(?<!\^)>>?\s*("[^"\n]{1,300}"|[^\s>&|)]{1,300})\s*\)?\s*$')
_BODY = {('"', True): r'"(?:[^"\\\n]|\\[\s\S]|"")*+("?)', ("'", True): r"'(?:[^'\\\n]|\\[\s\S]|'')*+('?)", ('"', False): r'"(?:[^"\n]|"")*+("?)', ("'", False): r"'(?:[^'\n]|'')*+('?)"}
_PARTS = {(usable, slashed, chars): re.compile('|'.join([_BODY[q, slashed] if q in usable else '(?!)()' for q in '"\''] + [_CHAR] * chars), re.I)
          for usable in ('"\'', '"', "'", '') for slashed in (True, False) for chars in (True, False)}
_HERE = re.compile(r'@(["\'])[ \t]*\r?\n')
_ONE_CHAR = re.compile(_CHAR, re.I)
_CODE_OF = re.compile(r'(&h|0x)?([0-9a-f]{1,5})\s{0,3}\)?$', re.I)
_ESCAPE = re.compile(r'\\(?:x([0-9a-fA-F]{2})|u([0-9a-fA-F]{4})|u\{([0-9a-fA-F]{1,6})\}|([0-7]{1,3})|(\r?\n)|([\s\S]))')
_ESCAPE_10 = re.compile(_ESCAPE.pattern.replace('[0-7]{1,3}', r'\d{1,3}'))
_SIMPLE = {'n': '\n', 'r': '\r', 't': '\t', '0': '\0', 'b': '\b', 'f': '\f', 'v': '\v', 'a': '\a'}
_GAP = re.compile(r'\s{0,40}[+&]\s{0,40}(?:_\s{0,5}\n\s{0,40}|`\r?\n\s{0,40}|\\\r?\n\s{0,40})?|\s{0,3}(?:_|`)\s{0,3}\n\s{0,40}[+&]\s{0,40}')
_LISTED = re.compile(r'\s{0,40},\s{0,40}')
# PHP and Perl put texts together with a dot, Lua with two, AutoHotkey with a dot or nothing at all
_GAPS = {**dict.fromkeys(('php', 'pl'), re.compile(r'\s{0,40}\.\s{0,40}')), 'lua': re.compile(r'\s{0,40}\.\.\s{0,40}'), 'ahk': re.compile(r'\s{0,40}\.\s{0,40}|[ \t]{1,9}')}
_ADDS_DOT = re.compile(r'(\$?\w{1,40})\s{0,3}(?:(\.=)|=\s{0,3}(\$?\w{1,40})\s{0,3}\.\.?)\s{0,3}(?=["\'])')
# Execute "..." and eval("..."): the text is code itself, in one piece
_RUNS = ('exec', 'eval', 'iex', 'invoke-expression', 'load', 'function')      # (speed only: without any of these _RUN_AS_CODE finds nothing)
_RUN_AS_CODE = {s: re.compile(r'\b(?:execute(?:global)?|eval|exec|iex|invoke-expression|loadstring|load|function)\s{0,3}\(?\s{0,3}(?=["\'])(?:' + '|'.join(_BODY[q, s] for q in '"\'') + ')', re.I) for s in (True, False)}
_WORDS_DOT = re.compile(r'\$?\w{1,40}(?:\s{0,3}\.\.?\s{0,3}\$?\w{1,40}){1,200}|%\w{1,40}%(?:%\w{1,40}%){1,200}')
_JOINED = re.compile(r'[\s)\]]{0,10}(?:\.join\(\s{0,3}(?:""|\'\'|``)|\]\.join(?=[ \t]{0,3}[);\r\n])|-join\s{0,3}(?:""|\'\'))', re.I)
_JOINS = re.compile(r'(?:-join[\s(\[@]{0,10}|(?:""|\'\')\.join\(\s{0,3}[\[(]\s{0,3}|\bjoin\(\s{0,3}array\(\s{0,3}|\b(?:implode|join)\(\s{0,3}(?:""|\'\')\s{0,3},\s{0,3}(?:\[|array\()?\s{0,3}|\btable\.concat\(\s{0,3}\{\s{0,3})$', re.I)
_JOINS_ALL = re.compile(r'(?<![\w.])join\s{0,3}\(?\s{0,3}$')            # Perl: join("", "a", "b")
# (speed only: a name is never read shorter than it is, "{1,40}+", because what follows it cannot stand inside a name)
_ADDS = re.compile(r'(\$?\w{1,40}+)\s{0,3}(?:(\+=|&=)|=\s{0,3}(\$?\w{1,40}+)\s{0,3}[+&])\s{0,3}(?=["\'])')
_ADDS_NEAR = re.compile(r'[+&]=?\s{0,3}["\']')                         # (speed only: every match of _ADDS ends with this)
_SETS = re.compile(r'(?<![\w$.])(\$?[a-z_]\w{0,39}+)\s{0,3}=\s{0,3}(?=["\'@])', re.I)
_WORDS = re.compile(r'\$?\w{1,40}+(?:\s{0,3}[+&]\s{0,3}\$?\w{1,40}){1,200}')
_BASE64 = re.compile(r'[A-Za-z0-9+/_=\s-]{16,}\Z')
_HEX = re.compile(r'(?:(?:0x|\\x|%)?[0-9a-fA-F]{2}[\s,:-]{0,2}){8,}\Z')
_NUMBERS = re.compile(r'(?<![\w.])(?:(?:0x[0-9a-fA-F]{1,4}|\d{1,5})\s{0,3},\s{0,3}){9,}+(?:0x[0-9a-fA-F]{1,4}|\d{1,5})?')
_OTHER_NUMBERS = re.compile(r'(?<![\w.])\d{2,3}([;:|_~ -])(?:\d{2,3}\1){9,}+(?:\d{2,3})?')
_REVERSED = re.compile(r'reverse|strrev|\[::-1\]|\[-1\.\.|\.\.0\]', re.I)
_KEY = re.compile(r'(?:-bxor|\bxor|\^)\s{0,3}\(?\s{0,3}(0x[0-9a-fA-F]{1,2}|\d{1,3})\b', re.I)
_LONG_KEY = re.compile(r'(?:-bxor|\bxor\b|\^)[^\n]{0,80}(?:%|\bmod\b|cycle)|cycle\([^\n]{0,80}\^', re.I)
# (speed only: the three parts of _LONG_KEY, which alone goes over 80 letters behind every "^")
_KEY_END = re.compile(r'%|\bmod\b|cycle', re.I)
_KEY_BEGIN = re.compile(r'-bxor|\bxor\b|\^', re.I)
_KEY_CYCLE = re.compile(r'cycle\(', re.I)
_CUT_NEAR = re.compile(r'\[\d|\.(?:substr|slice|char)|mid', re.I)        # (speed only: every match of _CUTS holds this)
_SWAPS = re.compile(r'(?:\.replace\(\s{0,3}|[.:]gsub!?\(\s{0,3}|\bstr_i?replace\(\s{0,3}|-c?replace\s{0,3}\(?\s{0,3}|\breplace\([^"\'\n]{0,80},\s{0,3}|,\s{0,3})(?:/([^/\n]{1,40})/g?|(' + _PLAIN + r'))\s{0,3}(?:,\s{0,3}(' + _PLAIN + r'))?', re.I)
# "a#b".split("#").join(""), Join(Split("a#b", "#"), "") and "".join("a#b".split("#"))
_SPLITS = re.compile(r'\.split\(\s{0,3}(' + _PLAIN + r')\s{0,3}\)\s{0,3}\.join\(\s{0,3}(' + _PLAIN + r'|``)\s{0,3}\)|'
                     r'\bjoin\(\s{0,3}split\(\s{0,3}(?:[\w$]{1,40}|' + _PLAIN + r')\s{0,3},\s{0,3}(' + _PLAIN + r')\s{0,3}\)\s{0,3},\s{0,3}(' + _PLAIN + r')|'
                     r'(?:""|\'\')\.join\(\s{0,3}(?:[\w.]{1,40}|' + _PLAIN + r')\.split\(\s{0,3}(' + _PLAIN + r')\s{0,3}\)', re.I)
# chr(n - 3), ChrW(Asc(Mid(s, i, 1)) - 3), String.fromCharCode(s.charCodeAt(i) - 3), [char]([int]$_ - 3)
_MOVED = re.compile(r'(?:\bchr[wb$]?|fromcharcode|\[char\])\s{0,3}\(?\s{0,3}\(?\s{0,3}(?:\[int\]\s{0,2}(?:\[char\]\s{0,2})?)?(?:(?:ord|asc[wb]?|cint|clng|int)\s{0,2}\()?\s{0,3}'
                    r'[\w$.]{1,40}(?:[(\[][^()\n]{0,60}[)\]])?\s{0,3}\)?\s{0,3}([-+])\s{0,3}(\d{1,3})\b', re.I)
_ROT13 = re.compile(r'(?<![a-z0-9])rot_?13\b', re.I)
_LISTS = re.compile(r'(?<![\w$.])(\$?[a-z_]\w{0,39})\s{0,3}=\s{0,3}(?:\[|@?\(|array\()\s{0,10}(?=["\'])', re.I)
_PICK = r'(?<![\w$.])\$?[a-z_]\w{0,39}+[\[(]\s?(?:0x[0-9a-f]{1,4}|\d{1,4})\s?[\])]'
_PICKS = re.compile(_PICK + r'(?:\s{0,3}[+&]\s{0,3}' + _PICK + r'){1,300}', re.I)
_ONE_PICK = re.compile(r'(\$?\w{1,40})[\[(]\s?(0x[0-9a-f]{1,4}|\d{1,4})', re.I)
_FILLED = {'py': re.compile(r'\{(\w{1,40})\}'), 'js': re.compile(r'\$\{(\w{1,40})\}'), 'ps1': re.compile(r'(?:\$\{?(?=\w)|\$\((?=\$\w))(\$?\w{1,40})[)}]?')}
_BACKTICKS = re.compile(r'`[^`]{0,4000}+`')
# Letters written as sums, Chr(108 + 7); pieces cut out of a long text, Mid(a, 3, 20) and a.substr(3, 20) and a[7] + a[2]; every second letter
_NUM = r'(?:&h[0-9a-f]{1,4}|0x[0-9a-f]{1,4}|\d{1,5})'
_SUMS = re.compile(r'(?<![\w.)\]"\'&])' + _NUM + r'(?:\s{0,2}(?:[+*/^-]|\bxor\b)\s{0,2}' + _NUM + r'){1,6}(?=\s{0,3}[),\]])', re.I)
_SUM = re.compile('(' + _NUM + r')|([+*/^-]|xor)', re.I)
_ONE_CUT = (r'(?:\bmid[$b]?\(\s?\$?\w{1,40}\s?,\s?\d{1,6}\s?(?:,\s?\d{1,6}\s?)?\)|(?<![\w$.])\$?\w{1,40}+(?:\.(?:substr(?:ing)?|slice|charat|chars)\(\s?\d{1,6}\s?(?:,\s?\d{1,6}\s?)?\)|'
            r'\[\d{1,6}(?::\d{1,6})?\]))')
_CUTS = re.compile(_ONE_CUT + r'(?:\s{0,3}[+&]\s{0,3}(?:_\s{0,3}\n\s{0,20})?' + _ONE_CUT + r'){0,2000}', re.I)
_CUT = re.compile(r'\b(mid)[$b]?\(\s?(\$?\w{1,40})\s?,\s?(\d{1,6})\s?(?:,\s?(\d{1,6}))?|(\$?\w{1,40})(?:\.(\w{4,9})\(\s?(\d{1,6})\s?(?:,\s?(\d{1,6}))?|\[(\d{1,6})(?::(\d{1,6}))?\])', re.I)
_EVERY = re.compile(r'\bstep\s{1,3}([2-9])\b|\+=\s{0,2}([2-9])\b|\[\s?\d?\s?:\s?:\s?([2-9])\s?\]|(?:%|\bmod\b)\s{0,2}([2-9])\b|\+\s{0,2}([2-9])\s{0,2}(?:$|[);])', re.I | re.M)
_EVERY_NEAR = re.compile(r'[+%:=dDpP]\s{0,3}[2-9]')                    # (speed only: every match of _EVERY holds this)
# How a command begins that somebody may want to hide (a text of every second letter is nonsense nearly always)
_TELLS = re.compile(r'\b(?:power~~shell|pwsh|cmd(?:\.exe)?\s{1,3}/|ms~~hta|rundll~~32|regsvr~~32|cert~~util|bits~~admin|sch~~tasks|[wc]script|vss~~admin|wb~~admin|bcd~~edit|netsh|msi~~exec|wmic|curl|'
                    r'reg(?:\.exe)?\s{1,3}(?:add|delete|save)|net1?(?:\.exe)?\s{1,3}(?:user|stop|localgroup)|sc(?:\.exe)?\s{1,3}(?:stop|config|create|delete))\b|https?://'.replace('~~', ''), re.I)
_FORMAT = re.compile(r'["\']((?:\{\d{1,2}\}){2,100})["\']\s{0,3}\)?\s{0,3}-f\s{0,3}\(?\s{0,3}', re.I)
_BAT_SET = re.compile(r'^[\s@(]*set\s+(?:"([^"=]{1,60})=(.*)"[^"]*|([^"=/\s][^=]{0,60})=(.*))$', re.I)
_AND = re.compile(r'(?:[^&"]++|"[^"]*+"?+)++')                           # the commands of a line; an "&" in quotes is text
_BAT_NAME = re.compile(r'([%!])([^%!:\s=]{1,60})(?::(?:~(-?\d{1,4})(?:,(-?\d{1,4}))?|([^%!=]{1,60})=([^%!]{0,60})))?\1')
# A dozen bare words in a line are a list of names, as an editor has for its colours. A command that long has an option, a bracket or a sign.
_NAMES = re.compile(r'^[ \t]*\w[\w-]*+(?:[ \t]{1,9}\w[\w-]*+){11,}+[ \t]*\r?$', re.M)
_CONTROL = re.compile(r'[^\S\r\n\t ]|[\x00-\x08\x0e-\x1f\x7f-\x9f\ufffd]')
_CODE = re.compile(r'[A-Za-z]{3}')
# what these always hold on Windows, for a batch file that picks its letters out of them
_WINDOWS = {'comspec': r'C:\Windows\system32\cmd.exe', 'windir': r'C:\Windows', 'systemroot': r'C:\Windows', 'systemdrive': 'C:', 'programfiles': r'C:\Program Files',
            'public': r'C:\Users\Public', 'programdata': r'C:\ProgramData', 'allusersprofile': r'C:\ProgramData', 'os': 'Windows_NT',
            'commonprogramfiles': r'C:\Program Files\Common Files', 'pathext': '.COM;.EXE;.BAT;.CMD;.VBS;.VBE;.JS;.JSE;.WSF;.WSH;.MSC'}


def readable(b):
    """The text these bytes are, or ''."""
    if len(b) < 10:
        return ''
    odd = b[1:400:2]
    if b[:2] == b'\xff\xfe' or len(odd) >= 5 and odd.count(0) > 0.8 * len(odd):
        t = b.decode('utf-16-le', 'replace').lstrip('\ufeff')
    else:
        try:
            t = b.decode('utf-8')
        except UnicodeDecodeError:
            return ''
    return t if _is_text(t) else ''


def _is_text(t):
    some = t[:3000]
    return bool(_CODE.search(some)) and len(_CONTROL.findall(some)) <= len(some) // 100 and sum(c > '~' for c in some) <= len(some) // 5


def _inflated(b):
    """What compressed bytes hold, or b''. No more than LAYER of it is ever unpacked."""
    try:
        if b[:2] == b'\x1f\x8b':
            return zlib.decompressobj(31).decompress(b, LAYER)
        if b[:3] == b'BZh':
            return bz2.BZ2Decompressor().decompress(b, LAYER)
        if b[:6] == b'\xfd7zXZ\0' or b[:3] == b'\x5d\0\0':
            return lzma.LZMADecompressor(memlimit=64 << 20).decompress(b, LAYER)
        if len(b) > 2 and b[0] == 0x78 and (b[0] << 8 | b[1]) % 31 == 0:
            return zlib.decompressobj(15).decompress(b, LAYER)
        return zlib.decompressobj(-15).decompress(b, LAYER) if len(b) > 20 else b''
    except (zlib.error, OSError, EOFError, ValueError, lzma.LZMAError):
        return b''


def _from_bytes(b, how, keys):
    """[(how, text)] for bytes that came out of base64, hex or a list of numbers."""
    t = readable(b)
    if t:
        return [(how, t)]
    x = _inflated(b)
    t = readable(x) if x else ''
    if t:
        return [(how + ', compressed', t)]
    for key in keys:
        head = bytes(c ^ k for c, k in zip(b[:400], itertools.cycle(key)))
        if readable(head) or head[:2] in (b'\x1f\x8b', b'x\x9c', b'x\xda'):
            out = bytes(c ^ k for c, k in zip(b[:LAYER], itertools.cycle(key)))
            t = readable(out) or readable(_inflated(out))
            if t:
                return [(how + ', scrambled with a key', t)]
    return []


def _value(s, slashed):
    """What a string in quotes says."""
    q, s = s[0], s[1:-1]
    if slashed == '"' and q == "'":
        return s.replace("\\'", "'").replace('\\\\', '\\')
    if slashed and '\\' in s:
        def put(m):
            if m[1] or m[2] or m[3]:
                n = int(m[1] or m[2] or m[3], 16)
                return chr(n) if n < 0x110000 else ''
            return chr(int(m[4], 10 if slashed == '10' else 8) & 255) if m[4] else '' if m[5] else _SIMPLE.get(m[6], m[6])
        return (_ESCAPE_10 if slashed == '10' else _ESCAPE).sub(put, s)
    return s.replace(q + q, q)


def _char(x):
    m = _CODE_OF.search(x)
    n = int(m[2], 16 if m[1] else 10) if m and (m[1] or m[2].isdigit()) else 0
    return chr(n) if 0 < n < 0x110000 else ''


def _number(x):
    return int(x, 16) if x[:2].lower() == '0x' else int(x)              # (int(x, 0) refuses 05)


def _sum(m):
    """108 + 7 as 115."""
    row = [int(re.sub('&h|0x', '', x[1], flags=re.I), 16 if x[1][:2].lower() in ('&h', '0x') else 10) if x[1] else x[2].lower().replace('xor', '^') for x in _SUM.finditer(m[0])]
    for ops in '*/', '+-', '^':
        i = 1
        while i + 1 < len(row):
            if row[i] in ops:
                a, op, b = row[i - 1:i + 2]
                if op == '/' and (not b or a % b):
                    return m[0]
                row[i - 1:i + 2] = [a * b if op == '*' else a // b if op == '/' else a + b if op == '+' else a - b if op == '-' else a ^ b if a >= 0 <= b else -1]
            else:
                i += 2
    return str(row[0]) if 0 <= row[0] < 0x110000 else m[0]


def _long_key(text):
    """_LONG_KEY.search(text) is not None, in one pass: at each place where a match could end, the nearest beginning before it."""
    begins, last = _KEY_BEGIN.finditer(text), None
    later = next(begins, None)
    for m in _KEY_END.finditer(text):
        end = m.start()
        while later and later.end() <= end:
            last, later = later.end(), next(begins, None)
        if last is not None and end - last <= 80 and text.find('\n', last, end) < 0:
            return True
    for m in _KEY_CYCLE.finditer(text):
        i = text.find('^', m.end(), m.end() + 81)
        if i >= 0 and text.find('\n', m.end(), i) < 0:
            return True
    return False


def _cut_out(text, once, ext):
    """[(text, pieces)] of what is cut out of the texts that names stand for. once: {name: its only text}"""
    out, room = [], LAYER
    for m in itertools.islice(_CUTS.finditer(text), 2000) if once and _CUT_NEAR.search(text) else ():
        got = []
        for x in _CUT.finditer(m[0]):
            s = once.get((x[2] or x[5]).lower())
            if s is None:
                break
            a, b = int(x[3] or x[7] or x[9]), x[4] or x[8] or x[10]
            how = 'mid' if x[1] else (x[6] or '[').lower()
            if how == 'mid':
                a = max(a - 1, 0)
            elif how in ('charat', 'chars') or how == '[' and b is None:
                b = 1
            elif how in ('slice', '[') or how == 'substring' and ext in ('js', 'jse', 'mjs', 'cjs', 'ts', 'mts', 'cts', 'html', 'hta'):
                a, b = (min(a, int(b)), abs(int(b) - a)) if b else (a, None)
            got.append(s[a:a + int(b)] if b is not None else s[a:])
        else:
            whole = ''.join(got)
            room -= len(whole)
            if room < 0:
                break
            if len(whole) >= 16:
                out.append((whole, max(len(got), 2)))
    return out[:500]


def _parts(text, slashed, chars):
    """The strings of a script in order, and single characters like Chr(65) if chars. A quote that nothing closes is left out, and
    what stands behind it is not read again for each further quote: that would take forever in a crafted file."""
    shut, i = {'"': 0, "'": 0}, 0                                       # up to where a quote of this kind is known to stay open
    while True:
        usable = ''.join(q for q in shut if shut[q] <= i)
        upto = min((x for x in shut.values() if x > i), default=len(text))
        m = _PARTS[usable, bool(slashed), chars].search(text, i, upto)
        if not m:
            if upto == len(text):
                return
            i = upto
        elif m[0][0] in shut and not (m[1] or m[2]):
            shut[m[0][0]], i = m.end(), m.start() + 1
        else:
            i = m.end()
            yield m


def _blocks(text):
    """The texts between @" and "@."""
    i, none = 0, set()
    while m := _HERE.search(text, i):
        i = m.end()
        if m[1] in none:
            continue
        end = text.find('\n' + m[1] + '@', i - 1)
        if end < 0:
            none.add(m[1])
            continue
        if end > i:
            yield text[i:end].rstrip('\r')
        i = max(i, end + 3)


def _long_strings(text):
    """Strings over several lines, as PowerShell allows. One apostrophe in a comment turns inside and outside around, so what looks
    encoded counts on both sides."""
    for q in '"\'':
        for i, x in enumerate(text.replace(q + q, '\1').split(q)):
            if len(x) >= 60 and '\n' in x and (i % 2 or _BASE64.match(x) or _HEX.match(x)):
                yield x.replace('\1', q)


def _strings(text, ext):
    """[(the whole string, how many pieces it was in)], with the pieces put together that the script puts together."""
    slashed, small, gap = SLASHED.get(ext, ''), len(text) <= SMALL, _GAPS.get(ext, _GAP)
    quoted = []
    out, at, run, end, start, commas = [], {}, [], 0, 0, False          # at: what the string that starts at a place says

    def close():
        whole = ''.join(run)
        if commas and not (_JOINED.match(text, end) or _JOINS.search(text, max(start - 30, 0), start) or not run[0] and _JOINS_ALL.search(text, max(start - 30, 0), start)):
            out.extend((x, 1) for x in run)                             # a list of strings, and nothing joins it
            whole = run[0]
        elif run:
            out.append((whole, len(run)))
        at[start] = whole
    for m in _parts(text, slashed, small):
        x = m[0]
        v = _value(x, slashed) if x[0] in '"\'' else _char(x)
        if small and x[0] in '"\'' and ('{' in x or '$' in x):
            quoted.append((m.start(), x))
        near = run and m.start() - end < 100
        plus = near and (gap.fullmatch(text, end, m.start()) or ext in ('py', 'pyw') and not text[end:m.start()].strip())
        comma = near and small and _LISTED.fullmatch(text, end, m.start())
        if plus and not commas or comma and (commas or len(run) == 1):
            run.append(v)
            commas = bool(comma)
        else:
            close()
            run, commas, start = [v], False, m.start()
        end = m.end()
    close()
    if small:
        out += [(x, 1) for x in _blocks(text)]
        if ext in ('ps1', 'psm1', 'psd1'):
            out += [(x, 1) for x in _long_strings(text)]
        values, grown = {}, {}
        for m in _SETS.finditer(text):                                  # s = "..." and then s = s & "..." again and again
            if m.end() in at:
                values.setdefault(m[1].lower(), []).append(at[m.end()])
                grown[m[1].lower()] = [at[m.end()]]
        for m in (_ADDS_DOT.finditer(text) if ext in _GAPS else _ADDS.finditer(text) if _ADDS_NEAR.search(text) else ()):
            name = m[1].lower()
            if m.end() in at and (m[2] or m[3].lower() == name):
                grown.setdefault(name, []).append(at[m.end()])
        out += [(''.join(v), len(v)) for v in grown.values() if len(v) > 1]
        once = {k: v[0] for k, v in values.items() if len(v) == 1}
        if len(once) > 1:                                               # $a + $b + $c
            for m in itertools.islice((_WORDS_DOT if ext in _GAPS else _WORDS).finditer(text), 2000):
                names = [x.lower() for x in re.findall(r'\$?\w+', m[0])]
                if all(x in once for x in names) and sum(len(once[x]) for x in names) < LAYER:
                    out.append((''.join(once[x] for x in names), len(names)))
        out += _picked(text, slashed)
        out += _cut_out(text, once, ext)
        kind = {'pyw': 'py', 'mjs': 'js', 'cjs': 'js', 'psm1': 'ps1'}.get(ext, ext)
        if once and kind in _FILLED:                                    # f"{a}{b}", `${a}${b}`, "$a$b"
            hole = _FILLED[kind]
            texts = (m[0] for m in _BACKTICKS.finditer(text)) if kind == 'js' else (x for i, x in quoted if (text[max(i - 1, 0):i] in ('f', 'F') if kind == 'py' else x[0] == '"'))
            room = LAYER
            for t in itertools.islice(texts, 5000):
                names = [('$' if kind == 'ps1' else '') + x.lstrip('$').lower() for x in hole.findall(t)]
                if len(names) > 1 and all(x in once for x in names) and (room := room - len(t) - sum(len(once[x]) for x in names)) > 0:
                    out.append((hole.sub(lambda g: once[('$' if kind == 'ps1' else '') + g[1].lstrip('$').lower()], _value(t, slashed)), len(names)))
    return out


def _picked(text, slashed):
    """p = ["sch", "tasks"] and then p[0] + p[1]: what the picked pieces make together."""
    chains = [m[0] for m in itertools.islice(_PICKS.finditer(text), 2000)]
    lists, one = {}, re.compile('|'.join(_BODY[q, bool(slashed)] for q in '"\''), re.I)
    for m in itertools.islice(_LISTS.finditer(text), 200) if chains else ():
        row, i = [], m.end()
        while len(row) < 5000 and (x := one.match(text, i)) and (x[1] or x[2]):
            row.append(_value(x[0], slashed))
            y = _LISTED.match(text, x.end())
            if not y:
                break
            i = y.end()
        lists[m[1].lower()] = row
    out = []
    for x in chains if lists else ():
        picks = [(a.lower(), _number(n)) for a, n in _ONE_PICK.findall(x)]
        if all(a in lists and n < len(lists[a]) for a, n in picks) and sum(len(lists[a][n]) for a, n in picks) < LAYER // 10:
            out.append((''.join(lists[a][n] for a, n in picks), len(picks)))
    return out[:500]


def strings(text, ext):
    """[(what a string in a script says, how many pieces it was in)], as far as the script itself puts the pieces together."""
    return _strings(text, ext)


def batch(text):
    """The text of a batch file with %names% written out where the file itself gave them a value, and the letters picked that
    it picks out of them."""
    env, out, room = {}, [], LAYER
    if '%' not in text and '!' not in text:
        return ''

    def put(m):
        name = m[2].lower()
        v = env.get(name)
        if v is None and (m[3] or m[5]):
            v = _WINDOWS.get(name)
        if v is None:
            return m[0]
        if m[3]:
            a = int(m[3])
            v = v[a:] if a >= 0 or -a <= len(v) else v
            v = v[:int(m[4])] if m[4] else v
        elif m[5]:
            v = re.sub(re.escape(m[5]), lambda _: m[6], v, flags=re.I)
        return v
    for line in itertools.islice(text.splitlines(), 20000):
        for x in _AND.findall(line) if '&' in line and 'set ' in line.lower() else [line]:
            x = _BAT_NAME.sub(put, x[:20000])[:60000]
            m = _BAT_SET.match(x)
            if m:
                env[(m[1] or m[3]).strip().lower()] = (m[2] if m[1] else m[4]).replace('^', '')[:8000]
            out.append(x)
            room -= len(x)
        if room < 0:
            break
    return '\n'.join(out) if env or '~' in text else ''


def written(text):
    """What a batch file writes into other files with "echo", line by line: one text for each file."""
    files = {}
    for line in itertools.islice(text.splitlines(), 20000):
        m = _ECHO.match(line[:8000])
        if m:
            into = None if m[1] else _INTO.search(m[3])
            if m[1] or into:
                files.setdefault((m[2] or into[1]).strip('"').lower(), []).append(re.sub(r'\^(.)', r'\1', m[3][:into.start()] if into else m[3]))
    return ['\n'.join(x) for x in files.values()]


def plain_ahk(text):
    """An AutoHotkey script with its ways to write a quote and to give a name a value written as everywhere else."""
    return text.replace('`"', '""').replace("`'", "''").replace('`%', '%').replace(':=', ' =')


_KNOWN = {}                 # (speed only: what was in the last few scripts; each is asked for its texts and then for its files)


_LARGE = {}                     # the same for the last long script only, until its files have been looked for (carried.py)


def opened(text, ext):
    """(strings(text, ext), what locked.opened() finds with them). A script with words for decrypting is read only once."""
    key = ext, len(text), hash(text)
    had = _KNOWN.get(key) or _LARGE.get(key)
    if had is None:
        said, began = strings(text, ext), time.monotonic()
        found = locked.opened(text, [s for s, _ in said])
        if not locked.may(text) or sum(map(len, found)) > SMALL \
                or time.monotonic() - began > locked.SECONDS / 2:            # (perhaps not all of it, on a busy PC: ask again next time)
            return said, found
        if len(text) > SMALL // 3:
            _LARGE.clear()
            _LARGE[key] = said, found
            return list(said), list(found)
        if len(_KNOWN) >= 32:
            _KNOWN.clear()
        had = _KNOWN[key] = said, found
    return list(had[0]), list(had[1])


def _step(text, ext):
    """[(how, text)] one layer below this text."""
    small, out = len(text) <= SMALL, []
    if ext == 'ahk':
        text = plain_ahk(text)
    low = text.lower() if small else ''                                 # (speed only: which words are there at all)
    sure = ownloop.small_letters(text) if small else ''
    mixes = '^' in sure or 'xor' in sure
    if small and len(list(itertools.islice(_SUMS.finditer(text), 8))) == 8:
        text = _SUMS.sub(_sum, text)
    keys = [bytes([n]) for n in dict.fromkeys(map(_number, _KEY.findall(text))) if 0 < n < 256][:10] if mixes else []
    strings, unlocked = opened(text, ext)
    if mixes and _long_key(text):
        keys += [x.encode() for x, _ in strings if 2 <= len(x) <= 64 and x.isascii()][:20]
    if small and ext in ('bat', 'cmd'):
        t = batch(text)
        if t and t != text:
            out.append(('names for its pieces', t))
        out += [('written line by line', x) for x in written(text) if len(x) > 15]
    backwards = small and ('rev' in sure or '[::-1]' in text or '[-1..' in text or '..0]' in text) and _REVERSED.search(text)
    swaps = []
    if 'replace' in low or small and 'gsub' in text:
        for m in itertools.islice(_SWAPS.finditer(text), 200):
            a = m[1] or m[2][1:-1]
            b = m[3][1:-1] if m[3] else ''
            if a and (len(a) > 1 or not a.isalnum()):
                swaps.append((a, b))
    if 'split' in low:
        for m in itertools.islice(_SPLITS.finditer(text), 200):
            a, b = next(((x[1:-1], (y or '``')[1:-1]) for x, y in ((m[1], m[2]), (m[3], m[4]), (m[5], '')) if x), ('', ''))
            if a:
                swaps.append((a, b))
    swaps = list(dict.fromkeys(swaps))[:20]
    moved = [n if s == '+' else -n for s, n in dict.fromkeys((s, int(n)) for s, n in _MOVED.findall(text)) if 0 < n < 200][:5] if 'chr' in low or 'char' in low else []
    rot = 'rot' in sure and _ROT13.search(text)
    every = sorted({int(next(filter(None, m.groups()))) for m in itertools.islice(_EVERY.finditer(text), 500)})[:4] if small and _EVERY_NEAR.search(text) else []
    if ext in SLASHED and _CODES.search(text):                          # "\\x70\\x6f..."
        out += [('as character codes', x) for m in _parts(text, True, False) if _CODES.search(m[0]) and _is_text(x := _value(m[0], SLASHED[ext])) and len(x) < len(m[0]) / 2]
    for m in itertools.islice(_RUN_AS_CODE[ext in SLASHED].finditer(text), 200) if any(x in sure for x in _RUNS) else ():
        s = re.sub(r'^[^"\']*', '', m[0])
        if (m[1] or m[2]) and len(s) >= 18 and _is_text(x := _value(s, SLASHED.get(ext, ''))):
            out.append(('code in a text', x))
    for s, pieces in strings:
        if len(s) < 16:
            continue
        if pieces > 1 and _is_text(s):
            out.append(('cut into pieces', s))
        if rot and _is_text(s):
            out.append(('with letters moved', codecs.encode(s, 'rot13')))
        out += [('between other letters', x) for n in every for x in (s[a::n] for a in range(n)) if len(x) >= 8 and _TELLS.search(x)]
        for n in moved:
            if len(s) < LAYER and all(0 < ord(c) + n < 0x10000 for c in s[:400]) and _is_text(t := ''.join(chr(max(ord(c) + n, 0) & 0xFFFF) for c in s)):
                out.append(('with letters moved', t))
        ways = [(s, '')]
        if swaps:
            x = s
            for a, b in swaps:
                x = x.replace(a, b) if a != b and len(b) <= len(a) + 20 and x.count(a) * len(b) < LAYER else x
            if x != s:
                ways.append((x, 'with letters swapped'))
                if _is_text(x):
                    out.append(('with letters swapped', x))
        if backwards:
            for x, how in list(ways):
                ways.append((x[::-1], 'backwards'))
                if _is_text(x):
                    out.append(('backwards', x[::-1]))
        for x, how in ways:
            found = _decoded(x, keys)
            out += [(', '.join(y for y in (how, z) if y), t) for z, t in found]
    if '-f' in low and '}' in low:
        for m in _FORMAT.finditer(text):                                # "{1}{0}" -f "b", "a"
            args, i = [], m.end()
            while len(args) < 100 and (x := re.compile(_PLAIN).match(text, i)):
                args.append(_value(x[0], False))
                y = re.compile(r'\s{0,5},\s{0,5}').match(text, x.end())
                if not y:
                    break
                i = y.end()
            order = [int(n) for n in re.findall(r'\d+', m[1])]
            if args and max(order) < len(args):
                out.append(('cut into pieces', ''.join(args[n] for n in order)))
    if small or 'fromcharcode' in text.lower():
        for m in itertools.islice(itertools.chain(_NUMBERS.finditer(text), _OTHER_NUMBERS.finditer(text) if small else ()), 300):
            nums = [_number(x) for x in re.findall(r'0x[0-9a-fA-F]+|\d+', m[0][:LAYER])]
            for n in moved:
                if all(0 < x + n < 0x10000 for x in nums) and _is_text(t := ''.join(chr(x + n) for x in nums)):
                    out.append(('as numbers', t))
            if max(nums) < 256:
                out += _from_bytes(bytes(nums), 'as numbers', keys)
            elif max(nums) < 0x10000:
                t = ''.join(map(chr, nums))
                out += [('as numbers', t)] if _is_text(t) else []
    for b in unlocked:
        how = 'encrypted, with its key beside it'                       # (first: there is room for so many layers only)
        out[:0] = _from_bytes(b, how, keys) + [(how + ', ' + x, t) for x, t in _decoded(b[:LAYER].decode('latin1').strip(), keys)]
    if small:
        had = {x for _, x in out}
        said, bare = [s for s, _ in strings], ownloop._bare(text)
        out += [('put right letter by letter', x) for x in ownloop.commands(text, said, bare) if x not in had]
        out += [('letters put back in order', x) for x in shuffled.commands(text, said, bare) if x not in had]
    return out


def _decoded(s, keys):
    """[(how, text)] of one string that is base64, hex, percent signs or compressed bytes."""
    out = []
    if '%' in s and s.count('%') * 6 > len(s):
        t = unquote(s, errors='replace')
        if t != s and _is_text(t):
            return [('percent signs', t)]
    if _HEX.match(s):
        try:
            out = _from_bytes(bytes.fromhex(re.sub(r'0x|\\x|[^0-9a-fA-F]', '', s)), 'hex', keys)
        except ValueError:
            pass
    if not out and _BASE64.match(s):
        x = re.sub(r'\s', '', s).replace('-', '+').replace('_', '/').rstrip('=')
        if len(x) >= 16 and '=' not in x and len(x) % 4 != 1:
            try:
                out = _from_bytes(base64.b64decode(x + '=' * (-len(x) % 4)), 'base64', keys)
            except (ValueError, binascii.Error):
                pass
    if not out and s[:1] in '\x1fxB\xfd]':                               # bytes written into the script as they are
        try:
            t = readable(_inflated(s.encode('latin1')))
            out = [('compressed', t)] if t else []
        except UnicodeEncodeError:
            pass
    return out


def layers(text, ext='', until=None):
    """[(how it was hidden, text)] of everything hidden in a script, layer by layer. ext: the kind of script. until: a time after
    which no further layer is opened."""
    todo, out, seen, room = [(text, '', 0)], [], {hash(text)}, ROOM
    while todo and len(out) < LAYERS and room > 0:
        t, before, deep = todo.pop(0)
        for how, x in _step(t, ext):
            x = x[:LAYER]
            if hash(x) in seen:
                continue
            seen.add(hash(x))
            how = ', '.join(dict.fromkeys(y for y in (before + ', ' + how).split(', ') if y))
            out.append((how, _NAMES.sub('', x)))
            room -= len(x)
            if deep + 1 < DEPTH and len(x) >= 30:
                todo.append((x, how, deep + 1))
            if room <= 0 or len(out) >= LAYERS:
                break
        if until and time.time() > until:
            break
    return out
