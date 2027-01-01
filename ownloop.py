# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Riza Karlsen
"""Reads a command that a script puts right in a loop of its own, letter by letter, whatever the loop looks like. Nothing of the script is run.

A text in which every letter was changed by the same number keeps something: how far each letter is from the next. So the distances
within words that commands are made of are looked for, and where they are found the number follows from them. Numbers that grow with the
place, change by a list or are multiplied are taken off first, with the few numbers that stand in the script itself.
What comes out has to be readable from beginning to end and to hold such a word, so an ordinary list of numbers gives nothing.
undisguise.py asks for this after its own steps; engine.py rates the text like any other (tests/test_own_loops.py)."""
import base64
import binascii
import itertools
import math
import re

import keyrule

LOOK = 400                      # letters of one text in which the words are looked for
WORK = 400_000                  # letters gone through for one script, all tries together (about half a second)
TEXTS = 30                      # texts and lists of one script
NEAR = 400                      # letters before and after the place where a script makes a letter of a number

_WORDS = [x.replace('~~', '') for x in (
    'power~~shell', 'pwsh ', 'cmd.e~~xe', 'cmd /', 'ms~~hta', 'rundl~~l32', 'regsv~~r32', 'cert~~util', 'bits~~admin', 'sch~~tasks', 'wscr~~ipt', 'cscr~~ipt',
    'vss~~admin', 'wb~~admin', 'bcd~~edit', 'netsh ', 'msie~~xec', 'wmic ', 'curl ', 'wget ', 'reg add', 'reg delete', 'reg save', 'net user', 'net stop', 'net localgroup',
    'sc stop', 'sc config', 'sc create', 'sc delete', 'http://', 'https://', 'create~~object', 'active~~xobject', 'invoke-', 'new-object', 'start-process',
    'down~~load', 'shell', 'system32', 'appdata', '%temp%', '$env:', 'subpro~~cess', 'os.sys~~tem', 'import ', 'require(', 'function', 'frombase64', 'execute',
    'eval(', 'taskkill', 'attrib ', 'add-mp', 'set-mp', 'windows\\')]
# where a script makes letters of numbers, and what it may do to them there
_MAKES = re.compile(r'fromcharcode|fromcodepoint|\bchr[wb$]?\s?\(|\[char(?:\[\])?\]|\bstring\.char\b|:char\(|\bbytes\(|\bbytearray\(|\.getstring\(|\.chr\b|\bpack\s?\(|\bchr\b', re.I)
_MADE = ('chr', 'char', 'fromcodepoint', 'bytes(', 'bytearray(', '.getstring(', 'pack')      # (speed only: without any of these _MAKES finds nothing)
_OF_LETTERS = re.compile(r'charcodeat|codepointat|\basc[wb]?\s?\(|\bord\s?\(|\[int\]\s?\[?|\[byte|\[char|getbytes|toarray|bytearray|encode\(|:byte\(|\bbytes\(|unpack', re.I)
_WORKS = re.compile(r'\^|xor|[\w)\]]\s?[-+*/%]\s?[\w($]|\bmod\b|charat|\bmid\(|indexof|translate|maketrans|\bstep\b', re.I)
_ODD = re.compile(r'[^\w\s.,:/\\\'"-]')
_NUM = r'(?:0x[0-9a-f]{1,4}|&h[0-9a-f]{1,4}&?|\d{1,5})'
_LIST = re.compile(r'(?<![\w.])-?(?:' + _NUM + r'[ \t]{0,3}(?:[,;:|_~/.#*-]|[ \t])[ \t]{0,3}(?:_?\r?\n[ \t]{0,40})?-?){9,}+(?:' + _NUM + ')?', re.I)
_ONE = re.compile(_NUM, re.I)
_SIGNED = re.compile('-?' + _NUM, re.I)
_SHORT_LIST = re.compile(r'(?<=[(\[{])\s{0,5}(?:' + _NUM + r'\s{0,3},\s{0,5}){1,63}+' + _NUM + r'(?=\s{0,5}[)\]}])', re.I)
_ALONE = re.compile(r'(?<![\w.])' + _NUM + r'(?![\w.])', re.I)
_QUOTED = re.compile(r'"[^"\n]*+"|\'[^\'\n]*+\'')
_BASE64 = re.compile(r'[A-Za-z0-9+/_-]{12,}={0,2}\Z')
_HEX = re.compile(r'(?:(?:0x|\\x|%)?[0-9a-fA-F]{2}[\s,:;|-]{0,2}){9,}\Z')

_LOOSE = re.compile(r'[^\d\s"\']{0,6}(?:\d{1,5}[^\d\s"\']{1,6}){11,}\d{0,5}')
_TOKENS = re.compile(r'(?:[0-9a-z]{1,8}[,;:|_~/. -]){11,}[0-9a-z]{0,8}\Z', re.I)
_BACK = re.compile(r'--|\bstep\s{0,3}-|-\s?=?\s?1\b|revers|\.\.\s?0|downto', re.I)

_NO_CASE = bytes(n & 0xDF for n in range(256))
_apart_x = lambda b: bytes(x ^ y for x, y in zip(b, b[1:]))
_FORMS = {f(w) for w in _WORDS for f in (str.lower, str.upper, str.title)}
_AWAY = lambda b: bytes([(y - x) & 255 for x, y in zip(b, b[1:])])
_X = re.compile(b'|'.join(re.escape(x) for x in sorted({_apart_x(w.encode()).translate(_NO_CASE) for w in _WORDS}, key=len, reverse=True)))
_S = re.compile(b'|'.join(re.escape(x) for x in sorted({_AWAY(w.encode()) for w in _FORMS}, key=len, reverse=True)))
_SEEN = re.compile('|'.join((r'(?<![a-z])' if w[0].isalpha() else '') + re.escape(w) for w in _WORDS), re.I)      # (not by chance in the middle of letters)
_GOOD = frozenset(b'\t\r\n' + bytes(range(32, 127)))
_GOOD_BYTES = bytes(_GOOD)
_TURNED = [bytes((n >> k | n << 8 - k) & 255 for n in range(256)) for k in range(1, 8)]


def small_letters(text):
    """The text in small letters, for a quick look whether a word is there at all before a pattern with re.I looks for it: what such a
    pattern takes for an "i" or an "s" is one here too. (For re.I the dotted capital I, the i without a dot and the long s are letters of a to z.)"""
    low = text.lower()
    return low if text.isascii() else low.replace('\u0131', 'i').replace('\u017f', 's').replace('\u0307', '')


def makes_letters(text):
    """Whether a script makes letters of numbers anywhere."""
    low = small_letters(text)
    return any(x in low for x in _MADE) and bool(_MAKES.search(text))


def seen(text):
    """_SEEN.search, asked only when one of the words is there at all."""
    low = small_letters(text)
    return _SEEN.search(text) if any(w in low for w in _WORDS) else None


def _int(x):
    x = x.lower().rstrip('&')
    return int(x[2:], 16) if x[:2] in ('0x', '&h') else int(x)


def _good(b, word=True):
    """The text these bytes are when it is one from beginning to end and holds a word of a command, or ''."""
    if len(b) < 10 or len(b) - len(b.translate(None, _GOOD_BYTES)) < 0.97 * len(b):
        return ''
    t = b.decode('latin1')
    return t if not word or seen(t) else ''


def _narrow(n):
    """[bytes] for a list of numbers: as they are, or moved together when they are larger."""
    a, z = min(n), max(n)
    if a >= 0 and z < 256:
        out = [bytes(n)]
    elif z - a < 256:
        out = [bytes(x - a for x in n)]
    else:
        out = [bytes(x & 255 for x in n)] if a >= 0 and a >> 8 == z >> 8 else []
    m = math.gcd(*(x - a for x in n))
    if m > 1 and (z - a) // m < 256:                                    # every one was multiplied
        out.append(bytes((x - a) // m for x in n))
    return out


def _by_one_number(b):
    """The text that comes out when one number, whichever, is taken off every byte, or ''."""
    if len(b) > 40 and len(set(b[1:400:2])) == 1:                       # (two bytes for a letter)
        b = b[::2]
    head = b[:LOOK]
    n = int.from_bytes(head, 'big')
    m = _X.search((n ^ n >> 8).to_bytes(len(head), 'big')[1:].translate(_NO_CASE))
    if m:
        for w in _WORDS:
            if _apart_x(w.encode()).translate(_NO_CASE) == m[0]:
                for k in {b[m.start()] ^ ord(w[0]), b[m.start()] ^ ord(w[0].upper())}:
                    t = _good(bytes(x ^ k for x in b))
                    if t:
                        return t
    m = _S.search(_AWAY(head))
    if m:
        for w in _FORMS:
            if _AWAY(w.encode()) == m[0]:
                k = b[m.start()] - ord(w[0])
                t = _good(bytes((x - k) & 255 for x in b))
                if t:
                    return t
    return ''


def _rolled(n, letters):
    """The texts in which each letter was changed by the one before. The first one was changed by a number that stands in the script."""
    out = []
    for f in (lambda x, y: x ^ y), (lambda x, y: x - y & 255):
        rest = bytes(map(f, n[1:], n))
        first = [bytes([x]) for x in dict.fromkeys(f(n[0], k) & 255 for k in letters) if chr(x).isalnum() or chr(x) in '"%$&<']
        out += filter(None, (_good(x + rest) for x in first)) if all(x in _GOOD for x in rest[:12]) else ()
        t = '' if out else _by_one_number(rest)
        if t:
            out.append(t)
    return out


def _grown(n, numbers):
    """The text when the number grows by itself from letter to letter: k = (k * a + b) mod m, each of them a number in the script."""
    head, small = n[:24], [k for k in numbers if k < 65536][:9]
    ends = dict.fromkeys([256, *(k for k in numbers if k > 32)][:6])
    for a, b, m in itertools.product([1, *small], [0, *small], ends):
        if a == 1 and not b or a >= m or b >= m:
            continue
        for k0 in small:
            for less in False, True:
                for late in False, True:
                    k = (k0 * a + b) % m if late else k0
                    for c in head:
                        if ((c - k if less else c ^ k) & 255) not in _GOOD:
                            break
                        k = (k * a + b) % m
                    else:
                        k, out = (k0 * a + b) % m if late else k0, bytearray()
                        for at, c in enumerate(n[:1_000_000]):
                            out.append((c - k if less else c ^ k) & 255)
                            k = (k * a + b) % m
                            if at == 80 and not _good(bytes(out[:80]), False):
                                break
                        t = _good(bytes(out))
                        if t:
                            return t
    return ''


def _tries(n, numbers, lists):
    """The list with what a loop may have added on the way taken off again, one way after the other."""
    size = range(len(n))
    yield n
    yield [x - i for x, i in zip(n, size)]
    yield [x + i for x, i in zip(n, size)]
    yield [255 - x for x in n]
    for q in lists:
        yield [x ^ k for x, k in zip(n, itertools.cycle(q))]
        yield [x - k for x, k in zip(n, itertools.cycle(q))]
        yield [x + k for x, k in zip(n, itertools.cycle(q))]
    for s in dict.fromkeys([0, 1, *numbers]):
        yield [x ^ (i + s & 255) for x, i in zip(n, size)]
    for k in numbers:
        yield [x - k for x in n]                                        # (then the other kind of number is found by itself)
        yield [x ^ k for x in n]
    if max(n) < 256 and min(n) >= 0:
        yield list(itertools.accumulate(n, lambda x, y: x ^ y))         # each changed by the letter before
        yield list(itertools.accumulate(n, lambda x, y: x + y & 255))
        for table in _TURNED:
            yield list(bytes(n).translate(table))
    for k in numbers:
        if k > 1:
            yield [x ^ i % k for x, i in zip(n, size)]
            yield [x - i % k for x, i in zip(n, size)]
            yield [x + i % k for x, i in zip(n, size)]
            yield [x ^ (i * k & 255) for x, i in zip(n, size)]
            yield [(x - i * k) & 255 for x, i in zip(n, size)]
            yield [(x + i * k) & 255 for x, i in zip(n, size)]
        yield [(x ^ k) - i for x, i in zip(n, size)]
        yield [(x ^ k) + i for x, i in zip(n, size)]
        for s in numbers:
            if s != k and s > 1:
                yield [x ^ (i % s + k) for x, i in zip(n, size)]
                yield [x ^ (i * s + k & 255) for x, i in zip(n, size)]
    for q in lists:
        for at in range(1, min(len(q), 32)):                            # the list of keys begins somewhere in the middle
            yield [x ^ k for x, k in zip(n, itertools.cycle(q[at:] + q[:at]))]
            yield [x - k for x, k in zip(n, itertools.cycle(q[at:] + q[:at]))]


def _bare(text):
    """The script without its data: long lists and long texts are left out."""
    return _LIST.sub(' ', _QUOTED.sub(lambda m: m[0] if len(m[0]) < 40 else '""', text))


def _places(text):
    """The parts of a script (without its data) around the places where it works on numbers and makes letters of them."""
    out = []
    for m in itertools.islice(_MAKES.finditer(text), 2000):
        a, z = max(m.start() - NEAR, 0), m.end() + NEAR
        if out and a <= out[-1][1]:
            out[-1][1] = z
        elif len(out) < 40:
            out.append([a, z])
    return [x for a, z in out if _WORKS.search(_QUOTED.sub(' ', x := text[a:z]))]


def _alphabets(strings):
    """[(from, to)] of the texts of a script that are two orders of the same number of letters."""
    rows = [s for s in strings if 20 <= len(s) <= 100 and len(set(s)) == len(s)][:6]
    return [(a, b) for a, b in itertools.permutations(rows, 2) if len(a) == len(b)]


def _bytes_of(s):
    """The numbers that a text of hex or base64 stands for, or None."""
    if _HEX.match(s):
        return list(bytes.fromhex(x)) if len(x := re.sub(r'0x|\\x|[^0-9a-fA-F]', '', s)) % 2 == 0 else None
    if _BASE64.match(s):
        x = s.replace('-', '+').replace('_', '/').rstrip('=')
        if len(x) % 4 != 1:
            try:
                return list(base64.b64decode(x + '=' * (-len(x) % 4)))
            except (ValueError, binascii.Error):
                pass
    return None


def commands(text, strings, bare=None):
    """[text] put right again. strings: what the strings in the script say, put together as the script does it. bare: _bare(text), if known."""
    pairs = _alphabets(dict.fromkeys(strings))
    if not pairs and not makes_letters(text):
        return []
    bare = _bare(text) if bare is None else bare
    places = _places(bare)
    if not places and not pairs:
        return []
    out, data = [], []
    letters = any(map(_OF_LETTERS.search, places))
    for m in itertools.islice(_LIST.finditer(text), TEXTS):
        signed = ',' in m[0] or not re.search(r'\d\s*-\s*\d', m[0])
        data.append([int(x[1:]) * -1 if x[0] == '-' else _int(x) for x in (_SIGNED if signed else _ONE).findall(m[0])])
    strings = list(dict.fromkeys(strings))
    rest = _QUOTED.sub(' ', '\n'.join((*places, bare[:20000])))         # (the numbers of the loop first)
    wide = [n for n in dict.fromkeys(map(_int, itertools.islice(_ALONE.findall(rest), 5000))) if 0 < n]
    numbers = [n for n in wide if n < 256][:14]
    for s in strings:
        if len(data) >= 2 * TEXTS:
            break
        if len(s) < 10 or s.isalpha() and len(s) < 40 or seen(s):
            continue
        n = _bytes_of(s)
        if n:
            data.append(n)
        elif _LIST.fullmatch(s) and len(s) > 20:
            data.append([_int(x) for x in _ONE.findall(s)])
        if _LOOSE.fullmatch(s):
            data.append([int(x) for x in re.findall(r'\d+', s)])
        if _TOKENS.match(s) and len(s) < 100_000:
            row = re.findall(r'[0-9a-z]+', s, re.I)
            for base in dict.fromkeys([2, 8, 16, *(k for k in numbers if 2 < k < 37 and k != 10)][:6]):
                try:
                    if max(x := [int(y, base) for y in row]) < 1 << 24:
                        data.append(x)
                except ValueError:
                    continue
        # (a text that somebody can read has spaces between its words, and no other signs to speak of)
        if letters and max(s) < '\u0800' and not (n and len(s) > 400) and s.count(' ') * 12 < len(s) and _ODD.search(s):
            data.append(list(map(ord, s)))
        for a, b in pairs:
            if s not in (a, b):
                x = s.translate(str.maketrans(a, b))
                y = _bytes_of(x)
                t = _good(x.encode('latin1', 'replace')) or y and _good(bytes(y))
                if t:
                    out.append(t)
    if not data or not places:
        return out
    lists = [[_int(x) for x in _ONE.findall(m[0])] for m in itertools.islice(_SHORT_LIST.finditer(text), 6)]
    lists += [list(s.encode()) for s in strings if 2 <= len(s) <= 64 and s.isascii()][:8]
    work = WORK
    data = [n for n in data if len(n) >= 10]
    if any(map(_BACK.search, places)):
        data += [n[::-1] for n in data]
    ways, rule, left = {}, False, None
    for first, i in itertools.product((True, False), range(len(data))):  # the usual ways for every text, then all the others
        n = data[i]
        if n is None:
            continue
        head, hit = n[:LOOK], ''
        if first and min(n) >= 0 and max(n) < 256:
            rolled = _rolled(n, [0, *numbers])
            work -= 2 * len(head) + 200
            if rolled:
                out += rolled
                data[i] = None
                continue
        if first:
            ways[i] = enumerate(_tries(head, numbers, lists))
        for at, tried in itertools.islice(ways[i], 8) if first else ways[i]:
            work -= len(head) + 100
            hit = next(filter(None, map(_by_one_number, _narrow(tried))), '')
            if hit or work < 0:
                break
        if hit and len(n) > LOOK:                                       # the same for the whole of it
            whole = next(itertools.islice(_tries(n[:1_000_000], numbers, lists), at, None))
            hit = next(filter(None, map(_by_one_number, _narrow(whole))), hit)
        if not hit and not first and min(n) >= 0 and work > 0:
            work -= 10_000
            hit = _grown(n, wide[:12])
            if not hit:                                                 # (last: the rule as it stands in the script)
                if rule is False:
                    rule, left = keyrule.rules(places), [keyrule.WORK]
                hit = keyrule.text(n, rule, wide, _good, left) if rule else ''
        if hit:
            out.append(hit)
            data[i] = None
        if work < 0:
            break
    return list(dict.fromkeys(out))
