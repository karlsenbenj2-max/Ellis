# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Riza Karlsen
"""Reads a command whose letters a script moved to other places and puts back in a loop of its own. Nothing of the script is run.

There are only so many simple ways to move letters: in columns, in blocks, from both ends, in steps, turned round, over several texts, or by
a list of places that stands in the script. Each is tried in both directions, with the few numbers and lists of the script itself. What comes out has to
be readable and to hold a word of a command that was not there before, so an ordinary text gives nothing.
undisguise.py asks for this after its own steps; engine.py rates the text like any other (tests/test_shuffled.py)."""
import itertools
import math
import operator
import re
from collections import Counter

import ownloop as O

LOOK = 400                      # letters of a tried text in which the words are looked for
LONGEST = 20_000                # letters of a text that is tried
TEXTS = 24                      # texts and lists of one script
WORK = 1_500_000                # letters gone through for one script, all tries together (about half a second)
HITS = 6                        # readable orders of one text (a wrong one can put half of the command right)

# where a script takes letters from places that it works out
_IN_PLACES = (r'\[[^\[\]\n"\']{0,40}(?:[-+*/%:]|\bin\b)[^\[\]\n"\']{0,40}\]|\w\[\s?\w{1,20}\[', r'\w\[\s?\$?\w{1,20}\s?\]')
_TAKES = re.compile(
    r'charat\s?\(|charcodeat|\bmid[b$]?\s?\(|strreverse|\bsubstr|\.chars\s?\(|\.reverse\s?\(|\breversed\s?\(|\[array\]::reverse|-join\s?\(?\s?[$\[(]|\bslice\s?\('
    r'|' + _IN_PLACES[0] + r'|\benumerate\s?\(|\bzip\s?\(|' + _IN_PLACES[1])
# (speed only: the same where none of these words is there, and then only the brackets are left to look for)
_TAKES_WORDS = ('charat', 'charcodeat', 'mid', 'reverse', 'substr', '.chars', '-join', 'slice', 'enumerate', 'zip')
_TAKES_PLACES = re.compile('|'.join(_IN_PLACES))
_BACK = re.compile(r'revers|\[::\s?-\s?1|--|\bstep\s{0,3}-|\.\.\s?0|\.\.-', re.I)
_BACK_WORDS = ('rever', '[::', '--', 'tep', '..')                      # (speed only: without any of these _BACK finds nothing)
# ... and puts them together again
_PUTS = re.compile(r'\+=|\bjoin\b|&\s?(?:mid|strrev|\w{1,20}\()|\bappend\s?\(|\.push\s?\(|[\])]\s?[+&]\s?\w|\w\[[^\]\n]{1,40}\]\s?=[^=]|\[[^\]\n]{0,20}::|\bconcat\b|\.\=')
NEAR = 200                      # letters before and after such a place
SHORT = 3000                    # of a script this short all the numbers are taken
# letters that often stand next to each other: in a text that was moved about there are few of them (real texts: more than half)
_USUAL = frozenset((
    'th he in er an re on at en nd ti es or te of ed is it al ar st to nt ng se ha as ou io le ve co me de hi ri ro ic ne ea ra ce li ch ll be ma '
    'si om ur ec ex us ct un pe la ta nc sh il ow rs ad ee em ge id no ol pr ss tr ut wi').split())
# words that ordinary texts hold too: no reason to turn a readable text round
_PLAIN = re.compile(r'(?:func|imp|exec|requi|she|down|sys|app|attr|http|subp|win)', re.I)
_PLACES = re.compile(r'\d{1,5}(?:\s{0,3}[,;:|_~/. -]\s{0,3}\d{1,5}){2,}+\Z')


_PAIRS = re.compile(r'(?:[\[({]\s{0,3}\d{1,5}\s{0,3},\s{0,3}\d{1,5}\s{0,3}[\])}]\s{0,3},?\s{0,5}){3,}+')
_IN_64 = re.compile(r'[A-Za-z0-9+/_=-]{16,}\Z')


_LETTERS = {w: tuple(Counter(w).items()) for w in map(str.lower, O._WORDS)}
_FIRST = {w[:2] for w in _LETTERS}


def _back(o):
    """The other direction of an order."""
    return sorted(range(len(o)), key=o.__getitem__)


def _by_list(n, q):
    """[order] that a list of places gives for n letters: for all of them, for every block, or for the columns."""
    low = min(q)
    if low not in (0, 1) and len(q) < 10 or low < 0 or q == list(range(low, low + len(q))):
        return []
    out = []
    for p in ([x - 1 for x in q], q) if low == 1 else (q,):
        if len(p) >= 10 and max(p) < n:
            out.append(p)                                               # (also letters picked from an alphabet)
    p, k = [x - low for x in q], len(q)
    if low < 2 and sorted(p) == list(range(k)):
        if k == n:
            out.append(_back(p))
        elif k < n:
            for r in p, _back(p):
                o = [b + x for b in range(0, n, k) for x in r if b + x < n]
                c = [x for a in r for x in range(a, n, k)]
                m = -(-n // k)
                d = [x for a in r for x in range(a * m, min(a * m + m, n))]     # whole blocks in another order
                out += [o, _back(o), c, _back(c), d]
    return out


def _swapped(n, pairs):
    """The order after two places at a time were exchanged."""
    o = list(range(n))
    for a, b in pairs:
        if a < n and b < n:
            o[a], o[b] = o[b], o[a]
    return o


def _orders(n, numbers, lists, pairs):
    """The orders in which a loop may take n letters."""
    all_n = range(n)
    for p in pairs:
        yield _swapped(n, p)
        yield _swapped(n, p[::-1])
    for q in lists:
        yield from _by_list(n, q)
    for k in dict.fromkeys([2, *numbers]):
        if 1 < k < n:
            c = [x for a in range(k) for x in all_n[a::k]]              # in columns
            yield _back(c)
            yield c
            yield [x for b in range(0, n, k) for x in all_n[b:b + k][::-1]]
            yield from (all_n[a::k] for a in range(min(k, 12)))         # (the others are there to mislead)
            snake = [x for b in range(0, n, k) for x in all_n[b:b + k][::-1 if b // k % 2 else 1]]
            yield snake                                                 # every second line backwards
            yield _back([snake[x] for x in c])
            if math.gcd(k, n) == 1:
                o = [i * k % n for i in all_n]                          # in steps, round and round
                yield o
                yield _back(o)
            for p in {k, 2 * k - 2} if k > 2 else ():                   # up and down over some rows
                o = sorted(all_n, key=lambda i: min(i % p, p - i % p))
                yield _back(o)
                yield o
    o = [*all_n[1::2], *all_n[::2]]                                     # every second one first
    yield _back(o)
    yield o
    half = [x for pair in zip(all_n, reversed(all_n)) for x in pair][:n]  # from both ends
    yield half
    yield _back(half)
    yield [n - 1 - x for x in half]
    yield [n - 1 - x for x in _back(half)]


def _by_words(s):
    """The order in which every word is turned round where it stands."""
    return [x for m in re.finditer(r'\S+|\s+', s) for x in reversed(range(*m.span()))]


def _together(strings):
    """[(text, how many)] of neighbours that are equally long: a loop may take a letter of each in turn."""
    out, i = [], 0
    while i < len(strings) and len(out) < TEXTS:
        j, n = i + 1, len(strings[i])
        while n > 3 and j < len(strings) and j - i < 40 and len(strings[j]) == n:
            j += 1
        if n > 3 and j < len(strings) and len(strings[j]) == n - 1:     # (the rest of them are one letter shorter)
            j += 1
            while j < len(strings) and j - i < 40 and len(strings[j]) == n - 1:
                j += 1
        if j - i > 1:
            out.append((''.join(strings[i:j]), j - i))
        i = j
    return out


def _from_64(t):
    """The text that base64 stands for when it is readable, or ''."""
    x = t.rstrip('=')
    if '=' in x or not (b := O._bytes_of(x)):
        return ''
    b = bytes(b)
    return O._good(b[::2] if not any(b[1:40:2]) else b, False)


def _new_word(t, had):
    """Whether a text holds a word of a command that was not there before, or begins with one that ordinary texts do not hold."""
    m = O._SEEN.search(t)
    return bool(m) and (any(x[0].lower() not in had for x in O._SEEN.finditer(t)) or m.start() < 2 and not _PLAIN.match(m[0]))


def _reads(s):
    """Whether the letters of a text stand next to each other as they do in language."""
    s = s[:LOOK].lower()
    n = [a + b for a, b in zip(s, s[1:]) if a.isalpha() and b.isalpha()]
    return len(n) > 24 and sum(x in _USUAL for x in n) > 0.55 * len(n)


def _turned(s, numbers):
    """The text with its end put back before its beginning, when a command begins there or a word was cut in two, or ''."""
    n, seam = len(s), s[-12:] + s[:12]
    cut = next((x for x in O._SEEN.finditer(seam) if x.start() < 12 < x.end()), None)
    for k in dict.fromkeys(x for k in [2, *numbers] if 1 < k < n for x in (k, n - k, n // k, n - n // k)):
        m = cut or s[k:k + 2].lower() in _FIRST and O._SEEN.match(s[k:k + 24])
        if m and not _PLAIN.match(m[0]) and (t := O._good((s[k:] + s[:k]).encode('latin1'))):
            return t
    return ''


def _near(bare):
    """The parts of a script (without its data) where it takes letters from places and puts them together."""
    words, out = any(x in bare for x in _TAKES_WORDS), []
    if not words and '[' not in bare:
        return []
    for m in itertools.islice((_TAKES if words else _TAKES_PLACES).finditer(bare), 2000):
        a, z = max(m.start() - NEAR, 0), m.end() + NEAR
        if out and a <= out[-1][1]:
            out[-1][1] = z
        elif len(out) < 40:
            out.append([a, z])
    return [x for a, z in out if _PUTS.search(x := bare[a:z])]


def _lists(text, strings):
    """[[place]] of the script, the longest ones first."""
    rows = [m[0] for m in itertools.islice(O._LIST.finditer(text), TEXTS)]
    rows += [m[0] for m in itertools.islice(O._SHORT_LIST.finditer(text), TEXTS)]
    rows += [s for s in strings if 5 <= len(s) < 6 * LONGEST and _PLACES.match(s)][:TEXTS]
    rows = [tuple(map(O._int, O._ONE.findall(x))) for x in rows]
    rows += [tuple(map(int, s)) for s in strings if 3 <= len(s) <= 10 and s.isdecimal() and s.isascii()][:4]
    return [list(q) for q in sorted(dict.fromkeys(q for q in rows if 3 <= len(q) <= LONGEST), key=len, reverse=True)[:TEXTS]]


def commands(text, strings, bare=None):
    """[text] put in order again. strings: what the strings in the script say, put together as the script does it. bare: ownloop's
    _bare(text), if known."""
    bare = O._QUOTED.sub(' ', O._bare(text) if bare is None else bare).lower()
    near = _near(bare)
    if not near:
        return []
    many = _together(strings)
    strings = list(dict.fromkeys(strings))
    makes = O.makes_letters(bare)
    data = [s for s in strings if 12 <= len(s) <= LONGEST and s.isascii() and len(set(s)) > 7 and not O._LIST.fullmatch(s)]
    # (a list of numbers makes a text only where the script makes letters of numbers)
    lists = _lists(text, strings)
    rows = [q for q in lists if len(q) >= 12 and len(set(q)) < len(q) and max(q) < 256] if makes else []
    several = [s for s, _ in many if 12 <= len(s) <= LONGEST and s.isascii() and len(set(s)) > 7]
    data = [*several, *sorted(data, key=len, reverse=True)[:TEXTS], *rows]
    if not data:
        return []
    numbers = [k for k in dict.fromkeys(map(O._int, itertools.islice(O._ALONE.findall('\n'.join([*near, bare] if len(bare) < SHORT else near)), 3000))) if 1 < k < 1000][:12]
    numbers = list(dict.fromkeys([*(k for _, k in many[:4]), *numbers]))
    pairs = [[(int(a), int(b)) for a, b in re.findall(r'(\d+)\s*,\s*(\d+)', m[0])] for m in itertools.islice(_PAIRS.finditer(text), 4)]
    if any(x in bare for x in _BACK_WORDS) and _BACK.search(bare):
        turned = [s[::-1] for s in data if not isinstance(s, str) or not _reads(s) or _IN_64.match(s)]
    else:
        turned = []
    work, out = WORK, []
    for at, s in enumerate(data + turned):
        row = not isinstance(s, str)
        coded, had, hits = not row and _IN_64.match(s), set(), set()
        if row:
            ways = _orders(len(s), numbers, lists, pairs)
        else:
            t = _turned(s, numbers)
            out += [t] if t else []
            reads = _reads(s) and not coded
            if reads and not lists and not pairs:
                continue
            low = s.lower()
            was = low if at < len(data) else low + '\n' + low[::-1]     # (a word that the script itself shows is not new)
            had, bag = {w for w in _LETTERS if w in was}, Counter(low)  # (moved letters are still the same letters)
            may = [w for w, x in _LETTERS.items() if w not in had and all(bag[c] >= n for c, n in x)]
            if not may and not had and not coded and not makes:
                continue
            if reads:                                 # (only what leaves most letters beside each other)
                ways = itertools.chain((_swapped(len(s), p) for p in pairs), (_swapped(len(s), p[::-1]) for p in pairs), *(_by_list(len(s), q) for q in lists))
            else:
                ways = itertools.chain([_by_words(s)], _orders(len(s), numbers, lists, pairs))
        for o in ways:
            work -= len(o) + LOOK
            if work < 0:
                return out
            if len(o) < 10:
                continue
            some = operator.itemgetter(*o[:LOOK])(s)
            if row:
                hit = O._by_one_number(bytes(some)) and O._by_one_number(bytes(operator.itemgetter(*o)(s)))
            else:
                t = ''.join(some)
                like = t.lower()
                hit = (any(w in like for w in may) or had and like[:2] in _FIRST) and _new_word(t, had) and O._good(''.join(operator.itemgetter(*o)(s)).encode('latin1'))
                if not hit and coded and _from_64(t[:len(t) // 4 * 4] if len(o) > LOOK else t):
                    hit = _from_64(''.join(operator.itemgetter(*o)(s)))
                    hit = hit if O._SEEN.search(hit) else ''
                if not hit and makes:                                   # moved and changed by a number
                    b = t.encode('latin1')
                    hit = not O._good(b, False) and O._by_one_number(b) and O._by_one_number(''.join(operator.itemgetter(*o)(s)).encode('latin1'))
            if hit and hit not in hits:
                out.append(hit)
                hits.add(hit)
                if len(hits) == HITS:
                    break
    return list(dict.fromkeys(out))
