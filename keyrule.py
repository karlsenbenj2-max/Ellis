# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Riza Karlsen
"""Works out a hidden command whose key changes from letter to letter by a rule that stands in the script, whatever the rule is.

The arithmetic of the loop is read (JavaScript, VBScript, PowerShell, Python and the like) and worked out with a small calculator of its own:
whole numbers, + - * / % and the bit signs. There is nothing else in it, so nothing of the script can be run. What a name stands for that gets no
value in the script (the place, the letter as it stands there, the letter that came out) is tried. ownloop.py asks for this last and
checks what comes out (tests/test_key_rules.py)."""
import itertools
import re

RULES, SIGNS, LONGEST = 24, 400, 100_000
WORK, FIRST = 150_000, 400              # steps worked out for one script (about a tenth of a second); letters in which a word has to be
_BITS = (1 << 32) - 1

_SPACE = re.compile(r'(?:[ \t]|_\r?\n)*')
_NUMBER = re.compile(r'(?:0x[0-9a-f]{1,8}|&h[0-9a-f]{1,8}&?|\d{1,10})(?![\w.]*\w)', re.I)
_NAME = re.compile(r'\$?(?:(?:script|global):)?([a-z_]\w{0,60})', re.I)
_TYPE = re.compile(r'\[\s?([a-z][\w.]{0,30})(?:\[\])?\s?\](::)?', re.I)
_SIGN = re.compile(r'-b(?:xor|and|or)\b|-sh[lr]\b|>>>|<<|>>|//|[-+*/%^&|](?![=&|])|(?:xor|mod|and|or)\b|\\', re.I)
_FIRST = re.compile(r'(?<![\w$.\])])((?:\$?[a-z_]\w{0,60}\s{0,3},\s{0,3}){0,3}\$?[a-z_]\w{0,60})(\[[^\]\n]{1,40}\])?\s{0,3}(>>>|<<|>>|//|[-+*/%^&|]|-bxor|-band)?=(?![=~>])', re.I)
_STEP = re.compile(r'(?:(?<![\w$])(\$?[a-z_]\w{0,60})(?:\+\+|\s?\+=\s?1\b(?!\s?[*+\d]))|\+\+(\$?[a-z_]\w{0,60})|\bfor\s{1,3}([a-z_]\w{0,60})\s?=)', re.I)
_OUT = re.compile(r'(?:fromcharcode|fromcodepoint|\bchrw?|\.append|\.push|\.add|\.writebyte|\bbytes)\s?\(\s?\[?|\[char\]\s?(?=[($])|\byield\s', re.I)
_THROUGH = {'int', 'cint', 'clng', 'cbyte', 'floor', 'abs', 'trunc', 'parseint', 'number', 'fix', 'truncate', 'toint32', 'tobyte', 'uint32', 'long', 'byte'}

_LEVEL = {'|': 0, 'or': 0, '-bor': 0, '^': 1, 'xor': 1, '-bxor': 1, '&': 2, 'and': 2, '-band': 2, '<<': 3, '>>': 3, '>>>': 3, '-shl': 3, '-shr': 3,
          '+': 4, '-': 4, '*': 5, '/': 5, '//': 5, '\\': 5, '%': 5, 'mod': 5}
_DOES = {
    0: lambda a, b: lambda s: a(s) | b(s), 1: lambda a, b: lambda s: a(s) ^ b(s), 2: lambda a, b: lambda s: a(s) & b(s),
    '<<': lambda a, b: lambda s: a(s) << (b(s) & 31) & _BITS, '>>': lambda a, b: lambda s: (a(s) & _BITS) >> (b(s) & 31),
    '+': lambda a, b: lambda s: a(s) + b(s), '-': lambda a, b: lambda s: a(s) - b(s), '*': lambda a, b: lambda s: a(s) * b(s),
    '/': lambda a, b: lambda s: a(s) // (b(s) or 1), '%': lambda a, b: lambda s: a(s) % (b(s) or 1)}
_AS = {'>>>': '>>', '-shl': '<<', '-shr': '>>', '//': '/', '\\': '/', 'mod': '%'}


class _No(Exception):
    pass


class _Reader:
    """Reads one calculation from a place in a text; ends where it ends."""

    def __init__(self, text, at):
        self.text, self.at, self.names, self.left = text, at, set(), SIGNS

    def space(self):
        self.at = _SPACE.match(self.text, self.at).end()

    def whole(self, level=0, depth=0):
        self.left -= 1
        if self.left < 0 or depth > 20:
            raise _No
        a = self.one(depth)
        while True:
            self.space()
            m = _SIGN.match(self.text, self.at)
            sign = m and m[0].lower()
            if not m or _LEVEL[sign] < level:
                return a
            self.at = m.end()
            b = self.whole(_LEVEL[sign] + 1, depth + 1)
            n = _LEVEL[sign]
            a = _DOES[n if n < 3 else _AS.get(sign, sign)](a, b)

    def past(self):
        """Goes past a bracket and what is in it."""
        depth, i = 0, self.at
        for i in range(self.at, min(self.at + 300, len(self.text))):
            c = self.text[i]
            depth += (c in '([') - (c in ')]')
            if not depth:
                self.at = i + 1
                return
        raise _No

    def one(self, depth):
        self.space()
        t, i = self.text, self.at
        c = t[i:i + 1]
        if c == '-' or c == '+' or c == '~':
            self.at += 1
            a = self.one(depth + 1) if depth < 20 else None
            if a is None:
                raise _No
            return a if c == '+' else (lambda s: -a(s)) if c == '-' else lambda s: ~a(s)
        if c == '(':
            self.at += 1
            a = self.whole(0, depth + 1)
            self.space()
            if t[self.at:self.at + 1] != ')':
                raise _No
            self.at += 1
            return a
        if m := _NUMBER.match(t, i):
            self.at, x = m.end(), m[0].lower().rstrip('&')
            n = int(x[2:], 16) if x[:2] in ('0x', '&h') else int(x)
            return lambda s: n
        if (m := _TYPE.match(t, i)) and not m[2]:
            self.at = m.end()
            return self.one(depth + 1)
        if m:
            i = m.end()
        m = _NAME.match(t, i)
        if not m:
            raise _No
        name, last, self.at = m[1].lower(), m[1].lower(), m.end()
        letter = False
        while True:                                                     # name.other(...)[...]
            c = t[self.at:self.at + 1]
            if c == '.' and (m := _NAME.match(t, self.at + 1)):
                last, self.at = m[1].lower(), m.end()
                if last in ('length', 'count'):
                    raise _No
            elif c == '(' and last in _THROUGH and not letter:
                self.at += 1
                a = self.whole(0, depth + 1)
                self.space()
                while t[self.at:self.at + 1] not in (')', ''):
                    self.at += 1
                self.at += 1
                return a
            elif c and c in '([':
                self.past()
                letter = True
            else:
                break
        name = '\0' if letter else name                                 # (something out of a list or a text: the letter that has its turn)
        self.names.add(name)
        return lambda s: s[name]


def rules(texts):
    """What the loops in these parts of a script calculate: (steps, ways to a letter with the
    number of steps before them, first values, names without a value, names that change), or None."""
    steps, outs, first, steady = [], [], {}, set()
    for part, t in enumerate(texts):
        for m in itertools.islice(_STEP.finditer(t), 40):
            steady.add((m[1] or m[2] or m[3]).lower().lstrip('$'))
        for m in itertools.islice(_FIRST.finditer(t), 200):
            names = [x.strip().lower().lstrip('$') for x in m[1].split(',')]
            r, values = _Reader(t, m.end()), []
            try:
                for i in range(len(names)):
                    values.append(r.whole())
                    r.space()
                    if i + 1 < len(names):
                        if t[r.at:r.at + 1] != ',':
                            raise _No
                        r.at += 1
            except _No:
                if len(names) < 2 or not values:
                    continue
                names, values = names[-1:], values[:1]                  # ("var a = 1, b = 2" and the like)
            if t[r.at:r.at + 1] in ('"', "'", '[', '{', '('):
                continue
            if m[2]:
                outs.append((values[-1], r.names, (part, m.start())))
            elif not r.names and not m[3]:
                for x, v in zip(names, values):
                    first.setdefault(x, v({}))
            elif not (len(names) == 1 and names[0] in steady):
                if m[3]:
                    sign, name, v = m[3].lower(), names[0], values[0]
                    n = _LEVEL[sign]
                    r.names.add(name)
                    values = [_DOES[n if n < 3 else _AS.get(sign, sign)](lambda s, name=name: s[name], v)]
                steps.append((names, values, r.names, (part, m.start())))
        for m in itertools.islice(_OUT.finditer(t), 40):
            r = _Reader(t, m.end())
            try:
                outs.append((r.whole(), r.names, (part, m.start())))
            except _No:
                pass
    steps = steps[:RULES]
    if not steps or not outs and not first:
        return None
    # only what has to do with a value that changes by itself
    moving = {x for names, _, used, _ in steps for x in names}
    outs = [(f, used, sum(x[3] < at for x in steps)) for f, used, at in outs if used & (moving | {'\0'}) and len(used) < 6][:8]
    known = moving | set(first)
    unknown = sorted({x for _, _, used, _ in steps for x in used} | {x for _, used, _ in outs for x in used})
    unknown = [x for x in unknown if x != '\0' and (x not in known or x in steady)]
    return (steps, outs, first, unknown, sorted(moving)) if len(unknown) < 5 else None


def text(n, found, numbers, good, budget):
    """The text that these numbers are by the rules found, or ''. good(bytes, word) says whether it is one; budget: [steps left]."""
    steps, outs, first, unknown, moving = found
    ways = [(f, before) for f, _, before in outs]                       # (first as the script has it, then the usual ways before and after the steps)
    ways += [(f, k) for x in moving[:8] for f in (lambda s, x=x: s['\0'] ^ s[x], lambda s, x=x: s['\0'] - s[x], lambda s, x=x: s[x]) for k in (0, len(steps))]
    without = [x for x in moving if x not in first]
    starts = [dict(first, **dict.fromkeys(without, k)) for k in ([0, *numbers[:10]] if without else [0])]
    letters = frozenset(b'\t\r\n' + bytes(range(32, 127)))

    def goes(way, before, start, roles, most):
        s = dict.fromkeys((*moving, *unknown, '\0'), 0)
        s.update(start)
        out, bad, p, at = bytearray(), 0, 0, 0
        for at, c in enumerate(n[:most]):
            s['\0'] = c
            for x, role in roles:
                s[x] = at if role == 0 else c if role == 1 else at + 1 if role == 2 else p
            for i, (names, values, _, _) in enumerate(steps):
                if i == before:
                    p = way(s) & 255
                    for x, role in roles:
                        if role == 3:
                            s[x] = p
                new = [v(s) for v in values]
                for x, v in zip(names, new):
                    s[x] = v if -1 << 63 < v < 1 << 63 else v & _BITS
            if before >= len(steps):
                p = way(s) & 255
            out.append(p)
            if p not in letters:
                bad += 1
                if bad > at * 0.03:
                    out = b''
                    break
        budget[0] -= at * (len(steps) + len(roles) + 2)
        return bytes(out)

    for some in (ways[:len(outs)], ways[len(outs):]):
        for roles in itertools.product((0, 1, 2, 3), repeat=len(unknown)):
            roles = list(zip(unknown, roles))
            for start in starts:
                for way, before in some:
                    if budget[0] < 0:
                        return ''
                    budget[0] -= 3 * (len(steps) + len(roles) + 2)
                    try:
                        if all(good(goes(way, before, start, roles, k), True) for k in (FIRST, 10 * FIRST)):
                            t = good(goes(way, before, start, roles, LONGEST), True)
                            if t:
                                return t
                    except (KeyError, OverflowError, ValueError):
                        pass
    return ''
