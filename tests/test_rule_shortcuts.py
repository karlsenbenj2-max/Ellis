# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Riza Karlsen
"""The shortcuts that look for the rules' patterns part by part, and for all their plain pieces in one pass, may only save time:
the answer is always that of the plain search. Tried on rows made of the patterns' own pieces. Nothing here is run."""
import random
import re
import unittest
from unittest import mock

from tests import _env  # noqa: F401
import engine as E
import coderules as C
import locked
import undisguise as U
import yararules

try:
    from re import _parser as sp, _constants as sc
except ImportError:                                 # Python before 3.11
    import sre_parse as sp, sre_constants as sc

REPEATS = {sc.MAX_REPEAT, sc.MIN_REPEAT, getattr(sc, 'POSSESSIVE_REPEAT', None)}


def patterns():
    out = {}

    def walk(rx):
        if isinstance(rx, tuple):
            for x in rx:
                walk(x)
        elif isinstance(rx, E.Near):
            out.update((p.pattern, None) for p in getattr(rx, 'plain', rx.parts) if p.pattern not in E.Near.slow)
        else:
            out[re.compile(rx).pattern] = None
    for rule in E.SCRIPT_RULES + [E.DOWNLOAD_AND_STARTS, (0, '', E.SCRIPT_FETCHED)] + list(C.RULES) + list(C.PY_RULES) + list(C.JS_RULES):
        walk(rule[2])
    return list(out)


def sample(seq, rnd):
    """A text that a parsed pattern is likely to match (what it looks at beside itself is left out)."""
    out = ''
    for op, av in seq:
        if op is sc.LITERAL:
            out += chr(av)
        elif op is sc.SUBPATTERN:
            out += sample(av[3], rnd)
        elif op is sc.BRANCH:
            out += sample(rnd.choice(av[1]), rnd)
        elif op in REPEATS:
            n = rnd.choice((av[0], av[0], min(av[0] + 1, int(av[1])), min(av[0] + rnd.randint(0, 120), int(av[1]))))
            out += ''.join(sample(av[2], rnd) for _ in range(min(n, 400)))
        elif op is getattr(sc, 'ATOMIC_GROUP', None):
            out += sample(av, rnd)
        elif op in (sc.IN, sc.ANY, sc.NOT_LITERAL):
            rx = [(op, av)] if op is not sc.IN else av
            plain = [chr(v) for o, v in rx if o is sc.LITERAL]
            out += rnd.choice(plain) if plain and (not rx or rx[0][0] is not sc.NEGATE) else rnd.choice('a1 \n"x.')
    return out


def rows(pats, rnd, many):
    """Long texts of such samples, whole and damaged, with other letters and long blanks between them."""
    trees = [sp.parse(p) for p in pats]
    between = (' ', '\n', '', ' ' * 99, ' ' * 100, '\t' * 50 + '\n' * 51, ' ', '; ', '|', '"', 'abc def ', '.' * 700, '\u0130\u0131\u017f\u212a', '\ud800', '\0', '\u3000' * 101)
    for _ in range(many):
        out = []
        for tree in rnd.sample(trees, 12):
            x = sample(tree, rnd)[:1500]
            how = rnd.randrange(4)
            out.append(x if how < 2 else x[:-1] if how == 2 else x[1:])
            out.append(rnd.choice(between))
        yield ''.join(out)


class Parts(unittest.TestCase):
    def test_what_the_parts_are(self):
        for p, want in (('a|b', ['a', 'b']), (r'a\|b', [r'a\|b']), ('[|]|c', ['[|]', 'c']), ('[]|]|c', ['[]|]', 'c']), ('[^]|]|c', ['[^]|]', 'c']), (r'[\]|]|c', [r'[\]|]', 'c']),
                        ('(a|b)c|d', ['(a|b)c', 'd']), ('(?:a|b)', ['(?:a|b)']), ('(?<!x|y)a|b', ['(?<!x|y)a', 'b']), ('a|', ['a', '']), (r'(a)\1|b', [r'(a)\1|b']), ('(?i)a|b', ['(?i)a|b']),
                        ('(?P<n>a)|(?P=n)', ['(?P<n>a)|(?P=n)'])):
            self.assertEqual(E.branches(p), want, p)
        for p in patterns():
            self.assertEqual('|'.join(E.branches(p)), p)
            for x in E.branches(p):
                re.compile(x)

    def test_pieces_that_stand_side_by_side_are_one(self):
        self.assertEqual(E.needed_literals(r'\bi(?:wr|rm)\b'), ('irm', 'iwr'))
        self.assertEqual(E.needed_literals('a(?:b|)c'), ('abc', 'ac'))
        self.assertIsNone(E.needed_literals('(?:a|)'))


class SameAnswer(unittest.TestCase):
    def test_on_rows_made_of_the_patterns_pieces(self):
        pats, rnd = patterns(), random.Random(7)
        rxs = [(re.compile(p), None if re.search(r'\\[1-9]', p) else re.compile('(?=(' + p + '))')) for p in pats]     # (one more group would change what \1 means)
        found = parts = 0
        with mock.patch.object(E, 'APART_FROM', 0):
            for t in rows(pats, rnd, 120):
                seen = {}
                for rx, step in rnd.sample(rxs, 120):
                    want = rx.search(t) is not None
                    found += want
                    self.assertEqual((E.present(rx, t, seen), E.present(rx, t)), (want, want), rx.pattern)
                    near = E.spots(rx, t, seen, 0)
                    if near is not None and step:
                        parts += 1
                        self.assertEqual([(m.start(), m.end(1)) for a, b, last in near for m in step.finditer(t, a, b) if m.start() <= last], [(m.start(), m.end(1)) for m in step.finditer(t)], rx.pattern)
        self.assertGreater(found, 300)
        self.assertGreater(parts, 300)

    def test_every_pattern_finds_its_own_sample(self):
        rnd, found = random.Random(8), 0
        with mock.patch.object(E, 'APART_FROM', 0):
            for p in patterns():
                rx, tree = re.compile(p), sp.parse(p)
                for _ in range(6):
                    t = rnd.choice(('', 'x' * 900 + ' ')) + sample(tree, rnd)[:3000] + rnd.choice(('', ' ', '\n', ' ' + 'y' * 900))
                    want = rx.search(t) is not None
                    found += want
                    self.assertEqual(E.present(rx, t, {}), want, p)
        self.assertGreater(found, 1000)

    def test_rules_with_and_without_the_one_pass(self):
        rules = E.SCRIPT_RULES + list(C.RULES) + list(C.PY_RULES) + list(C.JS_RULES)
        pats, hits, used = patterns(), 0, 0
        for t in rows(pats, random.Random(9), 120):
            a, b = {}, {}
            with mock.patch.object(yararules, 'words_in', return_value=None):
                plain = [bool(E.rule_hit(x[2], t, a)) for x in rules]
            self.assertEqual([bool(E.rule_hit(x[2], t, b)) for x in rules], plain)
            self.assertEqual([bool(E.rule_hit(x[2], t)) for x in rules], plain)
            hits, used = hits + sum(plain), used + bool(b.get(('words',), ((),))[0])
        self.assertGreater(hits, 40)
        if yararules.available():
            self.assertGreater(used, 10)

    def test_long_blanks(self):
        rnd = random.Random(10)
        for n in (*range(95, 106), 149, 150, 151, 260):
            for _ in range(60):
                t = 'x' * rnd.randrange(130) + ''.join(rnd.choice(' \t\n\u00a0\u3000') for _ in range(n)) + 'y' * rnd.randrange(130)
                seen = {}
                E.spots(re.compile(r'x\s*y'), t, seen, 0)
                self.assertEqual(seen['blanks'], n >= 100, n)


class OnceOnly(unittest.TestCase):
    def test_a_script_is_taken_apart_once(self):
        text = 'import base64\nkey = "0123456789abcdef"\ndata = "' + 'QUJD' * 20 + '"\nprint(aes, key, data)\n'
        U._KNOWN.clear()
        want = U._strings(text, 'py'), locked.opened(text, [s for s, _ in U._strings(text, 'py')])
        first = U.opened(text, 'py')
        self.assertEqual((list(first[0]), list(first[1])), want)
        first[0].clear()                            # (what a caller does with its list is its own affair)
        with mock.patch.object(U, '_strings', side_effect=AssertionError):
            again = U.opened(text, 'py')
        self.assertEqual((list(again[0]), list(again[1])), want)


if __name__ == '__main__':
    unittest.main()
