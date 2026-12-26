# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Riza Karlsen
"""The script rules are answered through a shortcut (plain text every match must contain, looked for before the
regex runs). The shortcut may only ever save time: it must give the answer the regex gives, on every rule."""
import os
import re
import unittest
from unittest import mock

from tests import _env  # noqa: F401
import engine as E
import yararules

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


def rule_patterns():
    out = {}

    def walk(rx):
        if isinstance(rx, tuple):
            for x in rx:
                walk(x)
        elif isinstance(rx, E.Near):
            for p in rx.plain:
                out[p.pattern] = None
        else:
            out[rx] = None
    for _, _, rx in E.SCRIPT_RULES:
        walk(rx)
    walk(E.DOWNLOAD_AND_STARTS[2])
    return list(out)


def texts():
    """This project's own sources, lower-cased as the scanner does: they hold the rules' words in the rule tables,
    the tests and the documents, next to plenty of text that matches nothing."""
    out = []
    for dp, dn, fn in os.walk(ROOT):
        dn[:] = [d for d in dn if d not in ('.git', 'dist', 'build', '__pycache__', 'node_modules')]
        for n in fn:
            if n.endswith(('.py', '.js', '.md', '.html', '.yar', '.ps1', '.txt')):
                try:
                    with open(os.path.join(dp, n), encoding='utf-8', errors='replace') as f:
                        out.append(f.read(400_000).lower())
                except OSError:
                    pass
    return out


class NeededLiterals(unittest.TestCase):
    def test_only_parts_a_match_must_have_are_used(self):
        self.assertEqual(E.needed_literals('abc'), ('abc',))
        self.assertEqual(E.needed_literals(r'x[ab]\s+'), ('x',))
        self.assertEqual(set(E.needed_literals('abc|xyz')), {'abc', 'xyz'})
        self.assertEqual(E.needed_literals('(foo)+bar?'), ('foo',))       # "ba" is longer than nothing, "foo" wins
        self.assertIsNone(E.needed_literals('a?'))
        self.assertIsNone(E.needed_literals('abc|[xyz]'))                 # one branch has no fixed text
        self.assertIsNone(E.needed_literals('(?i)abc'))                   # case-insensitive: "ABC" has no "abc"
        self.assertEqual(E.needed_literals('a(?i:bc)'), ('a',))           # the group that ignores case is left out
        self.assertIsNone(E.needed_literals('(unclosed'))

    def test_every_match_of_every_rule_contains_one_of_its_pieces(self):
        pats, corpus, matches = rule_patterns(), texts(), 0
        self.assertGreater(len(pats), 50)
        self.assertGreater(len(corpus), 40)
        for p in pats:
            lits = E.needed_literals(p)
            if lits is None:
                continue
            rx = re.compile(p)
            for t in corpus:
                for m in rx.finditer(t):
                    matches += 1
                    self.assertTrue(any(x in m.group(0) for x in lits), (p, m.group(0)[:80], lits))
        self.assertGreater(matches, 500)        # the check above saw real matches, not an empty corpus

    def test_the_shortcut_answers_as_the_regex_does(self):
        corpus = texts()
        for p in rule_patterns():
            rx = re.compile(p)
            for t in corpus:
                seen = {}
                self.assertEqual(E.present(rx, t, seen), rx.search(t) is not None, p)
                self.assertEqual(E.present(rx, t, seen), rx.search(t) is not None, p)     # and from memory
                self.assertEqual(E.present(rx, t), rx.search(t) is not None, p)


class Spots(unittest.TestCase):
    """In a long text only the places around the plain pieces are searched. That must find what a search of all of it finds."""
    def setUp(self):
        p = mock.patch.object(E, 'SPOTS_FROM', 0)
        p.start()
        self.addCleanup(p.stop)

    def test_how_long_a_match_can_be(self):
        for p, want in (('abc', (3, False)), ('a|bcd', (3, False)), (r'a{2,5}\b', (5, False)), (r'a\s{0,9}b', (11, False)), (r'a\s*b', (102, True)), ('a.*b', None),
                        (r'(a)\1', None), ('a(?=b{1,900})', None), ('a(?!bc)', (1, False)), ('(', None)):
            self.assertEqual(E.widest(p), want, p)

    def test_the_same_answer_for_every_rule(self):
        corpus, used = texts(), 0
        # and texts where the pieces stand at the very start and end, close together, cut off and with long blanks between them
        words = sorted({x for p in rule_patterns() for x in E.needed_literals(p) or ()})
        corpus += [' '.join(words), ''.join(words), (' ' * 150).join(words[:200]), ('.' * 700).join(words), '\n'.join(w[:-1] + ' ' + w for w in words)]
        for p in rule_patterns():
            rx, step = re.compile(p), re.compile('(?=(' + p + '))')
            for t in corpus:
                parts = E.spots(rx, t, {})
                if parts is None:
                    continue
                used += 1
                self.assertEqual(any(rx.search(t, a, b) for a, b, _ in parts), rx.search(t) is not None, p)
                self.assertEqual([(m.start(), m.end(1)) for a, b, last in parts for m in step.finditer(t, a, b) if m.start() <= last],
                                 [(m.start(), m.end(1)) for m in step.finditer(t)], p)
        self.assertGreater(used, 2000)


class ChainsStillFound(unittest.TestCase):
    def test_a_chain_is_found_with_and_without_the_memory(self):
        n = E.Near('alpha', (20, 'line'), 'beta')
        for t, want in (('alpha then beta', True), ('beta then alpha', False), ('alpha\nbeta', False),
                        ('alpha' + ' ' * 30 + 'beta', False), ('nothing here', False)):
            self.assertEqual(bool(n.search(t)), want, t)
            self.assertEqual(bool(n.search(t, {})), want, t)

    def test_ordinary_text_is_settled_without_the_slow_scan(self):
        """A script with none of a chain's words must not pay for the look-ahead scan over the whole text."""
        n = E.Near('downloadstring', (300, 'line'), 'invoke-expression')
        calls = []

        class Spy:
            def __init__(self, rx):
                self.rx = rx

            def finditer(self, t):
                calls.append(1)
                return self.rx.finditer(t)
        n.steps = [Spy(s) for s in n.steps]
        self.assertFalse(n.search('print("hello")\n' * 1000))
        self.assertEqual(calls, [])
        self.assertTrue(n.search('downloadstring(x) | invoke-expression'))
        self.assertTrue(calls)


class SameNumbers(unittest.TestCase):
    def test_entropy_is_the_same_number_as_the_slow_way(self):
        import math

        def slow(b):
            n, e = len(b), 0.0
            for i in range(256):
                c = b.count(i)
                if c:
                    e -= c / n * math.log2(c / n)
            return e
        with open(os.path.join(ROOT, 'engine.py'), 'rb') as f:
            text = f.read()
        for b in (b'', b'a', bytes(4096), bytes(range(256)) * 40, text[:70000], text[::-1][:999], os.urandom(50000)):
            self.assertEqual(E.entropy(b), slow(b))

    def test_utf16_words_are_still_found_and_plain_text_is_not_searched_twice(self):
        self.assertEqual(E.contains_any(b'xx w\x00a\x00l\x00l\x00e\x00t\x00 yy', [b'wallet', b'nothere']), ['wallet'])
        self.assertEqual(E.contains_any(b'my wallet.dat here', [b'wallet.dat', b'key4.db']), ['wallet.dat'])
        self.assertEqual(E.contains_any(b'plain text only', [b'wallet']), [])


class OnePass(unittest.TestCase):
    """A large program was searched once for every word of the rules, twice over (ASCII and UTF-16): half of the time it took.
    YARA looks for all of them in one pass. It must find the same words, and Ellis must do without it as well."""
    WORDS = frozenset(E.PUP_WORDS | {n for rule in E.STR_RULES for n in rule[2]})

    @staticmethod
    def slowly(data, words, wide=True):
        return {w for w in words if w in data or wide and w.decode('latin1').encode('utf-16-le') in data}

    def samples(self):
        words, gap = sorted(self.WORDS), os.urandom(50) + bytes(20)
        fill = os.urandom(E.ONE_PASS).lower()
        yield fill
        for part in (words[::3], words[1::3], words[2::3]):
            yield fill + gap.join(part)
            yield gap.join(w.decode('latin1').encode('utf-16-le') for w in part) + fill
        yield fill + b' '.join(w[:-1] for w in words)                                       # all but the last letter
        yield fill + b' '.join(w.decode('latin1').encode('utf-16-le')[:-1] for w in words)  # and without its last zero byte
        yield fill + words[0] + words[1] * 5000 + words[2]

    def both_ways(self):
        yield 'one pass', mock.patch.object(yararules, 'words_in', wraps=yararules.words_in)
        yield 'no answer', mock.patch.object(yararules, 'words_in', return_value=None)
        yield 'no YARA', mock.patch.object(yararules, '_AVAILABLE', False)

    def test_the_same_words_are_found(self):
        for data in self.samples():
            for how, change in self.both_ways():
                with change:
                    for wide in (True, False):
                        self.assertEqual(E.words_in(data, self.WORDS, wide), self.slowly(data, self.WORDS, wide), (how, wide))

    def test_short_words_and_other_alphabets_are_found_too(self):
        other = '\u0434\u0430'.encode()
        for how, change in self.both_ways():
            with change:
                self.assertEqual(E.words_in(bytes(E.ONE_PASS) + b'abc wallet ' + other, {b'abc', b'wallet', other, b'nothere'}), {b'abc', b'wallet', other}, how)

    @unittest.skipUnless(yararules.available(), 'needs yara-python')
    def test_yara_answers_and_all_words_go_in_one_pass(self):
        data = os.urandom(E.ONE_PASS) + b'wallet.dat'
        self.assertEqual(yararules.words_in(data, frozenset({b'wallet.dat', b'key4.db'})), {b'wallet.dat'})
        with mock.patch.object(yararules, 'words_in', wraps=yararules.words_in) as asked:
            E.pup_checks(E.new_result('x.exe'), data)
        self.assertEqual(asked.call_count, 1)

    def test_a_program_and_the_code_of_an_app_are_read_the_same_without_yara(self):
        app = b'a' * E.ONE_PASS + b' '.join(b'"%b"' % w for w in sorted(E._APP_ALL))
        seen = []
        for how, change in self.both_ways():
            with change:
                code = E.AppCode()
                code.feed(app)
                seen.append((code.words, code.marks, ''.join(code.near)))
        self.assertEqual(seen[0][0], set(E._APP_WORDS + E._APP_QUOTED))
        self.assertTrue(seen[0][2])
        self.assertEqual(seen[0], seen[1])
        self.assertEqual(seen[0], seen[2])


if __name__ == '__main__':
    unittest.main()
