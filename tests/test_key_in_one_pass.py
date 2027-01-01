# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Riza Karlsen
"""Large texts of nothing special are checked without going over the same letters again and again. What is counted here are steps, not
seconds: the slow patterns are stood in for by ones that count how often they are asked."""
import random
import unittest

import coderules
import undisguise as U

P = lambda s: s.replace('~~', '')


class Counted:
    """A pattern that notes how often it is searched for."""

    def __init__(self, rx):
        self.rx, self.asked, self.pattern, self.flags = rx, 0, rx.pattern, rx.flags

    def search(self, *a):
        self.asked += 1
        return self.rx.search(*a)

    def finditer(self, *a):
        self.asked += 1
        return self.rx.finditer(*a)


class Steps(unittest.TestCase):
    def counted(self, module, name, run):
        real = getattr(module, name)
        stand_in = Counted(real)
        setattr(module, name, stand_in)
        try:
            run()
        finally:
            setattr(module, name, real)
        return stand_in.asked

    def test_carets_are_not_read_eighty_letters_far_each(self):
        text = 'a^b c ' * 5000
        self.assertEqual(self.counted(U, '_LONG_KEY', lambda: U._step(text, 'bat')), 0)

    def test_pieces_are_only_looked_for_where_one_can_be(self):
        text = '$a = "first"\n$b = "second"\n' + '$c = $a + $b\n' * 500
        self.assertEqual(self.counted(U, '_CUTS', lambda: U._cut_out(text.lower(), {'a': 'first', 'b': 'second'}, 'ps1')), 0)

    def test_the_rules_for_c_sharp_ask_for_their_words_first(self):
        self.assertEqual(self.counted(coderules, 'CS_CODE', lambda: coderules.csharp_signs('set total=1\n' * 2000)), 0)

    def test_the_answer_for_a_long_key_is_the_same(self):
        words = ['^', '%', 'mod', P('x~~or'), P('-bx~~or'), 'cycle', 'cycle(', 'MOD', ' ', ' ', 'a', '_', '\n', '(', '-', 'b', 'x' * 30, '.' * 76, 'm', 'od', '\u017f']
        rnd, yes = random.Random(3), 0
        for _ in range(30_000):
            text = ''.join(rnd.choice(words) for _ in range(rnd.randrange(1, 14)))
            want = bool(U._LONG_KEY.search(text))
            self.assertIs(U._long_key(text), want, ascii(text))
            yes += want
        self.assertGreater(yes, 2000)

    def test_the_edges_of_a_long_key(self):
        for gap, want in ((79, True), (80, True), (81, False)):
            self.assertIs(U._long_key('^' + ' ' * gap + '%'), want, gap)
            self.assertIs(U._long_key('cycle(' + ' ' * gap + '^'), want, gap)
        self.assertFalse(U._long_key('^ \n %'))
        self.assertFalse(U._long_key(P('x~~ormod')))


if __name__ == '__main__':
    unittest.main()
