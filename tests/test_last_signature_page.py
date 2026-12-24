# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Riza Karlsen
"""DETECTIONS.md says what a valid signature takes off a rating. The numbers there are compared with what the engine
does for each group: checked for withdrawal, accepted by Windows without a list to check, and not checked at all.
Nothing is signed or run."""
import os
import re
import unittest

from tests import _env
import engine as E

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
PUBLISHER, OTHER = 'Google LLC', 'Some Software Ltd'


def effect(signer, flags):
    """(points taken off, percentage the heuristic reasons count for) for a valid signature"""
    r = E.new_result('C:\\Users\\me\\Downloads\\tool.exe')
    r['kind'] = 'pe'
    E.add(r, 100, 'test heuristic')
    E.apply_signature(r, 'Valid', signer, 'Authenticode', flags)
    off = -sum(p for p, _, _ in r['reasons'] if p < 0)
    E.finalize(r)
    return off, r['score'] + off


class SignaturePage(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        with open(os.path.join(ROOT, 'DETECTIONS.md'), encoding='utf-8') as f:
            cls.rule = next(x for x in f if x.startswith('- **A valid signature can only lower a score.**'))

    def says(self, pattern):
        m = re.search(pattern, self.rule)
        self.assertIsNotNone(m, 'DETECTIONS.md does not describe this group')
        return tuple(int(x) for x in m.groups())

    def test_checked_for_withdrawal(self):
        self.assertIn(PUBLISHER.lower(), {s.lower() for s in E.TRUSTED_SIGNERS})
        self.assertEqual(self.says(r'could check for withdrawal takes (\d+) points off, and the heuristic reasons '
                                   r'then count for (\d+)%'), effect(OTHER, 'r'))
        self.assertEqual(self.says(r'large publishers it takes (\d+) points off and they count for (\d+)%'),
                         effect(PUBLISHER, 'r'))

    def test_accepted_without_a_list_to_check(self):
        n = self.says(r'accepts a signature but has no list to check .*?takes (\d+) points off and the heuristic '
                      r'reasons count for (\d+)%, or (\d+) points and (\d+)% for those publishers')
        self.assertEqual(n[:2], effect(OTHER, 'o'))
        self.assertEqual(n[2:], effect(PUBLISHER, 'o'))

    def test_accepted_only_without_the_check(self):
        self.assertIn('accepts it only with that check left out, it takes nothing off', self.rule)
        self.assertEqual(effect(OTHER, ''), (0, 100))
        self.assertEqual(effect(PUBLISHER, ''), (0, 100))


if __name__ == '__main__':
    unittest.main()
