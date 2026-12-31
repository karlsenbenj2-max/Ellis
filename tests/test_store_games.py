# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Riza Karlsen
"""Gatekeeper asks about programs it cannot read, but not about a Microsoft Store game that Windows keeps closed to everybody.
Every condition is needed, so that no other program can pose as one. Nothing real is started, paused or closed here."""
import os
import sys
import unittest
from unittest import mock

from tests import _env
from tests.test_gatekeeper import wait_for
from tests.test_deep_gatekeeper_more import Gated
import gatekeeper as GK
import storeapp as T

PACKAGE = 'Example.Game_1.0.0.0_x64__0123456789abc'
UNREAD = {'level': 'low', 'verdict': 'Low risk', 'score': 0, 'error': 'Permission denied'}


class Conditions(unittest.TestCase):
    def setUp(self):
        self.tmp = _env.work_dir('store')
        self.addCleanup(_env.remove_tree, self.tmp)
        self.game = os.path.join(self.tmp, 'Game', 'game.exe')
        os.makedirs(os.path.dirname(self.game))
        with open(self.game, 'wb') as f:
            f.write(b'MZ')

    def answer(self, package=PACKAGE, runs=None, origin=T.STORE, folder=None, denied=(0x80000000, 2, 4), owner='S-1-5-18'):
        with mock.patch.object(T, 'package_of', lambda pid: (package, runs or self.game)), \
                mock.patch.object(T, 'origin_of', lambda p: origin), \
                mock.patch.object(T, 'folder_of', lambda p: os.path.dirname(self.game) if folder is None else folder), \
                mock.patch.object(T, 'denied', lambda path, access=0x80000000: access in denied), \
                mock.patch.object(T, 'owner_of', lambda path: owner):
            return T.closed_store_program(5, self.game)

    def test_a_closed_store_game_is_one(self):
        self.assertIs(self.answer(), True)

    def test_every_condition_is_needed(self):
        for what in ({'package': ''}, {'runs': os.path.join(self.tmp, 'other.exe')}, {'origin': 2}, {'origin': 5}, {'origin': -1},
                     {'folder': ''}, {'folder': os.path.join(self.tmp, 'Gam')}, {'folder': os.path.join(self.tmp, 'Other')},
                     {'denied': (2, 4)}, {'denied': (0x80000000, 4)}, {'denied': (0x80000000, 2)}, {'denied': ()},
                     {'owner': 'S-1-5-21-1-2-3-1001'}, {'owner': ''}):
            self.assertIs(self.answer(**what), False, what)

    def test_an_error_means_no(self):
        with mock.patch.object(T, 'package_of', side_effect=OSError('no')):
            self.assertIs(T.closed_store_program(5, self.game), False)

    def test_what_windows_says_about_ordinary_files_and_programs(self):
        self.assertIs(T.denied(self.game), False)
        self.assertIs(T.denied(self.game + '.gone'), False)
        self.assertRegex(T.owner_of(self.game), r'^S-1-5-')
        self.assertEqual(T.owner_of(self.game + '.gone'), '')
        self.assertEqual((T.origin_of(PACKAGE) == T.STORE, T.folder_of(PACKAGE)), (False, ''))
        self.assertTrue(T.package_of(os.getpid())[1].lower().endswith('.exe'))
        self.assertIs(T.closed_store_program(os.getpid(), sys.executable), False)


class Asked(Gated):
    def test_it_is_let_go_without_a_question_and_not_paused_again(self):
        g = self.gate(UNREAD)
        g.store = lambda pid, path: True
        self.start(g, 41)
        self.assertTrue(wait_for(lambda: self.win.resumed or self.asked))
        self.assertTrue(wait_for(lambda: any('Microsoft Store' in t and 'was let continue' in t for t in self.logged)), self.logged)
        self.assertEqual((self.win.resumed, self.asked, self.said, self.win.ended), ([41], [], [], []))
        self.start(g, 42)
        self.assertEqual(self.win.suspended, [41])

    def test_any_other_unreadable_program_is_still_asked_about(self):
        with mock.patch.object(GK, 'READ_MARGIN', GK.HOLD_DEADLINE - 0.3):
            g = self.gate(UNREAD)
            self.start(g, 43)
            self.assertTrue(wait_for(lambda: self.asked))
        self.assertEqual((self.asked[0]['verdict'], self.win.resumed), ('Could not be checked', []))

    def test_a_rated_program_never_gets_that_far(self):
        for r in (dict(UNREAD, level='high', verdict='High risk', score=80), dict(UNREAD, crashed=True)):
            g = self.gate(r)
            g.store = lambda pid, path: self.fail('it was not asked whether this is a Store game')
            self.start(g, 44)
            self.assertTrue(wait_for(lambda: self.asked), r)
            self.assertEqual(self.win.resumed, [])


if __name__ == '__main__':
    unittest.main()
