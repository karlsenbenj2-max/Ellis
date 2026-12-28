# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Riza Karlsen
"""Smart App Control, or a rule on a managed PC, can keep Windows from loading the parts of Ellis that are not signed. The
engine then still runs, but without its named rules (YARA) it finds less. That has to be said, once as a notification and
not at every start, and what was found clean meanwhile has to be looked at again later."""
import importlib.machinery
import unittest
from unittest import mock

from tests import _env  # noqa: F401
import app as A
import engine as E
import protect as P
import syscheck
import yararules as Y


class Blocked(unittest.TestCase):
    def patch(self, target, name, *new, **k):
        m = mock.patch.object(target, name, *new, **k)
        self.addCleanup(m.stop)
        return m.start()

    def setUp(self):
        self.core = mock.Mock(state={})
        self.core.window_visible.return_value = False
        self.log, self.history, self.toast = (self.patch(P, n) for n in ('log_event', 'history_add', 'toast'))
        self.built = self.patch(E, 'built', return_value=True)

    def without(self, there):
        """yara-python cannot be loaded; there: its file exists all the same."""
        self.patch(Y, '_AVAILABLE', False)
        spec = importlib.machinery.ModuleSpec('yara', None, origin='X:\\ellis\\yara.cp313-win_amd64.PYD') if there else None
        self.patch(Y.importlib.util, 'find_spec', return_value=spec)

    def test_a_blocked_library_is_told_apart_from_one_that_is_not_there(self):
        self.without(there=True)
        self.assertIn('Windows did not load', Y.status())

    def test_one_that_is_not_there(self):
        self.without(there=False)
        self.assertIn('not part of this copy', Y.status())

    def test_the_user_is_told_and_only_once_as_a_notification(self):
        self.without(there=True)
        for _ in range(3):                                  # three starts
            A.tell_missing_rules(self.core)
        self.assertEqual(self.core.notice.call_count, 3)
        level, text = self.core.notice.call_args[0]
        self.assertEqual(level, 'warning')
        for part in ('Part of Ellis\'s detection is off', 'Smart App Control', 'Do not turn that off'):
            self.assertIn(part, text)
        self.assertEqual((self.history.call_count, self.toast.call_count, self.core._save_state.call_count), (1, 1, 1))

    def test_told_again_when_it_is_blocked_again_later(self):
        self.without(there=True)
        A.tell_missing_rules(self.core)
        with mock.patch.object(Y, '_AVAILABLE', True):
            A.tell_missing_rules(self.core)
            self.assertEqual(self.core.state['rules_off'], '')
        A.tell_missing_rules(self.core)
        self.assertEqual((self.core.notice.call_count, self.toast.call_count), (2, 2))

    def test_nothing_is_said_when_all_is_well_or_ellis_runs_from_source(self):
        with mock.patch.object(Y, '_AVAILABLE', True):
            A.tell_missing_rules(self.core)
        self.built.return_value = False
        self.without(there=False)
        A.tell_missing_rules(self.core)
        self.core.notice.assert_not_called()
        self.core._save_state.assert_not_called()

    def test_clean_results_without_the_rules_do_not_count_with_them(self):
        with mock.patch.object(Y, '_AVAILABLE', True):
            whole = E.verdict_gen({})
        with mock.patch.object(Y, '_AVAILABLE', False):
            self.assertNotEqual(E.verdict_gen({}), whole)

    def test_a_failure_here_does_not_stop_the_start(self):
        for name in ('allow_items', 'intel_reload'):
            self.patch(E, name)
        self.patch(A, 'tell_outside_changes')
        self.patch(P, 'blank_old_plain_keys', return_value=([], []))
        self.patch(A, 'tell_missing_rules', side_effect=RuntimeError('x'))
        crash = self.patch(A, 'log_crash')
        A.start_checks(mock.Mock(smoke=True))
        self.assertEqual(crash.call_args[0], ('named rules',))

    def test_the_check_of_the_pc_no_longer_says_that_only_a_reset_brings_it_back(self):
        with open(syscheck.__file__, encoding='utf-8') as f:
            self.assertNotIn('can only be re-enabled by resetting', f.read())


if __name__ == '__main__':
    unittest.main()
