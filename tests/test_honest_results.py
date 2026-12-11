# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Riza Karlsen
"""What the app says must match what happened. Found in the 2026-12-12 review: a file Ellis could not fully check
was hidden with the clean files; the "potentially unwanted" label never reached the page; the mascot said "Stopped
something" when nothing was stopped; a system check with failed checks said only "No problems found"."""
import os
import threading
import unittest
from unittest import mock

from tests import _env  # noqa: F401
import engine as E
import app as A

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


def read(*parts):
    with open(os.path.join(ROOT, *parts), encoding='utf-8') as f:
        return f.read()


def result(**kw):
    r = E.new_result(r'C:\Users\x\Downloads\thing.zip', 10)
    r.update(kw)
    return E.finalize(r)


class NotFullyChecked(unittest.TestCase):
    def test_summary_carries_incomplete_and_potentially_unwanted(self):
        r = result()
        E.incomplete(r, 'password-protected: contents not checked')
        r['pup'] = True
        s = A.Core.result_summary('r1', E.finalize(r))
        self.assertIs(s['incomplete'], True)
        self.assertIs(s['pup'], True)
        s = A.Core.result_summary('r2', result())
        self.assertIs(s['incomplete'], False)
        self.assertIs(s['pup'], False)

    def test_a_file_not_fully_checked_is_listed_not_hidden_as_clean(self):
        c = object.__new__(A.Core)
        c.lock = threading.RLock()
        c.register = mock.Mock(return_value='r1')
        c.emit = mock.Mock()
        r = result()
        E.incomplete(r, 'password-protected: contents not checked')
        r = E.finalize(r)
        self.assertEqual((r['level'], r['verdict']), ('low', 'Could not fully scan'))
        c._deliver_result(r)
        self.assertEqual(c.emit.call_args[0][0], 'scan_result')
        self.assertTrue(c.emit.call_args[1]['item']['incomplete'])

    def test_the_page_lists_it_too(self):
        js = read('ui', 'app.js')
        self.assertIn("r.level === 'low' && !r.error && !r.incomplete", js)


class Wording(unittest.TestCase):
    def test_nothing_is_called_stopped_or_defended_unless_it_was(self):
        js = read('ui', 'app.js')
        self.assertNotIn('Stopped something', js)
        self.assertNotIn('defended for', js)
        self.assertIn('could not run; see the list', js)

    def test_a_team_cymru_answer_is_not_called_known_malware(self):
        self.assertNotIn("f'known malware: {m.group(2)}", read('engine.py'))

    def test_first_run_and_setup_give_the_full_quarantine_rule(self):
        for parts in (('ui', 'index.html'), ('installer', 'wizard', 'setup.html')):
            text = read(*parts)
            self.assertIn('a threat list, Microsoft Defender, an online look-up or a documented malware family', text, parts)
        self.assertNotIn('Risky files go to quarantine', read('ui', 'index.html'))
        self.assertNotIn('For risky files only', read('ui', 'index.html'))
        self.assertNotIn('fingerprint of each risky file', read('PRIVACY.md'))


if __name__ == '__main__':
    unittest.main()
