# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Riza Karlsen
"""The questions about Ellis that can be asked in the window: the prepared answers, how questions find them, the answers about
this PC and the panel (native/tests/unit/QuestionTests.cs). The questions it is measured with are in asked_questions.txt."""
import json
import os
import re
import subprocess
import sys
import unittest

from tests import _env
from tests.test_native_window import UNIT, build_unit, dotnet

HERE = os.path.dirname(os.path.abspath(__file__))
ANSWERS = os.path.join(os.path.dirname(HERE), 'native', 'EllisNative', 'Resources', 'answers.json')


class Answers(unittest.TestCase):
    def test_the_file_can_be_read_and_names_nothing_private(self):
        with open(ANSWERS, encoding='utf-8') as f:
            text = f.read()
        d = json.loads(text)
        self.assertEqual({'topics', 'answers', 'outside'}, set(d))
        ids = [a['id'] for a in d['answers']]
        self.assertEqual(len(ids), len(set(ids)))
        self.assertGreaterEqual(len(ids), 150)
        self.assertIsNone(re.search(r'[\w.]+@\w+\.\w|[\\/]Users[\\/]|https?:', text))


@unittest.skipUnless(dotnet(), 'needs Windows and the .NET 10 SDK')
class QuestionsInTheWindow(unittest.TestCase):
    def test_questions(self):
        d = _env.work_dir('questions')
        data = os.path.join(d, 'data')
        os.makedirs(data, exist_ok=True)
        env = dict(os.environ, ELLIS_DATA_DIR=data, DOTNET_CLI_TELEMETRY_OPTOUT='1', DOTNET_NOLOGO='1')
        dll = build_unit(self, env)
        more = [os.environ['ELLIS_TEST_PICTURES']] if os.environ.get('ELLIS_TEST_PICTURES') else []
        p = subprocess.run([dotnet(), dll, sys.executable, os.path.join(UNIT, 'fake_engine.py'), d, 'questions', os.path.join(HERE, 'asked_questions.txt')] + more,
                           capture_output=True, text=True, encoding='utf-8', errors='replace', env=env, timeout=300)
        bad = [x for x in p.stdout.splitlines() if x.startswith('FAIL')]
        self.assertFalse(bad, '\n'.join(bad) + p.stderr[-2000:])
        self.assertIn('ALL PASSED', p.stdout, p.stdout[-2000:] + p.stderr[-2000:])


if __name__ == '__main__':
    unittest.main()
