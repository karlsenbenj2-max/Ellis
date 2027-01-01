# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2027 Riza Karlsen
"""Settings that wait for Apply when Windows shuts down: written down at the end, said at the next start (the rest: MoreWindow.cs)."""
import os
import re
import unittest


class ChangesLost(unittest.TestCase):
    def test_the_end_and_the_start_both_do_their_part(self):
        root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
        with open(os.path.join(root, 'native', 'EllisNative', 'MainWindow.cs'), encoding='utf-8') as f:
            src = f.read()
        end = re.search(r'public void EndSession\(\)\s*\{.*?\n    \}', src, re.S).group(0)
        self.assertLess(end.index('NoteUnapplied();'), end.index('Quit();'))        # (Windows waits 5 seconds: first what is quick)
        boot = src.split('void Boot()', 1)[1].split('\n    }\n', 1)[0]
        self.assertIn('TellUnapplied();', boot)


if __name__ == '__main__':
    unittest.main()
