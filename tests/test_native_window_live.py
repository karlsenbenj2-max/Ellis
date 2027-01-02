# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Riza Karlsen
"""The Terminal look of the native window at work (native/tests/unit/LiveWindow.cs): the live log on Home, the files of a running scan,
the button for a question and the panel it opens; and the pages in that look with the keyboard and in a small window. Nothing is shown
on the screen."""
import unittest

from tests.test_native_window import dotnet
from tests.test_native_window_hands import HandsWindow as _Hands


@unittest.skipUnless(dotnet(), 'needs Windows and the .NET 10 SDK')
class LiveWindow(unittest.TestCase):
    run_parts = _Hands.run_parts

    def test_what_moves_while_ellis_is_at_work(self):
        self.run_parts('live,terminal')

    def test_the_keyboard_in_the_terminal_look(self):
        self.run_parts('walk,names,small,terminal')

    def test_small_windows_and_movement_in_the_terminal_look(self):
        self.run_parts('room,moving,terminal')


del _Hands

if __name__ == '__main__':
    unittest.main()
