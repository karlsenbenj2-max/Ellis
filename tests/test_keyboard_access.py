# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2027 Riza Karlsen
"""What a mouse or the eyes get in the native window has another way too (the part "access" of
native/tests/unit/HandsWindow.cs): sorting leaves the chosen rows chosen, a list tells a screen reader its keys, a
progress bar has a name, a level that is only a sign is also said, and a notice can be copied without a mouse.
Nothing is shown on the screen."""
import unittest

from tests import test_native_window_hands as hands
from tests.test_native_window import dotnet


@unittest.skipUnless(dotnet(), 'needs Windows and the .NET 10 SDK')
class KeyboardAccess(unittest.TestCase):
    run_parts = hands.HandsWindow.run_parts

    def test_the_other_way_for_what_the_mouse_and_the_eyes_get(self):
        self.run_parts('access')


if __name__ == '__main__':
    unittest.main()
