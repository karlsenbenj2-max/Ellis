# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Riza Karlsen
"""The window keeps a long event log in less memory (the behaviour itself is checked in native/tests/unit/MoreWindow.cs)."""
import os
import unittest

NATIVE = os.environ.get('ELLIS_NATIVE') or os.path.join(os.path.dirname(os.path.abspath(__file__)), '..', 'native')


def read(*parts):
    with open(os.path.join(NATIVE, *parts), encoding='utf-8-sig') as f:
        return f.read()


class WindowMemory(unittest.TestCase):
    def test_events_are_kept_without_the_text_they_were_read_from(self):
        store = read('EllisNative', 'Core', 'Store.cs')
        self.assertIn('public static JsonObject Slim(', store)
        self.assertIn('var e = Slim(e0);', store)
        self.assertNotIn('(JsonObject)e0.DeepClone()', store)
        view = read('EllisNative', 'Views', 'RealtimeView.cs')
        self.assertIn('Store.Slim(x, held)', view)

    def test_dotnet_closes_the_holes_sooner(self):
        line = '<RuntimeHostConfigurationOption Include="System.GC.ConserveMemory" Value="5" />'
        self.assertIn(line, read('EllisNative', 'Ellis.csproj'))
        self.assertIn(line, read('tests', 'unit', 'UnitTests.csproj'))


if __name__ == '__main__':
    unittest.main()
