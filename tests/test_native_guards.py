# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Riza Karlsen
"""Things the native window must not do again. The window has no unit tests of its own (it is checked with the
Debug build's page pictures), so these read the source.

1.7.0 to 1.7.4: the event log's list changed its rows inside the view's DeferRefresh when more than 60 rows changed
at once. A WPF list view refuses any change to its rows while a refresh is deferred, so every such update threw
("Cannot change or check the contents ... while Refresh is being deferred"): on a PC with 431 saved events the log
showed 4 rows and nothing new, and the errors made the app slow."""
import os
import re
import unittest

NATIVE = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), 'native', 'EllisNative')


def sources():
    for d, ds, fs in os.walk(NATIVE):
        ds[:] = [x for x in ds if x not in ('bin', 'obj')]
        for f in fs:
            if f.endswith('.cs'):
                with open(os.path.join(d, f), encoding='utf-8') as fh:
                    yield os.path.relpath(os.path.join(d, f), NATIVE), fh.read()


class NativeGuards(unittest.TestCase):
    def test_no_list_changes_rows_under_a_deferred_refresh(self):
        used = [name for name, text in sources() if re.search(r'\.DeferRefresh\s*\(', text)]
        self.assertEqual(used, [], 'change many rows with one Reset (RowListA.ResetTo) instead of DeferRefresh')

    def test_the_event_list_takes_many_rows_in_one_change(self):
        text = dict(sources())[os.path.join('Views', 'RealtimeView.cs')]
        self.assertIn('_rows.ResetTo(', text)
        self.assertIn('class RowListA : ObservableCollection<RowA>', text)

    def test_numbers_made_in_code_are_read_whatever_their_type(self):
        # the saved history's order number is an int; read as "no number", every saved row sorted as 0
        num = re.search(r'public static double\? Num\(.*?\n    }', dict(sources())[os.path.join('Core', 'Fmt.cs')], re.S).group(0)
        for t in ('out double', 'out long', 'out int'):
            self.assertIn(t, num)


if __name__ == '__main__':
    unittest.main()
