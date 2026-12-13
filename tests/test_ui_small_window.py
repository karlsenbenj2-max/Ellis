# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Riza Karlsen
"""Ellis in a small window: nothing may be cut off.

Real-time protection used to put the layers and options above the event log in a page that could not scroll, so in
a small window (or with display scaling) the event log and the lower options were cut off with no way to reach them.
These checks keep the rules that fix that in ui/style.css. The layout itself was checked in the browser at 660x420,
780x470, 980x590 and 1280x800 in both themes.
"""
import re
import unittest
from pathlib import Path

CSS = (Path(__file__).resolve().parent.parent / 'ui' / 'style.css').read_text(encoding='utf-8')
FLAT = re.sub(r'/\*.*?\*/', '', CSS, flags=re.S)


def rules(selector):
    """Declarations of every top-level rule whose selector list is exactly `selector`."""
    out = []
    for m in re.finditer(r'([^{}]+)\{([^{}]*)\}', FLAT):
        if m.group(1).strip() == selector:
            out.append(m.group(2))
    return ' '.join(out)


class SmallWindow(unittest.TestCase):
    def test_pages_scroll(self):
        self.assertRegex(rules('.view'), r'overflow-y:\s*auto')

    def test_lists_keep_a_usable_height(self):
        m = re.search(r'min-height:\s*(\d+)px', rules('.view > .split'))
        self.assertTrue(m, 'the list under the options must keep a minimum height')
        self.assertGreaterEqual(int(m.group(1)), 200)

    def test_frame_cannot_be_scrolled_away(self):
        self.assertRegex(rules('.main'), r'overflow:\s*clip')
        self.assertRegex(rules('.view'), r'position:\s*relative')

    def test_side_bar_scrolls(self):
        self.assertRegex(rules('.side'), r'overflow-y:\s*auto')

    def test_headers_and_toolbars_wrap(self):
        self.assertRegex(rules('.vh'), r'flex-wrap:\s*wrap')
        self.assertRegex(rules('.toolbar'), r'flex-wrap:\s*wrap')

    def test_narrow_layouts(self):
        self.assertIn('@media (max-width: 900px)', CSS)
        self.assertIn('@media (max-width: 700px)', CSS)


if __name__ == '__main__':
    unittest.main()
