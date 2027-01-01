# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2027 Riza Karlsen
"""Pictures (.svg) with code in them: the less usual ways to write it count like the plain one. The code here does nothing."""
import unittest

from tests import _env  # noqa: F401
import engine as E

WHY = 'picture (.svg) that contains script code'


def reasons(inside, head=''):
    text = f'<svg xmlns="http://www.w3.org/2000/svg"{head}><rect width="9" height="9"/>{inside}</svg>'
    r = E.new_result('')
    r['name'] = 'chart.svg'
    E.analyze_blob(r, 'chart.svg', text.encode(), E.new_ctx(), 0, path=None)
    return [why for _, why, _ in r['reasons']]


class Pictures(unittest.TestCase):
    def test_every_way_counts(self):
        for inside in ('<scr' 'ipt>var a = 1;</scr' 'ipt>', '<s:scr' 'ipt>var a = 1;</s:scr' 'ipt>',
                       '<animate attributeName="x" on' 'begin="var a = 1"/>'):
            self.assertIn(WHY, reasons(inside, ' xmlns:s="http://www.w3.org/2000/svg"'), inside[:12])

    def test_ordinary_pictures_do_not(self):
        for inside in ('<text>transcript: description</text>', '<animate attributeName="x" begin="0s" dur="2s"/>', '<title>A chart</title>',
                       '<metadata><s:description>plain</s:description></metadata>'):
            self.assertNotIn(WHY, reasons(inside, ' xmlns:s="urn:x"'), inside)


if __name__ == '__main__':
    unittest.main()
