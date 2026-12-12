# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Riza Karlsen
"""The logo is a white tick on a rounded-square tile, and every copy of it is drawn from logo.py's shapes:
the icons, ui/mark.svg, the window's own logo (ui/app.js) and the installer's (installer/wizard/buddy.js)."""
import os
import unittest

from tests import _env  # noqa: F401

import logo

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


def read(*p):
    with open(os.path.join(ROOT, *p), encoding='utf-8') as f:
        return f.read()


class LogoShape(unittest.TestCase):
    def test_square_tile(self):
        self.assertEqual((logo.VIEW_W, logo.VIEW_H), (24, 24))
        self.assertIn('viewBox="0 0 24 24"', logo.svg())
        xs = [x for x, _ in logo.tile_points()]
        ys = [y for _, y in logo.tile_points()]
        self.assertAlmostEqual(min(xs), logo.PAD, places=2)
        self.assertAlmostEqual(max(ys), 24 - logo.PAD, places=2)

    def test_drawn_icon(self):
        im = logo.draw_mark(64)
        px = im.load()
        self.assertEqual(px[0, 0][3], 0, 'the corners outside the tile are transparent')
        self.assertEqual(px[6, 32][:3], logo.RUST[:3], 'the tile is Ellis rust')
        x, y = (c * 64 / 24 for c in logo.TICK[1])
        self.assertEqual(px[round(x), round(y) - 1][:3], (255, 255, 255), 'the tick is white')

    def test_tray_colour_fills_the_tile(self):
        px = logo.draw_mark(32, (0x2e, 0x9e, 0x5b, 255)).load()
        for got, want in zip(px[3, 16][:3], (0x2e, 0x9e, 0x5b)):
            self.assertLessEqual(abs(got - want), 2)          # resampling can shift a channel by one


class EveryCopyMatches(unittest.TestCase):
    def test_mark_svg_is_generated_from_logo_py(self):
        self.assertEqual(read('ui', 'mark.svg'), logo.svg())

    def test_window_and_installer_use_the_same_shapes(self):
        for path in (('ui', 'app.js'), ('installer', 'wizard', 'buddy.js')):
            src = read(*path)
            self.assertIn(logo.SVG_TILE, src, path)
            self.assertIn(logo.SVG_TICK, src, path)
            self.assertNotIn('M4.5 1.5H19.5', src, f'{path} still draws the old shield')

    def test_icon_file_is_the_tile(self):
        from PIL import Image
        with Image.open(os.path.join(ROOT, 'assets', 'ellis.ico')) as ico:
            ico.size = (256, 256)
            px = ico.convert('RGBA').load()
        self.assertEqual(px[0, 0][3], 0)
        self.assertEqual(px[20, 128][:3], logo.RUST[:3])


if __name__ == '__main__':
    unittest.main()
