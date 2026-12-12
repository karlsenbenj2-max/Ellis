# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Riza Karlsen
"""The Ellis logo: a white tick on a rounded-square (squircle) tile, drawn from one set of shapes.

The same geometry is written out as SVG for the window (ui/mark.svg, the sidebar, the installer) and drawn here
with Pillow for the .ico, the notification image and the tray icon (where the tile takes the status colour).
Coordinates are in a 24 x 24 box.

    TILE    four cubic curves through the edge midpoints, 0.96 in from the edges (a squircle, like modern app icons)
    TICK    polyline 8.1,12.1 10.85,14.85 15.9,9.15, stroke 2.3, round caps and joins, white
"""
from PIL import Image, ImageDraw

VIEW_W, VIEW_H = 24, 24
RUST = (0xD9, 0x53, 0x2C, 255)
INK = (0x1D, 0x1D, 0x1B, 255)
WHITE = (0xFF, 0xFF, 0xFF, 255)
PAD = 0.96                     # gap between the tile and the edge of the icon
K = 0.95                       # how far the curve handles reach toward the corners (1 = sharp, 0.55 = circle)
TICK = ((8.1, 12.1), (10.85, 14.85), (15.9, 9.15))
TICK_W = 2.3


def _f(v):
    return f'{v:.2f}'.rstrip('0').rstrip('.')


def _tile_curves():
    """The tile as four cubic curves (start, handle, handle, end), clockwise from the top middle."""
    lo, hi, c = PAD, VIEW_W - PAD, VIEW_W / 2
    r = c - PAD
    a, b = c + r * K, c - r * K
    return [((c, lo), (a, lo), (hi, b), (hi, c)),
            ((hi, c), (hi, a), (a, hi), (c, hi)),
            ((c, hi), (b, hi), (lo, a), (lo, c)),
            ((lo, c), (lo, b), (b, lo), (c, lo))]


SVG_TILE = 'M' + ' '.join(_f(v) for v in _tile_curves()[0][0]) + ''.join(
    'C' + ' '.join(_f(v) for p in seg[1:] for v in p) for seg in _tile_curves()) + 'Z'
SVG_TICK = 'M' + ' '.join(_f(v) for p in TICK for v in p)


def _cubic(p0, p1, p2, p3, n):
    out = []
    for i in range(1, n + 1):
        t = i / n
        a, b, c, d = (1 - t) ** 3, 3 * (1 - t) ** 2 * t, 3 * (1 - t) * t * t, t ** 3
        out.append((a * p0[0] + b * p1[0] + c * p2[0] + d * p3[0], a * p0[1] + b * p1[1] + c * p2[1] + d * p3[1]))
    return out


def tile_points(n=64):
    """The tile outline as a closed polygon, in view units."""
    pts = []
    for seg in _tile_curves():
        pts += _cubic(*seg, n)
    return pts


def draw_mark(size=64, colour=RUST, tick=WHITE, ss=8):
    """The logo filling a transparent size x size square, anti-aliased by drawing ss times larger.
    colour is the tile (the tray passes its status colour); tick is the tick."""
    big = size * ss
    k = big / VIEW_W
    img = Image.new('RGBA', (big, big), (0, 0, 0, 0))
    d = ImageDraw.Draw(img)
    d.polygon([(x * k, y * k) for x, y in tile_points()], fill=colour)
    pts = [(x * k, y * k) for x, y in TICK]
    w = TICK_W * k
    d.line(pts, fill=tick, width=round(w), joint='curve')
    r = w / 2
    for x, y in (pts[0], pts[-1]):
        d.ellipse((x - r, y - r, x + r, y + r), fill=tick)
    return img.resize((size, size), Image.LANCZOS)


def svg(colour='#d9532c', tick='#ffffff'):
    """A standalone SVG file of the logo."""
    return (f'<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 {VIEW_W} {VIEW_H}">'
            f'<path fill="{colour}" d="{SVG_TILE}"/>'
            f'<path fill="none" stroke="{tick}" stroke-width="{_f(TICK_W)}" stroke-linecap="round" '
            f'stroke-linejoin="round" d="{SVG_TICK}"/></svg>\n')
