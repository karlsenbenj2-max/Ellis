# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 The Ellis authors
"""The Ellis logo: a smooth shield with a tick, drawn from one set of shapes.

The same geometry is written out as SVG for the window (ui/mark.svg, the sidebar, the installer) and drawn here
with Pillow for the .ico, the notification image and the tray icon. Coordinates are in a 24 x 28 box.

    SHIELD  M4.5 1.5 H19.5 Q22.5 1.5 22.5 4.5 V12.5 C22.5 19.2 18.2 23.9 12 26.6 C5.8 23.9 1.5 19.2 1.5 12.5
            V4.5 Q1.5 1.5 4.5 1.5 Z
    TICK    polyline 7,13.6 10.6,17.2 17.2,9.8, stroke 2.6, round caps and joins
"""
from PIL import Image, ImageDraw

VIEW_W, VIEW_H = 24, 28
RUST = (0xD9, 0x53, 0x2C, 255)
INK = (0x1D, 0x1D, 0x1B, 255)
TICK = ((7.0, 13.6), (10.6, 17.2), (17.2, 9.8))
TICK_W = 2.6
SVG_SHIELD = ('M4.5 1.5H19.5Q22.5 1.5 22.5 4.5V12.5C22.5 19.2 18.2 23.9 12 26.6C5.8 23.9 1.5 19.2 1.5 12.5'
              'V4.5Q1.5 1.5 4.5 1.5Z')
SVG_TICK = 'M7 13.6 10.6 17.2 17.2 9.8'


def _quad(p0, p1, p2, n):
    return [((1 - t) ** 2 * p0[0] + 2 * (1 - t) * t * p1[0] + t * t * p2[0],
             (1 - t) ** 2 * p0[1] + 2 * (1 - t) * t * p1[1] + t * t * p2[1]) for t in (i / n for i in range(1, n + 1))]


def _cubic(p0, p1, p2, p3, n):
    out = []
    for i in range(1, n + 1):
        t = i / n
        a, b, c, d = (1 - t) ** 3, 3 * (1 - t) ** 2 * t, 3 * (1 - t) * t * t, t ** 3
        out.append((a * p0[0] + b * p1[0] + c * p2[0] + d * p3[0], a * p0[1] + b * p1[1] + c * p2[1] + d * p3[1]))
    return out


def shield_points(n=32):
    """The shield outline as a closed polygon, in view units."""
    pts = [(4.5, 1.5), (19.5, 1.5)]
    pts += _quad((19.5, 1.5), (22.5, 1.5), (22.5, 4.5), n // 2)
    pts.append((22.5, 12.5))
    pts += _cubic((22.5, 12.5), (22.5, 19.2), (18.2, 23.9), (12, 26.6), n)
    pts += _cubic((12, 26.6), (5.8, 23.9), (1.5, 19.2), (1.5, 12.5), n)
    pts.append((1.5, 4.5))
    pts += _quad((1.5, 4.5), (1.5, 1.5), (4.5, 1.5), n // 2)
    return pts


def draw_mark(size=64, colour=RUST, tick=INK, ss=8):
    """The logo centred on a transparent size x size square, anti-aliased by drawing ss times larger."""
    big = size * ss
    k = big / VIEW_H                                  # fit the height; the shield is taller than wide
    ox = (big - VIEW_W * k) / 2
    img = Image.new('RGBA', (big, big), (0, 0, 0, 0))
    d = ImageDraw.Draw(img)
    d.polygon([(ox + x * k, y * k) for x, y in shield_points()], fill=colour)
    pts = [(ox + x * k, y * k) for x, y in TICK]
    w = TICK_W * k
    d.line(pts, fill=tick, width=round(w), joint='curve')
    r = w / 2
    for x, y in (pts[0], pts[-1]):
        d.ellipse((x - r, y - r, x + r, y + r), fill=tick)
    return img.resize((size, size), Image.LANCZOS)


def svg(colour='#d9532c', tick='#1d1d1b'):
    """A standalone SVG file of the logo."""
    return (f'<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 {VIEW_W} {VIEW_H}">'
            f'<path fill="{colour}" d="{SVG_SHIELD}"/>'
            f'<path fill="none" stroke="{tick}" stroke-width="{TICK_W}" stroke-linecap="round" stroke-linejoin="round" '
            f'd="{SVG_TICK}"/></svg>\n')
