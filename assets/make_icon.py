# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Riza Karlsen
"""Draws the Ellis icons from the logo in logo.py (a white tick on a rounded-square tile).

    python assets/make_icon.py

Writes
  assets/ellis.ico       16, 20, 24, 32, 40, 48, 64, 128, 256 px
  assets/ellis-256.png   the 256 px icon (the notification sender image)
  assets/buddy.png       256 x 256, the same logo (kept for the build script)
  ui/mark.svg            the logo as SVG (favicon, opening animation)
  build/icon-sheet.png   a contact sheet on light and dark backgrounds, for checking by eye

Every size is drawn on its own from the vector shapes, anti-aliased, so small icons stay sharp
instead of being a shrunk copy of the big one.
"""
import os
import sys

from PIL import Image

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
sys.path.insert(0, ROOT)
import logo  # noqa: E402

SIZES = (16, 20, 24, 32, 40, 48, 64, 128, 256)


def main():
    imgs = [logo.draw_mark(n) for n in SIZES]
    ico = os.path.join(HERE, 'ellis.ico')
    imgs[-1].save(ico, format='ICO', sizes=[(n, n) for n in SIZES], append_images=imgs[:-1])
    imgs[-1].save(os.path.join(HERE, 'ellis-256.png'))
    imgs[-1].save(os.path.join(HERE, 'buddy.png'))
    with open(os.path.join(ROOT, 'ui', 'mark.svg'), 'w', encoding='utf-8', newline='\n') as f:
        f.write(logo.svg())

    zoom = [im.resize((im.width * 4,) * 2, Image.NEAREST) if im.width < 64 else im for im in imgs]
    sheet = Image.new('RGBA', (sum(z.width + 16 for z in zoom) + 16, 2 * (256 + 24)), (0, 0, 0, 0))
    for i, bg in enumerate(((246, 244, 239, 255), (32, 32, 32, 255))):
        sheet.paste(Image.new('RGBA', (sheet.width, 256 + 16), bg), (0, i * (256 + 24)))
    x = 16
    for z in zoom:
        for i in range(2):
            sheet.alpha_composite(z, (x, 8 + i * (256 + 24)))
        x += z.width + 16
    os.makedirs(os.path.join(ROOT, 'build'), exist_ok=True)
    sheet.save(os.path.join(ROOT, 'build', 'icon-sheet.png'))
    print('wrote', ico, os.path.getsize(ico), 'bytes; ellis-256.png; buddy.png; ui/mark.svg')


if __name__ == '__main__':
    main()
