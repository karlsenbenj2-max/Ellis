# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 The Ellis authors
"""Draws buddy-frames.png: Pixel the gatekeeper, Ellis's original sidebar buddy.

Pixel is a small castle tower: battlements on top, a pennant, two eyes, and a
portcullis gate for a mouth. Everything is drawn in code on a 52x35 art grid and
scaled x2 to 104x70 frames, so the sheet can be redrawn at any time.

Frame layout (same as the sheet it replaces, so app.js timing still fits):
  0-8   idle: breathe, pennant flutters, looks around   (0 = standing pose)
  9-18  gets the laptop out and opens it
  19-41 types (loops while Ellis is busy)
  42-46 closes the laptop and puts it away
  47 blink, 48 walk left, 49 walk right, 50 alarm

usage: python make_pixel.py <out.png> [preview.png]
"""
import sys
from PIL import Image

W, H, K = 52, 35, 2          # art grid and scale -> 104x70 frames
N = 51

# palette (every body colour has luminance > 60 so the scan screen reads it as body;
# the eyes and the gate are darker than that, so they stay holes there)
OUT = (74, 88, 128, 255)      # outline
STONE = (150, 170, 212, 255)  # body
LIGHT = (188, 204, 236, 255)  # lit edge
SHADE = (120, 140, 186, 255)  # shaded side
MORTAR = (132, 152, 196, 255) # brick lines
EYE = (28, 30, 44, 255)
SHINE = (255, 255, 255, 255)
CHEEK = (240, 150, 170, 255)
GATE = (34, 38, 56, 255)
BARS = (96, 106, 140, 255)
POLE = (90, 96, 116, 255)
FLAG = (217, 83, 44, 255)     # Ellis rust, as in the shield logo
FLAG2 = (240, 120, 80, 255)
LAP = (70, 76, 96, 255)
LAPL = (110, 118, 142, 255)
SCREEN = (24, 40, 36, 255)
CODE = (90, 220, 140, 255)
CODE2 = (60, 160, 110, 255)
ALERT = (230, 60, 50, 255)


class Canvas:
    def __init__(self):
        self.px = {}

    def put(self, x, y, c):
        if 0 <= x < W and 0 <= y < H:
            self.px[(x, y)] = c

    def rect(self, x0, y0, x1, y1, c):          # inclusive
        for y in range(y0, y1 + 1):
            for x in range(x0, x1 + 1):
                self.put(x, y, c)

    def image(self):
        im = Image.new('RGBA', (W, H), (0, 0, 0, 0))
        for (x, y), c in self.px.items():
            im.putpixel((x, y), c)
        return im.resize((W * K, H * K), Image.NEAREST)


def tower(cv, dx=0, dy=0, look=0, eyes='open', mouth='closed', arms='down',
          flag=0, feet=0, lean=0, squash=0):
    """Draws Pixel. dx/dy move him, look shifts the pupils (-1, 0, 1), squash lowers his top."""
    x0, x1 = 16 + dx, 35 + dx
    top = 10 + dy + squash
    bot = 32 + dy

    # feet
    lf = 1 if feet == 1 else 0
    rf = 1 if feet == 2 else 0
    cv.rect(18 + dx, bot + 1 - lf, 22 + dx, bot + 2 - lf, OUT)
    cv.rect(29 + dx, bot + 1 - rf, 33 + dx, bot + 2 - rf, OUT)
    cv.rect(19 + dx, bot + 1 - lf, 21 + dx, bot + 1 - lf, SHADE)
    cv.rect(30 + dx, bot + 1 - rf, 32 + dx, bot + 1 - rf, SHADE)

    # body with outline
    for y in range(top, bot + 1):
        sh = lean if y < (top + bot) // 2 else 0     # top half leans when walking
        cv.rect(x0 + sh, y, x1 + sh, y, OUT)
        cv.rect(x0 + 1 + sh, y, x1 - 1 + sh, y, STONE)
        cv.put(x0 + 1 + sh, y, LIGHT)
        cv.rect(x1 - 3 + sh, y, x1 - 1 + sh, y, SHADE)
    cv.rect(x0, bot, x1, bot, OUT)

    # brick lines (staggered)
    for i, y in enumerate(range(top + 5, bot - 1, 5)):
        sh = lean if y < (top + bot) // 2 else 0
        for x in range(x0 + 2, x1 - 3):
            if (x - x0 + (2 if i % 2 else 0)) % 6 == 0:
                cv.put(x + sh, y - 1, MORTAR)
            cv.put(x + sh, y, MORTAR) if (x + i) % 9 == 0 else None

    # battlements: three merlons
    for mx in (x0, x0 + 8, x0 + 16):
        mx += lean
        cv.rect(mx, top - 4, mx + 3, top, OUT)
        cv.rect(mx + 1, top - 3, mx + 2, top, STONE)
        cv.put(mx + 1, top - 3, LIGHT)
    cv.rect(x0 + 1 + lean, top, x1 - 1 + lean, top, STONE)
    cv.rect(x0 + 1 + lean, top + 1, x1 - 1 + lean, top + 1, LIGHT)

    # pennant on the middle merlon
    px = x0 + 9 + lean
    pt = top - 10
    cv.rect(px, pt, px, top - 4, POLE)
    shapes = {
        0: [(1, 0, 5), (1, 1, 4), (1, 2, 2)],
        1: [(1, 0, 4), (1, 1, 5), (1, 2, 3)],
        2: [(1, 0, 3), (1, 1, 4), (1, 2, 5)],
        3: [(1, -1, 2), (1, 0, 3), (1, 1, 3)],   # straight up (alarm)
    }
    for ox, oy, ln in shapes[flag]:
        cv.rect(px + ox, pt + oy, px + ox + ln - 1, pt + oy, FLAG)
    cv.put(px + 1, pt + (0 if flag != 3 else -1), FLAG2)

    # face
    ey = top + 6
    lx, rx = x0 + 4 + lean, x1 - 6 + lean
    if eyes == 'closed':
        cv.rect(lx, ey + 2, lx + 2, ey + 2, EYE)
        cv.rect(rx, ey + 2, rx + 2, ey + 2, EYE)
    elif eyes == 'wide':
        for ex in (lx, rx):
            cv.rect(ex, ey - 1, ex + 2, ey + 3, EYE)
            cv.put(ex, ey - 1, SHINE)
            cv.put(ex + 1, ey, SHINE)
    elif eyes == 'happy':
        for ex in (lx, rx):
            cv.put(ex, ey + 2, EYE); cv.put(ex + 1, ey + 1, EYE); cv.put(ex + 2, ey + 2, EYE)
    else:
        for ex in (lx, rx):
            cv.rect(ex + look, ey, ex + 1 + look, ey + 2, EYE)
            cv.put(ex + look, ey, SHINE)
    cv.rect(lx - 1, ey + 4, lx, ey + 4, CHEEK)
    cv.rect(rx + 2, ey + 4, rx + 3, ey + 4, CHEEK)

    # gate mouth: rounded arch with portcullis bars
    gx = (x0 + x1) // 2 - 2 + lean // 2
    gt = ey + 6
    gb = gt + (6 if mouth == 'open' else 4)
    cv.rect(gx + 1, gt, gx + 3, gt, GATE)
    cv.rect(gx, gt + 1, gx + 4, gb, GATE)
    if mouth == 'open':
        cv.rect(gx, gt + 1, gx + 4, gt + 1, BARS)     # portcullis pulled up
    else:
        for bx in (gx + 1, gx + 3):
            cv.rect(bx, gt + 1, bx, gb, BARS)
        cv.rect(gx, gt + 3, gx + 4, gt + 3, BARS)

    # arms
    ay = top + 12
    if arms == 'up':
        cv.rect(x0 - 2, ay - 6, x0 - 1, ay - 2, OUT); cv.put(x0 - 2, ay - 6, STONE)
        cv.rect(x1 + 1, ay - 6, x1 + 2, ay - 2, OUT); cv.put(x1 + 2, ay - 6, STONE)
    elif arms in ('typeL', 'typeR', 'reach'):
        cv.rect(x0 - 2, ay, x0 - 1, ay + 3, OUT)
        r = {'typeL': 0, 'typeR': 1, 'reach': 0}[arms]
        cv.rect(x1 + 1, ay + 2 + r, x1 + 4, ay + 3 + r, OUT)
        cv.put(x1 + 4, ay + 2 + r, STONE)
    else:
        cv.rect(x0 - 2, ay, x0 - 1, ay + 4, OUT)
        cv.rect(x1 + 1, ay, x1 + 2, ay + 4, OUT)


def laptop(cv, x, lid, code_phase=-1):
    """lid: 0 closed .. 4 fully open. The laptop sits on the ground to Pixel's right."""
    base_y = 33
    cv.rect(x, base_y, x + 11, base_y + 1, LAP)
    cv.rect(x + 1, base_y, x + 10, base_y, LAPL)
    if lid <= 0:
        cv.rect(x, base_y - 1, x + 11, base_y - 1, LAP)
        return
    h = [0, 3, 5, 7, 9][lid]
    sx = x + 11 - (4 - lid)                       # lid hinges at the back
    cv.rect(sx - 8, base_y - h, sx, base_y - 1, LAP)
    if h >= 5:
        cv.rect(sx - 7, base_y - h + 1, sx - 1, base_y - 2, SCREEN)
        if code_phase >= 0:
            for row in range(0, h - 3):
                n = (code_phase * 3 + row * 5) % 7
                ln = 2 + n % 5
                col = CODE if (row + code_phase) % 3 else CODE2
                cv.rect(sx - 7 + (row % 2), base_y - h + 1 + row, min(sx - 1, sx - 7 + (row % 2) + ln), base_y - h + 1 + row, col)


def frame(i):
    cv = Canvas()
    if i <= 8:                                       # idle
        breathe = [0, 0, 1, 1, 0, 0, 1, 1, 0][i]
        look = [0, 0, 0, -1, -1, 1, 1, 0, 0][i]
        tower(cv, squash=breathe, look=look, flag=i % 3)
    elif i <= 18:                                    # laptop comes out and opens
        t = i - 9
        lx = 51 - min(t, 7) * 2                      # slides in from the right
        lid = max(0, t - 5)
        tower(cv, dx=-3, look=1, flag=t % 3, arms='reach' if t >= 3 else 'down')
        laptop(cv, lx, min(lid, 4))
    elif i <= 41:                                    # typing loop
        t = i - 19
        eyes = 'closed' if t in (10, 11) else 'open'
        tower(cv, dx=-3, look=1, eyes=eyes, flag=(t // 2) % 3,
              arms='typeL' if t % 2 else 'typeR', squash=(t // 4) % 2)
        laptop(cv, 37, 4, code_phase=t)
    elif i <= 46:                                    # put it away
        t = i - 42
        lid = max(0, 3 - t)
        lx = 37 + max(0, t - 2) * 5
        tower(cv, dx=-3 + min(t, 3), look=1 if t < 3 else 0, flag=t % 3,
              eyes='happy' if t == 2 else 'open')
        laptop(cv, lx, lid)
    elif i == 47:
        tower(cv, eyes='closed')
    elif i == 48:
        tower(cv, look=-1, feet=1, lean=-1, flag=2)
    elif i == 49:
        tower(cv, look=1, feet=2, lean=1, flag=1)
    elif i == 50:                                    # alarm
        tower(cv, eyes='wide', mouth='open', arms='up', flag=3, dy=-1)
        cv.rect(43, 2, 44, 7, ALERT)
        cv.rect(43, 9, 44, 10, ALERT)
    return cv.image()


def main(out, preview=None):
    sheet = Image.new('RGBA', (104 * N, 70), (0, 0, 0, 0))
    for i in range(N):
        sheet.alpha_composite(frame(i), (i * 104, 0))
    sheet.save(out, optimize=True)
    if preview:
        cols, z = 10, 3
        rows = (N + cols - 1) // cols
        pv = Image.new('RGBA', (cols * 104 * z, rows * 76 * z), (250, 248, 244, 255))
        for i in range(N):
            f = sheet.crop((i * 104, 0, i * 104 + 104, 70)).resize((104 * z, 70 * z), Image.NEAREST)
            pv.alpha_composite(f, ((i % cols) * 104 * z, (i // cols) * 76 * z))
        pv.save(preview)


if __name__ == '__main__':
    main(*sys.argv[1:3])
