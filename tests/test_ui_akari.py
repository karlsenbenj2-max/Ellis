# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Riza Karlsen
"""Akari, the buddy (sidebar, scan screen, launch intro), replaced Pixel on 2026-12-13.

Her four animations follow what Ellis is doing: focus (resting), scan (a scan or system check is running),
burst (something risky was just found), review (a finished job left something to look at). These checks keep the
files she needs, the mapping in ui/app.js and ui/scanview.js, and make sure nothing still asks for Pixel's sheet.
"""
import re
import shutil
import subprocess
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
UI = ROOT / 'ui'
CLIPS = ('focus', 'scan', 'burst', 'review')


def read(name):
    return (UI / name).read_text(encoding='utf-8')


class Files(unittest.TestCase):
    def test_animations_are_animated_webp_with_transparency(self):
        for clip in CLIPS:
            data = (UI / 'akari' / f'{clip}.webp').read_bytes()
            self.assertEqual(data[:4], b'RIFF', clip)
            self.assertEqual(data[8:12], b'WEBP', clip)
            self.assertIn(b'ANIM', data[:200], clip + ' is not animated')
            self.assertIn(b'VP8X', data[:40], clip)
            self.assertTrue(data[20] & 0x10, clip + ' has no alpha')   # VP8X flags: alpha
            self.assertLess(len(data), 1_600_000, clip + ' is too big to ship')

    def test_still_frame(self):
        data = (UI / 'akari' / 'still.png').read_bytes()
        self.assertEqual(data[:8], b'\x89PNG\r\n\x1a\n')

    def test_every_akari_path_in_the_ui_exists(self):
        text = read('app.js') + read('scanview.js') + read('index.html')
        for ref in set(re.findall(r"akari/[a-z]+\.(?:webp|png)", text)):
            self.assertTrue((UI / ref).is_file(), ref)
        for clip in CLIPS:
            self.assertIn(f"'{clip}'", read('app.js') + read('scanview.js'))


class Mapping(unittest.TestCase):
    def test_sidebar_order(self):
        js = read('app.js')
        body = js[js.index('function buddyTick()'):]
        body = body[:body.index('\n}\n')]
        order = [body.index(k) for k in ("clip = 'still'", "clip = 'burst'", "clip = 'scan'", "clip = 'review'")]
        self.assertEqual(order, sorted(order), 'reduced motion, then alarm, then a running job, then review')

    def test_jobs_with_findings_end_in_review(self):
        js = read('app.js')
        self.assertIn("buddySay('result', 'Found ' + plural(risky, 'risky file')); buddyReview(", js)
        self.assertIn('if (serious) buddyReview(', js)

    def test_scan_screen(self):
        js = read('scanview.js')
        body = js[js.index('function akariScene()'):]
        body = body[:body.index('\n  }\n')]
        for clip in ("'still'", "'burst'", "'scan'", "'review'", "'focus'"):
            self.assertIn(clip, body)
        self.assertIn('akariBurst();      // something new turned up', js)

    def test_no_pixel_left(self):
        for name in ('app.js', 'scanview.js', 'index.html', 'style.css'):
            text = read(name)
            for old in ('buddy-frames.png', 'PIXEL_SHEET', 'intro-pixel', 'FALLBACK_RLE'):
                self.assertNotIn(old, text, f'{old} in {name}')


@unittest.skipUnless(shutil.which('node'), 'node is not installed')
class Syntax(unittest.TestCase):
    def test_scripts_parse(self):
        for name in ('app.js', 'scanview.js'):
            r = subprocess.run(['node', '--check', str(UI / name)], capture_output=True, text=True)
            self.assertEqual(r.returncode, 0, r.stderr)


if __name__ == '__main__':
    unittest.main()
