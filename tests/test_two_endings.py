# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Riza Karlsen
"""Names with two endings that make a program look like a document or a picture. Only names, no files."""
import unittest

from tests import _env  # noqa: F401
import engine as E


def said(name, prefix=''):
    r = E.new_result('')
    E.name_checks(r, name, prefix)
    return [(x[0], x[1]) for x in r['reasons'] if 'double extension' in x[1]]


class TwoEndings(unittest.TestCase):
    def test_disguised_programs(self):
        for name in ('invoice.pdf.exe', 'photo.heic.exe', 'IMG_2201.webp.scr', 'film.mkv      .exe', 'song.flac.bat', 'plan.csv.exe', 'letter.eml.hta', 'scan.tif.cmd',
                     'invoice.pdf.jar', 'scan.jpg.msix', 'offer.docx.library-ms', 'list.xlsx.application', 'table.xlsx.xll', 'book.epub.vbs'):
            with self.subTest(name):
                got = said(name)
                self.assertEqual([x[0] for x in got], [35])                  # (once, whichever list it is in)
                self.assertIn('is a program', got[0][1])

    def test_disc_images(self):
        for name in ('invoice.pdf.iso', 'photo.jpg.img', 'order.docx.vhdx', 'message.eml.iso'):
            with self.subTest(name):
                self.assertIn('disc image', said(name)[0][1])

    def test_honest_names(self):
        for name in ('built-in-modules.json.js', 'chart.svg.js', 'export.csv.py', 'paper.pdf.url', 'photo.webp.lnk', 'export.csv.ps1', 'update.xml.cmd', 'windows.iso', 'disk.img.zip',
                     'backup.zip.iso', 'manual.html.chm', 'tweak.txt.reg', 'archive.tar.gz', 'setup.msi', 'my.pdf.viewer.exe', 'com.example.photo.apk', 'jquery.min.js', 'libpng.dll', 'a.log.1',
                     'pdf.exe', 'heic.exe', 'app.webp', 'plugin.jar'):
            with self.subTest(name):
                self.assertEqual(said(name), [])

    def test_inside_an_archive(self):
        self.assertTrue(said('a/b/photo.heic.exe', 'inside archive: ')[0][1].startswith('inside archive: '))


if __name__ == '__main__':
    unittest.main()
