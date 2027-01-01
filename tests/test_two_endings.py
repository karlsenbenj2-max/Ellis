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

    def test_names_that_only_look_ordinary(self):
        for name in ('invoice.pdf\u2800\u2800.exe', 'invoice.pdf\u3164.exe', 'invoice.pdf\u200b.exe', 'invoice.\u0440df.exe', 'invoice.\uff50\uff44\uff46.exe', 'invoice.pdf.exe.',
                     'invoice.pdf.exe . .', 'invoice.pdf (1).exe', 'photo.jpg[1].scr', 'scan.hwp.exe', 'offer.pdf.appinstaller', 'plan.docx.rdp'):
            with self.subTest(ascii(name)):
                self.assertEqual([x[0] for x in said(name)], [35])

    def test_the_name_counts_once_in_an_archive(self):
        def member(points):
            m = E.new_result('a.zip!plan.csv.exe')
            E.add(m, 35, 'double extension "plan.csv.exe": looks like a document or picture but is a program')
            E.add(m, points, 'something else')
            return E.finalize(m) or m
        for points, more in ((5, False), (40, True)):
            r = E.new_result('a.zip')
            E.name_checks(r, 'plan.csv.exe', 'inside archive: ')
            E.merge_members(r, [member(points)])
            self.assertEqual(any(t.startswith('contains "') for p, t, h in r['reasons']), more, points)

    def test_disc_images(self):
        for name in ('invoice.pdf.iso', 'photo.jpg.img', 'order.docx.vhdx', 'message.eml.iso'):
            with self.subTest(name):
                self.assertIn('disc image', said(name)[0][1])

    def test_honest_names(self):
        for name in ('built-in-modules.json.js', 'chart.svg.js', 'export.csv.py', 'paper.pdf.url', 'photo.webp.lnk', 'export.csv.ps1', 'update.xml.cmd', 'windows.iso', 'disk.img.zip',
                     'backup.zip.iso', 'manual.html.chm', 'tweak.txt.reg', 'archive.tar.gz', 'setup.msi', 'my.pdf.viewer.exe', 'com.example.photo.apk', 'jquery.min.js', 'libpng.dll', 'a.log.1',
                     'PortableGit-2.47.1-64-bit.7z.exe', 'Company.Product.Json.exe', 'MyApp.Xml.exe', 'Discography.FLAC.iso', 'Concert.MKV.iso', 'report (1).exe', 'setup.1.2 (1).exe',
                     'pdf.exe', 'heic.exe', 'app.webp', 'plugin.jar'):
            with self.subTest(name):
                self.assertEqual(said(name), [])

    def test_inside_an_archive(self):
        self.assertTrue(said('a/b/photo.heic.exe', 'inside archive: ')[0][1].startswith('inside archive: '))


if __name__ == '__main__':
    unittest.main()
