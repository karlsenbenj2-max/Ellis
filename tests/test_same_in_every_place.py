# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Riza Karlsen
"""The same file is rated the same wherever it lies: alone, in a folder of a zip, in a .tar.gz, in an archive in an archive, in a .7z or
an .iso. Build files and lists of commands were only read in a zip, and some only at its very top. Files made here, only read."""
import io
import os
import subprocess
import tarfile
import tempfile
import time
import unittest
from unittest import mock

from tests import _env  # noqa: F401
import engine as E
from tests.test_attached_files import rate, zipped
from tests.test_electron_code import asar
from tests.test_build_files import FINE, HARM, KINDS

HAS_TAR = os.path.isfile(E.TAR_EXE or '')


def tgz(files):
    b = io.BytesIO()
    with tarfile.open(fileobj=b, mode='w:gz') as t:
        for name, data in files.items():
            x = tarfile.TarInfo(name)
            x.size = len(data)
            t.addfile(x, io.BytesIO(data))
    return b.getvalue()


def worst(r):
    return max([m['score'] for m in r['members']] or [0])


class Places(unittest.TestCase):
    def test_every_kind(self):
        for name, f in KINDS.items():
            bad, ok = f(HARM).encode(), f(FINE).encode()
            alone = rate(name.rsplit('/', 1)[-1], bad)['score']
            for where, pack in (('a.zip', zipped), ('a.tar.gz', tgz), ('a.tgz', lambda x: tgz({'in.zip': zipped(x)}))):
                with self.subTest(name=name, where=where):
                    self.assertGreaterEqual(worst(rate(where, pack({'main/sub/' + name: bad, 'main/readme.txt': b'hello'}))), alone * 0.9)
                    self.assertEqual(rate(where, pack({'main/sub/' + name: ok}))['level'], 'low')

    @unittest.skipUnless(HAS_TAR, 'needs tar.exe')
    def test_what_tar_exe_reads(self):
        with tempfile.TemporaryDirectory() as d:
            for name in ('package.json', 'Makefile'):
                with open(os.path.join(d, name), 'w', encoding='utf-8') as f:
                    f.write(KINDS[name](HARM))
                for kind, ending in (('7zip', '7z'), ('iso9660', 'iso'), ('xar', 'xar')):
                    p = os.path.join(d, 'a.' + ending)
                    if subprocess.run([E.TAR_EXE, '--format', kind, '-cf', p, '-C', d, name], stderr=subprocess.DEVNULL).returncode:
                        continue                                # (an older tar.exe writes fewer kinds)
                    r = next(iter(E.scan_files([p], {'online': False, 'defender': False, 'use_cache': False}, total=1)))
                    self.assertGreaterEqual(worst(r), 90, (name, ending))


class QuickLook(unittest.TestCase):
    def test_what_goes_through_all_the_rules(self):
        for name, data in (('a.dat', b'MZ' + bytes(60)), ('a.dat', zipped({'a': b'b'})), ('a.txt', b'run cmd.exe /c dir'), ('a.php', b'<?php echo 1;'), ('a.pth', b'import a'),
                           ('x/tokenizer_config.json', b'{"chat_template": "a"}'), ('a.ps1', b'dir'), ('a.md', b'open PowerShell and')):
            self.assertFalse(E._nothing_to_check(name, data), name)
        for name, data in (('a.png', b'\x89PNG\r\n\x1a\n' + bytes(60)), ('a.json', b'{"a": 1}'), ('a.txt', b'hello'), ('LICENSE', b'free'), ('a.css', b'a{}')):
            self.assertTrue(E._nothing_to_check(name, data), name)

    def test_a_large_package(self):
        r = rate('a.tgz', tgz({**{f'p/{i}.json': b'{"a": %d}' % i for i in range(3000)}, 'p/package.json': KINDS['package.json'](HARM).encode()}))
        self.assertEqual((worst(r), r['incomplete']), (100, False))
        self.assertFalse(rate('a.tgz', tgz({f'p/{i}.js': b'var a = %d;' % i for i in range(450)}))['incomplete'])

    def test_behind_hundreds_of_harmless_scripts(self):
        bad = {'zz.js': 'require("child_process").exec(' + repr(HARM) + ')', 'zz.ps1': HARM, 'zz.py': 'import os\nos.system(' + repr(HARM) + ')'}
        for many, size in ((450, 60), (420, 1500)):                 # (small ones, and more than 8 "MB" together)
            for ending in ('js', 'py'):
                fill = {f'p/{i:04}.{ending}': b'# %d\n' % i + b'x' * size if ending == 'py' else b'// %d\n' % i + b'x' * size for i in range(many)}
                name = 'zz.' + ending if size > 60 else 'zz.ps1'
                for where, pack in (('a.tgz', tgz), ('a.zip', zipped)):
                    with self.subTest(many=many, ending=ending, where=where), mock.patch.object(E, 'MB', 65536), \
                            mock.patch.object(E, 'ROOM_TIME', 1000):        # (as if there were no time for more)
                        r = rate(where, pack({**fill, 'p/' + name: bad[name].encode()}))
                        self.assertGreaterEqual(worst(r), 90)
                        self.assertEqual(r['incomplete'], size > 60)        # what was left out is said

    def image(self, files, **ctx):
        r = E.new_result('a.iso')
        E.image_files(r, [(n, (lambda size, d=d: d[:size]), len(d), False) for n, d in files], lambda e: e[1](64 << 20), {**E.new_ctx(), **ctx}, 0,
                      peek=lambda e: e[1](20))
        return E.finalize(r) or r

    def test_behind_other_files_of_a_disk_image(self):
        for ending in ('ps1', 'dll', 'bat'):
            r = self.image([(f'a{i}.{ending}', b'x = 1\n' * 9) for i in range(450)] + [('zz.ps1', HARM.encode())])
            self.assertEqual((worst(r), r['incomplete']), (100, False), ending)

    def test_behind_other_files_of_an_electron_archive(self):
        r = rate('a.asar', asar({**{f'a{i}.ps1': b'x = 1\n' * 15 for i in range(450)}, 'zz.ps1': HARM.encode() + b'\n' * 64}))
        self.assertEqual((worst(r), r['incomplete']), (100, False))

    def test_time_over_is_said(self):
        files = [(f'a{i}.txt', b'hello world, hello') for i in range(9)]
        self.assertFalse(self.image(files)['incomplete'])
        self.assertTrue(self.image(files, deadline=time.time() - 1)['incomplete'])

    @unittest.skipUnless(HAS_TAR, 'needs tar.exe')
    def test_behind_other_files_of_a_7z(self):
        for ending, bad, text in (('js', 'zz.ps1', HARM), ('json', 'package.json', KINDS['package.json'](HARM)), ('ps1', 'zz.ps1', HARM)):
            with self.subTest(ending=ending), tempfile.TemporaryDirectory() as d:
                for i in range(850):
                    with open(os.path.join(d, f'a{i:04}.{ending}'), 'w', encoding='utf-8') as f:
                        f.write('{"a": %d, "bb": "cc"}' % i)
                names = sorted(os.listdir(d)) + [bad]
                with open(os.path.join(d, bad), 'w', encoding='utf-8') as f:
                    f.write(text)
                with open(os.path.join(d, 'list'), 'w', encoding='utf-8') as f:
                    f.write('\n'.join(names))
                p = os.path.join(d, 'a.7z')
                if subprocess.run([E.TAR_EXE, '--format', '7zip', '-cf', p, '-C', d, '-T', os.path.join(d, 'list')], stderr=subprocess.DEVNULL).returncode:
                    self.skipTest('this tar.exe writes no 7z')
                r = next(iter(E.scan_files([p], {'online': False, 'defender': False, 'use_cache': False}, total=1)))
                self.assertEqual((worst(r), r['incomplete']), (100, False))


if __name__ == '__main__':
    unittest.main()
