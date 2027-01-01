# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Riza Karlsen
"""The ransomware watch and Rewind: faults found in a close reading of 1.7.9, one group of tests for each. Everything
works on harmless files the tests make in throwaway folders; "damage" is random bytes, also written out as letters."""
import base64
import ctypes
import io
import os
import random
import shutil
import tempfile
import threading
import time
import unittest
import zipfile
from unittest import mock

from tests import _env
from tests import test_filecheck as TF
from tests.test_ransom import Clock, make_whole, old_files
import filecheck as F
import protect as P
import ransom as R
import rewind as RW
import singularity as SG


def read(p):
    with open(p, 'rb') as f:
        return f.read()


def write(p, b, age=None):
    with open(p, 'wb') as f:
        f.write(b)
    if age is not None:
        t = time.time() - age
        os.utime(p, (t, t))
    return p


def as_letters(b, rnd):
    """What simple encryptors write: random bytes as base64."""
    return base64.urlsafe_b64encode(rnd.randbytes(len(b)))


def as_hex(b, rnd):
    return rnd.randbytes(len(b)).hex().encode()


def as_lines(b, rnd):
    return base64.encodebytes(rnd.randbytes(len(b))).replace(b'\n', b'\r\n')


class Watch(unittest.TestCase):
    def setUp(self):
        self.dir = _env.work_dir('deep-ransom')
        self.start()

    def start(self):
        self.alarms, self.clock = [], Clock()
        self.det = R.Detector(lambda *a: self.alarms.append(a), clock=self.clock)
        self.watch = object.__new__(P.RansomWatch)
        self.watch.det, self.watch.changed = self.det, {}

    def later(self, seconds=3):
        self.clock.t += seconds
        self.det.look_inside(30)


class AddedEndings(Watch):
    """Renaming photos by adding an ending that says "earlier version" or "copy 1" was called ransomware."""

    def rename_all(self, ending, change=None, n=20):
        self.start()
        for i, p in enumerate(make_whole(self.dir, n, kinds=('jpg', 'docx', 'pdf'))):
            os.replace(p, p + ending)
            if change:
                write(p + ending, change(read(p + ending), random.Random(i)))
            self.watch.feed([(4, p), (5, p + ending)])
        self.later()

    def test_what_exiftool_does_to_twenty_photos(self):
        for p in make_whole(self.dir, 20, kinds=('jpg',)):
            tmp = p + '_exiftool_tmp'
            write(tmp, read(p) + b'tag')
            self.watch.feed([(1, tmp), (3, tmp)])
            os.replace(p, p + '_original')
            self.watch.feed([(4, p), (5, p + '_original')])
            os.replace(tmp, p)
            self.watch.feed([(4, tmp), (5, p)])
        self.later()
        self.assertEqual(self.alarms, [])

    def test_endings_that_only_keep_or_number_a_file(self):
        for ending in ('_original', '.original', '_1', '.2', '.bak.1', '_backup_2026-01-31', '.jpg', '.txt', '_old'):
            with self.subTest(ending=ending):
                self.rename_all(ending)
                self.assertEqual(self.alarms, [])

    def test_the_contents_still_count(self):
        for ending in ('_original', '_1', '.jpg', '.bak.1'):
            with self.subTest(ending=ending):
                self.rename_all(ending, lambda b, rnd: rnd.randbytes(len(b)))
                self.assertEqual(len(self.alarms), 1)

    def test_other_endings_still_raise_it(self):
        for ending in ('.locked', '.[id-12].crypt', '.id-1234', '_4711_x', '.disabled'):
            with self.subTest(ending=ending):
                self.rename_all(ending)
                self.assertEqual(len(self.alarms), 1)


class WrittenAsLetters(Watch):
    """Encrypted data written out as base64 or hex looks like text to the measure of randomness."""
    WAYS = (as_letters, as_hex, as_lines)

    def test_under_the_same_name(self):
        for change in self.WAYS:
            for old in (True, False):
                with self.subTest(change=change.__name__, old=old), old_files(old):
                    self.start()
                    for i, p in enumerate(make_whole(self.dir, 12, kinds=('jpg', 'docx', 'pdf', 'png'))):
                        write(p, change(read(p), random.Random(i)))
                        self.watch.feed([(3, p)])
                    self.assertEqual(len(self.alarms), 1)

    def test_a_copy_that_takes_the_place(self):
        for name in (lambda p, i: p + '.locked', lambda p, i: os.path.join(self.dir, f'{i * 7919 + 1:08x}')):
            with self.subTest(name=name('x', 1)), old_files(False):
                self.start()
                for i, p in enumerate(make_whole(self.dir, 12, kinds=('jpg', 'docx', 'pdf', 'png'))):
                    new = write(name(p, i), as_letters(read(p), random.Random(i)))
                    self.watch.feed([(1, new), (3, new)])
                    os.remove(p)
                    self.watch.feed([(2, p)])
                    self.later(2)
                self.assertEqual(len(self.alarms), 1)

    def test_rewind_sees_that_such_a_file_is_damaged(self):
        for p in make_whole(self.dir, 4, kinds=('jpg', 'docx', 'pdf', 'png')):
            self.assertEqual(R.damage(p), '')
            write(p, as_letters(read(p), random.Random(1)))
            self.assertTrue(R.damage(p), p)

    def test_ordinary_text_under_these_names_is_left_alone(self):
        rnd = random.Random(3)
        table = b'<html><table>' + b'<tr><td>4711</td></tr>' * 400
        for name, b in (('report.xls', table), ('letter.doc', b'{\\rtf1 ' + b'dear all ' * 500), ('a.pdf', b'A' * 9000),
                        ('b.jpg', b'0' * 9000), ('c.png', TF.text(rnd)), ('d.docx', b'key;value\r\n' * 900),
                        ('photo.jpg', base64.b64encode(TF.jpg(rnd))), ('packed.png', base64.b64encode(TF.docx(rnd))),
                        ('small.jpg', base64.b64encode(rnd.randbytes(300))), ('notes.jpg', base64.b64encode(TF.text(rnd)))):
            self.assertEqual(R.looks_encrypted(name, b[:R.SAMPLE]), '', name)
        self.assertEqual(R.looks_encrypted('token.txt', as_letters(bytes(4000), rnd)[:R.SAMPLE]), '')    # text files: as before

    def test_a_text_file_packed_with_a_password_still_counts(self):
        """Only a whole picture or document that was given a text ending is left alone."""
        rnd = random.Random(5)
        for start in (b"7z\xbc\xaf'\x1c", b'PK\x03\x04', b'\xff\xd8\xff'):
            b = start + rnd.randbytes(4000)
            self.assertTrue(R.looks_encrypted('notes.txt', b))
            self.assertEqual(R.looks_encrypted('photo.jpg.txt', b), '')
        self.assertTrue(R.looks_encrypted('photo.jpg.txt', rnd.randbytes(4000)))

    def test_it_stays_quick(self):
        for x in (b'a', b' ', b'(', b'\n', b'=', b'\xff'):
            t = time.perf_counter()
            R.written_out(x * 200000)
            F.whole('jpg', b'\xff\xd8\xff\xe0\0\2\xff\xda\0\2' + x * 200000)
            self.assertLess(time.perf_counter() - t, 1, x)


STARTS = {'xlsm': b'PK\x03\x04', 'docm': b'PK\x03\x04', 'pub': b'\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1', 'tif': b'II*\0', 'tiff': b'MM\0*',
          'webp': b'RIFF\0\0\1\0WEBPVP8 ', 'cr2': b'II*\0\x10\0\0\0CR', 'nef': b'MM\0*', 'arw': b'II*\0', 'dng': b'II*\0',
          'cr3': b'\0\0\0\x18ftypcrx ', 'raf': b'FUJIFILMCCD-RAW ', 'orf': b'IIRO\x08\0\0\0', 'rw2': b'IIU\0\x18\0\0\0'}


class MoreKinds(Watch):
    """Macro workbooks, scans, WebP and camera RAW photos were neither watched nor saved, and nothing said so."""

    def test_they_are_watched(self):
        for kind, start in STARTS.items():
            with self.subTest(kind=kind), old_files():
                self.start()
                files = [write(os.path.join(self.dir, f'{i}.{kind}'), start + random.Random(i).randbytes(6000)) for i in range(12)]
                for p in files:
                    self.watch.feed([(3, p)])
                self.later()
                self.assertEqual((self.alarms, self.det.hits), ([], []))        # whole ones say nothing
                for i, p in enumerate(files):
                    write(p, random.Random(99 + i).randbytes(6000))
                    self.watch.feed([(3, p)])
                self.assertEqual(len(self.alarms), 1)

    def test_rewind_saves_them_except_camera_raw(self):
        for kind, start in STARTS.items():
            write(os.path.join(self.dir, 'x.' + kind), start + b'data' * 50 + kind.encode())
        v = RW.Vault(_env.work_dir('deep-kinds'), 1 << 30)
        v.snapshot([self.dir])
        self.assertEqual({R.ext_of(k) for k in v.index}, set(STARTS) - R.CAMERA_RAW)
        self.assertTrue(R.CAMERA_RAW <= set(STARTS))

    def test_both_windows_say_what_is_left_out(self):
        for name in ('ui/index.html', 'native/EllisNative/Views/SettingsExtras.cs'):
            with open(os.path.join(_env.ROOT, name), encoding='utf-8') as f:
                self.assertIn('not every kind. Camera RAW photos (unless you turn them on below), files kept only in the cloud and files over 256 MB are left out.', text := f.read())
                self.assertIn('Save camera RAW photos too', text)


class WholeOrNot(unittest.TestCase):
    """filecheck.whole() decides which file Rewind may leave alone, so a yes must be certain."""

    def test_whole_ones(self):
        for seed in range(6):
            for kind in ('docx', 'jpg', 'png'):
                self.assertTrue(F.whole(kind, TF.MAKE[kind](random.Random(seed))), (kind, seed))
            self.assertTrue(F.whole('docx', TF.docx(random.Random(seed), streamed=True)))

    def test_any_damaged_kilobyte_is_seen(self):
        for kind in ('docx', 'jpg', 'png'):
            rnd = random.Random(kind)
            b = TF.MAKE[kind](rnd)
            for at in range(0, len(b) - 4096, 3001):
                self.assertFalse(F.whole(kind, b[:at] + rnd.randbytes(4096) + b[at + 4096:]), (kind, at))
            self.assertFalse(F.whole(kind, b[:len(b) // 2]), kind)

    def test_a_picture_with_one_damaged_place(self):
        """Behind a chance match in the random bytes, the next look was up to 64 KB further on: one picture in ten with 4 KB
        overwritten was called whole."""
        rnd = random.Random(4)
        b = TF.jpg(rnd, 300000)
        for size in (4096, 16384):
            for i in range(400):
                at = rnd.randrange(1000, len(b) - size - 10)
                self.assertFalse(F.whole('jpg', b[:at] + rnd.randbytes(size) + b[at + size:]), (size, i))

    def test_a_picture_in_several_scans(self):
        def seg(mark, d):
            return bytes((0xFF, mark)) + (len(d) + 2).to_bytes(2, 'big') + d
        rnd = random.Random(4)
        data = lambda: rnd.randbytes(9000).replace(b'\xff', b'\xff\0') + b'\xff\xd0' + bytes(50)
        table = seg(0xC4, b'\x11' + bytes((0, 2, 1)) + bytes(13) + b'abc' + b'\0' + bytes((1,)) + bytes(15) + b'x')
        head = b'\xff\xd8' + seg(0xE1, b'Exif' + bytes(9000)) + seg(0xDB, bytes(65)) + seg(0xC2, bytes(15))
        scan = seg(0xDA, bytes((3, 1, 0, 2, 0, 3, 0, 0, 63, 0)))
        whole = head + seg(0xDD, b'\0\4') + table + scan + data() + table + scan + data() + seg(0xDA, bytes((1, 1, 0, 0, 63, 0))) + data() + b'\xff\xd9'
        for rest in (b'', bytes(3000), b'a maker\'s note', whole, b'\0\0\0\x18ftypmp42' + rnd.randbytes(9000)):
            self.assertTrue(F.whole('jpg', whole + rest), rest[:20])
        self.assertFalse(F.whole('jpg', whole + rnd.randbytes(3000)))
        self.assertFalse(F.whole('jpg', whole.replace(seg(0xDD, b'\0\4'), b'')))          # restart marks it did not announce
        self.assertFalse(F.whole('jpg', whole[:-2]))

    def test_what_cannot_be_told(self):
        rnd = random.Random(1)
        for kind in ('txt', 'pdf', 'mp4'):
            self.assertFalse(F.whole(kind, TF.MAKE[kind](rnd)), kind)
        z = io.BytesIO()
        with zipfile.ZipFile(z, 'w') as f:
            f.writestr('data', rnd.randbytes(5000))                 # a zip that is no document: anything may be inside
        self.assertFalse(F.whole('docx', z.getvalue()))
        self.assertFalse(F.whole('docx', TF.jpg(rnd)))
        z = io.BytesIO()
        with zipfile.ZipFile(z, 'w', zipfile.ZIP_LZMA) as f:
            f.writestr('[Content_Types].xml', rnd.randbytes(5000))
        b = z.getvalue()
        self.assertFalse(F.whole('docx', b[:200] + rnd.randbytes(900) + b[1100:]))      # no document is packed this way
        for b in (b'', b'PK\x03\x04', b'\xff\xd8\xff', b'\x89PNG\r\n\x1a\n'):
            for kind in F.CAN_BE_WHOLE:
                self.assertFalse(F.whole(kind, b))


class Store(unittest.TestCase):
    def setUp(self):
        self.docs = _env.work_dir('deep-docs')
        self.now = time.time()
        self.vault = RW.Vault(_env.work_dir('deep-store'), 1 << 30, clock=lambda: self.now)

    def version(self, name, b, hours_ago):
        """The file is saved by its owner and by Rewind that long ago."""
        p = write(os.path.join(self.docs, name), b, hours_ago * 3600)
        self.now = time.time() - hours_ago * 3600 + 60
        self.vault.snapshot([self.docs])
        return p


class OneThatFails(Store):
    def test_the_files_after_it_are_saved_too(self):
        for n in 'abcd':
            write(os.path.join(self.docs, n + '.txt'), n.encode() * 500)
        put = self.vault._put

        def full(data, *a, **k):
            if data[:1] == b'b':
                raise OSError(28, 'No space left on device')
            return put(data, *a, **k)
        for save in (lambda: self.vault.snapshot([self.docs]), lambda: self.vault.save_paths([os.path.join(self.docs, n + '.txt') for n in 'abcd'])):
            with mock.patch.object(self.vault, '_put', full), self.assertRaises(OSError):      # it is still said
                save()
            self.assertEqual(sorted(os.path.basename(r['path']) for r in self.vault.listing()[0]), ['a.txt', 'c.txt', 'd.txt'])
        self.assertEqual(self.vault.snapshot([self.docs]), 1)

    def test_it_ends_when_nothing_can_be_stored(self):
        for n in range(60):
            write(os.path.join(self.docs, f'{n}.txt'), b'%d ' % n * 300)
        tries = []

        def full(data, *a, **k):
            tries.append(1)
            raise OSError(28, 'No space left on device')
        with mock.patch.object(self.vault, '_put', full), self.assertRaises(OSError):
            self.vault.snapshot([self.docs])
        self.assertEqual(len(tries), 20)

    def failed_restore(self, now):
        p = self.version('a.docx', TF.MAKE['docx'](random.Random(1)), 48)
        write(p, now, 3600)
        self.now = time.time()
        with mock.patch.object(self.vault, '_replace', side_effect=PermissionError(13, 'Access is denied')):
            done = self.vault.restore([self.vault.item(p, self.vault.listing()[0][0]['versions'][0]['taken'])])
        self.assertEqual((done['ok'], read(p) == now), ([], True))
        self.vault.snapshot([self.docs])
        return self.vault.index[os.path.normcase(p)]['versions'][-1]

    def test_the_work_of_the_user_counts_after_a_restore_that_failed(self):
        now = TF.MAKE['docx'](random.Random(2))
        v = self.failed_restore(now)
        self.assertEqual((v['size'], v.get('replaced_by_restore')), (len(now), None))

    def test_damage_does_not(self):
        v = self.failed_restore(random.Random(7).randbytes(30000))
        self.assertEqual((v['size'], v.get('replaced_by_restore')), (30000, True))


class NewerGoodVersions(Store):
    """Going back a day also took back this morning's good work."""

    def test_a_day_back(self):
        kinds, files, morning = ('docx', 'jpg', 'png', 'txt'), {}, {}
        for i, k in enumerate(kinds):
            for what in ('damaged', 'edited'):
                files[what, k] = self.version(f'{what}.{k}', TF.MAKE[k](random.Random(i)), 48)
        yesterday = {key: read(p) for key, p in files.items()}
        for i, k in enumerate(kinds):
            for what in ('damaged', 'edited', 'new'):
                morning[what, k] = TF.MAKE[k](random.Random(100 + i + len(what)))
                files[what, k] = self.version(f'{what}.{k}', morning[what, k], 6)
        for k in kinds:
            for what in ('damaged', 'new'):
                write(files[what, k], random.Random(7).randbytes(30000))
        end = time.time()
        plan = self.vault.plan(end - 86400, end + 5)
        self.assertEqual(self.vault.restore(plan['restore'])['failed'], [])
        for k in kinds:
            sure = k != 'txt'                                       # nobody can tell whether a text is whole
            for what in ('damaged', 'edited'):
                self.assertTrue(read(files[what, k]) == (morning if sure else yesterday)[what, k], (what, k))
            self.assertEqual(read(files['new', k]) == morning['new', k], sure, k)
        self.assertEqual(sorted(plan['whole']), sorted(files['edited', k] for k in kinds if k != 'txt'))
        self.assertEqual(plan['no_version'], [files['new', 'txt']])
        self.assertEqual([it['path'] for it in plan['restore'] if it['newer']], [files['damaged', 'txt'], files['edited', 'txt']])

    def test_a_damaged_version_saved_in_that_time_is_not_taken(self):
        for change in (lambda b, r: r.randbytes(len(b)), TF.after_start, TF.every_other, as_letters):
            for i, k in enumerate(('docx', 'jpg', 'png', 'pdf', 'txt')):
                good = TF.MAKE[k](random.Random(i))
                p = self.version('a.' + k, good, 48)
                self.version('a.' + k, change(good, random.Random(i)), 5)
                end = time.time()
                plan = self.vault.plan(end - 86400, end + 5)
                self.assertEqual(self.vault.restore([it for it in plan['restore'] if it['path'] == p])['ok'], [p])
                self.assertTrue(read(p) == good, k)
                self.vault.index.clear()

    def test_a_version_kept_by_a_restore_is_not_taken(self):
        a, b = TF.docx(random.Random(1)), TF.docx(random.Random(2))
        p = self.version('a.docx', a, 48)
        write(p, b)
        self.now = time.time() - 3600
        self.vault.restore([self.vault.item(p, self.vault.index[os.path.normcase(p)]['versions'][0]['taken'])])
        write(p, b'x' * 9000)
        end = time.time()
        it = self.vault.plan(end - 86400, end + 5)['restore'][0]
        self.assertEqual((it['sha'], it['newer']), (RW.sha256(a), False))


class CopiesThatAreGoneOrDamaged(Store):
    def test_what_a_restore_replaces_is_really_kept(self):
        old, new = b'the first text ' * 90, b'my newer text ' * 90
        self.version('a.txt', old, 48)
        p = self.version('a.txt', new, 5)
        obj = self.vault._obj(RW.sha256(new))
        b = bytearray(read(obj))
        b[len(b) // 2] ^= 1
        write(obj, bytes(b) + b'more')
        self.vault = RW.Vault(self.vault.root, 1 << 30)
        vs = self.vault.index[os.path.normcase(p)]['versions']
        self.assertEqual(self.vault.restore([self.vault.item(p, vs[0]['taken'])])['ok'], [p])
        self.assertEqual(read(p), old)
        self.assertEqual(self.vault.restore([self.vault.item(p, vs[-1]['taken'])]), {'ok': [p], 'failed': []})
        self.assertEqual(read(p), new)
        on_disk = sum(os.path.getsize(os.path.join(d, f)) for d, ds, fs in os.walk(self.vault.objects) for f in fs)
        self.assertEqual(self.vault.used(), on_disk)

    def test_a_copy_that_is_gone_is_saved_again(self):
        p = self.version('a.txt', b'text ' * 90, 5)
        os.remove(self.vault._obj(RW.sha256(read(p))))
        self.assertEqual(self.vault.snapshot([self.docs]), 1)
        self.assertEqual(self.vault.snapshot([self.docs]), 0)
        self.assertEqual(self.vault.counts(), (1, 1))               # the same version, not one more
        self.assertEqual(self.vault._get(RW.sha256(read(p))), read(p))


@unittest.skipUnless(os.name == 'nt', 'a limit of Windows')
class LongPaths(Store):
    def setUp(self):
        """With long paths off, as Windows is set up."""
        super().setUp()
        nt = ctypes.WinDLL('ntdll')
        nt.RtlGetCurrentPeb.restype = ctypes.c_void_p
        flag = ctypes.c_ubyte.from_address(nt.RtlGetCurrentPeb() + 3)
        self.addCleanup(setattr, flag, 'value', flag.value)
        self.addCleanup(shutil.rmtree, '\\\\?\\' + self.docs, True)
        flag.value &= 0x7F

    def test_every_length_is_saved_and_put_back(self):
        files = {}
        for n in (200, 244, 250, 257, 270, 400):
            d = os.path.join(self.docs, str(n))
            while len(d) < n - 60:
                d = os.path.join(d, 'y' * 40)
            p = os.path.join(d, 'z' * (n - len(d) - 5) + '.txt')
            self.assertEqual(len(p), n)
            os.makedirs('\\\\?\\' + d)
            files[p] = (f'{n} ' * 300).encode()
            write('\\\\?\\' + p, files[p], 7200)
        self.now = time.time() - 3600
        self.assertEqual(self.vault.snapshot([self.docs]), len(files))
        self.assertEqual({e['path'] for e in self.vault.index.values()}, set(files))        # the usual form of the paths
        self.assertEqual(self.vault.snapshot([self.docs]), 0)
        self.assertFalse(any('gone' in e for e in self.vault.index.values()))
        for i, p in enumerate(files):
            if i % 2:
                os.remove('\\\\?\\' + p)
            else:
                write('\\\\?\\' + p, random.Random(1).randbytes(900))
        end = time.time()
        plan = self.vault.plan(end - 600, end + 5)
        self.assertEqual(self.vault.restore(plan['restore'])['failed'], [])
        self.assertEqual({p: read('\\\\?\\' + p) for p in files}, files)
        left = [f for d, ds, fs in os.walk('\\\\?\\' + self.docs) for f in fs if 'restore' in f]
        self.assertEqual(left, [])

    def test_a_very_long_name(self):
        p = os.path.join(self.docs, 'n' * 251 + '.txt')
        write('\\\\?\\' + p, b'one ' * 90, 7200)
        self.now = time.time() - 3600
        self.assertEqual(self.vault.save_paths([p]), 1)
        write('\\\\?\\' + p, b'two ' * 90)
        end = time.time()
        self.assertEqual(self.vault.restore(self.vault.plan(end - 600, end + 5)['restore'])['ok'], [p])
        self.assertEqual(read('\\\\?\\' + p), b'one ' * 90)

    def test_the_forms_of_a_path(self):
        for plain, full in (('C:\\a\\b.txt', '\\\\?\\C:\\a\\b.txt'), ('\\\\srv\\share\\b.txt', '\\\\?\\UNC\\srv\\share\\b.txt')):
            self.assertEqual((RW.long_form(plain), RW.long_form(full)), (full, full))
            self.assertEqual((RW.plain_form(full), RW.plain_form(plain)), (plain, plain))


class InTheApp(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp(prefix='ellis-deep-', dir=_env.TMP)
        self.docs = os.path.join(self.tmp, 'Documents')
        os.makedirs(self.docs)
        self.store = os.path.join(self.tmp, 'data', 'Rewind')
        os.makedirs(os.path.dirname(self.store))
        for target, name, value in ((P, 'REWIND_DIR', self.store), (P.E, 'APP_DIR', os.path.dirname(self.store)),
                                    (P, 'rewind_folders', lambda: [self.docs]), (P, 'log_event', lambda *a: None)):
            p = mock.patch.object(target, name, value)
            p.start()
            self.addCleanup(p.stop)
        self.reset()
        self.addCleanup(self.reset)
        self.addCleanup(shutil.rmtree, self.tmp, True)
        self.s = dict(P.DEFAULTS, rewind=True)

    @staticmethod
    def reset():
        P._rewind.update(vault=None, cap=None, thread=None, last=0.0, stored=0, error='', fails=0, walk_failed=False)
        if 'saved' in P._rewind:
            P._rewind['saved'] = 0.0

    def monitor(self, changed=()):
        m = object.__new__(P.Monitor)
        m.settings, m.stop_ev = self.s, threading.Event()
        m.ransom = mock.Mock(settled=lambda quiet: list(changed))
        return m

    # ---- deleting the saved versions while a run is under way
    def test_deleting_during_a_run_leaves_nothing_behind(self):
        files = [write(os.path.join(self.docs, f'{i:02d}.txt'), f'text {i} '.encode() * 90) for i in range(20)]
        reading, go_on = threading.Event(), threading.Event()
        real = R.read_head

        def slow(p, *a):
            if p.endswith('05.txt'):
                reading.set()
                go_on.wait(10)
            return real(p, *a)
        with mock.patch.object(RW.ransom, 'read_head', slow):
            self.monitor().poll_rewind()
            self.assertTrue(reading.wait(10))
            self.s['rewind'] = False                                # as Core.rewind_clear does first
            out = []
            t = threading.Thread(target=lambda: out.append(P.rewind_clear()))
            t.start()
            t.join(0.3)
            self.assertLess(self.seconds(lambda: P.rewind_status(self.s)), 5)       # the window goes on meanwhile
            go_on.set()
            t.join(10)
            P._rewind['thread'].join(10)
        self.assertEqual(out, [{'ok': True}])
        self.assertFalse(os.path.exists(self.store))
        self.assertEqual(P.rewind_status(self.s)['files'], 0)
        self.assertEqual(P._rewind['last'], 0)                      # switched on again, the first run is due at once
        self.s['rewind'] = True
        self.assertEqual(P.rewind_snapshot(self.s), 20)             # everything is saved anew
        v = P.rewind_vault(self.s)
        self.assertTrue(all(os.path.exists(v._obj(x['sha'])) for e in v.index.values() for x in e['versions']))
        self.assertEqual(len(v.index), len(files))

    def test_a_file_that_is_open_for_a_moment_does_not_stop_the_deleting(self):
        write(os.path.join(self.docs, 'a.txt'), b'text ' * 90)
        self.assertEqual(P.rewind_snapshot(self.s), 1)
        held = next(os.path.join(d, n) for d, _, names in os.walk(self.store) for n in names)
        f = open(held, 'rb')                                            # (as a virus scanner has it: nobody can delete it)
        threading.Timer(0.4, f.close).start()
        self.assertEqual(P.rewind_clear(), {'ok': True})
        self.assertFalse(os.path.exists(self.store))

    @staticmethod
    def seconds(what):
        t = time.monotonic()
        what()
        return time.monotonic() - t

    def test_whoever_still_holds_the_old_store_writes_nothing(self):
        p = write(os.path.join(self.docs, 'a.txt'), b'text ' * 90)
        P.rewind_snapshot(self.s)
        v = P.rewind_vault(self.s)
        it = v.item(p, v.index[os.path.normcase(p)]['versions'][0]['taken'])
        self.assertTrue(P.rewind_clear()['ok'])
        write(p, b'other ' * 90)
        self.assertEqual((v.snapshot([self.docs]), v.save_paths([p])), (0, 0))
        with mock.patch.object(P, 'rewind_vault', lambda s: v):
            P.rewind_snapshot(self.s)
        self.assertEqual(P._rewind['last'], 0)                      # a new store is not kept waiting for that run
        v.freeze('late')
        self.assertEqual(len(v.restore([it])['failed']), 1)
        self.assertEqual(read(p), b'other ' * 90)
        self.assertFalse(os.path.exists(self.store))

    def test_a_run_that_starts_too_late_makes_no_new_store(self):
        m = self.monitor()
        real = threading.Thread

        def off_first(*a, **k):
            self.s['rewind'] = False
            return real(*a, **k)
        with mock.patch.object(P.threading, 'Thread', off_first):
            m.poll_rewind()
        P._rewind['thread'].join(10)
        self.assertFalse(os.path.exists(self.store))

    def test_a_failure_says_why(self):
        write(os.path.join(self.docs, 'a.txt'), b'text ' * 90)
        P.rewind_snapshot(self.s)
        with mock.patch.object(P.shutil, 'rmtree'):
            r = P.rewind_clear()
        self.assertFalse(r['ok'])
        self.assertIn('Not all saved versions could be deleted', r.get('error', ''))

    def test_a_new_store_made_right_after_is_no_failure(self):
        P.rewind_snapshot(self.s)
        lock = P._rewind_lock

        class Lock:
            """Whoever waited for the lock gets it at once: here the window, which asks for the status."""
            def __enter__(self):
                lock.acquire()

            def __exit__(self, *a):
                lock.release()
                if P._rewind['vault'] is None:
                    with mock.patch.object(P, '_rewind_lock', lock):
                        P.rewind_vault({})
        with mock.patch.object(P, '_rewind_lock', Lock()):
            self.assertEqual(P.rewind_clear(), {'ok': True})

    def test_a_file_that_cannot_be_put_back_says_why_in_plain_words(self):
        p = write(os.path.join(self.docs, 'a.txt'), b'text ' * 90)
        P.rewind_snapshot(self.s)
        taken = P.rewind_files(self.s)['files'][0]['versions'][0]['taken']
        with mock.patch.object(RW.os, 'replace', side_effect=PermissionError(13, 'Permission denied', '\\\\?\\' + p)):
            v = P.rewind_vault(self.s)
            with mock.patch.object(v, '_save'):
                r = P.rewind_restore_one(self.s, p, taken)
        self.assertEqual(r, {'ok': False, 'error': 'Could not put it back: Permission denied'})

    # ---- what is saved between two walks
    def test_only_files_a_walk_would_come_to_are_saved_between_walks(self):
        def make(*parts):
            p = os.path.join(self.tmp, *parts)
            os.makedirs(os.path.dirname(p), exist_ok=True)
            return write(p, ' '.join(parts).encode())
        yes = [make('Documents', 'a.txt'), make('Documents', 'sub', 'b.txt')]
        no = [make('Videos', 'clip.mp4'), make('Documents2', 'c.txt'), make('Documents', 'node_modules', 'x', 'a.json'),
              make('Documents', '.cache', 'd.json')]
        P._rewind['last'] = time.time()
        self.monitor(yes + no).poll_rewind()
        P._rewind['thread'].join(10)
        self.assertEqual(sorted(e['path'] for e in P.rewind_vault(self.s).index.values()), sorted(yes))
        P._rewind['thread'] = None
        self.monitor(no).poll_rewind()
        self.assertIsNone(P._rewind['thread'])                      # nothing of it to save: no run

    # ---- the time shown as "Last saved"
    def test_the_time_stays_when_nothing_is_saved(self):
        p = write(os.path.join(self.docs, 'a.txt'), b'text ' * 90)
        P.rewind_snapshot(self.s)
        t = P.rewind_status(self.s)['last']
        self.assertGreater(t, 0)
        P.rewind_alarm(self.s, 'test')
        write(p, b'more ' * 90)
        with mock.patch.object(P.time, 'time', lambda now=time.time(): now + 7200):
            self.assertEqual(P.rewind_snapshot(self.s), 0)
            self.assertEqual(P.rewind_status(self.s)['last'], t)
            self.assertGreater(P._rewind['last'], t + 7000)         # but the next try is half an hour away
            with mock.patch.object(P, 'rewind_snapshot', side_effect=OSError('disk full')):
                P._rewind['last'] = 0.0
                self.monitor().poll_rewind()
                P._rewind['thread'].join(10)
            self.assertEqual(P.rewind_status(self.s)['last'], t)
            self.assertGreater(P._rewind['last'], t + 7000)

    def test_a_small_save_does_not_hide_walks_that_fail(self):
        p = write(os.path.join(self.docs, 'a.txt'), b'text ' * 90)
        for n in range(2):
            P._rewind['last'] = 0.0
            with mock.patch.object(P, 'rewind_snapshot', side_effect=OSError('disk full')):
                try:
                    self.monitor().poll_rewind()
                except OSError:
                    pass
                P._rewind['thread'].join(10)
            write(p, b'more ' * (90 + n))
            try:
                self.monitor([p]).poll_rewind()
            except OSError:
                pass
            P._rewind['thread'].join(10)
        with self.assertRaises(OSError):
            self.monitor().poll_rewind()
        P.rewind_snapshot(self.s)
        self.monitor().poll_rewind()

    def test_a_file_saved_between_walks_moves_the_time(self):
        p = write(os.path.join(self.docs, 'a.txt'), b'text ' * 90)
        P._rewind['last'] = time.time()
        self.assertEqual(P.rewind_status(self.s)['last'], 0)
        self.monitor([p]).poll_rewind()
        P._rewind['thread'].join(10)
        self.assertGreater(P.rewind_status(self.s)['last'], 0)

    def test_the_plan_counts_what_is_left_alone(self):
        write(os.path.join(self.docs, 'a.docx'), TF.docx(random.Random(1)))
        P.rewind_snapshot(self.s)
        plan = P.rewind_plan(self.s, 10)
        self.assertEqual((plan['restore'], plan['no_version'], plan['whole'], plan['newer']), (0, 0, 1, 0))


class FullStore(unittest.TestCase):
    """A large photo folder fills the store. Edits of documents must still be saved, and the copies of photos deleted
    long ago must make room, but never the copy of a file that is still there."""
    KB = 1024
    DAY = 86400

    def setUp(self):
        self.docs = _env.work_dir('deep-full')
        self.now = 1_700_000_000.0
        self.vault = RW.Vault(_env.work_dir('deep-full-store'), 100 * self.KB, clock=lambda: self.now)

    def put(self, name, kb=5):
        p = os.path.join(self.docs, name)
        with open(p, 'wb') as f:
            f.write(os.urandom(kb * self.KB))
        os.utime(p, (self.now, self.now))
        return p

    def run_after(self, days):
        self.now += days * self.DAY
        return self.vault.snapshot([self.docs])

    def saved(self, name):
        e = self.vault.index.get(os.path.normcase(os.path.join(self.docs, name)))
        return [v['taken'] for v in e['versions']] if e else []

    def fill(self):
        self.put('a-report.txt')
        for i in range(30):
            self.put(f'photo{i:02}.jpg')
        self.run_after(0)

    def test_photos_leave_room_for_edits(self):
        self.fill()
        self.assertGreater(self.vault.full, 0)
        self.assertLessEqual(self.vault.used(), 86 * self.KB)
        kept = [f'photo{i:02}.jpg' for i in range(30) if self.saved(f'photo{i:02}.jpg')]
        for _ in range(20):                                     # an edit every three days
            self.now += 3 * self.DAY
            self.put('a-report.txt')
            self.run_after(0)
            self.assertEqual(self.saved('a-report.txt')[-1], self.now)
        self.assertEqual([n for n in kept if not self.saved(n)], [], 'photos that are still there keep their copy')

    def test_deleted_photos_make_room_after_thirty_days_oldest_first(self):
        self.fill()
        kept = [f'photo{i:02}.jpg' for i in range(30) if self.saved(f'photo{i:02}.jpg')]
        first, second, rest = kept[0], kept[1], kept[2:]
        os.remove(os.path.join(self.docs, first))
        self.run_after(1)
        os.remove(os.path.join(self.docs, second))
        self.run_after(1)
        self.put('new.txt')
        self.run_after(20)
        self.assertTrue(self.saved(first) and self.saved(second), 'too early')
        self.assertFalse(self.saved('new.txt'))
        self.run_after(12)
        self.assertFalse(self.saved(first))
        self.assertTrue(self.saved('new.txt') or not self.saved(second))
        self.assertEqual([n for n in rest if not self.saved(n)], [])

    def test_nothing_deleted_goes_while_there_is_room(self):
        p = self.put('old.txt')
        self.run_after(0)
        os.remove(p)
        self.run_after(1)
        self.run_after(400)
        self.assertTrue(self.saved('old.txt'))

    def deleted_and_full(self):
        self.fill()
        name = next(f'photo{i:02}.jpg' for i in range(30) if self.saved(f'photo{i:02}.jpg'))
        os.remove(os.path.join(self.docs, name))
        self.run_after(1)
        self.now += 40 * self.DAY
        return name

    def test_not_during_an_alarm(self):
        name = self.deleted_and_full()
        self.vault.freeze('test')
        self.vault._prune(10)
        self.assertTrue(self.saved(name))
        self.vault.thaw()
        self.vault._prune(10)
        self.assertFalse(self.saved(name))
        self.assertGreater(len(self.vault.index), 10, 'only the deleted one, whatever the room')

    def test_not_when_nobody_can_say_that_it_is_gone(self):
        name = self.deleted_and_full()
        with mock.patch.object(RW.os, 'lstat', side_effect=PermissionError):
            self.vault._prune(10)
        self.assertTrue(self.saved(name), 'its folder may not be opened')
        with mock.patch.object(RW.os.path, 'isdir', return_value=False):
            self.vault._prune(10)
        self.assertTrue(self.saved(name), 'its drive is not plugged in')
        self.put(name)
        self.vault._prune(10)
        self.assertTrue(self.saved(name), 'it is back')

    def test_a_copy_shared_with_a_file_that_is_still_there_stays_readable(self):
        self.put('one.jpg')
        with open(os.path.join(self.docs, 'one.jpg'), 'rb') as f:
            data = f.read()
        write(os.path.join(self.docs, 'two.jpg'), data)
        self.run_after(0)
        os.remove(os.path.join(self.docs, 'one.jpg'))
        self.run_after(1)
        self.now += 40 * self.DAY
        self.vault._prune(10)
        self.assertFalse(self.saved('one.jpg'))
        e, = self.vault.index.values()
        self.assertEqual(self.vault._get(e['versions'][-1]['sha']), data)

    def test_a_full_store_is_cleared_out_once_per_run(self):
        self.fill()
        for i in range(20):
            self.put(f'more{i}.txt')
        with mock.patch.object(self.vault, '_prune', wraps=self.vault._prune) as prune:
            self.run_after(1)
        self.assertLessEqual(prune.call_count, 2)

    def test_both_windows_say_what_goes(self):
        for name in ('ui/index.html', 'native/EllisNative/Views/SettingsExtras.cs'):
            with open(os.path.join(_env.ROOT, name), encoding='utf-8') as f:
                s = f.read()
            self.assertIn(f'more than {RW.HOLD // 86400} days ago go first, then the copies of files that were deleted or moved '
                          f'away more than {RW.GONE_HOLD // 86400} days ago', s, name)
            self.assertIn('of a file you still have is never removed', s, name)


class Shown(unittest.TestCase):
    def state(self, settings, status, paused=()):
        return {x['name']: x['state'] for x in SG.layers(settings, status, paused)}['Rewind']

    def test_rewind_is_on_only_while_it_runs(self):
        good = {'alive': True, 'checks': {'rewind': {'enabled': True, 'ok': True}}}
        bad = {'alive': True, 'checks': {'rewind': {'enabled': True, 'ok': False}}}
        self.assertEqual(self.state({'rewind': True}, good), 'on')
        self.assertEqual(self.state({'rewind': True}, bad), 'offline')
        self.assertEqual(self.state({'rewind': True}, good, {'rewind': 300}), 'offline')
        self.assertEqual(self.state({'rewind': True}, None), 'off')
        self.assertEqual(self.state({'rewind': True}, dict(good, alive=False)), 'off')
        self.assertEqual(self.state({'rewind': False}, good), 'off')
        self.assertEqual(self.state({}, good), 'off')
        self.assertEqual({x['name']: x['state'] for x in SG.layers({}, None, {})}['Spectre'], 'on')     # works in scans too

    def test_both_windows_read_the_settings_again_after_deleting(self):
        """Read from the source: the box "Keep earlier versions" stayed ticked although Rewind had been switched off."""
        for name, start, end, again, staged in (
                ('ui/app.js', "$('rewind-clear').addEventListener", '\n  });', 'await refreshState();', "stage('rewind', curVal('rewind'))"),
                ('native/EllisNative/Views/SettingsExtras.cs', 'async void RewindClear()', '\n    }', 'await S.RefreshState();',
                 'Pending.Stage("rewind", Pending.CurBool("rewind"))')):
            with open(os.path.join(_env.ROOT, name), encoding='utf-8') as f:
                s = f.read()
            s = s[s.index(start):]
            s = s[:s.index(end)]
            self.assertIn(again, s, name)
            self.assertIn(staged, s, name)


if __name__ == '__main__':
    unittest.main()
