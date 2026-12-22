# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Riza Karlsen
"""Is a file still whole further in (filecheck.py)? Every file here is made in memory by the test itself; "damage" is
random bytes written over a part of it."""
import io
import random
import struct
import unittest
import zipfile
import zlib

from tests import _env  # noqa: F401  (redirects the data folder before anything of Ellis is loaded)
import filecheck as F


def png(rnd, n=40000):
    def chunk(kind, d):
        return struct.pack('>I', len(d)) + kind + d + struct.pack('>I', zlib.crc32(kind + d))
    w = 64
    h = n // (w * 3)
    z = zlib.compress(b''.join(b'\0' + rnd.randbytes(w * 3) for _ in range(h)))
    return (b'\x89PNG\r\n\x1a\n' + chunk(b'IHDR', struct.pack('>IIBBBBB', w, h, 8, 2, 0, 0, 0))
            + b''.join(chunk(b'IDAT', z[i:i + 8192]) for i in range(0, len(z), 8192)) + chunk(b'IEND', b''))


def jpg(rnd, n=40000):
    """The shape of a .jpg: marked pieces, then picture data in which every FF is followed by 00."""
    def seg(mark, d):
        return bytes((0xFF, mark)) + struct.pack('>H', len(d) + 2) + d
    return (b'\xff\xd8' + seg(0xE0, b'JFIF\0\1\1\0\0\1\0\1\0\0') + seg(0xDB, bytes(range(65))) + seg(0xC0, bytes(15))
            + seg(0xC4, bytes(180)) + seg(0xDA, bytes(10)) + rnd.randbytes(n).replace(b'\xff', b'\xff\0') + b'\xff\xd9')


def docx(rnd, n=40000, streamed=False):
    class OneWay(io.RawIOBase):                 # a file that cannot go back: lengths then follow each part
        def __init__(self):
            self.b = b''

        def writable(self):
            return True

        def write(self, x):
            self.b += bytes(x)
            return len(x)
    out = OneWay() if streamed else io.BytesIO()
    with zipfile.ZipFile(out, 'w', zipfile.ZIP_DEFLATED) as z:
        z.writestr('[Content_Types].xml', '<Types/>' * 20)
        z.writestr('word/document.xml', rnd.randbytes(n).hex())
        z.writestr('word/media/image1.png', rnd.randbytes(n // 4), zipfile.ZIP_DEFLATED if streamed else zipfile.ZIP_STORED)
        z.writestr('word/styles.xml', '<w:style/>' * 300)
    return out.b if streamed else out.getvalue()


def pdf(rnd, n=40000):
    out, at = b'%PDF-1.7\n', []
    for i in range(1, 9):
        d = zlib.compress(rnd.randbytes(n // 8))
        at.append(len(out))
        out += b'%d 0 obj\n<< /Length %d /Filter /FlateDecode >>\nstream\n' % (i, len(d)) + d + b'\nendstream\nendobj\n'
    return (out + b'xref\n0 9\n0000000000 65535 f \n' + b''.join(b'%010d 00000 n \n' % a for a in at)
            + b'trailer\n<< /Size 9 >>\nstartxref\n%d\n%%%%EOF\n' % len(out))


def text(rnd, n=40000):
    return ' '.join(rnd.choice(('home', 'budget', 'meeting', 'recipe', 'holiday')) for _ in range(n // 7)).encode()


def mp4(rnd, n=40000):
    def box(kind, d):
        return struct.pack('>I', len(d) + 8) + kind + d
    return box(b'ftyp', b'isom\0\0\2\0isomiso2') + box(b'mdat', rnd.randbytes(n)) + box(b'moov', box(b'mvhd', bytes(100)) + box(b'trak', bytes(3000)))


MAKE = {'png': png, 'jpg': jpg, 'docx': docx, 'zip': lambda r: docx(r, streamed=True), 'pdf': pdf, 'txt': text, 'mp4': mp4}


def after_start(b, rnd):
    return b[:4096] + rnd.randbytes(len(b) - 4096)


def every_other(b, rnd):
    bad = rnd.randbytes(len(b))
    return b''.join((b if (i // 4096) % 3 == 0 else bad)[i:i + 4096] for i in range(0, len(b), 4096))


def ask(kind, b):
    return F.broken(kind, io.BytesIO(b))


class Whole(unittest.TestCase):
    def test_whole_files_are_not_called_broken(self):
        for kind, make in MAKE.items():
            for seed in range(8):
                with self.subTest(kind=kind, seed=seed):
                    self.assertEqual(ask(kind, make(random.Random(seed))), '')

    def test_a_file_cut_short_is_not_called_broken(self):
        """A download that stopped, or a file that is still being written: nobody overwrote it. After a power cut the
        rest of a file can also be zeros."""
        for kind, make in MAKE.items():
            b = make(random.Random(1))
            for share in (.25, .4, .5, .7, .9, .99):
                n = int(len(b) * share)
                with self.subTest(kind=kind, share=share):
                    self.assertEqual(ask(kind, b[:n]), '')
                    self.assertEqual(ask(kind, b[:n] + bytes(len(b) - n)), '')

    def test_only_the_last_bytes_missing(self):
        """Seen with real pictures: with 5 to 15 zeros at its end nearly every PNG was called damaged."""
        rnd = random.Random(5)
        for name, make in MAKE.items():
            b = make(rnd)
            for k in range(1, 40):
                for x in (b[:-k], b[:-k] + bytes(k)):
                    self.assertEqual(F.broken(name, io.BytesIO(x)), '', (name, k, len(x) == len(b)))

    def test_text_in_other_writing_systems(self):
        rnd = random.Random(2)
        for enc, a, b in (('gb18030', 0x4e00, 0x9fa5), ('utf-16-le', 0x4e00, 0x9fa5), ('cp949', 0xac00, 0xd7a3), ('utf-8', 0x4e00, 0x9fa5)):
            t = ''.join(chr(rnd.randrange(a, b)) for _ in range(20000)).encode(enc, 'ignore')
            with self.subTest(enc=enc):
                self.assertEqual(ask('txt', t), '')
                self.assertEqual(ask('txt', b'Notes, in two languages. ' * 200 + t), '')

    def test_a_scrambled_game_save_named_json(self):
        self.assertEqual(ask('json', bytes(3000) + random.Random(3).randbytes(60000)), '')

    def test_a_file_under_another_name_is_judged_by_what_it_is(self):
        self.assertEqual(ask('png', jpg(random.Random(4))), '')
        self.assertEqual(ask('pdf', docx(random.Random(4))), '')

    def test_small_and_unknown_files(self):
        self.assertEqual(ask('jpg', b''), '')
        self.assertEqual(ask('jpg', b'\xff\xd8\xff' + random.Random(5).randbytes(5000)), '')
        self.assertEqual(ask('xyz', random.Random(5).randbytes(50000)), '')


class Damaged(unittest.TestCase):
    def test_damage_after_the_first_4_kb(self):
        for kind, make in MAKE.items():
            for seed in range(5):
                rnd = random.Random(seed)
                with self.subTest(kind=kind, seed=seed):
                    self.assertTrue(ask(kind, after_start(make(rnd), rnd)))

    def test_damage_to_two_of_every_three_blocks(self):
        for kind, make in MAKE.items():
            if kind == 'mp4':
                continue                        # its picture data looks random anyway: only the boxes can be followed
            for seed in range(5):
                rnd = random.Random(seed)
                with self.subTest(kind=kind, seed=seed):
                    self.assertTrue(ask(kind, every_other(make(rnd), rnd)))

    def test_a_part_that_is_not_packed_is_known_by_its_checksum(self):
        """Pictures in a .docx are often stored as they are: random bytes there are odd only because the checksum says so."""
        rnd = random.Random(9)
        whole = docx(rnd)
        at = whole.index(b'word/media/image1.png') + 2000
        bad = whole[:at] + rnd.randbytes(5000) + whole[at + 5000:]
        self.assertTrue(ask('docx', bad))
        contents = whole.index(b'PK\x01\x02')                   # the same without the list of contents at the end
        self.assertEqual(ask('docx', whole[:contents]), '')
        self.assertTrue(ask('docx', bad[:contents]))


class Careful(unittest.TestCase):
    def test_a_huge_file_is_read_in_a_few_places_only(self):
        class Huge(io.RawIOBase):
            """5 GB that repeat one block; counts what is read."""
            def __init__(self, start):
                self.start, self.pos, self.total = start, 0, 0
                self.block = random.Random(6).randbytes(4096)

            def seek(self, n, how=0):
                self.pos = n if how == 0 else self.pos + n if how == 1 else 5 << 30
                return self.pos

            def tell(self):
                return self.pos

            def read(self, n=-1):
                self.total += n
                at, self.pos = self.pos, self.pos + n
                b = (self.block * (n // 4096 + 2))[at % 4096:at % 4096 + n]
                return (self.start[at:] + b)[:n] if at < len(self.start) else b
        for kind, make in MAKE.items():
            f = Huge(make(random.Random(7))[:4096])
            F.broken(kind, f)
            with self.subTest(kind=kind):
                self.assertLessEqual(f.total, 8 << 20)

    def test_a_large_zip_is_not_read_whole(self):
        out = io.BytesIO()
        with zipfile.ZipFile(out, 'w', zipfile.ZIP_STORED) as z:
            for i in range(12):
                z.writestr(f'film{i}.bin', random.Random(i).randbytes(1 << 20))
        read = []

        class Counted(io.BytesIO):
            def read(self, n=-1):
                b = super().read(n)
                read.append(len(b))
                return b
        self.assertEqual(F.broken('zip', Counted(out.getvalue())), '')
        self.assertLessEqual(sum(read), 8 << 20)
        read.clear()
        b = out.getvalue()
        self.assertEqual(F.broken('zip', Counted(b[:b.index(b'PK\x01\x02')])), '')
        self.assertLessEqual(sum(read), 8 << 20)

    def test_nonsense_never_raises(self):
        for kind, make in MAKE.items():
            whole = make(random.Random(8), ) if kind == 'zip' else make(random.Random(8), 12000)
            for seed in range(60):
                rnd = random.Random(seed)
                b = bytearray(whole)
                for _ in range(rnd.randrange(1, 30)):
                    b[rnd.randrange(len(b))] = rnd.choice((0, 1, 0x7F, 0xFF, rnd.randrange(256)))
                self.assertIsInstance(ask(kind, bytes(b)), str)


if __name__ == '__main__':
    unittest.main()
