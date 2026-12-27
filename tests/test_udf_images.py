# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Riza Karlsen
"""Disc images with a UDF list of files, the one Windows shows (udffile.py). WINDOWS is a small image that Windows' own component
for writing discs made from two harmless files; the others are put together here."""
import base64
import lzma
import struct
import time
import unittest

from tests import _env  # noqa: F401
import engine as E
import udffile as U
from tests.test_attached_files import CLEAN, SCRIPT, rate, zipped
from tests.test_bypasses import iso

RISKY = ('high', 'critical')
BLOCK = 2048
# UDF 2.50, with a partition for the lists of files
WINDOWS = (
    '{Wp48S^xk9=GL@E0stWa8~^|S5YJf5_W%C}v0VTFZ~g!OqqqM@K1daEIbl(_k|^e*h6nlX<Q{_4FU2}M0ZXxd$%=|iFQX0Ff2QM%BN0>JSs2B2isE<oMc)d8N!=yRL!@NJ`}}OAQ{lPW'
    'l71&#78{uKIk}5e&3c>EZ|R7(XfI4q&!j0BHsW`BF$RDUNKR~OEEHYCz$|fB)b|L3hHa8-$K3;d1as8<7B3zvn7>}SedP`{U`h}5;14dmZjQGgJS-E)cyBEjfud3=O^HTm4)7x27f_A{'
    ';pZ3r4;n96ZabK_{y!!ru>E1i;TBlqhE7Gj_Hf+|2d$7vBSFa4E(jb^w|ZcbG2ih+vk%f8eK(NI3SU{0f={G9;pqFh^o7=*!c|hcdwvg27p06Kg=b3OrF`~tcWO2?Q9EJxoUb5AdL>NH'
    'RV!lF0MN-4%^YyE-`nfmVO#+#unn>~HD~fbns2S~2#P)0^tzIJjLSO^op*09JW78d{F->f!q$QA_JE)4IReVk94sUn@|oZ~3kIY;!zNAG^Cu7aUP6}2<-$Zh*#WkW*2E`qPS9x+D9$m@'
    'QylEkV8kf?q|}~2*`&_1H2eu)`2S?8iZmh>+C??l0oN-#C*QYqXC&T2PLTxNN6|xc*{TmLKqrJq9Mhob?bTeweU)8lNwT50`My+(cVc#|S>)wg1qk`a+O7QiQY&=L9$O$n`Q1}J_$g!w'
    'JAlh7Y~Qszw%b;o`#<FB_ap}}x2vD(5t@YFOH<!)*yvE>(v~26fSCw67i$Q<c~T+XTMFNooE8!3NzOPJXH3|N@WOUQyDjzYok=r1JLs9M1>29>&F>;tUlO0^orz!v0h6EL`{_UV6qHe1'
    '#<(g(*hPop8-H@4qJoOZ8+N{<@E1O6YjAF}*rkyai~KhN2;WMRic{a<KRKY66y%rLN`zlfjgrtWmeDX!2~y4HT(D7urpv@%VuP^3c=OnniARMG$FiZu&ztOn09y->9b&Ki_t*=HlA!f2'
    'PqV@FW`SX#fa%Z~pt9<~FKnoco_GxhvK!LIRqANA7X^R|ECi*Xr!*t5b^$m4SH!X5<oZ)|6<H69=-@z=E7|X@rYaWA-a~IuY2z)!YX$JV%SgM^K;OlhVJ_;LJLZbK*0Mu@oRH6wiGTRX'
    ';`Kz^b6*2wj*9&dC>A%uAl+A;8`0o<c@wO4G)qE41)hFaZOH`S>mbXFFvi+o=}2u=X!&{+oO(Fh0q6xMu(if5^tzS#)UzSIdnfyq-YP~|i`&ri`f|B~yl}QgNy7JFF<*=Gpaw{$S6QrZ'
    '8PA>nZeJ4RdF|6J{$ZB{zLpgukkG7xSxa1*W$aN1((h|#gE&hHwRM^g(4Ke$>Q+tu_f}nUP~XbLPaZY!@1BXa9vGj{ug(OJaNVXC`2>?k&@^FPKJ_C^Ho0b95s(57)<vn!3KcgC$V8Uo'
    'c+^$>U8M7{WCj}}ywq`&8VxBc(;^qhsrCz_)R`^cLK;hbzuvL8Z`t-LhH`8woXJ(;pIk!!6hYI5jjsgiwJVWRCAG$ELkO8IZq7@9w83unDeRKD@u8Ny97?MsCyxYK&MWF4NuFRKs$iw{'
    '*s|9{-oQ+9`5MTWkY@QxtAgt*>k1$>y3~$WIu(DtCo9vO3Aqn}4u|{Y@&ZG@S0Wf^-jQjJj{U<_u+iE*<foRP8;H1~(45b|JRrRYaeuxYG(t(<&mQ%!<T=?3c%!zdEeK&SwfxoM$H<(*'
    'AOat>ML<_C^z<$$&}fbZ<Noplu8;H?Fyu7V2D7GvV(d-Ef9UYEy&l4U-bN53$Te1Ev9<0vg+Ua<=c4pc2<g@v%_F7J6J@VS!XKQ^W=Ldj$4Q2;Ri=t}jllFf>P?NS>)oj9<kEO1`K5l;'
    'k3sQ&kHGG+f^eYpj#e5Jwbt(v6*K{;`SNpLk05Mh&}uBeiNDF%<^qC^WYf-Zk)|y~-ZwWV#8`a$6I5DbwrgOM4|j-4>mged^h$7|X%l&W?sdY6;+|&ySWTn3<?2n?PY+$bVr{fo{H|&X'
    'B=6H(MIfO5<zq=-%PqH6Wk-5<)vUr{#D0>&kDQNuNAt5&e&tX0OlC^PX!#Z)8%>(6dJV7yW(4t&8am%y2<jIQ)D|{d{6L$;KwcNmQeBZK>z0$R@^IC(Igd;0_*~}=&Uy9f&2&la#$FxW'
    'qK^YI{jHJ>8oftuBcMkd^O%tRx=R$j%4kWc6g~}~h86z?cgGXg8XYj`ZrYzII<ngfE4!Ut)50Ry(l){MQzcOM$EbPSj+MU7%PF{fk_eLXz^iUC(}QS0l&l&h`hQ^ch8^~2uQ6Y%SfImA'
    '8u&>Qw=g~aU#;PF$STux`m6A2@zp-y*LRA^1isa{+eT^nJ?@(iwHAaQan_-}yRCv%%3$m&;nTq+=fp9?+pGP$)Y^CA&R41(Q9ki|vM?5TvJnTL?7OEwL~5Omynno%+Z`v0#>t@WCGQmt'
    'dk9|XgS>s!jUb$fG?V6i`FyQV2F)gDRM1R|JN!|?*2q`C{pbKY%k<t5fC{IIdEpFa>Cn$T6vXgKQ!rpt!}0C9W|FGg(KauH21@JIlrQ7IOb5vN1$3}cbV$tr00000@?LXXM%5Gt00GSp'
    'fPh>8h4B&gvBYQl0ssI200dcD')


def why(r):
    return ' | '.join(x[1] for x in r['reasons'])


def tagged(kind, body, size=0):
    b = bytearray(struct.pack('<HHBBHHHI', kind, 2, 0, 0, 1, 0, 0, 0) + body)
    b += bytes(max(0, size - len(b)))
    b[4] = sum(b[:4] + b[5:16]) & 0xFF
    return bytes(b)


def fid(name, block, marks=0):
    raw = b'' if marks & 8 else b'\x10' + name.encode('utf-16-be')
    b = struct.pack('<HBB', 1, marks, len(raw)) + struct.pack('<IIH6x', BLOCK, block, 0) + struct.pack('<H', 0) + raw
    return tagged(257, b, len(b) + 16 + 3 & ~3)


def entry(kind, data, form, pieces=()):
    """A file entry. form 3: the contents lie in the entry itself; else pieces of (block, length)."""
    ads = data if form == 3 else b''.join(struct.pack('<II', n, at) + (bytes(8) if form else b'') for at, n in pieces)
    head = bytearray(160)
    struct.pack_into('<H', head, 4, 4)
    head[11] = kind
    struct.pack_into('<H', head, 18, form)
    struct.pack_into('<Q', head, 40, len(data))
    struct.pack_into('<II', head, 152, 0, len(ads))
    return tagged(261, bytes(head) + ads, BLOCK)


START = 300


def image(files, form=0, at=256, loop=False, split=False, hidden=(), front=None):
    """A UDF image. files: {name: contents}; in one folder "docs"."""
    blocks = {0: tagged(256, bytes(384) + struct.pack('<IIH6x', BLOCK, 1, 0), BLOCK)}
    free, fids = [3], []

    def put(data):
        k = free[0]
        free[0] += max(1, -(-len(data) // BLOCK))
        blocks[k] = data
        return k
    for name, data in files.items():
        if form == 3 and len(data) < 1800:
            e = put(entry(5, data, 3))
        elif split:
            cut = [data[i:i + BLOCK] for i in range(0, len(data), BLOCK)]
            where = []
            for c in cut:
                where.append((put(c), len(c)))
                free[0] += 1                                # nothing lies in one piece
            e = put(entry(5, data, form % 3, where))
        else:
            e = put(entry(5, data, form % 3, [(put(data), len(data))]))
        fids.append(fid(name, e, 1 if name in hidden else 0))
    inner = fid('', 1, 10) + b''.join(fids) + (fid('again', 2, 2) if loop else b'')
    blocks[2] = entry(4, inner, 0, [(put(inner), len(inner))])
    root = fid('', 1, 10) + fid('docs', 2, 2)
    blocks[1] = entry(4, root, 0, [(put(root), len(root))])
    volume = bytearray(440 - 16 + 6)
    struct.pack_into('<I', volume, 212 - 16, BLOCK)
    struct.pack_into('<IIH', volume, 248 - 16, BLOCK, 0, 0)
    struct.pack_into('<II', volume, 264 - 16, 6, 1)
    volume[440 - 16:] = struct.pack('<BBHH', 1, 6, 1, 0)
    part = bytearray(196 - 16)
    struct.pack_into('<II', part, 188 - 16, START, free[0] + 5)
    out = bytearray(front or b'').ljust((START + free[0] + 5) * BLOCK, b'\0')

    def write(sector, b):
        out[sector * BLOCK:sector * BLOCK + len(b)] = b
    for i, mark in enumerate((b'BEA01', b'NSR02', b'TEA01')):
        write((16 if front is None else 19) + i, b'\0' + mark + b'\1')
    write(at, tagged(2, struct.pack('<IIII', 16 * BLOCK, 260, 16 * BLOCK, 280), BLOCK))
    for vds in (260, 280):
        write(vds, tagged(5, bytes(part), BLOCK))
        write(vds + 1, tagged(6, bytes(volume), BLOCK))
        write(vds + 2, tagged(8, b'', BLOCK))
    for k, b in blocks.items():
        write(START + k, b)
    return bytes(out)


class Reading(unittest.TestCase):
    def test_an_image_written_by_windows(self):
        b = lzma.decompress(base64.b85decode(WINDOWS))
        got, whole = U.files(b)
        self.assertTrue(whole)
        self.assertEqual({n: U.read(b, p, 99999) for n, p, s, h in got}, {'readme.txt': b'hello world\r\n', 'sub/\xdc \u6f22\u5b57.txt': b'second\r\n' * 400})
        r = rate('a.iso', b)
        self.assertEqual((r['kind'], r['level'], r['score'], r['incomplete']), ('iso', 'low', 0, False))

    def test_every_way_to_store_a_file(self):
        files = {'a.txt': b'short', 'b.bin': bytes(range(256)) * 40, 'c.txt': b''}
        for form in (0, 1, 3):
            for split in (False, True):
                b = image(files, form, split=split)
                got, whole = U.files(b)
                with self.subTest((form, split)):
                    self.assertTrue(whole)
                    self.assertEqual({n: U.read(b, p, 99999) for n, p, s, h in got}, {'docs/' + n: d for n, d in files.items()})


class Rated(unittest.TestCase):
    def test_a_harmful_script(self):
        for form in (0, 1, 3):
            for split in (False, True):
                with self.subTest((form, split)):
                    b = image({'readme.txt': b'hi', 'run.ps1': SCRIPT}, form, split=split)
                    self.assertIn(rate('a.iso', b)['level'], RISKY)
                    r = rate('a.iso', image({'readme.txt': b'hi', 'run.ps1': CLEAN}, form, split=split))
                    self.assertEqual((r['level'], r['incomplete']), ('low', False))
        self.assertIn(rate('a.zip', zipped({'a.iso': image({'run.ps1': SCRIPT})}))['level'], RISKY)

    def test_the_other_lists_show_something_harmless(self):
        front = iso({'README.TXT': b'nothing here'}, {'readme.txt': b'nothing here'}, udf=True)
        b = image({'run.ps1': SCRIPT}, front=front)
        r = rate('a.iso', b)
        self.assertIn(r['level'], RISKY)
        self.assertIn('README.TXT'.lower(), r['details']['image files'].lower())

    def test_a_start_in_another_place(self):
        b = image({'run.ps1': SCRIPT}, at=0)
        n = len(b) // BLOCK
        for at in (256, n - 1, n - 257, 512):
            if at < n:
                with self.subTest(at):
                    c = bytearray(b)
                    c[at * BLOCK:at * BLOCK + BLOCK] = b[:BLOCK]
                    c[:BLOCK] = bytes(BLOCK)
                    if not START <= at < n - 5:
                        self.assertIn(rate('a.iso', bytes(c))['level'], RISKY)

    def test_the_spare_copy(self):
        b = bytearray(image({'run.ps1': SCRIPT}))
        b[261 * BLOCK:262 * BLOCK] = bytes(BLOCK)
        self.assertIn(rate('a.iso', bytes(b))['level'], RISKY)

    def test_a_shortcut_beside_a_program(self):
        r = rate('a.iso', image({'invoice.lnk': b'L\0\0\0' + bytes(80), 'a.bat': CLEAN}, hidden=('a.bat',)))
        self.assertIn('hidden files', why(r))
        self.assertIn('classic malware ISO layout', why(r))


class Damaged(unittest.TestCase):
    def test_what_cannot_be_read_is_said(self):
        b = image({'readme.txt': b'hi', 'run.ps1': CLEAN})
        for k, at in (('the start', 256), ('the file set', START), ('the first folder', START + 1), ('the second folder', START + 2)):
            with self.subTest(k):
                c = bytearray(b)
                c[at * BLOCK:at * BLOCK + 40] = b'\xff' * 40
                self.assertTrue(rate('a.iso', bytes(c))['incomplete'])

    def test_a_folder_inside_itself(self):
        got, whole = U.files(image({'a.txt': b'hi'}, loop=True))
        self.assertEqual([x[0] for x in got], ['docs/a.txt'])

    def test_made_to_take_long(self):
        big = b''.join(fid('d%d' % i, 1000 + i, 2) for i in range(9000))        # folders that all list the same 8 MB
        b = bytearray(image({'a.txt': b'hi'})).ljust((START + 11000) * BLOCK, b'\0')
        lists = 5000
        b[(START + lists) * BLOCK:(START + lists) * BLOCK + len(big)] = big
        size = 4 * 1024 * 1024
        for i in [1] + list(range(1000, 4500)):
            b[(START + i) * BLOCK:(START + i + 1) * BLOCK] = entry(4, bytes(size), 0, [(lists, size)])
        part = bytearray(b[260 * BLOCK:261 * BLOCK])
        struct.pack_into('<I', part, 192, 11000)
        b[260 * BLOCK:261 * BLOCK] = part
        t = time.perf_counter()
        got, whole = U.files(bytes(b))
        self.assertLess(time.perf_counter() - t, 4)
        self.assertFalse(whole)

    def test_random_damage(self):
        import random
        d, b, t = random.Random(7), image({'a.txt': b'hi', 'b.bin': bytes(9000)}, 1, split=True), time.perf_counter()
        used = [i for i in range(0, len(b), BLOCK) if any(b[i:i + BLOCK])]
        for _ in range(1500):
            c = bytearray(b)
            for _ in range(d.choice((1, 2, 5))):
                i = d.choice(used)
                c[i + d.randrange(500)] = d.choice((0, 1, 255, d.randrange(256)))
                c[i + 4] = sum(c[i:i + 4] + c[i + 5:i + 16]) & 0xFF
            try:
                U.files(bytes(c))
            except U.Broken:
                pass
        self.assertLess(time.perf_counter() - t, 20)


if __name__ == '__main__':
    unittest.main()
