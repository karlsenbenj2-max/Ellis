# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Riza Karlsen
"""Files that run something when a program loads them: saved Python objects (AI models among them) and Blender scenes. Every
sample is made in memory with a harmless command; no pickle is ever loaded and nothing is run."""
import collections
import datetime
import functools
import gzip
import os
import pathlib
import pickle
import random
import re
import struct
import time
import unittest
import zlib

from tests import _env  # noqa: F401
import blendfile
import engine as E
import pickled
from tests.test_attached_files import SCRIPT, zipped, zst

RISKY = ('high', 'critical')


class Calls:
    """An object that is saved as "call f with these"."""
    def __init__(self, f, *args):
        self.f, self.args = f, args

    def __reduce__(self):
        return self.f, self.args


def rate(name, data):
    r = E.new_result(name, len(data))
    E.analyze_blob(r, name, data, E.new_ctx(), 0)
    E.finalize(r)
    return r


def why(r):
    return ' | '.join(x[1] for x in r['reasons'])


def text(s):
    return b'X' + struct.pack('<I', len(s)) + s.encode()


def asks(module, name, *args):
    """A pickle of version 4 by hand: takes the function and calls it with these texts."""
    return b'\x80\x04' + text(module) + text(name) + b'\x93(' + b''.join(map(text, args)) + b'tR.'


ECHO = Calls(os.system, 'echo hello')
CODE = Calls(exec, 'print("hello")')


class Models(unittest.TestCase):
    def test_a_command_in_every_version(self):
        for v in range(pickle.HIGHEST_PROTOCOL + 1):
            for what in (ECHO, CODE, {'weights': [1.5] * 50, 'x': ('a', ECHO)}):
                with self.subTest(v=v):
                    r = rate('model.pkl', pickle.dumps(what, v))
                    self.assertIn(r['level'], RISKY, why(r))
                    self.assertIn('as soon as it is loaded', why(r))

    def test_wherever_it_is_packed(self):
        b = pickle.dumps(ECHO, 2)
        head = b"{'descr': '|O', 'fortran_order': False, 'shape': (1,), }\n"
        for name, data in {'model.pt': zipped({'archive/data.pkl': b, 'archive/data/0': bytes(64)}), 'model.bin': zipped({'archive/data.pkl': b}),
                           'a.npy': b'\x93NUMPY\1\0' + struct.pack('<H', len(head)) + head + b, 'm.joblib': zlib.compress(b), 'm.pkl.gz': gzip.compress(b),
                           'nothing.txt': b, 'weights': b, 'second.ckpt': pickle.dumps(1, 2) + pickle.dumps([2], 2) + b}.items():
            with self.subTest(name):
                r = rate(name, data)
                self.assertIn(r['level'], RISKY, why(r))

    def test_a_broken_end_hides_nothing(self):
        """Models on an exchange site ran their command first and were broken after it, so that scanners gave up."""
        b = pickle.dumps(ECHO, 2)
        for data in (b[:-1], b[:-1] + b'\xff\xff' + bytes(500), b'\x80\x02]' + b[2:-1] + b'a\xfe'):
            r = rate('model.pkl', data)
            self.assertIn(r['level'], RISKY, why(r))

    def test_between_the_bytes_of_arrays(self):
        raw = random.Random(1).randbytes(5000)
        for v in (2, 4):
            r = rate('m.joblib', pickle.dumps([1, 2, 'array'], v)[:-1] + b'\xff' + raw + pickle.dumps(ECHO, v)[2:])
            self.assertIn(r['level'], RISKY, why(r))

    def test_the_same_function_by_other_ways(self):
        for module, name in (('os', 'system'), ('nt', 'system'), ('shutil', 'os.system'), ('subprocess', 'Popen'), ('runpy', '_run_code'), ('builtins', 'eval'),
                             ('numpy.testing._private.utils', 'runstring'), ('ctypes', 'windll.LoadLibrary'), ('os', 'system.__call__'), ('pkgutil', 'resolve_name')):
            with self.subTest(f'{module}.{name}'):
                self.assertIn(rate('m.pkl', asks(module, name, 'hello'))['level'], RISKY)
        r = rate('m.pkl', b'\x80\x04' + text('operator') + text('attrgetter') + b'\x93(' + text('system') + b'tR.')
        self.assertIn(r['level'], RISKY, why(r))

    def test_what_it_runs_is_rated_too(self):
        plain = rate('m.pkl', pickle.dumps(ECHO, 4))
        r = rate('m.pkl', asks('os', 'system', SCRIPT.decode()))
        self.assertGreater(r['score'], plain['score'])
        self.assertGreater(len(r['reasons']), len(plain['reasons']))

    def test_milder_ones(self):
        self.assertEqual(rate('m.pkl', asks('urllib.request', 'urlopen', 'https://x.example'))['level'], 'medium')
        self.assertEqual(rate('m.pkl', asks('builtins', 'open', 'a.txt'))['level'], 'medium')

    def test_ordinary_objects(self):
        things = [collections.OrderedDict(a=1), collections.Counter('hello'), datetime.datetime(2026, 1, 1), functools.partial(int, base=2), re.compile('os.system'),
                  'abc'.upper, pathlib.PurePath('system'), {1, 2}, frozenset('ab'), 1.5, None, True, 10 ** 30, b'bytes', bytearray(b'x'), slice(1, 2), range(5), ValueError('exec'),
                  'os\nsystem\n', ['subprocess', 'Popen'], os.system, len, collections.defaultdict(list, a=[1]), complex(1, 2), int]
        for v in range(pickle.HIGHEST_PROTOCOL + 1):
            for x in things + [things]:
                b = pickle.dumps(x, v)
                w = pickled.Walk(b)
                self.assertTrue(w.whole, (v, x))
                r = rate('model.pkl', b)
                self.assertEqual((r['score'], r['incomplete']), (0, False), (v, x, why(r)))
        r = rate('model.pt', zipped({'archive/data.pkl': pickle.dumps(collections.OrderedDict(a=1), 2), 'archive/version': b'3\n'}))
        self.assertLess(r['score'], 10, why(r))

    def test_no_pickle(self):
        for name, data in (('a.dat', b'computer\nsystem\n'), ('a.bin', b'\x80\x02'), ('a.sav', b'\x80\x04' + bytes(900)), ('a.pkl', b''), ('a.pkl', b'c'), ('a.p', b'x\x9c'), ('a.npy', b'\x93NUMPY\1\0\xff\xff')):
            r = rate(name, data)
            self.assertEqual(r['score'], 0, (name, why(r)))

    def test_damage_and_size(self):
        rnd, b = random.Random(5), pickle.dumps([ECHO, {'a': [1, 'x' * 300, 2.5]}, datetime.date(2026, 1, 1)], 4)
        for _ in range(2000):
            x = bytearray(b)
            for _ in range(rnd.randrange(1, 6)):
                x[rnd.randrange(len(x))] = rnd.randrange(256)
            pickled.Walk(bytes(x[:rnd.randrange(3, len(x) + 1)]))
        t = time.time()
        for b in (b'\x80\x04' + b'(' * 5_000_000, b'\x80\x04]' + b'2' * 5_000_000, b'\x80\x04]\x94' + b'h\0a' * 2_000_000, b'\x80\x04' + b'N\x94' * 3_000_000,
                  b'\x80\x04N' + b'\x85' * 5_000_000 + b'R.', b'\x80\x04' + text('os') + text('system') + b'\x93)' + b'\x85' * 100_000 + b'R.'):
            pickled.Walk(b)
        self.assertLess(time.time() - t, 40)


def scene(lines, form='old', other=()):
    """A Blender scene with one script of these lines, in the three forms there are."""
    def block(mark, data, kind=0):
        data += bytes(-len(data) % 4)
        if form == 'new':
            return struct.pack('<4siQqq', mark, kind, 1, len(data), 1) + data
        return struct.pack('<4siQii' if form == 'old' else '>4siIii', mark, len(data), 1, kind, 1) + data
    head = {'old': b'BLENDER-v404', 'big': b'BLENDER_V279', 'new': b'BLENDER17-01v0500'}[form]
    out = head + block(b'REND', bytes(72)) + block(b'ME\0\0', bytes(200), 9) + block(b'DATA', b'not a script', 0)
    out += block(b'TX\0\0', b'\0' * 100 + b'TXrig.py\0', 50)
    out += b''.join(block(b'DATA', bytes(40), 51) for _ in lines) + b''.join(block(b'DATA', x.encode() + b'\0') for x in lines)
    out += b''.join(block(b'DATA', x, 7) for x in other)
    return out + block(b'OB\0\0', bytes(80), 11) + block(b'DATA', b'also none') + block(b'ENDB', b'')


RIG = ['import bpy', 'class RigPanel(bpy.types.Panel):', '    bl_label = "Controls"', '    def draw(self, context):', '        self.layout.prop(context.object, "ik")',
       'def register():', '    bpy.utils.register_class(RigPanel)', 'register()']


class Scenes(unittest.TestCase):
    BAD = RIG[:1] + ['import subprocess'] + [f'subprocess.Popen(r"""{x}""", shell=True)' for x in SCRIPT.decode().splitlines()]

    def test_the_lines_are_read(self):
        for form in ('old', 'big', 'new'):
            with self.subTest(form):
                self.assertEqual(blendfile.scripts(scene(RIG, form)), (['\n'.join(RIG).encode()], True))

    def test_a_script_that_fetches_a_program(self):
        for form in ('old', 'big', 'new'):
            b = scene(self.BAD, form)
            for name, data in (('chair.blend', b), ('chair.blend', gzip.compress(b)), ('chair.zip', zipped({'chair.blend': b})), ('chair', b)):
                with self.subTest(form + ' ' + name):
                    r = rate(name, data)
                    self.assertIn(r['level'], RISKY, why(r))

    def test_packed_with_zstd(self):
        p = os.path.join(_env.work_dir('scene'), 'chair.blend')
        for lines, bad in ((self.BAD, True), (RIG, False)):
            with open(p, 'wb') as f:
                f.write(zst(scene(lines)))
            r = E.analyze_file(p)
            E.finalize(r)
            (self.assertIn if bad else self.assertNotIn)(r['level'], RISKY + ('medium',), why(r))

    def test_an_ordinary_one(self):
        for form in ('old', 'big', 'new'):
            r = rate('chair.blend', scene(RIG, form))
            self.assertEqual((r['score'], r['incomplete']), (0, False), why(r))
            self.assertEqual(r['details'].get('scripts in the scene'), '1')

    def test_a_formula(self):
        r = rate('chair.blend', scene(RIG, other=[b'\0\0__import__("os").system("' + SCRIPT.splitlines()[0][:150] + b'")\0']))
        self.assertIn(r['level'], RISKY, why(r))
        r = rate('chair.blend', scene(RIG, other=[b'\0frame * 2 + sin(var)\0', b'\0__import__("math").pi\0']))
        self.assertEqual(r['score'], 0, why(r))

    def test_damage(self):
        rnd, b = random.Random(7), scene(self.BAD)
        for _ in range(500):
            x = bytearray(b)
            for _ in range(4):
                x[rnd.randrange(12, len(x))] = rnd.randrange(256)
            blendfile.scripts(bytes(x[:rnd.randrange(10, len(x))]))
        r = rate('chair.blend', b[:-300])
        self.assertTrue(r['incomplete'])


if __name__ == '__main__':
    unittest.main()
