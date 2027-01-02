# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Riza Karlsen
"""Aegis, the offline learned check for programs: its hashing matches the one the model was trained with, its
pure-Python scorer gives the scores recorded in the model file, a changed model file is refused, damaged or odd files never make it
fail, and its points stay soft and capped. Fixtures are harmless bytes built here, the Python interpreter that runs
the tests, and reference inputs stored in the model file; no program is run and nothing goes online."""
import collections
import hashlib
import json
import math
import os
import random
import shutil
import struct
import sys
import unittest

from tests import _env
import aegis as A



def tiny_pe(n_sections=2, imports=True, size_pad=0):
    """A minimal, harmless 32-bit PE image: headers, a code section with a single 'ret' and an import table."""
    e_lfanew = 0x80
    dos = bytearray(0x80)
    dos[0:2] = b'MZ'
    struct.pack_into('<I', dos, 0x3c, e_lfanew)
    opt_size = 224
    sec_off = e_lfanew + 24 + opt_size
    hdr_size = 0x400
    text_rva, text_raw = 0x1000, 0x400
    idata_rva, idata_raw = 0x2000, 0x600
    coff = struct.pack('<4sHHIIIHH', b'PE\x00\x00', 0x14c, n_sections, 0x5f000000, 0, 0, opt_size, 0x0102)
    opt = bytearray(opt_size)
    struct.pack_into('<HBBIIIII', opt, 0, 0x10b, 14, 0, 0x200, 0x200, 0, text_rva, text_rva)
    struct.pack_into('<I', opt, 28, 0x400000)
    struct.pack_into('<IIHHHHHHIIIIHH', opt, 32, 0x1000, 0x200, 6, 0, 0, 0, 6, 0, 0, 0x3000, hdr_size, 0, 3, 0x8140)
    struct.pack_into('<IIIIII', opt, 72, 0x100000, 0x1000, 0x100000, 0x1000, 0, 16)
    if imports:
        struct.pack_into('<II', opt, 96 + 8, idata_rva, 40)
    secs = struct.pack('<8sIIIIIIHHI', b'.text', 0x10, text_rva, 0x200, text_raw, 0, 0, 0, 0, 0x60000020)
    if n_sections > 1:
        secs += struct.pack('<8sIIIIIIHHI', b'.idata', 0x100, idata_rva, 0x200, idata_raw, 0, 0, 0, 0, 0xC0000040)
    img = bytearray(dos + coff + opt + secs)
    img += b'\x00' * (hdr_size - len(img))
    text = bytearray(0x200)
    text[0] = 0xC3
    img += text
    idata = bytearray(0x200)
    # one descriptor (kernel32.dll: ExitProcess), then a null one
    ilt = idata_rva + 0x40
    name = idata_rva + 0x60
    hint = idata_rva + 0x80
    struct.pack_into('<IIIII', idata, 0, ilt, 0, 0, name, ilt)
    struct.pack_into('<II', idata, 0x40, hint, 0)
    idata[0x60:0x60 + 13] = b'kernel32.dll\x00'
    idata[0x82:0x82 + 12] = b'ExitProcess\x00'
    img += idata
    return bytes(img) + b'\x00' * size_pad


class Hashing(unittest.TestCase):
    def test_murmur3_known_answers(self):
        # scikit-learn's murmurhash3_32(key, seed=0), which built the training features
        for s, h in [('', 0), ('a', 1009084850), ('ab', -1681926305), ('abc', -1277324294), ('abcd', 1139631978),
                     ('kernel32.dll:CreateFileW', -523189509), ('.text', -2097954141),
                     ('ws2_32.dll:ordinal23', 324164109)]:
            self.assertEqual(A.murmur3_32(s.encode()), h, s)

    def test_feature_hasher_semantics(self):
        v = [0.0] * 50
        A.hash_into(v, 0, 50, [('.text', 1000.0), ('.rdata', 52.5), ('UPX0', 7.0)])
        self.assertEqual([(i, x) for i, x in enumerate(v) if x], [(14, 52.5), (34, 7.0), (41, -1000.0)])
        v = [0.0] * 1024
        A.hash_into(v, 0, 1024, [(f, 1) for f in ('kernel32.dll:createfilew', 'user32.dll:messageboxa',
                                                   'kernel32.dll:createfilew')], alternate_sign=False)
        self.assertEqual([(i, x) for i, x in enumerate(v) if x], [(467, 1.0), (593, 2.0)])


class Features(unittest.TestCase):
    def test_tiny_pe(self):
        raw = A.raw_features(tiny_pe())
        self.assertIsNotNone(raw)
        self.assertEqual(raw['header']['coff']['machine'], 'I386')
        self.assertEqual(raw['header']['optional']['subsystem'], 'WINDOWS_CUI')
        self.assertEqual(raw['section']['entry'], '.text')
        self.assertEqual([s['name'] for s in raw['section']['sections']], ['.text', '.idata'])
        self.assertEqual(raw['imports'], {'kernel32.dll': ['ExitProcess']})
        self.assertIn('NX_COMPAT', raw['header']['optional']['dll_characteristics'])
        v = A.vectorize(raw)
        self.assertEqual(len(v), A.N_FEATURES)
        self.assertFalse(any(math.isnan(x) for x in v))

    @unittest.skipUnless(os.name == 'nt', 'needs a Windows program: python.exe itself')
    def test_real_program(self):
        with open(sys.executable, 'rb') as f:
            b = f.read()
        raw = A.raw_features(b, len(b))
        self.assertIsNotNone(raw)
        self.assertTrue(any(k.lower() == 'kernel32.dll' for k in raw['imports']))
        self.assertGreater(raw['strings']['numstrings'], 10)
        self.assertEqual(len(A.vectorize(raw)), A.N_FEATURES)

    def test_big_files_have_missing_byte_statistics(self):
        raw = A.raw_features(tiny_pe(size_pad=A.BYTES_CAP))
        self.assertIsNone(raw['histogram'])
        v = A.vectorize(raw)
        nan = {A.FEATURE_NAMES[i].split('.')[0] for i, x in enumerate(v) if math.isnan(x)}
        self.assertEqual(nan, {'general', 'histogram', 'strings', 'section', 'overlay'})
        self.assertFalse(math.isnan(v[A.FEATURE_NAMES.index('general.size')]))
        # the same rule applies to training data, which has the statistics but must not use them
        raw2 = A.raw_features(tiny_pe())
        raw2['general']['size'] = A.BYTES_CAP + 1
        self.assertTrue(math.isnan(A.vectorize(raw2)[A.FEATURE_NAMES.index('histogram.0')]))

    def test_not_a_program_or_only_part_of_one(self):
        self.assertIsNone(A.raw_features(b'hello world' * 10))
        self.assertIsNone(A.raw_features(b'MZ' + b'\x00' * 100))
        pe = tiny_pe()
        self.assertIsNone(A.raw_features(pe[:len(pe) // 2], len(pe)))       # truncated read

    def test_damaged_programs_never_raise(self):
        base = bytearray(tiny_pe())
        rng = random.Random(5)
        for _ in range(400):
            b = bytearray(base)
            for _ in range(rng.randint(1, 12)):
                b[rng.randrange(0, 0x400)] = rng.randrange(256)
            if rng.random() < 0.2:
                b = b[:rng.randrange(0x40, len(b))]
            raw = A.raw_features(bytes(b))
            if raw is not None:
                self.assertEqual(len(A.vectorize(raw)), A.N_FEATURES)

    def test_float32_inputs(self):
        v = A.vectorize(A.raw_features(tiny_pe()))
        self.assertTrue(all(math.isnan(x) or struct.unpack('<f', struct.pack('<f', x))[0] == x for x in v))


class Tally(unittest.TestCase):
    """Bytes that the rules and Aegis both measure are counted once."""

    def setUp(self):
        A._counted.__dict__.clear()
        self.addCleanup(A._counted.__dict__.clear)

    def test_the_same_counts_however_often(self):
        rng = random.Random(4)
        for n in (0, 10, A.COUNTED_MIN - 1, A.COUNTED_MIN, 50000, A.COUNTED_MAX, A.COUNTED_MAX + 1):
            b = rng.randbytes(n)
            for form in (b, bytes(bytearray(b)), b, memoryview(b), bytearray(b), b):
                self.assertEqual(A.tally(form), collections.Counter(b), n)

    def test_counted_once_and_then_forgotten(self):
        b, kept = random.Random(5).randbytes(9000), A._counted.__dict__
        first = A.tally(b)
        self.assertEqual(len(kept), 1)
        self.assertIs(A.tally(bytes(bytearray(b))), first)          # an equal piece, not the same object
        self.assertEqual(len(kept), 0)

    def test_never_keeps_much(self):
        rng, kept = random.Random(6), A._counted.__dict__
        for _ in range(60):
            A.tally(rng.randbytes(rng.choice((5000, 200000, 900000))))
            self.assertLessEqual(sum(map(len, kept)), A.COUNTED_MAX)


class Scorer(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.model = A.load_model()
        if cls.model is None:
            raise AssertionError('bundled Aegis model did not load: ' + A.model_error())

    def test_model_is_pinned(self):
        self.assertRegex(A.MODEL_SHA256, '^[0-9a-f]{64}$')
        with open(A.MODEL_FILE, 'rb') as f:
            self.assertEqual(hashlib.sha256(f.read()).hexdigest(), A.MODEL_SHA256)

    def test_reference_scores(self):
        rows = self.model.meta['check']
        self.assertGreaterEqual(len(rows), 10)
        for row in rows:
            x = [0.0] * A.N_FEATURES
            for k, val in row['x'].items():
                x[int(k)] = float('nan') if val is None else val
            self.assertAlmostEqual(self.model.predict(x)[0], row['p'], delta=1e-6)

    def test_the_quick_way_through_the_trees_gives_the_same_numbers(self):
        with open(A.MODEL_FILE, 'rb') as f:
            trees = json.loads(f.read())['trees']

        def slow(x):                                    # as LightGBM describes it, step by step
            total, why = 0.0, collections.defaultdict(float)
            for t in trees:
                node, at = 0 if t['f'] else -1, None
                while node >= 0:
                    v, flags = x[t['f'][node]], t['m'][node]
                    kind, missing = flags >> 1, math.isnan(x[t['f'][node]])
                    if missing and kind != 2:
                        v, missing = 0.0, False
                    if missing or kind == 1 and abs(v) <= 1e-35:
                        left = flags & 1
                    else:
                        left = v <= t['t'][node]
                    nxt = t['l'][node] if left else t['r'][node]
                    why[t['f'][node]] += (t['lv'][~nxt] if nxt < 0 else t['iv'][nxt]) - t['iv'][node]
                    node = nxt
                total += t['lv'][~node]
            return total, why
        self.assertFalse(self.model.zeros)
        rng = random.Random(3)
        rows = [A.vectorize(A.raw_features(tiny_pe()))] + [
            [float('nan') if rng.random() < gaps else rng.choice((0.0, 1.0, -1.0, rng.random() * 1000)) for _ in range(A.N_FEATURES)]
            for gaps in (0, .1, .5, 1) for _ in range(5)]
        for x in rows:
            total, why = slow(x)
            self.assertEqual(self.model.raw_score(x), (total, None))
            self.assertEqual(self.model.raw_score(x, True), (total, why))

    def test_the_model_is_kept_small(self):
        """As lists of Python numbers it took 45 MB for as long as Ellis runs."""
        import tracemalloc
        with open(A.MODEL_FILE, 'rb') as f:
            sha = hashlib.sha256(f.read()).hexdigest()
        tracemalloc.start()
        try:
            m = A.load_model(os.path.join(os.path.dirname(A.MODEL_FILE), '.', 'aegis_model.json'), expect_sha256=sha)
            held, most = tracemalloc.get_traced_memory()
        finally:
            tracemalloc.stop()
        self.assertEqual(len(m.trees), len(self.model.trees))
        self.assertLess(held, 9 * 1024 * 1024)
        self.assertLess(most, 45 * 1024 * 1024)                 # (the file, its text, and what stays: no tree waits for the others)

    def test_a_tree_that_points_outside_itself_is_refused(self):
        ok = {'f': [0], 't': [1.0], 'm': [0], 'l': [-1], 'r': [-2], 'iv': [0.0], 'lv': [1.0, 2.0]}
        d = {'format': 1, 'n_features': A.N_FEATURES,
             'feature_names_sha256': hashlib.sha256('\n'.join(A.FEATURE_NAMES).encode()).hexdigest()}
        leaf = {'f': [], 't': [], 'm': [], 'l': [], 'r': [], 'iv': [], 'lv': [0.5]}
        self.assertEqual(A.Model({**d, 'trees': [ok, leaf, ok]}).raw_score([5.0] * A.N_FEATURES), (4.5, None))
        for bad in ({'l': [1]}, {'r': [-3]}, {'m': []}, {'lv': []}, {'iv': []}):
            with self.assertRaises(ValueError, msg=str(bad)):
                A.Model({**d, 'trees': [ok, {**ok, **bad}]})
        text = json.dumps({**d, 'trees': [ok, leaf]}).encode()
        self.assertEqual(A.Model(text).raw_score([5.0] * A.N_FEATURES), (2.5, None))
        with self.assertRaises(ValueError):
            A.Model(json.dumps({**d, 'trees': [ok, {'f': 1}]}).encode())

    def test_a_model_with_impossible_numbers_is_refused(self):
        d = os.path.join(_env.work_dir('aegis-big'), 'aegis_model.json')
        with open(A.MODEL_FILE, 'rb') as f:
            blob = f.read()
        with open(d, 'wb') as f:
            f.write(blob.replace(b'"l":[', b'"l":[99999999999999999999,', 1))
        self.assertIsNone(A.load_model(d, expect_sha256=''))
        self.assertIn('too large', A.model_error())

    def test_a_model_that_counts_nothing_as_missing(self):
        """No model of Ellis does this so far; one that does is worked out the longer way."""
        t = {'f': [0], 't': [-5.0], 'm': [1 << 1 | 1], 'l': [-1], 'r': [-2], 'iv': [0.0], 'lv': [1.0, 2.0]}
        d = {'format': 1, 'n_features': A.N_FEATURES, 'trees': [t],
             'feature_names_sha256': hashlib.sha256('\n'.join(A.FEATURE_NAMES).encode()).hexdigest()}
        m = A.Model(d)
        for v, want in ((0.0, 1.0), (float('nan'), 1.0), (3.0, 2.0), (-9.0, 1.0)):
            self.assertEqual(m.raw_score([v] + [0.0] * (A.N_FEATURES - 1))[0], want, v)

    def test_reasons_only_where_there_are_points(self):
        from unittest import mock
        x = tiny_pe()
        for mild, some in ((0.0, True), (1.1, False)):
            with mock.patch.object(self.model, 'thresholds', dict(self.model.thresholds, mild=mild)):
                p, why = A.score(x, model=self.model)
            self.assertEqual(bool(why), some)
            self.assertEqual(p, A.score(x, model=self.model)[0])

    def test_changed_model_refused(self):
        d = _env.work_dir('aegis')
        bad = os.path.join(d, 'aegis_model.json')
        with open(A.MODEL_FILE, 'rb') as f:
            blob = f.read()
        with open(bad, 'wb') as f:
            f.write(blob.replace(b'"lv":[', b'"lv":[9,', 1))
        self.assertIsNone(A.load_model(bad))
        self.assertIn('changed', A.model_error())
        # a model built for a different feature layout is refused even without the hash check
        d2 = json.loads(blob)
        d2['feature_names_sha256'] = '0' * 64
        with open(bad, 'w') as f:
            json.dump(d2, f)
        self.assertIsNone(A.load_model(bad, expect_sha256=''))

    def test_score_and_explain(self):
        r = A.score(tiny_pe())
        self.assertIsNotNone(r)
        p, why = r
        self.assertTrue(0.0 <= p <= 1.0)
        self.assertLessEqual(len(why), 3)
        self.assertIsNone(A.score(b'not a program'))
        self.assertIsNone(A.score(tiny_pe(), size=A.MAX_FILE + 1))

    def test_points_are_soft_and_capped(self):
        th = self.model.thresholds
        self.assertLess(th['mild'], th['strong'])
        self.assertIsNone(A.reason(th['mild'] / 2, []))
        pts, text = A.reason(th['mild'], ['its section layout'])
        self.assertEqual(pts, A.MILD_POINTS)
        self.assertIn('Aegis', text)
        pts, text = A.reason(min(1.0, th['strong']), [])
        self.assertEqual(pts, A.STRONG_POINTS)
        self.assertLess(A.STRONG_POINTS, 45)

    def test_almost_certain_is_high_and_never_more(self):
        sure = A.SURE[A.MODEL_SHA256]
        self.assertGreater(sure, 0.9995)            # the surest mistake among 89,995 harmless programs was 0.9992
        self.assertEqual(A.reason(sure - 1e-6, [])[0], A.STRONG_POINTS)
        self.assertEqual(A.reason(sure, [])[0], A.SURE_POINTS)
        from unittest import mock
        import engine as E

        def rated(*reasons, signed=False):
            r = E.new_result('C:\\x\\setup.exe')
            for pts, text in reasons:
                E.add(r, pts, text)
            r['signed_valid'] = signed
            return E.finalize(r)['level']
        self.assertEqual(rated(A.reason(1.0, [])), 'high')
        self.assertEqual(rated(A.reason(1.0, []), signed=True), 'medium')
        self.assertFalse(E.finalize(E.new_result('C:\\x\\y.exe'))['known_malware'])
        # a model it was not measured with has no such limit, unless it brings one
        other = mock.Mock(thresholds={'mild': .9, 'strong': .99}, meta={'_sha256': '0' * 64})
        self.assertEqual(A.reason(1.0, [], other)[0], A.STRONG_POINTS)
        other.thresholds['sure'] = .999
        self.assertEqual(A.reason(1.0, [], other)[0], A.SURE_POINTS)

    def test_a_signature_of_somebody_unknown_does_not_settle_it(self):
        """With a valid signature the points were cut to 60% and 15 taken off: even the surest score ended as Low, without a word."""
        import engine as E
        limit = A.DESPITE_SIGNATURE[A.MODEL_SHA256]
        self.assertGreater(limit, 0.9965)           # the surest mistake among 49,068 harmless programs with a signature was 0.9953

        def rated(p, cn='Little Maker Ltd', flags='r', **more):
            r = E.new_result('C:\\x\\setup.exe')
            r['kind'], r['looks'], r['despite_signature'] = 'pe', p, A.despite_signature(p)
            found = A.reason(p, [])
            if found:
                E.add(r, *found)
            r.update(more)
            E.apply_signature(r, 'Valid', cn, flags=flags)
            E.finalize(r)
            return r
        for p in (limit, .9999, 1.0):
            for flags in ('r', 'o', None):
                r = rated(p, flags=flags)
                self.assertEqual((r['level'], r['score'] >= 20), ('medium', True), (p, flags))
                self.assertIn(E.SIGNED_BUT, [t for _, t, _ in r['reasons']])
                self.assertEqual(E.finalize(r)['level'], 'medium')
        self.assertEqual(rated(limit - 1e-6)['level'], 'low')
        self.assertEqual(rated(1.0, 'NVIDIA Corporation')['level'], 'low')          # a well-known publisher
        r = rated(1.0)                                                              # a list of known files says more than a signature
        E.add(r, -15, 'known file (CIRCL hashlookup: NSRL)')
        self.assertEqual(E.finalize(r)['level'], 'low')
        from unittest import mock
        other = mock.Mock(thresholds={'mild': .9, 'strong': .99}, meta={'_sha256': '0' * 64})
        self.assertFalse(A.despite_signature(1.0, other))                           # a model it was not measured with


class InEllis(unittest.TestCase):
    """How Ellis uses Aegis's score: one soft reason, discounted by a valid signature, never a verdict alone."""

    def setUp(self):
        import engine
        self.E = engine
        self.dir = _env.work_dir('aegis-engine')
        self.path = os.path.join(self.dir, 'tool.exe')
        with open(self.path, 'wb') as f:
            f.write(tiny_pe())

    def scan(self, p, settings=None, signer=None):
        from unittest import mock
        model = A.load_model()
        with mock.patch.object(A, 'score', return_value=(p, ['its section layout'])):
            r = self.E.analyze_file(self.path, dict(self.E.new_ctx(), aegis=(settings or {}).get('aegis', True)))
        if signer:
            self.E.apply_signature(r, 'Valid', signer, 'Authenticode', 'r')
        return self.E.finalize(r), model

    def aegis_reasons(self, r):
        return [(pts, t, h) for pts, t, h in r['reasons'] if t.startswith('Aegis model')]

    def test_strong_score_is_soft_and_at_most_suspicious(self):
        r, model = self.scan(0.998)
        (pts, text, hard), = self.aegis_reasons(r)
        self.assertEqual(pts, A.STRONG_POINTS)
        self.assertFalse(hard)
        self.assertIn('Aegis', r['details'])
        self.assertIn(r['level'], ('low', 'medium'))
        self.assertFalse(r['known_malware'])

    def test_signature_discounts_it(self):
        plain, _ = self.scan(0.9999)
        signed, _ = self.scan(0.9999, signer='Example Software Ltd')
        self.assertLess(signed['score'], plain['score'])

    def test_low_score_adds_nothing_and_never_lowers(self):
        r, _ = self.scan(0.01)
        self.assertEqual(self.aegis_reasons(r), [])
        self.assertTrue(all(pts >= 0 for pts, t, h in r['reasons'] if 'Aegis' in t))

    def test_switched_off(self):
        r, _ = self.scan(0.9999, settings={'aegis': False})
        self.assertEqual(self.aegis_reasons(r), [])
        self.assertNotIn('Aegis', r['details'])
        self.assertNotEqual(self.E.verdict_gen({'aegis': False}), self.E.verdict_gen({'aegis': True}))

    def test_hard_evidence_unchanged(self):
        def run(with_aegis):
            r = self.E.new_result(self.path)
            self.E.add(r, 45, 'contains markers of known malware', True)
            if with_aegis:
                self.E.add(r, A.STRONG_POINTS, 'Aegis model: test')
            self.E.apply_signature(r, 'Valid', 'Example Software Ltd', 'Authenticode', 'r')
            return self.E.finalize(r)
        self.assertGreaterEqual(run(True)['score'], run(False)['score'])
        self.assertIn(('contains markers of known malware', True), [(t, h) for p, t, h in run(True)['reasons']])

    def test_own_install_folder_skipped(self):
        from unittest import mock
        with mock.patch.object(self.E, 'OWN_DIR', os.path.normcase(self.dir)), \
                mock.patch.object(A, 'score', return_value=(0.9999, [])) as sc:
            r = self.E.analyze_file(self.path)
        sc.assert_not_called()
        self.assertEqual(self.aegis_reasons(r), [])

    def test_the_window_program_is_skipped_too(self):
        # 1.7.0 to 1.7.6: the window (Ellis.exe) lives in another folder than the engine, so the rule above missed it
        from unittest import mock
        with mock.patch.object(self.E, 'OWN_DIR', os.path.normcase(os.path.join(self.dir, 'engine'))), \
                mock.patch.object(self.E, 'OWN_UI', os.path.normcase(os.path.abspath(self.path))), \
                mock.patch.object(A, 'score', return_value=(0.709, [])) as sc:
            r = self.E.analyze_file(self.path)
        sc.assert_not_called()
        self.assertNotIn('Aegis', r['details'])

    def test_only_that_exact_file_and_nothing_inside_an_archive(self):
        from unittest import mock
        other = os.path.join(self.dir, 'other.exe')
        with open(other, 'wb') as f:
            f.write(tiny_pe())
        with mock.patch.object(self.E, 'OWN_DIR', None), \
                mock.patch.object(self.E, 'OWN_UI', os.path.normcase(os.path.abspath(self.path))):
            self.assertTrue(self.E.own_file(self.path))
            self.assertFalse(self.E.own_file(other))                       # a neighbour in the same folder
            self.assertFalse(self.E.own_file(self.path + '!inner.dll'))
            with mock.patch.object(A, 'score', return_value=(0.9999, ['its section layout'])):
                r = self.E.analyze_file(other)
        self.assertEqual(len(self.aegis_reasons(r)), 1)


if __name__ == '__main__':
    unittest.main()
