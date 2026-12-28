# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Riza Karlsen
"""False alarms found on real installs, each kept fixed: the rule still fires on what it is for, and no longer on the
ordinary file that tripped it. Fixtures are harmless bytes and text built here; nothing is run."""
import hashlib
import io
import os
import struct
import unittest
import zipfile
from unittest import mock

from tests import _env
import engine as E

SETTINGS = {'defender': False, 'online': False}


def pe(funcs, dll=True, exports=0):
    """A harmless 32-bit PE whose code is a single 'ret', importing user32 functions by name, with `exports` named
    exports declared (only the count is filled in)."""
    e_lfanew, opt_size, hdr = 0x80, 224, 0x400
    dos = bytearray(0x80)
    dos[0:2] = b'MZ'
    struct.pack_into('<I', dos, 0x3c, e_lfanew)
    chars = 0x0102 | (0x2000 if dll else 0)
    coff = struct.pack('<4sHHIIIHH', b'PE\x00\x00', 0x14c, 3, 0x5f000000, 0, 0, opt_size, chars)
    opt = bytearray(opt_size)
    struct.pack_into('<HBBIIIII', opt, 0, 0x10b, 14, 0, 0x200, 0x2000, 0, 0x1000, 0x1000)
    struct.pack_into('<I', opt, 28, 0x10000000)
    struct.pack_into('<IIHHHHHHIIIIHH', opt, 32, 0x1000, 0x200, 6, 0, 0, 0, 6, 0, 0, 0x5000, hdr, 0, 2, 0x8140)
    struct.pack_into('<IIIIII', opt, 72, 0x100000, 0x1000, 0x100000, 0x1000, 0, 16)
    if exports:
        struct.pack_into('<II', opt, 96, 0x4000, 40)
    struct.pack_into('<II', opt, 96 + 8, 0x2000, 40)
    secs = struct.pack('<8sIIIIIIHHI', b'.text', 0x10, 0x1000, 0x200, 0x400, 0, 0, 0, 0, 0x60000020)
    secs += struct.pack('<8sIIIIIIHHI', b'.idata', 0x2000, 0x2000, 0x2000, 0x600, 0, 0, 0, 0, 0xC0000040)
    secs += struct.pack('<8sIIIIIIHHI', b'.edata', 0x200, 0x4000, 0x200, 0x2600, 0, 0, 0, 0, 0x40000040)
    img = bytearray(dos + coff + opt + secs)
    img += b'\x00' * (hdr - len(img))
    text = bytearray(0x200)
    text[0] = 0xC3
    img += text
    idata = bytearray(0x2000)
    ilt, name = 0x2000 + 0x100, 0x2000 + 0x80
    struct.pack_into('<IIIII', idata, 0, ilt, 0, 0, name, ilt)
    idata[0x80:0x80 + 11] = b'user32.dll\x00'
    pos = 0x400
    for i, f in enumerate(funcs):
        struct.pack_into('<I', idata, 0x100 + 4 * i, 0x2000 + pos)
        idata[pos + 2:pos + 2 + len(f) + 1] = f.encode() + b'\x00'
        pos += len(f) + 4
    img += idata
    edata = bytearray(0x200)
    struct.pack_into('<I', edata, 24, exports)
    img += edata
    return bytes(img)


TOOLKIT = ['RegisterClassExW', 'CreateWindowExW', 'SetWindowsHookExW', 'GetAsyncKeyState', 'BitBlt',
           'GetClipboardData', 'CreateCompatibleBitmap', 'GetDesktopWindow', 'DefWindowProcW', 'GetMessageW',
           'DispatchMessageW']


def scan(name, data):
    p = os.path.join(_env.work_dir('fpfix'), name)
    with open(p, 'wb') as f:
        f.write(data)
    E.clear_cache() if hasattr(E, 'clear_cache') else None
    return next(iter(E.scan_files([p], SETTINGS)))


def points(r, start):
    return [x[0] for x in r['reasons'] if x[1].startswith(start)]


ENGINE_CALLS = ['VirtualAllocEx', 'WriteProcessMemory', 'CreateRemoteThread', 'CryptUnprotectData', 'IsDebuggerPresent',
                'OutputDebugStringW', 'CheckRemoteDebuggerPresent']
ELECTRON = [f'?F{i}@v8@@QEAAXXZ' for i in range(1200)] + [f'napi_f{i}' for i in range(250)]
CHROMIUM = ['GetHandleVerifier', 'IsSandboxedProcess']


def engine_program(names, section=b'CPADinfo', extra=b'', count=None):
    """pe() with its last section renamed and holding a real table of exported names."""
    img = bytearray(pe(ENGINE_CALLS, dll=False, exports=1)[:-0x200])
    table = 40
    text = table + 4 * len(names)
    ed, blob = bytearray(text), bytearray()
    for i, n in enumerate(names):
        struct.pack_into('<I', ed, table + 4 * i, 0x4000 + text + len(blob))
        blob += n.encode() + b'\0'
    struct.pack_into('<I', ed, 24, len(names) if count is None else count)
    struct.pack_into('<I', ed, 32, 0x4000 + table)
    ed += blob + extra
    ed += b'\0' * (-len(ed) % 0x200)
    struct.pack_into('<8sIIII', img, 0x80 + 24 + 224 + 80, section, len(ed), 0x4000, len(ed), 0x2600)
    return bytes(img + ed)


class BrowserEngine(unittest.TestCase):
    """Gatekeeper would have stopped three unsigned Electron apps (51 points) and Playwright's headless
    browser (55) for what the browser engine built into them does (2026-12-22)."""

    def rate(self, data, name='App.exe', small=True):
        if not small:
            return scan(name, data)
        with mock.patch.multiple(E, ELECTRON_MIN=0, CHROMIUM_MIN=0):
            return scan(name, data)

    def test_what_the_engine_does_counts_less(self):
        """A fifth of what is left in an Electron program, which is known by thousands of its functions. (Half until 2026-12-29,
        and keystrokes, screenshots and privileges in full: every unsigned Electron app was High with 58 points, and NZXT
        CAM, SteelSeries GG, Medal and CrosshairX, all signed, were Suspicious.)"""
        for names, kind, want in ((ELECTRON, 'Electron', [[2], [1], [0]]), (CHROMIUM, 'Chromium', [[10], [6], [3]])):
            r = self.rate(engine_program(names))
            self.assertEqual(r['details'].get('built on'), kind)
            self.assertEqual([points(r, s) for s in ('can write code into other', 'can decrypt passwords', 'checks whether it is being')],
                             want, r['reasons'])

    def test_a_program_that_only_looks_a_little_like_one_gets_all_points(self):
        for what, data, small in (('no such section', engine_program(ELECTRON, b'.edata'), True),
                                  ('too few functions', engine_program(ELECTRON[:900]), True),
                                  ('no Node', engine_program(ELECTRON[:1200]), True),
                                  ('one of the two names', engine_program(CHROMIUM[:1]), True),
                                  ('far too small for a browser engine', engine_program(ELECTRON), False),
                                  ('the two names in a small program', engine_program(CHROMIUM), False)):
            r = self.rate(data, small=small)
            self.assertNotIn('built on', r['details'], what)
            self.assertEqual(points(r, 'can write code into other'), [20], what)
            self.assertEqual(points(r, 'can decrypt passwords'), [12], what)

    def test_everything_else_still_counts(self):
        r = self.rate(engine_program(ELECTRON, extra=b' https://discord.com/api/webhooks/1 vssadmin delete shadows '))
        self.assertEqual(points(r, 'contains a Telegram bot or Discord webhook'), [18])
        self.assertEqual(points(r, 'contains commands that delete backups'), [30])
        self.assertIn(r['level'], ('high', 'critical'))
        self.assertEqual(self.rate(engine_program(CHROMIUM), 'chrome.exe')['level'], 'critical')     # an unsigned "Chrome"

    def test_an_electron_program_that_can_all_the_engine_can(self):
        can = ENGINE_CALLS + TOOLKIT + ['AdjustTokenPrivileges', 'OpenProcessToken', 'LookupPrivilegeValueW']
        with mock.patch.dict(globals(), ENGINE_CALLS=can):
            r, other = self.rate(engine_program(ELECTRON)), self.rate(engine_program(ELECTRON, b'.edata'))
        told = [x for x in r['reasons'] if 'this program, so it counts less' in x[1]]
        self.assertGreaterEqual(len(told), 5, r['reasons'])
        self.assertLess(sum(x[0] for x in told), 12)
        self.assertLess(sum(x[0] for x in r['reasons'] if x[1].startswith('can ')), 12)
        self.assertGreaterEqual(sum(x[0] for x in other['reasons'] if x[1].startswith('can ')), 50)

    def test_a_damaged_list_of_functions(self):
        r = self.rate(engine_program(ELECTRON[:3], count=0xFFFFFFFF))
        self.assertEqual(points(r, 'can write code into other'), [20])
        self.assertFalse(r['error'])


class WindowToolkit(unittest.TestCase):
    """tk86.dll in Git for Windows was rated Medium for keystrokes and screenshots (2026-12-11)."""

    def test_toolkit_library_counts_a_third(self):
        r = scan('tk86.dll', pe(TOOLKIT, exports=300))
        self.assertEqual(points(r, 'can record keystrokes'), [3])
        self.assertEqual(points(r, 'can take screenshots'), [2])

    def test_few_exports_still_full_points(self):
        r = scan('hook.dll', pe(TOOLKIT, exports=3))
        self.assertEqual(points(r, 'can record keystrokes'), [10])

    def test_program_still_full_points(self):
        r = scan('keys.exe', pe(TOOLKIT, dll=False))
        self.assertEqual(points(r, 'can record keystrokes'), [10])
        self.assertEqual(points(r, 'can take screenshots'), [8])

    def test_no_windows_of_its_own_full_points(self):
        r = scan('lib.dll', pe([f for f in TOOLKIT if not f.startswith(('Register', 'Create'))], exports=300))
        self.assertEqual(points(r, 'can record keystrokes'), [10])


TERMINAL = ['RegisterClassW', 'CreateWindowExW', 'SetWindowsHookExW', 'GetKeyboardState', 'BitBlt', 'GetClipboardData',
            'CreateCompatibleBitmap', 'GetDesktopWindow', 'ImmGetContext', 'ImmReleaseContext', 'ImmSetCompositionWindow',
            'ImmGetCompositionStringW', 'TranslateMessage', 'DispatchMessageW']


class TextWindowProgram(unittest.TestCase):
    """mintty.exe (the terminal in Git for Windows) was rated Medium 23 for keystrokes and screenshots (2026-12-12)."""

    def test_a_program_with_its_own_text_window_counts_a_third(self):
        """(Half until 2026-12-28: then an unsigned game from the internet still came to 20 points, which is Medium.)"""
        r = scan('term.exe', pe(TERMINAL, dll=False))
        self.assertEqual(points(r, 'can record keystrokes'), [3])
        self.assertEqual(points(r, 'can take screenshots'), [2])

    def test_without_input_method_support_it_counts_in_full(self):
        r = scan('keys.exe', pe([f for f in TERMINAL if not f.startswith('Imm')], dll=False))
        self.assertEqual(points(r, 'can record keystrokes'), [10])
        self.assertEqual(points(r, 'can take screenshots'), [8])

    def test_without_a_window_of_its_own_it_counts_in_full(self):
        r = scan('keys2.exe', pe([f for f in TERMINAL if not f.startswith(('Register', 'Create'))], dll=False))
        self.assertEqual(points(r, 'can record keystrokes'), [10])


DEBUG_TOOL = ['WriteProcessMemory', 'SetThreadContext', 'WaitForDebugEvent', 'ContinueDebugEvent', 'CreateProcessA']


class DebuggingTool(unittest.TestCase):
    """ssp.exe (a profiler in Git for Windows) was rated Medium 29 for process injection (2026-12-11)."""

    def test_a_debugging_tool_counts_half(self):
        r = scan('prof.exe', pe(DEBUG_TOOL, dll=False))
        self.assertEqual(points(r, 'can write code into other running programs'), [10])

    def test_no_debugging_calls_counts_in_full(self):
        r = scan('inj.exe', pe(['WriteProcessMemory', 'SetThreadContext', 'CreateProcessA'], dll=False))
        self.assertEqual(points(r, 'can write code into other running programs'), [20])

    def test_a_call_that_starts_code_in_a_running_program_counts_in_full(self):
        for extra in ('CreateRemoteThread', 'VirtualAllocEx', 'QueueUserAPC'):
            r = scan('inj2.exe', pe(DEBUG_TOOL + [extra], dll=False))
            self.assertEqual(points(r, 'can write code into other running programs'), [20], extra)


class NamesOnlyFile(unittest.TestCase):
    """A .winmd in the Windows SDK (names only, no code) was rated Medium 30 for naming Microsoft without a signature."""

    CLAIM = 'claims to be made by'

    def result(self, no_code, status='NotSigned'):
        r = E.new_result(os.path.join(_env.work_dir('winmd'), 'x.winmd')) if hasattr(E, 'new_result') else None
        r = r or {'reasons': [], 'details': {}, 'kind': 'pe', 'downloaded': False, 'path': 'x.winmd', 'name': 'x.winmd'}
        r.update(kind='pe', company='Microsoft Corporation', no_code=no_code)
        E.apply_signature(r, status, '')
        return [t for _, t, _ in r['reasons'] if t.startswith(self.CLAIM)]

    def test_a_file_with_no_code_is_not_passing_itself_off(self):
        self.assertEqual(self.result(True), [])

    def test_a_program_naming_a_maker_without_their_signature_still_counts(self):
        self.assertEqual(len(self.result(False)), 1)

    def test_only_a_net_library_with_no_code_and_no_start_is_names_only(self):
        import inspect
        src = inspect.getsource(E.analyze_pe)
        self.assertIn("r['no_code'] = bool(dotnet and is_dll and not size_code and not entry)", src)


class UnsignedFilesOfLargeMakers(unittest.TestCase):
    """dxcompiler.dll (in Chrome's builds for tests and in Electron apps), protoc.exe and CUDA's libraries (in PyTorch) are given out
    without a signature, and were rated Medium 30 for naming their maker."""

    def rated(self, looks, downloaded=False, status='NotSigned', path='C:\\apps\\x\\dxcompiler.dll', more=()):
        r = E.new_result(path)
        r.update(kind='pe', company='Microsoft(r) Corporation', downloaded=downloaded)
        if looks is not None:
            r['looks'] = looks
        for x in more:
            E.add(r, *x)
        E.apply_signature(r, status, '')
        E.finalize(r)
        return r['score']

    def test_one_that_looks_harmless(self):
        self.assertLess(self.rated(0.003), 20)

    def test_everything_else_counts_as_before(self):
        for how, score in {'the model is not sure': self.rated(0.02), 'the model did not look': self.rated(None), 'downloaded': self.rated(0.003, True),
                           'self-signed': self.rated(0.003, status='NotTrusted'), 'another sign': self.rated(0.003, more=[(12, 'x')])}.items():
            self.assertGreaterEqual(score, 20, how)


class NumberTables(unittest.TestCase):
    """ffmpeg.exe was rated Medium 41: its assembler marks .rodata, a few tables of numbers, as code that can be changed."""
    X, W, R = 0x60000020, 0xE0000060, 0x40000040

    def tables(self, at=0x1000, code=0x200000, rights=X, size=0x9000, imports=0x400000, name=b'.rodata', twice=False):
        secs = [(b'.text', code, 0x1000, code, 0x400, rights), (name, size, 0x300000, size, 0x300000, self.W), (b'.idata', 0x100, 0x400000, 0x200, 0x320000, self.R)]
        return E.asm_tables(secs + secs[1:2] * twice, at, code, imports)

    def test_the_tables_of_ffmpeg(self):
        self.assertTrue(self.tables())

    def test_a_packed_or_changed_program(self):
        for how, kw in {'starts in it': {'at': 0x300010}, 'as large as the code': {'size': 0x100000}, 'little code': {'code': 0x1000}, 'the code can be changed too': {'rights': self.W},
                        'added at the end': {'imports': 0x200000}, 'no imports': {'imports': 0}, 'another name': {'name': b'.data1'}, 'two of them': {'twice': True}, 'no start': {'at': 0}}.items():
            self.assertFalse(self.tables(**kw), how)


class JavaOfMicrosoft(unittest.TestCase):
    """Minecraft brings Microsoft's Java along. Its attach.dll was rated Medium 34, nio.dll 22."""

    def rated(self, name='attach.dll', engine=6 << 20, looks=0.017):
        d = _env.work_dir('java')
        if engine:
            os.makedirs(os.path.join(d, 'server'))
            with open(os.path.join(d, 'server', 'jvm.dll'), 'wb') as f:
                f.truncate(engine)
        r = E.new_result(os.path.join(d, name))
        r.update(kind='pe', company='Microsoft', looks=looks)
        r['details']['product'] = 'OpenJDK Platform 21.0.7'
        E.add(r, 4, E.FUTURE_BUILD)
        E.add(r, 20, E.INJECTS)
        E.apply_signature(r, 'NotSigned', '')
        E.finalize(r)
        return r['score']

    def test_in_its_folder(self):
        self.assertLess(self.rated(), 20)

    def test_only_there_and_only_that_file(self):
        for how, score in {'no engine beside it': self.rated(engine=0), 'an empty engine': self.rated(engine=100), 'another file': self.rated('helper.dll'),
                           'looks like malware': self.rated(looks=0.9)}.items():
            self.assertGreaterEqual(score, 20, how)


class OtherVersion(unittest.TestCase):
    """cudart64_12.dll counted as renamed, because it was built as cudart64_128_57.dll."""

    def test_names(self):
        for a, b, same in (('cudart64_128_57.dll', 'cudart64_12.dll', True), ('nvcuda.dll', 'cudart64_12.dll', False), ('psexec64.exe', 'psexec1.exe', False),
                           ('ab12.dll', 'ab13.dll', False), ('msvcp140.dll', 'msvcr120.dll', False), ('version.dll', 'helper.dll', False)):
            self.assertEqual(E.other_version(a, b), same, (a, b))


class ManyFilesInAMod(unittest.TestCase):
    """A Minecraft mod of 1,220 files was rated Medium 28: 8 points for one file over a limit of 400, which its many small pictures
    had used up, and 5 for the libraries it brings along."""

    @staticmethod
    def jar(small, large=0, scripts=0, name='mod.jar'):
        b = io.BytesIO()
        with zipfile.ZipFile(b, 'w') as z:
            for i in range(small):
                z.writestr(f'assets/{i}.png', b'\x89PNG' + bytes([i % 256]) * 20)
            for i in range(large):
                z.writestr(f'assets/large{i}.nbt', os.urandom(8) + bytes(300 * 1024))
            for i in range(scripts):
                z.writestr(f'x/{i}.js', b'var a = %d;' % i)
            z.writestr('META-INF/jars/lib.jar', b'PK\x05\x06' + bytes(18))
            z.writestr('fabric.mod.json', b'{"id": "example"}')
        return scan(name, b.getvalue())

    def test_small_files_do_not_use_up_the_places(self):
        r = self.jar(900, 2)
        self.assertEqual((r['score'], r['incomplete']), (0, False), r['reasons'])

    def test_the_limits_still_hold(self):
        with mock.patch.object(E, 'MB', 1024):                      # (400, and more while they are small)
            self.assertTrue(E._Room().take(5))
            room = E._Room()
            self.assertEqual(sum(room.take(100) for _ in range(600)), 400)
        self.assertFalse(self.jar(5, scripts=420)['incomplete'])
        self.assertTrue(self.jar(5, large=420)['incomplete'])

    def test_thousands_of_small_files_are_all_looked_at(self):
        r = self.jar(4500)
        self.assertEqual((r['score'], r['incomplete']), (0, False), r['reasons'])

    def test_what_hides_behind_thousands_of_pictures(self):
        from tests.test_attached_files import SCRIPT, zipped
        from tests.test_build_files import HARM, KINDS
        found = {}
        for what, name, data in (('nothing', 'assets/zz.dat', b'x' * 50), ('program', 'assets/zz.png', pe(['VirtualAllocEx', 'WriteProcessMemory', 'CreateRemoteThread'], dll=False)),
                                 ('archive', 'assets/zz.dat', zipped({'run.ps1': SCRIPT})), ('text', 'assets/package.json', KINDS['package.json'](HARM).encode())):
            b = io.BytesIO()
            with zipfile.ZipFile(b, 'w') as z:
                for i in range(2300):
                    z.writestr(f'assets/{i}.png', b'\x89PNG' + bytes([i % 256]) * 20)
                z.writestr(name, data)
            r = scan('pack.zip', b.getvalue())
            self.assertFalse(r['incomplete'], what)
            found[what] = r['score']
        self.assertEqual(found['nothing'], 0)
        self.assertGreaterEqual(found['program'], 15)
        self.assertGreaterEqual(min(found['archive'], found['text']), 45, found)

    def test_a_program_in_it_is_still_named(self):
        r = scan('mod.jar', self.with_program())
        self.assertTrue(any(t.startswith('contains 1 program/script file(s), e.g. run.bat') for _, t, _ in r['reasons']), r['reasons'])

    @staticmethod
    def with_program():
        b = io.BytesIO()
        with zipfile.ZipFile(b, 'w') as z:
            z.writestr('META-INF/jars/lib.jar', b'PK\x05\x06' + bytes(18))
            z.writestr('run.bat', b'echo hello')
        return b.getvalue()


class KnownFiles(unittest.TestCase):
    """nuget.exe of 2014, which comes with electron-winstaller, names Microsoft and is not signed (2026-12-26)."""

    def setUp(self):
        self.data = pe(['GetMessageW'], dll=False) + b'the known one'
        table = {len(self.data): (hashlib.sha256(self.data).hexdigest(), 'a known tool')}
        self.real = getattr(E, 'KNOWN_FILES', None)
        p = mock.patch.object(E, 'KNOWN_FILES', table, create=True)
        p.start()
        self.addCleanup(p.stop)

    def rate(self, data, st='NotSigned'):
        p = os.path.join(_env.work_dir('known'), 'tool.exe')
        with open(p, 'wb') as f:
            f.write(data)
        r = E.analyze_file(p, E.new_ctx())
        r['company'] = 'Microsoft Corporation'
        E.apply_signature(r, st, '')
        E.finalize(r)
        return r, [t for _, t, _ in r['reasons'] if 'signed' in t or 'signature' in t]

    def test_only_exactly_this_file(self):
        r, why = self.rate(self.data)
        self.assertEqual(why, [])
        self.assertLess(r['score'], 20)
        self.assertEqual(r['details']['known file'], 'a known tool')
        for other in (self.data[:-1] + b'X', self.data + b'.', self.data[:-1]):
            r, why = self.rate(other)
            self.assertTrue(any('claims to be made by' in t for t in why), why)
            self.assertIn('not digitally signed', why)
            self.assertNotIn('known file', r['details'])

    def test_everything_else_still_counts(self):
        r, why = self.rate(self.data, 'HashMismatch')
        self.assertTrue(any('signature is broken' in t for t in why), why)
        with mock.patch.object(E, 'INTEL_HASHES', {hashlib.sha256(self.data).hexdigest()}):
            r, _ = self.rate(self.data)
        self.assertEqual(r['level'], 'critical')

    def test_the_table(self):
        for size, (sha, what) in self.real.items():
            self.assertRegex(sha, r'\A[0-9a-f]{64}\Z')
            self.assertTrue(size > 0 and what)


class LocalStateWords(unittest.TestCase):
    """git-bundle.html (Git's help page) was rated Medium as a password stealer for the words "local state"."""

    def test_plain_english_is_not_a_stealer(self):
        r = scan('git-bundle.html', b'<html><body><p>You will not include other local state, such as the contents '
                                    b'of the index, working tree, the stash.</p></body></html>')
        self.assertEqual(points(r, 'reads browser passwords'), [])

    def test_browser_key_file_is_still_caught(self):
        for code in (b"key = open(os.path.join(base, 'Local State')).read()\n",
                     b"$p = \"$env:LOCALAPPDATA\\Google\\Chrome\\User Data\\Local State\"\n"):
            r = scan('grab.py' if code.startswith(b'key') else 'grab.ps1', code)
            self.assertTrue(points(r, 'reads browser passwords'), code)

    def test_a_sentence_that_starts_with_the_words(self):
        r = scan('hdemucs.py', b'class A:\n    """Local state allows to have attention based only on data."""\n')      # torchaudio
        self.assertEqual(points(r, 'reads browser passwords'), [])

    LISTS = (b"const s = JSON.parse(await fs.promises.readFile(path.join(userDataDir, 'Local State'), 'utf-8'));\n"          # Playwright
             b"const lastUsed = s.profile.last_used;\n")

    def test_a_tool_that_asks_which_profile_was_used_last(self):
        self.assertEqual(points(scan('extension.js', self.LISTS), 'reads browser passwords'), [])

    def test_the_same_tool_with_an_eye_on_the_key_or_the_passwords(self):
        for more in (b"const k = s.os_crypt.encrypted_key;\n", b"copy(path.join(userDataDir, p, 'Login Data'), out);\n", b"copy(userDataDir + '/Default/Cookies', out);\n"):
            self.assertTrue(points(scan('extension.js', self.LISTS + more), 'reads browser passwords'), more)
        self.assertTrue(points(scan('extension.js', self.LISTS.replace(b'last_used', b'other').replace(b'lastUsed', b'x')), 'reads browser passwords'))


if __name__ == '__main__':
    unittest.main()
