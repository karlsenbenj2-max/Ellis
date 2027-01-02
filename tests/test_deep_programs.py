# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Riza Karlsen
"""What Ellis reads from a program (version details, listed text, its name), the "downloaded from" mark, loading the
named rules, and the limits of Aegis. Fixtures are harmless bytes built here; nothing is run."""
import os
import shutil
import struct
import subprocess
import sys
import time
import unittest
from unittest import mock

from tests import _env
from tests.test_fp_fixes import pe
import aegis
import engine as E
import protect as P
import yararules as Y

SETTINGS = {'defender': False, 'online': False, 'aegis': False}


def reasons(r):
    return [t for p, t, h in r['reasons']]


def node(key, value=b'', length=0, kids=b'', text=True):
    """One entry of a version block: its length, the value's length, its type, the name, the value, the entries in it."""
    body = b'\x00' * 6 + key.encode('utf-16-le') + b'\x00\x00'
    body += b'\x00' * (-len(body) % 4) + value
    if kids:
        body += b'\x00' * (-len(body) % 4) + kids
    return struct.pack('<HHH', len(body), length, int(text)) + body[6:]


def version(**names):
    kids = b''
    for k, v in names.items():
        one = node(k, v.encode('utf-16-le') + b'\x00\x00' if v else b'', len(v) + 1 if v else 0)
        kids += one + b'\x00' * (-len(one) % 4)
    table = node('StringFileInfo', kids=node('040904b0', kids=kids))
    return node('VS_VERSION_INFO', b'\x00' * 52, 52, table, text=False)


def with_resources(items, section=b'.rsrc', dll=False, directory=True):
    """The harmless program with a resource directory holding [(type, data)] in a section of that name."""
    img = bytearray(pe(['GetMessageW'], dll=dll))
    root, rest, at = struct.pack('<12xHH', 0, len(items)), b'', 16 + 8 * len(items)
    for typ, data in items:
        root += struct.pack('<II', typ, 0x80000000 | at)
        rest += struct.pack('<12xHHII', 0, 1, 1, 0x80000000 | at + 24)
        rest += struct.pack('<12xHHII', 0, 1, 0x409, at + 48)
        rest += struct.pack('<IIII', 0x4000 + at + 64, len(data), 0, 0) + data + b'\x00' * (-len(data) % 4)
        at = 16 + 8 * len(items) + len(rest)
    body = root + rest
    body += b'\x00' * (-len(body) % 0x200)
    i = img.find(b'.edata')
    struct.pack_into('<8sIIII', img, i, section, len(body), 0x4000, len(body), 0x2600)
    if directory:
        struct.pack_into('<II', img, 0x80 + 24 + 96 + 16, 0x4000, len(body))
    return bytes(img[:0x2600]) + body


def program(data, name='tool.exe'):
    r = E.new_result(name)
    E.analyze_pe(r, data, len(data))
    E.apply_signature(r, 'NotSigned', '', '')
    return r


CLAIM = 'claims to be made by "Microsoft Corporation"'


class VersionDetails(unittest.TestCase):
    def claims(self, r):
        return any(t.startswith(CLAIM) for t in reasons(r))

    def test_found_whatever_the_section_is_called(self):
        v = version(CompanyName='Microsoft Corporation', OriginalFilename='notepad.exe')
        for sec in (b'.rsrc', b'.data2'):
            r = program(with_resources([(16, v)], sec))
            self.assertEqual(r['details'].get('company'), 'Microsoft Corporation', sec)
            self.assertTrue(self.claims(r), sec)
            self.assertIn('was renamed (built as "notepad.exe")', reasons(r))

    def test_a_library_kept_inside_the_resources_says_nothing_about_the_program(self):
        inner = version(CompanyName='Microsoft Corporation', OriginalFilename='helper.dll')
        r = program(with_resources([(10, b'\x01' * 64 + inner), (16, version(CompanyName='Knit Studio'))]))
        self.assertEqual(r['details'].get('company'), 'Knit Studio')
        self.assertFalse(self.claims(r))
        r = program(with_resources([(10, b'\x01' * 64 + inner)]))
        self.assertNotIn('company', r['details'])
        self.assertFalse(self.claims(r))

    def test_a_damaged_or_missing_directory_falls_back_to_the_text(self):
        v = version(CompanyName='Microsoft Corporation')
        self.assertTrue(self.claims(program(with_resources([(16, v)], directory=False))))
        img = bytearray(with_resources([(16, v)]))
        struct.pack_into('<I', img, 0x2600 + 16 + 4, 0x80000000 | 0x7FFFFF00)
        self.assertTrue(self.claims(program(bytes(img))))
        struct.pack_into('<I', img, 0x2600 + 16 + 4, 0x80000000)                # points back to itself
        self.assertTrue(self.claims(program(bytes(img))))

    def test_a_huge_directory_takes_no_time(self):
        data = b'\xff' * 65535 * 16
        img = bytearray(with_resources([(16, data)], b'.data2'))
        struct.pack_into('<HH', img, 0x2600 + 12, 65535, 65535)
        t = time.monotonic()
        program(bytes(img))
        self.assertLess(time.monotonic() - t, 2)

    def test_an_empty_field_stays_empty(self):
        r = program(with_resources([(16, version(CompanyName='', FileDescription='', FileVersion='1.0'))]))
        self.assertNotIn('company', r['details'])
        self.assertNotIn('description', r['details'])
        self.assertIn('has no product or company information', reasons(r))
        # some compilers count the closing zero of an empty value
        one = node('CompanyName', b'\x00\x00', 1)
        v = node('VS_VERSION_INFO', b'\x00' * 52, 52, one + b'\x00' * (-len(one) % 4) + node('ProductName', b'K\x00\x00\x00', 2), False)
        r = program(with_resources([(16, v)]))
        self.assertNotIn('company', r['details'])
        self.assertEqual(r['details'].get('product'), 'K')

    def test_microsoft_libraries_the_net_sdk_rebuilt_are_named_but_make_no_claim(self):
        v = version(CompanyName='Microsoft Corporation')
        img = bytearray(with_resources([(16, v)], b'.data2', dll=True))
        struct.pack_into('<II', img, 0x80 + 24 + 96 + 8 * 14, 0x3000, 72)       # a .NET header, in the .idata section
        struct.pack_into('<I', img, 0x80 + 24 + 4, 0x200)
        self.assertTrue(self.claims(program(bytes(img), 'x.dll')))              # an ordinary .NET library
        struct.pack_into('<II', img, 0x600 + 0x1000 + 64, 0x3100, 16)           # with a native part: ReadyToRun
        r = program(bytes(img), 'x.dll')
        self.assertEqual(r['details'].get('company'), 'Microsoft Corporation')
        self.assertFalse(self.claims(r))
        struct.pack_into('<H', img, 0x80 + 22, 0x0102)                          # a program, not a library
        self.assertTrue(self.claims(program(bytes(img))))


class ListedText(unittest.TestCase):
    def test_found_as_plain_text_and_as_utf16(self):
        word = 'control.listed.example'
        for enc in ('utf-8', 'utf-16-le'):
            img = bytearray(pe(['GetMessageW'], dll=False))
            img[0x1000:0x1000 + 100] = word.upper().encode(enc).ljust(100, b'\x00')
            with mock.patch.dict(E.IOCS, {'strings': {word}}):
                r = program(bytes(img))
            self.assertIn((45, f'contains text found in malware samples ({word})', True), r['reasons'], enc)
            with mock.patch.dict(E.IOCS, {'strings': {'another.listed.example'}}):
                self.assertFalse(any('contains text found' in t for t in reasons(program(bytes(img)))))


class NameWithExclamationMark(unittest.TestCase):
    def test_the_whole_name_is_used(self):
        d = os.path.join(_env.work_dir('bang'), 'AppData')
        os.makedirs(d)
        paths = [os.path.join(d, n) for n in ('Knit!.exe', 'Yo!cmd.exe')]
        for p in paths:
            with open(p, 'wb') as f:
                f.write(with_resources([(16, version(CompanyName='Knit Studio', OriginalFilename=os.path.basename(p)))]))
        with mock.patch.object(E, 'user_writable', return_value=True), \
                mock.patch.object(E, 'check_signatures', return_value={}):
            for r in E.scan_files(paths, SETTINGS):
                self.assertEqual(r['name'], os.path.basename(r['path']))
                self.assertFalse([t for t in reasons(r) if 'renamed' in t or t.startswith(E.SYSTEM_IMPOSTER)])

    def test_also_for_a_reused_result_and_after_a_failure(self):
        p = os.path.join(_env.work_dir('bang'), 'Knit!.txt')
        with open(p, 'w') as f:
            f.write('hello')
        for x in (RecursionError(), RuntimeError('x')):
            with mock.patch.object(E, 'analyze_file', side_effect=x):
                self.assertEqual([r['name'] for r in E.scan_files([p], SETTINGS)], ['Knit!.txt'])
        gen = E.verdict_gen(SETTINGS)
        with mock.patch.object(E, 'cache_get', return_value=({'g': gen, 'score': 0, 'level': 'low', 't': E.datetime.date.today().isoformat()}, None)):
            self.assertEqual(E.clean_result_cached(p, gen)[0]['name'], 'Knit!.txt')

    def test_a_file_inside_an_archive_is_still_named_after_itself(self):
        self.assertEqual(E.new_result('C:\\a.zip!in/cmd.exe')['name'], os.path.basename('in/cmd.exe'))


class DownloadMark(unittest.TestCase):
    def mark(self, host, ref='', name='a.zip', kind='zip'):
        r = E.new_result(name)
        r['kind'] = kind
        with mock.patch.object(E, 'zone_info', return_value={'ZoneId': '3', 'HostUrl': host, 'ReferrerUrl': ref}):
            E.motw_checks(r, name)
        return r, sum(p for p, t, h in r['reasons'])

    def test_one_site_counts_once(self):
        self.assertEqual(self.mark('https://knits.site/a.zip', 'https://www.knits.site/shop')[1], 15)
        self.assertEqual(self.mark('https://dl.knits.site/a.zip', 'https://knits.site/')[1], 15)
        self.assertEqual(self.mark('http://198.51.100.0.example/a.zip', 'https://mega.nz/x')[1], 8)
        self.assertEqual(self.mark('https://mega.nz/a', 'https://mega.nz/b')[1], 8)
        self.assertEqual(self.mark('http://8.8.8.8/a.exe', 'http://8.8.8.8/', 'a.exe', 'pe')[1], 15)

    def test_the_page_still_counts_when_it_adds_something(self):
        self.assertEqual(self.mark('https://files.example/a.zip', 'https://knits.site/')[1], 15)
        self.assertEqual(self.mark('https://cdn.knits.site/a.zip', 'https://paypal-login.xyz/')[1], 40)
        host, ref = 'one.listed.example', 'two.listed.example'
        with mock.patch.object(E, 'INTEL_HOSTS', {host, ref}):
            self.assertEqual(self.mark(f'https://{host}/a', f'https://{ref}/')[1], 80)

    def test_a_photo_from_a_device_at_home_is_no_reason(self):
        for ip in ('192.168.1.20', '10.0.0.5', '127.0.0.1', '[fe80::1]', '[fd00::5]'):
            self.assertEqual(self.mark(f'http://{ip}/p.jpg', f'http://{ip}/', 'p.jpg', 'other')[1], 0, ip)
        self.assertEqual(self.mark('http://8.8.8.8/p.jpg', '', 'p.jpg', 'other')[1], 15)
        self.assertEqual(self.mark('http://192.168.1.20/a.exe', '', 'a.exe', 'pe')[1], 15)

    def brand(self, host):
        r = E.new_result('link')
        E.judge_url(r, f'https://{host}/')
        return any('an address that uses the name' in t for t in reasons(r))

    def test_ordinary_words_are_no_brand(self):
        for h in ('pineapple-knits.store', 'intelligent-homes.site', 'texas-usa.shop', 'patriot.store', 'grapple.fun',
                  'amsterdam-diner.site', 'damsite.online', 'applebees.store', 'chariots.space', 'mamsia.shop'):
            self.assertFalse(self.brand(h), h)

    def test_brand_names_are_still_seen(self):
        for h in ('paypal-login.xyz', 'login.micro-soft.top', 'apple.support-page.xyz', 'appleid-check.top', 'myapple.click',
                  'msi-afterburner.top', 'msiafterburner.xyz', 'getmsiafterburner.shop', 'amd-drivers.site', 'amddriver.store',
                  'inteldrivers.online', 'riotgames.fun', 'riot-id.xyz', 'secure-apple.com.top', 'asusdriver.site',
                  'apple2026.shop', 'intel.xyz', 'applegiftcard.shop', 'riotpoints.fun', 'amdchipset.site'):
            self.assertTrue(self.brand(h), h)

    def test_the_brand_search_is_fast(self):
        for c in ('a', ' ', '(', '\n', '-', 'my', 'apple', 'msi'):
            t = time.monotonic()
            for _ in E.SHORT_BRAND_RX.finditer(c * (200_000 // len(c))):
                pass
            self.assertLess(time.monotonic() - t, 1, c)


class RichHeader(unittest.TestCase):
    KEY = 0x01020304

    def header(self, gap=0):
        pairs = [0x00010002, 3, 0x00040005, 6]
        words = [0x536E6144 ^ self.KEY] + [self.KEY] * 3 + [p ^ self.KEY for p in pairs]
        return b'\x00' * 0x80 + struct.pack(f'<{len(words)}I', *words) + b'A' * gap + b'Rich' + struct.pack('<I', self.KEY) + \
            b'\x00' * 64, pairs

    def test_a_real_one_is_read_as_before(self):
        m, pairs = self.header()
        self.assertEqual(aegis._rich(m, len(m)), pairs)
        m, pairs = self.header(4000)
        self.assertEqual(aegis._rich(m, len(m))[:4], pairs)

    def test_a_marker_far_away_is_not_one(self):
        m, _ = self.header(1 << 20)
        self.assertEqual(aegis._rich(m, len(m)), [])


class OwnFiles(unittest.TestCase):
    """In a fresh Python, with nothing patched: only what the window sets when it starts the engine."""

    def ask(self, code, **env):
        out = subprocess.run([sys.executable, '-c', code], cwd=os.path.dirname(os.path.dirname(os.path.abspath(__file__))),
                             env=dict(os.environ, **env), capture_output=True, text=True, timeout=60)
        self.assertEqual(out.returncode, 0, out.stderr)
        return out.stdout.split()

    def test_the_window_program_named_by_the_window(self):
        d = os.path.join(_env.TMP, 'Programs', 'Ellis')
        exe, other = os.path.join(d, 'Ellis.exe'), os.path.join(d, 'other.exe')
        code = f'import sys, engine as E, protect as P\nfor p in ({exe!r}, {other!r}, sys.executable):\n' \
               '    print(E.own_file(p), P.own_program(p))'
        self.assertEqual(self.ask(code, ELLIS_UI_EXE=exe), ['True', 'True'] + ['False'] * 4)
        self.assertEqual(self.ask(code, ELLIS_UI_EXE=''), ['False'] * 6)

    def test_the_engine_program_is_known_by_its_name(self):
        d = os.path.join(_env.TMP, 'native', 'engine-1')
        code = f'import sys\nsys.executable = {os.path.join(d, "ellis-engine.exe")!r}\nimport engine as E, protect as P\n' \
               f'print(E.own_file(sys.executable), P.own_program(sys.executable), E.own_file({os.path.join(d, "x.dll")!r}),' \
               f' P.own_program({os.path.join(d, "x.exe")!r}), E.own_file({os.path.join(_env.TMP, "x.exe")!r}))'
        self.assertEqual(self.ask(code, ELLIS_UI_EXE=''), ['True', 'True', 'True', 'False', 'False'])


RULE = 'rule %s { strings: $a = "%s" condition: $a }\n'


@unittest.skipUnless(Y.available(), 'yara-python is not installed here')
class NamedRules(unittest.TestCase):
    def setUp(self):
        self.dir = _env.work_dir('rules')
        self.own = os.path.join(self.dir, 'own')
        os.makedirs(self.own)
        for name, value in (('_loaded', False), ('_rules', None), ('_user_rules_dir', lambda: self.own)):
            p = mock.patch.object(Y, name, value)
            p.start()
            self.addCleanup(p.stop)
        self.addCleanup(setattr, Y, '_own_rules', True)
        self.addCleanup(Y._skipped.clear)

    def write(self, name, text):
        with open(os.path.join(self.own, name), 'wb') as f:
            f.write(text if isinstance(text, bytes) else text.encode('utf-8'))

    def names(self, data):
        return sorted(m['rule'] for m in Y.scan(data, 'a.txt'))

    def bundled_at(self, folder, text=None):
        d = os.path.join(self.dir, folder)
        os.makedirs(d)
        p = os.path.join(d, 'ellis.yar')
        if text is None:
            shutil.copyfile(Y._bundled_rules(), p)
        else:
            with open(p, 'w') as f:
                f.write(text)
        m = mock.patch.object(Y, '_bundled_rules', return_value=p)
        m.start()
        self.addCleanup(m.stop)

    def test_any_letters_in_the_folder_name(self):
        for folder in ('Jos\u00e9', '\u0418\u0432\u0430\u043d', '\u5c0f\u660e'):
            with self.subTest(ascii(folder)), mock.patch.object(Y, '_loaded', False):
                self.bundled_at(folder)
                self.assertEqual(Y.status(), '')
                self.assertIsNotNone(Y._load())

    def test_own_rules_in_such_a_folder(self):
        self.own = os.path.join(self.dir, '\u0418\u0432\u0430\u043d')
        os.makedirs(self.own)
        self.write('a.yar', RULE % ('mine', 'purple yarn'))
        self.assertEqual(self.names(b'some purple yarn'), ['mine'])

    def test_bundled_rules_that_do_not_load_are_said(self):
        self.bundled_at('broken', 'rule x { condition: nothing_like_this }')
        self.write('a.yar', RULE % ('mine', 'purple yarn'))
        status = {}
        self.assertEqual([m['rule'] for m in Y.scan(b'some purple yarn', 'a.txt', status)], ['mine'])
        self.assertTrue(status.get('error'))
        self.assertIn('could not be read', Y.status())
        p = os.path.join(self.dir, 'note.txt')
        with open(p, 'w') as f:
            f.write('hello there')
        r = next(E.scan_files([p], SETTINGS))
        self.assertEqual(r['verdict'], 'Could not fully scan')
        self.assertIn('could not be loaded', r['details']['named rules'])

    def test_one_broken_rule_of_the_user_leaves_the_others(self):
        self.write('a.yar', RULE % ('mine', 'purple yarn'))
        self.write('b.yar', 'rule wrong { condition: nothing_like_this }')
        self.write('c.yar', 'include "a.yar"\n' + RULE % ('other', 'purple'))
        self.write('d.yar', RULE % ('mine', 'purple'))                # the same name in another file is allowed
        status = {}
        with mock.patch.object(P, 'log_event') as log:
            self.assertEqual(self.names(b'some purple yarn'), ['mine', 'mine'])
            self.names(b'again')
        self.assertEqual(Y.skipped(), ['b.yar', 'c.yar'])
        self.assertEqual(log.call_count, 2)
        self.assertIn('b.yar', log.call_args_list[0].args[1])
        self.assertEqual(Y.status(), '')
        Y.scan(b'x', status=status)
        self.assertFalse(status)

    def test_a_folder_that_cannot_be_read_leaves_the_bundled_rules(self):
        with mock.patch.object(Y.os, 'listdir', side_effect=PermissionError('no')):
            with mock.patch.object(P, 'log_event') as log:
                self.assertIsNotNone(Y._load())
        self.assertIn('the folder with your own named rules could not be read', log.call_args.args[1])
        self.assertEqual(Y.status(), '')

    def test_own_rules_that_only_fail_together_leave_the_bundled_rules(self):
        self.write('a.yar', RULE % ('mine', 'purple yarn'))
        real = Y.yara.compile

        def limited(sources, **kw):
            if len(sources) > 1:
                raise Y.yara.Error('too many')
            return real(sources=sources, **kw)
        with mock.patch.object(Y.yara, 'compile', side_effect=limited), mock.patch.object(P, 'log_event') as log:
            self.assertIsNotNone(Y._load())
        self.assertEqual((Y.skipped(), Y.status(), log.call_count), (['a.yar'], '', 1))
        self.assertEqual(self.names(b'some purple yarn'), [])

    def test_rules_not_saved_as_utf8(self):
        self.write('a.yar', b'// caf\xe9\n' + (RULE % ('old', 'caf#')).encode().replace(b'#', b'\xe9'))
        self.write('b.yar', b'\xef\xbb\xbf' + (RULE % ('new', 'caf\u00e9')).encode('utf-8'))
        self.assertEqual(self.names(b'a caf\xe9 here'), ['old'])
        self.assertEqual(self.names('a caf\u00e9 here'.encode()), ['new'])


if __name__ == '__main__':
    unittest.main()
