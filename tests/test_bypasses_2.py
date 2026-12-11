# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Riza Karlsen
"""Ways past the scanner found in the 2026-12-12 review. Every fixture is harmless text or bytes built here, in a
temporary folder; nothing is run, and the only addresses are under the reserved .invalid name."""
import hashlib
import io
import os
import struct
import unittest
import zipfile
from unittest import mock

from tests import _env
import engine as E
import protect as P

BAD = 'vssadmin delete shadows /all /quiet\r\nSet-MpPreference -DisableRealtimeMonitoring $true\r\n'
CMD = r'C:\Windows\System32\cmd.exe'
OPTS = {'defender': False, 'online': False}


def write(path, data):
    with open(path, 'wb') as f:
        f.write(data if isinstance(data, bytes) else data.encode())
    return path


def scan(path):
    return list(E.scan_files([path], OPTS, total=1))[0]


def why(r):
    return ' | '.join(t for _, t, _ in r['reasons'])


def zip_bytes(entries, encrypted=()):
    b = io.BytesIO()
    with zipfile.ZipFile(b, 'w') as z:
        for n, d in entries:
            z.writestr(n, d)
    raw = bytearray(b.getvalue())
    for name in encrypted:                      # set "encrypted" (flag bit 0) on that entry, in both headers
        nb = name.encode()
        for sig, flag_off, name_off in ((b'PK\x03\x04', 6, 30), (b'PK\x01\x02', 8, 46)):
            i = raw.find(sig)
            while i >= 0:
                if raw[i + name_off:i + name_off + len(nb)] == nb:
                    raw[i + flag_off] |= 1
                i = raw.find(sig, i + 4)
    return bytes(raw)


def lnk(target, args, between=''):
    raw = b'L\x00\x00\x00\x01\x14\x02\x00' + b'\x00' * 68 + target.encode('utf-16-le') + b'\x00\x00'
    if between:
        raw += between.encode('utf-16-le') + b'\x00\x00'
    return raw + args.encode('utf-16-le')


class HiddenText(unittest.TestCase):
    def setUp(self):
        self.d = _env.work_dir('hidden')
        self.base = scan(write(os.path.join(self.d, 'plain.bat'), BAD))
        self.assertIn(self.base['level'], ('high', 'critical'))

    def test_zero_bytes_after_a_script_do_not_hide_it(self):
        body = BAD.encode() + b'exit /b\r\n'
        r = scan(write(os.path.join(self.d, 'padded.bat'), body + b'\x00' * (len(body) * 3)))
        self.assertEqual(r['level'], self.base['level'], why(r))

    def test_zero_bytes_inside_words_do_not_hide_them(self):
        r = scan(write(os.path.join(self.d, 'split.bat'), BAD.replace('vssadmin', 'vss\x00admin').encode()))
        self.assertEqual(r['level'], self.base['level'], why(r))

    def test_utf32_script_is_read(self):
        for codec, name in (('utf-32', 'a.ps1'), ('utf-32-le', 'b.ps1'), ('utf-32-be', 'c.ps1')):
            data = BAD.encode(codec)
            if codec != 'utf-32':
                data = ('\ufeff' + BAD).encode(codec)
            r = scan(write(os.path.join(self.d, name), data))
            self.assertEqual(r['level'], self.base['level'], (codec, why(r)))

    def test_utf16_with_and_without_a_mark_is_still_read(self):
        for data, name in ((BAD.encode('utf-16'), 'd.ps1'), (BAD.encode('utf-16-le'), 'e.ps1'),
                           (b'\xfe\xff' + BAD.encode('utf-16-be'), 'f.ps1')):
            r = scan(write(os.path.join(self.d, name), data))
            self.assertEqual(r['level'], self.base['level'], (name, why(r)))


class ArchiveNames(unittest.TestCase):
    def setUp(self):
        self.d = _env.work_dir('zipnames')

    def test_extension_is_read_as_windows_reads_the_name(self):
        for name, ext in (('run.bat.', 'bat'), ('run.bat. . ', 'bat'), ('invoice.pdf.exe.', 'exe'),
                          ('run.bat::$DATA', 'bat'), ('RUN.BAT::$data', 'bat'), ('a/b/run.ps1 ', 'ps1'),
                          ('plain.txt', 'txt'), ('noext', ''), (r'C:\x\notes.txt:run.ps1', 'ps1'), ('dots...', '')):
            self.assertEqual(E.ext_of(name), ext, name)

    def test_a_script_named_with_a_trailing_dot_is_checked_inside_a_zip(self):
        plain = scan(write(os.path.join(self.d, 'a.zip'), zip_bytes([('run.bat', BAD)])))
        self.assertIn(plain['level'], ('high', 'critical'))
        for i, name in enumerate(('run.bat.', 'run.bat::$DATA')):
            r = scan(write(os.path.join(self.d, f'b{i}.zip'), zip_bytes([(name, BAD)])))
            self.assertEqual(r['level'], plain['level'], (name, why(r)))

    def test_encrypted_files_inside_are_never_no_threats_found(self):
        r = scan(write(os.path.join(self.d, 'enc.zip'),
                       zip_bytes([('Invoice.docm', b'x' * 50), ('page.html', b'<p>hi</p>')], encrypted=('Invoice.docm', 'page.html'))))
        self.assertTrue(r.get('incomplete'), why(r))
        self.assertEqual(r['verdict'], 'Could not fully scan')

    def test_a_listed_fingerprint_is_found_inside_a_zip(self):
        body = b'MZ' + b'harmless bytes that stand in for a listed sample ' * 40
        sha = hashlib.sha256(body).hexdigest()
        clean = scan(write(os.path.join(self.d, 'c.zip'), zip_bytes([('sample.exe', body), ('readme.txt', b'hello')])))
        self.assertFalse(clean['known_malware'])
        with mock.patch.dict(E.IOCS, {'sha256': {sha}}):
            r = scan(write(os.path.join(self.d, 'd.zip'), zip_bytes([('sample.exe', body), ('readme.txt', b'hello')])))
        self.assertTrue(r['known_malware'], why(r))
        self.assertEqual(r['level'], 'critical')
        with mock.patch.object(E, 'INTEL_HASHES', {sha}):
            r = scan(write(os.path.join(self.d, 'e.zip'), zip_bytes([('docs/sample.bin', body)])))
        self.assertTrue(r['known_malware'], why(r))


class Shortcuts(unittest.TestCase):
    def test_cmd_with_other_switches_first_is_still_a_command_line(self):
        for args, between in (('/c start "" hidden\\update.dat', ''), ('/q /c start "" hidden\\update.dat', ''),
                              ('/v:on /c start "" hidden\\update.dat', ''), ('/r start "" hidden\\update.dat', ''),
                              ('/d /s /c "start hidden\\update.dat"', ''), ('/c start "" hidden\\update.dat', 'C:\\Users\\Public')):
            r = E.new_result('a.lnk')
            E.analyze_lnk(r, lnk(CMD, args, between))
            self.assertIn('runs a command line', why(r), (args, between))

    def test_a_shortcut_that_only_opens_a_prompt_is_not_one(self):
        r = E.new_result('a.lnk')
        E.analyze_lnk(r, lnk(CMD, ''))
        self.assertNotIn('runs a command line', why(r))


class Signers(unittest.TestCase):
    def test_the_driver_compatibility_signer_is_not_a_trusted_publisher(self):
        """Microsoft signs other companies' drivers with this name once they pass a compatibility test, including
        drivers later found to be exploitable. It says who tested the driver, not who wrote it."""
        self.assertFalse(E.trusted_signer('Microsoft Windows Hardware Compatibility Publisher'))
        self.assertTrue(E.trusted_signer('Microsoft Windows'))
        self.assertTrue(E.trusted_signer('Microsoft Corporation'))


class CacheWithoutChangeNumbers(unittest.TestCase):
    @unittest.skipUnless(E.IS_WINDOWS, 'the change number is a Windows (NTFS) thing')
    def test_a_clean_result_is_not_reused_where_windows_keeps_no_change_number(self):
        d = _env.work_dir('nousn')
        p = write(os.path.join(d, 'notes.bat'), 'echo hello\r\n' + ' ' * (len(BAD) - 12))
        with mock.patch.object(E, 'file_usn', lambda path: 0):
            first = scan(p)
            self.assertEqual(first['level'], 'low')
            st = os.stat(p)
            write(p, BAD)                                               # same size, and the times put back
            os.utime(p, ns=(st.st_atime_ns, st.st_mtime_ns))
            self.assertEqual(os.stat(p).st_size, st.st_size)
            again = scan(p)
        self.assertIn(again['level'], ('high', 'critical'), why(again))


class Watch(unittest.TestCase):
    def test_only_office_lock_files_are_passed_over(self):
        for name, skipped in (('~$report.docx', True), ('~$Budget.xlsx', True), ('~$slides.pptx', True),
                              ('~$run.bat', False), ('~$setup.exe', False), ('~$update.lnk', False),
                              ('~$x.js', False), ('report.docx', False)):
            self.assertEqual(P.office_lock_file(os.path.join(r'C:\Users\x\Downloads', name)), skipped, name)

    def test_a_program_replaced_at_the_same_path_is_checked_again(self):
        d = _env.work_dir('samepath')
        p = write(os.path.join(d, 'helper.exe'), b'MZ' + b'a' * 100)
        a = P.program_key(p)
        self.assertEqual(a, P.program_key(p))
        write(p, b'MZ' + b'b' * 300)
        self.assertNotEqual(a, P.program_key(p))
        self.assertEqual(P.program_key(os.path.join(d, 'gone.exe')), os.path.join(d, 'gone.exe').lower())


if __name__ == '__main__':
    unittest.main()
