# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Riza Karlsen
"""Ways to lose settings, kept copies or quarantined files, found in the third review (2026-12-22). Each test failed
before its fix."""
import ctypes
import hashlib
import json
import os
import subprocess
import sys
import threading
import time
import unittest
from ctypes import wintypes
from unittest import mock

from tests import _env
import agreement
import app as A
import engine as E
import protect as P
import rewind as RW
import seal

K32 = ctypes.WinDLL('kernel32', use_last_error=True)
K32.CreateFileW.restype = wintypes.HANDLE
K32.CreateFileW.argtypes = [wintypes.LPCWSTR, wintypes.DWORD, wintypes.DWORD, ctypes.c_void_p, wintypes.DWORD, wintypes.DWORD,
                            wintypes.HANDLE]
K32.CloseHandle.argtypes = [wintypes.HANDLE]


class Held:
    """Another program that has the file open and lets nobody else in."""

    def __init__(self, path):
        self.h = K32.CreateFileW(path, 0x80000000, 0, None, 3, 0x80, None)
        assert self.h != wintypes.HANDLE(-1).value

    def __enter__(self):
        return self

    def __exit__(self, *a):
        K32.CloseHandle(self.h)


def quick(path, wait=2.0, real=seal.read_own):
    return real(path, 0.05)


class OwnFiles(unittest.TestCase):
    def setUp(self):
        for p in (P.SETTINGS_FILE, A.STATE_FILE, E.ALLOW_FILE, P._restored_path()):
            for q in (p, p + '.seal'):
                if os.path.exists(q):
                    os.remove(q)
        os.makedirs(E.APP_DIR, exist_ok=True)
        E._allow.update(items=None, again=0.0)
        P._unread['settings'] = False
        for target, name, new in ((seal, 'ENABLED', True), (seal, 'read_own', quick), (P, 'log_event', lambda *a: None)):
            m = mock.patch.object(target, name, new)
            m.start()
            self.addCleanup(m.stop)
        self.addCleanup(seal.take_events)
        self.addCleanup(E._allow.update, items=None, again=0.0)
        self.addCleanup(P._unread.update, settings=False)
        seal.take_events()

    def saved(self, **more):
        s = P.load_settings()
        s.update(dict({'realtime': True, 'first_run': False, 'mb_key': 'abcdefghijklmnop1234', 'gatekeeper': 'watch'}, **more))
        P.save_settings(s)
        seal.take_events()

    def test_settings_that_are_open_elsewhere_are_not_lost(self):
        self.saved()
        with Held(P.SETTINGS_FILE):
            s = P.load_settings()
            self.assertEqual([what for _, what in seal.take_events()], ['settings unread'])
            s['show_clean'] = True
            self.assertRaises(OSError, P.save_settings, s)
        P.save_settings(s)
        now = P.load_settings()
        self.assertEqual([now[k] for k in ('realtime', 'first_run', 'mb_key', 'gatekeeper', 'show_clean')],
                         [True, False, 'abcdefghijklmnop1234', 'watch', True])
        self.assertTrue(s['realtime'], 'the running Ellis has them too')

    def test_a_program_that_lets_go_in_time(self):
        self.saved()
        held = Held(P.SETTINGS_FILE)
        threading.Timer(0.4, held.__exit__).start()
        with mock.patch.object(seal, 'read_own', quick.__defaults__[1]):
            self.assertTrue(P.load_settings()['realtime'])

    def test_settings_saved_by_notepad(self):
        self.saved()
        with open(P.SETTINGS_FILE, 'rb') as f:
            data = f.read()
        with open(P.SETTINGS_FILE, 'wb') as f:
            f.write(b'\xef\xbb\xbf' + data)
        self.assertEqual(P.load_settings()['mb_key'], 'abcdefghijklmnop1234')
        self.assertEqual([what for _, what in seal.take_events()], ['settings'], 'and the user is told')

    def test_damaged_settings_are_kept_aside(self):
        for data in (b'', b'{"realtime": tr', b'\0' * 300, b'[]', b'\xff\xfe'):
            self.saved()
            with open(P.SETTINGS_FILE, 'wb') as f:
                f.write(data)
            self.assertFalse(P.load_settings()['realtime'])
            (_, what), = seal.take_events()
            word, _, kept = what.partition('|')
            self.assertEqual(word, 'settings damaged')
            with open(kept, 'rb') as f:
                self.assertEqual(f.read(), data)
            os.remove(kept)

    def test_every_message_can_be_said(self):
        for what in ('settings', 'settings unread', 'settings damaged|', r'settings damaged|C:\x\settings.json.changed-1', 'cache'):
            core = mock.Mock()
            seal.note(P.SETTINGS_FILE, what)
            A.tell_outside_changes(core)
            self.assertEqual(core.notice.call_count, what != 'cache', what)

    def test_the_state_file(self):
        c = A.Core(smoke=True)
        with open(A.STATE_FILE, 'w', encoding='utf-8') as f:
            json.dump({'weekly_history': [1, 2], 'x': 'old'}, f)
        with Held(A.STATE_FILE):
            c.state = c._load_state()
            c.state['x'] = 'new'
            c._save_state()
        c._save_state()
        with open(A.STATE_FILE, encoding='utf-8') as f:
            self.assertEqual(json.load(f), {'weekly_history': [1, 2], 'x': 'new'})

    def allow(self, i):
        return E.allow_add('file', rf'C:\x\{i}.exe', hashlib.sha256(str(i).encode()).hexdigest())

    def test_the_allow_list_is_not_emptied(self):
        for i in range(5):
            self.allow(i)
        E._allow['items'] = None
        with Held(E.ALLOW_FILE):
            self.assertEqual(E.allow_items(), [], 'nothing counts as allowed while it cannot be read')
            self.assertRaises(OSError, self.allow, 5)
        self.allow(6)
        E._allow['items'] = None
        self.assertEqual(len(E.allow_items()), 6)

    def test_two_allowed_at_once(self):
        for _ in range(10):
            E._allow_save([])
            errors, start = [], threading.Barrier(4)

            def add(i):
                start.wait()
                try:
                    self.allow(i)
                except Exception as e:
                    errors.append(e)
            ts = [threading.Thread(target=add, args=(i,)) for i in range(4)]
            for t in ts:
                t.start()
            for t in ts:
                t.join()
            E._allow['items'] = None
            self.assertEqual((len(E.allow_items()), errors, seal.take_events()), (4, [], []))

    def test_the_list_of_restored_files(self):
        P.restored_add('ab' * 32)
        with Held(P._restored_path()):
            P.restored_add('cd' * 32)
        self.assertTrue(P.was_restored('ab' * 32))

    def test_the_agreement_with_an_odd_byte(self):
        d = _env.work_dir('agreed')
        agreement.record(d, 'Ellis')
        with open(agreement.record_path(d), 'ab') as f:
            f.write(b'\xff\xfe\n')
        self.assertTrue(agreement.accepted(d))


class Quarantine(unittest.TestCase):
    def put(self, path, data=b'harmless'):
        with open(path, 'wb') as f:
            f.write(data)
        return path

    def test_a_file_from_a_network_folder(self):
        p = self.put(os.path.join(_env.work_dir('share'), 'a.exe'))
        share = r'\\localhost\C$' + p[2:]
        if p[0].upper() != 'C' or not os.path.exists(share):
            self.skipTest('this account cannot reach its own drive over the network')
        ok, qid = P.quarantine(share, {'level': 'high'})
        self.assertTrue(ok and not os.path.exists(p), qid)
        self.assertEqual(P.quarantine_restore(qid), share)
        self.assertTrue(os.path.exists(p))

    def test_where_it_may_go(self):
        def target(p):
            return P._restore_target({'original_path': p, 'name': os.path.basename(p)})
        self.assertEqual(target(r'\\nas.local\my files\a.exe'), r'\\nas.local\my files\a.exe')
        for p in (r'\\.\PhysicalDrive0\x\a', r'\\?\GLOBALROOT\x\a', r'\\nas\share\..\a.exe', r'\\nas\share\a.exe:x', r'\\nas\a.exe',
                  r'a.exe', r'\\localhost\C$\Windows\System32\a.dll', r'\\OTHER\c$\windows\system32\a.dll'):
            self.assertRaises(ValueError, target, p)

    def test_a_drive_that_is_gone(self):
        ok, qid = P.quarantine(self.put(os.path.join(_env.work_dir('usb'), 'tool.exe')), {'level': 'high'})
        self.assertTrue(ok)
        meta = os.path.join(E.QDIR, qid, 'meta.json')
        with open(meta, encoding='utf-8') as f:
            m = json.load(f)
        free = next(x for x in 'BQRSTUVWXYZ' if not os.path.exists(x + ':\\'))
        m['original_path'] = free + r':\tools\tool.exe'
        with open(meta, 'w', encoding='utf-8') as f:
            json.dump(m, f)
        home = _env.work_dir('home')
        with mock.patch.object(E, 'HOME', home):
            dest = P.quarantine_restore(qid)
        self.assertEqual(dest, os.path.join(home, 'Documents', P.RECOVERED_DIR, 'tool.exe'))
        self.assertTrue(os.path.exists(dest))
        self.assertFalse(os.path.exists(os.path.join(E.QDIR, qid)))

    def test_a_path_of_250_characters(self):
        """With long paths off, as Windows is set up: the temporary name was too long."""
        nt = ctypes.WinDLL('ntdll')
        nt.RtlGetCurrentPeb.restype = ctypes.c_void_p
        flag = ctypes.c_ubyte.from_address(nt.RtlGetCurrentPeb() + 3)
        before = flag.value
        flag.value &= 0x7F
        try:
            d = _env.work_dir('long')
            while len(d) < 205:
                d = os.path.join(d, 'y' * 20)
            d = os.path.join(d, 'z' * (240 - len(d) - 1))
            os.makedirs('\\\\?\\' + d)
            p = self.put(os.path.join(d, 'short.exe'))
            ok, qid = P.quarantine(p, {'level': 'high'})
            self.assertTrue(ok, qid)
            self.assertEqual(P.quarantine_restore(qid), p)
            self.assertTrue(os.path.exists(p))
        finally:
            flag.value = before


class RewindInterrupted(unittest.TestCase):
    CODE = '''
import os, sys
import rewind as RW
v = RW.Vault(sys.argv[1], 1 << 30)
items = [{'path': e['path'], 'sha': e['versions'][0]['sha']} for e in v.index.values()]
real, n = v._replace, [0]
def replace(*a):
    real(*a)
    n[0] += 1
    if n[0] == 3:
        os._exit(9)
v._replace = replace
v.restore(items)
'''

    def test_ellis_ends_in_the_middle(self):
        """The text that was replaced was stored, but the list did not know it, so the next snapshot removed it."""
        root, docs = _env.work_dir('rw-cut'), _env.work_dir('rw-cut-docs')
        files = [os.path.join(docs, f'{i}.txt') for i in range(5)]

        def write(text):
            for i, p in enumerate(files):
                with open(p, 'w', encoding='utf-8') as f:
                    f.write(f'{text} {i}')
        write('version one')
        RW.Vault(root, 1 << 30).snapshot([docs])
        time.sleep(0.05)
        write('my newer text, saved after the last snapshot')
        rc = subprocess.run([sys.executable, '-c', self.CODE, root], env=dict(os.environ, PYTHONPATH=os.getcwd()),
                            stdin=subprocess.DEVNULL, creationflags=E.NOWIN).returncode
        self.assertEqual(rc, 9)
        v = RW.Vault(root, 1 << 30)
        v.snapshot([docs])
        for i in range(5):
            sha = hashlib.sha256(f'my newer text, saved after the last snapshot {i}'.encode()).hexdigest()
            self.assertEqual(v._get(sha)[:13], b'my newer text')

    def test_changed_again_while_others_are_put_back(self):
        root, docs = _env.work_dir('rw-again'), _env.work_dir('rw-again-docs')
        p = os.path.join(docs, 'a.txt')
        texts = []

        def write(text):
            with open(p, 'w', encoding='utf-8') as f:
                f.write(text)
            texts.append(text)
        write('one')
        v = RW.Vault(root, 1 << 30)
        v.snapshot([docs])
        write('two, longer')
        real = v._save

        def save():
            real()
            if len(texts) == 2:
                write('three, still longer')
        v._save = save
        r = v.restore([{'path': p, 'sha': hashlib.sha256(b'one').hexdigest()}])
        self.assertEqual(r, {'ok': [p], 'failed': []})
        v = RW.Vault(root, 1 << 30)
        for t in texts:
            self.assertEqual(v._get(hashlib.sha256(t.encode()).hexdigest()), t.encode())
            self.assertIn(hashlib.sha256(t.encode()).hexdigest(), v._live())

    def test_nothing_is_replaced_when_the_list_cannot_be_saved(self):
        root, docs = _env.work_dir('rw-full'), _env.work_dir('rw-full-docs')
        p = os.path.join(docs, 'a.txt')
        for text in ('one', 'two, longer'):
            with open(p, 'w', encoding='utf-8') as f:
                f.write(text)
            if text == 'one':
                v = RW.Vault(root, 1 << 30)
                v.snapshot([docs])
        v._save = mock.Mock(side_effect=OSError(28, 'No space left'))
        r = v.restore([{'path': p, 'sha': hashlib.sha256(b'one').hexdigest()}])
        self.assertEqual((r['ok'], len(r['failed'])), ([], 1))
        with open(p, encoding='utf-8') as f:
            self.assertEqual(f.read(), 'two, longer')


if __name__ == '__main__':
    unittest.main()
