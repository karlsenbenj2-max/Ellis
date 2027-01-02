# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Riza Karlsen
"""A seal, the seal key or a sealed file that another program has open for a moment (a backup, another antivirus, another
Ellis) is not a sign that something changed Ellis's own files: nothing is set aside, the key is not replaced, and what
could not be sealed is not reported as saved."""
import ctypes
import hashlib
import json
import os
import re
import threading
import time
import unittest
from ctypes import wintypes
from unittest import mock

from tests import _env
import aegis
import app as A
import engine as E
import gatekeeper as GK
import protect as P
import seal
import updater

A1, B2, C3 = 'a1' * 32, 'b2' * 32, 'c3' * 32


class Held:
    """Another program that has the file open. share=0 lets nobody else in, share=1 lets others read it only."""

    def __init__(self, path, share=0):
        k = self.k32 = ctypes.WinDLL('kernel32', use_last_error=True)
        k.CreateFileW.restype = wintypes.HANDLE
        k.CreateFileW.argtypes = [wintypes.LPCWSTR, wintypes.DWORD, wintypes.DWORD, ctypes.c_void_p, wintypes.DWORD,
                                  wintypes.DWORD, wintypes.HANDLE]
        k.CloseHandle.argtypes = [wintypes.HANDLE]
        self.h = k.CreateFileW(path, 0x80000000, share, None, 3, 0x80, None)
        assert self.h != wintypes.HANDLE(-1).value, path

    def close(self):
        self.k32.CloseHandle(self.h)

    def __enter__(self):
        return self

    def __exit__(self, *a):
        self.close()


def let_go_after(test, held, seconds):
    test.longest = 60
    t = threading.Timer(seconds, held.close)
    t.start()
    test.addCleanup(t.join)


def read(path):
    with open(path, 'rb') as f:
        return f.read()


@unittest.skipUnless(os.name == 'nt', 'the seal uses Windows DPAPI')
class Base(unittest.TestCase):
    def setUp(self):
        self.d = _env.work_dir('deepseals')
        path = lambda n: os.path.join(self.d, n)
        self.key = path(seal.KEY_NAME)
        self.log = []
        self.longest, again = 0.05, seal.again          # most tests hold the file for longer than Ellis waits
        for obj, name, value in ((E, 'APP_DIR', self.d), (E, 'ALLOW_FILE', path('allowed.json')),
                                 (E, 'CACHE_FILE', path('scan-cache.json')), (E, 'INTEL_FILE', path('threat-lists.json')),
                                 (P, 'SETTINGS_FILE', path('settings.json')), (P, 'SCRUB_MARK', path('.keys-cleaned')),
                                 (P, 'log_event', lambda *a: self.log.append(a)), (P, 'history_add', lambda *a: None),
                                 (GK, 'STATE_FILE', path('gatekeeper.json')), (GK, '_told', set()),
                                 (seal, 'ENABLED', True),
                                 (seal, 'again', lambda fn, wait: again(fn, min(wait, self.longest)))):
            p = mock.patch.object(obj, name, value)
            p.start()
            self.addCleanup(p.stop)
        for box, new in ((E._allow, {'items': None, 'again': 0.0}), (E._fc, {'data': None}),
                         (P._unread, {'settings': False})):
            p = mock.patch.dict(box, new)
            p.start()
            self.addCleanup(p.stop)
        seal._key.clear()
        seal.take_events()
        self.addCleanup(seal._key.clear)
        self.addCleanup(seal.take_events)

    def restart(self):
        """What a new start of Ellis knows: nothing."""
        seal._key.clear()
        seal._late.clear()
        E._allow.update(items=None, again=0.0)
        E.cache_rest(after=0)
        GK._told.clear()

    def untouched(self):
        self.assertEqual([n for n in os.listdir(self.d) if '.changed-' in n], [])
        self.assertEqual([n for n in os.listdir(self.d) if n.endswith('.seal.tmp')], [])
        self.assertEqual(seal.take_events(), [])


class LockedKey(Base):
    def fill(self):
        P.save_settings(dict(P.DEFAULTS, show_clean=True))
        E.allow_add('file', r'C:\x\tool.exe', A1)
        P.restored_add(B2)
        GK.allow_add(C3, {'name': 'x.exe'})
        self.restart()
        seal.take_events()

    def test_a_key_open_elsewhere_costs_no_list(self):
        self.fill()
        before = read(self.key)
        with Held(self.key):
            self.assertTrue(P.load_settings()['show_clean'], 'the settings are used')
            self.assertEqual(E.allow_items(), [], 'nothing is allowed while the list cannot be checked')
            self.assertFalse(P.was_restored(B2))
            self.assertFalse(GK.allow_has(C3))
            self.assertRaises(OSError, GK.allow_add, A1)
        self.assertEqual([w for _, w in seal.take_events()], ['settings unchecked'])
        self.untouched()
        self.assertEqual(read(self.key), before)
        E._allow['again'] = 0.0
        self.assertEqual(len(E.allow_items()), 1)
        self.assertTrue(P.was_restored(B2))
        self.assertTrue(GK.allow_has(C3))
        self.assertTrue(P.load_settings()['show_clean'])
        self.untouched()

    def test_a_key_that_is_free_again_in_time(self):
        self.fill()
        let_go_after(self, Held(self.key), 0.3)
        self.assertTrue(P.load_settings()['show_clean'])
        self.assertEqual(len(E.allow_items()), 1)
        self.untouched()

    def test_adding_to_a_list_that_cannot_be_checked_does_not_replace_it(self):
        self.fill()
        before = read(E.ALLOW_FILE), read(P._restored_path())
        with Held(self.key):
            self.assertRaises(OSError, E.allow_add, 'file', r'C:\x\two.exe', B2)
            P.restored_add(A1)
        self.assertEqual((read(E.ALLOW_FILE), read(P._restored_path())), before)
        self.assertTrue(any(level == 'error' and 'restored' in text for level, text in self.log), self.log)
        self.untouched()

    def test_the_message_for_unchecked_settings_goes_to_the_log_only(self):
        core = mock.Mock()
        seal.note(P.SETTINGS_FILE, 'settings unchecked')
        A.tell_outside_changes(core)
        core.notice.assert_not_called()
        self.assertIn('could not check', self.log[-1][1])

    def test_a_real_change_is_still_noticed_after_the_wait(self):
        self.fill()
        with open(E.ALLOW_FILE, 'w', encoding='utf-8') as f:
            json.dump([{'id': 'x', 'kind': 'folder', 'path': 'C:\\'}], f)
        with Held(self.key):
            self.assertEqual(E.allow_items(), [])
        E._allow['again'] = 0.0
        self.assertEqual(E.allow_items(), [])
        (path, kept), = seal.take_events()
        self.assertTrue(path == E.ALLOW_FILE and os.path.isfile(kept))

    def test_a_damaged_key_is_still_a_change_and_is_replaced(self):
        self.fill()
        for junk in (b'dpapi:AAAA', b'', b'\xff\xfe\0'):
            with open(self.key, 'wb') as f:
                f.write(junk)
            seal._key.clear()
            self.assertEqual(seal.check(E.ALLOW_FILE), seal.CHANGED, junk)
        P.save_settings(dict(P.DEFAULTS))
        self.assertEqual(seal.check(P.SETTINGS_FILE), seal.OK)

    def test_a_damaged_key_that_cannot_be_replaced_is_not_passed_over(self):
        self.fill()
        with open(self.key, 'wb') as f:
            f.write(b'junk')
        with Held(self.key, share=1):
            self.assertRaises(OSError, seal.about_to_write, E.ALLOW_FILE, b'[]')
        seal.about_to_write(E.ALLOW_FILE, read(E.ALLOW_FILE))
        self.assertEqual(seal.check(E.ALLOW_FILE), seal.OK)

    def test_sealing_begins_while_one_file_is_open_elsewhere(self):
        with open(E.ALLOW_FILE, 'w', encoding='utf-8') as f:
            json.dump([{'id': 'x', 'kind': 'file', 'path': r'C:\x\tool.exe', 'sha256': A1}], f)
        let_go_after(self, Held(E.ALLOW_FILE), 0.3)
        P.save_settings(dict(P.DEFAULTS))               # makes the key and seals every file from before
        self.assertEqual(len(E.allow_items()), 1)
        self.untouched()


class LockedSeal(Base):
    def test_an_entry_whose_seal_cannot_be_saved_is_not_reported_as_saved(self):
        E.allow_add('file', r'C:\x\one.exe', A1)
        with Held(E.ALLOW_FILE + '.seal', share=1):
            with self.assertRaises(OSError) as e:
                E.allow_add('file', r'C:\x\two.exe', B2)
        self.assertIn('another program', str(e.exception))
        self.assertEqual(len(E.allow_items()), 1)
        self.restart()
        self.assertEqual([x['sha256'] for x in E.allow_items()], [A1])
        self.untouched()

    def test_a_seal_that_is_free_again_in_time(self):
        E.allow_add('file', r'C:\x\one.exe', A1)
        let_go_after(self, Held(E.ALLOW_FILE + '.seal', share=1), 0.3)
        E.allow_add('file', r'C:\x\two.exe', B2)
        self.restart()
        self.assertEqual(len(E.allow_items()), 2)
        self.untouched()

    def test_the_restored_list_survives_a_seal_open_elsewhere(self):
        P.restored_add(A1)
        with Held(P._restored_path() + '.seal'):
            self.assertFalse(P.was_restored(A1), 'not known now')
        self.assertTrue(P.was_restored(A1))
        with Held(P._restored_path() + '.seal', share=1):
            P.restored_add(B2)
        self.assertTrue(any(level == 'error' for level, _ in self.log), 'the failure is in the log')
        self.restart()
        self.assertTrue(P.was_restored(A1))
        self.untouched()

    def test_restored_files_read_and_added_at_the_same_time(self):
        self.longest = 60
        P.restored_add(A1)
        stop, lost = threading.Event(), []

        def look():
            while not stop.is_set():
                if not P.was_restored(A1):
                    lost.append(1)
        ts = [threading.Thread(target=look) for _ in range(3)]
        for t in ts:
            t.start()
        names = [hashlib.sha256(str(i).encode()).hexdigest() for i in range(25)]
        for n in names:
            P.restored_add(n)
        stop.set()
        for t in ts:
            t.join()
        self.assertEqual((lost, self.log), ([], []))
        self.assertTrue(all(P.was_restored(n) for n in names))
        self.untouched()

    def test_settings_are_saved_and_sealed_when_the_seal_is_free(self):
        P.save_settings(dict(P.DEFAULTS))
        with Held(P.SETTINGS_FILE + '.seal', share=1):
            P.save_settings(dict(P.DEFAULTS, show_clean=True))
            A.tell_outside_changes(mock.Mock())         # the regular look: the seal is still open elsewhere
        A.tell_outside_changes(mock.Mock())
        self.restart()
        self.assertTrue(P.load_settings()['show_clean'])
        self.untouched()

    def test_a_late_seal_does_not_approve_a_change_made_meanwhile(self):
        P.save_settings(dict(P.DEFAULTS))
        with Held(P.SETTINGS_FILE + '.seal', share=1):
            P.save_settings(dict(P.DEFAULTS, show_clean=True))
        with open(P.SETTINGS_FILE, 'w', encoding='utf-8') as f:
            json.dump(dict(P.DEFAULTS, auto_quarantine=False), f)
        A.tell_outside_changes(mock.Mock())
        self.assertEqual(seal.check(P.SETTINGS_FILE), seal.CHANGED)

    def test_threat_lists_whose_seal_is_open_elsewhere(self):
        self.addCleanup(E.intel_reload)
        d = {'meta': {}, 'sha256': {A1: '2099-01-01'}}
        data = json.dumps(d).encode()
        seal.about_to_write(E.INTEL_FILE, data)
        with open(E.INTEL_FILE, 'wb') as f:
            f.write(data)
        E.intel_reload()
        with Held(E.INTEL_FILE + '.seal'):
            E.intel_reload()
            self.assertIn(A1, E.INTEL_HASHES, 'the lists already loaded stay in use')
        with Held(E.INTEL_FILE + '.seal', share=1), mock.patch.object(E, '_fetch', side_effect=OSError('offline')), \
                mock.patch.object(E, '_threatfox', side_effect=OSError('offline')):
            r = E.intel_update('a' * 32, force=True)
        self.assertFalse(r['ok'])
        self.assertIn('could not be saved', r['error'])
        E.intel_reload()
        self.assertIn(A1, E.INTEL_HASHES)
        self.untouched()

    def test_a_scan_memory_whose_key_is_open_elsewhere(self):
        st, me = os.stat(__file__), [1, 2, 3, 4, 5]
        E.cache_put('C:\\a.bin', st, 'x', 'y', key=me)
        E.cache_save()
        E.cache_rest(after=0)
        self.restart()
        with Held(os.path.join(self.d, seal.KEY_NAME)):
            self.assertIsNone(E._fcache().get('C:\\a.bin'), 'not used while it cannot be checked')
        self.assertIn('"y"', E._fcache().get('C:\\a.bin'))
        E.cache_rest(after=0)
        self.untouched()

    def test_a_model_whose_seal_is_open_elsewhere_is_not_called_changed(self):
        d = os.path.join(self.d, 'models')
        os.makedirs(d)
        p = os.path.join(d, 'aegis_model.json')
        seal.about_to_write(p, b'{}')
        for name, data in ((p, b'{}'), (p + '.sha256', hashlib.sha256(b'{}').hexdigest().encode())):
            with open(name, 'wb') as f:
                f.write(data)
        with Held(p + '.seal'):
            self.assertFalse(aegis.use_downloaded(d))
        self.untouched()

    def test_a_model_that_could_not_be_saved_is_not_called_a_failed_download(self):
        blob = b'{}'
        sha = hashlib.sha256(blob).hexdigest()
        with mock.patch.object(updater, '_get', side_effect=[f'{sha}  {updater.MODEL_NAME}'.encode(), blob]), \
                mock.patch.object(aegis, 'install_model', side_effect=OSError('another program has it open')):
            r = updater.update_model({'model': {'sums': 's', 'url': 'u'}}, self.d, 'x')
        self.assertEqual(r, {'ok': False, 'error': 'The new model could not be saved: another program has it open'})


class FakeWin:
    def __init__(self):
        self.resumed = []

    def open(self, pid, path):
        return pid

    def resume(self, h):
        self.resumed.append(h)
        return True

    def close(self, h):
        pass


class Gatekeeper(Base):
    def test_an_allowed_program_survives_a_seal_open_elsewhere(self):
        GK.allow_add(A1, {'name': 'x.exe'})
        with Held(GK.STATE_FILE + '.seal'):
            self.assertFalse(GK.allow_has(A1), 'asked again rather than let through unchecked')
            self.assertRaises(OSError, GK.allow_add, B2)
            GK.settle()
        self.assertEqual([v['sha256'] for v in GK.allowed_list()], [A1])
        self.untouched()

    def test_showing_the_blocked_list_does_not_save_the_allowed_programs_away(self):
        d = {'locks': {'gone': {'path': r'C:\x\gone.exe', 'at': 1}}, 'held': [], 'allowed': {A1: {'sha256': A1, 'at': 1}}}
        GK._save(d)
        held = Held(GK.STATE_FILE + '.seal')
        # The seal is free again between reading the list and saving it.
        with mock.patch.object(GK.GL, 'locate', side_effect=lambda v: held.close() or ''):
            self.assertEqual(GK.locked_files(), [])
        self.assertEqual(GK._load()['locks'], {})
        self.assertTrue(GK.allow_has(A1))
        self.untouched()

    def test_programs_left_paused_are_let_go_also_while_the_seal_is_open_elsewhere(self):
        GK._save({'locks': {}, 'held': [{'pid': 7, 'path': 'x'}], 'allowed': {A1: {'sha256': A1, 'at': 1}}})
        win = FakeWin()
        with Held(GK.STATE_FILE + '.seal'):
            self.assertEqual(GK.release_leftovers(win), 1)
        self.assertEqual(win.resumed, [7])
        self.assertTrue(GK.allow_has(A1))

    def test_no_error_when_nothing_was_left_paused_and_the_seal_is_open_elsewhere(self):
        GK.allow_add(A1)
        with Held(GK.STATE_FILE + '.seal'):
            self.assertEqual(GK.release_leftovers(FakeWin()), 0)
        with Held(GK.STATE_FILE):
            self.assertRaises(OSError, GK.release_leftovers, FakeWin())     # the list itself: not known, so not "none"
        self.assertTrue(GK.allow_has(A1))

    def test_what_is_paused_is_written_down_as_soon_as_it_can_be(self):
        GK.allow_add(A1)
        win = FakeWin()
        win.pids = lambda: set()
        win.gone = lambda h: False
        g = GK.Gate(lambda: 'block', None, None, None, win=win)
        g.held[7] = {'h': 7, 'pid': 7, 'path': 'x'}
        with Held(GK.STATE_FILE + '.seal', share=1):
            g._remember()
        self.assertEqual(GK._load()['held'], [])
        g.look()
        with mock.patch.object(GK.time, 'monotonic', return_value=time.monotonic() + 10):
            g.look()
        self.assertEqual(GK._load()['held'], [{'pid': 7, 'path': 'x'}])
        self.assertTrue(GK.allow_has(A1))


class DeletedSeal(Base):
    """Lists that were sealed only since a later version. A list without a seal is taken over once, not for ever."""

    def begin(self, taken_over=True):
        GK.allow_add(A1, {'name': 'x.exe'})
        with open(E.INTEL_FILE, 'w', encoding='utf-8') as f:
            json.dump({'meta': {}, 'sha256': {A1: 'x'}}, f)
        seal.seal_now(E.INTEL_FILE)
        if taken_over:
            seal.take_over_late(self.d)
        else:                                                   # as an earlier version leaves it: the key, but no such note
            os.remove(os.path.join(self.d, seal.LATE_NAME))
            self.restart()

    def plant(self):
        with open(GK.STATE_FILE, encoding='utf-8') as f:
            d = json.load(f)
        d['allowed'][B2] = {'sha256': B2, 'at': 1}
        with open(GK.STATE_FILE, 'w', encoding='utf-8') as f:
            json.dump(d, f)
        os.remove(GK.STATE_FILE + '.seal')

    def test_an_allowed_program_cannot_be_added_by_deleting_the_seal(self):
        self.begin()
        self.assertTrue(GK.allow_has(A1))
        self.plant()
        self.assertFalse(GK.allow_has(B2))
        self.assertEqual([p for p, _ in seal.take_events()], [GK.STATE_FILE])
        GK.settle()                                             # the next start: saved without the allowed programs
        self.assertEqual(GK.allowed_list(), [])
        GK.allow_add(C3)                                        # and it goes on working
        self.assertTrue(GK.allow_has(C3))

    def test_threat_lists_without_their_seal_are_not_used(self):
        self.begin()
        self.assertEqual(list(E._intel_read()['sha256']), [A1])
        os.remove(E.INTEL_FILE + '.seal')
        self.assertEqual(E._intel_read()['sha256'], {})
        self.assertTrue(any(n.startswith('threat-lists.json.changed-') for n in os.listdir(self.d)), 'kept, not deleted')

    def test_lists_from_an_earlier_version_are_taken_as_they_are_once(self):
        self.begin(taken_over=False)
        for p in (GK.STATE_FILE, E.INTEL_FILE):
            os.remove(p + '.seal')
        self.assertTrue(GK.allow_has(A1))
        self.assertEqual(list(E._intel_read()['sha256']), [A1])
        seal.take_over_late(self.d)
        for p in (GK.STATE_FILE, E.INTEL_FILE):
            self.assertEqual(seal.late_state(p), seal.OK, p)
        self.assertEqual(seal.take_events(), [])
        self.plant()
        self.assertFalse(GK.allow_has(B2))

    def test_the_note_is_no_use_with_other_contents_or_another_key(self):
        self.begin(taken_over=False)
        note = os.path.join(self.d, seal.LATE_NAME)
        with open(note, 'w', encoding='ascii') as f:
            f.write('0' * 64)
        os.remove(GK.STATE_FILE + '.seal')
        self.assertEqual(seal.late_state(GK.STATE_FILE), seal.UNSEALED)
        seal.take_over_late(self.d)                             # written again, and the list is sealed as it stands
        self.assertNotEqual(read(note).strip(), b'0' * 64)
        self.assertTrue(GK.allow_has(A1))

    def test_a_first_start_is_no_change(self):
        with open(GK.STATE_FILE, 'w', encoding='utf-8') as f:
            json.dump({'locks': {}, 'held': [], 'allowed': {A1: {'sha256': A1, 'at': 1}}}, f)
        seal.about_to_write(P.SETTINGS_FILE, '{}')              # the key is made: every list is taken over with it
        self.assertEqual(seal.late_state(GK.STATE_FILE), seal.OK)
        self.assertTrue(GK.allow_has(A1))
        os.remove(GK.STATE_FILE + '.seal')
        self.assertFalse(GK.allow_has(A1))

    def test_a_seal_note_open_elsewhere_is_not_known(self):
        self.begin()
        self.restart()                                          # a process that knows already need not read it
        os.remove(GK.STATE_FILE + '.seal')
        with Held(os.path.join(self.d, seal.LATE_NAME)):
            self.assertEqual(seal.late_state(GK.STATE_FILE, 0.05), seal.BUSY)

    def test_every_start_takes_them_over(self):
        with open(os.path.join(_env.ROOT, 'app.py'), encoding='utf-8') as f:
            s = f.read()
        body = s[s.index('def start_checks('):]
        body = body[:body.index('\ndef ')]
        self.assertLess(body.index('GK.settle()'), body.index('take_over_late('))       # first it is seen, then sealed


class Readme(unittest.TestCase):
    def test_it_says_which_changed_files_are_still_used(self):
        with open(os.path.join(_env.ROOT, 'README.md'), encoding='utf-8') as f:
            line, = re.findall(r'.*\*\*Guards its own choices\*\*.*', f.read())
        self.assertNotIn('stops trusting the changed list', line)
        self.assertIn('Changed settings are still used', line)


if __name__ == '__main__':
    unittest.main()
