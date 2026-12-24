# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Riza Karlsen
"""A setting that could not be saved is not in force, and Ellis goes on noticing changes to its own files when the seal
key or the note about the later lists is deleted while it runs."""
import hashlib
import json
import os
import threading
import unittest
from unittest import mock

from tests import _env
import app as A
import engine as E
import gatekeeper as GK
import protect as P
import seal
import syscheck as S

A1, B2 = 'a1' * 32, 'b2' * 32
FULL = OSError(28, 'No space left on device')


class NotSaved(unittest.TestCase):
    def setUp(self):
        self.crashes, self.logged = [], []
        for obj, name, new in ((A, 'log_crash', self.crashes.append), (P, 'log_event', lambda *a: self.logged.append(a)),
                               (P, 'history_add', lambda *a, **k: None), (P, 'save_settings', mock.Mock(side_effect=FULL)),
                               (P, 'set_explorer_menu', mock.Mock()), (P, 'set_start_with_windows', mock.Mock())):
            p = mock.patch.object(obj, name, new)
            p.start()
            self.addCleanup(p.stop)
        c = self.c = object.__new__(A.Core)
        c.lock = threading.RLock()
        c.settings = dict(P.DEFAULTS, first_run=False, gatekeeper='block', rt_files=True, tripwire=False, rewind=True,
                          trusted_launchers='Example Ltd', explorer_menu=True, start_with_windows=False)
        c.notice, c.emit, c.update_tray, c._tripwire_changed = mock.Mock(), mock.Mock(), mock.Mock(), mock.Mock()
        c.publish_protection = mock.Mock()
        c.monitor, c.window, c.smoke, c.quitting = None, None, False, False

    def test_a_setting_that_was_not_saved_is_not_in_force(self):
        before = dict(self.c.settings)
        for key, value in (('gatekeeper', 'off'), ('rt_files', False), ('trusted_launchers', ''), ('tripwire', True)):
            r = self.c.set_setting(key, value)
            self.assertFalse(r['ok'], key)
            self.assertIn('Nothing was changed', r['error'])
            self.assertIn('No space left', r['error'])
            self.assertEqual(self.c.settings, before, key)
        self.c._tripwire_changed.assert_not_called()

    def test_what_was_already_changed_in_windows_is_put_back(self):
        self.assertFalse(self.c.set_setting('explorer_menu', False)['ok'])
        self.assertEqual([x.args[0] for x in P.set_explorer_menu.call_args_list], [False, True])
        self.assertFalse(self.c.set_setting('start_with_windows', True)['ok'])
        self.assertEqual([x.args[0] for x in P.set_start_with_windows.call_args_list], [True, False])

    def test_it_works_again_once_it_can_be_saved(self):
        self.c.set_setting('trusted_launchers', '')
        P.save_settings.side_effect = None
        with mock.patch.object(S, 'set_trusted_launchers') as used:
            self.assertTrue(self.c.set_setting('trusted_launchers', '')['ok'])
        used.assert_called_once_with('')
        self.assertEqual(self.c.settings['trusted_launchers'], '')

    def test_imported_settings_that_were_not_saved_are_listed(self):
        self.c.import_pending = {'path': 'x', 'changes': [('rt_files', True, False), ('gatekeeper', 'block', 'watch')]}
        P.save_settings.side_effect = [FULL, None]
        self.assertEqual(self.c.settings_import_apply(), {'ok': True, 'applied': ['gatekeeper'], 'failed': ['rt_files']})

    def test_saved_versions_can_be_deleted_on_a_full_disk(self):
        with mock.patch.object(P, 'rewind_clear', return_value={'ok': True}) as clear:
            self.assertEqual(self.c.rewind_clear(), {'ok': True})
            clear.assert_called_once_with()
            self.assertIs(self.c.settings['rewind'], False)
            self.assertIn('could not save', self.c.notice.call_args.args[1])
            self.c.notice.reset_mock()
            P.save_settings.side_effect = [FULL, None]          # there is room after deleting them
            self.assertEqual(self.c.rewind_clear(), {'ok': True})
        self.c.notice.assert_not_called()

    def test_closing_the_window_keeps_the_watch(self):
        self.c.realtime_on = lambda: True
        self.c.tray, self.c.window = mock.Mock(), mock.Mock()
        self.assertIs(self.c.on_closing(), False)


@unittest.skipUnless(os.name == 'nt', 'the seal uses Windows DPAPI')
class Base(unittest.TestCase):
    def setUp(self):
        self.d = _env.work_dir('lastseals')
        path = lambda n: os.path.join(self.d, n)
        self.key, self.late = path(seal.KEY_NAME), path(seal.LATE_NAME)
        for obj, name, value in ((E, 'APP_DIR', self.d), (E, 'ALLOW_FILE', path('allowed.json')),
                                 (E, 'CACHE_FILE', path('scan-cache.json')), (E, 'INTEL_FILE', path('threat-lists.json')),
                                 (P, 'SETTINGS_FILE', path('settings.json')), (P, 'SCRUB_MARK', path('.keys-cleaned')),
                                 (P, 'LOG_FILE', path('events.log')), (P, 'HISTORY_FILE', path('history.jsonl')),
                                 (P, 'log_event', lambda *a: None), (P, 'history_add', lambda *a, **k: None),
                                 (GK, 'STATE_FILE', path('gatekeeper.json')), (GK, '_told', set()),
                                 (seal, 'ENABLED', True)):
            p = mock.patch.object(obj, name, value)
            p.start()
            self.addCleanup(p.stop)
        for box, new in ((E._allow, {'items': None, 'again': 0.0}), (P._unread, {'settings': False})):
            p = mock.patch.dict(box, new)
            p.start()
            self.addCleanup(p.stop)
        self.restart()
        self.addCleanup(self.restart)

    def restart(self):
        seal._key.clear()
        seal._late.clear()
        seal.take_events()
        GK._told.clear()
        E._allow.update(items=None, again=0.0)

    def forge(self, path, change):
        with open(path, encoding='utf-8') as f:
            d = json.load(f)
        change(d)
        with open(path, 'w', encoding='utf-8') as f:
            json.dump(d, f)


class DeletedWhileRunning(Base):
    def begin(self):
        P.save_settings(dict(P.DEFAULTS))
        E.allow_add('file', r'C:\x\tool.exe', A1)
        P.restored_add(A1)
        GK.allow_add(A1, {'name': 'x.exe'})
        self.restart()
        seal.take_over_late(self.d)

    def forge_allowed(self):
        self.forge(GK.STATE_FILE, lambda d: d['allowed'].update({B2: {'sha256': B2, 'at': 1}}))
        os.remove(GK.STATE_FILE + '.seal')

    def test_deleting_the_note_as_well_does_not_help_a_forged_list(self):
        self.begin()
        for junk in (None, '0' * 64):
            GK._told.clear()
            self.forge_allowed()
            if junk is None:
                os.remove(self.late)
            else:
                with open(self.late, 'w', encoding='ascii') as f:
                    f.write(junk)
            self.assertFalse(GK.allow_has(B2))
            self.assertEqual([w for _, w in seal.take_events()], ['gatekeeper'])
            seal.keep()                                     # the regular look writes the note again
            self.restart()
            GK.settle()
            seal.take_over_late(self.d)
            self.assertFalse(GK.allow_has(B2))
            self.assertEqual([w for _, w in seal.take_events()], ['gatekeeper'])

    def test_the_regular_look_puts_back_the_key_and_the_note(self):
        self.begin()
        os.remove(self.key)
        os.remove(self.late)
        core = mock.Mock()
        A.tell_outside_changes(core)
        core.notice.assert_not_called()
        self.assertTrue(os.path.isfile(self.key) and os.path.isfile(self.late))
        self.restart()
        P.load_settings()
        GK.settle()
        seal.take_over_late(self.d)
        self.assertEqual(len(E.allow_items()), 1)
        self.assertTrue(P.was_restored(A1) and GK.allow_has(A1))
        self.assertEqual(seal.take_events(), [])
        self.assertEqual([n for n in os.listdir(self.d) if '.changed-' in n or n.endswith('.tmp')], [])

    def test_a_forged_list_is_not_believed_without_the_key_file(self):
        self.begin()
        os.remove(self.key)
        self.forge(P._restored_path(), lambda d: d.update({B2: 'x'}))
        self.assertFalse(P.was_restored(B2))
        self.assertEqual([p for p, _ in seal.take_events()], [P._restored_path()])
        self.assertTrue(os.path.isfile(self.key), 'and the key is there again')

    def test_deleting_the_key_and_every_seal_is_noticed_while_ellis_runs(self):
        self.begin()
        for n in os.listdir(self.d):
            if n.startswith('.seal') or n.endswith('.seal'):
                os.remove(os.path.join(self.d, n))
        for p in (P.SETTINGS_FILE, E.ALLOW_FILE, GK.STATE_FILE):
            self.assertEqual(seal.late_state(p), seal.CHANGED, p)

    def test_a_key_another_ellis_made_meanwhile_is_left_alone(self):
        self.begin()
        with open(self.key, 'w', encoding='ascii') as f:
            f.write('other')
        with mock.patch.object(seal.os.path, 'exists', return_value=False):     # made just after the look
            seal._keep_key(self.d)
        with open(self.key, encoding='ascii') as f:
            self.assertEqual(f.read(), 'other')
        self.assertEqual([n for n in os.listdir(self.d) if n.endswith('.tmp')], [])

    def test_a_folder_that_is_gone_is_not_made_again(self):
        self.begin()
        _env.remove_tree(self.d)
        seal.keep()
        self.assertFalse(os.path.exists(self.d))


class CleanedLists(Base):
    """The first start after a version before 1.1.0: no seal key yet, and the abuse.ch key in an old error line."""
    KEY = hashlib.sha256(b'made up for this test').hexdigest()

    def old_version(self):
        with open(E.INTEL_FILE, 'w', encoding='utf-8') as f:
            json.dump({'meta': {'error': 'https://x.example/' + self.KEY + '/y'}, 'sha256': {A1: '2099-01-01'}}, f)
        with open(P.SETTINGS_FILE, 'w', encoding='utf-8') as f:
            json.dump(dict(P.DEFAULTS, mb_key=self.KEY), f)
        self.addCleanup(E.intel_reload)

    def test_taking_the_key_out_of_the_lists_is_no_change_by_others(self):
        self.old_version()
        P.load_settings()
        with open(E.INTEL_FILE, encoding='utf-8') as f:
            self.assertNotIn(self.KEY, f.read())
        self.assertEqual(seal.take_events(), [])
        self.assertIn(A1, E.INTEL_HASHES)
        self.assertEqual(seal.late_state(E.INTEL_FILE), seal.OK)

    def test_a_list_others_changed_is_not_approved_on_the_way(self):
        self.old_version()
        seal.seal_now(P.SETTINGS_FILE)                          # seals the lists too
        self.forge(E.INTEL_FILE, lambda d: d['sha256'].update({B2: '2099-01-01'}))
        P.load_settings()
        self.assertNotIn(B2, E.INTEL_HASHES)
        self.assertEqual([p for p, _ in seal.take_events()], [E.INTEL_FILE])


if __name__ == '__main__':
    unittest.main()
