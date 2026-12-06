# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Riza Karlsen
"""Damaged quarantine items stay visible and recoverable; a restored file is not taken away again by itself;
settings files are checked before anything changes; the tray colour follows the protection status."""
import json
import os
import threading
import unittest
from unittest import mock

from tests import _env
import engine as E
import protect as P
import app as A
from tests.test_quarantine import Base, get, put, sha, items


class Damaged(Base):
    def quarantined(self, data=b'harmless fixture'):
        p = put(os.path.join(self.d, 'tool.exe'), data)
        ok, qid = P.quarantine(p, {'sha256': sha(data), 'level': 'high'})
        self.assertTrue(ok, qid)
        return qid

    def test_item_with_lost_details_is_listed_and_recoverable(self):
        qid = self.quarantined()
        put(os.path.join(E.QDIR, qid, 'meta.json'), b'{ not json')
        it = items()[qid]
        self.assertTrue(it['damaged'])
        self.assertEqual(it['size'], len(b'harmless fixture'))
        home = _env.work_dir('home')
        with mock.patch.object(E, 'HOME', home):
            dest = P.quarantine_restore(qid)
        self.assertEqual(os.path.dirname(dest), os.path.join(home, 'Documents', P.RECOVERED_DIR))
        self.assertTrue(dest.endswith('.quarantined'))              # cannot run by double-click
        self.assertEqual(get(dest), b'harmless fixture')
        self.assertNotIn(qid, items())

    def test_missing_details_file(self):
        qid = self.quarantined()
        os.remove(os.path.join(E.QDIR, qid, 'meta.json'))
        self.assertTrue(items()[qid]['damaged'])
        self.assertTrue(A.Core._qid_ok(qid))
        P.quarantine_delete(qid)
        self.assertNotIn(qid, items())

    def test_details_of_another_item_are_not_trusted(self):
        a, b = self.quarantined(b'aaa'), None
        os.remove(os.path.join(self.d, 'tool.exe')) if os.path.exists(os.path.join(self.d, 'tool.exe')) else None
        b = self.quarantined(b'bbb')
        put(os.path.join(E.QDIR, b, 'meta.json'), get(os.path.join(E.QDIR, a, 'meta.json')))
        self.assertTrue(items()[b]['damaged'])

    def test_stray_folders_are_ignored(self):
        os.makedirs(os.path.join(E.QDIR, 'not-an-item'))
        os.makedirs(os.path.join(E.QDIR, '20260101-000000-abcdef'))      # empty: nothing to show
        self.assertEqual(items(), {})


class Restored(Base):
    def setUp(self):
        super().setUp()
        self._app = E.APP_DIR
        E.APP_DIR = _env.work_dir('appdir')

    def tearDown(self):
        E.APP_DIR = self._app
        super().tearDown()

    def test_restored_file_is_not_auto_quarantined_again(self):
        data = b'listed sample stand-in'
        p = put(os.path.join(self.d, 'x.exe'), data)
        r = {'path': p, 'sha256': sha(data), 'level': 'critical', 'known_malware': True}
        st = {'auto_quarantine': True}
        with mock.patch.object(E, 'user_writable', return_value=True), mock.patch.object(P, 'quarantine_refused', return_value=False):
            self.assertTrue(P.should_auto_quarantine(r, st))
            ok, qid = P.quarantine(p, r)
            self.assertTrue(ok)
            dest = P.quarantine_restore(qid)
            self.assertFalse(P.should_auto_quarantine(dict(r, path=dest), st))      # the user decided: warn, don't move
            other = dict(r, sha256=sha(b'different file'))
            self.assertTrue(P.should_auto_quarantine(other, st))
            ok, qid = P.quarantine(dest, r)                                         # put back on purpose
            self.assertTrue(ok)
            self.assertTrue(P.should_auto_quarantine(r, st))

    def test_list_is_bounded_and_survives_a_bad_file(self):
        put(P._restored_path(), b'[1, 2')
        self.assertFalse(P.was_restored('a' * 64))
        P.restored_add('a' * 64)
        self.assertTrue(P.was_restored('A' * 64))
        with mock.patch.object(P, 'RESTORED_MAX', 3):
            for c in 'bcdef':
                P.restored_add(c * 64)
        self.assertEqual(len(P._restored_load()), 3)


def core():
    c = object.__new__(A.Core)
    c.lock = threading.RLock()
    c.settings = dict(P.DEFAULTS)
    c.window = None
    return c


class SettingsFile(unittest.TestCase):
    def write(self, doc):
        p = os.path.join(_env.work_dir('settings'), 's.json')
        put(p, doc if isinstance(doc, bytes) else json.dumps(doc).encode())
        return p

    def test_export_leaves_out_keys(self):
        c = core()
        c.settings.update(vt_key='SECRET-VT', mb_key='SECRET-MB')
        out = json.dumps(c.settings_for_export())
        self.assertNotIn('SECRET', out)
        self.assertNotIn('vt_key', out)
        self.assertNotIn('first_run', out)

    def test_reading_reports_changes_and_changes_nothing(self):
        c = core()
        before = dict(c.settings)
        r = c.settings_read_file(self.write({'ellis_settings': 1, 'settings': {
            'rt_network': False, 'notify': True, 'watch_folders': 'downloads,documents',
            'vt_key': 'stolen', 'first_run': False, 'no_such': 1, 'rt_files': 'yes', 'ui_theme': 'neon',
            'daily_tasks': 'format_c', 'time_zone': 'x' * 600}}))
        self.assertTrue(r['ok'])
        self.assertEqual(sorted(k for k, a, b in r['changes']), ['rt_network', 'watch_folders'])
        self.assertEqual(sorted(r['skipped']), sorted(['vt_key', 'first_run', 'no_such', 'rt_files', 'ui_theme',
                                                       'daily_tasks', 'time_zone']))
        self.assertEqual(c.settings, before)

    def test_not_a_settings_file(self):
        c = core()
        for doc in (b'not json', {'settings': {}}, {'ellis_settings': 2, 'settings': {}}, [1], {'ellis_settings': 1, 'settings': []},
                    b' ' * (A.Core.SETTINGS_FILE_MAX + 1)):
            self.assertFalse(c.settings_read_file(self.write(doc))['ok'])
        self.assertFalse(c.settings_read_file(os.path.join(_env.TMP, 'missing.json'))['ok'])

    def test_apply_uses_only_the_picked_file_and_the_normal_checks(self):
        c = core()
        self.assertFalse(c.settings_import_apply()['ok'])            # nothing picked
        calls = []
        c.set_setting = lambda k, v: (calls.append((k, v)), {'ok': k != 'bad'})[1]
        c.import_pending = {'path': 'x', 'changes': [['notify', True, False], ['bad', 1, 2]]}
        with mock.patch.object(A.P, 'log_event'):
            r = c.settings_import_apply()
        self.assertEqual((r['applied'], r['failed']), (['notify'], ['bad']))
        self.assertEqual(calls, [('notify', False), ('bad', 2)])
        self.assertFalse(c.settings_import_apply()['ok'])            # used once


class Tray(unittest.TestCase):
    def test_colour_follows_the_status(self):
        c = core()
        for state, colour in (('protected', A.RUST), ('partial', A.AMBER), ('checking', A.AMBER), ('off', A.GREY)):
            c.protection = lambda s=state: {'state': s, 'problems': []}
            self.assertEqual(c._tray_colour(), colour, state)
        c.protection = mock.Mock(side_effect=RuntimeError)
        c.realtime_on = lambda: False
        self.assertEqual(c._tray_colour(), A.GREY)


if __name__ == '__main__':
    unittest.main()
