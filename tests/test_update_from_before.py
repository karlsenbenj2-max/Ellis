# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Riza Karlsen
"""The first start of a new Ellis with the files of an earlier one: no alarm about what is long known, no change that comes
back at every start, and true words when an update finds no room."""
import io
import json
import os
import stat
import time
import unittest
from unittest import mock

from tests import _env
import app as A
import protect as P
import updater as U


ALARM = 'RANSOMWARE TRIPWIRE: a hidden bait file was changed or deleted'       # as up to 1.8.15 too


class Base(unittest.TestCase):
    def setUp(self):
        self.dir = _env.work_dir('from-before')
        for target, name, value in ((P, 'HISTORY_FILE', os.path.join(self.dir, 'history.jsonl')), (P, '_baits_told', lambda: os.path.join(self.dir, 'baits.json')),
                                    (P, 'tripwire_dirs', lambda: [self.dir]), (P, 'toast', lambda *a, **k: True), (P, 'log_event', mock.Mock()),
                                    (A, 'STATE_FILE', os.path.join(self.dir, 'state.json'))):
            m = mock.patch.object(target, name, value)
            m.start()
            self.addCleanup(m.stop)
        for n in os.listdir(self.dir):
            os.chmod(os.path.join(self.dir, n), 0o666)
            os.remove(os.path.join(self.dir, n))
        self.bait = os.path.join(self.dir, P.TRIP_NAME)


class Baits(Base):
    def before(self, data, minutes=0):
        """A bait file as an earlier Ellis left it, last written to so many minutes after it was made."""
        with open(self.bait, 'wb') as f:
            f.write(data)
        if minutes:
            t = time.time() + minutes * 60
            os.utime(self.bait, (t, t))

    def start(self):
        said = []
        m = P.Monitor(dict(P.DEFAULTS, tripwire=True, notify=False), lambda ev: said.append(ev['title']))
        with mock.patch.object(P.S, 'list_processes', lambda want_cmd=False: {}):
            m.set_tripwire()
            m.poll_tripwire()
        return len(said)

    def test_a_bait_that_a_power_cut_emptied_is_made_again(self):
        for lost in (b'', bytes(len(P.TRIP_BODY))):
            self.before(lost)
            self.assertEqual(self.start(), 0)
            with open(self.bait, 'rb') as f:
                self.assertEqual(f.read(), P.TRIP_BODY)
            os.remove(self.bait)
            os.remove(P._baits_told())

    def test_an_alarm_the_earlier_version_gave_is_not_given_again(self):
        self.before(b'not what Ellis wrote')
        P.history_add('critical', ALARM, 'd', self.bait, 'real-time')
        self.assertEqual((self.start(), self.start()), (0, 0))

    def test_what_is_new_is_still_an_alarm_once(self):
        def changed():
            self.before(b'not what Ellis wrote')

        def after_the_alarm():
            self.before(b'not what Ellis wrote', minutes=5)
            P.history_add('critical', ALARM, 'd', self.bait, 'real-time')

        def another_file():
            self.before(b'not what Ellis wrote')
            P.history_add('critical', ALARM, 'd', self.bait + '.other', 'real-time')
        for case in (changed, after_the_alarm, another_file, lambda: self.before(b'', minutes=5)):
            case()
            self.assertEqual((self.start(), self.start()), (1, 0))
            for p in (self.bait, P._baits_told(), P.HISTORY_FILE):
                if os.path.exists(p):
                    os.remove(p)

    def test_neither_counts_after_the_first_start(self):
        """Otherwise a program that empties every file while Ellis is closed would be passed over."""
        self.assertEqual(self.start(), 0)
        os.remove(self.bait)
        self.before(b'')
        self.assertEqual(self.start(), 1)


class Look(Base):
    def test_a_chosen_look_stays_when_the_switch_cannot_be_noted(self):
        with open(A.STATE_FILE, 'w', encoding='utf-8') as f:
            json.dump({'last_scan': 1}, f)
        os.chmod(A.STATE_FILE, stat.S_IREAD)
        self.addCleanup(os.chmod, A.STATE_FILE, 0o666)
        settings = dict(P.DEFAULTS, ui_theme='glass')
        for _ in range(2):
            c = mock.Mock(spec=A.Core, state={'last_scan': 1}, settings=settings, state_unread=False, lock=mock.MagicMock())
            c._save_state = lambda c=c: A.Core._save_state(c)
            A.switch_to_windows_look(c)
            self.assertEqual((settings['ui_theme'], c.notice.call_count, c.state), ('glass', 0, {'last_scan': 1}))
        os.chmod(A.STATE_FILE, 0o666)
        A.switch_to_windows_look(c)
        self.assertEqual((settings['ui_theme'], c.notice.call_count), ('windows', 1))


class Download(Base):
    INFO = {'setup': {'name': 'Ellis-Setup-9.9.9.exe', 'url': 'u', 'sums': 's'}}

    def why(self, target, name, error):
        answer = io.BytesIO(b'MZ')
        answer.headers = {}
        with mock.patch.object(U, '_get', lambda *a: b'a' * 64 + b'  Ellis-Setup-9.9.9.exe'), mock.patch.object(U, '_open', lambda *a, **k: answer), \
                mock.patch.object(target, name, mock.Mock(side_effect=error)):
            with self.assertRaises(U.UpdateError) as e:
                U.download(self.INFO, os.path.join(self.dir, 'updates'))
        return str(e.exception)

    def test_a_full_disk_is_called_that(self):
        full = OSError(28, 'No space left on device')
        self.assertIn('free space', self.why(U.tempfile, 'mkdtemp', full))
        self.assertIn('free space', self.why(U.hashlib, 'sha256', full))
        self.assertIn('connection', self.why(U.hashlib, 'sha256', ConnectionResetError('x')))
        self.assertIn('folder', self.why(U.tempfile, 'mkdtemp', PermissionError(13, 'Permission denied')))

    def test_the_installer_of_the_last_update_does_not_stay(self):
        root = os.path.join(self.dir, 'up')
        old, new = os.path.join(root, 'update-old'), os.path.join(root, 'update-new')
        for d in (old, new):
            os.makedirs(d, exist_ok=True)
        t = time.time() - 7200
        os.utime(old, (t, t))
        U.clean(root, 3600)
        self.assertEqual(os.listdir(root), ['update-new'])
        U.clean(root)
        self.assertEqual(os.listdir(root), [])


if __name__ == '__main__':
    unittest.main()
