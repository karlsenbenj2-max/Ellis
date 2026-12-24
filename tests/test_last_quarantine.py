# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Riza Karlsen
"""Quarantine items saved by version 1.7.9 with an unusual spelling of the place they came from, and the two programs of
Ellis that "Stop and quarantine" must leave running. Harmless text fixtures only; no program is started or stopped."""
import json
import os
import threading
import time
import unittest
from unittest import mock

from tests import _env
import app as A
import engine as E
import protect as P
from tests import test_quarantine
from tests.test_quarantine import get, items, put, sha

WIN = os.name == 'nt'
BODY = b'harmless test fixture'


class Held(test_quarantine.Base):
    """A program can hold a file so that deleting it waits. The alarm about the file must not wait with it."""

    def setUp(self):
        super().setUp()
        self.path, self.go, self.fails, real = put(os.path.join(_env.work_dir('held'), 'a.txt'), BODY), threading.Event(), [], os.remove

        def remove(p, *a, **k):
            if p == self.path:
                self.go.wait(20)
                if self.fails:
                    raise self.fails[0]
            return real(p, *a, **k)
        self.logged = []
        for x in (mock.patch.object(P, 'REMOVE_WAIT', 0.2), mock.patch.object(P.os, 'remove', remove), mock.patch.object(P, 'log_event', lambda *a: self.logged.append(a))):
            x.start()
            self.addCleanup(x.stop)
        self.addCleanup(self.finish)

    def finish(self):
        self.go.set()
        for t in threading.enumerate():
            if t.name == 'quarantine-remove':
                t.join(20)

    def test_it_is_said_at_once_and_done_later(self):
        began = time.monotonic()
        self.assertEqual(P.quarantine(self.path), (False, P.HELD_MSG))
        self.assertLess(time.monotonic() - began, 5)
        self.assertEqual(P.quarantine(self.path), (False, P.HELD_MSG))      # asked again: no second copy
        self.assertEqual(len(os.listdir(E.QDIR)), 1)
        self.finish()
        self.assertFalse(os.path.exists(self.path))
        self.assertEqual((len(items()), self.logged[-1][0]), (1, 'action'))
        put(self.path, BODY)
        self.assertTrue(P.quarantine(self.path)[0])                         # (nobody holds this one)

    def test_when_the_file_cannot_be_removed_after_all_its_copy_goes(self):
        self.fails.append(PermissionError(13, 'in use'))
        self.assertEqual(P.quarantine(self.path), (False, P.HELD_MSG))
        self.finish()
        self.assertEqual((get(self.path), os.listdir(E.QDIR)), (BODY, []))
        self.assertEqual(self.logged[-1][0], 'error')


@unittest.skipUnless(WIN, 'Windows paths')
class OldItems(test_quarantine.Base):
    def setUp(self):
        super().setUp()
        self.home = _env.work_dir('home')
        p = mock.patch.object(E, 'HOME', self.home)         # a file that goes to Documents must not reach the real one
        p.start()
        self.addCleanup(p.stop)
        self.n = 0

    def old_item(self, saved, **more):
        """What 1.7.9 left behind for this spelling: the path as it was given, and its last part as the name."""
        self.n += 1
        qid = f'20260101-120000-{self.n:06x}'
        d = os.path.join(E.QDIR, qid)
        os.makedirs(d)
        put(os.path.join(d, 'payload.bin'), BODY.translate(P.XOR))
        meta = {'id': qid, 'original_path': saved, 'name': os.path.basename(saved), 'size': len(BODY), 'sha256': sha(BODY),
                'quarantined_at': '2026-01-01T12:00:00', 'level': 'high', 'score': 50, 'verdict': '', 'reasons': [], 'zone': ''}
        put(os.path.join(d, 'meta.json'), json.dumps(dict(meta, **more)).encode())
        return qid

    def recovered(self, qid):
        return os.path.join(self.home, 'Documents', P.RECOVERED_DIR, f'recovered-{qid}.quarantined')

    def test_another_spelling_of_an_ordinary_path_goes_back_to_its_place(self):
        real = os.path.join(self.d, 'tool.exe')
        for saved in (os.path.join(self.d, 'bin', '..', 'tool.exe'), self.d + '/bin/../tool.exe', '\\\\.\\' + real,
                      '\\\\.\\' + os.path.join(self.d, 'bin', '..', 'tool.exe'), real + '::$DATA', real + '::$data'):
            with self.subTest(saved):
                qid = self.old_item(saved)
                self.assertEqual(P.quarantine_restore(qid), real)
                self.assertEqual(get(real), BODY)
                self.assertNotIn(qid, items())
                os.remove(real)

    def test_a_name_that_ends_in_a_dot_keeps_it(self):
        saved = '\\\\?\\' + os.path.join(self.d, 'tool.exe.')
        self.assertEqual(P.quarantine_restore(self.old_item(saved)), saved)
        self.assertEqual(os.listdir(self.d), ['tool.exe.'])

    def test_a_part_of_another_file_goes_to_documents_under_a_harmless_name(self):
        host = put(os.path.join(self.d, 'notes.txt'), b'the notes')
        qid = self.old_item(host + ':part.js')
        self.assertEqual(P.quarantine_restore(qid), self.recovered(qid))
        self.assertEqual((get(self.recovered(qid)), get(host), os.listdir(self.d)), (BODY, b'the notes', ['notes.txt']))
        self.assertNotIn(qid, items())

    def test_a_damaged_copy_is_still_refused_there(self):
        qid = self.old_item(os.path.join(self.d, 'notes.txt:part.js'), sha256=sha(b'other bytes'))
        with self.assertRaisesRegex(ValueError, 'damaged'):
            P.quarantine_restore(qid)
        self.assertIn(qid, items())
        self.assertFalse(os.path.exists(self.recovered(qid)))

    def test_places_that_stay_refused(self):
        """The ordinary spelling is judged like any other, and a path that is not a full one is not guessed at."""
        win = P.windows_dir()
        up = win[:2] + '\\x\\y\\..\\..'                       # up to the drive, then into Windows
        for saved in (os.path.join(win, 'Temp', '..', 'System32', 'a.txt'), up + win[2:] + '\\a.txt',
                      '\\\\.\\' + os.path.join(win, 'System32', 'a.txt'), os.path.join(win, 'System32', 'a.txt') + '::$DATA',
                      'a.txt', '..\\a.txt', win[:2] + 'a.txt'):
            with self.subTest(saved):
                qid = self.old_item(saved)
                with self.assertRaises(ValueError):
                    P.quarantine_restore(qid)
                self.assertIn(qid, items())
        for more in ({'name': 'other.txt'}, {'original_path': None}, {'name': None}):
            with self.subTest(more):
                qid = self.old_item(os.path.join(self.d, 'x', '..', 'a.txt'), **more)
                self.assertRaises(ValueError, P.quarantine_restore, qid)
        self.assertEqual((os.listdir(self.d), os.listdir(self.home)), ([], []))


@unittest.skipUnless(WIN, 'Windows paths')
class OwnWindow(test_quarantine.Base):
    """The window (Ellis.exe) is a program of its own. Ending it ends the engine, and real-time protection with it."""

    def setUp(self):
        super().setUp()
        self.exe = put(os.path.join(self.d, 'Ellis.exe'), BODY)
        p = mock.patch.object(E, 'OWN_UI', os.path.normcase(os.path.abspath(self.exe)))
        p.start()
        self.addCleanup(p.stop)

    def test_the_window_is_ellis_itself(self):
        for p in (self.exe, self.exe.upper(), os.path.join(self.d, 'x', '..', 'Ellis.exe'), '\\\\?\\' + self.exe):
            self.assertEqual(P.stop_refused(p), 'it is Ellis itself', p)
        for other in (os.path.join(self.d, 'other', 'Ellis.exe'), os.path.join(self.d, 'tool.exe')):
            self.assertEqual(P.stop_refused(other), '')
        with mock.patch.object(E, 'OWN_UI', None):
            self.assertEqual(P.stop_refused(self.exe), '')

    def test_it_is_not_stopped_when_asked(self):
        c = object.__new__(A.Core)
        c.get_item = lambda iid: {'kind': 'result', 'data': {'path': self.exe}}
        with mock.patch.object(P, 'pids_running', return_value=[(4242, 'Ellis.exe')]), \
                mock.patch.object(P, 'quarantine', return_value=(False, 'the file is in use or protected.')), \
                mock.patch.object(P, 'stop_pids', return_value=[4242]) as stop:
            res = c.quarantine_stop('i1')
        stop.assert_not_called()
        self.assertEqual((res[0]['ok'], res[0]['stop_refused']), (False, 'it is Ellis itself'))


if __name__ == '__main__':
    unittest.main()
