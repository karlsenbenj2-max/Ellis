# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Riza Karlsen
"""A bait file was touched: Rewind goes on saving, but the versions it holds at that moment are kept for 30 days, also when
the store is full. That ends by itself, survives a restart, and a false alarm stops nothing."""
import os
import unittest
from unittest import mock

from tests import _env  # noqa: F401
from tests.test_rewind_app import Base
import protect as P
import rewind as RW

KB, DAY = 1024, 86400


class Keep(unittest.TestCase):
    def setUp(self):
        self.docs, self.root = _env.work_dir('keep-docs'), _env.work_dir('keep-store')
        self.now = 1_700_000_000.0
        self.vault = self.open()

    def open(self):
        return RW.Vault(self.root, 100 * KB, clock=lambda: self.now)

    def put(self, name, kb=10):
        """Saves new contents of this file, as the user's editor or anything else would leave them."""
        p = os.path.join(self.docs, name)
        with open(p, 'wb') as f:
            f.write(os.urandom(kb * KB))
        os.utime(p, (self.now, self.now))
        self.vault.snapshot([self.docs])
        return p

    def saved(self, name):
        e = self.vault.index.get(os.path.normcase(os.path.join(self.docs, name)))
        return [v['taken'] for v in e['versions']] if e else []

    def many_edits(self, days, name='busy.txt'):
        for _ in range(days * 2):
            self.now += DAY / 2
            self.put(name)
            self.assertLessEqual(self.vault.used(), 111 * KB, 'one version over the limit at most, as before')

    def alarm(self, keep=True):
        """The good version, then the alarm, then other contents in its place."""
        self.put('good.txt')
        good = self.now
        self.now += DAY
        if keep:
            self.vault.keep_old()
        self.now += 60
        self.put('good.txt')
        return good

    def test_without_an_alarm_it_goes_after_a_week(self):
        good = self.alarm(keep=False)
        self.many_edits(6)
        self.assertIn(good, self.saved('good.txt'))
        self.many_edits(6)
        self.assertNotIn(good, self.saved('good.txt'))

    def test_it_stays_for_thirty_days_and_the_limit_holds(self):
        good = self.alarm()
        self.many_edits(29)
        self.assertIn(good, self.saved('good.txt'))
        self.vault._prune(0)
        self.assertIn(good, self.saved('good.txt'), 'whatever the room')

    def test_it_ends_by_itself(self):
        good = self.alarm()
        self.many_edits(34)
        self.assertNotIn(good, self.saved('good.txt'))
        self.assertTrue(self.saved('good.txt'), 'the newest one never goes')

    def test_it_ends_when_the_user_says_so(self):
        good = self.alarm()
        self.now += 8 * DAY
        self.vault.thaw()
        self.vault._prune(0)
        self.assertNotIn(good, self.saved('good.txt'))

    def test_it_survives_a_restart(self):
        good = self.alarm()
        self.now += 20 * DAY
        self.vault = self.open()
        self.vault._prune(0)
        self.assertIn(good, self.saved('good.txt'))

    def test_more_than_five_versions(self):
        good = self.alarm()
        for _ in range(8):
            self.now += DAY * 1.5
            self.put('good.txt', kb=1)
        self.assertIn(good, self.saved('good.txt'))

    def test_the_last_copy_of_a_deleted_file(self):
        p = self.put('gone.txt')
        os.remove(p)
        self.vault.snapshot([self.docs])
        self.now += 20 * DAY
        self.vault.keep_old()
        self.now += 25 * DAY
        self.vault.snapshot([self.docs])
        self.vault._prune(0)
        self.assertTrue(self.saved('gone.txt'))
        self.now += 6 * DAY
        self.vault._prune(0)
        self.assertFalse(self.saved('gone.txt'))

    def test_a_false_alarm_stops_nothing(self):
        """A store in daily use, where the versions of two weeks fit: every edit is still saved."""
        for name in ('one.txt', 'two.txt', 'three.txt'):
            self.put(name)
        for day in range(0, 80):
            self.now += DAY / 2
            if day == 30:
                self.vault.keep_old()
            self.put('busy.txt', kb=2)
            self.assertEqual(self.saved('busy.txt')[-1], self.now, 'the edit was not saved')
        self.assertFalse(self.vault.frozen())

    def test_a_full_store_takes_nothing_new_and_goes_on_afterwards(self):
        good = self.alarm()
        told = 0
        for _ in range(25):
            self.many_edits(1)
            told += self.vault.full
        self.assertGreater(told, 0, 'it says that edits are not saved')
        self.assertIn(good, self.saved('good.txt'))
        self.now += 6 * DAY
        self.put('busy.txt')
        self.assertEqual(self.saved('busy.txt')[-1], self.now)

    def test_touching_it_again_does_not_make_it_longer(self):
        good = self.alarm()
        for _ in range(16):
            self.now += 2 * DAY
            self.vault.keep_old() if self.now < 1_700_000_000 + 30 * DAY else None
        self.vault._prune(0)
        self.assertNotIn(good, self.saved('good.txt'))

    def test_a_mark_that_cannot_be_read_or_is_from_the_future(self):
        mark = os.path.join(self.root, 'keep-old')
        for text, at, kept in (('\0' * 12, self.now, True), ('', self.now - 31 * DAY, False), ('nan', self.now, False),
                               (str(self.now + 900 * DAY), self.now, False), (str(self.now + 60), self.now, True)):
            with open(mark, 'w', encoding='utf-8') as f:
                f.write(text)
            os.utime(mark, (at, at))
            self.assertEqual(self.vault._kept_from() is not None, kept, repr(text))

    def test_an_old_store_has_no_mark_and_the_index_stays_as_it_was(self):
        self.put('a.txt')
        self.assertIsNone(self.vault._kept_from())
        with open(self.vault.index_path, 'rb') as f:
            before = f.read()
        self.vault.keep_old()
        self.vault.snapshot([self.docs])
        with open(self.vault.index_path, 'rb') as f:
            self.assertEqual(f.read(), before)

    def test_a_deleted_store_gets_no_mark(self):
        self.vault.end()
        self.vault.keep_old()
        self.assertFalse(os.path.exists(os.path.join(self.root, 'keep-old')))


class Bait(Base):
    def monitor(self):
        m = object.__new__(P.Monitor)
        bait = self.write('bait.docx', b'x' * 50)
        m.settings, m.trip, m.trip_failed, self.said = self.s, {bait: (1, 1)}, [], []
        m.say = lambda *a: self.said.append(a)
        return m

    def files(self):
        return {n: P.file_sig(os.path.join(self.docs, n)) for n in os.listdir(self.docs)}

    def test_the_versions_are_kept_and_saving_goes_on(self):
        self.write('a.txt', b'a' * 100)
        P.rewind_snapshot(self.s)
        m = self.monitor()
        before = self.files()
        with mock.patch.object(P.S, 'list_processes', lambda **k: {}):
            m.poll_tripwire()
            m.poll_tripwire()
        self.assertEqual(len(self.said), 1)
        self.assertIn('Rewind holds earlier versions of 1 of your files', self.said[0][2])
        self.assertIsNotNone(P.rewind_vault(self.s)._kept_from())
        self.assertFalse(P.rewind_status(self.s)['frozen'])
        self.assertEqual(self.files(), before)
        self.write('a.txt', b'b' * 101)
        self.assertGreaterEqual(P.rewind_snapshot(self.s), 1)
        P.rewind_resume(self.s)
        self.assertIsNone(P.rewind_vault(self.s)._kept_from())

    def test_nothing_is_made_while_rewind_is_off(self):
        self.s['rewind'] = False
        m = self.monitor()
        with mock.patch.object(P.S, 'list_processes', lambda **k: {}):
            m.poll_tripwire()
        self.assertEqual(len(self.said), 1)
        self.assertNotIn('Rewind', self.said[0][2])
        self.assertFalse(os.path.exists(self.store))

    def test_the_alarm_comes_whatever_else_fails(self):
        m = self.monitor()
        with mock.patch.object(P.S, 'list_processes', side_effect=OSError), \
                mock.patch.object(P, 'rewind_vault', side_effect=OSError):
            m.poll_tripwire()
        self.assertEqual(len(self.said), 1)


class WhileClosed(unittest.TestCase):
    """A bait file that was changed while Ellis was not running: an alarm at the next start, and only one."""
    def setUp(self):
        self.dir = _env.work_dir('bait-closed')
        for x in (mock.patch.object(P, 'tripwire_dirs', lambda: [self.dir]), mock.patch.object(P, '_baits_told', lambda: os.path.join(self.dir, 'told.json')),
                  mock.patch.object(P, 'rewind_keep', lambda s: 0), mock.patch.object(P.S, 'list_processes', lambda **k: {})):
            x.start()
            self.addCleanup(x.stop)
        self.bait = os.path.join(self.dir, P.TRIP_NAME)

    def start(self):
        """Ellis starts and looks twice. Returns how many alarms there were."""
        m, said = object.__new__(P.Monitor), []
        m.settings, m.say = {}, lambda *a: said.append(a)
        m.set_tripwire()
        m.poll_tripwire()
        m.poll_tripwire()
        return len(said)

    def change(self, data):
        os.chmod(self.bait, 0o666)
        with open(self.bait, 'r+b') as f:
            f.write(data)
            f.truncate()

    def test_one_alarm_for_each_change(self):
        self.assertEqual([self.start(), self.start()], [0, 0])
        self.change(b'something else')
        self.assertEqual([self.start(), self.start()], [1, 0])
        self.change(b'x' * len(P.TRIP_BODY))                # the same length
        self.assertEqual([self.start(), self.start()], [1, 0])

    def test_only_its_date_changed(self):
        self.start()
        os.utime(self.bait, (1_600_000_000, 1_600_000_000))  # a copy tool or OneDrive
        self.assertEqual(self.start(), 0)

    def test_a_damaged_note_costs_one_more_alarm_at_most(self):
        self.start()
        self.change(b'something else')
        self.start()
        for text in ('', '[]', '{"a": 1', 'null'):
            with open(P._baits_told(), 'w', encoding='utf-8') as f:
                f.write(text)
            self.assertEqual([self.start(), self.start()], [1, 0], text)


if __name__ == '__main__':
    unittest.main()
