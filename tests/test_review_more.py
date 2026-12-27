# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Riza Karlsen
"""Holes found in the third review (2026-12-22). Each test failed before its fix. Harmless files made by the tests."""
import os
import random
import stat
import threading
import time
import unittest
from unittest import mock

from tests import _env
from tests import test_filecheck as TF
import chains as C
import gatekeeper as GK
import protect as P
import rewind as RW
import syscheck as S


def write(path, data):
    with open(path, 'wb') as f:
        f.write(data)


def read(path):
    with open(path, 'rb') as f:
        return f.read()


class RewindAfterAnAttack(unittest.TestCase):
    """What Rewind offers to put back after files were damaged in less obvious ways."""

    def setUp(self):
        self.dir = _env.work_dir('rw-docs')
        self.vault = RW.Vault(_env.work_dir('rw-store'), 1 << 30)
        self.files = {}
        old = time.time() - 40 * 86400
        for i, kind in enumerate(('docx', 'jpg', 'pdf', 'txt', 'png')):
            p = os.path.join(self.dir, f'own {i}.{kind}')
            write(p, TF.MAKE[kind](random.Random(i)))
            os.utime(p, (old, old))
            self.files[p] = read(p)
        self.assertEqual(self.vault.snapshot([self.dir]), 5)
        time.sleep(0.05)
        self.start = time.time()
        time.sleep(0.05)

    def put_back(self, end):
        plan = self.vault.plan(self.start, end)
        out = self.vault.restore(plan['restore'])
        self.assertEqual(out['failed'], [])
        for p, b in self.files.items():
            self.assertEqual(read(p), b, f'{os.path.basename(p)} was not put back; the plan: '
                             + str({k: len(v) for k, v in plan.items()}))
        return plan

    def test_damaged_and_given_its_old_date_back(self):
        for p, b in self.files.items():
            st = os.stat(p)
            write(p, random.Random(1).randbytes(len(b)))
            os.utime(p, ns=(st.st_atime_ns, st.st_mtime_ns))
        self.put_back(time.time())

    def test_damaged_made_longer_and_given_its_old_date_back(self):
        for p, b in self.files.items():
            st = os.stat(p)
            write(p, random.Random(1).randbytes(len(b)) + b'footer')
            os.utime(p, ns=(st.st_atime_ns, st.st_mtime_ns))
        self.put_back(time.time())

    def test_partly_damaged_after_the_alarm(self):
        end = time.time()                                       # the alarm; the attack goes on for a moment
        time.sleep(0.05)
        for p, b in self.files.items():
            write(p, TF.after_start(b, random.Random(1)))
        self.put_back(end)

    def test_own_edits_after_the_alarm_are_left_alone(self):
        end = time.time()
        time.sleep(0.05)
        for i, p in enumerate(self.files):
            write(p, TF.MAKE[p.rsplit('.', 1)[1]](random.Random(100 + i)))
        plan = self.vault.plan(self.start, end)
        self.assertEqual((len(plan['restore']), len(plan['changed_since'])), (0, 5))

    def test_untouched_files_are_not_read_or_put_back(self):
        """The files were made a moment ago, so the incident starts a few seconds later here."""
        with mock.patch.object(RW.ransom, 'read_head', side_effect=AssertionError('read')):
            plan = self.vault.plan(self.start + 3, self.start + 5)
        self.assertEqual((len(plan['restore']), len(plan['unchanged'])), (0, 5))

    def test_a_file_marked_read_only_is_put_back(self):
        for p, b in self.files.items():
            write(p, random.Random(1).randbytes(len(b)))
            os.chmod(p, stat.S_IREAD)
        try:
            self.put_back(time.time())
        finally:
            for p in self.files:
                os.chmod(p, stat.S_IWRITE | stat.S_IREAD)
        self.assertEqual([n for n in os.listdir(self.dir) if n.endswith('.ellis-restore')], [])

    @unittest.skipUnless(os.name == 'nt', 'a Windows mark')
    def test_the_downloaded_mark_is_kept(self):
        """Without it Word opens the restored file without Protected View."""
        mark = b'[ZoneTransfer]\r\nZoneId=3\r\n'
        for p, b in self.files.items():
            write(p, random.Random(1).randbytes(len(b)))
            write(p + ':Zone.Identifier', mark)
        self.put_back(time.time())
        for p in self.files:
            self.assertEqual(read(p + ':Zone.Identifier'), mark)

    def test_a_file_that_cannot_be_replaced_leaves_nothing_behind(self):
        p, b = next(iter(self.files.items()))
        write(p, random.Random(1).randbytes(len(b)))
        plan = self.vault.plan(self.start, time.time())
        with mock.patch.object(RW.os, 'replace', side_effect=PermissionError(13, 'in use')):
            with self.assertRaises(PermissionError):
                self.vault._replace(p, b, os.stat(p))
        self.assertEqual(len(plan['restore']), 1)
        self.assertEqual([n for n in os.listdir(self.dir) if n.endswith('.ellis-restore')], [])


class OneOddThingDoesNotHideTheRest(unittest.TestCase):
    """Something that makes one check fail must not make Ellis pass over everything else of that round."""

    def monitor(self):
        said = []
        m = P.Monitor(dict(P.DEFAULTS, notify=False), said.append)
        return m, said

    def test_started_programs(self):
        m, said = self.monitor()
        names = ['powershell.exe', 'cmd.exe', 'mshta.exe']
        procs = {100 + i: {'pid': 100 + i, 'ppid': 4, 'name': n, 'path': '', 'cmd': ''} for i, n in enumerate(names)}
        looked = []

        def check(p, full):
            looked.append(p['name'])
            if len(looked) == 1:
                raise ValueError('odd')
            return [{'level': 'high', 'title': p['name'], 'detail': '', 'path': ''}]
        with mock.patch.object(S, 'list_processes', return_value=procs), mock.patch.object(S, 'check_process', check), \
                mock.patch.object(S, 'proc_path_cmd', return_value=('', 'x')):
            self.assertRaises(Exception, m.poll_processes)      # the failure is still counted and shown
        self.assertEqual(len(looked), 3)
        self.assertEqual(len([e for e in said if e['level'] == 'high']), 2)

    def test_no_list_of_programs_does_not_make_all_of_them_new(self):
        m, said = self.monitor()
        procs = {4: {'pid': 4, 'ppid': 0, 'name': 'System', 'path': '', 'cmd': ''},
                 100: {'pid': 100, 'ppid': 4, 'name': 'some.exe', 'path': '', 'cmd': ''}}
        m.known_pids, started = set(procs), []
        m.judge_started = lambda p, full: started.append(p['pid'])
        with mock.patch.object(S, 'list_processes', return_value={}):
            self.assertRaisesRegex(OSError, 'list of running programs', m.poll_processes)
        with mock.patch.object(S, 'list_processes', return_value={**procs, 104: dict(procs[100], pid=104)}):
            m.poll_processes()
        self.assertEqual(started, [104])

    def test_programs_are_only_listed_again_when_one_started_or_ended(self):
        m, said = self.monitor()
        lists, started = [], []
        row = {n: {'pid': n, 'ppid': 4, 'name': f'{n}.exe', 'path': '', 'cmd': ''} for n in (4, 100)}
        m.known_pids = set(row)
        m.judge_started = lambda p, full: started.append(p['pid'])

        def full(**k):
            lists.append(1)
            return {n: dict(p) for n, p in row.items()}
        with mock.patch.object(S, 'list_processes', full), mock.patch.object(S, 'pid_list', lambda room: list(row)):
            for i in range(3):
                m.poll_processes()
            self.assertEqual((len(lists), started), (1, []))
            row[104] = dict(row[100], pid=104)
            m.poll_processes()
            self.assertEqual((len(lists), started), (2, [104]))
            m.poll_processes()
            self.assertEqual((len(lists), started), (2, [104]))
            del row[100]
            m.poll_processes()
            self.assertEqual((len(lists), m.known_pids), (3, {4, 104}))
            # a command that already ended leaves the numbers as they were, but its starter is looked up in a fresh list
            m.commands = mock.Mock(notes=[1], seen={}, error='', lost=0, take=lambda: [])
            m.poll_processes()
            self.assertEqual(len(lists), 4)

    def test_noted_commands(self):
        m, said = self.monitor()
        m.commands = mock.Mock(error='', lost=0, notes=[])
        rows = [({'pid': 200 + i, 'ppid': 4, 'name': 'cmd.exe', 'path': r'C:\Windows\System32\cmd.exe', 'cmd': str(i)}, {})
                for i in range(3)]
        m.commands.take.return_value = rows
        seen = []

        def check(p, full):
            seen.append(p['cmd'])
            if p['cmd'] == '0':
                raise ValueError('odd')
            return []
        with mock.patch.object(S, 'check_process', check):
            self.assertRaises(Exception, m.judge_commands, {})
        self.assertEqual(seen, ['0', '1', '2'])

    def wait(self, that):
        end = time.monotonic() + 10
        while not that() and time.monotonic() < end:
            time.sleep(0.01)
        return that()

    def test_the_loop_does_not_wait_for_new_start_up_entries_and_chains(self):
        m, said = self.monitor()
        go = threading.Event()
        self.addCleanup(m.stop)
        self.addCleanup(go.set)
        m.auto, tried = {}, []

        def slow(verb, where, name, cmd):
            go.wait(20)
            tried.append(name)
            if name == 'entry 0':
                raise ValueError('odd')
        m.judge_entry, m.chain_level = slow, lambda path: ('info', ' (known)')
        m.keep_helping()
        now = {f'Run\\{i}': ('Run (you)', f'entry {i}', f'C:\\Users\\x\\a{i}.exe') for i in range(3)}
        with mock.patch.object(S, 'autostart_entries', return_value=now), mock.patch.object(P, 'log_event'):
            m.poll_persistence()                                # comes back although nothing is judged yet
            m.aside('x', m.say_chain, 'a.exe came and went online', 'Steps', 'C:\\Users\\x\\a.exe')
            self.assertEqual((tried, said), ([], []))
            self.assertTrue(self.wait(lambda: 'aside' in m.busy))
            m.busy['aside'] = 'entry 0', time.monotonic() - 1000
            m.beat = m.looked = m.awake_from = time.monotonic()
            m.awake_from -= 2000
            self.assertIn('entry 0', m.status()['checks']['persistence']['error'])      # a check that hangs is shown
            go.set()
            self.assertTrue(self.wait(lambda: said))
            self.assertEqual(tried, ['entry 0', 'entry 1', 'entry 2'])                  # in order, also after the odd one
            self.assertIn('Behaviour chain: a.exe', said[0]['title'])
            self.assertRaisesRegex(ValueError, 'odd', m.poll_persistence)               # the failure is counted next time
            m.poll_persistence()
        self.assertEqual(len(tried), 3)
        m.stop()
        m.helper.join(5)
        self.assertFalse(m.helper.is_alive())

    def test_new_start_up_entries(self):
        m, said = self.monitor()
        m.auto = {}
        now = {f'Run\\{i}': ('Run (you)', f'entry {i}', f'C:\\Users\\x\\a{i}.exe') for i in range(3)}

        def target(cmd):
            if 'a0' in cmd:
                raise ValueError('odd')
            return cmd
        with mock.patch.object(S, 'autostart_entries', return_value=now), mock.patch.object(S, 'target_of', target):
            self.assertRaises(Exception, m.poll_persistence)
            self.assertEqual(len([e for e in said if 'Start-up entry added' in e['title']]), 3)    # the odd one too
            m.poll_persistence()                                # and each is told once
        self.assertEqual(len([e for e in said if 'Start-up entry added' in e['title']]), 3)

    def test_gatekeeper(self):
        class Win:
            now = {1}

            def pids(self):
                return set(self.now)

            def path(self, pid):
                if pid == 10:
                    raise OSError('odd')
                return os.path.join(_env.work_dir('gate'), f'p{pid}.exe')

            def parent(self, pid):
                return 0
        g = GK.Gate(lambda: 'watch', None, None, lambda *a: None, win=Win(), own_pid=1)
        taken = []
        g.take = lambda pid, path, mode: taken.append(pid)
        g.look()
        Win.now = {1, 10, 11, 12}
        self.assertRaises(OSError, g.look)
        self.assertEqual(taken, [11, 12])

    def test_programs_left_paused_by_a_crash(self):
        freed = []

        class Win:
            def open(self, pid, path):
                if pid == 2:
                    raise OSError('odd')
                return pid

            def resume(self, h):
                freed.append(h)

            def close(self, h):
                pass
        state = os.path.join(_env.work_dir('left'), 'gatekeeper.json')
        with mock.patch.object(GK, 'STATE_FILE', state):
            GK._save({'locks': {}, 'allowed': {}, 'held': ['odd', None, {'pid': 'x'}, {'pid': 2, 'path': 'b'},
                                                           {'pid': 3, 'path': 'c'}]})
            self.assertEqual(GK.release_leftovers(Win()), 1)
        self.assertEqual(freed, [3])

    def test_the_run_box(self):
        m, said = self.monitor()
        m.mru = {}

        def risk(cmd):
            if cmd == 'odd':
                raise ValueError('odd')
            return 'high', 'why'
        with mock.patch.object(S, 'reg_values', return_value={'a': 'odd\\1', 'b': 'bad\\1'}), \
                mock.patch.object(S, 'runbox_risk', risk):
            self.assertRaises(ValueError, m.poll_clickfix)
            m.poll_clickfix()
        self.assertEqual(len([e for e in said if e['level'] == 'high']), 1)


class OneProgramStartedManyTimes(unittest.TestCase):
    def test_it_is_scanned_once_and_every_copy_waits(self):
        """Ten copies used to be scanned ten times at once, which slowed all of them past the deadline."""
        path = os.path.join(_env.work_dir('many'), 'many.exe')
        write(path, b'MZ' + bytes(5000))
        scans, asked = [], []

        class Win:
            def open(self, pid, path):
                return pid

            def suspend(self, h):
                return True

            def resume(self, h):
                return True

            def close(self, h):
                pass

            def gone(self, h):
                return False

        came, all_came = [], threading.Event()

        def scan(path, why):
            scans.append(why)
            all_came.wait(5)                                        # on a slow PC the last copy starts much later
            time.sleep(0.3)
            return {'level': 'high', 'verdict': 'High risk', 'score': 60, 'sha256': '', 'reasons': []}
        g = GK.Gate(lambda: 'block', scan, lambda *a: None, lambda *a: None, ask=lambda i: asked.append(i['pid']),
                    win=Win(), own_pid=1)
        shared = g.shared

        def counted(what, it, fn):
            if what == 'scan':
                came.append(it['pid'])
                if len(came) == 6:
                    all_came.set()
            return shared(what, it, fn)
        g.shared = counted
        with mock.patch.object(GK, 'STATE_FILE', os.path.join(_env.work_dir('many-state'), 'gatekeeper.json')), \
                mock.patch.object(g, 'signed', lambda p: False):
            for pid in range(100, 106):
                g.take(pid, path, 'block')
            end = time.time() + 5
            while len(asked) < 6 and time.time() < end:
                time.sleep(0.02)
            self.assertEqual(len(scans), 1)
            self.assertEqual(len(g.status()), 6)
            g.release_all('the test is over')
        self.assertEqual(g.jobs, {})


class StartUpPlaces(unittest.TestCase):
    """Places that start a program with Windows and were not looked at."""

    def entries(self, values, folders=None):
        def get(hive, sub, name, default=None, flag=0):
            return values.get((sub, name), default)

        def vals(hive, sub, flag=0):
            return {n: v for (s, n), v in values.items() if s == sub} if hive == S.HKCU else {}
        with mock.patch.object(S, 'reg_get', get), mock.patch.object(S, 'reg_values', vals), \
                mock.patch.object(S, 'reg_subkeys', return_value=[]), mock.patch.object(S, 'STARTUP_DIRS', []):
            return S.autostart_entries(include_tasks=False)

    def test_logon_script_load_value_and_screen_saver(self):
        bad = r'C:\Users\x\AppData\Roaming\a.exe'
        ent = self.entries({('Environment', 'UserInitMprLogonScript'): bad,
                            (r'Software\Microsoft\Windows NT\CurrentVersion\Windows', 'Load'): bad,
                            (r'Software\Microsoft\Windows NT\CurrentVersion\Windows', 'Device'): 'Printer,winspool',
                            (r'Control Panel\Desktop', 'SCRNSAVE.EXE'): r'C:\Users\x\a.scr'})
        self.assertEqual(sorted(w for w, n, c in ent.values()), ['Logon script (user)', 'Screen saver', 'Windows Load/Run (user)'])
        self.assertTrue(all(w.startswith(S.RARE_PLACES) for w, n, c in ent.values()))
        import app
        self.assertTrue(all(w.startswith(app.STARTUP_WHERE) for w, n, c in ent.values()))

    def test_an_ordinary_pc_has_none(self):
        self.assertEqual(self.entries({('Environment', 'UserInitMprLogonScript'): '',
                                       (r'Software\Microsoft\Windows NT\CurrentVersion\Windows', 'Load'): ' ',
                                       (r'Control Panel\Desktop', 'SCRNSAVE.EXE'): r'C:\Windows\system32\Mystify.scr'}), {})

    def test_a_startup_folder_somewhere_else(self):
        folder = _env.work_dir('other-startup')
        write(os.path.join(folder, 'a.bat'), b'rem')
        key = r'Software\Microsoft\Windows\CurrentVersion\Explorer\User Shell Folders'
        ent = self.entries({(key, 'Startup'): folder})
        self.assertEqual([(w, n) for w, n, c in ent.values()], [('Startup folder', 'a.bat')])
        with mock.patch.object(S, 'reg_get', lambda h, s, n, d=None, f=0: folder if (s, n) == (key, 'Startup') else d):
            self.assertIn((os.path.normpath(folder), 1), P.watch_folders(''))


class History(unittest.TestCase):
    def setUp(self):
        self.file = os.path.join(_env.work_dir('hist'), 'history.jsonl')
        p = mock.patch.object(P, 'HISTORY_FILE', self.file)
        p.start()
        self.addCleanup(p.stop)
        for i in range(5):
            P.history_add('high', f'finding {i}')

    def test_cleaning_up_while_the_file_cannot_be_read_keeps_it(self):
        real, n = open, [0]

        def busy(path, *a, **k):
            if path == self.file and not (a and a[0] != 'r'):
                n[0] += 1
                raise PermissionError(13, 'in use')
            return real(path, *a, **k)
        with mock.patch('builtins.open', busy):
            P.history_prune()
        self.assertTrue(n[0])
        self.assertEqual(len(P.history_read()), 5)

    def test_a_finding_during_the_clean_up_is_kept(self):
        real, late = P.json.loads, []

        def slow(text):                                         # another thread reports something at this moment
            if not late:
                late.append(P.threading.Thread(target=P.history_add, args=('critical', 'just now')))
                late[0].start()
                late[0].join(0.3)
            return real(text)
        with mock.patch.object(P.json, 'loads', slow):
            P.history_prune()
        late[0].join(5)
        self.assertEqual(len(P.history_read()), 6)


class Chains(unittest.TestCase):
    def test_a_process_number_used_again(self):
        """Windows gives a number to another program once the first has ended. Its steps are not the first one's."""
        alarms = []
        t = C.Tracker(lambda *a: alarms.append(a))
        a, b = r'C:\Users\x\Downloads\a.exe', r'C:\Users\x\Games\b.exe'
        t.downloaded(a)
        t.ran(7, 1, a)
        t.connected(7, b, '203.0.113.5:443')
        self.assertEqual(alarms, [])
        t.connected(7, a, '203.0.113.5:443')
        self.assertEqual(len(alarms), 1)

    def test_a_child_still_counts_for_the_program_that_started_it(self):
        alarms = []
        t = C.Tracker(lambda *a: alarms.append(a))
        a, b = r'C:\Users\x\Downloads\a.exe', r'C:\Users\x\AppData\b.exe'
        t.downloaded(a)
        t.ran(7, 1, a)
        t.ran(8, 7, b)
        t.connected(8, b, '203.0.113.5:443')
        self.assertEqual(len(alarms), 1)


if __name__ == '__main__':
    unittest.main()
