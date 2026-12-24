# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Riza Karlsen
"""Ways to get past the watch on code that runs, or to turn it against the user, that were found by trying: floods, made-up log
entries, silence by an earlier finding, the wrong program blamed, a script changed after its start. Nothing here does harm: the
texts are only read, and the script files only print a word."""
import collections
import os
import subprocess
import sys
import threading
import time
import unittest
from unittest import mock

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from tests import _env                                                  # noqa: F401  (sets the data folder)
import coderules as C
import engine as E
import protect as P
import singularity as SG
import pslog as PL
import syscheck as S
from tests import test_running_code as TR
from tests import test_started_scripts as TS
from tests.test_running_code import HARM, LOOSE, Log, block, facts, plain

TRUST = lambda: mock.patch.object(S, 'TRUSTED_LAUNCH_SIGNERS', frozenset({'maker ltd'}))
START_UP = plain("Set-ItemProperty 'HKCU:\\Software\\Microsoft\\Windows\\Current~~Version\\Ru~~n' x \"$env:TEMP\\x.exe\"")


def new_tests_only(cls):
    """The tests of the class it is made from run in their own file."""
    for n in dir(cls):
        if n.startswith('test') and n not in vars(cls):
            setattr(cls, n, None)
    return cls


def watch(*logs):
    c = P.CodeWatch(lambda: True, threading.Event())
    c.REST = 0
    c.logs = [*logs, *(Log() for _ in range(3 - len(logs)))]
    return c


class Reader(unittest.TestCase):
    """pslog.py: what a program writes into the log cannot stop Ellis or hide anything."""

    def test_a_made_up_part_number_takes_no_time_or_memory(self):
        j, t = PL.Joiner(), time.perf_counter()
        self.assertEqual([x for _, x, _ in j.feed(block('a', n=2147483647, m=2147483647))], ['a'])
        for n, m in ((0, 5), (9, 5), (-1, 2), (2_000_000_000, 2_000_000_001)):
            self.assertEqual([x for _, x, _ in j.feed(block('b', n=n, m=m))], ['b'])         # rated by itself
        self.assertLess(time.perf_counter() - t, 0.5)
        self.assertFalse(j.open)

    def test_a_made_up_part_does_not_replace_the_real_one(self):
        for first, second in (('XX', HARM[:20]), (HARM[:20], 'XX')):
            j = PL.Joiner()
            out = [x for part in (block(first, n=1, m=2), block(second, n=1, m=2), block(HARM[20:], n=2, m=2)) for x in j.feed(part)]
            out += j.late(now=time.monotonic() + 100)
            self.assertIn(HARM[:20], ''.join(x[1] for x in out))
        j = PL.Joiner()                                                 # nor another total
        out = j.feed(block(HARM, n=1, m=3)) + j.feed(block('x', n=1, m=2)) + j.late(now=time.monotonic() + 100)
        self.assertEqual(sorted(x[1] for x in out), sorted([HARM, 'x']))

    def test_the_field_after_the_command_can_stand_in_the_command_too(self):
        log = PL.StartLog.__new__(PL.StartLog)
        text = "\tHostName=ConsoleHost\r\n\tHostApplication=powershell -c a\r\n\tEngineVersion=1\r\nb\r\n\tEngineVersion=5.1\r\n\tRunspaceId=x"
        got = PL.re.search(r"(?s)\n\s*HostApplication=(.*)\r?\n\s*EngineVersion=", '\n' + text)
        self.assertIn('b', got.group(1))
        self.assertTrue(hasattr(log, '_block'))

    def test_padding_of_the_same_program_does_not_push_its_own_harm_out(self):
        for place in range(6):
            b, out = PL.Backlog(), []
            for i in range(6):
                if i == place:
                    b.add(block(HARM), HARM, True)
                b.add(block('x' * 3_900_000), 'x' * 3_900_000, True)
            while len(b):
                out.append(b.next())
            self.assertIn(HARM, [t for _, t, _ in out[:2]], place)
            self.assertGreater(b.dropped[4242], 0)                      # and that not all was rated is counted

    def test_what_is_too_much_keeps_its_two_ends(self):
        b = PL.Backlog()
        for i in range(4):
            b.add(block('x'), HARM + ' ' * 3_000_000 + LOOSE, True)
        texts = [b.next()[1] for _ in range(len(b))]
        self.assertEqual((len(texts), sum(HARM in t and LOOSE in t for t in texts)), (4, 4))
        self.assertGreater(sum(len(t) < 250_000 for t in texts), 1)

    def test_none_waits_for_ever(self):
        b = PL.Backlog()
        b.add(block(HARM + 'y' * 5000, pid=1), HARM + 'y' * 5000, True)
        for i in range(20):                                             # short ones of others keep coming
            b.add(block('x', pid=100 + i), 'x', True)
            if b.next()[0].pid == 1:
                return
        self.fail('still waiting')


class Watch(unittest.TestCase):
    """CodeWatch: the thread that reads and rates."""

    def test_the_log_is_read_while_a_long_text_is_rated(self):
        long, seen = 'Write-Output "nothing"\n' * 160_000, []

        class Feed(Log):
            def read(self, timeout_ms=0, most=512):
                seen.append(bool(c.job))
                return [block(long)] if len(seen) == 1 else [block(HARM, pid=7)] if len(seen) == 2 else []
        c = watch(Feed())
        c.WORK = 0.01
        end = time.monotonic() + 60
        while (c.job or len(c.backlog) or len(seen) < 3) and time.monotonic() < end:
            c.step()
        self.assertGreater(sum(seen), 5)                                # it was read in the middle of the long one
        self.assertEqual([x[0].pid for x in c.take(c.found)], [7])

    def test_one_text_that_cannot_be_rated_does_not_stop_the_others(self):
        def rating(text, real=C.rating):
            if text == 'odd':
                raise ValueError('odd')
            return (yield from real(text))
        c = watch(Log(block('odd'), block(HARM + ' ', pid=8)))
        with mock.patch.object(C, 'rating', rating):
            with self.assertRaises(ValueError):
                c.step()
            c.step()
        self.assertEqual(([x[0].pid for x in c.take(c.found)], c.missed), ([8], 1))

    def test_a_full_list_lets_go_of_the_mild_ones_and_counts_them(self):
        c = watch()
        c.MAX = 50
        c.rate(block(HARM), HARM)
        for i in range(200):
            c.rate(block(LOOSE, pid=i), LOOSE)
        self.assertEqual((len(c.found), c.missed), (50, 151))
        self.assertIn('high', [x[3] for x in c.take(c.found)])

    def test_the_same_code_again_and_again_takes_one_place(self):
        c = watch()
        for i in range(300):
            c.rate(block(HARM, path='C:\\x\\a.ps1'), HARM)
        self.assertEqual((len(c.found), len(c.files), c.missed), (1, 1, 0))

    def test_after_an_error_it_goes_on_where_it_was(self):
        made, stop, most = [], threading.Event(), 3

        class Source(Log):
            def __init__(self, channel=PL.PS7, after=None):
                super().__init__()
                self.last, self.state = 'entry 5', ''
                made.append(after)

            def read(self, *a):
                raise OSError('gone')
        c = P.CodeWatch(lambda: True, stop)
        with mock.patch.object(PL, 'ScriptLog', Source), mock.patch.object(PL, 'StartLog', Source), mock.patch.object(P, 'background_thread'), \
                mock.patch.object(stop, 'wait', side_effect=lambda s: len(made) > most and stop.set()):
            c.run()
            self.assertEqual(made, [None] * 3 + ['entry 5'] * 3)
            stop.clear()                                                # switched off by the user: what ran meanwhile is not looked at
            most = 6
            on = iter([False])
            c.enabled = lambda: next(on, True)
            c.run()
        self.assertEqual(made[6:9], [None] * 3)

    def test_a_log_that_cannot_be_read_is_reported(self):
        c = watch(*(Log() for _ in range(3)))
        for log, name, state in zip(c.logs, ('A/Operational', PL.PS7, 'B'), ('disabled', f'error {PL.NO_CHANNEL}', '')):
            log.channel, log.state = name, state
        c.step()
        self.assertEqual(c.unreadable(), '')                            # it may only be for a moment
        c.SILENT = -1
        self.assertIn('"A/Operational" of Windows is switched off', c.unreadable())
        self.assertNotIn(PL.PS7, c.unreadable())                        # PowerShell 7 is not on this PC, or has no log: ordinary
        m = P.Monitor(dict(P.DEFAULTS), lambda e: None)
        m.code = c
        with mock.patch.object(S, 'list_processes', return_value={}), mock.patch.object(P, 'log_event'), \
                self.assertRaisesRegex(P.PartlyWorking, 'switched off'):
            m.poll_processes()
        c.logs[0].state = ''
        c.step()
        self.assertEqual(c.unreadable(), '')

    def test_code_of_a_script_the_user_allowed(self):
        d = _env.work_dir('allowed code')
        self.addCleanup(_env.remove_tree, d)
        p = os.path.join(d, 'mine.ps1')
        for enc in ('utf-8', 'utf-8-sig', 'utf-16'):
            with open(p, 'w', encoding=enc, newline='') as f:
                f.write(f'function A {{\r\n{HARM}\r\n}}\r\n"done"\r\n')
            with mock.patch.object(E, 'allow_items', return_value=[{'kind': 'file', 'path': p, 'sha256': ''}]):
                self.assertTrue(P.allowed_code(p, f'function A {{\n{HARM}\n}}\n"done"\n'), enc)      # the file as a whole
                self.assertTrue(P.allowed_code(p, f'{{\n{HARM}\n}}'), enc)                           # and a function in it
                self.assertFalse(P.allowed_code(p, HARM + '; other'), enc)                           # the name alone does not do
                self.assertFalse(P.allowed_code(p, '\n'), enc)
                c = watch(Log(block(HARM, path=p), block(HARM + '; other', path=p)))
                c.step()
                self.assertEqual([x[1] for x in c.take(c.found)], [HARM + '; other'], enc)
            self.assertFalse(P.allowed_code(p, HARM), enc)                                           # not on the list
        for odd in ('\\\\server\\x\\a.ps1', 'a.ps1', '', 'C:\\no\\such.ps1', d, 'x\0y'):
            with mock.patch.object(E, 'allow_items', return_value=[{'kind': 'folder', 'path': 'C:\\'}]):
                self.assertFalse(P.allowed_code(odd, HARM), odd)


class Commands(unittest.TestCase):
    """CommandWatch notes the number, birth and name of every program."""

    def test_every_program_is_noted_with_its_birth(self):
        w = P.CommandWatch(lambda: True, threading.Event())
        rows = iter([(1,), (1, 50), (1,), (1, 50)])
        born = iter([100, 200])
        w.pids = lambda: next(rows)
        with mock.patch.object(S, 'proc_facts', lambda pid: facts(pid=pid, name='some.exe', path='C:\\Program Files\\some.exe', born=next(born))):
            for _ in range(4):
                w.look()
        self.assertEqual((list(w.seen[50]), list(w.notes)), ([(100, 'some.exe'), (200, 'some.exe')], []))

    def test_an_unknown_program_with_a_file_is_handed_on(self):
        got, w = [], P.CommandWatch(lambda: True, threading.Event())
        w.on_script = got.append
        rows = iter([(), (1, 2, 3, 4)])
        w.pids = lambda: next(rows)
        me = {1: facts(pid=1, name='tool.exe', path=os.path.join(E.HOME, 'tool.exe'), cmd='tool x.py'),
              2: facts(pid=2, name='tool.exe', path=os.path.join(E.HOME, 'tool.exe'), cmd='tool'),
              3: facts(pid=3, name='tool.exe', path='C:\\Program Files\\tool.exe', cmd='tool x.py'),
              4: facts(pid=4, name='python.exe', path='C:\\Program Files\\python.exe', cmd='python x.py')}
        with mock.patch.object(S, 'proc_facts', me.get), mock.patch.object(S, 'proc_where', return_value=('', {})):
            w.look()
            w.look()
        self.assertEqual(sorted((p['pid'], p['other']) for p in got), [(1, True), (4, False)])


@new_tests_only
class Told(TR.Told):
    """What is said, about whom, and when it is not said again."""

    def levels(self):
        return [x[0] for x in self.shown]

    def test_what_was_only_listed_silences_no_alarm(self):
        with TRUST():
            self.ran()
            self.found(LOOSE)
            self.found(START_UP)
            self.assertEqual(self.levels(), ['info', 'info'])
            both = LOOSE + '\n' + START_UP                              # each act was listed, both together are High
            self.assertEqual(C.rate(both)[0], 'high')
            self.found(both)
        self.assertEqual(self.levels(), ['info', 'info', 'high'])

    def test_a_quiet_repeat_covers_only_its_own_level(self):
        for pid in (1, 2):
            self.ran(pid=pid)
            self.found(LOOSE, pid=pid)                                  # Medium: the second one is a quiet repeat
        self.assertEqual(self.levels(), ['medium'])
        self.found(LOOSE + '\n' + START_UP, pid=2)
        self.assertEqual(self.levels(), ['medium', 'high'])
        self.found(LOOSE, pid=2, block='b7')                            # and its own code is not told as new
        self.assertEqual(self.levels(), ['medium', 'high'])

    def test_more_code_of_a_program_that_was_told(self):
        """A harmless-looking first one must not hide what comes after it: that is listed, without another notification."""
        self.ran()
        self.found(HARM)
        self.found(HARM)                                                # the same again
        self.assertEqual(self.levels(), ['high'])
        for i in range(30):
            self.found(f'{HARM}; other {i}', block=f'c{i}')
        self.assertEqual(self.levels(), ['high'] + ['info'] * self.m.MORE_CODE)     # and nobody can fill the list with it
        self.assertIn('other 0', self.shown[1][2])
        self.assertEqual(len(self.popups), 1)

    def test_the_code_of_a_command_that_was_told_is_not_listed(self):
        self.ran()
        self.m.note_said(('pid', 4242, self.born), {t for _, t in C.rate(HARM)[1]}, 'high')
        self.found(HARM)
        self.assertEqual(self.levels(), [])
        self.found(HARM + '; other', block='c1')
        self.assertEqual(self.levels(), ['info'])

    def test_the_same_high_finding_all_day_long(self):
        """Told three times in a day; then it waits for the notification about all of them. Each time is in the list."""
        now = [1000.0]
        self.m.dedup, self.m.listed, self.m.waiting = SG.Dedup(lambda: now[0]), SG.Dedup(lambda: now[0], window=86400), SG.Waiting(lambda: now[0])
        for _ in range(20):
            self.m.say('high', 'powershell.exe ran code that x', what='node.exe\0abc')
            now[0] += 1800
        self.assertEqual((self.levels(), len(self.popups)), (['high'] * 20, 3))
        self.m.say('high', 'powershell.exe ran code that x', what='node.exe\0other')               # another one is told at once
        self.assertEqual(len(self.popups), 4)
        for _ in range(5):
            self.m.say('critical', 'powershell.exe ran code that x', what='node.exe\0abc')
            now[0] += 1800
        self.assertEqual(len(self.popups), 9)                                                       # Critical always is

    def test_a_made_up_file_name_silences_nothing(self):
        p = 'c:\\x\\told.ps1'
        self.m.note_said(('file', p), {t for _, t in C.rate(HARM)[1]}, 'high')
        self.m.told_text[p] = P.plain_lines('first\r\n' + HARM + '\r\nlast')
        self.ran()
        self.found(HARM, path=p.upper())                                # it is in that file: told a moment ago
        self.assertEqual(self.shown, [])
        self.found(HARM + '; other', path=p, pid=5)                     # it is not
        self.assertEqual(self.levels(), ['high'])

    def test_a_number_that_belonged_to_a_program_nobody_knows_about(self):
        """The one that ran the code ended at once; the noted one with this number ended long before."""
        w = P.CommandWatch(lambda: True, threading.Event())
        self.m.commands = w
        with TRUST():
            self.ran()
            w.seen[4242] = ((self.born, 'powershell.exe'), (self.born + 5 * 10**7, 'other.exe'))
            self.found(LOOSE)
            (level, title, detail), = self.shown
            self.assertEqual((level, title.split(' ran ')[0]), ('medium', 'other.exe'))
            self.assertIn('the program has already ended', detail)
            self.assertNotIn('node.exe', detail)
            self.found(LOOSE + ' ', when=991.0)                         # older code is still of the older one
        self.assertIn('powershell.exe ran', self.shown[1][1])

    def test_the_shell_and_the_powershell_in_it_are_one(self):
        cmd = facts(pid=8, ppid=9, name='cmd.exe', path='C:\\Windows\\System32\\cmd.exe', cmd=f'cmd /c "powershell -Command {HARM}"', born=self.born - 2)
        ps = facts(ppid=8, cmd=f'"C:\\x\\powershell.exe" -Command {HARM}', born=self.born)
        for p, parents in ((cmd, {9: self.node}), (ps, {8: dict(cmd, cmd=''), 9: self.node})):
            self.m.note_ran(p, parents)
            self.m.judge_command(p, parents)
        self.assertEqual(self.levels(), ['high'])
        other = dict(ps, pid=5000, cmd=ps['cmd'] + ' ; other words')    # another command of the same shell
        self.m.note_ran(other, {8: dict(cmd, cmd=''), 9: self.node})
        self.m.judge_command(other, {8: dict(cmd, cmd=''), 9: self.node})
        self.assertEqual(self.levels(), ['high', 'high'])

    def test_the_code_found_before_its_command_is_judged(self):
        ps = facts(ppid=9, cmd=f'"C:\\x\\powershell.exe" -Command {HARM}', born=self.born)
        self.m.note_ran(ps, {9: self.node})
        self.found()
        self.m.judge_command(ps, {9: self.node})
        self.assertEqual(self.levels(), ['high'])
        self.m.judge_command(dict(ps, cmd=ps['cmd'] + '\n' + START_UP), {9: self.node})       # one that does more is told
        self.assertEqual(self.levels(), ['high', 'high'])

    def test_a_missed_start_with_the_number_of_an_older_program(self):
        for old in (facts(name='cmd.exe', cmd='cmd /c dir', born=self.born - 9 * 10**10), facts(cmd='powershell -c 1', born=self.born - 9 * 10**10)):
            self.shown.clear()
            self.m.said_why = None
            self.m.dedup.last.clear()
            self.m.ran = None
            self.m.note_ran(old, {})
            self.start(f'powershell -Command "{HARM}"')
            self.assertEqual(self.levels(), ['high'], old['name'])

    def test_code_of_a_missed_start_is_not_blamed_on_an_older_program(self):
        for cmd, who in (('powershell -c other', 'PowerShell ran'), ('powershell   -c "x"', 'powershell.exe ran')):
            self.shown.clear()
            self.m.dedup.last.clear()
            self.m.ran, self.m.said_why = None, None
            self.ran(cmd=cmd)
            self.m.code = c = watch(Log(block(LOOSE, when=1000.5)), Log(), Log(PL.Start(1, 1000.0, 4242, 'ConsoleHost', 'powershell -c x')))
            c.step()
            with TRUST():
                self.m.judge_code()
            self.assertTrue(self.shown[0][1].startswith(who), self.shown)
            self.assertEqual(self.levels(), ['medium' if who[0] == 'P' else 'info'])       # and not lowered for its launcher

    def test_a_start_that_nobody_saw_says_so(self):
        self.start(f'powershell -Command "{HARM}"')
        self.assertTrue(self.shown[0][1].startswith('The PowerShell log says: '), self.shown)
        self.start(f'powershell -Command "{HARM} "')                    # and once is enough
        self.assertEqual(len(self.shown), 1)

    def test_a_flood_of_made_up_starts(self):
        c = self.m.code = watch()
        with mock.patch.object(self.m, 'judge_engine') as judge:
            for i in range(3000):
                c.keep(c.started, (i, 'x'), PL.Start(i, 1000.0, i, 'ConsoleHost', 'x'))
            for i in range(3):
                self.m.judge_code()
        self.assertEqual(judge.call_count, 2 * self.m.STARTS)           # (the first round only takes them)
        self.assertGreater(c.missed + len(self.m.starts), 0)
        for i in range(100):
            self.start(f'powershell -Command "{HARM} {i}"', pid=10_000 + 4 * i)
        self.assertEqual(self.levels().count('high'), self.m.UNSEEN)

    def test_a_medium_start_is_told_although_nobody_knows_who_did_it(self):
        self.start('powershell -Command "' + LOOSE.replace('"', "'") + '"')
        self.assertEqual(self.levels(), ['medium'])

    def test_powershell_under_another_name(self):
        exe = os.path.join(E.HOME, 'tool.exe')
        p = facts(name='tool.exe', path=exe, cmd=f'"{exe}" -Command {HARM}', born=self.born)
        self.live[4242] = p
        self.start(f'{exe} -Command {HARM}')
        self.assertEqual(self.levels(), ['high'])
        self.assertIn('tool.exe (PowerShell under another name)', self.shown[0][1])
        self.assertEqual([p.get('runs') for p in self.m.script_starts], ['powershell'])

    def test_what_was_not_checked_names_the_program(self):
        self.m.code = c = watch()
        self.live[77] = facts(pid=77, name='noisy.exe', born=5)
        c.backlog.dropped = collections.Counter({77: 40, 5: 2})
        self.m.judge_code()
        (level, title, detail), = self.shown
        self.assertEqual((level, self.popups), ('info', []))
        self.assertIn('42 pieces', title)
        self.assertIn('noisy.exe (PID 77)', detail)

    def test_the_loop_opens_no_file(self):
        """Another program can hold a file for as long as it likes: only the threads for files open them."""
        self.m.code = c = watch(Log(block(LOOSE, path=os.path.join(E.HOME, 'x.ps1'))))
        c.step()
        with mock.patch.object(E, 'open_shared', side_effect=AssertionError('opened')), mock.patch.object(P.ransom, 'open_shared', side_effect=AssertionError):
            self.m.judge_code()
        p, = self.m.script_starts
        self.assertEqual(p['files'], [(os.path.join(E.HOME, 'x.ps1'), 'ps1')])

    def test_a_program_that_code_loads_into_memory_is_scanned(self):
        d = _env.work_dir('loaded')
        self.addCleanup(_env.remove_tree, d)
        p = os.path.join(d, 'x.bin')
        with open(p, 'wb') as f:
            f.write(b'MZ')
        self.m.code = c = watch()
        for _ in range(3):
            c.keep(c.loaded, p.lower(), p)
            c.keep(c.loaded, 'c:\\windows\\x.dll', 'C:\\Windows\\x.dll')
            self.m.judge_code()
        self.assertEqual([x for x, _ in self.m.scan_q], [p])

    def test_the_second_of_two_commands_with_other_variables(self):
        w = self.m.commands = P.CommandWatch(lambda: True, threading.Event())
        for i, v in enumerate(('harmless', 'harm', 'harm')):
            w.notes.append((facts(cmd='cmd /c %X%', name='cmd.exe', pid=50 + i, ppid=4, vars={'x': v}), {}))
        with mock.patch.object(self.m, 'judge_command') as judge:
            self.m.judge_commands({})
        self.assertEqual([x[0][0]['vars']['x'] for x in judge.call_args_list], ['harmless', 'harm'])


@new_tests_only
class Scripts(TS.Flow):
    """Script files: every version is judged, once, and told once."""

    def me(self, **more):
        return dict({'pid': 1, 'ppid': 0, 'name': 'cmd.exe', 'path': '', 'cmd': '', 'born': 5}, **more)

    def titles(self):
        return [e['title'] for e in self.shown if e['level'] != 'info']

    def test_each_version_is_judged_although_the_name_is_the_same(self):
        for text in ('rem worse-test', '@echo 1', '@echo 2'):
            self.m.take_script(self.write('a.bat', text), 'bat', 'cmd.exe', '', self.me())
        self.rate_all()
        self.assertEqual(len(self.titles()), 1)

    def test_size_and_time_put_back(self):
        p = self.write('a.bat', '@echo hello123\r\n')
        st = os.stat(p)
        self.run_script(p)
        self.write('a.bat', 'rem worse-test\r\n'.ljust(st.st_size)[:st.st_size])
        os.utime(p, ns=(st.st_atime_ns, st.st_mtime_ns))
        self.assertEqual((os.stat(p).st_size, os.stat(p).st_mtime_ns), (st.st_size, st.st_mtime_ns))
        if not E.file_usn(p):
            self.skipTest('this drive has no change numbers')
        self.run_script(p)
        self.assertEqual(len(self.titles()), 1)

    def test_another_program_that_starts_it_is_told_for_itself(self):
        """A launcher the user trusts makes a Medium script an entry in the list. Another program does not get that."""
        tool = lambda n: {2: {'pid': 2, 'ppid': 0, 'name': n, 'path': f'C:\\Program Files\\t\\{n}', 'cmd': '', 'born': 4}}
        p = self.write('a.bat', f'rem {TS.WORD}')
        with TRUST(), mock.patch.object(S, 'embedded_signer', lambda x: 'Maker Ltd' if 'good' in x else ''):
            for pid, n in ((11, 'good.exe'), (12, 'good.exe'), (13, 'other.exe')):
                self.m.take_script(p, 'bat', 'cmd.exe', '', self.me(pid=pid, ppid=2, parents=tool(n)))
                self.rate_all()
        self.assertEqual([e['level'] for e in self.shown], ['info', 'medium'])

    def test_big_files_do_not_push_a_small_one_out(self):
        self.m.TEXT_MAX = (100, 5000, 1000, 1 << 20)
        self.m.take_script(self.write('a.bat', 'rem worse-test'), 'bat', 'cmd.exe')
        for i in range(20):
            self.m.take_script(self.write(f'big{i}.bat', f'rem {i} ' * 500), 'bat', 'cmd.exe')
        self.rate_all()
        self.assertEqual(len(self.titles()), 1)
        self.assertTrue(any('not checked: too many at once' in x[0][1] for x in P.log_event.call_args_list))
        self.m.TEXT_MAX = (100, 1 << 20, 1000, 1 << 20)                 # one that was pushed out is checked at its next start
        with mock.patch.object(self.m, 'scan_script', wraps=self.m.scan_script) as scan:
            for i in range(20):
                self.m.take_script(os.path.join(self.d, f'big{i}.bat'), 'bat', 'cmd.exe')
            self.rate_all()
        self.assertGreater(scan.call_count, 10)

    def test_of_a_big_file_both_ends_are_rated(self):
        self.m.TEXT_MAX = (100, 1 << 20, 1000, 1 << 20)
        for i, text in enumerate(('worse-test' + 'x' * 9000, 'x' * 9000 + 'worse-test', 'x' * 9001 + 'worse-test')):
            for enc in ('utf-8', 'utf-16'):
                p = os.path.join(self.d, f'{i}{enc}.bat')
                with open(p, 'w', encoding=enc, newline='') as f:
                    f.write(text)
                with mock.patch.object(E, 'scan_files', return_value=iter(())):     # (the scan reads all of it)
                    self.run_script(p)
        self.assertEqual(len(self.titles()), 6)
        for size in (0, 1, 999, 1000, 1999, 2000):                      # of others nothing is left out
            data = os.urandom(size)
            with open(p, 'wb') as f:
                f.write(data)
            self.assertEqual(self.m.read_script(p), (data, P.hashlib.sha256(data).hexdigest(), size))

    def test_code_and_file_of_one_program_are_told_once(self):
        p = self.write('a.ps1', 'worse-test\r\n')
        why = [(50, 'has the bad word of this test')]
        with mock.patch.object(S, 'proc_facts', return_value=None):
            for code_first in (True, False):
                self.shown.clear()
                self.m.said_why, self.m.told_text, pid = None, {}, 100 + code_first
                self.m.dedup.last.clear()
                self.m.forget_checked()
                me = facts(pid=pid, name='powershell.exe', ppid=0, born=7)
                self.m.note_ran(me, {})
                steps = [lambda: self.m.judge_block(block('worse-test', pid=pid, path=p), 'worse-test', 'k', 'high', why),
                         lambda: (self.m.take_script(p, 'ps1', 'powershell.exe', '', me), self.rate_all())]
                for step in steps if code_first else steps[::-1]:
                    step()
                self.assertEqual(len(self.titles()), 1, code_first)
                # with the code first the file is still listed, so that it can be put into quarantine
                self.assertEqual([e['level'] for e in self.shown], ['high', 'info'] if code_first else ['high'])

    def test_what_is_told_of_a_file_from_the_log(self):
        self.m.start_script(dict(self.me(name='powershell.exe'), parents={}, files=[(self.write('m.psm1', 'worse-test'), 'ps1')]))
        self.m.take_started(self.m.script_starts.popleft())
        self.rate_all()
        self.assertTrue(self.titles()[0].startswith('powershell.exe loaded m.psm1'))

    def test_files_named_in_the_log_must_be_scripts_in_reach_of_programs(self):
        ps1 = self.write('m.txt', 'worse-test')
        for f in (ps1, '\\\\srv\\x\\a.ps1', 'C:\\Windows\\a.ps1', self.d, 'x', ''):
            self.m.take_started(dict(self.me(), parents={}, files=[(f, 'ps1')]))
        self.assertFalse(self.m.script_q)

    def test_a_signature_counts_for_the_file_it_was_checked_on(self):
        p = self.write('a.bat', f'rem {TS.WORD}')
        real = E.scan_files

        def signed(paths, *a, **k):
            for r in real(paths, *a, **k):
                r.update(signed_valid=True, level='low')
                yield r
        with mock.patch.object(E, 'scan_files', signed):
            self.run_script(p)
            self.assertEqual(self.shown, [])
            self.m.take_script(self.write('b.bat', 'rem worse-test'), 'bat', 'cmd.exe')
            self.write('b.bat', '@echo signed now')
            self.rate_all()
        self.assertEqual(len(self.titles()), 1)

    def test_an_allowed_file_put_in_its_place_does_not_help(self):
        self.m.take_script(self.write('a.bat', 'rem worse-test'), 'bat', 'cmd.exe')
        self.write('a.bat', '@echo allowed')
        sha = P.hashlib.sha256(b'@echo allowed').hexdigest()
        with mock.patch.object(E, 'allow_items', return_value=[{'kind': 'file', 'path': 'C:\\other.bat', 'sha256': sha}]):
            self.rate_all()
        self.assertEqual(len(self.titles()), 1)

    def test_the_style_of_a_powershell_script_alone_is_nothing(self):
        odd = E.new_result('script')
        odd.update(level='medium', score=25, sha256='0' * 64, reasons=[(25, 'heavily disguised code (x)', True)], name='a.ps1', path='a.ps1')
        with mock.patch.object(C, 'rate_file', return_value=odd):
            self.run_script(self.write('a.ps1', 'x'), 'ps1', 'powershell.exe')
            self.assertEqual(self.shown, [])
            self.run_script(self.write('a.bat', 'x'))                   # of a batch file Windows keeps no record: it counts
        self.assertEqual(len(self.titles()), 1)

    def test_scripts_of_one_program_are_told_together(self):
        self.m.settings['notify'] = True
        P.toast.reset_mock()
        with mock.patch.object(P, 'was_told', return_value=False), mock.patch.object(P, 'quiet_now', return_value=False):
            for i in range(30):
                p = self.me(pid=100 + i, ppid=2, parents={2: {'pid': 2, 'ppid': 0, 'name': 'tool.exe', 'path': 'C:\\t\\tool.exe', 'cmd': '', 'born': 4}})
                self.m.take_script(self.write(f'{i}.bat', f'rem {TS.WORD} {i}'), 'bat', 'cmd.exe', '', p)
                self.rate_all()
                self.m.tell_waiting()
        self.assertEqual(len(self.titles()), 30)                        # all are listed
        self.assertLessEqual(P.toast.call_count, 4)

    def test_one_that_could_not_be_read_is_read_again(self):
        p = self.write('a.bat', 'rem worse-test')
        with mock.patch.object(E, 'open_shared', side_effect=PermissionError(13, 'held')):
            self.m.take_script(p, 'bat', 'cmd.exe', '', self.me(cmd='cmd /c a.bat'))
            self.rate_all()
        self.assertEqual(self.titles(), [])
        for row in list(self.m.retry_due):
            self.m.retry_due[row] = (0, *self.m.retry_due[row][1:])
        self.m.poll_retries()
        self.m.take_started(self.m.script_starts.popleft())
        self.rate_all()
        self.assertEqual(len(self.titles()), 1)
        self.assertIn('cmd /c a.bat', self.shown[-1]['detail'])

    def test_one_that_was_deleted_before_it_could_be_read_is_written_down(self):
        p = self.write('a.bat', 'rem worse-test')
        with mock.patch.object(E, 'open_shared', side_effect=PermissionError(13, 'held')):
            self.m.take_script(p, 'bat', 'cmd.exe', '', self.me())
            self.rate_all()
        os.remove(p)
        self.m.retry_due = {k: (0, *v[1:]) for k, v in self.m.retry_due.items()}
        self.m.poll_retries()
        self.assertIn('is gone and could not be read', P.log_event.call_args[0][1])

    def test_a_script_that_the_same_line_first_writes(self):
        p, me = os.path.join(self.d, 'new.bat'), self.me(cmd=f'cmd /c copy x "{os.path.join(self.d, "new.bat")}" & "{os.path.join(self.d, "new.bat")}"')
        self.m.LOOK_AGAIN = self.m.LOOK_SOON = 0
        with mock.patch.object(S, 'missing_files', lambda p_: [] if os.path.exists(p) else [p]), mock.patch.object(S, 'proc_created', return_value=5):
            self.m.take_started(me)
            self.assertEqual((len(self.m.script_q), len(self.m.awaited)), (0, 1))
            self.write('new.bat', 'rem worse-test')
            self.m.look_again()
            self.rate_all()
            self.assertEqual(len(self.titles()), 1)
            self.write('new.bat', '@echo and changed')                  # still running: it can change
            self.m.look_again()
            self.assertEqual(len(self.m.script_q), 1)
        with mock.patch.object(S, 'proc_created', return_value=None):   # ended
            self.write('new.bat', '@echo and changed again')
            self.m.look_again()
        self.assertEqual((len(self.m.script_q), self.m.awaited), (2, []))

    def test_really_one_that_the_same_line_first_writes(self):
        """The whole way with a real cmd, 5 times."""
        with mock.patch.object(P, 'background_thread'):
            self.m.keep_watching_commands()
            self.addCleanup(self.m.stop)
            while not self.m.commands.known:
                time.sleep(0.05)
            for i in range(5):
                src = self.write(f's{i}.txt', f'@rem worse-test {i}\r\n@ping -n 2 -w 100 127.0.0.1 >nul\r\n')
                subprocess.run(f'cmd.exe /d /c copy /y "{src}" n{i}.bat & .\\n{i}.bat', cwd=self.d, **TS.HIDDEN)
            end = time.time() + 10
            while len(self.m.script_q) < 5 and time.time() < end:
                time.sleep(0.05)
        self.rate_all()
        self.assertGreaterEqual(len({e['path'] for e in self.shown}), 4)        # (a busy PC can miss one)

    def test_scripts_and_files_take_turns(self):
        order = []
        for i in range(4):
            self.m.queue_scan(f'C:\\x\\{i}.exe', 'New file')
            self.m.take_script(self.write(f'{i}.bat', str(i)), 'bat', 'cmd.exe')
        note = lambda kind: (order.append(kind), len(order) > 7 and self.m.stop_ev.set())
        with mock.patch.object(self.m, 'scan_one', lambda p, w: note('file')), mock.patch.object(P, 'background_thread'), \
                mock.patch.object(self.m, 'scan_script', lambda x: note('script')):
            t = threading.Thread(target=self.m._scan_loop, daemon=True)
            t.start()
            t.join(5)
            self.m.stop()
        self.assertEqual(order[:8], ['script', 'file'] * 4)

    def test_a_thread_that_is_stuck_on_one_file_is_reported(self):
        for thread, name in (('scripts', 'processes'), ('scan', 'files')):
            self.m.awake_from = time.monotonic() - 10_000
            self.m.looked = time.monotonic()
            self.m.busy = {thread: ('x.iso', time.monotonic() - 5)}
            self.assertTrue(self.m.status()['checks'][name]['ok'])
            self.m.busy = {thread: ('x.iso', time.monotonic() - 1000)}
            c = self.m.status()['checks'][name]
            self.assertEqual((c['ok'], 'x.iso' in c['error']), (False, True))

    def test_a_script_that_exists_only_online_is_not_downloaded(self):
        p = self.write('a.bat')
        st = mock.Mock(st_file_attributes=0x400020, st_size=5, st_mtime_ns=1)
        with mock.patch.object(P.os, 'stat', return_value=st), mock.patch.object(E, 'open_shared', side_effect=AssertionError):
            self.assertEqual(self.m.take_script(p, 'bat', 'cmd.exe'), 'not here')


if __name__ == '__main__':
    unittest.main()
