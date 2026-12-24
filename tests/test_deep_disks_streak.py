# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Riza Karlsen
"""Files inside a disk image that were passed over without a word (small FAT32 volumes, files Windows keeps compressed,
files with several names, folders and file tables only partly read), a whole PDF called damaged, and the rules of the
daily-check streak: once a day, and what a wrong clock may and may not do to it.

The disk images are a few sectors written by hand and are checked in memory; nothing is mounted or run. The streak
tests use a record in a temporary folder and made-up times: the PC's clock and Windows' log are not used."""
import datetime
import io
import random
import struct
import subprocess
import unittest
import zlib
from unittest import mock

from tests import _env
from tests import test_more_containers as C
import diskimage as D
import engine as E
import filecheck as F
import streak as S

BAD, GOOD = C.BAD.encode(), C.GOOD
RISKY = C.RISKY


def rate(disk, kind=0x07, name='disk.vhd'):
    """What a scan says about a fixed .vhd with this volume on it (in memory)."""
    data = C.vhd_fixed(C.mbr(disk, kind))
    r = E.new_result(name, len(data))
    E.analyze_blob(r, name, data, E.new_ctx(), 0)
    E.finalize(r)
    return r


def names(disk, kind=0x07):
    files, notes = D.files_in(C.vhd_fixed(C.mbr(disk, kind)))
    return [f[0] for f in files], notes


class Base(unittest.TestCase):
    def found(self, disk, member='run.bat', kind=0x07):
        r = rate(disk, kind)
        self.assertIn(f'contains "{member}"', C.why(r))
        self.assertIn(r['level'], RISKY)
        return r

    def clean(self, disk, kind=0x07):
        r = rate(disk, kind)
        self.assertEqual(r['level'], 'low', C.why(r))
        self.assertFalse(r.get('incomplete'), C.why(r))

    def unsure(self, disk, kind=0x07):
        r = rate(disk, kind)
        self.assertTrue(r.get('incomplete'), C.why(r))
        return r


# ----------------------------------------------------------------------------- FAT
def fat32_volume(files, clusters):
    """A FAT32 volume with 512-byte clusters; each file is one cluster."""
    boot = bytearray(512)
    boot[0:3], boot[3:11] = b'\xeb\x58\x90', b'MSDOS5.0'
    table = -(-(clusters + 2) * 4 // 512)
    struct.pack_into('<HBHBHHBH', boot, 11, 512, 1, 32, 1, 0, 0, 0xf8, 0)
    struct.pack_into('<III', boot, 32, 32 + table + clusters, table, 0)
    struct.pack_into('<I', boot, 44, 2)
    boot[510:512] = b'\x55\xaa'
    fat, heap, root, c = bytearray(table * 512), bytearray(clusters * 512), b'', 3
    struct.pack_into('<III', fat, 0, 0x0ffffff8, 0x0fffffff, 0x0fffffff)
    for k, (name, body) in enumerate(files.items(), 1):
        root += C._fat_entries(name, k, 0x20, c, len(body))
        struct.pack_into('<I', fat, 4 * c, 0x0fffffff)
        assert len(body) <= 512
        heap[(c - 2) * 512:(c - 2) * 512 + len(body)] = body
        c += 1
    assert len(root) <= 512
    heap[0:len(root)] = root
    return bytes(boot) + bytes(31 * 512) + bytes(fat) + bytes(heap)


class Fat(Base):
    def test_a_fat32_volume_with_few_clusters_is_read(self):
        for clusters in (2000, 5000, 66000):
            self.found(fat32_volume({'readme.txt': GOOD, 'run.bat': BAD}, clusters), kind=0x0c)
            self.clean(fat32_volume({'readme.txt': GOOD, 'notes.txt': GOOD}, clusters), kind=0x0c)


# ----------------------------------------------------------------------------- exFAT
def exfat_with_deleted(files, deleted, end=True):
    """The root folder starts with this many deleted entries, then the files (one cluster each)."""
    boot = bytearray(512)
    boot[0:3], boot[3:11] = b'\xeb\x76\x90', b'EXFAT   '
    csz = 65536
    root = bytes([0x05]) + bytes(31)
    root = bytearray(root * deleted)
    bodies = []
    n_root = -(-(deleted + 3 * len(files) + (1 if end else 0)) * 32 // csz)
    for name, body in files.items():
        f, s, nm = bytearray(32), bytearray(32), bytearray(32)
        f[0], f[1] = 0x85, 2
        s[0], s[1], s[3] = 0xc0, 3, len(name)
        struct.pack_into('<Q', s, 8, len(body))
        struct.pack_into('<IQ', s, 20, 2 + n_root + len(bodies), len(body))
        nm[0] = 0xc1
        nm[2:2 + 2 * len(name)] = name.encode('utf-16-le')
        root += f + s + nm
        bodies.append(C.pad(body, csz))
    total = n_root + len(bodies)
    struct.pack_into('<IIIII', boot, 80, 128, 1, 256, total, 2)
    boot[108], boot[109], boot[110], boot[510:512] = 9, 7, 1, b'\x55\xaa'
    fat = bytearray(512)
    for c in range(2, 2 + n_root):
        struct.pack_into('<I', fat, 4 * c, c + 1 if c + 1 < 2 + n_root else 0xffffffff)
    head = bytes(boot) + bytes(127 * 512) + bytes(fat) + bytes(127 * 512)
    return head + C.pad(root, csz) + b''.join(bodies)


class Exfat(Base):
    def test_files_after_deleted_entries_are_found(self):
        self.found(exfat_with_deleted({'run.bat': BAD}, 100))

    def test_a_folder_too_large_to_read_is_said_to_be(self):
        r = self.unsure(exfat_with_deleted({'run.bat': BAD}, D.DIR_BYTES // 32 + 10))
        self.assertIn(D.NOTE_BIG_FOLDER, C.why(r))

    def test_large_folders_that_were_read_to_the_end_get_no_note(self):
        self.clean(exfat_with_deleted({'readme.txt': GOOD}, 100000))
        # exactly as large as the limit, and full: there is no end mark, but there is nothing after it either
        self.assertEqual(names(exfat_with_deleted({'readme.txt': GOOD}, D.DIR_BYTES // 32 - 3, end=False)), (['readme.txt'], []))


# ----------------------------------------------------------------------------- NTFS
def with_records(volume, recs):
    v = bytearray(volume)
    for n, rec in recs.items():
        v[4 * 512 + n * 1024:4 * 512 + (n + 1) * 1024] = rec
    return bytes(v)


def name_attr(name, parent=5, space=3):
    b = bytearray(C._ntfs_name(parent, name))
    b[65] = space
    return C._ntfs_attr(0x30, bytes(b))


def data_attr(body):
    return C._ntfs_attr(0x80, body)


def side_stream(name, body):
    nm = name.encode('utf-16-le')
    at = 24 + len(C.pad(nm, 8))
    return struct.pack('<IIBBHHHIHH', 0x80, at + len(C.pad(body, 8)), 0, len(name), 24, 0, 0, len(body), at, 0) \
        + C.pad(nm, 8) + C.pad(body, 8)


def extension(n, owner, attrs):
    rec = bytearray(C._ntfs_record(n, 1, attrs))
    struct.pack_into('<Q', rec, 32, owner | 1 << 48)
    return bytes(rec)


STD = C._ntfs_attr(0x10, bytes(48))
PLAIN = C.ntfs_volume({'readme.txt': GOOD})             # readme.txt is record 17


class Ntfs(Base):
    def squeezed(self, name, *marks, real=600):
        hole = bytes([0x01, 2])                         # two clusters that are not stored
        body = C._ntfs_attr(0x80, runs=hole, real=real, flags=0x8000)
        return with_records(PLAIN, {18: C._ntfs_record(18, 1, [STD, name_attr(name), body, *marks])})

    def test_a_file_windows_keeps_compressed_is_said_to_be_unread(self):
        link = C._ntfs_attr(0xc0, struct.pack('<IHH', 0x80000017, 16, 0) + bytes(16))
        stream = side_stream('WofCompressedData', b'packed')
        for marks in ((link,), (stream,), (stream, link)):
            r = self.unsure(self.squeezed('run.bat', *marks))
            self.assertIn('could not open "run.bat"', C.why(r))

    def test_the_mark_may_be_in_another_record_of_the_file(self):
        v = with_records(self.squeezed('run.bat'), {19: extension(19, 18, [side_stream('WofCompressedData', b'packed')])})
        self.assertIn('could not open "run.bat"', C.why(self.unsure(v)))

    def test_other_sparse_files_links_and_side_streams_are_left_alone(self):
        other = C._ntfs_attr(0xc0, struct.pack('<IHH', 0xa000000c, 16, 0) + bytes(16))
        for marks in ((), (other,), (side_stream('Zone.Identifier', b'[ZoneTransfer]'),)):
            self.clean(self.squeezed('log.txt', *marks))

    def test_every_name_of_a_file_is_listed(self):
        for order in (('run.bat', 'z.txt'), ('z.txt', 'run.bat')):
            v = with_records(PLAIN, {18: C._ntfs_record(18, 1, [STD, name_attr(order[0], space=0), name_attr(order[1], 16, 0),
                                                                data_attr(BAD)])})
            listed, notes = names(v)
            self.assertEqual((sorted(listed), notes), (sorted(['readme.txt', order[0], 'docs/' + order[1]]), []))
            self.found(v, 'run.bat' if order[0] == 'run.bat' else 'docs/run.bat')

    def test_a_file_with_two_names_counts_once(self):
        def of(*nms):
            return rate(with_records(PLAIN, {18: C._ntfs_record(18, 1, [STD, *(name_attr(n, space=0) for n in nms), data_attr(BAD)])}))
        one, two = of('run.bat'), of('run.bat', 'again.bat')
        self.assertEqual((two['score'], two['level'], len(two['members'])), (one['score'], one['level'], 1))
        both = rate(C.ntfs_volume({'run.bat': BAD, 'again.bat': BAD}))      # two files are still two
        self.assertEqual(len(both['members']), 2)
        # a name under which it could not all be checked is still said
        real = E.analyze_blob

        def partly(r, name, *a, **k):
            real(r, name, *a, **k)
            if name == 'z.vbs':
                r['score'], r['incomplete'] = 0, True
        with mock.patch.object(E, 'analyze_blob', partly):
            self.assertIn('could not check all of', C.why(of('run.bat', 'z.vbs')))

    def test_a_name_in_another_record_of_the_file_is_found(self):
        v = with_records(PLAIN, {18: C._ntfs_record(18, 1, [STD, data_attr(BAD)]), 19: extension(19, 18, [name_attr('run.bat')])})
        self.found(v)

    def test_the_short_name_is_used_only_when_there_is_no_other(self):
        both = [name_attr('MEETIN~1.TXT', space=2), name_attr('Meeting notes.txt', space=1)]
        for attrs in (both, both[::-1]):
            v = with_records(PLAIN, {18: C._ntfs_record(18, 1, [STD, *attrs, data_attr(GOOD)])})
            self.assertEqual(names(v), (['readme.txt', 'Meeting notes.txt'], []))
            self.clean(v)
        v = with_records(PLAIN, {18: C._ntfs_record(18, 1, [STD, both[0], data_attr(GOOD)])})
        self.assertEqual(names(v), (['readme.txt', 'MEETIN~1.TXT'], []))

    def test_a_file_without_a_name_is_mentioned(self):
        v = with_records(PLAIN, {18: C._ntfs_record(18, 1, [STD, data_attr(BAD)])})
        self.assertEqual(names(v), (['readme.txt'], [D.NOTE_DAMAGED]))
        v = with_records(PLAIN, {18: C._ntfs_record(18, 1, [STD])})     # reserved: no name and no contents
        self.assertEqual(names(v), (['readme.txt'], []))

    def test_folders_that_contain_each_other_end(self):
        v = with_records(PLAIN, {18: C._ntfs_record(18, 3, [name_attr('a', 19)]), 19: C._ntfs_record(19, 3, [name_attr('b', 18)]),
                                 20: C._ntfs_record(20, 1, [STD, name_attr('x.txt', 18), data_attr(GOOD)])})
        listed, _ = names(v)
        self.assertEqual(len(listed), 2)
        self.assertTrue(listed[1].endswith('b/a/x.txt'))

    def test_a_file_table_only_partly_found_is_said_to_be(self):
        v = C.ntfs_volume({'readme.txt': GOOD, 'run.bat': BAD})
        self.found(v)
        table = C._ntfs_record(0, 1, [name_attr('$MFT'), C._ntfs_attr(0x80, runs=b'\x11\x24\x04', real=24 * 1024)])
        r = self.unsure(with_records(v, {0: table}))
        self.assertIn(D.NOTE_DAMAGED, C.why(r))


# ----------------------------------------------------------------------------- PDF
def locked_pdf(rnd, order=(0, 1), length=b'128'):
    """A whole PDF with an encryption dictionary, before or after the one stream it has."""
    body = zlib.compress(rnd.randbytes(20000))
    objs = [b'<< /Filter /Standard /V 2 /R 3 /Length %s /P -44 >>\nendobj\n' % length,
            b'<< /Length %d /Filter /FlateDecode >>\nstream\n' % len(body) + body + b'\nendstream\nendobj\n']
    out, at = b'%PDF-1.7\n', []
    for i, k in enumerate(order, 1):
        at.append(len(out))
        out += b'%d 0 obj\n' % i + objs[k]
    start = out.index(body) + 3000
    return out + b'xref\n0 3\n0000000000 65535 f \n' + b''.join(b'%010d 00000 n \n' % a for a in at) \
        + b'trailer\n<< /Size 3 >>\nstartxref\n%d\n%%%%EOF\n' % len(out), start


class Pdf(unittest.TestCase):
    def test_a_password_protected_pdf_is_whole(self):
        rnd = random.Random(7)
        for order in ((0, 1), (1, 0)):
            self.assertEqual(F.broken('pdf', io.BytesIO(locked_pdf(rnd, order)[0])), '', order)

    def test_a_damaged_one_is_still_noticed(self):
        rnd = random.Random(8)
        for order in ((0, 1), (1, 0)):
            b, at = locked_pdf(rnd, order)
            end = b.index(b'\nendstream')
            b = b[:at] + rnd.randbytes(end + 200 - at) + rnd.randbytes(6000) + b[end + 200:]
            self.assertTrue(F.broken('pdf', io.BytesIO(b)), order)


# ----------------------------------------------------------------------------- the streak
UTC = datetime.timezone.utc
ZONE = 'UTC'
NYC = 'Eastern Standard Time'
DAY = datetime.timedelta(days=1)
HOUR = datetime.timedelta(hours=1)
T0 = datetime.datetime(2026, 3, 2, 20, 0, tzinfo=UTC)


class Streak(unittest.TestCase):
    """now is handed in, the uptime counter follows it, and Windows' log is a list."""
    def setUp(self):
        self.now, self.up, self.log, self.rid, self.log_ok = T0, 1000.0, [], 0, True

        def changes(after, timeout=15):
            if not self.log_ok:
                return [], after, False
            new = [c for c in self.log if c[0] > after]
            return new, max([after] + [c[0] for c in new]), True
        for target, value in (('now_utc', lambda: self.now), ('uptime', lambda: self.up), ('clock_changes', changes),
                              ('newest_event_id', lambda: self.rid), ('_boot_id', lambda: 7)):
            p = mock.patch.object(S, target, value)
            p.start()
            self.addCleanup(p.stop)
        self.dir = _env.work_dir('streak')
        self.led = S.Ledger(self.dir)

    def event(self, moved, by_sync, new=None):
        self.rid += 1
        self.log.append((self.rid, float(moved), by_sync, 'tool.exe', new or self.now))

    def check(self, tz=ZONE, finished=True, tasks=('quick',), minutes=5):
        tok = self.led.begin(tz, self.now)
        self.now += datetime.timedelta(minutes=minutes)
        self.up += minutes * 60
        return self.led.finish(tok, finished, tasks, self.now)

    def days(self, n):
        for i in range(n):
            if i:
                self.now += DAY - datetime.timedelta(minutes=5)
            self.assertTrue(self.check()['counted'])

    def shown(self):
        s = self.led.status(self.now)
        return s['days'], s['best']

    # -- once a day
    def test_one_check_a_day_counts(self):
        self.days(1)
        self.assertEqual(self.shown(), (1, 1))
        self.assertFalse(self.led.can_start(self.now)[0])
        again = self.check()
        self.assertFalse(again['counted'])
        self.assertIn('already done', again['why'])
        midnight = datetime.datetime(2026, 3, 3, tzinfo=UTC)
        self.assertEqual(self.led.next_open(), midnight)
        self.assertFalse(self.led.can_start(midnight - datetime.timedelta(seconds=1))[0])
        self.assertTrue(self.led.can_start(midnight)[0])
        self.now = midnight
        self.assertTrue(self.check()['counted'])
        self.assertEqual(self.shown(), (2, 2))

    def test_a_missed_day_starts_again_and_the_best_stays(self):
        self.days(3)
        self.now += DAY
        self.assertEqual(self.shown(), (3, 3))              # the day after the last one is still open
        self.now += DAY
        self.assertEqual(self.shown(), (0, 3))
        self.check()
        self.assertEqual(self.shown(), (1, 3))

    def test_stopped_and_empty_checks_do_not_count(self):
        self.assertIn('not every step', self.check(finished=False)['why'])
        self.assertTrue(self.led.can_start(self.now)[0])
        self.assertIn('no scan', self.check(tasks=('update',))['why'])

    def test_a_day_of_23_hours(self):
        # New York, 8 March 2026: the clock goes from 2 am to 3 am, so the day ends 23 hours after it began
        self.now = datetime.datetime(2026, 3, 8, 5, 0, tzinfo=UTC)          # midnight there
        self.assertTrue(self.check(NYC)['counted'])
        self.assertEqual(self.led.next_open(), datetime.datetime(2026, 3, 9, 4, 0, tzinfo=UTC))
        self.now = datetime.datetime(2026, 3, 9, 4, 0, tzinfo=UTC)
        self.assertTrue(self.check(NYC)['counted'])
        self.assertEqual(self.shown(), (2, 2))

    def test_changing_time_zone_adds_no_day(self):
        self.now = datetime.datetime(2026, 3, 3, 12, 0, tzinfo=UTC)
        self.days(1)
        self.assertFalse(self.check('Line Islands Standard Time')['counted'])    # already tomorrow there
        self.assertEqual(self.shown(), (1, 1))

    # -- a clock that is behind
    def test_a_clock_that_starts_years_behind_costs_nothing(self):
        self.days(40)
        real = self.now + HOUR
        self.now = datetime.datetime(2020, 1, 1, 0, 1, tzinfo=UTC)
        state = self.led.observe(self.now)
        self.assertFalse(state['ok'])
        self.assertIn('behind', state['why'])
        self.assertEqual(self.shown(), (40, 40))
        self.assertFalse(self.led.status(self.now)['done_today'])
        self.now = real
        self.event(6 * 365 * 86400, True)
        self.assertTrue(self.led.observe(self.now)['ok'])
        self.assertEqual(self.shown(), (40, 40))
        self.assertFalse(any(e.get('ahead') for e in self.led.d['entries']))
        self.now += DAY
        self.assertTrue(self.check()['counted'])
        self.assertEqual(self.shown(), (41, 41))

    def test_a_clock_hours_behind_after_another_system_costs_nothing(self):
        self.days(40)
        real = self.now + 8 * HOUR
        for earlier_sync in (False, True):                  # one Ellis had not read yet says nothing about the clock now
            if earlier_sync:
                self.event(1, True, new=self.now + 7 * HOUR)
            self.assertFalse(self.led.observe(real - 9 * HOUR)['ok'])
            self.assertEqual(self.led.status(real - 9 * HOUR)['days'], 40)
        self.now = real
        self.event(9 * 3600, True)
        self.assertTrue(self.led.observe(self.now)['ok'])
        self.assertEqual(self.shown(), (40, 40))

    def test_a_start_with_a_wrong_clock_after_a_sync_is_not_taken_for_right(self):
        self.days(5)
        self.event(1, True, new=self.now - 2 * DAY)
        self.event(-3 * 86400, None, new=self.now - DAY)
        self.assertFalse(self.led.observe(self.now - DAY)['ok'])
        self.assertEqual(self.led.d['best'], 5)
        self.event(1, True, new=self.now - 2 * DAY)
        self.event(-3 * 86400, False, new=self.now - DAY)
        self.led.observe(self.now - DAY)
        self.assertEqual(self.led.d['best'], 5)

    def test_waking_from_sleep_after_a_sync_does_not_undo_it(self):
        self.days(2)
        real = self.now + HOUR
        self.now += DAY
        self.assertTrue(self.check()['counted'])            # done a day ahead
        self.event(-86400, True, new=real)
        self.now = real + 2 * HOUR
        self.event(2 * 3600, None)                          # Windows reads the hardware clock when the PC wakes up
        self.assertTrue(self.led.observe(self.now)['ok'])
        self.assertEqual(self.shown(), (2, 2))

    def test_a_check_done_while_the_clock_is_behind_neither_counts_nor_harms(self):
        self.days(5)
        real = self.now + HOUR
        self.now = real - 20 * HOUR
        self.assertTrue(self.led.can_start(self.now)[0])
        e = self.check()
        self.assertFalse(e['counted'])
        self.assertIn('behind', e['why'])
        self.now = real
        self.event(20 * 3600, True)
        self.assertTrue(self.led.observe(self.now)['ok'])
        self.assertFalse(self.led.can_start(self.now)[0])   # today's check was done before all this
        self.assertFalse(self.check()['counted'])
        self.assertEqual(self.shown(), (5, 5))
        self.now += DAY
        self.assertTrue(self.check()['counted'])
        self.assertEqual(self.shown(), (6, 6))

    # -- a clock that was ahead
    def test_checks_done_ahead_stop_counting_when_windows_puts_the_clock_right(self):
        self.days(2)
        real = self.now + HOUR
        self.now += DAY                                     # changed before Windows started: nothing in the log
        self.days(3)
        self.assertEqual(self.shown(), (5, 5))
        self.now = real
        self.led.observe(self.now)                          # behind, but which of the two is right is not known yet
        self.assertFalse(self.led.clock_state(self.now)['ok'])
        self.event(-3 * 86400, True)
        self.assertTrue(self.led.observe(self.now)['ok'])
        self.assertEqual(self.shown(), (2, 2))
        self.assertIn('3 daily checks', ' '.join(self.led.status(self.now)['notes']))

    def test_a_clock_changed_by_hand_blocks_until_the_next_sync(self):
        self.days(1)
        self.now += DAY
        self.event(86400, False)
        e = self.check()
        self.assertFalse(e['counted'])
        self.assertIn('changed by hand', e['why'])
        self.now -= DAY
        self.event(-86400, True)
        self.assertTrue(self.led.observe(self.now)['ok'])
        self.assertEqual(self.shown(), (1, 1))
        self.now += DAY
        self.assertTrue(self.check()['counted'])
        self.assertEqual(self.shown(), (2, 2))

    def test_small_changes_by_hand_add_up(self):
        for n in range(5):
            self.assertTrue(self.led.observe(self.now)['ok'], n)
            self.event(119 if n < 2 else 240, False)
        self.assertFalse(self.led.observe(self.now)['ok'])

    # -- the log
    def test_a_cleared_log_is_mentioned_and_costs_nothing(self):
        self.rid = 50
        self.led.d['evt'] = 50
        self.days(3)
        self.rid = 2
        self.assertTrue(self.led.observe(self.now)['ok'])
        self.assertEqual(self.led.d['evt'], 2)
        self.assertEqual(self.shown(), (3, 3))
        self.assertIn('was cleared', ' '.join(self.led.status(self.now)['notes']))

    def test_without_the_log_the_uptime_counter_is_used(self):
        self.log_ok = False
        self.days(1)
        self.up += (DAY - datetime.timedelta(minutes=5)).total_seconds()
        self.now += DAY - datetime.timedelta(minutes=5)
        self.assertTrue(self.check()['counted'])
        self.now += DAY                                     # the clock moved a day, the counter did not
        self.assertFalse(self.led.observe(self.now)['ok'])

    def test_the_record_is_kept_and_a_changed_one_is_not(self):
        self.days(2)
        self.assertEqual(S.Ledger(self.dir).status(self.now)['days'], 2)
        with open(self.led.path, encoding='utf-8') as f:
            text = f.read()
        with open(self.led.path, 'w', encoding='utf-8') as f:
            f.write(text.replace('"best": 2', '"best": 99'))
        self.assertEqual(S.Ledger(self.dir).status(self.now)['best'], 0)


class ClockLog(unittest.TestCase):
    def read(self, *events, code=0):
        rows = []
        for rid, new, old, proc, reason, sid in events:
            rows.append(f"<Event xmlns='x'><System><EventRecordID>{rid}</EventRecordID><Security UserID='{sid}'/></System>"
                        f"<EventData><Data Name='NewTime'>{new}</Data><Data Name='OldTime'>{old}</Data>"
                        f"<Data Name='Reason'>{reason}</Data><Data Name='ProcessName'>{proc}</Data></EventData></Event>")
        done = subprocess.CompletedProcess([], code, '\n'.join(rows).encode(), b'')
        with mock.patch.object(S.subprocess, 'run', return_value=done):
            return S.clock_changes(10)

    def test_who_changed_the_clock(self):
        a, b = '2026-03-02T12:00:00.1234567Z', '2026-03-02T11:00:00.1234567Z'
        got, top, ok = self.read((11, a, b, '\\Device\\HarddiskVolume3\\Windows\\System32\\svchost.exe', 1, 'S-1-5-19'),
                                 (12, b, a, '\\Device\\HarddiskVolume3\\Windows\\System32\\SystemSettings.exe', 1, 'S-1-5-21-1'),
                                 (13, a, b, '', 2, 'S-1-5-18'), (14, 'nonsense', b, '', 1, 'S-1-5-18'))
        self.assertTrue(ok)
        self.assertEqual(top, 14)
        self.assertEqual([c[:4] for c in got], [(11, 3600.0, True, 'svchost.exe'), (12, -3600.0, False, 'SystemSettings.exe'),
                                                (13, 3600.0, None, '')])
        self.assertEqual(got[0][4], datetime.datetime(2026, 3, 2, 12, 0, 0, 123456, UTC))

    def test_a_log_that_cannot_be_read(self):
        self.assertEqual(self.read(code=5), ([], 10, False))


if __name__ == '__main__':
    unittest.main()
