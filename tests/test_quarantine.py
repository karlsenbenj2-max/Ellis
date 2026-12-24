# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Riza Karlsen
"""Quarantine and restore must never lose a file. Harmless text fixtures in a temporary folder only."""
import builtins
import errno
import hashlib
import json
import os
import unittest
from unittest import mock

from tests import _env
import engine as E
import protect as P


def sha(b):
    return hashlib.sha256(b).hexdigest()


def put(path, data):
    with open(path, 'wb') as f:
        f.write(data)
    return path


def get(path):
    with open(path, 'rb') as f:
        return f.read()


def items():
    return {m['id']: m for m in P.quarantine_list()}


class Base(unittest.TestCase):
    def setUp(self):
        self.d = _env.work_dir('files')
        self._qdir = E.QDIR
        E.QDIR = _env.work_dir('quarantine')         # every test gets its own, empty quarantine

    def tearDown(self):
        E.QDIR = self._qdir


class QuarantineTests(Base):

    def test_round_trip_keeps_every_byte(self):
        body = os.urandom(300_000) + b'harmless test fixture'
        p = put(os.path.join(self.d, 'sample.bin'), body)
        ok, qid = P.quarantine(p, {'sha256': sha(body), 'level': 'high', 'score': 50, 'verdict': 'test', 'reasons': []})
        self.assertTrue(ok, qid)
        self.assertFalse(os.path.exists(p))
        self.assertEqual(items()[qid]['sha256'], sha(body))
        self.assertNotIn(body[:64], get(os.path.join(E.QDIR, qid, 'payload.bin')))     # stored scrambled
        dest = P.quarantine_restore(qid)
        self.assertEqual(dest, p)
        self.assertEqual(get(p), body)
        self.assertNotIn(qid, items())

    def test_file_changed_since_the_scan_is_left_alone(self):
        """The scan judged other bytes than the ones on disk now: moving the file would act on a file nobody checked."""
        p = put(os.path.join(self.d, 'report.docx'), b'the document the user is working on now')
        ok, info = P.quarantine(p, {'sha256': sha(b'what the scan saw earlier'), 'reasons': []})
        self.assertFalse(ok)
        self.assertIn('changed', info)
        self.assertEqual(get(p), b'the document the user is working on now')
        self.assertEqual(items(), {})

    def test_disk_full_while_copying_leaves_the_original(self):
        body = b'x' * 100_000
        p = put(os.path.join(self.d, 'big.bin'), body)
        real_open = builtins.open

        class Full:
            def __init__(self, f):
                self.f = f

            def write(self, b):
                raise OSError(errno.ENOSPC, 'No space left on device')

            def __getattr__(self, n):
                return getattr(self.f, n)

            def __enter__(self):
                return self

            def __exit__(self, *a):
                self.f.close()

        def fake_open(file, mode='r', *a, **k):
            f = real_open(file, mode, *a, **k)
            return Full(f) if str(file).endswith('payload.bin') and 'w' in mode else f

        with mock.patch.object(builtins, 'open', fake_open):
            ok, info = P.quarantine(p, None)
        self.assertFalse(ok)
        self.assertEqual(get(p), body)
        self.assertEqual(items(), {})
        self.assertEqual(os.listdir(E.QDIR), [])

    def test_stopping_before_the_original_is_removed_loses_nothing(self):
        """Ellis is killed (or the PC loses power) right before the last step: the file must still be somewhere."""
        body = b'still here'
        p = put(os.path.join(self.d, 'keep.txt'), body)
        with mock.patch.object(P.os, 'remove', side_effect=KeyboardInterrupt):
            with self.assertRaises(KeyboardInterrupt):
                P.quarantine(p, None)
        self.assertEqual(get(p), body)


class RestoreTests(Base):
    def _quarantined(self, name, body):
        p = put(os.path.join(self.d, name), body)
        ok, qid = P.quarantine(p, None)
        self.assertTrue(ok, qid)
        return p, qid

    def test_restore_never_overwrites_an_existing_file(self):
        p, qid = self._quarantined('notes.txt', b'quarantined version')
        put(p, b'a new file the user saved under the same name')
        b, e = os.path.splitext(p)
        other = put(f'{b} (restored){e}', b'a copy restored earlier, then edited')
        dest = P.quarantine_restore(qid)
        self.assertEqual(get(p), b'a new file the user saved under the same name')
        self.assertEqual(get(other), b'a copy restored earlier, then edited')
        self.assertNotIn(dest, (p, other))
        self.assertEqual(get(dest), b'quarantined version')

    def test_damaged_copy_is_not_restored_and_stays_in_quarantine(self):
        p, qid = self._quarantined('photo.jpg', b'A' * 5000)
        payload = os.path.join(E.QDIR, qid, 'payload.bin')
        put(payload, get(payload)[:1200])                       # the stored copy was cut short (bad disk, full disk)
        with self.assertRaises(ValueError):
            P.quarantine_restore(qid)
        self.assertIn(qid, items())
        self.assertEqual(os.listdir(self.d), [])               # no half-written file left behind

    def test_failed_write_leaves_no_partial_file_and_keeps_the_item(self):
        p, qid = self._quarantined('data.csv', b'1,2,3\n' * 1000)
        real_fsync = os.fsync

        def fsync(fd):
            raise OSError(errno.ENOSPC, 'No space left on device')

        with mock.patch.object(P.os, 'fsync', fsync):
            with self.assertRaises(OSError):
                P.quarantine_restore(qid)
        self.assertIs(os.fsync, real_fsync)
        self.assertIn(qid, items())
        self.assertEqual(os.listdir(self.d), [])
        self.assertEqual(get(P.quarantine_restore(qid)), b'1,2,3\n' * 1000)

    def test_restore_refuses_a_forged_location(self):
        p, qid = self._quarantined('a.txt', b'x')
        mp = os.path.join(E.QDIR, qid, 'meta.json')
        for bad in (os.path.join(P.windows_dir(), 'System32', 'a.txt'),
                    os.path.join(P.windows_dir(), 'Temp', '..', 'System32', 'a.txt'), 'relative\\a.txt',
                    os.path.join(self.d, 'other-name.txt')):
            with open(mp, encoding='utf-8') as f:
                meta = json.load(f)
            meta['original_path'] = bad
            with open(mp, 'w', encoding='utf-8') as f:
                json.dump(meta, f)
            with self.assertRaises(ValueError, msg=bad):
                P.quarantine_restore(qid)
        self.assertIn(qid, items())

    def test_items_made_by_earlier_versions_still_restore(self):
        """An entry in the 1.1.0 layout (payload.bin and meta.json, no extra fields) restores unchanged."""
        body = b'made by an earlier version'
        qid = '20260101-120000-abcdef'
        qd = os.path.join(E.QDIR, qid)
        os.makedirs(qd)
        put(os.path.join(qd, 'payload.bin'), body.translate(P.XOR))
        dest = os.path.join(self.d, 'old.txt')
        with open(os.path.join(qd, 'meta.json'), 'w', encoding='utf-8') as f:
            json.dump({'id': qid, 'original_path': dest, 'name': 'old.txt', 'size': len(body), 'sha256': sha(body),
                       'quarantined_at': '2026-01-01T12:00:00', 'level': 'high', 'score': 50, 'verdict': '', 'reasons': [],
                       'zone': ''}, f)
        self.assertEqual(P.quarantine_restore(qid), dest)
        self.assertEqual(get(dest), body)


if __name__ == '__main__':
    unittest.main()
