# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Riza Karlsen
"""What a scan keeps about files, so that the next one need not read them again while they are unchanged.

One small record for each file, in a SQLite database in Ellis's data folder (scan-memory.db). Until 2027 this was one JSON text,
read and written whole: it had room for 100,000 files, so a full scan of a PC with more of them started from nothing each time.
Here a scan looks up and writes single records, and hardly any memory is used.

A record does not name its file: it lies under a fingerprint of the path. Each one carries a seal of its own, worked out with the
key of seal.py from the path and the content, so one that something else wrote, changed or moved to another file does not count,
and the file is simply read again. Damage to the database costs time, never a wrong answer."""
import datetime
import hashlib
import hmac
import os
import sqlite3

import seal

MOST = 1_000_000                # files; about 300 MB, and only on a PC that has so many
KEEP_DAYS = 60                  # nothing older counts (engine.py reads every file again before that)
WAITING = 20_000                # records kept in memory before they are written
VERSION = b'ellis scan memory 1'


def place(path):
    return hashlib.blake2b(path.lower().encode('utf-8', 'surrogatepass'), digest_size=16).digest()


def today():
    return datetime.date.today().toordinal()


class Memory:
    """{path: text} on the disk. Not for several threads at once: the caller sees to that (engine._fc_lock)."""

    def __init__(self, path):
        self.path, self.db, self.key, self.new = path, None, None, {}
        self.known, self.told = 0, False

    def _open(self):
        if self.db is not None:
            return True
        folder = os.path.dirname(self.path)
        key = seal.key_for_rows(folder)
        if key is None:                         # the key is there, but another program has it open: not now
            return False
        for fresh in (False, True):
            db = None
            try:
                if fresh:                       # damaged: it only ever saved time
                    self._remove()
                db = sqlite3.connect(self.path, timeout=2.0, isolation_level=None, check_same_thread=False)
                db.execute('PRAGMA journal_mode=WAL')
                db.execute('PRAGMA synchronous=NORMAL')
                db.execute('CREATE TABLE IF NOT EXISTS files (k BLOB PRIMARY KEY, d INTEGER, m BLOB, v TEXT) WITHOUT ROWID')
                db.execute('CREATE TABLE IF NOT EXISTS about (n TEXT PRIMARY KEY, v BLOB)')
                mark = self._mac(key, VERSION, '')
                was = db.execute("SELECT v FROM about WHERE n='key'").fetchone()
                if not was or was[0] != mark:   # another key (a new account, a fresh start): none of it could be checked
                    db.execute('BEGIN IMMEDIATE')
                    db.execute('DELETE FROM files')
                    db.execute("INSERT OR REPLACE INTO about VALUES ('key', ?)", (mark,))
                    db.execute('COMMIT')
                self.known = db.execute('SELECT count(*) FROM files').fetchone()[0]
                self.db, self.key = db, key
                return True
            except sqlite3.OperationalError:    # open elsewhere, the disk is full, a folder that may not be written to
                if db is not None:
                    db.close()
                return False
            except sqlite3.DatabaseError:
                if db is not None:
                    db.close()
        return False

    def _remove(self):
        for end in ('', '-wal', '-shm'):
            try:
                os.remove(self.path + end)
            except OSError:
                pass

    @staticmethod
    def _mac(key, k, text):
        return hmac.digest(key, k + text.encode('utf-8', 'surrogatepass'), 'sha256')[:16]

    def get(self, path):
        k = place(path)
        if k in self.new:
            return self.new[k]
        try:
            row = self.db.execute('SELECT m, v FROM files WHERE k=?', (k,)).fetchone() if self._open() else None
        except sqlite3.Error:
            return None
        if row is None:
            return None
        if not isinstance(row[1], str) or not isinstance(row[0], bytes) or not hmac.compare_digest(row[0], self._mac(self.key, k, row[1])):
            if not self.told:                   # said once, not once for each file
                self.told = True
                seal.note(self.path, 'cache')
            return None
        return row[1]

    def put(self, path, text):
        k = place(path)
        if k not in self.new and len(self.new) >= WAITING:
            self.save()
            if len(self.new) >= WAITING:        # it could not be written: what is known already stays, the rest is read again
                return
        self.new[k] = text

    def save(self):
        """Writes what is new. True: nothing is waiting any more."""
        if not self.new:
            return True
        try:
            if not self._open():
                return False
            day = today()
            self.db.execute('BEGIN IMMEDIATE')
            try:
                if self.known + len(self.new) > MOST or self._tidy_due(day):
                    self.db.execute('DELETE FROM files WHERE d < ? OR d > ?', (day - KEEP_DAYS, day + 2))
                    self.known = self.db.execute('SELECT count(*) FROM files').fetchone()[0]
                # A scan goes through the files in the same order each time. So when there is no room, the newcomers stay out:
                # throwing out the oldest would always drop just those that the next scan is about to look up.
                full = self.known + len(self.new) > MOST
                for k, text in self.new.items():
                    row = (day, self._mac(self.key, k, text), text, k)
                    if self.db.execute('UPDATE files SET d=?, m=?, v=? WHERE k=?', row).rowcount == 0 and not (full and self.known >= MOST):
                        self.db.execute('INSERT INTO files (d, m, v, k) VALUES (?, ?, ?, ?)', row)
                        self.known += 1
                self.db.execute('COMMIT')
            except sqlite3.Error:
                try:
                    self.db.execute('ROLLBACK')
                except sqlite3.Error:
                    pass
                raise
        except sqlite3.OperationalError:
            return False
        except sqlite3.DatabaseError:           # damaged: a new one next time
            self.close()
            self._remove()
            return False
        self.new = {}
        return True

    def _tidy_due(self, day):
        was = self.db.execute("SELECT v FROM about WHERE n='tidied'").fetchone()
        if was and was[0] == day:
            return False
        self.db.execute("INSERT OR REPLACE INTO about VALUES ('tidied', ?)", (day,))
        return True

    def count(self):
        return (self.db.execute('SELECT count(*) FROM files').fetchone()[0] if self._open() else 0) + len(self.new)

    def close(self):
        db, self.db, self.key = self.db, None, None
        if db is not None:
            try:
                db.close()
            except sqlite3.Error:
                pass


class Brief:
    """The same for a process that only helps with one scan (hands.py): kept in memory and gone with it."""

    def __init__(self):
        self.new, self.db = {}, None

    def get(self, path):
        return self.new.get(path.lower())

    def put(self, path, text):
        if len(self.new) >= WAITING:
            self.new.clear()
        self.new[path.lower()] = text

    def save(self):
        return True

    def close(self):
        pass

    def count(self):
        return len(self.new)
