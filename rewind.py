# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Riza Karlsen
"""Rewind: earlier versions of protected files, kept so they can be put back after ransomware (milestone M3).

Versions must exist before the damage, so Rewind takes snapshots: it walks the protected folders, and for each file
whose size or time changed since its last version it stores a compressed copy, named by its SHA-256 (the same
contents are stored once, however many files or versions share them).

After an incident (a burst flagged by the ransomware watch, between two times), plan() lists:
  - files it can restore: changed during the incident, not touched since, with a version from before it (or a later one
    that is certainly whole);
  - files with no earlier version;
  - files that were changed but are certainly whole now, which are left alone too;
  - files changed again after the incident, which are left alone (your own later edits win);
and restore() writes back the earlier contents, checks each against its SHA-256, and first stores the damaged
version too, so a restore can itself be undone.

Storage stays under a cap. What may be removed, oldest first, is a version that was replaced by a newer one at least
`hold` seconds ago (a week by default), and after those the copies of a file that has been gone from the PC for at least
`gone_hold` seconds (30 days). The newest version of a file that is still there never is. So a program that rewrites or
deletes every file cannot push the good versions out: when nothing may be removed the store is full and new versions are
not kept (`full` counts them). The last fifth of the store takes only files that already have a version, so that a large
photo folder does not end the saving of every later edit. Contents that are in the store already take no room, so a file
that was moved, renamed or put back is noted also when the store is full. What a restore replaced is probably the damage:
it does not count as a file's newest version. After keep_old() (a bait file was touched) saving goes on, but for 30 days the
versions from before then count as no older than they were at that moment: what was held then stays, and when the store is full
new versions are not kept. Snapshots also stop while the store is frozen (freeze(), for the ransomware watch to call when
it raises an alarm), files that are not on this PC (cloud-only, offline) are never opened, and links are not followed.
Off unless the user turns it on in Settings."""
import collections
import hashlib
import json
import os
import stat
import threading
import time
import zlib

import filecheck
import ransom

MAX_FILE = 256 * 2 ** 20         # files larger than this are not versioned
KEEP_VERSIONS = 5                # versions kept per file
HOLD = 7 * 86400                 # a replaced version is kept at least this long, whatever the cap
GONE_HOLD = 30 * 86400           # the copies of a deleted file too: they are the only ones left of it
KEEP_OLD = 30 * 86400            # after a bait file was touched, the versions from before then do not get older for this long
SKIP_DIRS = {'node_modules', '.git', '$recycle.bin', 'appdata'}
NOT_ON_DISK = 0x400 | ransom.OFFLINE                 # a link, offline, or fetched from the cloud when opened
# Camera RAW photos are left out unless the user wants them (Vault.raw), and then they get half of the store at most: 50 of them would
# fill it, and then no document would be saved any more.
KINDS = ransom.PERSONAL_EXTS - ransom.CAMERA_RAW
RAW_SHARE = 0.5


def sha256(b):
    return hashlib.sha256(b).hexdigest()


def long_form(path):
    """The path in the form Windows takes at any length. Without it, 259 characters is the most."""
    if os.name != 'nt' or path.startswith('\\\\?\\') or not os.path.isabs(path):
        return path
    path = os.path.normpath(path)
    return '\\\\?\\UNC' + path[1:] if path.startswith('\\\\') else '\\\\?\\' + path


def plain_form(path):
    """The usual form of a path from long_form(): the one the index and the user see."""
    if path.startswith('\\\\?\\UNC\\'):
        return '\\' + path[7:]
    return path[4:] if path.startswith('\\\\?\\') else path


def walked(paths, folders):
    """Those of the paths that a walk over these folders would come to: inside one of them and not in a skipped folder."""
    tops = {os.path.normcase(f(t)).rstrip('\\/') + os.sep for t in folders for f in (os.path.abspath, os.path.realpath)}
    out = []
    for p in paths:
        k = os.path.normcase(os.path.abspath(p))
        if any(k.startswith(t) and not any(_skipped(x) for x in k[len(t):].split(os.sep)[:-1]) for t in tops):
            out.append(p)
    return out


def _skipped(folder):
    return folder.lower() in SKIP_DIRS or folder.startswith('.')


def changed_at(path, st):
    """When the disk last noted a change to this file (seconds). The modified time alone is no proof: a program can set
    it back after writing, and some ransomware does. Windows keeps this second time itself, and the usual calls that
    set a file's dates do not touch it. The file is not opened for reading."""
    if os.name != 'nt':
        return st.st_ctime
    import ctypes
    from ctypes import wintypes
    try:
        k = ctypes.WinDLL('kernel32', use_last_error=True)
        k.CreateFileW.restype = wintypes.HANDLE
        k.CreateFileW.argtypes = [wintypes.LPCWSTR, wintypes.DWORD, wintypes.DWORD, ctypes.c_void_p, wintypes.DWORD,
                                  wintypes.DWORD, wintypes.HANDLE]
        k.GetFileInformationByHandleEx.argtypes = [wintypes.HANDLE, ctypes.c_int, ctypes.c_void_p, wintypes.DWORD]
        k.CloseHandle.argtypes = [wintypes.HANDLE]
        h = k.CreateFileW(path, 0x80, 0x7, None, 3, 0x02000000, None)       # attributes only, share everything
        if not h or h == wintypes.HANDLE(-1).value:
            return st.st_mtime
        try:
            info = (ctypes.c_longlong * 5)()            # made, last read, last written, last changed, attributes
            if not k.GetFileInformationByHandleEx(h, 0, info, ctypes.sizeof(info)) or info[3] <= 0:
                return st.st_mtime                      # no such time on FAT and exFAT drives
            return info[3] / 1e7 - 11644473600
        finally:
            k.CloseHandle(h)
    except (OSError, ValueError):
        return st.st_mtime


def _newest(vs):
    """The newest version that is not just what a restore replaced (that was probably damaged)."""
    return next((v for v in reversed(vs) if not v.get('replaced_by_restore')), vs[-1] if vs else None)


def _why(ex):
    """What went wrong, for the user: without the long form of a path or the name of a temporary file."""
    return str(isinstance(ex, OSError) and ex.strerror or ex)[:200]


def _zone(path):
    """The "downloaded from the internet" mark Windows keeps beside the file, or None."""
    try:
        f = ransom.open_shared(path + ':Zone.Identifier')
        if f is None:
            return None
        with f:
            return f.read(65536)
    except (OSError, ValueError):
        return None


class Vault:
    def __init__(self, root, cap_bytes, clock=time.time, hold=HOLD, gone_hold=GONE_HOLD):
        self.root, self.cap, self.clock, self.hold, self.gone_hold = root, int(cap_bytes), clock, hold, gone_hold
        self.raw = False                   # save camera RAW photos too (rewind_raw)
        self.full = 0                      # versions not kept in the last snapshot because the store was full
        self._stuck = 0                    # the room that could not be made in this run (_version)
        self._sizes = None                 # (size, mtime_ns) of all saved versions, made when a run needs it (_may_be_here)
        self._raws = None                  # {sha: room} of the saved RAW photos, made when a run needs it (_raw_room)
        self._raw_stuck = False            # there was no room for them in this run
        self._too_large = self._failed = float('inf')      # files from this size on are not tried any more in this run (_tried)
        self._walked = False               # a whole walk was done since the start, so moved files are known (_prune)
        self.objects = os.path.join(root, 'objects')
        self.index_path = os.path.join(root, 'index.json')
        self.lock = threading.Lock()       # held for a whole snapshot or restore: one of them at a time
        self.ilock = threading.Lock()      # held only while the index is changed or copied, so it can be read meanwhile
        self.restoring = threading.Event()  # a restore is waiting: a snapshot run under way ends early
        self.closed = False                # end(): the store is being deleted, and this Vault writes nothing any more
        os.makedirs(self.objects, exist_ok=True)
        self.index = self._load()          # norm path -> {'path', 'versions': [{sha, size, mtime_ns, taken, until}]}
        self._used = sum(os.path.getsize(os.path.join(d, f)) for d, ds, fs in os.walk(self.objects) for f in fs if f.endswith('.z'))

    # ------------------------------------------------------------------ storage
    def _load(self):
        """The index, or the copy of the one before it. When neither can be read the saved files themselves are still
        there, so they are kept for a while (_orphans_kept) instead of being cleared away as unknown."""
        for p in (self.index_path, self.index_path + '.bak'):
            try:
                with open(p, encoding='utf-8') as f:
                    d = json.load(f)
                if isinstance(d, dict) and all(isinstance(e, dict) and isinstance(e.get('versions'), list)
                                               and isinstance(e.get('path'), str) for e in d.values()):
                    return d
            except (OSError, ValueError):
                pass
            if os.path.exists(p):
                self._index_lost()
        if any(fs for d, ds, fs in os.walk(self.objects)):
            self._index_lost()
        return {}

    def _index_lost(self):
        try:
            with open(os.path.join(self.root, 'index-lost'), 'w', encoding='utf-8') as f:
                f.write(str(self.clock()))
        except OSError:
            pass

    def _orphans_kept(self):
        """True for as long as a replaced version is held, counted from when the index was found damaged."""
        p = os.path.join(self.root, 'index-lost')
        try:
            with open(p, encoding='utf-8') as f:
                at = float(f.read())
        except FileNotFoundError:
            return False
        except (OSError, ValueError):
            return True
        if self.clock() - at < self.hold:
            return True
        try:
            os.remove(p)
        except OSError:
            pass
        return False

    def _save(self):
        tmp = self.index_path + '.tmp'
        with open(tmp, 'w', encoding='utf-8') as f:
            json.dump(self.index, f, separators=(',', ':'))
            f.flush()
            os.fsync(f.fileno())                   # a power cut must not leave an empty index behind
        if os.path.exists(self.index_path):
            os.replace(self.index_path, self.index_path + '.bak')
        os.replace(tmp, self.index_path)

    def _view(self):
        """The index as it is this moment, as separate lists, for reading while a snapshot runs."""
        with self.ilock:
            return [(k, e['path'], [dict(v) for v in e['versions']], e.get('gone')) for k, e in self.index.items()]

    def counts(self):
        with self.ilock:
            return len(self.index), sum(len(e['versions']) for e in self.index.values())

    def _obj(self, sha):
        return os.path.join(self.objects, sha[:2], sha + '.z')

    def _put(self, data, check=False):
        """check: when there is a copy of these contents, make sure that it can still be read, or write it again."""
        sha = sha256(data)
        p = self._obj(sha)
        there, was = os.path.exists(p), 0
        if there and check:
            try:
                self._get(sha)
            except (OSError, ValueError, zlib.error):
                there, was = False, os.path.getsize(p)
        if not there:
            os.makedirs(os.path.dirname(p), exist_ok=True)
            tmp = p + '.tmp'
            packed = zlib.compress(data, 6)
            try:
                with open(tmp, 'wb') as f:
                    f.write(packed)
                    f.flush()
                    os.fsync(f.fileno())
                os.replace(tmp, p)
            except BaseException:
                self._remove(tmp)                  # half a copy must not take the room that smaller files still fit in
                raise
            self._used += len(packed) - was
        return sha

    @staticmethod
    def _remove(p):
        try:
            os.remove(p)
        except OSError:
            pass

    def _drop(self, sha):
        p = self._obj(sha)
        try:
            n = os.path.getsize(p)
            os.remove(p)
            self._used -= n
            if self._raws:
                self._raws.pop(sha, None)
        except OSError:
            pass

    def _get(self, sha):
        with open(self._obj(sha), 'rb') as f:
            data = zlib.decompress(f.read())
        if sha256(data) != sha:
            raise ValueError('the saved copy is damaged')
        return data

    def used(self):
        return self._used

    # ------------------------------------------------------------------ freezing
    def _frozen_mark(self):
        return os.path.join(self.root, 'frozen')

    def frozen(self):
        return os.path.exists(self._frozen_mark())

    def freeze(self, why=''):
        """Stops snapshots until thaw(). Called when files look as if they are being encrypted: what is on disk now
        must not be saved over the good versions' place."""
        if self.closed:
            return
        with open(self._frozen_mark(), 'w', encoding='utf-8') as f:
            f.write(f'{self.clock()} {why}'[:300])

    def thaw(self):
        for p in (self._frozen_mark(), self._keep_mark()):
            try:
                os.remove(p)
            except OSError:
                pass

    def _keep_mark(self):
        return os.path.join(self.root, 'keep-old')

    def keep_old(self):
        """A weaker sign than the one for freeze(): saving goes on, but what is held now is held for KEEP_OLD. Another sign in
        that time does not make it longer, so that a program that keeps touching a bait file cannot fill the store for good."""
        if self.closed or self._kept_from() is not None:
            return
        with open(self._keep_mark(), 'w', encoding='utf-8') as f:
            f.write(str(self.clock()))

    def _kept_from(self):
        """When keep_old() was called, or None when that is over. A time far ahead (the PC's clock was wrong) does not count."""
        p = self._keep_mark()
        try:
            with open(p, encoding='utf-8') as f:
                at = float(f.read())
        except FileNotFoundError:
            return None
        except (OSError, ValueError):                  # damaged by a power cut, for example
            try:
                at = os.path.getmtime(p)
            except OSError:
                return None
        return at if -86400 < self.clock() - at < KEEP_OLD else None

    def end(self):
        """Before the store is deleted: waits until a run under way has ended (after the file it is at) or a restore is
        done. From then on this Vault writes nothing, whoever still holds it."""
        self.restoring.set()
        with self.lock:
            self.closed = True
            with self.ilock:
                self.index = {}

    # ------------------------------------------------------------------ snapshots
    def snapshot(self, folders, stop=lambda: False):
        """Stores a version of every file that changed since its last one. Returns how many were stored. Does nothing
        while frozen. stop() is asked before each file, so the caller can end a long run early."""
        stored = 0
        with self.lock:
            if self.closed or self.frozen():
                return 0
            self.full = self._stuck = 0
            self._sizes = self._raws = None
            self._raw_stuck = False
            self._cannot, self._in_a_row = None, 0
            self._too_large = self._failed = float('inf')
            seen = set()
            try:
                for top in folders:
                    for d, ds, fs in os.walk(long_form(top)):
                        d = plain_form(d)
                        ds[:] = [x for x in ds if not _skipped(x)]
                        for f in fs:
                            # frozen(): the alarm can come in the middle of a run
                            if stop() or self.frozen() or self.restoring.is_set():
                                return stored
                            p = os.path.join(d, f)
                            seen.add(os.path.normcase(p))
                            stored += self._tried(p)
                self._mark_gone(folders, seen)
                self._walked = True
            finally:
                self._prune()
                self._save()
            if self._cannot:
                raise self._cannot                 # the others are saved, and the caller says that some are not
        return stored

    def _tried(self, path):
        """_version(), where one file that cannot be stored (too large for the room left on the disk, for example) does not
        keep the ones after it from being saved. After many in a row it ends if nothing can be stored at all. If something
        small still can, it goes on with the files that are smaller than those."""
        try:
            n = self._version(path)
        except (OSError, MemoryError) as e:
            self._cannot, self._in_a_row = self._cannot or e, self._in_a_row + 1
            if self._in_a_row >= 20:
                if not self._takes_some():
                    raise
                self._in_a_row, self._too_large = 0, self._failed
            return 0
        if n:
            self._in_a_row = 0
        return n

    def _takes_some(self):
        """Is there room on the disk for a small file, and may Ellis write one?"""
        p = os.path.join(self.root, 'room.tmp')
        try:
            with open(p, 'wb') as f:
                f.write(bytes(16384))
                f.flush()
                os.fsync(f.fileno())
            return True
        except OSError:
            return False
        finally:
            self._remove(p)

    def save_paths(self, paths, stop=lambda: False):
        """Stores a version of each listed file that changed since its last one (the files the folder watch saw
        change), without walking the folders. Returns how many were stored. Does nothing while frozen."""
        stored = 0
        with self.lock:
            if self.closed or self.frozen():
                return 0
            self._stuck, self._sizes, self._raws, self._raw_stuck = 0, None, None, False
            self._cannot, self._in_a_row = None, 0
            self._too_large = self._failed = float('inf')
            try:
                for p in paths:
                    if stop() or self.frozen() or self.restoring.is_set():
                        break
                    stored += self._tried(p)
            finally:
                self._prune()
                self._save()
            if self._cannot:
                raise self._cannot
        return stored

    def _mark_gone(self, folders, seen):
        """After a whole walk: files with saved versions that are no longer there get the time that was first noticed,
        so that a later incident does not bring back everything the user ever deleted or moved."""
        tops = [os.path.normcase(os.path.abspath(t)).rstrip('\\/') + os.sep for t in folders if os.path.isdir(t)]
        now = self.clock()
        with self.ilock:
            for k, e in self.index.items():
                if k in seen:
                    e.pop('gone', None)
                elif 'gone' not in e and k.startswith(tuple(tops)) and not os.path.exists(long_form(e['path'])):
                    e['gone'] = now

    def listing(self, query='', limit=200):
        """Files that have saved versions, newest change first: [{'path', 'versions': [{'taken', 'size'}, newest
        first]}]. query: text that must be in the path. Reads the index only."""
        q = (query or '').lower()
        rows = [{'path': path, 'versions': [{'taken': v['taken'], 'size': v['size']} for v in reversed(vs)]}
                for k, path, vs, gone in self._view() if vs and q in path.lower()]
        rows.sort(key=lambda r: -r['versions'][0]['taken'])
        return rows[:limit], len(rows)

    def item(self, path, taken):
        """The restore item for one saved version of one file, or None."""
        e = self.index.get(os.path.normcase(path))
        for v in (e or {}).get('versions', ()):
            if abs(v['taken'] - float(taken)) < 0.0005:
                return {'path': e['path'], 'sha': v['sha'], 'size': v['size'], 'missing': not os.path.exists(long_form(e['path']))}
        return None

    def _version(self, path):
        raw = ransom.ext_of(path) in ransom.CAMERA_RAW
        if not (raw and self.raw or ransom.ext_of(path) in KINDS):
            return 0
        full = long_form(path)
        try:
            st = os.stat(full)
        except OSError:
            return 0
        if st.st_size > MAX_FILE:
            return 0
        if getattr(st, 'st_file_attributes', 0) & NOT_ON_DISK or os.path.islink(full):
            return 0                               # opening a cloud-only file would download it
        k = os.path.normcase(path)
        e = self.index.get(k) or {'path': path, 'versions': []}      # put in the index once there is a version to keep
        vs = e['versions']
        if 'gone' in e:
            with self.ilock:
                e.pop('gone', None)                # it is back, also when it is the same as before
        lost = bool(vs) and not os.path.exists(self._obj(vs[-1]['sha']))     # its copy is gone: save it again
        if vs and vs[-1]['size'] == st.st_size and vs[-1]['mtime_ns'] == st.st_mtime_ns and not lost:
            if vs[-1].get('replaced_by_restore') and self._still_there(full, vs[-1]):
                with self.ilock:
                    vs[-1].pop('replaced_by_restore', None)
            return 0
        room = self.cap if vs else self.cap - self.cap // 5       # the last fifth is for files that have a version
        no_room = False
        if self._used >= room:
            if room > self._stuck:
                self._prune(room)
            if self._used >= room:
                self._stuck = max(self._stuck, room)       # not tried again for every file of this run
                no_room = True                     # nothing may be removed yet: the versions already kept stay
                if not self._may_be_here(vs, st):
                    self.full += 1
                    return 0
        if raw and not no_room and not self._raw_room(st.st_size):
            no_room = True
            if not self._may_be_here(vs, st):
                self.full += 1
                return 0
        if st.st_size >= self._too_large:
            return 0                               # the disk is nearly full (_tried): smaller ones may still fit
        data = ransom.read_head(full, st.st_size + 1)
        if data is None or len(data) != st.st_size:
            return 0                               # changed or unreadable while reading: next time
        if no_room and not os.path.exists(self._obj(sha256(data))):
            self.full += 1
            return 0
        try:
            sha = self._put(data)
        except (OSError, MemoryError):
            self._failed = min(self._failed, st.st_size)
            raise
        if raw:
            self._raw_count()[sha] = self._size_of(sha)
        if vs and vs[-1]['sha'] == sha:
            with self.ilock:
                vs[-1].update(size=st.st_size, mtime_ns=st.st_mtime_ns)
                vs[-1].pop('replaced_by_restore', None)       # the user has put it back: it is the file's own again
            return int(lost)
        now = self.clock()
        with self.ilock:
            if vs:
                vs[-1]['until'] = now              # when it stopped being the newest: the hold counts from here
                if _newest(vs)['sha'] == sha:
                    _newest(vs)['until'] = now     # put back by a restore: the file has held it until today
            vs.append({'sha': sha, 'size': st.st_size, 'mtime_ns': st.st_mtime_ns, 'taken': now})
            e.pop('gone', None)
            self.index[k] = e
        return 1

    @staticmethod
    def _still_there(full, v):
        """Was this version kept for a restore that then failed (the file was open in a program)? The file still holds it, and
        it does not look damaged: it is the user's own work and not what an attack left."""
        data = ransom.read_head(full, v['size'] + 1)
        return data is not None and sha256(data) == v['sha'] and not ransom.damage(full)

    def _may_be_here(self, vs, st):
        """Could these contents be in the store already? Asked when it is full, so that not every file is read again in
        every run: a file that was put back has the size of one of its versions (vs), and moving, renaming or copying
        a file keeps its size and time."""
        if self._sizes is None:
            self._sizes = {(v['size'], v['mtime_ns']) for e in self.index.values() for v in e['versions']}
        return (st.st_size, st.st_mtime_ns) in self._sizes or any(v['size'] == st.st_size for v in vs)

    def _size_of(self, sha):
        try:
            return os.path.getsize(self._obj(sha))
        except OSError:
            return 0

    def _raw_count(self):
        if self._raws is None:
            self._raws = {v['sha']: self._size_of(v['sha']) for e in self.index.values() if ransom.ext_of(e['path']) in ransom.CAMERA_RAW
                          for v in e['versions']}
        return self._raws

    def _raw_room(self, size):
        """Is there room for a RAW photo of this size in their share of the store? Old versions of RAW photos make room for new
        ones by the usual rules, never versions of anything else."""
        most = self.cap * RAW_SHARE
        if sum(self._raw_count().values()) + size <= most:
            return True
        if not self._raw_stuck:
            self._raw_stuck = True                 # tried once in a run
            self._prune(max(0, most - size), raw=True)
        return sum(self._raw_count().values()) + size <= most

    def _live(self):
        return {v['sha'] for e in self.index.values() for v in e['versions']}

    def _prune(self, room=None, raw=False):
        """Removes saved copies nothing refers to, then, while the store holds more than `room` (its cap), the oldest
        versions that may go: replaced at least `hold` seconds ago, or beyond KEEP_VERSIONS and past the hold. When that
        is not enough, the copies of files deleted long ago. Never the newest version of a file that is still there, and
        that is not what a restore replaced: the version from before it is the good one until the next is saved.
        raw: the same for the RAW photos and their share alone.
        After keep_old() the age of the versions from before it is counted up to that moment only."""
        room = self.cap if room is None else room
        used = (lambda: sum(self._raw_count().values())) if raw else (lambda: self._used)
        mine = (lambda k: ransom.ext_of(k) in ransom.CAMERA_RAW) if raw else (lambda k: True)
        kept, live = self._orphans_kept(), self._live()
        for d, ds, fs in os.walk(self.objects):
            for f in fs:
                if f.endswith('.z.tmp'):               # left by a power cut. Nobody is writing one now: the caller holds the lock
                    self._remove(os.path.join(d, f))
                elif not kept and f.endswith('.z') and f[:-2] not in live:
                    self._drop(f[:-2])
        refs = collections.Counter(v['sha'] for e in self.index.values() for v in e['versions'])
        now, kept = self.clock(), self._kept_from()
        age = lambda since, taken: (now if kept is None or taken > kept else kept) - since
        may_go = sorted(((v.get('until', v['taken']), k, v) for k, e in self.index.items() if mine(k)
                         for keep in (_newest(e['versions']),) for v in e['versions']
                         if v is not keep and age(v.get('until', v['taken']), v['taken']) >= self.hold),
                        key=lambda x: x[:2])
        for until, k, old in may_go:
            vs = self.index[k]['versions']
            extra = len(vs) > KEEP_VERSIONS
            if used() <= room and not extra:
                continue
            with self.ilock:                       # this one entry: another with the same contents has its own hold
                vs[:] = [v for v in vs if v is not old]
            refs[old['sha']] -= 1
            if not refs[old['sha']]:
                self._drop(old['sha'])
        # an attack deletes files too, and before the first whole walk a file may be under a new name nobody noted yet
        if used() <= room or self.frozen() or not self._walked:
            return
        for gone, k in sorted((e['gone'], k) for k, e in self.index.items() if mine(k) and age(e.get('gone', now), 0) >= self.gone_hold):
            if used() <= room:
                break
            if not self._deleted(self.index[k]['path']):
                continue                            # back, or its folder cannot be looked into: the next walk will tell
            with self.ilock:
                old = self.index.pop(k)
            for v in old['versions']:
                refs[v['sha']] -= 1
                if not refs[v['sha']]:
                    self._drop(v['sha'])

    @staticmethod
    def _deleted(path):
        """Windows says that there is no such file, on a drive that is there. os.path.exists() also says no when the
        folder may not be opened or the drive is not plugged in."""
        try:
            os.lstat(long_form(path))
        except (FileNotFoundError, NotADirectoryError):
            drive = os.path.splitdrive(os.path.abspath(path))[0]
            return os.path.isdir(drive + os.sep)
        except (OSError, ValueError):
            pass
        return False

    # ------------------------------------------------------------------ recovery
    def plan(self, start, end):
        """What can be put back for an incident between start and end (times as from the clock / file times). A file
        changed after end is left alone, unless what it holds now looks encrypted or damaged further in: an attack does
        not stop at the alarm.
        Damage can go unnoticed, so the version from before start is the one to put back. Only for the kinds that can be
        checked all the way through (filecheck.whole) a later saved version is taken when it is whole, and a file that is
        whole as it is now is left alone ('whole'). Another later version is only mentioned (its item has 'newer'). What a
        restore replaced is never taken by itself: after an earlier attack that is the damage."""
        out = {'restore': [], 'no_version': [], 'changed_since': [], 'unchanged': [], 'whole': []}
        for k, path, vs, gone in self._view():
            last = next((v for v in reversed(vs) if v['taken'] <= start and not v.get('replaced_by_restore')), None)
            full = long_form(path)
            try:
                st = os.stat(full)
            except OSError:
                st = None
                if gone is not None and gone < start:
                    continue                               # already gone before the incident: deleted or moved by the user
            state = 'restore' if st is None else self._state(full, st, last, start, end)
            if state == 'restore' and st is not None and self._whole_now(full, st):
                state = 'whole'
            if state != 'restore':
                out[state].append(path)
                continue
            later = [v for v in vs if v['taken'] > start and not v.get('replaced_by_restore')]
            sure = next((v for v in reversed(later) if self._whole_version(path, v)), None)
            if sure or last:
                v = sure or last
                out['restore'].append({'path': path, 'sha': v['sha'], 'size': v['size'], 'missing': st is None,
                                       'newer': bool(later) and later[-1] is not v})
            else:
                out['no_version'].append(path)
        return out

    @staticmethod
    def _whole_now(path, st):
        if getattr(st, 'st_file_attributes', 0) & NOT_ON_DISK or st.st_size > MAX_FILE or ransom.ext_of(path) not in filecheck.CAN_BE_WHOLE:
            return False
        data = ransom.read_head(path, st.st_size + 1)
        return data is not None and len(data) == st.st_size and filecheck.whole(ransom.ext_of(path), data)

    def _whole_version(self, path, v):
        if ransom.ext_of(path) not in filecheck.CAN_BE_WHOLE:
            return False
        try:
            return filecheck.whole(ransom.ext_of(path), self._get(v['sha']))
        except (OSError, ValueError, zlib.error, MemoryError):
            return False

    @staticmethod
    def _state(path, st, last, start, end):
        """'restore', 'changed_since' or 'unchanged' for a file that is there. last: its version from before the
        incident, or None. Files that nothing touched since then are not read, so a plan over a large folder stays
        quick."""
        here = not getattr(st, 'st_file_attributes', 0) & NOT_ON_DISK       # reading any other would download it
        when = st.st_mtime_ns / 1e9
        set_back = when < start - 2                                         # written before the incident, it says
        if set_back:
            when = changed_at(path, st) if here else when
            if when < start - 2:
                return 'unchanged'
        if last and last['mtime_ns'] == st.st_mtime_ns:
            # The time of the version Ellis has is not proof that these are its contents: a write within one tick of
            # the file clock keeps the time, encrypting in place keeps the size, and a time can be set back. The
            # contents decide; a file that cannot be read counts as changed.
            if last['size'] == st.st_size:
                data = ransom.read_head(path, MAX_FILE + 1) if here else None
                if data is not None and sha256(data) == last['sha']:
                    return 'unchanged'
            if when <= end or here and ransom.damage(path):
                return 'restore'
            return 'changed_since'
        if set_back:                                        # its date is from before, but it is not the version Ellis has
            return 'restore' if ransom.damage(path) else 'unchanged'
        if when > end and not (here and ransom.damage(path)):
            return 'changed_since'                          # edited after the incident: yours, left alone
        return 'restore' if when >= start else 'unchanged'

    @staticmethod
    def _replace(path, data, st):
        """Swaps the earlier contents in. A read-only file (the attack may have marked it so) is replaced too and stays
        read-only, and the "downloaded from the internet" mark is kept. The temporary name is short, so that it fits
        wherever the file itself does, and the same for the same file, so that one left by a power cut is used again."""
        path = long_form(path)
        folder, name = os.path.split(path)
        tmp = os.path.join(folder, f'.{sha256(os.path.normcase(name).encode("utf-8", "surrogatepass"))[:8]}.ellis-restore')
        zone = _zone(path) if st is not None else None
        locked = st is not None and not st.st_mode & stat.S_IWRITE
        try:
            with open(tmp, 'wb') as f:
                f.write(data)
                f.flush()
                os.fsync(f.fileno())            # really on the disk before it replaces the file: this is the user's own
            if zone:
                try:
                    with open(tmp + ':Zone.Identifier', 'wb') as f:
                        f.write(zone)
                except OSError:
                    pass
            if locked:
                os.chmod(path, stat.S_IWRITE | stat.S_IREAD)
            os.replace(tmp, path)
        except BaseException:
            try:
                os.remove(tmp)
            except OSError:
                pass
            raise
        finally:
            if locked and os.path.exists(path):
                os.chmod(path, stat.S_IREAD)

    def _keep(self, path):
        """Stores what the file holds now, for a restore that has to be undone, and returns its stat (None: there is no
        file). The caller saves the index before it replaces the file."""
        full = long_form(path)
        st = os.stat(full) if os.path.exists(full) else None
        if st is not None and st.st_size:
            # never replaced without a whole copy of what is there now
            if st.st_size > MAX_FILE:
                raise ValueError('it is now too large for Rewind to keep a copy of, so it was left as it is')
            cur = ransom.read_head(full, st.st_size + 1)
            if cur is None or len(cur) != st.st_size:
                raise ValueError('what it holds now could not be read, so it was left as it is')
            self._put(cur, check=True)
            now = self.clock()
            with self.ilock:
                e = self.index.setdefault(os.path.normcase(path), {'path': path, 'versions': []})
                if e['versions']:
                    e['versions'][-1]['until'] = now
                e['versions'].append({'sha': sha256(cur), 'size': len(cur), 'mtime_ns': st.st_mtime_ns,
                                      'taken': now, 'replaced_by_restore': True})
        return st

    def restore(self, items):
        """Puts back each planned file and checks it. The current (damaged) contents are stored first, so this can be
        undone: all of them, and the index with them on the disk, before the first file is replaced. When Ellis ends in
        the middle, nothing that was replaced is then unknown to Rewind (it would remove such a copy as left over).
        Returns {'ok': [paths], 'failed': [(path, why)]}."""
        ok, failed, ready = [], [], []
        self.restoring.set()
        with self.lock:
            if self.closed:
                return {'ok': [], 'failed': [(it['path'], 'the saved versions were deleted') for it in items]}
            self.restoring.clear()
            for it in items:
                try:
                    if not os.path.exists(self._obj(it['sha'])):
                        raise ValueError('the saved copy is missing')
                    ready.append((it, self._keep(it['path'])))
                except Exception as ex:
                    failed.append((it['path'], _why(ex)))
            try:
                self._save()
            except OSError as ex:
                why = f'the list of kept copies could not be saved ({ex.strerror or ex}), so nothing was replaced'
                return {'ok': [], 'failed': failed + [(it['path'], why) for it, st in ready]}
            for it, st in ready:
                path, full = it['path'], long_form(it['path'])
                try:
                    data = self._get(it['sha'])
                    now = os.stat(full) if os.path.exists(full) else None
                    if now is not None and (st is None or (now.st_size, now.st_mtime_ns) != (st.st_size, st.st_mtime_ns)):
                        st = self._keep(path)               # written to since: keep that too
                        self._save()
                    os.makedirs(os.path.dirname(full), exist_ok=True)
                    self._replace(path, data, st if now is not None else None)
                    with open(full, 'rb') as f:
                        if sha256(f.read()) != it['sha']:
                            raise ValueError('the restored file did not match its fingerprint')
                    ok.append(path)
                except Exception as ex:
                    failed.append((path, _why(ex)))
        return {'ok': ok, 'failed': failed}
