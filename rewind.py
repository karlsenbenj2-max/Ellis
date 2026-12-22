# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Riza Karlsen
"""Rewind: earlier versions of protected files, kept so they can be put back after ransomware (milestone M3).

Versions must exist before the damage, so Rewind takes snapshots: it walks the protected folders, and for each file
whose size or time changed since its last version it stores a compressed copy, named by its SHA-256 (the same
contents are stored once, however many files or versions share them).

After an incident (a burst flagged by the ransomware watch, between two times), plan() lists:
  - files it can restore: changed during the incident, not touched since, with a version from before it;
  - files with no earlier version;
  - files changed again after the incident, which are left alone (your own later edits win);
and restore() writes back the earlier contents, checks each against its SHA-256, and first stores the damaged
version too, so a restore can itself be undone.

Storage stays under a cap. Only a version that was replaced by a newer one at least `hold` seconds ago (a week by
default) is ever removed, oldest first, and a file's newest version never is. So a program that rewrites every file
cannot push the good versions out: when nothing may be removed the store is full and new versions are not kept
(`full` counts them). Snapshots also stop while the store is frozen (freeze(), for the ransomware watch to call when
it raises an alarm), files that are not on this PC (cloud-only, offline) are never opened, and links are not followed.
Off unless the user turns it on in Settings."""
import hashlib
import json
import os
import stat
import threading
import time
import zlib

import ransom

MAX_FILE = 256 * 2 ** 20         # files larger than this are not versioned
KEEP_VERSIONS = 5                # versions kept per file
HOLD = 7 * 86400                 # a replaced version is kept at least this long, whatever the cap
SKIP_DIRS = {'node_modules', '.git', '$recycle.bin', 'appdata'}
NOT_ON_DISK = 0x400 | ransom.OFFLINE                 # a link, offline, or fetched from the cloud when opened


def sha256(b):
    return hashlib.sha256(b).hexdigest()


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


def _zone(path):
    """The "downloaded from the internet" mark Windows keeps beside the file, or None."""
    try:
        with open(path + ':Zone.Identifier', 'rb') as f:
            return f.read(65536)
    except (OSError, ValueError):
        return None


class Vault:
    def __init__(self, root, cap_bytes, clock=time.time, hold=HOLD):
        self.root, self.cap, self.clock, self.hold = root, int(cap_bytes), clock, hold
        self.full = 0                      # versions not kept in the last snapshot because the store was full
        self.objects = os.path.join(root, 'objects')
        self.index_path = os.path.join(root, 'index.json')
        self.lock = threading.Lock()       # held for a whole snapshot or restore: one of them at a time
        self.ilock = threading.Lock()      # held only while the index is changed or copied, so it can be read meanwhile
        self.restoring = threading.Event()  # a restore is waiting: a snapshot run under way ends early
        os.makedirs(self.objects, exist_ok=True)
        self.index = self._load()          # norm path -> {'path', 'versions': [{sha, size, mtime_ns, taken, until}]}
        self._used = sum(os.path.getsize(os.path.join(d, f)) for d, ds, fs in os.walk(self.objects) for f in fs)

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

    def _put(self, data):
        sha = sha256(data)
        p = self._obj(sha)
        if not os.path.exists(p):
            os.makedirs(os.path.dirname(p), exist_ok=True)
            tmp = p + '.tmp'
            packed = zlib.compress(data, 6)
            with open(tmp, 'wb') as f:
                f.write(packed)
                f.flush()
                os.fsync(f.fileno())
            os.replace(tmp, p)
            self._used += len(packed)
        return sha

    def _drop(self, sha):
        p = self._obj(sha)
        try:
            n = os.path.getsize(p)
            os.remove(p)
            self._used -= n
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
        with open(self._frozen_mark(), 'w', encoding='utf-8') as f:
            f.write(f'{self.clock()} {why}'[:300])

    def thaw(self):
        try:
            os.remove(self._frozen_mark())
        except OSError:
            pass

    # ------------------------------------------------------------------ snapshots
    def snapshot(self, folders, stop=lambda: False):
        """Stores a version of every file that changed since its last one. Returns how many were stored. Does nothing
        while frozen. stop() is asked before each file, so the caller can end a long run early."""
        stored = 0
        with self.lock:
            if self.frozen():
                return 0
            self.full = 0
            seen = set()
            try:
                for top in folders:
                    for d, ds, fs in os.walk(top):
                        ds[:] = [x for x in ds if x.lower() not in SKIP_DIRS and not x.startswith('.')]
                        for f in fs:
                            # frozen(): the alarm can come in the middle of a run
                            if stop() or self.frozen() or self.restoring.is_set():
                                return stored
                            p = os.path.join(d, f)
                            seen.add(os.path.normcase(p))
                            stored += self._version(p)
                self._mark_gone(folders, seen)
            finally:
                self._prune()
                self._save()
        return stored

    def save_paths(self, paths, stop=lambda: False):
        """Stores a version of each listed file that changed since its last one (the files the folder watch saw
        change), without walking the folders. Returns how many were stored. Does nothing while frozen."""
        stored = 0
        with self.lock:
            if self.frozen():
                return 0
            try:
                for p in paths:
                    if stop() or self.frozen() or self.restoring.is_set():
                        break
                    stored += self._version(p)
            finally:
                self._prune()
                self._save()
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
                elif 'gone' not in e and k.startswith(tuple(tops)) and not os.path.exists(e['path']):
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
                return {'path': e['path'], 'sha': v['sha'], 'size': v['size'], 'missing': not os.path.exists(e['path'])}
        return None

    def _version(self, path):
        try:
            st = os.stat(path)
        except OSError:
            return 0
        if st.st_size > MAX_FILE or ransom.ext_of(path) not in ransom.PERSONAL_EXTS:
            return 0
        if getattr(st, 'st_file_attributes', 0) & NOT_ON_DISK or os.path.islink(path):
            return 0                               # opening a cloud-only file would download it
        k = os.path.normcase(path)
        e = self.index.get(k) or {'path': path, 'versions': []}      # put in the index once there is a version to keep
        vs = e['versions']
        if 'gone' in e:
            with self.ilock:
                e.pop('gone', None)                # it is back, also when it is the same as before
        if vs and vs[-1]['size'] == st.st_size and vs[-1]['mtime_ns'] == st.st_mtime_ns:
            return 0
        if self._used >= self.cap:
            self._prune()
            if self._used >= self.cap:
                self.full += 1                     # nothing may be removed yet: the versions already kept stay
                return 0
        data = ransom.read_head(path, st.st_size + 1)
        if data is None or len(data) != st.st_size:
            return 0                               # changed or unreadable while reading: next time
        sha = self._put(data)
        if vs and vs[-1]['sha'] == sha:
            vs[-1].update(size=st.st_size, mtime_ns=st.st_mtime_ns)
            return 0
        now = self.clock()
        with self.ilock:
            if vs:
                vs[-1]['until'] = now              # when it stopped being the newest: the hold counts from here
            vs.append({'sha': sha, 'size': st.st_size, 'mtime_ns': st.st_mtime_ns, 'taken': now})
            e.pop('gone', None)
            self.index[k] = e
        return 1

    def _live(self):
        return {v['sha'] for e in self.index.values() for v in e['versions']}

    def _prune(self):
        """Removes saved copies nothing refers to, then, while the store is over its cap, the oldest versions that may
        go: replaced at least `hold` seconds ago, or beyond KEEP_VERSIONS and past the hold. Never a newest version."""
        if not self._orphans_kept():
            live = self._live()
            for d, ds, fs in os.walk(self.objects):
                for f in fs:
                    if f.endswith('.z') and f[:-2] not in live:
                        self._drop(f[:-2])
        now = self.clock()
        may_go = sorted(((v.get('until', v['taken']), k, v) for k, e in self.index.items()
                         for v in e['versions'][:-1] if now - v.get('until', v['taken']) >= self.hold),
                        key=lambda x: x[:2])
        for until, k, old in may_go:
            vs = self.index[k]['versions']
            extra = len(vs) > KEEP_VERSIONS
            if self._used <= self.cap and not extra:
                continue
            with self.ilock:                       # this one entry: another with the same contents has its own hold
                vs[:] = [v for v in vs if v is not old]
            if old['sha'] not in self._live():
                self._drop(old['sha'])

    # ------------------------------------------------------------------ recovery
    def plan(self, start, end):
        """What can be put back for an incident between start and end (times as from the clock / file times). A file
        changed after end is left alone, unless what it holds now looks encrypted or damaged further in: an attack does
        not stop at the alarm."""
        out = {'restore': [], 'no_version': [], 'changed_since': [], 'unchanged': []}
        for k, path, vs, gone in self._view():
            last = next((v for v in reversed(vs) if v['taken'] <= start), None)
            try:
                st = os.stat(path)
            except OSError:
                st = None
                if gone is not None and gone < start:
                    continue                               # already gone before the incident: deleted or moved by the user
            state = 'restore' if st is None else self._state(path, st, last, start, end)
            if state != 'restore':
                out[state].append(path)
            elif last:
                out['restore'].append({'path': path, 'sha': last['sha'], 'size': last['size'], 'missing': st is None})
            else:
                out['no_version'].append(path)
        return out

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
        read-only, and the "downloaded from the internet" mark is kept."""
        tmp, zone = path + '.ellis-restore', _zone(path) if st is not None else None
        locked = st is not None and not st.st_mode & stat.S_IWRITE
        try:
            with open(tmp, 'wb') as f:
                f.write(data)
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
        st = os.stat(path) if os.path.exists(path) else None
        if st is not None and st.st_size:
            # never replaced without a whole copy of what is there now
            if st.st_size > MAX_FILE:
                raise ValueError('it is now too large for Rewind to keep a copy of, so it was left as it is')
            cur = ransom.read_head(path, st.st_size + 1)
            if cur is None or len(cur) != st.st_size:
                raise ValueError('what it holds now could not be read, so it was left as it is')
            self._put(cur)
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
            self.restoring.clear()
            for it in items:
                try:
                    if not os.path.exists(self._obj(it['sha'])):
                        raise ValueError('the saved copy is missing')
                    ready.append((it, self._keep(it['path'])))
                except Exception as ex:
                    failed.append((it['path'], str(ex)[:200]))
            try:
                self._save()
            except OSError as ex:
                why = f'the list of kept copies could not be saved ({ex.strerror or ex}), so nothing was replaced'
                return {'ok': [], 'failed': failed + [(it['path'], why) for it, st in ready]}
            for it, st in ready:
                path = it['path']
                try:
                    data = self._get(it['sha'])
                    now = os.stat(path) if os.path.exists(path) else None
                    if now is not None and (st is None or (now.st_size, now.st_mtime_ns) != (st.st_size, st.st_mtime_ns)):
                        st = self._keep(path)               # written to since: keep that too
                        self._save()
                    os.makedirs(os.path.dirname(path), exist_ok=True)
                    self._replace(path, data, st if now is not None else None)
                    with open(path, 'rb') as f:
                        if sha256(f.read()) != it['sha']:
                            raise ValueError('the restored file did not match its fingerprint')
                    ok.append(path)
                except Exception as ex:
                    failed.append((path, str(ex)[:200]))
        return {'ok': ok, 'failed': failed}
