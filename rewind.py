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
Built and tested in throwaway folders; not yet switched on in the app."""
import hashlib
import json
import os
import threading
import time
import zlib

import ransom

MAX_FILE = 256 * 2 ** 20         # files larger than this are not versioned
KEEP_VERSIONS = 5                # versions kept per file
HOLD = 7 * 86400                 # a replaced version is kept at least this long, whatever the cap
SKIP_DIRS = {'node_modules', '.git', '$recycle.bin', 'appdata'}
NOT_ON_DISK = 0x400 | 0x1000 | 0x40000 | 0x400000    # a link, offline, or fetched from the cloud when opened


def sha256(b):
    return hashlib.sha256(b).hexdigest()


class Vault:
    def __init__(self, root, cap_bytes, clock=time.time, hold=HOLD):
        self.root, self.cap, self.clock, self.hold = root, int(cap_bytes), clock, hold
        self.full = 0                      # versions not kept in the last snapshot because the store was full
        self.objects = os.path.join(root, 'objects')
        self.index_path = os.path.join(root, 'index.json')
        self.lock = threading.Lock()
        os.makedirs(self.objects, exist_ok=True)
        self.index = self._load()          # norm path -> {'path', 'versions': [{sha, size, mtime_ns, taken, until}]}
        self._used = sum(os.path.getsize(os.path.join(d, f)) for d, ds, fs in os.walk(self.objects) for f in fs)

    # ------------------------------------------------------------------ storage
    def _load(self):
        try:
            with open(self.index_path, encoding='utf-8') as f:
                d = json.load(f)
            return d if isinstance(d, dict) else {}
        except (OSError, ValueError):
            return {}

    def _save(self):
        tmp = self.index_path + '.tmp'
        with open(tmp, 'w', encoding='utf-8') as f:
            json.dump(self.index, f, separators=(',', ':'))
        os.replace(tmp, self.index_path)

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
            try:
                for top in folders:
                    for d, ds, fs in os.walk(top):
                        ds[:] = [x for x in ds if x.lower() not in SKIP_DIRS and not x.startswith('.')]
                        for f in fs:
                            if stop():
                                return stored
                            stored += self._version(os.path.join(d, f))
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
                    if stop():
                        break
                    stored += self._version(p)
            finally:
                self._prune()
                self._save()
        return stored

    def listing(self, query='', limit=200):
        """Files that have saved versions, newest change first: [{'path', 'versions': [{'taken', 'size'}, newest
        first]}]. query: text that must be in the path. Reads the index only."""
        q = (query or '').lower()
        with self.lock:
            rows = [{'path': e['path'], 'versions': [{'taken': v['taken'], 'size': v['size']} for v in reversed(e['versions'])]}
                    for e in self.index.values() if e['versions'] and q in e['path'].lower()]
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
        e = self.index.setdefault(k, {'path': path, 'versions': []})
        vs = e['versions']
        if vs and vs[-1]['size'] == st.st_size and vs[-1]['mtime_ns'] == st.st_mtime_ns:
            return 0
        if self._used >= self.cap:
            self._prune()
            if self._used >= self.cap:
                self.full += 1                     # nothing may be removed yet: the versions already kept stay
                if not vs:
                    del self.index[k]
                return 0
        data = ransom.read_head(path, st.st_size + 1)
        if data is None or len(data) != st.st_size:
            if not vs:
                del self.index[k]
            return 0                               # changed or unreadable while reading: next time
        sha = self._put(data)
        if vs and vs[-1]['sha'] == sha:
            vs[-1].update(size=st.st_size, mtime_ns=st.st_mtime_ns)
            return 0
        now = self.clock()
        if vs:
            vs[-1]['until'] = now                  # when it stopped being the newest: the hold counts from here
        vs.append({'sha': sha, 'size': st.st_size, 'mtime_ns': st.st_mtime_ns, 'taken': now})
        return 1

    def _live(self):
        return {v['sha'] for e in self.index.values() for v in e['versions']}

    def _prune(self):
        """Removes saved copies nothing refers to, then, while the store is over its cap, the oldest versions that may
        go: replaced at least `hold` seconds ago, or beyond KEEP_VERSIONS and past the hold. Never a newest version."""
        live = self._live()
        for d, ds, fs in os.walk(self.objects):
            for f in fs:
                if f.endswith('.z') and f[:-2] not in live:
                    self._drop(f[:-2])
        now = self.clock()
        may_go = sorted((v.get('until', v['taken']), k, v['sha']) for k, e in self.index.items()
                        for v in e['versions'][:-1] if now - v.get('until', v['taken']) >= self.hold)
        for until, k, sha in may_go:
            vs = self.index[k]['versions']
            extra = len(vs) > KEEP_VERSIONS
            if self._used <= self.cap and not extra:
                continue
            vs[:] = [v for v in vs[:-1] if v['sha'] != sha] + vs[-1:]
            if sha not in self._live():
                self._drop(sha)

    # ------------------------------------------------------------------ recovery
    def plan(self, start, end):
        """What can be put back for an incident between start and end (times as from the clock / file times)."""
        out = {'restore': [], 'no_version': [], 'changed_since': [], 'unchanged': []}
        for k, e in self.index.items():
            path, vs = e['path'], e['versions']
            before = [v for v in vs if v['taken'] <= start]
            try:
                st = os.stat(path)
                mtime = st.st_mtime_ns / 1e9
            except OSError:
                st, mtime = None, None
            if st is not None and before and before[-1]['size'] == st.st_size and \
                    before[-1]['mtime_ns'] == st.st_mtime_ns:
                # Same size and same time is not proof when that time is inside the incident: encrypting in place
                # keeps the size, and a write within one tick of the file clock keeps the time. Then the contents
                # decide; a file that cannot be read counts as changed. Files last written well before the incident
                # are not read, so a plan over a large folder stays quick.
                same = True
                if mtime >= start - 2:
                    try:
                        same = sha256(ransom.read_head(path, MAX_FILE + 1)) == before[-1]['sha']
                    except OSError:
                        same = False
                if same:
                    out['unchanged'].append(path)
                    continue
                out['restore'].append({'path': path, 'sha': before[-1]['sha'], 'size': before[-1]['size'],
                                       'missing': False})
                continue
            if st is not None and mtime > end:
                out['changed_since'].append(path)          # edited after the incident: yours, left alone
                continue
            if st is not None and mtime < start:
                out['unchanged'].append(path)
                continue
            if before:
                out['restore'].append({'path': path, 'sha': before[-1]['sha'], 'size': before[-1]['size'],
                                       'missing': st is None})
            else:
                out['no_version'].append(path)
        return out

    def restore(self, items):
        """Puts back each planned file and checks it. The current (damaged) contents are stored first, so this
        can be undone. Returns {'ok': [paths], 'failed': [(path, why)]}."""
        ok, failed = [], []
        with self.lock:
            for it in items:
                path = it['path']
                try:
                    data = self._get(it['sha'])
                    if os.path.exists(path):
                        cur = ransom.read_head(path, MAX_FILE + 1)
                        if cur:
                            self._put(cur)
                            e = self.index[os.path.normcase(path)]
                            st = os.stat(path)
                            e['versions'].append({'sha': sha256(cur), 'size': len(cur), 'mtime_ns': st.st_mtime_ns,
                                                  'taken': self.clock(), 'replaced_by_restore': True})
                    os.makedirs(os.path.dirname(path), exist_ok=True)
                    tmp = path + '.ellis-restore'
                    with open(tmp, 'wb') as f:
                        f.write(data)
                    os.replace(tmp, path)
                    with open(path, 'rb') as f:
                        if sha256(f.read()) != it['sha']:
                            raise ValueError('the restored file did not match its fingerprint')
                    ok.append(path)
                except Exception as ex:
                    failed.append((path, str(ex)[:200]))
            self._save()
        return {'ok': ok, 'failed': failed}
