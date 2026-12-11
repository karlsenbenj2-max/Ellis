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

Storage stays under a cap: the oldest versions are removed first, never a file's only version while it has room.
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
SKIP_DIRS = {'node_modules', '.git', '$recycle.bin', 'appdata'}


def sha256(b):
    return hashlib.sha256(b).hexdigest()


class Vault:
    def __init__(self, root, cap_bytes, clock=time.time):
        self.root, self.cap, self.clock = root, int(cap_bytes), clock
        self.objects = os.path.join(root, 'objects')
        self.index_path = os.path.join(root, 'index.json')
        self.lock = threading.Lock()
        os.makedirs(self.objects, exist_ok=True)
        self.index = self._load()          # norm path -> {'path', 'versions': [{sha, size, mtime_ns, taken}]}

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
            with open(tmp, 'wb') as f:
                f.write(zlib.compress(data, 6))
            os.replace(tmp, p)
        return sha

    def _get(self, sha):
        with open(self._obj(sha), 'rb') as f:
            data = zlib.decompress(f.read())
        if sha256(data) != sha:
            raise ValueError('the saved copy is damaged')
        return data

    def used(self):
        n = 0
        for d, ds, fs in os.walk(self.objects):
            n += sum(os.path.getsize(os.path.join(d, f)) for f in fs)
        return n

    # ------------------------------------------------------------------ snapshots
    def snapshot(self, folders):
        """Stores a version of every file that changed since its last one. Returns how many were stored."""
        stored = 0
        with self.lock:
            for top in folders:
                for d, ds, fs in os.walk(top):
                    ds[:] = [x for x in ds if x.lower() not in SKIP_DIRS and not x.startswith('.')]
                    for f in fs:
                        stored += self._version(os.path.join(d, f))
            self._prune()
            self._save()
        return stored

    def _version(self, path):
        try:
            st = os.stat(path)
        except OSError:
            return 0
        if st.st_size > MAX_FILE or ransom.ext_of(path) not in ransom.PERSONAL_EXTS:
            return 0
        k = os.path.normcase(path)
        e = self.index.setdefault(k, {'path': path, 'versions': []})
        vs = e['versions']
        if vs and vs[-1]['size'] == st.st_size and vs[-1]['mtime_ns'] == st.st_mtime_ns:
            return 0
        data = ransom.read_head(path, st.st_size + 1)
        if data is None or len(data) != st.st_size:
            return 0                               # changed or unreadable while reading: next time
        sha = self._put(data)
        if vs and vs[-1]['sha'] == sha:
            vs[-1].update(size=st.st_size, mtime_ns=st.st_mtime_ns)
            return 0
        vs.append({'sha': sha, 'size': st.st_size, 'mtime_ns': st.st_mtime_ns, 'taken': self.clock()})
        del vs[:-KEEP_VERSIONS]
        return 1

    def _prune(self):
        """Removes the oldest versions until the store fits the cap. A file's newest version goes last."""
        live = {v['sha'] for e in self.index.values() for v in e['versions']}
        for d, ds, fs in os.walk(self.objects):
            for f in fs:
                if f.endswith('.z') and f[:-2] not in live:
                    os.remove(os.path.join(d, f))
        while self.used() > self.cap:
            older = [(v['taken'], k, i) for k, e in self.index.items() for i, v in enumerate(e['versions'])
                     if len(e['versions']) > 1]
            if not older:
                older = [(e['versions'][0]['taken'], k, 0) for k, e in self.index.items() if e['versions']]
            if not older:
                break
            t, k, i = min(older)
            sha = self.index[k]['versions'].pop(i)['sha']
            if not self.index[k]['versions']:
                del self.index[k]
            if sha not in {v['sha'] for e in self.index.values() for v in e['versions']}:
                try:
                    os.remove(self._obj(sha))
                except OSError:
                    pass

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
                out['unchanged'].append(path)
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
