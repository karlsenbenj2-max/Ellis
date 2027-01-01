# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Riza Karlsen
"""Spectre: how new and how rare a program is on this PC (milestone M5). Local only: nothing is sent anywhere.

For each program fingerprint (SHA-256) it remembers when it was first seen and in how many places. A program that
is brand new to this PC is a little more suspicious than one that has been around for months, but only a little:
most new programs are things you just installed. So "new here" adds a few soft points at most, never enough to
raise a rating on its own, and a valid signature discounts it like any other soft signal."""
import json
from itertools import islice
import os
import threading
import time

NEW_FOR = 24 * 3600             # "new to this PC": first seen, and the file made, within the last day
NEW_POINTS = 3
MAX_ENTRIES = 50000             # oldest sightings are forgotten past this
MAX_PATHS = 8                   # places remembered per fingerprint


def _compact(obj):
    """Keep the existing disk format, but use one immutable tuple per sighting in memory."""
    if isinstance(obj.get('first'), (int, float)) and isinstance(obj.get('paths'), list):
        return (obj['first'], *obj['paths'][-MAX_PATHS:])
    return obj


def _write_store(f, snapshot):
    # Convert a bounded batch at a time. A full second dictionary and one giant
    # JSON string would otherwise coexist with the live store during every save.
    f.write('{')
    entries = iter(snapshot.items())
    sep = ''
    while batch := dict(islice(entries, 512)):
        for sha, entry in batch.items():
            batch[sha] = {'first': entry[0], 'paths': entry[1:]}
        f.write(sep + json.dumps(batch, separators=(',', ':'))[1:-1])
        sep = ','
    f.write('}')


class Prevalence:
    def __init__(self, path, clock=time.time):
        self.path, self.clock = path, clock
        self.lock = threading.Lock()
        self.dirty = 0
        try:
            with open(path, encoding='utf-8') as f:
                d = json.load(f, object_hook=_compact)
            self.seen = d if isinstance(d, dict) else {}
            for sha in [k for k, v in self.seen.items() if not isinstance(v, tuple)]:
                del self.seen[sha]
        except (OSError, ValueError):
            self.seen = {}

    def record(self, sha, path):
        """Notes a sighting. Returns (first_seen, number of places)."""
        now = self.clock()
        key = os.path.normcase(os.path.abspath(path))
        with self.lock:
            e = self.seen.get(sha)
            if e is None:
                e = (now,)
                self.dirty += 1
            if key not in e:
                if len(e) > MAX_PATHS:
                    e = (e[0], *e[2:])     # drop the oldest path, retaining the timestamp
                e = self.seen[sha] = (*e, key)
                self.dirty += 1
            return e[0], len(e) - 1

    def save(self, force=False):
        with self.lock:
            if not self.dirty or (not force and self.dirty < 50):
                return
            if len(self.seen) > MAX_ENTRIES:
                keys = sorted(self.seen, key=lambda k: -self.seen[k][0])
                self.seen = {k: self.seen[k] for k in keys[:MAX_ENTRIES]}
            snapshot = self.seen.copy()
            self.dirty = 0
        tmp = self.path + '.tmp'
        try:
            with open(tmp, 'w', encoding='utf-8') as f:
                _write_store(f, snapshot)
                f.flush()
                os.fsync(f.fileno())                # a power cut must not empty it: every program would look new again
            os.replace(tmp, self.path)
        except OSError:
            pass


def judge(first_seen, places, made, now):
    """(points, reason) or None. `made` is the file's creation time."""
    if now - first_seen < NEW_FOR and now - made < NEW_FOR and places == 1:
        return NEW_POINTS, 'is new to this PC (first seen in the last day, one copy) - on its own this means little'
    return None
