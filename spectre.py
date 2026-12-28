# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Riza Karlsen
"""Spectre: how new and how rare a program is on this PC (milestone M5). Local only: nothing is sent anywhere.

For each program fingerprint (SHA-256) it remembers when it was first seen and in how many places. A program that
is brand new to this PC is a little more suspicious than one that has been around for months, but only a little:
most new programs are things you just installed. So "new here" adds a few soft points at most, never enough to
raise a rating on its own, and a valid signature discounts it like any other soft signal."""
import json
import os
import threading
import time

NEW_FOR = 24 * 3600             # "new to this PC": first seen, and the file made, within the last day
NEW_POINTS = 3
MAX_ENTRIES = 50000             # oldest sightings are forgotten past this
MAX_PATHS = 8                   # places remembered per fingerprint


class Prevalence:
    def __init__(self, path, clock=time.time):
        self.path, self.clock = path, clock
        self.lock = threading.Lock()
        self.dirty = 0
        try:
            with open(path, encoding='utf-8') as f:
                d = json.load(f)
            self.seen = d if isinstance(d, dict) else {}
        except (OSError, ValueError):
            self.seen = {}

    def record(self, sha, path):
        """Notes a sighting. Returns (first_seen, number of places)."""
        now = self.clock()
        key = os.path.normcase(os.path.abspath(path))
        with self.lock:
            e = self.seen.get(sha)
            if not isinstance(e, dict):
                e = self.seen[sha] = {'first': now, 'paths': []}
                self.dirty += 1
            if key not in e['paths']:
                e['paths'] = (e['paths'] + [key])[-MAX_PATHS:]
                self.dirty += 1
            return e['first'], len(e['paths'])

    def save(self, force=False):
        with self.lock:
            if not self.dirty or (not force and self.dirty < 50):
                return
            if len(self.seen) > MAX_ENTRIES:
                keep = sorted(self.seen.items(), key=lambda kv: -kv[1].get('first', 0))[:MAX_ENTRIES]
                self.seen = dict(keep)
            data = json.dumps(self.seen, separators=(',', ':'))
            self.dirty = 0
        tmp = self.path + '.tmp'
        try:
            with open(tmp, 'w', encoding='utf-8') as f:
                f.write(data)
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
