# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Riza Karlsen
"""Singularity: the coordinator for Ellis's protection agents (milestone M1, report-only).

What it does today:
- names the agents and says honestly what each one can do: block before a program runs, detect after the fact,
  restore files, or not built yet (goal G6);
- keeps each agent's health from its checks, with a circuit breaker: a check that fails again and again is paused
  for a while and shown as offline, so a broken check can't keep the PC busy (safety rule A4);
- counts one event once: the same finding about the same thing is not reported twice in a short time, even when two
  checks see it (safety rule A8).

Nothing here blocks, quarantines or changes anything. Every agent that could act starts in report-only mode."""
import threading
import time

# Agent, what it can do today, and which real-time checks belong to it.
#   'detects'  - sees threats after a file appears or a program has started
#   'restores' - can put files back
#   'blocks'   - can stop a program before it runs
#   'pauses'   - pauses a program just after it starts and stops a risky file from starting; not a block before launch
#   'planned'  - not built yet
AGENTS = {
    'Aegis': {'role': 'File scanner', 'can': 'detects', 'checks': ('files', 'drives'),
              'what': 'Scans new files, USB drives and programs you run, with the rules and the learned check.'},
    'Sentinel': {'role': 'Behaviour monitoring', 'can': 'detects',
                 'checks': ('processes', 'clickfix', 'network', 'persistence', 'defender', 'ransom', 'tripwire', 'extensions'),
                 'what': 'Watches programs and scripts as they start, the code PowerShell runs, start-up entries, connections and mass file changes. '
                         'It warns after something has started; it does not stop it.'},
    'Gatekeeper': {'role': 'Pauses risky programs (trial)', 'can': 'pauses', 'checks': (), 'mode': 'gatekeeper',
                   'what': 'Pauses a program that starts from outside Windows and Program Files while it is scanned. One '
                           'rated High or Critical, or that could not be checked, stays paused and Ellis asks you, with the reasons: Allow or Block. '
                           'A check that takes longer than 3 seconds lets it go on until it is done. Ellis can be '
                           'wrong, so it never blocks by itself. It notices a program a moment after it starts, so '
                           'it is not a block before launch. "Watching" means it only writes down what it would '
                           'have done.'},
    'Rewind': {'role': 'Ransomware recovery (trial)', 'can': 'restores', 'checks': ('rewind',), 'setting': 'rewind', 'default': False,
               'what': 'Keeps earlier versions of your documents and pictures on this PC while real-time protection '
                       'is on, and puts them back when you ask. Off until you turn it on in Settings. It is new: '
                       'keep your backups or OneDrive version history as well.'},
    'Spectre': {'role': 'New and rare software', 'can': 'detects', 'checks': (), 'setting': 'prevalence',
                'what': 'Remembers when each program was first seen on this PC and how many copies there are. '
                        'Being new adds only a little; nothing is sent anywhere.'},
}
CHECK_AGENT = {c: a for a, info in AGENTS.items() for c in info['checks']}

TRIP_FAILS = 5                 # failures ...
TRIP_WINDOW = 600.0            # ... within this many seconds open the circuit
PAUSE = 600.0                  # how long a tripped check rests before it is tried again
DEDUP_WINDOW = 120.0           # the same finding about the same thing within this time is reported once


class Breaker:
    """Per-check circuit breaker. allowed(name) is False while the check rests after repeated failures."""

    def __init__(self, clock=time.monotonic):
        self.clock = clock
        self.fails = {}            # name -> [times]
        self.paused_until = {}     # name -> time
        self.trips = {}            # name -> how many times it tripped
        self.lock = threading.Lock()

    def allowed(self, name):
        with self.lock:
            until = self.paused_until.get(name)
            if until is None:
                return True
            if self.clock() >= until:
                del self.paused_until[name]
                self.fails[name] = []
                return True
            return False

    def record(self, name, ok):
        """Returns True when this failure opened the circuit."""
        now = self.clock()
        with self.lock:
            if ok:
                self.fails[name] = []
                return False
            f = [t for t in self.fails.get(name, []) if now - t <= TRIP_WINDOW] + [now]
            self.fails[name] = f
            if len(f) >= TRIP_FAILS and name not in self.paused_until:
                self.paused_until[name] = now + PAUSE
                self.trips[name] = self.trips.get(name, 0) + 1
                return True
            return False

    def paused(self):
        now = self.clock()
        with self.lock:
            return {n: max(0, int(u - now)) for n, u in self.paused_until.items() if u > now}


class Dedup:
    """seen(key) is True when the same key was reported within DEDUP_WINDOW."""

    def __init__(self, clock=time.monotonic, limit=5000, window=None):
        self.clock, self.limit, self.window = clock, limit, window
        self.last = {}
        self.lock = threading.Lock()

    def seen(self, key):
        now, window = self.clock(), self.window or DEDUP_WINDOW
        with self.lock:
            t = self.last.get(key)
            if t is not None and now - t <= window:
                return True                     # the time stays that of the report, or steady repeats would silence it for good
            self.last[key] = now
            if len(self.last) > self.limit:
                self.last = {k: v for k, v in self.last.items() if now - v <= window}
            return False


class Waiting:
    """Notifications that wait for their turn, by the program they are about. A program gets FREE a day at once; what else it
    starts is told together, every LATER seconds. One notification can be about several programs. (Of more than MAX commands of
    one program waiting at once, the notification counts only the first MAX; the Event log has them all.)"""
    FREE, DAY, LATER, GAP, MAX = 3, 86400, 4 * 3600, 60, 5000

    def __init__(self, clock=time.monotonic):
        self.clock, self.groups, self.told, self.last, self.again = clock, {}, {}, None, 0.0
        self.lock = threading.Lock()                    # findings come from several threads

    def add(self, who, key, level, title, after=None):
        """after: seconds to wait, whatever this program had so far."""
        now = self.clock()
        with self.lock:
            t = [x for x in self.told.get(who, ()) if now - x < self.DAY]
            at = now + after if after is not None else now if len(t) < self.FREE else t[-1] + self.LATER
            items = self.groups.setdefault(who, (at, {}))[1]
            if len(items) < self.MAX:
                items[key] = (level, title)

    def due(self):
        """(programs, {key: (level, title)}) to tell about now, in one notification."""
        now = self.clock()
        with self.lock:
            who = [w for w, (at, _) in self.groups.items() if at <= now]
            items = {k: v for w in who for k, v in self.groups[w][1].items()}
        soon = self.last is not None and now - self.last < self.GAP and all(v[0] == 'medium' for v in items.values())
        return ([], {}) if soon else (who, items)

    def done(self, who, items):
        """These were told. One that came in meanwhile stays, for the next time."""
        with self.lock:
            self.last = now = self.clock()
            self.told = {w: t for w, t in self.told.items() if now - t[-1] < self.DAY}
            for w in who:
                self.told.setdefault(w, []).append(now)
                left = {k: v for k, v in self.groups.pop(w, (0, {}))[1].items() if k not in items}
                if left:
                    self.groups[w] = (now if len(self.told[w]) < self.FREE else now + self.LATER, left)

    def forget(self):
        with self.lock:
            self.groups.clear()


def event_key(level, title, path=''):
    """A stable name for one finding about one thing. Numbers in the title (counts, PIDs, times) are ignored, so
    "12 files changed" and "13 files changed" about the same folder are the same finding."""
    import re
    return (str(level), re.sub(r'\d+', '#', str(title)).strip().lower(), str(path or '').strip().lower())


def layers(settings, mon_status, breaker_paused):
    """[{name, role, can, state, what}] for the UI. state: 'on', 'off', 'offline' (failing or paused), or 'planned'."""
    checks = (mon_status or {}).get('checks') or {}
    alive = bool(mon_status and mon_status.get('alive'))
    out = []
    for name, info in AGENTS.items():
        if info['can'] == 'planned':
            state = 'planned'
        elif info.get('mode'):
            # a three-way setting: acting ('block'), only writing down ('watch') or off; it needs the watch on programs
            mode = (settings or {}).get(info['mode'], 'watch')
            running = alive and (checks.get('processes') or {}).get('enabled', True)
            state = 'off' if mode == 'off' or not running else 'on' if mode == 'block' else 'watching'
        elif info.get('setting') and not (settings or {}).get(info['setting'], info.get('default', True)):
            state = 'off'
        elif info.get('setting') and not info['checks']:
            state = 'on'
        elif info.get('setting'):
            # switched on, but it only works while its check runs
            bad = [c for c in info['checks'] if not (checks.get(c) or {}).get('ok', True) or c in breaker_paused]
            state = 'off' if not alive else 'offline' if bad else 'on'
        elif not alive:
            state = 'off'
        else:
            mine = [c for c in info['checks'] if c in checks]
            enabled = [c for c in mine if checks[c].get('enabled')]
            bad = [c for c in enabled if not checks[c].get('ok', True) or c in breaker_paused]
            state = 'off' if not enabled else 'offline' if bad else 'on'
        out.append({'name': name, 'role': info['role'], 'can': info['can'], 'state': state, 'what': info['what']})
    return out
