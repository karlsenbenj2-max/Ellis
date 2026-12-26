# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Riza Karlsen
"""Behaviour chains (Sentinel, backlog item 9): one program's steps put together over time.

The real-time checks each see one thing: a new file, a program starting, a new start-up entry, a connection. Each
alone is common. A program from your user folders that was just downloaded, then ran, then set itself to start with
Windows, then went online, is the shape of most malware installs. This joins those steps by the program's own file
and its child processes, and reports a chain once when three or more steps happened within CHAIN_WINDOW.

It only reports. Every step records where it came from, so the alert can say exactly what happened."""
import os
import threading
import time

CHAIN_WINDOW = 30 * 60.0      # seconds the steps of one chain may be spread over
NEED = 3                      # distinct steps that make a chain worth an alert
STEPS = ('downloaded', 'ran', 'starts automatically', 'went online')
STEP_WORDS = {'downloaded': 'was downloaded', 'ran': 'ran',
              'starts automatically': 'set itself to start automatically', 'went online': 'went online'}


def _key(path):
    return os.path.normcase(os.path.abspath(path)) if path else ''


class Tracker:
    """Feed it steps; it calls alarm(title, detail, path) once per chain. pids map to the program's file, and a child
    process started by a tracked program counts towards its parent's chain (a dropper starting its payload)."""

    def __init__(self, alarm, clock=time.monotonic):
        self.alarm, self.clock = alarm, clock
        self.steps = {}           # program key -> {step: (time, detail)}
        self.pid_prog = {}        # pid -> (the program whose chain it belongs to, its own program)
        self.files = {}           # program key -> the files of the programs that made its steps
        self.reported = set()
        self.lock = threading.Lock()

    def _prune(self, now):
        for k in list(self.steps):
            s = {st: v for st, v in self.steps[k].items() if now - v[0] <= CHAIN_WINDOW}
            if s:
                self.steps[k] = s
            else:
                del self.steps[k]
                self.files.pop(k, None)
                self.reported.discard(k)
        if len(self.pid_prog) > 20000:
            live = set(self.steps)
            self.pid_prog = {p: k for p, k in self.pid_prog.items() if k[0] in live}

    def files_of(self, path):
        """Every program that had a part in this program's chain, itself included."""
        with self.lock:
            return {_key(path)} | self.files.get(_key(path), set())

    def _add(self, prog, step, detail, by=''):
        now = self.clock()
        with self.lock:
            self._prune(now)
            if not prog:
                return
            self.steps.setdefault(prog, {})[step] = (now, detail)       # the latest time: it may happen again much later
            if by and by != prog:
                self.files.setdefault(prog, set()).add(by)
            s = self.steps[prog]
            if len(s) >= NEED and prog not in self.reported:
                self.reported.add(prog)
                done = [st for st in STEPS if st in s]
                name = os.path.basename(prog)
                self.alarm(f'{name} ' + ', then '.join(STEP_WORDS[x] for x in done),
                           'Steps, in the order they are usually done:\n' +
                           '\n'.join(f'- {STEP_WORDS[x]}: {s[x][1]}' for x in done) +
                           '\n\nEach step alone is common. Together, from a program in your user folders, they are '
                           'how most malware installs itself. Ellis has not stopped anything. If you did not install '
                           'this on purpose, scan it and consider quarantining it.', prog)

    def downloaded(self, path, source=''):
        self._add(_key(path), 'downloaded', path + (f' (from {source})' if source else ''))

    def ran(self, pid, ppid, path):
        prog = _key(path)
        with self.lock:
            parent = self.pid_prog.get(ppid, ('', ''))[0]
            # a child of a tracked program belongs to the parent's chain unless it is itself tracked
            if parent and parent != prog and prog not in self.steps:
                target = parent
            else:
                target = prog
            self.pid_prog[pid] = target, prog
        self._add(target, 'ran', f'{path} (PID {pid})', prog)

    def persisted(self, target_path, where):
        self._add(_key(target_path), 'starts automatically', f'{where}: {target_path}')

    def connected(self, pid, path, remote):
        own = _key(path)
        with self.lock:
            prog, noted = self.pid_prog.get(pid, (own, own))
        if own and noted != own:                    # Windows has given the number of an ended process to another program
            prog = own
        self._add(prog, 'went online', f'{path or "PID " + str(pid)} -> {remote}', own)
