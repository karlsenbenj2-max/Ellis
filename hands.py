# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Riza Karlsen
"""Many hands: a large scan reads several files at the same time.

Python runs one thing at a time in each process, so a scan used one processor core however many there are. Here a few more
Ellis processes each take apart one file after another with exactly the same code (engine.look_at) and send back what they
found. Everything that decides something stays in the process that scans: what is remembered, signatures, Defender, the allow
list, quarantine.

They are started for one scan and end with it. They talk over their own input and output only, one line of JSON each way, and
end by themselves when the process that started them is gone. One that breaks down costs one file, which is then reported as
"could not be fully checked", never as clean."""
import collections
import json
import os
import queue
import subprocess
import sys
import threading
import time

MOST = 12                       # 90% of 1,500 files: 8.6 s with 8, 5.9 with 12, 5.1 with 16, which is little for a much warmer PC
MIN_FILES = 40                  # fewer are read before the others have started
MB_EACH = 350                   # free memory each of them should find
AHEAD = 3                       # files handed out to each before it asks, so none of them ever waits
STUCK = 600                     # seconds for one file (its own time limit is 90): then the process is ended


def free_memory():
    """Megabytes that programs can still have without Windows having to swap. Unknown: plenty."""
    try:
        import ctypes

        class Status(ctypes.Structure):
            _fields_ = [('size', ctypes.c_ulong), ('load', ctypes.c_ulong)] + [(n, ctypes.c_ulonglong) for n in (
                'total', 'free', 'page_total', 'page_free', 'virtual', 'virtual_free', 'extended')]
        s = Status(ctypes.sizeof(Status))
        if ctypes.windll.kernel32.GlobalMemoryStatusEx(ctypes.byref(s)):
            return s.free >> 20
    except Exception:
        pass
    return 1 << 20


def how_many(files):
    """How many processes should read this many files? 1: this one does it alone."""
    cores = os.cpu_count() or 1
    if files is None or files < MIN_FILES or cores < 4 or os.name != 'nt' or getattr(sys, 'frozen', False):
        return 1
    n = min(MOST, cores // 2, files // 10, free_memory() // MB_EACH)
    return n if n > 1 else 1


def command():
    here = os.path.dirname(os.path.abspath(__file__))
    return [sys.executable, '-X', 'utf8', os.path.join(here, 'hands.py'), '--look']


class Hand:
    """One of the processes."""

    def __init__(self, told, answers):
        self.jobs = collections.OrderedDict()       # what it was given and has not answered: {path: since when}
        self.answered = 0
        self.p = subprocess.Popen(command(), stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
                                  creationflags=0x08000000 | 0x00004000 if os.name == 'nt' else 0)     # no window, below normal
        self.say(told)
        threading.Thread(target=self._listen, args=(answers,), name='scan-hand', daemon=True).start()

    def say(self, d):
        try:
            self.p.stdin.write(json.dumps(d).encode('ascii') + b'\n')
            self.p.stdin.flush()
            return True
        except (OSError, ValueError):
            return False                            # it has ended: _listen says so

    def _listen(self, answers):
        try:
            for line in self.p.stdout:
                answers.put((self, json.loads(line)))
        except (OSError, ValueError):
            pass
        answers.put((self, None))

    def end(self):
        try:
            self.p.kill()
        except OSError:
            pass
        try:
            self.p.stdin.close()
        except OSError:
            pass


class Hands:
    """give() a file, and take() what was found, in any order."""

    def __init__(self, n, told):
        self.told, self.answers = told, queue.Queue()
        self.hands, self.more = [], n               # more: how many may still be started. Each one is, once all others have work:
                                                    # a scan that finds nearly every file unchanged needs none of them
        self.same = {}                              # (name, size) -> who had such a file: exact copies are read once (_analyze_once)
        self.starts = 0

    def waiting(self):
        return sum(len(h.jobs) for h in self.hands)

    def room(self, most=None):
        """Can another file be given? most: how many of them may work at the moment."""
        return self._may_grow(most) or any(len(h.jobs) < AHEAD for h in self.hands[:most])

    def _may_grow(self, most):
        return self.more > 0 and (most is None or len(self.hands) < most)

    def usable(self):
        return bool(self.hands or self.more > 0)

    def give(self, path, size=0, known=None, key=None, most=None):
        """known: the file's fingerprints from an earlier scan, which then need not be worked out again. key: see engine."""
        if self._may_grow(most) and all(h.jobs for h in self.hands[:most]):
            try:
                self.hands.append(Hand(self.told, self.answers))
                self.more -= 1
            except OSError:                         # Windows starts no more of them
                self.more = 0
        free = [h for h in self.hands[:most] if len(h.jobs) < AHEAD] or self.hands[:most]
        if not free:
            self.answers.put((None, {'path': path, 'r': None}))
            return
        kind = os.path.basename(path).lower(), size
        h = self.same.get(kind)
        if h not in free:
            h = min(free, key=lambda x: len(x.jobs))
            if len(self.same) > 300000:
                self.same.clear()
            self.same[kind] = h
        h.jobs[path] = time.monotonic()
        h.say({'path': path, 'known': known, 'key': key})

    def take(self, wait=0.2):
        """[(path, answer)] of what is done. answer None: the process broke down over this file. {'r': None}: nobody read it yet."""
        out = []
        try:
            got = self.answers.get(timeout=wait)
            while True:
                out += self._one(*got)
                got = self.answers.get_nowait()
        except queue.Empty:
            pass
        now = time.monotonic()
        for h in self.hands:
            first = next(iter(h.jobs.values()), now)
            if now - first > STUCK:
                h.end()                             # (_listen then reports the end)
        return out

    def _one(self, h, d):
        if h is None:
            return [(d['path'], d)]
        if h not in self.hands:
            return []
        if d is not None:
            h.jobs.pop(d['path'], None)
            h.answered += 1
            if h.jobs:                              # the next one starts only now
                h.jobs[next(iter(h.jobs))] = time.monotonic()
            return [(d['path'], d)]
        # It has ended. The file it was at is the likely reason; the others go to a new one.
        h.end()
        left = list(h.jobs)
        self.starts += 1
        new, here = None, {'r': None}               # (here: the process that scans reads the file itself)
        if h.answered and self.starts <= 50:        # one that never answered will not do so the next time either
            try:
                new = Hand(self.told, self.answers)
            except OSError:
                pass
        i = self.hands.index(h)
        if new is None:
            del self.hands[i]
            return [(p, None if h.answered and p == left[0] else here) for p in left]
        self.hands[i] = new
        self.same = {k: (new if x is h else x) for k, x in self.same.items()}
        for p in left[1:]:
            new.jobs[p] = time.monotonic()
            new.say({'path': p, 'known': None, 'key': None})
        return [(p, None) for p in left[:1]]

    def end(self):
        for h in self.hands:
            h.end()
        self.hands, self.more = [], 0


# ----------------------------------------------------------------------------- inside such a process
def _unbind():
    """Windows hands the limits of the process that started this one on: Ellis itself stays on a few slow cores. This one may use
    them all, at a priority below everything the user does."""
    try:
        import ctypes
        k = ctypes.windll.kernel32
        k.GetCurrentProcess.restype = ctypes.c_void_p
        h = ctypes.c_void_p(k.GetCurrentProcess())
        have, all_ = ctypes.c_size_t(), ctypes.c_size_t()
        if k.GetProcessAffinityMask(h, ctypes.byref(have), ctypes.byref(all_)) and all_.value:
            k.SetProcessAffinityMask(h, all_)
        k.SetPriorityClass(h, 0x4000)

        class Throttling(ctypes.Structure):
            _fields_ = [('version', ctypes.c_ulong), ('control', ctypes.c_ulong), ('state', ctypes.c_ulong)]
        t = Throttling(1, 1, 0)                     # not in Windows' power saving mode
        k.SetProcessInformation(h, 4, ctypes.byref(t), ctypes.sizeof(t))
        k.SetErrorMode(0x8007)                      # a crash shows no window
    except Exception:
        pass


def look():
    """Reads what to do from standard input until it ends."""
    given, out = sys.stdin.buffer, os.fdopen(os.dup(1), 'wb')
    os.dup2(2, 1)                                   # what anything prints does not get between the answers
    _unbind()
    told = json.loads(given.readline())
    import engine as E
    E.looks_for_another(told)
    same = set()
    for line in given:
        job = json.loads(line)
        r = E.look_at(job['path'], told['settings'], same, known=job.get('known'), key=job.get('key'))
        try:
            text = json.dumps({'path': job['path'], 'r': r})
        except (TypeError, ValueError):             # something that JSON does not know: the other process reads the file itself
            text = json.dumps({'path': job['path'], 'r': None})
        out.write(text.encode('ascii') + b'\n')
        out.flush()


if __name__ == '__main__' and sys.argv[1:] == ['--look']:
    try:
        look()
    except (KeyboardInterrupt, OSError, ValueError):
        pass
    sys.stderr = None
    os._exit(0)
