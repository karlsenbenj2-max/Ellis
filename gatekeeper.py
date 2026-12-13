# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Riza Karlsen
"""Gatekeeper: keeps a risky program from running, without administrator rights.

Two parts, both undoable, both only for programs in folders the user can write to:

1. The file lock. A program file rated High or Critical gets one extra permission entry, "Everyone: deny execute".
   Windows then refuses to start it ("Access is denied"). The file is not moved, changed or hidden, it can still be
   read, scanned, quarantined and deleted, and unlock_file() takes the entry off again.
2. The pause. A program that starts from a user folder is paused (suspended) while it is scanned, for at most
   HOLD_DEADLINE seconds. Low and Medium: it continues. High or Critical: it stays paused until the user chooses
   "let it continue" or "stop it". It is noticed by looking at the process list every POLL seconds, so it has
   already run for up to that long: this is a pause shortly after the start, not a block before it.

Modes (the 'gatekeeper' setting): 'off'; 'watch' does every step except the lock and the pause themselves, and
writes what it would have done to the log; 'block' does them.

What it never does: touch a program outside user folders (Windows, Program Files), one with a valid signature,
one on the allow list, Ellis itself or a program Ellis started; end a program by itself; keep anything paused once
real-time protection stops (everything is released). A scan that is not finished in time lets the program go.
"""
import os, json, time, threading, ctypes
from ctypes import wintypes as W

import engine as E
import syscheck as S
import gatelock as GL

MODES = ('off', 'watch', 'block')
STATE_FILE = os.path.join(E.APP_DIR, 'gatekeeper.json')
LOCK_LEVELS = ('high', 'critical')
HOLD_DEADLINE = 3.0             # seconds a starting program may be paused while it is scanned
POLL = 0.15                     # seconds between looks at the process list
MAX_HELD = 8                    # programs paused at once; past this, new ones are not paused
LOCKS_MAX = 500

_state_lock = threading.Lock()


# ----------------------------------------------------------------------------- the list Ellis keeps
def _load():
    try:
        with open(STATE_FILE, encoding='utf-8') as f:
            d = json.load(f)
        if isinstance(d, dict):
            d.setdefault('locks', {})
            d.setdefault('held', [])
            if isinstance(d['locks'], dict) and isinstance(d['held'], list):
                return d
    except (OSError, ValueError):
        pass
    return {'locks': {}, 'held': []}


def _save(d):
    os.makedirs(E.APP_DIR, exist_ok=True)
    tmp = STATE_FILE + '.tmp'
    with open(tmp, 'w', encoding='utf-8') as f:
        json.dump(d, f, indent=1)
    os.replace(tmp, STATE_FILE)


def _key(path):
    return os.path.normcase(os.path.normpath(path))


# ----------------------------------------------------------------------------- part 1: the file lock
is_locked = GL.has


def lock_file(path, info=None):
    """Stops the file from being started and writes it on Gatekeeper's list. (True, '') or (False, why)."""
    ok, why = GL.add(path)
    if not ok:
        return ok, why
    with _state_lock:
        d = _load()
        d['locks'][_key(path)] = dict(info or {}, path=path, at=time.time())
        while len(d['locks']) > LOCKS_MAX:
            d['locks'].pop(min(d['locks'], key=lambda k: d['locks'][k].get('at', 0)))
        _save(d)
    return True, ''


def unlock_file(path):
    """Takes Gatekeeper's entry off the file again, and only that entry. (True, '') or (False, why)."""
    ok, why = GL.remove(path)
    if not ok:
        return ok, why
    with _state_lock:
        d = _load()
        if d['locks'].pop(_key(path), None) is not None:
            _save(d)
    return True, ''


def locked_files():
    """What Gatekeeper has stopped from running, newest first. Entries whose file is gone or no longer carries the
    entry (replaced, or unlocked by hand) are dropped."""
    with _state_lock:
        d = _load()
        keep = {k: v for k, v in d['locks'].items() if os.path.isfile(v.get('path', '')) and is_locked(v['path'])}
        if len(keep) != len(d['locks']):
            d['locks'] = keep
            _save(d)
    return sorted(keep.values(), key=lambda v: -v.get('at', 0))


def is_program(path):
    """A Windows program file by its first two bytes. Only these are stopped by "deny execute": a script is read
    by another program, which that entry does not prevent."""
    try:
        with open(path, 'rb') as f:
            return f.read(2) == b'MZ'
    except OSError:
        return False


def wants_lock(r, refused=lambda p: '', restored=lambda h: False):
    """Should this scan result's file be stopped from running? High or Critical, a program, in a user folder, not
    signed, not allowed or restored by the user, not part of Windows and not Ellis."""
    import sys
    path = r.get('path') or ''
    return bool(r.get('level') in LOCK_LEVELS and path and not r.get('allowed') and not r.get('signed_valid')
                and E.user_writable(path) and not refused(path) and not restored(r.get('sha256'))
                and _key(path) != _key(sys.executable) and is_program(path))


# ----------------------------------------------------------------------------- part 2: the pause
def _proc_api():
    k32 = ctypes.WinDLL('kernel32', use_last_error=True)
    nt = ctypes.WinDLL('ntdll')
    k32.OpenProcess.restype = W.HANDLE
    k32.OpenProcess.argtypes = [W.DWORD, W.BOOL, W.DWORD]
    k32.QueryFullProcessImageNameW.argtypes = [W.HANDLE, W.DWORD, W.LPWSTR, ctypes.POINTER(W.DWORD)]
    k32.TerminateProcess.argtypes = [W.HANDLE, ctypes.c_uint]
    k32.WaitForSingleObject.argtypes = [W.HANDLE, W.DWORD]
    k32.WaitForSingleObject.restype = W.DWORD
    k32.CloseHandle.argtypes = [W.HANDLE]
    nt.NtSuspendProcess.argtypes = [W.HANDLE]
    nt.NtResumeProcess.argtypes = [W.HANDLE]
    return k32, nt


class Win:
    """The Windows calls the pause needs, in one place so tests can swap them."""

    def __init__(self):
        self.k32, self.nt = _proc_api()
        self.psapi = ctypes.WinDLL('psapi', use_last_error=True)
        self.psapi.EnumProcesses.argtypes = [ctypes.POINTER(W.DWORD), W.DWORD, ctypes.POINTER(W.DWORD)]
        self.psapi.EnumProcesses.restype = W.BOOL
        self.buf = (W.DWORD * 8192)()

    def pids(self):
        """The PIDs running now. This is asked several times a second, so it uses the cheapest call Windows has
        (measured: 0.05 ms, against 15 ms for the full process list)."""
        got = W.DWORD()
        if not self.psapi.EnumProcesses(self.buf, ctypes.sizeof(self.buf), ctypes.byref(got)):
            raise ctypes.WinError(ctypes.get_last_error())
        return set(self.buf[:got.value // 4])

    def parent(self, pid):
        return (S.list_processes(want_cmd=False, want_path=False).get(pid) or {}).get('ppid')

    def path(self, pid):
        return S.proc_path_cmd(pid, want_cmd=False)[0]

    def open(self, pid, path):
        """A handle that can pause, continue and end the process, or None. None too if the PID now belongs to a
        different program than `path`."""
        # PROCESS_TERMINATE | PROCESS_SUSPEND_RESUME | PROCESS_QUERY_LIMITED_INFORMATION | SYNCHRONIZE
        h = self.k32.OpenProcess(0x0001 | 0x0800 | 0x1000 | 0x100000, False, int(pid))
        if not h:
            return None
        buf, n = ctypes.create_unicode_buffer(32768), W.DWORD(32768)
        if not self.k32.QueryFullProcessImageNameW(h, 0, buf, ctypes.byref(n)) or _key(buf.value) != _key(path):
            self.k32.CloseHandle(h)
            return None
        return h

    def suspend(self, h):
        return self.nt.NtSuspendProcess(h) == 0

    def resume(self, h):
        return self.nt.NtResumeProcess(h) == 0

    def end(self, h):
        ok = bool(self.k32.TerminateProcess(h, 1))
        self.k32.WaitForSingleObject(h, 3000)
        return ok

    def gone(self, h):
        return self.k32.WaitForSingleObject(h, 0) == 0

    def close(self, h):
        self.k32.CloseHandle(h)


def release_leftovers(win=None):
    """Programs still paused from a run of Ellis that ended without tidying up (a crash) are let go."""
    with _state_lock:
        d = _load()
        left, d['held'] = d['held'], []
        if left:
            _save(d)
    win = win or Win()
    n = 0
    for it in left:
        try:
            h = win.open(int(it.get('pid', 0)), it.get('path', ''))
        except (TypeError, ValueError):
            h = None
        if h:
            win.resume(h)
            win.close(h)
            n += 1
    return n


class Gate(threading.Thread):
    """Watches for programs starting from user folders and pauses each one while it is scanned.

    mode()            -> 'off', 'watch' or 'block', asked every round
    scan(path, why)   -> the scan result dict (or None); may take long, so it runs on its own thread
    say(level, title, detail, path) -> shows and logs a finding
    log(level, text)  -> log only
    claim(path)       -> True if this program has not been taken for scanning yet (and marks it taken)
    """

    def __init__(self, mode, scan, say, log, claim=lambda path: True, win=None, own_pid=None):
        super().__init__(daemon=True, name='gatekeeper')
        self.mode, self.scan, self.say, self.log, self.claim = mode, scan, say, log, claim
        self.win = win or Win()
        self.own_pid = os.getpid() if own_pid is None else own_pid
        self.stop_ev = threading.Event()
        self.lock = threading.Lock()
        self.known = None                # PIDs seen so far; None until the first look (programs already running are left alone)
        self.held = {}                   # pid -> {'h', 'pid', 'path', 'name', 'at', 'state': 'checking'|'held', ...}
        self.error = ''

    # --- the loop
    def run(self):
        try:
            release_leftovers(self.win)
        except Exception as e:
            self.log('error', f'gatekeeper: {e.__class__.__name__}: {e}')
        try:
            while not self.stop_ev.wait(POLL if self.mode() != 'off' else 1.0):
                try:
                    self.look()
                    self.error = ''
                except Exception as e:
                    if not self.error:
                        self.log('error', f'gatekeeper: {e.__class__.__name__}: {e}')
                    self.error = f'{e.__class__.__name__}: {e}'[:200]
        finally:
            self.release_all('real-time protection stopped')

    def stop(self):
        self.stop_ev.set()

    def look(self):
        mode = self.mode()
        if mode == 'off':
            self.known = None
            if self.held:
                self.release_all('Gatekeeper was turned off')
            return
        pids = self.win.pids()
        if self.known is None:
            self.known = pids
            return
        new = pids - self.known
        self.known = pids
        if self.held:
            self.sweep()
        for pid in sorted(new):
            if pid == self.own_pid:
                continue
            path = self.win.path(pid)
            if not path or not E.user_writable(path):
                continue
            if self.win.parent(pid) == self.own_pid or not self.claim(path):     # a program Ellis itself started
                continue
            self.take(pid, path, mode)

    def take(self, pid, path, mode):
        name = os.path.basename(path)
        it = {'h': None, 'pid': pid, 'path': path, 'name': name, 'at': time.time(), 'state': 'checking', 'mode': mode}
        if mode == 'block':
            with self.lock:
                room = len(self.held) < MAX_HELD
            h = self.win.open(pid, path) if room else None
            if h and self.win.suspend(h):
                it['h'] = h
                with self.lock:
                    self.held[pid] = it
                self._remember()
            elif h:
                self.win.close(h)
        threading.Thread(target=self.judge, args=(it,), name='gatekeeper-scan', daemon=True).start()

    def judge(self, it):
        box = []
        t = threading.Thread(target=lambda: box.append(self.scan(it['path'], f'Program started (PID {it["pid"]})')),
                             name='gatekeeper-scan-file', daemon=True)
        t.start()
        t.join(HOLD_DEADLINE)
        took = time.time() - it['at']
        paused = it['h'] is not None
        r = box[0] if box else None
        if t.is_alive():
            if paused:
                self.release(it['pid'], quiet=True)
            self.log('info', f'Gatekeeper: the scan of {it["name"]} was not finished in {HOLD_DEADLINE:.0f} s, so '
                             + ('it was let continue' if paused else 'it would have been let continue')
                             + '. The scan carries on and reports as usual.')
            return
        risky = bool(r) and r.get('level') in LOCK_LEVELS and not r.get('allowed') and not r.get('signed_valid')
        if not risky:
            if paused:
                self.release(it['pid'], quiet=True)
            self.log('info', f'Gatekeeper{"" if it["mode"] == "block" else " (watch only)"}: {it["name"]} '
                             + ('was paused' if paused else 'would have been paused') + f' for {took * 1000:.0f} ms '
                             'while it was scanned, then continued.')
            return
        verdict = f'{r.get("verdict", "")} ({r.get("score", 0)}/100)'
        if not paused:
            why = 'watch only' if it['mode'] != 'block' else 'it could not be paused'
            self.log('info', f'Gatekeeper ({why}): {it["name"]} would have been kept paused - {verdict} [{it["path"]}]')
            return
        with self.lock:
            cur = self.held.get(it['pid'])
            if cur is not it:
                return                       # released or gone meanwhile
            it.update(state='held', level=r.get('level'), verdict=verdict)
        self.say(r.get('level'), f'Gatekeeper paused {it["name"]} - {verdict}',
                 'It is paused, not stopped: nothing it was doing is lost. Open Ellis > Settings > Gatekeeper and '
                 'choose "Let it continue" or "Stop it". It continues by itself if real-time protection is turned off.',
                 it['path'])

    # --- what is paused
    def sweep(self):
        """Forget paused programs that have ended (closed from Task Manager, for example)."""
        with self.lock:
            gone = [pid for pid, it in self.held.items() if self.win.gone(it['h'])]
            for pid in gone:
                self.win.close(self.held.pop(pid)['h'])
        if gone:
            self._remember()

    def release(self, pid, quiet=False):
        with self.lock:
            it = self.held.pop(pid, None)
        if not it:
            return False
        ok = self.win.resume(it['h'])
        self.win.close(it['h'])
        self._remember()
        if not quiet:
            self.log('action', f'Gatekeeper: {it["name"]} (PID {pid}) was let continue [{it["path"]}]')
        return ok

    def end(self, pid):
        with self.lock:
            it = self.held.pop(pid, None)
        if not it:
            return False
        ok = self.win.end(it['h'])
        if not ok:
            self.win.resume(it['h'])            # never leave it paused with nobody holding it
        self.win.close(it['h'])
        self._remember()
        self.log('action', f'Gatekeeper: {it["name"]} (PID {pid}) ' + ('was stopped' if ok else 'could not be stopped, so it was let continue')
                 + f' [{it["path"]}]')
        return ok

    def release_all(self, why):
        with self.lock:
            pids = list(self.held)
        for pid in pids:
            self.release(pid, quiet=True)
        if pids:
            self.log('info', f'Gatekeeper: {len(pids)} paused program(s) let continue because {why}.')

    def status(self):
        with self.lock:
            return [{'pid': it['pid'], 'name': it['name'], 'path': it['path'], 'since': it['at'],
                     'level': it.get('level', ''), 'verdict': it.get('verdict', '')}
                    for it in self.held.values() if it['state'] == 'held']

    def _remember(self):
        """Writes which programs are paused, so that a later start of Ellis can let them go after a crash."""
        with self.lock:
            now = [{'pid': it['pid'], 'path': it['path']} for it in self.held.values()]
        try:
            with _state_lock:
                d = _load()
                if d['held'] != now:
                    d['held'] = now
                    _save(d)
        except OSError:
            pass
