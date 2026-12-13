# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Riza Karlsen
"""Gatekeeper: pauses a risky program as it starts and asks the user, without administrator rights.

Only for programs in folders the user can write to, and everything can be undone:

1. The pause. A program that starts from a user folder is paused (suspended) while it is scanned, for at most
   HOLD_DEADLINE seconds. Low and Medium: it continues. High or Critical: it stays paused and the user is asked,
   with the reasons for the rating and a plain warning that Ellis can be wrong:
     Allow - after a second "are you sure", it continues, and that program (by its SHA-256) is not paused again.
     Block - it is closed and its file goes on the blocked list (part 2).
     Later - it stays paused; the same two choices are in the app.
   It is noticed by looking at the process list every POLL seconds, so it has already run for up to that long:
   this is a pause shortly after the start, not a block before it.
2. The blocked list. A blocked program file gets one extra permission entry, "Everyone: deny execute" (gatelock.py).
   Windows then refuses to start it ("Access is denied"). The file is not moved, changed or hidden, it can still
   be read, scanned, quarantined and deleted, and unblocking takes the entry off again. Nothing is put on this
   list without the user choosing Block.

Modes (the 'gatekeeper' setting): 'off'; 'watch' pauses nothing and writes what it would have done to the log;
'block' pauses and asks.

What it never does: touch a program outside user folders (Windows, Program Files), one with a valid signature,
one on the allow list, Ellis itself or a program Ellis started; end or block a program by itself; keep anything
paused once real-time protection stops (everything is released). A scan that is not finished in time lets the
program go.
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
LATE_DEADLINE = 120.0        # how long a scan that missed the deadline is waited for before it is given up on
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
            d.setdefault('allowed', {})
            if isinstance(d['locks'], dict) and isinstance(d['held'], list) and isinstance(d['allowed'], dict):
                return d
    except (OSError, ValueError):
        pass
    return {'locks': {}, 'held': [], 'allowed': {}}


def _save(d):
    os.makedirs(E.APP_DIR, exist_ok=True)
    tmp = STATE_FILE + '.tmp'
    with open(tmp, 'w', encoding='utf-8') as f:
        json.dump(d, f, indent=1)
    os.replace(tmp, STATE_FILE)


def _key(path):
    return os.path.normcase(os.path.normpath(path))


def signed_valid(path):
    """True if Windows says the file carries a valid signature (its own or a catalog's). Never raises."""
    try:
        import wintrust
        return wintrust.verify(path)[0] == 'Valid'
    except Exception:
        return False


def reasons_of(r, limit=6):
    """The strongest reasons behind a scan result, as plain sentences, for the question and the blocked list."""
    out = []
    for item in sorted(r.get('reasons') or [], key=lambda x: -(x[0] if isinstance(x, (list, tuple)) and x else 0)):
        if isinstance(item, (list, tuple)) and len(item) > 1 and isinstance(item[0], (int, float)) and item[0] > 0:
            out.append(str(item[1])[:300])
    return out[:limit]


def _pkey(path):
    """One program file as it is now: path, size and modified time. A different file at the same path is new."""
    try:
        st = os.stat(path)
        return f'{_key(path)}|{st.st_size}|{st.st_mtime_ns}'
    except OSError:
        return _key(path)


# ----------------------------------------------------------------------------- programs the user allowed
def allow_add(sha256, info=None):
    if not sha256:
        return
    with _state_lock:
        d = _load()
        d['allowed'][sha256] = dict(info or {}, sha256=sha256, at=time.time())
        while len(d['allowed']) > LOCKS_MAX:
            d['allowed'].pop(min(d['allowed'], key=lambda k: d['allowed'][k].get('at', 0)))
        _save(d)


def allow_has(sha256):
    return bool(sha256) and sha256 in _load()['allowed']


def allow_remove(sha256):
    with _state_lock:
        d = _load()
        gone = d['allowed'].pop(sha256, None) is not None
        if gone:
            _save(d)
    return gone


def allowed_list():
    return sorted(_load()['allowed'].values(), key=lambda v: -v.get('at', 0))


# ----------------------------------------------------------------------------- part 2: the blocked list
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
    claim(path)       -> tells the rest of real-time protection that this program's scan is taken care of
    ask(info)         -> 'allow', 'block' or anything else for "later"; shown to the user, may take as long as they
                         like. info: {pid, name, path, verdict, level, score, reasons, sha256}
    """

    def __init__(self, mode, scan, say, log, claim=lambda path: True, win=None, own_pid=None, ask=None, signed=None):
        super().__init__(daemon=True, name='gatekeeper')
        self.mode, self.scan, self.say, self.log, self.claim, self.ask = mode, scan, say, log, claim, ask
        self.signed = signed or signed_valid
        self.cleared = set()             # programs (by _pkey) scanned Low or Medium, or allowed: not paused again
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
            if _pkey(path) in self.cleared or self.win.parent(pid) == self.own_pid:   # known, or Ellis started it
                continue
            self.claim(path)
            self.take(pid, path, mode)

    def take(self, pid, path, mode):
        name = os.path.basename(path)
        it = {'h': None, 'pid': pid, 'path': path, 'name': name, 'at': time.time(), 'state': 'checking', 'mode': mode,
              'key': _pkey(path)}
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

        def scan():
            try:
                box.append(self.scan(it['path'], f'Program started (PID {it["pid"]})'))
            except Exception as e:
                self.log('error', f'gatekeeper scan: {e.__class__.__name__}: {e}')

        t = threading.Thread(target=scan, name='gatekeeper-scan-file', daemon=True)
        t.start()
        # A program with a valid signature is never kept paused, so it is not made to wait for the full scan: the
        # signature check takes a few milliseconds, the scan of a large program can take seconds. The scan goes on
        # and reports as usual.
        if self.signed(it['path']):
            self.cleared.add(it['key'])
            if it['h'] is not None:
                self.release(it['pid'], quiet=True)
            return
        late_scan = False
        t.join(HOLD_DEADLINE)
        took = time.time() - it['at']
        paused = it['h'] is not None
        if t.is_alive():
            # Not finished in time: it may not be held any longer. Let it go, wait for the scan, and if the scan
            # then says High or Critical and the program is still running, pause it again and ask.
            if paused:
                self.release(it['pid'], quiet=True)
            self.log('info', f'Gatekeeper: the scan of {it["name"]} was not finished in {HOLD_DEADLINE:.0f} s, so '
                             + ('it was let continue' if paused else 'it would have been let continue')
                             + ' until the scan is done.')
            t.join(LATE_DEADLINE)
            late_scan = True
            it['h'] = None
            paused = False
            r = box[0] if box else None
            late = (bool(r) and r.get('level') in LOCK_LEVELS and not r.get('allowed') and not r.get('signed_valid')
                    and not allow_has(r.get('sha256')))
            if late and it['mode'] == 'block' and not self.stop_ev.is_set():
                with self.lock:
                    room = len(self.held) < MAX_HELD and it['pid'] not in self.held
                h = self.win.open(it['pid'], it['path']) if room else None
                if h and self.win.suspend(h):
                    it['h'] = h
                    with self.lock:
                        self.held[it['pid']] = it
                    self._remember()
                    paused = True
                elif h:
                    self.win.close(h)
        r = box[0] if box else None
        risky = bool(r) and r.get('level') in LOCK_LEVELS and not r.get('allowed') and not r.get('signed_valid')
        okayed = risky and allow_has(r.get('sha256'))
        if not risky or okayed:
            if r:
                self.cleared.add(it['key'])
            if late_scan:
                return
            if paused:
                self.release(it['pid'], quiet=True)
            self.log('info', f'Gatekeeper{"" if it["mode"] == "block" else " (watch only)"}: {it["name"]} '
                             + ('was paused' if paused else 'would have been paused') + f' for {took * 1000:.0f} ms '
                             'while it was scanned, then continued'
                             + (' (you allowed this program before).' if okayed else '.'))
            return
        verdict = f'{r.get("verdict", "")} ({r.get("score", 0)}/100)'
        if not paused:
            why = 'watch only' if it['mode'] != 'block' else 'it could not be paused'
            self.log('info', f'Gatekeeper ({why}): {it["name"]} would have been kept paused and you would have been '
                             f'asked - {verdict} [{it["path"]}]')
            return
        with self.lock:
            cur = self.held.get(it['pid'])
            if cur is not it:
                return                       # released or gone meanwhile
            it.update(state='held', level=r.get('level'), verdict=verdict, score=r.get('score', 0),
                      sha256=r.get('sha256', ''), reasons=reasons_of(r))
        self.say(r.get('level'), f'Gatekeeper paused {it["name"]} - {verdict}',
                 'It is paused, not closed: nothing it was doing is lost. Choose Allow or Block in the question Ellis '
                 'shows, or later on the Blocked programs page. It continues by itself if real-time protection is '
                 'turned off.', it['path'])
        if self.ask:
            try:
                choice = self.ask(self._public(it))
            except Exception as e:
                self.log('error', f'gatekeeper question: {e.__class__.__name__}: {e}')
                choice = None
            if choice == 'allow':
                self.allow(it['pid'])
            elif choice == 'block':
                self.block(it['pid'])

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

    def allow(self, pid):
        """The user's Allow: it continues, and this program (by its SHA-256) is not paused again."""
        with self.lock:
            it = self.held.get(pid)
        if not it or it['state'] != 'held':
            return False
        allow_add(it.get('sha256'), {'name': it['name'], 'path': it['path'], 'verdict': it.get('verdict', ''),
                                     'level': it.get('level', ''), 'reasons': it.get('reasons', [])})
        self.cleared.add(it['key'])
        return self.release(pid)

    def block(self, pid):
        """The user's Block: the program is closed and its file goes on the blocked list. (ok, why)"""
        with self.lock:
            it = self.held.get(pid)
        if not it or it['state'] != 'held':
            return False, 'that program is no longer paused'
        if not self.end(pid):
            return False, 'Windows would not close it, so it was let continue'
        ok, why = lock_file(it['path'], {'name': it['name'], 'sha256': it.get('sha256', ''), 'level': it.get('level', ''),
                                         'verdict': it.get('verdict', ''), 'score': it.get('score', 0),
                                         'reasons': it.get('reasons', [])})
        if ok:
            self.log('action', f'Gatekeeper: {it["name"]} is blocked from starting [{it["path"]}]')
        else:
            self.log('error', f'Gatekeeper: {it["name"]} was closed but could not be blocked from starting again: {why}')
        return ok, why

    def _public(self, it):
        return {'pid': it['pid'], 'name': it['name'], 'path': it['path'], 'since': it['at'],
                'level': it.get('level', ''), 'verdict': it.get('verdict', ''), 'score': it.get('score', 0),
                'sha256': it.get('sha256', ''), 'reasons': list(it.get('reasons', []))}

    def status(self):
        with self.lock:
            return [self._public(it) for it in self.held.values() if it['state'] == 'held']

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
