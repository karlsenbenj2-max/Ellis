# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Riza Karlsen
"""Gatekeeper: pauses a risky program as it starts and asks the user, without administrator rights.

Only for programs in folders the user can write to, and everything can be undone:

1. The pause. A program that starts from a user folder is paused (suspended) while it is scanned, for at most
   HOLD_DEADLINE seconds. Low and Medium: it continues. High or Critical, or a file that could not be checked: it
   stays paused and the user is asked, with the reasons and a plain warning that Ellis can be wrong:
     Allow - after a second "are you sure", it continues, and that program (by its SHA-256) is not paused again.
     Block - it is closed, with every other running copy of it, and its file goes on the blocked list (part 2).
     Later - it stays paused; the same two choices are in the app.
     Block still counts when the program was let go while the question was open: it is closed and blocked all the same.
   It is noticed by looking at the process list every POLL seconds, so it has already run for up to that long:
   this is a pause shortly after the start, not a block before it.
2. The blocked list. A blocked program file gets one extra permission entry, "Everyone: deny execute" (gatelock.py).
   Windows then refuses to start it ("Access is denied"). The file is not moved, changed or hidden, it can still
   be read, scanned, quarantined and deleted, and unblocking takes the entry off again. Nothing is put on this
   list without the user choosing Block.

Modes (the 'gatekeeper' setting): 'off'; 'watch' pauses nothing and writes what it would have done to the log;
'block' pauses and asks.

What it never does: touch a program in Windows or Program Files; keep one with a valid signature paused once the
signature is checked; ask about a game from the Microsoft Store whose file nobody may read (storeapp.py); touch one on
the allow list, Ellis itself or a program Ellis started; end or block a program by itself; keep anything
paused once real-time protection stops (everything is released). A scan that is not finished in time lets the
program go.
"""
import os, json, time, threading, ctypes, hashlib
from ctypes import wintypes as W

import engine as E
import syscheck as S
import gatelock as GL
import seal
import storeapp

MODES = ('off', 'watch', 'block')
STATE_FILE = os.path.join(E.APP_DIR, 'gatekeeper.json')
LOCK_LEVELS = ('high', 'critical')
HOLD_DEADLINE = 3.0             # seconds a starting program may be paused while it is scanned
POLL = 0.15                     # seconds between looks at the process list
LATE_DEADLINE = 120.0        # how long a scan that missed the deadline is waited for before it is given up on
TELL_AGAIN = 600.0              # seconds before it is said again that the same program could not be paused
READ_MARGIN = 0.5               # how long before that deadline waiting for a file that cannot be read ends
MAX_HELD = 8                    # programs paused at once; past this, new ones are not paused
LOCKS_MAX = 500
NOT_PAUSED = 'that program is no longer paused'
NOT_CLOSED = 'Windows would not close it, so it was let continue'
NO_FILE = 'it was closed. Its file is no longer there, so there was nothing to block'

_state_lock = threading.Lock()


# ----------------------------------------------------------------------------- the list Ellis keeps
_told = set()


class _Unchecked(OSError):
    """The list was read, but whether it is still Ellis's own cannot be told now."""


def _seal_state():
    """seal.CHANGED: something other than Ellis changed the list since Ellis last wrote it, or deleted its seal (seal.py).
    seal.BUSY: that cannot be told now. seal.UNSEALED: a list from before it was sealed, which is taken as it is."""
    return seal.late_state(STATE_FILE)


def _load(writing=False):
    """The list as it is on disk. writing: the caller will save it again, so a file that is there but cannot be read
    raises instead of counting as empty (the save would wipe it), and a damaged one is kept under another name. The same
    goes for the allowed programs while the seal that vouches for them cannot be read: not used, and not saved away."""
    d = None
    for wait in (0, 0.05, 0.2):                     # another program can have it open for a moment
        time.sleep(wait)
        try:
            with open(STATE_FILE, encoding='utf-8') as f:
                d = json.load(f)
            break
        except FileNotFoundError:
            return {'locks': {}, 'held': [], 'allowed': {}}
        except ValueError:
            break
        except OSError:
            if writing and wait == 0.2:
                raise
    if isinstance(d, dict):
        d.setdefault('locks', {})
        d.setdefault('held', [])
        d.setdefault('allowed', {})
        if isinstance(d['locks'], dict) and isinstance(d['held'], list) and isinstance(d['allowed'], dict):
            state = _seal_state() if d['allowed'] else seal.OK
            if state == seal.BUSY:
                if writing:
                    raise _Unchecked('another program has the list, its seal or the seal key open')
                d['allowed'] = {}
            if state == seal.CHANGED:
                # An entry here lets a risky program start without a question, so a list something else wrote is
                # not believed. The blocked files stay listed: they still have to be unblockable.
                d['allowed'] = {}
                if STATE_FILE not in _told:
                    _told.add(STATE_FILE)
                    seal.note(STATE_FILE, 'gatekeeper')
            return d
    if writing:
        seal.set_aside(STATE_FILE)                  # damaged: whatever can still be read in it is not lost
    return {'locks': {}, 'held': [], 'allowed': {}}


def settle():
    """Once at the start: a list that something else changed is saved again without its allowed programs, so the user is
    told about it once and not at every start."""
    with _state_lock:
        try:
            if _seal_state() == seal.CHANGED:
                _save(_load(writing=True))
        except OSError:
            pass


def _save(d, wait=1.0):
    os.makedirs(E.APP_DIR, exist_ok=True)
    tmp = STATE_FILE + '.tmp'
    text = json.dumps(d, indent=1)
    with open(tmp, 'w', encoding='utf-8', newline='\n') as f:
        f.write(text)
        f.flush()
        os.fsync(f.fileno())
    seal.about_to_write(STATE_FILE, text, wait)
    seal.again(lambda: os.replace(tmp, STATE_FILE), wait)       # Ellis itself may be reading it on another thread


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


def file_gone(path):
    """True only when Windows says there is no such file. os.path.exists() also says no for a file whose permissions keep
    everyone from looking at it, and that one is still there."""
    try:
        os.stat(path)
    except (FileNotFoundError, NotADirectoryError):
        return True
    except OSError:
        pass
    return False


def unread(r):
    """Did this scan stop because the file could not be read? Then its low rating means nothing."""
    return bool(r and r.get('error') and not r.get('crashed') and not r.get('allowed') and not r.get('signed_valid')
                and r.get('level') not in LOCK_LEVELS)


def _pkey(path):
    """One program file as it is now (engine._cache_key: size, times, file number and change number). A different file
    at the same path is new, also when its size and time were made the same, and so is an Electron program whose own
    code (resources\\app.asar) was changed."""
    try:
        return f'{_key(path)}|{E._cache_key(os.stat(path), path)}{E.app_code_stamp(path)}'
    except OSError:
        return _key(path)


# ----------------------------------------------------------------------------- programs the user allowed
def allow_add(sha256, info=None):
    if not sha256:
        return
    with _state_lock:
        d = _load(writing=True)
        d['allowed'][sha256] = dict(info or {}, sha256=sha256, at=time.time())
        while len(d['allowed']) > LOCKS_MAX:
            d['allowed'].pop(min(d['allowed'], key=lambda k: d['allowed'][k].get('at', 0)))
        _save(d)


def allow_has(sha256):
    return bool(sha256) and sha256 in _load()['allowed']


def allow_remove(sha256):
    with _state_lock:
        d = _load(writing=True)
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
    before = is_locked(path)
    ok, why = GL.add(path)
    if not ok:
        return ok, why
    try:
        with _state_lock:
            d = _load(writing=True)
            d['locks'][_key(path)] = dict(info or {}, path=path, at=time.time(), file_id=GL.file_id(path))
            while len(d['locks']) > LOCKS_MAX:
                old = d['locks'].pop(min(d['locks'], key=lambda k: d['locks'][k].get('at', 0)))
                where = GL.locate(old)
                if where:
                    GL.remove(where)                # off the list means startable: nothing else could free it
            _save(d)
    except OSError as e:
        if not before:
            GL.remove(path)                         # never blocked without being on the list
        return False, f'the list of blocked programs could not be saved ({e.strerror or e})'
    return True, ''


def unlock_file(path):
    """Takes Gatekeeper's entry off the file again, and only that entry. (True, '') or (False, why)."""
    with _state_lock:
        entry = _load()['locks'].get(_key(path))
    where = GL.locate(entry) if entry else path
    if entry and where is None and entry.get('file_id'):
        return False, 'its drive is not connected. Plug it in and try again'
    ok, why = GL.remove(where or path)
    if not ok:
        return ok, why
    try:
        with _state_lock:
            d = _load(writing=True)
            if d['locks'].pop(_key(path), None) is not None:
                _save(d)
    except OSError:
        pass                                        # it can start again; the entry goes when the list is next shown
    return True, ''


def forget(path):
    """Takes an entry off the list without touching the file: for one on a drive that will not come back. The file keeps
    its "deny execute". (True, '') or (False, why)."""
    try:
        with _state_lock:
            d = _load(writing=True)
            if d['locks'].pop(_key(path), None) is not None:
                _save(d)
    except OSError as e:
        return False, f'the list of blocked programs could not be saved ({e.strerror or e})'
    return True, ''


def locked_files():
    """What Gatekeeper has stopped from running, newest first. A file that was moved or renamed is followed. Entries
    whose file is deleted or no longer carries the entry (replaced, or unlocked by hand) are dropped; one that cannot be
    looked at now (its drive is not connected) stays, with 'missing' set."""
    with _state_lock:
        d = _load()
        keep, out = {}, []
        for k, v in d['locks'].items():
            if not isinstance(v, dict):
                continue
            where = GL.locate(v)
            if where == '':
                continue
            v = dict(v)
            if where:
                if not v.get('file_id'):
                    v['file_id'] = GL.file_id(where)
                if _key(where) != _key(v['path']):
                    v['path'], k = where, _key(where)
            keep[k] = v
            out.append(v if where else dict(v, missing=True))
        if keep != d['locks']:
            try:
                d = _load(writing=True)         # not the copy from above: its allowed programs may be left out
                d['locks'] = keep
                _save(d)
            except OSError:
                pass
    return sorted(out, key=lambda v: -v.get('at', 0))


def is_program(path):
    """A Windows program file by its first two bytes. Only these are stopped by "deny execute": a script is read
    by another program, which that entry does not prevent."""
    try:
        with E.open_shared(path) as f:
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

    def pids(self):
        """The PIDs running now. This is asked several times a second, so it uses the cheapest call Windows has
        (measured: 0.05 ms, against 15 ms for the full process list)."""
        buf, got = (W.DWORD * 8192)(), W.DWORD()             # its own list each time: two threads can ask at once
        if not self.psapi.EnumProcesses(buf, ctypes.sizeof(buf), ctypes.byref(got)):
            raise ctypes.WinError(ctypes.get_last_error())
        return set(buf[:got.value // 4])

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
        try:
            d, whole = _load(writing=True), True
        except OSError as e:                            # the list or its seal is open elsewhere: let them go all the same
            d, whole = _load(), False
            if not d['held'] and not isinstance(e, _Unchecked):
                raise                                   # not read at all, so nobody knows whether there are any
        left, d['held'] = d['held'], []
        if left and whole:
            try:
                _save(d)
            except OSError:
                pass                                    # they are let go now; the next note of what is paused drops them
    win = win or Win()
    n = 0
    for it in left:
        try:                                            # an entry that is not as it should be must not keep the rest paused
            h = win.open(int(it.get('pid', 0)), it.get('path', ''))
            if h:
                win.resume(h)
                win.close(h)
                n += 1
        except Exception:
            pass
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

    def __init__(self, mode, scan, say, log, claim=lambda path: True, win=None, own_pid=None, ask=None, signed=None,
                 store=None):
        super().__init__(daemon=True, name='gatekeeper')
        self.mode, self.scan, self.say, self.log, self.claim, self.ask = mode, scan, say, log, claim, ask
        self.signed = signed or signed_valid
        self.store = store or storeapp.closed_store_program
        self.cleared = set()             # programs (by _pkey) scanned Low or Medium, or allowed: not paused again
        self.allowed_now = set()         # allowed by the user, but not on the saved list (no SHA-256, or not saved)
        self.round = 0                   # counts forget_checked(), so that a scan begun before it clears nothing after it
        self.win = win or Win()
        self.own_pid = os.getpid() if own_pid is None else own_pid
        self.stop_ev = threading.Event()
        self.lock = threading.Lock()
        self.known = None                # PIDs seen so far; None until the first look (programs already running are left alone)
        self.held = {}                   # pid -> {'h', 'pid', 'path', 'name', 'at', 'state': 'checking'|'held', ...}
        self.let_go = {}                 # pid -> one that was asked about and is no longer paused, for a Block that comes late
        self.told = {}                   # (program key, why) -> when it was said that it could not be paused
        self.error = ''
        self.unsaved = None              # when to try again to write down what is paused
        self.jobs = {}                   # (what, program key) -> the check of it that is under way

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

    def close(self, wait=2.0):
        """Stops and lets every paused program go before it returns: for when Ellis is about to exit."""
        self.stop_ev.set()
        if self.is_alive() and threading.current_thread() is not self:
            self.join(wait)
        self.release_all('Ellis is closing')

    def look(self):
        mode = self.mode()
        if mode != 'block' and self.held:
            self.release_all('Gatekeeper was turned off' if mode == 'off' else 'Gatekeeper was set to watch only')
        if mode == 'off':
            self.known = None
            return
        pids = self.win.pids()
        if self.known is None:
            self.known = pids
            return
        new = pids - self.known
        self.known = pids
        if self.held:
            self.sweep()
        if self.unsaved is not None and time.monotonic() >= self.unsaved:
            self._remember()
        E.each(sorted(new - {self.own_pid}), lambda pid: self.look_at(pid, mode))

    def look_at(self, pid, mode):
        path = self.win.path(pid)
        if not path or not E.user_writable(path):
            return
        key = _pkey(path)
        if key in self.cleared or key in self.allowed_now or self.win.parent(pid) == self.own_pid:  # known, or Ellis started it
            return
        self.claim(path)
        self.take(pid, path, mode)

    def forget_checked(self):
        """Something that decides a rating has changed (a threat list, the rules, an allow list), so what was let go
        before is looked at again the next time it starts."""
        with self.lock:
            self.round += 1
            self.cleared.clear()

    def clear(self, it):
        with self.lock:
            if it.get('round', self.round) == self.round:
                self.cleared.add(it['key'])

    def shared(self, what, it, fn):
        """fn(), or the answer of the same check of the same program that is already under way. A program that starts
        itself ten times is read once: ten scans at once slow each other so much that all of them miss the deadline
        and every copy is let go."""
        key = what, it['key']
        with self.lock:
            job = self.jobs.get(key)
            mine = job is None
            if mine:
                job = self.jobs[key] = {'done': threading.Event(), 'value': None, 'error': None}
        if mine:
            try:
                job['value'] = fn()
            except BaseException as e:
                job['error'] = e
            finally:
                with self.lock:
                    self.jobs.pop(key, None)
                job['done'].set()
        else:
            job['done'].wait()
        if job['error'] is not None:
            raise job['error']
        return job['value']

    def take(self, pid, path, mode):
        name = os.path.basename(path)
        it = {'h': None, 'pid': pid, 'path': path, 'name': name, 'at': time.time(), 'state': 'checking', 'mode': mode,
              'key': _pkey(path), 'round': self.round, 'began': time.monotonic()}
        if mode == 'block':
            self.pause(it)
        try:
            threading.Thread(target=self.judge, args=(it,), name='gatekeeper-scan', daemon=True).start()
        except (RuntimeError, MemoryError) as e:            # Windows has no room for another thread
            self._not_judged(it, e)

    def _not_judged(self, it, e):
        """The check itself failed: a program nobody is asked about must not stay paused."""
        if it['state'] == 'held':                             # checked, and the user is or was asked: it stays as it is
            self.log('error', f'Gatekeeper: the question about {it["name"]} ended with an error. If it is still paused, it is on the '
                              f'Blocked programs page. {e.__class__.__name__}: {e}'[:400])
            return
        if it['state'] == 'checking' and it['h'] is not None:
            self.release(it['pid'], quiet=True, since=it['at'])
        self.log('error', f'Gatekeeper could not check {it["name"]}, so it was let continue: {e.__class__.__name__}: {e}'[:300])

    def pause(self, it):
        """Pauses the program and puts it among the held ones, as one step: once stop() was called nothing more is
        paused, so release_all() leaves nothing behind."""
        with self.lock:
            it['not_paused'] = ''
            if self.stop_ev.is_set() or it['pid'] in self.held:
                return False
            if len(self.held) >= MAX_HELD:
                it['not_paused'] = 'full'
                return False
            it['not_paused'] = 'refused'
            h = self.win.open(it['pid'], it['path'])
            if not h:
                return False
            if not self.win.suspend(h):
                self.win.close(h)
                return False
            it['h'], it['not_paused'] = h, ''
            self.held[it['pid']] = it
        self._remember()
        return True

    @staticmethod
    def waited(it):
        """Seconds since it was noticed. Not by 'at', the time of day: Windows can put a wrong clock back by hours just then, and
        the program would stay paused for as long."""
        return time.monotonic() - it.setdefault('began', time.monotonic())

    def read_again(self, it, r):
        """The scan result, or that of a second scan if the file could not be read at first and can be a moment later.
        Waits only as long as the program may be paused anyway."""
        while unread(r) and self.waited(it) < HOLD_DEADLINE - READ_MARGIN and not file_gone(it['path']):
            try:
                with E.open_shared(it['path']) as f:
                    f.read(1)
            except (OSError, ValueError):
                if self.stop_ev.wait(0.1):
                    break
                continue
            return self.shared('scan', it, lambda: self.scan(it['path'], f'Program started (PID {it["pid"]})'))
        return r

    def tell(self, key, why):
        """Is it time to say that this program could not be paused? Not for each of the copies it may start."""
        now = time.time()
        with self.lock:
            if now - self.told.get((key, why), 0) < TELL_AGAIN:
                return False
            self.told[key, why] = now
        return True

    def judge(self, it):
        try:
            self._judge(it)
        except Exception as e:
            self._not_judged(it, e)

    def _judge(self, it):
        box, sig, store = [], [], []

        def scan():
            try:
                r = self.shared('scan', it, lambda: self.scan(it['path'], f'Program started (PID {it["pid"]})'))
                if unread(r) and self.store(it['pid'], it['path']):
                    store.append(True)                      # nobody may read it, so asking at each start would say nothing
                else:
                    r = self.read_again(it, r)
                why, sha = (r.get('error') or 'scanner error', r.get('sha256')) if r and r.get('crashed') else ('', '')
                closed_file = unread(r) and not store and not file_gone(it['path'])   # (a file that is gone cannot start again)
                if closed_file:
                    why, sha = r['error'], r.get('sha256')
            except Exception as e:
                self.log('error', f'gatekeeper scan: {e.__class__.__name__}: {e}')
                r, why, sha, closed_file = None, e.__class__.__name__, '', False
            if why and not (r and (r.get('level') in LOCK_LEVELS or r.get('allowed'))):
                # not checked is not the same as clean: the user decides
                reasons = [(1, f'Ellis could not finish checking this program ({why}).')]
                if closed_file:
                    reasons = [(2, f'Ellis could not read the file of this program, so it has not been checked ({why}).'),
                               (1, 'Some games and copy-protected programs keep others from reading their file, but a '
                                   'harmful program can do that too.')]
                r = {'level': 'high', 'verdict': 'Could not be checked', 'score': 0, 'sha256': sha or '',
                     'reasons': reasons, 'unchecked': True, 'unread': closed_file}
            box.append(r)

        t = threading.Thread(target=scan, name='gatekeeper-scan-file', daemon=True)
        t.start()
        # A program with a valid signature is never kept paused, so it is not made to wait for the full scan: the
        # signature check takes a few milliseconds, the scan of a large program can take seconds. The scan goes on
        # and reports as usual.
        # It reads the whole file though, so for a very large program it takes seconds too: it counts against the same
        # deadline, and it must still be the same file afterwards.
        ts = threading.Thread(target=lambda: sig.append(self.shared('sign', it, lambda: self.signed(it['path']))),
                              name='gatekeeper-sign', daemon=True)
        ts.start()
        left = lambda: max(0.0, HOLD_DEADLINE - self.waited(it))
        ts.join(left())
        if sig and sig[0] and _pkey(it['path']) == it['key']:
            self.clear(it)
            if it['h'] is not None:
                self.release(it['pid'], quiet=True, since=it['at'])
            return
        late_scan = False
        t.join(left())
        took = self.waited(it)
        paused = it['h'] is not None
        if t.is_alive():
            # Not finished in time: it may not be held any longer. Let it go, wait for the scan, and if the scan
            # then says High or Critical and the program is still running, pause it again and ask.
            if paused:
                self.release(it['pid'], quiet=True, since=it['at'])
            self.log('info', f'Gatekeeper: the scan of {it["name"]} was not finished in {HOLD_DEADLINE:.0f} s, so '
                             + ('it was let continue' if paused else 'it would have been let continue')
                             + ' until the scan is done.')
            t.join(LATE_DEADLINE)
            late_scan = True
            it['h'] = None
            paused = False
            r = box[0] if box else None
            late = (bool(r) and r.get('level') in LOCK_LEVELS and not r.get('allowed') and not r.get('signed_valid')
                    and not allow_has(E.allow_id(r)))
            if late and it['mode'] == 'block' and self.mode() == 'block':
                paused = self.pause(it)
        r = box[0] if box else None
        risky = bool(r) and r.get('level') in LOCK_LEVELS and not r.get('allowed') and not r.get('signed_valid')
        okayed = risky and allow_has(E.allow_id(r))
        if not risky or okayed:
            unchecked = bool(r) and bool(r.get('error')) and not okayed and not r.get('allowed')
            if r and (not unchecked or store):
                self.clear(it)
            if late_scan:
                return
            if paused:
                self.release(it['pid'], quiet=True, since=it['at'])
            if unchecked:
                self.log('info', f'Gatekeeper: {it["name"]} '
                                 + ('is a program from the Microsoft Store whose file Windows lets nobody read, so it was not checked, and it '
                                    if store else f'could not be checked ({r["error"]}) and ')
                                 + ('was let continue.' if paused else 'was not paused.'))
                return
            self.log('info', f'Gatekeeper{"" if it["mode"] == "block" else " (watch only)"}: {it["name"]} '
                             + ('was paused' if paused else 'would have been paused') + f' for {took * 1000:.0f} ms '
                             'while it was scanned, then continued'
                             + (' (you allowed this program before).' if okayed else '.'))
            return
        verdict = r.get('verdict', '') if r.get('unchecked') else f'{r.get("verdict", "")} ({r.get("score", 0)}/100)'
        if not paused:
            why = 'watch only' if it['mode'] != 'block' else 'it could not be paused'
            self.log('info', f'Gatekeeper ({why}): {it["name"]} would have been kept paused and you would have been '
                             f'asked - {verdict} [{it["path"]}]')
            why = it.get('not_paused')
            if why and it['mode'] == 'block' and self.mode() == 'block' and not self.stop_ev.is_set() \
                    and _key(self.win.path(it['pid']) or '') == _key(it['path']) and self.tell(it['key'], why):
                # The scan itself has warned already, so this only goes in the list of events. Nothing has warned
                # about a program whose check failed. One that Ellis may neither read nor pause is nearly always a
                # service or an installer with administrator rights: said, but without raising an alarm.
                self.say('high' if r.get('unchecked') and not (r.get('unread') and why == 'refused') else 'info',
                         f'Gatekeeper could not pause {it["name"]}, so it keeps running - {verdict}',
                         (f'Ellis pauses at most {MAX_HELD} programs at a time, and it has that many paused already. '
                          if why == 'full' else
                          'Windows did not let Ellis pause it. That happens when a program was started as administrator: '
                          'Ellis runs without administrator rights. ')
                         + 'If you do not know this program, close it.', it['path'])
            return
        with self.lock:
            cur = self.held.get(it['pid'])
            if cur is not it:
                return                       # released or gone meanwhile
            it.update(state='held', level=r.get('level'), verdict=verdict, score=r.get('score', 0),
                      sha256=r.get('sha256', ''), allow_id=E.allow_id(r), reasons=reasons_of(r))
        try:
            self.say(r.get('level'), f'Gatekeeper paused {it["name"]} - {verdict}',
                     'It is paused, not closed, but a download or connection it had open can time out. Choose Allow or '
                     'Block in the question Ellis shows, or later on the Blocked programs page. It continues by itself if '
                     'real-time protection is turned off.', it['path'])
        except Exception as e:                       # the question comes all the same
            self.log('error', f'Gatekeeper: the warning about {it["name"]} could not be shown: {e.__class__.__name__}: {e}'[:300])
        if self.ask:
            try:
                choice = self.ask(self._public(it))
            except Exception as e:
                self.log('error', f'gatekeeper question: {e.__class__.__name__}: {e}')
                choice = None
            if choice == 'allow':
                self.allow(it['pid'], it['at'])
            elif choice == 'block':
                ok, why = self.block(it['pid'], it['at'])
                if ok is None:
                    self.not_blocked(it, why)
                elif not ok and why not in (NO_FILE, NOT_PAUSED):     # (closed as another copy of one that was blocked)
                    self.say('high', f'Gatekeeper could not fully block {it["name"]}', why[0].upper() + why[1:] + '.', it['path'])

    def same_file(self, it):
        """Is it still the file the user was asked about? Blocking it (in the app, meanwhile) changes its permissions and so its
        key, but not what is in it."""
        if _pkey(it['path']) == it['key']:
            return True
        try:
            with E.open_shared(it['path']) as f:
                return bool(it.get('sha256')) and hashlib.file_digest(f, 'sha256').hexdigest() == it['sha256'].lower()
        except (OSError, ValueError):
            return False

    def block_late(self, it):
        """The user chose Block, but the program was let go while the question was open: protection was switched meanwhile, or it
        was allowed in the app. The last word counts, and it is what the button says, so it is closed and blocked all the same.
        Like block(), but (None, why) when nothing was done and it keeps running."""
        if not file_gone(it['path']) and not self.same_file(it):
            return None, 'its file was changed since Ellis checked it, so Ellis left it alone'
        h = self.win.open(it['pid'], it['path'])     # (only if this PID still is this program)
        ran = bool(h) and not self.win.gone(h)
        left = not h and _key(self.win.path(it['pid']) or '') == _key(it['path'])
        if h:
            left = ran and not self.win.end(h) and not self.win.gone(h)
            self.win.close(h)
        if left:
            return None, 'Windows would not close it'
        self.log('action', f'Gatekeeper: {it["name"]} was not paused any more when you chose Block. '
                           + ('It was closed now' if ran else 'It had ended already') + f' [{it["path"]}]')
        with self.lock:
            self.let_go.pop(it['pid'], None)
            self.cleared.discard(it['key'])
            self.allowed_now.discard(it['key'])
        try:
            allow_remove(it.get('allow_id') or it.get('sha256'))
        except OSError as e:
            self.log('error', f'Gatekeeper: could not take {it["name"]} off the list of allowed programs ({e.strerror or e})')
        return self._lock(it)

    def not_blocked(self, it, why):
        """It was let go and could not be closed any more: that must be said, or the user believes it was."""
        self.say('high', f'Gatekeeper did not block {it["name"]}, so it keeps running',
                 'It was let continue before you chose Block, because real-time protection or Gatekeeper was switched, or '
                 f'because you allowed it in the app, and {why}.'
                 + ('' if is_locked(it['path']) else ' Its file is not blocked.')
                 + ' If you do not know this program, close it, then scan its file from the Scan page.', it['path'])

    # --- what is paused
    def sweep(self):
        """Forget paused programs that have ended (closed from Task Manager, for example)."""
        with self.lock:
            gone = [pid for pid, it in self.held.items() if self.win.gone(it['h'])]
            for pid in gone:
                it = self.held.pop(pid)
                self.win.close(it['h'])
                self._was_held(it)
        if gone:
            self._remember()

    def _was_held(self, it):
        """Remembers one that the user was asked about (block_late). Called with the lock held."""
        if it['state'] == 'held':
            self.let_go.pop(it['pid'], None)
            self.let_go[it['pid']] = it
            while len(self.let_go) > 4 * MAX_HELD:
                self.let_go.pop(next(iter(self.let_go)))

    def _entry(self, pid, since=None):
        """The paused program with this PID, or None. since: when it was paused, to be sure it is the program the user was
        asked about: Windows gives the PID of a program that has ended to another one. Called with the lock held."""
        it = self.held.get(pid)
        return it if it and since in (None, it['at']) else None

    def release(self, pid, quiet=False, since=None):
        with self.lock:
            it = self._entry(pid, since) and self.held.pop(pid)
            if it:
                self._was_held(it)
        if not it:
            return False
        ok = self.win.resume(it['h'])
        self.win.close(it['h'])
        self._remember()
        if not quiet:
            self.log('action', f'Gatekeeper: {it["name"]} (PID {pid}) was let continue [{it["path"]}]')
        return ok

    def end(self, pid, since=None):
        """True if it was closed, False if Windows would not (it then continues), None if it is no longer paused."""
        with self.lock:
            it = self._entry(pid, since) and self.held.pop(pid)
        if not it:
            return None
        ok = self.win.end(it['h']) or self.win.gone(it['h'])
        if not ok:
            self.win.resume(it['h'])            # never leave it paused with nobody holding it
        self.win.close(it['h'])
        self._remember()
        self.log('action', f'Gatekeeper: {it["name"]} (PID {pid}) ' + ('was stopped' if ok else 'could not be stopped, so it was let continue')
                 + f' [{it["path"]}]')
        return ok

    def end_copies(self, it):
        """Closes every other running copy of a program the user has just blocked: the ones that are paused too, the ones
        past MAX_HELD and the ones that ran before Ellis started. '' or what was not closed."""
        want, seen, closed, left = _key(it['path']), {it['pid'], self.own_pid}, 0, 0
        with self.lock:
            copies = [self.held.pop(pid) for pid, x in list(self.held.items()) if _key(x['path']) == want]
        for x in copies:
            seen.add(x['pid'])
            if self.win.end(x['h']) or self.win.gone(x['h']):
                closed += 1
            else:
                left += 1
                self.win.resume(x['h'])         # never leave it paused with nobody holding it
            self.win.close(x['h'])
        if copies:
            self._remember()
        try:
            for pid in sorted(self.win.pids() - seen):
                if _key(self.win.path(pid) or '.') != want:
                    continue
                h = self.win.open(pid, it['path'])
                if not h:
                    left += _key(self.win.path(pid) or '.') == want         # not ended meanwhile
                    continue
                if not self.win.gone(h):
                    if self.win.end(h) or self.win.gone(h):
                        closed += 1
                    else:
                        left += 1
                self.win.close(h)
        except Exception as e:
            self.log('error', f'Gatekeeper: other copies of {it["name"]}: {e.__class__.__name__}: {e}')
            return 'Ellis could not look for other running copies of it'
        if closed:
            self.log('action', f'Gatekeeper: closed {closed} other running {"copy" if closed == 1 else "copies"} of '
                               f'{it["name"]} [{it["path"]}]')
        return '' if not left else ('another running copy of it' if left == 1 else f'{left} other running copies of it') + \
            ' could not be closed'

    def release_all(self, why):
        with self.lock:
            pids = list(self.held)
        for pid in pids:
            self.release(pid, quiet=True)
        if pids:
            self.log('info', f'Gatekeeper: {len(pids)} paused program(s) let continue because {why}.')

    def allow(self, pid, since=None):
        """The user's Allow: it continues, and this program (by its SHA-256) is not paused again. One whose file could not
        be read has no SHA-256: it is remembered until real-time protection stops. None if it is no longer paused."""
        with self.lock:
            it = self._entry(pid, since)
        if not it or it['state'] != 'held':
            return None
        self.clear(it)
        sha = it.get('allow_id') or it.get('sha256')
        if not sha:
            self.allowed_now.add(it['key'])
        ok = self.release(pid, since=it['at'])       # first: it must continue even if the list cannot be saved
        try:
            allow_add(sha, {'name': it['name'], 'path': it['path'], 'verdict': it.get('verdict', ''),
                                         'level': it.get('level', ''), 'reasons': it.get('reasons', [])})
        except OSError as e:
            self.allowed_now.add(it['key'])
            self.log('error', f'Gatekeeper: could not save that {it["name"]} is allowed ({e.strerror or e}), so Ellis '
                              'will ask again after a restart')
        return ok

    def block(self, pid, since=None):
        """The user's Block: the program is closed, with every other running copy of it, and its file goes on the blocked
        list. (ok, why): ok only if all of that was done. since: also one that was let go while the user was still being asked
        (block_late); ok is then None if it keeps running."""
        with self.lock:
            it = self._entry(pid, since)
            late = None if it or since is None else self.let_go.get(pid)
        if late and late['at'] == since:
            return self.block_late(late)
        if not it or it['state'] != 'held':
            return False, NOT_PAUSED
        ended = self.end(pid, it['at'])
        if not ended:
            return False, NOT_PAUSED if ended is None else NOT_CLOSED
        return self._lock(it)

    def _lock(self, it):
        """The second half of Block, once the program is closed: its file goes on the list and other copies are closed."""
        ok, why = lock_file(it['path'], {'name': it['name'], 'sha256': it.get('sha256', ''), 'level': it.get('level', ''),
                                         'verdict': it.get('verdict', ''), 'score': it.get('score', 0),
                                         'reasons': it.get('reasons', [])})
        if ok:
            self.log('action', f'Gatekeeper: {it["name"]} is blocked from starting [{it["path"]}]')
        elif file_gone(it['path']):
            why = NO_FILE
            self.log('info', f'Gatekeeper: {it["name"]} was closed; its file is no longer there [{it["path"]}]')
        else:
            self.log('error', f'Gatekeeper: {it["name"]} was closed but could not be blocked from starting again: {why}')
            why = f'it was closed, but it can be started again: its file could not be blocked ({why.rstrip(".")})'
        left = self.end_copies(it)                   # after the block, so that no new copy can start meanwhile
        if left:
            self.log('error', f'Gatekeeper: {it["name"]} was blocked, but {left} [{it["path"]}]')
            why = f'{why}, and {left}' if why else f'it was closed and its file is blocked, but {left}'
        return ok and not left, why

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
                d = _load(writing=True)
                if d['held'] != now:
                    d['held'] = now
                    _save(d, 0.3)                   # short: the loop that watches for new programs waits for this
            self.unsaved = None
        except OSError:
            self.unsaved = time.monotonic() + 3     # the list or its seal is open elsewhere: tried again soon
