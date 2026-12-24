# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Riza Karlsen
"""The daily-check streak: a signed record of every daily check, with checks on the PC's clock.

A daily check counts towards the streak only when all of these hold:
  - it ran every step to the end, and at least one of them was a scan or the system check;
  - it is the first finished daily check of that day (12:00 am to 11:59 pm in the chosen time zone). The next one
    opens only when that day is over, in the time zone the check was done in, so changing time zone can't add a day;
  - the clock didn't jump while it ran: the time Windows reports moved as much as the PC's uptime counter did;
  - the clock isn't behind the latest time Ellis has seen (it was not set back);
  - the clock wasn't changed by hand. Windows writes every clock change to its System log, with the program that made
    it. Ellis adds up the changes made by anything other than Windows' own time sync; while they add up to more than
    10 minutes, checks don't count. Windows' next time sync clears it, because the clock is right after that.
When Windows' time sync puts a clock back that was ahead, checks done "in the future" stop counting. A clock that is only
behind (an empty battery, another system on the same PC) proves nothing: no check counts until it is right again, and
the ones already recorded stay as they are.

The record is signed with a key that Windows keeps encrypted for this user account (DPAPI), so editing, copying or
replacing it by hand is noticed: a record that fails the check is set aside and a new one starts at 0 days.

Nothing here is sent anywhere, and nothing changes the clock or the time zone. What it can't stop: someone with
administrator rights who turns off Windows' time sync and changes the clock in the BIOS before Windows starts.
"""
import base64
import ctypes
import datetime
import hashlib
import hmac
import json
import os
import re
import subprocess
import threading
import time
from ctypes import wintypes

import tzday as T
import elevate as V

UTC = datetime.timezone.utc
SLACK = 600                          # seconds: clock differences smaller than this are ignored
DAY_MIN = 23 * 3600                  # the shortest day there is (the day daylight saving starts)
TIERS = ((365, 'ellis'), (90, 'purple'), (30, 'red'), (10, 'orange'))
REAL_TASKS = ('threat', 'quick', 'check')
KEEP = 4000                          # finished daily checks kept in the record: about 11 years (about 1 MB)
EVENT_QUERY = "*[System[Provider[@Name='Microsoft-Windows-Kernel-General'] and (EventID=1) and (EventRecordID > {n})]]"
SYNC_SIDS = ('S-1-5-19',)            # LOCAL SERVICE: the Windows Time service


# ---------------------------------------------------------------------- small helpers
def now_utc():
    return datetime.datetime.now(UTC)


def iso(dt):
    return dt.astimezone(UTC).isoformat(timespec='seconds')


def parse(s):
    try:
        d = datetime.datetime.fromisoformat(s)
        return d if d.tzinfo else d.replace(tzinfo=UTC)
    except (TypeError, ValueError):
        return None


_k32 = ctypes.WinDLL('kernel32')
_k32.GetTickCount64.restype = ctypes.c_ulonglong


def uptime():
    """Seconds since Windows started (sleep included). It is not affected by changes to the clock."""
    return _k32.GetTickCount64() / 1000.0


class _BLOB(ctypes.Structure):
    _fields_ = [('cbData', wintypes.DWORD), ('pbData', ctypes.POINTER(ctypes.c_char))]


_crypt = ctypes.WinDLL('crypt32')
_crypt.CryptProtectData.argtypes = [ctypes.POINTER(_BLOB), wintypes.LPCWSTR, ctypes.c_void_p, ctypes.c_void_p, ctypes.c_void_p, wintypes.DWORD, ctypes.POINTER(_BLOB)]
_crypt.CryptUnprotectData.argtypes = [ctypes.POINTER(_BLOB), ctypes.c_void_p, ctypes.c_void_p, ctypes.c_void_p, ctypes.c_void_p, wintypes.DWORD, ctypes.POINTER(_BLOB)]
_k32.LocalFree.argtypes = [ctypes.c_void_p]
CRYPTPROTECT_UI_FORBIDDEN = 0x1


def _dpapi(data, protect):
    buf = ctypes.create_string_buffer(data, len(data))
    src = _BLOB(len(data), ctypes.cast(buf, ctypes.POINTER(ctypes.c_char)))
    out = _BLOB()
    fn = _crypt.CryptProtectData if protect else _crypt.CryptUnprotectData
    args = (ctypes.byref(src), 'Ellis streak key', None, None, None, CRYPTPROTECT_UI_FORBIDDEN, ctypes.byref(out)) if protect \
        else (ctypes.byref(src), None, None, None, None, CRYPTPROTECT_UI_FORBIDDEN, ctypes.byref(out))
    if not fn(*args):
        raise OSError('DPAPI failed')
    try:
        return ctypes.string_at(out.pbData, out.cbData)
    finally:
        _k32.LocalFree(out.pbData)


def clock_changes(after_id, timeout=15):
    """Time changes Windows logged after record id after_id: [(record_id, seconds moved, by_sync, process, new time)].
    Returns (changes, newest id seen, ok). Reads the System log only."""
    try:
        cp = subprocess.run([V.sys_exe('wevtutil.exe'), 'qe', 'System', '/q:' + EVENT_QUERY.format(n=int(after_id)), '/f:xml', '/c:500'],
                            capture_output=True, timeout=timeout, creationflags=0x08000000)
    except (OSError, subprocess.SubprocessError):
        return [], after_id, False
    if cp.returncode != 0:
        return [], after_id, False
    text = cp.stdout.decode('utf-8', 'replace')
    out, top = [], after_id
    for ev in re.findall(r'<Event .*?</Event>', text, re.S):
        rid = re.search(r'<EventRecordID>(\d+)</EventRecordID>', ev)
        new = re.search(r"<Data Name='NewTime'>([^<]+)</Data>", ev)
        old = re.search(r"<Data Name='OldTime'>([^<]+)</Data>", ev)
        if not (rid and new and old):
            continue
        rid = int(rid.group(1))
        top = max(top, rid)
        n, o = _evtime(new.group(1)), _evtime(old.group(1))
        if not (n and o):
            continue
        proc = re.search(r"<Data Name='ProcessName'>([^<]*)</Data>", ev)
        proc = proc.group(1) if proc else ''
        reason = re.search(r"<Data Name='Reason'>(\d+)</Data>", ev)
        sid = re.search(r"<Security UserID='([^']+)'", ev)
        if reason and reason.group(1) != '1':
            by_sync = None                    # set from the hardware clock at start-up: neither sync nor by hand
        else:
            by_sync = proc.lower().endswith('\\svchost.exe') or bool(sid and sid.group(1) in SYNC_SIDS)
        out.append((rid, (n - o).total_seconds(), by_sync, proc.rsplit('\\', 1)[-1], n))
    return out, top, True


def newest_event_id():
    try:
        cp = subprocess.run([V.sys_exe('wevtutil.exe'), 'qe', 'System', '/c:1', '/rd:true', '/f:xml'], capture_output=True, timeout=15,
                            creationflags=0x08000000)
        m = re.search(rb'<EventRecordID>(\d+)</EventRecordID>', cp.stdout)
        return int(m.group(1)) if m else 0
    except (OSError, subprocess.SubprocessError):
        return 0


def _evtime(s):
    s = s.strip().rstrip('Z')
    if '.' in s:
        head, frac = s.split('.', 1)
        s = head + '.' + frac[:6]
    try:
        return datetime.datetime.fromisoformat(s).replace(tzinfo=UTC)
    except ValueError:
        return None


def tier(days):
    for n, name in TIERS:
        if days >= n:
            return name
    return ''


# ---------------------------------------------------------------------- the record
class Ledger:
    def __init__(self, app_dir):
        self.path = os.path.join(app_dir, 'streak.json')
        self.key_path = os.path.join(app_dir, 'streak.key')
        self.lock = threading.RLock()
        self.key = None
        self.d = None
        self.dirty = False
        self.log_ok = True
        self.load()

    # -- storage
    def _key(self):
        if self.key:
            return self.key
        try:
            with open(self.key_path, 'rb') as f:
                blob = f.read()
        except FileNotFoundError:
            return None
        try:
            self.key = _dpapi(blob, False)
        except (OSError, ValueError):
            self.key = None
        return self.key

    def _new_key(self):
        k = os.urandom(32)
        with open(self.key_path, 'wb') as f:
            f.write(_dpapi(k, True))
        self.key = k
        return k

    @staticmethod
    def _body(d):
        return json.dumps({k: v for k, v in d.items() if k != 'sig'}, sort_keys=True, separators=(',', ':')).encode()

    def _fresh(self, note=None):
        now = now_utc()
        d = {'v': 1, 'created': iso(now), 'entries': [], 'hw': iso(now), 'evt': newest_event_id(), 'skew': 0.0,
             'issues': [], 'best': 0, 'session': None}
        if note:
            d['issues'].append({'utc': iso(now), 'kind': 'reset', 'text': note})
        return d

    def load(self):
        with self.lock:
            raw = None
            for attempt in range(5):
                try:
                    with open(self.path, encoding='utf-8') as f:
                        raw = json.load(f)
                    break
                except FileNotFoundError:
                    break
                except OSError:                 # open in another program for a moment (a backup, an antivirus)
                    if attempt == 4:
                        raise                   # not proof of a change: the record is left alone and not counted for now
                    time.sleep(0.2)
                except (ValueError, RecursionError):
                    raw = {}
                    break
            if raw is None:
                if not self._key():
                    self._new_key()
                self.d = self._fresh()
                self.save()
                return
            key = self._key()
            sig = raw.get('sig') if isinstance(raw, dict) else None
            good = bool(key and sig and hmac.compare_digest(
                base64.b64encode(hmac.new(key, self._body(raw), hashlib.sha256).digest()).decode(), sig))
            if good:
                self.d = raw
                return
            # changed outside Ellis, or copied from somewhere else: keep it aside, start again
            try:
                os.replace(self.path, self.path + '.rejected')
            except OSError:
                pass
            if not key:
                self._new_key()
            self.d = self._fresh('Your streak record was changed outside Ellis, so it was set aside and your streak '
                                 'started again from 0.')
            self.save()

    def save(self):
        with self.lock:
            key = self._key() or self._new_key()
            self.d['sig'] = base64.b64encode(hmac.new(key, self._body(self.d), hashlib.sha256).digest()).decode()
            tmp = self.path + '.tmp'
            with open(tmp, 'w', encoding='utf-8') as f:
                json.dump(self.d, f, indent=0)
                f.flush()
                os.fsync(f.fileno())                # a power cut must not leave a damaged record: it starts again from 0
            os.replace(tmp, self.path)
            self.dirty = False

    def _issue(self, kind, text, now):
        iss = self.d.setdefault('issues', [])
        if iss and iss[-1].get('kind') == kind and iss[-1].get('text') == text:
            return
        iss.append({'utc': iso(now), 'kind': kind, 'text': text})
        del iss[:-10]

    # -- the clock
    def observe(self, now=None, read_log=True):
        """Looks at the clock: Windows' log of time changes, the latest time Ellis has seen, and (when the log can't
        be read) how the clock moved against the uptime counter. Returns clock_state()."""
        with self.lock:
            now = now or now_utc()
            d = self.d
            synced = False
            if read_log:
                changes, top, ok = clock_changes(d.get('evt', 0))
                self.log_ok = ok
                if ok:
                    newest = newest_event_id()
                    if newest and newest < d.get('evt', 0):          # the System log was cleared
                        self._issue('log', "Windows' System log was cleared, so clock changes before that can't be "
                                           'checked.', now)
                        top = newest
                    if top != d.get('evt'):
                        d['evt'] = top
                        self.dirty = True
                for rid, moved, by_sync, proc, new in changes:
                    if by_sync is None:
                        # a start-up with a clock that is further back: the sync before it says nothing. (Forward is
                        # what waking from sleep looks like, and a time after a right one still proves "ahead".)
                        if moved <= -120:
                            synced = False
                        continue
                    if by_sync:                       # Windows' time sync set the clock: it is right from here on
                        if d.get('skew'):
                            d['skew'] = 0.0
                            self.dirty = True
                        synced = (now - new).total_seconds() >= -SLACK     # else the clock went wrong after it
                    elif abs(moved) >= 120:
                        synced = False
                        d['skew'] = float(d.get('skew', 0)) + moved
                        self._issue('manual', f'The PC clock was changed by hand ({_span(moved)} '
                                              f'{"ahead" if moved > 0 else "back"}, by {proc or "a program"}).', now)
                        self.dirty = True
            if not getattr(self, 'log_ok', True):
                # no log to read: fall back to this Windows session's boot time worked out from the clock
                boot = now.timestamp() - uptime()
                ses, bid = d.get('session') or {}, _boot_id()
                if bid is not None and ses.get('id') == bid and abs(boot - ses.get('boot', boot)) > SLACK:
                    d['skew'] = float(d.get('skew', 0)) + (boot - ses['boot'])
                    self._issue('session', f'The PC clock moved {_span(boot - ses["boot"])} while Windows was running.', now)
                if ses.get('id') != bid or abs(boot - ses.get('boot', boot)) > 1:
                    d['session'] = {'id': bid, 'boot': boot}
                    self.dirty = True
            hw = parse(d.get('hw')) or now
            if now >= hw:
                if (now - hw).total_seconds() > SLACK:
                    self.dirty = True
                d['hw'] = iso(now)
            elif (hw - now).total_seconds() > SLACK and synced:
                # Windows' time sync says now is right: checks recorded "after now" were done while the clock was ahead.
                # Without a sync it may be the clock that is wrong now, so nothing is changed (clock_state() says so).
                voided = 0
                for e in d['entries']:
                    end = parse(e.get('end'))
                    if end and (end - now).total_seconds() > SLACK and not e.get('ahead'):
                        e['ahead'] = True
                        if e.get('counted'):
                            e['counted'] = False
                            e['why'] = 'done while the PC clock was set ahead'
                            voided += 1
                        self.dirty = True
                if voided:
                    d['best'] = max((n for _, n in self._chain()), default=0)
                    self._issue('back', f'The PC clock was set back, so {voided} daily check{"s" if voided != 1 else ""} '
                                        'done while it was ahead no longer count.', now)
                d['hw'] = iso(now)
                self.dirty = True
            if self.dirty:
                self.save()
            return self.clock_state(now)

    def clock_state(self, now=None):
        now = now or now_utc()
        d = self.d
        hw = parse(d.get('hw')) or now
        if (hw - now).total_seconds() > SLACK:
            return {'ok': False, 'why': f'The PC clock is behind ({_span((hw - now).total_seconds())}) a time Ellis has '
                                        'already seen. Daily checks count again once the clock is right.'}
        skew = float(d.get('skew', 0))
        if abs(skew) > SLACK:
            return {'ok': False, 'why': f'The PC clock was changed by hand ({_span(skew)} {"ahead" if skew > 0 else "back"}) '
                                        'and Windows has not corrected it yet. Daily checks count again once Windows '
                                        'syncs the time (Settings > Time & language > Sync now).'}
        return {'ok': True, 'why': ''}

    # -- daily checks
    def last_done(self, now=None):
        """The latest finished daily check (counted or not), leaving out ones done while the clock was set ahead and
        ones that are later than now: the clock is behind then, and they must not keep the daily check shut."""
        now = now or now_utc()
        done = [(end, i, e) for i, e in enumerate(self.d['entries']) if e.get('finished') and not e.get('ahead')
                for end in [parse(e.get('end')) or now] if (end - now).total_seconds() <= SLACK]
        return max(done, key=lambda x: x[:2])[2] if done else None      # by time: one done with a late clock is no later

    def next_open(self, now=None):
        """UTC moment the next daily check can start: when the day of the last finished one is over."""
        e = self.last_done(now)
        if not e:
            return None
        try:
            return T.day_end(e['day'], e['tz'])
        except (OSError, KeyError, ValueError):
            return None

    def can_start(self, now=None):
        now = now or now_utc()
        nxt = self.next_open(now)
        if nxt and now < nxt:
            return False, nxt
        return True, nxt

    def begin(self, tz_key, now=None):
        """Called when a daily check starts. Returns a token to pass to finish()."""
        now = now or now_utc()
        self.observe(now)
        return {'start': iso(now), 'tick': uptime(), 'tz': tz_key, 'day': T.day_of(now, tz_key)}

    def finish(self, tok, finished, tasks_done, now=None):
        """Records a daily check. finished: every step ran to the end. tasks_done: keys of the steps that ran."""
        with self.lock:
            now = now or now_utc()
            clock = self.observe(now)
            wall = (now - parse(tok['start'])).total_seconds()
            ticks = uptime() - tok['tick']
            why = ''
            if not finished:
                why = 'not every step ran to the end'
            elif not any(t in REAL_TASKS for t in tasks_done):
                why = 'it had no scan or system check in it'
            elif abs(wall - ticks) > 180 and not getattr(self, 'log_ok', True):
                why = 'the PC clock was changed while it ran'      # only without the log: sleep can also cause this
            elif not clock['ok']:
                why = clock['why']
            else:
                prev = self.last_done(now)
                if prev:
                    try:
                        if parse(tok['start']) < T.day_end(prev['day'], prev['tz']):
                            why = "today's daily check was already done"
                    except (OSError, KeyError, ValueError):
                        pass
            e = {'start': tok['start'], 'end': iso(now), 'day': tok['day'], 'tz': tok['tz'], 'finished': bool(finished),
                 'counted': not why, 'why': why, 'wall': round(wall), 'ticks': round(ticks)}
            self.d['entries'].append(e)
            if not finished:                 # stopped checks only matter until the next one: keep the last few
                stopped = [x for x in self.d['entries'] if not x.get('finished')]
                for x in stopped[:-5]:
                    self.d['entries'].remove(x)
            del self.d['entries'][:-KEEP]
            st = self.status(now)
            self.d['best'] = max(int(self.d.get('best', 0)), st['days'])
            self.save()
            return e

    def _chain(self):
        """[(entry, streak length up to it)] over the counted checks, oldest first.

        A streak of n days can't have taken less than n - 2 real days (a check at 11:59 pm, the next at 12:00 am), so
        the count never runs ahead of the time that really passed: hopping between time zones can't add days."""
        out, prev, n, first = [], None, 0, None
        for e in self.d['entries']:
            if not e.get('counted'):
                continue
            start = parse(e.get('start'))
            if prev is not None and start and first and _follows(prev, e):
                cap = 2 + int((start - first).total_seconds() // DAY_MIN)
                n = min(n + 1, cap)
            else:
                n, first = 1, start
            out.append((e, n))
            prev = e
        return out

    def status(self, now=None, tz_key=None):
        with self.lock:
            now = now or now_utc()
            chain = self._chain()
            days, done_today, last = 0, False, None
            if chain:
                last, n = chain[-1]
                try:
                    alive_until = T.day_end(T.next_day(last['day']), last['tz'])   # the day after it is still open
                    done_until = T.day_end(last['day'], last['tz'])
                except (OSError, KeyError, ValueError):
                    alive_until = done_until = now
                if now < alive_until:
                    days = n
                ended = parse(last.get('end')) or now       # later than now: the clock is behind
                done_today = now < done_until and (ended - now).total_seconds() <= SLACK
            best = max(int(self.d.get('best', 0)), days, max((n for _, n in chain), default=0))
            nxt = self.next_open(now)
            clock = self.clock_state(now)
            issues = self.d.get('issues') or []
            recent = [i for i in issues if (now - (parse(i.get('utc')) or now)).total_seconds() < 7 * 86400]
            lastrun = self.last_done(now)
            return {'days': days, 'done_today': done_today, 'best': best, 'tier': tier(days),
                    'next_tier': next((n for n, _ in reversed(TIERS) if n > days), None),
                    'locked': bool(nxt and now < nxt), 'next_open': iso(nxt) if nxt and now < nxt else None,
                    'clock_ok': clock['ok'], 'clock_why': clock['why'],
                    'last_why': (lastrun or {}).get('why', '') if lastrun and not lastrun.get('counted') else '',
                    'notes': [i['text'] for i in recent][-3:]}


def _follows(p, e):
    """True if check e is on the day after check p, in p's time zone or (after a time zone change) in e's."""
    try:
        start = parse(e['start'])
        if T.day_of(start, p['tz']) == T.next_day(p['day']):
            return True
        if e['tz'] != p['tz']:
            return T.day_of(start, e['tz']) == T.next_day(T.day_of(parse(p['start']), e['tz']))
    except (OSError, KeyError, ValueError):
        pass
    return False


def _span(sec):
    sec = abs(sec)
    if sec >= 2 * 86400:
        return f'{sec / 86400:.0f} days'
    if sec >= 7200:
        return f'{sec / 3600:.0f} hours'
    return f'{max(1, round(sec / 60))} minutes'


def _boot_id():
    import winreg
    try:
        with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE,
                            r'SYSTEM\CurrentControlSet\Control\Session Manager\Memory Management\PrefetchParameters') as k:
            return int(winreg.QueryValueEx(k, 'BootId')[0])
    except (OSError, ValueError):
        return None
