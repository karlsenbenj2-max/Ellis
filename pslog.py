# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Riza Karlsen
"""Reads Windows' own record of the code PowerShell runs (event 4104), through wevtapi.dll. It only reads, and needs no
administrator rights.

    log = ScriptLog()                       # from now on
    for b in log.read(timeout_ms):          # Block(...) in log order; returns early when stop() was called
    log.lost, log.state                     # entries missed so far; "" or why nothing can be read
    StartLog() in the same way: Start(...), the whole command line of every PowerShell that started

Windows writes a block when it runs for the first time in a process, decoded, wherever it came from. With the policy "script
block logging" (Ellis offers it in Harden Windows) it writes every one, without it only those with words it finds suspicious.
What to trust in an entry: its number, time, process number and user come from Windows. The text, the file name and the block
number come from the program, which can make them up, but only under its own process number.

Both subscribe to the whole log, not only to the entries they want: entry numbers then have no holes, so a hole is a loss that
can be counted.
"""
import collections
import ctypes as C
import heapq
import itertools
import re
import time
import winreg
from collections import namedtuple
from ctypes import wintypes as W

WINPS = "Microsoft-Windows-PowerShell/Operational"
PS7 = "PowerShellCore/Operational"

Block = namedtuple("Block", "id time pid user level block n m path text")   # time: Unix seconds; level: 3 Warning, 5 Verbose

_H = C.c_void_p     # EVT_HANDLE and HANDLE: pointer size. Never let ctypes default to a 32-bit int


class _VARIANT(C.Structure):        # EVT_VARIANT, 16 bytes in 32 and 64 bit
    class _U(C.Union):
        _fields_ = [("u8", C.c_uint8), ("u16", C.c_uint16), ("u32", C.c_uint32), ("u64", C.c_uint64), ("p", C.c_void_p)]
    _anonymous_ = ("u",)
    _fields_ = [("u", _U), ("Count", W.DWORD), ("Type", W.DWORD)]


assert C.sizeof(_VARIANT) == 16

_e = C.WinDLL("wevtapi", use_last_error=True)
_k = C.WinDLL("kernel32", use_last_error=True)
_a = C.WinDLL("advapi32", use_last_error=True)


def _sig(dll, name, res, *args):
    f = getattr(dll, name)
    f.restype, f.argtypes = res, args
    return f


_Subscribe = _sig(_e, "EvtSubscribe", _H, _H, _H, W.LPCWSTR, W.LPCWSTR, _H, C.c_void_p, C.c_void_p, W.DWORD)
_Next = _sig(_e, "EvtNext", W.BOOL, _H, W.DWORD, C.POINTER(_H), W.DWORD, W.DWORD, C.POINTER(W.DWORD))
_Close = _sig(_e, "EvtClose", W.BOOL, _H)
_Bookmark = _sig(_e, "EvtCreateBookmark", _H, W.LPCWSTR)
_Context = _sig(_e, "EvtCreateRenderContext", _H, W.DWORD, C.POINTER(W.LPCWSTR), W.DWORD)
_Render = _sig(_e, "EvtRender", W.BOOL, _H, _H, W.DWORD, W.DWORD, C.c_void_p, C.POINTER(W.DWORD), C.POINTER(W.DWORD))
_OpenLog = _sig(_e, "EvtOpenLog", _H, _H, W.LPCWSTR, W.DWORD)
_LogInfo = _sig(_e, "EvtGetLogInfo", W.BOOL, _H, C.c_int, W.DWORD, C.c_void_p, C.POINTER(W.DWORD))
_OpenConfig = _sig(_e, "EvtOpenChannelConfig", _H, _H, W.LPCWSTR, W.DWORD)
_ConfigProp = _sig(_e, "EvtGetChannelConfigProperty", W.BOOL, _H, C.c_int, W.DWORD, W.DWORD, C.c_void_p, C.POINTER(W.DWORD))
_CreateEvent = _sig(_k, "CreateEventW", _H, C.c_void_p, W.BOOL, W.BOOL, W.LPCWSTR)
_SetEvent = _sig(_k, "SetEvent", W.BOOL, _H)
_ResetEvent = _sig(_k, "ResetEvent", W.BOOL, _H)
_CloseHandle = _sig(_k, "CloseHandle", W.BOOL, _H)
_WaitMany = _sig(_k, "WaitForMultipleObjects", W.DWORD, W.DWORD, C.POINTER(_H), W.BOOL, W.DWORD)
_LocalFree = _sig(_k, "LocalFree", _H, _H)
_SidText = _sig(_a, "ConvertSidToStringSidW", W.BOOL, C.c_void_p, C.POINTER(C.c_void_p))

FUTURE, OLDEST, AFTER = 1, 2, 3
INSUFFICIENT, NO_MORE, TIMED_OUT = 122, 259, 1460
NOTHING = 4317                                  # ERROR_INVALID_OPERATION: what EvtNext answers most of the time when no record waits
STALE, BAD_POSITION = 15011, 15012              # ERROR_EVT_QUERY_RESULT_STALE / _INVALID_POSITION: records went away under us
NO_CHANNEL, DENIED = 15007, 5
EPOCH = 116444736000000000                      # 1601 -> 1970 in 100 ns, the unit of Windows' times

# The first five are cheap; the text is only copied for 4104 events.
_PATHS = ["Event/System/EventRecordID", "Event/System/EventID", "Event/System/Level", "Event/System/TimeCreated/@SystemTime",
          "Event/System/Execution/@ProcessID", "Event/System/Security/@UserID", "Event/System/Provider/@Guid"] + \
         ["Event/EventData/Data[@Name='%s']" % n for n in ("ScriptBlockId", "MessageNumber", "MessageTotal", "Path", "ScriptBlockText")]


def _num(v):
    t = v.Type & 0x7F                           # 4 Byte, 6 UInt16, 8 UInt32, 10 UInt64, 7 Int32, 17 FileTime
    return {4: v.u8, 6: v.u16, 7: v.u32, 8: v.u32, 10: v.u64, 17: v.u64}.get(t, 0)


def _text(v):
    t = v.Type & 0x7F
    if t == 1 and v.p:
        return C.wstring_at(v.p)
    if t == 15 and v.p:                         # GUID
        import uuid
        return str(uuid.UUID(bytes_le=C.string_at(v.p, 16)))
    if t == 19 and v.p:                         # SID
        out = C.c_void_p()
        if _SidText(v.p, C.byref(out)):
            try:
                return C.wstring_at(out.value)
            finally:
                _LocalFree(out)
    return ""


def info(channel=WINPS):
    """-> {"enabled": bool, "records": n, "oldest": id, "size": bytes} or {"error": code}. A few hundred microseconds."""
    buf, used, r = (_VARIANT * 4)(), W.DWORD(), {}
    h = _OpenConfig(None, channel, 0)
    if not h:
        return {"error": C.get_last_error()}
    if _ConfigProp(h, 0, 0, C.sizeof(buf), buf, C.byref(used)):
        r["enabled"] = bool(buf[0].u32)
    _Close(h)
    h = _OpenLog(None, channel, 1)
    if not h:
        return dict(r, error=C.get_last_error())
    for name, prop in (("size", 3), ("records", 5), ("oldest", 6)):
        if _LogInfo(h, prop, C.sizeof(buf), buf, C.byref(used)):
            r[name] = buf[0].u64
    _Close(h)
    return r


class ScriptLog:
    BATCH = 64
    CHECK = 30.0                                    # seconds without a record until the log itself is looked at
    PATHS = _PATHS

    def __init__(self, channel=WINPS, after=None):
        self.channel, self.last, self.lost, self.state = channel, after, 0, ""
        self.seen = self.unread = 0                     # records of any kind that were read, and that could not be rendered
        self._sub, self._behind = None, 0
        self._retry, self._wait, self._look = 0.0, 1.0, time.monotonic() + self.CHECK
        self._signal = _CreateEvent(None, True, True, None)     # manual reset, signalled: the way Microsoft's example does it
        self._stop = _CreateEvent(None, True, False, None)
        arr = (W.LPCWSTR * len(self.PATHS))(*self.PATHS)
        self._ctx = _Context(len(self.PATHS), arr, 0)               # 0 = EvtRenderContextValues
        if not self._ctx:
            raise C.WinError(C.get_last_error())
        self._buf = C.create_string_buffer(1 << 17)
        self._open()

    # -- subscription
    def _open(self):
        """Start at the end of the log, or right after the last record read (also when that one is gone by now)."""
        now, mark = info(self.channel), None
        if self.last is None and now.get("records"):    # a fixed place from the start, so that no gap goes uncounted
            self.last = now["oldest"] + now["records"] - 1
        if self.last is not None:
            mark = _Bookmark("<BookmarkList><Bookmark Channel='%s' RecordId='%d' IsCurrent='true'/></BookmarkList>"
                             % (self.channel, self.last))
        _SetEvent(self._signal)
        self._sub = _Subscribe(None, self._signal, self.channel, "*", mark, None, None, AFTER if mark else FUTURE)
        err = 0 if self._sub else C.get_last_error()
        if mark:
            _Close(mark)
        self.state = "" if self._sub else "error %d" % err
        if self._sub:
            self._wait = 1.0
            if not now.get("enabled", True):            # a disabled log can be subscribed to, it just stays silent
                self.state = "disabled"
        else:
            self._retry = time.monotonic() + self._wait
            self._wait = min(self._wait * 2, 300)

    def _check(self):
        """Quiet for long: is that true? Finds a dead subscription (sleep, service restarted), a disabled and a new log."""
        self._look = time.monotonic() + self.CHECK
        now = info(self.channel)
        if "error" in now:
            self.state = "error %d" % now["error"]
            return
        self.state = "" if now.get("enabled", True) else "disabled"
        newest = now["oldest"] + now["records"] - 1 if now["records"] else None
        if newest is None or self.last is None or newest == self.last:
            self._behind = 0
        elif newest < self.last:                        # made new: from its beginning
            self.last = max(0, now["oldest"] - 1)
            self._drop()
        else:
            self._behind += 1                           # a record that arrives just now is no reason: only the second time
            self._look = time.monotonic() + 2
            if self._behind > 1:
                self._behind = 0
                self._drop()

    def _drop(self):
        if self._sub:
            _Close(self._sub)
            self._sub = None

    def stop(self):
        """From any thread: read() returns at once."""
        _SetEvent(self._stop)

    def close(self):
        """Only after the reading thread has ended."""
        self._drop()
        if self._ctx:
            _Close(self._ctx)
            _CloseHandle(self._signal)
            _CloseHandle(self._stop)
            self._ctx = None

    # -- reading
    def read(self, timeout_ms=5000, most=512):
        """Blocks that arrived. Waits up to timeout_ms for the first. At most about `most` records in one call."""
        if self._sub is None:
            two = (_H * 1)(self._stop)
            _WaitMany(1, two, False, min(timeout_ms, max(0, int((self._retry - time.monotonic()) * 1000))))
            if time.monotonic() < self._retry:
                return []
            self._open()
            if self._sub is None:
                return []
        out, n = self._drain(most)
        if n == 0:
            two = (_H * 2)(self._stop, self._signal)
            if _WaitMany(2, two, False, timeout_ms) == 1:
                out, n = self._drain(most)
        if n:
            self._look, self._behind = time.monotonic() + self.CHECK, 0
        elif self._sub and time.monotonic() >= self._look:
            self._check()
        return out

    def _drain(self, most):
        out, total = [], 0
        hs, got = (_H * self.BATCH)(), W.DWORD()
        while total < most:
            _ResetEvent(self._signal)                   # BEFORE EvtNext: an event that comes in between sets it again
            if not _Next(self._sub, self.BATCH, hs, 0, 0, C.byref(got)):
                err = C.get_last_error()
                if err in (NO_MORE, TIMED_OUT, NOTHING):        # (a dead subscription can say so too: _check finds that out)
                    break
                self._drop()                            # stale, service gone, ...: open again after the last record read
                self.state, self._retry = "error %d" % err, time.monotonic() + 1
                break
            total += got.value
            for i in range(got.value):
                try:
                    b = self._one(hs[i])
                    if b:
                        out.append(b)
                finally:
                    _Close(hs[i])
        else:
            _SetEvent(self._signal)                     # stopped by `most`: more is waiting
        return out, total

    def _values(self, ctx, h):
        used, count = W.DWORD(), W.DWORD()
        for again in (True, False):
            if _Render(ctx, h, 0, len(self._buf), self._buf, C.byref(used), C.byref(count)):
                return C.cast(self._buf, C.POINTER(_VARIANT)), count.value
            if not again or C.get_last_error() != INSUFFICIENT or used.value > 1 << 22:
                return None, 0
            self._buf = C.create_string_buffer(used.value)

    def _one(self, h):
        v, _ = self._values(self._ctx, h)
        if not v:
            self.unread += 1                            # its id shows as a hole at the next record, so it is not added to lost here
            return None
        rid = _num(v[0])
        if self.last is not None and rid > self.last + 1:
            self.lost += rid - self.last - 1            # wrapped away or cleared before we read them
        self.last, self.seen = rid, self.seen + 1       # a smaller id = the log was made new: simply go on from there
        return self._block(v, h)

    def _block(self, v, h):
        if _num(v[1]) != 4104:
            return None
        return Block(_num(v[0]), (_num(v[3]) - EPOCH) / 1e7, _num(v[4]), _text(v[5]), _num(v[2]), _text(v[7]),
                     _num(v[8]), _num(v[9]), _text(v[10]), _text(v[11]))


Start = namedtuple("Start", "id time pid host command")        # host: ConsoleHost, a remoting host, or a program with PowerShell in it


class StartLog(ScriptLog):
    """Event 400 of the classic log: every PowerShell engine that started, with the FULL command line of its program, without any policy.
    Level, user and activity are empty there; only the pid comes from Windows, the rest is text the program itself sent."""
    PATHS = _PATHS[:7]

    def __init__(self, channel="Windows PowerShell", after=None):
        self._user = _Context(0, None, 2)       # EvtRenderContextUser: classic events have Data without names
        super().__init__(channel, after)

    def close(self):
        super().close()
        if self._user:
            _Close(self._user)
            self._user = None

    def _block(self, v, h):
        if _num(v[1]) != 400:
            return None
        rid, at, pid = _num(v[0]), (_num(v[3]) - EPOCH) / 1e7, _num(v[4])
        v, n = self._values(self._user, h)              # the same buffer: v of before is gone
        d = _text(v[2]) if v and n > 2 else ""
        return Start(rid, at, pid, *_started(d))


def _started(d):
    """(host, command line) in the text of such an event. The command line can hold line breaks, and the name of the next field too: it goes on until the
    last place that has it, and to the end when the text was too long for the log and that place is missing."""
    host, m, end = re.search(r"(?m)^[ \t]*HostName=(.*?)\r?$", d), re.search(r"\n[ \t]*HostApplication=", d), None
    for end in re.finditer(r"\r?\n[ \t]*EngineVersion=", d[m.end():]) if m else ():
        pass
    return host[1] if host else "", (d[m.end():][:end.start()] if end else d[m.end():]) if m else ""


class Joiner:
    """Puts parts together. feed(block) -> list of finished (first block, whole text, complete). Bounded in memory. The numbers of
    the parts come from the program: whatever they say, no text is thrown away unread."""
    MAX_BLOCKS, MAX_CHARS, MAX_PARTS, WAIT = 256, 4_000_000, 10_000, 5.0

    def __init__(self):
        self.open, self.chars = {}, 0

    def feed(self, b, now=None):
        now = time.monotonic() if now is None else now
        if b.m <= 1 or not 1 <= b.n <= b.m <= self.MAX_PARTS:
            return [(b, b.text, b.m <= 1)]
        k = (b.pid, b.block)                            # with the pid: another process cannot spoil a block it does not own
        done, e = [], self.open.get(k)
        if e and (b.m != e[1].m or e[2].get(b.n, b.text) != b.text):    # one of the two is made up: rated apart from each other
            done.append(self._end(k))
        e = self.open.setdefault(k, [now, b, {}])
        if b.n not in e[2]:
            e[2][b.n] = b.text
            self.chars += len(b.text)
        e[0] = now
        if len(e[2]) == b.m:
            done.append(self._end(k))
        while len(self.open) > self.MAX_BLOCKS or self.chars > self.MAX_CHARS:
            done.append(self._end(next(iter(self.open))))       # oldest first; rated as it is, never thrown away unread
        return done

    def late(self, now=None):
        """Blocks whose missing parts did not come: rate what is there."""
        now = time.monotonic() if now is None else now
        return [self._end(k) for k in [k for k, e in self.open.items() if now - e[0] > self.WAIT]]

    def _end(self, k):
        _, first, parts = self.open.pop(k)
        self.chars -= sum(map(len, parts.values()))
        text, last = [], None
        for i in sorted(parts):         # parts that are missing become a line break, so that words on both sides do not grow together
            text += ["\n" if last not in (None, i - 1) else "", parts[i]]
            last = i
        return first, "".join(text), len(parts) == first.m


class Backlog:
    """Blocks that wait to be rated. In turns: the shortest of the process with the least waiting, so that one that writes
    thousands of them cannot hide another's, nor its own behind long ones; and the block that has waited longest, so that none
    waits for ever. When it is too much, the longest of the process with the most are cut to their first and last part (whoever
    pads code to get it past a limit has it at one of the ends), and only then are blocks dropped. Both are counted."""
    MAX_BLOCKS, MAX_CHARS, PART = 20_000, 8_000_000, 100_000

    def __init__(self):
        self.items = collections.OrderedDict()              # number -> (block, text, whole), the oldest first
        self.of, self.size, self.short = {}, {}, {}         # process number -> {number: letters}; its letters; heap of (letters, number)
        self.count, self.odd = itertools.count(), False
        self.dropped = collections.Counter()                # process number -> blocks that were not rated, or not all of them

    def __len__(self):
        return len(self.items)

    def add(self, b, text, whole):
        self._put(next(self.count), b, text, whole)
        while sum(self.size.values()) > self.MAX_CHARS:
            pid = max(self.size, key=self.size.get)
            n = max(self.of[pid], key=self.of[pid].get)
            b, text, whole = self._take(n)
            self.dropped[pid] += 1
            if len(text) > 2 * self.PART + 1:
                self._put(n, b, text[:self.PART] + "\n" + text[-self.PART:], False)
        while len(self) > self.MAX_BLOCKS:
            pid = max(self.of, key=lambda x: len(self.of[x]))
            self._take(next(iter(self.of[pid])))
            self.dropped[pid] += 1

    def next(self):
        self.odd = not self.odd
        if not self.odd:
            return self._take(next(iter(self.items)))
        pid = min(self.size, key=self.size.get)
        while self.short[pid][0][1] not in self.of[pid]:    # taken already, in the other turn
            heapq.heappop(self.short[pid])
        return self._take(self.short[pid][0][1])

    def _put(self, n, b, text, whole):
        self.items[n] = b, text, whole
        self.of.setdefault(b.pid, collections.OrderedDict())[n] = len(text)
        heapq.heappush(self.short.setdefault(b.pid, []), (len(text), n))
        self.size[b.pid] = self.size.get(b.pid, 0) + len(text)

    def _take(self, n):
        item = self.items.pop(n)
        pid = item[0].pid
        self.size[pid] -= self.of[pid].pop(n)
        if not self.of[pid]:
            del self.of[pid], self.size[pid], self.short[pid]
        return item


def policy():
    """Whether Windows records every block (True), none at all (False), or only the ones it finds suspicious (None)."""
    try:
        with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, r'SOFTWARE\Policies\Microsoft\Windows\PowerShell\ScriptBlockLogging') as k:
            return bool(winreg.QueryValueEx(k, 'EnableScriptBlockLogging')[0])
    except OSError:
        return None
