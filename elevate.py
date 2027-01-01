# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Riza Karlsen
"""Runs a PowerShell script as administrator without putting it in a file first.

A script saved under %LOCALAPPDATA% and then run as admin can be swapped by any program the user runs, between the
moment it is written and the moment the admin prompt is accepted. Here the script travels inside the command line of
the elevated PowerShell (compressed and Base64-encoded), which Ellis fixes before Windows shows the prompt, so there is
nothing on disk to swap. No path or user name is put into the command either, so a ' in a user name cannot break it.
"""
import io
import os
import re
import gzip
import zlib
import time
import base64
import ctypes
from ctypes import wintypes

ERROR_CANCELLED = 1223                      # the user said No at the admin prompt
SEE_MASK_NOCLOSEPROCESS, SEE_MASK_NOASYNC = 0x40, 0x100
MAX_PARAMS = 30000                          # the command line limit is 32767 characters


class _SEI(ctypes.Structure):
    _fields_ = [('cbSize', wintypes.DWORD), ('fMask', ctypes.c_ulong), ('hwnd', wintypes.HWND),
                ('lpVerb', wintypes.LPCWSTR), ('lpFile', wintypes.LPCWSTR), ('lpParameters', wintypes.LPCWSTR),
                ('lpDirectory', wintypes.LPCWSTR), ('nShow', ctypes.c_int), ('hInstApp', wintypes.HINSTANCE),
                ('lpIDList', ctypes.c_void_p), ('lpClass', wintypes.LPCWSTR), ('hkeyClass', wintypes.HKEY),
                ('dwHotKey', wintypes.DWORD), ('hIconOrMonitor', wintypes.HANDLE), ('hProcess', wintypes.HANDLE)]


if os.name == 'nt':
    _shell32 = ctypes.WinDLL('shell32', use_last_error=True)
    _shell32.ShellExecuteExW.argtypes = [ctypes.POINTER(_SEI)]
    _shell32.ShellExecuteExW.restype = wintypes.BOOL
    _k32 = ctypes.WinDLL('kernel32', use_last_error=True)
    _k32.WaitForSingleObject.argtypes = [wintypes.HANDLE, wintypes.DWORD]
    _k32.WaitForSingleObject.restype = wintypes.DWORD
    _k32.GetExitCodeProcess.argtypes = [wintypes.HANDLE, ctypes.POINTER(wintypes.DWORD)]
    _k32.OpenProcess.restype = wintypes.HANDLE
    _k32.CloseHandle.argtypes = [wintypes.HANDLE]
    _k32.GetSystemDirectoryW.argtypes = [wintypes.LPWSTR, wintypes.UINT]
    _k32.GetSystemWindowsDirectoryW.argtypes = [wintypes.LPWSTR, wintypes.UINT]
    _ole32, _ntdll = ctypes.WinDLL('ole32'), ctypes.WinDLL('ntdll')
else:                                       # ellis-scan on Linux and macOS: the file checks need none of this
    _shell32 = _k32 = _ole32 = _ntdll = None


class _UNICODE_STRING(ctypes.Structure):
    _fields_ = [('length', wintypes.USHORT), ('size', wintypes.USHORT), ('text', ctypes.c_void_p)]


class _OBJECT_ATTRIBUTES(ctypes.Structure):
    _fields_ = [('size', wintypes.ULONG), ('root', wintypes.HANDLE), ('name', ctypes.POINTER(_UNICODE_STRING)),
                ('attributes', wintypes.ULONG), ('security', ctypes.c_void_p), ('quality', ctypes.c_void_p)]


class _IO_STATUS(ctypes.Structure):
    _fields_ = [('status', ctypes.c_size_t), ('information', ctypes.c_size_t)]


def open_to_read(path, wait=1.0, share=7):
    """A Windows handle to read a file with (close it with CloseHandle, or hand it to msvcrt), or an OSError.

    It gets in nobody's way: others may read, write, rename, move and delete the file meanwhile. Python's open() does not
    allow the last three, so a browser finishing a download or Word saving a file could fail with "file in use".

    And nobody can hold Ellis up with it. A program can hold a file (an "oplock") in such a way that whoever opens it waits
    until that program answers, for as long as it likes, and CreateFile offers no way not to wait. So this asks Windows for an
    answer at once. A program with nothing to hide lets go immediately, so it is tried again for `wait` seconds.

    share: 5 is without "others may write", which fails (error 32) while a program has the file open to write in it."""
    if not hasattr(_ntdll, 'ready'):
        _ntdll.RtlDosPathNameToNtPathName_U.argtypes = [wintypes.LPCWSTR, ctypes.POINTER(_UNICODE_STRING), ctypes.c_void_p, ctypes.c_void_p]
        _ntdll.RtlDosPathNameToNtPathName_U.restype = ctypes.c_ubyte
        _ntdll.RtlFreeUnicodeString.argtypes = [ctypes.POINTER(_UNICODE_STRING)]
        _ntdll.RtlNtStatusToDosError.argtypes, _ntdll.RtlNtStatusToDosError.restype = [ctypes.c_ulong], ctypes.c_ulong
        _ntdll.NtCreateFile.argtypes = [ctypes.POINTER(wintypes.HANDLE), wintypes.DWORD, ctypes.POINTER(_OBJECT_ATTRIBUTES),
                                        ctypes.POINTER(_IO_STATUS), ctypes.c_void_p] + [wintypes.ULONG] * 4 + [ctypes.c_void_p, wintypes.ULONG]
        _ntdll.NtCreateFile.restype = ctypes.c_ulong
        _ntdll.ready = True
    name, path = _UNICODE_STRING(), os.fspath(path)
    if '\0' in path:
        raise ValueError('embedded null character')
    if not _ntdll.RtlDosPathNameToNtPathName_U(path, ctypes.byref(name), None, None):
        raise ctypes.WinError(3, f'no such path: {path}')
    try:
        about = _OBJECT_ATTRIBUTES(ctypes.sizeof(_OBJECT_ATTRIBUTES), None, ctypes.pointer(name), 0x40, None, None)     # any case
        end = time.monotonic() + wait
        while True:
            h, done = wintypes.HANDLE(), _IO_STATUS()
            # GENERIC_READ | SYNCHRONIZE | read attributes; share (7: read, write, delete); the file must exist, and be no folder;
            # FILE_SYNCHRONOUS_IO_NONALERT | FILE_NON_DIRECTORY_FILE | FILE_COMPLETE_IF_OPLOCKED
            status = _ntdll.NtCreateFile(ctypes.byref(h), 0x80100080, ctypes.byref(about), ctypes.byref(done), None, 0x80, share, 1,
                                         0x160, None, 0)
            if status >= 0x80000000:
                raise ctypes.WinError(_ntdll.RtlNtStatusToDosError(status))
            if status != 0x108:                         # STATUS_OPLOCK_BREAK_IN_PROGRESS: reading would wait for the holder
                return h.value
            _k32.CloseHandle(h)
            if time.monotonic() >= end:
                raise PermissionError(13, 'another program holds this file and does not let go', path)
            time.sleep(0.02)
    finally:
        _ntdll.RtlFreeUnicodeString(ctypes.byref(name))


def ps_quote(text):
    """A PowerShell single-quoted string literal. PowerShell also treats the curly quotes as quotes, so all of
    them are doubled."""
    out = str(text)
    for q in ("'", '\u2018', '\u2019', '\u201a', '\u201b'):
        out = out.replace(q, q + q)
    return "'" + out + "'"


def system_dir():
    buf = ctypes.create_unicode_buffer(300)
    n = _k32.GetSystemDirectoryW(buf, 300) if _k32 else 0
    return buf.value if 0 < n < 300 else os.path.join(os.environ.get('SystemRoot', r'C:\Windows'), 'System32')


def windows_dir():
    buf = ctypes.create_unicode_buffer(300)
    n = _k32.GetSystemWindowsDirectoryW(buf, 300) if _k32 else 0
    return buf.value if 0 < n < 300 else os.environ.get('SystemRoot', r'C:\Windows')


def sys_exe(name):
    """Full path of a Windows program (System32, or the Windows folder for explorer.exe). Starting one by bare name
    would also search the current folder, where a downloaded file of the same name could be waiting."""
    return os.path.join(windows_dir() if name.lower() == 'explorer.exe' else system_dir(), name)


def powershell_exe():
    return os.path.join(system_dir(), 'WindowsPowerShell', 'v1.0', 'powershell.exe')


# Scripts end early with Stop-G <code> rather than exit: exit would also close a window opened with -NoExit before its
# message could be read. The stub turns the code into the process exit code when the window is not kept open.
STOP_FN = "function Stop-G($n) { $global:EllisCode = $n; throw 'ellis-stop' };"


def _stub(packed, keep_open=False):
    # First statement, before any command runs: load modules only from PowerShell's own folder under System32, which
    # needs administrator rights to change. The default search path starts in the user's Documents folder, where any
    # program could leave a module that replaces a command these scripts call, and it would then run with the
    # script's rights. $PSHOME is worked out by PowerShell from where it is installed; no environment variable is
    # used here, because a program can set one for the user (HKCU\Environment) and an elevated process may inherit it.
    return ("$env:PSModulePath=\"$PSHOME\\Modules\";"
            "$global:EllisCode=0;$ProgressPreference='SilentlyContinue';" + STOP_FN +
            # Otherwise its answer comes in the code page of the console: an accented name arrives broken, and in Japanese or
            # Chinese the second half of some letters is a backslash, which makes the whole answer unreadable.
            ("" if keep_open else "try{[Console]::OutputEncoding=New-Object Text.UTF8Encoding $false}catch{};") +
            "$z=New-Object IO.Compression.GZipStream((New-Object IO.MemoryStream(,[Convert]::FromBase64String('"
            + packed + "'))),([IO.Compression.CompressionMode]::Decompress));"
            "$t=(New-Object IO.StreamReader($z,[Text.Encoding]::UTF8)).ReadToEnd();"
            "$a=@();if($env:ELLIS_ARGS){$a=@($env:ELLIS_ARGS|ConvertFrom-Json|ForEach-Object{$_})};"
            "try{& ([scriptblock]::Create($t)) @a}catch{if(\"$_\" -ne 'ellis-stop'){Write-Host \"Error: $_\";"
            "if(-not $global:EllisCode){$global:EllisCode=1}}}"
            + ("" if keep_open else ";exit $global:EllisCode"))


def unpacked(text, limit=1 << 16):
    """The script in a text that is exactly the wrapper of encoded_command, or '' for any other text. Of a script longer than
    limit bytes (none of Ellis's is) only the start, and then, as for a damaged letter, the sign for an unreadable one."""
    m = re.search(r"FromBase64String\('([A-Za-z0-9+/=]+)'\)", text or '')
    if not m or text not in (_stub(m.group(1)), _stub(m.group(1), True)):
        return ''
    try:
        with gzip.GzipFile(fileobj=io.BytesIO(base64.b64decode(m.group(1), validate=True))) as f:
            raw = f.read(limit + 1)
        return raw[:limit].decode('utf-8', 'replace') + ('\ufffd' if len(raw) > limit else '')
    except (ValueError, OSError, EOFError, zlib.error):
        return ''


def encoded_command(script, keep_open=False):
    """-EncodedCommand text that unpacks the script in memory and runs it. Arguments, if any, come in as JSON in the
    ELLIS_ARGS environment variable (they are data, never code)."""
    stub = _stub(base64.b64encode(gzip.compress(script.encode('utf-8'), 9)).decode('ascii'), keep_open)
    return base64.b64encode(stub.encode('utf-16-le')).decode('ascii')


def parameters(script, keep_open=False):
    p = ('-NoProfile -ExecutionPolicy Bypass ' + ('-NoExit ' if keep_open else '-NonInteractive ')
         + '-EncodedCommand ' + encoded_command(script, keep_open))
    if len(p) > MAX_PARAMS:
        raise ValueError(f'script too long to pass on the command line ({len(p)} characters)')
    return p


def run_as_admin(script, visible=False, keep_open=False, wait=None, verb='runas'):
    """Starts PowerShell as administrator (Windows shows its own prompt) running `script` from memory.

    Returns (state, value): ('cancelled', None) when the prompt was declined, ('started', None) when not waiting,
    ('done', exit code), ('timeout', None), or ('error', message). Blocks until the prompt is answered.
    verb='open' runs it without elevation (for tests)."""
    params = parameters(script, keep_open)
    hr = _ole32.CoInitializeEx(None, 0x2 | 0x4)     # apartment threaded, no OLE1 DDE, as ShellExecuteEx expects
    try:
        sei = _SEI()
        sei.cbSize = ctypes.sizeof(_SEI)
        sei.fMask = SEE_MASK_NOCLOSEPROCESS | SEE_MASK_NOASYNC
        sei.lpVerb, sei.lpFile, sei.lpParameters = verb, powershell_exe(), params
        sei.nShow = 1 if visible else 0
        if not _shell32.ShellExecuteExW(ctypes.byref(sei)):
            err = ctypes.get_last_error()
            if err == ERROR_CANCELLED:
                return 'cancelled', None
            return 'error', ctypes.FormatError(err).strip() or f'error {err}'
        if not sei.hProcess:
            return 'started', None
        try:
            _own_admin[_k32.GetProcessId(wintypes.HANDLE(sei.hProcess))] = _handle_born(sei.hProcess)
            while len(_own_admin) > 100:
                _own_admin.pop(next(iter(_own_admin)))
            if wait is None:
                return 'started', None
            if _k32.WaitForSingleObject(sei.hProcess, int(wait * 1000)) != 0:
                return 'timeout', None
            code = wintypes.DWORD()
            _k32.GetExitCodeProcess(sei.hProcess, ctypes.byref(code))
            return 'done', code.value
        finally:
            _k32.CloseHandle(sei.hProcess)
    finally:
        if hr in (0, 1):
            _ole32.CoUninitialize()


OWN_CHILDREN = set()        # helper processes Ellis itself started (Popen objects): running, or ended a moment ago
OWN_KEEP = 30.0             # seconds an ended helper is remembered: its command may be judged just after it ended
_own_ended = {}             # Popen object -> when it was first seen to have ended
_own_admin = {}             # process number -> creation time, for the PowerShell windows run_as_admin started


def _handle_born(h):
    """Creation time (100 ns units) of the process behind a handle, also after it ended, or None."""
    t = [wintypes.FILETIME() for _ in range(4)]
    try:
        if not _k32.GetProcessTimes(wintypes.HANDLE(int(h)), *(ctypes.byref(x) for x in t)):
            return None
    except (AttributeError, TypeError, ValueError):
        return None
    return (t[0].dwHighDateTime << 32) | t[0].dwLowDateTime


def _pid_born(pid):
    h = _k32.OpenProcess(0x1000, False, pid)            # PROCESS_QUERY_LIMITED_INFORMATION
    if not h:
        return None
    try:
        return _handle_born(h)
    finally:
        _k32.CloseHandle(wintypes.HANDLE(h))


def running_since(pid):
    """Creation time of the process with this number, or None if there is none or it has ended. (Windows still knows an ended
    process while any program has a handle to it.)"""
    h = _k32.OpenProcess(0x101000, False, pid)          # ... and SYNCHRONIZE
    if not h:
        return None
    try:
        return _handle_born(h) if _k32.WaitForSingleObject(wintypes.HANDLE(h), 0) == 0x102 else None      # WAIT_TIMEOUT: runs
    finally:
        _k32.CloseHandle(wintypes.HANDLE(h))


def own_child(pid, born=None):
    """True if `pid` is a helper Ellis started itself. The system check uses this rather than "its parent is Ellis",
    because a program can start a process with any parent it likes. A helper that has ended counts only when `born`,
    the creation time of the process asked about, is its own: Windows gives its number to another program later."""
    now = time.monotonic()
    for p in list(OWN_CHILDREN):
        if p.poll() is None:
            if p.pid == pid:
                return True
        elif now - _own_ended.setdefault(p, now) > OWN_KEEP:
            OWN_CHILDREN.discard(p)
            _own_ended.pop(p, None)
        elif born is not None and p.pid == pid and _handle_born(getattr(p, '_handle', None)) == born:
            return True
    was = _own_admin.get(pid)
    return was is not None and was == (born or _pid_born(pid))


def run_ps_hidden(script, args=(), timeout=600, env=None, flags=0x08000000):
    """Runs a PowerShell script hidden, as the current user, from memory (no .ps1 file in %TEMP% that another program
    could swap while Ellis runs it, which matters most when Ellis itself runs as administrator).
    Returns (exit code or None on timeout, stdout bytes, stderr bytes)."""
    import json
    import subprocess
    e = dict(os.environ if env is None else env)
    if args:
        e['ELLIS_ARGS'] = json.dumps([str(x) for x in args])
    cmd = [powershell_exe(), '-NoProfile', '-NonInteractive', '-ExecutionPolicy', 'Bypass',
           '-EncodedCommand', encoded_command(script)]
    p = subprocess.Popen(cmd, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                         creationflags=flags, env=e, cwd=system_dir())
    OWN_CHILDREN.add(p)
    try:
        out, err = p.communicate(timeout=timeout)
        return p.returncode, out or b'', err or b''
    except subprocess.TimeoutExpired:
        p.kill()
        try:
            out, err = p.communicate(timeout=10)
        except Exception:
            out, err = b'', b''
        return None, out or b'', err or b''
