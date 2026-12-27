# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Riza Karlsen
"""The one permission entry Gatekeeper puts on a risky program file, and its removal: "Everyone: deny execute".

Kept apart from gatekeeper.py and free of every other Ellis module, because the uninstaller uses it too: files that
Gatekeeper stopped from running must be startable again once Ellis is gone.
"""
import os, ctypes, threading
from ctypes import wintypes as W

FILE_EXECUTE = 0x20
EVERYONE = 'S-1-1-0'
_changing = threading.Lock()              # one change at a time: each reads the list and writes a new one


def _api():
    adv = ctypes.WinDLL('advapi32', use_last_error=True)
    k32 = ctypes.WinDLL('kernel32', use_last_error=True)
    P = ctypes.POINTER
    adv.GetNamedSecurityInfoW.argtypes = [W.LPCWSTR, ctypes.c_int, W.DWORD, P(ctypes.c_void_p), P(ctypes.c_void_p),
                                          P(ctypes.c_void_p), P(ctypes.c_void_p), P(ctypes.c_void_p)]
    adv.GetNamedSecurityInfoW.restype = W.DWORD
    adv.SetNamedSecurityInfoW.argtypes = [W.LPWSTR, ctypes.c_int, W.DWORD, ctypes.c_void_p, ctypes.c_void_p,
                                          ctypes.c_void_p, ctypes.c_void_p]
    adv.SetNamedSecurityInfoW.restype = W.DWORD
    adv.InitializeAcl.argtypes = [ctypes.c_void_p, W.DWORD, W.DWORD]
    adv.InitializeAcl.restype = W.BOOL
    adv.AddAccessDeniedAce.argtypes = [ctypes.c_void_p, W.DWORD, W.DWORD, ctypes.c_void_p]
    adv.AddAccessDeniedAce.restype = W.BOOL
    adv.AddAce.argtypes = [ctypes.c_void_p, W.DWORD, W.DWORD, ctypes.c_void_p, W.DWORD]
    adv.AddAce.restype = W.BOOL
    adv.GetLengthSid.argtypes = [ctypes.c_void_p]
    adv.GetLengthSid.restype = W.DWORD
    adv.GetSecurityDescriptorControl.argtypes = [ctypes.c_void_p, P(W.WORD), P(W.DWORD)]
    adv.GetSecurityDescriptorControl.restype = W.BOOL
    adv.InitializeSecurityDescriptor.argtypes = [ctypes.c_void_p, W.DWORD]
    adv.InitializeSecurityDescriptor.restype = W.BOOL
    adv.SetSecurityDescriptorDacl.argtypes = [ctypes.c_void_p, W.BOOL, ctypes.c_void_p, W.BOOL]
    adv.SetSecurityDescriptorDacl.restype = W.BOOL
    adv.SetSecurityDescriptorControl.argtypes = [ctypes.c_void_p, W.WORD, W.WORD]
    adv.SetSecurityDescriptorControl.restype = W.BOOL
    adv.GetFileSecurityW.argtypes = [W.LPCWSTR, W.DWORD, ctypes.c_void_p, W.DWORD, P(W.DWORD)]
    adv.GetFileSecurityW.restype = W.BOOL
    adv.GetSecurityDescriptorDacl.argtypes = [ctypes.c_void_p, P(W.BOOL), P(ctypes.c_void_p), P(W.BOOL)]
    adv.GetSecurityDescriptorDacl.restype = W.BOOL
    adv.SetFileSecurityW.argtypes = [W.LPCWSTR, W.DWORD, ctypes.c_void_p]
    adv.SetFileSecurityW.restype = W.BOOL
    adv.ConvertStringSidToSidW.argtypes = [W.LPCWSTR, P(ctypes.c_void_p)]
    adv.ConvertStringSidToSidW.restype = W.BOOL
    adv.GetAce.argtypes = [ctypes.c_void_p, W.DWORD, P(ctypes.c_void_p)]
    adv.GetAce.restype = W.BOOL
    adv.DeleteAce.argtypes = [ctypes.c_void_p, W.DWORD]
    adv.DeleteAce.restype = W.BOOL
    adv.EqualSid.argtypes = [ctypes.c_void_p, ctypes.c_void_p]
    adv.EqualSid.restype = W.BOOL
    k32.LocalFree.argtypes = [ctypes.c_void_p]
    k32.LocalFree.restype = ctypes.c_void_p
    return adv, k32


def _dacl(adv, path):
    """(pointer to the file's permission list or a null pointer, the buffer that holds it). Read with the low call
    (GetFileSecurity): the usual one marks entries as inherited when they merely look like the folder's, and
    writing that back would change the file. The list can grow between the question for its size and the reading (somebody
    else changes it at that moment): then it is read again."""
    need, sd = W.DWORD(), None
    for _ in range(20):
        if adv.GetFileSecurityW(path, 4, sd, len(sd) if sd else 0, ctypes.byref(need)):
            break
        if ctypes.get_last_error() != 122 or not need.value:              # 122: the buffer is too small
            raise ctypes.WinError(ctypes.get_last_error())
        sd = ctypes.create_string_buffer(need.value)
    else:
        raise ctypes.WinError(122)
    present, dacl, defaulted = W.BOOL(), ctypes.c_void_p(), W.BOOL()
    if not adv.GetSecurityDescriptorDacl(
            sd, ctypes.byref(present), ctypes.byref(dacl), ctypes.byref(defaulted)):
        raise ctypes.WinError(ctypes.get_last_error())
    return (dacl if present.value else ctypes.c_void_p()), sd


def _write(adv, path, acl, old_sd):
    """Stores the permission list exactly as given. Windows' usual call (SetNamedSecurityInfo) works inheritance out
    again while it stores, which can turn a file's own entries into inherited ones: the access is the same, but the
    file is then not as it was. This lower call stores what it is handed, and the two marks of the old list
    ("inherits from its folder", "inheritance switched off") are carried over. Returns 0 or a Windows error code."""
    control, rev = W.WORD(), W.DWORD()
    if not adv.GetSecurityDescriptorControl(old_sd, ctypes.byref(control), ctypes.byref(rev)):
        return ctypes.get_last_error() or 1
    sd = ctypes.create_string_buffer(64)
    bits = (0x0500 if control.value & 0x0400 else 0) | (control.value & 0x1000)    # auto-inherited (+ request), protected
    if not (adv.InitializeSecurityDescriptor(sd, 1) and adv.SetSecurityDescriptorDacl(sd, True, acl, False)
            and adv.SetSecurityDescriptorControl(sd, 0x1500, bits) and adv.SetFileSecurityW(path, 4, sd)):
        return ctypes.get_last_error() or 1
    return 0


def _our_aces(adv, dacl, sid):
    """Indexes of the entries Gatekeeper adds: not inherited, deny, exactly 'execute', for Everyone."""
    if not dacl.value:
        return []
    count = ctypes.cast(dacl.value + 4, ctypes.POINTER(ctypes.c_ushort))[0]
    out = []
    for i in range(count):
        ace = ctypes.c_void_p()
        if not adv.GetAce(dacl, i, ctypes.byref(ace)):
            continue
        kind, flags = ctypes.cast(ace.value, ctypes.POINTER(ctypes.c_ubyte))[0:2]
        mask = ctypes.cast(ace.value + 4, ctypes.POINTER(W.DWORD))[0]
        if kind == 1 and not flags & 0x10 and mask == FILE_EXECUTE and adv.EqualSid(ace.value + 8, sid):
            out.append(i)
    return out


def _with_our_ace(adv, dacl, sid):
    """A new permission list: Gatekeeper's own entry first, then every existing entry copied as it is. The entry is
    kept separate (not merged into another "deny" for Everyone), so that taking it off later restores the list
    exactly. Returns a ctypes buffer, or None if Windows refuses."""
    rev = ctypes.cast(dacl.value, ctypes.POINTER(ctypes.c_ubyte))[0]
    old_size, count = ctypes.cast(dacl.value + 2, ctypes.POINTER(ctypes.c_ushort))[0:2]
    size = (old_size + 8 + adv.GetLengthSid(sid) + 3) & ~3
    if size > 0xFFFF:
        return None
    buf = ctypes.create_string_buffer(size)
    if not adv.InitializeAcl(buf, size, rev) or not adv.AddAccessDeniedAce(buf, rev, FILE_EXECUTE, sid):
        return None
    for i in range(count):
        ace = ctypes.c_void_p()
        if not adv.GetAce(dacl, i, ctypes.byref(ace)):
            return None
        n = ctypes.cast(ace.value + 2, ctypes.POINTER(ctypes.c_ushort))[0]
        if not adv.AddAce(buf, rev, 0xFFFFFFFF, ace, n):
            return None
    return buf


def file_id(path):
    """[volume number, file number]: which file this is, whatever it is called. None if Windows will not say."""
    try:
        st = os.stat(path)
        return [st.st_dev, st.st_ino] if st.st_ino else None
    except (OSError, ValueError):
        return None


def drive_of(vol, first):
    """The root of the drive with this volume number: the one it had, or the letter it was given since (a USB drive gets
    another one easily). None if it is not plugged in. Network drives are not looked at: they can take long to answer."""
    k32 = ctypes.WinDLL('kernel32', use_last_error=True)
    k32.GetDriveTypeW.argtypes = [W.LPCWSTR]
    here = k32.GetLogicalDrives()
    others = [f'{chr(65 + i)}:\\' for i in range(2, 26) if here >> i & 1]
    for root in [first] + [r for r in others if r != first.upper() and k32.GetDriveTypeW(r) in (2, 3)]:
        try:
            if os.stat(root).st_dev == vol:
                return root
        except OSError:
            pass
    return None


def path_of_id(fid, near):
    """Where the file with this number is now. near: any path on the drive it was on. '' if the drive is there and the
    file is not (deleted); None if it cannot be told (the drive is not plugged in, or has no file numbers)."""
    try:
        vol, num = int(fid[0]), int(fid[1])
        root = drive_of(vol, os.path.splitdrive(os.path.abspath(near))[0] + '\\')
    except (OSError, ValueError, TypeError, IndexError):
        return None
    if not root:
        return None

    class Descriptor(ctypes.Structure):
        _fields_ = [('size', W.DWORD), ('kind', ctypes.c_int), ('id', ctypes.c_ubyte * 16)]

    k32 = ctypes.WinDLL('kernel32', use_last_error=True)
    k32.CreateFileW.argtypes = [W.LPCWSTR, W.DWORD, W.DWORD, ctypes.c_void_p, W.DWORD, W.DWORD, W.HANDLE]
    k32.CreateFileW.restype = W.HANDLE
    k32.OpenFileById.argtypes = [W.HANDLE, ctypes.c_void_p, W.DWORD, W.DWORD, ctypes.c_void_p, W.DWORD]
    k32.OpenFileById.restype = W.HANDLE
    k32.GetFinalPathNameByHandleW.argtypes = [W.HANDLE, W.LPWSTR, W.DWORD, W.DWORD]
    k32.GetFinalPathNameByHandleW.restype = W.DWORD
    k32.CloseHandle.argtypes = [W.HANDLE]
    bad = W.HANDLE(-1).value
    hint = k32.CreateFileW(root, 0x80, 0x7, None, 3, 0x02000000, None)
    if not hint or hint == bad:
        return None
    try:
        d = Descriptor(ctypes.sizeof(Descriptor), 0 if num < 1 << 64 else 2)      # NTFS file number, or ReFS's long one
        d.id[:] = num.to_bytes(16, 'little')
        h = k32.OpenFileById(hint, ctypes.byref(d), 0x80, 0x7, None, 0x02000000)
        if not h or h == bad:
            return '' if ctypes.get_last_error() in (2, 3, 87) else None          # no such file number
        try:
            buf = ctypes.create_unicode_buffer(32768)
            n = k32.GetFinalPathNameByHandleW(h, buf, 32768, 0)
            p = buf.value if 0 < n < 32768 else ''
            return (p[4:] if p.startswith('\\\\?\\') and p[5:6] == ':' else p) or None
        finally:
            k32.CloseHandle(h)
    finally:
        k32.CloseHandle(hint)


def locate(entry):
    """Where the file of one blocked-list entry is now: its path, '' if it is gone, None if that cannot be told (its
    drive is not plugged in). The "deny execute" entry travels with a file that is moved or renamed on its drive, so
    the list has to follow it, or nothing could take the entry off again."""
    path = entry.get('path')
    if not isinstance(path, str) or not path:
        return ''
    if os.path.isfile(path) and has(path):
        return path
    fid = entry.get('file_id')
    if fid:
        now = path_of_id(fid, path)
        if now is None or (now and has(now)):
            return now
        return ''
    if os.path.isfile(path):
        return ''                                   # replaced, or unlocked by hand
    return None                                     # an entry from before file numbers were kept


def let_go(held):
    """Resumes programs that Gatekeeper left paused. held: [{'pid', 'path'}]. Only a process that still runs that very
    program is touched. Returns how many were resumed."""
    k32 = ctypes.WinDLL('kernel32', use_last_error=True)
    nt = ctypes.WinDLL('ntdll')
    k32.OpenProcess.restype = W.HANDLE
    k32.OpenProcess.argtypes = [W.DWORD, W.BOOL, W.DWORD]
    k32.QueryFullProcessImageNameW.argtypes = [W.HANDLE, W.DWORD, W.LPWSTR, ctypes.POINTER(W.DWORD)]
    k32.CloseHandle.argtypes = [W.HANDLE]
    nt.NtResumeProcess.argtypes = [W.HANDLE]
    n = 0
    for it in held if isinstance(held, list) else []:
        try:
            pid, path = int(it['pid']), it['path']
            h = k32.OpenProcess(0x0800 | 0x1000, False, pid)
        except (TypeError, ValueError, KeyError, ctypes.ArgumentError):
            continue
        if not h:
            continue
        try:
            buf, size = ctypes.create_unicode_buffer(32768), W.DWORD(32768)
            if isinstance(path, str) and k32.QueryFullProcessImageNameW(h, 0, buf, ctypes.byref(size)) \
                    and os.path.normcase(buf.value) == os.path.normcase(path):
                n += nt.NtResumeProcess(h) == 0
        finally:
            k32.CloseHandle(h)
    return n


def release(state):
    """For the uninstallers: undoes everything the saved Gatekeeper state (gatekeeper.json) says is still in force.
    Returns (files freed, [paths that could not be], programs resumed)."""
    locks = state.get('locks') if isinstance(state, dict) else None
    done, left = 0, []
    for v in (locks if isinstance(locks, dict) else {}).values():
        if not isinstance(v, dict) or not isinstance(v.get('path'), str):
            continue
        p = locate(v)
        if p is None and v.get('file_id'):
            left.append(v['path'])                  # on a drive that is not plugged in
        if not p:
            continue
        if remove(p)[0]:
            done += 1
        else:
            left.append(p)
    return done, left, let_go((state if isinstance(state, dict) else {}).get('held'))


def has(path):
    adv, k32 = _api()
    sid, sd = ctypes.c_void_p(), ctypes.c_void_p()
    try:
        if not adv.ConvertStringSidToSidW(EVERYONE, ctypes.byref(sid)):
            return False
        dacl, sd = _dacl(adv, path)
        return bool(_our_aces(adv, dacl, sid))
    except OSError:
        return False
    finally:
        for p in (sid,):
            if p.value:
                k32.LocalFree(p)


def add(path):
    """Adds "Everyone: deny execute" to the file, as an entry of its own. (True, '') or (False, why)."""
    with _changing:
        return _add(path)


def _add(path):
    adv, k32 = _api()
    sid, sd = ctypes.c_void_p(), ctypes.c_void_p()
    try:
        if not adv.ConvertStringSidToSidW(EVERYONE, ctypes.byref(sid)):
            return False, 'Windows would not name the "Everyone" group'
        dacl, sd = _dacl(adv, path)
        if not dacl.value:
            return False, 'the file has no permission list to add to'
        if not _our_aces(adv, dacl, sid):
            new = _with_our_ace(adv, dacl, sid)
            if new is None:
                return False, 'Windows would not build the new permission list'
            err = _write(adv, path, new, sd)
            if err:
                return False, ctypes.FormatError(err).strip()
    except OSError as e:
        return False, e.strerror or str(e)
    finally:
        for p in (sid,):
            if p.value:
                k32.LocalFree(p)
    return True, ''


def remove(path):
    """Takes Gatekeeper's entry off the file again, and only that entry. (True, '') or (False, why)."""
    with _changing:
        return _remove(path)


def _remove(path):
    adv, k32 = _api()
    sid, sd = ctypes.c_void_p(), ctypes.c_void_p()
    try:
        if os.path.exists(path):
            if not adv.ConvertStringSidToSidW(EVERYONE, ctypes.byref(sid)):
                return False, 'Windows would not name the "Everyone" group'
            dacl, sd = _dacl(adv, path)
            mine = _our_aces(adv, dacl, sid)
            for i in reversed(mine):
                adv.DeleteAce(dacl, i)
            if mine:
                err = _write(adv, path, dacl, sd)
                if err:
                    return False, ctypes.FormatError(err).strip()
    except OSError as e:
        return False, e.strerror or str(e)
    finally:
        for p in (sid,):
            if p.value:
                k32.LocalFree(p)
    return True, ''
