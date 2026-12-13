# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Riza Karlsen
"""The one permission entry Gatekeeper puts on a risky program file, and its removal: "Everyone: deny execute".

Kept apart from gatekeeper.py and free of every other Ellis module, because the uninstaller uses it too: files that
Gatekeeper stopped from running must be startable again once Ellis is gone.
"""
import os, ctypes
from ctypes import wintypes as W

FILE_EXECUTE = 0x20
EVERYONE = 'S-1-1-0'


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
    writing that back would change the file."""
    need = W.DWORD()
    adv.GetFileSecurityW(path, 4, None, 0, ctypes.byref(need))
    if not need.value:
        raise ctypes.WinError(ctypes.get_last_error())
    sd = ctypes.create_string_buffer(need.value)
    present, dacl, defaulted = W.BOOL(), ctypes.c_void_p(), W.BOOL()
    if not adv.GetFileSecurityW(path, 4, sd, need, ctypes.byref(need)) or not adv.GetSecurityDescriptorDacl(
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
