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
    """(dacl pointer or None, security descriptor to LocalFree)."""
    dacl, sd = ctypes.c_void_p(), ctypes.c_void_p()
    err = adv.GetNamedSecurityInfoW(path, 1, 4, None, None, ctypes.byref(dacl), None, ctypes.byref(sd))   # file, DACL
    if err:
        raise OSError(err, ctypes.FormatError(err).strip())
    return dacl, sd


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
        for p in (sid, sd):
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
            err = adv.SetNamedSecurityInfoW(path, 1, 4, None, None, new, None)
            if err:
                return False, ctypes.FormatError(err).strip()
    except OSError as e:
        return False, e.strerror or str(e)
    finally:
        for p in (sid, sd):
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
                err = adv.SetNamedSecurityInfoW(path, 1, 4, None, None, dacl, None)
                if err:
                    return False, ctypes.FormatError(err).strip()
    except OSError as e:
        return False, e.strerror or str(e)
    finally:
        for p in (sid, sd):
            if p.value:
                k32.LocalFree(p)
    return True, ''
