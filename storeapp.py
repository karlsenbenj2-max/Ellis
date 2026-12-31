# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Riza Karlsen
"""Is this running program a game or app from the Microsoft Store whose file nobody may read?

Windows keeps the main program of some Store games closed to everybody, Ellis included. Gatekeeper asks about programs it cannot read,
so it would ask about such a game at every start. It lets one go only when all of this is so (looked at with the program paused):

1. Windows says that the process belongs to a package, and that the package came from the Microsoft Store. (Not one that was signed by
   somebody and installed from a file, or by a developer.)
2. The program lies in the folder of that package. A program can be started "inside" a package from elsewhere, that does not count.
3. Reading it is denied. A file that is only in use at the moment is scanned a little later, like any other.
4. The file belongs to Windows (SYSTEM, TrustedInstaller) or to the administrators. A file that a program without administrator rights put
   there belongs to the user, and nobody can give a file away to Windows.
5. Writing to it is denied too. Some files of Store games may be written to by any program, so their contents prove nothing.

Nothing is changed: files are only opened and closed again. On any doubt or error the answer is no (tests/test_store_games.py)."""
import ctypes
import os
from ctypes import wintypes as W

STORE = 3                                       # PackageOrigin_Store
WINDOWS_OWNERS = ('S-1-5-18', 'S-1-5-32-544', 'S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464')
_DENIED, _MORE = 5, 122


def _dll(name):
    return ctypes.WinDLL(name, use_last_error=True)


def _text(fn, *args):
    """What a Windows function of the kind (..., length, buffer) says, or ''."""
    n = W.UINT(0)
    if fn(*args, ctypes.byref(n), None) != _MORE or not 0 < n.value < 40_000:
        return ''
    b = ctypes.create_unicode_buffer(n.value)
    return b.value if fn(*args, ctypes.byref(n), b) == 0 else ''


def package_of(pid):
    """(full name of the package this process belongs to, its program file), or ('', '')."""
    k = _dll('kernel32')
    k.OpenProcess.restype, k.OpenProcess.argtypes = W.HANDLE, [W.DWORD, W.BOOL, W.DWORD]
    k.CloseHandle.argtypes = [W.HANDLE]
    k.GetPackageFullName.argtypes = [W.HANDLE, ctypes.POINTER(W.UINT), W.LPWSTR]
    k.QueryFullProcessImageNameW.argtypes = [W.HANDLE, W.DWORD, W.LPWSTR, ctypes.POINTER(W.DWORD)]
    h = k.OpenProcess(0x1000, False, pid)       # PROCESS_QUERY_LIMITED_INFORMATION
    if not h:
        return '', ''
    try:
        b, n = ctypes.create_unicode_buffer(32768), W.DWORD(32768)
        path = b.value if k.QueryFullProcessImageNameW(h, 0, b, ctypes.byref(n)) else ''
        return _text(k.GetPackageFullName, h), path
    finally:
        k.CloseHandle(h)


def origin_of(package):
    """Where Windows says that a package came from (STORE and others), or -1."""
    f, o = _dll('kernelbase').GetStagedPackageOrigin, ctypes.c_int(-1)
    f.argtypes = [W.LPCWSTR, ctypes.POINTER(ctypes.c_int)]
    return o.value if f(package, ctypes.byref(o)) == 0 else -1


def folder_of(package):
    """The folder a package was installed to (under Program Files\\WindowsApps, where only Windows writes), or ''."""
    f = _dll('kernel32').GetPackagePathByFullName
    f.argtypes = [W.LPCWSTR, ctypes.POINTER(W.UINT), W.LPWSTR]
    return _text(f, package)


def denied(path, access=0x80000000):
    """Is reading this file (or `access`) denied? Not when it is only in use, or gone."""
    k = _dll('kernel32')
    k.CreateFileW.restype = W.HANDLE
    k.CreateFileW.argtypes = [W.LPCWSTR, W.DWORD, W.DWORD, W.LPVOID, W.DWORD, W.DWORD, W.HANDLE]
    k.CloseHandle.argtypes = [W.HANDLE]
    h = k.CreateFileW(path, access, 7, None, 3, 0, None)
    if h not in (None, W.HANDLE(-1).value):
        k.CloseHandle(h)
        return False
    return ctypes.get_last_error() == _DENIED


def owner_of(path):
    """The SID of the owner of a file, or ''."""
    a, k = _dll('advapi32'), _dll('kernel32')
    a.GetNamedSecurityInfoW.argtypes = [W.LPCWSTR, ctypes.c_int, W.DWORD, ctypes.POINTER(W.LPVOID), W.LPVOID, W.LPVOID, W.LPVOID, ctypes.POINTER(W.LPVOID)]
    a.ConvertSidToStringSidW.argtypes = [W.LPVOID, ctypes.POINTER(W.LPVOID)]
    k.LocalFree.argtypes = [W.LPVOID]
    sid, sd, s = W.LPVOID(), W.LPVOID(), W.LPVOID()
    if a.GetNamedSecurityInfoW(path, 1, 1, ctypes.byref(sid), None, None, None, ctypes.byref(sd)):
        return ''
    try:
        if not a.ConvertSidToStringSidW(sid, ctypes.byref(s)):
            return ''
        try:
            return ctypes.wstring_at(s.value)
        finally:
            k.LocalFree(s)
    finally:
        k.LocalFree(sd)


def _real(path):
    return os.path.normcase(os.path.realpath(path)).rstrip('\\') if path else ''


def closed_store_program(pid, path):
    """True only if all five conditions are met (see above)."""
    try:
        package, runs = package_of(pid)
        if not package or _real(runs) != _real(path) or origin_of(package) != STORE:
            return False
        folder = _real(folder_of(package))
        return (bool(folder) and _real(path).startswith(folder + '\\') and owner_of(path) in WINDOWS_OWNERS
                and all(denied(path, a) for a in (0x80000000, 2, 4)))        # read, write, append
    except (OSError, AttributeError, ValueError):
        return False
