# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 The Ellis authors
"""Authenticode checks in-process with WinVerifyTrust: embedded signatures first, then Windows catalog signatures.

Replaces one PowerShell Get-AuthenticodeSignature call per batch, which cost about 2-3 s per file mostly because it
fetched revocation lists online. Here every URL retrieval is cache-only, so nothing leaves the PC: revocation is
checked against what Windows already has cached, and a file whose revocation status is simply not cached counts as
validly signed (the same answer Windows gives offline).

verify(path) -> (status, signer, type) with the statuses Get-AuthenticodeSignature uses:
    'Valid', 'NotSigned', 'HashMismatch', 'NotTrusted', 'UnknownError'; type is 'Authenticode', 'Catalog' or ''.
"""
import ctypes
from ctypes import wintypes

WTD_UI_NONE, WTD_REVOKE_NONE, WTD_REVOKE_WHOLECHAIN = 2, 0, 1
WTD_CHOICE_FILE, WTD_CHOICE_CATALOG = 1, 2
WTD_STATEACTION_VERIFY, WTD_STATEACTION_CLOSE = 1, 2
WTD_CACHE_ONLY_URL_RETRIEVAL = 0x1000
WTD_REVOCATION_CHECK_CHAIN_EXCLUDE_ROOT = 0x80
WTD_REVOCATION_CHECK_NONE = 0x10

NOT_SIGNED = {0x800B0100, 0x800B0003, 0x800B0001}                       # no signature / unknown subject form / no SIP
HASH_BAD = {0x80096010}                                                   # TRUST_E_BAD_DIGEST: changed after signing
UNTRUSTED = {0x800B0109, 0x800B010A, 0x800B0101, 0x800B0111, 0x800B010C, 0x800B0110, 0x80096019, 0x800B010F,
             0x80096004, 0x800B0113, 0x800B0004}                       # untrusted root, chain, expired, distrusted, revoked...
REVOCATION_UNKNOWN = {0x800B010E, 0x80092013}                                      # status not in cache: offline


class _GUID(ctypes.Structure):
    _fields_ = [('a', wintypes.DWORD), ('b', wintypes.WORD), ('c', wintypes.WORD), ('d', ctypes.c_ubyte * 8)]


class _WTFILE(ctypes.Structure):
    _fields_ = [('cbStruct', wintypes.DWORD), ('pcwszFilePath', wintypes.LPCWSTR), ('hFile', wintypes.HANDLE),
                ('pgKnownSubject', ctypes.c_void_p)]


class _WTCATALOG(ctypes.Structure):
    _fields_ = [('cbStruct', wintypes.DWORD), ('dwCatalogVersion', wintypes.DWORD),
                ('pcwszCatalogFilePath', wintypes.LPCWSTR), ('pcwszMemberTag', wintypes.LPCWSTR),
                ('pcwszMemberFilePath', wintypes.LPCWSTR), ('hMemberFile', wintypes.HANDLE),
                ('pbCalculatedFileHash', ctypes.c_void_p), ('cbCalculatedFileHash', wintypes.DWORD),
                ('pcCatalogContext', ctypes.c_void_p), ('hCatAdmin', wintypes.HANDLE)]


class _WTDATA(ctypes.Structure):
    _fields_ = [('cbStruct', wintypes.DWORD), ('pPolicyCallbackData', ctypes.c_void_p), ('pSIPClientData', ctypes.c_void_p),
                ('dwUIChoice', wintypes.DWORD), ('fdwRevocationChecks', wintypes.DWORD), ('dwUnionChoice', wintypes.DWORD),
                ('pUnion', ctypes.c_void_p), ('dwStateAction', wintypes.DWORD), ('hWVTStateData', wintypes.HANDLE),
                ('pwszURLReference', wintypes.LPWSTR), ('dwProvFlags', wintypes.DWORD), ('dwUIContext', wintypes.DWORD),
                ('pSignatureSettings', ctypes.c_void_p)]


class _CATALOG_INFO(ctypes.Structure):
    _fields_ = [('cbStruct', wintypes.DWORD), ('wszCatalogFile', ctypes.c_wchar * 260)]


def _guid(a, b, c, *d):
    return _GUID(a, b, c, (ctypes.c_ubyte * 8)(*d))


VERIFY_V2 = _guid(0x00AAC56B, 0xCD44, 0x11D0, 0x8C, 0xC2, 0x00, 0xC0, 0x4F, 0xC2, 0x95, 0xEE)
DRIVER_ACTION_VERIFY = _guid(0xF750E6C3, 0x38EE, 0x11D1, 0x85, 0xE5, 0x00, 0xC0, 0x4F, 0xC2, 0x95, 0xEE)

_api = None


def _load():
    global _api
    if _api is not None:
        return _api
    wt, c32, k32 = ctypes.WinDLL('wintrust'), ctypes.WinDLL('crypt32'), ctypes.WinDLL('kernel32', use_last_error=True)
    wt.WinVerifyTrust.argtypes = [wintypes.HANDLE, ctypes.POINTER(_GUID), ctypes.POINTER(_WTDATA)]
    wt.WinVerifyTrust.restype = ctypes.c_long
    wt.WTHelperProvDataFromStateData.argtypes = [wintypes.HANDLE]
    wt.WTHelperProvDataFromStateData.restype = ctypes.c_void_p
    wt.WTHelperGetProvSignerFromChain.argtypes = [ctypes.c_void_p, wintypes.DWORD, wintypes.BOOL, wintypes.DWORD]
    wt.WTHelperGetProvSignerFromChain.restype = ctypes.c_void_p
    wt.WTHelperGetProvCertFromChain.argtypes = [ctypes.c_void_p, wintypes.DWORD]
    wt.WTHelperGetProvCertFromChain.restype = ctypes.c_void_p
    wt.CryptCATAdminAcquireContext2.argtypes = [ctypes.POINTER(wintypes.HANDLE), ctypes.POINTER(_GUID), wintypes.LPCWSTR,
                                                 ctypes.c_void_p, wintypes.DWORD]
    wt.CryptCATAdminAcquireContext2.restype = wintypes.BOOL
    wt.CryptCATAdminCalcHashFromFileHandle2.argtypes = [wintypes.HANDLE, wintypes.HANDLE, ctypes.POINTER(wintypes.DWORD),
                                                         ctypes.c_void_p, wintypes.DWORD]
    wt.CryptCATAdminCalcHashFromFileHandle2.restype = wintypes.BOOL
    wt.CryptCATAdminEnumCatalogFromHash.argtypes = [wintypes.HANDLE, ctypes.c_void_p, wintypes.DWORD, wintypes.DWORD,
                                                     ctypes.c_void_p]
    wt.CryptCATAdminEnumCatalogFromHash.restype = wintypes.HANDLE
    wt.CryptCATCatalogInfoFromContext.argtypes = [wintypes.HANDLE, ctypes.POINTER(_CATALOG_INFO), wintypes.DWORD]
    wt.CryptCATCatalogInfoFromContext.restype = wintypes.BOOL
    wt.CryptCATAdminReleaseCatalogContext.argtypes = [wintypes.HANDLE, wintypes.HANDLE, wintypes.DWORD]
    wt.CryptCATAdminReleaseContext.argtypes = [wintypes.HANDLE, wintypes.DWORD]
    c32.CertGetNameStringW.argtypes = [ctypes.c_void_p, wintypes.DWORD, wintypes.DWORD, ctypes.c_void_p, wintypes.LPWSTR,
                                       wintypes.DWORD]
    k32.CreateFileW.argtypes = [wintypes.LPCWSTR, wintypes.DWORD, wintypes.DWORD, ctypes.c_void_p, wintypes.DWORD,
                                wintypes.DWORD, wintypes.HANDLE]
    k32.CreateFileW.restype = wintypes.HANDLE
    k32.CloseHandle.argtypes = [wintypes.HANDLE]
    _api = (wt, c32, k32)
    return _api


def _signer(wt, c32, state):
    pd = wt.WTHelperProvDataFromStateData(state)
    sg = wt.WTHelperGetProvSignerFromChain(pd, 0, False, 0) if pd else None
    pc = wt.WTHelperGetProvCertFromChain(sg, 0) if sg else None
    cert = ctypes.c_void_p.from_address(pc + ctypes.sizeof(ctypes.c_void_p)).value if pc else None
    if not cert:
        return ''
    buf = ctypes.create_unicode_buffer(512)
    c32.CertGetNameStringW(cert, 4, 0, None, buf, 512)                     # CERT_NAME_SIMPLE_DISPLAY_TYPE
    return buf.value


def _trust(choice, union_ptr):
    """One WinVerifyTrust round: cache-only revocation first; if the revocation status simply is not cached,
    verify again without revocation. Returns (hresult as unsigned, signer)."""
    wt, c32, _ = _load()
    for revoke, flags in ((WTD_REVOKE_WHOLECHAIN, WTD_CACHE_ONLY_URL_RETRIEVAL | WTD_REVOCATION_CHECK_CHAIN_EXCLUDE_ROOT),
                          (WTD_REVOKE_NONE, WTD_CACHE_ONLY_URL_RETRIEVAL | WTD_REVOCATION_CHECK_NONE)):
        wd = _WTDATA()
        wd.cbStruct = ctypes.sizeof(_WTDATA)
        wd.dwUIChoice, wd.fdwRevocationChecks, wd.dwUnionChoice = WTD_UI_NONE, revoke, choice
        wd.pUnion = union_ptr
        wd.dwStateAction, wd.dwProvFlags = WTD_STATEACTION_VERIFY, flags
        hr = wt.WinVerifyTrust(None, ctypes.byref(VERIFY_V2), ctypes.byref(wd)) & 0xFFFFFFFF
        name = ''
        try:
            if hr == 0:
                name = _signer(wt, c32, wd.hWVTStateData)
        finally:
            wd.dwStateAction = WTD_STATEACTION_CLOSE
            wt.WinVerifyTrust(None, ctypes.byref(VERIFY_V2), ctypes.byref(wd))
        if hr not in REVOCATION_UNKNOWN:
            return hr, name
    return hr, name


def _status(hr):
    if hr == 0:
        return 'Valid'
    if hr in NOT_SIGNED:
        return 'NotSigned'
    if hr in HASH_BAD:
        return 'HashMismatch'
    if hr in UNTRUSTED:
        return 'NotTrusted'
    return 'UnknownError'


def _catalog(path):
    """(status, signer) from a Windows catalog that lists this file's hash, or None if no catalog does."""
    wt, c32, k32 = _load()
    h = k32.CreateFileW(path, 0x80000000, 0x7, None, 3, 0x80, None)      # GENERIC_READ, share all, OPEN_EXISTING
    if not h or h == wintypes.HANDLE(-1).value:
        return None
    try:
        for alg in ('SHA256', None):                                      # newer catalogs, then SHA-1 ones
            adm = wintypes.HANDLE()
            if not wt.CryptCATAdminAcquireContext2(ctypes.byref(adm), ctypes.byref(DRIVER_ACTION_VERIFY), alg, None, 0):
                continue
            try:
                n = wintypes.DWORD(0)
                wt.CryptCATAdminCalcHashFromFileHandle2(adm, h, ctypes.byref(n), None, 0)
                if not n.value or n.value > 64:
                    continue
                buf = (ctypes.c_ubyte * n.value)()
                if not wt.CryptCATAdminCalcHashFromFileHandle2(adm, h, ctypes.byref(n), buf, 0):
                    continue
                cat = wt.CryptCATAdminEnumCatalogFromHash(adm, buf, n.value, 0, None)
                if not cat:
                    continue
                try:
                    ci = _CATALOG_INFO()
                    ci.cbStruct = ctypes.sizeof(_CATALOG_INFO)
                    if not wt.CryptCATCatalogInfoFromContext(cat, ctypes.byref(ci), 0):
                        continue
                    tag = ''.join('%02X' % b for b in buf)
                    wc = _WTCATALOG()
                    wc.cbStruct = ctypes.sizeof(_WTCATALOG)
                    wc.pcwszCatalogFilePath, wc.pcwszMemberTag, wc.pcwszMemberFilePath = ci.wszCatalogFile, tag, path
                    wc.hMemberFile = h
                    wc.pbCalculatedFileHash, wc.cbCalculatedFileHash = ctypes.cast(buf, ctypes.c_void_p), n.value
                    wc.hCatAdmin = adm
                    hr, name = _trust(WTD_CHOICE_CATALOG, ctypes.cast(ctypes.pointer(wc), ctypes.c_void_p))
                    return _status(hr), name
                finally:
                    wt.CryptCATAdminReleaseCatalogContext(adm, cat, 0)
            finally:
                wt.CryptCATAdminReleaseContext(adm, 0)
        return None
    finally:
        k32.CloseHandle(h)


def verify(path):
    """(status, signer, type) for one file. Never raises; an unexpected failure gives ('UnknownError', '', '')."""
    try:
        fi = _WTFILE(ctypes.sizeof(_WTFILE), path, None, None)
        hr, name = _trust(WTD_CHOICE_FILE, ctypes.cast(ctypes.pointer(fi), ctypes.c_void_p))
        st = _status(hr)
        if st != 'NotSigned':
            return st, name, 'Authenticode'
        cat = _catalog(path)
        if cat:
            return cat[0], cat[1], 'Catalog'
        return 'NotSigned', '', ''
    except Exception:
        return 'UnknownError', '', ''
