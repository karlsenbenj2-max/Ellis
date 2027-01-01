# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Riza Karlsen
"""Authenticode checks in-process with WinVerifyTrust: embedded signatures first, then Windows catalog signatures.

Replaces one PowerShell Get-AuthenticodeSignature call per batch, which cost about 2-3 s per file mostly because it
fetched revocation lists online. Here every URL retrieval is cache-only, so nothing leaves the PC: revocation is
checked against what Windows already has cached, and a file whose revocation status is simply not cached counts as
validly signed (the same answer Windows gives offline), but the answer says so. That is common: Windows seldom has
the list of a publisher other than Microsoft.

verify(path) -> (status, signer, type, flags) with the statuses Get-AuthenticodeSignature uses:
    'Valid', 'NotSigned', 'HashMismatch', 'NotTrusted', 'UnknownError'; type is 'Authenticode', 'Catalog' or ''.
flags is a string of letters, for a valid signature only:
    'r'  revocation was checked: the certificates are not on any revocation list Windows has cached.
    'o'  Windows accepted the signature, but it had no revocation list for one of the certificates, so nobody can say
         here whether it has been withdrawn since. With neither letter, Windows refused it for that reason and
         accepted it only when revocation was left out.
    'm'  the certificate chain ends in one of Microsoft's own root certificates. The signer's NAME proves nothing by
         itself: a root certificate a program added for the current user can vouch for any name.
    'n'  the signer's certificate was issued less than NEW_CERT days ago. That alone says nothing bad: every honest maker renews
         it, and Microsoft's signing service, which Python, Blender and many small makers use, gives a new one every day.
"""
import ctypes
import time
from ctypes import wintypes

import elevate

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
# Of these: nothing is known against the certificate, Windows just cannot follow it to a root it trusts, or it has expired.
ONLY_UNKNOWN = {0x800B0109, 0x800B010A, 0x800B010D, 0x800B0101}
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


class _POLICY_PARA(ctypes.Structure):
    _fields_ = [('cbSize', wintypes.DWORD), ('dwFlags', wintypes.DWORD), ('pvExtraPolicyPara', ctypes.c_void_p)]


class _POLICY_STATUS(ctypes.Structure):
    _fields_ = [('cbSize', wintypes.DWORD), ('dwError', wintypes.DWORD), ('lChainIndex', ctypes.c_long),
                ('lElementIndex', ctypes.c_long), ('pvExtraPolicyStatus', ctypes.c_void_p)]


class _PROV_SGNR(ctypes.Structure):                       # CRYPT_PROVIDER_SGNR, up to the field needed
    _fields_ = [('cbStruct', wintypes.DWORD), ('sftVerifyAsOf', wintypes.FILETIME), ('csCertChain', wintypes.DWORD),
                ('pasCertChain', ctypes.c_void_p), ('dwSignerType', wintypes.DWORD), ('psSigner', ctypes.c_void_p),
                ('dwError', wintypes.DWORD), ('csCounterSigners', wintypes.DWORD), ('pasCounterSigners', ctypes.c_void_p),
                ('pChainContext', ctypes.c_void_p)]


class _BLOB(ctypes.Structure):
    _fields_ = [('n', wintypes.DWORD), ('p', ctypes.c_void_p)]


class _CERT_INFO(ctypes.Structure):                       # up to the field needed
    _fields_ = [('version', wintypes.DWORD), ('serial', _BLOB), ('alg', ctypes.c_char_p), ('alg_para', _BLOB), ('issuer', _BLOB),
                ('since', wintypes.FILETIME)]


class _CERT_CONTEXT(ctypes.Structure):                    # up to the field needed
    _fields_ = [('kind', wintypes.DWORD), ('raw', ctypes.c_void_p), ('n', wintypes.DWORD), ('info', ctypes.POINTER(_CERT_INFO))]


NEW_CERT = 30                                             # days


def new_cert(cert):
    """Was this certificate (the address of a CERT_CONTEXT) issued less than NEW_CERT days ago?"""
    t = _CERT_CONTEXT.from_address(cert).info[0].since
    age = time.time() - (((t.dwHighDateTime << 32) | t.dwLowDateTime) / 1e7 - 11644473600)
    return -2 * 86400 < age < NEW_CERT * 86400            # (further ahead than two days, it is the PC's clock that is wrong)


REVOCATION_NOT_KNOWN = 0x40 | 0x1000000                   # CERT_TRUST_REVOCATION_STATUS_UNKNOWN, .._IS_OFFLINE_REVOCATION
CERT_CHAIN_POLICY_MICROSOFT_ROOT = 7
MS_ROOT_CHECK_APPLICATION_ROOT = 0x00020000              # also the roots Microsoft uses for its applications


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
    c32.CertVerifyCertificateChainPolicy.argtypes = [ctypes.c_void_p, ctypes.c_void_p, ctypes.POINTER(_POLICY_PARA),
                                                     ctypes.POINTER(_POLICY_STATUS)]
    c32.CertVerifyCertificateChainPolicy.restype = wintypes.BOOL
    k32.CloseHandle.argtypes = [wintypes.HANDLE]
    _api = (wt, c32, k32)
    return _api


def _signer(wt, c32, state):
    """(name, does the chain end in a Microsoft root?, could revocation be checked for every certificate?, is the certificate new?)"""
    pd = wt.WTHelperProvDataFromStateData(state)
    sg = wt.WTHelperGetProvSignerFromChain(pd, 0, False, 0) if pd else None
    pc = wt.WTHelperGetProvCertFromChain(sg, 0) if sg else None
    cert = ctypes.c_void_p.from_address(pc + ctypes.sizeof(ctypes.c_void_p)).value if pc else None
    if not cert:
        return '', False, False, False
    buf = ctypes.create_unicode_buffer(512)
    c32.CertGetNameStringW(cert, 4, 0, None, buf, 512)                     # CERT_NAME_SIMPLE_DISPLAY_TYPE
    return buf.value, _ms_root(c32, sg), _revocation_known(sg), new_cert(cert)


def _revocation_known(sg):
    """WinVerifyTrust also answers "valid" when Windows had no revocation list to look in (its publisher policy allows
    that); only the status of the certificate chain (the second field of its context) tells."""
    s = _PROV_SGNR.from_address(sg)
    if s.cbStruct < _PROV_SGNR.pChainContext.offset + ctypes.sizeof(ctypes.c_void_p) or not s.pChainContext:
        return False
    return not wintypes.DWORD.from_address(s.pChainContext + ctypes.sizeof(wintypes.DWORD)).value & REVOCATION_NOT_KNOWN


def _ms_root(c32, sg):
    """True when the signer's certificate chain ends in a Microsoft root (Windows' own policy check, no name match)."""
    try:
        s = _PROV_SGNR.from_address(sg)
        if s.cbStruct < _PROV_SGNR.pChainContext.offset + ctypes.sizeof(ctypes.c_void_p) or not s.pChainContext:
            return False
        for flags in (0, MS_ROOT_CHECK_APPLICATION_ROOT):
            para = _POLICY_PARA(ctypes.sizeof(_POLICY_PARA), flags, None)
            stat = _POLICY_STATUS(ctypes.sizeof(_POLICY_STATUS), 0, 0, 0, None)
            if c32.CertVerifyCertificateChainPolicy(CERT_CHAIN_POLICY_MICROSOFT_ROOT, s.pChainContext,
                                                    ctypes.byref(para), ctypes.byref(stat)) and stat.dwError == 0:
                return True
    except Exception:
        pass
    return False


def _trust(choice, union_ptr):
    """One WinVerifyTrust round: cache-only revocation first; if the revocation status simply is not cached,
    verify again without revocation. Returns (hresult as unsigned, signer, flags); see the module text for flags."""
    wt, c32, _ = _load()
    for rnd, (revoke, flags) in enumerate( ((WTD_REVOKE_WHOLECHAIN, WTD_CACHE_ONLY_URL_RETRIEVAL | WTD_REVOCATION_CHECK_CHAIN_EXCLUDE_ROOT),
                          (WTD_REVOKE_NONE, WTD_CACHE_ONLY_URL_RETRIEVAL | WTD_REVOCATION_CHECK_NONE))):
        wd = _WTDATA()
        wd.cbStruct = ctypes.sizeof(_WTDATA)
        wd.dwUIChoice, wd.fdwRevocationChecks, wd.dwUnionChoice = WTD_UI_NONE, revoke, choice
        wd.pUnion = union_ptr
        wd.dwStateAction, wd.dwProvFlags = WTD_STATEACTION_VERIFY, flags
        hr = wt.WinVerifyTrust(None, ctypes.byref(VERIFY_V2), ctypes.byref(wd)) & 0xFFFFFFFF
        name, fl = '', ''
        try:
            if hr == 0:
                name, ms, known, *new = _signer(wt, c32, wd.hWVTStateData)
                fl = ('' if rnd else 'r' if known else 'o') + ('m' if ms else '') + ('n' if any(new) else '')
        finally:
            wd.dwStateAction = WTD_STATEACTION_CLOSE
            wt.WinVerifyTrust(None, ctypes.byref(VERIFY_V2), ctypes.byref(wd))
        if hr not in REVOCATION_UNKNOWN:
            return hr, name, fl
    return hr, name, fl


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


def _catalog(path, h):
    """(status, signer, flags) from a Windows catalog that lists this file's hash, or None if no catalog does. h: the file, open."""
    wt, c32, k32 = _load()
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
                hr, name, fl = _trust(WTD_CHOICE_CATALOG, ctypes.cast(ctypes.pointer(wc), ctypes.c_void_p))
                return _status(hr), name, fl
            finally:
                wt.CryptCATAdminReleaseCatalogContext(adm, cat, 0)
        finally:
            wt.CryptCATAdminReleaseContext(adm, 0)
    return None


def _being_written(k32, path):
    """Whether a program has this file open to write in it."""
    try:
        k32.CloseHandle(elevate.open_to_read(path, wait=0.1, share=5))
    except OSError as e:
        return getattr(e, 'winerror', None) == 32
    return False


def verify(path):
    """(status, signer, type, flags) for one file. Never raises; an unexpected failure gives
    ('UnknownError', '', '', '')."""
    try:
        k32, h = _load()[2], elevate.open_to_read(path)         # open from here on: nobody can hold the file meanwhile, so
        try:                                                    # Windows does not have to wait for another program either
            fi = _WTFILE(ctypes.sizeof(_WTFILE), path, h, None)
            hr, name, fl = _trust(WTD_CHOICE_FILE, ctypes.cast(ctypes.pointer(fi), ctypes.c_void_p))
            st = _status(hr)
            if st == 'HashMismatch' and _being_written(k32, path):
                return 'UnknownError', '', '', ''       # a download that is not complete: asked again later
            if st != 'NotSigned' and hr not in ONLY_UNKNOWN:
                return st, name, 'Authenticode', fl
            # A few files of Windows itself (WebView2's library, for one) have a signature from inside Microsoft that nobody
            # else can check, and are listed in a catalog of Windows, which counts there as well.
            cat = _catalog(path, h)
            if st != 'NotSigned' and not (cat and cat[0] == 'Valid'):
                return st, name, 'Authenticode', fl
            if cat:
                return cat[0], cat[1], 'Catalog', cat[2]
            return 'NotSigned', '', '', ''
        finally:
            k32.CloseHandle(h)
    except Exception:
        return 'UnknownError', '', '', ''
