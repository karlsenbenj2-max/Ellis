# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Riza Karlsen
"""The signature of a program that lies in an archive or a setup. WinVerifyTrust (wintrust.py) reads only files on the disk, and
Ellis unpacks nothing to the disk. So the fingerprint of the program is worked out here, and Windows' certificate functions
(crypt32) check the rest from memory: the signature over that fingerprint, its time stamp, and the certificates up to a root
that Windows trusts. No address on the internet is asked, as in wintrust.py.

Stricter than Windows in every doubt: fingerprints of the kinds MD5 and SHA-1 do not make a signature valid here, and neither does
anything that lies behind the signature. A time stamp of the old form proves nothing here: its certificate has to be valid today.

verify(data) -> (status, signer, type, flags) as in wintrust.py, or None when it cannot be said. Only 'Valid' and 'HashMismatch'
(the program was changed after it was signed) are ever answered.
"""
import ctypes
import hashlib
import os
import struct

REVOCATION_NOT_KNOWN = 0x40 | 0x1000000                                    # (as in wintrust.py, which only loads on Windows)

_INDIRECT = bytes.fromhex('060a2b060104018237020104')                       # SPC_INDIRECT_DATA
_ALGS = {bytes.fromhex('2b0e03021a'): 'sha1', bytes.fromhex('2a864886f70d0205'): 'md5', bytes.fromhex('608648016503040201'): 'sha256',
         bytes.fromhex('608648016503040202'): 'sha384', bytes.fromhex('608648016503040203'): 'sha512'}
_STRONG = {'sha256', 'sha384', 'sha512'}
_ONLY_WHILE_VALID = bytes.fromhex('060a2b0601040182370a030d')              # szOID_KP_LIFETIME_SIGNING
_NESTED, _OLD_STAMP = b'1.3.6.1.4.1.311.2.4.1', b'1.2.840.113549.1.9.6'
_TIME_STAMP, _CODE_SIGNING, _TIME_STAMPING = b'1.3.6.1.4.1.311.3.3.1', b'1.3.6.1.5.5.7.3.3', b'1.3.6.1.5.5.7.3.8'


def _der(b, at, end):
    """(tag, start of the contents, end of them) of the element at this place."""
    tag, n, at = b[at], b[at + 1], at + 2
    if n & 128:
        k = n & 127
        if not 0 < k < 5:
            raise ValueError
        n, at = int.from_bytes(b[at:at + k], 'big'), at + k
    if at + n > end:
        raise ValueError
    return tag, at, at + n


def _signed_print(p7):
    """(kind, fingerprint) that the signature was made over: SpcIndirectDataContent { data, DigestInfo { kind, fingerprint } }."""
    i = p7.find(_INDIRECT, 0, 200)
    if i < 0:
        raise ValueError
    tag, a, z = _der(p7, i + len(_INDIRECT), len(p7))                       # [0]
    if tag != 0xa0:
        raise ValueError
    tag, a, z = _der(p7, a, z)
    _, _, a = _der(p7, a, z)                                                # (what was signed: a program)
    tag, a, z = _der(p7, a, z)
    _, x, y = _der(p7, a, z)
    _, k, l_ = _der(p7, x, y)
    tag, a, z = _der(p7, y, z)
    if tag != 4:
        raise ValueError
    return _ALGS.get(bytes(p7[k:l_])), bytes(p7[a:z])


def signature_of(data):
    """(the signature, does the program still fit it, kind of fingerprint), or None: there is none, or it is built in some unusual way."""
    try:
        e, = struct.unpack_from('<I', data, 60)
        o = e + 24
        if bytes(data[e:e + 4]) != b'PE\0\0' or bytes(data[o:o + 2]) not in (b'\x0b\x01', b'\x0b\x02'):
            return None
        entry = o + (112 if bytes(data[o:o + 2]) == b'\x0b\x02' else 96) + 32
        at, size = struct.unpack_from('<II', data, entry)
        if not at or size < 16 or at % 8 or at < entry or at + size != len(data):
            return None
        n, rev, kind = struct.unpack_from('<IHH', data, at)
        if rev != 0x200 or kind != 2 or n > size or size - n > 7 + 8:       # (more than one, or something behind it: left to the other checks)
            return None
        p7 = bytes(data[at + 8:at + n])
        alg, want = _signed_print(p7)
        if not alg:
            return None
        h = hashlib.new(alg, usedforsecurity=False)
        with memoryview(data) as v:
            h.update(v[:o + 64])                                            # (all but its checksum, the place of the signature, and that)
            h.update(v[o + 68:entry])
            for i in range(entry + 8, at, 1 << 24):
                h.update(v[i:min(i + (1 << 24), at)])
        return p7, h.digest() == want, alg
    except (struct.error, IndexError, ValueError):
        return None


class _BLOB(ctypes.Structure):
    _fields_ = [('n', ctypes.c_uint32), ('p', ctypes.c_void_p)]


class _FT(ctypes.Structure):
    _fields_ = [('lo', ctypes.c_uint32), ('hi', ctypes.c_uint32)]


class _CERT(ctypes.Structure):                                              # CERT_CONTEXT, up to the certificate itself
    _fields_ = [('kind', ctypes.c_uint32), ('raw', ctypes.c_void_p), ('n', ctypes.c_uint32)]


class _ATTR(ctypes.Structure):
    _fields_ = [('oid', ctypes.c_char_p), ('n', ctypes.c_uint32), ('v', ctypes.POINTER(_BLOB))]


class _ATTRS(ctypes.Structure):
    _fields_ = [('n', ctypes.c_uint32), ('a', ctypes.POINTER(_ATTR))]


class _OIDS(ctypes.Structure):
    _fields_ = [('n', ctypes.c_uint32), ('oids', ctypes.POINTER(ctypes.c_char_p))]


class _USAGE(ctypes.Structure):                                             # (a structure in a structure: the count begins at 8, not at 4)
    _fields_ = [('how', ctypes.c_uint32), ('which', _OIDS)]


class _CHAIN_PARA(ctypes.Structure):
    _fields_ = [('cb', ctypes.c_uint32), ('usage', _USAGE)]


class _POLICY_PARA(ctypes.Structure):
    _fields_ = [('cb', ctypes.c_uint32), ('flags', ctypes.c_uint32), ('extra', ctypes.c_void_p)]


class _POLICY_STATUS(ctypes.Structure):
    _fields_ = [('cb', ctypes.c_uint32), ('error', ctypes.c_uint32), ('chain', ctypes.c_long), ('element', ctypes.c_long), ('extra', ctypes.c_void_p)]


class _AUTHENTICODE(ctypes.Structure):
    _fields_ = [('cb', ctypes.c_uint32), ('settings', ctypes.c_uint32), ('signer', ctypes.c_void_p)]


class _TS_INFO(ctypes.Structure):                                           # CRYPT_TIMESTAMP_INFO, up to the time
    _fields_ = [('version', ctypes.c_uint32), ('policy', ctypes.c_char_p), ('alg', ctypes.c_char_p), ('alg_para', _BLOB), ('hashed', _BLOB),
                ('serial', _BLOB), ('time', _FT)]


class _TS_CONTEXT(ctypes.Structure):
    _fields_ = [('n', ctypes.c_uint32), ('p', ctypes.c_void_p), ('info', ctypes.POINTER(_TS_INFO))]


_dll = None


def _c32():
    global _dll
    if _dll is None:
        c, P, D, B = ctypes.WinDLL('crypt32', use_last_error=True), ctypes.c_void_p, ctypes.c_uint32, ctypes.c_int
        for name, res, *args in (
                ('CryptQueryObject', B, D, P, D, D, D, P, P, P, P, P, P), ('CryptMsgGetAndVerifySigner', B, P, D, P, D, P, P), ('CryptMsgGetParam', B, P, D, D, P, P),
                ('CryptVerifyTimeStampSignature', B, P, D, P, D, P, P, P, P), ('CertGetCertificateChain', B, P, P, P, P, P, D, P, P),
                ('CertVerifyCertificateChainPolicy', B, P, P, P, P), ('CertGetNameStringW', D, P, D, D, P, P, D), ('CertFreeCertificateChain', None, P),
                ('CertFreeCertificateContext', B, P), ('CertCloseStore', B, P, D), ('CryptMsgClose', B, P), ('CryptMemFree', None, P)):
            f = getattr(c, name)
            f.restype, f.argtypes = res, args
        _dll = c
    return _dll


def _param(c, msg, what, kind=ctypes.c_ubyte):
    n = ctypes.c_uint32()
    if not c.CryptMsgGetParam(msg, what, 0, None, ctypes.byref(n)) or not 0 < n.value < 1 << 24:
        return None, 0
    buf = ctypes.create_string_buffer(n.value)
    return (buf, n.value) if c.CryptMsgGetParam(msg, what, 0, buf, ctypes.byref(n)) else (None, 0)


def _policy(c, chain, which, flags, extra=None):
    para, stat = _POLICY_PARA(ctypes.sizeof(_POLICY_PARA), flags, extra), _POLICY_STATUS(ctypes.sizeof(_POLICY_STATUS), 1, 0, 0, None)
    return bool(c.CertVerifyCertificateChainPolicy(which, chain, ctypes.byref(para), ctypes.byref(stat))) and stat.error == 0


def _chain(c, cert, store, usage, when):
    """The flags of wintrust.py when this certificate leads to a root that Windows trusts for this use, at this time; else None."""
    oid = (ctypes.c_char_p * 1)(usage)
    para, ctx = _CHAIN_PARA(ctypes.sizeof(_CHAIN_PARA), _USAGE(0, _OIDS(1, oid))), ctypes.c_void_p()
    # revocation for all but the root, from what Windows has at hand; no address is asked
    if not c.CertGetCertificateChain(None, cert, ctypes.byref(when) if when else None, store, ctypes.byref(para), 0x40000000 | 0x80000000 | 0x4, None, ctypes.byref(ctx)):
        return None
    try:
        bad = ctypes.c_uint32.from_address(ctx.value + 4).value             # (the first field after its size: what is wrong with the chain)
        if bad & ~REVOCATION_NOT_KNOWN:
            return None
        if usage == _CODE_SIGNING:
            code = _AUTHENTICODE(ctypes.sizeof(_AUTHENTICODE), 0, None)
            if not _policy(c, ctx, 2, 0xF00, ctypes.cast(ctypes.byref(code), ctypes.c_void_p)):
                return None
        elif not _policy(c, ctx, 1, 0xF00):
            return None
        return ('o' if bad else 'r') + ('m' if _policy(c, ctx, 7, 0) or _policy(c, ctx, 7, 0x20000) else '')
    finally:
        c.CertFreeCertificateChain(ctx)


def _stamped(c, msg, store):
    """When the signature was made, said by a time stamp that Windows trusts; None without one. A broken time stamp refuses the
    whole signature (ValueError), as Windows does. One of the old form (Chrome and Brave have it) counts as none: anybody could
    take it off without breaking the signature, so to refuse it would keep nobody out."""
    attrs, _ = _param(c, msg, 10)
    if not attrs:
        return None
    digest, n = _param(c, msg, 27)
    a, found = _ATTRS.from_buffer(attrs), []
    for x in a.a[:min(a.n, 50)]:
        if x.oid in (_NESTED, _OLD_STAMP):
            continue                                                        # (_NESTED: a second signature beside this one)
        if x.oid != _TIME_STAMP or x.n != 1 or not digest or found:
            raise ValueError
        ctx, cert, more = ctypes.c_void_p(), ctypes.c_void_p(), ctypes.c_void_p()
        if not c.CryptVerifyTimeStampSignature(x.v[0].p, x.v[0].n, digest, n, store, ctypes.byref(ctx), ctypes.byref(cert), ctypes.byref(more)):
            raise ValueError
        try:
            t = _TS_CONTEXT.from_address(ctx.value).info[0].time
            when = _FT(t.lo, t.hi)
            if _chain(c, cert, more, _TIME_STAMPING, when) is None:
                raise ValueError
            found.append(when)
        finally:
            c.CryptMemFree(ctx)
            c.CertFreeCertificateContext(cert)
            c.CertCloseStore(more, 0)
    return found[0] if found else None


def _trusted(p7):
    """(signer, flags) when Windows' functions find the signature right and its certificate trusted, else None."""
    c = _c32()
    raw = ctypes.create_string_buffer(p7, len(p7))
    blob, store, msg, cert, index = _BLOB(len(p7), ctypes.cast(raw, ctypes.c_void_p)), ctypes.c_void_p(), ctypes.c_void_p(), ctypes.c_void_p(), ctypes.c_uint32()
    if not c.CryptQueryObject(2, ctypes.byref(blob), 1 << 8, 2, 0, None, None, None, ctypes.byref(store), ctypes.byref(msg), None):
        return None
    try:
        kind, _ = _param(c, msg, 4)
        count, _ = _param(c, msg, 5)
        if not kind or kind.value != b'1.3.6.1.4.1.311.2.1.4' or not count or int.from_bytes(count.raw[:4], 'little') != 1:
            return None
        # (checks the signature over the contents with the certificate that lies beside it)
        if not c.CryptMsgGetAndVerifySigner(msg, 0, None, 0, ctypes.byref(cert), ctypes.byref(index)):
            return None
        when, own = _stamped(c, msg, store), ctypes.cast(cert, ctypes.POINTER(_CERT))[0]
        if _ONLY_WHILE_VALID in ctypes.string_at(own.raw, own.n):
            when = None                                                     # (a time stamp does not help this kind of certificate)
        flags = _chain(c, cert, store, _CODE_SIGNING, when)
        if flags is None:
            return None
        name = ctypes.create_unicode_buffer(512)
        c.CertGetNameStringW(cert, 4, 0, None, name, 512)
        import wintrust
        return name.value, flags + ('n' if wintrust.new_cert(cert.value) else '')
    finally:
        if cert:
            c.CertFreeCertificateContext(cert)
        c.CryptMsgClose(msg)
        c.CertCloseStore(store, 0)


def verify(data, trust=True):
    """trust: whether to ask for the certificates at all; without, only a program that no longer fits its signature is told."""
    s = signature_of(data)
    if not s:
        return None
    p7, fits, alg = s
    if not fits:
        return 'HashMismatch', '', 'Authenticode', ''
    if not trust or alg not in _STRONG or os.name != 'nt':
        return None
    try:
        got = _trusted(p7)
    except Exception:
        return None
    return ('Valid', got[0], 'Authenticode', got[1]) if got and got[0] else None
