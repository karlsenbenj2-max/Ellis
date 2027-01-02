# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Riza Karlsen
"""Opens what a script carries encrypted when the key stands in the same script. Nothing of the script is run.

A script that decrypts its own code has to bring the key along: as base64, hex, numbers or a text from which the key is made. So every
text of the right length is tried as a key on everything that can be encrypted data, and only on a few blocks of it. What comes out has
to be readable, or the start of a program or an archive, so a wrong key gives nothing. AES, 3DES (only on Windows, which brings it) and
RC4, with the usual ways of making keys: SHA-256 or MD5 of a text, PBKDF2, OpenSSL's and CryptoJS's own, Fernet, PowerShell's SecureString.
undisguise.py takes the texts, engine.py the files (tests/test_locked.py)."""
import base64
import binascii
import ctypes
import hashlib
import itertools
import re
import struct
import sys
import time
import zlib

MOST = 16 << 20                 # bytes of one text that are decrypted
SLOW = 1 << 20                  # the same where it is done here and not by Windows
KEYS, DATAS, STARTS = 60, 12, 80
WORK = 40_000                   # tries for one script
SECONDS = 5                     # and no longer than this, however slow the computer is
ROUNDS = 2_000_000              # of PBKDF2, all together (about a second)

# words of a script that decrypts, or a loop as RC4 has it
_WORDS = ('rijndael', 'fernet', 'decrypt', 'cipher', 'securestring', 'cryptojs', 'rc4', 'tripledes', '3des', 'des3', 'salted__', 'u2fsdgvkx1')
_AES = re.compile(r'\baes|aes(?![a-z])')
_USES = re.compile('|'.join(_WORDS) + r'|\baes|aes(?![a-z])|pbkdf2|scrypt|derivebytes|(?<![\w.])(?:256|255|0x100|0xff)\b')
_QUOTED = re.compile(r'"([^"\n]*)"|\'([^\'\n]*)\'|`([^`]*)`')
_RC4 = re.compile(r'(?:%|\bmod\b|&|-band)\s{0,3}(?:256|255|0x100|0xff|&hff)\b', re.I)
_MIXES = re.compile(r'\^|\bb?xor\b', re.I)
_ONE_BYTE = r'(?:0x[0-9a-f]{1,2}|&h[0-9a-f]{1,2}&?|\d{1,3})'
# (the first letter is asked for before what stands in front of it: then the search runs from digit to digit, five times as fast)
_LIST = re.compile(r'[\d&](?<![\w.][\d&])(?:(?<=0)x[0-9a-f]{1,2}|(?<=&)h[0-9a-f]{1,2}&?|(?<=\d)\d{0,2})(?:\s{0,3},\s{0,5}' + _ONE_BYTE + '){7,}+', re.I)
_ONE = re.compile(r'0x[0-9a-f]{1,2}|&h[0-9a-f]{1,2}|\d{1,3}', re.I)
_RANGE = re.compile(r'(?<![\w.])(\d{1,3})\s?\.\.\s?(\d{1,3})(?![\w.])|\brange\(\s?(\d{1,3})\s?,\s?(\d{1,3})\s?\)')
_BASE64 = re.compile(r'[A-Za-z0-9+/_\s-]{8,}+={0,2}\s*\Z')
_HEX = re.compile(r'(?:(?:0x|\\x)?[0-9a-fA-F]{2}[\s,:-]?){8,}+\Z')
_LONG = re.compile(r'[A-Za-z0-9+/_-]{200,}+')
_NUMBER = re.compile(r'(?<![\w.])\d{2,7}(?![\w.])')
_BACK = re.compile(r'revers|-1\s?\.\.|\[::\s?-1', re.I)
_INNER = re.compile(r"'([^'\n]{8,})'")                          # (inside a command that is itself in quotes)
_PASS = re.compile(r'\bpass:([^\s"\'|;)]{3,64})|\s-k\s{1,3}["\']?([^\s"\'|;)]{3,64})')
_SECURE = '76492d1116743f0423413b16050a5345'
_FILES = (b'\x1f\x8b\x08', b'PK\x03\x04', b'7z\xbc\xaf\x27\x1c', b'\xfd7zXZ\0', b'Rar!\x1a\x07')
HEAD = 128                      # bytes by which a text or a file is known
_TEXT = bytes(range(32, 127)) + b'\t\r\n'


# ---- AES itself (FIPS 197), for where Windows does not do it

def _tables():
    log, exp, x = [0] * 256, [0] * 512, 1
    for i in range(255):
        exp[i] = exp[i + 255] = x
        log[x] = i
        x ^= x << 1 ^ (0x11b if x & 128 else 0)
    box = [0x63] * 256
    for i in range(1, 256):
        a = exp[255 - log[i]]
        box[i] = (a ^ a << 1 ^ a << 2 ^ a << 3 ^ a << 4) & 255 ^ (a >> 7 ^ a >> 6 ^ a >> 5 ^ a >> 4) ^ 0x63
    back = [0] * 256
    for i, a in enumerate(box):
        back[a] = i
    mul = lambda a, b: exp[log[a] + log[b]] if a and b else 0
    turn = lambda w, n: w >> 8 * n | w << 32 - 8 * n & 0xffffffff
    to = [mul(a, 2) << 24 | a << 16 | a << 8 | mul(a, 3) for a in box]
    fro = [mul(a, 14) << 24 | mul(a, 9) << 16 | mul(a, 13) << 8 | mul(a, 11) for a in back]
    return box, back, [[turn(w, n) for w in to] for n in range(4)], [[turn(w, n) for w in fro] for n in range(4)]


_T = []


def _round_keys(key, decrypt):
    if not _T:
        _T.extend(_tables())
    box, _, _, fro = _T
    n, k, rc = len(key) // 4, list(struct.unpack(f'>{len(key) // 4}I', key)), 1
    sub = lambda w: box[w >> 24] << 24 | box[w >> 16 & 255] << 16 | box[w >> 8 & 255] << 8 | box[w & 255]
    for i in range(n, 4 * (n + 7)):
        w = k[-1]
        if i % n == 0:
            w = sub(w << 8 & 0xffffffff | w >> 24) ^ rc << 24
            rc = rc << 1 ^ (0x11b if rc & 128 else 0)
        elif n > 6 and i % n == 4:
            w = sub(w)
        k.append(k[i - n] ^ w)
    rows = [k[i:i + 4] for i in range(0, len(k), 4)]
    if decrypt:
        mix = lambda w: fro[0][box[w >> 24]] ^ fro[1][box[w >> 16 & 255]] ^ fro[2][box[w >> 8 & 255]] ^ fro[3][box[w & 255]]
        rows = [rows[-1], *([mix(w) for w in x] for x in rows[-2:0:-1]), rows[0]]
    return rows


def _aes(key, data, decrypt):
    """Every block of 16 bytes by itself."""
    rows = _round_keys(key, decrypt)
    (t0, t1, t2, t3), last, step = (_T[3], _T[1], 3) if decrypt else (_T[2], _T[0], 1)
    first, middle, end, out = rows[0], rows[1:-1], rows[-1], bytearray()
    for block in struct.iter_unpack('>4I', data):
        s = [a ^ b for a, b in zip(block, first)]
        for r in middle:
            s = [t0[s[i] >> 24] ^ t1[s[(i + step) % 4] >> 16 & 255] ^ t2[s[(i + 2) % 4] >> 8 & 255] ^ t3[s[(i - step) % 4] & 255] ^ r[i] for i in (0, 1, 2, 3)]
        out += struct.pack('>4I', *((last[s[i] >> 24] << 24 | last[s[(i + step) % 4] >> 16 & 255] << 16 | last[s[(i + 2) % 4] >> 8 & 255] << 8
                                     | last[s[(i - step) % 4] & 255]) ^ end[i] for i in (0, 1, 2, 3)))
    return bytes(out)


_WINDOWS = {}                   # what Windows gave for 'AES' and '3DES': its library and a handle


def _of_windows(name):
    if name not in _WINDOWS:
        _WINDOWS[name] = None
        if sys.platform == 'win32':
            try:
                b = ctypes.WinDLL('bcrypt', winmode=0x800)              # (only from System32)
                h, mode = ctypes.c_void_p(), 'ChainingModeECB'
                if b.BCryptOpenAlgorithmProvider(ctypes.byref(h), ctypes.c_wchar_p(name), None, 0) == 0 and b.BCryptSetProperty(
                        h, ctypes.c_wchar_p('ChainingMode'), ctypes.c_wchar_p(mode), 2 * len(mode) + 2, 0) == 0:
                    _WINDOWS[name] = b, h
            except (OSError, AttributeError):
                pass
    return _WINDOWS[name]


def blocks(key, data, decrypt=True, name='AES'):
    """Every block of the data by itself, or b'' when that cannot be done here."""
    w = _of_windows(name)
    if not w:
        return _aes(key, data, decrypt) if name == 'AES' else b''
    b, h = w
    k, out, n = ctypes.c_void_p(), ctypes.create_string_buffer(len(data)), ctypes.c_ulong()
    if b.BCryptGenerateSymmetricKey(h, ctypes.byref(k), None, 0, key, len(key), 0):
        return b''
    try:
        bad = (b.BCryptDecrypt if decrypt else b.BCryptEncrypt)(k, data, len(data), None, None, 0, out, len(data), ctypes.byref(n), 0)
        return b'' if bad else out.raw[:n.value]
    finally:
        b.BCryptDestroyKey(k)


def _xor(a, b):
    n = min(len(a), len(b))
    return (int.from_bytes(a[:n], 'big') ^ int.from_bytes(b[:n], 'big')).to_bytes(n, 'big')


def rc4(key, data):
    s, j, out = list(range(256)), 0, bytearray()
    for i, k in zip(range(256), itertools.cycle(key)):
        j = j + s[i] + k & 255
        s[i], s[j] = s[j], s[i]
    i = j = 0
    for c in data:
        i = i + 1 & 255
        a = s[i]
        j = j + a & 255
        s[i] = b = s[j]
        s[j] = a
        out.append(c ^ s[a + b & 255])
    return bytes(out)


# ---- what comes out

def _file(b):
    """Whether these bytes, 128 of the first ones or fewer, are those of a file. Two letters alone would be right by chance too often."""
    if b.startswith(_FILES):
        return True
    if b[:2] == b'MZ':
        return len(b) >= 64 and 64 <= int.from_bytes(b[60:64], 'little') < 1 << 16
    if len(b) < 20:
        return False
    marked = b[0] == 0x78 and (b[0] << 8 | b[1]) % 31 == 0
    # (speed: of four kinds of packed blocks one does not exist, and one says its length twice. zlib refuses anything else.)
    if not marked and (b[0] & 6 == 6 or b[0] & 6 == 0 and (b[1] ^ b[3] != 255 or b[2] ^ b[4] != 255)):
        return False
    z = zlib.decompressobj(15 if marked else -15)
    try:
        x = z.decompress(b[:4096], 1 << 16)
    except zlib.error:
        return False
    # (without a mark some letters come out of anything, one of them often many times: then all of it has to fit)
    if not marked and (len(set(x)) < 9 or z.eof and len(z.unused_data) > 16):
        return False
    return len(x) > 11 and not x[:4000].translate(None, _TEXT) or x[:2] == b'MZ' and len(x) >= 64 and 64 <= int.from_bytes(x[60:64], 'little') < 1 << 16


def _starts(b, least=15):
    """Whether these bytes, some of the first ones, are like the start of a text or of a file. Fewer letters than that say nothing."""
    if _file(b[:HEAD]):
        return True
    b = b[:48]
    if len(b) > 9 and not any(b[1::2]):                                 # (two bytes for a letter)
        b = b[::2]
    b = b.removeprefix(b'\xef\xbb\xbf').removeprefix(b'\xff\xfe')
    return len(b) >= least and not b.translate(None, _TEXT)


def _unpadded(b, size=16):
    n = b[-1] if b else 0
    return b[:-n] if 0 < n <= size and b.endswith(bytes([n]) * n) else b


def _done(b, size=16):
    """What was encrypted, or None when it is neither a text nor a file."""
    b = _unpadded(b, size)
    if _file(b[:4096]):
        return b
    for x in (b, b[:-16]):                                              # (GCM leaves its own mark at the end)
        some = x[:4000]
        wide = len(some) > 9 and not any(some[1::2])
        some = some[::2] if wide else some
        try:
            some.decode('utf-8')
        except UnicodeDecodeError as e:
            if e.start < len(some) - 4:
                continue
        if len(some) > 7 and len(some.translate(None, _TEXT)) <= len(some) // 5 and b'\0' not in some.rstrip(b'\0'):
            return x if wide else x.rstrip(b'\0')
    return None


# ---- one key and one text

def _double(b):
    n = int.from_bytes(b, 'big') << 1
    return (n & (1 << 128) - 1 ^ (0x87 if n >> 128 else 0)).to_bytes(16, 'big')


def _eax(key, nonce):
    """The first counter of EAX: a checksum (CMAC) of the nonce."""
    m = bytes(16) + nonce
    k = _double(blocks(key, bytes(16), False))
    if len(m) % 16:
        k, m = _double(k), m + b'\x80' + bytes(-len(m) % 16 - 1)
    c = bytes(16)
    for i in range(0, len(m), 16):
        c = blocks(key, _xor(_xor(c, m[i:i + 16]), k if i + 16 == len(m) else bytes(16)), False)
    return c


def _gcm(key, nonce):
    """The first counter of GCM for the text."""
    if len(nonce) == 12:
        return nonce + b'\0\0\0\x02'
    h, y = int.from_bytes(blocks(key, bytes(16), False), 'big'), 0
    m = nonce + bytes(-len(nonce) % 16) + struct.pack('>QQ', 0, 8 * len(nonce))
    for i in range(0, len(m), 16):
        x, y, v = y ^ int.from_bytes(m[i:i + 16], 'big'), 0, h
        for bit in range(127, -1, -1):
            y ^= v if x >> bit & 1 else 0
            v = v >> 1 ^ (0xe1 << 120 if v & 1 else 0)
    return ((y >> 32 << 32) | (y + 1 & 0xffffffff)).to_bytes(16, 'big')


def _counted(key, first, data):
    n = int.from_bytes(first, 'big')
    return _xor(data, blocks(key, b''.join((n + i & (1 << 128) - 1).to_bytes(16, 'big') for i in range((len(data) + 15) // 16)), False))


def _chained(key, d, starts, name='AES'):
    """d with this key when each block was linked to the one before (CBC), or not at all (ECB). [what was encrypted], more than one when
    several starts give letters: they differ in the first block only."""
    size = 8 if name == '3DES' else 16
    if len(d) % size or len(d) < size:
        return []
    many = 2 * HEAD // size
    head = blocks(key, d[:size * many], True, name)
    if not head:
        return []
    linked = _xor(head, bytes(size) + d[:size * (many - 1)])
    short = len(d) <= many * size                                       # (of a short text the end is here too)

    def like(b):
        x = _unpadded(b, size) if short else b
        return _starts(x[:HEAD], 8 if len(x) < len(b) else 15)
    if like(head):
        return [x for x in [_done(blocks(key, d, True, name), size)] if x]
    # the first block tells which start is the right one
    ivs = [iv for iv in dict.fromkeys(starts) if len(iv) == size and like(_xor(linked[:size], iv) + linked[size:])]
    at = None if ivs else next((n for n in range(size, min(len(linked), 5 * size), size)       # or it is in front of the text, maybe with a salt
                                if _starts((_unpadded(linked, size) if short else linked)[n:n + HEAD])), None)
    if not ivs and at is None:
        return []
    whole = _xor(blocks(key, d, True, name), bytes(size) + d[:-size])
    ivs.sort(key=lambda iv: -len(re.findall(rb'[a-z ]', _xor(whole[:size], iv))))
    return [x for x in ([_done(_xor(whole[:size], iv) + whole[size:], size) for iv in ivs[:3]] if ivs else [_done(whole[at:], size)]) if x]


# Speed: a script has up to twelve encrypted texts, and each is tried with the same keys and starts.
_STREAMS = {}                   # (key, start) -> [(first counter, what it makes of HEAD + 16 zero bytes)]
STREAMS = 4000
_FIRST = _TEXT + bytes(x[0] for x in _FILES)                            # (how a text or file can begin of which only 16 bytes are there: see _starts)


def _streams(key, iv):
    known = _STREAMS.get((key, iv))
    if known is None:
        firsts = [_gcm(key, iv)] if len(iv) in (12, 16) else []
        if len(iv) == 16:
            firsts += [iv, _eax(key, iv)]
        elif 8 <= len(iv) < 16:
            firsts += [iv + bytes(16 - len(iv)), iv + bytes(15 - len(iv)) + b'\x01']
        known = [(first, _counted(key, first, bytes(HEAD + 16))) for first in firsts]
        if len(_STREAMS) >= STREAMS:
            _STREAMS.clear()
        _STREAMS[key, iv] = known
    return known


def _streamed(key, d, starts):
    """The same for the ways that work like a stream: CTR, GCM, EAX and CFB."""
    after = {}                                                          # (speed: the first 16 bytes of d or of its rest, encrypted with the key)
    for iv, x in itertools.chain(((v, d) for v in starts), ((d[:n], d[m:]) for n, m in ((12, 12), (16, 16), (16, 32), (12, 28), (8, 8)) if len(d) > m + 8)):
        streams = _streams(key, iv)
        for first, stream in streams:
            some = _xor(x[:HEAD + 16], stream)
            if _starts(some[:HEAD]) or len(x) < HEAD + 16 and _starts(some[:-16]):          # (GCM's mark may be at the end)
                t = _done(_counted(key, first, x))
                if t:
                    return [t]
        if len(iv) == 16:
            own, head = streams[1][1][:16], x[:16]                      # (own: the start itself, encrypted)
            if head not in after:
                after[head] = blocks(key, head.ljust(16, b'\0'), False)
            if _starts(_xor(x[:32], own + after[head])):
                return [t for t in [_done(_xor(x, blocks(key, (iv + x + bytes(16))[:(len(x) + 15) // 16 * 16], False)))] if t]
            if len(x) <= SLOW // 4 and x and own and x[0] ^ own[0] in _FIRST and _starts(_bytewise(key, iv, head)):
                return [t for t in [_done(_bytewise(key, iv, x))] if t]
    return []


def _bytewise(key, iv, x):
    """CFB as .NET and Python's Crypto do it unless told otherwise: a block for every byte."""
    b = iv + x
    return _xor(x, blocks(key, b''.join(b[i:i + 16] for i in range(len(x))), False)[::16])


# Speed: a script is asked for its texts and then for its files, and these take a good part of a second each time. What they gave is kept under
# a check sum of what was asked: the words and salts of a script (passwords, long lists of numbers) do not stay in memory for it.
_MADE = {}


def _once(make, how, word, salt, times):
    at = hashlib.sha256(b'%s %d %d %d ' % (how.encode(), times, len(word), len(salt)) + word)
    at.update(salt)
    at = at.digest()
    key = _MADE.get(at)
    if key is None:
        key = make()
        if len(_MADE) >= 256:
            _MADE.clear()
        _MADE[at] = key
    return key


def _pbkdf2(how, word, salt, times):
    return _once(lambda: hashlib.pbkdf2_hmac(how, word, salt, times, 48), how, word, salt, times)


def _scrypt(word, salt):
    return _once(lambda: hashlib.scrypt(word, salt=salt, n=16384, r=8, p=1, dklen=48), 'scrypt', word, salt, 0)


# ---- what stands in the script

def _forms(s):
    """The bytes that a text can stand for: what base64 or hex say, and its own letters."""
    out = []
    if _HEX.match(s) and len(x := re.sub(r'0x|\\x|[^0-9a-fA-F]', '', s)) % 2 == 0:
        out.append(bytes.fromhex(x))
    if _BASE64.match(s):
        x = re.sub(r'\s', '', s).replace('-', '+').replace('_', '/').rstrip('=')
        if len(x) % 4 != 1:
            try:
                out.append(base64.b64decode(x + '=' * (-len(x) % 4)))
            except (ValueError, binascii.Error):
                pass
    if len(s) <= MOST:
        out.append(s.encode('latin1') if max(s, default=' ') < '\u0100' else s.encode('utf-8', 'replace'))
    return out


def _mixed(s):
    """Whether this can be encrypted data: names, paths and sentences have fewer capitals and digits, and other signs in other places."""
    if _HEX.match(s):
        return True
    if len(max(s[:400].split()[:-1] or ['x' * 16], key=len)) < 16:       # (lines, not words)
        return False
    s = re.sub(r'\s', '', s[:400])
    n, count = len(s), lambda what: len(re.findall(what, s))
    return count('[A-Z]') >= n / 6 and count('[a-z]') >= n / 6 and count('[0-9]') >= (n / 25 if n >= 32 else 1) and count('[+/_-]') <= 2 + n / 10


def _numbers(text):
    out = []
    for m in itertools.islice(_LIST.finditer(text), 40):
        n = [int(x[2:], 16) if x[:2].lower() in ('0x', '&h') else int(x) for x in _ONE.findall(m[0])]
        if max(n) < 256:
            out.append(bytes(n))
    for m in itertools.islice(_RANGE.finditer(text), 20):
        a, z = (int(m[1]), int(m[2]) + 1) if m[1] else (int(m[3]), int(m[4]))
        if z - a in (16, 24, 32) and z <= 256:
            out.append(bytes(range(a, z)))
    return out


def _openssl(word, salt, how):
    d = x = b''
    while len(d) < 48:
        x = how(x + word + salt).digest()
        d += x
    return d[:32], d[32:48]


def _older(word, salt, times):
    """48 bytes as .NET's PasswordDeriveBytes makes them."""
    h = hashlib.sha1(word + salt).digest()
    for _ in range(times - 2):
        h = hashlib.sha1(h).digest()
    return (hashlib.sha1(h).digest() + b''.join(hashlib.sha1(b'%d' % i + h).digest() for i in (1, 2)))[:48]


def _secure(d, keys):
    """PowerShell's SecureString: '2|start|hex' in base64, behind a mark."""
    try:
        _, iv, x = base64.b64decode(d).decode('utf-16-le').split('|')
        iv, x = base64.b64decode(iv), bytes.fromhex(x)
    except (ValueError, binascii.Error):
        return []
    return next(filter(None, (_chained(k, x, [iv]) for k in keys if len(k) in (16, 24, 32))), [])


def _distances(text, low):
    """{a string: how far it is from the next word about encrypting}, and further for (its first six letters,): it may be put together."""
    out, uses, end = {}, [], -1
    for m in _USES.finditer(low):
        if m.start() > end:                                             # (one for every 60 letters is enough)
            uses.append(m.start())
            end = m.start() + 60
            if len(uses) >= 200:
                break
    for i, at in enumerate(uses):
        a, z = max(at - 3000, uses[i - 1] if i else 0), min(at + 3000, uses[i + 1] if i + 1 < len(uses) else len(text))
        for m in _QUOTED.finditer(text, text.rfind('\n', 0, a) + 1 if a - text.rfind('\n', 0, a) < 3000 else a, z):
            s, n = m[1] or m[2] or m[3] or '', max(at - m.end(), m.start() - at, 0)
            for x, n in ((s[:40], n), ((s[:6],), n + 600)):
                out[x] = min(out.get(x, 1 << 30), n)
    return out


_LAST = [None, []]              # the last script and what was in it: it is asked for its texts and then for its files


def opened(text, strings):
    """[bytes] that were encrypted in this script. strings: what the strings in it say, put together as the script does it."""
    which, last = (len(text), hash(text), hash(tuple(strings))), _LAST[:]
    if last[0] != which:
        try:
            last = _LAST[:] = [which, _opened(text, strings)]
        finally:
            _STREAMS.clear()                # (they are of use within one script only, and they are kept under its keys)
    return list(last[1])


def _says(low):
    return any(w in low for w in _WORDS) or 'aes' in low and bool(_AES.search(low))


def may(text):
    """Is there any word or number in this script without which nothing is decrypted? (Speed: most scripts have none.)"""
    low = text.lower()
    return _says(low) or '256' in low or '255' in low or '0xff' in low or 'hff' in low or '0x100' in low


def _opened(text, strings):
    if not may(text):
        return []
    low = text.lower()
    says = _says(low)
    if len(text) > 100_000:                                             # (the data is in the strings)
        text = _LONG.sub(' ', text)
        low = text.lower()
    mixes = bool(_RC4.search(text) and _MIXES.search(text))
    if not says and not mixes:
        return []
    strings = [*strings, *itertools.islice((m[1] for m in _INNER.finditer(text)), 2000), *(m[1] or m[2] for m in itertools.islice(_PASS.finditer(text), 20))]
    strings = [s for s in dict.fromkeys(strings) if len(s) >= 4]
    if _BACK.search(text):
        strings += [s[::-1] for s in strings]
    if len(strings) > 40:                                               # those beside the decrypting first, whatever else stands around
        far = _distances(text, low)
        strings.sort(key=lambda s: 300 if re.search('[\0-\x08\x0e-\x1f\x7f-\x9f]', s[:100])           # (bytes, which the script writes otherwise)
                     else min(far.get(x, 1 << 30) for x in (s[:40], s[:-41:-1], (s[:6],), (s[:-7:-1],))))
    lists = _numbers(text)
    out, datas, small, words = [], [], list(lists), []
    for s in strings:
        f = _forms(s) if len(s) <= 100 or len(s) >= 11 and _mixed(s) else [s.encode('latin1', 'replace')]
        if len(s) <= 100:
            words.append(s)
            small += f
        if len(s) >= 11:
            datas += (f[:1] if len(f) > 1 and _mixed(s) else []) or ([f[-1]] if re.search('[\0-\x08\x0e-\x1f\x7f-\xff]', s[:200]) else [])
    datas = [d[:MOST] for d in dict.fromkeys(datas + [x for x in lists if len(x) >= 8]) if len(d) >= 8 and not _starts(d[:32])]
    streams = bool(re.search(r'(?<![a-z])(?:aes)?(?:gcm|ctr|eax|cfb)8?(?![a-z])|aead', low))
    if not mixes and not streams and 'rc4' not in low:                  # (whole blocks, or Fernet)
        datas = [d for d in datas if len(d) % 8 == 0 or d[:1] == b'\x80']
    datas = sorted(datas, key=len, reverse=True)[:DATAS]
    small = list(dict.fromkeys(small))
    if not datas and not any(s.startswith(_SECURE) for s in strings):
        return []
    work, until = [WORK], time.monotonic() + SECONDS

    def left(n):
        work[0] -= n
        return work[0] > 0 and time.monotonic() < until
    if says:
        real = [x for x in small if len(x) in (16, 24, 32)]
        starts = [bytes(16), bytes(8), *(x for x in small if 8 <= len(x) <= 16)][:STARTS // 2]
        for w in words[:12]:
            b = w.encode('utf-8', 'replace')
            starts += [hashlib.sha1(b).digest()[:16], hashlib.md5(b).digest(), hashlib.sha256(b).digest()[:16], hashlib.sha256(b).hexdigest()[:16].encode()]
        for s in strings:
            if s.startswith(_SECURE):
                out += _secure(s[len(_SECURE):], real[:KEYS])
        pairs = [(k, starts + [k[:16], k[:8]]) for k in real[:KEYS]]    # (key, starts that go with it)
        made = []
        for w in words[:KEYS]:
            b = w.encode('utf-8', 'replace')
            a, m, n = hashlib.sha256(b).digest(), hashlib.md5(b).digest(), hashlib.sha512(b).digest()
            made += [(a, starts + [a[:16], m]), (m, starts + [m]), (a[:16], starts), (n[:32], starts + [n[32:48]]), (m.hex().encode(), starts + [m]), (a.hex()[:32].encode(), starts)]
            made += [(b[:k].ljust(k, b'\0'), starts) for k in (16, 32) if len(b) not in (16, 32)]
        rounds = ROUNDS
        near = sorted(itertools.permutations(range(min(len(words), 16)), 2), key=lambda x: abs(x[0] - x[1]))    # (a word and its salt stand together)
        if 'passwordderivebytes' in low:
            for n in [n for n in dict.fromkeys([*(int(x) for x in re.findall(r'(?<![\w.])\d{1,5}(?![\w.])', text[:100_000])), 100]) if 1 < n <= 10_000][:8]:
                for i, j in near[:12]:
                    for salt in _forms(words[j]):
                        if (rounds := rounds - 4 * n) < 0 or not left(1):
                            break
                        k = _older(words[i].encode('utf-8', 'replace'), salt, n)
                        made += [(k[:32], starts + [k[32:]]), (k[:16], starts)]
        if 'scrypt' in low:
            for i, j in near[:8] if left(1) else ():
                k = _scrypt(words[i].encode('utf-8', 'replace'), words[j].encode('utf-8', 'replace'))
                made += [(k[:32], starts + [k[32:]]), (k[:16], starts)]
        if 'pbkdf2' in low or 'rfc2898' in low:
            times = [n for n in dict.fromkeys([*(int(x) for x in _NUMBER.findall(text[:200_000])), 1000]) if 100 <= n <= 1_000_000][:6]
            hows = [h for h in ('sha1', 'sha256', 'sha512') if h in low] or ['sha1', 'sha256']
            hows += ['sha1'] if 'rfc2898' in low and 'sha1' not in hows else []
            salted = [d[8:16] for d in datas if d[:8] == b'Salted__'][:2]
            times += [10_000] if salted and 10_000 not in times else []
            first = [d[:n] for d in datas[:2] for n in (16, 8)]
            tries = [(w, x) for w in words[:12] for x in salted] + [(words[i], x) for i, j in near for x in _forms(words[j]) if len(x) >= 4] + [(w, x) for w in words[:12] for x in [*lists[:4], *first]]
            for n, (w, salt), how in itertools.product(times, dict.fromkeys(tries), hows):
                if (rounds := rounds - 2 * n) < 0 or not left(1):
                    break
                k = _pbkdf2(how, w.encode('utf-8', 'replace'), bytes(salt), n)
                made += [(k[:32], starts + [k[32:]]), (k[:16], starts + [k[16:32]])]
        for i, d in enumerate(datas):
            rest = work[0] - max(work[0], 0) // (len(datas) - i)            # (what the others may still use)
            if d[:1] == b'\x80' and len(d) >= 73 and (len(d) - 57) % 16 == 0:                    # Fernet
                hit = next(filter(None, (_chained(k[16:], d[25:-32], [d[9:25]]) for k in [*real[:KEYS], *(k for k, _ in made)] if len(k) == 32)), None)
                if hit:
                    out += hit
                    continue
            ways = iter([*pairs, *made])
            if d[:8] == b'Salted__':
                own = [_openssl(w.encode(), d[8:16], how) for w in words[:KEYS] for how in (hashlib.md5, hashlib.sha256)]
                ways = itertools.chain(((k, [iv]) for k, iv in own), ways)
            for k, iv in ways:
                if not left(1 + len(iv) // 8) or work[0] < rest:
                    break
                x = d[16:] if d[:8] == b'Salted__' else d
                if not _of_windows('AES'):
                    x = x[:SLOW]
                hit = _chained(k, x, iv) if len(k) in (16, 24, 32) else None
                if not hit and len(k) == 24:
                    hit = _chained(k, x, iv, '3DES')
                if not hit and streams and (k, iv) in pairs and left(4 * len(iv)):
                    hit = _streamed(k, x, iv)
                if hit:
                    out += hit
                    break
    if mixes or 'rc4' in low:
        for d in datas:
            for k in small[:KEYS]:
                if 3 <= len(k) <= 256 and k != d and left(4) and _starts(rc4(k, d[:HEAD])):
                    hit = _done(rc4(k, d[:4 * SLOW]))
                    if hit:
                        out.append(hit)
                        break
    return list(dict.fromkeys(filter(None, out)))
