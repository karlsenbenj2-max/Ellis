# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Riza Karlsen
"""Notices when one of Ellis's own files was changed by something other than Ellis.

Ellis keeps a few small files that decide what it stays quiet about: the allow list, the settings, the list of files
the user restored, and the cache of files already found clean. Any program running as the user can write to them.
Each time Ellis writes one of them it also writes "<file>.seal": a keyed fingerprint (HMAC-SHA256) of the content. The
key is 32 random bytes kept in the data folder, encrypted by Windows for this user account (DPAPI). When Ellis reads
the file back and the fingerprint does not fit, the file was changed outside Ellis, and the caller decides what to do.

What this does and does not give: an edit made with a text editor, a script or a copied-in file is noticed. A program
that runs as the user and was written to attack Ellis can ask Windows for the key, as with anything else kept for the
user without a password, and it can delete the key and every seal, which looks the same as a first start. So this
raises the bar; it is not a lock.

Off unless a program switches it on (ENABLED): the app and ellis-scan do, on Windows only. The seal file keeps the
fingerprints of the new version and of the one still on disk, and is written before the file is swapped in, so another Ellis process reading
at that moment, or a crash between the two writes, does not look like a change."""
import base64
import hashlib
import hmac
import os
import time

ENABLED = False
KEY_NAME = '.seal-key'
PREFIX = 'dpapi:'
FILES = ('settings.json', 'allowed.json', 'restored.json', 'scan-cache.json')     # every file Ellis seals
SEAL_LINES = 8                                  # fingerprints kept at most; more than two only after failed swaps
OK, CHANGED, UNSEALED = 'ok', 'changed', 'unsealed'
EVENTS = []                                     # (path, what was done about it), for the app to tell the user once
_key = {}


def active():
    return ENABLED and os.name == 'nt'


def _dpapi(data, encrypt):
    import ctypes
    from ctypes import wintypes

    class Blob(ctypes.Structure):
        _fields_ = [('cbData', wintypes.DWORD), ('pbData', ctypes.POINTER(ctypes.c_char))]

    crypt32, k32 = ctypes.WinDLL('crypt32'), ctypes.WinDLL('kernel32')
    k32.LocalFree.argtypes = [ctypes.c_void_p]
    buf = ctypes.create_string_buffer(data, len(data))
    ent = ctypes.create_string_buffer(b'Ellis seal', 10)
    blob_in = Blob(len(data), ctypes.cast(buf, ctypes.POINTER(ctypes.c_char)))
    entropy = Blob(10, ctypes.cast(ent, ctypes.POINTER(ctypes.c_char)))
    out = Blob()
    fn = crypt32.CryptProtectData if encrypt else crypt32.CryptUnprotectData
    if not fn(ctypes.byref(blob_in), None, ctypes.byref(entropy), None, None, 0x1, ctypes.byref(out)):
        raise OSError(ctypes.GetLastError(), 'DPAPI failed')
    try:
        return ctypes.string_at(out.pbData, out.cbData)
    finally:
        k32.LocalFree(ctypes.cast(out.pbData, ctypes.c_void_p))


def _key_for(folder, create):
    """The key kept in this data folder, or None. It is made only when Ellis first writes a sealed file."""
    if folder in _key:
        return _key[folder]
    p = os.path.join(folder, KEY_NAME)
    key = None
    try:
        with open(p, encoding='ascii') as f:
            text = f.read().strip()
        if text.startswith(PREFIX):
            key = _dpapi(base64.b64decode(text[len(PREFIX):]), False)
            if len(key) != 32:
                key = None
    except (OSError, ValueError):
        key = None
    if key is None and create:              # none yet, or one this account cannot read: start again with a new one
        first = not os.path.exists(p)
        try:
            key = os.urandom(32)
            tmp = p + '.tmp'
            with open(tmp, 'w', encoding='ascii') as f:
                f.write(PREFIX + base64.b64encode(_dpapi(key, True)).decode('ascii'))
            os.replace(tmp, p)
        except OSError:
            key = None
        if key is not None and first:
            _take_over(folder, key)
    if key is not None:
        _key[folder] = key
    return key


def _mac(key, data):
    return hmac.new(key, data, hashlib.sha256).hexdigest()


def _take_over(folder, key):
    """Sealing begins in this folder: every file from before it is sealed as it stands, all at once. Without this the
    first file read made the key, and the others then looked as if their seals had been deleted (1.4.0 set the allow
    list and the restored list aside on the first start after an upgrade)."""
    for name in FILES:
        path = os.path.join(folder, name)
        if os.path.exists(path + '.seal'):
            continue
        try:
            with open(path, 'rb') as f:
                mac = _mac(key, f.read())
            with open(path + '.seal.tmp', 'w', encoding='ascii') as f:
                f.write(mac + '\n')
            os.replace(path + '.seal.tmp', path + '.seal')
        except OSError:
            pass


def _read_seal(path):
    try:
        with open(path + '.seal', encoding='ascii') as f:
            return [x for x in f.read().split() if len(x) == 64][:SEAL_LINES]
    except (OSError, ValueError):
        return None


def about_to_write(path, data):
    """Call with the exact bytes (or text, written as UTF-8) just before the file is swapped in."""
    if not active():
        return
    key = _key_for(os.path.dirname(path), True)
    if key is None:
        return
    if isinstance(data, str):
        data = data.encode('utf-8')
    new = _mac(key, data)
    # The second line must fit the file that is there now. That is not always the seal's first line: when the last swap
    # failed (another program had the file open), the file is still the version before it.
    old = _read_seal(path) or []
    try:
        with open(path, 'rb') as f:
            there = _mac(key, f.read())
        old = [there] if there in old else old[:1]
    except FileNotFoundError:
        old = old[:1]
    except OSError:
        pass                                    # it cannot be read now, so any of them may be the one that fits
    lines = [new] + [x for x in old if x != new]
    try:
        tmp = path + '.seal.tmp'
        with open(tmp, 'w', encoding='ascii') as f:
            f.write('\n'.join(lines[:SEAL_LINES]) + '\n')
        os.replace(tmp, path + '.seal')
    except OSError:
        pass


def seal_now(path):
    """Seals the file as it is on disk (a file from before sealing began, or one the user has accepted)."""
    try:
        with open(path, 'rb') as f:
            about_to_write(path, f.read())
    except OSError:
        pass


def check(path):
    """OK: the file is as Ellis wrote it, or there is no file. UNSEALED: sealing has not begun in this folder (first
    start of a version that seals), so there is nothing to compare with. CHANGED: it differs from what Ellis wrote, or
    its seal is gone although sealing had begun."""
    if not active() or not os.path.exists(path):
        return OK
    folder = os.path.dirname(path)
    if not os.path.exists(os.path.join(folder, KEY_NAME)):
        return UNSEALED
    key = _key_for(folder, False)
    if key is None:
        return CHANGED                          # the key cannot be read (copied from another PC or account, or damaged)
    for attempt in range(2):
        try:
            with open(path, 'rb') as f:
                mac = _mac(key, f.read())
        except OSError:
            return OK                           # unreadable right now: the caller's own reading will deal with it
        if mac in (_read_seal(path) or []):
            return OK
        if attempt == 0:
            time.sleep(0.15)                    # another Ellis process may be in the middle of writing it
    return CHANGED


def set_aside(path):
    """Moves a changed file out of use, next to where it was, and returns the new path (None if that failed)."""
    dest = f'{path}.changed-{time.strftime("%Y%m%d-%H%M%S")}'
    try:
        os.replace(path, dest)
    except OSError:
        return None
    try:
        os.remove(path + '.seal')
    except OSError:
        pass
    return dest


def read_own(path, wait=2.0):
    """The text of one of Ellis's own files. A backup or another antivirus may have it open for a moment, so an open
    that fails is repeated for `wait` seconds. FileNotFoundError: there is none. Any other OSError: it is there but
    cannot be read now, so the caller must not treat it as empty, and above all not save over it. A mark in front of
    the text, as Notepad and PowerShell can put there, is not part of it."""
    end = time.monotonic() + wait
    while True:
        try:
            with open(path, encoding='utf-8-sig') as f:
                return f.read()
        except FileNotFoundError:
            raise
        except OSError:
            if time.monotonic() >= end:
                raise
            time.sleep(0.1)


def note(path, what):
    EVENTS.append((path, what))


def take_events():
    out = EVENTS[:]
    del EVENTS[:]
    return out
