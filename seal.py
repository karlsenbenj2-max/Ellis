# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Riza Karlsen
"""Notices when one of Ellis's own files was changed by something other than Ellis.

Ellis keeps a few small files that decide what it stays quiet about: the allow list, the settings, the list of files
the user restored, and what is remembered about files already found clean (each record of that with a seal of its own). Any program running as the user can write to them.
Each time Ellis writes one of them it also writes "<file>.seal": a keyed fingerprint (HMAC-SHA256) of the content. The
key is 32 random bytes kept in the data folder, encrypted by Windows for this user account (DPAPI). When Ellis reads
the file back and the fingerprint does not fit, the file was changed outside Ellis, and the caller decides what to do.

What this does and does not give: an edit made with a text editor, a script or a copied-in file is noticed. A program
that runs as the user and was written to attack Ellis can ask Windows for the key, as with anything else kept for the
user without a password, and while Ellis is closed it can delete the key and every seal, which looks the same as a
first start. An Ellis that is running knows better, and writes a deleted key back. So this raises the bar; it is not a
lock.

Off unless a program switches it on (ENABLED): the app and ellis-scan do, on Windows only. The seal file keeps the
fingerprints of the new version and of the one still on disk, and is written before the file is swapped in, so another Ellis process reading
at that moment, or a crash between the two writes, does not look like a change. A key or a seal that another program
has open says nothing about the file: that is BUSY, never CHANGED, and nothing is moved, replaced or saved over.

told.json (protect.told_add) is sealed too, but is in neither list below: files in those are taken over as they stand when there
is no seal yet, and a list of what Ellis need not say again must never be. Without a good seal it counts as empty."""
import base64
import hashlib
import hmac
import os
import threading
import time

ENABLED = False
KEY_NAME = '.seal-key'
PREFIX = 'dpapi:'
FILES = ('settings.json', 'allowed.json', 'restored.json')     # sealed since sealing began
LATE = ('gatekeeper.json', 'threat-lists.json')                                   # sealed only since later versions
LATE_NAME = '.seal-lists'                       # says that these have been taken over as well, see late_state()
SEAL_LINES = 8                                  # fingerprints kept at most; more than two only after failed swaps
OK, CHANGED, UNSEALED, BUSY = 'ok', 'changed', 'unsealed', 'busy'
EVENTS = []                                     # (path, what was done about it), for the app to tell the user once
_key = {}
_late = set()                                   # folders in which this process knows that LATE has been taken over
_keep_lock = threading.Lock()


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


def write_synced(path, data):
    """Writes bytes so that they are really on the disk before the file is swapped in. Without it a power cut can keep
    the new name and lose the contents, and the version before is gone by then."""
    with open(path, 'wb') as f:
        f.write(data)
        f.flush()
        os.fsync(f.fileno())


def again(fn, wait):
    """fn(), repeated for `wait` seconds while another program has the file open. FileNotFoundError is not repeated."""
    end = time.monotonic() + wait
    while True:
        try:
            return fn()
        except FileNotFoundError:
            raise
        except OSError:
            if time.monotonic() >= end:
                raise
            time.sleep(0.05)


def _bytes_of(path):
    with open(path, 'rb') as f:
        return f.read()


def _swap_in(path, text, wait):
    """Writes a key or a seal whole. OSError: the one from before is still there."""
    tmp = path + '.tmp'

    def write():
        write_synced(tmp, text.encode('ascii'))
        os.replace(tmp, path)
    try:
        again(write, wait)
    except OSError:
        try:
            os.remove(tmp)
        except OSError:
            pass
        raise


def _key_for(folder, create, wait=2.0):
    """The key kept in this data folder, or None. It is made only when Ellis first writes a sealed file. OSError: there
    is a key, but another program has it open. It is then never replaced: every seal made with it would be lost."""
    if folder in _key:
        _keep_key(folder)
        return _key[folder]
    p = os.path.join(folder, KEY_NAME)
    key, first = None, False
    try:
        text = read_own(p, wait).strip()
    except FileNotFoundError:
        text, first = '', True
    except ValueError:
        text = ''
    try:
        if text.startswith(PREFIX):
            key = _dpapi(base64.b64decode(text[len(PREFIX):]), False)
            if len(key) != 32:
                key = None
    except (OSError, ValueError):           # damaged, or from another PC or account
        key = None
    if key is None and create:              # none yet, or one this account cannot read: start again with a new one
        key = os.urandom(32)
        try:
            text = PREFIX + base64.b64encode(_dpapi(key, True)).decode('ascii')
        except OSError:
            return None                     # Windows cannot encrypt for this account: Ellis goes on without seals
        try:
            _swap_in(p, text, wait)
        except OSError:
            if not first:
                raise
            key = None
        if key is not None and first:
            _take_over(folder, key)
            _late_done(folder, key, wait)
    if key is not None:
        _key[folder] = key
    return key


def _keep_key(folder):
    """Writes the key file back when it was deleted while Ellis runs. Otherwise the next start would make a new key, and
    every list the user has would look changed. A key another Ellis has made meanwhile is left alone."""
    p = os.path.join(folder, KEY_NAME)
    if os.path.exists(p):
        return
    tmp = f'{p}.{os.getpid()}.tmp'
    with _keep_lock:
        try:
            write_synced(tmp, (PREFIX + base64.b64encode(_dpapi(_key[folder], True)).decode('ascii')).encode('ascii'))
            os.rename(tmp, p)                   # not replace: Windows refuses this when there is one again
        except OSError:                         # tried again at the next look
            try:
                os.remove(tmp)
            except OSError:
                pass


def key_for_rows(folder):
    """The key for a file whose records each carry a seal of their own (remembered.py). Without seals one that everybody knows: then
    it only shows damage. None: another program has the key open."""
    if not active():
        return b'no seals'
    try:
        return _key_for(folder, True) or b'no seals'
    except OSError:
        return None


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
            _swap_in(path + '.seal', _mac(key, again(lambda: _bytes_of(path), 1.0)) + '\n', 1.0)
        except OSError:
            pass


def _late_mark(key):
    return _mac(key, b'sealed since later versions: ' + ', '.join(LATE).encode('ascii'))


def _late_done(folder, key, wait=1.0):
    """Seals the files of LATE that have no seal yet, as they stand, and notes that this was done."""
    try:
        for name in LATE:
            path = os.path.join(folder, name)
            if os.path.exists(path) and not os.path.exists(path + '.seal'):
                _swap_in(path + '.seal', _mac(key, again(lambda: _bytes_of(path), wait)) + '\n', wait)
        _swap_in(os.path.join(folder, LATE_NAME), _late_mark(key) + '\n', wait)
        _late.add(folder)
    except OSError:
        pass                                    # at the next start, then


def _late_begun(folder, key, wait):
    try:
        there = read_own(os.path.join(folder, LATE_NAME), wait).strip() == _late_mark(key)
    except (FileNotFoundError, ValueError):
        there = False
    if there:
        _late.add(folder)
    return there


def keep():
    """Call now and then while Ellis runs: puts back the key and the note of LATE_NAME when something deleted them."""
    if not active():
        return
    for folder, key in list(_key.items()):
        _keep_key(folder)
        try:
            if folder in _late and not _late_begun(folder, key, 0):
                _swap_in(os.path.join(folder, LATE_NAME), _late_mark(key) + '\n', 0)
        except OSError:
            pass


def take_over_late(folder):
    """Call once at every start. The first start of a version that knows this takes the lists of LATE as they are."""
    if not active():
        return
    try:
        key = _key_for(folder, True)
        if key is not None and not _late_begun(folder, key, 1.0):
            _late_done(folder, key)
    except OSError:
        pass


def late_state(path, wait=0.5):
    """check() for a file of LATE. One without a seal is UNSEALED (taken as it is) only until take_over_late() has run
    in this folder. After that a missing seal means CHANGED, as for every other file: otherwise deleting the seal
    would be enough to make Ellis believe any list. This process remembers it, so deleting the note is no help."""
    if not active() or not os.path.exists(path) or os.path.exists(path + '.seal'):
        return check(path, wait)
    folder = os.path.dirname(path)
    try:
        key = _key_for(folder, False, wait)
        if key is None or folder not in _late and not _late_begun(folder, key, wait):
            return UNSEALED
    except OSError:
        return BUSY
    return check(path, wait)


def _read_seal(path, wait):
    """The fingerprints, or None when there is no seal or a damaged one. OSError: another program has it open."""
    try:
        return [x for x in read_own(path + '.seal', wait).split() if len(x) == 64][:SEAL_LINES]
    except (FileNotFoundError, ValueError):
        return None


def about_to_write(path, data, wait=2.0):
    """Call with the exact bytes (or text, written as UTF-8) just before the file is swapped in. OSError: the
    fingerprint could not be saved. The file must then not be swapped in: at the next start it would look as if
    something else had changed it."""
    if not active():
        return
    try:
        _seal_for(path, data, wait)
    except OSError as e:
        raise OSError(f'another program has {os.path.basename(path)}.seal or {KEY_NAME} open, or it cannot be written '
                      f'({e.strerror or e}). Try again in a moment') from e


def _seal_for(path, data, wait):
    key = _key_for(os.path.dirname(path), True, wait)
    if key is None:
        return
    if isinstance(data, str):
        data = data.encode('utf-8')
    new = _mac(key, data)
    # The second line must fit the file that is there now. That is not always the seal's first line: when the last swap
    # failed (another program had the file open), the file is still the version before it.
    old = _read_seal(path, wait) or []
    try:
        there = _mac(key, _bytes_of(path))
        old = [there] if there in old else old[:1]
    except FileNotFoundError:
        old = old[:1]
    except OSError:
        pass                                    # it cannot be read now, so any of them may be the one that fits
    lines = [new] + [x for x in old if x != new]
    _swap_in(path + '.seal', '\n'.join(lines[:SEAL_LINES]) + '\n', wait)


def seal_now(path):
    """Seals the file as it is on disk (a file from before sealing began, or one the user has accepted)."""
    try:
        with open(path, 'rb') as f:
            about_to_write(path, f.read())
    except OSError:
        pass


def check(path, wait=0.5):
    """OK: the file is as Ellis wrote it, or there is no file. UNSEALED: sealing has not begun in this folder (first
    start of a version that seals), so there is nothing to compare with. CHANGED: it differs from what Ellis wrote, or
    its seal is gone although sealing had begun. BUSY: another program has the file, its seal or the key open, also
    after `wait` seconds, so it is not known. The caller must not trust a list then, move it away or save over it,
    and not say that it was changed."""
    if not active() or not os.path.exists(path):
        return OK
    folder = os.path.dirname(path)
    if folder not in _key and not os.path.exists(os.path.join(folder, KEY_NAME)):
        return UNSEALED                         # (deleted while Ellis runs: the key is still known, see _keep_key)
    try:
        key = _key_for(folder, False, wait)
        if key is None:
            return CHANGED                      # the key is no use (copied from another PC or account, or damaged)
        for attempt in range(2):
            mac = _mac(key, again(lambda: _bytes_of(path), wait))
            if mac in (_read_seal(path, wait) or []):
                return OK
            if attempt == 0:
                time.sleep(0.15)                # another Ellis process may be in the middle of writing it
    except FileNotFoundError:
        return OK                               # gone meanwhile
    except OSError:
        return BUSY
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
    def read():
        with open(path, encoding='utf-8-sig') as f:
            return f.read()
    return again(read, wait)


def note(path, what):
    EVENTS.append((path, what))


def take_events():
    out = EVENTS[:]
    del EVENTS[:]
    return out
