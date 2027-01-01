# SPDX-FileCopyrightText: 2026 Riza Karlsen
# SPDX-License-Identifier: GPL-3.0-or-later
"""Looks for a newer Ellis on the official GitHub releases page, and downloads a verified installer.

Nothing here runs on its own: the app calls check() when you click "Check for updates" or when you turned automatic
checks on, and download() only after that. Only GitHub is contacted, over HTTPS with certificate checks. It sees
the request (your internet address and "Ellis-updater"), nothing about your files.

An installer is used only when:
- it is named exactly Ellis-Setup-<version>.exe and comes from this repository's release for that version, and
- its SHA-256 matches the line for it in that release's SHA256.txt (written and checked by the release build).
Anything else is refused and the partial download is deleted."""
import errno
import hashlib
import http.client
import json
import os
import re
import shutil
import ssl
import tempfile
import time
import urllib.error
import urllib.request

REPO = 'karlsenbenj2-max/Ellis'
API_LATEST = f'https://api.github.com/repos/{REPO}/releases/latest'
DOWNLOAD_PREFIX = f'https://github.com/{REPO}/releases/download/'
RELEASE_PAGE = f'https://github.com/{REPO}/releases/tag/'
USER_AGENT = 'Ellis-updater'
NOTES_MARKER = '<!-- ellis-download -->'      # the release build appends download steps after this line
MAX_API = 2 * 2**20
MAX_SUMS = 64 * 1024
MAX_SETUP = 400 * 2**20
MODEL_NAME = 'aegis_model.json'
MAX_MODEL = 64 * 2**20
_VERSION = re.compile(r'^v?(\d{1,4})\.(\d{1,4})\.(\d{1,4})$')


CUT_SHORT = 'The download was cut short. Check your connection and try again.'
NO_ROOM = 'There is not enough free space on the disk for the new installer. Free some space, then try again.'


WAITS = (2, 5, 10, 20)                        # seconds before a download that broke off goes on, each time


class UpdateError(Exception):
    """A plain-words reason the check or download could not be completed."""


def _full(e):
    """Did Windows say that the disk is full?"""
    return getattr(e, 'errno', None) == errno.ENOSPC or getattr(e, 'winerror', None) in (39, 112)


def parse_version(v):
    m = _VERSION.match(str(v or '').strip())
    return tuple(int(x) for x in m.groups()) if m else None


# From 5.0 on every generation is called after a gemstone, a harder one each time. (The same list is in Inst.cs. The next ones are in it
# so that this Ellis can already name them when they are out. Versions up to 1.8.15 are told by their number.)
NAMES = {5: 'Topaz', 6: 'Sapphire', 7: 'Diamond'}


def called(v):
    """What a version is called where a person reads it: 5.0.0 is "Topaz 5.0", 5.1.2 is "Topaz 5.1.2". Anything else stays as it is."""
    n = parse_version(v)
    return f'{NAMES[n[0]]} {n[0]}.{n[1]}' + (f'.{n[2]}' if n[2] else '') if n and n[0] in NAMES else str(v)


def is_newer(latest, current):
    a, b = parse_version(latest), parse_version(current)
    return bool(a and b and a > b)


def _open(url, accept, timeout=30, start=0):
    import engine as E                          # its HTTPS opener: certificate checks on, https-only redirects
    req = urllib.request.Request(url, headers={'User-Agent': USER_AGENT, 'Accept': accept})
    if start:                                   # the rest of a download that was cut off
        req.add_header('Range', f'bytes={start}-')
    return E._open_https(req, timeout=timeout)


def _get(url, limit, accept):
    import engine as E
    with _open(url, accept) as r:
        data = E.read_steady(r, limit + 1)
        total = int(r.headers.get('Content-Length') or 0)
    if len(data) > limit:
        raise UpdateError('GitHub sent more data than expected.')
    if len(data) < total:                       # read(n) does not complain about a connection that ended early
        raise UpdateError(CUT_SHORT)
    return data


def release_notes(body):
    text = str(body or '').split(NOTES_MARKER)[0].strip()
    return text[:4000]


def parse_release(rel, current):
    """The facts we need from GitHub's "latest release" answer. Raises UpdateError on anything unexpected."""
    if not isinstance(rel, dict):
        raise UpdateError('GitHub sent an answer Ellis did not understand.')
    ver = parse_version(rel.get('tag_name'))
    if not ver or rel.get('draft') or rel.get('prerelease'):
        raise UpdateError('The latest release does not have a normal version number.')
    v = '.'.join(str(x) for x in ver)
    folder = f'{DOWNLOAD_PREFIX}v{v}/'
    assets = {}
    for a in rel.get('assets') or []:
        if isinstance(a, dict) and isinstance(a.get('name'), str):
            assets[a['name']] = str(a.get('browser_download_url') or '')
    name = f'Ellis-Setup-{v}.exe'
    setup = None
    if name in assets and 'SHA256.txt' in assets:
        for u in (assets[name], assets['SHA256.txt']):
            if u != folder + u.rsplit('/', 1)[-1]:
                raise UpdateError('A download link in the latest release points somewhere unexpected.')
        setup = {'name': name, 'url': assets[name], 'sums': assets['SHA256.txt']}
    model = None
    if MODEL_NAME in assets and 'SHA256.txt' in assets:
        if assets[MODEL_NAME] != folder + MODEL_NAME:
            raise UpdateError('A download link in the latest release points somewhere unexpected.')
        model = {'url': assets[MODEL_NAME], 'sums': assets['SHA256.txt']}
    return {'ok': True, 'current': current, 'latest': v, 'newer': is_newer(v, current),
            'notes': release_notes(rel.get('body')), 'page': RELEASE_PAGE + 'v' + v, 'setup': setup, 'model': model}


def check(current):
    """Asks GitHub for the latest release. Returns parse_release()'s dict, or {'ok': False, 'error': ...}."""
    try:
        rel = json.loads(_get(API_LATEST, MAX_API, 'application/vnd.github+json').decode('utf-8'))
        return parse_release(rel, current)
    except UpdateError as e:
        return {'ok': False, 'error': str(e)}
    except urllib.error.HTTPError as e:
        return {'ok': False, 'error': 'GitHub is limiting requests right now. Try again in an hour.' if e.code in (403, 429)
                else f'GitHub answered with an error ({e.code}).'}
    except (OSError, ValueError, http.client.HTTPException) as e:       # the last: an answer that was cut short
        if any(isinstance(x, ssl.SSLCertVerificationError) for x in (e, getattr(e, 'reason', None))):
            return {'ok': False, 'error': "Ellis got through, but could not verify GitHub's certificate, so it did not go on. "
                                          "Check this computer's date and time. Missing root certificates, or a network or "
                                          'security program that opens secure connections, can also cause this.'}
        return {'ok': False, 'error': f'Could not reach GitHub ({e.__class__.__name__}). Check your connection.'}


def expected_hash(sums_text, name):
    """The SHA-256 SHA256.txt gives for `name`, or None."""
    for line in str(sums_text).splitlines():
        parts = line.strip().split()
        if len(parts) == 2 and parts[1].lstrip('*') == name and re.fullmatch(r'[0-9a-fA-F]{64}', parts[0]):
            return parts[0].lower()
    return None


def _receive(url, f, progress, cancel):
    """The installer into the open file f; returns its SHA-256. A connection that breaks off is taken up again where it stopped,
    a few times: on a bad one a large file would otherwise never arrive whole. (What the parts add up to is checked by
    its SHA-256.)"""
    import engine as E
    h, done = hashlib.sha256(), 0
    for wait in (*WAITS, None):
        try:
            with _open(url, 'application/octet-stream', timeout=60, **({'start': done} if done else {})) as r:
                if done and getattr(r, 'status', 200) != 206:       # the whole file again
                    f.seek(0)
                    f.truncate()
                    h, done = hashlib.sha256(), 0
                total = done + int(r.headers.get('Content-Length') or 0)
                if total > MAX_SETUP:
                    raise UpdateError('The installer is larger than expected.')
                since, had = time.monotonic(), done
                while True:
                    if cancel is not None and cancel():
                        raise UpdateError('The download was cancelled.')
                    chunk = r.read1(1 << 20)
                    if not chunk:
                        break
                    done += len(chunk)
                    if done > MAX_SETUP:
                        raise UpdateError('The installer is larger than expected.')
                    h.update(chunk)
                    f.write(chunk)
                    if progress:
                        progress(done, total)
                    if time.monotonic() - since > E.SLOWEST[1]:
                        if done - had < E.SLOWEST[0]:
                            raise TimeoutError('the connection is too slow')
                        since, had = time.monotonic(), done
            if done >= total:
                return h.hexdigest()
            why = UpdateError(CUT_SHORT)           # not a changed file: only part of it arrived
        except urllib.error.HTTPError:
            raise                                   # an answer, not a bad connection
        except (OSError, http.client.HTTPException) as e:
            if _full(e):
                raise
            why = e
        if wait is None or not done:               # nothing came at all: no connection, and no reason to keep anyone waiting
            raise why
        end = time.monotonic() + wait
        while time.monotonic() < end:
            if cancel is not None and cancel():
                raise UpdateError('The download was cancelled.')
            time.sleep(min(0.25, wait))


def download(info, dest_root, progress=None, cancel=None):
    """Downloads the installer named in check()'s result into a new folder under dest_root, and returns its path once
    its SHA-256 matches SHA256.txt. Raises UpdateError (and leaves nothing behind) otherwise."""
    setup = (info or {}).get('setup')
    if not setup:
        raise UpdateError('The latest release has no Windows installer to download.')
    try:
        sums = _get(setup['sums'], MAX_SUMS, 'text/plain').decode('utf-8', 'replace')
    except (OSError, ValueError, http.client.HTTPException) as e:
        raise UpdateError(f'The download failed ({e.__class__.__name__}). Check your connection and try again.') from e
    want = expected_hash(sums, setup['name'])
    if not want:
        raise UpdateError("The release's SHA256.txt does not list the installer, so it can't be checked.")
    try:
        os.makedirs(dest_root, exist_ok=True)
        folder = tempfile.mkdtemp(prefix='update-', dir=dest_root)
    except OSError as e:
        raise UpdateError(NO_ROOM if _full(e) else f'The folder for the download could not be made: {e.strerror or e}') from e
    path = os.path.join(folder, setup['name'])
    ok = False
    try:
        with open(path, 'wb') as f:
            got = _receive(setup['url'], f, progress, cancel)
        if got != want:
            raise UpdateError('The downloaded installer did not match its published SHA-256, so it was deleted.')
        with open(path, 'rb') as f:
            if f.read(2) != b'MZ':
                raise UpdateError('The download is not a Windows program, so it was deleted.')
        info['sha256'] = want                    # for launch(), which checks the file again right before it starts
        ok = True
        return path
    except (OSError, ValueError, http.client.HTTPException) as e:       # UpdateError is neither, so it passes straight through
        if _full(e):
            raise UpdateError(NO_ROOM) from e
        raise UpdateError(f'The download failed ({e.__class__.__name__}). Check your connection and try again.') from e
    finally:
        if not ok:
            shutil.rmtree(folder, ignore_errors=True)


def launch(path, sha256, args=()):
    """Starts the downloaded installer, after checking its SHA-256 once more. The file is held open so that nothing
    can write to it, replace it or delete it between that check and the moment Windows has loaded it: its folder can be
    written to by any program of this user."""
    import ctypes
    import msvcrt
    import subprocess
    from ctypes import wintypes
    k32 = ctypes.WinDLL('kernel32', use_last_error=True)
    k32.CreateFileW.argtypes = [wintypes.LPCWSTR, wintypes.DWORD, wintypes.DWORD, ctypes.c_void_p, wintypes.DWORD,
                                wintypes.DWORD, wintypes.HANDLE]
    k32.CreateFileW.restype = wintypes.HANDLE
    h = k32.CreateFileW(path, 0x80000000, 0x1, None, 3, 0, None)          # read; others may only read
    if not h or h == wintypes.HANDLE(-1).value:
        raise UpdateError('The downloaded installer could not be opened. Try again.')
    with os.fdopen(msvcrt.open_osfhandle(h, os.O_RDONLY | os.O_BINARY), 'rb') as f:
        if hashlib.file_digest(f, 'sha256').hexdigest() != sha256:
            raise UpdateError('The downloaded installer was changed after it was checked, so it was not started.')
        return subprocess.Popen([path, *args], cwd=os.path.dirname(path), close_fds=True)


def clean(dest_root, older=0):
    """Removes earlier downloaded installers (they are only needed while Setup runs; the file of one that still runs stays).
    older: only those from at least so many seconds ago."""
    try:
        for n in os.listdir(dest_root):
            p = os.path.join(dest_root, n)
            if n.startswith('update-') and not (older and time.time() - os.stat(p).st_mtime < older):
                shutil.rmtree(p, ignore_errors=True)
    except OSError:
        pass


def update_model(info, models_dir, current_sha):
    """A newer Aegis model on its own, without a new version of Ellis. Downloads the release's aegis_model.json only
    if SHA256.txt lists a different one, checks the SHA-256, and keeps it only if it loads as a model for this
    version of Ellis and is newer than the one in use (aegis.install_model). Returns
    {'ok': True, 'updated': bool} or {'ok': False, 'error': ...}."""
    import aegis
    model = (info or {}).get('model')
    if not model:
        return {'ok': True, 'updated': False}
    try:
        want = expected_hash(_get(model['sums'], MAX_SUMS, 'text/plain').decode('utf-8', 'replace'), MODEL_NAME)
        if not want:
            return {'ok': False, 'error': "The release's SHA256.txt does not list the model."}
        if want == current_sha:
            return {'ok': True, 'updated': False}
        blob = _get(model['url'], MAX_MODEL, 'application/octet-stream')
        if hashlib.sha256(blob).hexdigest() != want:
            return {'ok': False, 'error': 'The downloaded model did not match its published SHA-256.'}
        try:
            why = aegis.install_model(blob, want, models_dir)
        except OSError as e:
            return {'ok': False, 'error': f'The new model could not be saved: {e.strerror or e}'}
        return {'ok': True, 'updated': True} if why is None else {'ok': True, 'updated': False, 'note': why}
    except UpdateError as e:
        return {'ok': False, 'error': str(e)}
    except (OSError, ValueError, http.client.HTTPException) as e:
        return {'ok': False, 'error': f'Could not download the model ({e.__class__.__name__}).'}
