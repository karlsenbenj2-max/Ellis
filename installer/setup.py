# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Riza Karlsen
"""Ellis Setup: a per-user installer with a pywebview wizard.

    Ellis-Setup-1.8.11.exe                       wizard
    Ellis-Setup-1.8.11.exe --silent --accept-terms [--dir PATH] [--no-shortcuts] [--no-register]
                               [--desktop-shortcut] [--autostart] [--launch]

The wizard installs only after the user ticks that they accept TERMS.md (terms of use and disclaimer). A silent install
needs --accept-terms, which states that whoever runs it has read and accepts those terms.

--update [--launch] is how Ellis installs an update it downloaded and verified. It installs silently over the current
install only when this computer's agreement record shows the rules of this version (same terms version) were
already agreed to. Otherwise it opens the wizard, so new or changed rules are always shown and agreed to first.

--silent installs with the defaults (Start-menu shortcut, no desktop shortcut, no start-up entry),
closing a running Ellis from the target folder if needed. --no-register skips the registry
and shortcuts entirely (for test installs into a scratch folder). Exit code 0 = installed,
1 = failed, 2 = bad arguments, 3 = another Setup is running. A log goes to %TEMP%\\Ellis-setup.log.

Not frozen (python installer/setup.py), the payload is read from build/payload.zip or --payload.
"""
import argparse
import os
import re
import shutil
import sys
import threading
import time
import zipfile

import pcommon as C
import uninstall as UN
try:                                            # the rules Setup shows; agreeing here counts for the app too
    import agreement
except ImportError:                             # running from installer/ without the repository root on the path
    sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
    import agreement

LOG_NAME = 'Ellis-setup.log'


def payload_path(arg=None):
    if arg:
        return arg
    if getattr(sys, 'frozen', False):
        return os.path.join(sys._MEIPASS, 'payload.zip')
    return os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), 'build', 'payload.zip')


def safe_member(name):
    """Zip member name -> safe relative path, or None if it would escape the folder."""
    rel = os.path.normpath(name.replace('/', os.sep))
    # A leading slash is checked by hand: since Python 3.13 os.path.isabs('\\x') is False on Windows, yet joining
    # such a name to a folder still gives the root of the drive.
    if not rel or rel == '.' or rel[0] in '\\/' or os.path.isabs(rel) or rel.startswith('..') or ':' in rel:
        return None
    return rel


# ----------------------------------------------------------------------------- the installer itself
class Installer:
    def __init__(self, payload):
        self.payload = payload
        self.lock = threading.Lock()
        self.p = {'state': 'idle', 'done': 0, 'total': 0, 'files': 0, 'files_total': 0, 'file': '',
                  'tasks': [], 'error': '', 'log': os.path.join(os.environ.get('TEMP', ''), LOG_NAME)}
        self.total, self.files_total = 0, 0
        self.closed_in, self.placed = None, False           # the folder of an Ellis this closed; the new version is in place
        try:
            with zipfile.ZipFile(payload) as z:
                infos = [i for i in z.infolist() if not i.is_dir()]
                self.total = sum(i.file_size for i in infos)
                self.files_total = len(infos)
        except (OSError, zipfile.BadZipFile) as e:
            C.log('payload unreadable:', payload, e)

    # progress helpers -------------------------------------------------------
    def task(self, key, state):
        with self.lock:
            for t in self.p['tasks']:
                if t['key'] == key:
                    t['state'] = state

    def snapshot(self):
        with self.lock:
            d = dict(self.p)
            d['tasks'] = [dict(t) for t in self.p['tasks']]
            d['notes'] = list(self.p.get('notes', []))
            return d

    def note(self, text):
        with self.lock:
            self.p['notes'].append(text)

    def close(self, folder):
        if not C.find_running(folder):
            return True
        self.closed_in = self.closed_in or folder
        return C.terminate_running(folder)

    @staticmethod
    def remove_other(folder):
        """Takes away the copy of Ellis in the folder it was in before: its program files, its shortcuts, its right-click
        entry and its start-up entry. Settings, logs and quarantine are shared, and stay."""
        C.remove_run_if_ours(folder)
        C.remove_explorer_menu_if_ours(folder)
        C.remove_shortcuts_if_ours(folder, [C.start_menu_lnk(), C.desktop_lnk()])
        un = UN.Uninstaller(folder, files_only=True)
        gone = un.run()
        C.log('earlier copy in', folder, 'removed' if gone else 'NOT removed: ' + un.p['error'])
        return gone

    # main -------------------------------------------------------------------
    def run(self, folder, start_menu=True, desktop=False, autostart=False, register=True):
        folder = os.path.normpath(os.path.abspath(folder.strip().strip('"')))
        tasks = [{'key': 'copy', 'label': 'Copy program files', 'state': 'wait'}]
        old = C.old_install_folder() if register else None
        if old:
            tasks += [{'key': 'old', 'label': 'Remove the old ' + C.OLD_NAME + ' version (keeps your data)', 'state': 'wait'}]
        other = C.other_install(folder) if register else None        # read before the Apps entry is written over
        if register:
            tasks += [{'key': 'reg', 'label': 'Add to Apps in Settings', 'state': 'wait'}]
            if other:
                tasks += [{'key': 'other', 'label': 'Remove Ellis from its earlier folder (keeps your data)', 'state': 'wait'}]
            tasks += [{'key': 'lnk', 'label': 'Create shortcuts', 'state': 'wait'},
                      {'key': 'run', 'label': 'Start with Windows', 'state': 'wait'}]
        with self.lock:
            self.p.update(state='running', done=0, total=self.total, files=0, files_total=self.files_total,
                          tasks=tasks, error='', file='', notes=[])
        self.closed_in, self.placed = None, False
        C.log('install to', folder, dict(start_menu=start_menu, desktop=desktop, autostart=autostart, register=register))
        created = False
        staging = os.path.join(folder, C.STAGING)
        try:
            if not self.files_total:
                raise RuntimeError('This copy of Setup is damaged (its program files are missing). Download it again.')
            problem = C.install_dir_problem(folder)
            if problem:
                raise RuntimeError(problem)
            if C.free_bytes(folder) < self.total + 16 * 1024 * 1024:
                raise RuntimeError(f'Not enough free space. Ellis needs {C.fmt_size(self.total)}.')
            if not self.close(folder):
                raise RuntimeError('Ellis is still running from this folder and could not be closed. Quit it from its tray icon and try again.')
            self.task('copy', 'run')
            if not os.path.isdir(folder):
                os.makedirs(folder)
                created = True
            if not C.can_write(folder):
                raise RuntimeError('Setup cannot write to that folder. Choose a folder in your own user profile.')
            # Outside your own profile a new folder inherits its permissions, and those usually let every account on
            # the PC change files in it - the program files Ellis starts at sign-in. Close it to everyone else.
            if not C.lock_down(folder):
                C.log('could not restrict access to', folder)
                if created:
                    raise RuntimeError('Setup could not keep other accounts on this PC out of that folder. '
                                       'Choose a folder in your own user profile.')

            # 1. unpack into a staging folder, so a failure leaves any existing install untouched
            if os.path.isdir(staging):
                shutil.rmtree(staging, onexc=_force)
            os.makedirs(staging)
            rels = self._extract(staging)

            # 2. swap: the previous version is moved aside, the new one moved in, and only then is the old one deleted
            if not self.close(folder):                                          # it may have been started again meanwhile
                raise RuntimeError('Ellis started again and could not be closed. Quit it from its tray icon and try again.')
            swap_in(folder, staging)
            self.placed = True
            os.rmdir(staging)
            C.write_manifest(folder, rels)
            size_kb = sum(_size(os.path.join(folder, r)) for r in rels) // 1024
            self.task('copy', 'ok')
            C.log('copied', len(rels), 'files,', size_kb, 'KB')

            # 3. the same app under its previous name: its own quiet uninstaller removes it, data stays
            if old:
                self.task('old', 'run')
                gone = C.retire_old_install(old)
                C.log('old install', old, 'removed' if gone else 'NOT removed')
                self.task('old', 'ok' if gone else 'bad')

            # 4. Windows integration (HKCU only)
            if register:
                self.task('reg', 'run')
                C.write_uninstall_entry(folder, size_kb)
                self.task('reg', 'ok')

                if other:
                    self.task('other', 'run')
                    self.close(other)
                    gone = self.remove_other(other)         # also when it still runs: then at least nothing starts it again
                    self.task('other', 'ok' if gone else 'bad')
                    if not gone:
                        self.note(f'The earlier copy of Ellis in {other} could not be removed. Restart the PC, then delete '
                                  'that folder yourself if nothing of yours is in it.')

                self.task('lnk', 'run')
                want = [p for p, on in ((C.start_menu_lnk(), start_menu), (C.desktop_lnk(), desktop)) if on]
                drop = [p for p, on in ((C.start_menu_lnk(), start_menu), (C.desktop_lnk(), desktop)) if not on]
                C.remove_shortcuts_if_ours(folder, drop)
                ok = C.create_shortcuts(folder, want)
                self.task('lnk', ('ok' if ok else 'bad') if want else 'skip')
                if not ok:
                    self.note(f'A shortcut could not be made. You can start Ellis from {os.path.join(folder, C.EXE_NAME)}.')

                self.task('run', 'run')
                if autostart:
                    C.set_run(folder)
                    self.task('run', 'ok')
                else:
                    C.remove_run_if_ours(folder)
                    self.task('run', 'skip')
            with self.lock:
                self.p.update(state='done', file='', done=self.total)
            C.log('done')
            return True
        except Exception as e:  # noqa: BLE001 - shown to the user in plain words
            C.log('FAILED:', repr(e))
            msg = str(e) if isinstance(e, RuntimeError) else _plain_error(e)
            try:
                if os.path.isdir(staging):
                    shutil.rmtree(staging, onexc=_force)
                if created and os.path.isdir(folder) and not os.listdir(folder):
                    os.rmdir(folder)
            except OSError:
                pass
            with self.lock:
                for t in self.p['tasks']:
                    if t['state'] == 'run':
                        t['state'] = 'bad'
                self.p.update(state='error', error=msg)
            return False

    def _extract(self, dest):
        rels = []
        with zipfile.ZipFile(self.payload) as z:
            for info in z.infolist():
                rel = safe_member(info.filename)
                if rel is None:
                    raise RuntimeError(f'This copy of Setup is damaged (bad entry {info.filename!r}). Download it again.')
                out = os.path.join(dest, rel)
                if not C.is_inside(os.path.realpath(out), os.path.realpath(dest)):
                    raise RuntimeError(f'This copy of Setup is damaged (bad entry {info.filename!r}). Download it again.')
                if info.is_dir():
                    os.makedirs(out, exist_ok=True)
                    continue
                os.makedirs(os.path.dirname(out), exist_ok=True)
                with self.lock:
                    self.p['file'] = rel
                with z.open(info) as src, open(out, 'wb') as dst:
                    while True:
                        chunk = src.read(1 << 20)
                        if not chunk:
                            break
                        dst.write(chunk)
                        with self.lock:
                            self.p['done'] += len(chunk)
                t = time.mktime(info.date_time + (0, 0, -1))
                os.utime(out, (t, t))
                rels.append(rel)
                with self.lock:
                    self.p['files'] += 1
        return rels


def previous_names(folder, staging):
    """The top-level names in the install folder that belong to the version being replaced: the fixed ones, the
    first part of each path in its file list, and anything the new version is about to put in the same place.
    Only plain names inside the folder: a file list is never trusted to point anywhere else."""
    names = set(os.listdir(staging))
    if os.path.isfile(os.path.join(folder, C.EXE_NAME)) or os.path.isfile(os.path.join(folder, C.MANIFEST)):
        names |= {'_internal', C.EXE_NAME, C.UNINSTALLER, C.MANIFEST}
        for rel in C.read_manifest(folder)[1] or []:
            names.add(rel.replace('/', os.sep).split(os.sep)[0])
    skip = (C.STAGING, C.OLD_FILES)
    return sorted(n for n in names if n and n not in ('.', '..') and ':' not in n and os.sep not in n and '/' not in n
                  and n.lower() not in skip and os.path.lexists(os.path.join(folder, n)))


def swap_in(folder, staging):
    """Replaces the installed version with the one unpacked in `staging`, or changes nothing.

    The old version used to be deleted first; if one of its files was still in use (an antivirus reading it, Ellis
    started again), Setup stopped with Ellis.exe already gone, leaving a folder that neither Setup nor the
    uninstaller would touch. Now the old files are moved into a holding folder (a move of a folder fails as a whole
    if anything inside is in use), the new ones are moved in, and the old ones are deleted last. Any failure puts
    everything back as it was, also a new Ellis.exe that is gone again (another antivirus may take a program it does
    not know)."""
    def must_be_in(d):
        if not os.path.isfile(os.path.join(d, C.EXE_NAME)):
            raise RuntimeError('The new Ellis.exe disappeared while Setup was installing it. Another antivirus may have '
                               'removed it: look there, then open Setup again.')
    must_be_in(staging)
    old = os.path.join(folder, C.OLD_FILES)
    if os.path.lexists(old):
        _remove(old)
    os.makedirs(old)
    names = previous_names(folder, staging)
    names.sort(key=lambda n: n.lower() == C.EXE_NAME.lower())          # Ellis.exe leaves last and comes back first
    moved, placed = [], []
    try:
        for n in names:
            _retry(lambda n=n: os.replace(os.path.join(folder, n), os.path.join(old, n)))
            moved.append(n)
        for e in os.listdir(staging):
            _retry(lambda e=e: os.replace(os.path.join(staging, e), os.path.join(folder, e)))
            placed.append(e)
        must_be_in(folder)
    except BaseException:
        C.log('swap failed; putting the previous version back')
        for e in placed:
            try:
                _retry(lambda e=e: os.replace(os.path.join(folder, e), os.path.join(staging, e)))
            except OSError as x:
                C.log('could not take back', e, x)
        for n in reversed(moved):
            try:
                _retry(lambda n=n: os.replace(os.path.join(old, n), os.path.join(folder, n)))
            except OSError as x:
                C.log('could not put back', n, x)
        try:
            os.rmdir(old)
        except OSError:
            pass
        raise
    try:
        _remove(old)
    except OSError as x:                    # the new version is in place; a leftover holding folder is removed next time
        C.log('old files not fully removed:', x)


def _size(p):
    try:
        return os.path.getsize(p)
    except OSError:
        return 0


def _force(func, path, _exc):
    try:
        os.chmod(path, 0o666)
        func(path)
    except OSError:
        pass


def _retry(fn, tries=12, delay=0.25):
    for i in range(tries):
        try:
            return fn()
        except PermissionError:
            if i == tries - 1:
                raise
            time.sleep(delay)


def _remove(p):
    if os.path.isdir(p) and not os.path.islink(p):
        _retry(lambda: shutil.rmtree(p, onexc=_force) or (os.path.exists(p) and _raise_locked(p)))
    else:
        def rm():
            try:
                os.chmod(p, 0o666)
            except OSError:
                pass
            os.remove(p)
        _retry(rm)


def _raise_locked(p):
    raise PermissionError(f'{p} is in use')


def _plain_error(e):
    if isinstance(e, PermissionError):
        return f'A file is in use or access was denied ({getattr(e, "filename", "") or e}). Close Ellis and try again.'
    if isinstance(e, OSError) and getattr(e, 'winerror', None) == 112:
        return 'The disk is full.'
    return f'{type(e).__name__}: {e}'


# ----------------------------------------------------------------------------- wizard bridge
class Api:
    def __init__(self, inst):
        self._inst = inst
        self._window = None
        self._thread = None
        self._folder, self._closed_in, self._again = '', None, False
        self._finished, self._open = False, True            # Finish was pressed; the last page's "Open Ellis now" box

    def info(self):
        e = C.read_uninstall_entry() or {}
        loc = e.get('InstallLocation')
        existing = None
        d = C.default_install_dir()
        if loc and os.path.isfile(os.path.join(loc, C.EXE_NAME)):
            d = loc
        ver = C.installed_version(d)
        if ver:
            existing = {'dir': d, 'version': ver}
        run = C.get_run_value() or ''
        return {'version': C.VERSION, 'dir': d, 'need': C.fmt_size(self._inst.total),
                'data_dir': C.data_dir(), 'existing': existing,
                'start_menu': not existing or os.path.isfile(C.start_menu_lnk()),
                'desktop': bool(existing) and os.path.isfile(C.desktop_lnk()),
                'autostart': bool(existing) and C.norm(os.path.join(d, C.EXE_NAME)) in run.lower(),
                'log': self._inst.p['log']}

    def check(self, path):
        try:
            path = (path or '').strip().strip('"')
            if path:
                path = os.path.normpath(os.path.expandvars(path))
            problem = C.install_dir_problem(path)
            if problem:
                return {'ok': False, 'error': problem, 'path': path}
            if not C.can_write(path):
                return {'ok': False, 'path': path, 'error': 'Setup cannot write there. Choose a folder in your own user profile.'}
            free = C.free_bytes(path)
            ver = C.installed_version(path)
            other = C.other_install(path)
            other_ver = C.installed_version(other) if other else None
            newer = next((v for v in (ver, other_ver) if C.is_newer(v)), None)
            mode = 'downgrade' if newer else 'install' if not ver else ('repair' if ver == C.VERSION else 'upgrade')
            out = {'ok': True, 'path': path, 'mode': mode, 'existing_version': ver,
                   'other': other, 'other_version': other_ver, 'newer': newer,
                   'running': sum(len(C.find_running(p)) for p in (path if ver else None, other) if p),
                   'need': C.fmt_size(self._inst.total), 'free': C.fmt_size(free),
                   'drive': os.path.splitdrive(path)[0].upper()}
            if free < self._inst.total + 16 * 1024 * 1024:
                out.update(ok=False, error=f'Not enough free space on {out["drive"]}: Ellis needs {out["need"]}, {out["free"]} is free.')
            return out
        except Exception as e:  # noqa: BLE001
            C.log('check failed', repr(e))
            return {'ok': False, 'path': path, 'error': str(e)}

    def browse(self, current):
        import webview
        start = C.nearest_existing(current or C.default_install_dir()) or ''
        try:
            r = self._window.create_file_dialog(webview.FileDialog.FOLDER, directory=start)
        except Exception as e:  # noqa: BLE001
            C.log('browse failed', repr(e))
            return None
        if not r:
            return None
        p = os.path.normpath(r[0] if isinstance(r, (list, tuple)) else r)
        # a chosen parent folder gets its own Ellis subfolder, like most installers do
        if os.path.basename(p).lower() != 'ellis' and not os.path.isfile(os.path.join(p, C.EXE_NAME)):
            p = os.path.join(p, 'Ellis')
        return p

    def close_running(self, path):
        try:
            path = os.path.normpath(os.path.expandvars(path.strip().strip('"')))
            folders = [p for p in (path, C.other_install(path)) if p]
            self._closed_in = self._closed_in or next((p for p in folders if C.find_running(p)), None)
            ok = all([C.terminate_running(p) for p in folders])
            return {'ok': ok, 'error': '' if ok else 'Ellis could not be closed. Quit it from its tray icon, then try again.'}
        except Exception as e:  # noqa: BLE001
            return {'ok': False, 'error': str(e)}

    @staticmethod
    def terms():
        return read_terms()

    def install(self, opts):
        if opts.get('accepted') is not True:            # the page also checks; this is the gate that counts
            return {'ok': False, 'error': 'Please read and accept the terms of use first.'}
        if self._thread and self._thread.is_alive():
            return {'ok': False, 'error': 'Setup is already running.'}
        C.log('terms of use accepted in the wizard:', terms_stamp(read_terms()))
        record_rules('Setup wizard')
        self._thread = threading.Thread(target=self._inst.run, daemon=True, kwargs=dict(
            folder=opts.get('dir', ''), start_menu=bool(opts.get('start_menu')), desktop=bool(opts.get('desktop')),
            autostart=bool(opts.get('autostart')), register=True))
        self._folder = os.path.normpath(opts.get('dir', ''))
        self._thread.start()
        return {'ok': True}

    def progress(self):
        return self._inst.snapshot()

    def start_again(self):
        """Starts the Ellis that was closed for this install, when the install came to nothing or the last page was closed
        without Finish: until it runs again nothing is watched. True when it runs."""
        was = self._closed_in or self._inst.closed_in
        if not was or self._again:
            return self._again
        folder = self._folder if self._inst.placed else was
        try:
            exe = os.path.join(folder, C.EXE_NAME)
            if os.path.isfile(exe):
                if not C.find_running(folder):
                    C.launch_detached([exe], cwd=folder)
                self._again = True
        except OSError as e:
            C.log('launch failed', e)
        C.log('Ellis was closed for this install; started again:', self._again)
        return self._again

    def after_failure(self):
        """What is true after a failed install, in words."""
        was = self._closed_in or self._inst.closed_in
        folder = self._folder if self._inst.placed else was or self._folder
        if not (folder and os.path.isfile(os.path.join(folder, C.EXE_NAME))):
            return (('Ellis was closed, and its program file is gone: nothing is being watched now. Open Setup again to install it.'
                     if was else 'Ellis was not installed.')
                    + ' Setup kept only the note that you agreed, if you did, and a log of what happened in')
        s = ('The new program files are in place, but Setup could not do the rest. Open Setup again to repair it.'
             if self._inst.placed else 'Nothing was changed: the Ellis you had is still there.')
        if C.find_running(folder):                          # it could not be closed, or was started again
            s += ' It is running.'
        elif was:
            s += (' Setup had closed it, and started it again.' if self.start_again() else
                  ' Setup had closed it and could not start it again, so nothing is being watched now: start it from the Start menu.')
        return s + ' A log of what happened is in'

    def open_after(self, on):
        """The user changed the last page's "Open Ellis now" box: it also counts when the window is closed without Finish."""
        self._open = bool(on)

    def finish(self, launch):
        self._finished = True
        if launch and self._inst.p['state'] == 'done':
            try:
                exe = os.path.join(self._folder, C.EXE_NAME)
                C.launch_detached([exe], cwd=self._folder)
                C.log('launched', exe)
            except OSError as e:
                C.log('launch failed', e)
        self._close()

    def quit(self):
        if self._thread and self._thread.is_alive():
            return
        self._close()

    def _close(self):
        threading.Thread(target=self._window.destroy, daemon=True).start()


def run_wizard(inst):
    import webview
    if not C.webview2_installed():
        C.message_box('Ellis needs the Microsoft Edge WebView2 Runtime, which is part of Windows 11 and most '
                      'up-to-date Windows 10 PCs. It is missing on this PC.\n\nInstall "WebView2 Runtime" from '
                      "Microsoft's website (or run Windows Update), then run Setup again.",
                      'Ellis Setup', C.MB_ICONWARN)
        return 1
    api = Api(inst)
    dark = C.system_dark()
    win = webview.create_window('Ellis Setup', html=C.load_page('setup.html'), js_api=api,
                                width=780, height=560, resizable=False, background_color='#1b1a18' if dark else '#f6f4ef')
    api._window = win

    def on_closing():
        return not (api._thread and api._thread.is_alive())      # no closing mid-copy

    win.events.closing += on_closing
    if dark:
        win.events.shown += lambda: C.dark_title_bar(win)
    webview.start(gui='edgechromium', private_mode=True)
    if inst.p['state'] != 'done' or (api._open and not api._finished):
        api.start_again()
    return 0 if inst.p['state'] in ('done', 'idle') else 1


def rules_already_agreed():
    """True when agreement.txt shows this version's rules (its terms version) were agreed on this computer."""
    try:
        return bool(agreement.accepted(C.data_dir()))
    except Exception as e:  # noqa: BLE001
        C.log('could not read the agreement record:', repr(e))
        return False


def record_rules(how):
    """Setup showed the numbered rules on its terms page, so the app doesn't ask the same question again straight after
    installing. Same record as the app's (agreement.txt in the data folder). Never stops the install."""
    try:
        C.log('rules agreed:', agreement.record(C.data_dir(), f'Ellis Setup {C.VERSION} ({how})'))
    except Exception as e:  # noqa: BLE001
        C.log('could not record the agreement (the app will ask):', repr(e))


def terms_stamp(text):
    """What Setup records when the terms are accepted: the date, this version of Ellis, the terms' own version line and
    the SHA-256 of the exact text shown, so it can later be shown which terms were accepted."""
    import hashlib
    m = re.search(r'^Terms version (.+)$', text or '', re.M)
    return (f'{time.strftime("%Y-%m-%d %H:%M:%S %z")}, Ellis {C.VERSION}, terms version '
            f'{m.group(1).strip() if m else "unknown"}, terms SHA-256 {hashlib.sha256((text or "").encode("utf-8")).hexdigest()}')


def read_terms():
    """TERMS.md: bundled next to the wizard when frozen, in the repository root when run from source."""
    here = C.resource_dir()
    for p in (os.path.join(here, 'TERMS.md'), os.path.join(os.path.dirname(here), 'TERMS.md')):
        try:
            with open(p, encoding='utf-8') as f:
                return f.read()
        except OSError:
            continue
    return ''


def main(argv=None):
    ap = argparse.ArgumentParser(prog='Ellis-Setup', add_help=True)
    ap.add_argument('--silent', action='store_true')
    ap.add_argument('--dir')
    ap.add_argument('--no-shortcuts', action='store_true')
    ap.add_argument('--no-register', action='store_true')
    ap.add_argument('--desktop-shortcut', action='store_true')
    ap.add_argument('--autostart', action='store_true')
    ap.add_argument('--launch', action='store_true')
    ap.add_argument('--payload')
    ap.add_argument('--accept-terms', action='store_true')
    ap.add_argument('--update', action='store_true')
    try:
        a = ap.parse_args(argv)
    except SystemExit:
        return 2
    C.set_log(LOG_NAME)
    C.log('Ellis Setup', C.VERSION, 'args', sys.argv[1:])
    C.set_app_id(C.APP_ID + '.Setup')
    if not C.single_instance('EllisSetup'):
        if not a.silent:
            C.message_box('Ellis Setup is already open.', 'Ellis Setup', C.MB_ICONINFO)
        return 3
    inst = Installer(payload_path(a.payload))
    agreed_before = False
    if a.update:
        agreed_before = rules_already_agreed()
        if agreed_before:
            a.silent = True
            C.log('update: the rules of this version were already agreed on this computer; installing silently')
        else:
            a.silent = False
            C.log('update: these rules have not been agreed on this computer yet; opening the wizard')
    if not a.silent:
        try:
            return run_wizard(inst)
        except Exception as e:  # noqa: BLE001
            C.log('wizard failed', repr(e))
            C.message_box(f'Setup could not open its window:\n{e}\n\nA log is in {inst.p["log"]}.',
                          'Ellis Setup', C.MB_ICONERROR)
            return 1
    if agreed_before:
        C.log('terms of use already agreed:', terms_stamp(read_terms()))
    elif not a.accept_terms:
        C.log('silent install refused: --accept-terms was not given (read TERMS.md first)')
        return 2
    else:
        C.log('terms of use accepted with --accept-terms:', terms_stamp(read_terms()))
        record_rules('Setup --accept-terms')
    folder = a.dir or C.default_install_dir()
    if not a.dir:
        e = C.read_uninstall_entry() or {}
        if e.get('InstallLocation') and os.path.isfile(os.path.join(e['InstallLocation'], C.EXE_NAME)):
            folder = e['InstallLocation']
    # an update does not put back a Start menu shortcut the user took away
    start_menu = not a.no_shortcuts and not (a.update and C.installed_version(folder) and not os.path.isfile(C.start_menu_lnk()))
    if C.is_newer(C.installed_version(folder)):
        C.log('this Setup is older than the installed Ellis', C.installed_version(folder), '- replacing it with', C.VERSION)
    ok = inst.run(folder, start_menu=start_menu, desktop=a.desktop_shortcut and not a.no_shortcuts,
                  autostart=a.autostart, register=not a.no_register)
    if ok and a.launch:
        C.launch_detached([os.path.join(folder, C.EXE_NAME)], cwd=folder)
    if not ok:
        C.log('error:', inst.p['error'])
    return 0 if ok else 1


if __name__ == '__main__':
    sys.exit(main())
