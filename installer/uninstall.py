# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Riza Karlsen
"""Ellis uninstaller (uninstall.exe, lives in the install folder).

    uninstall.exe                         window: confirm, remove, done
    uninstall.exe --quiet                 no window; keeps data and quarantine; ends a running Ellis
        [--delete-data] [--delete-quarantine]
        [--files-only]                    only the program files: no registry, shortcuts, Run value,
                                          tripwire files or data (for test installs)
        [--install-dir PATH]              defaults to the folder uninstall.exe is in

Because Windows can't delete a running .exe, uninstall.exe copies itself to a fresh folder in
%TEMP%, starts that copy with --from-temp --install-dir <folder> --parent-pid <pid>, and exits.
The copy removes itself a few seconds after it finishes.

Safety: it deletes only inside the recorded install folder, only when that folder holds
Ellis.exe and is not a system or personal folder, and only the files listed in
installed-files.txt plus the known program parts (Ellis.exe, uninstall.exe, _internal).
Registry values, shortcuts and the Run entry are removed only when they point at this folder.
Exit codes: 0 removed, 1 failed, 2 bad arguments, 3 refused (not a Ellis folder).
"""
import argparse
import os
import shutil
import subprocess
import sys
import threading
import time
import uuid

import pcommon as C

LOG_NAME = 'Ellis-uninstall.log'


# ----------------------------------------------------------------------------- safety
def refuse_reason(folder):
    if not folder:
        return 'No install folder was given.'
    n = C.norm(folder)
    if len(n) <= 3 or n in C.protected_dirs():
        return f'{folder} is a system or personal folder, so nothing was removed.'
    if not os.path.isdir(folder):
        return f'{folder} does not exist.'
    if not os.path.isfile(os.path.join(folder, C.EXE_NAME)):
        return f'{folder} does not contain Ellis.exe, so nothing was removed.'
    if os.path.islink(folder) or _is_junction(folder):
        return f'{folder} is a link to another folder, so nothing was removed.'
    return None


def _is_junction(p):
    try:
        return os.path.isjunction(p)
    except AttributeError:
        return False


def tripwire_files():
    dirs = []
    for name in C.TRIP_FOLDERS:
        kf = C.known_folder(name)
        if kf:
            dirs.append(kf)
        dirs.append(os.path.join(os.environ.get('USERPROFILE', os.path.expanduser('~')), name))
        for v in ('OneDrive', 'OneDriveConsumer', 'OneDriveCommercial'):
            if os.environ.get(v):
                dirs.append(os.path.join(os.environ[v], name))
    seen, out = set(), []
    for d in dirs:
        p = os.path.join(d, C.TRIP_NAME)
        if C.norm(p) in seen:
            continue
        seen.add(C.norm(p))
        if os.path.isfile(p) and not os.path.islink(p):
            out.append(p)
    return out


def release_gatekeeper():
    """Files that Gatekeeper stopped from being started carry one extra permission entry. With Ellis gone nothing
    could take it off again, so the uninstaller does. Returns (released, [paths that could not be])."""
    import json
    try:
        with open(os.path.join(C.data_dir(), 'gatekeeper.json'), encoding='utf-8') as f:
            state = json.load(f)
    except FileNotFoundError:
        return 0, []
    except (OSError, ValueError):
        return 0, ['the files on its list, which could not be read']
    import gatelock
    return gatelock.release(state)[:2]              # also lets go any program that was still paused


def hardening_info():
    hd = os.path.join(C.data_dir(), 'hardening')
    try:
        import hardening as H
        backup = H.harden_backup_exists(hd)
    except Exception as e:                          # never let this stop the uninstall
        C.log('hardening check failed', e)
        backup = False
    return {'backup': backup, 'script': backup, 'folder': hd} if backup else None


def quarantine_count():
    q = os.path.join(C.data_dir(), 'Quarantine')
    try:
        return len([e for e in os.listdir(q) if not e.startswith('.')])
    except OSError:
        return 0


def data_dir_problem(dd):
    """Why nothing may be deleted in the data folder, or ''."""
    if not os.path.isdir(dd):
        return ''
    if os.path.islink(dd) or _is_junction(dd):
        return (f'{dd} is a link to another folder, and the uninstaller never deletes through a link. Your settings, logs and '
                "saved copies are still there: delete that folder yourself if you don't want to keep them.")
    if C.norm(dd) != C.norm(os.path.join(C.local_appdata(), C.APP_NAME)):
        return (f'{dd} is not the usual Ellis data folder, so nothing in it was touched. '
                "Delete it yourself if you don't want to keep it.")
    return ''


def deleted_text(dd):
    """'Deleted.', or what is still in the data folder."""
    if not os.path.isdir(dd):
        return 'Deleted.'
    try:
        left = os.listdir(dd)
    except OSError:
        return f'Deleted as far as Ellis could, but it could not check what is left in {dd}.'
    if not left:
        return 'Deleted.'
    return (f'Deleted, except what is left in {dd}: ' + ', '.join(left[:6])
            + (f' and {len(left) - 6} more.' if len(left) > 6 else '.'))


def undo_hardening(folder):
    """Runs the undo as administrator from memory: no script file that another program could swap before the
    prompt is accepted. Returns 0 when it finished, 1223 when the prompt was declined."""
    import hardening as H
    import elevate as V
    state, val = V.run_as_admin(H.build_undo_script(folder), wait=900)
    C.log('undo hardening', state, val)
    if state == 'done':
        H.retire_legacy_backup(folder)              # as the user: the elevated script never touches this folder
    return 1223 if state == 'cancelled' else val if state == 'done' else -1


def undo_text(rc):
    """What became of the undo, in words. 1223 is Windows' code for a prompt that was declined."""
    how = (' Your earlier settings are still saved in Windows: install Ellis again and choose Undo on the '
           'Harden Windows page.')
    if rc == 0:
        return 'Undone. Restart the PC to finish.'
    if rc == 1223:
        return 'Not undone: Windows permission was not given.' + how
    return ('Not undone, or only in part: the undo did not finish'
            + (f' (code {rc}).' if isinstance(rc, int) and rc > 0 else '.') + how)


# ----------------------------------------------------------------------------- removal
def _force(func, path, _exc):
    try:
        os.chmod(path, 0o666)
        func(path)
    except OSError:
        pass


def _rm_file(p, tries=20):
    for i in range(tries):
        try:
            try:
                os.chmod(p, 0o666)
            except OSError:
                pass
            os.remove(p)
            return True
        except FileNotFoundError:
            return True
        except OSError:
            if i == tries - 1:
                return False
            time.sleep(0.25)


def _rm_tree(p, tries=12):
    for _ in range(tries):
        shutil.rmtree(p, onexc=_force)
        if not os.path.exists(p):
            return True
        time.sleep(0.25)
    return False


class Uninstaller:
    def __init__(self, folder, files_only=False, parent_pid=None):
        self.folder = os.path.normpath(os.path.abspath(folder))
        self.files_only = files_only
        self.parent_pid = parent_pid
        self.lock = threading.Lock()
        self.p = {'state': 'idle', 'tasks': [], 'error': '', 'summary': [], 'lead': '',
                  'log': os.path.join(os.environ.get('TEMP', ''), LOG_NAME)}

    def task(self, key, state):
        with self.lock:
            for t in self.p['tasks']:
                if t['key'] == key:
                    t['state'] = state

    def snapshot(self):
        with self.lock:
            d = dict(self.p)
            d['tasks'] = [dict(t) for t in self.p['tasks']]
            return d

    def run(self, delete_data=False, delete_quarantine=False, undo_hard=False):
        f = self.folder
        hard = hardening_info()
        do_undo = bool(undo_hard and hard and hard['script'] and not self.files_only)
        tasks = [('close', 'Close Ellis')]
        if do_undo:
            tasks.append(('hard', 'Undo Windows hardening'))
        if not self.files_only:
            tasks += [('run', 'Remove start-with-Windows entry'), ('trip', 'Remove tripwire files'),
                      ('lnk', 'Remove shortcuts')]
        tasks.append(('files', 'Remove program files'))
        if not self.files_only:
            tasks.append(('reg', 'Remove from Apps in Settings'))
            if delete_data or delete_quarantine:
                tasks.append(('data', 'Delete your data' if delete_data else 'Delete quarantined files'))
        with self.lock:
            self.p.update(state='running', error='', tasks=[{'key': k, 'label': l, 'state': 'wait'} for k, l in tasks])
        C.log('uninstall', f, dict(delete_data=delete_data, delete_quarantine=delete_quarantine, undo=do_undo,
                                   files_only=self.files_only))
        summary, lead, stuck, rc = [], 'Thanks for trying it.', [], None
        try:
            why = refuse_reason(f)
            if why:
                raise RuntimeError(why)
            registered = (not self.files_only) and C.uninstall_entry_matches(f)

            self.task('close', 'run')
            if C.find_running(f) and not C.terminate_running(f):
                raise RuntimeError('Ellis is still running and could not be closed. Quit it from its tray icon and try again.')
            self.task('close', 'ok')

            undone = False
            if do_undo:
                self.task('hard', 'run')
                rc = undo_hardening(hard['folder'])
                undone = rc == 0
                self.task('hard', 'ok' if undone else 'bad')

            if not self.files_only:
                self.task('run', 'run')
                C.remove_run_if_ours(f)
                C.remove_explorer_menu_if_ours(f)
                C.remove_notification_sender()
                self.task('run', 'ok')

                self.task('trip', 'run')
                left = [p for p in tripwire_files() if not _rm_file(p, tries=4)]
                for p in left:
                    C.log('tripwire file could not be removed:', p)
                freed, stuck = release_gatekeeper()
                C.log('gatekeeper: files allowed to run again', freed, 'not released', stuck)
                if freed or stuck:
                    kept = os.path.join(C.data_dir(), 'gatekeeper.json')
                    summary.append(('Gatekeeper', ' '.join(
                        ([f'{freed} file(s) it had stopped from running can be started again.'] if freed else [])
                        + ([f'{len(stuck)} could not be released: ' + '; '.join(stuck[:3]) + '.',
                            f'The list is kept in {kept}: install Ellis again and unblock them on the Blocked programs page.']
                           if stuck else []))))
                self.task('trip', 'bad' if left or stuck else 'ok')

                self.task('lnk', 'run')
                removed = C.remove_shortcuts_if_ours(f, [C.start_menu_lnk(), C.desktop_lnk()])
                C.log('shortcuts removed', removed)
                self.task('lnk', 'ok')

            self.task('files', 'run')
            if self.parent_pid:
                C.wait_for_pid(self.parent_pid, 15000)        # the original uninstall.exe must be gone
            if C.find_running(f) and not C.terminate_running(f):          # started again while the admin prompt was up
                raise RuntimeError('Ellis is still running and could not be closed. Quit it from its tray icon and try again.')
            leftovers = self._remove_files()
            exe_gone = not os.path.exists(os.path.join(f, C.EXE_NAME))
            self.task('files', 'ok' if exe_gone else 'bad')
            if not exe_gone:
                raise RuntimeError('Ellis.exe is in use and could not be removed. Restart the PC and run the uninstaller again from Settings, Apps.')
            if leftovers:
                summary.append(('Program', f'Removed. {len(leftovers)} item(s) that Setup did not put there were left in {f}.'))
            else:
                summary.append(('Program', f'Removed from {f}'))

            if not self.files_only:
                self.task('reg', 'run')
                if registered:
                    C.delete_uninstall_entry()
                self.task('reg', 'ok' if registered else 'skip')

                keep_hard = bool(hard) and not undone
                dd = C.data_dir()
                had_data, why_not = os.path.isdir(dd), data_dir_problem(dd)
                if delete_data or delete_quarantine:
                    self.task('data', 'run')
                    failed, links = self._remove_data(delete_data, delete_quarantine, keep_hard, keep_gate=bool(stuck))
                    self.task('data', 'bad' if failed or links or why_not else 'ok')
                    if why_not:
                        summary.append(('Not deleted', why_not))
                    if links:
                        summary.append(('Not deleted', '; '.join(links) + ". Delete that yourself if you don't want to keep it."))
                    if failed:
                        summary.append(('Not deleted', ', '.join(failed[:6])
                                        + (f' and {len(failed) - 6} more' if len(failed) > 6 else '')
                                        + ' (in use, or access was denied).'))
                if delete_data and had_data and not why_not:
                    summary.append(('Your data', deleted_text(dd) + ' The setup and uninstall logs stay in your Temp folder.'))
                if os.path.isdir(dd):
                    if not delete_data:
                        summary.append(('Your data', f'Kept in {dd}'))
                    qn = quarantine_count()
                    if qn:
                        summary.append(('Quarantine', f'Kept, {qn} file(s). They are scrambled and harmless.'))
                if hard:
                    if do_undo:
                        summary.append(('Hardening', undo_text(rc)))
                    else:
                        summary.append(('Hardening', 'Still in place. Your earlier settings are saved in Windows: to put them '
                                        'back later, install Ellis again and choose Undo on the Harden Windows page.'))
            with self.lock:
                self.p.update(state='done', summary=summary, lead=lead)
            C.log('done', summary)
            return True
        except Exception as e:  # noqa: BLE001
            C.log('FAILED:', repr(e))
            with self.lock:
                for t in self.p['tasks']:
                    if t['state'] == 'run':
                        t['state'] = 'bad'
                self.p.update(state='error', error=str(e) if isinstance(e, RuntimeError) else f'{type(e).__name__}: {e}')
            return False

    def _remove_files(self):
        f = self.folder
        _ver, rels = C.read_manifest(f)
        real_f = os.path.realpath(f)
        dirs = set()
        for rel in rels or []:
            p = os.path.join(f, rel)
            # realpath follows links and junctions: a subfolder swapped for a link to somewhere else is skipped
            if not C.is_inside(p, f) or not C.is_inside(os.path.realpath(p), real_f):
                continue
            if os.path.isfile(p) or os.path.islink(p):
                _rm_file(p, tries=4)
            d = os.path.dirname(p)
            while C.is_inside(d, f):
                dirs.add(d)
                d = os.path.dirname(d)
        for name in ('_internal', C.STAGING, C.OLD_FILES):
            p = os.path.join(f, name)
            if os.path.isdir(p) and not os.path.islink(p) and not _is_junction(p) and C.is_inside(p, f):
                _rm_tree(p)
        for name in (C.EXE_NAME, C.UNINSTALLER):
            p = os.path.join(f, name)
            if os.path.lexists(p):
                _rm_file(p)
        for d in sorted(dirs, key=len, reverse=True):
            try:
                os.rmdir(d)
            except OSError:
                pass
        if os.path.exists(os.path.join(f, C.EXE_NAME)):
            return []                       # keep the manifest so a retry knows what to remove
        _rm_file(os.path.join(f, C.MANIFEST), tries=2)
        try:
            os.rmdir(f)
            return []
        except OSError:
            left = os.listdir(f) if os.path.isdir(f) else []
            C.log('left in install folder (not ours):', left)
            return left

    def _remove_data(self, delete_data, delete_quarantine, keep_hard, keep_gate=False):
        """Returns the names of what could not be deleted, and the links whose own files stay elsewhere."""
        dd, failed, links = C.data_dir(), [], []
        if not os.path.isdir(dd) or data_dir_problem(dd):
            return failed, links
        for entry in os.listdir(dd):
            p = os.path.join(dd, entry)
            low = entry.lower()
            if low == 'quarantine':
                if not delete_quarantine:
                    # the empty folder that stays after the last file was restored; never recursive: one with files stays
                    if not os.path.islink(p) and not _is_junction(p):
                        try:
                            os.rmdir(p)
                        except OSError:
                            pass
                    continue
            elif low == 'hardening':
                if keep_hard or not delete_data:
                    continue
            elif low.startswith('gatekeeper.json') and keep_gate:
                continue
            elif not delete_data:
                continue
            link = os.path.islink(p) or _is_junction(p)
            target = os.path.realpath(p) if link else ''
            if link and os.path.isdir(p):               # the link itself, never what it points to
                try:
                    os.rmdir(p)
                    gone = True
                except OSError:
                    gone = False
            else:
                gone = _rm_tree(p, tries=4) if os.path.isdir(p) else _rm_file(p, tries=4)
            if not gone:
                failed.append(entry)
                C.log('could not delete', p)
            elif target and os.path.exists(target):
                links.append(f'{entry} was a link; what it pointed to is still in {target}')
        try:
            os.rmdir(dd)
        except OSError:
            pass
        return failed, links


# ----------------------------------------------------------------------------- relaunch from %TEMP%
def relaunch_from_temp(folder, argv):
    tmp = os.path.join(os.environ.get('TEMP') or os.path.expanduser(r'~\AppData\Local\Temp'),
                       'Ellis-uninstall-' + uuid.uuid4().hex[:10])
    os.makedirs(tmp)
    exe = os.path.join(tmp, 'uninstall.exe')
    shutil.copy2(sys.executable, exe)
    args = [exe, '--from-temp', '--install-dir', folder, '--parent-pid', str(os.getpid())] + argv
    C.log('relaunching from', exe)
    C.launch_detached(args, cwd=tmp)


def schedule_self_delete():
    """After exit, delete the temp copy's own folder (only one we created under %TEMP%)."""
    if not getattr(sys, 'frozen', False):
        return
    d = os.path.dirname(sys.executable)
    temp = os.environ.get('TEMP', '')
    if not (temp and C.is_inside(d, temp) and os.path.basename(d).startswith('Ellis-uninstall-')):
        return
    C.log('scheduling removal of', d)
    comspec = os.path.join(C.system32(), 'cmd.exe')
    # one raw command line (cmd does its own parsing); the path travels in an environment variable
    ping = os.path.join(C.system32(), 'PING.EXE')
    cmdline = f'"{comspec}" /d /c "{ping}" -n 5 127.0.0.1 >nul & rmdir /s /q "%PC_TMPDIR%"'
    subprocess.Popen(cmdline, env=C.clean_env({'PC_TMPDIR': d}), cwd=os.environ.get('SystemRoot', 'C:\\'),
                     creationflags=C.NOWIN | 0x00000200, close_fds=True,
                     stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)


# ----------------------------------------------------------------------------- window bridge
class Api:
    def __init__(self, un):
        self._un = un
        self._window = None
        self._thread = None

    def info(self):
        dd = C.data_dir()
        return {'version': C.installed_version(self._un.folder) or C.VERSION, 'dir': self._un.folder,
                'data_dir': dd, 'data_exists': os.path.isdir(dd), 'quarantine_count': quarantine_count(),
                'hardening': hardening_info(), 'running': len(C.find_running(self._un.folder)),
                'log': self._un.p['log']}

    def run(self, opts):
        if self._thread and self._thread.is_alive():
            return {'ok': False, 'error': 'Already running.'}
        self._thread = threading.Thread(target=self._un.run, daemon=True, kwargs=dict(
            delete_data=bool(opts.get('delete_data')), delete_quarantine=bool(opts.get('delete_quarantine')),
            undo_hard=bool(opts.get('undo_hardening'))))
        self._thread.start()
        return {'ok': True}

    def progress(self):
        return self._un.snapshot()

    def quit(self):
        if self._thread and self._thread.is_alive():
            return
        threading.Thread(target=self._window.destroy, daemon=True).start()


def run_window(un):
    import webview
    api = Api(un)
    dark = C.system_dark()
    win = webview.create_window('Uninstall Ellis', html=C.load_page('uninstall.html'), js_api=api,
                                width=740, height=540, resizable=False, background_color='#1b1a18' if dark else '#f6f4ef')
    api._window = win
    win.events.closing += lambda: not (api._thread and api._thread.is_alive())
    if dark:
        win.events.shown += lambda: C.dark_title_bar(win)
    webview.start(gui='edgechromium', private_mode=True)
    return 0 if un.p['state'] in ('done', 'idle') else 1


def main(argv=None):
    raw = list(sys.argv[1:] if argv is None else argv)
    ap = argparse.ArgumentParser(prog='uninstall')
    ap.add_argument('--quiet', action='store_true')
    ap.add_argument('--delete-data', action='store_true')
    ap.add_argument('--delete-quarantine', action='store_true')
    ap.add_argument('--files-only', action='store_true')
    ap.add_argument('--install-dir')
    ap.add_argument('--from-temp', action='store_true')
    ap.add_argument('--parent-pid', type=int)
    try:
        a = ap.parse_args(raw)
    except SystemExit:
        return 2
    C.set_log(LOG_NAME, append=a.from_temp)
    C.log('Ellis uninstall', C.VERSION, 'args', raw, 'exe', sys.executable)
    C.set_app_id(C.APP_ID + '.Uninstall')
    frozen = getattr(sys, 'frozen', False)
    folder = a.install_dir or (os.path.dirname(sys.executable) if frozen else None)
    if folder:
        folder = os.path.normpath(os.path.abspath(folder.strip().strip('"')))
    why = refuse_reason(folder)
    if why:
        C.log('refused:', why)
        if not a.quiet:
            C.message_box(why, 'Uninstall Ellis', C.MB_ICONWARN)
        return 3

    if frozen and not a.from_temp and C.is_inside(sys.executable, folder):
        passthru = [x for x in raw if x in ('--quiet', '--delete-data', '--delete-quarantine', '--files-only')]
        try:
            relaunch_from_temp(folder, passthru)
            return 0
        except OSError as e:
            C.log('could not relaunch from temp, continuing in place:', e)

    if not a.quiet and not C.single_instance('EllisUninstall'):
        return 3
    un = Uninstaller(folder, files_only=a.files_only, parent_pid=a.parent_pid)
    try:
        if a.quiet:
            ok = un.run(delete_data=a.delete_data, delete_quarantine=a.delete_quarantine)
            rc = 0 if ok else 1
        else:
            if not C.webview2_installed():
                if C.message_box(f'Remove Ellis from {folder}?\n\nYour settings, logs and quarantined files are kept.',
                                 'Uninstall Ellis', C.MB_YESNO | C.MB_ICONQUESTION) != C.IDYES:
                    return 0
                ok = un.run()
                C.message_box('Ellis has been removed.' if ok else un.p['error'], 'Uninstall Ellis',
                              C.MB_ICONINFO if ok else C.MB_ICONERROR)
                rc = 0 if ok else 1
            else:
                rc = run_window(un)
    finally:
        if a.from_temp:
            schedule_self_delete()
    return rc


if __name__ == '__main__':
    sys.exit(main())
