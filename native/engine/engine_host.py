# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Riza Karlsen
"""Ellis engine host for the native (WPF) window.

Runs the same Core and Api as app.py, but with no web page: the WPF window starts this program with its standard
input and output as pipes and talks to it in JSON lines.

  window -> engine   {"id": 7, "m": "start_scan", "a": ["threat"]}
  engine -> window   {"id": 7, "r": {...}}                       the reply (Api methods never raise)
  engine -> window   {"ui": "show"} | {"ui": "quit"}              things the engine asks the window to do
  engine -> window   {"ask": 3, "dialog": {...}}                  a file dialog the window must show; it answers
  window -> engine   {"answer": 3, "r": ["C:\\path"] | null}

Only Api's public methods can be called (the same list app.py lets the web page call), plus four host calls:
host_ready, host_visible, host_scan_paths and host_quit. Events reach the window the same way as before: it calls
poll() a few times a second."""
import os, sys, json, threading, types, itertools, time

# pick() and the export/import dialogs only use pywebview for its FileDialog numbers; there is no pywebview here.
_wv = types.ModuleType('webview')
_wv.FileDialog = types.SimpleNamespace(OPEN=10, FOLDER=20, SAVE=30)
sys.modules.setdefault('webview', _wv)

if not os.path.isfile(os.path.join(os.path.dirname(os.path.abspath(__file__)), 'app.py')):   # from source: the repository root
    sys.path.insert(0, os.environ.get('ELLIS_SOURCE') or os.path.join(os.path.dirname(os.path.abspath(__file__)), '..', '..'))

import app as A                                 # noqa: E402

import hashlib                                  # noqa: E402
if os.environ.get('ELLIS_DATA_DIR'):            # a separate data folder is a separate Ellis: its own lock and signal
    _tag = hashlib.sha1(os.path.normcase(os.path.abspath(os.environ['ELLIS_DATA_DIR'])).encode('utf-8')).hexdigest()[:8]
    A.MUTEX_NAME += '.' + _tag
    A.SHOW_EVENT_NAME += '.' + _tag

UI_EXE = os.environ.get('ELLIS_UI_EXE', '')     # the WPF Ellis.exe, for the Run entry and Explorer's menu
_out_lock = threading.Lock()
# The protocol owns standard output: anything else the engine prints goes to standard error instead.
_stdout = open(sys.stdout.fileno(), 'w', encoding='ascii', newline='\n', closefd=False)
sys.stdout = sys.stderr


def send(obj):
    line = json.dumps(obj, ensure_ascii=True, separators=(',', ':'), default=str)
    if '\\ud' in line:
        # NTFS allows a file name with half of a surrogate pair. .NET cannot read such text, so the window would lose
        # the whole message (a detection, say): the odd half is shown as a replacement mark instead.
        text = json.dumps(obj, ensure_ascii=False, separators=(',', ':'), default=str)
        text = text.encode('utf-16-le', 'surrogatepass').decode('utf-16-le', 'replace')
        line = json.dumps(json.loads(text), ensure_ascii=True, separators=(',', ':'))
    with _out_lock:
        _stdout.write(line + '\n')
        _stdout.flush()


class _Events:
    def __init__(self):
        self.loaded = threading.Event()


class NativeWindow:
    """What Core expects of a pywebview window, answered by the WPF window."""

    def __init__(self):
        self.events = _Events()
        self.visible = True
        self._asks = itertools.count(1)
        self._waiting = {}
        self._lock = threading.Lock()

    def create_file_dialog(self, kind, directory='', allow_multiple=False, save_filename='', file_types=()):
        n = next(self._asks)
        ev = threading.Event()
        with self._lock:
            self._waiting[n] = [ev, None]
        kinds = {10: 'open', 20: 'folder', 30: 'save'}
        send({'ask': n, 'dialog': {'kind': kinds.get(kind, 'open'), 'directory': directory or '',
                                   'multiple': bool(allow_multiple), 'save_filename': save_filename or '',
                                   'file_types': list(file_types or ())}})
        ev.wait()
        with self._lock:
            res = self._waiting.pop(n, [None, None])[1]
        if not res:
            return None
        return tuple(res) if kind != 30 else res[0]

    def answer(self, n, value):
        with self._lock:
            slot = self._waiting.get(n)
            if slot:
                slot[1] = value
                slot[0].set()

    def show(self):
        send({'ui': 'show'})

    def hide(self):
        send({'ui': 'hide'})

    def destroy(self):
        send({'ui': 'quit'})


def build_core(tray_mode):
    """The same start-up as app.run_app, without pywebview, the tray icon (the window has its own) or the page."""
    core = A.Core(smoke=False, tray_mode=tray_mode)
    api = A.Api(core)
    win = NativeWindow()
    core.window = win
    core.start_tray = lambda: None
    core.update_tray = lambda: send({'ui': 'tray'})
    core.window_visible = lambda: win.visible
    if UI_EXE:
        A.launcher_command = lambda: f'"{UI_EXE}" --tray'
        A.scan_command = lambda: f'"{UI_EXE}"'
        # Ellis.exe is a built program like the web version's, so updates install the same way: the verified
        # Ellis-Setup-<version>.exe from the release (since 1.7.0 that is this same native exe, run as Setup).
        A.FROZEN = True
        _set_menu = A.P.set_explorer_menu
        # Explorer's "Scan with Ellis" shows Ellis.exe's icon, not the engine's (sys.executable is ellis-engine.exe)
        A.P.set_explorer_menu = lambda on, command, icon='': _set_menu(on, command, f'{UI_EXE},0' if on else icon)

        def sync_explorer_menu():
            """app.py's version, with Ellis.exe in place of sys.executable (which is the engine here)."""
            try:
                want = core.settings.get('explorer_menu', True)
                cur = A.P.explorer_menu_command()
                if want and cur != f'{A.scan_command()} --scan "%1"':
                    A.P.set_explorer_menu(True, A.scan_command())
                elif not want and cur and os.path.normcase(UI_EXE) in os.path.normcase(cur):
                    A.P.set_explorer_menu(False, '')
            except OSError:
                A.log_crash('explorer menu')
        core.sync_explorer_menu = sync_explorer_menu
    else:
        core.update_install = lambda silent=False: {'ok': False, 'error': 'Run Ellis.exe to install updates.'}
    if A.E.MIGRATED:
        core.notice('info', f'Settings, quarantine and hardening backup from {os.path.basename(A.E.OLD_APP_DIR)} '
                            f'were copied to {A.E.APP_DIR}. The old folder was left untouched.')
    A.E.allow_items()
    A.P.was_restored('0' * 64)
    for path, what in A.seal.take_events():
        name = os.path.basename(path)
        if what == 'settings':
            A.P.log_event('warning', f'{name} was changed by something other than Ellis')
            core.notice('warning', 'The settings file was changed by something other than Ellis. Ellis is still using '
                                   'it. Check that Real-time protection and the switches in Settings are the way you left them.')
        elif what == 'cache':
            A.P.log_event('warning', f'{name} was changed by something other than Ellis; it was not used')
        else:
            which = 'allow list' if path == A.E.ALLOW_FILE else 'list of files you restored from quarantine'
            A.P.log_event('warning', f'{name} was changed by something other than Ellis; it was not used'
                                     + (f' and was moved to {what}' if what else ''))
            core.notice('warning', f'The {which} was changed by something other than Ellis, so Ellis is not using it. '
                                   + (f'The changed file was kept as {what}. ' if what else '')
                                   + ('Allow again, in Ellis, anything that should stay allowed.' if path == A.E.ALLOW_FILE
                                      else 'Files you restored earlier may be quarantined again if they match known malware.'))
    cleaned, stuck = A.P.blank_old_plain_keys()
    for old in cleaned:
        A.P.log_event('action', f'removed a plain-text API key from the settings file in {old}')
        core.notice('info', f'An earlier version left an API key in plain text in {old}. Ellis removed it from that '
                            'file. Its own encrypted copy is unchanged, and nothing else in that folder was touched.')
    for old in stuck:
        core.notice('warning', f'An earlier version left an API key in plain text in {old}, and Ellis could not '
                               'change that file. Delete the folder if you no longer use the earlier version.')
    A.listen_for_second_instance(core)

    def start_background():
        if UI_EXE:
            core.sync_explorer_menu()

        def first_requests():
            if win.events.loaded.wait(60):
                core.take_requests(delay=0.8)
        threading.Thread(target=first_requests, name='scan-request', daemon=True).start()
        if A.P.start_with_windows_value() and not core.settings.get('start_with_windows'):
            core.settings['start_with_windows'] = True
            core._save_settings()
        if UI_EXE and core.settings.get('start_with_windows') \
                and A.P.start_with_windows_value() != A.launcher_command():
            try:
                A.P.set_start_with_windows(True, A.launcher_command())
            except OSError:
                pass
        if tray_mode or core.settings.get('realtime'):
            core.start_monitor()
        core.start_auto()
    core.when_rules_agreed(start_background)
    core.start_watchdog()
    core.refresh_defender()
    return core, api, win


def main():
    args = sys.argv[1:]
    try:
        os.chdir(A.E.APP_DIR if os.path.isdir(A.E.APP_DIR) else A.V.system_dir())
    except OSError:
        pass
    A.be_gentle()
    A.seal.ENABLED = True
    if not A.acquire_single_instance():         # another Ellis (this one or the web one) already runs
        send({'ui': 'already_running'})
        return 3
    core, api, win = build_core(tray_mode='--tray' in args)
    names = A.bridge_names()
    send({'ui': 'hello', 'version': A.VERSION, 'app_dir': A.E.APP_DIR})

    def host_call(m, a):
        if m == 'host_ready':
            win.events.loaded.set()
            return {'ok': True}
        if m == 'host_visible':
            win.visible = bool(a and a[0])
            return {'ok': True}
        if m == 'host_scan_paths':          # files and folders the window picked, or that Explorer handed over
            paths = [p for p in (a[0] if a else []) if isinstance(p, str)]
            return api._guard(core.scan_paths, paths)
        if m == 'host_take_requests':
            threading.Thread(target=core.take_requests, name='scan-request', daemon=True).start()
            return {'ok': True}
        if m == 'host_quit':
            core.quitting = True
            core.auto_stop.set()
            if core.scan_cancel:
                core.scan_cancel.set()
            if core.monitor:
                core.monitor.close()            # waits until every paused program has been let go
            send({'id': -1, 'r': {'ok': True}})
            time.sleep(0.2)
            os._exit(0)
        return None

    def run(i, m, a):
        try:
            if m.startswith('host_'):
                r = host_call(m, a)
            elif m in names:
                r = getattr(api, m)(*a)
            else:
                A.P.log_event('warning', 'Refused a call from the window to something that is not one of its functions: '
                              + repr(m)[:80])
                r = {'ok': False, 'error': 'not allowed'}
        except TypeError as e:
            r = {'ok': False, 'error': f'TypeError: {e}'}
        except Exception as e:                  # Api never raises; this only catches the host's own mistakes
            A.log_crash(f'host {m}')
            r = {'ok': False, 'error': f'{e.__class__.__name__}: {e}'}
        send({'id': i, 'r': r})

    for line in open(sys.stdin.fileno(), encoding='utf-8', closefd=False):
        line = line.strip()
        if not line:
            continue
        try:
            msg = json.loads(line)
        except ValueError:
            continue
        if not isinstance(msg, dict):
            continue
        if 'answer' in msg:
            win.answer(msg.get('answer'), msg.get('r'))
            continue
        i, m, a = msg.get('id'), msg.get('m'), msg.get('a') or []
        if not isinstance(m, str) or not isinstance(a, list):
            continue
        # Every call gets its own thread: a call that opens a dialog (or a confirm box) must not hold up poll().
        threading.Thread(target=run, args=(i, m, a), name=f'call-{m}', daemon=True).start()
    # the window closed its end: stop as host_quit would
    host_call('host_quit', [])
    return 0


if __name__ == '__main__':
    try:
        code = main()
    except BaseException:
        A.log_crash('engine host')
        code = 2
    os._exit(code or 0)
