# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Riza Karlsen
"""Ellis protection: settings, quarantine, real-time monitor, ransomware tripwire, Windows hardening script."""
import os, re, sys, json, time, ctypes, struct, shutil, hashlib, threading, subprocess, datetime, collections
from ctypes import wintypes
import engine as E
import seal
import syscheck as S
import elevate as V
import singularity as SG
import chains as CH
import gatekeeper as GK

SETTINGS_FILE = os.path.join(E.APP_DIR, 'settings.json')
LOG_FILE = os.path.join(E.APP_DIR, 'events.log')
DEFAULTS = {'defender': True, 'online': False, 'aegis': True, 'vt_key': '', 'mb_key': '', 'auto_quarantine': True,
            'rt_files': True, 'rt_processes': True, 'rt_network': True, 'rt_persistence': True, 'rt_clickfix': True,
            'rt_defender': True, 'rt_ransom': True, 'tripwire': False, 'notify': True, 'start_with_windows': False,
            'realtime': False, 'show_clean': False,     # realtime: watch was on last time; show_clean: scan table toggle
            'ui_theme': 'modern',                       # ui_theme: 'modern' (bunker) or 'legacy' (paper/ledger)
            'daily_tasks': 'threat,check', 'rt_usb': True, 'explorer_menu': True,
            'watch_folders': 'downloads,desktop',       # folders real-time protection watches (WATCH_CHOICES)
            'auto_intel': True,                         # update the abuse.ch threat lists by themselves every 6 hours
            'quiet_mode': True,                         # hold notifications while a full-screen game, video or slideshow runs
            'check_reminders': True,                    # remind (in the app and by notification) to do the daily and weekly checks
            'time_zone': '',                            # the daily check's day: '' not chosen yet, 'auto' = Windows' zone, or a Windows zone key
            'prevalence': True,                         # Spectre: remember how new/common each program is on this PC (local only)
            'rewind': False,                            # Rewind (trial): keep earlier versions of personal files on this PC
            'gatekeeper': 'block',                      # Gatekeeper: 'off', 'watch' (log what it would stop) or 'block' (pause
                                                        # and ask; the default since 1.7.3) (GK.MODES)
            'rewind_cap': '2',                          # GB of disk Rewind may use (REWIND_CAPS)
            'update_check': 'off',                      # Ellis updates: 'off', 'notify' (daily check, tell me) or 'auto' (daily check, install when idle)
            'trusted_launchers': ''}                    # signer names whose medium "suspicious command" alerts show as info (DETECTIONS.md)
REWIND_CAPS = ('1', '2', '5', '10', '20')
CHOICES = {'ui_theme': ('modern', 'legacy'), 'update_check': ('off', 'notify', 'auto'), 'rewind_cap': REWIND_CAPS,
           'gatekeeper': ('off', 'watch', 'block')}            # settings that only take one of a fixed set of values
DAILY_TASKS = ('intel', 'threat', 'quick', 'check', 'updates')
WEEKLY_TASKS = ('intel', 'restore', 'temp', 'full', 'check', 'updates')   # fixed order: lists first, restore point before clean-up
WATCH_CHOICES = ('downloads', 'desktop', 'documents', 'onedrive')


def valid_choice(key, value):
    """True if key has no fixed set of values, or value is one of them."""
    if key == 'daily_tasks':
        parts = value.split(',') if isinstance(value, str) and value else []
        return bool(parts) and all(p in DAILY_TASKS for p in parts) and len(set(parts)) == len(parts)
    if key == 'time_zone':
        import tzday
        return isinstance(value, str) and tzday.valid(value)
    if key == 'trusted_launchers':
        return S.parse_launchers(value) is not None
    if key == 'watch_folders':                     # may be empty: start-up folders are always watched
        parts = value.split(',') if isinstance(value, str) and value else []
        return all(p in WATCH_CHOICES for p in parts) and len(set(parts)) == len(parts)
    return key not in CHOICES or value in CHOICES[key]


# The API keys are stored encrypted by Windows for this user account (DPAPI), so the file alone (a backup, a copy, another
# user on the PC) does not give them away. Programs running as you can still ask Windows to decrypt them: that is a
# limit of every app that keeps a secret for you without asking for a password.
SECRET_SETTINGS = ('vt_key', 'mb_key')
SECRET_PREFIX = 'dpapi:'


class _DataBlob(ctypes.Structure):
    _fields_ = [('cbData', wintypes.DWORD), ('pbData', ctypes.POINTER(ctypes.c_char))]


def _dpapi(data, encrypt):
    crypt32, k32 = ctypes.WinDLL('crypt32'), ctypes.WinDLL('kernel32')
    buf = ctypes.create_string_buffer(data, len(data))
    ent_buf = ctypes.create_string_buffer(b'Ellis settings', 14)
    blob_in = _DataBlob(len(data), ctypes.cast(buf, ctypes.POINTER(ctypes.c_char)))
    entropy = _DataBlob(14, ctypes.cast(ent_buf, ctypes.POINTER(ctypes.c_char)))
    blob_out = _DataBlob()
    fn = crypt32.CryptProtectData if encrypt else crypt32.CryptUnprotectData
    if not fn(ctypes.byref(blob_in), None, ctypes.byref(entropy), None, None, 0x1, ctypes.byref(blob_out)):
        raise OSError(ctypes.GetLastError(), 'DPAPI failed')
    try:
        return ctypes.string_at(blob_out.pbData, blob_out.cbData)
    finally:
        k32.LocalFree(blob_out.pbData)


def protect_secret(text):
    import base64
    return SECRET_PREFIX + base64.b64encode(_dpapi(text.encode('utf-8'), True)).decode('ascii') if text else ''


def unprotect_secret(value):
    """The key in plain text. '' when it was encrypted for another user or PC (it has to be entered again)."""
    import base64
    if not isinstance(value, str) or not value.startswith(SECRET_PREFIX):
        return value if isinstance(value, str) else ''
    try:
        return _dpapi(base64.b64decode(value[len(SECRET_PREFIX):]), False).decode('utf-8')
    except (OSError, ValueError):
        return ''


def own_program(path):
    """True if path is the program file this Ellis is running from, so a second process of the same installed Ellis
    (a right-click scan, an update check from the window while the tray copy watches) counts as Ellis itself.
    The window (Ellis.exe) and the engine are two programs, and both count. Only in the built app: from source the
    program is python.exe, which is not Ellis."""
    if not path:
        return False
    p = os.path.normcase(os.path.abspath(path))
    return bool(E.OWN_UI and p == E.OWN_UI) or E.built() and p == os.path.normcase(os.path.abspath(sys.executable))


_unread = {'settings': False}               # True: the file is there, but Ellis could not read it and knows only defaults


def load_settings():
    s, _unread['settings'], damaged = dict(DEFAULTS), False, False
    try:
        d = json.loads(seal.read_own(SETTINGS_FILE))
        damaged = not isinstance(d, dict)
    except FileNotFoundError:
        d = {}
    except OSError:
        d, _unread['settings'] = {}, True
    except (ValueError, RecursionError):
        d, damaged = {}, True
    if _unread['settings']:
        seal.note(SETTINGS_FILE, 'settings unread')
    elif damaged:                               # kept under another name: what can still be read in it is not lost
        seal.note(SETTINGS_FILE, 'settings damaged' + '|' + (seal.set_aside(SETTINGS_FILE) or ''))
    else:
        s.update(d)
    state = seal.OK if _unread['settings'] or damaged else seal.check(SETTINGS_FILE, 2.0)
    if state == seal.CHANGED:                   # still used (it holds the keys and every choice), but the user is told
        seal.note(SETTINGS_FILE, 'settings')
    elif state == seal.BUSY:                    # used too, but nobody can say now whether something else changed it
        seal.note(SETTINGS_FILE, 'settings unchecked')
    if state in (seal.CHANGED, seal.UNSEALED):
        seal.seal_now(SETTINGS_FILE)
    plain = [k for k in SECRET_SETTINGS if isinstance(s.get(k), str) and s[k] and not s[k].startswith(SECRET_PREFIX)]
    for k in SECRET_SETTINGS:
        s[k] = unprotect_secret(s.get(k))
    for k in list(CHOICES) + ['daily_tasks', 'time_zone', 'trusted_launchers']:
        if not valid_choice(k, s.get(k)):
            s[k] = DEFAULTS[k]
    S.set_trusted_launchers(s['trusted_launchers'])
    if plain:                                   # saved in plain text by an older version: encrypt them now
        try:
            save_settings(s)
        except OSError:
            log_event('warning', 'An API key saved in plain text by an older version could not be saved again '
                                 'encrypted (the settings file could not be written). Ellis will try again next time.')
    scrub_stored_secrets([s[k] for k in SECRET_SETTINGS if s.get(k)])
    return s


OFFICE_LOCK_EXT = frozenset(('doc', 'docx', 'docm', 'dot', 'dotx', 'dotm', 'xls', 'xlsx', 'xlsm', 'xlsb', 'xlt', 'xltx',
                             'xltm', 'ppt', 'pptx', 'pptm', 'pps', 'ppsx', 'pot', 'potx', 'rtf', 'odt', 'ods', 'odp',
                             'vsd', 'vsdx'))


OFFICE_LOCK_MAX = 1024          # bytes; a real one has about 165


def office_lock_file(path):
    """The small "~$name.docx" file Office keeps beside an open document. The watch passes over those, and only
    those: "~$" in front of a program or script name is not a lock file."""
    return os.path.basename(path).startswith('~$') and E.ext_of(path) in OFFICE_LOCK_EXT


def program_key(path):
    """What a started program is remembered by, so that it is checked once: its path, size and modified time. A
    different program put at the same path, or an Electron program whose own code changed, is then checked again."""
    try:
        st = os.stat(path)
        return f'{path.lower()}|{st.st_size}|{st.st_mtime_ns}{E.app_code_stamp(path)}'
    except OSError:
        return path.lower()


SCRUB_MARK = os.path.join(E.APP_DIR, '.keys-cleaned')


def scrub_stored_secrets(keys):
    """Once: removes the given keys from Ellis's own log, history, state and threat-list files. Versions before
    1.1.0 could write the abuse.ch key into an error line (the key is part of that service's download address), and
    those lines are copied along when the data folder is carried over from an earlier name. Since then nothing is
    written without E.scrub_secret, so one pass is enough. A file with no key in it is not rewritten."""
    keys = [k for k in keys if isinstance(k, str) and len(k.strip()) >= 6]
    if not keys or os.path.exists(SCRUB_MARK):
        return
    for path in (LOG_FILE, LOG_FILE[:-4] + '.old.log', HISTORY_FILE, E.INTEL_FILE, os.path.join(E.APP_DIR, 'state.json')):
        try:
            if os.path.getsize(path) > 256 * 1024 * 1024:
                continue
            with open(path, encoding='utf-8', errors='surrogateescape', newline='') as f:
                text = f.read()
            clean = E.scrub_secret(text, *keys)
            if clean != text:
                tmp = path + '.tmp'
                with open(tmp, 'w', encoding='utf-8', errors='surrogateescape', newline='') as f:
                    f.write(clean)
                if path == E.INTEL_FILE:            # sealed: this change is Ellis's own (one made by others stays noticed)
                    state = seal.late_state(path)
                    if state == seal.BUSY:
                        return
                    if state != seal.CHANGED:
                        seal.about_to_write(path, clean.encode('utf-8', 'surrogateescape'))
                os.replace(tmp, path)
                if path == E.INTEL_FILE:
                    E.intel_reload()
        except FileNotFoundError:
            continue
        except (OSError, ValueError):
            return                              # try again at the next start
    try:
        with open(SCRUB_MARK, 'w', encoding='utf-8') as f:
            f.write('Old log lines were checked for API keys.\n')
    except OSError:
        pass


def _old_plain_keys(d):
    """(settings read from an earlier data folder, the names of the API keys it holds in plain text)."""
    try:
        with open(os.path.join(d, 'settings.json'), encoding='utf-8') as f:
            old = json.load(f)
    except (OSError, ValueError):
        return None, []
    if not isinstance(old, dict):
        return None, []
    return old, [k for k in SECRET_SETTINGS if isinstance(old.get(k), str) and old[k].strip()
                 and not old[k].startswith(SECRET_PREFIX)]


def old_plain_key_folders():
    """Data folders from Ellis's earlier names whose settings file still holds an API key in plain text."""
    return [d for d in E.OLD_APP_DIRS if _old_plain_keys(d)[1]]


def blank_old_plain_keys():
    """Takes plain-text API keys out of the settings file in data folders from Ellis's earlier names. Ellis copied
    such a folder when it was renamed and keeps its own encrypted copy of the keys, so the readable copy left behind
    serves nothing. Only the key values are emptied; every other setting and file there stays as it was.
    Returns (folders cleaned, folders that could not be written)."""
    done, failed = [], []
    for d in E.OLD_APP_DIRS:
        old, keys = _old_plain_keys(d)
        if not keys:
            continue
        for k in keys:
            old[k] = ''
        try:
            _write_synced(os.path.join(d, 'settings.json'), json.dumps(old, indent=1))
            done.append(d)
        except OSError:
            failed.append(d)
    return done, failed


def save_settings(s):
    if _unread['settings']:                     # first take in what the file holds, or it would be lost now
        kept = load_settings()
        if _unread['settings']:
            raise OSError('Another program has the settings file open, so Ellis could not save this. Your earlier '
                          'settings are still in it. Close that program, then try again')
        s.update({k: v for k, v in kept.items() if k not in s or s[k] == DEFAULTS.get(k)})
    out = dict(s)
    for k in SECRET_SETTINGS:
        if out.get(k):
            try:
                out[k] = protect_secret(out[k])
            except OSError:                     # DPAPI unavailable: the key works until Ellis closes, but is not saved
                out[k] = ''
                log_event('warning', f'Windows could not encrypt the {"VirusTotal" if k == "vt_key" else "MalwareBazaar"} '
                                     'key, so it was not saved. It works until Ellis closes; add it again after that.')
    # written whole and then swapped in: a crash or a full disk mid-write must not leave half a file, which would
    # read back as "no settings" and lose both keys along with everything else
    with _settings_lock:
        text = json.dumps(out, indent=1)
        # A choice the user made is saved also while another program has the seal open; the seal follows then.
        _late_seal['text'] = None if _write_synced(SETTINGS_FILE, text, sealed=True, seal_later=True) else text


_settings_lock = threading.Lock()
_late_seal = {'text': None}                 # what Ellis saved as the settings while their seal could not be written


def seal_settings_late():
    """Writes the seal that could not be written when the settings were saved. It is made from what Ellis saved, not
    from what is in the file now, so a change made by something else meanwhile is still noticed."""
    with _settings_lock:
        if _late_seal['text'] is not None:
            try:
                seal.about_to_write(SETTINGS_FILE, _late_seal['text'], 0)
                _late_seal['text'] = None
            except OSError:
                pass                                # still open elsewhere: tried again at the next look


LOG_MAX = 2 * 1024 * 1024                      # events.log is renamed to events.old.log past 2 MB, so it never grows forever


def log_event(level, text):
    line = f'{datetime.datetime.now():%Y-%m-%d %H:%M:%S}  {level.upper():8}  {text}'
    try:
        if os.path.getsize(LOG_FILE) > LOG_MAX:
            os.replace(LOG_FILE, LOG_FILE[:-4] + '.old.log')
    except OSError:
        pass
    try:
        # backslashreplace: NTFS allows a file name with half of a surrogate pair, which UTF-8 cannot hold
        with open(LOG_FILE, 'a', encoding='utf-8', errors='backslashreplace') as f:
            f.write(line + '\n')
    except (OSError, ValueError):
        pass
    if level == 'action':
        history_add('info', text[:1].upper() + text[1:], source='action')
    return line


# ----------------------------------------------------------------------------- protection history (30 days, on disk)
HISTORY_FILE = os.path.join(E.APP_DIR, 'history.jsonl')
HISTORY_DAYS, HISTORY_MAX = 30, 5000
_hist_lock = threading.Lock()


def history_add(level, title, detail='', path='', source=''):
    e = {'time': datetime.datetime.now().isoformat(timespec='seconds'), 'level': level, 'title': str(title)[:400],
         'detail': str(detail or '')[:3000], 'path': path or '', 'source': source}
    with _hist_lock:
        try:
            with open(HISTORY_FILE, 'a', encoding='utf-8', errors='backslashreplace') as f:
                f.write(json.dumps(e, ensure_ascii=False) + '\n')
        except (OSError, ValueError):
            pass


def history_read(days=HISTORY_DAYS, before=None):
    """Entries from the last `days` days, oldest first. before: ISO time; only entries older than it."""
    with _hist_lock:
        return _history_rows(days, before) or []


def _history_rows(days=HISTORY_DAYS, before=None):
    """history_read() for a caller that holds the lock. None when the file cannot be read right now."""
    cutoff = (datetime.datetime.now() - datetime.timedelta(days=days)).isoformat(timespec='seconds')
    try:
        with open(HISTORY_FILE, encoding='utf-8', errors='replace') as f:
            lines = f.read().split('\n')        # not splitlines(): a file name may hold U+2028, U+2029 or U+0085
    except OSError:
        return None
    out = []
    for ln in lines:
        try:
            e = json.loads(ln)
        except (ValueError, RecursionError):
            continue
        if isinstance(e, dict) and str(e.get('time', '')) >= cutoff and (before is None or str(e.get('time', '')) < before):
            out.append(e)
    return out[-HISTORY_MAX:]


def history_prune():
    """Drops what is too old. The lock is held from reading to writing, so nothing reported meanwhile is lost, and a
    history that cannot be read right now is left as it is."""
    with _hist_lock:
        keep = _history_rows()
        if keep is None:
            return
        tmp = HISTORY_FILE + '.tmp'
        try:
            with open(tmp, 'w', encoding='utf-8', errors='backslashreplace') as f:
                f.writelines(json.dumps(e, ensure_ascii=False) + '\n' for e in keep)
            os.replace(tmp, HISTORY_FILE)
        except OSError:
            pass


# ----------------------------------------------------------------------------- staying out of the way
_k32 = ctypes.WinDLL('kernel32', use_last_error=True)
_k32.GetCurrentThread.restype = wintypes.HANDLE
_k32.SetThreadPriority.argtypes = [wintypes.HANDLE, ctypes.c_int]
_k32.GetTickCount.restype = wintypes.DWORD
_k32.CreateFileW.restype = wintypes.HANDLE
_k32.CreateFileW.argtypes = [wintypes.LPCWSTR, wintypes.DWORD, wintypes.DWORD, ctypes.c_void_p, wintypes.DWORD,
                             wintypes.DWORD, wintypes.HANDLE]
_k32.ReadDirectoryChangesW.argtypes = [wintypes.HANDLE, ctypes.c_void_p, wintypes.DWORD, wintypes.BOOL, wintypes.DWORD,
                                       ctypes.POINTER(wintypes.DWORD), ctypes.c_void_p, ctypes.c_void_p]
_k32.CancelIoEx.argtypes = [wintypes.HANDLE, ctypes.c_void_p]
_k32.CloseHandle.argtypes = [wintypes.HANDLE]
INVALID_HANDLE = wintypes.HANDLE(-1).value


def background_thread(on=True):
    """Windows background mode for the calling thread: very low disk and memory priority as well as low CPU priority,
    so a scan's reads wait behind whatever the user is doing (the thing lab performance tests measure)."""
    try:
        _k32.SetThreadPriority(_k32.GetCurrentThread(), 0x00010000 if on else 0x00020000)
    except Exception:
        pass


class _LASTINPUTINFO(ctypes.Structure):
    _fields_ = [('cbSize', wintypes.UINT), ('dwTime', wintypes.DWORD)]


def idle_seconds():
    """Seconds since the last key press or mouse move."""
    li = _LASTINPUTINFO(ctypes.sizeof(_LASTINPUTINFO), 0)
    try:
        if not ctypes.windll.user32.GetLastInputInfo(ctypes.byref(li)):
            return 999.0
        return ((_k32.GetTickCount() - li.dwTime) & 0xFFFFFFFF) / 1000.0
    except Exception:
        return 999.0


QUIET = {'enabled': True, 'at': 0.0, 'busy': False}


def fullscreen_busy():
    """True while a full-screen game or video, or a presentation, is running (Windows' own "busy" signal, the one
    Focus assist uses). Asked at most every 5 seconds."""
    now = time.time()
    if now - QUIET['at'] < 5:
        return QUIET['busy']
    st = ctypes.c_int(0)
    try:
        ok = ctypes.windll.shell32.SHQueryUserNotificationState(ctypes.byref(st)) == 0
    except Exception:
        ok = False
    QUIET['at'], QUIET['busy'] = now, bool(ok and st.value in (2, 3, 4))   # busy, Direct3D full screen, presentation
    return QUIET['busy']


def quiet_now():
    return bool(QUIET['enabled']) and fullscreen_busy()


class _SYSTEM_POWER_STATUS(ctypes.Structure):
    _fields_ = [('ACLineStatus', ctypes.c_ubyte), ('BatteryFlag', ctypes.c_ubyte), ('BatteryLifePercent', ctypes.c_ubyte),
                ('SystemStatusFlag', ctypes.c_ubyte), ('BatteryLifeTime', wintypes.DWORD), ('BatteryFullLifeTime', wintypes.DWORD)]


def battery_saver_on():
    s = _SYSTEM_POWER_STATUS()
    try:
        return bool(_k32.GetSystemPowerStatus(ctypes.byref(s))) and s.SystemStatusFlag == 1
    except Exception:
        return False


METERED_PS = ('$p = [Windows.Networking.Connectivity.NetworkInformation, Windows.Networking.Connectivity, ContentType = WindowsRuntime]'
              '::GetInternetConnectionProfile(); if ($p) { $c = $p.GetConnectionCost(); '
              '"$($c.NetworkCostType)|$($c.Roaming)|$($c.OverDataLimit)" } else { "none" }')


def connection_state():
    """'offline', 'metered' (mobile data, roaming, or set as metered in Windows) or 'ok'."""
    txt = E.run_ps_file(METERED_PS, timeout=30).strip()
    if not txt or txt == 'none':
        return 'offline'
    parts = txt.split('|')
    if len(parts) == 3 and (parts[0] in ('Fixed', 'Variable') or parts[1] == 'True' or parts[2] == 'True'):
        return 'metered'
    return 'ok'


# ----------------------------------------------------------------------------- Windows notifications
TOAST_APP_ID = 'Ellis.Protection'
TOAST = {'aumid': '{1AC14E77-02E7-4E5D-B744-2EB1AE5198B7}\\WindowsPowerShell\\v1.0\\powershell.exe', 'held': []}


def register_toast_app(icon_png=''):
    """Registers Ellis as a notification sender for this Windows account (HKCU only), so notifications show
    "Ellis" and its icon instead of "Windows PowerShell". The uninstaller removes the key."""
    import winreg
    try:
        with winreg.CreateKey(winreg.HKEY_CURRENT_USER, 'Software\\Classes\\AppUserModelId\\' + TOAST_APP_ID) as k:
            winreg.SetValueEx(k, 'DisplayName', 0, winreg.REG_SZ, 'Ellis')
            if icon_png and os.path.isfile(icon_png):
                winreg.SetValueEx(k, 'IconUri', 0, winreg.REG_SZ, icon_png)
        TOAST['aumid'] = TOAST_APP_ID
        return True
    except OSError:
        return False


def flush_held_toasts():
    """After a full-screen app closes: one notification summing up what was held back."""
    held = TOAST['held']
    if not held or quiet_now():
        return
    TOAST['held'] = []
    n = len(held)
    toast('Ellis: ' + ('1 thing' if n == 1 else f'{n} things') + ' to look at', held[-1] if n == 1 else
          'While you were in a full-screen app. Open Ellis > Real-time protection to see them.', urgent=True)


def toast(title, text, urgent=False):
    """True when Windows was asked to show it; False when it is held back or could not be."""
    if not urgent and quiet_now():
        TOAST['held'].append(title + ': ' + text)
        del TOAST['held'][:-50]
        return False
    ps = ("[Windows.UI.Notifications.ToastNotificationManager, Windows.UI.Notifications, ContentType = WindowsRuntime] > $null;"
          "$t = [Windows.UI.Notifications.ToastNotificationManager]::GetTemplateContent([Windows.UI.Notifications.ToastTemplateType]::ToastText02);"
          "$x = $t.GetElementsByTagName('text'); $x.Item(0).AppendChild($t.CreateTextNode($env:G_T)) > $null;"
          "$x.Item(1).AppendChild($t.CreateTextNode($env:G_M)) > $null;"
          "[Windows.UI.Notifications.ToastNotificationManager]::CreateToastNotifier($env:G_A).Show([Windows.UI.Notifications.ToastNotification]::new($t))")
    try:
        V.OWN_CHILDREN.add(subprocess.Popen(
            [V.powershell_exe(), '-NoProfile', '-WindowStyle', 'Hidden', '-Command', ps],
            env=dict(os.environ, G_T=title[:120], G_M=text[:240], G_A=TOAST['aumid']), creationflags=E.NOWIN))
        return True
    except OSError:
        return False


# ----------------------------------------------------------------------------- quarantine
XOR = bytes(b ^ 0x6B for b in range(256))      # stored scrambled so the file can never run or be opened by accident


# Folders inside Windows that hold no part of Windows itself, where malware often drops files: those stay quarantinable.
WINDOWS_DROP_DIRS = ('temp', 'tasks', 'tracing', os.path.join('system32', 'spool', 'drivers', 'color'))


def windows_dir():
    buf = ctypes.create_unicode_buffer(300)
    n = ctypes.windll.kernel32.GetSystemWindowsDirectoryW(buf, 300)
    return buf.value if 0 < n < 300 else os.environ.get('SystemRoot', r'C:\Windows')


def quarantine_refused(path):
    """Why Ellis must not move this file, or ''. Windows' own files (System32, drivers, userinit.exe...) are never
    moved: Windows may not start without them. Junctions and short names are resolved first."""
    path = E.plain(path)
    # Both names of the Windows folder too: one that was given with a short 8.3 name would not be met by the resolved path.
    wins = {os.path.normcase(f(windows_dir())) for f in (os.path.normpath, os.path.realpath)}
    for p in {os.path.normcase(os.path.normpath(path)), os.path.normcase(os.path.realpath(path))}:
        p = re.sub(r'^\\\\[^\\]+\\([a-z])\$(?=\\)', r'\1:', p)      # \\pc\c$\... is drive C of that PC
        for win in wins:
            if not p.startswith(win + os.sep):
                continue
            rest = p[len(win) + 1:]
            if any(rest.startswith(d + os.sep) for d in WINDOWS_DROP_DIRS):
                continue                        # but look at the other form too: a link in there can lead to System32
            return ('it is part of Windows, and moving it could stop drivers loading or Windows starting. '
                    'Run the Microsoft Defender Offline scan (Tools), which can repair or remove infected system files safely')
    return ''


def should_auto_quarantine(r, settings):
    """The one rule for moving a file without asking, used by scans and real-time protection alike: Critical, matched
    to known malware (a threat list, Defender or an online lookup), in a user folder, and not part of Windows."""
    return (r.get('level') == 'critical' and bool(r.get('known_malware')) and bool(settings.get('auto_quarantine'))
            and E.user_writable(r.get('path') or '') and not quarantine_refused(r.get('path') or '')
            and not was_restored(r.get('sha256')))


# Files the user restored from quarantine. Ellis still warns about them, but does not move them again by itself:
# without this, real-time protection would see the restored file as new and put it straight back.
RESTORED_MAX = 500
_restored_lock = threading.Lock()


def _restored_path():
    return os.path.join(E.APP_DIR, 'restored.json')


def _restored_load(writing=False):
    """writing: the caller saves it again, so a list that cannot be read now raises instead of counting as empty."""
    try:
        text = seal.read_own(_restored_path(), 2.0 if writing else 0.3)
    except (FileNotFoundError, ValueError):
        text = ''
    except OSError:
        if writing:
            raise
        return {}
    state = seal.check(_restored_path(), 2.0 if writing else 0.5)
    if state == seal.BUSY:                      # not known now whether it is Ellis's own: not used, and not moved away
        if writing:
            raise OSError('another program has the list, its seal or the seal key open')
        return {}
    if state == seal.CHANGED:                   # an entry here stops automatic quarantine of that file: not believed
        seal.note(_restored_path(), seal.set_aside(_restored_path()))
        return {}
    if state == seal.UNSEALED:
        seal.seal_now(_restored_path())
    try:
        d = json.loads(text)
        return {k: v for k, v in d.items() if isinstance(k, str) and len(k) == 64} if isinstance(d, dict) else {}
    except (ValueError, RecursionError):
        return {}


def _patiently(do, wait=1.5):
    """do(), repeated for a moment while Windows refuses it: a backup or antivirus may have the file open."""
    end = time.monotonic() + wait
    while True:
        try:
            return do()
        except PermissionError:
            if time.monotonic() >= end:
                raise
            time.sleep(0.1)


def _restored_save(d):
    """Raises OSError when the list cannot be saved."""
    keep = dict(sorted(d.items(), key=lambda kv: str(kv[1]))[-RESTORED_MAX:])
    os.makedirs(E.APP_DIR, exist_ok=True)
    _write_synced(_restored_path(), json.dumps(keep), sealed=True)


def was_restored(sha256):
    if not isinstance(sha256, str) or len(sha256) != 64:
        return False
    with _restored_lock:                        # reading the list and its seal must not get in the way of saving them
        return sha256.lower() in _restored_load()


def restored_add(sha256):
    with _restored_lock:
        try:
            d = _restored_load(writing=True)
            d[sha256.lower()] = datetime.datetime.now().isoformat(timespec='seconds')
            _restored_save(d)
        except OSError as e:
            log_event('error', f'could not note that a file was restored: {e.strerror or e}. If it was reported as malware, '
                               'automatic quarantine may move it again')


def restored_discard(sha256):
    """Quarantining a file again on purpose ends its exemption."""
    with _restored_lock:
        try:
            d = _restored_load(writing=True)
            if d.pop(str(sha256).lower(), None) is not None:
                _restored_save(d)
        except OSError as e:
            log_event('error', f'could not take a file off the list of restored files: {e.strerror or e}')


# Commands Ellis found no harm in but cannot judge, and has told the user about (S.command_kind), so that they do not come back
# after every restart. Only fingerprints. Anything wrong with this file counts as "nothing told yet": it can make Ellis say
# something twice, never keep it quiet. So it is not in seal.FILES or LATE, whose files are taken over as they stand.
TOLD_MAX = 1000
_told = {}                                  # {} until read; the list in memory decides from then on
_told_lock = threading.Lock()


def _told_path():
    return os.path.join(E.APP_DIR, 'told.json')


def _told_list():
    new = _told.setdefault('list', {})
    if not _told.get('read'):
        wait = 0 if 'read' in _told else 1.0
        _told['read'] = False                   # while another program has it open: tried again next time, not saved over
        try:
            text = seal.read_own(_told_path(), wait)
            state = seal.check(_told_path(), wait)
            if state == seal.BUSY:
                return new
            if state == seal.OK:
                old = {k: v for k, v in json.loads(text).items() if len(k) == 32 and isinstance(v, str) and k not in new}
                _told['list'] = {**old, **new}
            else:
                log_event('warning', 'told.json was not written by Ellis, so it is not used')
        except (FileNotFoundError, ValueError, AttributeError, RecursionError):
            pass
        except OSError:
            return new
        _told['read'] = True
    return _told['list']


def was_told(kind):
    with _told_lock:
        day = _told_list().get(kind)
    if day and day != datetime.date.today().isoformat():
        told_add([kind])                    # still in use: the last to be dropped
    return bool(day)


def told_add(kinds):
    with _told_lock:
        d = _told_list()
        for k in kinds:
            d.pop(k, None)
            d[k] = datetime.date.today().isoformat()
        for k in list(d)[:-TOLD_MAX]:
            del d[k]
        if not _told['read']:
            return
        try:
            _write_synced(_told_path(), json.dumps(d), sealed=True)
        except OSError as e:
            log_event('error', f'could not save which commands were already reported: {e.strerror or e}')


WAITING = SG.Waiting()                      # what waits outlives the monitor, as TOAST['held'] does
_telling = threading.Lock()


def tell_waiting(w, settings):
    """One notification about everything whose turn it is. What nobody was shown stays, and is not remembered as told."""
    if not w or not w.groups:
        return
    if not settings.get('notify'):
        w.forget()
        return
    with _telling:
        if quiet_now() or w.clock() < w.again:
            return
        who, items = w.due()
        if not items:
            return
        worst = max((v[0] for v in items.values()), key=E.LEVELS.index)
        text = next(iter(items.values()))[1] if len(items) == 1 else (
            f'{len(items)} different commands' + (f' of {len(who)} programs' if len(who) > 1 else '')
            + ' to look at. Open Ellis > Real-time protection > Event log.')
        if toast(f'Ellis: {worst.upper()} risk', text, urgent=True):
            w.done(who, items)
            told_add([k for k in items if isinstance(k, str)])
        else:
            w.again = w.clock() + 60


class _Changed(Exception):
    """The file is not the one that was scanned, or changed while it was being copied."""


CHANGED_MSG = ('the file changed after it was scanned, so Ellis left it where it is. Scan it again, then decide.')


def _write_synced(path, data, sealed=False, seal_later=False):
    """Writes a small file so that it is really on the disk before the caller goes on (a power cut right after
    quarantine removes the original must not leave an empty copy behind). sealed=True also records its fingerprint
    (seal.py), for the files Ellis checks were not changed by something else. When that cannot be done the file is not
    written either (OSError), except with seal_later=True. Returns False when the fingerprint is still to be made."""
    tmp, done = path + '.tmp', True
    if sealed:
        raw = data.encode('utf-8')
        with open(tmp, 'wb') as f:
            f.write(raw)
            f.flush()
            os.fsync(f.fileno())
        try:
            seal.about_to_write(path, raw)
        except OSError:
            if not seal_later:
                raise
            done = False
    else:
        with open(tmp, 'w', encoding='utf-8') as f:
            f.write(data)
            f.flush()
            os.fsync(f.fileno())
    end = time.monotonic() + 2.0
    while True:
        try:
            os.replace(tmp, path)
            return done
        except PermissionError:         # another program has the old file open for a moment; a read-only file stays refused
            if time.monotonic() >= end or not os.access(path, os.W_OK):
                raise
            time.sleep(0.1)


UNFINISHED = 'unfinished-payload.bin'           # the copy while it is being made; only a complete one is called payload.bin


def _full_path(path):
    """The same file by its ordinary full path. A start-up entry may name it as C:/x/y.exe or C:\\x\\bin\\..\\y.exe; saved like
    that, the way back out of quarantine would be refused. A \\\\?\\ path is left alone: Windows takes it literally."""
    path = re.sub(r'::\$DATA$', '', path, flags=re.I)       # the long name for the file's own contents, not a hidden part
    if path.startswith('\\\\?\\'):
        short = '\\\\' + path[8:] if path[:8].upper() == '\\\\?\\UNC\\' else path
        try:
            return short if short != path and os.path.samefile(short, path) else path
        except OSError:
            return path
    path = os.path.abspath(path)
    return path[4:] if path.startswith('\\\\.\\') and path[5:7] == ':\\' else path


def _not_movable(path):
    """Why this path (from _full_path) is not a file Ellis can move and later put back, or ''."""
    if ':' in os.path.splitdrive(path)[1]:
        host = path[:path.index(':', len(os.path.splitdrive(path)[0]))]
        return (f'this is a hidden part (a data stream) of the file {host}, and Ellis can only move whole files. '
                'Look at that file, and delete it yourself if you do not need it')
    if os.path.islink(path):                    # opening it reads the real file, but removing it removes only the link
        return (f'this is only a link. The file itself is {E.plain(os.path.realpath(path))}. '
                'Scan that file, then quarantine it there')
    try:
        _restore_target({'original_path': path, 'name': os.path.basename(path)})
    except ValueError as e:
        return f'Ellis could not put it back later ({e}), so it was left where it is'
    return ''


def quarantine(path, r=None):
    """Moves a file into quarantine. Returns (ok, message).

    The order is what keeps the file safe: copy it, force the copy and its record to disk, check that the copy is
    complete and that the file is still the one that was scanned, and only then remove the original. Whatever goes
    wrong before the last step (disk full, Ellis closed, power cut) leaves the original untouched."""
    if not os.path.isfile(path):
        return False, 'file not found'
    path = _full_path(path)
    why = quarantine_refused(path)
    if why:
        log_event('info', f'did not quarantine {path}: part of Windows')
        return False, why
    why = _not_movable(path)
    if why:
        log_event('info', f'did not quarantine {path}: {why}')
        return False, why
    try:
        st = os.stat(path)
    except OSError as e:
        return False, f'could not quarantine: {e}'
    want = str((r or {}).get('sha256') or '').lower()
    h = hashlib.sha256()
    qid = datetime.datetime.now().strftime('%Y%m%d-%H%M%S-') + os.urandom(3).hex()
    d = os.path.join(E.QDIR, qid)
    payload = os.path.join(d, 'payload.bin')
    try:
        os.makedirs(d, exist_ok=True)
        part = os.path.join(d, UNFINISHED)
        with open(path, 'rb') as fi, open(part, 'wb') as fo:
            while True:
                c = fi.read(4 * E.MB)
                if not c:
                    break
                h.update(c)
                fo.write(c.translate(XOR))
            fo.flush()
            os.fsync(fo.fileno())
        if len(want) == 64 and h.hexdigest() != want:
            raise _Changed()
        _patiently(lambda: os.rename(part, payload))
        zone = ''
        try:
            with open(path + ':Zone.Identifier', encoding='utf-8', errors='replace') as f:
                zone = f.read(4096)
        except OSError:
            pass
        meta = {'id': qid, 'original_path': path, 'name': os.path.basename(path), 'size': st.st_size,
                'sha256': h.hexdigest(), 'quarantined_at': datetime.datetime.now().isoformat(timespec='seconds'),
                'level': (r or {}).get('level', '?'), 'score': (r or {}).get('score', 0), 'verdict': (r or {}).get('verdict', ''),
                'reasons': [t for p, t, x in sorted((r or {}).get('reasons', []), key=lambda z: -z[0])[:8]], 'zone': zone}
        _write_synced(os.path.join(d, 'meta.json'), json.dumps(meta, indent=1))
        now = os.stat(path)
        if os.path.getsize(payload) != st.st_size or (now.st_size, now.st_mtime_ns) != (st.st_size, st.st_mtime_ns):
            raise _Changed()                    # written to while it was being copied: the copy may be incomplete
        os.chmod(path, 0o666)
        os.remove(path)
    except _Changed:
        shutil.rmtree(d, ignore_errors=True)
        log_event('info', f'did not quarantine {path}: it changed after the scan')
        return False, CHANGED_MSG
    except PermissionError:
        shutil.rmtree(d, ignore_errors=True)
        return False, ('the file is in use or protected. Close the program using it (or end it in Task Manager), '
                       'then try again. If it keeps coming back, run the Microsoft Defender Offline scan (Tools).')
    except OSError as e:
        shutil.rmtree(d, ignore_errors=True)
        return False, f'could not quarantine: {e}'
    log_event('action', f'quarantined {path} -> {qid}')
    restored_discard(h.hexdigest())
    return True, qid


QID_RX = re.compile(r'^\d{8}-\d{6}-[0-9a-f]{6}$')
RECOVERED_DIR = 'Ellis recovered'


def _read_meta(qid, wait=2.0):
    """The saved details of one item, or None if they are missing or damaged. PermissionError: they are there, but
    another program still had them open after `wait` seconds. That is not damage, so nothing may be given up for it."""
    p = os.path.join(E.QDIR, qid, 'meta.json')
    if not os.path.isfile(p):
        return None
    try:
        m = json.loads(seal.read_own(p, wait))
        return m if isinstance(m, dict) and m.get('id') == qid else None
    except PermissionError:
        raise
    except (OSError, ValueError, RecursionError):
        return None


def _busy_item(qid):
    """An entry for an item whose details another program has open right now."""
    try:
        size = os.path.getsize(os.path.join(E.QDIR, qid, 'payload.bin'))
    except OSError:
        size = 0
    return {'id': qid, 'name': f'Item {qid}', 'original_path': '', 'size': size, 'sha256': '',
            'quarantined_at': '', 'level': 'unknown', 'score': None,
            'verdict': 'The details of this item (its name and where it came from) cannot be read right now, most likely '
                       'because another program has them open. Open this page again in a moment.',
            'reasons': [], 'zone': ''}


def _damaged_item(qid):
    """An entry for a quarantined file whose details are lost but whose contents are still there. It used to be
    hidden, which left a file the user could neither see, restore nor delete."""
    try:
        size = os.path.getsize(os.path.join(E.QDIR, qid, 'payload.bin'))
    except OSError:
        return None
    try:
        when = datetime.datetime.strptime(qid[:15], '%Y%m%d-%H%M%S').isoformat(timespec='seconds')
    except ValueError:
        when = ''
    return {'id': qid, 'damaged': True, 'name': f'Damaged item {qid}', 'original_path': '', 'size': size, 'sha256': '',
            'quarantined_at': when, 'level': 'unknown', 'score': None,
            'verdict': 'The details of this item (its name and where it came from) could not be read. What was '
                       f'stored is still here, but it may be incomplete. Restore saves it in Documents\\{RECOVERED_DIR} with '
                       'the ending .quarantined, so it cannot run by accident.',
            'reasons': [], 'zone': ''}


def quarantine_list():
    items = []
    try:
        names = sorted(os.listdir(E.QDIR), reverse=True)
    except FileNotFoundError:
        return items                                # nothing was ever quarantined
    wait = 0.3                                      # for all items together, so locked ones cannot hold up the list
    for qid in names:
        if not QID_RX.match(qid):
            continue
        try:
            m = _read_meta(qid, wait) or _damaged_item(qid)
        except PermissionError:
            m, wait = _busy_item(qid), 0.0
        if m:
            items.append(m)
    return items


def _qdir(qid):
    """The folder of one quarantined item. Refuses anything that is not a real quarantine id inside the quarantine
    folder, so a crafted id can never point a delete or restore somewhere else."""
    if not isinstance(qid, str) or not QID_RX.match(qid):
        raise ValueError('not a quarantine id')
    root = os.path.normcase(os.path.realpath(E.QDIR))
    d = os.path.realpath(os.path.join(E.QDIR, qid))
    if os.path.normcase(os.path.dirname(d)) != root or not (
            os.path.isfile(os.path.join(d, 'meta.json')) or os.path.isfile(os.path.join(d, 'payload.bin'))):
        raise ValueError('no such quarantined item')
    return d


class _OddPath(ValueError):
    """The saved original location is not written as an ordinary full path."""


def _tidy_meta(meta):
    """The saved details with the location in its ordinary spelling. Versions up to 1.7.9 saved it just as a start-up entry
    wrote it (C:\\x\\bin\\..\\y.exe). It is only respelled here; whether a file may go there is for _restore_target to say. Not
    abspath: that would make a full path out of one that is not, and cut a dot off the end of a name."""
    dest, name = meta.get('original_path'), meta.get('name')
    if not isinstance(dest, str):
        return meta
    dest = re.sub(r'::\$DATA$', '', dest.replace('/', '\\'), flags=re.I)
    name = re.sub(r'::\$DATA$', '', name, flags=re.I) if isinstance(name, str) else name
    if dest.startswith('\\\\.\\') and dest[5:7] == ':\\':
        dest = dest[4:]
    return dict(meta, original_path=dest if dest.startswith('\\\\?\\') else os.path.normpath(dest), name=name)


def _restore_target(meta):
    """Where a restored file may go: the full path it came from, with the same file name. Never into Windows's own
    folders; the ones ordinary programs write to (Windows\\Temp and the like) are allowed, as quarantine takes files from there."""
    dest = meta.get('original_path')
    if isinstance(dest, str):
        dest = dest.replace('/', '\\')          # saved like that by versions up to 1.7.9
    bare = E.plain(dest) if isinstance(dest, str) else ''        # a name ending in a dot or space is kept with \\\\?\\ in front
    if not (re.match(r'^[A-Za-z]:\\', bare) or re.match(r'^\\\\(?!\.+\\)[^\\/:*?"<>|]+\\[^\\/:*?"<>|]+\\', bare)) \
            or ':' in bare[2:] or '..' in bare.replace('/', '\\').split('\\'):
        raise _OddPath('the saved original location is not a normal file path')
    if not meta.get('name') or dest.endswith(('\\', '/')) or os.path.basename(dest) != meta.get('name'):
        raise ValueError('the saved original location does not match the file name')
    if quarantine_refused(dest):
        raise ValueError('the saved original location is inside Windows')
    return dest if dest.startswith('\\\\?\\') else os.path.normpath(dest)      # C:\\x\\.\\y.exe is C:\\x\\y.exe


def _free_name(dest):
    """dest, or "name (restored).ext", "name (restored 2).ext"... : the first one that nothing is using."""
    if not os.path.lexists(dest):
        return dest
    b, e = os.path.splitext(dest)
    for i in range(1, 1000):
        cand = f'{b} (restored){e}' if i == 1 else f'{b} (restored {i}){e}'
        if not os.path.lexists(cand):
            return cand
    raise ValueError('there are too many restored copies of this file in that folder already')


def _any_length(path):
    """The path in the form Windows takes at any length. Without it, 259 characters is the most."""
    if path.startswith('\\\\?\\'):
        return path
    return '\\\\?\\UNC' + path[1:] if path.startswith('\\\\') else '\\\\?\\' + path


def _restore_folder(dest):
    """dest, once its folder is there. When it cannot be (a USB drive that is not connected, a network folder that is
    gone), a place in Documents instead: a file that could never leave quarantine would be as good as deleted."""
    try:
        os.makedirs(_any_length(os.path.dirname(dest)), exist_ok=True)
        return dest
    except OSError as e:
        other = os.path.join(E.HOME, 'Documents', RECOVERED_DIR, os.path.basename(dest))
        os.makedirs(os.path.dirname(other), exist_ok=True)
        log_event('info', f'{os.path.dirname(dest)} cannot be reached ({e.strerror or e}), so the file is restored to {other}')
        return other


def _erase_item(d):
    """Deletes one item: the contents first, its details only once that worked. Another program may have the contents
    open; deleting the details first then left contents nobody could name. Raises OSError if they stay open."""
    try:
        _patiently(lambda: os.remove(os.path.join(d, 'payload.bin')))
    except FileNotFoundError:
        pass
    _patiently(lambda: shutil.rmtree(d))


def _reads_back(path, sha256, size):
    """True if the file on the disk holds exactly these bytes. An antivirus may keep it closed for a moment."""
    end = time.monotonic() + 3
    while True:
        h, n = hashlib.sha256(), 0
        try:
            with open(path, 'rb') as f:
                for c in iter(lambda: f.read(4 * E.MB), b''):
                    h.update(c)
                    n += len(c)
            return n == size and h.hexdigest() == sha256
        except FileNotFoundError:
            return False
        except OSError:
            if time.monotonic() >= end:
                return False
            time.sleep(0.1)


def quarantine_tidy(age=600):
    """Clears what an interrupted quarantine left behind: a folder with only an unfinished copy in it, or nothing. The
    file it was made from was never touched. One being made right now is left alone: it is recent, and open."""
    try:
        names = [q for q in os.listdir(E.QDIR) if QID_RX.match(q)]
    except OSError:
        return
    for qid in names:
        d = os.path.join(E.QDIR, qid)
        try:
            inside = os.listdir(d)
            if inside not in ([], [UNFINISHED]) \
                    or time.time() - max(os.stat(os.path.join(d, x)).st_mtime for x in ['', *inside]) < age:
                continue
            for x in inside:
                os.remove(os.path.join(d, x))
            os.rmdir(d)
        except OSError:
            pass


def quarantine_restore(qid):
    """Puts a quarantined file back and returns where it went. Never overwrites a file: if the name is taken, the
    restored copy gets "(restored)" added. The copy is written under a temporary name, forced to disk and checked
    against the fingerprint taken when it was quarantined; only then does it get its real name, and only after it was
    read back under that name is it removed from quarantine. A failure on the way leaves the item in quarantine and nothing half-written."""
    d = _qdir(qid)
    if not os.path.isfile(os.path.join(d, 'payload.bin')):
        raise ValueError('nothing is left of this item in quarantine')
    try:
        meta = _read_meta(qid)
    except PermissionError:
        raise ValueError('another program has the details of this item open. It is still in quarantine; try again in a '
                         'moment') from None
    recovered = os.path.join(E.HOME, 'Documents', RECOVERED_DIR, f'recovered-{qid}.quarantined')
    if meta is None:                    # details lost: the contents go to a fixed, harmless place and name
        meta, dest = {}, recovered
    else:
        meta = _tidy_meta(meta)
        try:
            dest = _restore_target(meta)
        except _OddPath:                # such as a data stream of another file, which versions up to 1.7.9 took in
            if not os.path.isabs(meta.get('original_path') or ''):
                raise
            dest = recovered
            log_event('info', f'{meta["original_path"]} is not a place a file can be put back to, so {qid} is restored to {dest}')
    dest = _restore_folder(dest)
    long = _any_length(dest)
    tmp = os.path.join(os.path.dirname(long), f'.ellis-restore-{os.urandom(4).hex()}.tmp')
    h, n = hashlib.sha256(), 0
    try:
        with open(os.path.join(d, 'payload.bin'), 'rb') as fi, open(tmp, 'xb') as fo:
            while True:
                c = fi.read(4 * E.MB)
                if not c:
                    break
                c = c.translate(XOR)
                h.update(c)
                n += len(c)
                fo.write(c)
            fo.flush()
            os.fsync(fo.fileno())
        want, size = meta.get('sha256'), meta.get('size')
        if (isinstance(want, str) and len(want) == 64 and h.hexdigest() != want.lower()) \
                or (isinstance(size, int) and not isinstance(size, bool) and size != n):
            raise ValueError('the copy in quarantine is damaged (it no longer matches the file that was quarantined), '
                             'so it was not restored. It is still in quarantine')
        if meta.get('zone'):                    # before the rename, which takes it along: done afterwards, it would
            try:                                # make a new, empty file if something had removed the restored one
                with open(tmp + ':Zone.Identifier', 'w', encoding='utf-8') as f:
                    f.write(meta['zone'])       # keep Windows' "downloaded from the internet" warning
            except OSError:
                pass
        for _ in range(50):
            final = _free_name(long)
            try:
                os.rename(tmp, final)           # on Windows this fails if the name was taken meanwhile: never overwrites
                break
            except FileExistsError:
                continue
        else:
            raise ValueError('could not find a free name for the restored file')
    except BaseException:
        try:
            os.remove(tmp)
        except OSError:
            pass
        raise
    restored_add(h.hexdigest())                 # before the check, or real-time protection could take the file meanwhile
    there = _reads_back(final, h.hexdigest(), n)
    final = os.path.join(os.path.dirname(dest), os.path.basename(final))
    if not there:
        restored_discard(h.hexdigest())
        log_event('error', f'restored {qid} -> {final}, but the file was gone, changed or blocked right after')
        raise ValueError('another program, such as your antivirus, removed, changed or blocked the file as soon as it was '
                         f'back in {os.path.dirname(final)}. Ellis kept its copy in quarantine')
    log_event('action', f'restored {qid} -> {final}')
    try:
        _erase_item(d)
    except OSError as e:
        log_event('error', f'{qid} was restored, but its copy could not be removed from quarantine: {e.strerror or e}')
    return final


def quarantine_delete(qid):
    _erase_item(_qdir(qid))
    log_event('action', f'permanently deleted quarantined item {qid}')


# ----------------------------------------------------------------------------- Rewind (trial)
# Earlier versions of personal files, kept on this PC so they can be put back after ransomware (rewind.py). Off unless
# the user turns it on. Ellis only ever copies files into the store by itself; putting a file back happens when the
# user asks for it, and the version it replaces is kept, so that can be undone. Saving stops the moment the
# ransomware watch raises an alarm, so what an attack wrote cannot take the place of the good versions.
REWIND_DIR = os.path.join(E.APP_DIR, 'Rewind')
REWIND_EVERY = 30 * 60              # seconds between snapshots while real-time protection is on
REWIND_QUIET = 120                  # a file the folder watch saw change is saved once it has been left alone this long
REWIND_WINDOWS = (10, 60, 24 * 60, 7 * 24 * 60)     # minutes before the alarm that "put back" may reach
_rewind = {'vault': None, 'cap': None, 'thread': None, 'last': 0.0, 'saved': 0.0, 'stored': 0, 'error': '',
           'fails': 0}                      # last: when a run was last tried; saved: when one last did its work
_rewind_lock = threading.Lock()


def rewind_folders():
    """Documents, Desktop and Pictures, also inside OneDrive. Music and videos are left out: they are large, rarely
    edited, and would fill the store."""
    dirs = E.personal_dirs('Documents', 'Desktop', 'Pictures')
    od = os.environ.get('OneDrive')
    if od:
        dirs += [os.path.join(od, x) for x in ('Documents', 'Desktop', 'Pictures')]
    out, seen = [], set()
    for d in dirs:
        k = os.path.normcase(os.path.realpath(d))
        if os.path.isdir(d) and k not in seen:
            seen.add(k)
            out.append(d)
    return out


def rewind_vault(settings):
    import rewind
    cap = int(settings.get('rewind_cap') if settings.get('rewind_cap') in REWIND_CAPS else '2') * 2 ** 30
    with _rewind_lock:
        if _rewind['vault'] is None or _rewind['vault'].root != REWIND_DIR:
            _rewind['vault'] = rewind.Vault(REWIND_DIR, cap)
        _rewind['vault'].cap = cap
        return _rewind['vault']


def _rewind_incident():
    try:
        with open(os.path.join(REWIND_DIR, 'incident.json'), encoding='utf-8') as f:
            d = json.load(f)
        return d if isinstance(d, dict) and isinstance(d.get('at'), (int, float)) else None
    except (OSError, ValueError):
        return None


def rewind_alarm(settings, title):
    """The ransomware watch raised an alarm: stop saving and remember when. Returns how many files have an earlier
    version, for the alert's text (0 when Rewind is off or holds nothing)."""
    if not settings.get('rewind'):
        return 0
    v = rewind_vault(settings)
    if not v.frozen():
        v.freeze(title)
        with open(os.path.join(REWIND_DIR, 'incident.json'), 'w', encoding='utf-8') as f:
            json.dump({'at': time.time(), 'title': str(title)[:200]}, f)
        log_event('action', 'Rewind stopped saving new versions: ' + str(title)[:200])
    return len(v.index)


def rewind_snapshot(settings, stop=lambda: False):
    """One snapshot run, on the calling thread. Returns how many versions were stored."""
    v = rewind_vault(settings)
    n = v.snapshot(rewind_folders(), stop=stop)
    if v.closed:                                        # deleted meanwhile: the first run of a new store is due at once
        return 0
    _rewind.update(last=time.time(), stored=n, error='', fails=0)
    if not v.frozen():                                  # after an alarm nothing is saved, so the time stays
        _rewind['saved'] = time.time()
    if n:
        log_event('info', f'Rewind saved {n:,} changed file{"s" if n != 1 else ""}')
    if v.full:
        log_event('info', f'Rewind is full: {v.full:,} new or changed files were not saved (raise its size in Settings)')
    return n


def rewind_status(settings):
    on = bool(settings.get('rewind'))
    out = {'ok': True, 'on': on, 'exists': os.path.isdir(REWIND_DIR), 'files': 0, 'versions': 0, 'used': 0,
           'cap': int(settings.get('rewind_cap') if settings.get('rewind_cap') in REWIND_CAPS else '2') * 2 ** 30,
           'frozen': False, 'full': 0, 'last': _rewind['saved'], 'incident': None, 'folders': rewind_folders(),
           'busy': bool(_rewind['thread'] and _rewind['thread'].is_alive())}
    if out['exists']:
        v = rewind_vault(settings)
        inc = _rewind_incident()
        files, versions = v.counts()
        out.update(files=files, versions=versions, used=v.used(),
                   frozen=v.frozen(), full=v.full, incident=inc)
    return out


def _rewind_span(minutes):
    inc = _rewind_incident()
    at = inc['at'] if inc else time.time()          # after the alarm: only what still looks encrypted (rewind.plan)
    return at - max(1, int(minutes)) * 60, at


def rewind_plan(settings, minutes):
    """What would be put back: files changed from `minutes` before the alarm (or before now, with no alarm) that
    have an earlier version. Changes nothing."""
    if int(minutes) not in REWIND_WINDOWS:
        return {'ok': False, 'error': 'Pick one of the listed time spans.'}
    if not os.path.isdir(REWIND_DIR):
        return {'ok': False, 'error': 'Rewind has not saved anything yet.'}
    start, end = _rewind_span(minutes)
    plan = rewind_vault(settings).plan(start, end)
    return {'ok': True, 'start': start, 'restore': len(plan['restore']), 'no_version': len(plan['no_version']),
            'changed_since': len(plan['changed_since']), 'whole': len(plan['whole']),
            'newer': sum(1 for it in plan['restore'] if it['newer']), 'bytes': sum(it['size'] for it in plan['restore']),
            'sample': [it['path'] for it in plan['restore'][:200]], 'no_version_sample': plan['no_version'][:50],
            '_items': plan['restore']}


def rewind_restore(settings, minutes):
    """Puts the earlier versions back. Each file's present contents are stored first, so it can be undone."""
    plan = rewind_plan(settings, minutes)
    if not plan.get('ok'):
        return plan
    res = rewind_vault(settings).restore(plan['_items'])
    log_event('action', f'Rewind put back {len(res["ok"]):,} files' + (f'; {len(res["failed"]):,} could not be put back'
                                                                         if res['failed'] else ''))
    return {'ok': True, 'restored': len(res['ok']), 'failed': [f'{p}: {why}' for p, why in res['failed'][:50]],
            'failed_count': len(res['failed'])}


def rewind_files(settings, query=''):
    """Files with saved versions, for the list in Settings."""
    if not os.path.isdir(REWIND_DIR):
        return {'ok': True, 'files': [], 'total': 0}
    rows, total = rewind_vault(settings).listing(str(query or '')[:200])
    return {'ok': True, 'files': rows, 'total': total}


def rewind_restore_one(settings, path, taken):
    """Puts one saved version of one file back. What the file holds now is stored first."""
    if not os.path.isdir(REWIND_DIR):
        return {'ok': False, 'error': 'Rewind has not saved anything yet.'}
    v = rewind_vault(settings)
    it = v.item(path, taken)
    if not it:
        return {'ok': False, 'error': 'That saved version is no longer there.'}
    res = v.restore([it])
    if res['failed']:
        return {'ok': False, 'error': 'Could not put it back: ' + res['failed'][0][1]}
    log_event('action', f'Rewind put back one file: {it["path"]}')
    return {'ok': True, 'path': it['path']}


def rewind_resume(settings):
    v = rewind_vault(settings)
    v.thaw()
    try:
        os.remove(os.path.join(REWIND_DIR, 'incident.json'))
    except OSError:
        pass
    _rewind['last'] = 0.0                   # look at everything now: what changed or was put back meanwhile is not on any list
    log_event('action', 'Rewind is saving new versions again')
    return {'ok': True}


def rewind_clear():
    """Deletes every saved version. Only ever the Rewind folder inside Ellis's own data folder. A run under way is ended
    first (Vault.end), or it would write its list of files back, naming copies that are gone. The wait for it is outside
    _rewind_lock: the status and an alarm need that lock."""
    while True:
        with _rewind_lock:
            v = _rewind['vault']
            if v is None or v.closed:
                _rewind.update(vault=None, last=0.0, saved=0.0, stored=0)
                if os.path.isdir(REWIND_DIR) and os.path.dirname(os.path.abspath(REWIND_DIR)) == os.path.abspath(E.APP_DIR):
                    shutil.rmtree(REWIND_DIR, ignore_errors=True)
                left = os.path.isdir(REWIND_DIR)        # asked here: whoever waits for the lock may make a new, empty store
                break
        v.end()
    if left:
        log_event('error', 'Rewind: not all saved versions could be deleted')
        return {'ok': False, 'error': 'Not all saved versions could be deleted: another program may have one of them open. '
                                      'Rewind is off. Please try again.'}
    log_event('action', 'Rewind: all saved versions were deleted')
    return {'ok': True}


# ----------------------------------------------------------------------------- ransomware tripwire
TRIP_NAME = '!AAA Ellis tripwire - do not edit.docx'
OLD_TRIP_NAMES = ('!AAA Port' + 'cullis tripwire - do not edit.docx', '!AAA Guardian tripwire - do not edit.docx')  # earlier names


def tripwire_dirs():
    dirs = E.personal_dirs('Documents', 'Desktop', 'Pictures', 'Music', 'Videos')
    od = os.environ.get('OneDrive')
    if od:
        dirs += [os.path.join(od, 'Documents'), os.path.join(od, 'Desktop'), os.path.join(od, 'Pictures')]
    return [d for d in dirs if os.path.isdir(d)]


def tripwire_paths(name=TRIP_NAME):
    return [os.path.join(d, name) for d in tripwire_dirs()]


def remove_old_tripwires():
    """Deletes bait files made under the earlier names (only those exact file names)."""
    for p in [q for n in OLD_TRIP_NAMES for q in tripwire_paths(n)]:
        try:
            if os.path.isfile(p):
                os.chmod(p, 0o666)
                os.remove(p)
        except OSError:
            pass


def tripwire_setup(dirs=None):
    """Makes the bait files, in all folders or only in `dirs`. Returns (bait files, folders that refused one): a folder
    Ellis may not write to must not cost the others their bait."""
    import ctypes
    if dirs is None:
        remove_old_tripwires()
    made, failed = [], []
    for d in tripwire_dirs() if dirs is None else [d for d in dirs if os.path.isdir(d)]:
        p = os.path.join(d, TRIP_NAME)
        if not os.path.exists(p):
            body = b'PK\x03\x04' + b'Ellis ransomware tripwire. If this file changes, something is encrypting your files.\n' * 40
            opened = False
            try:
                with open(p, 'wb') as f:
                    opened = True
                    f.write(body)
            except OSError as e:
                log_event('error', f'tripwire: no bait file in {d}: {e.__class__.__name__}: {e}')
                failed.append(d)
                if opened:                                        # half written (disk full): not a bait
                    try:
                        os.remove(p)
                    except OSError:
                        pass
                continue
            ctypes.windll.kernel32.SetFileAttributesW(p, 0x2)     # hidden
        made.append(p)
    return made, failed


def tripwire_remove():
    remove_old_tripwires()
    for p in tripwire_paths():
        try:
            os.chmod(p, 0o666)
            os.remove(p)
        except OSError:
            pass


def file_sig(p):
    try:
        st = os.stat(p)
        return (st.st_size, st.st_mtime_ns)
    except OSError:
        return None


# ----------------------------------------------------------------------------- real-time monitor
def watch_folders(chosen=None):
    """(folder, depth) pairs to watch. chosen: the 'watch_folders' setting. Start-up folders are always watched.
    Documents and OneDrive are watched at their top level only (depth 1), which keeps the 2-second poll cheap."""
    sel = set((DEFAULTS['watch_folders'] if chosen is None else str(chosen)).split(','))
    od = os.environ.get('OneDrive')
    f = [(d, 1) for d in S.startup_dirs()]
    if 'downloads' in sel:
        f += [(d, 2) for d in E.personal_dirs('Downloads')]
    if 'desktop' in sel:
        f += [(d, 1) for d in E.personal_dirs('Desktop')]
        if od:
            f.append((os.path.join(od, 'Desktop'), 1))
    if 'documents' in sel:
        f += [(d, 1) for d in E.personal_dirs('Documents')]
        if od:
            f.append((os.path.join(od, 'Documents'), 1))
    if 'onedrive' in sel and od:
        f.append((od, 1))
    for mc in (os.path.join(os.environ.get('APPDATA', ''), '.minecraft', 'mods'),):
        if os.path.isdir(mc):
            f.append((mc, 1))
    return [(p, d) for p, d in f if os.path.isdir(p)]


def parse_notify(raw, root):
    """[(action, full path)] from a FILE_NOTIFY_INFORMATION buffer. Actions: 1 added, 2 removed, 3 modified,
    4 renamed (old name), 5 renamed (new name)."""
    out, off = [], 0
    while off + 12 <= len(raw):
        nxt, action, ln = struct.unpack_from('<III', raw, off)
        name = raw[off + 12:off + 12 + ln].decode('utf-16-le', 'replace')
        out.append((action, os.path.join(root, name)))
        if not nxt:
            break
        off += nxt
    return out


class PartlyWorking(OSError):
    """A check did its work, but not for everything it should watch: shown in the status, never a reason to rest it."""


class CommandWatch(threading.Thread):
    """Notes how Windows' own tools are started (S.SCRIPT_HOSTS, and the programs whose name is often imitated). Many of
    them are gone after 20 to 60 ms, long before the check of programs every 2 s, so this looks every 20 ms. A look
    asks Windows only for the list of process numbers; just what is new is opened. Nothing is judged here: the monitor
    takes the notes with take()."""

    LOOK = 0.02
    TRIES = 3                               # looks for a program that Windows is still setting up
    MAX = 2000                              # notes waiting to be taken

    def __init__(self, enabled, stop_ev):
        super().__init__(daemon=True, name='monitor-commands')
        self.enabled, self.stop_ev = enabled, stop_ev
        self.pids = S.pid_list
        self.last, self.known, self.again = None, None, {}
        self.notes, self.lost, self.error = collections.deque(), 0, ''

    def run(self):
        while not self.stop_ev.wait(self.LOOK if self.enabled() else 1.0):
            try:
                if self.enabled():
                    self.look()
                else:
                    self.known, self.again = None, {}
                self.error = ''
            except Exception as e:
                self.error = f'{e.__class__.__name__}: {e}'[:200]

    def look(self):
        row = self.pids()
        if row == self.last and self.known is not None and not self.again:
            return                              # nothing started or ended
        self.last, now = row, set(row)
        if self.known is None:                  # what already runs is for the system check
            self.known = now
            return
        new, self.known = now - self.known, now
        again, self.again = self.again, {}
        for pid in new | (again.keys() & now):
            p = S.proc_facts(pid)
            if p is None:                       # already gone, or not Ellis's to look at
                continue
            name = p['name'].lower()
            host = name in S.SCRIPT_HOSTS
            if (not name or (host and not p['cmd'])) and again.get(pid, 0) < self.TRIES:
                self.again[pid] = again.get(pid, 0) + 1
            elif not host and name not in S.SYS_HOME:
                continue
            elif len(self.notes) >= self.MAX:
                self.lost += 1
            else:
                self.notes.append((p, S.proc_parents(p)))

    def take(self):
        """[(program, {pid: the programs that started it})] since the last call."""
        out = []
        while self.notes:
            out.append(self.notes.popleft())
        return out


class RansomWatch:
    """Watches the personal folders with their subfolders and feeds file events to ransom.Detector. Alarms are queued
    and said by the monitor loop, not from the watcher threads."""

    def __init__(self, alarm_queue):
        import ransom
        self.R = ransom
        self.queue = alarm_queue
        self.det = ransom.Detector(lambda title, reasons, files: alarm_queue.append((title, reasons, files)))
        self.watchers = {}
        self.bad = set()
        self.dirty = threading.Event()
        self.changed = {}                   # path -> when it last changed, for Rewind (bounded; the walk is the net)

    CHANGED_MAX = 5000

    def note(self, path):
        if len(self.changed) < self.CHANGED_MAX or path in self.changed:
            self.changed[path] = time.time()

    def tick(self):
        """The part of the check that waits until a file is left alone. Called by the monitor every 2 s."""
        self.det.look_inside()

    def settled(self, quiet):
        """The files that changed and have then been left alone for `quiet` seconds. They are taken off the list."""
        now = time.time()
        out = [p for p, t in list(self.changed.items()) if now - t >= quiet]
        for p in out:
            self.changed.pop(p, None)
        return out

    def feed(self, events):
        old = None
        for action, path in events:
            if action in (1, 3, 5):
                self.note(path)
            if action in (1, 3):
                if os.path.isfile(path):
                    self.det.written(path)
            elif action == 2:
                self.det.removed(path)
            elif action == 4:
                old = path
            elif action == 5:
                if old:
                    self.det.renamed(old, path)
                if os.path.isfile(path):
                    self.det.written(path)
                old = None

    def sync(self, roots):
        """self.bad holds the folders that could not be watched the last time that was known. A new watcher replaces a
        failed one at every look; only one that is still running at the next look clears the mark."""
        self.bad &= set(roots)
        for r in list(self.watchers):
            w = self.watchers[r]
            if r in roots and w.failed:
                self.bad.add(r)
            elif w.ready.is_set():
                self.bad.discard(r)
            if r not in roots or w.failed:
                self.watchers.pop(r).stop()
        for r in roots:
            if r not in self.watchers:
                w = DirWatcher(r, True, self.dirty, on_names=self.feed)
                w.start()
                self.watchers[r] = w

    def stop(self):
        for w in self.watchers.values():
            w.stop()
        self.watchers = {}


class DirWatcher(threading.Thread):
    """Waits in ReadDirectoryChangesW on one folder and sets `hit` when anything in it changes, so the monitor
    re-reads folder listings only after a change instead of every 2 seconds."""

    def __init__(self, root, subtree, hit, on_names=None):
        super().__init__(daemon=True, name='folder-watch')
        self.root, self.subtree, self.hit = root, subtree, hit
        self.on_names = on_names            # optional: called with [(action, full path)] for each batch
        self.h = None
        self.ready = threading.Event()
        self.failed = self.stopped = False

    def run(self):
        h = _k32.CreateFileW(self.root, 0x0001, 0x7, None, 3, 0x02000000, None)   # list dir, share all, open, backup semantics
        if not h or h == INVALID_HANDLE:
            self.failed = True
            self.ready.set()
            return
        self.h = h
        self.ready.set()
        buf = ctypes.create_string_buffer(32768)
        n = wintypes.DWORD()
        try:
            while not self.stopped:
                # file name, folder name, size and last-write changes; n == 0 means "too many to list": still a change
                if not _k32.ReadDirectoryChangesW(h, buf, len(buf), self.subtree, 0x1 | 0x2 | 0x8 | 0x10, ctypes.byref(n), None, None):
                    if not self.stopped:
                        self.failed = True                  # folder removed or access lost: the monitor polls instead
                    break
                self.hit.set()
                if self.on_names and n.value:
                    try:
                        self.on_names(parse_notify(buf.raw[:n.value], self.root))
                    except Exception as e:
                        log_event('error', f'folder watch: {e.__class__.__name__}: {e}')
        finally:
            self.h = None
            _k32.CloseHandle(h)

    def stop(self):
        self.stopped = True
        h = self.h
        if h:
            try:
                _k32.CancelIoEx(h, None)
            except Exception:
                pass


CHAIN_EXTS = {'exe', 'scr', 'com', 'msi', 'dll', 'ps1', 'bat', 'cmd', 'vbs', 'js', 'jse', 'hta', 'lnk', 'jar'}


# productState: its fourth hex digit from the right says 0 off, 1 on, 2 snoozed, 3 expired. Only 1 protects.
DEFENDER_WATCH_PS = (
    '$s = Get-MpComputerStatus; '
    '$o = try { @(Get-CimInstance -Namespace root/SecurityCenter2 -ClassName AntiVirusProduct -ErrorAction Stop '
    '| Where-Object { $_.displayName -notmatch "Defender" -and (($_.productState -shr 12) -band 15) -eq 1 }).Count } catch { "" }; '
    '"$($s.RealTimeProtectionEnabled)|$($s.AntivirusEnabled)|$($s.IsTamperProtected)|$($s.AMRunningMode)|$o"')


def defender_off(answer):
    """Is Defender off with nothing in its place? None when Windows gave no usable answer. With another antivirus active
    Windows switches Defender off itself ("Not running") or to passive mode, and that is as it should be. In passive mode
    with no other antivirus on, the status says that nothing is confirmed; that is no reason for this alarm."""
    parts = answer.strip().split('|')
    if len(parts) != 5 or parts[0] not in ('True', 'False'):
        return None
    others, mode = parts[4].strip(), parts[3].lower()
    if parts[0] == 'True' or 'passive' in mode or 'edr block' in mode:
        return False
    if not others.isdigit():                    # Windows did not say which other antivirus is on
        return True if mode.strip() == 'normal' else None
    return int(others) == 0


class Monitor(threading.Thread):
    """Cheap checks in one loop: watched folders when Windows reports a change (and every 30 s anyway), new processes
    every 2 s (with what CommandWatch noted in between), network every 10 s, start-up entries every minute, Defender status every 5 min. Calls emit(event_dict)
    for anything notable.

    Files are scanned on a second thread, fed through a bounded queue, so a folder that suddenly fills with thousands
    of files cannot hold up the process, tripwire and Run-box checks. Every check records whether it last worked
    (status()), which is what the "Protected" readout is built from."""

    CHECKS = (('files', 'rt_files', 1), ('processes', 'rt_processes', 1), ('tripwire', 'tripwire', 1),
              ('ransom', 'rt_ransom', 1), ('rewind', 'rewind', 30),
              ('clickfix', 'rt_clickfix', 2), ('network', 'rt_network', 5), ('persistence', 'rt_persistence', 30),
              ('defender', 'rt_defender', 150), ('drives', 'rt_usb', 2))        # name, setting, every N ticks of 2 s
    SCAN_QUEUE_MAX = 2000                   # new files waiting to be scanned; more than this wait in the folder listing
    RETRY_DELAYS = (5, 15, 45, 120)         # seconds between tries for a file that could not be read (still locked)
    FAILS_TO_REPORT = 3                     # failures in a row before a check counts as not working
    NET_SEEN_MAX = 20000
    STANDSTILL = 60                         # seconds without anyone asking for the status (asked for every 20 s)
    TRIP_RETRY = 3600                       # seconds until a refused bait file is tried again; Windows shows a notice each time
    commands = None                         # CommandWatch, once started
    judged = frozenset()                    # process numbers it handed over in the last round

    def __init__(self, settings, emit):
        super().__init__(daemon=True, name='monitor')
        self.settings, self.emit = settings, emit
        self.stop_ev = threading.Event()
        self.started_at = time.time()
        self.beat = self.looked = self.awake_from = time.monotonic()
        self.health = {}                    # check name -> {'ok_at': time, 'fails': in a row, 'error': last error}
        self.breaker = SG.Breaker()          # pauses a check that keeps failing (safety rule A4)
        self.waiting = WAITING
        self.dedup = SG.Dedup()              # one finding about one thing is reported once (A8)
        self.chain_alarms = []
        self.chains = CH.Tracker(lambda title, detail, path: self.chain_alarms.append((title, detail, path)))
        self.start_error = ''
        self.scan_q, self.scan_keys = collections.deque(), set()
        self.scan_cv = threading.Condition()
        self.retries, self.retry_due = {}, {}       # path key -> tries so far; path key -> (when, path, why)
        self.scan_thread = None
        self.seen_files, self.pending = {}, {}
        self.file_roots, self.not_new = None, set()     # folders of the last listing; pending files that came with a new one
        self.known_pids, self.checked_exes, self.net_seen = set(), {}, set()
        self.auto, self.mru, self.trip = {}, {}, {}
        self.trip_failed, self.trip_tried = [], 0.0     # folders that refused a bait file, and when that was last tried
        self.recent_changes = []
        self.ransom_alarms = []
        self.ransom = None
        self.gate = None
        self.rated_with = None              # E.verdict_gen when programs were last let go for their rating
        self.gate_ask = None                # set by the app: asks the user Allow / Block about a paused program
        self.drives_seen = None             # {drive: serial number of the stick or card in it}
        self.drive_look, self.drive_look_at = None, 0.0
        self.defender_was_off = False
        self.watchers, self.dirty, self.last_listing = {}, threading.Event(), 0.0

    def stop(self):
        self.stop_ev.set()
        with self.scan_cv:
            self.scan_cv.notify_all()

    def close(self):
        """For when Ellis is about to exit: stops, and returns once every program Gatekeeper paused was let go. stop()
        alone leaves that to the loop, which can be busy with a slow check for longer than Ellis has left."""
        self.stop()
        if self.gate:
            try:
                self.gate.close()
            except Exception as e:
                log_event('error', f'gatekeeper: {e.__class__.__name__}: {e}')

    def keep_scanning(self):
        """Starts the scan thread, and starts it again if it ever ended by itself."""
        t = self.scan_thread
        if t is not None and (t.is_alive() or self.stop_ev.is_set()):
            return
        if t is not None:
            log_event('error', 'the file-scan thread had stopped and was started again')
        self.scan_thread = threading.Thread(target=self._scan_loop, name='monitor-scan', daemon=True)
        self.scan_thread.start()

    def keep_watching_commands(self):
        """Starts the thread that notes short-lived commands, and starts it again if it ever ended by itself."""
        if self.stop_ev.is_set() or (self.commands is not None and self.commands.is_alive()):
            return
        if self.commands is not None:
            log_event('error', 'the thread that notes started commands had stopped and was started again')
        self.commands = CommandWatch(lambda: self.settings.get('rt_processes', True), self.stop_ev)
        self.commands.start()

    def status(self):
        """What is working right now: {'alive', 'beat_age' (seconds since the loop last went round), 'start_error',
        'queued', 'checks': {name: {'enabled', 'ok', 'error'}}}. A check is not ok after FAILS_TO_REPORT failures in
        a row."""
        now = time.monotonic()
        if now - self.looked > self.STANDSTILL:         # the PC slept: the loop needs a moment too, so count from here
            self.awake_from = now
        self.looked = now
        checks = {}
        paused = self.breaker.paused()
        for name, key, every in self.CHECKS:
            h = self.health.get(name) or {}
            checks[name] = {'enabled': bool(self.settings.get(key, True)),
                            'ok': h.get('fails', 0) < self.FAILS_TO_REPORT and name not in paused,
                            'error': h.get('error', '') + (' (paused for a while after failing repeatedly)'
                                                           if name in paused else '')}
        if self.scan_thread is not None and not self.scan_thread.is_alive() and not self.stop_ev.is_set():
            for name in ('files', 'processes'):         # both hand their files to that thread
                checks[name].update(ok=False, error='the scan thread stopped')
        return {'alive': self.is_alive() and not self.stop_ev.is_set(), 'beat_age': now - max(self.beat, self.awake_from),
                'start_error': self.start_error, 'queued': len(self.scan_q), 'checks': checks, 'paused': paused}

    # --- the file-scan queue
    def queue_scan(self, path, why, urgent=False):
        """Hands a file to the scan thread. False if the queue is full (the caller keeps the file as pending, so it
        is offered again at the next folder listing: nothing is dropped). urgent: a program that just started."""
        key = path.lower()
        with self.scan_cv:
            if key in self.scan_keys:
                if why != self.BESIDE:                  # a new file that is also a library beside a program: a new file
                    for i, (p, w) in enumerate(self.scan_q):    # alarms from Medium on, so that reason must win
                        if w == self.BESIDE and p.lower() == key:
                            self.scan_q[i] = (p, why)
                            break
                return True
            if len(self.scan_q) >= self.SCAN_QUEUE_MAX and not urgent:
                return False
            if urgent:
                self.scan_q.appendleft((path, why))
            else:
                self.scan_q.append((path, why))
            self.scan_keys.add(key)
            self.scan_cv.notify()
        return True

    def _scan_loop(self):
        background_thread(True)
        while not self.stop_ev.is_set():
            with self.scan_cv:
                while not self.scan_q and not self.stop_ev.is_set():
                    self.scan_cv.wait(1.0)
                if self.stop_ev.is_set():
                    return
                path, why = self.scan_q.popleft()
                self.scan_keys.discard(path.lower())
            try:
                self.scan_beside(path) if why == self.DLL_FOLDER else self.scan_one(path, why)
            except Exception as e:
                try:                                    # whatever is wrong with this file, the next one is scanned
                    log_event('error', f'file scan: {e.__class__.__name__}: {e} [{path}]')
                    self._unreadable(path, why, f'scanner error: {e.__class__.__name__}')
                except Exception:
                    pass

    def _unreadable(self, path, why, error):
        """A new file could not be read (usually still locked by the program writing it). It is tried again a few
        times; if it still cannot be read, that is said in the log instead of passing as checked."""
        key = path.lower()
        n = self.retries.get(key, 0)
        if n < len(self.RETRY_DELAYS):
            self.retries[key] = n + 1
            if why == self.BESIDE and key in self.retry_due:    # as in queue_scan: the reason that alarms sooner wins
                why = self.retry_due[key][2]
            self.retry_due[key] = (time.time() + self.RETRY_DELAYS[n], path, why)
            return
        self.retries.pop(key, None)
        if os.path.exists(path):
            self.say('info', f'Could not check {os.path.basename(path)}: {error}',
                     'Ellis tried several times and could not read this file, so it has NOT been checked. '
                     'Close the program using it, then scan it from the Scan page.', path)

    def poll_retries(self):
        now = time.time()
        for key, (due, path, why) in list(self.retry_due.items()):
            if due <= now:
                del self.retry_due[key]
                if os.path.exists(path):
                    self.queue_scan(path, why)
                else:
                    self.retries.pop(key, None)

    def sync_watchers(self, roots):
        want = dict(roots)
        for r in list(self.watchers):
            if r not in want or self.watchers[r].failed:
                self.watchers.pop(r).stop()
        for r, depth in want.items():
            if r not in self.watchers:
                w = DirWatcher(r, depth > 1, self.dirty)
                w.start()
                self.watchers[r] = w

    def stop_watchers(self):
        for w in self.watchers.values():
            w.stop()
        self.watchers = {}

    MANY = 5                                # notifications about different commands of one tool in DEDUP_WINDOW

    listed = waiting = None                 # made on first use, by the first of several threads
    _first = threading.Lock()

    def say(self, level, title, detail='', path='', result=None, what='', kind=''):
        """what: the command it is about. The same tool with another command is another finding. kind: S.command_kind of a
        command Ellis found no harm in but cannot judge: listed once a day, notified about once."""
        many, key = False, SG.event_key(level, title, path)
        if kind or level in ('medium', 'high', 'critical'):
            with self._first:
                self.listed = self.listed or SG.Dedup(self.dedup.clock, window=86400)
                self.waiting = self.waiting or SG.Waiting(self.dedup.clock)
            if self.listed.seen(kind) if kind else self.dedup.seen((*key, hash(what))):
                log_event('info', 'repeat, not shown again: ' + title + (f' [{path}]' if path else ''))
                if kind and self.settings.get('notify') and not was_told(kind):     # listed while notifications were off
                    self.waiting.add(what.split('\0')[0].lower(), kind, level, title)
                return
            many = bool(what) and not kind and all(self.dedup.seen((*key, 'shown', i)) for i in range(self.MANY))
        self.emit({'time': datetime.datetime.now().strftime('%H:%M:%S'), 'level': level, 'title': title,
                   'detail': detail, 'path': path, 'result': result})
        log_event(level, title + (f' [{path}]' if path else ''))
        if level in ('medium', 'high', 'critical'):
            history_add(level, title, detail, path, 'real-time')
        if not self.settings.get('notify') or level not in ('medium', 'high', 'critical'):
            return
        if not many and not kind:
            toast(f'Ellis: {level.upper()} risk', title, urgent=level == 'critical')
        elif not (kind and was_told(kind)):
            if kind:
                self.waiting.add(what.split('\0')[0].lower(), kind, level, title)
            else:
                self.waiting.add(key, (key, hash(what)), level, title, after=SG.DEDUP_WINDOW)

    def tell_waiting(self):
        tell_waiting(self.waiting, self.settings)

    def scan_one(self, path, why):
        rs = list(E.scan_files([path], self.settings, total=1))
        if not rs:
            return None
        r = rs[0]
        if r.get('allowed'):
            return r
        if r.get('error') and r['level'] == 'low':
            self._unreadable(path, why, r['error'])
            return r
        self.retries.pop(path.lower(), None)
        if r['level'] == 'low':
            self.emit({'time': datetime.datetime.now().strftime('%H:%M:%S'), 'level': 'low',
                       'title': f'{why}: {r["name"]} - {r["verdict"]}', 'detail': '', 'path': path, 'result': r})
            return r
        msg = f'{why}: {r["name"]} - {r["verdict"]} ({r["score"]}/100)'
        if why == self.BESIDE and r['level'] != 'critical':     # mod loaders and unsigned parts of ordinary programs rate
            self.say('info', msg, E.report(r), path, r)         # like this too: listed with its reasons, but no alarm
            return r
        if should_auto_quarantine(r, self.settings):
            ok, info = quarantine(path, r)
            r['_quarantined'] = bool(ok)
            msg += ' - QUARANTINED automatically' if ok else f' - could not quarantine: {info}'
        self.say(r['level'], msg, E.report(r), path, r)
        return r

    BESIDE = 'Library beside a program that started'
    DLL_FOLDER = 'libraries beside a started program'       # in the scan queue: look through this folder
    BESIDE_MAX, BESIDE_NEW = 50, 7 * 86400

    def scan_beside(self, folder):
        """Queues the libraries next to a program that started. A genuine, signed program can be made to load a harmful
        DLL that was put beside it, and checking only the program would say nothing about that. Looked at: DLLs that came
        here in the last days, and any with the name of a Windows library. Nothing is paused for it, and only a Critical
        one is an alarm."""
        now, rows = time.time(), []
        try:
            it = os.scandir(folder)
        except FileNotFoundError:               # an installer's own temporary folder, gone again
            return
        with it:
            for e in it:
                if E.ext_of(e.name) != 'dll':
                    continue
                try:
                    st = e.stat(follow_symlinks=False)
                except OSError:
                    continue
                key = f'dll:{e.path.lower()}|{st.st_size}|{st.st_mtime_ns}'
                known = os.path.splitext(e.name.lower())[0] in E.SIDELOAD_NAMES
                born = getattr(st, 'st_birthtime', st.st_ctime)
                if key not in self.checked_exes and (known or now - born < self.BESIDE_NEW):
                    rows.append((not known, -born, e.path, key))
        rows.sort()
        for _, _, path, key in rows[:self.BESIDE_MAX]:
            if self.queue_scan(path, self.BESIDE):
                self.checked_exes[key] = True
        if len(rows) > self.BESIDE_MAX:
            log_event('info', f'{len(rows) - self.BESIDE_MAX} more libraries beside a started program were not checked [{folder}]')

    # --- Gatekeeper (gatekeeper.py): pause a starting program while it is scanned; the user decides about a risky one
    def gate_mode(self):
        s = self.settings
        mode = s.get('gatekeeper', DEFAULTS['gatekeeper'])
        return mode if mode in GK.MODES and s.get('rt_processes', True) else 'off'

    def gate_claim(self, path):
        """True if this started program has not been taken for scanning yet; it is then marked as taken, so the
        check of programs as they start does not scan it a second time."""
        key = program_key(path)
        if key in self.checked_exes:
            return False
        self.checked_exes[key] = True
        return True

    def forget_checked(self):
        """Programs that were checked when they started are checked again the next time they start."""
        for k in list(self.checked_exes):
            if not k.startswith('net:'):
                self.checked_exes.pop(k, None)
        if self.gate:
            self.gate.forget_checked()

    def look_for_new_rules(self):
        """A program that was rated Low before a threat list, the rules, the model or a scan setting changed is not
        left alone because of that old rating."""
        gen = E.verdict_gen(self.settings)
        old, self.rated_with = self.rated_with, gen
        if old not in (None, gen):
            self.forget_checked()

    def snapshot_files(self, roots=None):
        """Size and time of every watched file, read from the folder listings. No file is opened, so this stays
        cheap (opening each file every 2 s also makes the antivirus look at it each time)."""
        out = {}
        for root, depth in roots if roots is not None else watch_folders(self.settings.get('watch_folders')):
            out.update(listing_sigs(root, depth))
        return out

    def run(self):
        s = self.settings
        background_thread(True)
        try:
            roots = watch_folders(s.get('watch_folders'))
            self.seen_files, self.file_roots = self.snapshot_files(roots), {r for r, _ in roots}
            self.known_pids = set(S.list_processes(want_cmd=False, want_path=False))
            self.auto = None                                    # until Windows has answered: not "there are none"
            self.auto = S.autostart_entries()
            self.mru = S.reg_values(S.HKCU, r'Software\Microsoft\Windows\CurrentVersion\Explorer\RunMRU')
            self.net_seen = {(c['pid'], c['remote']) for c in S.tcp_table()}
            self.poll_drives()                                  # drives already plugged in are not re-checked
            if s.get('tripwire'):
                self.set_tripwire()
        except Exception as e:
            self.start_error = f'{e.__class__.__name__}: {e}'
            self.say('info', f'monitor start-up problem: {e}')
        self.keep_scanning()
        self.keep_watching_commands()
        try:
            self.look_for_new_rules()
        except Exception as e:
            log_event('error', f'monitor: {e.__class__.__name__}: {e}')
        self.gate = GK.Gate(self.gate_mode, self.scan_one, self.say, log_event, self.gate_claim,
                            ask=lambda info: self.gate_ask(info) if self.gate_ask else None)
        self.gate.start()
        self.say('info', 'Real-time protection started')
        tick = 0
        try:
            while not self.stop_ev.wait(2.0):
                tick += 1
                self.beat = time.monotonic()
                for name, key, every in self.CHECKS:
                    if tick % every or not s.get(key, True) or not self.breaker.allowed(name):
                        continue
                    if self.breaker.record(name, self.run_check(name)):
                        log_event('error', f'{name} monitor failed {SG.TRIP_FAILS} times in 10 minutes: '
                                           f'paused for 10 minutes, then tried again')
                try:
                    if s.get('rt_ransom', True):
                        self.say_ransom_alarms()
                    else:
                        del self.ransom_alarms[:]       # switched off: not said later as if it were new
                    while self.chain_alarms:
                        title, detail, path = self.chain_alarms.pop(0)
                        self.say('high', 'Behaviour chain: ' + title, detail, path)
                    self.keep_scanning()
                    self.keep_watching_commands()
                    self.poll_retries()
                    self.tell_waiting()
                    if tick % 30 == 0:                  # once a minute
                        self.look_for_new_rules()
                    if tick % 5 == 0 and TOAST['held']:
                        flush_held_toasts()
                except Exception as e:
                    log_event('error', f'monitor: {e.__class__.__name__}: {e}')
        finally:
            self.stop_ev.set()                  # if the loop ever dies, say so: realtime_on() must not stay true
            with self.scan_cv:
                self.scan_cv.notify_all()
            self.stop_watchers()
            if self.gate:
                self.gate.stop()                # lets every paused program continue
            if self.ransom:
                self.ransom.stop()
            self.say('info', 'Real-time protection stopped')

    def run_check(self, name):
        """One check, with its result recorded for status(). False if it failed and may be rested by the breaker. The first failure of a run is logged, and so is the
        recovery: a check that fails every 2 seconds must not fill the log."""
        h = self.health.setdefault(name, {'ok_at': 0.0, 'fails': 0, 'error': ''})
        try:
            getattr(self, 'poll_' + name)()
        except Exception as e:
            partly = isinstance(e, PartlyWorking)
            h['fails'] += 1
            h['error'] = f'{e.__class__.__name__}: {e}'[:200]
            if h['fails'] in (1, self.FAILS_TO_REPORT):
                log_event('error', f'{name} monitor: {h["error"]}')
            return partly
        if h['fails'] >= self.FAILS_TO_REPORT:
            log_event('info', f'{name} monitor: working again')
        h['ok_at'], h['fails'], h['error'] = time.time(), 0, ''
        return True

    # --- USB sticks and other removable drives
    def poll_drives(self):
        """The look runs on its own thread, because a card reader can take seconds to answer."""
        t = self.drive_look
        if t is not None and t.is_alive():
            if time.monotonic() - self.drive_look_at > 60:
                raise PartlyWorking('a removable drive does not answer, so new ones are not noticed')
            return
        self.drive_look_at = time.monotonic()
        self.drive_look = threading.Thread(target=self.look_at_drives, name='usb-look', daemon=True)
        self.drive_look.start()
        self.drive_look.join(0.5)

    def look_at_drives(self):
        """Checks a stick or card that was not there at the last look. A built-in card reader keeps its letter also
        when it is empty, so the letter alone says nothing."""
        now = removable_media()
        was, self.drives_seen = self.drives_seen, now
        if was is None:
            return
        for d in sorted(d for d in now if was.get(d) != now[d]):
            threading.Thread(target=self.check_drive, args=(d,), name='usb-check', daemon=True).start()

    def check_drive(self, d):
        time.sleep(1.5)                                     # let Windows finish mounting it
        found, files, more, shut = usb_quick_look(d)
        if found is None:
            return                                          # taken out again, or not readable
        for level, title, detail, path in found:
            self.say(level, title, detail, path)
        risky, unread = 0, []
        for r in E.scan_files(files, self.settings, total=len(files)):
            if r.get('allowed'):
                continue
            if r['level'] not in ('medium', 'high', 'critical'):
                if r.get('error') or r.get('incomplete'):
                    unread.append(r['name'])
                continue
            risky += 1
            self.say(r['level'], f'USB drive {d[:2]}: {r["name"]} - {r["verdict"]} ({r["score"]}/100)', E.report(r), r['path'], r)
        n, done = len(found) + risky, len(files) - len(unread)
        gaps = [f'{k} {word}{"s" if k != 1 else ""} {what}' for k, word, what in (
            (len(unread), 'file', 'could not be fully checked'), (more, 'more file', 'not checked'),
            (shut, 'hidden folder', 'not looked into')) if k]
        self.say('info', f'USB drive {d[:2]} plugged in: checked {done} file{"s" if done != 1 else ""} at the top of it, '
                         + (f'{n} thing{"s" if n != 1 else ""} to look at' if n else
                            'nothing risky' + (' in those' if gaps else ''))
                         + ('. But: ' + ', '.join(gaps) if gaps else ''),
                 ('Could not be fully checked: ' + ', '.join(unread[:10]) + (f' and {len(unread) - 10} more' if len(unread) > 10 else '')
                  + '. They may be in use, password-protected or damaged.\n\n' if unread else '') +
                 'Only the top of the drive and hidden folders there are checked, where USB malware hides. To check everything on it, '
                 'right-click the drive in File Explorer and choose "Scan with Ellis" (under "Show more options" on Windows 11).')

    # --- new or changed files in Downloads / Desktop / Startup / Minecraft mods
    def poll_files(self):
        roots = watch_folders(self.settings.get('watch_folders'))
        self.sync_watchers(roots)
        t = time.time()
        events_ok = all(w.ready.is_set() and not w.failed for w in self.watchers.values())
        if events_ok and not self.pending and not self.dirty.is_set() and t - self.last_listing < 30:
            return                                  # Windows reported no change: skip the listing
        self.dirty.clear()
        self.last_listing = t
        now = self.snapshot_files(roots)
        here = {r for r, _ in roots}
        came = tuple(os.path.join(r, '') for r in here - (here if self.file_roots is None else self.file_roots))
        self.file_roots = here
        new = edited = gone = 0
        for p, sig in now.items():
            if p.lower().endswith(E.TEMP_DL) or office_lock_file(p) and sig[0] <= OFFICE_LOCK_MAX:
                continue
            if self.seen_files.get(p) != sig or p in self.pending:
                # the folder listing can lag while a file is still open for writing, so ask the file itself
                real = file_sig(p)
                if real is None:
                    continue
                if p not in self.pending:               # each change is counted once, when it is first seen
                    if p in self.seen_files:
                        edited += 1
                    elif came and p.startswith(came):   # was there before the folder was watched: scanned, not a change
                        self.not_new.add(p)
                    else:
                        new += 1
                if self.pending.get(p) == real:         # unchanged for one full poll: download finished
                    startup = '\\startup\\' in p.lower()
                    old = p in self.not_new and not startup
                    where = 'Start-up folder' if startup else 'Newly watched folder' if old else 'New file'
                    if E.ext_of(p) in CHAIN_EXTS and p not in self.seen_files and not old:
                        self.chains.downloaded(p)
                    if self.queue_scan(p, where):
                        self.pending.pop(p, None)
                        self.not_new.discard(p)
                        self.seen_files[p] = sig
                    # queue full: it stays pending and is offered again at the next listing
                else:
                    self.pending[p] = real
        for p in list(self.seen_files):
            if p not in now:
                del self.seen_files[p]
                gone += p.startswith(tuple(os.path.join(r, '') for r in here))     # not when its folder went
        for p in list(self.pending):
            if p not in now:
                del self.pending[p]
                self.not_new.discard(p)
        # mass-change detection (ransomware renaming/encrypting many files at once)
        t = time.time()
        self.recent_changes = [x for x in self.recent_changes if t - x[0] < 20] + [(t, new, edited, gone)]
        new, edited, gone = (sum(x[i] for x in self.recent_changes) for i in (1, 2, 3))
        # files that were there before and are now different, or gone with another in their place, weigh more than new ones
        if new + edited > 150 or edited + min(new, gone) > 75:
            self.say('high', f'{new + edited} files changed in 20 seconds in your watched folders',
                     'This can be a big download/unzip - or ransomware encrypting files. Check what is running.')
            self.recent_changes = []

    def say_ransom_alarms(self):
        """Says what the folder watchers found. Also called by the loop itself: an alarm never waits for poll_ransom,
        which can fail or be resting."""
        while self.ransom_alarms:
            title, reasons, files = self.ransom_alarms.pop(0)
            try:
                kept = rewind_alarm(self.settings, title)
            except Exception as e:
                kept = 0
                log_event('error', f'Rewind could not stop saving: {e.__class__.__name__}: {e}')
            try:
                procs = S.list_processes(want_cmd=False)
                sus = [f'{x["name"]} ({x["path"]})' for x in procs.values() if x['path'] and E.user_writable(x['path'])]
            except Exception as e:
                sus = [f'(the list could not be read: {e.__class__.__name__})']
            self.say('critical', 'POSSIBLE RANSOMWARE: ' + title,
                     'Why: ' + '; '.join(reasons) + '.\n\nFiles:\n' + '\n'.join(files) +
                     '\n\nIf you did not do this, disconnect from the internet and shut down now, then restore the files '
                     'from a backup or OneDrive version history. Ellis has not stopped anything.'
                     + (f'\n\nRewind has stopped saving and holds earlier versions of {kept:,} of your files. Once the '
                        'PC is safe, open Settings and use Rewind to put them back.' if kept else '') +
                     '\n\nPrograms running from user folders:\n' + '\n'.join(sus[:40]), files[0] if files else '')

    def poll_ransom(self):
        import ransom
        if self.ransom is None:
            self.ransom = RansomWatch(self.ransom_alarms)
        roots = ransom.personal_folders(E.HOME, os.environ.get('OneDrive'),
                                        E.personal_dirs('Documents', 'Desktop', 'Pictures', 'Music', 'Videos'))
        self.ransom.sync(roots)
        self.ransom.tick()
        self.say_ransom_alarms()
        # after the alarms: a folder that cannot be watched must not hold back what the others saw
        if not roots:
            raise PartlyWorking('none of your personal folders (Documents, Desktop, Pictures...) was found')
        if self.ransom.bad:
            raise PartlyWorking('could not watch ' + ', '.join(sorted(self.ransom.bad))[:150])

    def poll_rewind(self):
        """Starts a snapshot run on its own low-priority thread when the last one is REWIND_EVERY old. The run stops
        with the monitor, pauses a moment after each file, and does nothing while Rewind is frozen."""
        t = _rewind['thread']
        if self.settings.get('rewind') is not True:         # only ever by the user's choice, never by a missing value
            return
        if not (t and t.is_alive()):
            self._start_rewind()
        # A run is only every 30 minutes, so its failure is counted by run and reported until one succeeds.
        if _rewind['fails'] >= 2 and _rewind['error']:
            raise OSError(_rewind['error'])

    def _start_rewind(self):
        stop = lambda: self.stop_ev.is_set() or not self.settings.get('rewind') or time.sleep(0.002)
        walk = time.time() - _rewind['last'] >= REWIND_EVERY
        # between walks: the files the ransomware watch's folder watch saw change, once each has been left alone
        soon = [] if walk or not self.ransom else self.ransom.settled(REWIND_QUIET)
        if soon:                            # that one also watches Music, Videos and the folders a walk skips
            import rewind
            soon = rewind.walked(soon, rewind_folders())
        if not walk and not soon:
            return

        def work():
            background_thread(True)
            try:
                if stop():                  # switched off in the meantime: don't make a new, empty store
                    return
                if walk:
                    rewind_snapshot(self.settings, stop=stop)
                else:
                    n = rewind_vault(self.settings).save_paths(soon, stop=stop)
                    _rewind.update(error='', fails=0)
                    if n:
                        _rewind['saved'] = time.time()
                        log_event('info', f'Rewind saved {n:,} changed file{"s" if n != 1 else ""}')
            except Exception as e:
                _rewind.update(last=time.time(), error=f'{e.__class__.__name__}: {e}'[:200], fails=_rewind['fails'] + 1)
        _rewind['thread'] = threading.Thread(target=work, name='rewind', daemon=True)
        _rewind['thread'].start()

    def set_tripwire(self):
        """Makes the bait files and starts watching them. Returns the folders that refused one."""
        self.trip_tried = time.monotonic()
        made, self.trip_failed = tripwire_setup()
        self.trip = {p: file_sig(p) for p in made}
        return self.trip_failed

    def poll_tripwire(self):
        for p, sig in list(self.trip.items()):
            now = file_sig(p)
            if now != sig and p in self.trip:           # (not when it was switched off a moment ago)
                procs = S.list_processes(want_cmd=False)
                sus = [f'{x["name"]} ({x["path"]})' for x in procs.values() if x['path'] and E.user_writable(x['path'])]
                self.say('critical', 'RANSOMWARE TRIPWIRE: a hidden bait file was changed or deleted',
                         f'{p}\n\nSomething modified a file that nothing should ever touch. If you did not do it, '
                         f'unplug from the internet and shut down now.\n\nPrograms running from user folders:\n' + '\n'.join(sus[:40]), p)
                self.trip[p] = now
        if self.trip_failed and time.monotonic() - self.trip_tried >= self.TRIP_RETRY:
            self.trip_tried = time.monotonic()
            made, self.trip_failed = tripwire_setup(self.trip_failed)       # only those: a deleted bait stays deleted
            self.trip.update((p, file_sig(p)) for p in made)
        if self.trip_failed:
            raise PartlyWorking('Windows did not let Ellis put a bait file in ' + ', '.join(self.trip_failed)[:110])
        if not self.trip:
            raise PartlyWorking('there is no bait file to watch')

    # --- every new process
    def poll_processes(self):
        procs = S.list_processes(want_cmd=False, want_path=False)       # cheap: names and parents only
        new = [p for pid, p in procs.items() if pid not in self.known_pids]
        self.known_pids = set(procs)
        full = {}
        E.each([lambda: self.judge_commands(procs)] + [lambda p=p: self.judge_started(p, full) for p in new], lambda f: f())
        if self.commands is not None and self.commands.error:
            raise PartlyWorking('commands that end within 2 seconds may be missed: ' + self.commands.error)

    def judge_started(self, p, full):
        """One program that started since the last round. full: the process list with paths, read once when needed."""
        name = p['name'].lower()
        p['path'] = S.proc_path_cmd(p['pid'], want_cmd=False)[0]        # open only the new ones
        path = p['path']
        try:
            if (name in S.SCRIPT_HOSTS or name in S.SYS_HOME) and p['pid'] not in self.judged:
                if not full:
                    full.update(S.list_processes(want_cmd=False))       # parent chain with paths, for these checks only
                path, cmd = S.proc_path_cmd(p['pid'])
                p['path'] = path = path or p['path']
                p['cmd'] = cmd
                for f in S.check_process(p, full):
                    self.say(f['level'], f['title'], f['detail'], f['path'], what=f.get('what', ''), kind=f.get('kind', ''))
        finally:
            if path and E.user_writable(path):
                self.chains.ran(p['pid'], p.get('ppid'), path)
                key = program_key(path)
                if key not in self.checked_exes:
                    self.checked_exes[key] = True
                    self.queue_scan(path, f'Program started (PID {p["pid"]})', urgent=True)
                folder = os.path.dirname(path)          # also when Gatekeeper took the program, and again when the folder changed:
                try:                                    # a library can be put beside a program that ran here before
                    stamp = os.stat(folder).st_mtime_ns
                except OSError:
                    stamp = 0
                if self.checked_exes.get('dlls:' + folder.lower()) != stamp and not own_program(path):
                    if self.queue_scan(folder, self.DLL_FOLDER):
                        self.checked_exes['dlls:' + folder.lower()] = stamp

    def judge_commands(self, procs):
        """Checks what CommandWatch noted since the last round, most of it already ended."""
        if self.commands is None:
            return
        judged, done = set(), set()

        def one(row):
            p, parents = row
            judged.add(p['pid'])
            if p['ppid'] == os.getpid() and not p.get('waited'):
                # maybe one of Ellis's own helpers that is only just starting: judged next time, when that is known
                self.commands.notes.append((dict(p, waited=True), parents))
                return
            key = (p['path'].lower(), p['cmd'], parents.get(p['ppid'], {}).get('path', ''))
            if key in done:                             # a build can run the same command hundreds of times
                return
            done.add(key)
            if not p['cmd'] and p['name'].lower() in S.SCRIPT_HOSTS:
                log_event('info', f'the command of {p["name"]} (PID {p["pid"]}) could not be read, so it was not checked')
            for f in S.check_process(p, {**procs, **parents}):
                self.say(f['level'], f['title'], f['detail'], f['path'], what=f.get('what', ''), kind=f.get('kind', ''))
        try:
            E.each(self.commands.take(), one)
        finally:
            self.judged = frozenset(judged)
            if self.commands.lost:
                log_event('error', f'{self.commands.lost} started commands were not checked: too many at once')
                self.commands.lost = 0

    # --- programs from user folders opening internet connections for the first time
    def poll_network(self):
        table = S.tcp_table()
        if len(self.net_seen) > self.NET_SEEN_MAX:          # weeks in the tray: keep only connections that still exist
            self.net_seen &= {(c['pid'], c['remote']) for c in table}
        fresh = [c for c in table if c['state'] == 'ESTABLISHED' and not S.is_private(c['remote'])
                 and (c['pid'], c['remote']) not in self.net_seen]
        if not fresh:
            return
        procs = S.list_processes(want_cmd=False)
        E.each(fresh, lambda c: self.judge_connection(c, procs.get(c['pid'], {})))

    def judge_connection(self, c, p):
        key = (c['pid'], c['remote'])
        if key in self.net_seen:
            return
        self.net_seen.add(key)
        fam = E.c2_family(c['remote'], c['rport'])
        if fam is not None:
            self.say('high', f'{p.get("name", c["pid"])} connected to {c["remote"]}:{c["rport"]}, which ThreatFox lists '
                             f'as a malware control server' + (f' ({fam})' if fam else ''),
                     p.get('path', ''), p.get('path', ''))
        if c['rport'] in S.BAD_PORTS:
            self.say('high', f'{p.get("name", c["pid"])} connected to {c["remote"]}:{c["rport"]} ({S.port_note(c["rport"])})',
                     p.get('path', ''), p.get('path', ''))
        path = (p.get('path') or '').lower()
        if c['pid'] == os.getpid() or own_program(path):        # Ellis itself (threat lists, update check): only the
            return                                              # listed-server and bad-port checks above apply
        if path and E.user_writable(path):
            self.chains.connected(c['pid'], p.get('path'), f'{c["remote"]}:{c["rport"]}')
        if path and E.user_writable(path) and ('net:' + path) not in self.checked_exes:
            self.checked_exes['net:' + path] = True
            rs = list(E.scan_files([p['path']], dict(self.settings, defender=False), total=1))
            if rs and not rs[0]['signed_valid']:
                lvl = 'medium' if rs[0]['level'] == 'low' else rs[0]['level']
                self.say(lvl, f'unsigned program from a user folder went online: {p["name"]} -> {c["remote"]}:{c["rport"]}',
                         E.report(rs[0]), p['path'], rs[0])

    # --- new start-up entries, services, tasks, forced extensions
    def poll_persistence(self):
        now = S.autostart_entries()
        if self.auto is None:                           # the first list could not be read: this one is what later ones are compared with
            self.auto = now
            return
        tasks_were_known = getattr(self.auto, 'tasks_known', True)
        if not getattr(now, 'tasks_known', True):       # Windows did not say: keep what was known, or every task looks new next time
            now.update((k, v) for k, v in self.auto.items() if k.startswith('Task\\'))
            now.tasks_known = tasks_were_known
        elif not tasks_were_known:                      # Windows lists the tasks for the first time: they are not new either
            first = {k: v for k, v in now.items() if k.startswith('Task\\') and k not in self.auto}
            self.auto.update(first)
            log_event('info', f'{len(first)} scheduled tasks are now watched (Windows did not list them at the start)')
        was, self.auto = self.auto, now                 # first: an entry that makes the check fail is not new every minute
        E.each([(k, v) for k, v in now.items() if k not in was or was[k][2] != v[2]],
               lambda x: self.judge_entry('changed' if x[0] in was else 'added', *x[1]))

    def judge_entry(self, verb, where, name, cmd):
        """Reports a start-up entry that is new or different, also when its command or file could not be looked at."""
        r, tp, odd, tool, others = None, '', None, True, []
        try:
            tool = S.lolbin_cmd(cmd)
            files = S.startup_files(cmd, where)
            tp = files[0] if files else ''
            for f in files:
                if E.user_writable(f):
                    self.chains.persisted(f, where)
            for x in E.scan_files([f for f in files if os.path.isfile(f)], self.settings, total=1):
                if x['path'] == tp:
                    r = x
                else:                                   # the script that a runtime is told to run
                    others.append(x)
        except Exception as e:
            odd = e
        lvl = r['level'] if r else 'medium'
        if lvl == 'low' and (tool or not r['signed_valid'] and E.user_writable(tp) or where.startswith(S.RARE_PLACES)):
            lvl = 'medium'
        if where.startswith(('Winlogon', 'Image File', 'Silent', 'AppInit')) or 'force-installed' in where:
            lvl = 'high' if lvl in ('low', 'medium') else lvl
        for x in others:                                # a script counts only when it is worse than what is known already
            if x['level'] in E.LEVELS[1:] and (lvl not in E.LEVELS or E.LEVELS.index(x['level']) > E.LEVELS.index(lvl)):
                lvl, r, tp = x['level'], x, x['path']
        self.say(lvl if lvl != 'low' else 'info', f'Start-up entry {verb}: {where} "{name}"',
                 f'Command: {cmd}' + ('\n\n' + E.report(r) if r else ''), tp, r, what=str(cmd))
        if odd:
            raise odd

    def poll_clickfix(self):
        now = S.reg_values(S.HKCU, r'Software\Microsoft\Windows\CurrentVersion\Explorer\RunMRU')
        was, self.mru = self.mru, now
        E.each([v for k, v in now.items() if k != 'MRUList' and was.get(k) != v], self.judge_run_box)

    def judge_run_box(self, v):
        cmd = str(v).rsplit('\\1', 1)[0]
        risk = S.runbox_risk(cmd)
        if risk:
            lvl, why = risk
            self.say(lvl, 'A command was just run from the Run box (Win+R)',
                     cmd[:1000] + (f'\n\nWhy it was flagged: {why}' if why else '')
                     + '\n\nFake "I am not a robot" pages trick people into doing this (ClickFix). '
                     'If a website told you to press Win+R and paste, you were tricked: disconnect from the '
                     'internet, run a full scan, and change passwords from your phone.', what=cmd)

    def poll_defender(self):
        txt = E.run_ps_file(DEFENDER_WATCH_PS, timeout=60)
        off = defender_off(txt)
        if off is None:
            return
        was, self.defender_was_off = self.defender_was_off, off
        if off and not was:                             # said once when it happens, not again every 5 minutes
            self.say('critical', 'Microsoft Defender real-time protection has been switched OFF',
                     'If you did not turn it off, malware may have done it. Turn it back on in Windows Security.')


# ----------------------------------------------------------------------------- is this PC protected right now?
BEAT_LIMIT = 180                 # seconds without the monitor loop going round before it counts as stuck
CHECK_WORDS = {'files': 'the check of new files', 'processes': 'the check of programs as they start',
               'tripwire': 'the ransomware tripwire', 'ransom': 'the ransomware watch on your personal folders',
               'rewind': 'Rewind (saving earlier versions of your files)',
               'clickfix': 'the Run-box (ClickFix) check',
               'network': 'the network check', 'persistence': 'the start-up entry check',
               'defender': 'the watch on Microsoft Defender', 'drives': 'the USB drive check'}
CORE_CHECKS = ('files', 'processes')       # without these, real-time protection is not doing its main job


def protection_summary(rt_on, mon, av_mode, av_pending=False):
    """The one place that decides what the status readout says. Returns {'state', 'problems'} where state is
    'protected', 'partial', 'checking' or 'off', and problems is plain text, most important first.

    'protected' needs ALL of: the monitor running and its loop going round, the new-file and new-program checks
    switched on, no enabled check failing repeatedly, and an antivirus (Defender or another) known to be active.
    Anything Ellis cannot confirm counts against it: unknown is never shown as protected.
    rt_on: the monitor thread is alive. mon: Monitor.status() or None. av_mode: 'active', 'passive', 'off' or
    'unknown'. av_pending: the first antivirus query has not answered yet."""
    if not rt_on or not mon or not mon.get('alive'):
        return {'state': 'off', 'problems': ['Real-time protection is off.']}
    problems = []
    if mon.get('beat_age', 0) > BEAT_LIMIT:
        problems.append('Real-time protection has stopped responding. Turn it off and on again, or restart Ellis.')
    checks = mon.get('checks') or {}
    for name in CORE_CHECKS:
        if not (checks.get(name) or {}).get('enabled', True):
            problems.append(f'{CHECK_WORDS[name][0].upper()}{CHECK_WORDS[name][1:]} is switched off in Settings.')
    for name, c in checks.items():
        if c.get('enabled') and not c.get('ok', True):
            problems.append(f'{CHECK_WORDS.get(name, name)[0].upper()}{CHECK_WORDS.get(name, name)[1:]} keeps failing'
                            + (f' ({c["error"]})' if c.get('error') else '') + '.')
    if mon.get('start_error'):
        problems.append('Real-time protection started with a problem: ' + mon['start_error'])
    if av_mode == 'off':
        problems.append('No antivirus is active: Microsoft Defender is off and Windows names no other antivirus that is on.')
    elif av_mode not in ('active', 'passive'):
        if av_pending and not problems:
            return {'state': 'checking', 'problems': ['Checking which antivirus is active.']}
        problems.append('Ellis could not confirm that an antivirus is active.')
    return {'state': 'partial' if problems else 'protected', 'problems': problems}


# ----------------------------------------------------------------------------- hardening (hardening.py)
from hardening import (ASR_RECOMMENDED, HARDEN_ITEMS, HARDEN_BACKUP, HARDEN_KEY, build_harden_script, build_undo_script,
                        write_reading_copy, harden_backup_exists, run_harden_script, legacy_backup,
                        managed_pc, retire_legacy_backup)  # noqa: E402,F401


RUN_VALUE, OLD_RUN_VALUES = 'Ellis', ('Port' + 'cullis', 'Guardian')


def set_start_with_windows(on, launcher):
    import winreg
    with winreg.OpenKey(winreg.HKEY_CURRENT_USER, r'Software\Microsoft\Windows\CurrentVersion\Run', 0, winreg.KEY_SET_VALUE) as k:
        if on:
            winreg.SetValueEx(k, RUN_VALUE, 0, winreg.REG_SZ, launcher)
            for old in OLD_RUN_VALUES:                # the earlier names' start-up entries
                try:
                    winreg.DeleteValue(k, old)
                except OSError:
                    pass
        else:
            try:
                winreg.DeleteValue(k, RUN_VALUE)
            except OSError:
                pass


def start_with_windows_value():
    """Returns the current HKCU Run command for Ellis, or None."""
    import winreg
    try:
        with winreg.OpenKey(winreg.HKEY_CURRENT_USER, r'Software\Microsoft\Windows\CurrentVersion\Run') as k:
            return winreg.QueryValueEx(k, RUN_VALUE)[0]
    except OSError:
        return None


# ============================================================================= USB drives
USB_SKIP_DIRS = ('system volume information', '$recycle.bin', 'recycler', 'recycled', '.trashes', '.spotlight-v100', '.fseventsd')
USB_BAD_TARGETS = ('cmd.exe', 'powershell', 'pwsh', 'wscript', 'cscript', 'mshta', 'rundll32', 'regsvr32', 'conhost')


def listing_sigs(root, max_depth):
    """{path: (size, mtime_ns)} for files under root, like E.iter_files but taking size and time from the folder
    listing itself (no file is opened)."""
    out = {}
    if os.path.isfile(root):
        s = file_sig(root)
        return {root: s} if s else {}
    stack, qdir = [(root, 1)], E.QDIR.lower()
    while stack:
        d, depth = stack.pop()
        try:
            it = os.scandir(d)
        except OSError:
            continue
        with it:
            for e in it:
                try:
                    if e.is_symlink():
                        continue
                    st = e.stat(follow_symlinks=False)          # from the listing on Windows
                    if e.is_dir(follow_symlinks=False):
                        if getattr(st, 'st_file_attributes', 0) & 0x400:
                            continue                            # junction: don't follow
                        if depth < max_depth and not E.passed_over(e.name, e.path, True) and not e.path.lower().startswith(qdir):
                            stack.append((e.path, depth + 1))
                    else:
                        out[e.path] = (st.st_size, st.st_mtime_ns)
                except OSError:
                    pass
    return out


def removable_drives():
    """Drive roots Windows reports as removable (USB sticks, SD cards)."""
    import ctypes
    out = []
    try:
        k32 = ctypes.windll.kernel32
        mask = k32.GetLogicalDrives()
        for i in range(26):
            if mask >> i & 1:
                d = chr(65 + i) + ':\\'
                if k32.GetDriveTypeW(ctypes.c_wchar_p(d)) == 2:
                    out.append(d)
    except Exception:
        pass
    return out


def drive_serial(root):
    """The serial number of the stick or card in this drive, or None when there is none (or it is locked)."""
    k32 = ctypes.windll.kernel32
    was, n = wintypes.DWORD(), wintypes.DWORD()
    k32.SetThreadErrorMode(1, ctypes.byref(was))            # no "please insert a disk" window
    try:
        ok = k32.GetVolumeInformationW(ctypes.c_wchar_p(root), None, 0, ctypes.byref(n), None, None, None, 0)
    finally:
        k32.SetThreadErrorMode(was, None)
    return n.value if ok else None


def removable_media():
    """{drive: serial number} of the removable drives with something in them. A floppy drive (A:, B:) would start turning
    at every look, so there the letter has to do."""
    out = {}
    for d in removable_drives():
        s = 0 if d[0] in 'AB' else drive_serial(d)
        if s is not None:
            out[d] = s
    return out


USB_FIRST = E.EXEC | E.SCRIPT | E.SCRIPT_MORE | E.SHORTCUT | E.LAUNCHER


def usb_quick_look(root, limit=300):
    """Checks the top of a drive for the usual USB-malware tricks. Returns (findings, files to scan, how many more files
    there are, how many hidden folders were not looked into), or (None, [], 0, 0). What can run comes first, then the
    rest of the hidden folders, so ordinary files can't push it out."""
    try:
        entries = list(os.scandir(root))
    except OSError:
        return None, [], 0, 0
    found, files, hidden_dirs = [], [], {}
    for e in entries:
        try:
            if e.is_dir(follow_symlinks=False):
                if e.name.lower() in USB_SKIP_DIRS:
                    continue
                attrs = getattr(e.stat(follow_symlinks=False), 'st_file_attributes', 0)
                if attrs & 0x2:                                          # hidden
                    hidden_dirs[e.name.lower()] = e.path
            elif e.is_file(follow_symlinks=False):
                files.append(e.path)
        except OSError:
            continue
    names = {os.path.basename(f).lower(): f for f in files}
    if 'autorun.inf' in names:
        try:
            with open(names['autorun.inf'], encoding='utf-8', errors='replace') as f:
                txt = f.read(8192)
        except OSError:
            txt = ''
        starts = re.findall(r'^\s*(?:open|shellexecute|shell\\[^=\n]*\\command)\s*=\s*(.+)$', txt, re.I | re.M)
        if starts:
            found.append(('high', f'USB drive {root[:2]} has an autorun.inf that tries to start a program',
                          'It asks Windows to run: ' + '; '.join(s.strip() for s in starts[:3]) + '\nWindows no longer runs this by '
                          'itself from USB drives, but it is a typical sign of USB malware. Do not open files on this drive you do '
                          'not recognise.', names['autorun.inf']))
        else:
            found.append(('low', f'USB drive {root[:2]} has an autorun.inf file', 'It does not start anything. Usually harmless '
                          '(some drives set an icon or name this way).', names['autorun.inf']))
    for nm, path in [x for x in names.items() if x[0].endswith('.lnk')][:2000]:
        stem = nm[:-4]
        try:
            with open(path, 'rb') as f:
                blob = f.read(64 * 1024).lower()
        except OSError:
            continue
        text = blob.replace(b'\x00', b'')
        bad = next((t for t in USB_BAD_TARGETS if t.encode() in text), '')
        if stem in hidden_dirs:
            found.append(('high', f'USB drive {root[:2]}: the shortcut "{os.path.basename(path)}" has the name of a folder that was hidden',
                          'This looks like the "USB shortcut worm" trick: your real folder was hidden, and a shortcut with its name may '
                          'run malware first. Do not open the shortcut. Your files are still in the hidden folder.', path))
        elif bad:
            found.append(('medium', f'USB drive {root[:2]}: the shortcut "{os.path.basename(path)}" runs {bad}',
                          'A shortcut on a USB drive that starts a command tool is a common way USB malware spreads.', path))
    inside, shut = [], max(0, len(hidden_dirs) - 50)
    for d in list(hidden_dirs.values())[:50]:                             # payloads often sit in a hidden folder
        try:
            inside += [e.path for e in os.scandir(d) if e.is_file(follow_symlinks=False)]
        except OSError:
            shut += 1
    files = ([f for f in files + inside if E.ext_of(f) in USB_FIRST]
             + [f for f in inside + files if E.ext_of(f) not in USB_FIRST])
    return found, files[:limit], max(0, len(files) - limit), shut


# ============================================================================= Explorer right-click "Scan with Ellis"
MENU_KEYS = (r'Software\Classes\*\shell\EllisScan', r'Software\Classes\Directory\shell\EllisScan',
             r'Software\Classes\Drive\shell\EllisScan')


def set_explorer_menu(on, command, icon=''):
    """Adds or removes "Scan with Ellis" on files, folders and drives (current user only, no admin needed)."""
    import winreg
    for k in MENU_KEYS:
        if on:
            with winreg.CreateKeyEx(winreg.HKEY_CURRENT_USER, k, 0, winreg.KEY_SET_VALUE) as h:
                winreg.SetValueEx(h, '', 0, winreg.REG_SZ, 'Scan with Ellis')
                if icon:
                    winreg.SetValueEx(h, 'Icon', 0, winreg.REG_SZ, icon)
            with winreg.CreateKeyEx(winreg.HKEY_CURRENT_USER, k + r'\command', 0, winreg.KEY_SET_VALUE) as h:
                winreg.SetValueEx(h, '', 0, winreg.REG_SZ, f'{command} --scan "%1"')
        else:
            for sub in (k + r'\command', k):
                try:
                    winreg.DeleteKey(winreg.HKEY_CURRENT_USER, sub)
                except OSError:
                    pass


def explorer_menu_command():
    import winreg
    try:
        with winreg.OpenKey(winreg.HKEY_CURRENT_USER, MENU_KEYS[0] + r'\command') as h:
            return winreg.QueryValueEx(h, '')[0]
    except OSError:
        return None


# ============================================================================= stop a running program (for quarantine)
def pids_running(path):
    """[(pid, name)] of processes whose program file is exactly `path`."""
    want = os.path.normcase(os.path.normpath(E.plain(path)))
    return [(pid, p['name']) for pid, p in S.list_processes(want_cmd=False).items()
            if p.get('path') and os.path.normcase(os.path.normpath(E.plain(p['path']))) == want and pid != os.getpid()]


def stop_refused(path):
    """Why a program must not be stopped by Ellis, or ''."""
    if quarantine_refused(path):                # not Windows\Temp and the like: no part of Windows is there
        return 'it is part of Windows'
    pl = os.path.normcase(os.path.normpath(E.plain(path)))
    import sys
    if pl == os.path.normcase(os.path.normpath(sys.executable)) or own_program(pl):
        # The engine, or its window (Ellis.exe): without the window the engine ends too, and protection with it.
        return 'it is Ellis itself'
    return ''


def stop_pids(pids, path=None):
    """Ends the given processes. With `path`, a process is only ended if the handle Ellis holds is still the program
    at that path: a PID can be handed to a different program between the look-up and the stop.
    Returns the PIDs that are gone afterwards."""
    import ctypes
    from ctypes import wintypes as W
    k32 = ctypes.WinDLL('kernel32', use_last_error=True)
    k32.OpenProcess.restype = W.HANDLE
    k32.OpenProcess.argtypes = [W.DWORD, W.BOOL, W.DWORD]
    k32.QueryFullProcessImageNameW.argtypes = [W.HANDLE, W.DWORD, W.LPWSTR, ctypes.POINTER(W.DWORD)]
    k32.TerminateProcess.argtypes = [W.HANDLE, ctypes.c_uint]
    k32.WaitForSingleObject.argtypes = [W.HANDLE, W.DWORD]
    k32.CloseHandle.argtypes = [W.HANDLE]
    want = os.path.normcase(os.path.normpath(E.plain(path))) if path else None
    for pid in pids:
        # PROCESS_TERMINATE | SYNCHRONIZE | PROCESS_QUERY_LIMITED_INFORMATION
        h = k32.OpenProcess(0x0001 | 0x100000 | 0x1000, False, int(pid))
        if h:
            try:
                if want is not None:
                    buf, n = ctypes.create_unicode_buffer(32768), W.DWORD(32768)
                    if not k32.QueryFullProcessImageNameW(h, 0, buf, ctypes.byref(n)) \
                            or os.path.normcase(os.path.normpath(E.plain(buf.value))) != want:
                        continue
                k32.TerminateProcess(h, 1)
                k32.WaitForSingleObject(h, 3000)
            finally:
                k32.CloseHandle(h)
    alive = set(S.list_processes(want_cmd=False))
    return [p for p in pids if p not in alive]
