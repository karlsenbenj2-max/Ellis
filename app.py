# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Riza Karlsen
"""Ellis - file-risk scanner, system checker and real-time watchdog for Windows 10/11.

Desktop shell: a pywebview window (ui/index.html) plus a pystray tray icon, on top of engine.py, syscheck.py
and protect.py. The JS bridge is the `Api` class below; see SPEC.md for the contract.

  Ellis.exe | pythonw app.py        open the window
  ... --tray                             start hidden in the tray with real-time watch on
  ... --smoketest                        open the window, print SMOKE OK (and write APP_DIR\\smoke.txt), quit after 5 s
  ... --selftest                         (from the source code) build harmless samples, check they are caught, write APP_DIR\\selftest.txt
"""
import os, sys, io, re, json, time, ctypes, contextlib, platform, threading, traceback, subprocess, datetime, itertools, collections, functools
from concurrent import futures
from ctypes import wintypes

VERSION = '5.0.0'
APP_NAME = 'Ellis'
WINDOW_TITLE = 'Ellis'
FROZEN = bool(getattr(sys, 'frozen', False))
HERE = os.path.dirname(os.path.abspath(sys.executable if FROZEN else __file__))
BUNDLE = getattr(sys, '_MEIPASS', HERE) if FROZEN else HERE
if not FROZEN:
    sys.path.insert(0, HERE)

# Same rule as engine.APP_DIR; worked out here first so a crash while importing the engine is still logged.
APP_DIR = os.path.join(os.environ.get('LOCALAPPDATA') or os.path.expanduser('~'), APP_NAME)
CRASH_LOG = os.path.join(APP_DIR, 'crash.log')


def size_text(n):
    n = float(n or 0)
    for unit in ('bytes', 'KB', 'MB', 'GB'):
        if n < 1024 or unit == 'GB':
            return f'{int(n)} bytes' if unit == 'bytes' else f'{n:.1f} {unit}'
        n /= 1024


def day_text(iso):
    """'today', 'yesterday (Fri 4 Dec)' or 'Mon 30 Nov, 5 days ago', for a notification."""
    try:
        d = datetime.datetime.fromisoformat(iso).date()
    except (TypeError, ValueError):
        return 'unknown'
    diff = (datetime.date.today() - d).days
    date = f'{d:%a} {d.day} {d:%b}' + ('' if d.year == datetime.date.today().year else f' {d.year}')
    if diff == 0:
        return 'today'
    if diff == 1:
        return f'yesterday ({date})'
    return f'{date}, {diff} days ago'


def wait_text(sec):
    # '5 h 20 min', '12 min' or 'less than a minute'
    m = int(max(0, sec) // 60)
    if m < 1:
        return 'less than a minute'
    if m < 60:
        return f'{m} min'
    if m < 48 * 60:
        return f'{m // 60} h {m % 60} min'
    return f'{round(m / 1440)} days'


# ============================================================================= crash logging
CRASH_MAX = 4 << 20                             # past it only the newest quarter stays: an error that comes again and again must not fill the disk


def log_crash(what, exc_info=None):
    try:
        os.makedirs(APP_DIR, exist_ok=True)
        tb = ''.join(traceback.format_exception(*exc_info)) if exc_info else traceback.format_exc()
        if os.path.exists(CRASH_LOG) and os.path.getsize(CRASH_LOG) > CRASH_MAX:
            with open(CRASH_LOG, 'r+b') as f:
                f.seek(-CRASH_MAX // 4, os.SEEK_END)
                rest = f.read()
                f.seek(0)
                f.write(rest[rest.find(b'\n--- ') + 1:])
                f.truncate()
        with open(CRASH_LOG, 'a', encoding='utf-8') as f:
            f.write(f'--- {datetime.datetime.now():%Y-%m-%d %H:%M:%S}  Ellis {VERSION}  {what}\n{tb}\n')
    except Exception:
        pass


def install_crash_logging():
    def hook(t, v, tb):
        log_crash('uncaught exception', (t, v, tb))
        if sys.__stderr__:
            sys.__excepthook__(t, v, tb)

    def thook(a):
        if a.exc_type is not SystemExit:
            log_crash(f'uncaught exception in thread {a.thread.name if a.thread else "?"}', (a.exc_type, a.exc_value, a.exc_traceback))

    sys.excepthook = hook
    threading.excepthook = thook


install_crash_logging()

import engine as E          # noqa: E402  (after crash logging on purpose)
import syscheck as S        # noqa: E402
import protect as P         # noqa: E402
import tools as T           # noqa: E402  (the "Other" page)
import tzday as TZ          # noqa: E402  (time zones: when the week of the weekly check begins and ends)
import elevate as V         # noqa: E402  (full paths of Windows programs, PowerShell from memory)
import hands                # noqa: E402  (a large scan reads several files at the same time)
import agreement            # noqa: E402  (the "Read this before you use Ellis" screen)
import coderules as C       # noqa: E402  (hides passwords in shown commands)
import seal                 # noqa: E402  (notices changes made to Ellis's own files by something else)

UI_DIR = os.path.join(BUNDLE, 'ui')
UI_INDEX = os.path.join(UI_DIR, 'index.html')
HARD_DIR = os.path.join(E.APP_DIR, 'hardening')
STATE_FILE = os.path.join(E.APP_DIR, 'state.json')
SMOKE_FILE = os.path.join(E.APP_DIR, 'smoke.txt')
SELFTEST_FILE = os.path.join(E.APP_DIR, 'selftest.txt')

# settings.json also holds 'first_run' and 'tray_notice_shown'; they are not part of get_state().settings.

LEVEL_ORDER = {'critical': 0, 'high': 1, 'medium': 2, 'low': 3, 'info': 4, 'ok': 5}
MAX_ITEMS = 20000           # results + findings + events kept for report()/quarantine()
MAX_QUEUE = 5000            # undelivered events kept while the window is hidden
MAX_POLL = 400
MAX_CLEAN = 5000            # clean results sent per scan when "Show clean files" is on
QID_RX = re.compile(r'^\d{8}-\d{6}-[0-9a-f]{6}$')
SHA_RX = re.compile(r'^[0-9a-fA-F]{64}$')
ONLINE_REASON_RX = re.compile(r'VirusTotal|MalwareBazaar|Team Cymru|CIRCL hashlookup')

CHECKS = {  # which -> (label, function)
    'posture': ('Security settings', S.posture),
    'persistence': ('Start-up items', S.audit_persistence),
    'processes': ('Running programs', S.audit_processes),
    'network': ('Network', S.audit_network),
    'extensions': ('Browser extensions', S.audit_extensions),
    'browsers': ('Browser settings', S.audit_browser_policies),
    'drivers': ('Drivers', S.audit_drivers),
    'clickfix': ('ClickFix traces', S.audit_clickfix),
}

BUILTIN_LICENSES = f"""Ellis {VERSION}
Copyright (C) 2026 Riza Karlsen

Ellis is free software under the GNU General Public License v3.0 or later, and comes with NO WARRANTY.
See https://www.gnu.org/licenses/gpl-3.0.html. It is a second opinion: keep Microsoft Defender switched on.

Ellis is built with these components:

- .NET 10 runtime, WPF and Windows Forms - MIT License. Copyright (c) .NET Foundation and Contributors. Some files are
  under the Microsoft .NET Library License or the Windows SDK License.
- Python - Python Software Foundation License (PSF). https://docs.python.org/3/license.html
- Pillow - MIT-CMU / HPND License. Copyright (c) Alex Clark and contributors; PIL (c) Secret Labs AB and Fredrik Lundh.
- yara-python - Apache License 2.0; YARA - BSD 3-Clause License. Copyright (c) VirusTotal and the YARA authors.

The full notices were not found on this PC. They are at https://github.com/karlsenbenj2-max/Ellis (LICENSES.txt and the
folder licenses)."""


# ============================================================================= helpers shared with guardian.py
FOLDERID_DOWNLOADS = '{374DE290-123F-4565-9164-39C4925E467B}'
FOLDERID_DESKTOP = '{B4BFCC3A-DB2C-424C-B029-7FE99A87C641}'


def known_folder(guid):
    """A Windows known folder (Downloads, Desktop) wherever the user moved it; None if Windows can't say."""
    import uuid

    class _Guid(ctypes.Structure):
        _fields_ = [('a', wintypes.DWORD), ('b', wintypes.WORD), ('c', wintypes.WORD), ('d', ctypes.c_ubyte * 8)]
    u = uuid.UUID(guid)
    g = _Guid(u.fields[0], u.fields[1], u.fields[2], (ctypes.c_ubyte * 8)(*u.bytes[8:]))
    shell32 = ctypes.WinDLL('shell32')
    shell32.SHGetKnownFolderPath.argtypes = [ctypes.POINTER(_Guid), wintypes.DWORD, wintypes.HANDLE,
                                             ctypes.POINTER(ctypes.c_wchar_p)]
    p = ctypes.c_wchar_p()
    try:
        if shell32.SHGetKnownFolderPath(ctypes.byref(g), 0, None, ctypes.byref(p)) == 0:
            return p.value
    except OSError:
        pass
    finally:
        if p:
            ctypes.WinDLL('ole32').CoTaskMemFree(p)
    return None


def too_broad_to_allow(folder):
    """True for a folder whose allowing would hide most real threats: a drive, Windows or anything in it, a folder that
    holds the user folder (C:\\Users), the user folder itself, the program, app-data and Temp folders, Downloads and
    Desktop."""
    def n(p):
        return os.path.normcase(os.path.normpath(p)).rstrip('\\/')
    f = n(folder)
    if len(f) <= 3:
        return True
    home = n(E.HOME)
    if home == f or home.startswith(f + os.sep):
        return True
    win = n(os.environ.get('SystemRoot') or r'C:\Windows')
    if f == win or f.startswith(win + os.sep):
        return True
    env = os.environ
    broad = [env.get(k) for k in ('ProgramFiles', 'ProgramFiles(x86)', 'ProgramW6432', 'ProgramData', 'APPDATA',
                                  'LOCALAPPDATA', 'TEMP', 'TMP', 'PUBLIC', 'OneDrive')]
    broad += [os.path.join(E.HOME, x) for x in ('AppData', r'AppData\Local', r'AppData\LocalLow', r'AppData\Roaming',
                                                r'AppData\Local\Temp', r'AppData\Local\Programs', 'Downloads', 'Desktop')]
    broad += [known_folder(FOLDERID_DOWNLOADS), known_folder(FOLDERID_DESKTOP)]
    if env.get('OneDrive'):
        broad.append(os.path.join(env['OneDrive'], 'Desktop'))
    return any(b and n(b) == f for b in broad)


class _POWER_THROTTLING(ctypes.Structure):
    _fields_ = [('Version', ctypes.c_ulong), ('ControlMask', ctypes.c_ulong), ('StateMask', ctypes.c_ulong)]


_speed_lock = threading.Lock()
_speed = {'gentle': False, 'starting': 0}


def be_gentle():
    """Below-normal priority on the last 4 logical CPUs (efficiency cores), plus Windows' Efficiency mode (EcoQoS), so
    scans never heat the PC up. The window itself runs in Edge WebView2's own processes and is not slowed down."""
    _speed['gentle'] = True
    try:
        k = ctypes.windll.kernel32
        k.GetCurrentProcess.restype = ctypes.c_void_p
        h = ctypes.c_void_p(k.GetCurrentProcess())
        k.SetPriorityClass(h, 0x4000)
        n = os.cpu_count() or 4
        mask = 0
        for i in range(max(0, n - 4), n):
            mask |= 1 << i
        k.SetProcessAffinityMask(h, ctypes.c_size_t(mask))
        pt = _POWER_THROTTLING(1, 1, 1)                 # PROCESS_POWER_THROTTLING_EXECUTION_SPEED on
        k.SetProcessInformation(h, 4, ctypes.byref(pt), ctypes.sizeof(pt))     # 4 = ProcessPowerThrottling
    except Exception:
        pass


@contextlib.contextmanager
def at_full_speed():
    """For starting a program that is not Ellis's own work: the browser, Explorer, Setup. Windows passes the processors
    and the priority of be_gentle() on to every program started from here, and a browser would keep them until it is
    closed. So Ellis itself runs without those limits for the moment of the start."""
    with _speed_lock:
        _speed['starting'] += 1
        if _speed['gentle'] and _speed['starting'] == 1:
            try:
                k = ctypes.windll.kernel32
                k.GetCurrentProcess.restype = ctypes.c_void_p
                h = ctypes.c_void_p(k.GetCurrentProcess())
                k.SetPriorityClass(h, 0x20)                     # normal
                own, every = ctypes.c_size_t(), ctypes.c_size_t()
                if k.GetProcessAffinityMask(h, ctypes.byref(own), ctypes.byref(every)) and every.value:
                    k.SetProcessAffinityMask(h, every)
            except Exception:
                pass
    try:
        yield
    finally:
        with _speed_lock:
            _speed['starting'] -= 1
            if _speed['gentle'] and not _speed['starting']:
                be_gentle()


def native_confirm(title, text):
    """A Yes/No question in a Windows box of its own, outside the page; No is the default. The page is only a view:
    an action that lowers protection is confirmed here as well, so nothing that got into the page could do it alone."""
    title, text = P.visible(title), P.visible(text)
    try:
        MB_YESNO, MB_WARNING, MB_DEFBUTTON2, MB_TASKMODAL, MB_SETFOREGROUND, MB_TOPMOST = 4, 0x30, 0x100, 0x2000, 0x10000, 0x40000
        return ctypes.windll.user32.MessageBoxW(None, text, title, MB_YESNO | MB_WARNING | MB_DEFBUTTON2 | MB_TASKMODAL
                                                | MB_SETFOREGROUND | MB_TOPMOST) == 6
    except Exception:
        return False


# Settings whose switching off lowers protection: the change is confirmed outside the page (Core.confirm).
PROTECTIVE_SETTINGS = {'defender': 'the Microsoft Defender double-check', 'auto_quarantine': 'automatic quarantine of known malware',
                       'rt_files': 'the watch on new files', 'rt_processes': 'the watch on programs and scripts that start',
                       'rt_network': 'the watch on network connections', 'rt_persistence': 'the watch on start-up entries',
                       'rt_clickfix': 'the watch for pasted commands', 'rt_defender': 'the watch on Microsoft Defender',
                       'rt_ransom': 'the ransomware watch', 'rt_usb': 'the watch on USB drives',
                       'rt_extensions': 'the watch on browser extensions',
                       'realtime': 'real-time protection',
                       'rewind': 'Rewind (saving earlier versions of your files)',
                       'aegis': 'the Aegis learned check', 'tripwire': 'the ransomware tripwire files',
                       'prevalence': 'the check for programs that are new on this PC'}
NO_QUESTION_LEVELS = ('clean', 'low', 'medium')      # any other rating, also a missing one, is asked about in a Windows box


GATE_CAUTION = ('Ellis could be completely wrong about this program. It judges by patterns that malware often has; '
                'it does not know this program, and safe programs sometimes look the same.')


class _TDBUTTON(ctypes.Structure):
    _pack_ = 1
    _fields_ = [('id', ctypes.c_int), ('text', ctypes.c_wchar_p)]


class _TDCONFIG(ctypes.Structure):
    _pack_ = 1
    _fields_ = [('cbSize', ctypes.c_uint), ('hwndParent', ctypes.c_void_p), ('hInstance', ctypes.c_void_p),
                ('dwFlags', ctypes.c_int), ('dwCommonButtons', ctypes.c_int), ('pszWindowTitle', ctypes.c_wchar_p),
                ('mainIcon', ctypes.c_void_p), ('pszMainInstruction', ctypes.c_wchar_p), ('pszContent', ctypes.c_wchar_p),
                ('cButtons', ctypes.c_uint), ('pButtons', ctypes.POINTER(_TDBUTTON)), ('nDefaultButton', ctypes.c_int),
                ('cRadioButtons', ctypes.c_uint), ('pRadioButtons', ctypes.c_void_p), ('nDefaultRadioButton', ctypes.c_int),
                ('pszVerificationText', ctypes.c_wchar_p), ('pszExpandedInformation', ctypes.c_wchar_p),
                ('pszExpandedControlText', ctypes.c_wchar_p), ('pszCollapsedControlText', ctypes.c_wchar_p),
                ('footerIcon', ctypes.c_void_p), ('pszFooter', ctypes.c_wchar_p), ('pfCallback', ctypes.c_void_p),
                ('lpCallbackData', ctypes.c_void_p), ('cxWidth', ctypes.c_uint)]


class _ACTCTX(ctypes.Structure):
    _fields_ = [('cbSize', ctypes.c_ulong), ('dwFlags', ctypes.c_ulong), ('lpSource', ctypes.c_wchar_p),
                ('wProcessorArchitecture', ctypes.c_ushort), ('wLangId', ctypes.c_ushort),
                ('lpAssemblyDirectory', ctypes.c_wchar_p), ('lpResourceName', ctypes.c_void_p),
                ('lpApplicationName', ctypes.c_wchar_p), ('hModule', ctypes.c_void_p)]


GATE_TITLE = 'Ellis Gatekeeper'
GATE_BUTTONS = ((101, 'allow', 'Allow it to run\nOnly if you know where it came from and trust it. Ellis asks once more.'),
                (102, 'block', 'Block it\nIt is closed, with any other running copy of it, and cannot be started until you unblock it in Ellis > Blocked programs.'),
                (103, None, 'Decide later\nIt stays paused until you choose, in Ellis > Blocked programs.'))


def gate_after_allow(info):
    """What the "are you sure" box says about later starts. A program whose file cannot be read has no SHA-256 to be
    remembered by."""
    return ('Ellis will not pause this program again.' if info.get('sha256') else
            'Ellis will not pause it again until real-time protection is next started. (Ellis could not read its file, so '
            'it cannot remember it for longer.)')


def gate_text(info):
    """(heading, body) of the question about a paused program: what, where, the rating, why, and the caution."""
    reasons = [str(t) for t in (info.get('reasons') or [])][:6]
    body = [str(info.get('path', '')), '', f'Rated: {info.get("verdict", "")}']
    if reasons:
        body += ['', 'Why Ellis paused it:'] + ['  \u2022 ' + t for t in reasons]
    body += ['', GATE_CAUTION, '', 'It is paused, not closed. If you allow it, it carries on from where it stopped, but a download or connection it had open may have timed out.']
    return P.visible(f'Ellis paused {info.get("name", "a program")} before it could go on'), P.visible('\n'.join(body))


def _task_dialog(title, heading, body, buttons, default):
    """Windows' task dialog with big labelled choices. Returns the chosen button id, or None if this Windows or this
    process cannot show one (then the caller falls back to a plain message box)."""
    k32 = ctypes.WinDLL('kernel32', use_last_error=True)
    u32 = ctypes.WinDLL('user32', use_last_error=True)
    cookie, ctx = ctypes.c_void_p(), None
    try:
        # The task dialog lives in version 6 of the common controls. A program gets that version from its manifest;
        # to not depend on which program hosts the engine, borrow the manifest Windows ships inside shell32.dll.
        sysdir = ctypes.create_unicode_buffer(300)
        k32.GetSystemDirectoryW(sysdir, 300)
        ac = _ACTCTX(ctypes.sizeof(_ACTCTX), 0x8, os.path.join(sysdir.value, 'shell32.dll'), 0, 0, None, 124, None, None)
        k32.CreateActCtxW.restype = ctypes.c_void_p
        k32.CreateActCtxW.argtypes = [ctypes.POINTER(_ACTCTX)]
        k32.ActivateActCtx.argtypes = [ctypes.c_void_p, ctypes.POINTER(ctypes.c_void_p)]
        k32.DeactivateActCtx.argtypes = [ctypes.c_ulong, ctypes.c_void_p]
        k32.ReleaseActCtx.argtypes = [ctypes.c_void_p]
        h = k32.CreateActCtxW(ctypes.byref(ac))
        if h and h != ctypes.c_void_p(-1).value and k32.ActivateActCtx(h, ctypes.byref(cookie)):
            ctx = h
        comctl = ctypes.WinDLL('comctl32', use_last_error=True)
        fn = comctl.TaskDialogIndirect
        fn.restype = ctypes.c_long
        fn.argtypes = [ctypes.POINTER(_TDCONFIG), ctypes.POINTER(ctypes.c_int), ctypes.c_void_p, ctypes.c_void_p]
        u32.SetWindowPos.argtypes = [ctypes.c_void_p, ctypes.c_void_p, ctypes.c_int, ctypes.c_int, ctypes.c_int,
                                     ctypes.c_int, ctypes.c_uint]
        u32.SetForegroundWindow.argtypes = [ctypes.c_void_p]

        @ctypes.WINFUNCTYPE(ctypes.c_long, ctypes.c_void_p, ctypes.c_uint, ctypes.c_size_t, ctypes.c_ssize_t, ctypes.c_void_p)
        def created(hwnd, msg, wp, lp, data):
            if msg == 0:                                    # TDN_CREATED: keep it above other windows
                u32.SetWindowPos(hwnd, ctypes.c_void_p(-1), 0, 0, 0, 0, 0x0003)
                u32.SetForegroundWindow(hwnd)
            return 0

        arr = (_TDBUTTON * len(buttons))(*[_TDBUTTON(i, t) for i, t in buttons])
        cfg = _TDCONFIG()
        cfg.cbSize = ctypes.sizeof(_TDCONFIG)
        cfg.dwFlags = 0x0010 | 0x0008 | 0x01000000          # command links, Esc/close allowed, size to content
        cfg.pszWindowTitle, cfg.pszMainInstruction, cfg.pszContent = title, heading, body
        cfg.mainIcon = 0xFFFF                               # the standard warning icon
        cfg.cButtons, cfg.pButtons, cfg.nDefaultButton = len(buttons), arr, default
        cfg.pfCallback = ctypes.cast(created, ctypes.c_void_p)
        chosen = ctypes.c_int(0)
        if fn(ctypes.byref(cfg), ctypes.byref(chosen), None, None) != 0:
            return None
        return chosen.value
    except Exception:
        return None
    finally:
        if ctx:
            k32.DeactivateActCtx(0, cookie)
            k32.ReleaseActCtx(ctx)


def gate_question(info):
    """Asks about a paused program in a Windows box of its own: 'allow', 'block' or None (later, or the box was
    closed). "Decide later" is the default, so Enter or Esc changes nothing."""
    heading, body = gate_text(info)
    got = _task_dialog(GATE_TITLE, heading, body, [(i, t) for i, _, t in GATE_BUTTONS], 103)
    if got is None:
        try:                                                # plain box: Yes = allow, No = block, Cancel = later
            MB_YESNOCANCEL, MB_WARNING, MB_DEFBUTTON3, MB_TASKMODAL, MB_SETFOREGROUND, MB_TOPMOST = 3, 0x30, 0x200, 0x2000, 0x10000, 0x40000
            got = {6: 101, 7: 102}.get(ctypes.windll.user32.MessageBoxW(
                None, heading + '\n\n' + body + '\n\nYes = allow it to run.   No = block it (every running copy is closed).   Cancel = decide later (it stays paused).',
                GATE_TITLE, MB_YESNOCANCEL | MB_WARNING | MB_DEFBUTTON3 | MB_TASKMODAL | MB_SETFOREGROUND | MB_TOPMOST), 103)
        except Exception:
            return None
    return {i: c for i, c, _ in GATE_BUTTONS}.get(got)


DEEP = 9                                    # Downloads and Desktop: files up to eight folders down


def quick_targets(settings=None):
    la, ra, pd = os.environ.get('LOCALAPPDATA', ''), os.environ.get('APPDATA', ''), os.environ.get('ProgramData', r'C:\ProgramData')
    # personal_dirs: also where Windows says the folder is now (moved to D:, or into OneDrive by its folder backup)
    t = [(d, 3, False) for d in E.personal_dirs('Downloads')] + [(d, 2, False) for d in E.personal_dirs('Desktop')]
    deep = [(d, DEEP, True) for d, _, _ in t]
    t += [(d, 2, True) for d in E.personal_dirs('Documents')]
    t += [(os.environ.get('TEMP', ''), 3, True), (r'C:\Windows\Temp', 2, True), (ra, 3, True), (la, 3, True), (pd, 3, True),
         (r'C:\Users\Public', 3, True), (os.path.join(ra, '.minecraft', 'mods'), 2, False)] + [(d, 1, False) for d in S.startup_dirs()]
    od = os.environ.get('OneDrive')
    if od and settings and 'onedrive' in str(settings.get('watch_folders', '')).split(','):
        t.append((od, 3, True))                     # risky file types only; cloud-only files are skipped, never downloaded
    # An unpacked archive easily puts its program four or five folders down. Every file type near the top, as listed
    # above; further down only the types that can carry an attack (gather() leaves out what it already had).
    return [(p, d, o) for p, d, o in t + deep if p and os.path.isdir(p)]


def seconds_since(iso):
    """Seconds since a stored local time. A very large number when there is none, when it cannot be read, or when it is
    in the future: the clock was wrong when it was stored, and waiting for that time could take years. (Two hours are
    allowed for: the hour that comes twice in autumn, and small corrections of the clock.)"""
    try:
        age = time.time() - datetime.datetime.fromisoformat(iso).timestamp()
    except (TypeError, ValueError, OverflowError, OSError):
        return 1e9
    return max(0.0, age) if age > -7200 else 1e9


def lists_not_updated(r):
    """' (not updated: MalwareBazaar; only a part came: URLhaus)' for an answer of engine.intel_update() in which some lists
    failed or were cut off, else ''."""
    if r.get('skipped'):                        # nothing was fetched just now: how each list did the last time
        names = [k for k, f in (r.get('feeds') or {}).items() if f.get('error')]
        part = [k for k, f in (r.get('feeds') or {}).items() if f.get('part') and not f.get('error')]
    else:
        names, part = [str(w).split(':', 1)[0] for w in r.get('warnings') or []], r.get('part') or []
    said = [f'{w}: {", ".join(x)}' for w, x in (('not updated', names), ('only a part came', part)) if x]
    return f' ({"; ".join(said)})' if said else ''


def gather(targets, cancel=None, unread=None, picked=False, tick=None):
    """The files to scan. tick(folder) is called often while Ellis looks through the folders, also when no file is kept."""
    def step(folder):
        if tick is not None:
            tick(folder)
        return cancel is not None and cancel.is_set()
    seen = set()
    for root, depth, only in targets:
        for p in E.iter_files(root, depth, only, unread=unread, picked=picked, tick=step):
            if cancel is not None and cancel.is_set():
                return
            if p.lower() not in seen:
                seen.add(p.lower())
                yield p


THREAT_STAGES = [('defs', 'Checking threat list'), ('programs', 'Scanning running programs'),
                 ('startup', 'Scanning startup items'), ('files', 'Scanning file system')]
# autostart_entries() places whose targets the threat scan checks (services, drivers and browser policies are left to
# the system check: there are hundreds of them and nearly all are Windows' own).
STARTUP_WHERE = ('HKCU Run', 'HKCU RunOnce', 'HKCU Policies Run', 'HKLM Run', 'HKLM RunOnce', 'HKLM Policies Run',
                 'Startup folder', 'Winlogon', 'Scheduled task', 'Image File Execution Options', 'Silent process exit',
                 'AppInit_DLLs', 'Active Setup') + S.RARE_PLACES


def reload_iocs():
    """Re-reads iocs.json (the known-bad hash, name, folder, domain and string lists). Offline. Returns the entry count.
    Keys are replaced one by one so a scan or the monitor reading E.IOCS meanwhile never sees it empty."""
    new = E.load_iocs(keep=E.IOCS)
    for k, v in new.items():
        E.IOCS[k] = v
    return sum(len(v) for v in new.values()) + E.intel_reload()


def running_program_paths():
    """Unique executable files of the running processes (from the process list, not their memory)."""
    out, seen = [], set()
    for p in S.list_processes(want_cmd=False).values():
        path = p.get('path') or ''
        if path and path.lower() not in seen and os.path.isfile(path):
            seen.add(path.lower())
            out.append(path)
    return sorted(out, key=str.lower)


def startup_target_paths():
    """Files that start-up entries (Run keys, Startup folders, scheduled tasks, Winlogon and the like) point at."""
    out, seen = [], set()
    for where, name, cmd in S.autostart_entries(include_tasks=True).values():
        if not where.startswith(STARTUP_WHERE):
            continue
        try:
            paths = S.startup_files(cmd, where)
        except Exception:
            continue
        for path in paths:
            if path and os.path.isabs(path) and path.lower() not in seen and os.path.isfile(path):
                seen.add(path.lower())
                out.append(os.path.normpath(path))
    return sorted(out, key=str.lower)


def drives():
    out = []
    mask = ctypes.windll.kernel32.GetLogicalDrives()
    for i in range(26):
        if mask & (1 << i):
            d = f'{chr(65 + i)}:\\'
            if ctypes.windll.kernel32.GetDriveTypeW(d) in (2, 3):     # removable, fixed
                out.append(d)
    return out


def launcher_command():
    """What the HKCU Run value starts."""
    if FROZEN:
        return f'"{sys.executable}" --tray'
    pyw = os.path.join(os.path.dirname(sys.executable), 'pythonw.exe')
    if not os.path.isfile(pyw):
        pyw = sys.executable
    return f'"{pyw}" "{os.path.abspath(__file__)}" --tray'


def scan_command():
    """What Explorer's "Scan with Ellis" starts (the path is added after --scan)."""
    if FROZEN:
        return f'"{sys.executable}"'
    pyw = os.path.join(os.path.dirname(sys.executable), 'pythonw.exe')
    return f'"{pyw if os.path.isfile(pyw) else sys.executable}" "{os.path.abspath(__file__)}"'


REQ_DIR = os.path.join(E.APP_DIR, 'scan-requests')


def queue_scan_request(paths):
    """Hands paths from Explorer's "Scan with Ellis" to the running Ellis (or to this one once it is up). For a drive,
    Explorer writes "D:\\" and Windows reads the \\" at its end as a quotation mark: D:" is what arrives here. No path can
    hold that mark, so it is turned back, before the path is completed (after that the drive would be lost)."""
    paths = [os.path.abspath(p[:-1] + '\\' if p.endswith('"') else p) for p in paths if isinstance(p, str) and p.strip()][:200]
    if not paths:
        return
    os.makedirs(REQ_DIR, exist_ok=True)
    tmp = os.path.join(REQ_DIR, f'{time.time_ns()}-{os.getpid()}.tmp')
    with open(tmp, 'w', encoding='utf-8') as f:
        json.dump(paths, f)
    os.replace(tmp, tmp[:-4] + '.json')


def take_scan_requests(missing=None):
    """The files and folders asked for since the last call. missing: a list that gets those that do not exist."""
    out = []
    try:
        names = sorted(n for n in os.listdir(REQ_DIR) if n.endswith('.json'))
    except OSError:
        return out
    for n in names[:500]:
        p = os.path.join(REQ_DIR, n)
        try:
            if os.path.getsize(p) < 256 * 1024:
                with open(p, encoding='utf-8') as f:
                    d = json.load(f)
                out += [x for x in d if isinstance(x, str)] if isinstance(d, list) else []
        except (OSError, ValueError, RecursionError):
            pass
        try:
            os.remove(p)
        except OSError:
            pass
    seen, uniq = set(), []
    for x in out:
        if x.lower() not in seen:
            seen.add(x.lower())
            if os.path.exists(x):
                uniq.append(x)
            elif missing is not None:
                missing.append(x)
    return uniq


def is_admin():
    try:
        return bool(ctypes.windll.shell32.IsUserAnAdmin())
    except Exception:
        return False


def now_iso():
    return datetime.datetime.now().isoformat(timespec='seconds')







# ----------------------------------------------------------------------------- clipboard (plain Win32, no extra packages)
def set_clipboard(text):
    u32 = ctypes.WinDLL('user32', use_last_error=True)
    k32 = ctypes.WinDLL('kernel32', use_last_error=True)
    u32.OpenClipboard.argtypes = [wintypes.HWND]
    u32.SetClipboardData.argtypes = [wintypes.UINT, wintypes.HANDLE]
    u32.SetClipboardData.restype = wintypes.HANDLE
    k32.GlobalAlloc.argtypes = [wintypes.UINT, ctypes.c_size_t]
    k32.GlobalAlloc.restype = wintypes.HGLOBAL
    k32.GlobalLock.argtypes = [wintypes.HGLOBAL]
    k32.GlobalLock.restype = ctypes.c_void_p
    k32.GlobalUnlock.argtypes = [wintypes.HGLOBAL]
    k32.GlobalFree.argtypes = [wintypes.HGLOBAL]
    data = text.encode('utf-16-le') + b'\x00\x00'
    for _ in range(20):
        if u32.OpenClipboard(None):
            break
        time.sleep(0.02)
    else:
        raise OSError('the clipboard is busy')
    try:
        u32.EmptyClipboard()
        h = k32.GlobalAlloc(0x0002, len(data))          # GMEM_MOVEABLE
        if not h:
            raise OSError('out of memory')
        p = k32.GlobalLock(h)
        ctypes.memmove(p, data, len(data))
        k32.GlobalUnlock(h)
        if not u32.SetClipboardData(13, h):             # CF_UNICODETEXT; the clipboard owns h on success
            k32.GlobalFree(h)
            raise OSError('could not set clipboard data')
    finally:
        u32.CloseClipboard()


# ----------------------------------------------------------------------------- logo mark (logo.py), for the tray
RUST, GREY = (0xd9, 0x53, 0x2c, 255), (0x8a, 0x87, 0x80, 255)
AMBER = (0xe6, 0xb8, 0x2e, 255)            # tray: real-time protection is running, but Ellis is not fully protecting


def draw_mark(size=64, colour=RUST):
    """The Ellis logo (logo.py): a white tick on a rounded-square tile. colour: RGB or RGBA of the tile."""
    import logo
    return logo.draw_mark(size, tuple(colour)[:3] + (255,))


def window_icon_path():
    """An .ico for the window when running from source (the frozen exe carries its own icon)."""
    for p in (os.path.join(BUNDLE, 'assets', 'ellis.ico'), os.path.join(HERE, 'assets', 'ellis.ico')):
        if os.path.isfile(p):
            return p
    if FROZEN:
        return None
    p = os.path.join(E.APP_DIR, 'ellis.ico')
    try:
        if not os.path.isfile(p):
            draw_mark(256).save(p, sizes=[(16, 16), (24, 24), (32, 32), (48, 48), (64, 64), (128, 128), (256, 256)])
        return p
    except Exception:
        return None


LINES = 12                      # files of a running scan, or other checks, that the window hears of at once


class Live:
    """What the window shows of a running scan, besides how far it is: the files it just looked at, how fast it goes, and how many
    had not changed since they were found clean."""

    def __init__(self, c):
        self.c, self.again, self.new, self.speed, self.marks, self.counted = c, 0, [], None, collections.deque([(time.monotonic(), 0)], 30), 0
        self.worst = '', 'low'

    def add(self, r):
        self.again += bool(r.get('_again'))
        self.new = (self.new + [[r['path'], r['level']]])[-LINES:]
        level = r['level'] if r['level'] in E.LEVELS else 'low'      # (a file the user allowed is 'clean')
        if E.LEVELS.index(self.worst[1]) <= E.LEVELS.index(level):
            self.worst = r['path'], level      # the riskiest of them, or the last one
        self.counted += 1

    def now(self, done):
        t, (t0, _) = time.monotonic(), self.marks[-1]
        if t - t0 >= 0.25:
            self.marks.append((t, done))
            old, n = self.marks[0]
            self.speed = max(0.0, round((done - n) / (t - old), 1))
            if self.counted:
                self.c.note_checks([(os.path.basename(self.worst[0]), 'scan', self.worst[1])], self.counted)     # one stands for all
                self.counted, self.worst = 0, ('', 'low')
        new, self.new = self.new, []
        return {'recent': new, 'reused': self.again, **({} if self.speed is None else {'rate': self.speed})}


# ============================================================================= the backend
class Core:
    """All state and work. Api (the js_api object) is a thin, never-raising wrapper around this."""

    def __init__(self, smoke=False, tray_mode=False):
        self.smoke, self.tray_mode = smoke, tray_mode
        self.window = None
        self.tray = None
        self.lock = threading.RLock()
        self.settings = P.load_settings()
        self.state = self._load_state()
        try:                                    # an Aegis model downloaded by an earlier update check, if newer
            import aegis
            aegis.use_downloaded(os.path.join(E.APP_DIR, 'models'))
        except Exception:
            pass
        # events
        self.q = collections.deque(maxlen=MAX_QUEUE)
        self.q_lock = threading.Lock()
        self.prog_slots = {}
        # items
        self.items = collections.OrderedDict()
        self.ids = itertools.count(1)
        self.run = os.urandom(4).hex()          # the window can outlive an engine: an old line must never name a file of the new one
        # workers
        self.scan_cancel = None
        self.scan_busy = False
        self.scan_more = None                   # items that joined a scan from File Explorer; False: it just ends; None: another scan
        self.scan_more_at = 0.0                 # time.monotonic() when the last of them came
        self.req_waiting = 0                    # take_requests() calls that are gathering right now
        self.scan_run = threading.Event()       # cleared while a scan is paused (the gate in the progress callback)
        self.scan_run.set()
        self.pause_since = None                 # time.time() when the current pause began
        self.pause_total = 0.0                  # seconds spent paused in the current scan
        self.checking = False
        self.last_check_counts = {}             # {level: n} of the last system check, for the summary of a routine
        self.last_check_failed = []             # names of its parts that could not run
        self.pc_running = False                 # Home's main button (check_pc) is at work
        self.weekly_running = False
        self.monitor = None
        self.clean_unsent = []          # (id, summary) of clean results from the current scan, for "Show clean files"
        self.clean_sent = 0
        # cached facts
        self.admin = is_admin()
        self.defender = {'mode': 'unknown', 'av_name': '', 'answered': False}
        self.defender_busy = False
        self.prot_last = None           # the protection summary last sent to the page and the tray
        self.restarts = []              # times the watchdog restarted a monitor that died
        self.gave_up = False
        self.started_ts = time.time()
        self.quitting = False
        # "Other" page tools (updates, device security, Wi-Fi, temp files, restore point); they report through emit()
        self.tools = T.Tools(self.emit, E.APP_DIR)
        self.started = datetime.datetime.now().isoformat(timespec='seconds')
        self.auto_stop = threading.Event()
        self.breath_at = 0.0
        self.day, self.day_hours, self.day_new, self.day_told = None, [0] * 24, [], 0.0     # what was checked today, for the window
        self.day_lock = threading.Lock()
        self._day_before()
        self._history_pruned = time.monotonic()
        P.QUIET['enabled'] = bool(self.settings.get('quiet_mode', True))
        if not smoke:
            P.register_toast_app(next((p for p in (os.path.join(BUNDLE, 'assets', 'ellis-256.png'),
                                                   os.path.join(HERE, 'assets', 'ellis-256.png')) if os.path.isfile(p)), ''))
            threading.Thread(target=P.history_prune, name='history-prune', daemon=True).start()
            threading.Thread(target=P.quarantine_tidy, name='quarantine-tidy', daemon=True).start()

    # ------------------------------------------------------------------ persistence
    def _load_state(self):
        self.state_unread = False
        try:
            d = json.loads(E.seal.read_own(STATE_FILE))
            return d if isinstance(d, dict) else {}
        except FileNotFoundError:
            return {}
        except OSError:                         # open in another program: it must not be saved over (see _save_state)
            self.state_unread = True
            return {}
        except (ValueError, RecursionError):
            E.seal.set_aside(STATE_FILE)        # damaged: kept under another name, not overwritten
            return {}

    def _save_state(self):
        """False when it could not be written."""
        with self.lock:
            if self.state_unread:
                kept = self._load_state()
                if self.state_unread:
                    return False
                self.state.update({k: v for k, v in kept.items() if k not in self.state})
            try:
                P._write_synced(STATE_FILE, json.dumps(self.state, indent=1))
                return True
            except (OSError, ValueError):
                return False

    def _save_settings(self):
        with self.lock:
            P.save_settings(self.settings)

    # ------------------------------------------------------------------ events
    def emit(self, typ, **fields):
        ev = dict(fields, type=typ)
        with self.q_lock:
            if len(self.q) == self.q.maxlen:        # the oldest event is about to fall off: forget its progress slot
                for k, v in list(self.prog_slots.items()):
                    if v is self.q[0]:
                        del self.prog_slots[k]
            if typ in ('scan_progress', 'check_progress'):
                slot = self.prog_slots.get(typ)
                if slot is not None:                # still undelivered: update it in place (coalesced)
                    if slot.get('recent') and 'recent' in ev:
                        ev['recent'] = (slot['recent'] + ev['recent'])[-LINES:]
                    slot.clear()
                    slot.update(ev)
                    return
                self.prog_slots[typ] = ev
            self.q.append(ev)

    def poll(self):
        out = []
        with self.q_lock:
            while self.q and len(out) < MAX_POLL:
                ev = self.q.popleft()
                for k, v in list(self.prog_slots.items()):
                    if v is ev:
                        del self.prog_slots[k]
                out.append(ev)
            if not self.q:
                self.prog_slots.clear()
        return out

    def note_checks(self, items, n=None):
        """Something was checked just now: [(name, what, level)], or n files of a scan. Only counted, by the hour and for today,
        and only the numbers are kept (state.json). The window hears of it at most twice a second."""
        now = datetime.datetime.now()
        with self.day_lock:
            if self.day != now.date():
                self.day, self.day_hours = now.date(), [0] * 24
            self.day_hours[now.hour] += len(items) if n is None else n
            self.day_new = (self.day_new + [{'at': now.strftime('%H:%M:%S'), 'name': str(a)[:200], 'what': b, 'level': c} for a, b, c in items])[-LINES:]
            if time.monotonic() - self.day_told < 0.5:
                if not self.day_late:
                    self.day_late = True
                    t = threading.Timer(0.5, self._tell_checks)
                    t.daemon = True
                    t.start()
                return
        self._tell_checks()

    day_late = False

    def _tell_checks(self):
        with self.day_lock:
            new, self.day_new, self.day_late, self.day_told = self.day_new, [], False, time.monotonic()
        self.emit('checked', items=new, today=self.today())
        if time.monotonic() - self.day_kept > 300:
            self.keep_day()

    day_kept = float('-inf')

    def keep_day(self):
        """Writes down how many things were checked today, so that the window goes on counting after a restart."""
        self.day_kept = time.monotonic()
        t = self.today()
        if t['total']:
            with self.lock:
                self.state['day'] = {'date': t['date'], 'hours': t['hours']}
            self._save_state()

    def _day_before(self):
        """The counts of today from before a restart."""
        d = self.state.get('day')
        if isinstance(d, dict) and d.get('date') == datetime.date.today().isoformat() and isinstance(d.get('hours'), list) \
                and len(d['hours']) == 24 and all(type(n) is int and 0 <= n < 10 ** 9 for n in d['hours']):
            self.day, self.day_hours = datetime.date.today(), list(d['hours'])

    def today(self):
        with self.day_lock:
            now = datetime.date.today()
            hours = list(self.day_hours) if self.day == now else [0] * 24
        return {'date': now.isoformat(), 'total': sum(hours), 'hours': hours}

    def notice(self, level, text):
        self.emit('notice', level=level, text=text)

    # ------------------------------------------------------------------ items with stable ids
    def register(self, kind, data, prefix):
        iid = f'{prefix}{self.run}-{next(self.ids)}'
        with self.lock:
            self.items[iid] = {'kind': kind, 'data': data}
            while len(self.items) > MAX_ITEMS:
                self.items.popitem(last=False)
        return iid

    def get_item(self, iid):
        with self.lock:
            return self.items.get(iid) if isinstance(iid, str) else None

    @staticmethod
    def result_summary(iid, r):
        rs = sorted(r.get('reasons') or [], key=lambda x: -abs(x[0]))[:12]
        return {'id': iid, 'path': r['path'], 'name': r['name'], 'folder': os.path.dirname(r['path']), 'size': r.get('size', 0),
                'kind': r.get('kind', '?'), 'level': r['level'], 'score': r['score'], 'verdict': r['verdict'],
                'sha256': r.get('sha256', ''), 'signer': r.get('signer', ''), 'signed_valid': bool(r.get('signed_valid')),
                'downloaded': bool(r.get('downloaded')), 'known_malware': bool(r.get('known_malware')), 'bomb': bool(r.get('bomb')),
                'error': r.get('error', ''), 'reasons': [[int(p), str(t), bool(h)] for p, t, h in rs],
                'incomplete': bool(r.get('incomplete')), 'pup': bool(r.get('pup')),
                'quarantined': bool(r.get('_quarantined'))}

    # ------------------------------------------------------------------ state
    def realtime_on(self):
        m = self.monitor
        return bool(m and m.is_alive() and not m.stop_ev.is_set())

    def quarantine_count(self):
        try:
            return sum(1 for d in os.listdir(E.QDIR) if QID_RX.match(d) and (
                os.path.isfile(os.path.join(E.QDIR, d, 'meta.json')) or os.path.isfile(os.path.join(E.QDIR, d, 'payload.bin'))))
        except OSError:
            return 0

    def public_settings(self):
        """Settings for the page. The API keys never go to the page: it only learns whether each one is set."""
        with self.lock:
            out = {k: self.settings.get(k, v) for k, v in P.DEFAULTS.items()}
        for k in P.SECRET_SETTINGS:
            out['has_' + k] = bool(out.get(k))
            out[k] = ''
        return out

    def get_state(self):
        lc = self.state.get('last_check')
        od = os.environ.get('OneDrive')
        return {'version': VERSION, 'first_run': bool(self.settings.get('first_run', True)), 'settings': self.public_settings(),
                'rules_agreed': self.rules_agreed(),
                'has_onedrive': bool(od and os.path.isdir(od)),
                'realtime_on': self.realtime_on(), 'protection': self.protection(),
                'layers': self.layers(),
                'scanning': bool(self.scan_busy), 'checking': bool(self.checking),
                'scan_paused': bool(self.scan_busy and not self.scan_run.is_set()),
                'score': lc.get('score') if isinstance(lc, dict) else None, 'quarantine_count': self.quarantine_count(),
                'is_admin': self.admin, 'defender_mode': self.defender['mode'], 'av_name': self.defender['av_name'],
                'app_dir': E.APP_DIR, 'last_scan': self.state.get('last_scan'), 'last_check': lc,
                'pc': self.pc_status(),
                'weekly': self.weekly_status(),
                'tz': self.tz_info(),
                'intel': E.intel_status(),
                'update': self.update_status(),
                'started_hidden': bool(self.tray_mode),
                'quiet': P.quiet_now(),
                'today': self.today(),
                'allowed': E.allow_items(),
                'migrated_from_guardian': bool(E.MIGRATED)}

    # ------------------------------------------------------------------ Defender / antivirus facts (one cached query, off the UI thread)
    DEFENDER_PS = r'''
$o = [ordered]@{}
try { $s = Get-MpComputerStatus -ErrorAction Stop; $o.mode = [string]$s.AMRunningMode; $o.rtp = [bool]$s.RealTimeProtectionEnabled } catch { $o.err = "$_" }
try { $o.av = @(Get-CimInstance -Namespace root/SecurityCenter2 -ClassName AntiVirusProduct -ErrorAction Stop | ForEach-Object { "$($_.displayName)=$('{0:X}' -f $_.productState)" }) } catch {}
ConvertTo-Json -Compress -InputObject $o
'''

    def refresh_defender(self):
        with self.lock:
            if self.defender_busy:
                return
            self.defender_busy = True

        def work():
            try:
                query()
            finally:
                self.defender_busy = False
                try:
                    self.publish_protection()
                except Exception:
                    log_crash('protection status')

        def query():
            try:
                txt = E.run_ps_file(self.DEFENDER_PS, timeout=60)
                d = json.loads(txt[txt.find('{'):]) if '{' in txt else {}
            except Exception:
                d = {}
            prods = []
            for a in d.get('av') or []:
                name, _, st = str(a).rpartition('=')
                try:
                    on = (int(st, 16) >> 12) & 0xF == 1         # 0 off, 2 snoozed, 3 expired
                except ValueError:
                    on = False
                prods.append((name, on))
            others = [n for n, on in prods if on and 'defender' not in n.lower()]
            mode = str(d.get('mode') or '').lower()
            if 'passive' in mode or 'edr block' in mode:     # standing back for another one: only fine when that one is on
                dm = 'passive' if others else 'unknown'
            elif mode == 'normal':
                dm = 'active' if d.get('rtp') else ('passive' if others else 'off')
            elif mode:                                   # "Not running" and the like
                dm = 'passive' if others else 'off' if 'av' in d else 'unknown'
            else:
                dm = 'passive' if others else 'unknown'
            name = others[0] if others else ('Microsoft Defender Antivirus' if dm == 'active' else '')
            self.defender = {'mode': dm, 'av_name': name, 'answered': True}
        threading.Thread(target=work, name='defender-query', daemon=True).start()

    # ------------------------------------------------------------------ "Protected": one summary, kept honest
    WATCH_EVERY = 20                 # seconds between looks at the monitor
    AV_REFRESH_EVERY = 300           # the antivirus state is asked again this often, so it cannot go stale
    MAX_RESTARTS, RESTART_WINDOW = 3, 900

    def protection(self):
        """{'state', 'problems'} from protect.protection_summary: what the page and the tray show."""
        m = self.monitor
        on = self.realtime_on()
        d = self.defender
        pending = not d.get('answered') and time.time() - self.started_ts < 120
        return P.protection_summary(on, m.status() if on and m else None, d.get('mode'), pending)

    def layers(self):
        """Each protection agent and what it can honestly do right now (singularity.layers)."""
        import singularity as SG
        m = self.monitor
        st = m.status() if self.realtime_on() and m else None
        return SG.layers(self.settings, st, (st or {}).get('paused') or {})

    def publish_protection(self, quiet=False):
        """Sends the summary to the page and the tray when it changed. A drop from Protected that the user did not
        ask for is also logged and, with the window closed, shown as a notification."""
        p = self.protection()
        key = (p['state'], tuple(p['problems']))
        with self.lock:
            old, self.prot_last = self.prot_last, key
        if old == key:
            return p
        self.emit('protection', protection=p, realtime_on=self.realtime_on(), defender_mode=self.defender['mode'],
                  av_name=self.defender['av_name'])
        self.update_tray()
        if not quiet and old is not None and old[0] == 'protected' and p['state'] in ('partial', 'off') and not self.quitting:
            why = p['problems'][0] if p['problems'] else ''
            P.log_event('warning', 'real-time protection needs attention: ' + ' '.join(p['problems']))
            if self.settings.get('notify', True) and not self.smoke and not self.window_visible():
                try:
                    P.toast('Ellis: real-time protection needs attention', why or 'Open Ellis to see why.')
                except Exception:
                    pass
        return p

    def start_watchdog(self):
        threading.Thread(target=self._watchdog, name='watchdog', daemon=True).start()

    def _watchdog(self):
        last_av = time.time()
        try:
            E.clear_work_folders()              # copies of archives, left by a scan that was cut off
        except Exception:
            log_crash('work folders')
        while True:
            before = time.time()
            if self.auto_stop.wait(self.WATCH_EVERY):
                return
            if time.time() - before > 3 * self.WATCH_EVERY:
                continue            # the PC was asleep: the monitor gets one round first, or it would look stuck
            try:
                self.look_again_at_the_rules()
                self.watch_once()
                E.cache_rest()
                E.heap_rest()
                tell_outside_changes(self)
                if time.time() - last_av >= self.AV_REFRESH_EVERY:
                    last_av = time.time()
                    self.refresh_defender()
            except Exception:
                log_crash('watchdog')

    def look_again_at_the_rules(self):
        """The record of the agreement could not be read at the start (another program had it open), so everything Ellis
        does on its own is still waiting, and the window, which could read it a moment later, asks nothing."""
        if getattr(self, '_after_agreement', None) and self.rules_agreed():
            self.rules_now_agreed()

    def watch_once(self):
        """Restarts real-time protection if it stopped without being asked to, then publishes the status.
        After MAX_RESTARTS in RESTART_WINDOW seconds it stops trying and says so, rather than restart for ever."""
        with self.lock:
            m = self.monitor
            dead = bool(m and self.settings.get('realtime') and not self.quitting
                        and (not m.is_alive() or m.stop_ev.is_set()))
            if dead:
                self.monitor = None
        if dead:
            now = time.time()
            self.restarts = [t for t in self.restarts if now - t < self.RESTART_WINDOW]
            if len(self.restarts) < self.MAX_RESTARTS:
                self.restarts.append(now)
                P.log_event('error', 'real-time protection stopped unexpectedly; starting it again')
                self.start_monitor()
                self.notice('high', 'Real-time protection stopped unexpectedly and was started again.')
            else:
                self.emit('rt_state', on=False)
                if not self.gave_up:
                    self.gave_up = True
                    P.log_event('error', 'real-time protection keeps stopping; it stays off until you turn it on again')
                    self.notice('critical', 'Real-time protection keeps stopping and is now OFF. Turn it on again in '
                                            'Real-time protection; if it stops again, restart Ellis.')
                    if self.settings.get('notify', True) and not self.smoke:
                        try:
                            P.toast('Ellis: real-time protection is OFF', 'It kept stopping. Open Ellis to turn it on again.',
                                    urgent=True)
                        except Exception:
                            pass
        return self.publish_protection()

    # ------------------------------------------------------------------ settings
    def set_setting(self, key, value):
        if key not in P.DEFAULTS:
            return {'ok': False, 'error': f'unknown setting: {key}'}
        default = P.DEFAULTS[key]
        if isinstance(default, bool):
            if not isinstance(value, bool):
                return {'ok': False, 'error': f'{key} must be true or false'}
        elif isinstance(default, str):
            if not isinstance(value, str) or len(value) > 512:
                return {'ok': False, 'error': f'{key} must be text'}
            value = value.strip()
        secret = key in P.SECRET_SETTINGS
        if secret and not re.fullmatch(r'[!-~]{0,256}', value):
            return {'ok': False, 'error': 'That does not look like an API key (no spaces or special characters).'}
        if key == 'mb_key' and value and not E.MB_KEY_RX.fullmatch(value):
            return {'ok': False, 'error': 'That does not look like a whole abuse.ch Auth-Key (16 to 128 letters, digits, "-" or "_"). '
                                          'Copy it again from your abuse.ch account.'}
        if not P.valid_choice(key, value):
            if key == 'watch_folders':
                return {'ok': False, 'error': 'watch_folders takes: ' + ', '.join(P.WATCH_CHOICES)}
            if key == 'time_zone':
                return {'ok': False, 'error': 'Pick a time zone from the list.'}
            if key == 'trusted_launchers':
                return {'ok': False, 'error': 'List up to 10 signer names, separated by ";", each under 100 characters.'}
            return {'ok': False, 'error': f'{key} must be one of: {", ".join(P.CHOICES[key])}'}
        with self.lock:
            was = self.settings.get(key)
        if key in PROTECTIVE_SETTINGS and value is False and was is not False and not self.confirm(
                'Ellis: turn this protection off?', f'Turn off {PROTECTIVE_SETTINGS[key]}?\n\nChoose Yes only if you asked for this yourself.'):
            return {'ok': False, 'error': 'cancelled'}
        # the first set-up (welcome pages) is the user choosing these folders, not something lowering a protection
        if key == 'watch_folders' and not self.settings.get('first_run', True) and set(str(was or '').split(',')) - {''} - set(value.split(',')) and not self.confirm(
                'Ellis: watch fewer folders?', 'New files in these folders will no longer be checked as they arrive: '
                + ', '.join(sorted(set(str(was).split(',')) - {''} - set(value.split(','))))
                + '.\n\nChoose Yes only if you asked for this yourself.'):
            return {'ok': False, 'error': 'cancelled'}
        if key == 'gatekeeper' and was == 'block' and value != 'block' and not self.confirm(
                'Ellis: stop Gatekeeper acting?', 'Gatekeeper will no longer pause risky programs or stop risky files from '
                'running. Programs it has paused will continue.\n\nChoose Yes only if you asked for this yourself.'):
            return {'ok': False, 'error': 'cancelled'}
        if key == 'trusted_launchers' and value and value != was and not self.confirm(
                'Ellis: trust these signers?', 'Alerts about suspicious commands from programs signed by these names will be shown '
                f'as information only:\n\n{value}\n\nChoose Yes only if you entered this yourself.'):
            return {'ok': False, 'error': 'cancelled'}
        if key == 'explorer_menu':
            try:
                P.set_explorer_menu(value, scan_command(), f'{sys.executable},0' if FROZEN else '')
            except OSError as e:
                return {'ok': False, 'error': f'Could not change the Explorer menu: {e}'}
        if key == 'start_with_windows':
            try:
                P.set_start_with_windows(value, launcher_command())
            except OSError as e:
                return {'ok': False, 'error': f'Could not change the start-up setting: {e}'}
        if key == 'realtime':
            return self.set_realtime(value)
        failed = None
        with self.lock:
            old = self.settings.get(key)
            self.settings[key] = value
            try:
                self._save_settings()
            except OSError as e:                # the answer is "not saved", so the choice must not be in force either
                log_crash('save settings')
                self.settings[key] = old
                failed = e.strerror or e
        if failed:
            self._undo_in_windows(key, old)
            return {'ok': False, 'error': 'Nothing was changed, because Ellis could not write its settings file '
                                          f'({failed}). Try again in a moment.'}
        if key == 'trusted_launchers':
            S.set_trusted_launchers(value)
        if key == 'tripwire' and old != value:
            self._tripwire_changed(value)
        if key == 'quiet_mode':
            P.QUIET['enabled'] = value
        if key.startswith('rt_'):
            self.publish_protection(quiet=True)
        if key == 'show_clean' and value:
            self._send_unsent_clean()
        if key == 'time_zone' and old != value:
            P.log_event('action', f'weekly check time zone: {TZ.display(self.tz_key()) if value else "not chosen"}'
                                  + (' (follows Windows)' if value == TZ.AUTO else ''))
        return {'ok': True, 'key': key, 'value': '' if secret else value}       # a key is never sent back to the page

    def _undo_in_windows(self, key, old):
        """Puts back what set_setting() had already changed in Windows for a setting that could not be saved."""
        try:
            if key == 'explorer_menu':
                P.set_explorer_menu(old, scan_command(), f'{sys.executable},0' if FROZEN else '')
            elif key == 'start_with_windows':
                P.set_start_with_windows(old, launcher_command())
        except OSError:
            log_crash('undo a setting')

    def _tripwire_changed(self, on):
        def work():
            m = self.monitor if self.realtime_on() else None
            if on:
                failed = m.set_tripwire() if m else []
                if failed:
                    self.notice('high', 'Windows did not let Ellis put a tripwire file in: ' + ', '.join(failed) + '. Ransomware '
                                        'there would not set it off. If Controlled folder access is on, allow Ellis in '
                                        'Windows Security, then switch the tripwire off and on again.')
            else:
                if m:
                    m.trip, m.trip_failed = {}, []
                P.tripwire_remove()
        threading.Thread(target=work, name='tripwire', daemon=True).start()

    def finish_onboarding(self, choices):
        if not isinstance(choices, dict):
            return {'ok': False, 'error': 'choices must be an object'}
        if not self.settings.get('first_run', True):
            return {'ok': False, 'error': 'Ellis is already set up. Change this in Settings.'}
        rt, sw, tw = bool(choices.get('realtime')), bool(choices.get('start_with_windows')), bool(choices.get('tripwire'))
        err = None
        try:
            P.set_start_with_windows(sw, launcher_command())
        except OSError as e:
            err = f'Could not change the start-up setting: {e}'
            sw = False
        tz = choices.get('time_zone')
        tz = tz if isinstance(tz, str) and tz and TZ.valid(tz) else TZ.AUTO
        with self.lock:
            self.settings.update({'tripwire': tw, 'start_with_windows': sw, 'realtime': rt, 'first_run': False,
                                  'time_zone': tz})
            if P.valid_choice('ui_view', choices.get('view')):
                self.settings['ui_view'] = choices['view']
        unsaved = save_or_say(self)                     # protection starts or stops all the same
        if rt:
            self.start_monitor()
        elif self.realtime_on():
            self.stop_monitor()
        if err:
            self.notice('high', err)
        warning = '. '.join(x for x in (err, unsaved) if x)
        return {'ok': True, 'warning': warning} if warning else {'ok': True}

    # ------------------------------------------------------------------ real-time watch
    def on_rt_event(self, ev):
        try:
            r = ev.get('result')
            rid = None
            if r:
                rid = self.register('result', r, 'r')
            item = {'time': ev.get('time', ''), 'level': ev.get('level', 'info'), 'title': ev.get('title', ''),
                    'detail': ev.get('detail', ''), 'path': ev.get('path', '') or '', 'result_id': rid,
                    'quarantined': bool(r and r.get('_quarantined'))}
            item['id'] = self.register('event', item, 'e')
            self.emit('rt_event', item=item)
            if item['level'] == 'critical' and self.window and not self.smoke:
                self.show_window()
        except Exception:
            log_crash('rt event')

    def start_monitor(self):
        with self.lock:
            if self.realtime_on():
                return True
            self.monitor = P.Monitor(self.settings, self.on_rt_event)
            self.monitor.gate_ask = self.gate_ask
            self.monitor.on_check = lambda name, what, level: self.note_checks([(name, what, level)])
            self.monitor.start()
        self.emit('rt_state', on=True)
        self.update_tray()
        self.publish_protection(quiet=True)
        return True

    def stop_monitor(self):
        with self.lock:
            m, self.monitor = self.monitor, None
        if m:
            m.close()                           # returns once every paused program was let go: nothing else can do it later
        self.emit('rt_state', on=False)
        self.update_tray()
        self.publish_protection(quiet=True)

    def set_realtime(self, on):
        on = bool(on)
        if on and not self.rules_agreed():      # the tray icon is there before the rules are answered
            return {'ok': False, 'error': 'Open Ellis and agree to the rules first.'}
        self.restarts, self.gave_up = [], False
        with self.lock:
            self.settings['realtime'] = on
        unsaved = save_or_say(self)                     # protection starts or stops all the same
        if on:
            self.start_monitor()
        else:
            self.stop_monitor()
        if unsaved:
            self.notice('high', f'Real-time protection is {"on" if on else "off"}. {unsaved}')
        return {'ok': True, 'on': self.realtime_on() if on else False}

    # ------------------------------------------------------------------ scanning
    def confirm(self, title, text):
        """Asks outside the page (native_confirm). With no window there is no page to doubt, so the answer is yes."""
        if not self.window or self.smoke:
            return True
        return native_confirm(title, text)

    def pick(self, folder):
        if not self.window:
            return None
        import webview
        kind = webview.FileDialog.FOLDER if folder else webview.FileDialog.OPEN
        start = os.path.join(E.HOME, 'Downloads')
        res = self.window.create_file_dialog(kind, directory=start if os.path.isdir(start) else E.HOME, allow_multiple=not folder)
        if not res:
            return None
        return [res] if isinstance(res, str) else [p for p in res if p]

    def start_scan(self, kind, show_clean=None):
        if kind not in ('quick', 'full', 'files', 'folder', 'threat'):
            return {'ok': False, 'error': f'unknown scan kind: {kind}'}
        with self.lock:
            if self.scan_busy:
                return {'ok': False, 'error': 'A scan is already running.'}
            self.scan_busy = True
        try:
            if isinstance(show_clean, bool) and show_clean != self.settings.get('show_clean'):
                with self.lock:
                    self.settings['show_clean'] = show_clean
                unsaved = save_or_say(self)             # only how the table looks: the scan runs all the same
                if unsaved:
                    self.notice('medium', f'The scan table setting has changed. {unsaved}')
            if kind == 'files':
                ps = self.pick(False)
                if not ps:
                    self.scan_busy = False
                    return {'ok': False, 'error': 'cancelled'}
                targets = [(os.path.normpath(p), 1, False) for p in ps]
                label = os.path.basename(ps[0]) if len(ps) == 1 else f'{len(ps)} selected files'
            elif kind == 'folder':
                ps = self.pick(True)
                if not ps:
                    self.scan_busy = False
                    return {'ok': False, 'error': 'cancelled'}
                targets, label = [(os.path.normpath(ps[0]), 99, False)], os.path.normpath(ps[0])
            elif kind == 'quick':
                targets, label = None, 'Quick scan'
            elif kind == 'threat':
                targets, label = None, 'Threat scan'
            else:
                targets, label = None, 'Full scan'
            return self.start_scan_targets(targets, label, kind)
        except Exception:
            self.scan_busy = False
            raise

    def start_scan_targets(self, targets, label, kind='folder', joins=False):
        """Starts the scan worker. targets=None means work them out in the worker (quick/full/threat). joins: a scan from
        File Explorer, which takes in what else was selected there (_late_items)."""
        cancel = threading.Event()
        with self.lock:
            self.scan_cancel = cancel
            self.scan_busy = True
            self.clean_unsent, self.clean_sent = [], 0
            self.scan_run.set()
            self.pause_since, self.pause_total = None, 0.0
        st = dict(self.settings)

        def work():
            nonlocal label
            P.background_thread(True)
            t0 = time.time()
            counts = {'critical': 0, 'high': 0, 'medium': 0, 'low': 0}
            files = []
            prog = {'scanned': 0, 'errors': 0, 'failed': False, 'unread': [], 'not_asked': 0, 'online_only': 0, 'gone': 0}

            def place(p):
                return os.path.normcase(os.path.normpath(E.plain(p)))
            asked, looked = {place(x[0]) for x in targets or ()}, set()     # looked: files the user picked that were read

            def detections():
                return counts.get('medium', 0) + counts.get('high', 0) + counts.get('critical', 0)

            live = Live(self)

            def handle(r):
                if r.get('gone') and place(r['path']) not in asked:   # deleted since it was listed: there is nothing left to check
                    prog['gone'] += 1
                    return
                if r['kind'] == 'cloud' and not r.get('allowed'):     # only online (OneDrive): never opened
                    prog['online_only'] += 1
                    prog['errors'] += 1
                    self._deliver_result(r)
                    return
                counts[r['level']] = counts.get(r['level'], 0) + 1
                live.add(r)
                if r.get('error') or r.get('incomplete'):
                    prog['errors'] += 1             # opened but not (fully) read: never counted as checked and clean
                prog['not_asked'] += bool(r.get('not_asked'))
                if P.should_auto_quarantine(r, st):
                    ok, info = P.quarantine(r['path'], r)
                    r['verdict'] += ' - QUARANTINED' if ok else ' (quarantine failed)'
                    r['_quarantined'] = ok
                    if ok:
                        self.notice('high', f'{r["name"]} was reported as malware and moved into quarantine. You can restore it.')
                if asked and place(r['path']) in asked and (r.get('_quarantined') or not (r.get('error') or r.get('incomplete'))):
                    looked.add(place(r['path']))
                if r['level'] in ('medium', 'high', 'critical'):
                    P.history_add(r['level'], f'{label}: {r["name"]} - {r["verdict"]} ({r["score"]}/100)',
                                  E.report(r), r['path'], 'scan')
                self._deliver_result(r)

            try:
                if kind == 'threat':
                    self._threat_stages(cancel, st, files, prog, handle, detections, live)
                else:
                    tg = targets
                    if tg is None:
                        tg = quick_targets(self.settings) if kind == 'quick' else [(d, 99, E.BY_CONTENT) for d in drives()]
                    if not tg:                              # no files then means nothing was checked, not nothing found
                        prog['failed'] = True
                        self.notice('high', 'Nothing was checked: Ellis could not find a drive or folder to scan.')
                    items, old = 0, None                # old: the files of the earlier rounds, None in the first one
                    while True:
                        base, items = len(files), items + len(tg)
                        if targets is not None:
                            asked.update(place(x[0]) for x in tg)       # the items that joined it as well
                        for p in gather(tg, cancel, prog['unread'], picked=targets is not None,
                                        tick=self._listing(cancel, scanned=base, detections=detections())):
                            if not old or p.lower() not in old:
                                files.append(p)
                        if old is None:
                            self.emit('scan_start', label=label, total=len(files))

                        def progress(i, n, p, base=base):
                            self._scan_gate(cancel)
                            prog['scanned'] = base + i
                            self.emit('scan_progress', done=base + i, total=n, path=p, scanned=base + i, detections=detections(),
                                      **live.now(base + i))

                        for r in E.scan_files(files[base:], st, progress=progress, cancel=cancel, total=len(files),
                                              hands=hands.how_many(len(files) - base), hands_now=self._hands_now):
                            handle(r)
                        for root in ([x[0] for x in tg] if targets is not None else ()):
                            # what the user asked for was not looked at: that is not a scan that found nothing
                            # (a file this scan read and then moved into quarantine is gone too, but it was looked at)
                            gone = not os.path.lexists(root) and place(root) not in looked
                            if gone or root in prog['unread']:
                                prog['failed'] = True
                                below = os.path.join(E.plain(root), '').lower()
                                if not gone and any(E.plain(p).lower().startswith(below) for p in files):
                                    self.notice('high', f'{root} was not fully checked: Windows reported an error while Ellis '
                                                        'was listing what is in it.')
                                    continue
                                self.notice('high', f'{root} was not checked: ' + ('it is not there any more.' if gone else
                                                    'Windows did not let Ellis open it.'))
                        tg = self._late_items(cancel) if joins else None
                        if not tg:
                            break
                        old = {p.lower() for p in files}
                        label = f'{items + len(tg)} items from File Explorer'
                if prog['not_asked']:
                    n = prog['not_asked']
                    self.notice('info', f'{n:,} file{"s" if n != 1 else ""} could not be looked up online, most often '
                                        'because a service could not be reached or its free daily or per-minute limit '
                                        'was reached. Ellis\'s own checks did '
                                        'run on them, and the next scan asks again.')
                if prog['online_only']:
                    n = prog['online_only']
                    self.notice('info', (f'{n:,} files are only online, so they were' if n != 1 else
                                         '1 file is only online, so it was') +
                                        ' not checked: Ellis does not download files. To have them checked, right-click them '
                                        'in File Explorer, choose "Always keep on this device" and scan again.')
            except Exception as e:
                log_crash('scan worker')
                prog['failed'] = True
                self.notice('high', f'The scan stopped because of an error: {e.__class__.__name__}: {e}')
            finally:
                listed, reached = (n - prog['online_only'] - prog['gone'] for n in (len(files), prog['scanned']))
                closed = len({place(d) for d in prog['unread']})    # two targets can both meet the same closed folder
                with self.lock:
                    was_paused = not self.scan_run.is_set()
                    self.scan_run.set()
                    if self.pause_since is not None:
                        self.pause_total += time.time() - self.pause_since
                        self.pause_since = None
                    secs = round(max(0.0, time.time() - t0 - self.pause_total), 1)
                    self.scan_busy = False
                    self.scan_cancel = None
                    self.scan_more = None
                    self.state['last_scan'] = {'when': now_iso(), 'files': listed, 'counts': counts, 'label': label,
                                               'stopped': cancel.is_set(), 'errors': prog['errors'],
                                               'folders_unread': closed,
                                               'failed': prog['failed'], 'scanned': reached}
                self._save_state()
                if was_paused:
                    self.emit('scan_paused', paused=False)
                P.background_thread(False)
                self.emit('scan_done', counts=counts, files=listed, seconds=secs, stopped=cancel.is_set(),
                          kind=kind, label=label, scanned=reached, errors=prog['errors'], failed=prog['failed'],
                          folders_unread=closed)

        threading.Thread(target=work, name='scan', daemon=True).start()
        return {'ok': True}

    def _listing(self, cancel, **fields):
        """For gather(): what keeps Stop, Pause and the folder on the screen alive while files are listed. By the clock,
        not by the files found: a drive of photos has none to scan, and Stop then did nothing until the next program."""
        last = [None]

        def tick(folder):
            if last[0] is None or time.monotonic() - last[0] > 0.25:
                self._scan_gate(cancel)
                last[0] = time.monotonic()
                self.emit('scan_progress', done=0, total=0, path='Listing files: ' + folder, **fields)
        return tick

    MORE_WAIT = 1.0                             # seconds without a new item before a scan from File Explorer may end
    SAME_CHOICE = 10.0                          # after this many the next item is a new choice of the user, who is told what happens to it

    def _late_items(self, cancel):
        """The targets that came for the running scan from File Explorer. Explorer starts one Ellis for each selected
        item, and those need a second or two to hand it over: what comes later belongs to the same scan and its result.
        An empty list: that was all, and nothing can join any more."""
        end = time.monotonic() + 10
        while not cancel.is_set():
            with self.lock:
                now, late = time.monotonic(), self.scan_more
                self.scan_more = []
                if late:
                    return late
                if now > end or now - self.scan_more_at > self.MORE_WAIT and not self.req_waiting:
                    self.scan_more = False
                    return []
            cancel.wait(0.1)
        return []

    def _threat_stages(self, cancel, st, files, prog, handle, detections, live):
        """The staged threat scan: threat list, running programs, start-up items, then the quick-scan file set.
        Paths are scanned once even when several stages find them."""
        stages = [{'key': k, 'label': lbl, 'state': 'wait'} for k, lbl in THREAT_STAGES]
        seen = set()

        def stage_event(cur):
            self.emit('scan_stage', stage=cur, stages=[dict(x) for x in stages])

        def fresh(paths):
            out = []
            for p in paths:
                k = os.path.normcase(os.path.normpath(p))
                if k not in seen:
                    seen.add(k)
                    out.append(p)
            return out

        self.emit('scan_start', label='Threat scan', total=0, kind='threat')
        for i, (key, label) in enumerate(THREAT_STAGES):
            self._scan_gate(cancel)
            if cancel.is_set():
                break
            stages[i]['state'] = 'run'
            stage_event(key)
            ok = True
            try:
                if key == 'defs':
                    n = reload_iocs()
                    self.emit('scan_progress', done=1, total=1, path=f'Threat list: {n} known-bad entries loaded',
                              scanned=prog['scanned'], detections=detections(), stage=key)
                else:
                    if key == 'programs':
                        paths = fresh(running_program_paths())
                    elif key == 'startup':
                        paths = fresh(startup_target_paths())
                    else:
                        paths = []
                        for p in gather(quick_targets(self.settings), cancel, prog['unread'],
                                        tick=self._listing(cancel, scanned=prog['scanned'], detections=detections(), stage=key)):
                            k = os.path.normcase(os.path.normpath(p))
                            if k in seen:
                                continue
                            seen.add(k)
                            paths.append(p)
                    files.extend(paths)
                    base = prog['scanned']

                    def progress(d, n, p, base=base, key=key):
                        self._scan_gate(cancel)
                        prog['scanned'] = base + d
                        self.emit('scan_progress', done=d, total=n, path=p, scanned=prog['scanned'],
                                  detections=detections(), stage=key, **live.now(prog['scanned']))

                    if not cancel.is_set():
                        for r in E.scan_files(paths, st, progress=progress, cancel=cancel, total=len(paths),
                                              hands=hands.how_many(len(paths)), hands_now=self._hands_now):
                            handle(r)
            except Exception as e:
                log_crash(f'threat scan stage {key}')
                ok = False
                prog['failed'] = True               # a stage that crashed was not done: the scan is not "clean"
                self.notice('high', f'Threat scan: "{label}" stopped because of an error ({e.__class__.__name__}), '
                                    'so that part was not checked.')
            stages[i]['state'] = 'done' if ok and not cancel.is_set() else 'skip'
        for x in stages:
            if x['state'] in ('wait', 'run'):
                x['state'] = 'skip'
        stage_event(None)

    def _scan_gate(self, cancel):
        """Blocks the scan worker while paused; wakes every 200 ms to honour stop_scan(). While someone is typing or
        moving the mouse, it also takes short breaks so the scan never makes the PC feel slow."""
        now = time.monotonic()
        if now - self.breath_at > 0.25:             # (by the clock: after every ten files it held up those that only need a look)
            if P.idle_seconds() < 2:
                time.sleep(0.03)
            self.breath_at = time.monotonic()
        run = self.scan_run
        while not run.is_set() and not cancel.is_set():
            run.wait(0.2)

    def _hands_now(self):
        """How many files a scan may read at the same time at the moment. None: as many as this PC has room for."""
        now = time.monotonic()
        if now - self.hands_at > 2:
            self.hands_at, self.hands_most = now, 2 if P.fullscreen_busy() or P.on_battery() else None
        return self.hands_most

    hands_at, hands_most = -9.0, None

    def pause_scan(self):
        with self.lock:
            if not self.scan_busy or not self.scan_cancel:
                return {'ok': False, 'paused': False, 'error': 'No scan is running.'}
            if not self.scan_run.is_set():
                return {'ok': True, 'paused': True}
            self.scan_run.clear()
            self.pause_since = time.time()
        self.emit('scan_paused', paused=True)
        return {'ok': True, 'paused': True}

    def resume_scan(self):
        with self.lock:
            if not self.scan_busy or not self.scan_cancel:
                return {'ok': False, 'paused': False, 'error': 'No scan is running.'}
            if self.scan_run.is_set():
                return {'ok': True, 'paused': False}
            if self.pause_since is not None:
                self.pause_total += time.time() - self.pause_since
                self.pause_since = None
            self.scan_run.set()
        self.emit('scan_paused', paused=False)
        return {'ok': True, 'paused': False}

    def _deliver_result(self, r):
        # a file Ellis could not check all of is not "clean": it is listed, with what was left out
        clean = r['level'] == 'low' and not r.get('error') and not r.get('incomplete')
        if not clean:
            iid = self.register('result', r, 'r')
            self.emit('scan_result', item=self.result_summary(iid, r))
            return
        with self.lock:
            if self.clean_sent + len(self.clean_unsent) >= MAX_CLEAN:
                return
            iid = self.register('result', r, 'r')
            summ = self.result_summary(iid, r)
            if self.settings.get('show_clean'):
                self.clean_sent += 1
                send = True
            else:
                self.clean_unsent.append(summ)
                send = False
        if send:
            self.emit('scan_result', item=summ)

    def _send_unsent_clean(self):
        with self.lock:
            batch, self.clean_unsent = self.clean_unsent, []
            self.clean_sent += len(batch)
        for s in batch:
            self.emit('scan_result', item=s)

    def stop_scan(self):
        c = self.scan_cancel
        if c:
            c.set()                     # a paused worker sees this within 200 ms (see _scan_gate)
        return {'ok': True, 'was_running': bool(c)}

    # ------------------------------------------------------------------ Check my PC
    PC_TASKS = ('threat', 'check')
    PC_LABELS = {'threat': 'Threat scan', 'check': 'System check'}

    def pc_status(self):
        return {'running': self.pc_running, 'tasks': list(self.PC_TASKS)}

    def check_pc(self):
        """Home's main button: the threat scan and the system check in one go, as often as the person likes."""
        return self._start_routine('pc', list(self.PC_TASKS))

    def _start_routine(self, kind, tasks):
        name = 'PC check' if kind == 'pc' else 'weekly check'
        with self.lock:
            if self.pc_running or self.weekly_running:
                return {'ok': False, 'error': f'The {"PC" if self.pc_running else "weekly"} check is already running.'}
            if self.scan_busy or self.checking:
                return {'ok': False, 'error': 'Wait for the current scan or system check to finish first.'}
            if kind == 'pc':
                self.pc_running = True
            else:
                self.weekly_running = True
        threading.Thread(target=self._routine_worker, args=(kind, tasks), name=f'{kind}-run', daemon=True).start()
        return {'ok': True, 'tasks': tasks, 'name': name}

    def _wait_until(self, done, limit=6 * 3600):
        waited = 0                                          # not by the clock: it runs on while the PC sleeps
        while not done() and not self.quitting and waited < limit:
            time.sleep(1)
            waited += 1

    # ------------------------------------------------------------------ weekly check
    WEEKLY_LABELS = {'intel': 'Threat list update', 'restore': 'Restore point', 'temp': 'Temporary files clean-up',
                     'full': 'Full scan', 'check': 'System check', 'updates': 'App update check'}
    WEEKLY_KEEP = 104                           # about two years of weekly runs
    WEEKLY_DUE_DAYS = 7

    def weekly_history(self):
        h = self.state.get('weekly_history')
        return h if isinstance(h, list) else []

    def _weekly_done(self):
        """The finished weekly checks. One dated later than tomorrow was made while the clock was wrong. It does not
        count: it would close the weekly check until that day."""
        limit = (datetime.date.today() + datetime.timedelta(days=1)).isoformat()
        return [r for r in self.weekly_history() if isinstance(r, dict) and r.get('complete') and str(r.get('date') or '') <= limit]

    def _weekly_lock(self, now=None):
        """UTC moment the next weekly check opens (Monday 12:00 am after the last finished one), or None."""
        done = self._weekly_done()
        if not done:
            return None
        r = done[-1]
        tz = r.get('tz') or self.tz_key()
        when = TZ.parse(r.get('utc') or '')
        if when is None:                          # from before time zones: its local date at noon is close enough
            try:
                when = TZ.to_utc(datetime.datetime.fromisoformat(r['date'] + 'T12:00:00'), tz)
            except (KeyError, TypeError, ValueError, OSError):
                return None
        try:
            return TZ.week_end(when, tz)
        except OSError:
            return None

    def weekly_status(self):
        hist = self.weekly_history()
        last = hist[-1] if hist else None
        now = TZ.now_utc()
        today = TZ.to_local(now, self.tz_key()).date()
        try:
            age = (today - datetime.date.fromisoformat(last['date'])).days if last else None
        except (KeyError, TypeError, ValueError):
            age = None
        nxt = self._weekly_lock(now)
        locked = bool(nxt and now < nxt)
        done = self._weekly_done()
        try:
            done_age = (today - datetime.date.fromisoformat(done[-1]['date'])).days if done else None
        except (KeyError, TypeError, ValueError):
            done_age = None
        return {'running': self.weekly_running, 'tasks': list(P.WEEKLY_TASKS), 'last': last, 'age_days': age,
                'due': not locked and (done_age is None or done_age >= self.WEEKLY_DUE_DAYS),
                'locked': locked, 'next_open': TZ.iso(nxt) if locked else None,
                'history': hist[::-1][:60], 'total': len(hist)}

    def run_weekly(self):
        nxt = self._weekly_lock()
        if nxt and TZ.now_utc() < nxt:
            return {'ok': False, 'locked': True, 'next_open': TZ.iso(nxt),
                    'error': "This week's weekly check is done. The next one opens on Monday at 12:00 am "
                             f'({wait_text((nxt - TZ.now_utc()).total_seconds())} from now).'}
        return self._start_routine('weekly', list(P.WEEKLY_TASKS))

    # ------------------------------------------------------------------ time zone
    def tz_key(self):
        """The Windows time zone the weekly check's week is counted in."""
        return TZ.resolve(self.settings.get('time_zone') or '')

    def tz_info(self):
        setting = self.settings.get('time_zone') or ''
        win = TZ.windows_key()
        key = self.tz_key()
        return {'setting': setting, 'chosen': bool(setting), 'auto': setting in ('', TZ.AUTO), 'key': key,
                'display': TZ.display(key), 'windows_key': win, 'windows_display': TZ.display(win)}

    def list_time_zones(self):
        return {'ok': True, 'zones': TZ.zone_list(), 'windows_key': TZ.windows_key()}

    # ------------------------------------------------------------------ the shared runner
    def _routine_worker(self, kind, tasks):
        labels = self.PC_LABELS if kind == 'pc' else self.WEEKLY_LABELS
        status = self.pc_status if kind == 'pc' else self.weekly_status
        t0, lines, problems, updates, complete = time.time(), [], 0, 0, True
        tz = self.tz_key()
        started = TZ.now_utc()
        try:
            for i, key in enumerate(tasks):
                label = labels[key]
                self.emit(kind, state='running', step=i + 1, steps=len(tasks), name=label, status=status())
                try:
                    if key in ('threat', 'full'):
                        before = self.state.get('last_scan')
                        r = self.start_scan(key) or {}
                        if not r.get('ok'):
                            lines.append(f'{label}: not run ({r.get("error")})')
                            complete = False
                            continue
                        self._wait_until(lambda: not self.scan_busy or self.state.get('last_scan') is not before,
                                               24 * 3600 if key == 'full' else 6 * 3600)
                        with self.lock:                             # (a scan clears scan_busy and stores its result in one go)
                            ls = self.state.get('last_scan')
                            unfinished = self.scan_busy and ls is before
                        ls = ls or {}
                        if unfinished:                              # last_scan would be the result of an earlier scan
                            lines.append(f'{label}: did not finish')
                            complete = False
                            continue
                        c = ls.get('counts') or {}
                        n = sum(c.get(k, 0) for k in ('critical', 'high', 'medium'))
                        problems += n
                        cut = ls.get('stopped') or ls.get('failed')
                        if cut:
                            complete = False
                        ne, nf = int(ls.get('errors') or 0), int(ls.get('folders_unread') or 0)
                        lines.append(f'{label}: ' + (f'{n} risky file{"s" if n != 1 else ""}' if n else
                                                     'nothing was checked' if (cut or ne) and not ls.get('scanned', ls.get('files')) else
                                                     'nothing risky in what was checked' if cut else 'nothing risky')
                                     + (' (stopped early)' if ls.get('stopped') else '')
                                     + (' (did not finish: scanner error)' if ls.get('failed') else '')
                                     + (f', {ne:,} could not be scanned' if ne else '')
                                     + (f', {nf:,} folder{"s" if nf != 1 else ""} could not be opened' if nf else ''))
                    elif key == 'check':
                        r = self.run_check('all') or {}
                        if not r.get('ok'):
                            lines.append(f'{label}: not run ({r.get("error")})')
                            complete = False
                            continue
                        self._wait_until(lambda: not self.checking)
                        if self.checking:                           # the counts would be those of an earlier check
                            lines.append(f'{label}: did not finish')
                            complete = False
                            continue
                        c = self.last_check_counts
                        n = c.get('critical', 0) + c.get('high', 0)
                        problems += n
                        failed = len(self.last_check_failed)
                        if failed * 2 >= len(CHECKS):               # most of it did not run: this was no system check
                            complete = False
                        lines.append(f'{label}: ' + (f'{n} serious finding{"s" if n != 1 else ""}' if n else
                                                     'did not work' if failed >= len(CHECKS) else 'no serious findings')
                                     + (f', {c["medium"]} to review' if c.get('medium') else '')
                                     + (f' (could not check: {", ".join(self.last_check_failed)})' if self.last_check_failed else ''))
                    elif key == 'intel':
                        if not self.settings.get('mb_key'):
                            lines.append(f'{label}: skipped (add your free abuse.ch key in Settings)')
                            continue
                        r = E.intel_update(self.settings.get('mb_key')) or {}
                        if r.get('ok'):
                            missed = lists_not_updated(r)
                            lines.append(f'{label}: ' + (('fetched a few minutes ago' if missed else 'already up to date') if r.get('skipped') else
                                         f'{r["hashes"]:,} malware fingerprints and {r["urls"]:,} bad links on file') + missed)
                        else:
                            lines.append(f'{label}: failed ({r.get("error")})')
                    elif key == 'updates':
                        r = self.tools.updates_scan() or {}
                        if not r.get('ok'):
                            lines.append(f'{label}: not run ({r.get("error")})')
                            complete = False
                            continue
                        self._wait_until(lambda: not self.tools.updates_busy, 600)
                        why = 'it did not finish' if self.tools.updates_busy else getattr(self.tools, 'last_updates_error', '')
                        if why:                                     # not "up to date": Ellis does not know
                            lines.append(f'{label}: could not be checked ({why})')
                            continue
                        updates = len(getattr(self.tools, 'last_updates', {}) or {})
                        lines.append(f'{label}: ' + (f'{updates} update{"s" if updates != 1 else ""} available' if updates else 'everything is up to date'))
                    elif key == 'restore':
                        r = self.tools.restore_point() or {}
                        if not r.get('ok'):
                            lines.append(f'{label}: not made ({r.get("error")})')
                            continue
                        self._wait_until(lambda: not self.tools.restore_busy, 16 * 60)
                        if self.tools.restore_busy:
                            lines.append(f'{label}: not made (Windows did not finish in time)')
                            continue
                        ev = getattr(self.tools, 'last_restore', None) or {}
                        st = ev.get('state')
                        lines.append(f'{label}: ' + ('made' if ev.get('ok') and st != 'limited'
                                     else 'skipped, Windows already made one in the last 24 hours' if st == 'limited'
                                     else 'not made, the admin prompt was cancelled' if st == 'cancelled'
                                     else 'not made' + (f' ({ev.get("message")})' if ev.get('message') else '')))
                    elif key == 'temp':
                        r = self.tools.temp_clean() or {}
                        if not r.get('ok'):
                            lines.append(f'{label}: not run ({r.get("error")})')
                            continue
                        lines.append(f'{label}: freed {size_text(r.get("freed", 0))}'
                                     + (f', {r["skipped"]:,} in use or too new were left' if r.get('skipped') else ''))
                except Exception as e:
                    log_crash(f'{kind} {key}')
                    lines.append(f'{label}: failed ({e.__class__.__name__})')
                    complete = False
                if self.quitting:
                    complete = False
                    break
        finally:
            try:
                day = TZ.day_of(started, tz)
            except OSError:
                day = datetime.date.today().isoformat()
            rec = {'date': day, 'when': now_iso(), 'utc': TZ.iso(started), 'tz': tz, 'tasks': list(tasks), 'lines': lines,
                   'problems': problems, 'updates': updates, 'seconds': round(time.time() - t0), 'complete': complete}
            name = 'PC check' if kind == 'pc' else 'Weekly check'
            with self.lock:
                if kind == 'pc':                                # (its scan and its system check are kept as such)
                    self.pc_running = False
                else:
                    self.weekly_running = False
                    self.state['weekly_history'] = (self.weekly_history() + [rec])[-self.WEEKLY_KEEP:]
            self._save_state()
            P.log_event('warning' if problems else 'info', f'{name}: ' + '; '.join(lines))
            self.emit(kind, state='done', last=rec, status=status())
            if self.settings.get('notify', True) and (problems or updates) and not self.window_visible():
                head = (f'{problems} thing{"s" if problems != 1 else ""} to look at' if problems
                        else f'{updates} app update{"s" if updates != 1 else ""} available')
                try:
                    P.toast(f'Ellis {name.lower()}: ' + head, ' · '.join(lines)[:240])
                except Exception:
                    pass
        return rec

    # ------------------------------------------------------------------ reminders
    REMIND_AFTER = 15 * 60                      # never during sign-in: the first reminder waits until Ellis has run a while
    REMIND_HOURS = (9, 22)                      # local hours when a reminder may pop up

    def _remind(self):
        """One Windows notification a day at most while the weekly check is due, only while the Ellis window is not open
        (the window shows the same reminder on Home). While quiet mode is on for a full-screen app nothing is sent or
        marked as sent: the next look after that app closed does it."""
        s = self.settings
        if not s.get('check_reminders', True) or not s.get('notify', True) or s.get('first_run', True):
            return
        if self.pc_running or self.weekly_running or self.scan_busy or self.window_visible() or P.quiet_now():
            return
        try:
            now = TZ.to_local(TZ.now_utc(), self.tz_key())
        except OSError:
            now = datetime.datetime.now()
        if not self.REMIND_HOURS[0] <= now.hour < self.REMIND_HOURS[1]:
            return
        try:
            if time.time() - datetime.datetime.fromisoformat(self.started).timestamp() < self.REMIND_AFTER:
                return
        except ValueError:
            pass
        today = now.date().isoformat()
        # a copy: changing the dict inside self.state itself made "sent != state" below always False, so it was never saved
        sent = dict(self.state['reminded']) if isinstance(self.state.get('reminded'), dict) else {}
        w = self.weekly_status()
        if w.get('due') and sent.get('weekly') != today:
            last = w.get('last')
            P.toast('Do your weekly check',
                    ('Last weekly check: ' + day_text(last.get('when')) + '. ' if last else 'No weekly check yet. ')
                    + 'Open Ellis and press Weekly check for a full scan, clean-up and restore point.')
            sent['weekly'] = today
        if sent != self.state.get('reminded'):
            with self.lock:
                self.state['reminded'] = sent
            self._save_state()

    # ------------------------------------------------------------------ system check
    def run_check(self, which):
        if which != 'all' and which not in CHECKS:
            return {'ok': False, 'error': f'unknown check: {which}'}
        with self.lock:
            if self.checking:
                return {'ok': False, 'error': 'A system check is already running.'}
            self.checking = True
        steps = list(CHECKS) if which == 'all' else [which]
        label = 'System check' if which == 'all' else CHECKS[which][0]

        def work():
            fs, failed = [], []
            try:
                left = list(steps)

                def one(key):
                    """(what it found, None) or (None, what went wrong)"""
                    try:
                        return CHECKS[key][1](), None
                    except Exception as e:
                        return None, e

                def told(f=None, key=None):
                    with self.lock:
                        if key:
                            left.remove(key)
                        now = list(left)
                    if now:
                        self.emit('check_progress', step=len(steps) - len(now) + 1, steps=len(steps), name=CHECKS[now[0]][0])
                told()
                # Most of each part is waiting for Windows or for a file, so they run at the same time. What they found stays in order.
                with futures.ThreadPoolExecutor(4, 'check-part') as pool:
                    parts = [(key, pool.submit(one, key)) for key in steps]
                    for key, f in parts:
                        f.add_done_callback(functools.partial(told, key=key))
                for key, f in parts:
                    name = CHECKS[key][0]
                    try:
                        res, wrong = f.result()
                        if wrong:
                            raise wrong
                        if isinstance(res, tuple):
                            sc, res = res
                            with self.lock:
                                self.state['last_check'] = {'when': now_iso(), 'score': sc, 'lowers': S.lowers(res)}
                            self._save_state()
                            self.emit('score', score=sc, lowers=S.lowers(res))
                        fs += res
                    except Exception as e:
                        log_crash(f'check {key}')
                        failed.append(name)
                        fs.append(S.finding(name, 'info', f'{name}: check failed', f'{e.__class__.__name__}: {e}'))
            finally:
                items = []
                for f in sorted(fs, key=lambda f: LEVEL_ORDER.get(f.get('level'), 9)):
                    it = {'area': f.get('area', ''), 'level': f.get('level', 'info'), 'title': f.get('title', ''),
                          'detail': f.get('detail', '') or '', 'path': f.get('path', '') or '', 'fix': f.get('fix', '') or '',
                          'page': S.page_for(f)}
                    it['id'] = self.register('finding', it, 'f')
                    items.append(it)
                with self.lock:
                    self.last_check_counts = dict(collections.Counter(it['level'] for it in items))
                    self.last_check_failed = failed
                    self.checking = False
                self.emit('findings', label=label, items=items)
                if 'posture' in steps:
                    self.refresh_defender()

        threading.Thread(target=work, name='check', daemon=True).start()
        return {'ok': True}

    # ------------------------------------------------------------------ item details and quarantine
    def report(self, item_id):
        it = self.get_item(item_id)
        if not it:
            return {'ok': False, 'error': 'That item is no longer in memory. Run the scan or check again.'}
        d = it['data']
        if it['kind'] == 'result':
            return {'ok': True, 'text': E.report(d)}
        if it['kind'] == 'finding':
            t = f"{d['level'].upper()} - {d['area']}\n{d['title']}\n"
            if d['detail']:
                t += f"\n{d['detail']}\n"
            if d['fix']:
                t += f"\nWhat to do: {d['fix']}\n"
            if d['path']:
                t += f"\nPath: {d['path']}\n"
            return {'ok': True, 'text': t}
        t = f"{d['time']}  {d['level'].upper()}\n{d['title']}\n"
        if d['path']:
            t += f"\nPath: {d['path']}\n"
        if d['detail']:
            t += f"\n{d['detail']}\n"
        return {'ok': True, 'text': t}

    def _path_and_result(self, it):
        d = it['data']
        if it['kind'] == 'result':
            return d['path'], d
        if it['kind'] == 'event':
            r = self.get_item(d.get('result_id'))
            if r and r['kind'] == 'result':
                return r['data']['path'], r['data']
            return d.get('path'), None
        return d.get('path'), None

    def quarantine(self, item_ids):
        if isinstance(item_ids, str):
            item_ids = [item_ids]
        if not isinstance(item_ids, (list, tuple)):
            return {'ok': False, 'error': 'item_ids must be a list'}
        out, done_paths = [], set()
        out += [{'id': iid, 'name': '', 'ok': False, 'info': 'not done: more than 1,000 files at once. Select it and try again'}
                for iid in list(item_ids)[1000:100000]]
        for iid in list(item_ids)[:1000]:
            it = self.get_item(iid)
            if not it:
                out.append({'id': iid, 'name': '', 'ok': False, 'info': 'unknown item'})
                continue
            path, r = self._path_and_result(it)
            name = os.path.basename(path or '')
            if path and path.lower() in done_paths:
                out.append({'id': iid, 'name': name, 'ok': True, 'info': 'already quarantined above'})
                continue
            if not path or not os.path.isfile(path):
                out.append({'id': iid, 'name': name, 'ok': False, 'info': 'file not found (already moved or deleted?)'})
                continue
            ok, info = P.quarantine(path, r)
            if ok:
                done_paths.add(path.lower())
                if r is not None:
                    r['_quarantined'] = True
            res = {'id': iid, 'name': name, 'ok': bool(ok), 'info': info}
            if not ok and 'in use' in str(info):
                running = P.pids_running(path)
                if running:
                    res['running'] = [{'pid': pid, 'name': n} for pid, n in running]
                    res['stop_refused'] = P.stop_refused(path)
                    res['info'] = f'the program is running ({", ".join(f"{n}, PID {pid}" for pid, n in running[:3])})'
            out.append(res)
        return out

    def quarantine_stop(self, item_ids):
        """Ends the running program(s) started from each file, then quarantines the file. The UI asks first."""
        if isinstance(item_ids, str):
            item_ids = [item_ids]
        if not isinstance(item_ids, (list, tuple)):
            return {'ok': False, 'error': 'item_ids must be a list'}
        for iid in list(item_ids)[:1000]:
            it = self.get_item(iid)
            path = self._path_and_result(it)[0] if it else ''
            why = P.stop_refused(path) if path else 'unknown item'
            if why:
                continue
            running = P.pids_running(path)
            if running:
                gone = P.stop_pids([pid for pid, _ in running], path)
                left = [pid for pid, _ in running if pid not in gone]
                if left:
                    P.log_event('info', f'could not stop {os.path.basename(path)} (PID {", ".join(map(str, left))}), so it may still be running')
                if gone:
                    P.log_event('action', f'stopped {os.path.basename(path)} (PID {", ".join(map(str, gone))}) to quarantine it')
                    time.sleep(0.5)
        return self.quarantine(item_ids)

    # ------------------------------------------------------------------ allow list
    def allow_item(self, item_id):
        it = self.get_item(item_id)
        if not it:
            return {'ok': False, 'error': 'unknown item'}
        path, r = self._path_and_result(it)
        path = E.disk_path(path or '')
        if not path or not os.path.isfile(path):
            return {'ok': False, 'error': 'Only a file that still exists can be allowed.'}
        sha = E.allow_id(r)
        if not sha:
            # No scan result to take the hash from: work it out now, so the entry allows this content only and not
            # whatever is later saved under the same name.
            try:
                import hashlib
                h = hashlib.sha256()
                with open(path, 'rb') as f:
                    for chunk in iter(lambda: f.read(1024 * 1024), b''):
                        h.update(chunk)
                sha = h.hexdigest()
            except OSError as e:
                return {'ok': False, 'error': f'Could not read the file to allow it: {e.strerror or e}'}
        level = str((r or it['data']).get('level') or '').lower()
        if ((r or {}).get('known_malware') or level not in NO_QUESTION_LEVELS + (() if r else ('info',))) and not self.confirm(
                'Ellis: allow this file?', f'{path}\n\nEllis rated this file {level.title() or "risky"}'
                + (' and it was reported as malware (see the reasons)' if (r or {}).get('known_malware') else '') + '. Once allowed, Ellis stops '
                'warning about it.\n\nChoose Yes only if you asked for this yourself and are sure the file is safe.'):
            return {'ok': False, 'error': 'cancelled'}
        x = E.allow_add('file', path, sha, (r or {}).get('verdict', ''))
        P.log_event('action', f'allowed {path} (sha256 {sha or "none"})')
        if r is not None:
            r['allowed'] = True
        return {'ok': True, 'entry': x, 'allowed': E.allow_items()}

    def allow_folder(self):
        ps = self.pick(True)
        if not ps:
            return {'ok': False, 'error': 'cancelled'}
        folder = os.path.normpath(ps[0])
        if too_broad_to_allow(folder):
            return {'ok': False, 'error': 'Pick a more specific folder: allowing a whole drive, Windows, your user folder or a '
                                          'broad one like Program Files, AppData, Downloads or Desktop would hide real threats.'}
        x = E.allow_add('folder', folder)
        P.log_event('action', f'allowed folder {folder}')
        return {'ok': True, 'entry': x, 'allowed': E.allow_items()}

    def allow_remove(self, entry_id):
        x = E.allow_remove(entry_id) if isinstance(entry_id, str) else None
        if not x:
            return {'ok': False, 'error': 'not on the list'}
        P.log_event('action', f'removed from allow list: {x["path"]}')
        if self.monitor:
            self.monitor.forget_checked()                # it was let go because it was allowed: check it again
        return {'ok': True, 'allowed': E.allow_items()}

    # ------------------------------------------------------------------ automatic threat-list updates
    AUTO_INTEL_EVERY = 6 * 3600
    AUTO_INTEL_RETRY = 30 * 60
    HISTORY_PRUNE_EVERY = 24 * 3600             # Ellis can run for weeks: the start alone is not often enough

    def start_auto(self):
        threading.Thread(target=self._auto_worker, name='auto-update', daemon=True).start()

    def _auto_worker(self):
        try:
            self.tell_update_result()
        except Exception:
            log_crash('update result')
        if self.auto_stop.wait(300):                 # first look 5 minutes after start, not during sign-in
            return
        if not getattr(self, '_update_busy', False):
            import updater as U
            U.clean(self.UPDATE_DIR, 3600)           # the installer of the update before: done with, and large
        while True:
            try:
                self._auto_intel()
            except Exception:
                log_crash('auto threat-list update')
            try:
                self._auto_update()
            except Exception:
                log_crash('automatic update check')
            if time.monotonic() - self._history_pruned >= self.HISTORY_PRUNE_EVERY:
                self._history_pruned = time.monotonic()
                try:
                    P.history_prune()
                except Exception:
                    log_crash('history clean-up')
            try:
                self._remind()
            except Exception:
                log_crash('check reminder')
            if P.TOAST['held']:
                P.flush_held_toasts()
            if not self.realtime_on():
                P.tell_waiting(P.WAITING, self.settings)
            if self.auto_stop.wait(120):
                return

    def _auto_intel(self):
        s = self.settings
        key = (s.get('mb_key') or '').strip()
        if not s.get('auto_intel', True) or not key:
            return
        if seconds_since(E.intel_status().get('checked')) < self.AUTO_INTEL_EVERY:
            return
        failed = getattr(self, '_intel_failed', None)            # (key, when) of a try that did not get as far as 'checked'
        if failed and failed[0] == key and (not E.MB_KEY_RX.fullmatch(key) or time.monotonic() - failed[1] < self.AUTO_INTEL_RETRY):
            return
        if P.quiet_now() or P.battery_saver_on() or self.scan_busy or self.pc_running or self.weekly_running:
            return                                   # try again in 2 minutes
        net = P.connection_state()
        if net != 'ok':
            if net == 'metered' and self.state.get('auto_intel_note') != 'metered':
                P.log_event('info', 'automatic threat-list update waiting: the connection is metered')
                self.state['auto_intel_note'] = 'metered'
                self._save_state()
            return
        self._intel_failed = (key, time.monotonic())             # before the call: it can also end in an error (a full disk)
        r = E.intel_update(key)
        if r.get('ok'):
            self._intel_failed = None
        self.state['auto_intel_note'] = ''
        self._save_state()
        P.log_event('info' if r.get('ok') else 'error', 'automatic threat-list update: ' + (
            f'{r.get("hashes", 0)} fingerprints, {r.get("urls", 0)} links' + lists_not_updated(r) if r.get('ok') else r.get('error', '')))
        self.emit('intel_state', intel=E.intel_status())

    # ------------------------------------------------------------------ Ellis updates (official GitHub releases only)
    AUTO_UPDATE_EVERY = 24 * 3600
    AUTO_UPDATE_RETRY = 3600                    # after a check that failed
    UPDATE_DIR = os.path.join(E.APP_DIR, 'updates')

    @staticmethod
    def _update_public(r):
        out = {k: r.get(k) for k in ('ok', 'error', 'current', 'latest', 'newer', 'notes', 'page')}
        out['can_install'] = bool(r.get('ok') and r.get('newer') and r.get('setup') and FROZEN)
        return out

    def update_status(self):
        """checked: the last check that worked. error: why the newest try failed, '' when it worked."""
        info = getattr(self, 'update_info', None)
        return {'checked': self.state.get('update_checked') or '', 'busy': bool(getattr(self, '_update_busy', False)),
                'error': (getattr(self, '_update_failed', None) or (0, ''))[1],
                'info': self._update_public(info) if info else None}

    def update_check(self):
        """Asks GitHub for the latest release (only when the user clicks, or chose automatic checks)."""
        import updater as U
        r = U.check(VERSION)
        self._update_failed = None if r.get('ok') else (time.monotonic(), str(r.get('error') or 'unknown error'))
        if r.get('ok'):
            self.state['update_checked'] = datetime.datetime.now().isoformat(timespec='seconds')
            self._save_state()
            self.update_info = r
            self._update_model(r)
        P.log_event('info' if r.get('ok') else 'error', 'update check: ' + (
            (f'Ellis {U.called(r["latest"])} is available' if r.get('newer') else 'Ellis is up to date') if r.get('ok') else r.get('error', '')))
        out = self._update_public(r)
        self.emit('update_state', update=self.update_status())
        return out

    def _update_model(self, info):
        """A newer Aegis model in the latest release is used without reinstalling Ellis (checked by SHA-256, and
        only if it fits this version). Part of an update check, so it only happens when updates are checked."""
        import aegis, updater as U
        try:
            res = U.update_model(info, os.path.join(E.APP_DIR, 'models'), aegis.active_sha256())
        except Exception as e:
            res = {'ok': False, 'error': e.__class__.__name__}
        if res.get('updated'):
            P.log_event('info', 'Aegis model updated from the latest release')
        elif not res.get('ok'):
            P.log_event('error', 'Aegis model update: ' + res.get('error', ''))
        elif res.get('note'):
            P.log_event('info', 'Aegis model in the latest release was not used: ' + res['note'])
        return res

    def update_install(self, silent=False):
        """Downloads the newer installer, checks its SHA-256 against the release's SHA256.txt, then starts it.
        silent=False opens Setup's window (the rules are shown as always). silent=True passes --update, which installs
        quietly only if these rules were already agreed on this PC, and opens the window otherwise."""
        import updater as U
        info = getattr(self, 'update_info', None)
        if not info or not info.get('newer'):
            return {'ok': False, 'error': 'Check for updates first.'}
        if not FROZEN:
            return {'ok': False, 'error': 'This copy of Ellis runs from source code: update it with git instead.'}
        if self.scan_busy or self.pc_running or self.weekly_running:
            return {'ok': False, 'error': 'Wait for the scan or check to finish, then update.'}
        if silent and 'held' in self._gate_states():
            return self._update_waits_for_answer()
        if getattr(self, '_update_busy', False):
            return {'ok': False, 'error': 'An update is already downloading.'}
        self._update_busy = True
        self.emit('update_state', update=self.update_status())
        try:
            U.clean(self.UPDATE_DIR)
            last = [0.0]

            def progress(done, total):
                if time.time() - last[0] >= 0.5:
                    last[0] = time.time()
                    self.emit('ellis_update_progress', done=done, total=total)
            path = U.download(info, self.UPDATE_DIR, progress=progress)
            if silent and not self._idle_for_update():
                if 'held' in self._gate_states():
                    return self._update_waits_for_answer()
                return {'ok': False, 'error': 'A scan or check is still running; Ellis tries again later.'}
        except U.UpdateError as e:
            P.log_event('error', f'update download: {e}')
            return {'ok': False, 'error': str(e)}
        finally:
            self._update_busy = False
            self.emit('update_state', update=self.update_status())
        if silent:                                   # nobody watches this one: the next start tells how it ended
            self.state['update_started'] = info['latest']
            self._save_state()
        try:
            with at_full_speed():                    # Setup starts the new Ellis, which would be slowed down as well
                U.launch(path, info['sha256'], ['--update', '--launch'] if silent else [])
        except U.UpdateError as e:
            P.log_event('error', f'update: {e}')
            return {'ok': False, 'error': str(e)}
        except OSError as e:
            return {'ok': False, 'error': f'Could not start Setup: {e.strerror or e}'}
        P.log_event('info', f'update: started Setup for Ellis {info["latest"]} '
                            f'({"automatic" if silent else "by you"}; SHA-256 matched the release)')
        return {'ok': True, 'version': info['latest']}

    def _idle_for_update(self, most=3600):
        """An automatic update closes Ellis, so it waits for a scan or check that began while it was downloading. False
        at once when Gatekeeper holds a program: closing Ellis would let it go on without the user's answer."""
        end = time.monotonic() + most
        while True:
            gate = self._gate_states()
            if 'held' in gate:
                return False
            if not (gate or self.scan_busy or self.checking or self.pc_running or self.weekly_running):
                return True
            if time.monotonic() > end or self.auto_stop.wait(5):
                return False

    def _gate_states(self):
        """The states ('checking', 'held') of the programs Gatekeeper has paused right now."""
        g = getattr(getattr(self, 'monitor', None), 'gate', None)
        if not g:
            return set()
        with g.lock:
            return {it['state'] for it in g.held.values()}

    @staticmethod
    def _update_waits_for_answer():
        P.log_event('info', 'automatic update: not installed now, because a program that Gatekeeper paused is waiting for your answer')
        return {'ok': False, 'paused': True, 'error': 'A program that Gatekeeper paused is waiting for your answer.'}

    def tell_update_result(self):
        """After an automatic update: says so when the version it was to install is not the one that runs now."""
        import updater as U
        want = self.state.pop('update_started', None)
        if not want:
            return
        self._save_state()
        if not isinstance(want, str) or not U.is_newer(want, VERSION):
            return
        text = (f'Ellis {U.called(want)} could not be installed automatically; this is still {U.called(VERSION)}. '
                'You can install it from Settings > Updates.')
        P.log_event('error', 'update: ' + text)
        self.notice('warning', text)
        P.toast('The Ellis update did not install', text)

    def open_release_page(self):
        import updater as U
        page = (getattr(self, 'update_info', None) or {}).get('page') or ''
        if not page.startswith(U.RELEASE_PAGE):
            return {'ok': False, 'error': 'Check for updates first.'}
        with at_full_speed():
            os.startfile(page)
        return {'ok': True}

    def _auto_update(self):
        mode = self.settings.get('update_check', 'off')
        if mode not in ('notify', 'auto'):
            return
        if seconds_since(self.state.get('update_checked')) < self.AUTO_UPDATE_EVERY:
            return
        failed = getattr(self, '_update_failed', None)
        if failed and time.monotonic() - failed[0] < self.AUTO_UPDATE_RETRY:
            return
        if P.quiet_now() or P.battery_saver_on() or self.scan_busy or self.pc_running or self.weekly_running:
            return                                   # try again in 2 minutes
        if P.connection_state() != 'ok':
            return                                   # offline or metered: wait
        r = self.update_check()
        if not r.get('ok') or not r.get('newer'):
            return
        done = self.update_install(silent=True) if mode == 'auto' and r.get('can_install') else {}
        if done.get('ok'):
            return
        if self.state.get('update_told') != r['latest']:
            self.state['update_told'] = r['latest']
            self._save_state()
            import updater as U
            P.toast(f'Ellis {U.called(r["latest"])} is available', (
                'It was not installed by itself, because a program that Gatekeeper paused is waiting for your answer. Answer that '
                'first (Blocked programs), then install it from Settings > Updates.') if done.get('paused') else
                'Open Ellis, then Settings > Updates, to install it.')

    # ------------------------------------------------------------------ protection history
    def history_recent(self):
        out = []
        for e in P.history_kept(P.history_read(before=self.started), P.HISTORY_SHOWN):
            out.append({'time': e.get('time', ''), 'level': e.get('level', 'info'), 'title': e.get('title', ''),
                        'detail': e.get('detail', ''), 'path': e.get('path', ''), 'source': e.get('source', ''),
                        'result_id': None, 'past': True})
        return out

    # ------------------------------------------------------------------ settings to and from a file
    # --- Gatekeeper (trial): a risky program is paused as it starts and the user is asked. Allowing, blocking and
    # unblocking are only done on the user's own answer, given in a Windows box outside the page.
    def _gate(self):
        m = self.monitor
        return m.gate if self.realtime_on() and m and m.gate else None

    def gate_ask(self, info):
        """The question Gatekeeper puts when it has paused a High-risk program: 'allow', 'block' or None (later).
        Allow is asked twice. With no window (tests, the command line) nobody can answer, so it is "later"."""
        if not self.window or self.smoke:
            return None
        while True:
            choice = gate_question(info)
            if choice != 'allow':
                return choice
            if native_confirm('Ellis: are you sure you want to allow it?',
                              f'{info.get("path", "")}\n\nEllis rated it: {info.get("verdict", "")}.\n\n'
                              f'If you allow it, it carries on running now, and {gate_after_allow(info)}'
                              '\n\nChoose Yes only if you know where it came from and trust it.'):
                return 'allow'

    def gate_status(self):
        import gatekeeper as GK
        g = self._gate()
        with self.lock:
            mode = self.settings.get('gatekeeper', P.DEFAULTS['gatekeeper'])
            watching = bool(self.settings.get('rt_processes', True))
        return {'ok': True, 'mode': mode, 'realtime_on': self.realtime_on(), 'programs_watch': watching,
                'held': g.status() if g else [], 'locked': GK.locked_files(), 'allowed': GK.allowed_list(),
                'error': g.error if g else '', 'caution': GATE_CAUTION}

    def _held(self, pid):
        g = self._gate()
        if not g or isinstance(pid, bool) or not isinstance(pid, int):
            return None, None
        return g, next((it for it in g.status() if it['pid'] == pid), None)

    def gate_release(self, pid):
        """Allow a paused program (from the app's list). Asked outside the page."""
        g, it = self._held(pid)
        if not it:
            return {'ok': False, 'error': 'That program is no longer paused.'}
        if not self.confirm('Ellis: are you sure you want to allow it?',
                            f'{it["path"]}\n\nEllis rated it: {it["verdict"]}.\n\nIf you allow it, it carries on running '
                            f'from where it was paused, and {gate_after_allow(it)}\n\nChoose Yes only if '
                            'you asked for this yourself, know where the program came from and trust it.'):
            return {'ok': False, 'error': 'cancelled'}
        ok = g.allow(pid, it['since'])                   # that program: the PID may belong to another one by now
        if ok:
            return {'ok': True}
        return {'ok': False, 'error': 'That program is no longer paused.' if ok is None else 'Windows did not let it continue.'}

    def gate_end(self, pid):
        """Block a paused program (from the app's list): it is closed and its file goes on the blocked list."""
        g, it = self._held(pid)
        if not it:
            return {'ok': False, 'error': 'That program is no longer paused.'}
        if not self.confirm('Ellis: block this program?',
                            f'{it["path"]}\n\nEllis rated it: {it["verdict"]}.\n\nThe program will be closed, with any '
                            'other running copy of it, and Windows will refuse to start this file until you unblock it in '
                            'Ellis. Anything it had not saved is lost. The file itself is not deleted.'):
            return {'ok': False, 'error': 'cancelled'}
        ok, why = g.block(pid, it['since'])
        return {'ok': True} if ok else {'ok': False, 'error': why[0].upper() + why[1:] + '.'}

    def gate_unlock(self, path):
        import gatekeeper as GK
        it = next((v for v in GK.locked_files() if v.get('path') == path), None) if isinstance(path, str) else None
        if not it:
            return {'ok': False, 'error': 'That file is not on the blocked list.'}
        if it.get('missing'):
            if not self.confirm('Ellis: take this program off the list?',
                                f'{path}\n\nThis file cannot be reached now: it is on a drive that is not connected, or it '
                                'was moved. To unblock it, connect the drive and try again.\n\nChoose Yes only to take it '
                                'off the list for good, for example because the drive is lost. If the file does come back, '
                                'Windows will still refuse to start it, and Ellis can no longer unblock it.'):
                return {'ok': False, 'error': 'cancelled'}
            ok, why = GK.forget(path)
            if ok:
                P.log_event('action', f'Gatekeeper: {os.path.basename(path)} was taken off the blocked list while its '
                                      f'drive was not connected [{path}]')
            return {'ok': ok, 'error': why} if not ok else {'ok': True, 'forgotten': True}
        if not self.confirm('Ellis: unblock this program?',
                            f'{path}\n\nEllis rated it: {it.get("verdict") or it.get("level") or "High"}.\n\nWindows will be '
                            'able to start it again. Ellis will still pause it and ask when it starts.\n\nChoose Yes only '
                            'if you asked for this yourself.'):
            return {'ok': False, 'error': 'cancelled'}
        ok, why = GK.unlock_file(path)
        if ok:
            P.log_event('action', f'Gatekeeper: {os.path.basename(path)} was unblocked [{path}]')
        return {'ok': ok, 'error': why} if not ok else {'ok': True}

    def gate_disallow(self, sha256):
        """Take back an Allow: the program is paused and asked about again the next time it starts. This raises
        protection, so it needs no confirmation."""
        import gatekeeper as GK
        if not isinstance(sha256, str) or not re.fullmatch(r'[0-9a-f]{64}', sha256):
            return {'ok': False, 'error': 'bad request'}
        if not GK.allow_remove(sha256):
            return {'ok': False, 'error': 'That program is not on the allowed list.'}
        g = self._gate()
        if g:
            g.forget_checked()
        P.log_event('action', f'Gatekeeper: an allowed program will be asked about again ({sha256[:12]}...)')
        return {'ok': True}

    # --- Rewind (trial): earlier versions of personal files. Ellis copies files into its store by itself; a file is
    # only ever put back when the user asks and confirms outside the page.
    def rewind_status(self):
        with self.lock:
            s = dict(self.settings)
        out = P.rewind_status(s)
        out['realtime_on'] = self.realtime_on()
        return out

    def rewind_plan(self, minutes):
        if not isinstance(minutes, int) or isinstance(minutes, bool):
            return {'ok': False, 'error': 'Pick one of the listed time spans.'}
        out = P.rewind_plan(dict(self.settings), minutes)
        out.pop('_items', None)
        return out

    def rewind_restore(self, minutes):
        plan = self.rewind_plan(minutes)
        if not plan.get('ok'):
            return plan
        if not plan['restore']:
            return {'ok': False, 'error': 'There is nothing to put back for that time span.'}
        if not self.confirm('Ellis: put earlier versions back?',
                            f'Put back the earlier version of {plan["restore"]:,} files?\n\nWhat is in those files now will be '
                            'replaced. Ellis keeps a copy of what it replaces.\n\nChoose Yes only if you asked for this yourself.'):
            return {'ok': False, 'error': 'cancelled'}
        return P.rewind_restore(dict(self.settings), minutes)

    def rewind_files(self, query=''):
        if not isinstance(query, str):
            return {'ok': False, 'error': 'bad search text'}
        return P.rewind_files(dict(self.settings), query)

    def rewind_restore_one(self, path, taken):
        if not isinstance(path, str) or not isinstance(taken, (int, float)) or isinstance(taken, bool):
            return {'ok': False, 'error': 'bad request'}
        if not self.confirm('Ellis: put this earlier version back?',
                            f'Put back the version of\n\n{path}\n\nsaved {time.strftime("%d %b %Y %H:%M", time.localtime(taken))}?'
                            '\n\nWhat is in the file now will be replaced. Ellis keeps a copy of what it replaces.'
                            '\n\nChoose Yes only if you asked for this yourself.'):
            return {'ok': False, 'error': 'cancelled'}
        return P.rewind_restore_one(dict(self.settings), path, taken)

    def rewind_resume(self):
        if not self.confirm('Ellis: save new versions again?',
                            'Rewind stopped saving when the ransomware watch raised an alarm.\n\nStart saving again only when '
                            'you are sure the PC is safe and you have put back what you need.'):
            return {'ok': False, 'error': 'cancelled'}
        return P.rewind_resume(dict(self.settings))

    def rewind_clear(self):
        if not self.confirm('Ellis: delete all saved versions?',
                            'Every earlier version Rewind has saved will be deleted. Your files themselves are not touched.'
                            '\n\nThis cannot be undone.'):
            return {'ok': False, 'error': 'cancelled'}
        with self.lock:
            if self.settings.get('rewind'):
                self.settings['rewind'] = False
        unsaved = save_or_say(self)                     # the copies go all the same
        r = P.rewind_clear()
        if unsaved:                                     # a full disk may have room now
            unsaved = save_or_say(self)
        if unsaved:
            self.notice('high', f'Rewind is off. {unsaved}')
        return r

    SETTINGS_SKIP = ('first_run',) + tuple(P.SECRET_SETTINGS)       # never exported, never imported
    SETTINGS_FILE_MAX = 64 * 1024

    def settings_for_export(self):
        with self.lock:
            return {k: self.settings.get(k, v) for k, v in P.DEFAULTS.items() if k not in self.SETTINGS_SKIP}

    def settings_export(self):
        """Saves the settings as a JSON file. API keys, the allow list and the threat lists are not included."""
        if not self.window:
            return {'ok': False, 'error': 'no window'}
        import webview
        start = os.path.join(E.HOME, 'Documents')
        res = self.window.create_file_dialog(webview.FileDialog.SAVE, directory=start if os.path.isdir(start) else E.HOME,
                                             save_filename=f'Ellis settings {datetime.date.today().isoformat()}.json')
        path = res[0] if isinstance(res, (list, tuple)) and res else res
        if not path or not isinstance(path, str):
            return {'ok': False, 'error': 'cancelled'}
        if not path.lower().endswith('.json'):
            path += '.json'
        try:
            with open(path, 'w', encoding='utf-8') as f:
                json.dump({'ellis_settings': 1, 'version': VERSION, 'settings': self.settings_for_export()}, f, indent=1)
        except OSError as e:
            return {'ok': False, 'error': f'Could not save the file: {e.strerror or e}'}
        P.log_event('action', f'exported settings to {path}')
        return {'ok': True, 'path': path}

    def settings_read_file(self, path):
        """The settings in an exported file that differ from the current ones: {'ok', 'changes': [[key, old, new]],
        'skipped': [key], 'weaker': [key]}. Nothing is changed. Unknown keys, keys of the wrong type and API keys are
        skipped. weaker: the changes that lower a protection (the window warns about them)."""
        try:
            if os.path.getsize(path) > self.SETTINGS_FILE_MAX:
                return {'ok': False, 'error': 'That file is too large to be an Ellis settings file.'}
            with open(path, encoding='utf-8-sig') as f:
                doc = json.load(f)
        except (OSError, ValueError):
            return {'ok': False, 'error': 'That file could not be read as an Ellis settings file.'}
        s = doc.get('settings') if isinstance(doc, dict) and doc.get('ellis_settings') == 1 else None
        if not isinstance(s, dict):
            return {'ok': False, 'error': 'That is not an Ellis settings file.'}
        cur, changes, skipped = self.settings_for_export(), [], []
        for k, v in s.items():
            if k not in cur or type(v) is not type(P.DEFAULTS[k]) or not P.valid_choice(k, v) \
                    or (isinstance(v, str) and len(v) > 512):
                skipped.append(str(k)[:60])
            elif cur[k] != v:
                changes.append([k, cur[k], v])
        return {'ok': True, 'changes': changes, 'skipped': skipped[:50],
                'weaker': [k for k, old, new in changes if self._weaker(k, old, new)]}

    @staticmethod
    def _weaker(key, old, new):
        if key == 'gatekeeper':
            return old == 'block'
        if key == 'watch_folders':
            return bool(set(old.split(',')) - {''} - set(new.split(',')))
        if key == 'trusted_launchers':          # alerts about programs of these signers become information only
            return bool({n.casefold() for n in S.parse_launchers(new) or ()} - {n.casefold() for n in S.parse_launchers(old) or ()})
        return new is False and (key in PROTECTIVE_SETTINGS or key in ('notify', 'auto_intel', 'start_with_windows'))

    def settings_import_pick(self):
        """Asks for a file and reports what it would change. The page shows that and asks before settings_import_apply."""
        if not self.window:
            return {'ok': False, 'error': 'no window'}
        import webview
        start = os.path.join(E.HOME, 'Documents')
        res = self.window.create_file_dialog(webview.FileDialog.OPEN, directory=start if os.path.isdir(start) else E.HOME,
                                             allow_multiple=False, file_types=('Ellis settings (*.json)',))
        path = res[0] if isinstance(res, (list, tuple)) and res else res
        if not path or not isinstance(path, str):
            return {'ok': False, 'error': 'cancelled'}
        r = self.settings_read_file(path)
        if r.get('ok'):
            self.import_pending = {'path': path, 'changes': r['changes']}
        return r

    def settings_import_apply(self):
        """Applies the changes last shown by settings_import_pick, each through set_setting (the same checks as the
        Settings page). The page cannot name a file here: only the one the user picked is used."""
        pend, self.import_pending = getattr(self, 'import_pending', None), None
        if not pend:
            return {'ok': False, 'error': 'Choose a settings file first.'}
        done, failed = [], []
        for k, old, new in pend['changes']:
            r = self.set_setting(k, new)
            (done if isinstance(r, dict) and r.get('ok') else failed).append(k)
        P.log_event('action', f'imported settings from {pend["path"]}: ' + (', '.join(done) or 'nothing changed')
                    + (f'; not applied: {", ".join(failed)}' if failed else ''))
        return {'ok': True, 'applied': done, 'failed': failed}

    def history_export(self, fmt='csv'):
        if fmt not in ('csv', 'html'):
            return {'ok': False, 'error': 'unknown format'}
        # An export is often sent to somebody, and older entries were written before passwords in commands were hidden.
        rows = [dict(e, **{k: C.hide_secrets(e[k]) for k in ('title', 'detail') if isinstance(e.get(k), str)}) for e in P.history_read()]
        if not rows:
            return {'ok': False, 'error': 'There is nothing in the last 30 days to export.'}
        if not self.window:
            return {'ok': False, 'error': 'no window'}
        import webview
        name = f'Ellis history {datetime.date.today().isoformat()}.{fmt}'
        start = os.path.join(E.HOME, 'Documents')
        res = self.window.create_file_dialog(webview.FileDialog.SAVE, directory=start if os.path.isdir(start) else E.HOME,
                                             save_filename=name)
        path = res[0] if isinstance(res, (list, tuple)) and res else res
        if not path or not isinstance(path, str):
            return {'ok': False, 'error': 'cancelled'}
        if not path.lower().endswith('.' + fmt):
            path += '.' + fmt
        cols = ('time', 'level', 'source', 'title', 'path', 'detail')
        try:
            if fmt == 'csv':
                import csv
                # BOM: Excel opens it as UTF-8. backslashreplace: a file name can hold half of a surrogate pair
                with open(path, 'w', encoding='utf-8-sig', errors='backslashreplace', newline='') as f:
                    w = csv.writer(f)
                    w.writerow(cols)
                    for e in reversed(rows):
                        # a leading = + - @ (or a tab or carriage return before one) would make Excel treat the
                        # cell as a formula
                        w.writerow(["'" + v if v.startswith(('=', '+', '-', '@', '\t', '\r')) else v
                                    for v in (P.visible(e.get(c, '')) for c in cols)])
            else:
                import html
                body = ''.join('<tr>' + ''.join(f'<td>{html.escape(P.visible(e.get(c, "")))}</td>' for c in cols[:5]) + '</tr>'
                               for e in reversed(rows))
                with open(path, 'w', encoding='utf-8', errors='backslashreplace') as f:
                    f.write('<!DOCTYPE html><meta charset="utf-8"><title>Ellis protection history</title>'
                            '<style>body{font:14px system-ui;margin:24px}table{border-collapse:collapse}td,th{border:1px solid #ccc;'
                            'padding:4px 8px;text-align:left;vertical-align:top}</style><h1>Ellis protection history</h1>'
                            f'<p>Last {P.HISTORY_DAYS} days, newest first. Exported {html.escape(now_iso())}.</p><table><tr>'
                            + ''.join(f'<th>{c.title()}</th>' for c in cols[:5]) + '</tr>' + body + '</table>')
        except OSError as e:
            return {'ok': False, 'error': f'Could not save the file: {e.strerror or e}'}
        return {'ok': True, 'path': path, 'rows': len(rows)}

    # ------------------------------------------------------------------ threat lists and links
    def intel_update(self):
        r = E.intel_update(self.settings.get('mb_key', ''), force=True)
        P.log_event('info' if r.get('ok') else 'error', 'threat list update: ' + (
            f'{r.get("hashes", 0)} fingerprints, {r.get("urls", 0)} links' + lists_not_updated(r) if r.get('ok') else r.get('error', '')))
        return r

    def check_link(self, url):
        if not isinstance(url, str):
            return {'ok': False, 'error': 'Paste a web address to check.'}
        return E.check_link(url)

    # ------------------------------------------------------------------ Explorer "Scan with Ellis"
    def scan_paths(self, paths, join=False):
        """join: from Explorer's menu. Such a scan takes in the items that arrive while it runs (_late_items)."""
        ps = [os.path.normpath(p) for p in paths if isinstance(p, str) and os.path.exists(p)][:200]
        if not ps:
            return {'ok': False, 'error': 'nothing to scan'}
        targets = [(p, 99 if os.path.isdir(p) else 1, False) for p in ps]
        with self.lock:
            if self.scan_busy:
                more, stopped = self.scan_more, self.scan_cancel and self.scan_cancel.is_set()
                if join and more is not None and more is not False and not stopped:
                    more.extend(targets)
                    before, self.scan_more_at = self.scan_more_at, time.monotonic()
                    return {'ok': True, 'joined': True, 'later': self.scan_more_at - before > self.SAME_CHOICE}
                return {'ok': False, 'error': 'A scan is already running. Try again when it has finished.',
                        'ending': join and more is False}
            self.scan_busy = True
            self.scan_more, self.scan_more_at = [] if join else None, time.monotonic()
        label = ps[0] if len(ps) == 1 else f'{len(ps)} items from File Explorer'
        try:
            r = self.start_scan_targets(targets, label, 'files' if all(os.path.isfile(p) for p in ps) else 'folder', join)
        except Exception:
            self.scan_busy, self.scan_more = False, None
            raise
        self.emit('goto', view='scan')
        return r

    def take_requests(self, delay=0.4):
        if not self.rules_agreed():                         # nothing is scanned before that; the request waits for it
            self.show_window()
            return
        with self.lock:
            self.req_waiting += 1
        try:
            time.sleep(delay)                               # Explorer starts one process per selected item: gather them
            missing = []
            paths = take_scan_requests(missing)
            if not paths and not missing:
                return
            self.show_window()
            if missing:
                self.notice('warning', self._named(missing) + (' was' if len(missing) == 1 else ' were')
                            + ' not scanned: Ellis could not find ' + ('it.' if len(missing) == 1 else 'them.'))
            if not paths:
                return
            r = self.scan_paths(paths, True)
            while r.get('ending') and not self.quitting:    # a scan that is just writing down its result
                time.sleep(0.05)
                r = self.scan_paths(paths, True)
            if not r.get('ok'):
                self.notice('warning', self._named(paths) + (' was' if len(paths) == 1 else ' were') + ' not scanned: '
                            + str(r.get('error', '')))
            elif r.get('later'):
                self.emit('goto', view='scan')
                self.notice('info', self._named(paths) + (' was' if len(paths) == 1 else ' were')
                            + ' added to the scan that is running. Ellis checks ' + ('it' if len(paths) == 1 else 'them')
                            + ' after the rest.')
        finally:
            with self.lock:
                self.req_waiting -= 1

    @staticmethod
    def _named(paths, most=5):
        """The names of these files and folders for a notice: the first few, and how many more there are."""
        names = [os.path.basename(p) or p for p in paths]
        if len(names) > most:
            return ', '.join(names[:most]) + f' and {len(names) - most} more'
        return ', '.join(names[:-1]) + ' and ' + names[-1] if len(names) > 1 else names[0]

    def sync_explorer_menu(self):
        try:
            want = self.settings.get('explorer_menu', True)
            cur = P.explorer_menu_command()
            if want and cur != f'{scan_command()} --scan "%1"':
                P.set_explorer_menu(True, scan_command(), f'{sys.executable},0')
            elif not want and cur and os.path.normcase(sys.executable) in os.path.normcase(cur):
                P.set_explorer_menu(False, '')
        except OSError:
            log_crash('explorer menu')

    @staticmethod
    def _qid_ok(qid):
        return isinstance(qid, str) and bool(QID_RX.match(qid)) and (
            os.path.isfile(os.path.join(E.QDIR, qid, 'meta.json')) or os.path.isfile(os.path.join(E.QDIR, qid, 'payload.bin')))

    def quarantine_restore(self, qid):
        if not self._qid_ok(qid):
            return {'ok': False, 'error': 'not found in quarantine'}
        m = next((x for x in P.quarantine_list() if x.get('id') == qid), None) or {}
        level = str(m.get('level') or '').lower()
        if level not in NO_QUESTION_LEVELS and not self.confirm(
                'Ellis: restore this file?', f'{m.get("name") or qid}\n\nEllis rated this file '
                f'{"risky" if level in ("", "?", "unknown") else level.title()}. '
                f'It goes back to {os.path.dirname(m.get("original_path") or "") or "its original folder"}.\n\n'
                'Choose Yes only if you asked for this yourself and are sure the file is safe.'):
            return {'ok': False, 'error': 'cancelled'}
        try:
            return {'ok': True, 'dest': P.quarantine_restore(qid)}
        except ValueError as e:
            return {'ok': False, 'error': f'not restored: {e}'}
        except OSError as e:
            return {'ok': False, 'error': f'not restored: {e.strerror or e}. The file is still in quarantine.'}

    def quarantine_delete(self, qid):
        if not self._qid_ok(qid):
            return {'ok': False, 'error': 'not found in quarantine'}
        try:
            P.quarantine_delete(qid)
        except ValueError as e:
            return {'ok': False, 'error': str(e)}
        return {'ok': True}

    # ------------------------------------------------------------------ hardening
    @staticmethod
    def harden_items():
        return [{'key': k, 'label': label, 'default': bool(default)} for k, label, default, cmd in P.HARDEN_ITEMS]

    @staticmethod
    def harden_apply(choices):
        if not isinstance(choices, dict):
            return {'ok': False, 'error': 'choices must be an object'}
        keys = {k for k, *_ in P.HARDEN_ITEMS}
        ch = {k: bool(v) for k, v in choices.items() if k in keys}
        if not any(ch.values()):
            return {'ok': False, 'error': 'Nothing selected.'}
        script = P.build_harden_script(ch, HARD_DIR)
        P.write_reading_copy(HARD_DIR, 'harden.ps1', script)        # for reading only: Ellis runs it from memory
        r = P.run_harden_script(script)
        if r.get('ok'):
            P.retire_legacy_backup(HARD_DIR)        # its values went into the script; see hardening.retire_legacy_backup
            P.log_event('action', 'started Windows hardening: ' + ', '.join(k for k, v in ch.items() if v))
        return r

    @staticmethod
    def harden_undo():
        if not P.harden_backup_exists(HARD_DIR):
            return {'ok': False, 'error': 'Nothing to undo yet.'}
        script = P.build_undo_script(HARD_DIR)
        P.write_reading_copy(HARD_DIR, 'undo-hardening.ps1', script)
        r = P.run_harden_script(script)
        if r.get('ok'):
            P.retire_legacy_backup(HARD_DIR)
            P.log_event('action', 'started undoing Windows hardening')
        return r

    @staticmethod
    def harden_status():
        return {'backup_exists': P.harden_backup_exists(HARD_DIR), 'undo_exists': True,
                'script_exists': os.path.isfile(os.path.join(HARD_DIR, 'harden.ps1')), 'folder': HARD_DIR,
                'managed': P.managed_pc()}

    # ------------------------------------------------------------------ helpers
    @staticmethod
    def show_in_folder(path):
        # Only a path on a local drive letter: a network (\\server\share) or device path would make Windows connect to
        # that server just to see whether the file exists.
        if not isinstance(path, str) or len(path) > 32767 or not re.match(r'^[A-Za-z]:[\\/][^:]*$', E.plain(path)) \
                or not os.path.exists(path):
            return {'ok': False, 'error': 'That file is no longer there.'}
        with at_full_speed():
            subprocess.Popen([V.sys_exe('explorer.exe'), '/select,', os.path.normpath(E.plain(path))])
        return {'ok': True}

    @staticmethod
    def open_folder(which):
        targets = {'data': E.APP_DIR, 'quarantine': E.QDIR, 'hardening': HARD_DIR, 'log': P.LOG_FILE}
        if which not in targets:
            return {'ok': False, 'error': f'unknown folder: {which}'}
        p = targets[which]
        if which == 'log':
            if not os.path.isfile(p):
                P.log_event('info', 'event log created')
            with at_full_speed():
                subprocess.Popen([V.sys_exe('explorer.exe'), '/select,', p])
        else:
            os.makedirs(p, exist_ok=True)
            with at_full_speed():
                os.startfile(p)
        return {'ok': True}

    def when_rules_agreed(self, fn):
        """Runs fn now if the rules are agreed, otherwise once they are (see rules_now_agreed)."""
        if self.rules_agreed():
            fn()
        else:
            self._after_agreement = fn

    def rules_now_agreed(self):
        fn = self.__dict__.pop('_after_agreement', None)        # one step: the window and the watchdog can both come here
        if fn:
            threading.Thread(target=fn, name='after-agreement', daemon=True).start()

    @staticmethod
    def rules_agreed():
        """True once the rules in agreement.py (this terms version) were agreed on this PC. Kept in agreement.txt in
        the data folder, apart from settings.json, with a line for every time they were agreed."""
        return agreement.accepted(E.APP_DIR)

    @staticmethod
    def agree_rules():
        agreement.record(E.APP_DIR, f'Ellis {VERSION}')
        return True

    @staticmethod
    def open_doc(which):
        """Opens one of the documents that come with Ellis (TERMS, PRIVACY, DETECTIONS) as plain text, in Notepad or
        whatever opens .txt files, or the folder with the licence texts. Only these names: the page can't choose a path."""
        names = {'terms': 'TERMS', 'privacy': 'PRIVACY', 'detections': 'DETECTIONS'}
        if which == 'licence-texts':                        # the folder with the licences of Ellis and what is in it
            for p in (os.path.join(HERE, 'licenses'), os.path.join(BUNDLE, 'licenses')):
                if os.path.isdir(p):
                    with at_full_speed():
                        os.startfile(p)
                    return {'ok': True}
            return {'ok': False, 'error': 'The folder with the licence texts was not found in Ellis\'s program files.'}
        if which not in names:
            return {'ok': False, 'error': f'unknown document: {which}'}
        for p in (os.path.join(HERE, names[which] + '.txt'), os.path.join(HERE, names[which] + '.md')):
            if os.path.isfile(p):
                with at_full_speed():
                    os.startfile(p)
                return {'ok': True}
        return {'ok': False, 'error': f'{names[which]}.txt was not found in Ellis\'s program files.'}

    @staticmethod
    def _reason_without_names(text):
        """A reason as it may leave this PC. Reasons quote what they found: file and folder names, names inside
        archives, addresses. In the engine's texts these stand in quotes, in brackets or after "e.g.", so all of that
        goes, and so does anything that looks like a path. What is left still says which check it was."""
        if ONLINE_REASON_RX.search(text):           # VirusTotal's terms don't let its results be shared, and the form is public
            return 'an online look-up you switched on has a result for it'
        m = re.match(r'(?s)contains ".*" \((\w+)\): (.*)$', text)
        if m:                                       # what was found in a file inside this one
            return f'contains a file rated {m.group(1)}: ' + Core._reason_without_names(m.group(2))
        text = re.sub(r'(?s)"(?:.*"|.*$)', '"..."', text)
        text = re.sub(r'(?s)\((?:.*\)|.*$)', '(...)', text)
        text = re.sub(r'(?s)e\.g\. .*$', 'e.g. ...', text)
        return re.sub(r'(?s)(?:\b[A-Za-z]:[\\/]|\\\\|://).*$', '...', text)[:200]

    @staticmethod
    def report_wrong_url(sha256, level, reasons):
        """The GitHub "Wrong detection" form, filled in with the fingerprint, rating and reasons only. Never the file,
        its name or its folder (they can hold personal details): the user adds what they choose to share."""
        import urllib.parse
        import updater as U
        if not isinstance(sha256, str) or not SHA_RX.match(sha256.strip()):
            return None
        lines = [f'Rated {str(level or "")[:10].title()}.']
        for x in (reasons if isinstance(reasons, list) else [])[:30]:
            if isinstance(x, (list, tuple)) and len(x) >= 2:
                lines.append(f'- {int(x[0]) if isinstance(x[0], (int, float)) else 0:+d} {Core._reason_without_names(str(x[1]))}')
        q = {'template': 'wrong-detection.yml', 'title': 'Wrong detection: ', 'sha256': sha256.strip().lower(),
             'reasons': '\n'.join(lines)[:3000], 'version': VERSION}
        return f'https://github.com/{U.REPO}/issues/new?' + urllib.parse.urlencode(q)

    def report_wrong(self, sha256, level, reasons):
        url = self.report_wrong_url(sha256, level, reasons)
        if not url:
            return {'ok': False, 'error': 'This file has no SHA-256 fingerprint to report.'}
        with at_full_speed():
            os.startfile(url)
        return {'ok': True}

    @staticmethod
    def lookup_hash(sha256):
        if not isinstance(sha256, str) or not SHA_RX.match(sha256.strip()):
            return {'ok': False, 'error': 'not a SHA-256 hash'}
        with at_full_speed():
            os.startfile('https://www.virustotal.com/gui/file/' + sha256.strip().lower())
        return {'ok': True}

    @staticmethod
    def copy_text(text):
        if not isinstance(text, str):
            text = '' if text is None else str(text)
        set_clipboard(text[:1_000_000])
        return {'ok': True}

    @staticmethod
    def read_log(lines=200):
        try:
            n = max(1, min(int(lines or 200), 5000))
        except (TypeError, ValueError):
            n = 200
        try:
            with open(P.LOG_FILE, 'rb') as f:
                f.seek(0, 2)
                size = f.tell()
                f.seek(max(0, size - n * 400))
                data = f.read()
        except OSError:
            return []
        out = data.decode('utf-8', 'replace').splitlines()
        if size > n * 400 and out:
            out = out[1:]                       # first line is probably cut
        return out[-n:]

    @staticmethod
    def about():
        rules = len(E.API_RULES) + len(E.STR_RULES) + len(E.SCRIPT_RULES) + len(E.JAR_RULES)
        text = None
        for p in (os.path.join(HERE, 'LICENSES.txt'), os.path.join(BUNDLE, 'LICENSES.txt')):
            try:
                with open(p, encoding='utf-8', errors='replace') as f:
                    text = f.read(400_000)
                break
            except OSError:
                pass
        return {'version': VERSION, 'python': platform.python_version(), 'engine_rules': rules,
                'known_bad_entries': sum(len(v) for v in E.IOCS.values()), 'licenses_text': text or BUILTIN_LICENSES}

    # ------------------------------------------------------------------ window and tray
    def show_window(self):
        w = self.window
        if not w:
            return
        try:
            w.show()
            hwnd = find_main_window()
            if hwnd:
                if _u32.IsIconic(hwnd):
                    _u32.ShowWindow(hwnd, 9)        # SW_RESTORE (keeps a maximised window maximised otherwise)
                _u32.SetForegroundWindow(hwnd)
        except Exception:
            log_crash('show window')

    def window_visible(self):
        """True while the Ellis window is on screen (not hidden to the tray and not minimised)."""
        try:
            hwnd = find_main_window()
            return bool(hwnd and _u32.IsWindowVisible(hwnd) and not _u32.IsIconic(hwnd))
        except Exception:
            return False

    def on_closing(self):
        """pywebview 'closing' handler. Return False to keep the window (hide to tray)."""
        if self.quitting or self.smoke:
            return True
        if self.realtime_on() and self.tray is not None:
            threading.Thread(target=self.window.hide, name='hide', daemon=True).start()
            if not self.settings.get('tray_notice_shown'):
                with self.lock:
                    self.settings['tray_notice_shown'] = True
                save_or_say(self)               # an error here would close the window, and the watch with it
                try:
                    self.tray.notify('Real-time watch is still on. Right-click the tray icon to open Ellis or quit.',
                                     'Ellis is still running')
                except Exception:
                    pass
            return False
        self.quitting = True
        return True

    def quit(self):
        self.quitting = True
        self.keep_day()
        self.auto_stop.set()
        w = self.window
        if w:
            try:
                w.destroy()
                return
            except Exception:
                log_crash('destroy window')
        os._exit(0)

    def start_tray(self):
        try:
            import pystray
        except Exception:
            log_crash('pystray import')
            return

        def rt_text(item):
            return 'Pause protection' if self.realtime_on() else 'Resume protection'

        def toggle(icon, item):
            if not self.set_realtime(not self.realtime_on())['ok']:
                self.show_window()              # the rules wait there for an answer

        menu = pystray.Menu(pystray.MenuItem('Open', lambda icon, item: self.show_window(), default=True),
                            pystray.MenuItem(rt_text, toggle),
                            pystray.Menu.SEPARATOR,
                            pystray.MenuItem('Quit', lambda icon, item: self.quit()))
        self.tray = pystray.Icon(APP_NAME, draw_mark(64, self._tray_colour()), self._tray_title(), menu)
        threading.Thread(target=self._run_tray, name='tray', daemon=True).start()

    def _run_tray(self):
        try:
            self.tray.run()
        except Exception:
            log_crash('tray')

    def _tray_colour(self):
        """Rust: protected. Amber: running, but something is wrong or not confirmed. Grey: off."""
        try:
            st = self.protection()['state']
        except Exception:
            st = 'protected' if self.realtime_on() else 'off'
        return {'protected': RUST, 'off': GREY}.get(st, AMBER)

    def _tray_title(self):
        try:
            st = self.protection()['state']
        except Exception:
            st = 'protected' if self.realtime_on() else 'off'
        return {'protected': 'Ellis - real-time watch on', 'checking': 'Ellis - checking protection',
                'partial': 'Ellis - partly protected: open Ellis to see why'}.get(st, 'Ellis - real-time watch off')

    def update_tray(self):
        t = self.tray
        if not t:
            return
        try:
            t.icon = draw_mark(64, self._tray_colour())
            t.title = self._tray_title()
            t.update_menu()
        except Exception:
            pass

    def stop_tray(self):
        if self.tray:
            try:
                self.tray.stop()
            except Exception:
                pass


class Api:
    """pywebview js_api. Every public method returns JSON data and never raises. pywebview itself would also follow a
    dotted or underscore name from the page into this object (and from there into the core, where the decrypted API
    keys are), so guard_bridge() below lets only the public method names through."""

    def __init__(self, core):
        self._c = core

    def _guard(self, fn, *args):
        try:
            return fn(*args)
        except Exception as e:
            log_crash(f'api {getattr(fn, "__name__", "?")}')
            return {'ok': False, 'error': f'{e.__class__.__name__}: {e}'}

    # state
    def get_state(self):
        return self._guard(self._c.get_state)

    def finish_onboarding(self, choices):
        return self._guard(self._c.finish_onboarding, choices)

    def agree_rules(self):
        def agree():
            ok = bool(self._c.agree_rules())
            if ok:
                self._c.rules_now_agreed()
            return {'ok': ok}
        return self._guard(agree)

    def decline_rules(self):
        """The rules were not agreed: Ellis closes, changing nothing."""
        return self._guard(lambda: (self._c.quit(), {'ok': True})[1])

    def poll(self):
        return self._guard(self._c.poll)

    # scanning
    def start_scan(self, kind, show_clean=None):
        return self._guard(self._c.start_scan, kind, show_clean)

    def stop_scan(self):
        return self._guard(self._c.stop_scan)

    def pause_scan(self):
        return self._guard(self._c.pause_scan)

    def resume_scan(self):
        return self._guard(self._c.resume_scan)

    # system check
    def run_check(self, which='all'):
        return self._guard(self._c.run_check, which)

    def quarantine_stop(self, item_ids):
        return self._guard(self._c.quarantine_stop, item_ids)

    # allow list, threat lists, links
    def allow_item(self, item_id):
        return self._guard(self._c.allow_item, item_id)

    def allow_folder(self):
        return self._guard(self._c.allow_folder)

    def allow_remove(self, entry_id):
        return self._guard(self._c.allow_remove, entry_id)

    def intel_update(self):
        return self._guard(self._c.intel_update)

    def update_check(self):
        return self._guard(self._c.update_check)

    def update_install(self):
        return self._guard(self._c.update_install)

    def open_release_page(self):
        return self._guard(self._c.open_release_page)

    def history_recent(self):
        return self._guard(self._c.history_recent)

    def history_export(self, fmt='csv'):
        return self._guard(self._c.history_export, fmt)

    def settings_export(self):
        return self._guard(self._c.settings_export)

    def rewind_status(self):
        return self._guard(self._c.rewind_status)

    def rewind_plan(self, minutes):
        return self._guard(self._c.rewind_plan, minutes)

    def rewind_restore(self, minutes):
        return self._guard(self._c.rewind_restore, minutes)

    def rewind_resume(self):
        return self._guard(self._c.rewind_resume)

    def rewind_files(self, query=''):
        return self._guard(self._c.rewind_files, query)

    def rewind_restore_one(self, path, taken):
        return self._guard(self._c.rewind_restore_one, path, taken)

    def rewind_clear(self):
        return self._guard(self._c.rewind_clear)

    def gate_status(self):
        return self._guard(self._c.gate_status)

    def gate_release(self, pid):
        return self._guard(self._c.gate_release, pid)

    def gate_end(self, pid):
        return self._guard(self._c.gate_end, pid)

    def gate_unlock(self, path):
        return self._guard(self._c.gate_unlock, path)

    def gate_disallow(self, sha256):
        return self._guard(self._c.gate_disallow, sha256)

    def settings_import_pick(self):
        return self._guard(self._c.settings_import_pick)

    def settings_import_apply(self):
        return self._guard(self._c.settings_import_apply)

    def offline_scan(self):
        return self._guard(self._c.tools.offline_scan)

    def check_link(self, url):
        return self._guard(self._c.check_link, url)

    # the routines
    def check_pc(self):
        return self._guard(self._c.check_pc)

    def weekly_run_now(self):
        return self._guard(self._c.run_weekly)

    def weekly_status(self):
        return self._guard(self._c.weekly_status)

    def list_time_zones(self):
        return self._guard(self._c.list_time_zones)

    # real-time and settings
    def set_realtime(self, on):
        if not on and self._c.settings.get('realtime') and not self._c.confirm(
                'Ellis: turn this protection off?', 'Turn off real-time protection?\n\nChoose Yes only if you asked for this yourself.'):
            return {'ok': False, 'error': 'cancelled'}
        return self._guard(self._c.set_realtime, on)

    def set_setting(self, key, value):
        return self._guard(self._c.set_setting, key, value)

    # items
    def report(self, item_id):
        return self._guard(self._c.report, item_id)

    # quarantine
    def quarantine(self, item_ids):
        return self._guard(self._c.quarantine, item_ids)

    def quarantine_list(self):
        return self._guard(P.quarantine_list)

    def quarantine_restore(self, qid):
        return self._guard(self._c.quarantine_restore, qid)

    def quarantine_delete(self, qid):
        return self._guard(self._c.quarantine_delete, qid)

    # hardening
    def harden_items(self):
        return self._guard(self._c.harden_items)

    def harden_apply(self, choices):
        return self._guard(self._c.harden_apply, choices)

    def harden_undo(self):
        return self._guard(self._c.harden_undo)

    def harden_status(self):
        return self._guard(self._c.harden_status)

    # helpers
    def show_in_folder(self, path):
        return self._guard(self._c.show_in_folder, path)

    def open_folder(self, which):
        return self._guard(self._c.open_folder, which)

    def open_doc(self, which):
        return self._guard(self._c.open_doc, which)

    def lookup_hash(self, sha256):
        return self._guard(self._c.lookup_hash, sha256)

    def report_wrong(self, sha256, level, reasons):
        return self._guard(self._c.report_wrong, sha256, level, reasons)

    def copy_text(self, text):
        return self._guard(self._c.copy_text, text)

    def read_log(self, lines=200):
        return self._guard(self._c.read_log, lines)

    def about(self):
        return self._guard(self._c.about)

    # "Other" page (tools.py). Slow work runs in threads and reports through poll() events.
    def updates_scan(self):
        return self._guard(self._c.tools.updates_scan)

    def updates_install(self, ids):
        return self._guard(self._c.tools.updates_install, ids)

    def device_security(self, refresh=False):
        return self._guard(self._c.tools.device_security, bool(refresh))

    def wifi_check(self):
        return self._guard(self._c.tools.wifi_check)

    def temp_size(self):
        return self._guard(self._c.tools.temp_size)

    def temp_clean(self):
        return self._guard(self._c.tools.temp_clean)

    def restore_point(self):
        return self._guard(self._c.tools.restore_point)

    def open_settings(self, page):
        with at_full_speed():
            return self._guard(self._c.tools.open_settings, page)

    def my_extensions(self, quick=False):
        return self._guard(self._c.tools.my_extensions, bool(quick))

    def security_picks(self):
        return self._guard(self._c.tools.security_picks)

    def open_pick(self, key, store=None):
        with at_full_speed():
            return self._guard(self._c.tools.open_pick, key, store)


# ============================================================================= single instance
MUTEX_NAME = 'Local\\Ellis.SingleInstance'
SHOW_EVENT_NAME = 'Local\\Ellis.ShowWindow'
_k32 = ctypes.WinDLL('kernel32', use_last_error=True)
_u32 = ctypes.WinDLL('user32', use_last_error=True)
_k32.CreateMutexW.restype = wintypes.HANDLE
_k32.CreateMutexW.argtypes = [ctypes.c_void_p, wintypes.BOOL, wintypes.LPCWSTR]
_k32.CreateEventW.restype = wintypes.HANDLE
_k32.CreateEventW.argtypes = [ctypes.c_void_p, wintypes.BOOL, wintypes.BOOL, wintypes.LPCWSTR]
_k32.OpenEventW.restype = wintypes.HANDLE
_k32.OpenEventW.argtypes = [wintypes.DWORD, wintypes.BOOL, wintypes.LPCWSTR]
_k32.SetEvent.argtypes = [wintypes.HANDLE]
_k32.WaitForSingleObject.argtypes = [wintypes.HANDLE, wintypes.DWORD]
_k32.WaitForSingleObject.restype = wintypes.DWORD
_k32.CloseHandle.argtypes = [wintypes.HANDLE]
_instance_handles = []


def acquire_single_instance():
    """True if this is the only running instance (the mutex is held until the process exits)."""
    h = _k32.CreateMutexW(None, False, MUTEX_NAME)
    err = ctypes.get_last_error()
    if not h:
        return True                     # can't tell; better to run than to refuse
    _instance_handles.append(h)
    return err != 183                   # ERROR_ALREADY_EXISTS


def find_main_window():
    """The first instance's top-level window: exact title and a WinForms window class (not, say, an Explorer
    window that happens to show a folder called Ellis)."""
    found = []
    PROC = ctypes.WINFUNCTYPE(wintypes.BOOL, wintypes.HWND, wintypes.LPARAM)

    def cb(hwnd, lp):
        buf = ctypes.create_unicode_buffer(256)
        _u32.GetWindowTextW(hwnd, buf, 256)
        if buf.value == WINDOW_TITLE:
            cls = ctypes.create_unicode_buffer(256)
            _u32.GetClassNameW(hwnd, cls, 256)
            if cls.value.startswith('WindowsForms'):
                found.append(hwnd)
                return False
        return True

    _u32.EnumWindows(PROC(cb), 0)
    return found[0] if found else None


def signal_first_instance():
    """Asks the running instance to show its window, and brings it to the front."""
    try:
        _u32.AllowSetForegroundWindow(wintypes.DWORD(0xFFFFFFFF))      # ASFW_ANY: let the first instance take focus
    except Exception:
        pass
    h = _k32.OpenEventW(0x0002, False, SHOW_EVENT_NAME)                # EVENT_MODIFY_STATE
    if h:
        _k32.SetEvent(h)
        _k32.CloseHandle(h)
    for _ in range(20):                                                 # give it up to 2 s to un-hide
        hwnd = find_main_window()
        if hwnd and _u32.IsWindowVisible(hwnd):
            if _u32.IsIconic(hwnd):
                _u32.ShowWindow(hwnd, 9)                                # SW_RESTORE
            _u32.SetForegroundWindow(hwnd)
            return True
        time.sleep(0.1)
    return False


def listen_for_second_instance(core):
    h = _k32.CreateEventW(None, False, False, SHOW_EVENT_NAME)          # auto-reset
    if not h:
        return
    _instance_handles.append(h)

    def loop():
        while not core.quitting:
            if _k32.WaitForSingleObject(h, 500) == 0:                   # WAIT_OBJECT_0
                core.show_window()
                threading.Thread(target=core.take_requests, name='scan-request', daemon=True).start()
    threading.Thread(target=loop, name='single-instance', daemon=True).start()


# ============================================================================= modes
def write_text(path, text):
    try:
        with open(path, 'w', encoding='utf-8') as f:
            f.write(text)
    except OSError:
        pass


def out(text):
    """print() that survives a windowed (no console) build."""
    try:
        if sys.stdout:
            print(text, flush=True)
    except Exception:
        pass


def run_selftest_mode():
    try:
        import selftest
    except ImportError:                     # its samples look like malware to other antivirus programs, so it is not installed
        write_text(SELFTEST_FILE, f'Ellis {VERSION}: the self-test is part of the source code, not of the installed app.\n')
        return 2

    class Tee(io.StringIO):
        def write(self, s):
            try:
                if sys.__stdout__:
                    sys.__stdout__.write(s)
            except Exception:
                pass
            return super().write(s)

    buf = Tee()
    old = sys.stdout
    sys.stdout = buf
    try:
        ok = selftest.run()
    except Exception:
        ok = False
        buf.write('\n' + traceback.format_exc())
    finally:
        sys.stdout = old
    write_text(SELFTEST_FILE, f'Ellis {VERSION} self-test, {now_iso()}\n\n{buf.getvalue()}\nRESULT: {"PASS" if ok else "FAIL"}\n')
    return 0 if ok else 1


FALLBACK_HTML = """<!DOCTYPE html><html><head><meta charset="utf-8"><title>Ellis</title>
<style>body{font:14px "Segoe UI Variable Text","Segoe UI",system-ui;background:#f6f4ef;color:#1d1d1b;margin:32px}
code{font-family:"Cascadia Mono",Consolas}</style></head><body><h1 style="font-weight:600;font-size:20px">Ellis</h1>
<p>The window files (ui\\index.html) are missing. Reinstall Ellis.</p><p id="s"></p>
<script>window.addEventListener('pywebviewready',function(){window.pywebview.api.get_state().then(function(s){
document.getElementById('s').textContent='Backend '+s.version+' is running. Data folder: '+s.app_dir;});});</script>
</body></html>"""


def same_origin(uri, prefix):
    """True if uri is a page under prefix (the address pywebview serves Ellis from): same scheme, host and port, no
    user name, and a path under the prefix. Compared part by part, so an address that merely starts with the same
    characters (http://127.0.0.1:1234@other.example/) is not accepted."""
    from urllib.parse import urlsplit
    try:
        u, p = urlsplit(uri), urlsplit(prefix)
        return bool(p.scheme and p.hostname and u.scheme == p.scheme and u.hostname == p.hostname and u.port == p.port
                    and u.username is None and u.password is None
                    and u.path.startswith(p.path if p.path.endswith('/') else p.path + '/'))
    except ValueError:
        return False


PYWEBVIEW_OWN = frozenset(('pywebviewMoveWindow', 'pywebviewEventHandler', 'pywebviewAsyncCallback',
                           'pywebviewStateUpdate', 'pywebviewStateDelete'))


def bridge_names():
    """The names the page may call: Api's public methods, nothing else."""
    return frozenset(n for n in dir(Api) if not n.startswith('_') and callable(getattr(Api, n)))


def guard_bridge(call):
    """Wraps pywebview's dispatcher. pywebview resolves the name a page sends with getattr, one dot at a time and
    with no check for a leading underscore, so "_c.settings.get" would return a saved API key in plain text and
    "_c.<anything>" would reach the whole core. Here a name must be exactly one of Api's public methods (or one of
    pywebview's own messages); anything else is dropped and logged, without its arguments."""
    names = bridge_names()

    def guarded(window, func_name, param, value_id):
        if not isinstance(func_name, str) or func_name not in names and func_name not in PYWEBVIEW_OWN:
            P.log_event('warning', 'Refused a call from the app page to something that is not one of its functions: '
                        + repr(func_name)[:80])
            return None
        return call(window, func_name, param, value_id)
    return guarded


def lock_window(window, html_fallback):
    """Keeps the Ellis window on Ellis's own pages. pywebview gives every page that finishes loading in the window the
    full Python API, so a file dropped on the window, or a link that navigates it, would otherwise get the same powers
    as Ellis (quarantine, restore, settings). This cancels every navigation that is not to the page pywebview serves
    from 127.0.0.1, refuses files dropped from outside, and opens only user-clicked https links, in the browser."""
    import webview
    from webview.platforms import edgechromium as EC
    webview.settings['ALLOW_FILE_URLS'] = False

    def allowed(uri):
        prefix = getattr(window, '_url_prefix', None) or ''
        if prefix and same_origin(uri, prefix):
            return True
        return html_fallback and (uri == 'about:blank' or uri.startswith('data:text/html'))

    orig_start, orig_done, orig_ready = (EC.EdgeChrome.on_navigation_start, EC.EdgeChrome.on_navigation_completed,
                                         EC.EdgeChrome.on_webview_ready)

    cancelled = set()

    def on_navigation_start(self, sender, args):
        uri = str(args.Uri)
        if not allowed(uri):
            args.Cancel = True
            cancelled.add(int(args.NavigationId))
            P.log_event('warning', f'Stopped the Ellis window from opening {uri[:200]}')
            return
        orig_start(self, sender, args)

    def on_navigation_completed(self, sender, args):
        if int(args.NavigationId) in cancelled:         # the page did not change: nothing to set up again
            cancelled.discard(int(args.NavigationId))
            return
        if allowed(str(sender.Source)):                 # never hand the API to anything else
            orig_done(self, sender, args)

    def on_new_window_request(self, sender, args):
        args.set_Handled(True)
        uri = str(args.get_Uri())
        if uri.lower().startswith('https://') and bool(args.IsUserInitiated):
            with at_full_speed():
                os.startfile(uri)

    def on_webview_ready(self, sender, args):
        orig_ready(self, sender, args)
        try:
            self.webview.AllowExternalDrop = False
        except Exception:
            log_crash('AllowExternalDrop')

    EC.EdgeChrome.on_navigation_start = on_navigation_start
    EC.EdgeChrome.on_navigation_completed = on_navigation_completed
    EC.EdgeChrome.on_new_window_request = on_new_window_request
    EC.EdgeChrome.on_webview_ready = on_webview_ready
    EC.js_bridge_call = guard_bridge(EC.js_bridge_call)


def save_or_say(core):
    """Saves the settings. '' when that worked, otherwise what to tell the user: for a change that takes effect now,
    whether or not it could be written down."""
    try:
        core._save_settings()
        return ''
    except OSError as e:
        log_crash('save settings')
        return ('Ellis could not save this, so it may be different after a restart. It tries again the next time a setting '
                f'is saved. ({e.strerror or e})')


START_OFF = os.path.join(E.APP_DIR, 'start-with-windows.off')


def setup_start_choice(core):
    """Setup leaves this file when "Start with Windows" was unticked there (Inst.NoteStartOff). Without it the setting,
    still on, would put the start-up entry back: Ellis repairs one that a cleaner removed. A start-up entry that is
    there is newer than the file. Read once; kept for the next start while the settings can't be read or written."""
    if not os.path.isfile(START_OFF) or P._unread['settings']:
        return
    try:
        if core.settings.get('start_with_windows') and not P.start_with_windows_value():
            with core.lock:
                core.settings['start_with_windows'] = False
            # said, because any program can leave such a file: a start-up entry must not go without a word
            core.notice('info', '"Start with Windows" was turned off in Setup, so Ellis no longer starts by itself. If that '
                                'was not you, turn it on again in Settings.')
            core._save_settings()
        os.remove(START_OFF)
    except OSError:
        log_crash('start with Windows, as chosen in Setup')


def tell_outside_changes(core):
    """Tells the user, once, about files of Ellis's own that something else changed (seal.py). Also as a Windows
    notification while the window is not on the screen, and in the protection history: Ellis mostly starts hidden."""
    said = []
    P.seal_settings_late()
    seal.keep()

    def tell(text):
        said.append(text)
        core.notice('warning', text)
        P.history_add('warning', 'A file of Ellis\'s own was changed or could not be used', text, path, 'ellis')
    for path, what in seal.take_events():
        name, what = os.path.basename(path), what or ''
        if what == 'settings unread':
            P.log_event('warning', f'{name} could not be read: another program has it open')
            tell('Another program has Ellis\'s settings file open, so Ellis started with its standard settings. Nothing '
                 'in the file is lost. Close Ellis from the tray and open it again.')
        elif what == 'settings unchecked':
            P.log_event('warning', f'{name} is used, but Ellis could not check whether something else changed it: another '
                                   'program had the file, its seal or .seal-key open')
        elif what.startswith('settings damaged'):
            kept = what.partition('|')[2]
            P.log_event('warning', f'{name} was damaged and could not be used' + (f'; it was moved to {kept}' if kept else ''))
            tell('The settings file was damaged, so Ellis started with its standard settings. Check Real-time protection '
                 'and the switches in Settings.' + (f' The file was kept as {kept}.' if kept else ''))
        elif what.startswith('lists'):
            kept = what.partition('|')[2]
            P.log_event('warning', f'{name} was changed by something other than Ellis; it was not used' + (f' and was moved to {kept}' if kept else ''))
            tell('The downloaded malware lists were changed by something other than Ellis, so Ellis is not using them. '
                 'Its built-in lists still work. Update the threat lists in Settings to download them again.')
        elif what == 'model':
            P.log_event('warning', f'{name} was changed by something other than Ellis; it was not used')
            tell('The downloaded detection model was changed by something other than Ellis, so Ellis uses the one it came '
                 'with. The next check for updates downloads the newer one again.')
        elif what == 'settings':
            P.log_event('warning', f'{name} was changed by something other than Ellis')
            tell('The settings file was changed by something other than Ellis. Ellis is still using it. Check that '
                 'Real-time protection and the switches in Settings are the way you left them.')
        elif what == 'cache':
            P.log_event('warning', f'{name} was changed by something other than Ellis; it was not used')
        elif what == 'gatekeeper':
            P.log_event('warning', f'{name} was changed by something other than Ellis; its list of allowed programs was not used')
            tell('Gatekeeper\'s list was changed by something other than Ellis, so Ellis is not using its "Allowed by '
                 'you" programs. It asks again when one of them starts.')
        else:
            which = 'allow list' if path == E.ALLOW_FILE else 'list of files you restored from quarantine'
            P.log_event('warning', f'{name} was changed by something other than Ellis; it was not used'
                                   + (f' and was moved to {what}' if what else ''))
            tell(f'The {which} was changed by something other than Ellis, so Ellis is not using it. '
                 + (f'The changed file was kept as {what}. ' if what else '')
                 + ('Allow again, in Ellis, anything that should stay allowed.' if path == E.ALLOW_FILE
                    else 'Files you restored earlier may be quarantined again if they match known malware.'))
    note = E.iocs_note()                        # the user's own list, which only the user edits
    if note:
        path = os.path.join(E.APP_DIR, 'iocs.json')
        P.log_event('warning', 'iocs.json could not be used in full')
        tell(note)
    if said and not core.window_visible():
        try:
            P.toast('Ellis: ' + ('your own list of bad files could not be used' if note and len(said) == 1 else
                                 'a file of its own was changed'), said[0] + (f' (and {len(said) - 1} more)' if len(said) > 1 else ''))
        except Exception:
            log_crash('notification')


def switch_to_new_look(core):
    """Once per PC: an Ellis from before the Terminal look gets it too. The settings file holds the usual look of its time (Modern up to
    1.8.8, then Glass, and Windows in the first builds of 5.0) also for those who never chose one. Legacy, and another colour than the
    usual one, were chosen and stay; so does any look that is chosen after this."""
    if core.state.get('terminal_look_offered') or core.state_unread or P._unread['settings']:
        return
    # noted before the look changes: an Ellis that cannot note it would change a look chosen after this at every start
    core.state['terminal_look_offered'] = True
    if core._save_state() is False:
        del core.state['terminal_look_offered']
        return
    s = core.settings
    old = s.get('ui_theme')
    # an Ellis that had its change to a newer look and shows an older one was put back by hand
    had = core.state.get('windows_look_offered')
    if s.get('ui_accent') == P.DEFAULTS['ui_accent'] and (
            old == 'windows' or old == 'glass' and not had or old == 'modern' and not had and not core.state.get('glass_offered')):
        s['ui_theme'] = 'terminal'
        try:
            core._save_settings()
        except OSError:                         # not saved: as it was, and tried again at the next start
            s['ui_theme'] = old
            del core.state['terminal_look_offered']
            core._save_state()
            return
        core.notice('info', f'Ellis has a new look. The one from before is still there: Settings, Appearance, {old.capitalize()}.')


def tell_missing_rules(core):
    """An installed Ellis without its named rules (YARA) finds less, and used to say nothing about it. Said in the window at
    every start; in the history and as a Windows notification once for each reason."""
    import yararules
    why = yararules.status() if E.built() and not yararules.available() else ''
    before = core.state.get('rules_off') or ''
    if why:
        text = (f'Part of Ellis\'s detection is off: {why}. ' + (
            'Smart App Control or another security program has probably blocked it. Do not turn that off for Ellis. Everything '
            'else in Ellis works; a newer version of Ellis may be let through.' if yararules._refused() else
            'Everything else in Ellis works. Installing Ellis again puts it back.'))
        P.log_event('warning', f'named rules (YARA) are not in use: {why}')
        core.notice('warning', text)
        if why != before:
            P.history_add('warning', 'Part of Ellis\'s detection is off', text, '', 'ellis')
            if not core.window_visible():
                P.toast('Ellis: part of its detection is off', text)
    if why != before:
        core.state['rules_off'] = why
        core._save_state()


def start_checks(core):
    """What both windows do once at the start, before real-time protection: let go of programs a crashed Ellis left
    paused (also when real-time protection stays off now), and tell what was changed or left behind."""
    if not core.smoke:
        try:
            P.GK.release_leftovers()
        except Exception:
            log_crash('gatekeeper leftovers')
    E.allow_items()                             # read now, so a list changed outside Ellis is reported at start
    P.was_restored('0' * 64)
    P.GK.settle()
    try:                                        # these were read when engine.py was loaded, before seals were looked at
        if seal.check(E.INTEL_FILE) != seal.OK:
            E.intel_reload()
    except Exception:
        log_crash('threat lists')
    seal.take_over_late(E.APP_DIR)
    tell_outside_changes(core)
    try:
        tell_missing_rules(core)
    except Exception:
        log_crash('named rules')
    cleaned, stuck = P.blank_old_plain_keys()
    for old in cleaned:
        P.log_event('action', f'removed a plain-text API key from the settings file in {old}')
        core.notice('info', f'An earlier version left an API key in plain text in {old}. Ellis removed it from that '
                            'file. Its own encrypted copy is unchanged, and nothing else in that folder was touched.')
    for old in stuck:
        core.notice('warning', f'An earlier version left an API key in plain text in {old}, and Ellis could not '
                               'change that file. Delete the folder if you no longer use the earlier version.')


def run_app(tray_mode=False, smoke=False):
    import webview
    core = Core(smoke=smoke, tray_mode=tray_mode)
    api = Api(core)
    if E.MIGRATED:
        core.notice('info', f'Settings, quarantine and hardening backup from {os.path.basename(E.OLD_APP_DIR)} were copied to {E.APP_DIR}. '
                            'The old folder was left untouched.')
    start_checks(core)
    if os.path.isfile(UI_INDEX):
        src = {'url': UI_INDEX}
    else:
        src = {'html': FALLBACK_HTML}
    width, height, where = 1240, 780, {}
    try:                                                # open in the middle of the primary monitor
        prim = next((sc for sc in webview.screens if sc.x == 0 and sc.y == 0), None)
        if prim:
            width, height = max(980, min(width, prim.width - 40)), max(620, min(height, prim.height - 80))
            where = {'screen': prim}
    except Exception:
        pass
    window = webview.create_window(WINDOW_TITLE, js_api=api, width=width, height=height, min_size=(980, 620), **where,
                                   hidden=tray_mode and not smoke, background_color='#f6f4ef', text_select=True, **src)
    lock_window(window, 'html' in src)
    core.window = window
    window.events.closing += core.on_closing
    if not smoke:
        listen_for_second_instance(core)

        def start_background():
            """Everything Ellis does on its own. It runs only once the rules are agreed on this PC (now, or when the
            user confirms the "Read this before you use Ellis" screen); until then Ellis watches and changes nothing."""
            if FROZEN:
                core.sync_explorer_menu()

            def first_requests():
                if window.events.loaded.wait(60):
                    core.take_requests(delay=0.8)
            threading.Thread(target=first_requests, name='scan-request', daemon=True).start()
            setup_start_choice(core)
            if P.start_with_windows_value() and not core.settings.get('start_with_windows'):
                core.settings['start_with_windows'] = True          # the installer set it: show it as on
                try:
                    core._save_settings()
                except OSError:
                    log_crash('save settings')                      # nothing below may depend on it
            if FROZEN and core.settings.get('start_with_windows') and P.start_with_windows_value() != launcher_command():
                try:
                    P.set_start_with_windows(True, launcher_command())      # keep the Run entry pointing at this install
                except OSError:
                    pass
            if tray_mode or core.settings.get('realtime'):
                core.start_monitor()
            core.start_auto()
        core.when_rules_agreed(start_background)
        core.start_watchdog()
    core.start_tray()
    core.refresh_defender()
    result = {'code': 0}

    def after_start():
        if not smoke:
            return
        ok = window.events.loaded.wait(60)
        bridge = None
        if ok:
            for _ in range(50):
                try:
                    bridge = window.evaluate_js('typeof window.pywebview === "object" && typeof window.pywebview.api.get_state')
                except Exception:
                    bridge = None
                if bridge == 'function':
                    break
                time.sleep(0.2)
        if ok and bridge == 'function':
            out('SMOKE OK')
            write_text(SMOKE_FILE, 'SMOKE OK\n')
        else:
            msg = f'SMOKE FAIL: page loaded={ok}, js bridge={bridge!r}'
            out(msg)
            write_text(SMOKE_FILE, msg + '\n')
            result['code'] = 1
        time.sleep(5)
        core.quit()

    try:
        webview.start(after_start, private_mode=True, storage_path=os.path.join(E.APP_DIR, 'webview'),
                      icon=window_icon_path())
    finally:
        core.quitting = True
        core.stop_tray()
        if core.monitor:
            core.monitor.close()                # waits until every paused program has been let go
        if core.scan_cancel:
            core.scan_cancel.set()
    return result['code']


def main():
    args = sys.argv[1:]
    try:        # programs started by bare name also search the current folder: never let that be Downloads
        os.chdir(E.APP_DIR if os.path.isdir(E.APP_DIR) else V.system_dir())
    except OSError:
        pass
    be_gentle()
    seal.ENABLED = True                         # from here on Ellis notices changes made to its own files by others
    if '--selftest' in args:
        return run_selftest_mode()
    smoke = '--smoketest' in args
    scan = args[args.index('--scan') + 1:] if '--scan' in args else []
    if scan:
        try:
            queue_scan_request(scan)
        except OSError:
            log_crash('scan request')
    if not smoke and not acquire_single_instance():
        if '--tray' not in args:
            signal_first_instance()
        return 0
    return run_app(tray_mode='--tray' in args, smoke=smoke)


if __name__ == '__main__':
    try:
        code = main()
    except SystemExit:
        raise
    except BaseException:
        log_crash('fatal')
        code = 2
    try:
        sys.stdout and sys.stdout.flush()
    except Exception:
        pass
    os._exit(code or 0)
