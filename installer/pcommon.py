# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Riza Karlsen
"""Shared helpers for Ellis Setup and the uninstaller (Windows only, standard library only).

Everything here is per-user: HKCU registry, %LOCALAPPDATA%, the user's Start menu. Nothing needs
administrator rights. Paths handed to PowerShell always travel through environment variables,
never through string interpolation.
"""
import ctypes
import os
import re
import shutil
import subprocess
import sys
import time
import uuid
from ctypes import wintypes

APP_NAME = 'Ellis'
VERSION = '1.8.14'
PUBLISHER = 'Riza Karlsen'
EXE_NAME = 'Ellis.exe'
UNINSTALLER = 'uninstall.exe'
MANIFEST = 'installed-files.txt'
STAGING = '.setup-staging'
OLD_FILES = '.setup-old'          # the previous version, held here during an upgrade until the new one is in place
UNINSTALL_KEY = r'Software\Microsoft\Windows\CurrentVersion\Uninstall\Ellis'
RUN_KEY = r'Software\Microsoft\Windows\CurrentVersion\Run'
RUN_VALUE = 'Ellis'
OLD_RUN_VALUE = 'Guardian'
OLD_NAME = 'Port' + 'cullis'                       # this app's previous name (v1.0 installs)
OLD_UNINSTALL_KEY = r'Software\Microsoft\Windows\CurrentVersion\Uninstall' + '\\' + OLD_NAME
LNK_NAME = 'Ellis.lnk'
TRIP_NAME = '!AAA Ellis tripwire - do not edit.docx'
TRIP_FOLDERS = ('Documents', 'Desktop', 'Pictures', 'Music', 'Videos')
APP_ID = 'Ellis.Ellis'

NOWIN = 0x08000000                     # CREATE_NO_WINDOW
DETACHED = 0x00000008 | 0x00000200     # DETACHED_PROCESS | CREATE_NEW_PROCESS_GROUP

k32 = ctypes.WinDLL('kernel32', use_last_error=True)
u32 = ctypes.WinDLL('user32', use_last_error=True)
shell32 = ctypes.WinDLL('shell32', use_last_error=True)
ole32 = ctypes.WinDLL('ole32')

_LOG = None


# ----------------------------------------------------------------------------- logging
def set_log(name, append=False):
    """Log to the named file in %TEMP% (overwritten each run unless append)."""
    global _LOG
    try:
        _LOG = open(os.path.join(os.environ.get('TEMP') or os.path.expanduser('~'), name), 'a' if append else 'w',
                    encoding='utf-8')
    except OSError:
        _LOG = None


def log(*parts):
    line = time.strftime('%H:%M:%S ') + ' '.join(str(p) for p in parts)
    if _LOG:
        try:
            _LOG.write(line + '\n')
            _LOG.flush()
        except OSError:
            pass
    if sys.stdout:
        try:
            print(line)
        except Exception:
            pass


# ----------------------------------------------------------------------------- resources
def resource_dir():
    """Folder holding wizard/ and payload.zip: the PyInstaller temp folder when frozen."""
    if getattr(sys, 'frozen', False):
        return sys._MEIPASS
    return os.path.dirname(os.path.abspath(__file__))


def load_page(name):
    """Returns wizard/<name> with its local CSS and JS inlined, ready for webview html=."""
    base = os.path.join(resource_dir(), 'wizard')
    with open(os.path.join(base, name), encoding='utf-8') as f:
        html = f.read()

    def css(m):
        with open(os.path.join(base, m.group(1)), encoding='utf-8') as f:
            return '<style>\n' + f.read() + '\n</style>'

    def js(m):
        with open(os.path.join(base, m.group(1)), encoding='utf-8') as f:
            return '<script>\n' + f.read().replace('</script', '<\\/script') + '\n</script>'

    html = re.sub(r'<link rel="stylesheet" href="([\w.-]+)">', css, html)
    html = re.sub(r'<script src="([\w.-]+)"></script>', js, html)
    html = html.replace('<head>', '<head>\n<script>window.__IN_PYWEBVIEW = true;</script>', 1)
    return html.replace('<head>', '<head>\n' + csp_meta(html), 1)


def csp_meta(html):
    """A Content-Security-Policy that lets exactly the scripts and styles inlined above run (by their SHA-256) and
    nothing else: no other inline code, no on...= handlers, no eval, no outside files. (pywebview's bridge is
    injected by the window itself, which this policy does not limit.)"""
    import base64
    import hashlib

    def hashes(tag):
        return ' '.join("'sha256-" + base64.b64encode(hashlib.sha256(m.encode('utf-8')).digest()).decode('ascii') + "'"
                        for m in re.findall(r'<' + tag + r'>(.*?)</' + tag + r'>', html, re.S))
    policy = (f"default-src 'none'; script-src {hashes('script')}; style-src {hashes('style')}; "
              "img-src data:; object-src 'none'; base-uri 'none'; form-action 'none'; frame-src 'none'")
    return f'<meta http-equiv="Content-Security-Policy" content="{policy}">'


# ----------------------------------------------------------------------------- known folders
class GUID(ctypes.Structure):
    _fields_ = [('a', wintypes.DWORD), ('b', wintypes.WORD), ('c', wintypes.WORD), ('d', ctypes.c_ubyte * 8)]

    def __init__(self, s):
        super().__init__()
        u = uuid.UUID(s)
        self.a, self.b, self.c = u.fields[0], u.fields[1], u.fields[2]
        self.d[:] = list(u.bytes[8:])


FOLDERID = {
    'Desktop': '{B4BFCC3A-DB2C-424C-B029-7FE99A87C641}',
    'Documents': '{FDD39AD0-238F-46AF-ADB4-6C85480369C7}',
    'Pictures': '{33E28130-4E1E-4676-835A-98395C3BC3BB}',
    'Music': '{4BD8D571-6D19-48D3-BE97-422220080E43}',
    'Videos': '{18989B1D-99B5-455B-841C-AB7C74E4DDFC}',
    'Programs': '{A77F5D77-2E2B-44C3-A6A2-ABA601054A51}',       # Start menu\Programs
    'LocalAppData': '{F1B32785-6FBA-4FCF-9D55-7B8E7F157091}',
    'RoamingAppData': '{3EB685DB-65F9-4CF6-A03A-E3EF65729F3D}',
    'Profile': '{5E6C858F-0E22-4760-9AFE-EA3317B67173}',
    'UserProgramFiles': '{5CD7AEE2-2219-4A67-B85D-6C9CE15660CB}',
}


def known_folder(name):
    p = ctypes.c_wchar_p()
    shell32.SHGetKnownFolderPath.argtypes = [ctypes.POINTER(GUID), wintypes.DWORD, wintypes.HANDLE,
                                             ctypes.POINTER(ctypes.c_wchar_p)]
    try:
        if shell32.SHGetKnownFolderPath(ctypes.byref(GUID(FOLDERID[name])), 0, None, ctypes.byref(p)) == 0:
            return p.value
    finally:
        if p:
            ole32.CoTaskMemFree(p)
    return None


def local_appdata():
    return known_folder('LocalAppData') or os.environ.get('LOCALAPPDATA') or os.path.expanduser(r'~\AppData\Local')


def default_install_dir():
    base = known_folder('UserProgramFiles') or os.path.join(local_appdata(), 'Programs')
    return os.path.join(base, APP_NAME)


def data_dir():
    return os.path.join(local_appdata(), APP_NAME)


def start_menu_lnk():
    base = known_folder('Programs') or os.path.join(os.environ.get('APPDATA', ''), r'Microsoft\Windows\Start Menu\Programs')
    return os.path.join(base, LNK_NAME)


def desktop_lnk():
    return os.path.join(known_folder('Desktop') or os.path.expanduser(r'~\Desktop'), LNK_NAME)


# ----------------------------------------------------------------------------- path safety
def norm(p):
    return os.path.normcase(os.path.normpath(os.path.abspath(p))).rstrip('\\/')


def is_inside(child, parent):
    c, p = norm(child), norm(parent)
    return c != p and c.startswith(p + os.sep)


def protected_dirs():
    """Folders that must never be used as (or deleted as) an install folder."""
    out = set()
    env = os.environ
    for v in ('SystemRoot', 'windir', 'ProgramFiles', 'ProgramFiles(x86)', 'ProgramW6432', 'ProgramData',
              'USERPROFILE', 'LOCALAPPDATA', 'APPDATA', 'TEMP', 'TMP', 'PUBLIC', 'OneDrive', 'HOMEDRIVE'):
        val = env.get(v)
        if val:
            if re.fullmatch(r'[A-Za-z]:', val):          # HOMEDRIVE is just "C:", which would resolve to the current folder
                val += '\\'
            out.add(norm(val))
    for k in FOLDERID:
        p = known_folder(k)
        if p:
            out.add(norm(p))
    out.add(norm(os.path.join(local_appdata(), 'Programs')))
    out.add(norm(data_dir()))
    users = os.path.dirname(norm(env.get('USERPROFILE', r'C:\Users\x')))
    out.add(users)
    return out


def install_dir_problem(path):
    """Returns a plain-English reason the folder can't be used, or None if it is fine."""
    if not path or not path.strip():
        return 'Choose a folder.'
    path = path.strip().strip('"')
    if not os.path.isabs(path) or not re.match(r'^[A-Za-z]:\\', path):
        return 'Use a full path on a local drive, like C:\\Users\\you\\AppData\\Local\\Programs\\Ellis.'
    if re.search(r'[<>"|?*]', path[2:]):
        return 'The folder name contains characters Windows does not allow.'
    n = norm(path)
    if len(n) <= 3:
        return 'Setup will not install into the root of a drive. Add a folder name, such as \\Ellis.'
    if n in protected_dirs():
        return 'That is a system or personal folder. Choose a folder of its own, such as ...\\Ellis.'
    win = norm(os.environ.get('SystemRoot', r'C:\Windows'))
    if n.startswith(win + os.sep):
        return 'Setup will not install inside the Windows folder.'
    for v in ('ProgramFiles', 'ProgramFiles(x86)', 'ProgramW6432'):
        pf = os.environ.get(v)
        if pf and n.startswith(norm(pf) + os.sep):
            return 'Program Files needs administrator rights. Ellis installs just for you, so pick a folder you own.'
    dd = norm(data_dir())
    if n.startswith(dd + os.sep) or dd.startswith(n + os.sep):
        return 'That folder overlaps the Ellis data folder. Choose another one.'
    if os.path.isfile(path):
        return 'A file with that name already exists.'
    has_ellis = os.path.isfile(os.path.join(path, EXE_NAME)) or os.path.isfile(os.path.join(path, MANIFEST))
    if not in_own_profile(path) and not has_ellis and not volume_has_permissions(path):
        # FAT and exFAT drives have no permissions at all: every account could replace the program files
        return ('That drive cannot keep other accounts on this PC from changing the program files. '
                'Choose a folder in your own user profile.')
    if os.path.isdir(path):
        entries = [e for e in os.listdir(path) if e.lower() not in (STAGING, OLD_FILES)]
        # MANIFEST: an install an earlier Setup left half-removed can be repaired by installing over it
        if entries and not os.path.isfile(os.path.join(path, EXE_NAME)) and not os.path.isfile(os.path.join(path, MANIFEST)):
            return 'That folder already has other files in it. Choose an empty or new folder.'
    return None


def nearest_existing(path):
    p = os.path.abspath(path)
    while p and not os.path.isdir(p):
        parent = os.path.dirname(p)
        if parent == p:
            return None
        p = parent
    return p


def free_bytes(path):
    p = nearest_existing(path)
    try:
        return shutil.disk_usage(p).free if p else 0
    except OSError:
        return 0


def in_own_profile(path):
    home = norm(os.path.expanduser('~'))
    return len(home) > 3 and norm(path).startswith(home + os.sep)


def volume_has_permissions(path):
    """True when the drive keeps per-file permissions (NTFS, ReFS)."""
    flags = wintypes.DWORD(0)
    k32.GetVolumeInformationW.argtypes = [wintypes.LPCWSTR, wintypes.LPWSTR, wintypes.DWORD, ctypes.c_void_p,
                                          ctypes.c_void_p, ctypes.POINTER(wintypes.DWORD), wintypes.LPWSTR, wintypes.DWORD]
    if not k32.GetVolumeInformationW(os.path.splitdrive(os.path.abspath(path))[0] + '\\', None, 0, None, None,
                                     ctypes.byref(flags), None, 0):
        return False
    return bool(flags.value & 0x8)                              # FILE_PERSISTENT_ACLS


def _sys32(name):
    return os.path.join(os.environ.get('SystemRoot', r'C:\Windows'), 'System32', name)


def current_user_sid():
    try:
        out = subprocess.run([_sys32('whoami.exe'), '/user', '/fo', 'csv', '/nh'], capture_output=True, text=True,
                             timeout=20, creationflags=0x08000000).stdout
        m = re.search(r'"(S-1-5-[\d-]+)"', out)
        return m.group(1) if m else None
    except (OSError, subprocess.SubprocessError):
        return None


def lock_down(folder):
    """Gives an install folder outside the user's profile permissions of its own: full control for this user, SYSTEM
    and Administrators, nothing inherited from the folder above. Inside the profile nothing is changed (Windows
    already keeps other accounts out). Returns False when the folder could not be protected."""
    if in_own_profile(folder):
        return True
    sid = current_user_sid()
    if not sid or not volume_has_permissions(folder):
        return False
    try:
        p = subprocess.run([_sys32('icacls.exe'), folder, '/inheritance:r', '/grant:r', f'*{sid}:(OI)(CI)F',
                            '*S-1-5-18:(OI)(CI)F', '*S-1-5-32-544:(OI)(CI)F'], capture_output=True, text=True,
                           timeout=60, creationflags=0x08000000)
        return p.returncode == 0
    except (OSError, subprocess.SubprocessError):
        return False


def can_write(path):
    p = nearest_existing(path)
    if not p:
        return False
    probe = os.path.join(p, '.ellis-write-test-%d' % os.getpid())
    try:
        with open(probe, 'w') as f:
            f.write('x')
        os.remove(probe)
        return True
    except OSError:
        return False


def tree_size(path):
    total = 0
    for root, _dirs, files in os.walk(path):
        for f in files:
            try:
                total += os.path.getsize(os.path.join(root, f))
            except OSError:
                pass
    return total


# ----------------------------------------------------------------------------- manifest
def write_manifest(folder, relpaths, version=VERSION):
    with open(os.path.join(folder, MANIFEST), 'w', encoding='utf-8') as f:
        f.write(f'# Ellis {version} - files written by Setup. uninstall.exe removes exactly these.\n')
        for r in sorted(relpaths):
            f.write(r + '\n')


def read_manifest(folder):
    """Returns (version or None, [relative paths]) or (None, None) if there is no manifest."""
    p = os.path.join(folder, MANIFEST)
    try:
        with open(p, encoding='utf-8') as f:
            lines = f.read().splitlines()
    except OSError:
        return None, None
    ver = None
    m = re.match(r'# Ellis ([\d.]+)', lines[0]) if lines else None
    if m:
        ver = m.group(1)
    rels = []
    for ln in lines[1:]:
        ln = ln.strip()
        if not ln or ln.startswith('#'):
            continue
        rel = os.path.normpath(ln)
        if rel[0] in '\\/' or os.path.isabs(rel) or rel.startswith('..') or ':' in rel:
            continue                    # never follow a path that leaves the install folder
        rels.append(rel)
    return ver, rels


def installed_version(folder):
    """Version of a Ellis install in folder, '?' if it is one but unknown, None if it is not."""
    if not os.path.isfile(os.path.join(folder, EXE_NAME)):
        return None
    ver, _ = read_manifest(folder)
    if ver:
        return ver
    e = read_uninstall_entry()
    if e and e.get('InstallLocation') and norm(e['InstallLocation']) == norm(folder):
        return e.get('DisplayVersion') or '?'
    return '?'


def is_newer(installed):
    """True when an installed version is newer than the one this Setup carries (an unknown one is not)."""
    try:
        return tuple(map(int, installed.split('.'))) > tuple(map(int, VERSION.split('.')))
    except (AttributeError, ValueError):
        return False


def other_install(folder):
    """The folder of the Ellis in the Apps entry when it is not the one about to be installed into, or None. There is one
    Apps entry, so a second copy would leave the first with no way to remove it: Setup moves Ellis instead."""
    import uninstall
    loc = (read_uninstall_entry() or {}).get('InstallLocation')
    try:
        if not loc or norm(loc) == norm(folder) or uninstall.refuse_reason(loc) or is_inside(folder, loc) or is_inside(loc, folder):
            return None
        if is_inside(sys.executable, loc) or (os.path.isdir(folder) and os.path.samefile(folder, loc)):
            return None
        return os.path.normpath(os.path.abspath(loc))
    except (OSError, ValueError, TypeError):
        return None


# ----------------------------------------------------------------------------- registry (HKCU only)
def old_install_folder():
    """Folder of this app installed under its previous name, or None. Only trusted when that folder still holds
    the old exe and its uninstaller."""
    import winreg
    try:
        with winreg.OpenKey(winreg.HKEY_CURRENT_USER, OLD_UNINSTALL_KEY) as k:
            folder = winreg.QueryValueEx(k, 'InstallLocation')[0]
    except OSError:
        return None
    if folder and os.path.isfile(os.path.join(folder, OLD_NAME + '.exe')) and os.path.isfile(os.path.join(folder, UNINSTALLER)):
        return folder
    return None


def retire_old_install(folder, wait_s=120):
    """Runs the previous version's own uninstaller in quiet mode (it keeps settings, logs and quarantine) and waits
    until its exe is gone. Returns True when it was removed."""
    import subprocess, time
    exe = os.path.join(folder, OLD_NAME + '.exe')
    try:
        subprocess.Popen([os.path.join(folder, UNINSTALLER), '--quiet'], cwd=os.environ.get('SystemRoot', 'C:\\Windows'), creationflags=NOWIN,
                         env=clean_env(), stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    except OSError as e:
        log('old uninstaller did not start:', repr(e))
        return False
    end = time.time() + wait_s
    while time.time() < end:
        if not os.path.exists(exe):
            return True
        time.sleep(0.5)
    return False

def read_uninstall_entry():
    import winreg
    try:
        with winreg.OpenKey(winreg.HKEY_CURRENT_USER, UNINSTALL_KEY) as k:
            out, i = {}, 0
            while True:
                try:
                    name, val, _t = winreg.EnumValue(k, i)
                except OSError:
                    break
                out[name] = val
                i += 1
            return out
    except OSError:
        return None


def write_uninstall_entry(folder, size_kb):
    import winreg
    un = os.path.join(folder, UNINSTALLER)
    vals = {
        'DisplayName': (winreg.REG_SZ, APP_NAME),
        'DisplayVersion': (winreg.REG_SZ, VERSION),
        'Publisher': (winreg.REG_SZ, PUBLISHER),
        'DisplayIcon': (winreg.REG_SZ, os.path.join(folder, EXE_NAME) + ',0'),
        'InstallLocation': (winreg.REG_SZ, folder),
        'UninstallString': (winreg.REG_SZ, f'"{un}"'),
        'QuietUninstallString': (winreg.REG_SZ, f'"{un}" --quiet'),
        'EstimatedSize': (winreg.REG_DWORD, int(size_kb)),
        'NoModify': (winreg.REG_DWORD, 1),
        'NoRepair': (winreg.REG_DWORD, 1),
        'InstallDate': (winreg.REG_SZ, time.strftime('%Y%m%d')),
        'URLInfoAbout': (winreg.REG_SZ, ''),
        'Comments': (winreg.REG_SZ, 'File-risk scanner, system checker and real-time watch'),
    }
    with winreg.CreateKeyEx(winreg.HKEY_CURRENT_USER, UNINSTALL_KEY, 0, winreg.KEY_SET_VALUE) as k:
        for name, (t, v) in vals.items():
            winreg.SetValueEx(k, name, 0, t, v)


def uninstall_entry_matches(folder):
    e = read_uninstall_entry()
    if not e:
        return False
    loc = e.get('InstallLocation')
    if loc:
        return norm(loc) == norm(folder)
    return norm(folder) in (e.get('UninstallString') or '').lower()


def delete_uninstall_entry():
    import winreg
    try:
        winreg.DeleteKey(winreg.HKEY_CURRENT_USER, UNINSTALL_KEY)
        return True
    except OSError:
        return False


def get_run_value(name=RUN_VALUE):
    import winreg
    try:
        with winreg.OpenKey(winreg.HKEY_CURRENT_USER, RUN_KEY) as k:
            return winreg.QueryValueEx(k, name)[0]
    except OSError:
        return None


def set_run(folder):
    import winreg
    cmd = f'"{os.path.join(folder, EXE_NAME)}" --tray'
    with winreg.CreateKeyEx(winreg.HKEY_CURRENT_USER, RUN_KEY, 0, winreg.KEY_SET_VALUE) as k:
        winreg.SetValueEx(k, RUN_VALUE, 0, winreg.REG_SZ, cmd)
        try:
            winreg.DeleteValue(k, OLD_RUN_VALUE)          # SPEC: the old Guardian value goes when this is set
        except OSError:
            pass


def remove_notification_sender():
    """Removes the 'Ellis' notification sender (HKCU\\Software\\Classes\\AppUserModelId\\Ellis.Protection)."""
    import winreg
    try:
        winreg.DeleteKey(winreg.HKEY_CURRENT_USER, r'Software\Classes\AppUserModelId\Ellis.Protection')
        return True
    except OSError:
        return False


def remove_explorer_menu_if_ours(folder):
    """Removes "Scan with Ellis" from Explorer's menus when it points at this install."""
    import winreg
    exe = norm(os.path.join(folder, EXE_NAME))
    removed = 0
    for k in (r'Software\Classes\*\shell\EllisScan', r'Software\Classes\Directory\shell\EllisScan',
              r'Software\Classes\Drive\shell\EllisScan'):
        try:
            with winreg.OpenKey(winreg.HKEY_CURRENT_USER, k + r'\command') as h:
                cmd = winreg.QueryValueEx(h, '')[0]
        except OSError:
            continue
        if exe not in str(cmd).lower().replace('/', '\\'):
            log('Explorer menu points elsewhere, left alone:', cmd)
            continue
        for sub in (k + r'\command', k):
            try:
                winreg.DeleteKey(winreg.HKEY_CURRENT_USER, sub)
            except OSError:
                pass
        removed += 1
    return removed


def remove_run_if_ours(folder):
    """Removes the Run value only when it points at this install's Ellis.exe."""
    import winreg
    v = get_run_value()
    if v is None:
        return False
    if norm(os.path.join(folder, EXE_NAME)) not in v.lower().replace('/', '\\'):
        log('Run value points elsewhere, left alone:', v)
        return False
    try:
        with winreg.OpenKey(winreg.HKEY_CURRENT_USER, RUN_KEY, 0, winreg.KEY_SET_VALUE) as k:
            winreg.DeleteValue(k, RUN_VALUE)
        return True
    except OSError:
        return False


# ----------------------------------------------------------------------------- child processes
def clean_env(extra=None):
    """Environment for launching another (PyInstaller-built) program from this frozen one."""
    env = {k: v for k, v in os.environ.items()
           if not k.upper().startswith(('_PYI_', '_MEIPASS', 'TCL_LIBRARY', 'TK_LIBRARY'))}
    env['PYINSTALLER_RESET_ENVIRONMENT'] = '1'
    if extra:
        env.update(extra)
    return env


def _reset_dll_dir():
    try:
        k32.SetDllDirectoryW(None)      # the onefile bootloader's DLL dir must not leak into children
    except Exception:
        pass


def launch_detached(args, cwd=None):
    _reset_dll_dir()
    return subprocess.Popen(args, cwd=cwd, env=clean_env(), creationflags=DETACHED, close_fds=True,
                            stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)


def system32():
    """Windows' own System32 folder, from Windows rather than from %SystemRoot%, which any program could change."""
    buf = ctypes.create_unicode_buffer(300)
    k32.GetSystemDirectoryW.argtypes = [wintypes.LPWSTR, wintypes.UINT]
    n = k32.GetSystemDirectoryW(buf, 300)
    return buf.value if 0 < n < 300 else os.path.join(os.environ.get('SystemRoot', r'C:\Windows'), 'System32')


def powershell(script, env=None, timeout=60):
    """Runs a hidden PowerShell script. Values go in through env (read as $env:NAME)."""
    _reset_dll_dir()
    exe = os.path.join(system32(), r'WindowsPowerShell\v1.0\powershell.exe')
    if not os.path.isfile(exe):      # never by bare name: that also searches the folder the installer runs from
        return -1, 'Windows PowerShell was not found'
    try:
        p = subprocess.run([exe, '-NoProfile', '-NonInteractive', '-ExecutionPolicy', 'Bypass', '-Command', script],
                           env=clean_env(env), creationflags=NOWIN, capture_output=True, timeout=timeout,
                           stdin=subprocess.DEVNULL)
        return p.returncode, (p.stdout or b'').decode('utf-8', 'replace') + (p.stderr or b'').decode('utf-8', 'replace')
    except (OSError, subprocess.TimeoutExpired) as e:
        return -1, str(e)


# ----------------------------------------------------------------------------- shortcuts
_PS_MAKE_LNK = r'''
$ErrorActionPreference = 'Stop'
$sh = New-Object -ComObject WScript.Shell
foreach ($p in ($env:PC_LNKS -split '\|')) {
  if (-not $p) { continue }
  $d = Split-Path -Parent $p
  if (-not (Test-Path -LiteralPath $d)) { New-Item -ItemType Directory -Path $d -Force | Out-Null }
  $l = $sh.CreateShortcut($p)
  $l.TargetPath = $env:PC_TARGET
  $l.WorkingDirectory = $env:PC_WD
  $l.IconLocation = $env:PC_ICON
  $l.Description = $env:PC_DESC
  $l.Save()
  'made ' + $p
}
'''

_PS_READ_LNK = r'''
$sh = New-Object -ComObject WScript.Shell
foreach ($p in ($env:PC_LNKS -split '\|')) {
  if ($p -and (Test-Path -LiteralPath $p)) { 'LNK|' + $p + '|' + $sh.CreateShortcut($p).TargetPath }
}
'''


def create_shortcuts(folder, lnk_paths):
    if not lnk_paths:
        return True
    exe = os.path.join(folder, EXE_NAME)
    rc, out = powershell(_PS_MAKE_LNK, {'PC_LNKS': '|'.join(lnk_paths), 'PC_TARGET': exe, 'PC_WD': folder,
                                        'PC_ICON': exe + ',0',
                                        'PC_DESC': 'Scan files, check Windows and watch for threats'})
    log('shortcuts rc', rc, out.strip())
    return rc == 0


def remove_shortcuts_if_ours(folder, lnk_paths):
    """Deletes .lnk files only when their target is inside this install folder."""
    present = [p for p in lnk_paths if os.path.isfile(p)]
    if not present:
        return []
    rc, out = powershell(_PS_READ_LNK, {'PC_LNKS': '|'.join(present)})
    removed = []
    for ln in out.splitlines():
        if not ln.startswith('LNK|'):
            continue
        _, p, target = ln.split('|', 2)
        if target and (is_inside(target, folder)):
            try:
                os.remove(p)
                removed.append(p)
            except OSError as e:
                log('could not remove shortcut', p, e)
        else:
            log('shortcut points elsewhere, left alone:', p, '->', target)
    return removed


# ----------------------------------------------------------------------------- processes
PROCESS_TERMINATE = 0x0001
PROCESS_QUERY_LIMITED_INFORMATION = 0x1000
SYNCHRONIZE = 0x00100000

k32.OpenProcess.restype = wintypes.HANDLE
k32.OpenProcess.argtypes = [wintypes.DWORD, wintypes.BOOL, wintypes.DWORD]
k32.CloseHandle.argtypes = [wintypes.HANDLE]
k32.QueryFullProcessImageNameW.argtypes = [wintypes.HANDLE, wintypes.DWORD, wintypes.LPWSTR, ctypes.POINTER(wintypes.DWORD)]
k32.TerminateProcess.argtypes = [wintypes.HANDLE, wintypes.UINT]
k32.WaitForSingleObject.argtypes = [wintypes.HANDLE, wintypes.DWORD]
k32.K32EnumProcesses.argtypes = [ctypes.POINTER(wintypes.DWORD), wintypes.DWORD, ctypes.POINTER(wintypes.DWORD)]


def _image_path(pid):
    h = k32.OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, False, pid)
    if not h:
        return None
    try:
        buf = ctypes.create_unicode_buffer(32768)
        n = wintypes.DWORD(32768)
        if k32.QueryFullProcessImageNameW(h, 0, buf, ctypes.byref(n)):
            return buf.value
    finally:
        k32.CloseHandle(h)
    return None


def find_running(folder, exe=EXE_NAME):
    """PIDs whose image is exactly <folder>\\<exe>."""
    want = norm(os.path.join(folder, exe))
    arr = (wintypes.DWORD * 8192)()
    got = wintypes.DWORD()
    if not k32.K32EnumProcesses(arr, ctypes.sizeof(arr), ctypes.byref(got)):
        return []
    pids = []
    me = os.getpid()
    for pid in arr[:got.value // ctypes.sizeof(wintypes.DWORD)]:
        if pid in (0, 4, me):
            continue
        p = _image_path(pid)
        if p and norm(p) == want:
            pids.append(pid)
    return pids


def terminate_running(folder, exe=EXE_NAME, wait_ms=5000):
    """Ends only <folder>\\<exe> processes. Returns True when none are left."""
    for pid in find_running(folder, exe):
        h = k32.OpenProcess(PROCESS_TERMINATE | SYNCHRONIZE | PROCESS_QUERY_LIMITED_INFORMATION, False, pid)
        if not h:
            continue
        try:
            p = _image_path(pid)                    # re-check right before acting
            if p and norm(p) == norm(os.path.join(folder, exe)):
                log('ending', exe, 'pid', pid)
                k32.TerminateProcess(h, 0)
                k32.WaitForSingleObject(h, wait_ms)
        finally:
            k32.CloseHandle(h)
    return not find_running(folder, exe)


def wait_for_pid(pid, ms):
    h = k32.OpenProcess(SYNCHRONIZE, False, pid)
    if h:
        k32.WaitForSingleObject(h, ms)
        k32.CloseHandle(h)


# ----------------------------------------------------------------------------- misc Windows
def webview2_installed():
    import winreg
    rt = '{F3017226-FE2A-4295-8BDF-00C3A9A7E4C5}'
    for hive, path in ((winreg.HKEY_LOCAL_MACHINE, rf'SOFTWARE\WOW6432Node\Microsoft\EdgeUpdate\Clients\{rt}'),
                       (winreg.HKEY_LOCAL_MACHINE, rf'SOFTWARE\Microsoft\EdgeUpdate\Clients\{rt}'),
                       (winreg.HKEY_CURRENT_USER, rf'SOFTWARE\Microsoft\EdgeUpdate\Clients\{rt}')):
        try:
            with winreg.OpenKey(hive, path) as k:
                v = winreg.QueryValueEx(k, 'pv')[0]
                if v and v != '0.0.0.0':
                    return True
        except OSError:
            pass
    return False


MB_OK, MB_YESNO, MB_ICONERROR, MB_ICONWARN, MB_ICONINFO, MB_ICONQUESTION = 0, 4, 0x10, 0x30, 0x40, 0x20
IDYES = 6


def message_box(text, title='Ellis', flags=MB_OK | MB_ICONINFO):
    return u32.MessageBoxW(None, text, title, flags | 0x00010000)   # MB_SETFOREGROUND


def single_instance(name):
    """Holds a named mutex for the life of the process. Returns False if another copy has it."""
    k32.CreateMutexW.restype = wintypes.HANDLE
    h = k32.CreateMutexW(None, False, 'Local\\' + name)
    globals()['_mutex_' + name] = h
    return ctypes.get_last_error() != 183           # ERROR_ALREADY_EXISTS


def set_app_id(app_id):
    try:
        shell32.SetCurrentProcessExplicitAppUserModelID(ctypes.c_wchar_p(app_id))
    except Exception:
        pass


def fmt_size(n):
    if n >= 1024 ** 3:
        return f'{n / 1024 ** 3:.1f} GB'
    if n >= 1024 ** 2:
        return f'{n / 1024 ** 2:.0f} MB'
    return f'{max(1, n // 1024)} KB'


def system_dark():
    import winreg
    try:
        with winreg.OpenKey(winreg.HKEY_CURRENT_USER, r'Software\Microsoft\Windows\CurrentVersion\Themes\Personalize') as k:
            return winreg.QueryValueEx(k, 'AppsUseLightTheme')[0] == 0
    except OSError:
        return False


def dark_title_bar(window):
    """Matches the native title bar to a dark system theme (Windows 10 2004+ / 11)."""
    try:
        import ctypes
        hwnd = window.native.Handle.ToInt64()
        val = ctypes.c_int(1)
        ctypes.windll.dwmapi.DwmSetWindowAttribute(ctypes.c_void_p(hwnd), 20, ctypes.byref(val), 4)
    except Exception as e:  # noqa: BLE001
        log('title bar theme skipped', repr(e))
