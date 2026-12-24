# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Riza Karlsen
"""Ellis system checks: what is running, what is talking to the internet, what starts automatically,
browser extensions, drivers, ClickFix traces and Windows security settings. Read-only."""
import os, re, json, glob, time, ctypes, hashlib, socket, struct, subprocess, winreg
from ctypes import wintypes
from itertools import islice
import engine as E

HKCU, HKLM = winreg.HKEY_CURRENT_USER, winreg.HKEY_LOCAL_MACHINE
W64, W32 = winreg.KEY_WOW64_64KEY, winreg.KEY_WOW64_32KEY
WINDIR = os.environ.get('SystemRoot', r'C:\Windows').lower()
APPDATA = os.environ.get('APPDATA', '')
LOCAL = os.environ.get('LOCALAPPDATA', '')


def finding(area, level, title, detail='', path='', fix=''):
    return {'area': area, 'level': level, 'title': title, 'detail': detail, 'path': path, 'fix': fix}


# ----------------------------------------------------------------------------- registry helpers
class RegValues(dict):
    """The values of a registry key. Windows takes 'taskman' and 'Taskman' for the same name, so get() and [] do too."""
    def __missing__(self, name):
        for n, v in self.items():
            if n.lower() == name.lower():
                return v
        raise KeyError(name)

    def get(self, name, default=None):
        try:
            return self[name]
        except KeyError:
            return default


def reg_values(hive, sub, flag=0):
    out = RegValues()
    try:
        with winreg.OpenKey(hive, sub, 0, winreg.KEY_READ | flag) as k:
            i = 0
            while True:
                try:
                    n, v, t = winreg.EnumValue(k, i)
                except OSError:
                    break
                out[n] = v
                i += 1
    except OSError:
        pass
    return out


def reg_subkeys(hive, sub, flag=0):
    out = []
    try:
        with winreg.OpenKey(hive, sub, 0, winreg.KEY_READ | flag) as k:
            i = 0
            while True:
                try:
                    out.append(winreg.EnumKey(k, i))
                except OSError:
                    break
                i += 1
    except OSError:
        pass
    return out


def reg_get(hive, sub, name, default=None, flag=0):
    try:
        with winreg.OpenKey(hive, sub, 0, winreg.KEY_READ | flag) as k:
            return winreg.QueryValueEx(k, name)[0]
    except OSError:
        return default


# Windows' own tools that run a script, a library or another command named after them.
_HOSTS = ('rundll32', 'regsvr32', 'wscript', 'cscript', 'mshta', 'powershell', 'pwsh', 'cmd', 'conhost')
# Language runtimes. Many programs bring one along, properly signed, and what they do is in the script it is given.
_RUNTIMES = re.compile(r'(python|pypy|node|java|autoit|autohotkey|ruby|perl|php|lua|bun|deno|electron)[\w.-]*$|pyw?$')
_HOST_CMD = re.compile(r'(' + '|'.join(_HOSTS) + r')(?=\s|$)', re.I)
_PROGRAM_CMD = re.compile(r'(.+?\.(?:exe|bat|cmd|com|ps1|vbs|js|dll|scr|lnk|hta|msi))(?![\w\\]|\.\w)', re.I)
# The start of a path on a drive (C:\ or C:/, but not the end of https://), and a whole one that ends like a script or
# program. A path never runs on into the next one, so a long line is read once.
_DRIVE = re.compile(r'[a-z]:\\|(?<![a-z])[a-z]:/(?!/)', re.I)
_FILE_ARG = re.compile(r'(?:' + _DRIVE.pattern + r')(?:[^",:]|:(?![\\/]))+?\.(?:dll|ocx|cpl|vbs|vbe|js|jse|mjs|cjs|wsf|wsh|hta|'
                       r'sct|ps1|psm1|bat|cmd|exe|scr|msi|py|pyw|jar)(?![\w\\]|\.\w)', re.I)
# cmd.exe told to delete something: updaters clean up after themselves this way at the next start
_TIDY = re.compile(r'(?:^|[\s"&|(])(?:del|erase|rd|rmdir)\s', re.I)
_UNREAD = re.compile(r'[?\ufffd]')                   # no file name can hold these: letters Windows could not print
_CODE_EXT = E.EXEC | E.SCRIPT | set('cjs pyc rb pl php lua au3 a3x ahk'.split())
_ADDED_ENDINGS = ('.pif', '.com', '.exe', '.bat', '.lnk', '.cmd')       # what Windows tries for a name without one


def _stem(path):
    n = re.split(r'[\\/]', path.lower())[-1]
    return n[:-4] if n.endswith('.exe') else n


def _split_cmd(cmd):
    """(the program a command line starts, the rest of the line)."""
    c = os.path.expandvars(str(cmd or '')).strip()
    quoted = re.match(r'"([^"]+)"', c)
    m = quoted or _HOST_CMD.match(c) or _PROGRAM_CMD.match(c) or re.match(r'([^ ]*)', c)
    p, rest = m.group(1), c[m.end():]
    if _drive_path(p) and not os.path.isfile(p):
        return _as_started([(p, rest)] if quoted else
                           [(c[:x.start()], c[x.start():]) for x in islice(re.finditer(r'[\s"]|$', c[:1024]), 32)]) or (p, rest)
    return p, rest


def _drive_path(p):
    return local_path(p.removeprefix('\\\\?\\'))


def _as_started(splits):
    """The first (program, rest) that Windows finds a file for, or None. It completes a name without an ending
    (C:\\x\\tool starts tool.exe), and without quotation marks it tries the line up to one space after the other."""
    for p, rest in splits:
        if _drive_path(p):
            for end in ('',) + _ADDED_ENDINGS:
                if os.path.isfile(p + end):
                    return p + end, rest
    return None


def local_path(p):
    """p as a plain path on a drive of this PC, or '' for anything else. Merely opening a file on somebody else's
    network share can hand them the Windows login."""
    p = os.path.normpath(p) if isinstance(p, str) and p and '\0' not in p else ''
    return p if re.match(r'[a-z]:\\', p, re.I) and k32.GetDriveTypeW(ctypes.c_wchar_p(p[:3])) != 4 else ''


def target_of(cmd):
    """Best-effort path of the program a command line starts, or of the script or library that one of Windows' own
    tools is told to run."""
    if not cmd:
        return ''
    p, rest = _split_cmd(cmd)
    if _stem(p) in _HOSTS and not (os.path.isabs(p) and E.user_writable(p)):    # a copy in a user folder is looked at itself
        tool, tidy = '', _stem(p) == 'cmd' and _TIDY.search(rest)
        for m in _FILE_ARG.finditer(rest):
            if tidy and not os.path.isfile(m.group(0)):         # deleted already, so not a program that is missing
                continue
            if _stem(m.group(0)) not in _HOSTS:
                return m.group(0)
            tool = tool or m.group(0)
        if tool:
            return tool
    if not os.path.isabs(p):
        for d in (os.path.join(WINDIR, 'system32'), WINDIR):
            q = os.path.join(d, p if p.lower().endswith('.exe') else p + '.exe')
            if os.path.isfile(q):
                return q
    return p


def _commands(where, cmd):
    """The commands of a start-up entry, for the kinds of entry that can name several: the actions of a scheduled task
    (scheduled_tasks joins them with "; "), and the lists in Winlogon, AppInit_DLLs and Load/Run. The entry read as one
    command comes first, as before: a file name may hold these marks itself."""
    cmd = str(cmd or '')
    parts = []
    if where.startswith('Scheduled task'):
        parts = cmd.split('; ')
    elif where.startswith('Winlogon'):
        parts = cmd.split(',')
    elif where.startswith(('AppInit_DLLs', 'Windows Load/Run')):
        parts = re.findall(r'"[^"]*"|[^\s,"]+', cmd)
    return [p for p in dict.fromkeys([cmd] + [x.strip() for x in parts]) if p]


def targets_of(where, cmd):
    """Every program a start-up entry starts."""
    found = [t for t in map(target_of, _commands(where, cmd)) if t]
    if len(set(found)) > 1 and not os.path.isfile(found[0]):
        del found[0]                                    # it was a list after all, so this is no name of a file
    return list(dict.fromkeys(found))


def named_files(cmd, most=8):
    """Files on this PC that a command line names after its program: the script behind node.exe, the library behind
    rundll32.exe. A runtime runs a file of any name; for other programs only scripts and programs count.
    A script whose path came with unreadable letters is listed too, so that it can be reported."""
    p, rest = _split_cmd(cmd)
    rest = rest[:32768]                                 # Windows starts no longer command
    any_name = _stem(p) in _HOSTS or _RUNTIMES.match(_stem(p))
    found = [m.group(0) for m in _FILE_ARG.finditer(rest)]
    for t in re.findall(r'(?:"[^"]*"|[^\s"])+', rest):
        t = t.replace('"', '')
        d = _DRIVE.search(t)
        if d:
            t = t[d.start():]
            found += [t] + re.split(r"[;,']", t)
    out, seen = [], set()
    for x in found:
        x = local_path(x)
        if x and x.lower() not in seen:
            seen.add(x.lower())
            code = E.ext_of(x) in _CODE_EXT
            if (any_name or code) and os.path.isfile(x) or code and _UNREAD.search(x):
                out.append(x)
                if len(out) >= most:
                    break
    return out


def startup_files(cmd, where=''):
    """What to look at for a start-up entry: its programs first, then the files they are told to run."""
    if where == 'Startup folder':
        return [cmd]
    out = {}
    for f in targets_of(where, cmd) + [f for c in _commands(where, cmd)[:64] for f in named_files(c)]:
        out.setdefault(os.path.normpath(f).lower(), f)
    return list(out.values())


def lolbin_cmd(cmd):
    c = (cmd or '')[:8192].lower()
    return bool(re.search(r'(powershell|pwsh|mshta|wscript|cscript|rundll32|regsvr32|cmd(\.exe)?"?\s*/c|certutil|bitsadmin|'
                          r'curl(\.exe)?\s|msiexec[^\n]{0,400}https?:)', c))


# ----------------------------------------------------------------------------- processes (pure ctypes, no PowerShell)
k32 = ctypes.WinDLL('kernel32', use_last_error=True)
ntdll = ctypes.WinDLL('ntdll')


class PROCESSENTRY32W(ctypes.Structure):
    _fields_ = [('dwSize', wintypes.DWORD), ('cntUsage', wintypes.DWORD), ('th32ProcessID', wintypes.DWORD),
                ('th32DefaultHeapID', ctypes.c_size_t), ('th32ModuleID', wintypes.DWORD), ('cntThreads', wintypes.DWORD),
                ('th32ParentProcessID', wintypes.DWORD), ('pcPriClassBase', ctypes.c_long), ('dwFlags', wintypes.DWORD),
                ('szExeFile', ctypes.c_wchar * 260)]


k32.CreateToolhelp32Snapshot.restype = wintypes.HANDLE
k32.OpenProcess.restype = wintypes.HANDLE
k32.QueryFullProcessImageNameW.argtypes = [wintypes.HANDLE, wintypes.DWORD, wintypes.LPWSTR, ctypes.POINTER(wintypes.DWORD)]
k32.CloseHandle.argtypes = [wintypes.HANDLE]
ntdll.NtQueryInformationProcess.argtypes = [wintypes.HANDLE, ctypes.c_ulong, ctypes.c_void_p, ctypes.c_ulong,
                                            ctypes.POINTER(ctypes.c_ulong)]


# The same calls for CommandWatch, made while keeping Python's lock (PyDLL). Each takes some microseconds, but a thread
# that gives the lock away waits up to 5 ms to get it back while a scan is running, and a tool that is gone after 20 ms
# would be gone before all its questions were asked.
_k32q, _ntq = ctypes.PyDLL('kernel32'), ctypes.PyDLL('ntdll')
_k32q.OpenProcess.restype = wintypes.HANDLE
_k32q.QueryFullProcessImageNameW.argtypes = k32.QueryFullProcessImageNameW.argtypes
_k32q.CloseHandle.argtypes = k32.CloseHandle.argtypes
_ntq.NtQueryInformationProcess.argtypes = ntdll.NtQueryInformationProcess.argtypes
_pids = (wintypes.DWORD * 8192)()


def pid_list():
    """The numbers of the programs running now, in Windows' order. For one thread only (CommandWatch)."""
    got = wintypes.DWORD()
    if not _k32q.K32EnumProcesses(_pids, ctypes.sizeof(_pids), ctypes.byref(got)):
        raise ctypes.WinError()
    return _pids[:got.value // 4]


def proc_path_cmd(pid, want_cmd=True):
    h = k32.OpenProcess(0x1000, False, pid)          # PROCESS_QUERY_LIMITED_INFORMATION
    if not h:
        return '', ''
    try:
        return _path_cmd(h, want_cmd)
    finally:
        k32.CloseHandle(h)


def _path_cmd(h, want_cmd, k32=k32, ntdll=ntdll):
    path = ''
    for size in (1024, 32768):                        # the long one only for a path that needs it
        buf, n = ctypes.create_unicode_buffer(size), wintypes.DWORD(size)
        if k32.QueryFullProcessImageNameW(h, 0, buf, ctypes.byref(n)):
            path = buf.value
            break
    cmd = ''
    if want_cmd:
        need = ctypes.c_ulong(0)
        ntdll.NtQueryInformationProcess(h, 60, None, 0, ctypes.byref(need))         # ProcessCommandLineInformation
        if 0 < need.value < 70000:                     # 32,766 letters and what Windows puts around them
            b = ctypes.create_string_buffer(need.value)
            if ntdll.NtQueryInformationProcess(h, 60, b, need, ctypes.byref(need)) == 0:
                ln = struct.unpack_from('<H', b.raw, 0)[0]
                ptr = struct.unpack_from('<Q', b.raw, 8)[0]
                if ptr and ln:
                    cmd = ctypes.wstring_at(ptr, ln // 2)
    return path, cmd


class _BASIC(ctypes.Structure):                     # PROCESS_BASIC_INFORMATION
    _fields_ = [('status', ctypes.c_size_t), ('peb', ctypes.c_size_t), ('affinity', ctypes.c_size_t),
                ('priority', ctypes.c_size_t), ('pid', ctypes.c_size_t), ('ppid', ctypes.c_size_t)]


def proc_facts(pid, want_cmd=True):
    """{pid, ppid, name, path, cmd, born} of one running process, or None when it is gone or Windows does not let Ellis
    look. Much cheaper than the full list, and asked in one go: the program may only live for some milliseconds."""
    h = _k32q.OpenProcess(0x1000, False, pid)
    if not h:
        return None
    try:
        path, cmd = _path_cmd(h, want_cmd, _k32q, _ntq)
        b, n = _BASIC(), ctypes.c_ulong(0)
        ok = _ntq.NtQueryInformationProcess(h, 0, ctypes.byref(b), ctypes.sizeof(b), ctypes.byref(n)) == 0
        return {'pid': pid, 'ppid': b.ppid if ok else 0, 'name': os.path.basename(path), 'path': path, 'cmd': cmd,
                'born': _born(h, _k32q)}
    finally:
        _k32q.CloseHandle(h)


def proc_parents(p, depth=8):
    """{pid: facts} of the programs that started p, from its direct parent upwards, as they are now. A parent that was
    created after its child is not its parent: that one ended and its number was given to another program."""
    out = {}
    for _ in range(depth):
        q = proc_facts(p['ppid'], want_cmd=False) if p['ppid'] not in (0, 4) and p['ppid'] not in out else None
        if not q or not q['name'] or (q['born'] or 0) > (p['born'] or q['born'] or 0):
            break
        out[q['pid']] = p = q
    return out


def list_processes(want_cmd=True, want_path=True):
    """Running processes by PID. want_path=False skips opening each process (names and parents only): much cheaper."""
    snap = k32.CreateToolhelp32Snapshot(0x2, 0)
    procs = {}
    if not snap or snap == wintypes.HANDLE(-1).value:
        return procs
    try:
        pe = PROCESSENTRY32W()
        pe.dwSize = ctypes.sizeof(PROCESSENTRY32W)
        ok = k32.Process32FirstW(snap, ctypes.byref(pe))
        while ok:
            pid = pe.th32ProcessID
            path, cmd = proc_path_cmd(pid, want_cmd) if pid > 4 and want_path else ('', '')
            procs[pid] = {'pid': pid, 'ppid': pe.th32ParentProcessID, 'name': pe.szExeFile, 'path': path, 'cmd': cmd}
            ok = k32.Process32NextW(snap, ctypes.byref(pe))
    finally:
        k32.CloseHandle(snap)
    return procs


SYS_HOME = {  # where real copies of commonly imitated Windows programs live
    'svchost.exe': ('system32', 'syswow64'), 'lsass.exe': ('system32',), 'csrss.exe': ('system32',),
    'winlogon.exe': ('system32',), 'services.exe': ('system32',), 'smss.exe': ('system32',),
    'wininit.exe': ('system32',), 'dllhost.exe': ('system32', 'syswow64'), 'rundll32.exe': ('system32', 'syswow64'),
    'conhost.exe': ('system32',), 'taskhostw.exe': ('system32',), 'spoolsv.exe': ('system32',),
    'runtimebroker.exe': ('system32',), 'sihost.exe': ('system32',), 'ctfmon.exe': ('system32', 'syswow64'),
    'dwm.exe': ('system32',), 'explorer.exe': ('',), 'regsvr32.exe': ('system32', 'syswow64'),
    'powershell.exe': ('system32\\windowspowershell\\v1.0', 'syswow64\\windowspowershell\\v1.0'),
    'cmd.exe': ('system32', 'syswow64'), 'mshta.exe': ('system32', 'syswow64'),
}
OFFICE_APPS = ('winword.exe', 'excel.exe', 'powerpnt.exe', 'outlook.exe', 'onenote.exe', 'msaccess.exe',
               'mspub.exe', 'acrord32.exe', 'acrobat.exe')
SCRIPT_HOSTS = ('powershell.exe', 'pwsh.exe', 'cmd.exe', 'wscript.exe', 'cscript.exe', 'mshta.exe', 'rundll32.exe',
                'regsvr32.exe', 'certutil.exe', 'bitsadmin.exe', 'msbuild.exe', 'installutil.exe',
                # Windows tools attackers borrow to download or run code (LOLBins); their command lines are checked too
                'curl.exe', 'msiexec.exe', 'wmic.exe', 'cmstp.exe', 'hh.exe', 'forfiles.exe', 'odbcconf.exe',
                'msxsl.exe', 'mavinject.exe', 'finger.exe', 'regasm.exe', 'regsvcs.exe', 'esentutl.exe', 'pcalua.exe',
                'schtasks.exe')


def lev1(a, b):
    """True when two names differ by exactly one edit."""
    if a == b or abs(len(a) - len(b)) > 1:
        return False
    if len(a) == len(b):
        return sum(x != y for x, y in zip(a, b)) == 1 or any(a[:i] + a[i + 1] + a[i] + a[i + 2:] == b for i in range(len(a) - 1))
    s, l = (a, b) if len(a) < len(b) else (b, a)
    return any(l[:i] + l[i + 1:] == s for i in range(len(l)))


# ----------------------------------------------------------------------------- where did a process come from?
# Walks the parent chain (guarding against Windows reusing the PID of a parent that has exited) and checks the
# Authenticode signature of the program that really started it, skipping shells in between (cmd -> powershell).
# Programs signed by a publisher the user lists in the trusted_launchers setting lower a "suspicious command" alert
# from medium to info. The list is empty unless the user fills it in: Ellis trusts no launcher by itself.
# Path-based alerts (wrong place, look-alike names) and anything rated high or critical are never lowered.
TRUSTED_LAUNCH_SIGNERS = frozenset()            # casefolded signer names, set by set_trusted_launchers()


def parse_launchers(text):
    """Signer names from the trusted_launchers setting: one per line, or separated by ';' (a signer name can contain
    a comma, as in "Example, Inc."). Returns None if the text isn't a valid list."""
    if not isinstance(text, str) or len(text) > 512:
        return None
    names = [n.strip() for n in re.split(r'[;\r\n]+', text) if n.strip()]
    if len(names) > 10 or any(len(n) > 100 or not n.isprintable() for n in names):
        return None
    return names


def set_trusted_launchers(text):
    global TRUSTED_LAUNCH_SIGNERS
    TRUSTED_LAUNCH_SIGNERS = frozenset(n.casefold() for n in (parse_launchers(text) or ()))
# What the exemption above never covers, whoever the launcher appears to be. The parent of a process can be faked,
# and an AI assistant can be talked into running something by text it reads, so "started by a trusted developer
# tool" only excuses what developer tools ordinarily do (fetch and run an installer, run an encoded or hidden
# command, register a task). A command that tampers with antivirus, deletes backups, goes after saved logins or
# sessions, sends data to a chat bot, adds a user or wipes event logs is shown at its real level.
NEVER_LOWERED = tuple(E.SCRIPT_RULES[i][1] for i in (2, 4, 6, 7, 8, 12, 13, 15)) + (
    E.COMMAND_RULES[0][1], E.COMMAND_RULES[1][1],
    'the disguise hides commands', 'heavily disguised code')
PASS_THROUGH = {'cmd.exe', 'powershell.exe', 'pwsh.exe', 'conhost.exe', 'bash.exe', 'sh.exe', 'wsl.exe', 'openconsole.exe'}


class _FILETIME(ctypes.Structure):
    _fields_ = [('lo', wintypes.DWORD), ('hi', wintypes.DWORD)]


def proc_created(pid):
    """Creation time of a process (100 ns units), or None."""
    h = k32.OpenProcess(0x1000, False, pid)
    if not h:
        return None
    try:
        return _born(h)
    finally:
        k32.CloseHandle(h)


def _born(h, k32=k32):
    c, e, kt, ut = _FILETIME(), _FILETIME(), _FILETIME(), _FILETIME()
    if k32.GetProcessTimes(wintypes.HANDLE(h), ctypes.byref(c), ctypes.byref(e), ctypes.byref(kt), ctypes.byref(ut)):
        return (c.hi << 32) | c.lo
    return None


class _GUID(ctypes.Structure):
    _fields_ = [('a', wintypes.DWORD), ('b', wintypes.WORD), ('c', wintypes.WORD), ('d', ctypes.c_ubyte * 8)]


class _WTFILE(ctypes.Structure):
    _fields_ = [('cbStruct', wintypes.DWORD), ('pcwszFilePath', wintypes.LPCWSTR), ('hFile', wintypes.HANDLE),
                ('pgKnownSubject', ctypes.c_void_p)]


class _WTDATA(ctypes.Structure):
    _fields_ = [('cbStruct', wintypes.DWORD), ('pPolicyCallbackData', ctypes.c_void_p), ('pSIPClientData', ctypes.c_void_p),
                ('dwUIChoice', wintypes.DWORD), ('fdwRevocationChecks', wintypes.DWORD), ('dwUnionChoice', wintypes.DWORD),
                ('pFile', ctypes.POINTER(_WTFILE)), ('dwStateAction', wintypes.DWORD), ('hWVTStateData', wintypes.HANDLE),
                ('pwszURLReference', wintypes.LPWSTR), ('dwProvFlags', wintypes.DWORD), ('dwUIContext', wintypes.DWORD),
                ('pSignatureSettings', ctypes.c_void_p)]


_VERIFY_V2 = _GUID(0x00AAC56B, 0xCD44, 0x11D0, (ctypes.c_ubyte * 8)(0x8C, 0xC2, 0x00, 0xC0, 0x4F, 0xC2, 0x95, 0xEE))
_sig_cache = {}


def embedded_signer(path):
    """Publisher name if the file carries a valid embedded Authenticode signature, else ''. Offline, no PowerShell.
    Cached per path + size + modified time, so each launcher is verified once."""
    try:
        st = os.stat(path)
    except OSError:
        return ''
    key = (path.lower(), st.st_size, st.st_mtime_ns)
    if key in _sig_cache:
        return _sig_cache[key]
    name = ''
    try:
        wt, c32 = ctypes.WinDLL('wintrust'), ctypes.WinDLL('crypt32')
        wt.WinVerifyTrust.argtypes = [wintypes.HANDLE, ctypes.POINTER(_GUID), ctypes.POINTER(_WTDATA)]
        wt.WinVerifyTrust.restype = ctypes.c_long
        wt.WTHelperProvDataFromStateData.argtypes = [wintypes.HANDLE]
        wt.WTHelperProvDataFromStateData.restype = ctypes.c_void_p
        wt.WTHelperGetProvSignerFromChain.argtypes = [ctypes.c_void_p, wintypes.DWORD, wintypes.BOOL, wintypes.DWORD]
        wt.WTHelperGetProvSignerFromChain.restype = ctypes.c_void_p
        wt.WTHelperGetProvCertFromChain.argtypes = [ctypes.c_void_p, wintypes.DWORD]
        wt.WTHelperGetProvCertFromChain.restype = ctypes.c_void_p
        c32.CertGetNameStringW.argtypes = [ctypes.c_void_p, wintypes.DWORD, wintypes.DWORD, ctypes.c_void_p, wintypes.LPWSTR, wintypes.DWORD]
        fi = _WTFILE(ctypes.sizeof(_WTFILE), path, None, None)
        wd = _WTDATA()
        wd.cbStruct = ctypes.sizeof(_WTDATA)
        wd.dwUIChoice, wd.fdwRevocationChecks, wd.dwUnionChoice = 2, 0, 1      # no UI, no revocation, file
        wd.pFile = ctypes.pointer(fi)
        wd.dwStateAction = 1                                                  # verify
        wd.dwProvFlags = 0x1000 | 0x10                                        # cache-only URL retrieval, no revocation
        ok = wt.WinVerifyTrust(None, ctypes.byref(_VERIFY_V2), ctypes.byref(wd)) == 0
        try:
            if ok:
                pd = wt.WTHelperProvDataFromStateData(wd.hWVTStateData)
                sg = wt.WTHelperGetProvSignerFromChain(pd, 0, False, 0) if pd else None
                pc = wt.WTHelperGetProvCertFromChain(sg, 0) if sg else None
                cert = ctypes.c_void_p.from_address(pc + ctypes.sizeof(ctypes.c_void_p)).value if pc else None
                if cert:
                    buf = ctypes.create_unicode_buffer(512)
                    c32.CertGetNameStringW(cert, 4, 0, None, buf, 512)            # CERT_NAME_SIMPLE_DISPLAY_TYPE
                    name = buf.value
        finally:
            wd.dwStateAction = 2                                              # close
            wt.WinVerifyTrust(None, ctypes.byref(_VERIFY_V2), ctypes.byref(wd))
    except Exception:
        name = ''
    _sig_cache[key] = name
    return name


def ancestry(p, procs, depth=8):
    """[{pid, name, path}] from the direct parent upwards. Stops where a parent has exited and its PID was reused."""
    out, cur = [], p
    born = p.get('born') or proc_created(p['pid'])          # (it may have ended since it was noticed)
    for _ in range(depth):
        par = procs.get(cur.get('ppid'))
        if not par or par['pid'] in (0, 4, cur['pid']):
            break
        pb = par.get('born') or proc_created(par['pid'])
        if born is not None and pb is not None and pb > born:
            break                                       # "parent" started after the child: PID reuse, chain ends here
        path = par.get('path') or proc_path_cmd(par['pid'], want_cmd=False)[0]
        out.append({'pid': par['pid'], 'name': par['name'], 'path': path})
        cur, born = par, pb
    return out


def launcher(p, procs):
    """The program that really started p: the first parent that is not a shell. Returns (info, chain_text)."""
    chain = ancestry(p, procs)
    idx = next((i for i, a in enumerate(chain) if a['name'].lower() not in PASS_THROUGH), None)
    first = None
    if idx is not None:
        a = chain[idx]
        first = dict(a, signer=embedded_signer(a['path']) if a['path'] else '', is_self=a['pid'] == os.getpid())
        chain = chain[:idx + 1]
    steps = [f"{a['name']} (PID {a['pid']})" for a in reversed(chain)]
    text = ' -> '.join(steps + [f"{p['name']} (PID {p['pid']})"]) if steps else f"parent {p.get('ppid')} has already exited"
    if first:
        text += f"\nStarted by: {first['path'] or first['name']}  [" + (f"signed by {first['signer']}" if first['signer'] else 'not verified') + ']'
    return first, text


def starter(who):
    """The program that started a command, for remembering it: its path, or its name when Windows does not show the path.
    Numbers do not count, as many programs have their version, or a new temporary number, in their folder."""
    *folder, name = os.path.normcase((who or {}).get('path') or (who or {}).get('name') or '').split('\\')
    return '\\'.join(['#' if re.search(r'\d', x) else x for x in folder] + [re.sub(r'\d+', '#', name)])


# The shells a command line begins with: "cmd /c powershell X" and the "powershell X" it starts are one command
_SHELL_START = re.compile(r'[\s"]*(?:"(?![^"]*\.\w+\s)[a-z]:\\[^"<>|&,;=]*\\(?:cmd|powershell|pwsh)(?:\.exe)?"'
                          r'|(?:[^\s"<>|&,;=]*\\)?(?:cmd|powershell|pwsh)(?:\.exe)?(?=[\s"]|$)|/[a-z](?::\w+)?(?=[\s"]|$))', re.I)


def command_kind(cmd, who, day=''):
    """What a command is remembered by: a fingerprint of the exact text PowerShell runs, of what else is on the line (or of the
    whole line as it stands, when Ellis could not read all of it) and of the program that started it. day: for one that is to be
    told again the next day."""
    if E.read_in_full(cmd):
        rest = E.beside(cmd)
        while m := _SHELL_START.match(rest):
            rest = rest[m.end():]
        texts = E.said(cmd)[0] + [' '.join(rest.replace('"', ' ').split())]
    else:
        texts = [cmd]
    return hashlib.sha256('\0'.join([day, starter(who)] + texts).encode('utf-8', 'surrogatepass')).hexdigest()[:32]


def check_process(p, procs):
    """Fast, rule-based check of one running process (no file reading)."""
    out = []
    name, path, cmd = p['name'].lower(), (p['path'] or '').lower(), p['cmd'] or ''
    if name in SYS_HOME and path:
        homes = [os.path.join(WINDIR, h).rstrip('\\') for h in SYS_HOME[name]]
        if os.path.dirname(path) not in homes and not path.startswith(os.path.join(WINDIR, 'winsxs')):
            out.append(finding('Programs running', 'critical', f'{p["name"]} is running from the wrong place',
                               f'Real {p["name"]} lives in Windows\\System32. This copy runs from {p["path"]} (PID {p["pid"]}).',
                               p['path'], 'Quarantine the file and run a full Defender scan.'))
    for real in SYS_HOME:
        if lev1(name, real) and name not in SYS_HOME and path and not path.startswith(WINDIR.rstrip('\\') + '\\'):
            out.append(finding('Programs running', 'high', f'"{p["name"]}" has almost the same name as {real}',
                               f'Path: {p["path"]} (PID {p["pid"]})', p['path']))
            break
    par = procs.get(p['ppid'], {})
    if name in SCRIPT_HOSTS and par.get('name', '').lower() in OFFICE_APPS:
        out.append(finding('Programs running', 'high', f'{par.get("name")} started {p["name"]}',
                           'Office/PDF apps starting command tools is a classic sign of a malicious document.\n' + cmd[:500], p['path']))
        out[-1]['what'] = cmd
    if name in SCRIPT_HOSTS and cmd:
        t = E.new_result('process')
        E.analyze_command(t, cmd)
        E.finalize(t)
        if t['score'] >= 20 and not (name == 'schtasks.exe' and E.plain_task_command(t, cmd)):
            if E.V.own_child(p['pid'], p.get('born')):
                return out                                  # a helper Ellis started itself (its Windows notifications)
            who, chain = launcher(p, procs)
            level, title, kind = t['level'], f'{p["name"]} is running a suspicious command (PID {p["pid"]})', ''
            read, says = E.read_in_full(cmd), E.said(cmd)[0]
            serious = any(x[1].startswith(NEVER_LOWERED) and not (x[1] == E.ENCODED_BLOCK and read) for x in t['reasons'])
            harm = not E.only_form(t) or any(x[1].startswith(NEVER_LOWERED + (E.SCRIPT_RULES[14][1],)) and x[1] != E.ENCODED_BLOCK
                                             for x in t['reasons'])
            if not harm and any(len(x) >= 15 for x in says):
                signs = [x for x in t['reasons'] if x[0] > 0 and x[1] not in E.FORM_ONLY]
                if level == 'high' and read and all(x[0] < 12 for x in signs):      # hidden and long, but not hidden from Ellis
                    level = 'medium'
                if level == 'medium':
                    hidden = any(x[1] == E.HIDDEN_ENCODED for x in t['reasons'])
                    kind = command_kind(cmd, who, time.strftime('%Y-%m-%d') if hidden else '')
                    title = (f'{who["name"] if who else "A program"} started {p["name"]} with an encoded command. '
                             + ('Ellis could not read all of it' if not read else f'Something to look at: it {signs[0][1]}' if signs
                                else 'Ellis found no sign of harm in it, but cannot be sure'))
            if who and who['signer'] and who['signer'].casefold() in TRUSTED_LAUNCH_SIGNERS and level == 'medium' and not serious:
                level, title, kind = 'info', f'{p["name"]} command from {who["name"]} (signed by {who["signer"]}, a launcher you trust)', ''
            says = '\n\n'.join(x for x in says if re.search('[!-~]', x))     # (not a word after another tool's /e)
            out.append(finding('Programs running', level, title,
                               f'Launch chain: {chain}\n\nCommand: {cmd[:300 if says else 800]}'
                               + (f'\n\nWhat it says ({len(says)} letters): {says[:1500]}' if says else '')
                               + '\n\nWhy it was flagged: ' + '; '.join(x[1] for x in t['reasons'] if x[0] > 0), p['path']))
            # for the monitor: what makes this finding another one than the last
            out[-1].update(what=f'{starter(who)}\0{cmd}', kind=kind)
    return out


def audit_processes(progress=None):
    procs = list_processes()
    out = []
    for p in procs.values():
        out += check_process(p, procs)
    # every distinct program running from a user-writable folder gets a full file check
    seen = {}
    for p in procs.values():
        if p['path'] and E.user_writable(p['path']) and p['path'].lower() not in seen:
            seen[p['path'].lower()] = p
    results = list(E.scan_files([p['path'] for p in seen.values()], {'defender': False}, total=len(seen)))
    for r in results:
        p = seen[r['path'].lower()]
        if r['level'] != 'low':
            out.append(finding('Programs running', r['level'], f'{r["name"]} (PID {p["pid"]}) - {r["verdict"]}',
                               E.report(r), r['path'], 'Use Quarantine if you do not recognise it.'))
    out.append(finding('Programs running', 'info', f'{len(procs)} processes checked, {len(seen)} running from user folders',
                       '\n'.join(sorted(f'{r["level"].upper():8} {r["path"]}  [{r["signer"] or r["sig_status"] or "?"}]'
                                        for r in results))))
    return out


# ----------------------------------------------------------------------------- network connections (ctypes)
iphlp = ctypes.WinDLL('iphlpapi')
TCP_STATES = {1: 'CLOSED', 2: 'LISTEN', 3: 'SYN_SENT', 4: 'SYN_RCVD', 5: 'ESTABLISHED', 6: 'FIN_WAIT1', 7: 'FIN_WAIT2',
              8: 'CLOSE_WAIT', 9: 'CLOSING', 10: 'LAST_ACK', 11: 'TIME_WAIT', 12: 'DELETE_TCB'}


def tcp_table():
    rows = []
    for fam in (socket.AF_INET, socket.AF_INET6):
        size = wintypes.DWORD(0)
        iphlp.GetExtendedTcpTable(None, ctypes.byref(size), False, fam, 5, 0)
        buf = ctypes.create_string_buffer(size.value + 4096)
        size = wintypes.DWORD(len(buf))
        if iphlp.GetExtendedTcpTable(buf, ctypes.byref(size), False, fam, 5, 0) != 0:
            continue
        raw = buf.raw
        n = struct.unpack_from('<I', raw, 0)[0]
        if fam == socket.AF_INET:
            for i in range(n):
                st, la, lp, ra, rp, pid = struct.unpack_from('<IIIIII', raw, 4 + 24 * i)
                rows.append({'state': TCP_STATES.get(st, st), 'local': socket.inet_ntoa(struct.pack('<I', la)),
                             'lport': socket.ntohs(lp & 0xFFFF), 'remote': socket.inet_ntoa(struct.pack('<I', ra)),
                             'rport': socket.ntohs(rp & 0xFFFF), 'pid': pid})
        else:
            for i in range(n):
                o = 4 + 56 * i
                la = raw[o:o + 16]; lp = struct.unpack_from('<I', raw, o + 20)[0]
                ra = raw[o + 24:o + 40]; rp = struct.unpack_from('<I', raw, o + 44)[0]
                st, pid = struct.unpack_from('<II', raw, o + 48)
                rows.append({'state': TCP_STATES.get(st, st), 'local': socket.inet_ntop(socket.AF_INET6, la),
                             'lport': socket.ntohs(lp & 0xFFFF), 'remote': socket.inet_ntop(socket.AF_INET6, ra),
                             'rport': socket.ntohs(rp & 0xFFFF), 'pid': pid})
    return rows


_RAT = 'a port often used by the remote-control program '
BAD_PORTS = {4444: 'the usual port of the attack tool Metasploit', 1337: 'a port some malware uses',
             6667: 'a chat port (IRC) that old botnets used', 6666: 'a chat port (IRC)', 9001: 'a port of the Tor network',
             9050: 'a port of the Tor network', 9150: 'a port of the Tor network', 31337: 'a port some back doors use',
             5552: _RAT + 'njRAT', 1604: _RAT + 'DarkComet', 7707: _RAT + 'AsyncRAT', 8808: _RAT + 'AsyncRAT',
             2404: _RAT + 'Remcos', 4782: _RAT + 'Quasar RAT', 55615: _RAT + 'AsyncRAT'}


def port_note(port):
    """What a port says about a connection. Any program may use any port, so it never names what the program is."""
    return BAD_PORTS[port] + '; other programs can use it too'


def is_private(ip):
    """True for addresses that are not on the internet (this PC, the home network, link-local, carrier NAT). An IPv4
    address written inside an IPv6 one (::ffff:8.8.8.8) is judged as the IPv4 address it is."""
    import ipaddress
    try:
        a = ipaddress.ip_address(ip.split('%', 1)[0])
    except ValueError:
        return False
    a = getattr(a, 'ipv4_mapped', None) or a
    return a.is_private or a.is_loopback or a.is_link_local or a.is_unspecified \
        or a.version == 4 and a in ipaddress.ip_network('100.64.0.0/10')


def audit_network():
    procs = list_processes(want_cmd=False)
    rows = tcp_table()
    out, lines, check = [], [], {}
    for c in rows:
        p = procs.get(c['pid'], {})
        path = p.get('path') or p.get('name') or f'PID {c["pid"]}'
        if c['state'] == 'ESTABLISHED' and not is_private(c['remote']):
            lines.append(f'{c["remote"]}:{c["rport"]:<6} <- {path}')
            if c['rport'] in BAD_PORTS:
                out.append(finding('Network', 'high', f'{os.path.basename(path)} is connected to port {c["rport"]} '
                                                      f'({port_note(c["rport"])})', f'{c["remote"]}:{c["rport"]}\n{path}', p.get('path', '')))
            if p.get('path') and E.user_writable(p['path']):
                check.setdefault(p['path'], []).append(f'{c["remote"]}:{c["rport"]}')
        if c['state'] == 'LISTEN' and c['local'] in ('0.0.0.0', '::') and p.get('path') and E.user_writable(p['path']):
            check.setdefault(p['path'], []).append(f'LISTENING on port {c["lport"]} (reachable from the network)')
    for r in E.scan_files(list(check), {'defender': False}, total=len(check)):
        conns = check[r['path']]
        lvl = r['level']
        if not r['signed_valid'] and lvl == 'low':
            lvl = 'medium' if any('LISTENING' in x for x in conns) else 'low'
        out.append(finding('Network', lvl, f'{r["name"]} from a user folder is using the network ({r["verdict"]})',
                           'Connections: ' + ', '.join(conns[:8]) + '\n\n' + E.report(r), r['path'],
                           'Unsigned programs in AppData talking to the internet deserve a look.'))
    out.append(finding('Network', 'info', f'{len(lines)} internet connections open right now', '\n'.join(sorted(lines))))
    return out


# ----------------------------------------------------------------------------- auto-start / persistence
RUN_KEYS = [(HKCU, r'Software\Microsoft\Windows\CurrentVersion\Run', 0, 'HKCU Run'),
            (HKCU, r'Software\Microsoft\Windows\CurrentVersion\RunOnce', 0, 'HKCU RunOnce'),
            (HKCU, r'Software\Microsoft\Windows\CurrentVersion\Policies\Explorer\Run', 0, 'HKCU Policies Run'),
            (HKLM, r'Software\Microsoft\Windows\CurrentVersion\Run', W64, 'HKLM Run'),
            (HKLM, r'Software\Microsoft\Windows\CurrentVersion\Run', W32, 'HKLM Run (32-bit)'),
            (HKLM, r'Software\Microsoft\Windows\CurrentVersion\RunOnce', W64, 'HKLM RunOnce'),
            (HKLM, r'Software\Microsoft\Windows\CurrentVersion\RunOnce', W32, 'HKLM RunOnce (32-bit)'),
            (HKLM, r'Software\Microsoft\Windows\CurrentVersion\Policies\Explorer\Run', W64, 'HKLM Policies Run')]
STARTUP_DIRS = [os.path.join(APPDATA, r'Microsoft\Windows\Start Menu\Programs\Startup'),
                os.path.join(os.environ.get('ProgramData', r'C:\ProgramData'), r'Microsoft\Windows\Start Menu\Programs\StartUp')]


def startup_dirs():
    """The Startup folders: the usual two, and the ones Windows has been told to use instead. Pointing Windows at another
    folder is a way to have programs start from a place nobody looks at."""
    out = list(STARTUP_DIRS)
    seen = {os.path.normcase(os.path.normpath(d)) for d in out}
    for hive, name in ((HKCU, 'Startup'), (HKLM, 'Common Startup')):
        for kind in ('User Shell Folders', 'Shell Folders'):
            v = reg_get(hive, 'Software\\Microsoft\\Windows\\CurrentVersion\\Explorer\\' + kind, name, '')
            d = os.path.normpath(os.path.expandvars(v)) if isinstance(v, str) and v else ''
            if len(d) > 3 and d[1:3] == ':\\' and '%' not in d and os.path.normcase(d) not in seen:
                seen.add(os.path.normcase(d))
                out.append(d)
    return out


# Places that start a program with Windows but are hardly ever used on a home PC.
RARE_PLACES = ('Logon script', 'Windows Load/Run', 'Screen saver')


class Entries(dict):
    """autostart_entries(). tasks_known is False when Windows did not answer about scheduled tasks: then their absence
    here says nothing."""
    tasks_known = True


def scheduled_tasks():
    """name -> (command line, author, hidden) for every task, from one schtasks call. Empty when Windows did not
    answer: every Windows has scheduled tasks."""
    tasks = {}
    try:
        p = subprocess.run([E.V.sys_exe('schtasks.exe'), '/query', '/xml', 'ONE'], capture_output=True, timeout=120, creationflags=E.NOWIN)
        raw = p.stdout
        txt = raw.decode('utf-16', 'replace') if raw[:2] in (b'\xff\xfe', b'\xfe\xff') else console_text(raw)
    except Exception:
        return tasks
    for m in re.finditer(r'<!--\s*(\\[^>]*?)\s*-->(.*?)(?=<!--\s*\\|</Tasks>|\Z)', txt, re.S):
        name, body = m.group(1), m.group(2)
        cmds = re.findall(r'<Command>(.*?)</Command>\s*(?:<Arguments>(.*?)</Arguments>)?', body, re.S)
        author = re.search(r'<Author>(.*?)</Author>', body)
        hidden = '<Hidden>true</Hidden>' in body
        enabled = '<Enabled>false</Enabled>' not in body.split('<Actions')[0][-4000:] if '<Settings>' in body else True
        com = re.search(r'<ClassId>(.*?)</ClassId>', body)
        cmd = '; '.join((c + ' ' + a).strip() for c, a in cmds) if cmds else (f'COM handler {com.group(1)}' if com else '')
        tasks[name] = (unescape(cmd), unescape(author.group(1)) if author else '', hidden, enabled)
    return tasks


def console_text(raw):
    """What a Windows console program printed. It writes in the console's own (OEM) code page, not in UTF-8, so an
    accented folder name would come out wrong. A letter that code page does not have arrives as '?'."""
    try:
        return raw.decode('utf-8')
    except UnicodeDecodeError:
        return raw.decode('oem', 'replace')


def unescape(s):
    return s.replace('&quot;', '"').replace('&amp;', '&').replace('&lt;', '<').replace('&gt;', '>').replace('&apos;', "'")


def autostart_entries(include_tasks=True):
    """All places that start a program automatically -> {id: (where, name, command)}."""
    ent = Entries()
    for hive, sub, flag, label in RUN_KEYS:
        for n, v in reg_values(hive, sub, flag).items():
            ent[f'{label}\\{n}'] = (label, n, str(v))
    for d in startup_dirs():
        try:
            for e in os.scandir(d):
                if e.name.lower() != 'desktop.ini':
                    ent[f'Startup folder\\{e.path}'] = ('Startup folder', e.name, e.path)
        except OSError:
            pass
    wl = reg_values(HKLM, r'Software\Microsoft\Windows NT\CurrentVersion\Winlogon', W64)
    for n in ('Shell', 'Userinit', 'Taskman', 'AppSetup'):
        if wl.get(n) is not None:
            ent[f'Winlogon\\{n}'] = ('Winlogon', n, str(wl.get(n)))
    wlu = reg_values(HKCU, r'Software\Microsoft\Windows NT\CurrentVersion\Winlogon')
    for n in ('Shell', 'Userinit'):
        if wlu.get(n) is not None:
            ent[f'Winlogon (user)\\{n}'] = ('Winlogon (user)', n, str(wlu.get(n)))
    script = reg_get(HKCU, 'Environment', 'UserInitMprLogonScript', '')
    if str(script or '').strip():
        ent['Logon script (user)'] = ('Logon script (user)', 'UserInitMprLogonScript', str(script))
    old = reg_values(HKCU, r'Software\Microsoft\Windows NT\CurrentVersion\Windows')
    for n, v in old.items():
        if n.lower() in ('load', 'run') and str(v).strip():
            ent[f'Windows Load/Run (user)\\{n}'] = ('Windows Load/Run (user)', n, str(v))
    saver = str(reg_get(HKCU, r'Control Panel\Desktop', 'SCRNSAVE.EXE', '') or '')
    if saver.strip() and E.user_writable(target_of(saver)):         # the ones that come with Windows are in its own folder
        ent['Screen saver'] = ('Screen saver', 'SCRNSAVE.EXE', saver)
    for flag in (W64, W32):
        base = r'Software\Microsoft\Windows NT\CurrentVersion\Image File Execution Options'
        for sk in reg_subkeys(HKLM, base, flag):
            v = reg_values(HKLM, base + '\\' + sk, flag)
            if v.get('Debugger'):
                ent[f'IFEO\\{sk}'] = ('Image File Execution Options (debugger hijack)', sk, str(v['Debugger']))
        base2 = r'Software\Microsoft\Windows NT\CurrentVersion\SilentProcessExit'
        for sk in reg_subkeys(HKLM, base2, flag):
            v = reg_values(HKLM, base2 + '\\' + sk, flag)
            if v.get('MonitorProcess'):
                ent[f'SilentProcessExit\\{sk}'] = ('Silent process exit monitor', sk, str(v['MonitorProcess']))
    win = reg_values(HKLM, r'Software\Microsoft\Windows NT\CurrentVersion\Windows', W64)
    if win.get('AppInit_DLLs') and win.get('LoadAppInit_DLLs'):
        ent['AppInit_DLLs'] = ('AppInit_DLLs (loads into every program)', 'AppInit_DLLs', str(win['AppInit_DLLs']))
    for sk in reg_subkeys(HKLM, r'Software\Microsoft\Active Setup\Installed Components', W64):
        sp = reg_get(HKLM, r'Software\Microsoft\Active Setup\Installed Components\\' + sk, 'StubPath', '', W64)
        if sp and any(map(E.user_writable, startup_files(sp))):
            ent[f'ActiveSetup\\{sk}'] = ('Active Setup', sk, str(sp))
    for sk in reg_subkeys(HKLM, r'System\CurrentControlSet\Services'):
        v = reg_values(HKLM, r'System\CurrentControlSet\Services\\' + sk)
        ip = str(v.get('ImagePath', ''))
        if ip and v.get('Start', 4) in (0, 1, 2, 3):
            ent[f'Service\\{sk}'] = ('Service' if v.get('Type', 0) >= 16 else 'Driver', sk, ip)
    if include_tasks:
        tasks = scheduled_tasks()
        ent.tasks_known = bool(tasks)
        for name, (cmd, author, hidden, enabled) in tasks.items():
            ent[f'Task\\{name}'] = ('Scheduled task' + (' (hidden)' if hidden else ''), name, cmd)
    for flag_hive, label in ((HKCU, 'HKCU'), (HKLM, 'HKLM')):
        for br, key in (('Chrome', r'Software\Policies\Google\Chrome\ExtensionInstallForcelist'),
                        ('Edge', r'Software\Policies\Microsoft\Edge\ExtensionInstallForcelist'),
                        ('Brave', r'Software\Policies\BraveSoftware\Brave\ExtensionInstallForcelist')):
            for n, v in reg_values(flag_hive, key).items():
                ent[f'Forced extension\\{br}\\{v}'] = (f'{br} force-installed extension (policy, {label})', n, str(v))
    return ent


def audit_persistence(progress=None):
    out = []
    ent = autostart_entries()
    targets = {}
    for eid, (where, name, cmd) in ent.items():
        low = cmd.lower()
        if where.startswith('Winlogon'):
            ok = {'Shell': ('explorer.exe',), 'Userinit': ('c:\\windows\\system32\\userinit.exe,', 'userinit.exe')}
            if not low.strip(' ,') and name not in ok or \
                    name in ok and low.strip().rstrip(',') in [x.rstrip(',') for x in ok[name]]:
                continue
            if name in ok:
                out.append(finding('Start-up & persistence', 'critical', f'Winlogon {name} has been changed',
                                   f'Value: {cmd}\nExpected: {ok[name][0]}', target_of(cmd),
                                   'Malware uses this to start before you even see the desktop.'))
            else:
                out.append(finding('Start-up & persistence', 'high', f'{where} {name} is set', f'Runs: {cmd}', target_of(cmd),
                                   'Windows starts this when you sign in. Hardly any home PC has this value, and malware uses '
                                   'it because few people look there. Fine if you set it.'))
            for f in startup_files(cmd, where):         # a Shell or Userinit value is never "safe to remove"
                if name not in ok or os.path.isfile(f):
                    targets.setdefault(f, []).append((where, name, cmd))
            continue
        if where.startswith(('Image File', 'Silent process', 'AppInit')):
            out.append(finding('Start-up & persistence', 'high', f'{where}: {name}', f'Runs: {cmd}', target_of(cmd),
                               'Rarely legitimate on a home PC. Hijacks programs or loads into every app.'))
        if where.startswith(RARE_PLACES):
            out.append(finding('Start-up & persistence', 'medium', f'{where}: {name}', f'Runs: {cmd}', target_of(cmd),
                               'Windows starts this when you sign in or when the PC is idle. Hardly any program on a home '
                               'PC uses this place, and malware does because few people look there. Fine if you set it.'))
        if 'force-installed' in where:
            known = ('ihcjicgdanjaechkgeegckofjjedodee', 'bojobppfploabceghnmlahpoonbcbacn')
            lvl = 'low' if any(k in low for k in known) else 'high'
            out.append(finding('Browser extensions', lvl, f'{where}: {cmd[:40]}',
                               'An extension forced in by policy cannot be removed in the browser. Malware '
                               'uses this to keep a data-stealing extension installed.', '',
                               'If you do not know it, delete the policy value (admin) and remove the extension.'))
            continue
        if where in ('Service', 'Driver'):
            raw = cmd.replace('\\??\\', '').replace('\\SystemRoot\\', WINDIR + '\\').strip().strip('"')
            tp = raw if os.path.isfile(raw) else target_of(raw)
            if tp.lower().startswith(('system32\\', '\\systemroot')):
                tp = os.path.join(WINDIR, tp.split('\\', 1)[-1] if tp.lower().startswith('\\') else tp)
            if E.user_writable(tp) or (tp and not os.path.exists(tp) and where == 'Driver' and False):
                targets.setdefault(tp, []).append((where, name, cmd))
            if where == 'Service':
                for f in named_files(cmd):
                    if E.user_writable(f) and f.lower() != os.path.normpath(tp or '.').lower():
                        targets.setdefault(f, []).append((where, name, cmd))
                t = E.new_result('cmd')
                E.analyze_command(t, cmd)
                E.finalize(t)
                if t['score'] >= 20:
                    out.append(finding('Start-up & persistence', 'high', f'Service "{name}" starts a suspicious command',
                                       f'Command: {cmd}\n\nWhy it matters: ' + '; '.join(x[1] for x in t['reasons'] if x[0] > 0),
                                       tp, 'A service runs with full rights each time Windows starts. If you do not know this '
                                       'one, run a full scan before you change anything.'))
            continue
        files = startup_files(cmd, where)
        if where.startswith('Scheduled task') and (name.startswith('\\Microsoft\\') and not any(map(E.user_writable, files))) \
                and not re.search(r'(powershell|pwsh|mshta|wscript|cscript|certutil|bitsadmin)', (cmd or '')[:8192].lower()):
            continue
        tp = files[0] if files else ''
        if lolbin_cmd(cmd):
            t = E.new_result('cmd')
            E.analyze_command(t, cmd)
            E.finalize(t)
            lvl = 'high' if t['score'] >= 20 else 'medium'
            out.append(finding('Start-up & persistence', lvl, f'{where} "{name}" starts a command tool',
                               f'Command: {cmd}\n\nWhy it matters: ' + ('; '.join(x[1] for x in t['reasons'] if x[0] > 0)
                                                                      or 'malware often starts through PowerShell/mshta/rundll32.'),
                               tp))
        for f in files:
            targets.setdefault(f, []).append((where, name, cmd))
    files = [p for p in targets if os.path.isfile(p)]
    missing = [p for p in targets if not os.path.isfile(p) and E.user_writable(p)]
    for p in missing:
        w = targets[p][0]
        if _UNREAD.search(p.removeprefix('\\\\?\\')):
            out.append(finding('Start-up & persistence', 'medium', f'{w[0]} "{w[1]}" could not be checked',
                               f'Command: {w[2]}\n\nThe path of a file it starts has letters that Ellis could not read, so '
                               'that file was not looked at. This does not mean that it is missing or harmful.', '',
                               'A scan of the folder it is in checks the file itself.'))
            continue
        out.append(finding('Start-up & persistence', 'medium', f'{w[0]} "{w[1]}" points to a file that no longer exists',
                           f'Command: {w[2]}', '', 'Leftover from removed software or cleaned malware - safe to remove.'))
    for r in E.scan_files(files, {'defender': False}, total=len(files)):
        for where, name, cmd in targets.get(r['path'], []):
            lvl = r['level']
            if lvl == 'low' and not r['signed_valid'] and E.user_writable(r['path']):
                lvl = 'low'
            if lvl != 'low' or where in ('Driver',):
                out.append(finding('Start-up & persistence', lvl, f'{where} "{name}" -> {r["name"]}: {r["verdict"]}',
                                   f'Command: {cmd}\n\n' + E.report(r), r['path']))
    out.append(finding('Start-up & persistence', 'info', f'{len(ent)} auto-start entries checked',
                       '\n'.join(f'{w:<45} {n[:40]:<40} {c[:150]}' for w, n, c in sorted(ent.values()))))
    out += audit_wmi_and_misc()
    return out


def audit_wmi_and_misc():
    out = []
    ps = r'''
$c = @(Get-CimInstance -Namespace root\subscription -ClassName __EventConsumer -ErrorAction SilentlyContinue |
  ForEach-Object { [pscustomobject]@{n = $_.Name; c = $_.CimClass.CimClassName; t = "$($_.CommandLineTemplate)$($_.ScriptText)$($_.ScriptFileName)"} })
ConvertTo-Json -Compress -InputObject $c
'''
    try:
        out_txt = E.run_ps_file(ps, timeout=60)
        j = json.loads(out_txt[out_txt.find('['):]) if '[' in out_txt else []
        for c in j if isinstance(j, list) else [j]:
            if c.get('n') == 'SCM Event Log Consumer':
                continue
            out.append(finding('Start-up & persistence', 'high', f'WMI event consumer "{c.get("n")}" ({c.get("c")})',
                               'WMI subscriptions run code invisibly on events; a favourite fileless-malware trick.\n'
                               + (c.get('t') or '')[:800], '', 'Remove it with admin PowerShell if you did not create it.'))
    except Exception:
        pass
    # hosts file
    hp = os.path.join(WINDIR, r'System32\drivers\etc\hosts')
    try:
        lines = [l.strip() for l in open(hp, encoding='utf-8', errors='replace') if l.strip() and not l.strip().startswith('#')]
        bad = [l for l in lines if re.search(r'(google|microsoft|windowsupdate|defender|malwarebytes|bank|paypal|'
                                             r'steam|discord|virustotal|avast|kaspersky|eset|norton)', l, re.I)]
        if bad:
            out.append(finding('Network', 'high', 'hosts file redirects well-known websites',
                               '\n'.join(bad[:30]), hp, 'Malware edits this to block security sites or send you to fake ones.'))
        elif lines:
            out.append(finding('Network', 'low', f'hosts file has {len(lines)} custom entries', '\n'.join(lines[:40]), hp))
    except OSError:
        pass
    # proxy
    inet = reg_values(HKCU, r'Software\Microsoft\Windows\CurrentVersion\Internet Settings')
    if inet.get('ProxyEnable') and inet.get('ProxyServer'):
        out.append(finding('Network', 'medium', f'a web proxy is set: {inet.get("ProxyServer")}',
                           'All your browsing may pass through this server. Fine if you set it (VPN, school), '
                           'otherwise a sign of traffic-stealing malware.', '', 'Settings > Network & internet > Proxy'))
    if inet.get('AutoConfigURL'):
        out.append(finding('Network', 'medium', f'automatic proxy script: {inet["AutoConfigURL"]}', '', '',
                           'Settings > Network & internet > Proxy'))
    # user-added root certificates
    roots = reg_subkeys(HKCU, r'Software\Microsoft\SystemCertificates\Root\Certificates')
    if roots:
        out.append(finding('Network', 'medium', f'{len(roots)} root certificate(s) added to your user account',
                           'Extra root certificates let someone read your encrypted (HTTPS) traffic. Common with '
                           'adware/spyware; sometimes added by dev tools or antivirus web shields.\n' + '\n'.join(roots[:20]),
                           '', 'Check them in certmgr.msc > Trusted Root Certification Authorities.'))
    # COM hijacking in the user hive
    hij = []
    for clsid in reg_subkeys(HKCU, r'Software\Classes\CLSID')[:5000]:
        for srv in ('InprocServer32', 'LocalServer32'):
            v = reg_get(HKCU, rf'Software\Classes\CLSID\{clsid}\{srv}', '')
            if v and E.user_writable(target_of(v)) and reg_get(HKLM, rf'Software\Classes\CLSID\{clsid}\{srv}', '') is not None:
                hij.append((clsid, v))
    if hij:
        files = [target_of(v) for c, v in hij if os.path.isfile(target_of(v))]
        res = {r['path']: r for r in E.scan_files(files, {'defender': False})}
        for clsid, v in hij:
            r = res.get(target_of(v))
            lvl = 'low' if r and r['signed_valid'] else 'medium'
            out.append(finding('Start-up & persistence', lvl, f'Windows component {clsid} redirected to a user-folder file',
                               f'{v}\n(COM hijacking; OneDrive/Teams do this legitimately, malware too.)'
                               + ('\n\n' + E.report(r) if r else ''), target_of(v)))
    return out


# ----------------------------------------------------------------------------- browser extensions
GOOD_EXT = {'cjpalhdlnbpafiamejdnhcphjbkeiagm': 'uBlock Origin', 'nngceckbapebfimnlniiiahkandclblb': 'Bitwarden',
            'ihcjicgdanjaechkgeegckofjjedodee': 'Malwarebytes Browser Guard', 'ghbmnnjooekpmoecnnnilnnbdlolhkhi': 'Google Docs Offline',
            'nmmhkkegccagdldgiimedpiccmgmieda': 'Chrome Web Store Payments', 'eimadpbcbfnmbkopoojfekhnkhdbieeh': 'Dark Reader',
            'ddkjiahejlhfcafbddmgiahcphecmpfh': 'uBlock Origin Lite', 'bojobppfploabceghnmlahpoonbcbacn': 'Malwarebytes Browser Guard (Edge)',
            'kbfnbcaeplbcioakkpcpgfkobkghlhen': 'Grammarly', 'aeblfdkhhhdcdjpifhhbdiojplfjncoa': '1Password',
            'hdokiejnpimakedhajhdlcegeplioahd': 'LastPass', 'gighmmpiobklfepjocnamgkkbiglidom': 'AdBlock',
            'odfafepnkmbhccpbejgmiehpchacaeak': 'uBlock Origin (Edge)', 'jlhmfgmfgeifomenelglieieghnjghma': 'Cisco Webex',
            'fcoeoabgfenejglbffodgkkbkcdhcgfn': 'Claude (Anthropic)', 'mdjehbheoifbmfmhbeeaflhllhcdkpjp': 'Proton Pass',
            'ghmbeldphafepmbegfdlkpapadhbakde': 'Proton Pass', 'jplgfhpmjnbigmhklmmbgecoobifkmpa': 'Proton VPN',
            'cimighlppcgcoapaliogpjjdehbnofhn': 'uBlock Origin Lite (Edge)', 'jbkfoedolllekgbhcbcoahefnbanhhlh': 'Bitwarden (Edge)'}
LOCATIONS = {1: 'web store', 2: 'external file', 3: 'registry', 4: 'loaded unpacked (developer mode)', 5: 'built-in',
             6: 'external file', 7: 'policy', 8: 'command line', 9: 'policy', 10: 'built-in'}
RISKY_PERMS = {'debugger': 15, 'nativeMessaging': 6, 'proxy': 12, 'management': 10, 'cookies': 8, 'webRequest': 4,
               'webRequestBlocking': 4, 'declarativeNetRequest': 2, 'scripting': 4, 'clipboardRead': 8, 'history': 4,
               'downloads': 3, 'privacy': 6, 'tabCapture': 6, 'desktopCapture': 6, 'browsingData': 4, 'webNavigation': 2}
BROWSERS = [('Chrome', r'Google\Chrome\User Data'), ('Edge', r'Microsoft\Edge\User Data'),
            ('Brave', r'BraveSoftware\Brave-Browser\User Data'), ('Vivaldi', r'Vivaldi\User Data'),
            ('Opera', r'..\Roaming\Opera Software\Opera Stable'), ('Opera GX', r'..\Roaming\Opera Software\Opera GX Stable'),
            ('Chromium', r'Chromium\User Data'), ('Arc', r'Packages\TheBrowserCompany.Arc_ttt1ap7aakyb4\LocalCache\Local\Arc\User Data')]


def small_json(path, most=1 << 20):
    """The JSON object in a file of an extension. Raises OSError or ValueError for anything else."""
    with open(path, 'rb') as f:
        b = f.read(most + 1)
    try:
        j = json.loads(b.decode('utf-8-sig')) if len(b) <= most else None
    except RecursionError:
        j = None
    if not isinstance(j, dict):
        raise ValueError('not a small JSON object')
    return j


def ext_name(d, man):
    n = str(man.get('name', '?'))
    if n.startswith('__MSG_'):
        key = n[6:-2]
        for loc in ('en', 'en_US', 'en_GB', man.get('default_locale', 'en')):
            if not re.fullmatch(r'[A-Za-z0-9_-]{1,20}', str(loc)):      # the extension chose it: never a path to elsewhere
                continue
            try:
                for k, v in small_json(os.path.join(d, '_locales', str(loc), 'messages.json')).items():
                    if k.lower() == key.lower():
                        return str(v.get('message', n))
            except (OSError, ValueError, AttributeError):
                continue
    return n


def folder_manifest(path):
    """(manifest, folder, problem) of an extension loaded from a folder. The browser keeps only the folder's name and
    reads the manifest there at each start. problem is '' or why there is no manifest."""
    d = local_path(path)
    if not d:
        return {}, '', 'its folder is not on a drive of this PC, so Ellis did not open it'
    try:
        return small_json(os.path.join(d, 'manifest.json')), d, ''
    except (FileNotFoundError, NotADirectoryError):
        return {}, d, 'its folder is gone'
    except (OSError, ValueError):
        return {}, d, 'Ellis could not read the manifest.json in its folder'


def unread_extension(browser, eid, s, problem, d=''):
    """The finding for an extension loaded from a folder that could not be looked at. Never left out: this is a common
    way to add a spying extension."""
    disabled = bool(s.get('disable_reasons')) or s.get('state') == 0
    gone = problem == 'its folder is gone'
    return finding('Browser extensions', 'low' if disabled or gone else 'medium',
                   f'{browser}: extension loaded from a folder could not be checked{" [disabled]" if disabled else ""}',
                   f'ID: {eid}\nSource: {LOCATIONS.get(s.get("location"))}\nFolder: {str(s.get("path", "not known"))[:400]}\n\n'
                   f'Why: {problem}. ' + ('The browser cannot load it from there; probably a leftover.' if gone else
                                         'Info-stealers add spy extensions this way.'),
                   d, 'Remove it on the extensions page of the browser if you do not recognise it.')


def audit_extensions():
    out = []
    for br, rel in BROWSERS:
        root = os.path.normpath(os.path.join(LOCAL, rel))
        if not os.path.isdir(root):
            continue
        # Opera kept its one profile in the folder itself; newer versions have a "Default" folder in it like the others.
        # More profiles of Opera GX are in _side_profiles.
        inside = ('', '*', r'_side_profiles\*', r'_side_profiles\*\Default') if 'Opera' in br else ('*',)
        profiles = [os.path.normpath(p) for x in inside for p in glob.glob(os.path.join(glob.escape(root), x))
                    if os.path.isfile(os.path.join(p, 'Preferences'))]
        for prof in profiles:
            settings = {}
            for pf in ('Secure Preferences', 'Preferences'):
                try:
                    with open(os.path.join(prof, pf), encoding='utf-8', errors='replace') as f:
                        ext = json.load(f).get('extensions', {})
                except (OSError, ValueError, AttributeError, RecursionError):
                    continue                            # unreadable or oddly shaped file: the other profiles still count
                for k in ('settings', 'opsettings'):    # newer versions of Opera keep the list under the second name
                    try:
                        settings.update(ext.get(k) or {})
                    except (AttributeError, TypeError, ValueError):
                        pass
            pname = os.path.basename(prof)
            for eid, s in settings.items():
                try:
                    loc = s.get('location', 0)
                    if loc in (5, 10):
                        continue
                    man = s.get('manifest') or {}
                    d = os.path.join(prof, 'Extensions', eid)
                    if loc in (4, 8):
                        m, d, problem = folder_manifest(s.get('path'))
                        man = m or man                  # a copy in the browser's own settings, if there is one
                        if not man:
                            out.append(unread_extension(f'{br} ({pname})', eid, s, problem or 'its manifest.json is empty', d))
                    elif not man and os.path.isdir(d):
                        vers = sorted(os.listdir(d))
                        if vers:
                            try:
                                with open(os.path.join(d, vers[-1], 'manifest.json'), encoding='utf-8-sig') as f:
                                    man = json.load(f)
                                d = os.path.join(d, vers[-1])
                            except (OSError, ValueError):
                                pass
                    if not man:
                        continue
                    name = ext_name(d, man)
                    perms = [p for p in man.get('permissions', []) + man.get('optional_permissions', []) if isinstance(p, str)]
                    hosts = man.get('host_permissions', []) + [p for p in perms if '://' in p or p == '<all_urls>']
                    for cs in man.get('content_scripts', []):
                        hosts += cs.get('matches', [])
                    all_sites = any(h in ('<all_urls>', '*://*/*', 'http://*/*', 'https://*/*') for h in hosts)
                    pts, why = 0, []
                    for p in perms:
                        if p in RISKY_PERMS:
                            pts += RISKY_PERMS[p]
                            why.append(p)
                    if all_sites:
                        pts += 10
                        why.append('can read and change ALL websites')
                    if loc == 4:
                        pts += 30
                        why.insert(0, 'installed by "load unpacked" (developer mode) - a common way info-stealers add spy extensions')
                    elif loc in (7, 9):
                        pts += 15
                        why.insert(0, 'forced in by a policy')
                    elif loc in (2, 3, 6, 8):
                        pts += 12
                        why.insert(0, f'installed from outside the store ({LOCATIONS.get(loc)})')
                    upd = man.get('update_url', '')
                    if upd and 'google.com' not in upd and 'microsoft.com' not in upd and 'opera.com' not in upd:
                        pts += 15
                        why.append(f'updates from a private server ({upd[:60]})')
                    elif br.startswith('Opera') and loc in (1, 6) and s.get('was_installed_by_default') is True and \
                            re.match(r'https://extension-updates\.opera\.com/', upd):
                        pts = min(pts, 20)              # a part of Opera itself, which has wide rights
                        why.append('came with Opera')
                    if eid in GOOD_EXT:
                        # An extension's ID comes from a key inside it, and those keys are public, so a copy loaded
                        # from a folder can carry any well-known ID. The ID is trusted only on an extension that
                        # came from the store and updates from it.
                        official = not upd or re.match(r'https://(clients2\.google\.com|edge\.microsoft\.com|'
                                                       r'extension-updates\.opera\.com)/', upd)
                        if loc == 1 and official:
                            pts = min(pts, 10)
                            name = GOOD_EXT[eid]
                        else:
                            pts += 25
                            why.insert(0, f'uses the ID of a well-known extension ({GOOD_EXT[eid]}) but did not come '
                                          'from the store - a way to pass as the real one')
                    if s.get('state') == 0 and not s.get('disable_reasons'):
                        pass
                    disabled = bool(s.get('disable_reasons')) or s.get('state') == 0
                    lvl = 'high' if pts >= 45 else 'medium' if pts >= 25 else 'low'
                    if disabled and lvl != 'low':
                        lvl = 'low'
                    out.append(finding('Browser extensions', lvl, f'{br} ({pname}): {name}{" [disabled]" if disabled else ""}',
                                       f'ID: {eid}\nVersion: {man.get("version")}\nSource: {LOCATIONS.get(loc, loc)}\n'
                                       f'Permissions: {", ".join(perms[:25])}\nSites: {", ".join(hosts[:10])}\n\n'
                                       + ('Why it is flagged: ' + '; '.join(why) if why else 'Nothing unusual.'),
                                       d, 'Remove extensions you do not recognise or no longer use.'))
                except Exception:
                    # one oddly shaped entry must not end the whole check
                    if isinstance(s, dict) and s.get('location') in (4, 8):
                        out.append(unread_extension(f'{br} ({pname})', eid, s, 'its manifest.json is oddly shaped'))
    # Firefox
    for prof in glob.glob(os.path.join(APPDATA, r'Mozilla\Firefox\Profiles\*')):
        try:
            with open(os.path.join(prof, 'extensions.json'), encoding='utf-8') as f:
                addons = json.load(f).get('addons', [])
        except (OSError, ValueError, AttributeError, RecursionError):
            continue
        for a in addons if isinstance(addons, list) else []:
            try:
                if a.get('location') in ('app-builtin', 'app-system-defaults', 'app-system-addons', 'app-builtin-addons') \
                        or a.get('type') != 'extension' or str(a.get('id', '')).endswith(('@mozilla.org', '@mozilla.com')):
                    continue
                nm = (a.get('defaultLocale') or {}).get('name', a.get('id'))
                perms = (a.get('userPermissions') or {}).get('permissions', [])
                origins = (a.get('userPermissions') or {}).get('origins', [])
                pts = sum(RISKY_PERMS.get(p, 0) for p in perms) + (10 if '<all_urls>' in origins else 0)
                if not isinstance(a.get('signedState', 2), int) or a.get('signedState', 2) < 1:
                    pts += 30
                if a.get('location') != 'app-profile':
                    pts += 10
                lvl = 'high' if pts >= 45 else 'medium' if pts >= 25 else 'low'
                out.append(finding('Browser extensions', lvl, f'Firefox: {nm}',
                                   f'ID: {a.get("id")}\nLocation: {a.get("location")}\nSigned: {a.get("signedState")}\n'
                                   f'Permissions: {", ".join(perms)}\nSites: {", ".join(origins[:10])}', a.get('path', '')))
            except Exception:
                continue
    return out


# ----------------------------------------------------------------------------- drivers
VULN_DRIVERS = {'rtcore64.sys': 'MSI Afterburner (RTCore64) - abused to kill antivirus', 'gdrv.sys': 'Gigabyte (gdrv) - abused by ransomware',
                'dbutil_2_3.sys': 'Dell dbutil - well-known exploitable', 'iqvw64e.sys': 'Intel network diagnostics - abused by kernel cheats/malware',
                'winring0x64.sys': 'WinRing0 - open hardware access used by many fan/RGB tools, exploitable',
                'winring0.sys': 'WinRing0 - exploitable', 'mhyprot2.sys': 'Genshin anti-cheat - abused by ransomware',
                'aswarpot.sys': 'Avast anti-rootkit - abused to kill security tools', 'procexp152.sys': 'Process Explorer driver - abused to kill AV',
                'kprocesshacker.sys': 'Process Hacker driver - abused to kill AV', 'asio2.sys': 'ASUS AsIO2 - exploitable',
                'asio3.sys': 'ASUS AsIO3 - had exploitable versions', 'atillk64.sys': 'ATI - exploitable', 'ene.sys': 'ENE RGB - exploitable versions',
                'enetechio64.sys': 'ENE RGB - exploitable versions', 'zamguard64.sys': 'Zemana - abused by Terminator tool',
                'zam64.sys': 'Zemana - abused to kill AV', 'truesight.sys': 'RogueKiller - abused to kill AV',
                'speedfan.sys': 'SpeedFan - exploitable', 'nvflash.sys': 'NVIDIA flash tool - exploitable', 'cpuz141.sys': 'old CPU-Z driver',
                'hwinfo64a.sys': 'old HWiNFO driver', 'amifldrv64.sys': 'AMI flash - exploitable', 'glckio2.sys': 'ASRock RGB - exploitable',
                'rzpnk.sys': 'Razer Synapse - exploitable old version', 'ctiio64.sys': 'ENE/CTI RGB memory driver - low-level hardware access',
                'pawnio.sys': 'PawnIO hardware-access driver', 'inpoutx64.sys': 'InpOut - raw port access', 'msio64.sys': 'MSI - exploitable',
                'directio64.sys': 'DirectIO - exploitable', 'physmem.sys': 'raw physical memory access', 'lha.sys': 'LG - exploitable'}


def audit_drivers():
    out = []
    for sk in reg_subkeys(HKLM, r'System\CurrentControlSet\Services'):
        v = reg_values(HKLM, r'System\CurrentControlSet\Services\\' + sk)
        if v.get('Type') not in (1, 2) or v.get('Start', 4) == 4:
            continue
        ip = str(v.get('ImagePath', '')).replace('\\??\\', '')
        low = ip.lower()
        if low.startswith('\\systemroot\\'):
            low = WINDIR + low[11:]
        elif low.startswith('system32\\'):
            low = os.path.join(WINDIR, low)
        base = os.path.basename(low)
        if base in VULN_DRIVERS:
            out.append(finding('Drivers', 'medium', f'driver {base}: {VULN_DRIVERS[base]}',
                               f'Service {sk}, file {low}. Legitimate hardware tools use it, but attackers who get on '
                               f'your PC can abuse a known-weak driver to switch off security ("bring your own vulnerable driver").',
                               low, 'Keep the vulnerable-driver blocklist on (Hardening tab). Uninstall the tool if unused.'))
        if E.user_writable(low):
            if not os.path.isfile(low):
                out.append(finding('Drivers', 'low', f'leftover driver entry {sk} (file is gone)', low, '',
                                   'Harmless leftover from a tool that unpacked a driver to Temp.'))
            elif re.search(r'(cpuz|cpuid|hwinfo|rtcore|winring|aida|gpu-?z|hwmonitor|openhardware|librehardware)', low):
                out.append(finding('Drivers', 'medium', f'hardware-monitor driver {sk} runs from a temporary folder', low, low,
                                   'CPU-Z/HWiNFO-type tools do this. Fine if you use such a tool; otherwise investigate.'))
            else:
                out.append(finding('Drivers', 'high', f'driver {sk} loads from a user folder', low, low))
        elif low and not low.startswith((WINDIR, 'c:\\program files')) and os.path.isabs(low):
            out.append(finding('Drivers', 'low', f'driver {sk} loads from an unusual folder', low, low))
    return out


# ----------------------------------------------------------------------------- ClickFix and command history
# Tools that download or run code. A web address on its own just opens the browser, and a tool name on its own just
# opens that tool, so neither is flagged: only a command that uses one of these tools with something to run.
RUNBOX_TOOLS = re.compile(r'\b(powershell|pwsh|mshta|curl|wget|iwr|irm|invoke-webrequest|invoke-restmethod|invoke-expression|iex|'
                          r'bitsadmin|certutil|wscript|cscript|msiexec|rundll32|regsvr32|finger|conhost|forfiles)\b|'
                          r'\bcmd(\.exe)?\s*/[ckr]\b', re.I)


def runbox_risk(cmd):
    """(level, why) for a Run-box (Win+R) entry that runs a command, or None for an ordinary one."""
    c = (cmd or '').strip().strip('"')
    if not RUNBOX_TOOLS.search(c) or not re.search(r'\s', c):
        return None
    t = E.new_result('runbox')
    E.analyze_command(t, c)
    E.finalize(t)
    why = '; '.join(x[1] for x in sorted(t['reasons'], key=lambda x: -x[0]) if x[0] > 0)
    # fetches code from the internet or a share (\\server@80\ and \\server@SSL\ are web servers opened as a share)
    if t['score'] >= 45 or re.search(r'https?://|\\\\[\w.@-]+\\', '\n'.join([c] + E.encoded_texts(c)), re.I):
        return 'critical', why
    return ('high' if t['score'] >= 20 else 'medium'), why


def audit_clickfix():
    out = []
    mru = reg_values(HKCU, r'Software\Microsoft\Windows\CurrentVersion\Explorer\RunMRU')
    for k, v in mru.items():
        if k == 'MRUList':
            continue
        cmd = str(v).rsplit('\\1', 1)[0]
        risk = runbox_risk(cmd)
        if risk:
            out.append(finding('ClickFix / pasted commands', risk[0],
                               'a command was typed or pasted into the Run box (Win+R)', cmd[:1000] + '\n\n'
                               'Fake "verify you are human" pages trick people into pasting commands like this. '
                               'If you did not type it yourself, the PC may be infected.', '',
                               'Run a full scan and change passwords from another device.'))
    hist = os.path.join(APPDATA, r'Microsoft\Windows\PowerShell\PSReadLine\ConsoleHost_history.txt')
    try:
        with open(hist, encoding='utf-8', errors='replace') as f:
            lines = f.read().splitlines()[-4000:]
        bad, worst = [], 0
        for l in lines:
            t = E.new_result('ps')
            E.analyze_script_text(t, l.lower())
            sc = sum(p for p, x, h in t['reasons'] if p > 0)
            if sc >= 25:
                bad.append(l[:300])
                worst = max(worst, sc)
        if bad:
            out.append(finding('ClickFix / pasted commands', 'medium' if worst >= 45 else 'low', f'{len(bad)} risky command(s) in your PowerShell history',
                               '\n'.join(bad[-30:]) + '\n\nIf these were not you (e.g. pasted from a website), investigate.', hist))
    except OSError:
        pass
    return out


# ----------------------------------------------------------------------------- security settings (posture)
POSTURE_PS = r'''
$o = [ordered]@{}
try { $s = Get-MpComputerStatus -ErrorAction Stop
  foreach ($n in 'AMServiceEnabled','AntivirusEnabled','RealTimeProtectionEnabled','BehaviorMonitorEnabled','IoavProtectionEnabled',
                 'OnAccessProtectionEnabled','NISEnabled','IsTamperProtected','AntivirusSignatureAge','QuickScanAge','FullScanAge','AMRunningMode') { $o[$n] = $s.$n } } catch { $o.err1 = "$_" }
try { $p = Get-MpPreference -ErrorAction Stop
  foreach ($n in 'PUAProtection','EnableNetworkProtection','EnableControlledFolderAccess','MAPSReporting','SubmitSamplesConsent','CloudBlockLevel',
                 'DisableBlockAtFirstSeen','DisableScriptScanning','DisableIOAVProtection','ScanAvgCPULoadFactor') { $o[$n] = $p.$n }
  $o.AsrIds = @($p.AttackSurfaceReductionRules_Ids); $o.AsrActions = @($p.AttackSurfaceReductionRules_Actions)
  $o.ExclusionPath = @($p.ExclusionPath); $o.ExclusionProcess = @($p.ExclusionProcess); $o.ExclusionExtension = @($p.ExclusionExtension) } catch { $o.err2 = "$_" }
try { $o.AV = @(Get-CimInstance -Namespace root/SecurityCenter2 -ClassName AntiVirusProduct -ErrorAction Stop | ForEach-Object { "$($_.displayName)=$('{0:X}' -f $_.productState)" }) } catch {}
try { $o.Firewall = @(Get-NetFirewallProfile -ErrorAction Stop | ForEach-Object { "$($_.Name)=$($_.Enabled)" }) } catch {}
try { $d = Get-CimInstance -Namespace root\Microsoft\Windows\DeviceGuard -ClassName Win32_DeviceGuard -ErrorAction Stop
  $o.VBS = $d.VirtualizationBasedSecurityStatus; $o.SecSvc = @($d.SecurityServicesRunning) } catch {}
try { $o.LastHotfix = (Get-HotFix | Where-Object InstalledOn | Sort-Object InstalledOn -Descending | Select-Object -First 1).InstalledOn.ToString('yyyy-MM-dd', [Globalization.CultureInfo]::InvariantCulture) } catch {}
try { $o.Admins = @(Get-LocalGroupMember -SID S-1-5-32-544 -ErrorAction Stop | ForEach-Object { $_.Name }) } catch {}
try { $o.BuiltinAdmin = (Get-LocalUser | Where-Object { $_.SID -like '*-500' }).Enabled; $o.Guest = (Get-LocalUser | Where-Object { $_.SID -like '*-501' }).Enabled } catch {}
try { $o.Shares = @(Get-SmbShare -ErrorAction Stop | Where-Object { $_.Name -notmatch '\$$' } | ForEach-Object { "$($_.Name)=$($_.Path)" }) } catch {}
try { $o.Bitlocker = (New-Object -ComObject Shell.Application).NameSpace($env:SystemDrive).Self.ExtendedProperty('System.Volume.BitLockerProtection') } catch {}
ConvertTo-Json -Compress -Depth 4 -InputObject $o
'''
ASR_NAMES = {
    '56a863a9-875e-4185-98a7-b882c64b5ce5': 'Block abuse of exploited vulnerable signed drivers',
    '7674ba52-37eb-4a4f-a9a1-f0f9a1619a2c': 'Block Adobe Reader from creating child processes',
    'd4f940ab-401b-4efc-aadc-ad5f3c50688a': 'Block all Office applications from creating child processes',
    '9e6c4e1f-7d60-472f-ba1a-a39ef669e4b2': 'Block credential stealing from LSASS',
    'be9ba2d9-53ea-4cdc-84e5-9b1eeee46550': 'Block executable content from email and webmail',
    '01443614-cd74-433a-b99e-2ecdc07bfc25': 'Block executables unless they meet prevalence, age or trusted-list criteria',
    '5beb7efe-fd9a-4556-801d-275e5ffc04cc': 'Block execution of potentially obfuscated scripts',
    'd3e037e1-3eb8-44c8-a917-57927947596d': 'Block JavaScript or VBScript from launching downloaded executables',
    '3b576869-a4ec-4529-8536-b80a7769e899': 'Block Office applications from creating executable content',
    '75668c1f-73b5-4cf0-bb93-3ecf5cb7cc84': 'Block Office applications from injecting code into other processes',
    '26190899-1602-49e8-8b27-eb1d0a1ce869': 'Block Office communication apps from creating child processes',
    'e6db77e5-3df2-4cf1-b95a-636979351e5b': 'Block persistence through WMI event subscription',
    'd1e49aac-8f56-4280-b9ba-993a6d77406c': 'Block process creations from PSExec and WMI commands',
    'b2b3f03d-6a65-4f7b-a9c7-1c7ef74a9ba4': 'Block untrusted and unsigned processes that run from USB',
    '92e97fa1-2edf-4476-bdd6-9dd0b4dddc7b': 'Block Win32 API calls from Office macros',
    'c1db55ab-c21a-4637-bb3f-a12568109d35': 'Use advanced protection against ransomware',
    'c0033c00-d16d-4114-a5a0-dc9b3a7d2ceb': 'Block use of copied or impersonated system tools',
    '33ddedf1-c6e0-47cb-833e-de6133960387': 'Block rebooting machine in Safe Mode',
}


def posture():
    """Returns (score 0-100, findings)."""
    out = []
    try:
        txt = E.run_ps_file(POSTURE_PS, timeout=120)
        s = json.loads(txt[txt.find('{'):]) if '{' in txt else {}
    except Exception:
        s = {}
    pts_total, pts_got = 0, 0

    def item(ok, weight, good, bad, fix, level_bad='medium', detail=''):
        nonlocal pts_total, pts_got
        pts_total += weight
        if ok is None:
            out.append(finding('Security settings', 'info', f'{good} - could not check', detail, '', fix))
            pts_got += weight / 2
        elif ok:
            pts_got += weight
            out.append(finding('Security settings', 'ok', good, detail))
        else:
            out.append(finding('Security settings', level_bad, bad, detail, '', fix))

    g = s.get
    others = []                                         # switched on (1); not snoozed (2) or expired (3)
    for a in g('AV') or []:
        av, _, st = str(a).rpartition('=')
        try:
            st = (int(st, 16) >> 12) & 0xF
        except ValueError:
            continue
        if st == 1 and not av.lower().startswith('windows defender'):
            others.append(av)
    # With another antivirus switched on, Windows puts Defender in passive mode or switches it off ("Not running")
    mode = str(g('AMRunningMode') or '').lower()
    standby = bool(others and ('passive' in mode or 'edr block' in mode or g('RealTimeProtectionEnabled') is False))

    def defender_item(*a):
        if not standby:                                 # these say nothing about a Defender that is not in charge
            item(*a)
    if standby:
        pts_total += 20
        pts_got += 17
        out.append(finding('Security settings', 'ok', f'{others[0]} is your main real-time antivirus (Defender is on standby)',
                           'Windows hands real-time protection to the antivirus registered in Windows Security.'))
        out.append(finding('Security settings', 'medium', 'Defender extras are paused while it is on standby',
                           'Attack-surface-reduction rules, network protection, unwanted-app blocking and Defender behaviour '
                           f'monitoring only work when Defender is the active antivirus. {others[0]} covers real-time scanning, but '
                           'those Defender layers are off, and the settings of Defender are not rated here. Note: if a paid trial '
                           'ends, the free version may have no real-time protection - Defender should switch itself back on; '
                           'check Windows Security when that happens.', '',
                           f'Best of both: in {others[0]} settings, turn off "Always register in Windows Security Center" so '
                           'Defender stays active and both protect you.' if 'malwarebytes' in others[0].lower() else
                           f'Nothing to do while {others[0]} is on and up to date.'))
    else:
      item(g('RealTimeProtectionEnabled'), 20, 'Defender real-time protection is on', 'Defender real-time protection is OFF',
         'Windows Security > Virus & threat protection > Manage settings > Real-time protection', 'critical')
    defender_item(g('IsTamperProtected'), 8, 'Tamper protection is on (makes it harder for malware to switch Defender off)', 'Tamper protection is OFF',
         'Windows Security > Virus & threat protection > Manage settings > Tamper Protection', 'high')
    defender_item(g('BehaviorMonitorEnabled'), 5, 'Defender behaviour monitoring is on', 'Defender behaviour monitoring is off', 'Hardening tab', 'high')
    defender_item(None if g('AntivirusSignatureAge') is None else g('AntivirusSignatureAge') <= 3, 5,
         'Defender virus definitions are up to date', f'Defender definitions are {g("AntivirusSignatureAge")} days old',
         'Windows Security > Virus & threat protection > Protection updates')
    defender_item(None if g('PUAProtection') is None else g('PUAProtection') == 1, 5, 'Blocking of unwanted/bundled apps (PUA) is on',
         'Blocking of potentially unwanted apps (PUA) is off', 'Hardening tab, or Windows Security > App & browser control > Reputation-based protection')
    defender_item(None if g('MAPSReporting') is None else g('MAPSReporting') > 0, 6, 'Cloud-delivered protection is on',
         'Cloud-delivered protection is off (Defender misses brand-new malware)', 'Windows Security > Manage settings > Cloud-delivered protection', 'high')
    defender_item(None if g('CloudBlockLevel') is None else g('CloudBlockLevel') >= 2, 3, 'Cloud block level is High or stronger',
         'Cloud block level is default (could be stricter)', 'Hardening tab', 'low')
    defender_item(None if g('EnableNetworkProtection') is None else g('EnableNetworkProtection') == 1, 5,
         'Network protection is on (blocks known malicious sites in every app)', 'Network protection is off', 'Hardening tab')
    ids = g('AsrIds')                   # [null] when no rule was ever set, which is how Windows comes; missing when not known
    on = [ASR_NAMES.get(str(i).lower(), str(i)) for i, a in zip(ids or [], g('AsrActions') or []) if i and a in (1, 6)]
    defender_item(None if ids is None else len(on) >= 8, 10,
         'Attack-surface-reduction rules' if ids is None else f'{len(on)} attack-surface-reduction rules active',
         f'Only {len(on)} of {len(ASR_NAMES)} attack-surface-reduction rules are active', 'Hardening tab', 'medium',
         '' if ids is None else 'Active: ' + ('; '.join(on) or 'none'))
    defender_item(None if g('EnableControlledFolderAccess') is None else g('EnableControlledFolderAccess') == 1, 3,
         'Ransomware protection (controlled folder access) is on', 'Ransomware protection (controlled folder access) is off',
         'Optional: Windows Security > Ransomware protection (games saving to Documents may need allowing)', 'low')
    excl = [x for x in (g('ExclusionPath') or []) + (g('ExclusionProcess') or []) + (g('ExclusionExtension') or [])
            if x and not str(x).startswith('N/A')]
    if excl:
        out.append(finding('Security settings', 'high' if any(E.user_writable(str(x)) or str(x).startswith('.') for x in excl) else 'medium',
                           f'Defender has {len(excl)} exclusion(s) - places it never scans', '\n'.join(map(str, excl)), '',
                           'Malware adds exclusions for itself. Remove any you did not add: Windows Security > Manage settings > Exclusions.'))
    elif any(str(x).startswith('N/A') for x in (g('ExclusionPath') or [])):
        out.append(finding('Security settings', 'info', 'Defender exclusions can only be read as administrator', '', '',
                           'To see them: Windows Security > Virus & threat protection > Manage settings > Exclusions.'))
    fw = g('Firewall') or []
    item(None if not fw else all(x.endswith('True') for x in fw), 8, 'Firewall is on for all networks',
         'Firewall is OFF for: ' + ', '.join(x.split('=')[0] for x in fw if x.endswith('False')),
         'Windows Security > Firewall & network protection', 'high')
    lua = reg_get(HKLM, r'Software\Microsoft\Windows\CurrentVersion\Policies\System', 'EnableLUA', 1)
    cpb = reg_get(HKLM, r'Software\Microsoft\Windows\CurrentVersion\Policies\System', 'ConsentPromptBehaviorAdmin', 5)
    item(lua == 1 and cpb != 0, 8, 'User Account Control (UAC) prompts are on', 'UAC is switched off - programs get admin rights silently',
         'Search "UAC" > Change User Account Control settings > top or second setting', 'critical')
    sac = reg_get(HKLM, r'System\CurrentControlSet\Control\CI\Policy', 'VerifiedAndReputablePolicyState', None)
    out.append(finding('Security settings', 'ok' if sac == 1 else 'info',
                       {1: 'Smart App Control is ON (blocks untrusted apps)', 2: 'Smart App Control is in evaluation mode',
                        0: 'Smart App Control is off'}.get(sac, 'Smart App Control state unknown'),
                       'Smart App Control blocks unknown/unsigned programs. It can only be re-enabled by resetting Windows.', ''))
    ss = reg_get(HKLM, r'Software\Microsoft\Windows\CurrentVersion\Explorer', 'SmartScreenEnabled', None)
    pol = reg_get(HKLM, r'Software\Policies\Microsoft\Windows\System', 'EnableSmartScreen', None)
    item(None if ss is None and pol is None else (pol != 0 and ss != 'Off'), 6, 'SmartScreen checks downloaded apps',
         'SmartScreen for apps is off', 'Windows Security > App & browser control > Reputation-based protection', 'high')
    hvci = reg_get(HKLM, r'System\CurrentControlSet\Control\DeviceGuard\Scenarios\HypervisorEnforcedCodeIntegrity', 'Enabled', 0)
    item(hvci == 1, 5, 'Memory integrity (core isolation) is on', 'Memory integrity (core isolation) is off',
         'Windows Security > Device security > Core isolation (some RGB/anti-cheat drivers may block it)', 'low')
    vdb = reg_get(HKLM, r'System\CurrentControlSet\Control\CI\Config', 'VulnerableDriverBlocklistEnable', 1)
    item(vdb != 0, 5, 'Microsoft vulnerable-driver blocklist is on', 'Vulnerable-driver blocklist is off', 'Hardening tab', 'medium')
    ppl = reg_get(HKLM, r'System\CurrentControlSet\Control\Lsa', 'RunAsPPL', 0)
    # 2 means "on, without a lock in the firmware", and only Windows 11 22H2 (build 22621) and newer act on it
    build = str(reg_get(HKLM, r'Software\Microsoft\Windows NT\CurrentVersion', 'CurrentBuildNumber', ''))
    unused = ppl == 2 and not (build.isdigit() and int(build) >= 22621)
    item(ppl in (1, 2) and not unused, 4, 'Local Security Authority protection is on (makes stealing passwords from memory harder)',
         'LSA protection is off' + (': it is set in a way that only Windows 11 22H2 and newer use' if unused else ''),
         'Windows Security > Device security > Core isolation > Local Security Authority protection', 'low')
    sb = reg_get(HKLM, r'System\CurrentControlSet\Control\SecureBoot\State', 'UEFISecureBootEnabled', None)
    item(None if sb is None else sb == 1, 4, 'Secure Boot is on', 'Secure Boot is off (boot-level malware possible)',
         'Enable Secure Boot in your motherboard BIOS/UEFI settings', 'medium')
    rdp = reg_get(HKLM, r'System\CurrentControlSet\Control\Terminal Server', 'fDenyTSConnections', 1)
    item(rdp == 1, 4, 'Remote Desktop is off', 'Remote Desktop is ON - your PC accepts remote logins',
         'Settings > System > Remote Desktop > Off (unless you use it)', 'medium')
    smb1 = reg_get(HKLM, r'System\CurrentControlSet\Services\mrxsmb10', 'Start', 4)
    item(smb1 == 4, 3, 'Old SMBv1 file sharing is disabled', 'Old SMBv1 file sharing is enabled (WannaCry-era hole)', 'Hardening tab', 'medium')
    ar = reg_get(HKLM, r'Software\Microsoft\Windows\CurrentVersion\Policies\Explorer', 'NoDriveTypeAutoRun', 0x91)
    item(ar == 0xFF, 2, 'AutoRun is disabled for all drives', 'AutoRun is not fully disabled', 'Hardening tab', 'low')
    wsh = reg_get(HKLM, r'Software\Microsoft\Windows Script Host\Settings', 'Enabled', 1)
    out.append(finding('Security settings', 'ok' if str(wsh) == '0' else 'info',
                       'Windows Script Host (.vbs/.js) is ' + ('disabled' if str(wsh) == '0' else 'enabled'),
                       'Most home users never need .vbs/.js scripts; disabling them stops the malware that needs them. Optional.',
                       '', 'Hardening tab (optional item)'))
    lh = g('LastHotfix')
    if lh:
        import datetime
        try:
            age = (datetime.date.today() - datetime.date.fromisoformat(lh)).days
        except ValueError:
            age = -2
        known = age >= -1                               # a date that is still to come says nothing about the updates
        item(age <= 40 if known else None, 6, 'Windows updates installed recently' + (f' ({lh})' if known else ''),
             f'Last Windows update was {age} days ago ({lh})', 'Settings > Windows Update > Check for updates', 'medium')
    if g('BuiltinAdmin'):
        out.append(finding('Security settings', 'medium', 'built-in Administrator account is enabled', '', '',
                           'Disable it unless you need it: lusrmgr.msc'))
    if g('Guest'):
        out.append(finding('Security settings', 'medium', 'Guest account is enabled', '', '', 'Disable it in lusrmgr.msc'))
    adm = g('Admins') or []
    me = os.environ.get('USERNAME', '').lower()
    if any(a.lower().endswith('\\' + me) for a in adm):
        out.append(finding('Security settings', 'info', 'you use an administrator account every day',
                           'Malware you run gets admin rights after a single UAC click. A standard account for daily use '
                           'makes that much harder. Members: ' + ', '.join(adm), '',
                           'Optional: create a separate admin account and make yours a standard user.'))
    sh = g('Shares') or []
    if sh:
        out.append(finding('Security settings', 'low', f'{len(sh)} folder(s) shared on the network', '\n'.join(sh), '',
                           'Stop sharing anything you do not need to share.'))
    bl = g('Bitlocker')
    out.append(finding('Security settings', 'info', 'BitLocker drive encryption is ' + ('ON' if bl in (1, 3, 5) else 'off'),
                       'Protects your files if the PC is stolen. Your choice.', ''))
    score = int(round(100 * pts_got / max(pts_total, 1)))
    return score, out


# ----------------------------------------------------------------------------- everything
def full_system_check(progress=None):
    steps = [('Security settings', lambda: posture()[1]), ('Start-up & persistence', audit_persistence),
             ('Programs running', audit_processes), ('Network', audit_network), ('Browser extensions', audit_extensions),
             ('Drivers', audit_drivers), ('ClickFix / pasted commands', audit_clickfix)]
    allf = []
    for i, (name, fn) in enumerate(steps):
        if progress:
            progress(i, len(steps), name)
        try:
            allf += fn()
        except Exception as e:
            allf.append(finding(name, 'info', f'check failed: {e.__class__.__name__}', str(e)[:300]))
    return allf


# ----------------------------------------------------------------------------- browser settings locked by policy
BROWSER_POLICY_KEYS = (('Chrome', r'Software\Policies\Google\Chrome'), ('Edge', r'Software\Policies\Microsoft\Edge'),
                       ('Brave', r'Software\Policies\BraveSoftware\Brave'))
BROWSER_POLICY_VALUES = {'HomepageLocation': 'home page', 'NewTabPageLocation': 'new tab page',
                         'DefaultSearchProviderSearchURL': 'search engine', 'DefaultSearchProviderName': 'search engine name',
                         'ProxyServer': 'proxy server', 'ProxyPacUrl': 'proxy script', 'ProxyMode': 'proxy mode'}


def audit_browser_policies():
    """Adware locks the home page, search engine or proxy through browser policies ("Managed by your organization")."""
    out = []
    for hive, label in ((HKCU, 'HKCU'), (HKLM, 'HKLM')):
        for br, key in BROWSER_POLICY_KEYS:
            vals = reg_values(hive, key)
            hits = [(BROWSER_POLICY_VALUES[n], v) for n, v in vals.items()
                    if n in BROWSER_POLICY_VALUES and str(v).strip() and not (n == 'ProxyMode' and str(v).lower() in ('direct', 'system'))]
            urls = reg_values(hive, key + r'\RestoreOnStartupURLs')
            if urls:
                hits.append(('pages opened at start-up', ', '.join(str(x) for x in urls.values())[:400]))
            if hits:
                out.append(finding('Browser settings', 'medium', f'{br} settings are locked by a policy ({label})',
                                   '\n'.join(f'{a}: {v}' for a, v in hits), '',
                                   f'Adware does this so you cannot change your home page, search engine or proxy back; the browser '
                                   f'then says "Managed by your organization". It is normal on a work or school PC. Otherwise delete the '
                                   f'registry key {label}\\{key} (or the values listed) and restart the browser.'))
        ff = r'Software\Policies\Mozilla\Firefox'
        subs = [x for x in reg_subkeys(hive, ff) if x.lower() in ('homepage', 'searchengines', 'proxy')]
        if subs:
            out.append(finding('Browser settings', 'medium', f'Firefox settings are locked by a policy ({label})',
                               'Locked: ' + ', '.join(subs), '',
                               f'Normal on a work or school PC. Otherwise delete {label}\\{ff} and restart Firefox.'))
    if not out:
        out.append(finding('Browser settings', 'ok', 'No browser home page, search engine or proxy is locked by a policy'))
    return out
