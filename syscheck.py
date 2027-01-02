# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Riza Karlsen
"""Ellis system checks: what is running, what is talking to the internet, what starts automatically,
browser extensions, drivers, ClickFix traces and Windows security settings. Read-only."""
import os, re, json, glob, time, array, ctypes, fnmatch, functools, hashlib, socket, struct, subprocess, winreg, zipfile, zlib
from ctypes import wintypes
from itertools import islice
import engine as E
import coderules as C
import hardening
import nearname

HKCU, HKLM = winreg.HKEY_CURRENT_USER, winreg.HKEY_LOCAL_MACHINE
W64, W32 = winreg.KEY_WOW64_64KEY, winreg.KEY_WOW64_32KEY
WINDIR = os.environ.get('SystemRoot', r'C:\Windows').lower()
APPDATA = os.environ.get('APPDATA', '')
LOCAL = os.environ.get('LOCALAPPDATA', '')


def finding(area, level, title, detail='', path='', fix=''):
    return {'area': area, 'level': level, 'title': title, 'detail': detail, 'path': path, 'fix': fix}


# What to do names a page: (words of the advice, that page for tools.open_settings; 'harden' is a page of Ellis). The first one
# that fits counts.
PAGES = (('Harden Windows page', 'harden'), ('settings > Exclusions', 'exclusions'), ('Security > Ransomware protection', 'ransomware'),
         ('Reputation-based protection', 'smartscreen'), ('> Core isolation', 'coreisolation'),
         ('Security > Firewall & network protection', 'firewall'), ('> Manage settings', 'threatsettings'),
         ('> Virus & threat protection', 'threat'), ('User Account Control settings', 'uac'),
         ('Settings > System > Remote Desktop', 'remotedesktop'), ('Settings > Windows Update', 'windowsupdate'),
         ('Settings > Network & internet > Proxy', 'proxy'))


def page_for(f):
    """The page where a finding is put right, or ''."""
    if f.get('level') == 'ok':
        return ''
    return next((page for words, page in PAGES if words in (f.get('fix') or '')), '')


def lowers(findings):
    """What the score lost points for, the most first."""
    lost = [{'title': f['title'], 'level': f['level'], 'points': f['points'], 'fix': f.get('fix') or '', 'page': page_for(f)}
            for f in findings if f.get('points')]
    return sorted(lost, key=lambda x: -x['points'])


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
    except (OSError, ValueError):           # (ValueError: a zero in the name, which any program can put there and no tool can open)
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
    except (OSError, ValueError):
        pass
    return out


def reg_get(hive, sub, name, default=None, flag=0):
    try:
        with winreg.OpenKey(hive, sub, 0, winreg.KEY_READ | flag) as k:
            return winreg.QueryValueEx(k, name)[0]
    except (OSError, ValueError):
        return default


# Windows' own tools that run a script, a library or another command named after them.
_HOSTS = ('rundll32', 'regsvr32', 'wscript', 'cscript', 'mshta', 'powershell', 'pwsh', 'cmd', 'conhost')
# Language runtimes. Many programs bring one along, properly signed, and what they do is in the script it is given.
_RUNTIMES = re.compile(r'(python|pypy|node|java|autoit|autohotkey|ruby|perl|php|lua|bun|deno|electron|rscript|julia)[\w.-]*$|pyw?$')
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


# What runs a file it is given on its command line, and what it takes a file with another ending for
_RUN_AS = {'cmd': 'bat', 'powershell': 'ps1', 'pwsh': 'ps1', 'wscript': 'vbs', 'cscript': 'vbs', 'mshta': 'hta', 'msbuild': 'ps1',
           'regsvr32': 'sct', 'rundll32': 'js', 'installutil': 'ps1', 'cmstp': 'bat', 'forfiles': 'bat', 'pcalua': 'bat', 'msxsl': 'js'}
_TRIES = {'cmd': ('.bat', '.cmd', '.vbs', '.js', '.wsf', '.py'), 'powershell': ('.ps1',), 'node': ('.js', '.cjs', '.mjs')}
_TEXT_EXT = (E.SCRIPT | _CODE_EXT) - (E.EXEC - E.SCRIPT)        # endings that say what kind of script it is; a .dll can be any
_RUN_EXT = _CODE_EXT | set('proj csproj vbproj targets props xml xsl inf rsp'.split())
_ALIKE = {'cmd': 'bat', 'psm1': 'ps1', 'psd1': 'ps1'}           # endings that are rated with the same rules
# %x%, a part of it (%x:~0,-3%), !x!, $env:x, $($env:x), and the folder PowerShell is in
_VARS = re.compile(r'%([^%\s:"=!]{1,64})(?::([^%\r\n]{1,64}))?%|!([^%\s:"=!]{1,64})(?::([^!\r\n]{1,64}))?!'
                   r'|\$(?:\(\$env:(\w{1,64})\)|\{?env:(\w{1,64}(?:\(x86\))?)\}?|\{?(pwd)\b\}?)', re.I)
# The same for everybody on this PC, or for this user: for a program whose own values Windows does not show
_USUAL = frozenset('temp tmp appdata localappdata userprofile public programdata systemdrive homedrive homepath systemroot windir comspec'.split())
# The words of a line as cmd and as PowerShell split it (quotes belong to a word: "C:\a b"\c.bat is one), and the marks between them
_CMD_WORDS = re.compile(r'((?:"[^"]*+"|[^\s"<>|&(),;=])++)|([<>|&()\n])')
_PS_WORDS = re.compile(r'((?:"[^"]*+"|\'[^\']*+\'|[^\s"<>|&(),;{}])++)|([<>|&();{}\n])')
_QUOTED = re.compile(r'"([^"]*)"|\'([^\']*)\'')
_SPLITS = re.compile(r'[\s\'<>|&;(,]')
_NAMED = re.compile(r'[^\s"\'<>|&;(){},=]+\.(?:' + '|'.join(sorted(_TEXT_EXT)) + r')(?![\w.])', re.I)
_SWITCH = re.compile(r'[-/@][\w-]{0,30}[:=]|script(?:let)?:', re.I)
_GLUED = re.compile(r'(.+?\.(?:bat|cmd|vbs|js|wsf|py|ps1))/', re.I)             # a.bat/x: cmd takes /x for a switch
_LOOP_VAR = re.compile(r'\$\{?(\w+)|%(?:~[a-z$]*?)?([a-z])(?![\w%])')
# The line takes text for code
_TEXT_RUN = re.compile(r'\b(?:i' r'ex|invoke-expression|scriptblock)\b', re.I)
_RUNS_TEXT = re.compile(r'\b(?:i' r'ex|invoke-expression|newscriptblock|invokescript)\b|\[[\w.]{0,40}scriptblock\](?!\s*[;,)])', re.I)

# Commands that only read, write, list or send the files they name: of cmd, of PowerShell, and the usual tools. A list of what is
# left out, not of what counts: a name that nobody knows may run its file.
_BUILT_IN = frozenset('type copy move ren rename del erase rd rmdir md mkdir dir echo rem title mklink cls ver vol pause exit goto shift '
                      'color date time path prompt verify break assoc ftype popd setlocal endlocal'.split())       # never a file beside cmd
_ONLY_READ = _BUILT_IN | frozenset(
    'more xcopy robocopy tree attrib icacls cacls takeown find findstr sort fc comp where certutil expand makecab print notepad '
    'get-content gc cat set-content add-content ac out-file tee-object tee new-item ni remove-item ri rm copy-item cp cpi move-item mi mv '
    'rename-item rni get-item gi get-childitem gci ls test-path get-filehash unblock-file select-string sls get-itemproperty gp '
    'set-itemproperty sp get-acl set-acl clear-content clc compare-object compare diff format-hex fhx get-authenticodesignature '
    'write-output write write-host write-verbose write-warning write-error resolve-path rvpa split-path convert-path cvpa get-command gcm '
    'get-help compress-archive expand-archive start-bitstransfer invoke-webrequest iwr invoke-restmethod irm '
    'git gh svn hg curl wget bitsadmin tar 7z zip unzip scp sftp rsync grep egrep fgrep rg sed awk head tail wc touch chmod stat file '
    'sha256sum md5sum cmp patch jq code notepad++ vim nvim nano eslint prettier tsc black ruff flake8 mypy pylint npm npx pnpm yarn'.split())
# PowerShell's own commands that run the file they are given
_STARTERS = frozenset('start-process saps start invoke-item ii start-job sajb start-threadjob register-scheduledjob invoke-command icm import-module ipmo '
                      'using set-alias sal new-alias nal invoke-pester invoke-build'.split())
_READ_CALL = re.compile(r'[.:](?:(?:read|write|append|copy|move)\w*|open(?:read|text|write)|exists|delete|parsefile|getlastwrite\w*)\s*\(', re.I)
_JOINS = re.compile(r'(?:\bjoin-path\s+(?:-path\s+)?|\[(?:system\.)?io\.path\]::combine\(\s*)("[^"]*"|\'[^\']*\'|[^\s"\'(),;]+)'
                    r'(?:\s+(?:-childpath\s+)?|\s*,\s*)("[^"]*"|\'[^\']*\'|[^\s"\'(),;]+)', re.I)
_GO_TO = frozenset('cd chdir pushd sl set-location push-location'.split())
_GLUED_VERB = re.compile(r'(cd|chdir|pushd|type|copy|move|ren|del|erase|rd|rmdir|md|mkdir|dir|echo)(?=[.\\/:])', re.I)
_IN_FRONT = frozenset(('call', 'do', 'else', 'try', 'finally', '.', 'start', 'if', ''))
_PS_DASH = '[-/\u2013-\u2015]'
_PS_VALUE = re.compile(_PS_DASH + r'(?:e[px]\w*|w\w*|v\w*|if|inp\w*|o\w*|conf\w*|cus\w*|set\w*|ps\w*)', re.I)
_PS_CODED = re.compile(_PS_DASH + r'e(?:c|n\w*)?', re.I)
_PS_FILE = re.compile(_PS_DASH + r'f(?:i(?:le?)?)?', re.I)
_PS_CODE = re.compile(_PS_DASH + r'c(?:o(?:m\w*)?)?', re.I)

# The options of a runtime: with a value that is no script; with a file of code that runs as well; with the code itself; and what in
# such code runs text or a file (python -c "print(open('a.txt').read())" only reads one)
_NEVER, _JS = '(?!)', r'(?<![\w.])eval\s*\(|new\s+Function\b|\brunIn\w*Context\b'
_OPTIONS = {k: tuple(re.compile(x) for x in v) for k, v in {
    'python': (r'-[WX]', _NEVER, r'-[bBdEhiIOPqRsSuvVx]*c',
               r'(?<![\w.])(?:exec|eval|execfile)\s*\(|builtins\w*\.(?:exec|eval)\b|\brunpy\b|\bFunctionType\b'),
    'node': (r'-C|--conditions|--config|--env-file(?:-if-exists)?|--experimental-config-file', r'-r|--require|--import|--(?:experimental-)?loader',
             r'-p?e|-p|--eval|--print', _JS),
    'bun': (r'-c|--config|--env-file|--cwd', r'-r|--preload|--require|--import', r'-p?e|-p|--eval|--print', _JS),
    'deno': (r'-c|--config|--import-map|--env-file|--lock|--cert', r'--preload|--require|--import', r'eval(?![\w.])', _JS),
    'php': (r'-[cdzt]|--php-ini|--define|--docroot', _NEVER, r'-r|--run', r'\b(?:eval|assert|(?:include|require)(?:_once)?)\b'),
    'java': (r'-p|--module-path', r'-javaagent', _NEVER, _NEVER),
    'perl': (_NEVER, _NEVER, r'-[aclnpsStTuUwWX\d]*[eE]', r'\b(?:eval|do|require)\b'),
    'ruby': (_NEVER, r'-r', r'-[aclnpsSvwW\d]*e', r'\b(?:\w*eval|load|require\w*)\b'),
    'rscript': (r'-g|--gui', _NEVER, r'-e', r'\b(?:source|eval)\b'),
    'julia': (r'-[JptCHm]|--(?:sysimage|procs|threads|home|cpu-target)', r'-L|--load', r'-[eE]|--eval|--print', r'\b(?:include\w*|eval)\b'),
    'lua': (_NEVER, _NEVER, r'-e', r'\b(?:dofile|load\w*|require)\b'),
    'autohotkey': (_NEVER, r'/include', _NEVER, _NEVER)}.items()}
_JS_FILE = re.compile(r'\b(?:require|import)\s*\(\s*["\'`]((?:\.{0,2}[\\/]|[a-z]:)[^"\'`]+)', re.I)
_PY_MODULE = re.compile(r'-[bBdEhiIOPqRsSuvVx]*m')
_PY_RUNNERS = frozenset('pdb profile cprofile trace coverage debugpy'.split())          # python -m pdb a.py runs a.py


def runs_files(name):
    """Whether a program of this name runs a script file it is given: a tool of Windows or a language runtime."""
    return _stem(name) in _RUN_AS or bool(_RUNTIMES.match(_stem(name)))


_really = {}


def runtime_of(path):
    """The name (without .exe) of the runtime or Windows tool that a program really is, whatever its file is called: malware brings
    along its own python.exe as updater.exe. '' for any other program. Only files the user can change are opened, once for each
    version. Not for a thread that has no time."""
    if runs_files(path or ''):
        return _stem(path)
    path = local_path(path or '')
    try:
        st = os.stat(path) if E.user_writable(path) else None
    except OSError:
        st = None
    if not st:
        return ''
    key = path.lower(), st.st_size, st.st_mtime_ns
    if key not in _really:
        name = _stem(built_as(path))
        while len(_really) >= 2000:
            del _really[next(iter(_really))]
        _really[key] = name if runs_files(name) else ''
    return _really[key]


def built_as(path):
    """The file name a program was built with, in small letters, or ''. A valid signature covers it."""
    return _built_as(path).lower().removesuffix('.mui')


def _built_as(path, names=('OriginalFilename', 'InternalName')):
    """The file name in the version details of a program, or ''. names: the details to ask for, the first one that is there counts."""
    try:
        with E.open_shared(path) as f:
            head = f.read(4096)
            pe = struct.unpack_from('<I', head, 0x3c)[0]
            count, opt, size = struct.unpack_from('<H', head, pe + 6)[0], pe + 24, struct.unpack_from('<H', head, pe + 20)[0]
            res = struct.unpack_from('<I', head, opt + (128 if head[opt:opt + 2] == b'\x0b\x02' else 112))[0]
            for i in range(min(count, 96)):
                start, raw, at = struct.unpack_from('<III', head, opt + size + 40 * i + 12)
                if start <= res < start + raw:
                    f.seek(at)
                    m = f.read(min(raw, 16 << 20))
                    lo, hi = E.version_block(m, res, lambda x: x - start if 0 <= x - start < len(m) else None) or (0, 0)
                    return next((v for n in names if (v := E.ver_string(m, n, lo, hi))), '')
    except (OSError, ValueError, struct.error):
        pass
    return ''


def _usual(names):
    return {n: os.environ[n] for n in names if n in _USUAL and n in os.environ}


def _part(value, how):
    """%x:~2,-3% and %x:a=b%, as cmd reads them: a part of the value, and the value with each a changed into b."""
    m = re.fullmatch(r'~(-?\d+)?(?:,(-?\d+))?', how)
    if m:
        value = value[int(m[1] or 0):]
        return value[:int(m[2])] if m[2] else value
    a, _, b = how.partition('=')
    return re.sub(re.escape(a), lambda _: b, value, flags=re.I) if a else value


class _Line:
    """What the command line of a started program does with the files it names. names: the ones it may run, each as (word, the
    folders it can be in, what the line runs a file of any name as, the endings to try, its group). Of a group only the first one
    that is there counts: a runtime runs one script, and the names after it are only given to that. Opens nothing."""

    def __init__(self, p):
        cmd, cwd, env = p['cmd'][:32768].strip(), p.get('cwd') or '', p.get('vars')
        self.stem, self.names, self.groups, self.room = p.get('runs') or _stem(p['path'] or p['name']), [], 0, 1 << 16
        self.env = dict(_usual(_USUAL) if env is None else env, cd=cwd, pwd=cwd, __cd__=cwd + '\\')
        self.where = (cwd,)                             # the folders the line is in and was in, the last one first
        self.read, self.used, self.guesses, self.held, self.loop = set(), set(), set(), [], ''
        # A name counts when the shell itself runs it (it stands where a command does, or is given to one of _STARTERS) or when a
        # runtime is given it as its script. What another program does with the names it is given is that program's own line.
        self.maybe, self.sure, self.called, self.whole, self.ran = [], False, False, None, []
        self.text, self.said = None, []                 # inside a quoted text: the variable it is put into, or ''; the names in such texts
        self.steps = 0                                  # commands so far: one of them can make the folder that a later one runs from
        shell = self.stem in ('cmd', 'powershell', 'pwsh')
        self.fed = 'ps1' if shell and _RUNS_TEXT.search(cmd) else None      # what it reads can then be the code
        cmd = re.sub(r'\bfile:/+', '', cmd, flags=re.I)
        path = p['path'] or ''
        rest = cmd[len(path) if path and cmd[:len(path)].lower() == path.lower() else re.match(r'(?:"[^"]*"?|[^\s"])*', cmd).end():]
        if self.stem == 'cmd':
            self.cmd(rest if re.search('/[ckr]', rest, re.I) else cmd)       # (its own name can be left out, or be glued to the /c)
        else:
            args = [re.sub(r'\\"|"', lambda m: m[0][1:], w) for w in E._LINE_WORDS.findall(rest)]
            as_ = self.program(self.stem, args[:args.index('<')] if '<' in args else args, 0)
            if as_ and '<' in args[:-1]:
                self.note(args[args.index('<') + 1], as_)
        self.variables()
        if self.stem in _RUN_AS and '"' not in rest:    # a path with blanks, where Windows' record of the line lost the quotes
            for m in islice(_FILE_ARG.finditer(rest), 64):
                first = m.group().split(None, 1)
                if len(first) > 1 and (first[0] not in self.read or first[0] in self.used):
                    self.note(m.group())

    def variables(self):
        """The names that were put into a variable, or handed on: they count when the variable is run."""
        if not self.held and not self.maybe and not self.said:
            return
        of = lambda words: {x or y for x, y in _LOOP_VAR.findall(' '.join(words).lower())} - {'env', 'pwd'}
        first = {}                                      # (a runtime runs one script: what comes after it is only given to that)
        for word, _, _, _, group in self.names:
            if word is not self.whole:
                first.setdefault(group or len(first) + 1j, word)
        ran, put = of([*first.values(), *self.ran]), [(of([var]), words, where, fed) for var, words, where, fed in self.held]
        for _ in range(3):                              # $b = $a; & $b
            for var, words, _, _ in put:
                if var & ran:                           # (not the variables in a whole script that is kept in one)
                    ran |= of(w for w in words if not _SPLITS.search(w))
        known = set().union(*(var for var, *_ in put))
        other = bool(ran - known)                       # & $_, or something that is not on the line
        read, used = of(self.read), of(self.used)
        for var, words, where, fed in put:
            if var & ran or (other or fed) and not var & (read - used):
                self.names += [(w, where, fed, (), 0) for w in words]
        if other:
            self.names += [(w, where, None, (), 0) for w, where in self.maybe]
        self.names += [name for var, name in self.said if of([var]) & ran]                  # $c = 'call a.bat'; cmd /c $c

    def given(self, word):
        """A name that a command is given."""
        if self.sure or self.fed:
            self.note(word)
        else:
            self.maybe.append((word, self.where))

    def note(self, word, as_=None, tries=(), group=0):
        name = (word, self.where, as_ or self.fed, tries, group)
        if self.text is None:
            self.names.append(name)
        else:
            self.said.append((self.text, name))

    def fill(self, word, early=False, ps=True):
        def value(m):
            if not ps and (m[5] or m[6] or m[7]):       # $env:x means nothing to cmd: PowerShell fills that in later
                return m[0]
            v = self.env.get((m[1] or not early and (m[3] or m[5] or m[6] or m[7]) or '').lower())
            if v is None or len(v) > self.room:         # (a line can name a long variable ten thousand times)
                return m[0]
            self.room -= len(v)
            v = _part(v, m[2] or m[4]) if m[2] or m[4] else v
            return v.replace(' ', '\1') if early and m.string[m.end():m.end() + 1] == '\\' else v       # (a folder is one word)
        return _VARS.sub(value, word) if '%' in word or '!' in word or '$' in word else word

    def cmd(self, text):
        """The own line of a cmd.exe."""
        m = re.search('/[ckr]', text, re.I)             # (wherever it is: also /d/s/ca.bat)
        if not m:
            return
        text = text[m.end():].strip()
        if text[:1] == '"':
            if text.count('"') != 2:                    # it drops the first and the last of more than two quotes
                a, _, b = text[1:].rpartition('"')
                text = a + b
            elif text[-1] == '"':
                text = text[1:-1]
                self.note(text)
                self.whole = text
        self.shell(text, False, 0)

    def shell(self, text, ps, deep):
        """The commands in a text of cmd or of PowerShell, one after the other."""
        if ps:
            text = re.sub(r'(["\'])\s*\+\s*\1', '', text)               # 'a' + 'b'
            text = _JOINS.sub(lambda m: '"' + '\\'.join(x.strip('"\'') for x in m.groups()) + '"', text.replace('`', ''))
            text = _READ_CALL.sub(' ;type ', text)
        else:
            text = self.fill(text, early=True)          # cmd fills in %x% before it looks at the line
            if '^' in text:                             # (^ and a blank: the blank belongs to the name)
                text = re.sub(r'("[^"]*")|\^(.?)', lambda m: m[1] or m[2].replace(' ', '\1'), text)
        tokens = (_PS_WORDS if ps else _CMD_WORDS).findall(re.sub(r'\d?>&\d', ' ', text))
        if len(tokens) > 1600:                          # nobody writes that. Of the middle only what looks like a script
            for w in dict.fromkeys(_NAMED.findall(' '.join(w for w, _ in tokens[800:-800]))):
                self.given(w)
            del tokens[800:-800]
        words, given, piped, to, last, called = [], [], [], '', '', False
        for w, mark in (*tokens, ('', '\n')):
            if w:
                if to == '>':
                    self.read.add(self.plain(w, ps))
                else:
                    (given if to else words).append(w)
                to = ''
            elif mark in '<>':
                to = mark
            else:
                to = ''
                self.called = called
                as_ = self.command(words, ps, deep) if words else None
                called = mark == '&'
                if as_:                                 # type a.txt | cmd, and cmd < a.txt
                    for x in piped + given:
                        self.note(self.plain(x, ps), as_)
                if as_ or mark not in '|()' or not words and last == '|':
                    piped = []
                piped += words if mark in '|()' else []         # (a & b: a gives b nothing)
                words, given = [], []
            last = mark

    def plain(self, word, ps):
        if '"' in word or ps and "'" in word:
            word = _QUOTED.sub(lambda m: m[1] or m[2] or '', word) if ps else word.replace('"', '')
        return self.fill(word, ps=ps).replace('\1', ' ')

    def command(self, raw, ps, deep):
        """One command. Returns what it takes its input for when that is code (a cmd without /c), else None."""
        if ps and raw[0][0] == '#':
            return None
        self.steps += 1
        loop, self.loop = self.loop, ''
        var = re.match(r'(\$[^=\s"\']+?)\+?=(.*)', raw[0], re.S) if ps else None
        if ps and raw[0][0] == '$' and (var or raw[1:2] and raw[1][0] in '+='):         # $a = 'b.ps1'
            loop, value = (var[1], var[2]) if var else (raw[0], raw[1].lstrip('+='))
            raw = [value] * bool(value) + raw[1 if var else 2:]
            if not raw or raw[0][0] not in '"\'$':                                       # (what a command returns is not known here)
                loop = ''
        elif ps and raw[0][0] == '$' and raw[1:2] == ['in']:                            # foreach ($a in 'b.ps1', 'c.ps1')
            loop, raw = raw[0], raw[2:]
        elif not ps and raw[0][0] == "'":                                               # for /f %a in ('a command')
            loop, raw = '', [w.strip("'") or '.' for w in raw]
        if not raw:
            return None
        if ps:
            raw = _not_compared(raw)
        words, sure = [self.plain(w, ps) for w in raw], self.sure
        if loop:
            self.held.append((loop, words, self.where, self.fed))
        elif ps and raw[0][0] in '"\'' and not self.called:                              # 'a.ps1', 'b.ps1' | ... is only a text
            for w in words:
                self.given(w)
        else:
            words = self.start_of(words, raw)
            if not words:
                return None
            first, args, verb = words[0], words[1:], _stem(words[0])
            script = E.ext_of(first) in _TEXT_EXT       # type.bat, python.cmd: a file, not the command of that name
            if script:
                self.note(first)
                verb = verb if runs_files(verb) else first.lower()
            elif not ps and (m := _GLUED_VERB.match(first)):                            # cd.. and del/q
                args, verb = [first[m.end():]] + args, m[1].lower()
            if verb in _GO_TO:
                self.go(args)
                return None
            if verb == 'set' and not ps:
                name, eq, value = args[0].partition('=') if args else ('', '', '')
                self.env[name.lower()] = value if eq else ' '.join(args[1:])
                return None
            if verb == 'for' and args[1:] and args[-1].lower() == 'in':
                self.loop = args[-2]
                return None
            if verb in _ONLY_READ:
                self.read.update(args)
                if not ps and verb not in _BUILT_IN:
                    self.note(first, tries=_TRIES['cmd'])
                for w in args if self.fed else ():
                    self.note(w)
                return None
            if verb in _RUN_AS or _RUNTIMES.match(verb):
                return self.program(verb, args, deep + 1)
            if self.text is None:
                self.used.update(words)
            if not ps or re.search(r'[\\/]', first):    # (PowerShell runs nothing out of its folder without .\)
                self.note(first, tries=_TRIES['powershell' if ps else 'cmd'])
            if ps and '$' in first and (self.called or raw[0] == '.'):                    # & $f
                self.ran.append(first)
            self.sure = sure or verb in _STARTERS
            for w in args:
                self.given(w)
        for w in raw if deep < 3 else ():               # (not in a value: a blank there belongs to a folder)
            fed, text = self.fed, self.text
            if text is None and not fed and not self.sure and (loop or w[0] in '"\''):         # "a.py has 3 lines" runs nothing
                self.text = loop
            w = _QUOTED.sub(lambda m: m[1] or m[2] or '', w) if ps else w.replace('"', '')
            if _VARS.fullmatch(w):                      # set x=call a.bat& !x!
                w = self.fill(w)
                # Coding assistants keep the script in a variable and run that. It does not make each file the script reads one that runs.
                self.fed = 'ps1' if _RUNS_TEXT.search(w) else None
            if _SPLITS.search(w):
                self.shell(w, ps, deep + 1)
            self.fed, self.text = fed, text
        self.sure = sure
        return None

    def start_of(self, words, raw):
        """The words of a command without what can stand in front of it."""
        i, n = 0, len(words)
        while i < n and (w := words[i].lstrip('@').lower()) in _IN_FRONT:
            i += 1
            if w == 'start':                            # start "title" /b a.bat
                i += i < n and raw[i][0] == '"'
                while i < n and words[i][:1] == '/':
                    i += 1 + (words[i].lower() == '/d')
            elif w == 'if':
                while i < n and words[i].lower() in ('/i', 'not'):
                    i += 1
                if i < n and words[i].lower() == 'exist':
                    self.read.update(words[i + 1:i + 2])
                i += 3 if words[i + 1:i + 2] and words[i + 1].lower() in ('equ', 'neq', 'lss', 'leq', 'gtr', 'geq') else 2
        return [words[i].lstrip('@')] + words[i + 1:] if i < n else []

    def go(self, words):
        to = ' '.join(w for w in words if w[:1] != '-' and w.lower() != '/d')
        to = local_path(os.path.join(self.where[0], to.replace('/', '\\')))
        if to:
            self.env['pwd'] = to
            self.where = (to, *[x for x in self.where if x != to][:7])

    def program(self, stem, args, deep):
        """A tool that runs what it is given, and its arguments. Returns the same as command()."""
        if stem not in ('cmd', 'powershell', 'pwsh'):   # (their words are looked at one by one)
            self.used.update(args)
        if deep > 4:
            for w in args:
                self.note(w)
        elif stem == 'cmd':
            i, m = next(((i, m) for i, w in enumerate(args) if (m := re.search('/([ckr])', w, re.I))), (0, None))
            if not m:
                return 'bat'
            rest = [w for w in (args[i][m.end():], *args[i + 1:]) if w]
            if len(rest) == 1:
                self.note(rest[0], tries=_TRIES['cmd'])
                self.shell(rest[0], False, deep)
            elif rest:
                self.command(rest, False, deep)
            return 'bat' if m[1] in 'kK' else None
        elif stem in ('powershell', 'pwsh'):
            return self.powershell(args, deep)
        elif stem in ('wscript', 'cscript', 'mshta', 'msbuild'):                    # the first name is the script, whatever its ending
            m = re.search(r'(?:^|\s)/{1,2}e:(\w)', ' '.join(args), re.I)
            as_ = {'mshta': 'hta', 'msbuild': 'ps1'}.get(stem) or m and ('js' if m[1] in 'jJ' else 'vbs')
            for w in args:
                if w[:1] == '@':                        # (a file with more arguments)
                    self.note(w)
                elif re.match(r'\w*script:|about:', w, re.I):
                    self.shell(' '.join(args), True, deep)
                    break
                elif w[:1] not in '/-':
                    if not w.lower().endswith(('.sln', '.slnx', '.slnf')):
                        self.note(w, as_)
                    break
        elif stem in _RUN_AS:
            for w in args:
                for x in dict.fromkeys((w, *w.split(','))):
                    self.note(x, _RUN_AS[stem] if stem in ('rundll32', 'regsvr32') else None)
                if deep < 3 and _SPLITS.search(w):
                    self.shell(w, True, deep + 1)
        else:
            return self.runtime(stem, args)
        return None

    def powershell(self, args, deep):
        i, coded = 0, False
        while i < min(len(args), 200) and re.match(_PS_DASH + '.', args[i]):
            w = args[i]
            i += 1
            if _PS_FILE.fullmatch(w):                   # what comes after the file is given to it
                self.note(args[i] if i < len(args) else '', tries=_TRIES['powershell'])
                return 'ps1' if args[i:i + 1] == ['-'] else None
            if _PS_CODE.fullmatch(w):
                break
            coded = coded or bool(_PS_CODED.fullmatch(w))
            i += bool(_PS_VALUE.fullmatch(w) or _PS_CODED.fullmatch(w))
        code = ' '.join(args[i:])
        if code in ('', '-'):
            return None if coded else 'ps1'
        if code[0] == '$' and not _SPLITS.search(code):  # powershell -c $code
            self.ran.append(code)
        self.shell(code, True, deep)
        return None

    def runtime(self, stem, args):
        lang = _RUNTIMES.match(stem)
        if not lang:                                    # a program that runs no script files
            return None
        lang = lang[1] or 'python'
        lang = {'pypy': 'python', 'electron': 'node'}.get(lang, lang)
        as_, tries = {'autoit': 'au3', 'autohotkey': 'ahk'}.get(lang, 'py'), _TRIES['node'] if lang in ('node', 'bun') else ()
        value, code_file, code, runs = _OPTIONS.get(lang) or _OPTIONS['autohotkey']
        self.groups += 1
        i, group, script = 0, self.groups, False
        while i < len(args):
            w = args[i]
            i += 1
            following = args[i] if i < len(args) else ''
            if w == '-':
                return as_
            if value.fullmatch(w):
                i += 1
            elif code_file.fullmatch(w):
                self.note(following, as_, tries)
                i += 1
            elif lang == 'java' and w in ('-cp', '-classpath', '--class-path'):         # the program, unless there is a -jar
                for x in following.split(';') if '-jar' not in args else ():
                    self.note(x, as_)
                i += 1
            elif m := code.match(w):
                text = (w[m.end():].lstrip('=') or following).replace('\\\\', '\\')
                for x in _QUOTED.findall(text) + re.findall(r'[^\s"\'`|;(){},=]+', text) if runs.search(text) else ():
                    self.note(x if isinstance(x, str) else x[0] or x[1], as_)
                for x in _JS_FILE.findall(text) if lang in ('node', 'bun', 'deno') else ():
                    self.note(x, as_, tries)
                return None
            elif lang == 'python' and (m := _PY_MODULE.match(w)):
                name = w[m.end():] or following
                i += not w[m.end():]
                if name.lower() not in _PY_RUNNERS:
                    for x in (name.replace('.', '\\') + end for end in ('.py', '\\__main__.py') if re.fullmatch(r'[\w.]+', name)):
                        self.guesses.add(x)             # (most are not beside it, but Python's own)
                        self.note(x, as_, group=group)
                    return None
            elif w[:1] == '-' or w[:1] == '/' and lang[:4] == 'auto':
                m = re.match(r'([-/][\w-]+)[=:](.+)', w)
                if m and code_file.fullmatch(m[1]):
                    self.note(m[2].split('=')[0], as_, tries)
            elif not (lang in ('bun', 'deno') and w in ('run', 'test')):
                self.note(w, as_, tries, group)
                if not script and lang in ('python', 'node'):                       # a folder is run by the file in it with this name
                    x = w.rstrip('\\/') + ('\\__main__.py' if lang == 'python' else '\\index.js')
                    self.guesses.add(x)
                    self.note(x, as_, group=group)
                script = True
        return None if script else as_


_COMPARES = re.compile(r'-(?:[ci]?(?:not)?(?:like|match|contains|in)|[ci]?(?:eq|ne|replace|split)|filter|include|exclude|pattern)', re.I)


def _not_compared(words):
    """The words without the names that something is only compared with: -like '*.ps1', -in 'a.ps1', 'b.ps1', -Filter *.bat."""
    out, skip = [], False
    for w in words:
        if not skip:
            out.append(w)
        skip = _COMPARES.fullmatch(w) is not None or skip and w.endswith(',')
    return out


def _paths(word, where):
    """The full paths on this PC that a word of a command line can mean, seen from these folders."""
    w, out = word.strip(' \t"\''), []
    m = _SWITCH.match(w)
    w = (w[m.end():] if m else w).lstrip('@').rstrip(',')
    for w in (w, *(_GLUED.findall(w[:1024]) if '/' in w else ())):
        w = re.sub(r'^\\\\[?.]\\(?=[a-z]:)', '', w.replace('/', '\\'), flags=re.I)
        if w and len(w) <= 1024 and not re.search(r'["<>|\0]|:\\\\', w) and not w.startswith('\\\\'):     # (never a network share)
            out += [x for x in (local_path(os.path.join(f, w)) for f in where) if x]
    return out


def _is_command(word):
    """Whether a quoted word is a command of its own ("cd sub & a.bat"), not the name of a file with a blank in it."""
    first, _, rest = word.strip().lower().partition(' ')
    return bool(rest) and (first[0] in '-/' or first.endswith('.exe') or bool(re.search('[&|;]', word))
                           or first in _ONLY_READ | _GO_TO | _IN_FRONT or '\\' not in first and runs_files(first))


def _matches(path):
    """The files that a name with * or ? means, among the first few thousand in the folder."""
    folder, name = os.path.split(path)
    like = re.compile(fnmatch.translate(name.replace('[', '[[]')), re.I)
    try:
        with os.scandir(folder) as rows:
            return [os.path.join(folder, x.name) for x in islice(rows, 4000) if like.match(x.name)][:64]
    except OSError:
        return []


def _scripts_of(p, looks=200):
    """({path in lower case: [path, the endings it is run as]} of the script files a started program was given, the paths of the ones
    that are not there). looks: files asked for at most. A line can name thousands, so the likely ones come first."""
    line, rows = _Line(p), ([], [], [], [], [])
    for x in dict.fromkeys(line.names):
        word, _, as_, tries, group = x
        code = E.ext_of(word.rstrip('"\', ')) in _RUN_EXT or '/' in word and _GLUED.match(word) or word[-4:].count('*')
        if code or as_ or tries:
            rows[0 if group else 1 if code and tries else 2 if code else 3 if as_ else 4].append(x)
    for row in rows[1:]:
        if len(row) > 50:                               # from both ends, or enough harmless ones in front would hide one
            row[:] = [x for two in zip(row, row[::-1]) for x in two][:len(row)]
    there, found, missing, done, lists = {}, {}, {}, {0}, 2
    for word, where, as_, tries, group in (x for row in rows for x in row):
        if group and group in done:
            continue
        paths, many = _paths(word, where), '*' in word or '?' in word
        if many:
            paths, lists = [y for x in paths for y in _matches(x)] if lists > 0 and '.' in word else [], lists - 1
        hit = False
        for x in paths:
            mine = E.user_writable(x)
            for y in (x, *(() if E.ext_of(x) in _RUN_EXT else (x + end for end in tries))) if mine or group else ():
                ext = E.ext_of(y)
                if not as_ and ext not in _RUN_EXT:
                    continue
                if y.lower() not in there:
                    looks -= 1
                    if looks < 0:
                        return found, list(missing)
                    there[y.lower()] = os.path.isfile(y)
                if there[y.lower()]:
                    hit = True
                    if mine:
                        own, row = ext if ext in _TEXT_EXT else '', found.setdefault(y.lower(), [y])
                        ends = [own or as_ or _RUN_AS.get(line.stem, 'py')]
                        if own and as_ in ('bat', 'ps1', 'hta') and _ALIKE.get(own, own) != as_:        # type a.js | cmd
                            ends.append(as_)
                        row += [end for end in ends if end not in row]
                    break
            if hit and not many:
                break
        if hit:
            done.add(group)
        elif paths and not many and not re.search('[$%]', paths[0]) and E.user_writable(paths[0]) and (
                E.ext_of(paths[0]) in _TEXT_EXT or as_ and E.ext_of(paths[0]) in ('txt', 'dat', 'tmp', 'log')):
            folder = os.path.dirname(paths[0])          # of a name nobody knows, only one that the line itself can make there
            if folder not in there:
                there[folder] = os.path.isdir(folder)
            if word in line.read or (there[folder] or line.steps > 1) and word not in line.guesses and not _is_command(word):
                missing[paths[0]] = True
    bare = {word.lower() for word, _, _, tries, _ in line.names if tries}
    for w in line.read:                                 # copy a.txt b.bat & b
        if E.ext_of(w) in _TEXT_EXT and w.lower().rpartition('.')[0] in bare:
            missing.update((x, True) for x in _paths(w, line.where[:1]) if E.user_writable(x) and not os.path.isfile(x))
    return found, list(missing)


def started_files(p, most=8):
    """[(path, the ending it is run as)] of the script files a started program was given, in places the user can write to.
    p: facts of the program with 'cwd' (its folder), 'vars' (its values of the variables its line names) and, for one that goes by
    another name, 'runs' (runtime_of). The ending is the file's own one, the one the line runs it as, or both ('js+bat')."""
    found = list(_scripts_of(p)[0].values())
    if len(found) > most:                               # many harmless ones in front, or behind, do not hide one
        found = found[:most - most // 2] + found[len(found) - most // 2:]
    return [(os.path.realpath(y) if '~' in y else y, '+'.join(ends)) for y, *ends in found]


def missing_files(p, most=8):
    """Full paths of the script files a started program's line names, in places the user can write to, that are not there (yet):
    "copy a.txt b.bat & b.bat" makes the file first. p as for started_files."""
    return _scripts_of(p)[1][:most]


def driver_file(cmd):
    """The file of a driver, '' for one that is not on a drive of this PC. Windows writes it in ways of its own, without quotes
    around a space: \\SystemRoot\\System32\\drivers\\x.sys, System32\\drivers\\x.sys, \\??\\C:\\Program Files\\x\\x.sys."""
    p = re.sub(r'^\\(?:\?\?|\\\?)\\', '', os.path.expandvars(str(cmd or '')).strip().strip('"'))
    if p.lower().startswith('\\systemroot\\'):
        p = os.path.join(WINDIR, p[12:])
    elif p and not re.match(r'[a-z]:|\\|unc\\', p, re.I):
        p = os.path.join(WINDIR, p)
    return local_path(p)


# A task can start a part of a program (a COM class) in place of a program. scheduled_tasks() writes it like this.
_COM_TASK = re.compile(r'COM handler (\{[0-9a-f-]{36}\})', re.I)
_CLSID, _PACKAGED = r'Software\Classes\CLSID', r'Software\Classes\PackagedCom\ClassIndex'


_HOLDERS = ('mscoree.dll', 'scrobj.dll')        # libraries of Windows that run what another value of the class names


def _class_file(clsid):
    """(the library or program behind a COM class, may its file alone tell whether the class is harmless?). What the user's
    own part of the registry says comes first, as in Windows. Any program can write there, so that is never plain."""
    for hive, flag in ((HKCU, 0), (HKLM, W64)):
        for how in ('InprocServer32', 'LocalServer32'):
            v = os.path.expandvars(str(reg_get(hive, f'{_CLSID}\\{clsid}\\{how}', '', '', flag) or '')).strip()
            if v:
                if how == 'InprocServer32':
                    f = v.strip('"')
                    f = f if os.path.isabs(f) else os.path.join(WINDIR, 'System32', f)
                else:
                    f = target_of(v)
                f = local_path(f)
                return f, bool(f) and hive == HKLM and not (E.user_writable(f) or how == 'LocalServer32' and lolbin_cmd(v)
                                                            or os.path.basename(f).lower() in _HOLDERS)
    return '', False


def _users_class(clsid):
    return any(clsid.lower() in map(str.lower, reg_subkeys(HKCU, k)) for k in (_CLSID, _PACKAGED))


def windows_class(clsid):
    """Is this a COM class of one of Windows' own packages? The end of a package's name is made from its publisher, and only
    administrators can write to that part of the registry. Not when the user's part names the class too: that one would be
    started."""
    if _users_class(clsid) or _class_file(clsid)[0]:
        return False
    owners = reg_subkeys(HKLM, f'{_PACKAGED}\\{clsid}', W64)
    return bool(owners) and all(x.lower().endswith('__cw5n1h2txyewy') for x in owners)


def task_classes(cmd):
    """What the COM classes that a task starts say about it: 'windows' when it starts nothing but Windows' own, 'plain' when
    looking at the files is enough, 'unclear' when it is not, '' when it starts none."""
    found = _COM_TASK.findall(str(cmd or ''))
    if not found:
        return ''
    if _COM_TASK.fullmatch(str(cmd).strip()) and windows_class(found[0]):
        return 'windows'
    plain = all(windows_class(c) or _class_file(c)[1] and not _users_class(c) for c in found[:16]) and len(found) <= 16
    return 'plain' if plain else 'unclear'


def startup_files(cmd, where=''):
    """What to look at for a start-up entry: its programs first, then the files they are told to run."""
    if where == 'Startup folder':
        return [cmd]
    if where == 'Driver':
        return [f for f in [driver_file(cmd)] if f]
    out, parts = {}, []
    if where.startswith('Scheduled task') and (classes := _COM_TASK.findall(str(cmd or ''))):
        cmd = re.sub(r'(?:^|; )' + _COM_TASK.pattern, '', str(cmd), flags=re.I)
        parts = [f for f in (_class_file(c)[0] for c in classes[:16]) if f]
    for f in targets_of(where, cmd) + [f for c in _commands(where, cmd)[:64] for f in named_files(c)] + parts:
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
ntdll.NtQuerySystemInformation.argtypes = [ctypes.c_ulong, ctypes.c_void_p, ctypes.c_ulong, ctypes.POINTER(ctypes.c_ulong)]
ntdll.NtQueryInformationProcess.argtypes = [wintypes.HANDLE, ctypes.c_ulong, ctypes.c_void_p, ctypes.c_ulong,
                                            ctypes.POINTER(ctypes.c_ulong)]


# The same calls for CommandWatch, made while keeping Python's lock (PyDLL). Each takes some microseconds, but a thread
# that gives the lock away waits up to 5 ms to get it back while a scan is running, and a tool that is gone after 20 ms
# would be gone before all its questions were asked.
_k32q, _ntq = ctypes.PyDLL('kernel32'), ctypes.PyDLL('ntdll')
_k32q.OpenProcess.restype = wintypes.HANDLE
_k32q.QueryFullProcessImageNameW.argtypes = k32.QueryFullProcessImageNameW.argtypes
_k32q.CloseHandle.argtypes = k32.CloseHandle.argtypes
_k32q.ReadProcessMemory.argtypes = [wintypes.HANDLE, ctypes.c_void_p, ctypes.c_void_p, ctypes.c_size_t, ctypes.POINTER(ctypes.c_size_t)]
_ntq.NtQueryInformationProcess.argtypes = ntdll.NtQueryInformationProcess.argtypes
_pids = (wintypes.DWORD * 8192)()


def pid_list(room=_pids):
    """The numbers of the programs running now, in Windows' order. The room is for one thread only: CommandWatch has this one,
    another thread brings its own. An array, not a list: two of them are compared as plain bytes, which is what most looks end with."""
    got = wintypes.DWORD()
    if not _k32q.K32EnumProcesses(room, ctypes.sizeof(room), ctypes.byref(got)):
        raise ctypes.WinError()
    return array.array('I', ctypes.string_at(room, got.value))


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


def _peek(h, at, n):
    b, got = ctypes.create_string_buffer(n), ctypes.c_size_t()
    return b.raw if at and _k32q.ReadProcessMemory(h, at, b, n, ctypes.byref(got)) and got.value == n else b''


def proc_where(pid, names=()):
    """(the folder a program works in, {name: value} of these of its environment variables), or ('', {}) when Windows does not
    let Ellis look. Only what is asked for is kept: a variable can hold a password."""
    h = _k32q.OpenProcess(0x1010, False, pid)           # query, read memory
    if not h:
        return '', {}
    try:
        wow, basic, n = ctypes.c_size_t(), _BASIC(), ctypes.c_ulong()
        _ntq.NtQueryInformationProcess(h, 26, ctypes.byref(wow), 8, ctypes.byref(n))        # ProcessWow64Information
        if _ntq.NtQueryInformationProcess(h, 0, ctypes.byref(basic), ctypes.sizeof(basic), ctypes.byref(n)):
            return '', {}
        # Where the block with the parameters is, and in it: the folder, the environment and its size. A 32-bit program has
        # its own block, and the 64-bit one is not kept right.
        for peb, fmt, at, size, folder, env, env_size in ([(wow.value, '<I', 0x10, 0x298, 0x24, 0x48, 0x290)] if wow.value else []) + [
                (basic.peb, '<Q', 0x20, 0x400, 0x38, 0x80, 0x3f0)]:
            wide = struct.calcsize(fmt)
            ptr = _peek(h, peb + at, wide)
            x = _peek(h, struct.unpack(fmt, ptr)[0], size) if ptr else b''
            if not x:
                continue
            cwd = _peek(h, struct.unpack_from(fmt, x, folder + wide)[0], struct.unpack_from('<H', x, folder)[0]).decode('utf-16-le', 'replace')
            if not cwd:
                continue
            got, want, n = {}, {v.lower() for v in names}, struct.unpack_from(fmt, x, env_size)[0]
            if want and 0 < n <= 1 << 20:
                for v in _peek(h, struct.unpack_from(fmt, x, env)[0], n).decode('utf-16-le', 'replace').split('\0'):
                    name, _, value = v.partition('=')
                    if name.lower() in want:
                        got[name.lower()] = value
            return cwd, got
        return '', {}
    finally:
        _k32q.CloseHandle(h)


def proc_script(p):
    """Adds to the facts of a program that was just started where it looks for its script (started_files)."""
    names = {n.lower() for m in _VARS.finditer(p['cmd'][:32768]) if (n := m[1] or m[3] or m[5] or m[6])}
    p['cwd'], p['vars'] = proc_where(p['pid'], names)
    if not p['cwd']:                                    # one with administrator rights: most values are the same for Ellis, and its
        p['cwd'], p['vars'] = proc_where(p['ppid'])[0], _usual(names)       # folder is often that of the program that started it
    return p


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


@functools.cache
def _me():
    """This process as it stands in a list of programs."""
    return os.getpid(), os.getppid(), os.path.basename(_path_cmd(wintypes.HANDLE(-1), False)[0]).lower()     # (-1: itself)


def short_list():
    """[(pid, parent's pid, name)] of the running processes in the short form that Windows 11 has since 24H2, without all their
    threads: less than a tenth of the work. None where Windows does not know it, or when the answer does not name Ellis itself rightly."""
    size, need = 1 << 17, ctypes.c_ulong()
    for _ in range(4):
        room = ctypes.create_string_buffer(size)
        got = ntdll.NtQuerySystemInformation(252, room, size, ctypes.byref(need)) & 0xffffffff      # SystemBasicProcessInformation
        if got != 0xC0000004:                       # STATUS_INFO_LENGTH_MISMATCH: more programs than there is room for
            break
        size = max(size, need.value) + (1 << 16)
    if got:
        return None
    start, raw, at, out = ctypes.addressof(room), room.raw[:need.value], 0, []
    try:
        while True:
            following, pid, parent, _, length, name = struct.unpack_from('<I4xQQQH6xQ', raw, at)
            where = name - start
            if name and not 0 <= where <= len(raw) - length:
                return None
            out.append((pid, parent, raw[where:where + length].decode('utf-16-le', 'replace') if name else '' if pid else '[System Process]'))
            if not following:
                break
            at += following
    except struct.error:
        return None
    return out if any((pid, parent, name.lower()) == _me() for pid, parent, name in out) else None


def list_processes(want_cmd=True, want_path=True):
    """Running processes by PID. want_path=False skips opening each process (names and parents only): much cheaper."""
    procs = {}
    for pid, parent, name in short_list() or ():
        path, cmd = proc_path_cmd(pid, want_cmd) if pid > 4 and want_path else ('', '')
        procs[pid] = {'pid': pid, 'ppid': parent, 'name': name, 'path': path, 'cmd': cmd}
    if procs:
        return procs
    snap = k32.CreateToolhelp32Snapshot(0x2, 0)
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
    'dwm.exe': ('system32',), 'explorer.exe': ('', 'syswow64'), 'regsvr32.exe': ('system32', 'syswow64'),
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
    try:
        h = E.V.open_to_read(path)                          # open meanwhile: no program can hold the file and Ellis with it
    except (OSError, ValueError):
        return ''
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
        fi = _WTFILE(ctypes.sizeof(_WTFILE), path, h, None)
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
    finally:
        k32.CloseHandle(h)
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


def trusted_launcher(who):
    return bool(who and who['signer'] and who['signer'].casefold() in TRUSTED_LAUNCH_SIGNERS)


def everyday(who, why):
    """Whether something rated Medium for these reasons is only listed: a launcher the user trusts started it, and nothing in
    it is what no launcher has a reason for."""
    return trusted_launcher(who) and not any(x.startswith(NEVER_LOWERED) or x in C.SERIOUS for x in why)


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


MOST_CODE = 1 << 17                                     # letters of one command line


_HANDS_ON = re.compile(r'\s*"?(?:[^"\s]*\\)?(?:wmic|schtasks|forfiles|conhost|wt|wsl|pcalua)(?:\.exe)?\b', re.I)


def _spare_makers(r, cmd):
    """An installation as the maker's own page describes it is no reason for a warning, as in coderules.rating."""
    if any(x[1] in C.FETCHES for x in r['reasons']) and C.from_the_maker([re.sub(r'\\+"', '"', cmd)]):
        r['reasons'] = [x for x in r['reasons'] if x[1] not in C.FETCHES]


def rate_command(r, cmd):
    """Rates a command that is stored somewhere: of a service, a start-up entry or the Run box."""
    E.analyze_command(r, cmd)
    given = code_on_line(cmd)
    if any(kind in ('ps1', 'bat') for kind, _ in given) or _HANDS_ON.match(str(cmd or '')):
        C.add_signs(r, '\n'.join(dict.fromkeys([cmd] + E.said(cmd)[0] + E.hidden_commands(cmd))))
    for kind, code in given:
        E.rate_given(r, kind, code, E.new_ctx(seconds=2))
    C.once(r)
    if not E.said(cmd)[0]:
        _spare_makers(r, str(cmd or ''))
    E.finalize(r)


_CODE_KIND = {'python': 'py', 'pypy': 'py', 'py': 'py', 'pyw': 'py', 'node': 'js', 'electron': 'js', 'bun': 'js', 'deno': 'js', 'ruby': 'rb', 'perl': 'pl', 'php': 'php',
              'rscript': 'r', 'julia': 'jl'}
_ADDRESS_CODE = re.compile(r'(?:^|["\s])(?:(vbscript|javascript|jscript):|about:\s*<)', re.I)


_QUOTE_MARKS = re.compile(r'(?<!\\)(\\*)"')


def _argument(word):
    """A word of a command line as the program gets it: \\" is a quote, and so is "" inside quotes; other quotes only hold it together."""
    out, inside, i = [], False, 0
    for m in _QUOTE_MARKS.finditer(word):
        if m.start() < i:                                               # (the second of two)
            continue
        n = len(m[1])
        out.append(word[i:m.start()] + '\\' * (n // 2))
        i = m.end()
        if n % 2:
            out.append('"')
        elif inside and word[i:i + 1] == '"':
            out.append('"')
            i += 1
        else:
            inside = not inside
    return ''.join(out) + word[i:]


def code_on_line(cmd, name='', deep=0):
    """[(the ending a file with it would have, code)] of the code that a program is given on its own command line, as with python -c,
    node -e and mshta vbscript:. name: of the program, when it is known better than from the line."""
    cmd = str(cmd or '')[:MOST_CODE].strip()
    word = E._LINE_WORDS.match(cmd)
    first, rest = (_argument(word[0]), cmd[word.end():]) if word else ('', cmd)
    if _stem(first) not in _RUN_AS and not _RUNTIMES.match(_stem(first)):       # (a path with blanks and no quotes)
        first, rest = _split_cmd(cmd)
    stem = _stem(name or first)
    if stem == 'cmd':
        m = re.search('/[ckr]', rest, re.I)
        text = rest[m.end():].strip() if m else ''
        if text[:1] == '"':
            text = text[1:].rpartition('"')[0] or text[1:]
        return [('bat', text)] + (code_on_line(text, deep=deep + 1) if deep < 3 else []) if text else []
    if stem in ('powershell', 'pwsh'):
        return [('ps1', x) for x in [' '.join(map(_argument, E._LINE_WORDS.findall(rest)))] + E.said(cmd)[0] if x.strip()]
    if stem in ('mshta', 'rundll32'):
        m = _ADDRESS_CODE.search(rest)
        kind = 'vbs' if m and (m[1] or '')[:1] in 'vV' and m[1] else 'js'
        return [(kind, x) for x in dict.fromkeys((rest[m.end():], rest[m.end():].replace('""', '"')))] if m else []
    lang = _RUNTIMES.match(stem)
    lang = lang and (lang[1] or 'python')
    if not lang or lang in ('java', 'autoit', 'autohotkey'):
        return []
    value, code_file, code, _ = _OPTIONS[{'pypy': 'python', 'electron': 'node'}.get(lang, lang)]
    args, i = [_argument(w) for w in E._LINE_WORDS.findall(rest)], 0
    while i < len(args):
        w = args[i]
        i += 1
        if value.fullmatch(w) or code_file.fullmatch(w):
            i += 1
        elif m := code.match(w):
            text = w[m.end():].lstrip('=') or ' '.join(args[i:i + 1])
            return [(_CODE_KIND.get(lang, 'lua'), text)] if text else []
        elif w[:1] != '-':                              # its script: what comes after it is only given to that
            break
    return []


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
    # (as for files: cm.exe and cad.exe are too short to be a likeness of cmd.exe, and ssms.exe is Microsoft's own)
    honest = len(_stem(name)) <= 3 or _stem(name) in nearname.HONEST or nearname._NUMBERED.fullmatch(_stem(name))
    for real in SYS_HOME if not honest else ():
        if lev1(name, real) and name not in SYS_HOME and path and not path.startswith(WINDIR.rstrip('\\') + '\\'):
            out.append(finding('Programs running', 'high', f'"{p["name"]}" has almost the same name as {real}',
                               f'Path: {p["path"]} (PID {p["pid"]})', p['path']))
            break
    par = procs.get(p['ppid'], {})
    if name in SCRIPT_HOSTS and par.get('name', '').lower() in OFFICE_APPS:
        out.append(finding('Programs running', 'high', f'{par.get("name")} started {p["name"]}',
                           'Office/PDF apps starting command tools is a classic sign of a malicious document.\n'
                           + C.excerpt(C.hide_secrets(cmd), 500), p['path']))
        out[-1]['what'] = cmd
    given = code_on_line(cmd, name) if cmd else []
    if (name in SCRIPT_HOSTS or given) and cmd:
        t, held = E.new_result('process'), []
        if name in SCRIPT_HOSTS:                            # (developers give Python and Node.js code all day: only strict rules there)
            E.analyze_command(t, cmd)
        read, says = E.read_in_full(cmd), E.said(cmd)[0]
        if name in ('wmic.exe', 'schtasks.exe', 'forfiles.exe'):        # (what they start is in their own line)
            for pts, why in C.signs(cmd):
                if why in C.SERIOUS:
                    E.add(t, pts, why)
        if name in ('powershell.exe', 'pwsh.exe', 'cmd.exe'):
            # (code can also be handed over in a variable. What is in it is not shown: it can be a password)
            held = [v for v in (p.get('vars') or {}).values() if len(v) >= 15 and _TEXT_RUN.search(cmd)]
            for v in held:
                E.analyze_command(t, v)
            C.add_signs(t, '\n'.join(dict.fromkeys([cmd] + says + E.hidden_commands(cmd))), *held)
        for kind, code in given + [('ps1', v) for v in held]:
            E.rate_given(t, kind, code, E.new_ctx(seconds=2))
        C.once(t)                                           # (the line and the text in it can show the same act)
        if not held and not says:
            _spare_makers(t, cmd)
        E.finalize(t)
        if t['score'] >= 20 and not (name == 'schtasks.exe' and E.plain_task_command(t, cmd)):
            if E.V.own_child(p['pid'], p.get('born')):
                return out                                  # a helper Ellis started itself (its Windows notifications)
            who, chain = launcher(p, procs)
            level, title, kind = t['level'], f'{p["name"]} is running a suspicious command (PID {p["pid"]})', ''
            unread, today, signs = False, time.strftime('%Y-%m-%d'), [x for x in t['reasons'] if x[0] > 0]
            serious = any(x[1].startswith(NEVER_LOWERED) and not (x[1] == E.ENCODED_BLOCK and read) or x[1] in C.SERIOUS for x in t['reasons'])
            harm = not E.only_form(t) or any(x[1].startswith(NEVER_LOWERED + (E.SCRIPT_RULES[14][1],)) and x[1] != E.ENCODED_BLOCK
                                             for x in t['reasons'])
            if not harm and any(len(x) >= 15 for x in says):
                some = [x for x in signs if x[1] not in E.FORM_ONLY]
                if level == 'high' and read and all(x[0] < 12 for x in some):       # hidden and long, but not hidden from Ellis
                    level = 'medium'
                if level == 'medium':
                    hidden, unread = any(x[1] == E.HIDDEN_ENCODED for x in signs), True
                    kind = command_kind(cmd, who, today if hidden else '')
                    title = (f'{who["name"] if who else "A program"} started {p["name"]} with an encoded command. '
                             + ('Ellis could not read all of it' if not read else f'Something to look at: it {some[0][1]}' if some
                                else 'Ellis found no sign of harm in it, but cannot be sure'))
            if trusted_launcher(who) and level == 'medium' and not serious:
                level, title, kind = 'info', f'{p["name"]} command from {who["name"]} (signed by {who["signer"]}, a launcher you trust)', ''
            elif level == 'medium' and not unread:          # once a day for the same command of the same program
                most = max([x for x in signs if x[1] not in C.FORM] or signs, key=lambda x: x[0])
                title = f'{p["name"]} was started with a command that {C.phrase(most[1])}'
                kind = command_kind(cmd, who, '\0'.join([today] + held))
            says = '\n\n'.join(x for x in says if re.search('[!-~]', x))     # (not a word after another tool's /e)
            out.append(finding('Programs running', level, title,
                               f'Launch chain: {chain}\n\nCommand: {C.excerpt(C.hide_secrets(cmd), 300 if says else 800)}'
                               + (f'\n\nWhat it says ({len(says)} letters): {C.excerpt(C.hide_secrets(says), 1500)}' if says else '')
                               + '\n\nWhy it was flagged: ' + '; '.join(x[1] for x in signs), p['path']))
            # for the monitor: what makes this finding another one than the last, and whether it is told for what the command does
            # or only because it is encoded and Ellis cannot judge it
            out[-1].update(what=f'{starter(who)}\0{cmd}', kind=kind, why={x[1] for x in signs}, harm=not unread)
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
    results = E.scan_in_order([p['path'] for p in seen.values()], {'defender': False})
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
    for r in E.scan_in_order(check, {'defender': False}):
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
        # (a program that is called COM is written with quotes, so that it cannot pass for a class)
        cmd = '; '.join([(f'"{c}" {a}' if re.match(r'\s*com\b', c, re.I) else c + ' ' + a).strip() for c, a in cmds]
                        + [f'COM handler {x.strip()}' for x in re.findall(r'<ClassId>(.*?)</ClassId>', body)])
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
            if v.get('UseFilter'):                      # the same for one path only: in a key below
                for part in reg_subkeys(HKLM, base + '\\' + sk, flag):
                    d = reg_get(HKLM, f'{base}\\{sk}\\{part}', 'Debugger', '', flag)
                    if d:
                        ent[f'IFEO\\{sk}\\{part}'] = ('Image File Execution Options (debugger hijack)', sk, str(d))
        base2 = r'Software\Microsoft\Windows NT\CurrentVersion\SilentProcessExit'
        for sk in reg_subkeys(HKLM, base2, flag):
            v = reg_values(HKLM, base2 + '\\' + sk, flag)
            if v.get('MonitorProcess'):
                ent[f'SilentProcessExit\\{sk}'] = ('Silent process exit monitor', sk, str(v['MonitorProcess']))
    for flag, bits in ((W64, ''), (W32, ' (32-bit)')):
        win = reg_values(HKLM, r'Software\Microsoft\Windows NT\CurrentVersion\Windows', flag)
        if win.get('AppInit_DLLs') and win.get('LoadAppInit_DLLs'):
            ent['AppInit_DLLs' + bits] = ('AppInit_DLLs (loads into every program)', 'AppInit_DLLs' + bits, str(win['AppInit_DLLs']))
    for sk in reg_subkeys(HKLM, r'Software\Microsoft\Active Setup\Installed Components', W64):
        sp = reg_get(HKLM, r'Software\Microsoft\Active Setup\Installed Components\\' + sk, 'StubPath', '', W64)
        if sp and any(map(E.user_writable, startup_files(sp))):
            ent[f'ActiveSetup\\{sk}'] = ('Active Setup', sk, str(sp))
    for sk in reg_subkeys(HKLM, r'System\CurrentControlSet\Services'):
        v = reg_values(HKLM, r'System\CurrentControlSet\Services\\' + sk)
        ip = str(v.get('ImagePath', ''))
        if ip and v.get('Start', 4) in (0, 1, 2, 3):
            kind = v.get('Type', 0)                     # (one that is no number must not end the whole list)
            ent[f'Service\\{sk}'] = ('Driver' if isinstance(kind, int) and kind < 16 else 'Service', sk, ip)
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


def _usual_logon(name, cmd):
    """Whether Winlogon's Shell or Userinit is what Windows comes with, in any of the ways to write it. The folder of Windows is
    asked from Windows, and %windir% is not looked up: a program can set that for the user."""
    folder = E.V.windows_dir().lower()
    v = re.sub(r'%(?:systemroot|windir)%', lambda _: folder, cmd.strip().lower())
    v = re.sub(r'^"([^"]*)"', r'\1', v.rstrip(', '))
    return v in (('explorer.exe', folder + '\\explorer.exe') if name == 'Shell' else
                 ('userinit.exe', folder + '\\system32\\userinit.exe'))


# The one task of Windows that starts PowerShell with a hidden window: it takes out the old file sharing (SMBv1) when nobody uses it.
# Only in exactly this form, with a script in a folder that only Windows itself can write to.
_SMB1_TASK = re.compile(r'\\Microsoft\\Windows\\SMB\\UninstallSMB1(?:Client|Server)Task\0(%windir%\\system32\\windowspowershell\\v1\.0\\)power'
                        r'shell\.exe(?: -(?:executionpolicy unrestricted|noninteractive|noprofile|windowstyle hidden))* '
                        r'"& \1modules\\smbshare\\disableunusedsmb1\.ps1 -scenario (?:client|server)"', re.I)


def audit_persistence(progress=None):
    out = []
    ent = autostart_entries()
    if not getattr(ent, 'tasks_known', True):
        out.append(finding('Start-up & persistence', 'medium', 'the scheduled tasks could not be checked',
                           'Windows did not give Ellis the list of scheduled tasks. Malware often starts from one, and none of them was '
                           'looked at. This does not mean that there is a harmful one.', '',
                           'Open "Task Scheduler" from the Start menu: when a task is damaged, it names that task. Delete it there if you '
                           'do not need it, and check again.'))
    targets = {}
    for eid, (where, name, cmd) in ent.items():
        low = cmd.lower()
        if where.startswith('Winlogon'):
            ok = {'Shell': 'explorer.exe', 'Userinit': E.V.sys_exe('userinit.exe') + ','}
            if not low.strip(' ,') and name not in ok or name in ok and _usual_logon(name, cmd):
                continue
            if name in ok:
                out.append(finding('Start-up & persistence', 'critical', f'Winlogon {name} has been changed',
                                   f'Value: {cmd}\nExpected: {ok[name]}', target_of(cmd),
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
            # On a PC of a company that is how every extension comes. Never for one that does not come from a store.
            work = not any(k in low for k in known) and 'HKLM' in where and hardening.managed_pc() and \
                re.fullmatch(r'[a-p]{32}(?:;https://(?:clients2\.google\.com|edge\.microsoft\.com)/[^;@]*)?', low.strip())
            lvl = 'low' if any(k in low for k in known) else 'medium' if work else 'high'
            out.append(finding('Browser extensions', lvl, f'{where}: {cmd[:40]}',
                               'An extension forced in by policy cannot be removed in the browser. Malware '
                               'uses this to keep a data-stealing extension installed.'
                               + (' An organisation manages this PC, and its IT staff adds extensions in the same way.' if work else ''), '',
                               'If you do not know it, ask your IT staff about it.' if work else
                               'If you do not know it, delete the policy value (admin) and remove the extension.'))
            continue
        if where in ('Service', 'Driver'):
            raw = cmd.replace('\\??\\', '').replace('\\SystemRoot\\', WINDIR + '\\').strip().strip('"')
            tp = driver_file(cmd) if where == 'Driver' else raw if os.path.isfile(raw) else target_of(raw)
            if tp.lower().startswith(('system32\\', '\\systemroot')):
                tp = os.path.join(WINDIR, tp.split('\\', 1)[-1] if tp.lower().startswith('\\') else tp)
            if E.user_writable(tp) or (tp and not os.path.exists(tp) and where == 'Driver' and False):
                targets.setdefault(tp, []).append((where, name, cmd))
            if where == 'Service':
                for f in named_files(cmd):
                    if E.user_writable(f) and f.lower() != os.path.normpath(tp or '.').lower():
                        targets.setdefault(f, []).append((where, name, cmd))
                t = E.new_result('cmd')
                rate_command(t, cmd)
                if t['score'] >= 20:
                    out.append(finding('Start-up & persistence', 'high', f'Service "{name}" starts a suspicious command',
                                       f'Command: {cmd}\n\nWhy it matters: ' + '; '.join(x[1] for x in t['reasons'] if x[0] > 0),
                                       tp, 'A service runs with full rights each time Windows starts. If you do not know this '
                                       'one, run a full scan before you change anything.'))
            continue
        if _SMB1_TASK.fullmatch(f'{name}\0{cmd}'):
            continue
        files = startup_files(cmd, where)
        if where.startswith('Scheduled task') and (name.startswith('\\Microsoft\\') and not any(map(E.user_writable, files))) \
                and not re.search(r'(powershell|pwsh|mshta|wscript|cscript|certutil|bitsadmin)', (cmd or '')[:8192].lower()):
            continue
        tp = files[0] if files else ''
        t = E.new_result('cmd')
        if lolbin_cmd(cmd) or code_on_line(cmd):
            rate_command(t, cmd)
        if lolbin_cmd(cmd) or t['score'] >= 20:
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
        # A program that was uninstalled took its folder with it, and hardware tools delete the driver they put in Temp
        gone = w[0] == 'Driver' or not os.path.lexists(os.path.dirname(p))
        out.append(finding('Start-up & persistence', 'low' if gone else 'medium', f'{w[0]} "{w[1]}" points to a file that no longer exists',
                           f'Command: {w[2]}', '', 'Leftover from removed software or cleaned malware - safe to remove.'))
    for r in E.scan_in_order(files, {'defender': False}):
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


# Sites that malware sends to a fake page, by a whole part of the name ("reset.example.com" is not ESET); "bank" also inside a word
_KNOWN_SITE = re.compile(r'(?:^|[.-])(?:google|gmail|youtube|microsoft|microsoftonline|windowsupdate|live|outlook|office|defender|malwarebytes|paypal|amazon|apple|icloud|'
                         r'facebook|instagram|steam(?:community|powered)?|discord(?:app)?|github|roblox|epicgames|coinbase|binance|virustotal|avast|avg|kaspersky|eset|norton|'
                         r'mcafee|bitdefender|sophos|avira)(?=[.-]|$)|bank', re.I)
# Sites that keep a PC safe: malware blocks these. (Lists against advertisements block other names of the same makers.)
_SAFETY_SITE = re.compile(r'(?:^|\.)(?:windowsupdate|update\.microsoft|download\.microsoft|wdcp\.microsoft|wdcpalt\.microsoft|smartscreen\.microsoft|smartscreen-prod\.microsoft|'
                          r'defender\.microsoft|security\.microsoft|malwarebytes|virustotal|avast|avg|kaspersky|eset|norton|mcafee|bitdefender|sophos|avira|bleepingcomputer)\.[a-z]{2,6}$', re.I)
_NOWHERE = re.compile(r'0(?:\.0){0,3}|127(?:\.\d{1,3}){1,3}|::1?')


def hosts_findings(text, path=''):
    """What the hosts file of Windows does. An entry is an address and the names that lead there; a name that leads nowhere is blocked,
    which lists against advertisements and trackers do by the thousand."""
    entries, bad = [], []
    for line in text.splitlines():
        words = line.lstrip('\ufeff').split('#')[0].split()
        if len(words) < 2 or not re.fullmatch(r'[\d.]{1,15}|[\da-f:.%]{2,60}', words[0], re.I):
            continue
        entries.append(' '.join(words))
        rule = _SAFETY_SITE if _NOWHERE.fullmatch(words[0]) else _KNOWN_SITE
        if any(rule.search(w.rstrip('.')) for w in words[1:]):
            bad.append(' '.join(words))
    if bad:
        return [finding('Network', 'high', 'hosts file redirects well-known websites', '\n'.join(bad[:30]), path,
                        'Malware edits this to block security sites or send you to fake ones.')]
    if entries:
        return [finding('Network', 'low', f'hosts file has {len(entries)} custom entries', '\n'.join(entries[:40]), path)]
    return []


def audit_wmi_and_misc():
    out = []
    ps = r'''
$c = @(Get-CimInstance -Namespace root\subscription -ClassName __EventConsumer -ErrorAction Stop |
  ForEach-Object { [pscustomobject]@{n = $_.Name; c = $_.CimClass.CimClassName; t = "$($_.CommandLineTemplate)$($_.ScriptText)$($_.ScriptFileName)"} })
ConvertTo-Json -Compress -InputObject $c
'''
    try:
        out_txt = E.run_ps_file(ps, timeout=60)
        for c in json.loads(out_txt[out_txt.find('['):] if '[' in out_txt else ''):         # (no answer is not an empty list)
            if c.get('n') == 'SCM Event Log Consumer' and c.get('c') == 'NTEventLogEventConsumer':
                continue                                # part of Windows: it writes a line in the event log. Another kind runs something
            out.append(finding('Start-up & persistence', 'high', f'WMI event consumer "{c.get("n")}" ({c.get("c")})',
                               'WMI subscriptions run code invisibly on events; a favourite fileless-malware trick.\n'
                               + (c.get('t') or '')[:800], '', 'Remove it with admin PowerShell if you did not create it.'))
    except Exception:
        out.append(finding('Start-up & persistence', 'low', 'WMI event consumers could not be checked',
                           'Windows did not say which commands WMI runs on events. Malware seldom uses this way to start.'))
    # hosts file
    hp = os.path.join(WINDIR, r'System32\drivers\etc\hosts')
    try:
        with open(hp, encoding='utf-8-sig', errors='replace') as f:
            out += hosts_findings(f.read(16 * 1024 * 1024), hp)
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
             6: 'web store, asked for by a program', 7: 'policy', 8: 'command line', 9: 'policy', 10: 'built-in'}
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


def extension_code(where, man=None, until=None):
    """[(points, reason)] for what the scripts of an installed extension do. `where`: its folder, or its .xpi file (Firefox). Only reads."""
    import extwatch
    where = version_folder(where)
    return extwatch.code(where, man, until) if where else []


def version_folder(where, used=''):
    """The folder with the files of an extension, when `where` may be the one above those of its versions. used: what the browser noted as the one in use."""
    if not where or os.path.isfile(where) or os.path.isfile(os.path.join(where, 'manifest.json')):
        return where
    if isinstance(used, str) and '..' not in used and os.path.isfile(os.path.join(where, name := os.path.basename(used.replace('/', '\\')), 'manifest.json')):
        return os.path.join(where, name)
    return max(glob.glob(os.path.join(glob.escape(where), '*', 'manifest.json')), key=os.path.getmtime, default='')[:-len('manifest.json') - 1]


NOT_READ = 'Ellis did not get to read its scripts this time'


_EXT_READ = {}                              # what this process read itself: {(extension, folder): its last look}


def _looked_at(key, where, man, known, until, records):
    """(what the scripts of an extension do and whether they are still those of the store, what its files look like). Taken from `known` when its
    files and the rules are still the same (extwatch.Watch asks often)."""
    import extwatch
    look = extwatch.mark(where)
    was = (known or {}).get(key) or {}
    if records is None:                     # the system check takes no file's word for it, only what was read since Ellis started
        was = _EXT_READ.get((key, where)) or {}
    slow = look and f'{look} slow {int(time.time() // 86400)}'
    if look and was.get('mark') in (look, slow) and was.get('rules') == extwatch.rules() and isinstance(was.get('code'), list):
        try:
            return [(int(p), str(w)) for p, w in was['code']], was['mark']
        except (TypeError, ValueError):
            pass
    if time.monotonic() > until:
        return [(0, NOT_READ)], ''
    until = min(time.monotonic() + (3 if records is None else 12), until)
    found = extension_code(where, man, until)
    if os.path.isdir(where) and (odd := extwatch.altered(where, until)):
        found.append((60, f'{extwatch.ALTERED} ({odd[0][:80]}' + (f' and {len(odd) - 1} more)' if len(odd) > 1 else ')')))
    if any(w == extwatch.SLOW for _, w in found):
        look = slow                                 # (the PC may have been busy: read again tomorrow, not each time a browser saves something)
    if look and (look != slow or records is not None):
        if len(_EXT_READ) > 2000:
            _EXT_READ.clear()
        _EXT_READ[key, where] = {'mark': look, 'rules': extwatch.rules(), 'code': sorted(found, reverse=True)}
    return sorted(found, reverse=True), look


def _extension_level(pts, sure, disabled):
    lvl = 'critical' if sure else 'high' if pts >= 45 else 'medium' if pts >= 25 else 'low'
    return lvl if not disabled or lvl == 'low' else 'medium' if sure else 'low'


def extension_stamp():
    """Something that is different as soon as a browser added, changed or removed an extension. Takes a few thousandths of a second."""
    out = []
    for _, rel in BROWSERS:
        root = os.path.normpath(os.path.join(LOCAL, rel))
        for p in [root] + [os.path.join(root, x) for x in (os.listdir(root) if os.path.isdir(root) else ())]:
            for name in ('Secure Preferences', 'Extensions'):
                try:
                    out.append((p, name, os.stat(os.path.join(p, name)).st_mtime_ns))
                except OSError:
                    continue
    for p in glob.glob(os.path.join(APPDATA, r'Mozilla\Firefox\Profiles\*\extensions.json')):
        try:
            out.append((p, '', os.stat(p).st_mtime_ns))
        except OSError:
            continue
    return out


def audit_extensions(records=None, known=None):
    """records: a list that gets what each extension looks like, for extwatch.Watch; known: what it looked like at the last look."""
    import extwatch
    code_until = time.monotonic() + (20 if records is None else 240)      # (reading the scripts of all extensions together)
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
                    elif loc == 6 and not s.get('was_installed_by_default'):
                        pts += 12
                        why.insert(0, 'another program on this PC asked the browser to add it')
                    elif loc in (2, 3, 8):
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
                        # (6: a program asked for it, such as an antivirus program for its own, and the browser fetched it from the store)
                        asked = loc == 6 and upd and any(os.path.isfile(os.path.join(x, '_metadata', 'verified_contents.json'))
                                                         for x in (d, os.path.join(prof, 'Extensions', eid, f'{man.get("version")}_0')))
                        if (loc == 1 or asked) and official:
                            pts = min(pts, 10)
                            name = GOOD_EXT[eid]
                        else:
                            pts += 25
                            why.insert(0, f'uses the ID of a well-known extension ({GOOD_EXT[eid]}) but did not come '
                                          'from the store - a way to pass as the real one')
                    # (the code of a well-known one is read too: several of those were taken over and turned bad with an update)
                    key = f'{br}|{pname}|{eid}'
                    code, look = _looked_at(key, version_folder(d, s.get('path')) or d, man, known, code_until, records)
                    strong = sorted(code + extwatch.maker_says(s))
                    for more, reason in strong:
                        pts += more
                        why.insert(0, reason)
                    worst = max((x[0] for x in strong), default=0)
                    disabled = bool(s.get('disable_reasons')) or s.get('state') == 0
                    lvl = _extension_level(pts, worst >= extwatch.SURE, disabled)
                    if records is not None:
                        records.append({'key': key, 'browser': f'{br} ({pname})', 'name': name, 'version': str(man.get('version')), 'perms': perms,
                                        'everywhere': all_sites, 'loc': loc, 'level': lvl, 'points': worst, 'why': [x[1] for x in strong[::-1]] or
                                        [x for x in why if x not in RISKY_PERMS], 'path': d, 'mark': look, 'rules': extwatch.rules(), 'code': code})
                    out.append(finding('Browser extensions', lvl, f'{br} ({pname}): {name}{" [disabled]" if disabled else ""}',
                                       f'{extwatch.verdict(lvl, worst)}\n\nID: {eid}\nVersion: {man.get("version")}\nSource: {LOCATIONS.get(loc, loc)}\n'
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
                key = f'Firefox|{os.path.basename(prof)}|{a.get("id")}'
                own, look = _looked_at(key, a.get('path') or '', None, known, code_until, records)
                code = sorted(own + extwatch.firefox_says(a), reverse=True)
                pts += sum(x[0] for x in code)
                worst = max((x[0] for x in code), default=0)
                lvl = _extension_level(pts, worst >= extwatch.SURE, False)
                if records is not None:
                    records.append({'key': key, 'browser': 'Firefox', 'name': nm, 'version': str(a.get('version')), 'perms': perms,
                                    'everywhere': any(x in ('<all_urls>', '*://*/*') for x in origins), 'loc': a.get('location'), 'level': lvl,
                                    'points': worst, 'why': [x[1] for x in code], 'path': a.get('path', ''), 'mark': look,
                                    'rules': extwatch.rules(), 'code': own})
                out.append(finding('Browser extensions', lvl, f'Firefox: {nm}',
                                   f'{extwatch.verdict(lvl, worst)}\n\nID: {a.get("id")}\nLocation: {a.get("location")}\nSigned: {a.get("signedState")}\n'
                                   f'Permissions: {", ".join(perms)}\nSites: {", ".join(origins[:10])}'
                                   + (f'\n\nWhy it is flagged: {"; ".join(x[1] for x in code)}' if code else ''), a.get('path', '')))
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
                'inpoutx64.sys': 'InpOut - raw port access', 'msio64.sys': 'MSI - exploitable',
                'directio64.sys': 'DirectIO - exploitable', 'physmem.sys': 'raw physical memory access', 'lha.sys': 'LG - exploitable'}


HARDWARE_TOOLS = re.compile(r'(cpuz|cpuid|hwinfo|rtcore|winring|aida|gpu-?z|hwmonitor|openhardware|librehardware)')


def weak_driver(base, path):
    """What is known against a driver of this file name, or ''. Every Avast and AVG has aswArPot.sys: the hole is in the versions
    before 22.1. Version and name count only with a valid signature, and in a folder that no ordinary program can write to."""
    weak = VULN_DRIVERS.get(base, '')
    if weak and base == 'aswarpot.sys' and path and not E.user_writable(path):
        m = re.match(r'(\d+)\.(\d+)\.', _built_as(path, ('FileVersion',)))
        if m and (int(m[1]), int(m[2])) >= (22, 1) and (E.check_signatures([path]).get(path) or ('',))[0] == 'Valid':
            return ''
    return weak


def tool_driver(r):
    """Is this the driver of a well-known hardware tool, in a version that went through Microsoft's own check? CPU-Z and the programs built on
    it put theirs in a folder of their own under a new name each time. The old weak versions have only the signature of their maker."""
    made_as = str((r or {}).get('original_name') or '').lower()
    return bool(r and r.get('signed_valid') and r.get('signer') == 'Microsoft Windows Hardware Compatibility Publisher' and r['level'] == 'low'
                and HARDWARE_TOOLS.match(made_as) and made_as not in VULN_DRIVERS)


def new_driver(r, path):
    """(level, words to add) for a driver that was just set up. r: the result of its file, None when that is not there."""
    low = path.lower()
    made_as = str((r or {}).get('original_name') or '').lower()         # it may have been renamed
    if weak := weak_driver(os.path.basename(low), path) or weak_driver(made_as, path):
        return 'medium', (f'{weak}. Hardware tools and games use it, but attackers can bring along a known-weak driver to switch off '
                          'security. Fine if you have just installed or started such a tool.')
    if tool_driver(r):
        return 'low', ''
    if path and E.user_writable(path):
        return ('medium' if HARDWARE_TOOLS.search(low) else 'high'), 'It loads from a folder that every program of yours can change.'
    if not r:
        return 'medium', 'Its file was not found, so Ellis could not check it.'
    if not r['signed_valid']:
        return 'medium', 'It has no valid signature.'
    return 'low', ''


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
        if weak := weak_driver(base, low):
            out.append(finding('Drivers', 'medium', f'driver {base}: {weak}',
                               f'Service {sk}, file {low}. Legitimate hardware tools use it, but attackers who get on '
                               f'your PC can abuse a known-weak driver to switch off security ("bring your own vulnerable driver").',
                               low, 'Keep the vulnerable-driver blocklist on (Hardening tab). Uninstall the tool if unused.'))
        if E.user_writable(low):
            if not os.path.isfile(low):
                out.append(finding('Drivers', 'low', f'leftover driver entry {sk} (file is gone)', low, '',
                                   'Harmless leftover from a tool that unpacked a driver to Temp.'))
            elif tool_driver(next(iter(E.scan_files([low], {'defender': False, 'online': False}, total=1)), None)):
                out.append(finding('Drivers', 'low', f'driver {sk} of a hardware tool, checked by Microsoft', low, low))
            elif HARDWARE_TOOLS.search(low):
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
    rate_command(t, c)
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
# ActiveStore: what counts in the end, with the policies. The other one is only the setting on this PC, which a policy overrules.
foreach ($from in @{ PolicyStore = 'ActiveStore' }, @{}) { if (-not $o.Firewall) {
  try { $o.Firewall = @(Get-NetFirewallProfile @from -ErrorAction Stop | ForEach-Object { "$($_.Name)=$($_.Enabled)" }) } catch {} } }
try { $o.FwService = "$((Get-Service mpssvc -ErrorAction Stop).Status)" } catch {}
try { $o.FW3 = @(Get-CimInstance -Namespace root/SecurityCenter2 -ClassName FirewallProduct -ErrorAction Stop | ForEach-Object { "$($_.displayName)=$('{0:X}' -f $_.productState)" }) } catch {}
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
            out.append(dict(finding('Security settings', 'info', f'{good} - could not check', detail, '', fix), points=weight / 2))
            pts_got += weight / 2
        elif ok:
            pts_got += weight
            out.append(finding('Security settings', 'ok', good, detail))
        else:
            out.append(dict(finding('Security settings', level_bad, bad, detail, '', fix), points=weight))

    g = s.get

    def switched_on(products):                          # on (1); not snoozed (2) or expired (3)
        for a in products or []:
            name, _, st = str(a).rpartition('=')
            try:
                if (int(st, 16) >> 12) & 0xF == 1 and not name.lower().startswith('windows '):
                    yield name
            except ValueError:
                pass
    others = list(switched_on(g('AV')))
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
        out[-1]['points'] = 3
    else:
      item(g('RealTimeProtectionEnabled'), 20, 'Defender real-time protection is on', 'Defender real-time protection is OFF',
         'Windows Security > Virus & threat protection > Manage settings > Real-time protection', 'critical')
    defender_item(g('IsTamperProtected'), 8, 'Tamper protection is on (makes it harder for malware to switch Defender off)', 'Tamper protection is OFF',
         'Windows Security > Virus & threat protection > Manage settings > Tamper Protection', 'high')
    defender_item(g('BehaviorMonitorEnabled'), 5, 'Defender behaviour monitoring is on', 'Defender behaviour monitoring is off', 'Harden Windows page', 'high')
    defender_item(None if g('AntivirusSignatureAge') is None else g('AntivirusSignatureAge') <= 3, 5,
         'Defender virus definitions are up to date', f'Defender definitions are {g("AntivirusSignatureAge")} days old',
         'Windows Security > Virus & threat protection > Protection updates')
    defender_item(None if g('PUAProtection') is None else g('PUAProtection') == 1, 5, 'Blocking of unwanted/bundled apps (PUA) is on',
         'Blocking of potentially unwanted apps (PUA) is off', 'Harden Windows page, or Windows Security > App & browser control > Reputation-based protection')
    defender_item(None if g('MAPSReporting') is None else g('MAPSReporting') > 0, 6, 'Cloud-delivered protection is on',
         'Cloud-delivered protection is off (Defender misses brand-new malware)', 'Windows Security > Manage settings > Cloud-delivered protection', 'high')
    defender_item(None if g('CloudBlockLevel') is None else g('CloudBlockLevel') >= 2, 3, 'Cloud block level is High or stronger',
         'Cloud block level is default (could be stricter)', 'Harden Windows page', 'low')
    defender_item(None if g('EnableNetworkProtection') is None else g('EnableNetworkProtection') == 1, 5,
         'Network protection is on (blocks known malicious sites in every app)', 'Network protection is off', 'Harden Windows page')
    ids = g('AsrIds')                   # [null] when no rule was ever set, which is how Windows comes; missing when not known
    on = [ASR_NAMES.get(str(i).lower(), str(i)) for i, a in zip(ids or [], g('AsrActions') or []) if i and a in (1, 6)]
    defender_item(None if ids is None else len(on) >= 8, 10,
         'Attack-surface-reduction rules' if ids is None else f'{len(on)} attack-surface-reduction rules active',
         f'Only {len(on)} of {len(ASR_NAMES)} attack-surface-reduction rules are active', 'Harden Windows page', 'medium',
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
    off = [x.split('=')[0] for x in fw if x.endswith('False')]
    stopped, fw3 = str(g('FwService') or '').lower() == 'stopped', list(switched_on(g('FW3')))
    if fw3 and (off or stopped):                        # a security suite with a firewall of its own switches the one of Windows off
        item(True, 8, f'{fw3[0]} is your firewall (the one of Windows is off)', '', '')
    else:
        item(False if off or stopped else None if not fw or not all(x.endswith('True') for x in fw) else True, 8, 'Firewall is on for all networks',
             'The Windows Firewall service is not running, so the firewall is OFF' if stopped else 'Firewall is OFF for: ' + ', '.join(off),
             'Windows Security > Firewall & network protection', 'high')
    lua = reg_get(HKLM, r'Software\Microsoft\Windows\CurrentVersion\Policies\System', 'EnableLUA', 1)
    cpb = reg_get(HKLM, r'Software\Microsoft\Windows\CurrentVersion\Policies\System', 'ConsentPromptBehaviorAdmin', 5)
    item(lua == 1 and cpb != 0, 8, 'User Account Control (UAC) prompts are on', 'UAC is switched off - programs get admin rights silently',
         'Search "UAC" > Change User Account Control settings > top or second setting', 'critical')
    sac = reg_get(HKLM, r'System\CurrentControlSet\Control\CI\Policy', 'VerifiedAndReputablePolicyState', None)
    out.append(finding('Security settings', 'ok' if sac == 1 else 'info',
                       {1: 'Smart App Control is ON (blocks untrusted apps)', 2: 'Smart App Control is in evaluation mode',
                        0: 'Smart App Control is off'}.get(sac, 'Smart App Control state unknown'),
                       'Smart App Control blocks programs that are neither signed nor known to Microsoft. Before the 2026 updates '
                       'of Windows 11 it could not be turned on again without resetting Windows, so think twice before you turn it off.', ''))
    ss = reg_get(HKLM, r'Software\Microsoft\Windows\CurrentVersion\Explorer', 'SmartScreenEnabled', None)
    pol = reg_get(HKLM, r'Software\Policies\Microsoft\Windows\System', 'EnableSmartScreen', None)
    item(None if ss is None and pol is None else (pol != 0 and ss != 'Off'), 6, 'SmartScreen checks downloaded apps',
         'SmartScreen for apps is off', 'Windows Security > App & browser control > Reputation-based protection', 'high')
    hvci = reg_get(HKLM, r'System\CurrentControlSet\Control\DeviceGuard\Scenarios\HypervisorEnforcedCodeIntegrity', 'Enabled', 0)
    sec = [x for x in g('SecSvc') or [] if isinstance(x, int)]          # what runs now (2: memory integrity); the value is only the wish
    item(2 in sec if sec else hvci == 1, 5, 'Memory integrity (core isolation) is on',
         'Memory integrity (core isolation) is off' + (': it is switched on but does not run' if hvci == 1 else ''),
         'Windows Security > Device security > Core isolation (some RGB/anti-cheat drivers may block it)'
         + ('. Restart the PC first if you have just switched it on' if hvci == 1 else ''), 'low')
    vdb = reg_get(HKLM, r'System\CurrentControlSet\Control\CI\Config', 'VulnerableDriverBlocklistEnable', 1)
    item(vdb != 0, 5, 'Microsoft vulnerable-driver blocklist is on', 'Vulnerable-driver blocklist is off', 'Harden Windows page', 'medium')
    ppl = reg_get(HKLM, r'System\CurrentControlSet\Control\Lsa', 'RunAsPPL', 0)
    # 2 means "on, without a lock in the firmware", and only Windows 11 22H2 (build 22621) and newer act on it
    build = str(reg_get(HKLM, r'Software\Microsoft\Windows NT\CurrentVersion', 'CurrentBuildNumber', ''))
    unused = ppl == 2 and not (build.isdigit() and int(build) >= 22621)
    item(ppl in (1, 2) and not unused, 4, 'Local Security Authority protection is on (makes stealing passwords from memory harder)',
         'LSA protection is off' + (': it is set in a way that only Windows 11 22H2 and newer use' if unused else ''),
         'Windows Security > Device security > Core isolation > Local Security Authority protection', 'low')
    sb = reg_get(HKLM, r'System\CurrentControlSet\Control\SecureBoot\State', 'UEFISecureBootEnabled', None)
    item(None if sb is None else sb == 1, 4, 'Secure Boot is on', 'Secure Boot is off (boot-level malware possible)',
         'Enable Secure Boot in your motherboard BIOS/UEFI settings. If the drive is encrypted, write down the BitLocker recovery key first: '
         'Windows can ask for it after this change', 'medium')
    rdp = reg_get(HKLM, r'System\CurrentControlSet\Control\Terminal Server', 'fDenyTSConnections', 1)
    item(rdp == 1, 4, 'Remote Desktop is off', 'Remote Desktop is ON - your PC accepts remote logins',
         'Settings > System > Remote Desktop > Off (unless you use it)', 'medium')
    smb1 = reg_get(HKLM, r'System\CurrentControlSet\Services\mrxsmb10', 'Start', 4)
    item(smb1 == 4, 3, 'Old SMBv1 file sharing is disabled', 'Old SMBv1 file sharing is enabled (WannaCry-era hole)', 'Harden Windows page', 'medium')
    ar = reg_get(HKLM, r'Software\Microsoft\Windows\CurrentVersion\Policies\Explorer', 'NoDriveTypeAutoRun', 0x91)
    item(ar == 0xFF, 2, 'AutoRun is disabled for all drives', 'AutoRun is not fully disabled', 'Harden Windows page', 'low')
    wsh = reg_get(HKLM, r'Software\Microsoft\Windows Script Host\Settings', 'Enabled', 1)
    out.append(finding('Security settings', 'ok' if str(wsh) == '0' else 'info',
                       'Windows Script Host (.vbs/.js) is ' + ('disabled' if str(wsh) == '0' else 'enabled'),
                       'Most home users never need .vbs/.js scripts; disabling them stops the malware that needs them. Optional.',
                       '', 'Harden Windows page (optional item)'))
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
    else:
        item(None, 6, 'Windows updates installed recently', '', 'Settings > Windows Update > Check for updates')
    if g('BuiltinAdmin'):
        out.append(finding('Security settings', 'medium', 'built-in Administrator account is enabled', '', '',
                           'First make sure that you can sign in with another administrator account, or nobody can change this PC any more. '
                           'Then disable it in lusrmgr.msc. Windows Home does not have that: there, type net user, its name and /active:no in a '
                           'Terminal that runs as administrator.'))
    if g('Guest'):
        out.append(finding('Security settings', 'medium', 'Guest account is enabled', '', '',
                           'Disable it in lusrmgr.msc. Windows Home does not have that: there, type net user, its name and /active:no in a '
                           'Terminal that runs as administrator.'))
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
    out.append(finding('Security settings', 'info', 'BitLocker drive encryption - could not check' if bl is None else
                       'BitLocker drive encryption is ' + ('ON' if bl in (1, 3, 5, 6) else 'off'),
                       'Protects your files if the PC is stolen. Your choice.', ''))
    score = int(round(100 * pts_got / max(pts_total, 1)))
    for f in out:                                       # as points of the 100
        if 'points' in f:
            f['points'] = max(1, round(100 * f['points'] / pts_total))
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
